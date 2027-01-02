//! Deterministic mock execution backend for Phase 1 GUI development and automated testing.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use sidekernel_core::{
    BackendCapabilities, BackendKind, BootProgress, BootStage, CoreError, ExecutionBackend,
    HardwareInventory, InputEvent, InstanceHandle, InstanceState, InstanceStatus, KeyState,
    OsProfile, ShutdownMode, ValidationIssue, ValidationReport, ValidationSeverity,
};
use sidekernel_display::SoftwareFrame;
use sidekernel_display::mock_renderer::MockSurfaceState;
use tokio::sync::mpsc;

/// Configuration knobs for `MockBackend` timing and testing.
#[derive(Debug, Clone)]
pub struct MockBackendConfig {
    /// Delay per simulated boot stage (use `Duration::ZERO` in fast unit tests).
    pub boot_stage_delay: Duration,
    /// Optional forced failure message during startup (for error-path tests).
    pub fail_on_start: Option<String>,
}

impl Default for MockBackendConfig {
    fn default() -> Self {
        Self {
            boot_stage_delay: Duration::from_millis(260),
            fail_on_start: None,
        }
    }
}

#[derive(Debug, Clone)]
struct MockInstance {
    status: InstanceStatus,
    surface: MockSurfaceState,
}

/// Thread-safe mock execution backend implementing `ExecutionBackend` and live frame rendering.
#[derive(Debug, Clone)]
pub struct MockBackend {
    config: MockBackendConfig,
    instances: Arc<Mutex<HashMap<String, MockInstance>>>,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self::new(MockBackendConfig::default())
    }
}

impl MockBackend {
    /// Creates a new `MockBackend` with the given timing/test configuration.
    pub fn new(config: MockBackendConfig) -> Self {
        Self {
            config,
            instances: Arc::new(Mutex::new(HashMap::<String, MockInstance>::new())),
        }
    }

    /// Renders the latest RGBA frame for a running mock instance.
    pub fn render_frame(&self, profile_id: &str) -> Option<SoftwareFrame> {
        let mut guard = self.instances.lock().ok()?;
        let inst: &mut MockInstance = guard.get_mut(profile_id)?;
        if inst.status.state != InstanceState::Running {
            return None;
        }
        Some(inst.surface.render_frame())
    }

    /// Synchronously forwards an input event from the GTK4 main loop without awaiting.
    pub fn push_input_sync(&self, profile_id: &str, event: InputEvent) {
        if let Ok(mut guard) = self.instances.lock()
            && let Some(inst) = guard.get_mut(profile_id)
        {
            apply_input_event(inst, event);
        }
    }
}

fn apply_input_event(inst: &mut MockInstance, event: InputEvent) {
    match event {
        InputEvent::PointerMove { x, y } => {
            inst.surface.cursor_x = x;
            inst.surface.cursor_y = y;
        }
        InputEvent::PointerButton { pressed, x, y, .. } => {
            inst.surface.cursor_x = x;
            inst.surface.cursor_y = y;
            inst.surface.pointer_down = pressed;
        }
        InputEvent::Key {
            state: KeyState::Pressed,
            ..
        } => {
            inst.surface.key_events = inst.surface.key_events.saturating_add(1);
        }
        InputEvent::Key {
            state: KeyState::Released,
            ..
        } => {}
        InputEvent::ResizeDisplay { width, height } => {
            let clamped_w: u32 = width.clamp(320, 1920);
            let clamped_h: u32 = height.clamp(200, 1080);
            inst.surface.width = clamped_w;
            inst.surface.height = clamped_h;
            inst.status.display_width = clamped_w;
            inst.status.display_height = clamped_h;
        }
    }
}

#[async_trait]
impl ExecutionBackend for MockBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Mock
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            kind: BackendKind::Mock,
            supports_uefi: true,
            supports_tpm2: true,
            supports_gpu_passthrough: true,
            supports_desktop_mode: true,
            supports_direct_mode: true,
            supports_pause: true,
        }
    }

    fn validate_profile(
        &self,
        profile: &OsProfile,
        inventory: &HardwareInventory,
    ) -> ValidationReport {
        let mut issues: Vec<ValidationIssue> = Vec::<ValidationIssue>::new();
        if profile.resources.cpu_count == 0 {
            issues.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                code: String::from("CPU_ZERO"),
                message: String::from("At least 1 CPU must be assigned."),
            });
        }
        if profile.resources.cpu_count >= inventory.cpu.logical_cpus {
            issues.push(ValidationIssue {
                severity: ValidationSeverity::Warning,
                code: String::from("CPU_HOST_STARVATION"),
                message: String::from("Reserving all host CPUs may impact host responsiveness."),
            });
        }
        if profile.resources.memory_mib < 2_048 {
            issues.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                code: String::from("MEMORY_TOO_LOW"),
                message: String::from("At least 2048 MiB of memory is required."),
            });
        }
        ValidationReport { issues }
    }

    async fn start(
        &self,
        profile: &OsProfile,
        progress_tx: Option<mpsc::Sender<BootProgress>>,
    ) -> Result<InstanceHandle, CoreError> {
        let render_w: u32 = profile.display.width.clamp(640, 1280);
        let render_h: u32 = profile.display.height.clamp(360, 720);

        {
            let mut guard = self
                .instances
                .lock()
                .map_err(|_| CoreError::ResourceUnavailable(String::from("lock poisoned")))?;
            if let Some(existing) = guard.get(&profile.id)
                && existing.status.state == InstanceState::Running
            {
                return Ok(InstanceHandle {
                    profile_id: profile.id.clone(),
                    backend: BackendKind::Mock,
                });
            }
            guard.insert(
                profile.id.clone(),
                MockInstance {
                    status: InstanceStatus {
                        profile_id: profile.id.clone(),
                        backend: BackendKind::Mock,
                        state: InstanceState::Starting,
                        display_width: render_w,
                        display_height: render_h,
                        last_error: None,
                    },
                    surface: MockSurfaceState::new(profile.detected_os.clone(), render_w, render_h),
                },
            );
        }

        let stages: [(BootStage, f64); 5] = [
            (BootStage::AllocatingResources, 0.20),
            (BootStage::InitializingFirmware, 0.45),
            (BootStage::StartingKernel, 0.72),
            (BootStage::ConnectingDisplay, 0.92),
            (BootStage::Ready, 1.00),
        ];

        for (stage, fraction) in stages {
            if let Some(tx) = &progress_tx {
                let _ = tx.send(BootProgress { stage, fraction }).await;
            }
            if !self.config.boot_stage_delay.is_zero() && stage != BootStage::Ready {
                tokio::time::sleep(self.config.boot_stage_delay).await;
            }
            if let Some(err_msg) = &self.config.fail_on_start
                && stage == BootStage::StartingKernel
            {
                if let Ok(mut guard) = self.instances.lock()
                    && let Some(inst) = guard.get_mut(&profile.id)
                {
                    inst.status.state = InstanceState::Failed;
                    inst.status.last_error = Some(err_msg.clone());
                }
                return Err(CoreError::ResourceUnavailable(err_msg.clone()));
            }
        }

        if let Ok(mut guard) = self.instances.lock()
            && let Some(inst) = guard.get_mut(&profile.id)
        {
            inst.status.state = InstanceState::Running;
        }

        tracing::info!(profile_id = %profile.id, detected_os = ?profile.detected_os, "MockBackend instance started");

        Ok(InstanceHandle {
            profile_id: profile.id.clone(),
            backend: BackendKind::Mock,
        })
    }

    async fn stop(&self, profile_id: &str, mode: ShutdownMode) -> Result<(), CoreError> {
        {
            let mut guard = self
                .instances
                .lock()
                .map_err(|_| CoreError::ResourceUnavailable(String::from("lock poisoned")))?;
            let inst: &mut MockInstance = guard
                .get_mut(profile_id)
                .ok_or_else(|| CoreError::InstanceNotFound(profile_id.to_string()))?;
            inst.status.state = InstanceState::Stopping;
        }

        if mode == ShutdownMode::Graceful && !self.config.boot_stage_delay.is_zero() {
            tokio::time::sleep(self.config.boot_stage_delay / 2).await;
        }

        if let Ok(mut guard) = self.instances.lock()
            && let Some(inst) = guard.get_mut(profile_id)
        {
            inst.status.state = InstanceState::Stopped;
        }
        tracing::info!(profile_id = %profile_id, mode = ?mode, "MockBackend instance stopped");
        Ok(())
    }

    async fn reboot(&self, profile_id: &str) -> Result<(), CoreError> {
        let profile_exists: bool = {
            let mut guard = self
                .instances
                .lock()
                .map_err(|_| CoreError::ResourceUnavailable(String::from("lock poisoned")))?;
            if let Some(inst) = guard.get_mut(profile_id) {
                inst.status.state = InstanceState::Starting;
                inst.surface.sequence = 0;
                true
            } else {
                false
            }
        };

        if !profile_exists {
            return Err(CoreError::InstanceNotFound(profile_id.to_string()));
        }

        if !self.config.boot_stage_delay.is_zero() {
            tokio::time::sleep(self.config.boot_stage_delay).await;
        }

        if let Ok(mut guard) = self.instances.lock()
            && let Some(inst) = guard.get_mut(profile_id)
        {
            inst.status.state = InstanceState::Running;
        }
        Ok(())
    }

    async fn status(&self, profile_id: &str) -> Result<InstanceStatus, CoreError> {
        let guard = self
            .instances
            .lock()
            .map_err(|_| CoreError::ResourceUnavailable(String::from("lock poisoned")))?;
        match guard.get(profile_id) {
            Some(inst) => Ok(inst.status.clone()),
            None => Ok(InstanceStatus {
                profile_id: profile_id.to_string(),
                backend: BackendKind::Mock,
                state: InstanceState::Stopped,
                display_width: 0,
                display_height: 0,
                last_error: None,
            }),
        }
    }

    async fn send_input(&self, profile_id: &str, event: InputEvent) -> Result<(), CoreError> {
        let mut guard = self
            .instances
            .lock()
            .map_err(|_| CoreError::ResourceUnavailable(String::from("lock poisoned")))?;
        let inst: &mut MockInstance = guard
            .get_mut(profile_id)
            .ok_or_else(|| CoreError::InstanceNotFound(profile_id.to_string()))?;
        apply_input_event(inst, event);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sidekernel_core::{BootSource, DetectedOs, ResourceAllocation};

    fn test_profile() -> OsProfile {
        OsProfile::new(
            String::from("Windows 11"),
            DetectedOs::Windows,
            BootSource::InstallIso {
                iso_path: String::from("/tmp/win11.iso"),
                target_disk_path: String::from("/tmp/win11.img"),
                virtual_disk_size_gib: 128,
            },
            ResourceAllocation {
                cpu_count: 8,
                memory_mib: 16_384,
                gpu_pci_address: None,
                extra_pci_addresses: Vec::new(),
                primary_gpu_handoff: false,
                secure_boot: true,
                tpm2_enabled: true,
            },
        )
    }

    #[tokio::test]
    async fn full_lifecycle_boot_render_stop() {
        let backend: MockBackend = MockBackend::new(MockBackendConfig {
            boot_stage_delay: Duration::ZERO,
            fail_on_start: None,
        });
        let profile: OsProfile = test_profile();
        let (tx, mut rx): (mpsc::Sender<BootProgress>, mpsc::Receiver<BootProgress>) =
            mpsc::channel(16);

        let handle: InstanceHandle = backend
            .start(&profile, Some(tx))
            .await
            .expect("mock start should succeed");
        assert_eq!(handle.backend, BackendKind::Mock);

        let mut stages_seen: Vec<BootStage> = Vec::<BootStage>::new();
        while let Ok(progress) = rx.try_recv() {
            stages_seen.push(progress.stage);
        }
        assert_eq!(stages_seen.last(), Some(&BootStage::Ready));

        let frame: SoftwareFrame = backend
            .render_frame(&profile.id)
            .expect("running mock should produce frame");
        assert!(frame.width >= 640);

        backend
            .stop(&profile.id, ShutdownMode::Graceful)
            .await
            .expect("stop should succeed");
        let status: InstanceStatus = backend.status(&profile.id).await.expect("status ok");
        assert_eq!(status.state, InstanceState::Stopped);
    }
}
