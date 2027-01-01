//! Dedicated 1 ms OS control-plane worker & runtime registry for `NativeBackend` (`#![forbid(unsafe_code)]`).
//!
//! Runs `NativePartitionSession::tick()` on a dedicated OS thread (`sidekernel-cp`) rather than
//! on Tokio worker threads so async scheduling latency can never starve `"SKCK"` v2 clock RPCs.
//!
//! Safety invariants:
//! - Enforces global single-active-partition exclusivity matching `kernel/sidekernel.ko`.
//! - Enforces `R30-P2-02`: if `tick()` or `force_stop()` returns `Err` when
//!   `session.status().state == InstanceState::Stopped` (hardware already reclaimed, e.g. corrupt
//!   guest NVRAM rejected post-shutdown), records `last_error` cleanly without issuing a duplicate
//!   `force_stop()` on an already-`Released` session.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::thread;
use std::time::Instant;

use sidekernel_core::{
    BackendKind, CoreError, InstanceState, InstanceStatus, OsProfile, ShutdownMode,
};
use sidekernel_display::SoftwareFrame;
use sidekernel_native_uapi::SimulatedKernelSession;

use crate::control_plane::{ControlPlaneTickOutcome, ResetReason};
use crate::host_plan::{NativeLaunchSpec, discover_live_launch_spec};
use crate::session_runtime::{
    CONTROL_PLANE_POLL_INTERVAL, LiveSessionLaunchConfig, NativePartitionSession, NoopSharedMemory,
};

type ReadyTx = std_mpsc::SyncSender<Result<(), CoreError>>;
type ReadyRx = std_mpsc::Receiver<Result<(), CoreError>>;

/// Control commands delivered from `NativeBackend::{stop, reboot}` to the 1 ms worker thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerCommand {
    Stop(ShutdownMode),
    Reboot,
}

/// Optional test-only factory injecting a deterministic `NativeLaunchSpec` + `SimulatedKernelSession`
/// so `NativeBackend`'s async `ExecutionBackend` lifecycle can be tested with zero hardware access.
pub type SimulatedLaunchHook = Arc<
    dyn Fn(&OsProfile, u64) -> Result<(NativeLaunchSpec, SimulatedKernelSession), CoreError>
        + Send
        + Sync,
>;

/// Snapshot of runtime diagnostics observed by the worker thread.
#[derive(Debug, Clone, Default)]
pub struct WorkerTelemetry {
    pub uefi_clock_serviced: u64,
    pub acpi_clock_serviced: u64,
    pub committed_nvram_var_count: Option<usize>,
    pub observed_reset_reason: Option<ResetReason>,
}

struct ActiveWorker {
    profile_id: String,
    cmd_tx: std_mpsc::Sender<WorkerCommand>,
    join_handle: Option<thread::JoinHandle<()>>,
    status: Arc<Mutex<InstanceStatus>>,
    telemetry: Arc<Mutex<WorkerTelemetry>>,
    latest_frame: Arc<Mutex<Option<Arc<SoftwareFrame>>>>,
}

/// Shared runtime registry owned by `NativeBackend` (safe across `Clone` + `Send + Sync`).
pub struct NativeRuntimeRegistry {
    active: Option<ActiveWorker>,
    last_statuses: BTreeMap<String, InstanceStatus>,
    last_telemetry: BTreeMap<String, WorkerTelemetry>,
    next_generation: u64,
    simulated_hook: Option<SimulatedLaunchHook>,
}

impl std::fmt::Debug for NativeRuntimeRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeRuntimeRegistry")
            .field("has_active", &self.active.is_some())
            .field("next_generation", &self.next_generation)
            .field("has_simulated_hook", &self.simulated_hook.is_some())
            .finish()
    }
}

impl Default for NativeRuntimeRegistry {
    fn default() -> Self {
        Self {
            active: None,
            last_statuses: BTreeMap::<String, InstanceStatus>::new(),
            last_telemetry: BTreeMap::<String, WorkerTelemetry>::new(),
            next_generation: 1,
            simulated_hook: None,
        }
    }
}

impl NativeRuntimeRegistry {
    /// Installs an offline simulated launch hook for deterministic `NativeBackend` unit tests.
    pub fn set_simulated_hook(&mut self, hook: SimulatedLaunchHook) {
        self.simulated_hook = Some(hook);
    }

    /// Returns `true` when an offline test hook is registered.
    pub fn has_simulated_hook(&self) -> bool {
        self.simulated_hook.is_some()
    }

    /// Archives and clears any already-finished worker thread before querying or launching.
    pub fn reap_finished(&mut self) {
        let should_reap: bool = match &self.active {
            Some(w) => {
                let st: InstanceState = w
                    .status
                    .lock()
                    .map(|g| g.state)
                    .unwrap_or(InstanceState::Failed);
                matches!(st, InstanceState::Stopped | InstanceState::Failed)
            }
            None => false,
        };
        if should_reap && let Some(mut w) = self.active.take() {
            if let Some(handle) = w.join_handle.take() {
                let _ = handle.join();
            }
            if let Ok(st) = w.status.lock() {
                self.last_statuses.insert(w.profile_id.clone(), st.clone());
            }
            if let Ok(tel) = w.telemetry.lock() {
                self.last_telemetry
                    .insert(w.profile_id.clone(), tel.clone());
            }
        }
    }

    /// Returns the live or last-recorded `InstanceStatus` for `profile_id`.
    pub fn status_for(&mut self, profile_id: &str) -> InstanceStatus {
        self.reap_finished();
        if let Some(ref w) = self.active
            && w.profile_id == profile_id
            && let Ok(st) = w.status.lock()
        {
            return st.clone();
        }
        if let Some(prev) = self.last_statuses.get(profile_id) {
            return prev.clone();
        }
        InstanceStatus {
            profile_id: profile_id.to_string(),
            backend: BackendKind::Native,
            state: InstanceState::Stopped,
            display_width: 0,
            display_height: 0,
            last_error: None,
        }
    }

    /// Returns the currently active profile ID (if a worker thread is live).
    pub fn active_profile_id(&mut self) -> Option<String> {
        self.reap_finished();
        self.active
            .as_ref()
            .map(|w: &ActiveWorker| w.profile_id.clone())
    }

    /// Returns an `O(1)` shared handle (`Arc<SoftwareFrame>`) to the most recent `SKFB` frame
    /// captured for `profile_id` without cloning the pixel buffer (`R35-P1-02`).
    pub fn latest_frame_for(&mut self, profile_id: &str) -> Option<Arc<SoftwareFrame>> {
        self.reap_finished();
        if let Some(ref w) = self.active
            && w.profile_id == profile_id
            && let Ok(guard) = w.latest_frame.lock()
        {
            return guard.as_ref().map(Arc::clone);
        }
        None
    }

    /// Returns live or archived `WorkerTelemetry` for `profile_id`.
    pub fn telemetry_for(&mut self, profile_id: &str) -> Option<WorkerTelemetry> {
        self.reap_finished();
        if let Some(ref w) = self.active
            && w.profile_id == profile_id
            && let Ok(tel) = w.telemetry.lock()
        {
            return Some(tel.clone());
        }
        self.last_telemetry.get(profile_id).cloned()
    }

    /// Takes the active worker's command sender & join handle for `stop()` without holding the
    /// mutex while joining.
    pub fn begin_stop_worker(
        &mut self,
        profile_id: &str,
        mode: ShutdownMode,
    ) -> Result<Option<thread::JoinHandle<()>>, CoreError> {
        self.reap_finished();
        let Some(ref mut w) = self.active else {
            return Err(CoreError::InstanceNotFound(profile_id.to_string()));
        };
        if w.profile_id != profile_id {
            return Err(CoreError::InstanceNotFound(profile_id.to_string()));
        }
        let _ = w.cmd_tx.send(WorkerCommand::Stop(mode));
        Ok(w.join_handle.take())
    }

    /// Sends a reboot command to the active worker managing `profile_id`.
    pub fn request_reboot(&mut self, profile_id: &str) -> Result<(), CoreError> {
        self.reap_finished();
        let Some(ref w) = self.active else {
            return Err(CoreError::InstanceNotFound(profile_id.to_string()));
        };
        if w.profile_id != profile_id {
            return Err(CoreError::InstanceNotFound(profile_id.to_string()));
        }
        w.cmd_tx
            .send(WorkerCommand::Reboot)
            .map_err(|_| CoreError::InvalidConfig(String::from("worker channel closed")))
    }

    /// Archives the stopped worker entry after its OS thread has been joined.
    pub fn finish_stopped_worker(&mut self, profile_id: &str) {
        if let Some(ref w) = self.active
            && w.profile_id == profile_id
            && let Some(w) = self.active.take()
        {
            if let Ok(st) = w.status.lock() {
                self.last_statuses.insert(w.profile_id.clone(), st.clone());
            }
            if let Ok(tel) = w.telemetry.lock() {
                self.last_telemetry
                    .insert(w.profile_id.clone(), tel.clone());
            }
        }
    }

    /// Spawns a dedicated 1 ms OS worker thread for `profile`, blocking until initial launch
    /// either reaches `InstanceState::Running` or returns a typed startup error.
    #[allow(clippy::too_many_arguments)]
    pub fn launch_worker(
        &mut self,
        profile: OsProfile,
        firmware_dir: PathBuf,
        state_dir: PathBuf,
        nvram_seed_path: Option<PathBuf>,
        gpu_rom_path: Option<PathBuf>,
        clock_unix_secs: Option<i64>,
        extra_pci_bdfs: Vec<String>,
    ) -> Result<(), CoreError> {
        self.reap_finished();
        if let Some(ref active) = self.active {
            return Err(CoreError::InvalidConfig(format!(
                "another native partition ('{}') is already active; sidekernel.ko enforces single-session exclusivity",
                active.profile_id
            )));
        }

        let start_gen: u64 = self.next_generation;
        self.next_generation = self.next_generation.saturating_add(1).max(1);
        let sim_hook: Option<SimulatedLaunchHook> = self.simulated_hook.clone();

        let status: Arc<Mutex<InstanceStatus>> = Arc::new(Mutex::new(InstanceStatus {
            profile_id: profile.id.clone(),
            backend: BackendKind::Native,
            state: InstanceState::Starting,
            display_width: profile.display.width,
            display_height: profile.display.height,
            last_error: None,
        }));
        let telemetry: Arc<Mutex<WorkerTelemetry>> =
            Arc::new(Mutex::new(WorkerTelemetry::default()));
        let latest_frame: Arc<Mutex<Option<Arc<SoftwareFrame>>>> = Arc::new(Mutex::new(None));
        let (cmd_tx, cmd_rx): (
            std_mpsc::Sender<WorkerCommand>,
            std_mpsc::Receiver<WorkerCommand>,
        ) = std_mpsc::channel();
        let (ready_tx, ready_rx): (ReadyTx, ReadyRx) = std_mpsc::sync_channel(1);

        let worker_profile: OsProfile = profile.clone();
        let worker_status: Arc<Mutex<InstanceStatus>> = Arc::clone(&status);
        let worker_tel: Arc<Mutex<WorkerTelemetry>> = Arc::clone(&telemetry);
        let worker_frame: Arc<Mutex<Option<Arc<SoftwareFrame>>>> = Arc::clone(&latest_frame);

        let join_handle: thread::JoinHandle<()> = thread::Builder::new()
            .name(String::from("sidekernel-cp"))
            .spawn(move || {
                run_control_plane_worker(
                    worker_profile,
                    firmware_dir,
                    state_dir,
                    nvram_seed_path,
                    gpu_rom_path,
                    clock_unix_secs,
                    extra_pci_bdfs,
                    start_gen,
                    sim_hook,
                    cmd_rx,
                    ready_tx,
                    worker_status,
                    worker_tel,
                    worker_frame,
                );
            })
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!("failed to spawn control-plane thread: {e}"))
            })?;

        match ready_rx.recv() {
            Ok(Ok(())) => {
                self.active = Some(ActiveWorker {
                    profile_id: profile.id,
                    cmd_tx,
                    join_handle: Some(join_handle),
                    status,
                    telemetry,
                    latest_frame,
                });
                Ok(())
            }
            Ok(Err(err)) => {
                let _ = join_handle.join();
                Err(err)
            }
            Err(_) => {
                let _ = join_handle.join();
                Err(CoreError::InvalidConfig(String::from(
                    "control-plane worker exited unexpectedly during startup",
                )))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_control_plane_worker(
    profile: OsProfile,
    firmware_dir: PathBuf,
    state_dir: PathBuf,
    nvram_seed_path: Option<PathBuf>,
    gpu_rom_path: Option<PathBuf>,
    clock_unix_secs: Option<i64>,
    extra_pci_bdfs: Vec<String>,
    initial_generation: u64,
    sim_hook: Option<SimulatedLaunchHook>,
    cmd_rx: std_mpsc::Receiver<WorkerCommand>,
    ready_tx: std_mpsc::SyncSender<Result<(), CoreError>>,
    status: Arc<Mutex<InstanceStatus>>,
    telemetry: Arc<Mutex<WorkerTelemetry>>,
    latest_frame: Arc<Mutex<Option<Arc<SoftwareFrame>>>>,
) {
    let mut generation: u64 = initial_generation;
    let mut ready_notifier: Option<std_mpsc::SyncSender<Result<(), CoreError>>> = Some(ready_tx);

    loop {
        if let Some(ref hook) = sim_hook {
            let launch_res = hook(&profile, generation).and_then(|(spec, sim_kernel)| {
                let initial_tick_us: u64 = 1_000_000;
                NativePartitionSession::launch_with_transport(
                    LiveSessionLaunchConfig {
                        profile_id: &profile.id,
                        firmware_dir: &firmware_dir,
                        state_dir: &state_dir,
                        plan: &spec.plan,
                        hob_layout: &spec.hob_layout,
                        registered_pools: &spec.registered_pools,
                        initial_nvram_entries: &spec.initial_nvram_entries,
                        smbios_identity: &spec.smbios_identity,
                        initial_time: spec.initial_time,
                        initial_tick: initial_tick_us,
                        display_width: profile.display.width,
                        display_height: profile.display.height,
                        identity_map_gib: spec.identity_map_gib,
                        extra_kstg_blobs: &spec.extra_kstg_blobs,
                        gpu_rom_override: gpu_rom_path.as_deref(),
                    },
                    sim_kernel,
                    NoopSharedMemory,
                )
            });

            let mut session = match launch_res {
                Ok(s) => s,
                Err(err) => {
                    record_terminal_state(&status, InstanceState::Failed, Some(err.to_string()));
                    if let Some(tx) = ready_notifier.take() {
                        let _ = tx.send(Err(err));
                    }
                    return;
                }
            };

            record_running(&status);
            if let Some(tx) = ready_notifier.take() {
                let _ = tx.send(Ok(()));
            }
            let exit: SessionExit =
                drive_session_loop(&mut session, &cmd_rx, &status, &telemetry, &latest_frame);
            // R31-P2-01: Drop `session` (closing `/dev/sidekernel` & unmapping control pages)
            // strictly BEFORE publishing terminal `Stopped`/`Failed` state!
            drop(session);
            match exit {
                SessionExit::Reboot => {}
                SessionExit::Terminal { state, last_error } => {
                    record_terminal_state(&status, state, last_error);
                    return;
                }
            }
        } else {
            let launch_res = discover_live_launch_spec(
                &profile,
                &extra_pci_bdfs,
                nvram_seed_path.as_deref(),
                clock_unix_secs,
                Vec::new(),
                generation,
            )
            .and_then(|spec: NativeLaunchSpec| {
                let initial_tick_us: u64 = 1_000_000;
                NativePartitionSession::launch_live(LiveSessionLaunchConfig {
                    profile_id: &profile.id,
                    firmware_dir: &firmware_dir,
                    state_dir: &state_dir,
                    plan: &spec.plan,
                    hob_layout: &spec.hob_layout,
                    registered_pools: &spec.registered_pools,
                    initial_nvram_entries: &spec.initial_nvram_entries,
                    smbios_identity: &spec.smbios_identity,
                    initial_time: spec.initial_time,
                    initial_tick: initial_tick_us,
                    display_width: profile.display.width,
                    display_height: profile.display.height,
                    identity_map_gib: spec.identity_map_gib,
                    extra_kstg_blobs: &spec.extra_kstg_blobs,
                    gpu_rom_override: gpu_rom_path.as_deref(),
                })
            });

            let mut session = match launch_res {
                Ok(s) => s,
                Err(err) => {
                    record_terminal_state(&status, InstanceState::Failed, Some(err.to_string()));
                    if let Some(tx) = ready_notifier.take() {
                        let _ = tx.send(Err(err));
                    }
                    return;
                }
            };

            record_running(&status);
            if let Some(tx) = ready_notifier.take() {
                let _ = tx.send(Ok(()));
            }
            let exit: SessionExit =
                drive_session_loop(&mut session, &cmd_rx, &status, &telemetry, &latest_frame);
            // R31-P2-01: Drop `session` strictly BEFORE publishing terminal status!
            drop(session);
            match exit {
                SessionExit::Reboot => {}
                SessionExit::Terminal { state, last_error } => {
                    record_terminal_state(&status, state, last_error);
                    return;
                }
            }
        }

        // Reboot path: clear any stale pre-reboot frame (`R35-P1-02`), increment generation, and
        // re-enter the launch loop cleanly.
        if let Ok(mut f_slot) = latest_frame.lock() {
            *f_slot = None;
        }
        generation = generation.saturating_add(1).max(1);
        if let Ok(mut st) = status.lock() {
            st.state = InstanceState::Starting;
            st.last_error = None;
        }
    }
}

enum SessionExit {
    Reboot,
    Terminal {
        state: InstanceState,
        last_error: Option<String>,
    },
}

/// Drives a running `NativePartitionSession` at `CONTROL_PLANE_POLL_INTERVAL` (1 ms).
///
/// Returns `SessionExit::Reboot` if a reboot was requested, or `SessionExit::Terminal` so the
/// caller drops `session` (closing `/dev/sidekernel`) BEFORE publishing terminal status (`R31-P2-01`).
fn drive_session_loop<T, M>(
    session: &mut NativePartitionSession<T, M>,
    cmd_rx: &std_mpsc::Receiver<WorkerCommand>,
    status: &Arc<Mutex<InstanceStatus>>,
    telemetry: &Arc<Mutex<WorkerTelemetry>>,
    latest_frame: &Arc<Mutex<Option<Arc<SoftwareFrame>>>>,
) -> SessionExit
where
    T: sidekernel_native_uapi::KernelSessionTransport,
    M: crate::session_runtime::SharedMemoryTransport,
{
    let boot_epoch: Instant = Instant::now();
    let initial_tick_us: u64 = 1_000_000;
    let mut last_tick_us: u64 = initial_tick_us;

    loop {
        match cmd_rx.try_recv() {
            Ok(WorkerCommand::Stop(_mode)) => {
                if let Ok(mut st) = status.lock() {
                    st.state = InstanceState::Stopping;
                }
                let stop_res: Result<(), CoreError> = session.force_stop();
                record_nvram_count(telemetry, session.committed_nvram_var_count());
                return match stop_res {
                    Ok(()) => SessionExit::Terminal {
                        state: InstanceState::Stopped,
                        last_error: None,
                    },
                    Err(err) => {
                        // R30-P2-02: if hardware was already reclaimed (`Stopped`), report Stopped + error.
                        SessionExit::Terminal {
                            state: session.status().state,
                            last_error: Some(err.to_string()),
                        }
                    }
                };
            }
            Ok(WorkerCommand::Reboot) => {
                if let Ok(mut st) = status.lock() {
                    st.state = InstanceState::Stopping;
                }
                let stop_res: Result<(), CoreError> = session.force_stop();
                record_nvram_count(telemetry, session.committed_nvram_var_count());
                if let Err(err) = stop_res {
                    return SessionExit::Terminal {
                        state: session.status().state,
                        last_error: Some(err.to_string()),
                    };
                }
                return SessionExit::Reboot;
            }
            Err(std_mpsc::TryRecvError::Disconnected) => {
                let _ = session.force_stop();
                return SessionExit::Terminal {
                    state: InstanceState::Stopped,
                    last_error: None,
                };
            }
            Err(std_mpsc::TryRecvError::Empty) => {}
        }

        let elapsed_us: u64 = u64::try_from(boot_epoch.elapsed().as_micros()).unwrap_or(u64::MAX);
        let now_us: u64 = initial_tick_us
            .saturating_add(elapsed_us)
            .max(last_tick_us + 1);
        last_tick_us = now_us;

        match session.tick(now_us) {
            Ok(outcome) => {
                let tick_out: ControlPlaneTickOutcome = outcome;
                if let Some(frame) = session.take_latest_frame() {
                    if let Ok(mut st) = status.lock() {
                        st.display_width = frame.width;
                        st.display_height = frame.height;
                    }
                    if let Ok(mut f_slot) = latest_frame.lock() {
                        *f_slot = Some(Arc::new(frame));
                    }
                }
                if let Ok(mut tel) = telemetry.lock() {
                    if tick_out.uefi_clock_serviced {
                        tel.uefi_clock_serviced += 1;
                    }
                    if tick_out.acpi_clock_serviced {
                        tel.acpi_clock_serviced += 1;
                    }
                    if let Some(req) = tick_out.reset_request {
                        tel.observed_reset_reason = Some(req.reason);
                    }
                }
                if let Some(req) = tick_out.reset_request {
                    record_nvram_count(telemetry, session.committed_nvram_var_count());
                    if matches!(req.reason, ResetReason::Cold | ResetReason::Warm) {
                        return SessionExit::Reboot;
                    }
                    return SessionExit::Terminal {
                        state: InstanceState::Stopped,
                        last_error: None,
                    };
                }
            }
            Err(err) => {
                record_nvram_count(telemetry, session.committed_nvram_var_count());
                // R30-P2-02: Never invoke duplicate `force_stop()` when `tick()` already completed
                // `SK_STOP` + `SK_RELEASE` (e.g., post-reclamation corrupt NVRAM validation error)!
                if session.status().state == InstanceState::Stopped {
                    return SessionExit::Terminal {
                        state: InstanceState::Stopped,
                        last_error: Some(err.to_string()),
                    };
                }
                let _ = session.force_stop();
                return SessionExit::Terminal {
                    state: InstanceState::Failed,
                    last_error: Some(err.to_string()),
                };
            }
        }

        thread::sleep(CONTROL_PLANE_POLL_INTERVAL);
    }
}

fn record_running(status: &Arc<Mutex<InstanceStatus>>) {
    if let Ok(mut st) = status.lock() {
        st.state = InstanceState::Running;
        st.last_error = None;
    }
}

fn record_terminal_state(
    status: &Arc<Mutex<InstanceStatus>>,
    state: InstanceState,
    last_error: Option<String>,
) {
    if let Ok(mut st) = status.lock() {
        st.state = state;
        st.last_error = last_error;
    }
}

fn record_nvram_count(telemetry: &Arc<Mutex<WorkerTelemetry>>, count: Option<usize>) {
    if let Ok(mut tel) = telemetry.lock() {
        tel.committed_nvram_var_count = count;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::fs;
    use std::path::PathBuf;

    use sidekernel_boot::{SIDEKERNEL_EDK2_LOCK_NAME, SIDEKERNEL_PAYLOAD_ELF_NAME};
    use sidekernel_core::{
        BootProgress, BootSource, DetectedOs, ExecutionBackend, ResourceAllocation,
    };
    use sidekernel_partition::{
        DeviceBar, MemorySpaceKind, PartitionCpu, PciApertureWindow, PciLease, PciRootBridge,
        PhysicalRange,
    };
    use sidekernel_payload::build_spec_valid_universal_payload_elf;
    use tokio::sync::mpsc;

    use crate::host_plan::{build_launch_spec_from_pools, parse_kernel_ram_pools_param};
    use crate::{NativeBackend, RegisteredHostPool};

    use super::*;

    fn test_profile(id: &str) -> OsProfile {
        let mut p: OsProfile = OsProfile::new(
            String::from("Stage12 Test OS"),
            DetectedOs::Unknown,
            BootSource::ExistingDisk {
                disk_path: String::from("/dev/nvme0n1"),
                read_only_probe: true,
            },
            ResourceAllocation {
                cpu_count: 2,
                memory_mib: 512,
                gpu_pci_address: None,
                extra_pci_addresses: Vec::new(),
                secure_boot: true,
                tpm2_enabled: false,
            },
        );
        p.id = id.to_string();
        p
    }

    #[tokio::test]
    async fn native_backend_refuses_live_start_without_explicit_opt_in() {
        let backend: NativeBackend = NativeBackend::new();
        assert!(!backend.live_hardware_allowed());
        let profile: OsProfile = test_profile("stage12-safety-gate");
        let err: CoreError = backend
            .start(&profile, None)
            .await
            .expect_err("must refuse without --allow-live-hardware");
        assert!(matches!(err, CoreError::UnsupportedBackend(_)));
    }

    #[tokio::test]
    async fn native_backend_async_start_status_and_stop_lifecycle_via_simulated_hook() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-stage12a-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fw_dir: PathBuf = root.join("fw");
        let state_dir: PathBuf = root.join("state");
        fs::create_dir_all(&fw_dir).expect("mkdir fw");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let elf: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4000_0000, 0x0002_0000, Some(0x0001_0000));
        fs::write(fw_dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME), &elf).expect("write elf");
        fs::write(fw_dir.join(SIDEKERNEL_EDK2_LOCK_NAME), b"# lock\n").expect("write lock");

        let hook: SimulatedLaunchHook = Arc::new(|_profile: &OsProfile, generation: u64| {
            let param: &str = "0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x1e000000:0,3:0x5f000000:0x80000:2,4:0x5f100000:0x2000:4,5:0x5f102000:0x3000:5,6:0x5f140000:0x44000:5,7:0x5f190000:0x1000:6";
            let pools: Vec<RegisteredHostPool> = parse_kernel_ram_pools_param(param)?;
            let cpus: Vec<PartitionCpu> = vec![
                PartitionCpu {
                    linux_cpu_id: 1,
                    apic_id: 1,
                    acpi_uid: 0,
                    package_id: 0,
                    core_id: 1,
                },
                PartitionCpu {
                    linux_cpu_id: 2,
                    apic_id: 2,
                    acpi_uid: 1,
                    package_id: 0,
                    core_id: 2,
                },
            ];
            let pci_roots: Vec<PciRootBridge> = vec![PciRootBridge {
                segment: 0,
                start_bus: 1,
                end_bus: 1,
                acpi_uid: 1,
                ecam_base_bus0: 0xB000_0000,
                osc_granted_control_mask: 0x15,
                mmio_windows: vec![PciApertureWindow {
                    base: 0xFE60_0000,
                    length: 0x0020_0000,
                    space: MemorySpaceKind::Mem32,
                }],
            }];
            let devices: Vec<PciLease> = vec![PciLease {
                segment: 0,
                bus: 1,
                devfn: 0,
                iommu_group: 3,
                class_code: Some(0x010802),
                bars: vec![DeviceBar {
                    base: 0xFE60_0000,
                    length: 0x4000,
                    space: MemorySpaceKind::Mem32,
                }],
            }];
            let pools_map: BTreeMap<u32, PhysicalRange> = pools
                .iter()
                .map(|p: &RegisteredHostPool| (p.pool_id, p.range))
                .collect();
            let mut groups: BTreeMap<u32, BTreeSet<(u16, u8, u8)>> =
                BTreeMap::<u32, BTreeSet<(u16, u8, u8)>>::new();
            groups.insert(3, BTreeSet::from([(0u16, 1u8, 0u8)]));
            // R31-P1-01: Fresh `/dev/sidekernel` FDs ALWAYS start at UAPI generation 1 even when
            // shared-memory `epoch` increments (`generation = 2, 3, ...`) across re-launches/reboots!
            let sim_kernel: SimulatedKernelSession = SimulatedKernelSession::new(groups, pools_map);
            let spec: NativeLaunchSpec = build_launch_spec_from_pools(
                cpus,
                HashMap::<(u32, u32), u32>::new(),
                pools,
                pci_roots,
                devices,
                Vec::new(),
                Vec::new(),
                generation,
            )?;
            Ok((spec, sim_kernel))
        });

        let backend: NativeBackend =
            NativeBackend::with_paths(Some(fw_dir), Some(state_dir)).with_simulated_hook(hook);
        let profile: OsProfile = test_profile("stage12-sim-worker");

        let (tx, mut rx): (mpsc::Sender<BootProgress>, mpsc::Receiver<BootProgress>) =
            mpsc::channel(16);
        let handle = backend
            .start(&profile, Some(tx))
            .await
            .expect("start simulated native backend");
        assert_eq!(handle.profile_id, "stage12-sim-worker");

        let mut stages: Vec<sidekernel_core::BootStage> = Vec::new();
        while let Ok(p) = rx.try_recv() {
            stages.push(p.stage);
        }
        assert!(stages.contains(&sidekernel_core::BootStage::Ready));

        let st: InstanceStatus = backend.status("stage12-sim-worker").await.expect("status");
        assert_eq!(st.state, InstanceState::Running);

        // Concurrent second partition must be rejected cleanly (single-session exclusivity).
        let second: OsProfile = test_profile("stage12-second");
        assert!(backend.start(&second, None).await.is_err());

        backend
            .stop("stage12-sim-worker", ShutdownMode::Force)
            .await
            .expect("stop");
        let st_after: InstanceStatus = backend.status("stage12-sim-worker").await.expect("status");
        assert_eq!(st_after.state, InstanceState::Stopped);
        assert!(st_after.last_error.is_none());

        // R31-P1-01: Second launch (`epoch=2` against fresh kernel FD `uapi_generation=1`) + reboot!
        backend
            .start(&profile, None)
            .await
            .expect("second start with epoch=2 against fresh FD generation=1");
        assert_eq!(
            backend
                .status("stage12-sim-worker")
                .await
                .expect("status 2")
                .state,
            InstanceState::Running
        );
        backend
            .reboot("stage12-sim-worker")
            .await
            .expect("request reboot");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        backend
            .stop("stage12-sim-worker", ShutdownMode::Force)
            .await
            .expect("stop after reboot");
        assert_eq!(
            backend
                .status("stage12-sim-worker")
                .await
                .expect("final status")
                .state,
            InstanceState::Stopped
        );

        let _ = fs::remove_dir_all(&root);
    }
}
