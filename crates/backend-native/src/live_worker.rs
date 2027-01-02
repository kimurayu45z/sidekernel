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
use std::time::{Duration, Instant};

use sidekernel_core::{
    BackendKind, CoreError, DisplayMode, InstanceState, InstanceStatus, OsProfile, ShutdownMode,
};
use sidekernel_display::SoftwareFrame;
use sidekernel_native_uapi::SimulatedKernelSession;

use crate::control_plane::{ControlPlaneTickOutcome, ResetReason};
use crate::display_handoff::{
    DisplayHandoffConfig, DisplayHandoffOps, HostDisplayHandoffGuard, LinuxSystemDisplayHandoffOps,
    SingleGpuHandoffToken,
};
use crate::host_plan::{NativeLaunchSpec, canonicalize_pci_bdf, discover_live_launch_spec};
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

/// Optional test-only factory injecting a fake [`DisplayHandoffOps`] backend for Single-GPU Handoff
/// worker lifecycle tests (reboot survival, rollback, quarantine disarm) with zero host mutation.
pub type SimulatedDisplayHandoffFactory =
    Arc<dyn Fn() -> (Box<dyn DisplayHandoffOps>, DisplayHandoffConfig) + Send + Sync>;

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
    simulated_handoff_factory: Option<SimulatedDisplayHandoffFactory>,
}

impl std::fmt::Debug for NativeRuntimeRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeRuntimeRegistry")
            .field("has_active", &self.active.is_some())
            .field("next_generation", &self.next_generation)
            .field("has_simulated_hook", &self.simulated_hook.is_some())
            .field(
                "has_simulated_handoff_factory",
                &self.simulated_handoff_factory.is_some(),
            )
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
            simulated_handoff_factory: None,
        }
    }
}

impl NativeRuntimeRegistry {
    /// Installs an offline simulated launch hook for deterministic `NativeBackend` unit tests.
    pub fn set_simulated_hook(&mut self, hook: SimulatedLaunchHook) {
        self.simulated_hook = Some(hook);
    }

    /// Installs a fake `DisplayHandoffOps` factory for offline Single-GPU Handoff worker tests.
    pub fn set_simulated_handoff_factory(&mut self, factory: SimulatedDisplayHandoffFactory) {
        self.simulated_handoff_factory = Some(factory);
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
        let sim_handoff_factory: Option<SimulatedDisplayHandoffFactory> =
            self.simulated_handoff_factory.clone();

        // Phase 1 (`R43-P0-04`, `R44-P1-03`, `R45-P0-02`): Non-destructive synchronous preflight
        // BEFORE touching GDM or returning from D-Bus `StartProfileToml` for live Primary GPU Handoff!
        if profile.resources.primary_gpu_handoff {
            let raw_gpu: &str = profile
                .resources
                .gpu_pci_address
                .as_deref()
                .ok_or_else(|| {
                    CoreError::InvalidConfig(String::from(
                        "Primary GPU Handoff requires profile.resources.gpu_pci_address to be set",
                    ))
                })?;
            let canonical_gpu: String = canonicalize_pci_bdf(raw_gpu)?;
            if sim_hook.is_none() {
                let mut live_ops: LinuxSystemDisplayHandoffOps =
                    LinuxSystemDisplayHandoffOps::new();
                let controllers: Vec<crate::display_handoff::DisplayControllerInfo> =
                    live_ops.list_host_pci_display_controllers()?;
                if !controllers
                    .iter()
                    .any(|c: &crate::display_handoff::DisplayControllerInfo| {
                        c.bdf.eq_ignore_ascii_case(&canonical_gpu)
                    })
                {
                    return Err(CoreError::InvalidConfig(format!(
                        "Primary GPU Handoff gpu_pci_address '{canonical_gpu}' is not a PCI Display Controller (class 0x03)"
                    )));
                }
                let mut all_extra_bdfs: Vec<String> = profile.resources.extra_pci_addresses.clone();
                all_extra_bdfs.extend(extra_pci_bdfs.iter().cloned());
                let has_fallback_kms: bool =
                    controllers
                        .iter()
                        .any(|c: &crate::display_handoff::DisplayControllerInfo| {
                            !c.bdf.eq_ignore_ascii_case(&canonical_gpu)
                                && !all_extra_bdfs
                                    .iter()
                                    .any(|ex: &String| ex.eq_ignore_ascii_case(&c.bdf))
                                && c.has_drm_card
                                && matches!(
                                    c.driver.as_deref(),
                                    Some("nvidia" | "amdgpu" | "xe" | "i915" | "nouveau")
                                )
                        });
                if !has_fallback_kms && profile.display.mode != DisplayMode::Direct {
                    return Err(CoreError::InvalidConfig(String::from(
                        "Primary GPU Handoff without a secondary KMS fallback GPU requires DisplayMode::Direct",
                    )));
                }
                let _preflight_spec: NativeLaunchSpec = discover_live_launch_spec(
                    &profile,
                    &extra_pci_bdfs,
                    nvram_seed_path.as_deref(),
                    clock_unix_secs,
                    Vec::new(),
                    start_gen,
                )?;
                if let Some(ref rom_override) = gpu_rom_path {
                    let raw: Vec<u8> =
                        std::fs::read(rom_override).map_err(|e: std::io::Error| {
                            CoreError::InvalidConfig(format!(
                                "failed to read --gpu-rom {}: {e}",
                                rom_override.display()
                            ))
                        })?;
                    sidekernel_payload::sanitize_efi_pci_option_rom(&raw)
                        .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
                } else {
                    let staged_path: PathBuf =
                        state_dir.join("roms").join(format!("{canonical_gpu}.rom"));
                    if staged_path.is_file() {
                        let raw: Vec<u8> =
                            std::fs::read(&staged_path).map_err(|e: std::io::Error| {
                                CoreError::InvalidConfig(format!(
                                    "failed to read staged GPU Option ROM {}: {e}",
                                    staged_path.display()
                                ))
                            })?;
                        sidekernel_payload::sanitize_efi_pci_option_rom(&raw)
                            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
                    }
                }
            }
        }

        let detached_live_handoff: bool =
            profile.resources.primary_gpu_handoff && sim_hook.is_none();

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
                    sim_handoff_factory,
                    detached_live_handoff,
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

        if detached_live_handoff {
            // Phase 2 (`R43-P0-04`): Return immediately so `StartProfileToml` flushes cleanly
            // before `sidekernel-cp` stops `gdm.service` (which terminates `sidekernel-desktop`).
            self.active = Some(ActiveWorker {
                profile_id: profile.id,
                cmd_tx,
                join_handle: Some(join_handle),
                status,
                telemetry,
                latest_frame,
            });
            return Ok(());
        }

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
    sim_handoff_factory: Option<SimulatedDisplayHandoffFactory>,
    detached_live_handoff: bool,
    cmd_rx: std_mpsc::Receiver<WorkerCommand>,
    ready_tx: std_mpsc::SyncSender<Result<(), CoreError>>,
    status: Arc<Mutex<InstanceStatus>>,
    telemetry: Arc<Mutex<WorkerTelemetry>>,
    latest_frame: Arc<Mutex<Option<Arc<SoftwareFrame>>>>,
) {
    let mut generation: u64 = initial_generation;
    let mut ready_notifier: Option<std_mpsc::SyncSender<Result<(), CoreError>>> =
        if detached_live_handoff {
            // Brief flush window so the D-Bus `StartProfileToml` reply reaches `sidekernel-desktop`
            // before `gdm.service` teardown terminates Wayland clients (`R43-P0-04`).
            thread::sleep(Duration::from_millis(150));
            None
        } else {
            Some(ready_tx)
        };

    // R43-P0-02 & R45-P0-01: Acquire `HostDisplayHandoffGuard` OUTSIDE the reboot loop so guest
    // restarts (`SessionExit::Reboot`) do NOT bounce `gdm.service` or reload `nvidia` mid-reboot!
    let mut display_handoff_guard: Option<HostDisplayHandoffGuard<Box<dyn DisplayHandoffOps>>> =
        if profile.resources.primary_gpu_handoff {
            let gpu_bdf: String = match profile
                .resources
                .gpu_pci_address
                .as_deref()
                .ok_or_else(|| {
                    CoreError::InvalidConfig(String::from(
                        "Primary GPU Handoff requires gpu_pci_address",
                    ))
                })
                .and_then(canonicalize_pci_bdf)
            {
                Ok(bdf) => bdf,
                Err(err) => {
                    record_terminal_state(&status, InstanceState::Failed, Some(err.to_string()));
                    if let Some(tx) = ready_notifier.take() {
                        let _ = tx.send(Err(err));
                    }
                    return;
                }
            };
            let mut all_leased: Vec<String> = profile.resources.extra_pci_addresses.clone();
            all_leased.extend(extra_pci_bdfs.iter().cloned());
            let (ops, cfg): (Box<dyn DisplayHandoffOps>, DisplayHandoffConfig) =
                if let Some(ref factory) = sim_handoff_factory {
                    factory()
                } else {
                    (
                        Box::new(LinuxSystemDisplayHandoffOps::new()),
                        DisplayHandoffConfig::default(),
                    )
                };
            match HostDisplayHandoffGuard::acquire(ops, &gpu_bdf, &all_leased, cfg) {
                Ok(guard) => Some(guard),
                Err(err) => {
                    record_terminal_state(&status, InstanceState::Failed, Some(err.to_string()));
                    if let Some(tx) = ready_notifier.take() {
                        let _ = tx.send(Err(err));
                    }
                    return;
                }
            }
        } else {
            None
        };
    let handoff_token: Option<SingleGpuHandoffToken> = display_handoff_guard
        .as_ref()
        .map(HostDisplayHandoffGuard::authorization_token);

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
                        single_gpu_handoff: profile.resources.primary_gpu_handoff,
                        primary_gpu_token: handoff_token.as_ref(),
                    },
                    sim_kernel,
                    NoopSharedMemory,
                )
            });

            let mut session = match launch_res {
                Ok(s) => s,
                Err(err) => {
                    drop(display_handoff_guard);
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
            match exit {
                SessionExit::Reboot => {
                    drop(session);
                    // R45-P0-01: `SK_RELEASE` clears `driver_override` to `NULL`; re-pin
                    // `"sidekernel-handoff"` immediately before generation N+1 starts!
                    if let Some(ref mut g) = display_handoff_guard
                        && let Err(err) = g.reassert_after_reboot()
                    {
                        drop(display_handoff_guard);
                        record_terminal_state(
                            &status,
                            InstanceState::Failed,
                            Some(err.to_string()),
                        );
                        return;
                    }
                }
                SessionExit::Terminal {
                    state,
                    last_error,
                    quarantined,
                } => {
                    // R43-P0-02: Disarm display restore strictly BEFORE dropping a quarantined
                    // session so `nvidia` / `gdm` are NEVER reloaded onto a wedged GPU!
                    if quarantined && let Some(ref mut g) = display_handoff_guard {
                        g.disarm();
                    }
                    // R31-P2-01: Drop `session` (closing `/dev/sidekernel` & rebinding PCI audio/TPM)
                    // strictly BEFORE restoring host display modules & GDM!
                    drop(session);
                    drop(display_handoff_guard);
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
                    single_gpu_handoff: profile.resources.primary_gpu_handoff,
                    primary_gpu_token: handoff_token.as_ref(),
                })
            });

            let mut session = match launch_res {
                Ok(s) => s,
                Err(err) => {
                    drop(display_handoff_guard);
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
            match exit {
                SessionExit::Reboot => {
                    drop(session);
                    // R45-P0-01: `SK_RELEASE` clears `driver_override` to `NULL`; re-pin
                    // `"sidekernel-handoff"` immediately before generation N+1 starts!
                    if let Some(ref mut g) = display_handoff_guard
                        && let Err(err) = g.reassert_after_reboot()
                    {
                        drop(display_handoff_guard);
                        record_terminal_state(
                            &status,
                            InstanceState::Failed,
                            Some(err.to_string()),
                        );
                        return;
                    }
                }
                SessionExit::Terminal {
                    state,
                    last_error,
                    quarantined,
                } => {
                    if quarantined && let Some(ref mut g) = display_handoff_guard {
                        g.disarm();
                    }
                    drop(session);
                    drop(display_handoff_guard);
                    record_terminal_state(&status, state, last_error);
                    return;
                }
            }
        }

        // Reboot path: clear any stale pre-reboot frame (`R35-P1-02`), increment generation, and
        // re-enter the launch loop cleanly while keeping `display_handoff_guard` active.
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
        quarantined: bool,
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
                        quarantined: session.is_quarantined(),
                    },
                    Err(err) => {
                        // R30-P2-02: if hardware was already reclaimed (`Stopped`), report Stopped + error.
                        let st_now: InstanceState = session.status().state;
                        SessionExit::Terminal {
                            state: st_now,
                            last_error: Some(err.to_string()),
                            quarantined: session.is_quarantined()
                                || st_now != InstanceState::Stopped,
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
                    let st_now: InstanceState = session.status().state;
                    return SessionExit::Terminal {
                        state: st_now,
                        last_error: Some(err.to_string()),
                        quarantined: session.is_quarantined() || st_now != InstanceState::Stopped,
                    };
                }
                return SessionExit::Reboot;
            }
            Err(std_mpsc::TryRecvError::Disconnected) => {
                let stop_res: Result<(), CoreError> = session.force_stop();
                return SessionExit::Terminal {
                    state: InstanceState::Stopped,
                    last_error: None,
                    quarantined: stop_res.is_err() || session.is_quarantined(),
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
                        quarantined: session.is_quarantined(),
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
                        quarantined: session.is_quarantined(),
                    };
                }
                let stop_res: Result<(), CoreError> = session.force_stop();
                return SessionExit::Terminal {
                    state: InstanceState::Failed,
                    last_error: Some(err.to_string()),
                    quarantined: stop_res.is_err() || session.is_quarantined(),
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
                primary_gpu_handoff: false,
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

        // Stage a minimal valid Tier-2 X64 UEFI GOP Option ROM at `<state_dir>/roms/0000:01:00.0.rom`.
        let mut rom: Vec<u8> = vec![0u8; 1024];
        rom[0..2].copy_from_slice(&0xAA55u16.to_le_bytes());
        rom[2..4].copy_from_slice(&2u16.to_le_bytes()); // 2 * 512B
        rom[4..6].copy_from_slice(&0x0EF1u16.to_le_bytes()); // EFI signature
        rom[6..8].copy_from_slice(&11u16.to_le_bytes()); // EFI_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER
        rom[8..10].copy_from_slice(&0x8664u16.to_le_bytes()); // X64
        rom[24..26].copy_from_slice(&0x40u16.to_le_bytes()); // PCIR offset
        rom[0x40..0x44].copy_from_slice(b"PCIR");
        rom[0x44..0x46].copy_from_slice(&0x10DEu16.to_le_bytes());
        rom[0x46..0x48].copy_from_slice(&0x2C05u16.to_le_bytes());
        rom[0x4A..0x4C].copy_from_slice(&0x18u16.to_le_bytes());
        rom[0x50..0x52].copy_from_slice(&2u16.to_le_bytes());
        rom[0x54] = 0x03; // CodeType = EFI
        rom[0x55] = 0x80; // Last image
        fs::create_dir_all(state_dir.join("roms")).expect("mkdir roms");
        fs::write(state_dir.join("roms/0000:01:00.0.rom"), &rom).expect("write rom");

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
                class_code: Some(0x030000),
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

    #[tokio::test]
    async fn single_gpu_handoff_holds_display_quiesced_across_guest_reboot_and_restores_once() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-stage19-handoff-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fw_dir: PathBuf = root.join("fw");
        let state_dir: PathBuf = root.join("state");
        fs::create_dir_all(&fw_dir).expect("mkdir fw");
        fs::create_dir_all(&state_dir).expect("mkdir state");

        let elf: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4000_0000, 0x0002_0000, Some(0x0001_0000));
        fs::write(fw_dir.join(SIDEKERNEL_PAYLOAD_ELF_NAME), &elf).expect("write elf");
        fs::write(fw_dir.join(SIDEKERNEL_EDK2_LOCK_NAME), b"# lock\n").expect("write lock");

        // Stage a minimal valid Tier-2 X64 UEFI GOP Option ROM at `<state_dir>/roms/0000:01:00.0.rom`.
        let mut rom: Vec<u8> = vec![0u8; 1024];
        rom[0..2].copy_from_slice(&0xAA55u16.to_le_bytes());
        rom[2..4].copy_from_slice(&2u16.to_le_bytes()); // 2 * 512B
        rom[4..6].copy_from_slice(&0x0EF1u16.to_le_bytes()); // EFI signature
        rom[6..8].copy_from_slice(&11u16.to_le_bytes()); // EFI_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER
        rom[8..10].copy_from_slice(&0x8664u16.to_le_bytes()); // X64
        rom[24..26].copy_from_slice(&0x40u16.to_le_bytes()); // PCIR offset
        rom[0x40..0x44].copy_from_slice(b"PCIR");
        rom[0x44..0x46].copy_from_slice(&0x10DEu16.to_le_bytes());
        rom[0x46..0x48].copy_from_slice(&0x2C05u16.to_le_bytes());
        rom[0x4A..0x4C].copy_from_slice(&0x18u16.to_le_bytes());
        rom[0x50..0x52].copy_from_slice(&2u16.to_le_bytes());
        rom[0x54] = 0x03; // CodeType = EFI
        rom[0x55] = 0x80; // Last image
        fs::create_dir_all(state_dir.join("roms")).expect("mkdir roms");
        fs::write(state_dir.join("roms/0000:01:00.0.rom"), &rom).expect("write rom");

        let hook: SimulatedLaunchHook = Arc::new(|_profile: &OsProfile, generation: u64| {
            let param: &str = "0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x1e000000:0,3:0x5f000000:0x80000:2,4:0x5f100000:0x2000:4,5:0x5f102000:0x3000:5,6:0x5f140000:0x44000:5,7:0x5f190000:0x1000:6";
            let pools: Vec<RegisteredHostPool> = parse_kernel_ram_pools_param(param)?;
            let cpus: Vec<PartitionCpu> = vec![PartitionCpu {
                linux_cpu_id: 1,
                apic_id: 1,
                acpi_uid: 0,
                package_id: 0,
                core_id: 1,
            }];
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
                class_code: Some(0x030000),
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

        let fake_ops: crate::display_handoff::tests::FakeDisplayHandoffOps =
            crate::display_handoff::tests::FakeDisplayHandoffOps::arch_nvidia_workstation();
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake_ops.events);
        let handoff_factory: SimulatedDisplayHandoffFactory = Arc::new(move || {
            (
                Box::new(fake_ops.clone()),
                crate::display_handoff::tests::FakeDisplayHandoffOps::fast_config(),
            )
        });

        let backend: NativeBackend = NativeBackend::with_paths(Some(fw_dir), Some(state_dir))
            .with_single_gpu_handoff(true)
            .with_simulated_hook(hook)
            .with_simulated_handoff_factory(handoff_factory);

        let mut profile: OsProfile = test_profile("stage19-handoff-reboot");
        profile.resources.gpu_pci_address = Some(String::from("0000:01:00.0"));
        profile.resources.primary_gpu_handoff = true;
        profile.display.mode = DisplayMode::Direct;

        backend
            .start(&profile, None)
            .await
            .expect("start single-GPU handoff");
        assert_eq!(
            backend
                .status("stage19-handoff-reboot")
                .await
                .expect("status 1")
                .state,
            InstanceState::Running
        );

        // Reboot guest: GDM MUST NOT be restarted between generation 1 and generation 2!
        backend
            .reboot("stage19-handoff-reboot")
            .await
            .expect("reboot");
        tokio::time::sleep(Duration::from_millis(60)).await;
        {
            let mid_events: Vec<String> = events.lock().expect("lock").clone();
            assert_eq!(
                mid_events
                    .iter()
                    .filter(|e: &&String| e.as_str() == "stop_unit:gdm.service")
                    .count(),
                1
            );
            assert_eq!(
                mid_events
                    .iter()
                    .filter(|e: &&String| e.as_str() == "start_unit:gdm.service")
                    .count(),
                0,
                "GDM must stay paused across guest reboot"
            );
        }

        // Final stop: GDM & NVIDIA modules restore cleanly exactly once!
        backend
            .stop("stage19-handoff-reboot", ShutdownMode::Force)
            .await
            .expect("stop");
        let final_events: Vec<String> = events.lock().expect("lock").clone();
        assert_eq!(
            final_events
                .iter()
                .filter(|e: &&String| e.as_str() == "stop_unit:gdm.service")
                .count(),
            1
        );
        assert_eq!(
            final_events
                .iter()
                .filter(|e: &&String| e.as_str() == "start_unit:gdm.service")
                .count(),
            1
        );
        assert_eq!(
            final_events.last().map(String::as_str),
            Some("start_unit:gdm.service")
        );

        let _ = fs::remove_dir_all(&root);
    }
}
