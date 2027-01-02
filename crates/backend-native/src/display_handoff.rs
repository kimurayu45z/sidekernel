//! Unified Primary GPU Handoff teardown, secondary-GPU fallback, LIFO rollback, and
//! quarantine-aware restore guard (`#![forbid(unsafe_code)]`).
//!
//! Handles BOTH host topologies through a single shared state machine (`Stage 19B`):
//! - [`PrimaryGpuHandoffStrategy::SuspendHostDisplay`]: 1-GPU hosts (or 2+ GPU hosts with no
//!   remaining KMS-bound fallback GPU). Stops host DM + GPU driver, hands the primary GPU to the
//!   second OS, and restores host graphics when the second OS exits.
//! - [`PrimaryGpuHandoffStrategy::FallbackToSecondaryGpu`]: 2+ GPU hosts where the user explicitly
//!   assigns the primary (`boot_vga=1`) GPU to the second OS while a remaining KMS-bound GPU
//!   (iGPU or secondary dGPU with `/drm/card*`) takes over Host Linux GNOME!
//!
//! Key safety invariants (`R45-P0-01..04`):
//! - Uses `"sidekernel-handoff\n"` in `/sys/bus/pci/devices/<primary_bdf>/driver_override` (never
//!   `"sidekernel-pci"` from userspace, which `sidekernel.ko` overwrites on `SK_ADD_PCI`), and
//!   clears it strictly by writing `b"\n"` (1 byte; 0-byte writes are kernel no-ops).
//! - Unbinds `primary_gpu_bdf` inside `HostDisplayHandoffGuard` itself so `HostDriverUnbindGuard`
//!   never prematurely rebinds the GPU mid-reboot or before GDM restarts on the fallback GPU.
//! - Calls [`HostDisplayHandoffGuard::reassert_after_reboot`] after `SK_RELEASE` clears
//!   `driver_override` during `SessionExit::Reboot`.
//! - Never kills a live logged-in user GNOME session on the fallback GPU during guest shutdown
//!   (`has_active_user_graphical_session`).
//! - On quarantine, [`HostDisplayHandoffGuard::disarm`] suppresses primary GPU reprobe/reload;
//!   in fallback mode, Host Linux keeps a fully working GNOME desktop on the secondary GPU!

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use sidekernel_core::CoreError;

const DISPLAY_MANAGER_CANDIDATES: [&str; 6] = [
    "display-manager.service",
    "gdm.service",
    "sddm.service",
    "lightdm.service",
    "greetd.service",
    "ly.service",
];

const NVIDIA_HELPER_UNITS: [&str; 2] = ["nvidia-persistenced.service", "nvidia-powerd.service"];

const NVIDIA_MODULES_UNLOAD_ORDER: [&str; 5] = [
    "nvidia_drm",
    "nvidia_modeset",
    "nvidia_uvm",
    "nvidia_peermem",
    "nvidia",
];

const PLATFORM_FB_DRIVERS: [&str; 3] =
    ["efi-framebuffer", "simple-framebuffer", "vesa-framebuffer"];

/// Sentinel written to `/sys/bus/pci/devices/<bdf>/driver_override` to fence host GPU drivers
/// away from `primary_gpu_bdf` without matching any real kernel driver (`R45-P0-01`).
pub const DRIVER_OVERRIDE_FENCE: &str = "sidekernel-handoff";

/// Active strategy chosen at runtime for Primary GPU Handoff (`R45-P0-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimaryGpuHandoffStrategy {
    /// No usable KMS fallback GPU remains on Host Linux: keep DM stopped until guest exits.
    SuspendHostDisplay,
    /// A non-leased KMS GPU with `/drm/card*` remains on Host Linux: pin the primary GPU via
    /// `driver_override` and restart Host Linux DM on `fallback_bdf` before launching the guest.
    FallbackToSecondaryGpu {
        fallback_bdf: String,
        fallback_driver: String,
    },
}

/// Sealed authorization token proving that [`HostDisplayHandoffGuard`] has verified PCI display
/// class `0x03` and quiesced Host Linux's display stack for `authorized_bdf`.
///
/// Can ONLY be constructed via [`HostDisplayHandoffGuard::authorization_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryGpuHandoffToken {
    authorized_bdf: String,
}

/// Backwards-compatible type alias for [`PrimaryGpuHandoffToken`].
pub type SingleGpuHandoffToken = PrimaryGpuHandoffToken;

impl PrimaryGpuHandoffToken {
    /// Returns the canonical PCI BDF authorized for `boot_vga == 1` unbind.
    pub fn authorized_bdf(&self) -> &str {
        &self.authorized_bdf
    }
}

/// Snapshot of one PCI display controller (class `0x03`) discovered on Host Linux.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayControllerInfo {
    pub bdf: String,
    pub driver: Option<String>,
    pub has_drm_card: bool,
}

/// Process currently holding an open GPU device node (`/dev/nvidia*` or `/dev/dri/*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuHolderProcess {
    pub pid: u32,
    pub comm: String,
    pub device_path: String,
}

/// Boot platform framebuffer binding detached prior to GPU handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformFramebufferRecord {
    pub driver_name: String,
    pub device_id: String,
}

/// Timing policy for [`HostDisplayHandoffGuard::acquire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayHandoffConfig {
    pub holder_drain_timeout: Duration,
    pub holder_poll_interval: Duration,
    pub module_unload_retries: u32,
    pub module_unload_retry_delay: Duration,
}

impl Default for DisplayHandoffConfig {
    fn default() -> Self {
        Self {
            holder_drain_timeout: Duration::from_secs(5),
            holder_poll_interval: Duration::from_millis(100),
            module_unload_retries: 10,
            module_unload_retry_delay: Duration::from_millis(200),
        }
    }
}

/// Abstract OS-effect seam for Primary GPU Handoff (`LinuxSystemDisplayHandoffOps` in live mode;
/// deterministic in-memory fake in unit/integration tests with zero host mutation).
pub trait DisplayHandoffOps: Send {
    fn list_host_pci_display_controllers(
        &mut self,
    ) -> Result<Vec<DisplayControllerInfo>, CoreError>;
    fn read_gpu_driver_name(&mut self, gpu_bdf: &str) -> Result<Option<String>, CoreError>;
    fn detect_active_display_manager(&mut self) -> Result<Option<String>, CoreError>;
    fn is_unit_active(&mut self, unit: &str) -> Result<bool, CoreError>;
    fn stop_unit(&mut self, unit: &str) -> Result<(), CoreError>;
    fn start_unit(&mut self, unit: &str) -> Result<(), CoreError>;
    fn has_active_user_graphical_session(&mut self) -> Result<bool, CoreError>;
    fn list_open_gpu_holders(
        &mut self,
        gpu_bdf: &str,
        include_all_nvidia_nodes: bool,
    ) -> Result<Vec<GpuHolderProcess>, CoreError>;
    fn list_bound_modular_vtconsoles(&mut self) -> Result<Vec<String>, CoreError>;
    fn set_vtconsole_bind(&mut self, vtcon_name: &str, bound: bool) -> Result<(), CoreError>;
    fn unbind_platform_framebuffers(&mut self)
    -> Result<Vec<PlatformFramebufferRecord>, CoreError>;
    fn rebind_platform_framebuffer(
        &mut self,
        record: &PlatformFramebufferRecord,
    ) -> Result<(), CoreError>;
    fn set_pci_driver_override(
        &mut self,
        pci_bdf: &str,
        driver_override: Option<&str>,
    ) -> Result<(), CoreError>;
    fn unbind_pci_device_from_driver(
        &mut self,
        pci_bdf: &str,
        driver_name: &str,
    ) -> Result<(), CoreError>;
    fn probe_pci_device(&mut self, pci_bdf: &str) -> Result<(), CoreError>;
    fn is_kernel_module_loaded(&mut self, module: &str) -> Result<bool, CoreError>;
    fn unload_kernel_module(&mut self, module: &str) -> Result<(), CoreError>;
    fn load_kernel_module(&mut self, module: &str) -> Result<(), CoreError>;
    fn sleep(&mut self, duration: Duration);
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RollbackStep {
    StartUnit(String),
    RebindVtConsole(String),
    RebindPlatformFramebuffer(PlatformFramebufferRecord),
    ProbePciDevice(String),
    LoadKernelModule(String),
}

/// RAII guard managing Primary GPU Handoff across both `SuspendHostDisplay` (1-GPU) and
/// `FallbackToSecondaryGpu` (2+ GPU primary-to-sub swap) modes.
///
/// Automatically restores or rolls back cleanly via [`Drop`] unless [`Self::disarm`] was called
/// due to partition quarantine (`R45-P0-04`).
pub struct HostDisplayHandoffGuard<O: DisplayHandoffOps = LinuxSystemDisplayHandoffOps> {
    ops: O,
    gpu_bdf: String,
    initial_driver: Option<String>,
    strategy: PrimaryGpuHandoffStrategy,
    dm_unit: Option<String>,
    stopped_nvidia_helpers: Vec<String>,
    unloaded_nvidia_modules: Vec<String>,
    rollback_stack: Vec<RollbackStep>,
    driver_override_pinned: bool,
    fallback_live: bool,
    disarmed: bool,
}

impl<O: DisplayHandoffOps> std::fmt::Debug for HostDisplayHandoffGuard<O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostDisplayHandoffGuard")
            .field("gpu_bdf", &self.gpu_bdf)
            .field("initial_driver", &self.initial_driver)
            .field("strategy", &self.strategy)
            .field("fallback_live", &self.fallback_live)
            .field("rollback_steps", &self.rollback_stack.len())
            .field("disarmed", &self.disarmed)
            .finish()
    }
}

fn is_kms_host_driver(name: &str) -> bool {
    matches!(name, "nvidia" | "amdgpu" | "xe" | "i915" | "nouveau")
}

impl<O: DisplayHandoffOps> HostDisplayHandoffGuard<O> {
    /// Quiesces the host display stack for `primary_gpu_bdf`, choosing `FallbackToSecondaryGpu`
    /// when a non-leased KMS GPU with `/drm/card*` remains on Host Linux, or `SuspendHostDisplay`
    /// otherwise (`R45-P0-02`).
    ///
    /// If any step fails before returning `Ok`, every completed step is automatically rolled back
    /// in LIFO order via `Drop`.
    pub fn acquire(
        ops: O,
        primary_gpu_bdf: &str,
        leased_pci_bdfs: &[String],
        config: DisplayHandoffConfig,
    ) -> Result<Self, CoreError> {
        let mut guard: Self = Self {
            ops,
            gpu_bdf: primary_gpu_bdf.to_string(),
            initial_driver: None,
            strategy: PrimaryGpuHandoffStrategy::SuspendHostDisplay,
            dm_unit: None,
            stopped_nvidia_helpers: Vec::<String>::new(),
            unloaded_nvidia_modules: Vec::<String>::new(),
            rollback_stack: Vec::<RollbackStep>::new(),
            driver_override_pinned: false,
            fallback_live: false,
            disarmed: false,
        };

        // Step 0: Validate `primary_gpu_bdf` is a PCI display controller (class 0x03) and choose
        // Strategy A (`SuspendHostDisplay`) vs Strategy B (`FallbackToSecondaryGpu`) with ZERO
        // host mutation (`R44-P1-03`, `R45-P0-02`).
        let controllers: Vec<DisplayControllerInfo> =
            guard.ops.list_host_pci_display_controllers()?;
        let Some(primary_info) = controllers
            .iter()
            .find(|c: &&DisplayControllerInfo| c.bdf.eq_ignore_ascii_case(primary_gpu_bdf))
        else {
            return Err(CoreError::InvalidConfig(format!(
                "refusing Primary GPU Handoff for {primary_gpu_bdf}: PCI device is not a host display controller (class 0x03)"
            )));
        };
        let initial_driver: Option<String> = primary_info.driver.clone();
        guard.initial_driver = initial_driver.clone();

        let fallback_opt: Option<(String, String)> =
            controllers
                .iter()
                .find_map(|c: &DisplayControllerInfo| -> Option<(String, String)> {
                    if c.bdf.eq_ignore_ascii_case(primary_gpu_bdf) {
                        return None;
                    }
                    if leased_pci_bdfs
                        .iter()
                        .any(|ex: &String| ex.eq_ignore_ascii_case(&c.bdf))
                    {
                        return None;
                    }
                    if !c.has_drm_card {
                        return None;
                    }
                    let drv: &str = c.driver.as_deref()?;
                    if !is_kms_host_driver(drv) {
                        return None;
                    }
                    Some((c.bdf.clone(), drv.to_string()))
                });
        guard.strategy = match fallback_opt {
            Some((fallback_bdf, fallback_driver)) => {
                PrimaryGpuHandoffStrategy::FallbackToSecondaryGpu {
                    fallback_bdf,
                    fallback_driver,
                }
            }
            None => PrimaryGpuHandoffStrategy::SuspendHostDisplay,
        };

        let is_nvidia_primary: bool = initial_driver.as_deref() == Some("nvidia")
            || (matches!(
                guard.strategy,
                PrimaryGpuHandoffStrategy::SuspendHostDisplay
            ) && guard.ops.is_kernel_module_loaded("nvidia")?);

        // Step 1: Detect and stop the active display manager (e.g. gdm.service).
        if let Some(dm_unit) = guard.ops.detect_active_display_manager()? {
            eprintln!(
                "[sidekernel-handoff] INFO: stopping host display manager {dm_unit} for {primary_gpu_bdf} (strategy={:?})",
                guard.strategy
            );
            guard.ops.stop_unit(&dm_unit)?;
            guard.dm_unit = Some(dm_unit.clone());
            guard.rollback_stack.push(RollbackStep::StartUnit(dm_unit));
        }

        // Step 2: Stop NVIDIA helper daemons when NVIDIA module unload is required.
        if is_nvidia_primary {
            for helper in NVIDIA_HELPER_UNITS {
                if guard.ops.is_unit_active(helper)? {
                    eprintln!("[sidekernel-handoff] INFO: stopping NVIDIA helper daemon {helper}");
                    guard.ops.stop_unit(helper)?;
                    guard.stopped_nvidia_helpers.push(helper.to_string());
                    guard
                        .rollback_stack
                        .push(RollbackStep::StartUnit(helper.to_string()));
                }
            }
        }

        // Step 3: Bounded drain of GPU device holders (never kill user processes!).
        let max_polls: u32 = if config.holder_poll_interval.is_zero() {
            1
        } else {
            let ratio: u128 = config.holder_drain_timeout.as_millis()
                / config.holder_poll_interval.as_millis().max(1);
            (ratio as u32).saturating_add(1)
        };
        let mut lingering: Vec<GpuHolderProcess> = Vec::<GpuHolderProcess>::new();
        for poll_idx in 0..max_polls {
            lingering = guard
                .ops
                .list_open_gpu_holders(primary_gpu_bdf, is_nvidia_primary)?;
            if lingering.is_empty() {
                break;
            }
            if poll_idx + 1 < max_polls {
                guard.ops.sleep(config.holder_poll_interval);
            }
        }
        if !lingering.is_empty() {
            let summary: String = lingering
                .iter()
                .take(5)
                .map(|p: &GpuHolderProcess| {
                    format!("{} (pid {}, {})", p.comm, p.pid, p.device_path)
                })
                .collect::<Vec<String>>()
                .join(", ");
            return Err(CoreError::ResourceUnavailable(format!(
                "Primary GPU Handoff aborted: GPU {primary_gpu_bdf} is still held open after {} ms by: {summary}; restoring host display",
                config.holder_drain_timeout.as_millis()
            )));
        }

        // Step 4: Unbind modular `(M)` VT consoles only (never `(S) dummy device`) and boot
        // platform framebuffers (`efi-framebuffer`, `simple-framebuffer`, `vesa-framebuffer`).
        let bound_vtcons: Vec<String> = guard.ops.list_bound_modular_vtconsoles()?;
        for vtcon in &bound_vtcons {
            guard.ops.set_vtconsole_bind(vtcon, false)?;
            guard
                .rollback_stack
                .push(RollbackStep::RebindVtConsole(vtcon.clone()));
        }
        let unbound_fbs: Vec<PlatformFramebufferRecord> =
            guard.ops.unbind_platform_framebuffers()?;
        for fb in unbound_fbs {
            guard
                .rollback_stack
                .push(RollbackStep::RebindPlatformFramebuffer(fb));
        }

        // Step 5 (`R45-P0-01`): Fence `primary_gpu_bdf` with `driver_override = "sidekernel-handoff"`
        // and detach its host GPU driver (`modprobe -r` for NVIDIA; per-BDF sysfs `unbind` for
        // `amdgpu` / `xe` / `i915` / `nouveau`). Never unloads `snd_hda_intel` globally!
        guard
            .ops
            .set_pci_driver_override(primary_gpu_bdf, Some(DRIVER_OVERRIDE_FENCE))?;
        guard.driver_override_pinned = true;

        if is_nvidia_primary {
            let attempts: u32 = config.module_unload_retries.max(1);
            for module in NVIDIA_MODULES_UNLOAD_ORDER {
                if !guard.ops.is_kernel_module_loaded(module)? {
                    continue;
                }
                let mut last_err: Option<CoreError> = None;
                let mut unloaded: bool = false;
                for attempt in 0..attempts {
                    match guard.ops.unload_kernel_module(module) {
                        Ok(()) => {
                            unloaded = true;
                            break;
                        }
                        Err(err) => {
                            last_err = Some(err);
                            if attempt + 1 < attempts {
                                guard.ops.sleep(config.module_unload_retry_delay);
                            }
                        }
                    }
                }
                if !unloaded {
                    return Err(last_err.unwrap_or_else(|| {
                        CoreError::InvalidConfig(format!(
                            "failed to unload NVIDIA module {module} during Primary GPU Handoff"
                        ))
                    }));
                }
                guard.unloaded_nvidia_modules.push(module.to_string());
                guard
                    .rollback_stack
                    .push(RollbackStep::LoadKernelModule(module.to_string()));
            }
        } else if let Some(ref drv) = initial_driver {
            guard
                .ops
                .unbind_pci_device_from_driver(primary_gpu_bdf, drv)?;
            guard
                .rollback_stack
                .push(RollbackStep::ProbePciDevice(primary_gpu_bdf.to_string()));
        }

        // Step 6: Branch on strategy!
        // - `SuspendHostDisplay`: leave DM stopped until guest exits (`rollback_stack` restores).
        // - `FallbackToSecondaryGpu`: bring Host Linux GNOME right back up on `fallback_bdf`
        //   while `primary_gpu_bdf` stays fenced behind `driver_override = "sidekernel-handoff"`!
        if let PrimaryGpuHandoffStrategy::FallbackToSecondaryGpu {
            fallback_bdf,
            fallback_driver,
        } = guard.strategy.clone()
        {
            let homogeneous_dual_nvidia: bool = is_nvidia_primary && fallback_driver == "nvidia";
            if homogeneous_dual_nvidia {
                // Reload NVIDIA modules in reverse order: `driver_override="sidekernel-handoff"`
                // prevents `nvidia` from binding `primary_gpu_bdf`, binding ONLY `fallback_bdf`!
                let modules_to_reload: Vec<String> = guard
                    .unloaded_nvidia_modules
                    .iter()
                    .rev()
                    .cloned()
                    .collect();
                for module in &modules_to_reload {
                    guard.ops.load_kernel_module(module)?;
                }
                let primary_bound: Option<String> =
                    guard.ops.read_gpu_driver_name(primary_gpu_bdf)?;
                let fallback_bound: Option<String> =
                    guard.ops.read_gpu_driver_name(&fallback_bdf)?;
                if primary_bound.is_some() || fallback_bound.as_deref() != Some("nvidia") {
                    return Err(CoreError::InvalidConfig(format!(
                        "dual-NVIDIA fallback invariant failed after modprobe reload (primary {primary_gpu_bdf}={primary_bound:?}, fallback {fallback_bdf}={fallback_bound:?}); rolling back"
                    )));
                }
                for helper in guard.stopped_nvidia_helpers.clone().iter().rev() {
                    let _ = guard.ops.start_unit(helper);
                }
                // Modules & helpers are already reloaded on `fallback_bdf`.
                guard.unloaded_nvidia_modules.clear();
                guard.stopped_nvidia_helpers.clear();
            }

            // Rebind modular `(M)` VT consoles (attaches fbcon to `fallback_bdf`) and start DM!
            for vtcon in bound_vtcons.iter().rev() {
                let _ = guard.ops.set_vtconsole_bind(vtcon, true);
            }
            if let Some(ref dm_unit) = guard.dm_unit {
                eprintln!(
                    "[sidekernel-handoff] INFO: restarting {dm_unit} on fallback GPU {fallback_bdf} ({fallback_driver})"
                );
                guard.ops.start_unit(dm_unit)?;
            }
            guard.fallback_live = true;
            // Clear the acquisition rollback stack now that fallback GNOME is live; normal exit
            // uses the dedicated fallback restore path (`R45-P0-03`).
            guard.rollback_stack.clear();
        }

        eprintln!(
            "[sidekernel-handoff] INFO: Primary GPU Handoff ready for {primary_gpu_bdf} (strategy={:?})",
            guard.strategy
        );
        Ok(guard)
    }

    /// Returns the active handoff strategy (`SuspendHostDisplay` or `FallbackToSecondaryGpu`).
    pub fn strategy(&self) -> &PrimaryGpuHandoffStrategy {
        &self.strategy
    }

    /// Mints the sealed authorization token permitting `HostDriverUnbindGuard` to unbind the
    /// `boot_vga == 1` GPU BDF.
    pub fn authorization_token(&self) -> PrimaryGpuHandoffToken {
        PrimaryGpuHandoffToken {
            authorized_bdf: self.gpu_bdf.clone(),
        }
    }

    /// Re-pins `driver_override = "sidekernel-handoff"` immediately after `SK_RELEASE` clears
    /// `driver_override` to `NULL` during `SessionExit::Reboot` (`R45-P0-01`).
    pub fn reassert_after_reboot(&mut self) -> Result<(), CoreError> {
        if self.disarmed {
            return Ok(());
        }
        self.ops
            .set_pci_driver_override(&self.gpu_bdf, Some(DRIVER_OVERRIDE_FENCE))
    }

    /// Disarms automatic primary GPU restoration on Drop (`R45-P0-04`).
    ///
    /// MUST be called if `SK_STOP` or `SK_RELEASE` fails or enters `Quarantined` so SideKernel
    /// never reprobes or reloads `nvidia` onto a wedged/quarantined GPU. In `FallbackToSecondaryGpu`
    /// mode, Host Linux keeps its live GNOME desktop running on the secondary GPU!
    pub fn disarm(&mut self) {
        eprintln!(
            "[sidekernel-handoff] WARN: disarming HostDisplayHandoffGuard for {} due to partition quarantine (strategy={:?})",
            self.gpu_bdf, self.strategy
        );
        self.disarmed = true;
        self.fallback_live = false;
        self.rollback_stack.clear();
    }

    /// Returns `true` if the guard was disarmed due to quarantine.
    pub fn is_disarmed(&self) -> bool {
        self.disarmed
    }

    /// Executes clean restoration of `primary_gpu_bdf` back to Host Linux.
    pub fn restore(&mut self) {
        if self.disarmed {
            self.rollback_stack.clear();
            self.driver_override_pinned = false;
            return;
        }

        if self.fallback_live {
            self.restore_from_fallback();
            return;
        }

        // Clear `driver_override` (`b"\n"`) FIRST before reloading NVIDIA modules or calling
        // `drivers_probe`, so the host KMS driver immediately binds `primary_gpu_bdf` (`R45-P0-01`)!
        if self.driver_override_pinned {
            self.driver_override_pinned = false;
            if let Err(err) = self.ops.set_pci_driver_override(&self.gpu_bdf, None) {
                eprintln!(
                    "[sidekernel-handoff] WARN: restore clear driver_override {} failed: {err}",
                    self.gpu_bdf
                );
            }
        }

        // Strategy A (`SuspendHostDisplay`) OR pre-fallback acquisition rollback: LIFO unwind.
        let mut reloaded_kms_module: bool = false;
        while let Some(step) = self.rollback_stack.pop() {
            match step {
                RollbackStep::ProbePciDevice(bdf) => {
                    if let Err(err) = self.ops.probe_pci_device(&bdf) {
                        eprintln!(
                            "[sidekernel-handoff] WARN: restore drivers_probe {bdf} failed: {err}"
                        );
                    }
                }
                RollbackStep::LoadKernelModule(module) => {
                    if let Err(err) = self.ops.load_kernel_module(&module) {
                        eprintln!(
                            "[sidekernel-handoff] WARN: restore modprobe {module} failed: {err}"
                        );
                    } else if module == "nvidia_drm" {
                        reloaded_kms_module = true;
                    }
                }
                RollbackStep::RebindPlatformFramebuffer(fb) => {
                    // R44-P2-03: Skip legacy framebuffer rebind whenever any KMS driver owns GPU.
                    let kms_active: bool = reloaded_kms_module
                        || matches!(
                            self.ops.read_gpu_driver_name(&self.gpu_bdf),
                            Ok(Some(ref d)) if is_kms_host_driver(d)
                        );
                    if !kms_active && let Err(err) = self.ops.rebind_platform_framebuffer(&fb) {
                        eprintln!(
                            "[sidekernel-handoff] WARN: restore platform framebuffer {}/{} failed: {err}",
                            fb.driver_name, fb.device_id
                        );
                    }
                }
                RollbackStep::RebindVtConsole(vtcon) => {
                    if let Err(err) = self.ops.set_vtconsole_bind(&vtcon, true) {
                        eprintln!(
                            "[sidekernel-handoff] WARN: restore vtcon {vtcon} rebind failed: {err}"
                        );
                    }
                }
                RollbackStep::StartUnit(unit) => {
                    if let Err(err) = self.ops.start_unit(&unit) {
                        eprintln!(
                            "[sidekernel-handoff] WARN: restore systemctl start {unit} failed: {err}"
                        );
                    }
                }
            }
        }
    }

    /// Strategy B (`FallbackToSecondaryGpu`) normal guest-exit restore (`R45-P0-03`):
    /// clears `driver_override`, reloads any heterogeneous NVIDIA modules, probes `primary_gpu_bdf`,
    /// and ONLY restarts `dm_unit` when no active logged-in user graphical session is running!
    fn restore_from_fallback(&mut self) {
        self.fallback_live = false;
        self.driver_override_pinned = false;

        // 1. Clear `driver_override` (`b"\n"`) so host KMS drivers may bind `primary_gpu_bdf`.
        if let Err(err) = self.ops.set_pci_driver_override(&self.gpu_bdf, None) {
            eprintln!(
                "[sidekernel-handoff] WARN: fallback restore clear driver_override {} failed: {err}",
                self.gpu_bdf
            );
        }

        // 2. If heterogeneous NVIDIA modules were unloaded during acquire, reload them now.
        while let Some(module) = self.unloaded_nvidia_modules.pop() {
            if let Err(err) = self.ops.load_kernel_module(&module) {
                eprintln!(
                    "[sidekernel-handoff] WARN: fallback restore modprobe {module} failed: {err}"
                );
            }
        }
        while let Some(helper) = self.stopped_nvidia_helpers.pop() {
            if let Err(err) = self.ops.start_unit(&helper) {
                eprintln!(
                    "[sidekernel-handoff] WARN: fallback restore start {helper} failed: {err}"
                );
            }
        }

        // 3. Hot-attach `primary_gpu_bdf` back to its host KMS driver via `/sys/bus/pci/drivers_probe`.
        if let Err(err) = self.ops.probe_pci_device(&self.gpu_bdf) {
            eprintln!(
                "[sidekernel-handoff] WARN: fallback restore drivers_probe {} failed: {err}",
                self.gpu_bdf
            );
        }

        // 4. R45-P0-03: Never kill a live logged-in user GNOME session running on `fallback_bdf`!
        // Only bounce DM when solely an idle login greeter is running so Mutter promotes
        // `boot_vga=1` back to primary render GPU.
        if let Some(dm_unit) = self.dm_unit.take() {
            let user_session_active: bool =
                self.ops.has_active_user_graphical_session().unwrap_or(true);
            if !user_session_active {
                eprintln!(
                    "[sidekernel-handoff] INFO: no active user graphical session on fallback GPU; restarting {dm_unit} to promote {}",
                    self.gpu_bdf
                );
                let _ = self.ops.stop_unit(&dm_unit);
                let _ = self.ops.start_unit(&dm_unit);
            } else {
                eprintln!(
                    "[sidekernel-handoff] INFO: preserving live user graphical session on fallback GPU; {} hot-rebound without restarting {dm_unit}",
                    self.gpu_bdf
                );
            }
        }
    }

    /// Read-only access to the underlying `DisplayHandoffOps` backend.
    pub fn ops(&self) -> &O {
        &self.ops
    }
}

impl<O: DisplayHandoffOps> Drop for HostDisplayHandoffGuard<O> {
    fn drop(&mut self) {
        self.restore();
    }
}

impl DisplayHandoffOps for Box<dyn DisplayHandoffOps> {
    fn list_host_pci_display_controllers(
        &mut self,
    ) -> Result<Vec<DisplayControllerInfo>, CoreError> {
        (**self).list_host_pci_display_controllers()
    }
    fn read_gpu_driver_name(&mut self, gpu_bdf: &str) -> Result<Option<String>, CoreError> {
        (**self).read_gpu_driver_name(gpu_bdf)
    }
    fn detect_active_display_manager(&mut self) -> Result<Option<String>, CoreError> {
        (**self).detect_active_display_manager()
    }
    fn is_unit_active(&mut self, unit: &str) -> Result<bool, CoreError> {
        (**self).is_unit_active(unit)
    }
    fn stop_unit(&mut self, unit: &str) -> Result<(), CoreError> {
        (**self).stop_unit(unit)
    }
    fn start_unit(&mut self, unit: &str) -> Result<(), CoreError> {
        (**self).start_unit(unit)
    }
    fn has_active_user_graphical_session(&mut self) -> Result<bool, CoreError> {
        (**self).has_active_user_graphical_session()
    }
    fn list_open_gpu_holders(
        &mut self,
        gpu_bdf: &str,
        include_all_nvidia_nodes: bool,
    ) -> Result<Vec<GpuHolderProcess>, CoreError> {
        (**self).list_open_gpu_holders(gpu_bdf, include_all_nvidia_nodes)
    }
    fn list_bound_modular_vtconsoles(&mut self) -> Result<Vec<String>, CoreError> {
        (**self).list_bound_modular_vtconsoles()
    }
    fn set_vtconsole_bind(&mut self, vtcon_name: &str, bound: bool) -> Result<(), CoreError> {
        (**self).set_vtconsole_bind(vtcon_name, bound)
    }
    fn unbind_platform_framebuffers(
        &mut self,
    ) -> Result<Vec<PlatformFramebufferRecord>, CoreError> {
        (**self).unbind_platform_framebuffers()
    }
    fn rebind_platform_framebuffer(
        &mut self,
        record: &PlatformFramebufferRecord,
    ) -> Result<(), CoreError> {
        (**self).rebind_platform_framebuffer(record)
    }
    fn set_pci_driver_override(
        &mut self,
        pci_bdf: &str,
        driver_override: Option<&str>,
    ) -> Result<(), CoreError> {
        (**self).set_pci_driver_override(pci_bdf, driver_override)
    }
    fn unbind_pci_device_from_driver(
        &mut self,
        pci_bdf: &str,
        driver_name: &str,
    ) -> Result<(), CoreError> {
        (**self).unbind_pci_device_from_driver(pci_bdf, driver_name)
    }
    fn probe_pci_device(&mut self, pci_bdf: &str) -> Result<(), CoreError> {
        (**self).probe_pci_device(pci_bdf)
    }
    fn is_kernel_module_loaded(&mut self, module: &str) -> Result<bool, CoreError> {
        (**self).is_kernel_module_loaded(module)
    }
    fn unload_kernel_module(&mut self, module: &str) -> Result<(), CoreError> {
        (**self).unload_kernel_module(module)
    }
    fn load_kernel_module(&mut self, module: &str) -> Result<(), CoreError> {
        (**self).load_kernel_module(module)
    }
    fn sleep(&mut self, duration: Duration) {
        (**self).sleep(duration);
    }
}

/// Real Linux system implementation of [`DisplayHandoffOps`].
///
/// Instantiated strictly when `allow_live_hardware && allow_primary_gpu_handoff` are both enabled.
#[derive(Debug, Clone)]
pub struct LinuxSystemDisplayHandoffOps {
    sysfs_root: PathBuf,
    proc_root: PathBuf,
    etc_systemd_root: PathBuf,
}

impl Default for LinuxSystemDisplayHandoffOps {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxSystemDisplayHandoffOps {
    /// Creates a live system backend rooted at `/sys`, `/proc`, and `/etc/systemd/system`.
    pub fn new() -> Self {
        Self {
            sysfs_root: PathBuf::from("/sys"),
            proc_root: PathBuf::from("/proc"),
            etc_systemd_root: PathBuf::from("/etc/systemd/system"),
        }
    }

    /// Testable custom-root constructor for isolated sysfs/proc fixtures.
    pub fn with_roots(sysfs_root: PathBuf, proc_root: PathBuf, etc_systemd_root: PathBuf) -> Self {
        Self {
            sysfs_root,
            proc_root,
            etc_systemd_root,
        }
    }
}

impl DisplayHandoffOps for LinuxSystemDisplayHandoffOps {
    fn list_host_pci_display_controllers(
        &mut self,
    ) -> Result<Vec<DisplayControllerInfo>, CoreError> {
        let pci_dir: PathBuf = self.sysfs_root.join("bus/pci/devices");
        let entries = fs::read_dir(&pci_dir).map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("failed to read {}: {e}", pci_dir.display()))
        })?;
        let mut controllers: Vec<DisplayControllerInfo> = Vec::<DisplayControllerInfo>::new();
        for entry in entries.flatten() {
            let dev_path: PathBuf = entry.path();
            let class_raw: String = match fs::read_to_string(dev_path.join("class")) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let class_val: u32 =
                u32::from_str_radix(class_raw.trim().trim_start_matches("0x"), 16).unwrap_or(0);
            if ((class_val >> 16) & 0xFF) != 0x03 {
                continue;
            }
            let bdf: String = entry.file_name().to_string_lossy().to_string();
            let driver: Option<String> = self.read_gpu_driver_name(&bdf)?;
            let has_drm_card: bool = !discover_drm_cards_for_bdf(&self.sysfs_root, &bdf).is_empty();
            controllers.push(DisplayControllerInfo {
                bdf,
                driver,
                has_drm_card,
            });
        }
        controllers
            .sort_by(|a: &DisplayControllerInfo, b: &DisplayControllerInfo| a.bdf.cmp(&b.bdf));
        Ok(controllers)
    }

    fn read_gpu_driver_name(&mut self, gpu_bdf: &str) -> Result<Option<String>, CoreError> {
        let drv_link: PathBuf = self
            .sysfs_root
            .join("bus/pci/devices")
            .join(gpu_bdf)
            .join("driver");
        if !drv_link.exists() {
            return Ok(None);
        }
        let target: PathBuf = fs::read_link(&drv_link).map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("failed to read {}: {e}", drv_link.display()))
        })?;
        Ok(target
            .file_name()
            .and_then(|n: &std::ffi::OsStr| n.to_str())
            .map(String::from))
    }

    fn detect_active_display_manager(&mut self) -> Result<Option<String>, CoreError> {
        let dm_symlink: PathBuf = self.etc_systemd_root.join("display-manager.service");
        if let Ok(target) = fs::read_link(&dm_symlink)
            && let Some(unit) = target
                .file_name()
                .and_then(|n: &std::ffi::OsStr| n.to_str())
                .map(String::from)
            && self.is_unit_active(&unit)?
        {
            return Ok(Some(unit));
        }
        for candidate in DISPLAY_MANAGER_CANDIDATES {
            if self.is_unit_active(candidate)? {
                return Ok(Some(candidate.to_string()));
            }
        }
        Ok(None)
    }

    fn is_unit_active(&mut self, unit: &str) -> Result<bool, CoreError> {
        let status = Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!(
                    "failed to invoke systemctl is-active {unit}: {e}"
                ))
            })?;
        Ok(status.success())
    }

    fn stop_unit(&mut self, unit: &str) -> Result<(), CoreError> {
        let output = Command::new("systemctl")
            .args(["stop", unit])
            .output()
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!("failed to invoke systemctl stop {unit}: {e}"))
            })?;
        if !output.status.success() {
            let stderr: String = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(CoreError::InvalidConfig(format!(
                "systemctl stop {unit} failed: {stderr}"
            )));
        }
        Ok(())
    }

    fn start_unit(&mut self, unit: &str) -> Result<(), CoreError> {
        let output = Command::new("systemctl")
            .args(["start", unit])
            .output()
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!("failed to invoke systemctl start {unit}: {e}"))
            })?;
        if !output.status.success() {
            let stderr: String = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(CoreError::InvalidConfig(format!(
                "systemctl start {unit} failed: {stderr}"
            )));
        }
        Ok(())
    }

    fn has_active_user_graphical_session(&mut self) -> Result<bool, CoreError> {
        let list_out = Command::new("loginctl")
            .args(["list-sessions", "--no-legend"])
            .output()
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!("failed to invoke loginctl list-sessions: {e}"))
            })?;
        if !list_out.status.success() {
            // Fail-safe: return `true` on uncertainty so we never kill a live user GNOME session.
            return Ok(true);
        }
        let stdout: String = String::from_utf8_lossy(&list_out.stdout).to_string();
        for line in stdout.lines() {
            let Some(session_id) = line.split_whitespace().next() else {
                continue;
            };
            let show_out = Command::new("loginctl")
                .args([
                    "show-session",
                    session_id,
                    "-p",
                    "Class",
                    "-p",
                    "Type",
                    "-p",
                    "State",
                ])
                .output();
            let Ok(out) = show_out else {
                continue;
            };
            if !out.status.success() {
                continue;
            }
            let props: String = String::from_utf8_lossy(&out.stdout).to_string();
            let mut is_user: bool = false;
            let mut is_graphical: bool = false;
            let mut is_live: bool = false;
            for prop_line in props.lines() {
                if let Some((k, v)) = prop_line.trim().split_once('=') {
                    match k {
                        "Class" => is_user = v == "user",
                        "Type" => is_graphical = matches!(v, "wayland" | "x11"),
                        "State" => is_live = matches!(v, "active" | "online"),
                        _ => {}
                    }
                }
            }
            if is_user && is_graphical && is_live {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn list_open_gpu_holders(
        &mut self,
        gpu_bdf: &str,
        include_all_nvidia_nodes: bool,
    ) -> Result<Vec<GpuHolderProcess>, CoreError> {
        let self_pid: u32 = std::process::id();
        let drm_nodes: BTreeSet<String> = discover_drm_nodes_for_bdf(&self.sysfs_root, gpu_bdf);
        let mut holders: Vec<GpuHolderProcess> = Vec::<GpuHolderProcess>::new();
        let mut seen_pids: BTreeSet<u32> = BTreeSet::<u32>::new();

        let Ok(entries) = fs::read_dir(&self.proc_root) else {
            return Ok(holders);
        };
        for entry in entries.flatten() {
            let fname: String = entry.file_name().to_string_lossy().to_string();
            let Ok(pid) = fname.parse::<u32>() else {
                continue;
            };
            if pid == self_pid || seen_pids.contains(&pid) {
                continue;
            }
            let pid_dir: PathBuf = entry.path();
            if let Some(dev_path) =
                find_gpu_device_in_pid(&pid_dir, &drm_nodes, include_all_nvidia_nodes)
            {
                let comm: String = fs::read_to_string(pid_dir.join("comm"))
                    .map(|s: String| s.trim().to_string())
                    .unwrap_or_else(|_| String::from("unknown"));
                seen_pids.insert(pid);
                holders.push(GpuHolderProcess {
                    pid,
                    comm,
                    device_path: dev_path,
                });
            }
        }
        holders.sort_by_key(|h: &GpuHolderProcess| h.pid);
        Ok(holders)
    }

    fn list_bound_modular_vtconsoles(&mut self) -> Result<Vec<String>, CoreError> {
        let vt_dir: PathBuf = self.sysfs_root.join("class/vtconsole");
        let Ok(entries) = fs::read_dir(&vt_dir) else {
            return Ok(Vec::<String>::new());
        };
        let mut result: Vec<String> = Vec::<String>::new();
        for entry in entries.flatten() {
            let name: String = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("vtcon") {
                continue;
            }
            let path: PathBuf = entry.path();
            let bound: bool = fs::read_to_string(path.join("bind"))
                .map(|s: String| s.trim() == "1")
                .unwrap_or(false);
            let desc: String = fs::read_to_string(path.join("name")).unwrap_or_default();
            // Strictly unbind modular `(M)` framebuffer consoles; never unbind `(S) dummy device`.
            if bound && desc.contains("(M)") {
                result.push(name);
            }
        }
        result.sort();
        Ok(result)
    }

    fn set_vtconsole_bind(&mut self, vtcon_name: &str, bound: bool) -> Result<(), CoreError> {
        let bind_path: PathBuf = self
            .sysfs_root
            .join("class/vtconsole")
            .join(vtcon_name)
            .join("bind");
        let payload: &[u8] = if bound { b"1\n" } else { b"0\n" };
        fs::write(&bind_path, payload).map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("failed to write {}: {e}", bind_path.display()))
        })
    }

    fn unbind_platform_framebuffers(
        &mut self,
    ) -> Result<Vec<PlatformFramebufferRecord>, CoreError> {
        let mut detached: Vec<PlatformFramebufferRecord> = Vec::<PlatformFramebufferRecord>::new();
        for drv in PLATFORM_FB_DRIVERS {
            let drv_dir: PathBuf = self.sysfs_root.join("bus/platform/drivers").join(drv);
            let unbind_path: PathBuf = drv_dir.join("unbind");
            if !drv_dir.is_dir() || !unbind_path.exists() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&drv_dir) else {
                continue;
            };
            let mut dev_ids: Vec<String> = Vec::<String>::new();
            for entry in entries.flatten() {
                let id: String = entry.file_name().to_string_lossy().to_string();
                if id.contains("framebuffer") {
                    dev_ids.push(id);
                }
            }
            dev_ids.sort();
            for dev_id in dev_ids {
                fs::write(&unbind_path, dev_id.as_bytes()).map_err(|e: std::io::Error| {
                    CoreError::InvalidConfig(format!(
                        "failed to unbind platform framebuffer {dev_id} at {}: {e}",
                        unbind_path.display()
                    ))
                })?;
                detached.push(PlatformFramebufferRecord {
                    driver_name: drv.to_string(),
                    device_id: dev_id,
                });
            }
        }
        Ok(detached)
    }

    fn rebind_platform_framebuffer(
        &mut self,
        record: &PlatformFramebufferRecord,
    ) -> Result<(), CoreError> {
        let bind_path: PathBuf = self
            .sysfs_root
            .join("bus/platform/drivers")
            .join(&record.driver_name)
            .join("bind");
        if !bind_path.exists() {
            return Ok(());
        }
        fs::write(&bind_path, record.device_id.as_bytes()).map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!(
                "failed to rebind platform framebuffer {} at {}: {e}",
                record.device_id,
                bind_path.display()
            ))
        })
    }

    fn set_pci_driver_override(
        &mut self,
        pci_bdf: &str,
        driver_override: Option<&str>,
    ) -> Result<(), CoreError> {
        let override_path: PathBuf = self
            .sysfs_root
            .join("bus/pci/devices")
            .join(pci_bdf)
            .join("driver_override");
        // R45-P0-01: Clearing sysfs `driver_override` MUST write 1-byte `"\n"` (0-byte write is a
        // kernel kernfs no-op that never reaches `driver_override_store()`!).
        let payload: String = match driver_override {
            Some(name) => format!("{name}\n"),
            None => String::from("\n"),
        };
        fs::write(&override_path, payload.as_bytes()).map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("failed to write {}: {e}", override_path.display()))
        })
    }

    fn unbind_pci_device_from_driver(
        &mut self,
        pci_bdf: &str,
        driver_name: &str,
    ) -> Result<(), CoreError> {
        let unbind_path: PathBuf = self
            .sysfs_root
            .join("bus/pci/drivers")
            .join(driver_name)
            .join("unbind");
        if !unbind_path.exists() {
            return Ok(());
        }
        fs::write(&unbind_path, pci_bdf.as_bytes()).map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!(
                "failed to unbind {pci_bdf} from {driver_name} at {}: {e}",
                unbind_path.display()
            ))
        })
    }

    fn probe_pci_device(&mut self, pci_bdf: &str) -> Result<(), CoreError> {
        let probe_path: PathBuf = self.sysfs_root.join("bus/pci/drivers_probe");
        if !probe_path.exists() {
            return Ok(());
        }
        fs::write(&probe_path, pci_bdf.as_bytes()).map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!(
                "failed to probe {pci_bdf} via {}: {e}",
                probe_path.display()
            ))
        })
    }

    fn is_kernel_module_loaded(&mut self, module: &str) -> Result<bool, CoreError> {
        let raw: String = fs::read_to_string(self.proc_root.join("modules")).unwrap_or_default();
        let target: String = module.replace('-', "_");
        for line in raw.lines() {
            if let Some(first) = line.split_whitespace().next()
                && first.replace('-', "_") == target
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn unload_kernel_module(&mut self, module: &str) -> Result<(), CoreError> {
        let output = Command::new("modprobe")
            .args(["-r", module])
            .output()
            .map_err(|e: std::io::Error| {
                CoreError::InvalidConfig(format!("failed to invoke modprobe -r {module}: {e}"))
            })?;
        if !output.status.success() {
            let stderr: String = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(CoreError::InvalidConfig(format!(
                "modprobe -r {module} failed: {stderr}"
            )));
        }
        Ok(())
    }

    fn load_kernel_module(&mut self, module: &str) -> Result<(), CoreError> {
        let output =
            Command::new("modprobe")
                .arg(module)
                .output()
                .map_err(|e: std::io::Error| {
                    CoreError::InvalidConfig(format!("failed to invoke modprobe {module}: {e}"))
                })?;
        if !output.status.success() {
            let stderr: String = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(CoreError::InvalidConfig(format!(
                "modprobe {module} failed: {stderr}"
            )));
        }
        Ok(())
    }

    fn sleep(&mut self, duration: Duration) {
        thread::sleep(duration);
    }
}

fn discover_drm_cards_for_bdf(sysfs_root: &Path, gpu_bdf: &str) -> BTreeSet<String> {
    let mut cards: BTreeSet<String> = BTreeSet::<String>::new();
    let drm_dir: PathBuf = sysfs_root.join("bus/pci/devices").join(gpu_bdf).join("drm");
    if let Ok(entries) = fs::read_dir(&drm_dir) {
        for entry in entries.flatten() {
            let name: String = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("card") {
                cards.insert(format!("/dev/dri/{name}"));
            }
        }
    }
    cards
}

fn discover_drm_nodes_for_bdf(sysfs_root: &Path, gpu_bdf: &str) -> BTreeSet<String> {
    let mut nodes: BTreeSet<String> = BTreeSet::<String>::new();
    let drm_dir: PathBuf = sysfs_root.join("bus/pci/devices").join(gpu_bdf).join("drm");
    if let Ok(entries) = fs::read_dir(&drm_dir) {
        for entry in entries.flatten() {
            let name: String = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("card") || name.starts_with("renderD") {
                nodes.insert(format!("/dev/dri/{name}"));
            }
        }
    }
    nodes
}

fn matches_gpu_device_path(
    path: &str,
    drm_nodes: &BTreeSet<String>,
    include_all_nvidia_nodes: bool,
) -> bool {
    let clean: &str = path.strip_suffix(" (deleted)").unwrap_or(path);
    if include_all_nvidia_nodes && clean.starts_with("/dev/nvidia") {
        return true;
    }
    if drm_nodes.is_empty() {
        return clean.starts_with("/dev/dri/card") || clean.starts_with("/dev/dri/renderD");
    }
    drm_nodes.contains(clean)
}

fn find_gpu_device_in_pid(
    pid_dir: &Path,
    drm_nodes: &BTreeSet<String>,
    include_all_nvidia_nodes: bool,
) -> Option<String> {
    if let Ok(fds) = fs::read_dir(pid_dir.join("fd")) {
        for fd_entry in fds.flatten() {
            if let Ok(target) = fs::read_link(fd_entry.path()) {
                let target_str: String = target.to_string_lossy().to_string();
                if matches_gpu_device_path(&target_str, drm_nodes, include_all_nvidia_nodes) {
                    return Some(target_str);
                }
            }
        }
    }
    if let Ok(maps) = fs::read_to_string(pid_dir.join("maps")) {
        for line in maps.lines() {
            if let Some(path) = line.split_whitespace().last()
                && matches_gpu_device_path(path, drm_nodes, include_all_nvidia_nodes)
            {
                return Some(path.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// Deterministic fake `DisplayHandoffOps` recording every call with zero host mutation.
    #[derive(Debug, Clone)]
    pub struct FakeDisplayHandoffOps {
        pub controllers: Vec<DisplayControllerInfo>,
        pub driver_overrides: BTreeMap<String, String>,
        pub active_dm: Option<String>,
        pub active_units: BTreeSet<String>,
        pub active_user_graphical_session: bool,
        pub open_holders_seq: Vec<Vec<GpuHolderProcess>>,
        pub bound_modular_vtcons: Vec<String>,
        pub platform_fbs: Vec<PlatformFramebufferRecord>,
        pub loaded_modules: BTreeSet<String>,
        pub fail_unload_module: Option<String>,
        pub events: Arc<Mutex<Vec<String>>>,
    }

    impl FakeDisplayHandoffOps {
        pub fn arch_nvidia_workstation() -> Self {
            let mut active_units: BTreeSet<String> = BTreeSet::<String>::new();
            active_units.insert(String::from("gdm.service"));
            active_units.insert(String::from("nvidia-persistenced.service"));
            let mut loaded_modules: BTreeSet<String> = BTreeSet::<String>::new();
            for m in ["nvidia_drm", "nvidia_modeset", "nvidia_uvm", "nvidia"] {
                loaded_modules.insert(m.to_string());
            }
            Self {
                controllers: vec![DisplayControllerInfo {
                    bdf: String::from("0000:01:00.0"),
                    driver: Some(String::from("nvidia")),
                    has_drm_card: true,
                }],
                driver_overrides: BTreeMap::<String, String>::new(),
                active_dm: Some(String::from("gdm.service")),
                active_units,
                active_user_graphical_session: false,
                open_holders_seq: vec![Vec::new()],
                bound_modular_vtcons: vec![String::from("vtcon1")],
                platform_fbs: vec![PlatformFramebufferRecord {
                    driver_name: String::from("efi-framebuffer"),
                    device_id: String::from("efi-framebuffer.0"),
                }],
                loaded_modules,
                fail_unload_module: None,
                events: Arc::new(Mutex::new(Vec::<String>::new())),
            }
        }

        pub fn dual_nvidia_workstation() -> Self {
            let mut ops: Self = Self::arch_nvidia_workstation();
            ops.controllers.push(DisplayControllerInfo {
                bdf: String::from("0000:06:00.0"),
                driver: Some(String::from("nvidia")),
                has_drm_card: true,
            });
            ops
        }

        pub fn heterogeneous_nvidia_plus_igpu() -> Self {
            let mut ops: Self = Self::arch_nvidia_workstation();
            ops.controllers.push(DisplayControllerInfo {
                bdf: String::from("0000:00:02.0"),
                driver: Some(String::from("i915")),
                has_drm_card: true,
            });
            ops
        }

        pub fn fast_config() -> DisplayHandoffConfig {
            DisplayHandoffConfig {
                holder_drain_timeout: Duration::from_millis(200),
                holder_poll_interval: Duration::from_millis(100),
                module_unload_retries: 2,
                module_unload_retry_delay: Duration::from_millis(10),
            }
        }

        fn push_event(&self, ev: String) {
            self.events.lock().expect("lock").push(ev);
        }
    }

    impl DisplayHandoffOps for FakeDisplayHandoffOps {
        fn list_host_pci_display_controllers(
            &mut self,
        ) -> Result<Vec<DisplayControllerInfo>, CoreError> {
            Ok(self.controllers.clone())
        }

        fn read_gpu_driver_name(&mut self, gpu_bdf: &str) -> Result<Option<String>, CoreError> {
            Ok(self
                .controllers
                .iter()
                .find(|c: &&DisplayControllerInfo| c.bdf.eq_ignore_ascii_case(gpu_bdf))
                .and_then(|c: &DisplayControllerInfo| c.driver.clone()))
        }

        fn detect_active_display_manager(&mut self) -> Result<Option<String>, CoreError> {
            Ok(self.active_dm.clone())
        }

        fn is_unit_active(&mut self, unit: &str) -> Result<bool, CoreError> {
            Ok(self.active_units.contains(unit))
        }

        fn stop_unit(&mut self, unit: &str) -> Result<(), CoreError> {
            self.active_units.remove(unit);
            self.push_event(format!("stop_unit:{unit}"));
            Ok(())
        }

        fn start_unit(&mut self, unit: &str) -> Result<(), CoreError> {
            self.active_units.insert(unit.to_string());
            self.push_event(format!("start_unit:{unit}"));
            Ok(())
        }

        fn has_active_user_graphical_session(&mut self) -> Result<bool, CoreError> {
            Ok(self.active_user_graphical_session)
        }

        fn list_open_gpu_holders(
            &mut self,
            _gpu_bdf: &str,
            _include_all_nvidia_nodes: bool,
        ) -> Result<Vec<GpuHolderProcess>, CoreError> {
            if self.open_holders_seq.len() > 1 {
                Ok(self.open_holders_seq.remove(0))
            } else {
                Ok(self.open_holders_seq.first().cloned().unwrap_or_default())
            }
        }

        fn list_bound_modular_vtconsoles(&mut self) -> Result<Vec<String>, CoreError> {
            Ok(self.bound_modular_vtcons.clone())
        }

        fn set_vtconsole_bind(&mut self, vtcon_name: &str, bound: bool) -> Result<(), CoreError> {
            self.push_event(format!("vtcon:{vtcon_name}:{}", u8::from(bound)));
            Ok(())
        }

        fn unbind_platform_framebuffers(
            &mut self,
        ) -> Result<Vec<PlatformFramebufferRecord>, CoreError> {
            for fb in &self.platform_fbs {
                self.push_event(format!("unbind_fb:{}:{}", fb.driver_name, fb.device_id));
            }
            Ok(self.platform_fbs.clone())
        }

        fn rebind_platform_framebuffer(
            &mut self,
            record: &PlatformFramebufferRecord,
        ) -> Result<(), CoreError> {
            self.push_event(format!(
                "rebind_fb:{}:{}",
                record.driver_name, record.device_id
            ));
            Ok(())
        }

        fn set_pci_driver_override(
            &mut self,
            pci_bdf: &str,
            driver_override: Option<&str>,
        ) -> Result<(), CoreError> {
            match driver_override {
                Some(ov) => {
                    self.driver_overrides
                        .insert(pci_bdf.to_string(), ov.to_string());
                    self.push_event(format!("driver_override:{pci_bdf}:{ov}"));
                }
                None => {
                    self.driver_overrides.remove(pci_bdf);
                    self.push_event(format!("driver_override:{pci_bdf}:clear"));
                }
            }
            Ok(())
        }

        fn unbind_pci_device_from_driver(
            &mut self,
            pci_bdf: &str,
            driver_name: &str,
        ) -> Result<(), CoreError> {
            if let Some(ctrl) = self
                .controllers
                .iter_mut()
                .find(|c: &&mut DisplayControllerInfo| c.bdf.eq_ignore_ascii_case(pci_bdf))
            {
                ctrl.driver = None;
            }
            self.push_event(format!("pci_unbind:{pci_bdf}:{driver_name}"));
            Ok(())
        }

        fn probe_pci_device(&mut self, pci_bdf: &str) -> Result<(), CoreError> {
            if !self.driver_overrides.contains_key(pci_bdf)
                && let Some(ctrl) = self
                    .controllers
                    .iter_mut()
                    .find(|c: &&mut DisplayControllerInfo| c.bdf.eq_ignore_ascii_case(pci_bdf))
                && ctrl.driver.is_none()
            {
                let drv: &str = if self.loaded_modules.contains("nvidia") {
                    "nvidia"
                } else {
                    "amdgpu"
                };
                ctrl.driver = Some(drv.to_string());
            }
            self.push_event(format!("drivers_probe:{pci_bdf}"));
            Ok(())
        }

        fn is_kernel_module_loaded(&mut self, module: &str) -> Result<bool, CoreError> {
            Ok(self.loaded_modules.contains(module))
        }

        fn unload_kernel_module(&mut self, module: &str) -> Result<(), CoreError> {
            if self.fail_unload_module.as_deref() == Some(module) {
                self.push_event(format!("unload_mod_fail:{module}"));
                return Err(CoreError::InvalidConfig(format!(
                    "modprobe -r {module} failed: Module {module} is in use"
                )));
            }
            self.loaded_modules.remove(module);
            if module == "nvidia" {
                for ctrl in &mut self.controllers {
                    if ctrl.driver.as_deref() == Some("nvidia") {
                        ctrl.driver = None;
                    }
                }
            }
            self.push_event(format!("unload_mod:{module}"));
            Ok(())
        }

        fn load_kernel_module(&mut self, module: &str) -> Result<(), CoreError> {
            self.loaded_modules.insert(module.to_string());
            if module == "nvidia" {
                for ctrl in &mut self.controllers {
                    if ctrl.driver.is_none() && !self.driver_overrides.contains_key(&ctrl.bdf) {
                        ctrl.driver = Some(String::from("nvidia"));
                    }
                }
            }
            self.push_event(format!("load_mod:{module}"));
            Ok(())
        }

        fn sleep(&mut self, _duration: Duration) {}
    }

    #[test]
    fn nvidia_single_gpu_suspend_and_lifo_restore_transcript() {
        let fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        {
            let guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
                HostDisplayHandoffGuard::acquire(
                    fake,
                    "0000:01:00.0",
                    &[],
                    FakeDisplayHandoffOps::fast_config(),
                )
                .expect("single-GPU NVIDIA handoff should succeed");
            assert_eq!(
                *guard.strategy(),
                PrimaryGpuHandoffStrategy::SuspendHostDisplay
            );
            assert_eq!(guard.authorization_token().authorized_bdf(), "0000:01:00.0");
        }
        let log: Vec<String> = events.lock().expect("lock").clone();
        assert_eq!(
            log,
            vec![
                "stop_unit:gdm.service",
                "stop_unit:nvidia-persistenced.service",
                "vtcon:vtcon1:0",
                "unbind_fb:efi-framebuffer:efi-framebuffer.0",
                "driver_override:0000:01:00.0:sidekernel-handoff",
                "unload_mod:nvidia_drm",
                "unload_mod:nvidia_modeset",
                "unload_mod:nvidia_uvm",
                "unload_mod:nvidia",
                // Restore clears driver_override FIRST so `modprobe nvidia` immediately binds GPU!
                "driver_override:0000:01:00.0:clear",
                "load_mod:nvidia",
                "load_mod:nvidia_uvm",
                "load_mod:nvidia_modeset",
                "load_mod:nvidia_drm",
                "vtcon:vtcon1:1",
                "start_unit:nvidia-persistenced.service",
                "start_unit:gdm.service",
            ]
        );
    }

    #[test]
    fn dual_nvidia_primary_handoff_restarts_gdm_on_sub_gpu_and_preserves_live_user_session() {
        let mut fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::dual_nvidia_workstation();
        fake.active_user_graphical_session = true;
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        {
            let mut guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
                HostDisplayHandoffGuard::acquire(
                    fake,
                    "0000:01:00.0",
                    &[],
                    FakeDisplayHandoffOps::fast_config(),
                )
                .expect("dual-NVIDIA primary handoff should fall back to 0000:06:00.0");
            assert_eq!(
                *guard.strategy(),
                PrimaryGpuHandoffStrategy::FallbackToSecondaryGpu {
                    fallback_bdf: String::from("0000:06:00.0"),
                    fallback_driver: String::from("nvidia"),
                }
            );
            // Primary is unbound + fenced; secondary 0000:06:00.0 is bound to nvidia & GDM is up!
            assert_eq!(guard.ops().controllers[0].driver, None);
            assert_eq!(guard.ops().controllers[1].driver.as_deref(), Some("nvidia"));
            assert!(guard.ops().active_units.contains("gdm.service"));

            // Simulate guest reboot (`SK_RELEASE` cleared override -> reassert fences it again).
            guard
                .reassert_after_reboot()
                .expect("reassert after reboot");
        }
        let log: Vec<String> = events.lock().expect("lock").clone();
        // Because user has an active GNOME session on 0000:06:00.0, GDM is stopped ONCE (acquire)
        // and started ONCE (acquire fallback), NEVER killed again on guest exit (`R45-P0-03`)!
        assert_eq!(
            log.iter()
                .filter(|e: &&String| e.as_str() == "stop_unit:gdm.service")
                .count(),
            1
        );
        assert_eq!(
            log.iter()
                .filter(|e: &&String| e.as_str() == "start_unit:gdm.service")
                .count(),
            1
        );
        assert!(log.contains(&String::from("driver_override:0000:01:00.0:clear")));
        assert!(log.contains(&String::from("drivers_probe:0000:01:00.0")));
    }

    #[test]
    fn heterogeneous_nvidia_primary_falls_back_to_igpu_and_promotes_idle_greeter_on_exit() {
        let mut fake: FakeDisplayHandoffOps =
            FakeDisplayHandoffOps::heterogeneous_nvidia_plus_igpu();
        fake.active_user_graphical_session = false;
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        {
            let guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
                HostDisplayHandoffGuard::acquire(
                    fake,
                    "0000:01:00.0",
                    &[],
                    FakeDisplayHandoffOps::fast_config(),
                )
                .expect("heterogeneous NVIDIA -> i915 fallback");
            assert_eq!(
                *guard.strategy(),
                PrimaryGpuHandoffStrategy::FallbackToSecondaryGpu {
                    fallback_bdf: String::from("0000:00:02.0"),
                    fallback_driver: String::from("i915"),
                }
            );
            // `nvidia` stays unloaded while guest runs and GNOME runs on `i915`!
            assert!(!guard.ops().loaded_modules.contains("nvidia"));
            assert!(guard.ops().active_units.contains("gdm.service"));
        }
        let log: Vec<String> = events.lock().expect("lock").clone();
        // On exit with only an idle greeter, `nvidia` reloads, primary probes, and GDM restarts!
        assert!(log.contains(&String::from("load_mod:nvidia")));
        assert!(log.contains(&String::from("drivers_probe:0000:01:00.0")));
        assert_eq!(
            log.last().map(String::as_str),
            Some("start_unit:gdm.service")
        );
    }

    #[test]
    fn dual_gpu_with_vfio_secondary_selects_suspend_host_display_strategy() {
        let mut fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake.controllers.push(DisplayControllerInfo {
            bdf: String::from("0000:06:00.0"),
            driver: Some(String::from("vfio-pci")),
            has_drm_card: false,
        });
        let guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
            HostDisplayHandoffGuard::acquire(
                fake,
                "0000:01:00.0",
                &[],
                FakeDisplayHandoffOps::fast_config(),
            )
            .expect("non-KMS secondary must select SuspendHostDisplay");
        assert_eq!(
            *guard.strategy(),
            PrimaryGpuHandoffStrategy::SuspendHostDisplay
        );
    }

    #[test]
    fn amdgpu_single_gpu_unbinds_pci_and_reprobes_on_restore() {
        let mut fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake.controllers[0].bdf = String::from("0000:03:00.0");
        fake.controllers[0].driver = Some(String::from("amdgpu"));
        fake.active_units.remove("nvidia-persistenced.service");
        fake.loaded_modules.clear();
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        {
            let guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
                HostDisplayHandoffGuard::acquire(
                    fake,
                    "0000:03:00.0",
                    &[],
                    FakeDisplayHandoffOps::fast_config(),
                )
                .expect("amdgpu single-GPU handoff");
            assert_eq!(guard.ops().controllers[0].driver, None);
        }
        let log: Vec<String> = events.lock().expect("lock").clone();
        assert_eq!(
            log,
            vec![
                "stop_unit:gdm.service",
                "vtcon:vtcon1:0",
                "unbind_fb:efi-framebuffer:efi-framebuffer.0",
                "driver_override:0000:03:00.0:sidekernel-handoff",
                "pci_unbind:0000:03:00.0:amdgpu",
                "driver_override:0000:03:00.0:clear",
                "drivers_probe:0000:03:00.0",
                // `drivers_probe` rebound `amdgpu`, so legacy `efi-framebuffer` is cleanly skipped (`R44-P2-03`)!
                "vtcon:vtcon1:1",
                "start_unit:gdm.service",
            ]
        );
    }

    #[test]
    fn rejects_non_display_bdf_before_stopping_display_manager() {
        let fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        let err: CoreError = HostDisplayHandoffGuard::acquire(
            fake,
            "0000:01:00.1",
            &[],
            FakeDisplayHandoffOps::fast_config(),
        )
        .expect_err("non-display BDF must be rejected before Step 1");
        assert!(err.to_string().contains("display controller"));
        assert!(events.lock().expect("lock").is_empty());

        let drm: BTreeSet<String> = [String::from("/dev/dri/card0")].into_iter().collect();
        assert!(matches_gpu_device_path(
            "/dev/nvidia0 (deleted)",
            &drm,
            true
        ));
        assert!(!matches_gpu_device_path(
            "/dev/nvidia0 (deleted)",
            &drm,
            false
        ));
        assert!(matches_gpu_device_path(
            "/dev/dri/card0 (deleted)",
            &drm,
            false
        ));
    }

    #[test]
    fn rolls_back_gdm_automatically_when_gpu_holder_lingers() {
        let mut fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake.open_holders_seq = vec![vec![GpuHolderProcess {
            pid: 4242,
            comm: String::from("python3"),
            device_path: String::from("/dev/nvidia0"),
        }]];
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        let err: CoreError = HostDisplayHandoffGuard::acquire(
            fake,
            "0000:01:00.0",
            &[],
            FakeDisplayHandoffOps::fast_config(),
        )
        .expect_err("lingering holder must fail closed");
        assert!(err.to_string().contains("python3 (pid 4242"));
        assert_eq!(
            *events.lock().expect("lock"),
            vec![
                "stop_unit:gdm.service",
                "stop_unit:nvidia-persistenced.service",
                "start_unit:nvidia-persistenced.service",
                "start_unit:gdm.service",
            ]
        );
    }

    #[test]
    fn quarantine_disarm_in_fallback_mode_keeps_sub_gpu_gnome_running_and_fences_primary() {
        let fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::heterogeneous_nvidia_plus_igpu();
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        {
            let mut guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
                HostDisplayHandoffGuard::acquire(
                    fake,
                    "0000:01:00.0",
                    &[],
                    FakeDisplayHandoffOps::fast_config(),
                )
                .expect("acquire fallback");
            guard.disarm();
            assert!(guard.is_disarmed());
        }
        let log: Vec<String> = events.lock().expect("lock").clone();
        // GDM started on i915 during acquire, and quarantine disarm NEVER cleared driver_override
        // or reloaded nvidia onto the wedged primary GPU!
        assert!(log.contains(&String::from("start_unit:gdm.service")));
        assert!(!log.contains(&String::from("driver_override:0000:01:00.0:clear")));
        assert!(!log.iter().any(|e: &String| e.starts_with("load_mod:")));
    }

    #[test]
    fn modular_vtcon_scanner_skips_dummy_system_console() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-vtcon-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sys: PathBuf = root.join("sys");
        let vt0: PathBuf = sys.join("class/vtconsole/vtcon0");
        let vt1: PathBuf = sys.join("class/vtconsole/vtcon1");
        fs::create_dir_all(&vt0).expect("vt0");
        fs::create_dir_all(&vt1).expect("vt1");
        fs::write(vt0.join("bind"), "1\n").expect("bind0");
        fs::write(vt0.join("name"), "(S) dummy device\n").expect("name0");
        fs::write(vt1.join("bind"), "1\n").expect("bind1");
        fs::write(vt1.join("name"), "(M) frame buffer device\n").expect("name1");

        let mut ops: LinuxSystemDisplayHandoffOps =
            LinuxSystemDisplayHandoffOps::with_roots(sys, root.join("proc"), root.join("etc"));
        let found: Vec<String> = ops.list_bound_modular_vtconsoles().expect("scan vtcon");
        assert_eq!(found, vec![String::from("vtcon1")]);
        let _ = fs::remove_dir_all(&root);
    }
}
