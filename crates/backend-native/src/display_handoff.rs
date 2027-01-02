//! Safe Single-GPU Handoff teardown, LIFO rollback, and quarantine-aware restore guard
//! (`#![forbid(unsafe_code)]`).
//!
//! Strictly limited to single-GPU hosts (`count_host_pci_display_controllers() == 1`).
//! On multi-GPU hosts (`>= 2` GPUs), [`HostDisplayHandoffGuard::acquire`] fails closed before
//! mutating a single systemd unit, VT console, or kernel module.
//!
//! Teardown order:
//! 0. Verify live host has exactly 1 PCI display controller and record initial GPU driver.
//! 1. Detect and stop the active display manager (`gdm.service`, `sddm.service`, etc.).
//! 2. Stop active NVIDIA background daemons (`nvidia-persistenced.service`, `nvidia-powerd.service`).
//! 3. Wait (bounded timeout) for all `/dev/nvidia*` and `/dev/dri/*` holders to exit; fail closed
//!    without killing user processes if any holder lingers (LIFO `Drop` restores DM automatically).
//! 4. Unbind modular `(M)` VT consoles only (never unbinding `(S) dummy device`).
//! 5. Unbind boot platform framebuffers (`efi-framebuffer`, `simple-framebuffer`, `vesa-framebuffer`).
//! 6. For NVIDIA (`nvidia` / `nvidia_drm`), unload `nvidia_drm` -> `nvidia_modeset` -> `nvidia_uvm`
//!    -> `nvidia_peermem` -> `nvidia` in exact dependency order (with bounded retry for DRM
//!    workqueue drain). Never unloads `snd_hda_intel` (shared with onboard motherboard audio).
//! 7. Mint a sealed [`SingleGpuHandoffToken`] authorizing [`crate::host_driver::HostDriverUnbindGuard`]
//!    to unbind the single `boot_vga == 1` GPU BDF.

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

/// Sealed authorization token proving that [`HostDisplayHandoffGuard`] has verified single-GPU
/// exclusivity and quiesced Host Linux's display stack for `authorized_bdf`.
///
/// Can ONLY be constructed via [`HostDisplayHandoffGuard::authorization_token`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleGpuHandoffToken {
    authorized_bdf: String,
}

impl SingleGpuHandoffToken {
    /// Returns the canonical PCI BDF authorized for `boot_vga == 1` unbind.
    pub fn authorized_bdf(&self) -> &str {
        &self.authorized_bdf
    }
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

/// Abstract OS-effect seam for Single-GPU Handoff (`LinuxSystemDisplayHandoffOps` in live mode;
/// deterministic in-memory fake in unit/integration tests with zero host mutation).
pub trait DisplayHandoffOps: Send {
    fn count_host_pci_display_controllers(&mut self) -> Result<usize, CoreError>;
    fn is_pci_display_controller(&mut self, gpu_bdf: &str) -> Result<bool, CoreError>;
    fn read_gpu_driver_name(&mut self, gpu_bdf: &str) -> Result<Option<String>, CoreError>;
    fn detect_active_display_manager(&mut self) -> Result<Option<String>, CoreError>;
    fn is_unit_active(&mut self, unit: &str) -> Result<bool, CoreError>;
    fn stop_unit(&mut self, unit: &str) -> Result<(), CoreError>;
    fn start_unit(&mut self, unit: &str) -> Result<(), CoreError>;
    fn list_open_gpu_holders(&mut self, gpu_bdf: &str) -> Result<Vec<GpuHolderProcess>, CoreError>;
    fn list_bound_modular_vtconsoles(&mut self) -> Result<Vec<String>, CoreError>;
    fn set_vtconsole_bind(&mut self, vtcon_name: &str, bound: bool) -> Result<(), CoreError>;
    fn unbind_platform_framebuffers(&mut self)
    -> Result<Vec<PlatformFramebufferRecord>, CoreError>;
    fn rebind_platform_framebuffer(
        &mut self,
        record: &PlatformFramebufferRecord,
    ) -> Result<(), CoreError>;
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
    LoadKernelModule(String),
}

/// RAII guard holding Host Linux's display stack quiesced across a Single-GPU Handoff session
/// (including across guest reboots inside the control-plane worker loop).
///
/// Automatically restores every step in LIFO order on [`Self::restore`] or [`Drop`], unless
/// [`Self::disarm`] was called due to partition quarantine (`R43-P0-02`).
pub struct HostDisplayHandoffGuard<O: DisplayHandoffOps = LinuxSystemDisplayHandoffOps> {
    ops: O,
    gpu_bdf: String,
    initial_driver: Option<String>,
    rollback_stack: Vec<RollbackStep>,
    disarmed: bool,
}

impl<O: DisplayHandoffOps> std::fmt::Debug for HostDisplayHandoffGuard<O> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostDisplayHandoffGuard")
            .field("gpu_bdf", &self.gpu_bdf)
            .field("initial_driver", &self.initial_driver)
            .field("rollback_steps", &self.rollback_stack.len())
            .field("disarmed", &self.disarmed)
            .finish()
    }
}

impl<O: DisplayHandoffOps> HostDisplayHandoffGuard<O> {
    /// Quiesces the host display stack for `gpu_bdf` on a single-GPU host.
    ///
    /// If any step fails, all previously completed steps are automatically rolled back in LIFO
    /// order via `Drop` before returning `Err`.
    pub fn acquire(ops: O, gpu_bdf: &str, config: DisplayHandoffConfig) -> Result<Self, CoreError> {
        let mut guard: Self = Self {
            ops,
            gpu_bdf: gpu_bdf.to_string(),
            initial_driver: None,
            rollback_stack: Vec::<RollbackStep>::new(),
            disarmed: false,
        };

        // Step 0: Runtime single-GPU + PCI display class `0x03` invariant check (zero host mutation).
        let gpu_count: usize = guard.ops.count_host_pci_display_controllers()?;
        if gpu_count != 1 {
            return Err(CoreError::InvalidConfig(format!(
                "refusing Single-GPU Handoff for {gpu_bdf}: host exposes {gpu_count} PCI display controllers (handoff strictly requires exactly 1)"
            )));
        }
        if !guard.ops.is_pci_display_controller(gpu_bdf)? {
            return Err(CoreError::InvalidConfig(format!(
                "refusing Single-GPU Handoff for {gpu_bdf}: PCI device is not a display controller (class 0x03)"
            )));
        }
        let initial_driver: Option<String> = guard.ops.read_gpu_driver_name(gpu_bdf)?;
        guard.initial_driver = initial_driver.clone();

        // Step 1: Detect and stop the active display manager (e.g. gdm.service).
        if let Some(dm_unit) = guard.ops.detect_active_display_manager()? {
            eprintln!(
                "[sidekernel-handoff] INFO: stopping host display manager {dm_unit} for {gpu_bdf}"
            );
            guard.ops.stop_unit(&dm_unit)?;
            guard.rollback_stack.push(RollbackStep::StartUnit(dm_unit));
        }

        // Step 2: Stop NVIDIA helper daemons that pin `/dev/nvidiactl` / `/dev/nvidia0`.
        for helper in NVIDIA_HELPER_UNITS {
            if guard.ops.is_unit_active(helper)? {
                eprintln!("[sidekernel-handoff] INFO: stopping NVIDIA helper daemon {helper}");
                guard.ops.stop_unit(helper)?;
                guard
                    .rollback_stack
                    .push(RollbackStep::StartUnit(helper.to_string()));
            }
        }

        // Step 3: Bounded drain of `/dev/nvidia*` and `/dev/dri/*` holders (never kill user PIDs).
        let max_polls: u32 = if config.holder_poll_interval.is_zero() {
            1
        } else {
            let ratio: u128 = config.holder_drain_timeout.as_millis()
                / config.holder_poll_interval.as_millis().max(1);
            (ratio as u32).saturating_add(1)
        };
        let mut lingering: Vec<GpuHolderProcess> = Vec::<GpuHolderProcess>::new();
        for poll_idx in 0..max_polls {
            lingering = guard.ops.list_open_gpu_holders(gpu_bdf)?;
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
                "Single-GPU Handoff aborted: GPU {gpu_bdf} is still held open after {} ms by: {summary}; restoring host display",
                config.holder_drain_timeout.as_millis()
            )));
        }

        // Step 4: Unbind modular `(M)` VT consoles only (never `(S) dummy device`).
        let bound_vtcons: Vec<String> = guard.ops.list_bound_modular_vtconsoles()?;
        for vtcon in bound_vtcons {
            guard.ops.set_vtconsole_bind(&vtcon, false)?;
            guard
                .rollback_stack
                .push(RollbackStep::RebindVtConsole(vtcon));
        }

        // Step 5: Unbind boot platform framebuffers (`efi-framebuffer`, `simple-framebuffer`, etc.).
        let unbound_fbs: Vec<PlatformFramebufferRecord> =
            guard.ops.unbind_platform_framebuffers()?;
        for fb in unbound_fbs {
            guard
                .rollback_stack
                .push(RollbackStep::RebindPlatformFramebuffer(fb));
        }

        // Step 6: NVIDIA-specific ordered kernel module unload (for GSP + fbdev release).
        // `amdgpu` / `xe` / `i915` / `nouveau` detach cleanly via PCI sysfs unbind in
        // `HostDriverUnbindGuard`, and `snd_hda_intel` is NEVER unloaded globally.
        let is_nvidia_stack: bool = initial_driver.as_deref() == Some("nvidia")
            || guard.ops.is_kernel_module_loaded("nvidia")?;
        if is_nvidia_stack {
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
                            "failed to unload NVIDIA module {module} during Single-GPU Handoff"
                        ))
                    }));
                }
                guard
                    .rollback_stack
                    .push(RollbackStep::LoadKernelModule(module.to_string()));
            }
        }

        eprintln!(
            "[sidekernel-handoff] INFO: display stack quiesced cleanly for {gpu_bdf} (initial_driver={:?}, rollback_steps={})",
            guard.initial_driver,
            guard.rollback_stack.len()
        );
        Ok(guard)
    }

    /// Mints the sealed authorization token permitting `HostDriverUnbindGuard` to unbind the
    /// single `boot_vga == 1` GPU BDF.
    pub fn authorization_token(&self) -> SingleGpuHandoffToken {
        SingleGpuHandoffToken {
            authorized_bdf: self.gpu_bdf.clone(),
        }
    }

    /// Disarms automatic host display restoration on Drop (`R43-P0-02`).
    ///
    /// MUST be called if `SK_STOP` or `SK_RELEASE` fails or enters `Quarantined` so SideKernel
    /// never reloads `nvidia` or starts GDM on a wedged/quarantined GPU, preserving host Linux
    /// kernel stability and `sshd` / remote access.
    pub fn disarm(&mut self) {
        eprintln!(
            "[sidekernel-handoff] WARN: disarming HostDisplayHandoffGuard for {} due to partition quarantine — host GPU driver & display manager will NOT be reloaded automatically; SSH remains available for clean reboot",
            self.gpu_bdf
        );
        self.disarmed = true;
        self.rollback_stack.clear();
    }

    /// Returns `true` if the guard was disarmed due to quarantine.
    pub fn is_disarmed(&self) -> bool {
        self.disarmed
    }

    /// Explicitly executes LIFO restoration of kernel modules, framebuffers, VT consoles, helper
    /// daemons, and display manager.
    pub fn restore(&mut self) {
        if self.disarmed {
            self.rollback_stack.clear();
            return;
        }
        let mut reloaded_kms_module: bool = false;
        while let Some(step) = self.rollback_stack.pop() {
            match step {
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
                    // R44-P2-03: When any DRM KMS driver (`nvidia`, `amdgpu`, `xe`, `i915`,
                    // `nouveau`) is already bound or reloaded, let KMS own the display aperture
                    // instead of re-binding legacy `efi-framebuffer` / `simple-framebuffer`.
                    let kms_active: bool = reloaded_kms_module
                        || matches!(
                            self.ops.read_gpu_driver_name(&self.gpu_bdf),
                            Ok(Some(ref d))
                                if matches!(
                                    d.as_str(),
                                    "nvidia" | "amdgpu" | "xe" | "i915" | "nouveau"
                                )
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

    /// Read-only access to the underlying `DisplayHandoffOps` backend.
    pub fn ops(&self) -> &O {
        &self.ops
    }
}

impl DisplayHandoffOps for Box<dyn DisplayHandoffOps> {
    fn count_host_pci_display_controllers(&mut self) -> Result<usize, CoreError> {
        (**self).count_host_pci_display_controllers()
    }
    fn is_pci_display_controller(&mut self, gpu_bdf: &str) -> Result<bool, CoreError> {
        (**self).is_pci_display_controller(gpu_bdf)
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
    fn list_open_gpu_holders(&mut self, gpu_bdf: &str) -> Result<Vec<GpuHolderProcess>, CoreError> {
        (**self).list_open_gpu_holders(gpu_bdf)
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

impl<O: DisplayHandoffOps> Drop for HostDisplayHandoffGuard<O> {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Real Linux system implementation of [`DisplayHandoffOps`].
///
/// Instantiated strictly when `allow_live_hardware && allow_single_gpu_handoff` are both enabled.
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
    fn count_host_pci_display_controllers(&mut self) -> Result<usize, CoreError> {
        let pci_dir: PathBuf = self.sysfs_root.join("bus/pci/devices");
        let entries = fs::read_dir(&pci_dir).map_err(|e: std::io::Error| {
            CoreError::InvalidConfig(format!("failed to read {}: {e}", pci_dir.display()))
        })?;
        let mut count: usize = 0;
        for entry in entries.flatten() {
            let class_raw: String = match fs::read_to_string(entry.path().join("class")) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let class_val: u32 =
                u32::from_str_radix(class_raw.trim().trim_start_matches("0x"), 16).unwrap_or(0);
            let base_class: u32 = (class_val >> 16) & 0xFF;
            if base_class == 0x03 {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    fn is_pci_display_controller(&mut self, gpu_bdf: &str) -> Result<bool, CoreError> {
        let class_path: PathBuf = self
            .sysfs_root
            .join("bus/pci/devices")
            .join(gpu_bdf)
            .join("class");
        let class_raw: String = match fs::read_to_string(&class_path) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };
        let class_val: u32 =
            u32::from_str_radix(class_raw.trim().trim_start_matches("0x"), 16).unwrap_or(0);
        Ok(((class_val >> 16) & 0xFF) == 0x03)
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

    fn list_open_gpu_holders(&mut self, gpu_bdf: &str) -> Result<Vec<GpuHolderProcess>, CoreError> {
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
            if let Some(dev_path) = find_gpu_device_in_pid(&pid_dir, &drm_nodes) {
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

fn matches_gpu_device_path(path: &str, drm_nodes: &BTreeSet<String>) -> bool {
    let clean: &str = path.strip_suffix(" (deleted)").unwrap_or(path);
    if clean.starts_with("/dev/nvidia") {
        return true;
    }
    if drm_nodes.is_empty() {
        return clean.starts_with("/dev/dri/card") || clean.starts_with("/dev/dri/renderD");
    }
    drm_nodes.contains(clean)
}

fn find_gpu_device_in_pid(pid_dir: &Path, drm_nodes: &BTreeSet<String>) -> Option<String> {
    if let Ok(fds) = fs::read_dir(pid_dir.join("fd")) {
        for fd_entry in fds.flatten() {
            if let Ok(target) = fs::read_link(fd_entry.path()) {
                let target_str: String = target.to_string_lossy().to_string();
                if matches_gpu_device_path(&target_str, drm_nodes) {
                    return Some(target_str);
                }
            }
        }
    }
    if let Ok(maps) = fs::read_to_string(pid_dir.join("maps")) {
        for line in maps.lines() {
            if let Some(path) = line.split_whitespace().last()
                && matches_gpu_device_path(path, drm_nodes)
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
    use std::sync::{Arc, Mutex};

    /// Deterministic fake `DisplayHandoffOps` recording every call with zero host mutation.
    #[derive(Debug, Clone)]
    pub struct FakeDisplayHandoffOps {
        pub gpu_count: usize,
        pub is_display_controller: bool,
        pub gpu_driver: Option<String>,
        pub active_dm: Option<String>,
        pub active_units: BTreeSet<String>,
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
                gpu_count: 1,
                is_display_controller: true,
                gpu_driver: Some(String::from("nvidia")),
                active_dm: Some(String::from("gdm.service")),
                active_units,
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
        fn count_host_pci_display_controllers(&mut self) -> Result<usize, CoreError> {
            Ok(self.gpu_count)
        }

        fn is_pci_display_controller(&mut self, _gpu_bdf: &str) -> Result<bool, CoreError> {
            Ok(self.is_display_controller)
        }

        fn read_gpu_driver_name(&mut self, _gpu_bdf: &str) -> Result<Option<String>, CoreError> {
            Ok(self.gpu_driver.clone())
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

        fn list_open_gpu_holders(
            &mut self,
            _gpu_bdf: &str,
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
            self.push_event(format!("unload_mod:{module}"));
            Ok(())
        }

        fn load_kernel_module(&mut self, module: &str) -> Result<(), CoreError> {
            self.loaded_modules.insert(module.to_string());
            self.push_event(format!("load_mod:{module}"));
            Ok(())
        }

        fn sleep(&mut self, _duration: Duration) {}
    }

    #[test]
    fn nvidia_single_gpu_teardown_and_lifo_restore_transcript() {
        let fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        {
            let guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
                HostDisplayHandoffGuard::acquire(
                    fake,
                    "0000:01:00.0",
                    FakeDisplayHandoffOps::fast_config(),
                )
                .expect("single-GPU NVIDIA handoff should succeed");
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
                "unload_mod:nvidia_drm",
                "unload_mod:nvidia_modeset",
                "unload_mod:nvidia_uvm",
                "unload_mod:nvidia",
                // LIFO restore: nvidia -> nvidia_uvm -> nvidia_modeset -> nvidia_drm
                // (efi-framebuffer skipped because nvidia_drm KMS reloaded cleanly!)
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
    fn amdgpu_single_gpu_skips_nvidia_module_unload_and_skips_legacy_fb_when_kms_bound() {
        // When `amdgpu` is already rebound by HostDriverUnbindGuard before restore(), legacy
        // `efi-framebuffer` is skipped so it never collides with KMS (`R44-P2-03`).
        let mut fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake.gpu_driver = Some(String::from("amdgpu"));
        fake.active_units.remove("nvidia-persistenced.service");
        fake.loaded_modules.clear();
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        {
            let _guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
                HostDisplayHandoffGuard::acquire(
                    fake,
                    "0000:03:00.0",
                    FakeDisplayHandoffOps::fast_config(),
                )
                .expect("amdgpu single-GPU handoff");
        }
        let log: Vec<String> = events.lock().expect("lock").clone();
        assert_eq!(
            log,
            vec![
                "stop_unit:gdm.service",
                "vtcon:vtcon1:0",
                "unbind_fb:efi-framebuffer:efi-framebuffer.0",
                "vtcon:vtcon1:1",
                "start_unit:gdm.service",
            ]
        );

        // When no KMS driver is bound on restore (e.g. driverless rollback), legacy fb rebinds.
        let mut fake_unbound: FakeDisplayHandoffOps =
            FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake_unbound.gpu_driver = None;
        fake_unbound
            .active_units
            .remove("nvidia-persistenced.service");
        fake_unbound.loaded_modules.clear();
        let events_unbound: Arc<Mutex<Vec<String>>> = Arc::clone(&fake_unbound.events);
        {
            let _guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
                HostDisplayHandoffGuard::acquire(
                    fake_unbound,
                    "0000:03:00.0",
                    FakeDisplayHandoffOps::fast_config(),
                )
                .expect("driverless single-GPU handoff");
        }
        assert!(
            events_unbound
                .lock()
                .expect("lock")
                .contains(&String::from("rebind_fb:efi-framebuffer:efi-framebuffer.0"))
        );
    }

    #[test]
    fn rejects_non_display_bdf_before_stopping_display_manager() {
        let mut fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake.is_display_controller = false;
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        let err: CoreError = HostDisplayHandoffGuard::acquire(
            fake,
            "0000:01:00.1",
            FakeDisplayHandoffOps::fast_config(),
        )
        .expect_err("non-display BDF must be rejected before Step 1");
        assert!(err.to_string().contains("display controller"));
        assert!(events.lock().expect("lock").is_empty());

        // Also verify ` (deleted)` normalization on `/proc/<pid>/fd` paths (`R44-P1-01`).
        let drm: BTreeSet<String> = [String::from("/dev/dri/card0")].into_iter().collect();
        assert!(matches_gpu_device_path("/dev/nvidia0 (deleted)", &drm));
        assert!(matches_gpu_device_path("/dev/dri/card0 (deleted)", &drm));
    }

    #[test]
    fn rejects_multi_gpu_host_before_mutating_anything() {
        let mut fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake.gpu_count = 2;
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        let err: CoreError = HostDisplayHandoffGuard::acquire(
            fake,
            "0000:01:00.0",
            FakeDisplayHandoffOps::fast_config(),
        )
        .expect_err("2-GPU host must refuse Single-GPU Handoff");
        assert!(err.to_string().contains("2 PCI display controllers"));
        assert!(events.lock().expect("lock").is_empty());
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
    fn rolls_back_partially_unloaded_nvidia_modules_and_restarts_gdm_on_modprobe_failure() {
        let mut fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake.fail_unload_module = Some(String::from("nvidia_modeset"));
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        let err: CoreError = HostDisplayHandoffGuard::acquire(
            fake,
            "0000:01:00.0",
            FakeDisplayHandoffOps::fast_config(),
        )
        .expect_err("modprobe failure must abort and rollback");
        assert!(err.to_string().contains("nvidia_modeset"));
        let log: Vec<String> = events.lock().expect("lock").clone();
        assert_eq!(
            log.last().map(String::as_str),
            Some("start_unit:gdm.service")
        );
        assert!(log.contains(&String::from("load_mod:nvidia_drm")));
        assert!(log.contains(&String::from("vtcon:vtcon1:1")));
    }

    #[test]
    fn quarantine_disarm_suppresses_nvidia_reload_and_gdm_restart() {
        let fake: FakeDisplayHandoffOps = FakeDisplayHandoffOps::arch_nvidia_workstation();
        let events: Arc<Mutex<Vec<String>>> = Arc::clone(&fake.events);
        {
            let mut guard: HostDisplayHandoffGuard<FakeDisplayHandoffOps> =
                HostDisplayHandoffGuard::acquire(
                    fake,
                    "0000:01:00.0",
                    FakeDisplayHandoffOps::fast_config(),
                )
                .expect("acquire");
            guard.disarm();
            assert!(guard.is_disarmed());
        }
        let log: Vec<String> = events.lock().expect("lock").clone();
        assert!(!log.iter().any(|e: &String| e.starts_with("load_mod:")));
        assert!(!log.iter().any(|e: &String| e.starts_with("start_unit:")));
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
