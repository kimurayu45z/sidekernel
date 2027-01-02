//! Safe pre-launch host Linux driver unbind & RAII post-release rebind guard (`#![forbid(unsafe_code)]`).
//!
//! Ensures Host Linux CPU 0 drivers (`nvme`, `xhci_hcd`, `nvidia`, `nouveau`, `snd_hda_intel`,
//! `bochs-drm`, `tpm_crb`) never contend with a concurrently running bare-metal second OS on
//! leased PCIe endpoints or TPM 2.0 CRB MMIO.
//!
//! Hard host-protection invariants:
//! - Refuses unconditionally to unbind any PCI display device with `boot_vga == 1` (host primary GPU).
//! - Refuses unconditionally to unbind any PCI storage controller owning a mounted filesystem
//!   (`/proc/mounts`), active swap (`/proc/swaps`), or any device-mapper/LUKS/LVM/MD-RAID holder
//!   (`/sys/block/<blk>/holders` or `/sys/block/<blk>/<part>/holders`) (`R33-P0-01`).
//! - Records every unbound `(driver_dir, device_id)` in a LIFO RAII guard so drivers are
//!   best-effort rebound strictly AFTER `SK_RELEASE` returns hardware ownership to Host Linux.
//! - Must be explicitly disarmed via [`HostDriverUnbindGuard::disarm`] if `SK_STOP` or `SK_RELEASE`
//!   fails or enters `Quarantined`, so host drivers (especially `tpm_crb`) are NEVER rebound while
//!   a quarantined guest CPU could still access device MMIO (`R33-P1-02`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use sidekernel_core::CoreError;
use sidekernel_partition::PartitionPlan;

use crate::display_handoff::SingleGpuHandoffToken;

/// Policy controlling whether `HostDriverUnbindGuard` may unbind a `boot_vga == 1` display GPU.
#[derive(Debug, Clone, Copy)]
pub enum PrimaryGpuPolicy<'a> {
    /// Default multi-GPU policy: unconditionally refuse to unbind `boot_vga == 1`.
    Forbid,
    /// Single-GPU Handoff policy: permit unbinding ONLY the exact BDF authorized by a live
    /// [`crate::display_handoff::HostDisplayHandoffGuard`].
    AuthorizedSingleGpu(&'a SingleGpuHandoffToken),
}

/// One host Linux driver binding detached prior to `SK_ADD_PCI` / TPM CRB lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnboundDriverRecord {
    /// Sysfs driver directory containing `bind` / `unbind` control files.
    pub driver_dir: PathBuf,
    /// Exact device identifier written to `unbind` and `bind` (e.g. `"0000:01:00.0"` or `"MSFT0101:00"`).
    pub device_id: String,
}

/// RAII guard holding detached host Linux drivers for the lifetime of an active live partition.
///
/// Dropping this guard attempts best-effort LIFO rebind of every recorded device back to its
/// previous host Linux driver unless [`Self::disarm`] was called due to quarantine.
#[derive(Debug, Default)]
pub struct HostDriverUnbindGuard {
    unbound: Vec<UnboundDriverRecord>,
    disarmed: bool,
}

impl HostDriverUnbindGuard {
    /// Creates an empty no-op guard (used for offline simulated sessions).
    pub fn empty() -> Self {
        Self {
            unbound: Vec::<UnboundDriverRecord>::new(),
            disarmed: false,
        }
    }

    /// Safely unbinds host Linux drivers from all PCI endpoints and (if leased) TPM 2.0 CRB
    /// referenced by `plan`, enforcing `boot_vga` (`Forbid`), `/proc/mounts`, `/proc/swaps`, and
    /// sysfs `holders` (LUKS/LVM/dm-crypt/MD-RAID) protections (`R33-P0-01`).
    pub fn acquire_for_plan(plan: &PartitionPlan) -> Result<Self, CoreError> {
        Self::acquire_for_plan_with_policy(plan, PrimaryGpuPolicy::Forbid)
    }

    /// Policy-aware variant permitting `boot_vga == 1` unbind strictly when an active
    /// [`SingleGpuHandoffToken`] authorizes that exact BDF.
    pub fn acquire_for_plan_with_policy(
        plan: &PartitionPlan,
        primary_gpu_policy: PrimaryGpuPolicy<'_>,
    ) -> Result<Self, CoreError> {
        Self::acquire_for_plan_in_with_policy(
            Path::new("/sys"),
            Path::new("/proc/mounts"),
            Path::new("/proc/swaps"),
            plan,
            primary_gpu_policy,
        )
    }

    /// Testable sysfs/proc-root variant of [`Self::acquire_for_plan`] (`PrimaryGpuPolicy::Forbid`).
    pub fn acquire_for_plan_in(
        sysfs_root: &Path,
        proc_mounts_path: &Path,
        proc_swaps_path: &Path,
        plan: &PartitionPlan,
    ) -> Result<Self, CoreError> {
        Self::acquire_for_plan_in_with_policy(
            sysfs_root,
            proc_mounts_path,
            proc_swaps_path,
            plan,
            PrimaryGpuPolicy::Forbid,
        )
    }

    /// Testable sysfs/proc-root variant of [`Self::acquire_for_plan_with_policy`].
    pub fn acquire_for_plan_in_with_policy(
        sysfs_root: &Path,
        proc_mounts_path: &Path,
        proc_swaps_path: &Path,
        plan: &PartitionPlan,
        primary_gpu_policy: PrimaryGpuPolicy<'_>,
    ) -> Result<Self, CoreError> {
        let mut active_dev_nodes: BTreeSet<String> = fs::read_to_string(proc_mounts_path)
            .map(|raw: String| parse_active_dev_nodes(&raw, false))
            .unwrap_or_default();
        if let Ok(swaps_raw) = fs::read_to_string(proc_swaps_path) {
            active_dev_nodes.extend(parse_active_dev_nodes(&swaps_raw, true));
        }

        let mut guard: Self = Self::empty();

        // 1. Pre-flight safety audit across ALL leased PCI devices before mutating a single binding!
        let mut canonical_bdfs: Vec<String> = Vec::<String>::with_capacity(plan.devices.len());
        for dev in &plan.devices {
            let bdf: String = format!(
                "{:04x}:{:02x}:{:02x}.{}",
                dev.segment,
                dev.bus,
                dev.devfn >> 3,
                dev.devfn & 0x7
            );
            let dev_dir: PathBuf = sysfs_root.join("bus/pci/devices").join(&bdf);

            // Hard guard #1: never unbind the host's primary boot VGA display unless an active
            // `HostDisplayHandoffGuard` minted a matching `SingleGpuHandoffToken` for this BDF!
            if let Ok(boot_vga) = fs::read_to_string(dev_dir.join("boot_vga"))
                && boot_vga.trim() == "1"
            {
                let authorized: bool = match primary_gpu_policy {
                    PrimaryGpuPolicy::Forbid => false,
                    PrimaryGpuPolicy::AuthorizedSingleGpu(tok) => {
                        tok.authorized_bdf().eq_ignore_ascii_case(&bdf)
                    }
                };
                if !authorized {
                    return Err(CoreError::InvalidConfig(format!(
                        "refusing to unbind host primary boot_vga GPU {bdf}"
                    )));
                }
            }

            // Hard guard #2: never unbind a PCI storage controller hosting mounted partitions,
            // active swap, or LUKS/LVM/dm-crypt/MD-RAID holders (`R33-P0-01`)!
            if let Some(reason) = find_busy_block_child_for_pci(sysfs_root, &bdf, &active_dev_nodes)
            {
                return Err(CoreError::InvalidConfig(format!(
                    "refusing to unbind PCI storage device {bdf}: {reason}"
                )));
            }

            canonical_bdfs.push(bdf);
        }

        // 2. Detach bound PCI host drivers.
        for bdf in &canonical_bdfs {
            let dev_dir: PathBuf = sysfs_root.join("bus/pci/devices").join(bdf);
            let drv_link: PathBuf = dev_dir.join("driver");
            if !drv_link.exists() {
                continue;
            }
            let driver_dir: PathBuf = resolve_driver_dir(sysfs_root, &drv_link, "pci")?;
            let unbind_path: PathBuf = driver_dir.join("unbind");
            if unbind_path.exists() {
                fs::write(&unbind_path, bdf.as_bytes()).map_err(|e: std::io::Error| {
                    CoreError::InvalidConfig(format!(
                        "failed to unbind host PCI driver at {} for {bdf}: {e}",
                        unbind_path.display()
                    ))
                })?;
                guard.unbound.push(UnboundDriverRecord {
                    driver_dir,
                    device_id: bdf.clone(),
                });
            }
        }

        // 3. Detach ALL host TPM drivers (e.g. Linux 6.12+/6.13+ `tpm_crb_acpi`, `tpm_crb`,
        //    `tpm_tis`) dynamically via `/sys/class/tpm/tpm*` and fail closed if any bound host
        //    TPM driver cannot be cleanly detached (`R41-P0-03`).
        if plan.tpm.is_some() {
            let mut unbound_tpm_pairs: BTreeSet<(PathBuf, String)> =
                BTreeSet::<(PathBuf, String)>::new();

            let class_tpm_dir: PathBuf = sysfs_root.join("class/tpm");
            if let Ok(entries) = fs::read_dir(&class_tpm_dir) {
                let mut tpm_names: Vec<String> = entries
                    .flatten()
                    .map(|e: fs::DirEntry| e.file_name().to_string_lossy().to_string())
                    .filter(|n: &String| n.starts_with("tpm"))
                    .collect();
                tpm_names.sort();

                for tpm_name in tpm_names {
                    let dev_link: PathBuf = class_tpm_dir.join(&tpm_name).join("device");
                    let drv_link: PathBuf = dev_link.join("driver");
                    if !drv_link.exists() {
                        continue;
                    }
                    let dev_canon: PathBuf = fs::canonicalize(&dev_link)
                        .or_else(|_| fs::read_link(&dev_link))
                        .map_err(|e: std::io::Error| {
                            CoreError::InvalidConfig(format!(
                                "failed to resolve TPM device symlink {} for {tpm_name}: {e}",
                                dev_link.display()
                            ))
                        })?;
                    let dev_id: String = dev_canon
                        .file_name()
                        .and_then(|s: &std::ffi::OsStr| s.to_str())
                        .ok_or_else(|| {
                            CoreError::InvalidConfig(format!(
                                "invalid TPM device path {}",
                                dev_canon.display()
                            ))
                        })?
                        .to_string();
                    let drv_dir: PathBuf = resolve_tpm_driver_dir(sysfs_root, &drv_link)?;
                    let unbind_path: PathBuf = drv_dir.join("unbind");
                    if !unbind_path.exists() {
                        return Err(CoreError::InvalidConfig(format!(
                            "host TPM {tpm_name} ({dev_id}) is bound to {} which exposes no sysfs unbind control; refusing concurrent TPM MMIO access",
                            drv_dir.display()
                        )));
                    }
                    if unbound_tpm_pairs.insert((drv_dir.clone(), dev_id.clone())) {
                        fs::write(&unbind_path, dev_id.as_bytes()).map_err(
                            |e: std::io::Error| {
                                CoreError::InvalidConfig(format!(
                                    "failed to unbind host TPM driver for {dev_id} at {}: {e}",
                                    unbind_path.display()
                                ))
                            },
                        )?;
                        guard.unbound.push(UnboundDriverRecord {
                            driver_dir: drv_dir,
                            device_id: dev_id,
                        });
                    }
                }
            }

            // Legacy / synthetic fallback scan for direct bus driver directories without class/tpm.
            let tpm_driver_dirs: [PathBuf; 4] = [
                sysfs_root.join("bus/acpi/drivers/tpm_crb"),
                sysfs_root.join("bus/platform/drivers/tpm_crb"),
                sysfs_root.join("bus/platform/drivers/tpm_crb_acpi"),
                sysfs_root.join("bus/acpi/drivers/tpm_crb_acpi"),
            ];
            for drv_dir in tpm_driver_dirs {
                let unbind_path: PathBuf = drv_dir.join("unbind");
                if !drv_dir.is_dir() || !unbind_path.exists() {
                    continue;
                }
                let Ok(entries) = fs::read_dir(&drv_dir) else {
                    continue;
                };
                let mut dev_ids: Vec<String> = Vec::<String>::new();
                for entry in entries.flatten() {
                    let name: String = entry.file_name().to_string_lossy().to_string();
                    if name.starts_with("MSFT0101:") {
                        dev_ids.push(name);
                    }
                }
                dev_ids.sort();
                let canon_drv: PathBuf = fs::canonicalize(&drv_dir).unwrap_or(drv_dir);
                for dev_id in dev_ids {
                    if unbound_tpm_pairs.insert((canon_drv.clone(), dev_id.clone())) {
                        fs::write(&unbind_path, dev_id.as_bytes()).map_err(
                            |e: std::io::Error| {
                                CoreError::InvalidConfig(format!(
                                    "failed to unbind host TPM driver device {dev_id} at {}: {e}",
                                    unbind_path.display()
                                ))
                            },
                        )?;
                        guard.unbound.push(UnboundDriverRecord {
                            driver_dir: canon_drv.clone(),
                            device_id: dev_id,
                        });
                    }
                }
            }
        }

        Ok(guard)
    }

    /// Returns the list of currently detached host driver bindings.
    pub fn unbound_records(&self) -> &[UnboundDriverRecord] {
        &self.unbound
    }

    /// Disarms automatic rebinding on Drop (`R33-P1-02`).
    ///
    /// MUST be called if `SK_STOP` or `SK_RELEASE` fails or enters `SessionState::Quarantined` so
    /// host drivers (especially `tpm_crb`) are never rebound while a quarantined guest CPU may
    /// still hold device MMIO mappings.
    pub fn disarm(&mut self) {
        self.disarmed = true;
        self.unbound.clear();
    }

    /// Returns `true` if this guard was disarmed due to partition stop/release failure or quarantine.
    pub fn is_disarmed(&self) -> bool {
        self.disarmed
    }

    /// Explicitly attempts LIFO rebind of all detached host drivers and empties the guard.
    pub fn rebind_all(&mut self) {
        while let Some(rec) = self.unbound.pop() {
            let bind_path: PathBuf = rec.driver_dir.join("bind");
            if !bind_path.exists() {
                continue;
            }
            let _ = fs::write(&bind_path, rec.device_id.as_bytes());
        }
    }
}

impl Drop for HostDriverUnbindGuard {
    fn drop(&mut self) {
        self.rebind_all();
    }
}

fn resolve_tpm_driver_dir(sysfs_root: &Path, drv_link: &Path) -> Result<PathBuf, CoreError> {
    if let Ok(canon) = fs::canonicalize(drv_link) {
        return Ok(canon);
    }
    let link_target: PathBuf = fs::read_link(drv_link).map_err(|e: std::io::Error| {
        CoreError::InvalidConfig(format!(
            "failed to read TPM driver symlink {}: {e}",
            drv_link.display()
        ))
    })?;
    let drv_name: &str = link_target
        .file_name()
        .and_then(|s: &std::ffi::OsStr| s.to_str())
        .ok_or_else(|| {
            CoreError::InvalidConfig(format!(
                "invalid TPM driver symlink target {}",
                link_target.display()
            ))
        })?;
    let platform_dir: PathBuf = sysfs_root.join("bus/platform/drivers").join(drv_name);
    if platform_dir.is_dir() {
        return Ok(platform_dir);
    }
    Ok(sysfs_root.join("bus/acpi/drivers").join(drv_name))
}

fn resolve_driver_dir(
    sysfs_root: &Path,
    drv_link: &Path,
    bus_name: &str,
) -> Result<PathBuf, CoreError> {
    if let Ok(canon) = fs::canonicalize(drv_link) {
        return Ok(canon);
    }
    let link_target: PathBuf = fs::read_link(drv_link).map_err(|e: std::io::Error| {
        CoreError::InvalidConfig(format!(
            "failed to read driver symlink {}: {e}",
            drv_link.display()
        ))
    })?;
    let drv_name: &str = link_target
        .file_name()
        .and_then(|s: &std::ffi::OsStr| s.to_str())
        .ok_or_else(|| {
            CoreError::InvalidConfig(format!(
                "invalid driver symlink target {}",
                link_target.display()
            ))
        })?;
    Ok(sysfs_root
        .join("bus")
        .join(bus_name)
        .join("drivers")
        .join(drv_name))
}

/// Parses `/proc/mounts` or `/proc/swaps` lines into active `/dev/...` block device paths,
/// canonicalizing symlinks (`/dev/disk/by-uuid/...`, `/dev/mapper/...`) when resolvable (`R33-P0-01`).
pub fn parse_active_dev_nodes(proc_content: &str, skip_header: bool) -> BTreeSet<String> {
    let mut nodes: BTreeSet<String> = BTreeSet::<String>::new();
    let lines = proc_content.lines().skip(if skip_header { 1 } else { 0 });
    for line in lines {
        let Some(dev) = line.split_whitespace().next() else {
            continue;
        };
        if !dev.starts_with("/dev/") {
            continue;
        }
        nodes.insert(dev.to_string());
        if let Ok(canon) = fs::canonicalize(dev)
            && let Some(canon_str) = canon.to_str()
            && canon_str.starts_with("/dev/")
        {
            nodes.insert(canon_str.to_string());
        }
    }
    nodes
}

/// Collision-safe check whether `dev_path` (`/dev/nvme0n1p2`, `/dev/sda1`) belongs to whole disk
/// `blk_name` (`nvme0n1`, `sda`), without false-positiving `nvme0n10` or `sdaa` (`R33-P0-01`).
pub fn dev_path_belongs_to_disk(dev_path: &str, blk_name: &str) -> bool {
    let Some(leaf) = dev_path.strip_prefix("/dev/") else {
        return false;
    };
    if leaf == blk_name {
        return true;
    }
    let Some(suffix) = leaf.strip_prefix(blk_name) else {
        return false;
    };
    if suffix.is_empty() {
        return true;
    }
    if blk_name.ends_with(|c: char| c.is_ascii_digit()) {
        // `nvme0n1` -> partition must be `p<digits>` (NOT `nvme0n10`)!
        let Some(part_digits) = suffix.strip_prefix('p') else {
            return false;
        };
        !part_digits.is_empty() && part_digits.chars().all(|c: char| c.is_ascii_digit())
    } else {
        // `sda` -> partition must be `<digits>` (NOT `sdaa`)!
        suffix.chars().all(|c: char| c.is_ascii_digit())
    }
}

fn dir_has_entries(path: &Path) -> bool {
    fs::read_dir(path)
        .ok()
        .and_then(|mut it: fs::ReadDir| it.next())
        .is_some()
}

/// Checks if a block device or any of its partition subdirectories has active sysfs `holders`
/// (LUKS `dm-crypt`, LVM, `dm-verity`, MD-RAID, `bcache`) (`R33-P0-01`).
fn block_has_active_holders(blk_dir: &Path, blk_name: &str) -> bool {
    if dir_has_entries(&blk_dir.join("holders")) {
        return true;
    }
    let Ok(entries) = fs::read_dir(blk_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let part_name: String = entry.file_name().to_string_lossy().to_string();
        let fake_dev: String = format!("/dev/{part_name}");
        if part_name != blk_name
            && dev_path_belongs_to_disk(&fake_dev, blk_name)
            && dir_has_entries(&entry.path().join("holders"))
        {
            return true;
        }
    }
    false
}

fn find_busy_block_child_for_pci(
    sysfs_root: &Path,
    canonical_bdf: &str,
    active_dev_nodes: &BTreeSet<String>,
) -> Option<String> {
    let block_dir: PathBuf = sysfs_root.join("block");
    let Ok(entries) = fs::read_dir(&block_dir) else {
        return None;
    };
    let needle: String = format!("/{canonical_bdf}/");
    let suffix: String = format!("/{canonical_bdf}");
    for entry in entries.flatten() {
        let blk_name: String = entry.file_name().to_string_lossy().to_string();
        let entry_path: PathBuf = entry.path();
        let resolved: PathBuf = fs::canonicalize(&entry_path)
            .or_else(|_| fs::read_link(&entry_path))
            .unwrap_or_else(|_| entry_path.clone());
        let target: String = resolved.to_string_lossy().to_string();
        if !target.contains(&needle) && !target.ends_with(&suffix) {
            continue;
        }

        // Check #1: Active device-mapper / LUKS / LVM / MD-RAID holders on disk or partitions.
        if block_has_active_holders(&resolved, &blk_name) {
            return Some(format!(
                "block device '{blk_name}' has active LUKS/LVM/RAID/dm holders"
            ));
        }

        // Check #2: Mounted filesystems (/proc/mounts) or active swap (/proc/swaps).
        for dev_path in active_dev_nodes {
            if dev_path_belongs_to_disk(dev_path, &blk_name) {
                return Some(format!(
                    "block device '{blk_name}' has active mount/swap ({dev_path})"
                ));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::os::unix::fs::symlink;

    use sidekernel_partition::{
        ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, PartitionCpu,
        PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
        PrivateMemoryLayout, TimerPolicy, Tpm2Interface,
    };

    use super::*;

    fn test_plan(bdf: (u16, u8, u8), with_tpm: bool) -> PartitionPlan {
        let mut counts: HashMap<(u32, u32), u32> = HashMap::<(u32, u32), u32>::new();
        counts.insert((0, 1), 1);
        PartitionPlanBuilder {
            bsp_apic_id: 1,
            cpus: vec![PartitionCpu {
                linux_cpu_id: 1,
                apic_id: 1,
                acpi_uid: 0,
                package_id: 0,
                core_id: 1,
            }],
            host_core_thread_counts: counts,
            ram: vec![
                PhysicalRange::new(0x4000_0000, 0x1000_0000, MemoryKind::UsableRam).expect("ram"),
            ],
            low_memory: vec![
                PhysicalRange::new(0x1_0000, 0x4_0000, MemoryKind::LowConventionalRam)
                    .expect("low"),
            ],
            acpi_reclaim: PhysicalRange::new(0x5F00_0000, 0x8_0000, MemoryKind::AcpiReclaim)
                .expect("acpi"),
            pci_roots: vec![PciRootBridge {
                segment: bdf.0,
                start_bus: bdf.1,
                end_bus: bdf.1,
                acpi_uid: 1,
                ecam_base_bus0: 0xB000_0000,
                osc_granted_control_mask: 0x15,
                mmio_windows: vec![PciApertureWindow {
                    base: 0xFE60_0000,
                    length: 0x0020_0000,
                    space: MemorySpaceKind::Mem32,
                }],
            }],
            devices: vec![PciLease {
                segment: bdf.0,
                bus: bdf.1,
                devfn: bdf.2,
                iommu_group: 5,
                class_code: Some(0x010802),
                bars: vec![DeviceBar {
                    base: 0xFE60_0000,
                    length: 0x4000,
                    space: MemorySpaceKind::Mem32,
                }],
            }],
            dma_ranges: vec![
                PhysicalRange::new(0x4000_0000, 0x1000_0000, MemoryKind::UsableRam).expect("dma"),
            ],
            timer: TimerPolicy::default(),
            tpm: with_tpm.then_some(Tpm2Interface {
                control_area_address: 0xFED4_0040,
                start_method: 7,
                mmio_base: 0xFED4_0000,
                mmio_length: 0x5000,
            }),
            private_memory: Some(PrivateMemoryLayout {
                epoch: 1,
                clock: Some(ClockMemoryLayout {
                    acpi_snapshot_phys: 0x5F10_0000,
                    acpi_mailbox_phys: 0x5F10_1000,
                    uefi_snapshot_phys: 0x5F10_2000,
                    uefi_mailbox_phys: 0x5F10_3000,
                }),
                display: None,
                reset_mailbox_phys: Some(0x5F10_4000),
                nvram_store_phys: None,
                smbios3_table_phys: None,
                phantom_ioapic_phys: None,
            }),
            direct_physical_msi: true,
        }
        .build()
        .expect("plan")
    }

    #[test]
    fn unbinds_rebinds_and_disarms_cleanly() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-hostdrv-ok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sys: PathBuf = root.join("sys");
        let pci_dev: PathBuf = sys.join("bus/pci/devices/0000:01:00.0");
        let nvme_drv: PathBuf = sys.join("bus/pci/drivers/nvme");
        let tpm_drv: PathBuf = sys.join("bus/acpi/drivers/tpm_crb");
        fs::create_dir_all(&pci_dev).expect("mkdir pci");
        fs::create_dir_all(&nvme_drv).expect("mkdir nvme");
        fs::create_dir_all(&tpm_drv).expect("mkdir tpm");
        fs::write(pci_dev.join("boot_vga"), "0\n").expect("boot_vga");
        fs::write(nvme_drv.join("unbind"), "").expect("unbind");
        fs::write(nvme_drv.join("bind"), "").expect("bind");
        symlink(&nvme_drv, pci_dev.join("driver")).expect("symlink drv");

        fs::write(tpm_drv.join("unbind"), "").expect("tpm unbind");
        fs::write(tpm_drv.join("bind"), "").expect("tpm bind");
        fs::create_dir_all(tpm_drv.join("MSFT0101:00")).expect("tpm dev");

        let mounts: PathBuf = root.join("mounts");
        let swaps: PathBuf = root.join("swaps");
        fs::write(&mounts, "/dev/nvme1n1p2 / ext4 rw 0 0\n").expect("mounts");
        fs::write(&swaps, "Filename\tType\tSize\tUsed\tPriority\n").expect("swaps");

        let plan: PartitionPlan = test_plan((0, 1, 0), true);
        {
            let guard: HostDriverUnbindGuard =
                HostDriverUnbindGuard::acquire_for_plan_in(&sys, &mounts, &swaps, &plan)
                    .expect("acquire guard");
            assert_eq!(guard.unbound_records().len(), 2);
            assert_eq!(
                fs::read_to_string(nvme_drv.join("unbind")).expect("read unbind"),
                "0000:01:00.0"
            );
            assert_eq!(
                fs::read_to_string(tpm_drv.join("unbind")).expect("read tpm unbind"),
                "MSFT0101:00"
            );
        }
        // Dropping armed guard rebinds both drivers back!
        assert_eq!(
            fs::read_to_string(nvme_drv.join("bind")).expect("read bind"),
            "0000:01:00.0"
        );
        assert_eq!(
            fs::read_to_string(tpm_drv.join("bind")).expect("read tpm bind"),
            "MSFT0101:00"
        );

        // R33-P1-02: Disarmed guard MUST NOT rebind on Drop (quarantine safety)!
        fs::write(nvme_drv.join("bind"), "").expect("clear bind");
        fs::write(tpm_drv.join("bind"), "").expect("clear tpm bind");
        {
            let mut guard: HostDriverUnbindGuard =
                HostDriverUnbindGuard::acquire_for_plan_in(&sys, &mounts, &swaps, &plan)
                    .expect("acquire guard 2");
            guard.disarm();
        }
        assert_eq!(
            fs::read_to_string(nvme_drv.join("bind")).expect("read bind 2"),
            ""
        );
        assert_eq!(
            fs::read_to_string(tpm_drv.join("bind")).expect("read tpm bind 2"),
            ""
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_boot_vga_mounted_luks_holders_and_active_swap() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-hostdrv-deny-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sys: PathBuf = root.join("sys");
        let gpu_dev: PathBuf = sys.join("bus/pci/devices/0000:02:00.0");
        fs::create_dir_all(&gpu_dev).expect("mkdir gpu");
        fs::write(gpu_dev.join("boot_vga"), "1\n").expect("boot_vga 1");

        let mounts: PathBuf = root.join("mounts");
        let swaps: PathBuf = root.join("swaps");
        fs::write(&mounts, "/dev/mapper/cryptroot / btrfs rw 0 0\n").expect("mounts");
        fs::write(&swaps, "Filename\tType\tSize\tUsed\tPriority\n").expect("swaps");

        let gpu_plan: PartitionPlan = test_plan((0, 2, 0), false);
        let err_gpu: CoreError =
            HostDriverUnbindGuard::acquire_for_plan_in(&sys, &mounts, &swaps, &gpu_plan)
                .expect_err("must reject boot_vga GPU");
        assert!(err_gpu.to_string().contains("boot_vga"));

        // Mismatched PrimaryGpuHandoffToken must STILL reject boot_vga=1.
        let mut fake_wrong: crate::display_handoff::tests::FakeDisplayHandoffOps =
            crate::display_handoff::tests::FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake_wrong.loaded_modules.clear();
        let wrong_guard = crate::display_handoff::HostDisplayHandoffGuard::acquire(
            fake_wrong,
            "0000:01:00.0",
            &[],
            crate::display_handoff::tests::FakeDisplayHandoffOps::fast_config(),
        )
        .expect("wrong token guard");
        let wrong_tok = wrong_guard.authorization_token();
        assert!(
            HostDriverUnbindGuard::acquire_for_plan_in_with_policy(
                &sys,
                &mounts,
                &swaps,
                &gpu_plan,
                PrimaryGpuPolicy::AuthorizedSingleGpu(&wrong_tok),
            )
            .is_err()
        );
        drop(wrong_guard);

        // Matching PrimaryGpuHandoffToken for 0000:02:00.0 authorizes unbind cleanly.
        let mut fake_ok: crate::display_handoff::tests::FakeDisplayHandoffOps =
            crate::display_handoff::tests::FakeDisplayHandoffOps::arch_nvidia_workstation();
        fake_ok.controllers[0].bdf = String::from("0000:02:00.0");
        fake_ok.loaded_modules.clear();
        let ok_guard = crate::display_handoff::HostDisplayHandoffGuard::acquire(
            fake_ok,
            "0000:02:00.0",
            &[],
            crate::display_handoff::tests::FakeDisplayHandoffOps::fast_config(),
        )
        .expect("matching token guard");
        let ok_tok = ok_guard.authorization_token();
        let drv_guard = HostDriverUnbindGuard::acquire_for_plan_in_with_policy(
            &sys,
            &mounts,
            &swaps,
            &gpu_plan,
            PrimaryGpuPolicy::AuthorizedSingleGpu(&ok_tok),
        )
        .expect("matching token must authorize boot_vga=1 unbind");
        drop(drv_guard);
        drop(ok_guard);

        // R33-P0-01 (a): LUKS / dm-crypt holder on nvme0n1p2 while /proc/mounts only shows /dev/mapper/cryptroot!
        let nvme_dev: PathBuf = sys.join("devices/pci0000:00/0000:01:00.0/nvme/nvme0/nvme0n1");
        let holders_dir: PathBuf = nvme_dev.join("nvme0n1p2/holders");
        fs::create_dir_all(&holders_dir).expect("mkdir holders");
        fs::write(holders_dir.join("dm-0"), "").expect("dm-0 holder");
        fs::create_dir_all(sys.join("bus/pci/devices/0000:01:00.0")).expect("mkdir pci");
        fs::create_dir_all(sys.join("block")).expect("mkdir block");
        symlink(&nvme_dev, sys.join("block/nvme0n1")).expect("symlink block");

        let nvme_plan: PartitionPlan = test_plan((0, 1, 0), false);
        let err_luks: CoreError =
            HostDriverUnbindGuard::acquire_for_plan_in(&sys, &mounts, &swaps, &nvme_plan)
                .expect_err("must reject LUKS/dm-crypt held NVMe");
        assert!(err_luks.to_string().contains("holders"));

        // R33-P0-01 (b): Active swap partition in /proc/swaps (with holders cleared)!
        fs::remove_file(holders_dir.join("dm-0")).expect("rm dm-0");
        fs::write(
            &swaps,
            "Filename\tType\tSize\tUsed\tPriority\n/dev/nvme0n1p3\tpartition\t8388604\t0\t-2\n",
        )
        .expect("write swaps");
        let err_swap: CoreError =
            HostDriverUnbindGuard::acquire_for_plan_in(&sys, &mounts, &swaps, &nvme_plan)
                .expect_err("must reject swap-backed NVMe");
        assert!(err_swap.to_string().contains("mount/swap"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn collision_safe_disk_matching_handles_nvme10_and_sdaa() {
        assert!(dev_path_belongs_to_disk("/dev/nvme0n1", "nvme0n1"));
        assert!(dev_path_belongs_to_disk("/dev/nvme0n1p2", "nvme0n1"));
        assert!(!dev_path_belongs_to_disk("/dev/nvme0n10", "nvme0n1"));
        assert!(!dev_path_belongs_to_disk("/dev/nvme0n10p1", "nvme0n1"));

        assert!(dev_path_belongs_to_disk("/dev/sda", "sda"));
        assert!(dev_path_belongs_to_disk("/dev/sda2", "sda"));
        assert!(!dev_path_belongs_to_disk("/dev/sdaa", "sda"));
        assert!(!dev_path_belongs_to_disk("/dev/sdaa1", "sda"));
    }

    #[test]
    fn unbinds_linux_6_13_tpm_crb_acpi_via_class_tpm_and_fails_closed_without_unbind() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-hostdrv-tpmacpi-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sys: PathBuf = root.join("sys");
        let pci_dev: PathBuf = sys.join("bus/pci/devices/0000:01:00.0");
        let tpm_dev_real: PathBuf = sys.join("devices/platform/MSFT0101:00");
        let tpm_drv: PathBuf = sys.join("bus/platform/drivers/tpm_crb_acpi");
        let class_tpm0: PathBuf = sys.join("class/tpm/tpm0");
        fs::create_dir_all(&pci_dev).expect("mkdir pci");
        fs::create_dir_all(&tpm_dev_real).expect("mkdir tpm dev");
        fs::create_dir_all(&tpm_drv).expect("mkdir tpm_crb_acpi");
        fs::create_dir_all(&class_tpm0).expect("mkdir class/tpm/tpm0");
        fs::write(pci_dev.join("boot_vga"), "0\n").expect("boot_vga");
        fs::write(tpm_drv.join("unbind"), "").expect("tpm unbind");
        fs::write(tpm_drv.join("bind"), "").expect("tpm bind");
        symlink(&tpm_drv, tpm_dev_real.join("driver")).expect("symlink tpm driver");
        symlink(&tpm_dev_real, class_tpm0.join("device")).expect("symlink class/tpm/tpm0/device");

        let mounts: PathBuf = root.join("mounts");
        let swaps: PathBuf = root.join("swaps");
        fs::write(&mounts, "").expect("mounts");
        fs::write(&swaps, "").expect("swaps");

        let plan: PartitionPlan = test_plan((0, 1, 0), true);
        {
            let guard: HostDriverUnbindGuard =
                HostDriverUnbindGuard::acquire_for_plan_in(&sys, &mounts, &swaps, &plan)
                    .expect("acquire tpm_crb_acpi guard");
            assert_eq!(guard.unbound_records().len(), 1);
            assert_eq!(guard.unbound_records()[0].device_id, "MSFT0101:00");
            assert_eq!(
                fs::read_to_string(tpm_drv.join("unbind")).expect("read unbind"),
                "MSFT0101:00"
            );
        }
        assert_eq!(
            fs::read_to_string(tpm_drv.join("bind")).expect("read bind"),
            "MSFT0101:00"
        );

        // Removing `unbind` control file MUST fail closed instead of silently leaking TPM access!
        fs::remove_file(tpm_drv.join("unbind")).expect("rm unbind");
        let err: CoreError =
            HostDriverUnbindGuard::acquire_for_plan_in(&sys, &mounts, &swaps, &plan)
                .expect_err("must fail closed when bound TPM driver lacks unbind");
        assert!(err.to_string().contains("no sysfs unbind control"));

        let _ = fs::remove_dir_all(&root);
    }
}
