//! Non-destructive Linux host hardware discovery via `/proc` and `/sys`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use sidekernel_core::{
    CpuTopology, DetectedOs, GpuDevice, HardwareInventory, ResourceAllocation, StorageDevice,
    StorageTransport,
};

/// Inspects the running Linux host purely via read-only procfs/sysfs queries.
pub fn discover_host_hardware() -> HardwareInventory {
    let cpu: CpuTopology = discover_cpu_topology();
    let (total_memory_mib, available_memory_mib): (u64, u64) = discover_memory_mib();
    let gpus: Vec<GpuDevice> = discover_pci_gpus();
    let storage_devices: Vec<StorageDevice> = discover_storage_devices();

    HardwareInventory {
        cpu,
        total_memory_mib,
        available_memory_mib,
        gpus,
        storage_devices,
    }
}

/// Computes a safe, host-preserving default resource allocation for a detected OS family.
pub fn recommend_allocation(
    inventory: &HardwareInventory,
    detected_os: &DetectedOs,
) -> ResourceAllocation {
    // Always keep at least half the CPUs (and at least 2 threads including CPU 0) for Linux.
    let half_cpus: u32 = inventory.cpu.logical_cpus / 2;
    let cpu_count: u32 = half_cpus.clamp(2, inventory.cpu.logical_cpus.saturating_sub(2).max(2));

    // Keep at least 8 GiB for host Linux when possible; allocate half of host RAM (min 4 GiB).
    let target_mem: u64 = inventory.total_memory_mib / 2;
    let max_safe_mem: u64 = inventory.total_memory_mib.saturating_sub(8_192).max(4_096);
    let rounded_mib: u64 = ((target_mem.min(max_safe_mem) / 1_024) * 1_024).max(4_096);

    let gpu_pci_address: Option<String> = inventory
        .recommended_dedicated_gpu()
        .map(|gpu: &GpuDevice| gpu.pci_address.clone());

    ResourceAllocation {
        cpu_count,
        memory_mib: rounded_mib,
        gpu_pci_address,
        secure_boot: matches!(detected_os, DetectedOs::Windows),
        tpm2_enabled: detected_os.prefers_tpm2(),
    }
}

fn discover_cpu_topology() -> CpuTopology {
    let cpuinfo: String = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let mut model_name: String = String::from("Unknown x86_64 Processor");
    let mut logical_cpus: u32 = 0;
    let mut hardware_virt_supported: bool = false;
    let mut core_ids: HashSet<(u32, u32)> = HashSet::<(u32, u32)>::new();
    let mut current_phys_id: u32 = 0;
    let mut current_core_id: u32 = 0;
    let mut saw_processor: bool = false;

    for line in cpuinfo.lines() {
        let trimmed: &str = line.trim();
        if trimmed.is_empty() {
            if saw_processor {
                core_ids.insert((current_phys_id, current_core_id));
                saw_processor = false;
            }
            continue;
        }
        if let Some((key_raw, val_raw)) = trimmed.split_once(':') {
            let key: &str = key_raw.trim();
            let val: &str = val_raw.trim();
            match key {
                "processor" => {
                    logical_cpus = logical_cpus.saturating_add(1);
                    saw_processor = true;
                }
                "model name" => {
                    if model_name == "Unknown x86_64 Processor" && !val.is_empty() {
                        model_name = val.to_string();
                    }
                }
                "physical id" => {
                    current_phys_id = val.parse::<u32>().unwrap_or(0);
                }
                "core id" => {
                    current_core_id = val.parse::<u32>().unwrap_or(logical_cpus);
                }
                "flags" => {
                    for flag in val.split_whitespace() {
                        if flag == "vmx" || flag == "svm" {
                            hardware_virt_supported = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if saw_processor {
        core_ids.insert((current_phys_id, current_core_id));
    }

    let fallback_cpus: u32 = std::thread::available_parallelism()
        .map(|n: std::num::NonZeroUsize| n.get() as u32)
        .unwrap_or(4);
    let final_logical: u32 = if logical_cpus > 0 {
        logical_cpus
    } else {
        fallback_cpus
    };
    let final_physical: u32 = if !core_ids.is_empty() {
        core_ids.len() as u32
    } else {
        (final_logical / 2).max(1)
    };

    let iommu_enabled: bool = check_iommu_groups_present();

    CpuTopology {
        model_name,
        logical_cpus: final_logical,
        physical_cores: final_physical,
        hardware_virt_supported,
        iommu_enabled,
    }
}

fn check_iommu_groups_present() -> bool {
    let path: &Path = Path::new("/sys/kernel/iommu_groups");
    match fs::read_dir(path) {
        Ok(mut entries) => entries.next().is_some(),
        Err(_) => false,
    }
}

fn discover_memory_mib() -> (u64, u64) {
    let meminfo: String = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut total_kib: u64 = 0;
    let mut avail_kib: u64 = 0;

    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = parse_leading_u64(rest);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kib = parse_leading_u64(rest);
        }
    }

    let total_mib: u64 = (total_kib / 1_024).max(4_096);
    let avail_mib: u64 = avail_kib / 1_024;
    (total_mib, avail_mib)
}

fn parse_leading_u64(text: &str) -> u64 {
    text.split_whitespace()
        .next()
        .and_then(|tok: &str| tok.parse::<u64>().ok())
        .unwrap_or(0)
}

fn discover_pci_gpus() -> Vec<GpuDevice> {
    let pci_root: &Path = Path::new("/sys/bus/pci/devices");
    let entries = match fs::read_dir(pci_root) {
        Ok(read_dir) => read_dir,
        Err(_) => return Vec::<GpuDevice>::new(),
    };

    // Map IOMMU group -> count of non-bridge, non-GPU/audio devices to assess passthrough safety.
    let mut group_device_classes: HashMap<u32, Vec<u32>> = HashMap::<u32, Vec<u32>>::new();
    let mut raw_entries: Vec<PathBuf> = Vec::<PathBuf>::new();

    for entry in entries.flatten() {
        let dev_path: PathBuf = entry.path();
        if let Some(group_id) = read_iommu_group(&dev_path) {
            let class_code: u32 = read_hex_u32(&dev_path.join("class")).unwrap_or(0);
            group_device_classes
                .entry(group_id)
                .or_default()
                .push(class_code);
        }
        raw_entries.push(dev_path);
    }
    raw_entries.sort();

    let mut gpus: Vec<GpuDevice> = Vec::<GpuDevice>::new();
    for dev_path in raw_entries {
        let class_code: u32 = match read_hex_u32(&dev_path.join("class")) {
            Some(c) => c,
            None => continue,
        };
        let base_class: u32 = (class_code >> 16) & 0xFF;
        // PCI Base Class 0x03 = Display Controller (VGA / 3D / Display).
        if base_class != 0x03 {
            continue;
        }

        let pci_address: String = dev_path
            .file_name()
            .and_then(|s: &std::ffi::OsStr| s.to_str())
            .unwrap_or("0000:00:00.0")
            .to_string();
        let vendor_id: u16 = read_hex_u32(&dev_path.join("vendor")).unwrap_or(0) as u16;
        let device_id: u16 = read_hex_u32(&dev_path.join("device")).unwrap_or(0) as u16;
        let vendor_name: String = pci_vendor_name(vendor_id).to_string();
        let display_name: String = format_gpu_name(vendor_id, device_id, &pci_address);
        let bound_driver: Option<String> =
            fs::read_link(dev_path.join("driver"))
                .ok()
                .and_then(|p: PathBuf| {
                    p.file_name()
                        .and_then(|s: &std::ffi::OsStr| s.to_str())
                        .map(|s: &str| s.to_string())
                });
        let iommu_group: Option<u32> = read_iommu_group(&dev_path);
        let is_boot_vga: bool = fs::read_to_string(dev_path.join("boot_vga"))
            .map(|s: String| s.trim() == "1")
            .unwrap_or(false);

        let passthrough_eligible: bool = match iommu_group {
            Some(gid) => group_is_gpu_passthrough_clean(group_device_classes.get(&gid)),
            None => false,
        };

        gpus.push(GpuDevice {
            pci_address,
            vendor_id,
            device_id,
            vendor_name,
            display_name,
            bound_driver,
            iommu_group,
            is_primary_host_gpu: is_boot_vga,
            passthrough_eligible,
        });
    }

    // If no GPU had boot_vga=1 (e.g. headless or non-standard firmware), protect the first GPU.
    let any_primary: bool = gpus.iter().any(|g: &GpuDevice| g.is_primary_host_gpu);
    if !any_primary && let Some(first_gpu) = gpus.first_mut() {
        first_gpu.is_primary_host_gpu = true;
    }

    gpus
}

fn group_is_gpu_passthrough_clean(classes_opt: Option<&Vec<u32>>) -> bool {
    let classes: &Vec<u32> = match classes_opt {
        Some(list) => list,
        None => return false,
    };
    for class_code in classes {
        let base_class: u32 = (*class_code >> 16) & 0xFF;
        // Allow Display (0x03), Multimedia/HDMI Audio (0x04), Bridge (0x06), USB-C/Serial Bus (0x0C).
        let allowed: bool = matches!(base_class, 0x03 | 0x04 | 0x06 | 0x0C);
        if !allowed {
            return false;
        }
    }
    true
}

fn read_iommu_group(dev_path: &Path) -> Option<u32> {
    let link_target: PathBuf = fs::read_link(dev_path.join("iommu_group")).ok()?;
    let name: &str = link_target.file_name()?.to_str()?;
    name.parse::<u32>().ok()
}

fn read_hex_u32(path: &Path) -> Option<u32> {
    let text: String = fs::read_to_string(path).ok()?;
    let trimmed: &str = text.trim().trim_start_matches("0x");
    u32::from_str_radix(trimmed, 16).ok()
}

fn pci_vendor_name(vendor_id: u16) -> &'static str {
    match vendor_id {
        0x10de => "NVIDIA",
        0x1002 => "AMD",
        0x8086 => "Intel",
        0x1af4 => "VirtIO",
        _ => "PCI GPU",
    }
}

fn format_gpu_name(vendor_id: u16, device_id: u16, pci_address: &str) -> String {
    let known: Option<&'static str> = match (vendor_id, device_id) {
        (0x10de, 0x2c05) => Some("NVIDIA GeForce RTX 5070 Ti"),
        (0x10de, 0x2507) | (0x10de, 0x2582) | (0x10de, 0x2508) => Some("NVIDIA GeForce RTX 3050"),
        _ => None,
    };
    match known {
        Some(name) => format!("{name} ({pci_address})"),
        None => format!(
            "{} [{:04x}:{:04x}] ({})",
            pci_vendor_name(vendor_id),
            vendor_id,
            device_id,
            pci_address
        ),
    }
}

fn discover_storage_devices() -> Vec<StorageDevice> {
    let mounted_devs: HashSet<String> = read_mounted_block_prefixes();
    let block_root: &Path = Path::new("/sys/block");
    let entries = match fs::read_dir(block_root) {
        Ok(rd) => rd,
        Err(_) => return Vec::<StorageDevice>::new(),
    };

    let mut disks: Vec<StorageDevice> = Vec::<StorageDevice>::new();
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(_) => continue,
        };
        let dev_name: String = entry.file_name().to_string_lossy().to_string();
        // Skip virtual loop, zram, dm-*, and ram devices.
        if dev_name.starts_with("loop")
            || dev_name.starts_with("zram")
            || dev_name.starts_with("ram")
            || dev_name.starts_with("dm-")
            || dev_name.starts_with("sr")
        {
            continue;
        }

        let sys_path: PathBuf = entry.path();
        let sectors: u64 = fs::read_to_string(sys_path.join("size"))
            .ok()
            .and_then(|s: String| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if sectors == 0 {
            continue;
        }
        let size_gib: u64 = (sectors.saturating_mul(512)) / (1024 * 1024 * 1024);

        let model: String = fs::read_to_string(sys_path.join("device/model"))
            .map(|s: String| s.trim().to_string())
            .unwrap_or_else(|_| dev_name.clone());

        let transport: StorageTransport = if dev_name.starts_with("nvme") {
            StorageTransport::Nvme
        } else if dev_name.starts_with("sd") {
            let removable: bool = fs::read_to_string(sys_path.join("removable"))
                .map(|s: String| s.trim() == "1")
                .unwrap_or(false);
            if removable {
                StorageTransport::Usb
            } else {
                StorageTransport::Sata
            }
        } else {
            StorageTransport::Other
        };

        let device_path: String = format!("/dev/{dev_name}");
        let has_mounted_partitions: bool =
            is_block_device_in_use(&sys_path, &dev_name, &mounted_devs);

        disks.push(StorageDevice {
            device_path,
            model,
            size_gib,
            transport,
            has_mounted_partitions,
            looks_like_windows_disk: false,
        });
    }

    disks.sort_by(|a: &StorageDevice, b: &StorageDevice| a.device_path.cmp(&b.device_path));
    disks
}

/// Returns true if a `/dev/...` path refers to `dev_name` itself or one of its partitions
/// without prefix-colliding sibling disks (e.g. `nvme0n1` vs `nvme0n10`, `sda` vs `sdaa`).
fn block_path_belongs_to_disk(mounted_dev: &str, dev_name: &str) -> bool {
    let Some(name) = mounted_dev.strip_prefix("/dev/") else {
        return false;
    };
    if name == dev_name {
        return true;
    }
    let Some(rest) = name.strip_prefix(dev_name) else {
        return false;
    };
    if dev_name.as_bytes().last().is_some_and(u8::is_ascii_digit) {
        // nvme0n1 -> nvme0n1p1, mmcblk0 -> mmcblk0p1
        rest.starts_with('p') && rest.len() > 1 && rest[1..].bytes().all(|b: u8| b.is_ascii_digit())
    } else {
        // sda -> sda1, vda -> vda2
        !rest.is_empty() && rest.bytes().all(|b: u8| b.is_ascii_digit())
    }
}

/// Returns true if `<sys_block_dev>/holders` or any partition `<sys_block_dev>/<part>/holders`
/// has active device-mapper / LUKS / LVM / MD RAID holders.
fn has_active_sysfs_holders(sys_path: &Path, dev_name: &str) -> bool {
    let dir_non_empty = |p: PathBuf| -> bool {
        fs::read_dir(p)
            .ok()
            .and_then(|mut rd: fs::ReadDir| rd.next())
            .is_some()
    };
    if dir_non_empty(sys_path.join("holders")) {
        return true;
    }
    if let Ok(entries) = fs::read_dir(sys_path) {
        for entry in entries.flatten() {
            let child_name: String = entry.file_name().to_string_lossy().to_string();
            let child_dev: String = format!("/dev/{child_name}");
            if child_name != dev_name
                && block_path_belongs_to_disk(&child_dev, dev_name)
                && dir_non_empty(entry.path().join("holders"))
            {
                return true;
            }
        }
    }
    false
}

fn is_block_device_in_use(
    sys_path: &Path,
    dev_name: &str,
    mounted_and_swap_devs: &HashSet<String>,
) -> bool {
    if has_active_sysfs_holders(sys_path, dev_name) {
        return true;
    }
    mounted_and_swap_devs
        .iter()
        .any(|mounted: &String| block_path_belongs_to_disk(mounted, dev_name))
}

fn read_mounted_block_prefixes() -> HashSet<String> {
    let mut set: HashSet<String> = HashSet::<String>::new();
    let collect_dev = |dev: &str, out: &mut HashSet<String>| {
        if dev.starts_with("/dev/") {
            out.insert(dev.to_string());
            if let Ok(canon) = fs::canonicalize(dev)
                && let Some(canon_str) = canon.to_str()
                && canon_str.starts_with("/dev/")
            {
                out.insert(canon_str.to_string());
            }
        }
    };

    let mounts: String = fs::read_to_string("/proc/mounts").unwrap_or_default();
    for line in mounts.lines() {
        if let Some(dev) = line.split_whitespace().next() {
            collect_dev(dev, &mut set);
        }
    }

    let swaps: String = fs::read_to_string("/proc/swaps").unwrap_or_default();
    for line in swaps.lines().skip(1) {
        if let Some(dev) = line.split_whitespace().next() {
            collect_dev(dev, &mut set);
        }
    }

    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommend_preserves_host_resources_on_dual_gpu() {
        let inventory: HardwareInventory = HardwareInventory {
            cpu: CpuTopology {
                model_name: String::from("12th Gen Intel(R) Core(TM) i7-12700F"),
                logical_cpus: 20,
                physical_cores: 12,
                hardware_virt_supported: true,
                iommu_enabled: true,
            },
            total_memory_mib: 32_768,
            available_memory_mib: 24_000,
            gpus: vec![
                GpuDevice {
                    pci_address: String::from("0000:01:00.0"),
                    vendor_id: 0x10de,
                    device_id: 0x2507,
                    vendor_name: String::from("NVIDIA"),
                    display_name: String::from("NVIDIA GeForce RTX 3050"),
                    bound_driver: Some(String::from("nvidia")),
                    iommu_group: Some(12),
                    is_primary_host_gpu: true,
                    passthrough_eligible: true,
                },
                GpuDevice {
                    pci_address: String::from("0000:02:00.0"),
                    vendor_id: 0x10de,
                    device_id: 0x2c05,
                    vendor_name: String::from("NVIDIA"),
                    display_name: String::from("NVIDIA GeForce RTX 5070 Ti"),
                    bound_driver: Some(String::from("nvidia")),
                    iommu_group: Some(16),
                    is_primary_host_gpu: false,
                    passthrough_eligible: true,
                },
            ],
            storage_devices: Vec::<StorageDevice>::new(),
        };

        let rec: ResourceAllocation = recommend_allocation(&inventory, &DetectedOs::Windows);
        assert_eq!(rec.cpu_count, 10);
        assert_eq!(rec.memory_mib, 16_384);
        assert_eq!(rec.gpu_pci_address.as_deref(), Some("0000:02:00.0"));
        assert!(rec.secure_boot);
        assert!(rec.tpm2_enabled);
    }

    #[test]
    fn block_path_matching_avoids_prefix_collision_and_detects_luks_holders() {
        assert!(block_path_belongs_to_disk("/dev/nvme0n1", "nvme0n1"));
        assert!(block_path_belongs_to_disk("/dev/nvme0n1p2", "nvme0n1"));
        assert!(!block_path_belongs_to_disk("/dev/nvme0n10", "nvme0n1"));
        assert!(!block_path_belongs_to_disk("/dev/nvme0n10p1", "nvme0n1"));
        assert!(block_path_belongs_to_disk("/dev/sda1", "sda"));
        assert!(!block_path_belongs_to_disk("/dev/sdaa1", "sda"));

        // Synthetic sysfs tree simulating LUKS/LVM holder on partition `nvme0n1p2`.
        let tmp_dir: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-disc-holders-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let holders: PathBuf = tmp_dir.join("nvme0n1p2/holders");
        fs::create_dir_all(&holders).expect("create synthetic holders dir");
        assert!(!has_active_sysfs_holders(&tmp_dir, "nvme0n1"));

        fs::write(holders.join("dm-0"), b"").expect("create synthetic dm-0 holder");
        assert!(has_active_sysfs_holders(&tmp_dir, "nvme0n1"));
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
