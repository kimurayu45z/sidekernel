//! Non-destructive Linux host hardware discovery via `/proc` and `/sys`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub use sidekernel_core::parse_linux_cpulist;
use sidekernel_core::{
    CpuTopology, DetectedOs, GpuDevice, HardwareInventory, NetworkControllerDevice,
    NetworkControllerKind, ResourceAllocation, StorageDevice, StorageTransport,
    UsbControllerDevice,
};

/// Inspects the running Linux host purely via read-only procfs/sysfs queries.
pub fn discover_host_hardware() -> HardwareInventory {
    let cpu: CpuTopology = discover_cpu_topology();
    let (total_memory_mib, available_memory_mib): (u64, u64) = discover_memory_mib();
    let gpus: Vec<GpuDevice> = discover_pci_gpus();
    let storage_devices: Vec<StorageDevice> = discover_storage_devices();
    let usb_controllers: Vec<UsbControllerDevice> = discover_pci_usb_controllers();
    let network_controllers: Vec<NetworkControllerDevice> = discover_pci_network_controllers();

    HardwareInventory {
        cpu,
        total_memory_mib,
        available_memory_mib,
        gpus,
        storage_devices,
        usb_controllers,
        network_controllers,
    }
}

/// Computes a safe, host-preserving default resource allocation for a detected OS family.
pub fn recommend_allocation(
    inventory: &HardwareInventory,
    detected_os: &DetectedOs,
) -> ResourceAllocation {
    // Always keep at least half the CPUs (and at least 2 threads including CPU 0) for Linux.
    // On hybrid P+E CPUs, keep the recommendation strictly inside homogeneous non-BSP P-cores
    // while reserving at least 2 P-cores (plus all E-cores) for Host Linux whenever possible.
    let half_cpus: u32 = inventory.cpu.logical_cpus / 2;
    let max_safe_cpus: u32 = inventory.cpu.logical_cpus.saturating_sub(2).max(2);
    let cpu_count: u32 = if inventory.cpu.performance_logical_cpus > 0
        && inventory.cpu.efficiency_logical_cpus > 0
    {
        let p_cpus: u32 = inventory.cpu.performance_logical_cpus;
        let host_p_reserve: u32 = if p_cpus >= 8 { 4 } else { 2 };
        let max_guest_p: u32 = p_cpus.saturating_sub(host_p_reserve).max(2);
        half_cpus.min(max_guest_p).clamp(2, max_safe_cpus)
    } else {
        half_cpus.clamp(2, max_safe_cpus)
    };

    // Keep at least 8 GiB for host Linux when possible; allocate half of host RAM (min 4 GiB).
    let target_mem: u64 = inventory.total_memory_mib / 2;
    let max_safe_mem: u64 = inventory.total_memory_mib.saturating_sub(8_192).max(4_096);
    let rounded_mib: u64 = ((target_mem.min(max_safe_mem) / 1_024) * 1_024).max(4_096);

    let (gpu_pci_address, primary_gpu_handoff): (Option<String>, bool) =
        if let Some(gpu) = inventory.recommended_dedicated_gpu() {
            (Some(gpu.pci_address.clone()), false)
        } else if let Some(gpu) = inventory.single_gpu_handoff_candidate() {
            (Some(gpu.pci_address.clone()), true)
        } else {
            (None, false)
        };

    ResourceAllocation {
        cpu_count,
        memory_mib: rounded_mib,
        gpu_pci_address,
        extra_pci_addresses: Vec::<String>::new(),
        primary_gpu_handoff,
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
    let performance_logical_cpus: u32 = fs::read_to_string("/sys/devices/cpu_core/cpus")
        .map(|s: String| parse_linux_cpulist(&s).len() as u32)
        .unwrap_or(0);
    let efficiency_logical_cpus: u32 = fs::read_to_string("/sys/devices/cpu_atom/cpus")
        .map(|s: String| parse_linux_cpulist(&s).len() as u32)
        .unwrap_or(0);
    let scaling_driver: Option<String> =
        fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver")
            .ok()
            .map(|s: String| s.trim().to_string())
            .filter(|s: &String| !s.is_empty());

    CpuTopology {
        model_name,
        logical_cpus: final_logical,
        physical_cores: final_physical,
        hardware_virt_supported,
        iommu_enabled,
        performance_logical_cpus,
        efficiency_logical_cpus,
        scaling_driver,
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
        let option_rom_present: bool = dev_path.join("rom").exists();
        let option_rom_size_bytes: u64 = read_pci_option_rom_bar_size(&dev_path.join("resource"));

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
            option_rom_present,
            option_rom_size_bytes,
        });
    }

    // If no GPU had boot_vga=1 (e.g. headless or non-standard firmware), protect the first GPU.
    let any_primary: bool = gpus.iter().any(|g: &GpuDevice| g.is_primary_host_gpu);
    if !any_primary && let Some(first_gpu) = gpus.first_mut() {
        first_gpu.is_primary_host_gpu = true;
    }

    gpus
}

/// Parses PCI `resource` line index 6 (Expansion ROM BAR) strictly read-only without touching `rom`.
fn read_pci_option_rom_bar_size(resource_path: &Path) -> u64 {
    let Ok(content) = fs::read_to_string(resource_path) else {
        return 0;
    };
    parse_pci_option_rom_bar_size(&content)
}

fn parse_pci_option_rom_bar_size(resource_content: &str) -> u64 {
    let Some(line) = resource_content.lines().nth(6) else {
        return 0;
    };
    let mut toks = line.split_whitespace();
    let Some(start_s) = toks.next() else {
        return 0;
    };
    let Some(end_s) = toks.next() else {
        return 0;
    };
    let parse_hex = |s: &str| -> Option<u64> {
        let trimmed: &str = s.trim();
        let hex: &str = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        u64::from_str_radix(hex, 16).ok()
    };
    let (Some(start), Some(end)) = (parse_hex(start_s), parse_hex(end_s)) else {
        return 0;
    };
    if start == 0 || end < start {
        return 0;
    }
    end.saturating_sub(start).saturating_add(1)
}

fn collect_pci_group_classes(pci_root: &Path) -> (HashMap<u32, Vec<u32>>, Vec<PathBuf>) {
    let mut group_device_classes: HashMap<u32, Vec<u32>> = HashMap::<u32, Vec<u32>>::new();
    let mut raw_entries: Vec<PathBuf> = Vec::<PathBuf>::new();
    let Ok(entries) = fs::read_dir(pci_root) else {
        return (group_device_classes, raw_entries);
    };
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
    (group_device_classes, raw_entries)
}

fn group_is_usb_passthrough_clean(classes_opt: Option<&Vec<u32>>) -> Result<(), u32> {
    let classes: &Vec<u32> = match classes_opt {
        Some(list) => list,
        None => return Err(0),
    };
    for &class_code in classes {
        let base_class: u32 = (class_code >> 16) & 0xFF;
        let base_sub: u32 = (class_code >> 8) & 0xFFFF;
        // Allow only USB host controllers (0x0c03xx) and PCI bridges (0x0604/0x0607).
        // Reject PCH Shared SRAM (0x0500xx), SMBus (0x0c05xx), LPC/ISA (0x0601xx), etc.!
        let allowed: bool = base_sub == 0x0c03 || base_sub == 0x0604 || base_sub == 0x0607;
        if !allowed {
            let _ = base_class;
            return Err(class_code);
        }
    }
    Ok(())
}

fn usb_controller_has_hid_input(dev_path: &Path) -> bool {
    fn walk_dir(dir: &Path, depth: u8) -> bool {
        if depth > 4 {
            return false;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let child: PathBuf = entry.path();
            if let Ok(cls) = fs::read_to_string(child.join("bInterfaceClass"))
                && cls.trim().eq_ignore_ascii_case("03")
            {
                return true;
            }
            if walk_dir(&child, depth + 1) {
                return true;
            }
        }
        false
    }

    let Ok(entries) = fs::read_dir(dev_path) else {
        return false;
    };
    for entry in entries.flatten() {
        let name: String = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("usb")
            && entry.file_type().is_ok_and(|ft: fs::FileType| ft.is_dir())
            && walk_dir(&entry.path(), 0)
        {
            return true;
        }
    }
    false
}

fn mounted_block_pci_bdfs() -> HashSet<String> {
    let mut bdfs: HashSet<String> = HashSet::<String>::new();
    let mounted_devs: HashSet<String> = read_mounted_block_prefixes();
    let Ok(entries) = fs::read_dir("/sys/block") else {
        return bdfs;
    };
    for entry in entries.flatten() {
        let dev_name: String = entry.file_name().to_string_lossy().to_string();
        let sys_path: PathBuf = entry.path();
        if !is_block_device_in_use(&sys_path, &dev_name, &mounted_devs) {
            continue;
        }
        if let Ok(canon) = fs::canonicalize(&sys_path) {
            for comp in canon.components() {
                if let Some(s) = comp.as_os_str().to_str()
                    && s.len() == 12
                    && s.as_bytes()[4] == b':'
                    && s.as_bytes()[7] == b':'
                    && s.as_bytes()[10] == b'.'
                {
                    bdfs.insert(s.to_ascii_lowercase());
                }
            }
        }
    }
    bdfs
}

fn discover_pci_usb_controllers() -> Vec<UsbControllerDevice> {
    let pci_root: &Path = Path::new("/sys/bus/pci/devices");
    let (group_device_classes, raw_entries): (HashMap<u32, Vec<u32>>, Vec<PathBuf>) =
        collect_pci_group_classes(pci_root);
    let busy_block_bdfs: HashSet<String> = mounted_block_pci_bdfs();

    let mut out: Vec<UsbControllerDevice> = Vec::<UsbControllerDevice>::new();
    for dev_path in raw_entries {
        let Some(class_code) = read_hex_u32(&dev_path.join("class")) else {
            continue;
        };
        // Strictly match USB 3.x xHCI controllers (`0x0c0330`), excluding USB4/TB4 NHI (`0x0c0340`).
        if class_code != 0x0c0330 {
            continue;
        }
        let pci_address: String = dev_path
            .file_name()
            .and_then(|s: &std::ffi::OsStr| s.to_str())
            .unwrap_or("0000:00:00.0")
            .to_string();
        let vendor_id: u16 = read_hex_u32(&dev_path.join("vendor")).unwrap_or(0) as u16;
        let device_id: u16 = read_hex_u32(&dev_path.join("device")).unwrap_or(0) as u16;
        let bound_driver: Option<String> =
            fs::read_link(dev_path.join("driver"))
                .ok()
                .and_then(|p: PathBuf| {
                    p.file_name()
                        .and_then(|s: &std::ffi::OsStr| s.to_str())
                        .map(|s: &str| s.to_string())
                });
        let iommu_group: Option<u32> = read_iommu_group(&dev_path);
        let has_host_hid_input: bool = usb_controller_has_hid_input(&dev_path);
        let has_mounted_usb_storage: bool =
            busy_block_bdfs.contains(&pci_address.to_ascii_lowercase());

        let mut reasons: Vec<String> = Vec::<String>::new();
        let group_clean: bool = match iommu_group {
            Some(gid) => match group_is_usb_passthrough_clean(group_device_classes.get(&gid)) {
                Ok(()) => true,
                Err(bad_cls) => {
                    reasons.push(format!(
                        "shares IOMMU group {gid} with host chipset class {bad_cls:#08x}"
                    ));
                    false
                }
            },
            None => {
                reasons.push(String::from("no IOMMU group"));
                false
            }
        };
        if has_host_hid_input {
            reasons.push(String::from("active host USB HID keyboard/mouse"));
        }
        if has_mounted_usb_storage {
            reasons.push(String::from("mounted USB storage"));
        }
        let passthrough_eligible: bool =
            group_clean && !has_host_hid_input && !has_mounted_usb_storage;
        let ineligible_reason: Option<String> = if reasons.is_empty() {
            None
        } else {
            Some(reasons.join("; "))
        };

        out.push(UsbControllerDevice {
            display_name: format!(
                "{} xHCI USB Controller [{vendor_id:04x}:{device_id:04x}] ({pci_address})",
                pci_vendor_name(vendor_id)
            ),
            pci_address,
            vendor_id,
            device_id,
            bound_driver,
            iommu_group,
            has_host_hid_input,
            has_mounted_usb_storage,
            passthrough_eligible,
            ineligible_reason,
        });
    }
    out
}

fn parse_default_route_ifaces(proc_net_route: &str, proc_net_ipv6_route: &str) -> HashSet<String> {
    let mut active: HashSet<String> = HashSet::<String>::new();
    for line in proc_net_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4
            && cols[1] == "00000000"
            && let Ok(flags) = u32::from_str_radix(cols[3], 16)
            && (flags & 0x1) != 0
        {
            active.insert(cols[0].to_string());
        }
    }
    for line in proc_net_ipv6_route.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 10
            && cols[0] == "00000000000000000000000000000000"
            && cols[1] == "00"
            && let Ok(flags) = u32::from_str_radix(cols[8], 16)
            && (flags & 0x1) != 0
        {
            active.insert(cols[9].to_string());
        }
    }
    active
}

fn group_is_net_passthrough_clean(classes_opt: Option<&Vec<u32>>) -> Result<(), u32> {
    let classes: &Vec<u32> = match classes_opt {
        Some(list) => list,
        None => return Err(0),
    };
    for &class_code in classes {
        let base_class: u32 = (class_code >> 16) & 0xFF;
        let base_sub: u32 = (class_code >> 8) & 0xFFFF;
        let allowed: bool = base_class == 0x02 || base_sub == 0x0604 || base_sub == 0x0607;
        if !allowed {
            return Err(class_code);
        }
    }
    Ok(())
}

fn discover_pci_network_controllers() -> Vec<NetworkControllerDevice> {
    let pci_root: &Path = Path::new("/sys/bus/pci/devices");
    let (group_device_classes, raw_entries): (HashMap<u32, Vec<u32>>, Vec<PathBuf>) =
        collect_pci_group_classes(pci_root);
    let route_v4: String = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let route_v6: String = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let default_route_ifaces: HashSet<String> = parse_default_route_ifaces(&route_v4, &route_v6);

    struct RawNic {
        pci_address: String,
        vendor_id: u16,
        device_id: u16,
        kind: NetworkControllerKind,
        interface_names: Vec<String>,
        bound_driver: Option<String>,
        iommu_group: Option<u32>,
        has_own_default_route: bool,
        link_up: bool,
    }

    let mut raw_nics: Vec<RawNic> = Vec::<RawNic>::new();
    let mut default_route_groups: HashSet<u32> = HashSet::<u32>::new();

    for dev_path in raw_entries {
        let Some(class_code) = read_hex_u32(&dev_path.join("class")) else {
            continue;
        };
        let base_sub: u32 = (class_code >> 8) & 0xFFFF;
        let kind: NetworkControllerKind = match base_sub {
            0x0200 => NetworkControllerKind::Ethernet,
            0x0280 => NetworkControllerKind::Wifi,
            _ => continue,
        };
        let pci_address: String = dev_path
            .file_name()
            .and_then(|s: &std::ffi::OsStr| s.to_str())
            .unwrap_or("0000:00:00.0")
            .to_string();
        let vendor_id: u16 = read_hex_u32(&dev_path.join("vendor")).unwrap_or(0) as u16;
        let device_id: u16 = read_hex_u32(&dev_path.join("device")).unwrap_or(0) as u16;
        let bound_driver: Option<String> =
            fs::read_link(dev_path.join("driver"))
                .ok()
                .and_then(|p: PathBuf| {
                    p.file_name()
                        .and_then(|s: &std::ffi::OsStr| s.to_str())
                        .map(|s: &str| s.to_string())
                });
        let iommu_group: Option<u32> = read_iommu_group(&dev_path);
        let mut interface_names: Vec<String> = Vec::<String>::new();
        if let Ok(net_dir) = fs::read_dir(dev_path.join("net")) {
            for ent in net_dir.flatten() {
                interface_names.push(ent.file_name().to_string_lossy().to_string());
            }
        }
        interface_names.sort();

        let has_own_default_route: bool = interface_names
            .iter()
            .any(|iface: &String| default_route_ifaces.contains(iface));
        let link_up: bool = interface_names.iter().any(|iface: &String| {
            fs::read_to_string(Path::new("/sys/class/net").join(iface).join("operstate"))
                .map(|s: String| s.trim().eq_ignore_ascii_case("up"))
                .unwrap_or(false)
        });
        if has_own_default_route && let Some(gid) = iommu_group {
            default_route_groups.insert(gid);
        }

        raw_nics.push(RawNic {
            pci_address,
            vendor_id,
            device_id,
            kind,
            interface_names,
            bound_driver,
            iommu_group,
            has_own_default_route,
            link_up,
        });
    }

    let mut out: Vec<NetworkControllerDevice> = Vec::<NetworkControllerDevice>::new();
    for nic in raw_nics {
        let group_has_default_route: bool = nic.has_own_default_route
            || nic
                .iommu_group
                .is_some_and(|gid: u32| default_route_groups.contains(&gid));
        let mut reasons: Vec<String> = Vec::<String>::new();
        let group_clean: bool = match nic.iommu_group {
            Some(gid) => match group_is_net_passthrough_clean(group_device_classes.get(&gid)) {
                Ok(()) => true,
                Err(bad_cls) => {
                    reasons.push(format!(
                        "shares IOMMU group {gid} with non-network class {bad_cls:#08x}"
                    ));
                    false
                }
            },
            None => {
                reasons.push(String::from("no IOMMU group"));
                false
            }
        };
        if group_has_default_route {
            let label: String = if nic.interface_names.is_empty() {
                String::from("IOMMU group sibling")
            } else {
                nic.interface_names.join(",")
            };
            reasons.push(format!("active host default route ({label})"));
        }
        let passthrough_eligible: bool = group_clean && !group_has_default_route;
        let ineligible_reason: Option<String> = if reasons.is_empty() {
            None
        } else {
            Some(reasons.join("; "))
        };
        let kind_label: &str = match nic.kind {
            NetworkControllerKind::Ethernet => "Ethernet",
            NetworkControllerKind::Wifi => "Wi-Fi",
        };
        out.push(NetworkControllerDevice {
            display_name: format!(
                "{} {} [{:04x}:{:04x}] ({})",
                pci_vendor_name(nic.vendor_id),
                kind_label,
                nic.vendor_id,
                nic.device_id,
                nic.pci_address
            ),
            pci_address: nic.pci_address,
            vendor_id: nic.vendor_id,
            device_id: nic.device_id,
            kind: nic.kind,
            interface_names: nic.interface_names,
            bound_driver: nic.bound_driver,
            iommu_group: nic.iommu_group,
            has_active_default_route: group_has_default_route,
            link_up: nic.link_up,
            passthrough_eligible,
            ineligible_reason,
        });
    }
    out
}

fn group_is_gpu_passthrough_clean(classes_opt: Option<&Vec<u32>>) -> bool {
    let classes: &Vec<u32> = match classes_opt {
        Some(list) => list,
        None => return false,
    };
    for &class_code in classes {
        let base_class: u32 = (class_code >> 16) & 0xFF;
        let base_sub: u32 = (class_code >> 8) & 0xFFFF;
        // R38-P2-03: Match `host_plan::is_unsafe_host_companion_class` 1:1 — allow Display (0x03),
        // HDMI Audio (0x04), PCI-to-PCI/CardBus Bridges (0x0604/0x0607 ONLY, never Host/ISA/LPC),
        // and GPU USB-C / Serial Bus (0x0C excluding SMBus 0x0c05).
        let allowed: bool = matches!(base_class, 0x03 | 0x04)
            || base_sub == 0x0604
            || base_sub == 0x0607
            || (base_class == 0x0C && base_sub != 0x0c05);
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
        0x10ec => "Realtek",
        0x14e4 => "Broadcom",
        0x1b21 => "ASMedia",
        0x1af4 => "VirtIO",
        _ => "PCI",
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
                performance_logical_cpus: 16,
                efficiency_logical_cpus: 4,
                scaling_driver: Some(String::from("intel_pstate")),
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
                    option_rom_present: false,
                    option_rom_size_bytes: 0,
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
                    option_rom_present: true,
                    option_rom_size_bytes: 512 * 1024,
                },
            ],
            storage_devices: Vec::<StorageDevice>::new(),
            usb_controllers: Vec::new(),
            network_controllers: Vec::new(),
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

    #[test]
    fn parses_default_routes_gpu_option_rom_bar_and_rejects_pch_sram_usb_group() {
        let route_v4: &str = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
enp7s0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
wlp6s0\t0001A8C0\t00000000\t0001\t0\t0\t600\t00FFFFFF\t0\t0\t0
";
        let route_v6: &str = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth9
";
        let active: HashSet<String> = parse_default_route_ifaces(route_v4, route_v6);
        assert!(active.contains("enp7s0"));
        assert!(active.contains("eth9"));
        assert!(!active.contains("wlp6s0"));

        // PCH Group 5 (xHCI 0x0c0330 + PCH Shared SRAM 0x050000) MUST be rejected!
        let pch_grp: Vec<u32> = vec![0x0c0330, 0x050000];
        assert_eq!(
            group_is_usb_passthrough_clean(Some(&pch_grp)),
            Err(0x050000)
        );
        // Solo Maple Ridge xHCI Group 29 MUST pass!
        let solo_grp: Vec<u32> = vec![0x0c0330];
        assert_eq!(group_is_usb_passthrough_clean(Some(&solo_grp)), Ok(()));

        // GPU `resource` line 6 Expansion ROM BAR = 512 KiB (0x88000000..0x8807ffff).
        let res: &str = "\
0x0000000084000000 0x0000000087ffffff 0x0000000000040200
0x0000004050000000 0x000000405fffffff 0x000000000014220c
0x0000000000000000 0x0000000000000000 0x0000000000000000
0x0000004060000000 0x0000004061ffffff 0x000000000014220c
0x0000000000000000 0x0000000000000000 0x0000000000000000
0x0000000000004000 0x000000000000407f 0x0000000000040101
0x0000000088000000 0x000000008807ffff 0x0000000000046200
";
        assert_eq!(parse_pci_option_rom_bar_size(res), 512 * 1024);
    }

    #[test]
    fn parses_linux_cpulist_and_caps_hybrid_recommendation_inside_p_cores() {
        use std::collections::BTreeSet;
        let alder_p: BTreeSet<u32> = parse_linux_cpulist("0-15\n");
        assert_eq!(alder_p.len(), 16);
        assert!(alder_p.contains(&0) && alder_p.contains(&15) && !alder_p.contains(&16));

        // Arrow Lake interleaved P-core ranges + malformed tokens safely skipped.
        let arrow_p: BTreeSet<u32> = parse_linux_cpulist("0-1, 6-7, 12-15, 20-18, 99999, bogus");
        let expected: BTreeSet<u32> = [0, 1, 6, 7, 12, 13, 14, 15].into_iter().collect();
        assert_eq!(arrow_p, expected);

        // Hybrid 4P+8E laptop (8 P-threads, 8 E-threads, 16 logical): cap inside non-BSP P-cores (4)
        // instead of blindly recommending 8 threads which would mix P+E cores.
        let laptop: HardwareInventory = HardwareInventory {
            cpu: CpuTopology {
                model_name: String::from("Intel(R) Core(TM) Ultra 7 155H"),
                logical_cpus: 16,
                physical_cores: 12,
                hardware_virt_supported: true,
                iommu_enabled: true,
                performance_logical_cpus: 8,
                efficiency_logical_cpus: 8,
                scaling_driver: Some(String::from("intel_pstate")),
            },
            total_memory_mib: 32_768,
            available_memory_mib: 24_000,
            gpus: Vec::new(),
            storage_devices: Vec::new(),
            usb_controllers: Vec::new(),
            network_controllers: Vec::new(),
        };
        let rec: ResourceAllocation = recommend_allocation(&laptop, &DetectedOs::Windows);
        assert_eq!(rec.cpu_count, 4);
        assert!(!rec.primary_gpu_handoff);
        assert_eq!(rec.gpu_pci_address, None);

        // Single-GPU workstation (e.g. i7-12700F + sole RTX 5070 Ti): recommends Primary GPU Handoff.
        let mut single_gpu_host: HardwareInventory = laptop.clone();
        single_gpu_host.gpus.push(GpuDevice {
            pci_address: String::from("0000:01:00.0"),
            vendor_id: 0x10de,
            device_id: 0x2c05,
            vendor_name: String::from("NVIDIA"),
            display_name: String::from("NVIDIA RTX 5070 Ti"),
            bound_driver: Some(String::from("nvidia")),
            iommu_group: Some(15),
            is_primary_host_gpu: true,
            passthrough_eligible: true,
            option_rom_present: true,
            option_rom_size_bytes: 512 * 1024,
        });
        let single_rec: ResourceAllocation =
            recommend_allocation(&single_gpu_host, &DetectedOs::Windows);
        assert!(single_rec.primary_gpu_handoff);
        assert_eq!(single_rec.gpu_pci_address.as_deref(), Some("0000:01:00.0"));
        assert!(
            single_gpu_host
                .host_display_fallback_gpu("0000:01:00.0", &[])
                .is_none()
        );

        // Dual-GPU workstation: strictly recommends secondary GPU with primary_gpu_handoff=false,
        // while ALSO exposing primary_gpu_handoff_candidate() + fallback GPU for opt-in swap!
        let mut dual_gpu_host: HardwareInventory = single_gpu_host;
        dual_gpu_host.gpus.push(GpuDevice {
            pci_address: String::from("0000:06:00.0"),
            vendor_id: 0x10de,
            device_id: 0x2507,
            vendor_name: String::from("NVIDIA"),
            display_name: String::from("NVIDIA RTX 3050"),
            bound_driver: Some(String::from("nvidia")),
            iommu_group: Some(18),
            is_primary_host_gpu: false,
            passthrough_eligible: true,
            option_rom_present: true,
            option_rom_size_bytes: 512 * 1024,
        });
        let dual_rec: ResourceAllocation =
            recommend_allocation(&dual_gpu_host, &DetectedOs::Windows);
        assert!(!dual_rec.primary_gpu_handoff);
        assert_eq!(dual_rec.gpu_pci_address.as_deref(), Some("0000:06:00.0"));
        assert_eq!(
            dual_gpu_host
                .primary_gpu_handoff_candidate()
                .map(|g: &GpuDevice| g.pci_address.as_str()),
            Some("0000:01:00.0")
        );
        assert_eq!(
            dual_gpu_host
                .host_display_fallback_gpu("0000:01:00.0", &[])
                .map(|g: &GpuDevice| g.pci_address.as_str()),
            Some("0000:06:00.0")
        );
    }
}
