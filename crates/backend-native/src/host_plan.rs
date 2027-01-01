//! Live Linux host `ram_pools` & sysfs `PartitionPlan` synthesizer (`#![forbid(unsafe_code)]`).
//!
//! Translates live kernel module state (`/sys/module/sidekernel/parameters/ram_pools`,
//! `/proc/cpuinfo`, `/sys/firmware/acpi/tables/MCFG`, `/proc/iomem`, and
//! `/sys/bus/pci/devices/<bdf>/`) plus an `OsProfile` into a validated `NativeLaunchSpec`
//! ready for `NativePartitionSession::launch_live()`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use sidekernel_clock::CivilTime;
use sidekernel_core::{CoreError, OsProfile};
use sidekernel_native_uapi::{
    KstgBlob, SK_RAM_KIND_ACPI_RECLAIM, SK_RAM_KIND_CLOCK_NVS, SK_RAM_KIND_CLOCK_RUNTIME,
    SK_RAM_KIND_DISPLAY_RING, SK_RAM_KIND_LOW_CONVENTIONAL, SK_RAM_KIND_USABLE,
};
use sidekernel_partition::{
    ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, NVRAM_STORE_SIZE_BYTES, PAGE_SIZE,
    PHANTOM_IOAPIC_SIZE_BYTES, PartitionCpu, PartitionPlan, PartitionPlanBuilder,
    PciApertureWindow, PciLease, PciRootBridge, PhysicalRange, PrivateMemoryLayout,
    SMBIOS_TABLE_SIZE_BYTES, TimerPolicy,
};
use sidekernel_payload::{
    AuthenticatedNvramEntry, FirmwareProfile, FirmwareVolumePlacement, HobLayoutConfig,
    SmbiosHardwareIdentity, parse_authenticated_nvram_store,
};

use crate::RegisteredHostPool;

/// Default sysfs path exposing `sidekernel.ko`'s active `ram_pools` module parameter.
pub const DEFAULT_RAM_POOLS_PARAM_PATH: &str = "/sys/module/sidekernel/parameters/ram_pools";

const IORESOURCE_MEM: u64 = 0x0000_0200;
const IORESOURCE_PREFETCH: u64 = 0x0000_2000;
const MIN_DMA_USABLE_POOL_BYTES: u64 = 0x0010_0000; // 1 MiB

/// Complete, validated bare-metal launch specification for a single partition incarnation.
#[derive(Debug, Clone)]
pub struct NativeLaunchSpec {
    pub plan: PartitionPlan,
    pub hob_layout: HobLayoutConfig,
    pub registered_pools: Vec<RegisteredHostPool>,
    pub initial_nvram_entries: Vec<AuthenticatedNvramEntry>,
    pub smbios_identity: SmbiosHardwareIdentity,
    pub initial_time: CivilTime,
    pub identity_map_gib: u64,
    pub extra_kstg_blobs: Vec<KstgBlob>,
}

/// Parses `sidekernel.ko`'s `ram_pools` parameter string (`"pool_id:base:len:kind,..."`) into
/// validated `RegisteredHostPool` descriptors matching `kernel/sidekernel_mem.c`.
pub fn parse_kernel_ram_pools_param(raw: &str) -> Result<Vec<RegisteredHostPool>, CoreError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidConfig(String::from(
            "sidekernel.ko ram_pools parameter is empty",
        )));
    }
    let mut pools: Vec<RegisteredHostPool> = Vec::<RegisteredHostPool>::new();
    for entry in trimmed.split(',') {
        let item: &str = entry.trim();
        if item.is_empty() {
            continue;
        }
        let parts: Vec<&str> = item.split(':').collect();
        if parts.len() != 4 {
            return Err(CoreError::InvalidConfig(format!(
                "invalid ram_pools entry '{item}': expected pool_id:base:len:kind"
            )));
        }
        let pool_id: u32 = parse_u32_auto(parts[0])?;
        let base: u64 = parse_u64_auto(parts[1])?;
        let length: u64 = parse_u64_auto(parts[2])?;
        let kind_code: u32 = parse_u32_auto(parts[3])?;
        let kind: MemoryKind = uapi_kind_to_memory_kind(kind_code)?;
        let range: PhysicalRange = PhysicalRange::new(base, length, kind)
            .map_err(|e| CoreError::InvalidConfig(format!("ram_pools pool {pool_id}: {e}")))?;
        pools.push(RegisteredHostPool { pool_id, range });
    }
    if pools.is_empty() {
        return Err(CoreError::InvalidConfig(String::from(
            "sidekernel.ko ram_pools parameter parsed 0 pools",
        )));
    }
    Ok(pools)
}

/// Parses a PCI BDF string (`"0000:01:00.0"` or `"01:00.0"`) into `(segment, bus, devfn)`.
pub fn parse_pci_bdf(bdf: &str) -> Result<(u16, u8, u8), CoreError> {
    let trimmed: &str = bdf.trim();
    let (seg, bus_str, dev_fn_str): (u16, &str, &str) =
        match trimmed.split(':').collect::<Vec<&str>>().as_slice() {
            [seg_s, bus_s, df_s] => {
                let seg_val: u16 = u16::from_str_radix(seg_s, 16).map_err(|_| {
                    CoreError::InvalidConfig(format!("invalid PCI segment in '{bdf}'"))
                })?;
                (seg_val, *bus_s, *df_s)
            }
            [bus_s, df_s] => (0u16, *bus_s, *df_s),
            _ => {
                return Err(CoreError::InvalidConfig(format!(
                    "invalid PCI BDF '{bdf}' (expected SSSS:BB:DD.F)"
                )));
            }
        };
    let bus: u8 = u8::from_str_radix(bus_str, 16)
        .map_err(|_| CoreError::InvalidConfig(format!("invalid PCI bus in '{bdf}'")))?;
    let df_parts: Vec<&str> = dev_fn_str.split('.').collect();
    if df_parts.len() != 2 {
        return Err(CoreError::InvalidConfig(format!(
            "invalid PCI dev.fn in '{bdf}'"
        )));
    }
    let dev: u8 = u8::from_str_radix(df_parts[0], 16)
        .map_err(|_| CoreError::InvalidConfig(format!("invalid PCI device in '{bdf}'")))?;
    let func: u8 = u8::from_str_radix(df_parts[1], 16)
        .map_err(|_| CoreError::InvalidConfig(format!("invalid PCI function in '{bdf}'")))?;
    if dev >= 32 || func >= 8 {
        return Err(CoreError::InvalidConfig(format!(
            "PCI dev/func out of range in '{bdf}'"
        )));
    }
    Ok((seg, bus, (dev << 3) | func))
}

/// Parsed partition CPU list paired with host `(package_id, core_id) -> thread_count`.
pub type ParsedHostCpus = (Vec<PartitionCpu>, HashMap<(u32, u32), u32>);

/// Parses `/proc/cpuinfo` text into `(PartitionCpu, host_core_thread_counts)` excluding Host CPU 0
/// and all SMT siblings of Host CPU 0.
pub fn parse_proc_cpuinfo_partition_cpus(
    cpuinfo: &str,
    requested_cpus: u32,
) -> Result<ParsedHostCpus, CoreError> {
    #[derive(Default)]
    struct RawCpu {
        processor: Option<u32>,
        apicid: Option<u32>,
        physical_id: u32,
        core_id: Option<u32>,
    }

    let mut raw_list: Vec<RawCpu> = Vec::<RawCpu>::new();
    let mut cur: RawCpu = RawCpu::default();
    let mut seen_any: bool = false;

    for line in cpuinfo.lines() {
        let trimmed: &str = line.trim();
        if trimmed.is_empty() {
            if seen_any {
                raw_list.push(cur);
                cur = RawCpu::default();
                seen_any = false;
            }
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key: &str = k.trim();
            let val: &str = v.trim();
            match key {
                "processor" => {
                    cur.processor = val.parse::<u32>().ok();
                    seen_any = true;
                }
                "apicid" => {
                    cur.apicid = val.parse::<u32>().ok();
                }
                "physical id" => {
                    if let Ok(p) = val.parse::<u32>() {
                        cur.physical_id = p;
                    }
                }
                "core id" => {
                    cur.core_id = val.parse::<u32>().ok();
                }
                _ => {}
            }
        }
    }
    if seen_any {
        raw_list.push(cur);
    }

    let mut all_cpus: Vec<(u32, u32, u32, u32)> = Vec::<(u32, u32, u32, u32)>::new();
    let mut core_counts: HashMap<(u32, u32), u32> = HashMap::<(u32, u32), u32>::new();
    let mut host_bsp_core: Option<(u32, u32)> = None;

    for rc in raw_list {
        let Some(cpu_id) = rc.processor else {
            continue;
        };
        let apic_id: u32 = rc.apicid.unwrap_or(cpu_id);
        let pkg: u32 = rc.physical_id;
        let core: u32 = rc.core_id.unwrap_or(cpu_id);
        if cpu_id == 0 {
            host_bsp_core = Some((pkg, core));
        }
        let count: &mut u32 = core_counts.entry((pkg, core)).or_insert(0);
        *count += 1;
        all_cpus.push((cpu_id, apic_id, pkg, core));
    }

    // Group non-CPU0-core threads by (package_id, core_id) so we always allocate whole physical cores!
    let mut by_core: BTreeMap<(u32, u32), Vec<(u32, u32)>> =
        BTreeMap::<(u32, u32), Vec<(u32, u32)>>::new();
    for (cpu_id, apic_id, pkg, core) in all_cpus {
        if cpu_id == 0 || host_bsp_core == Some((pkg, core)) {
            continue;
        }
        by_core
            .entry((pkg, core))
            .or_default()
            .push((cpu_id, apic_id));
    }

    let target: usize = usize::try_from(requested_cpus.max(1)).unwrap_or(1);
    let mut selected: Vec<PartitionCpu> = Vec::<PartitionCpu>::new();
    let mut next_uid: u32 = 0;

    for ((pkg, core), mut threads) in by_core {
        threads.sort_unstable_by_key(|&(cpu, _)| cpu);
        if !selected.is_empty() && selected.len() + threads.len() > target {
            break;
        }
        for (cpu_id, apic_id) in threads {
            selected.push(PartitionCpu {
                linux_cpu_id: cpu_id,
                apic_id,
                acpi_uid: next_uid,
                package_id: pkg,
                core_id: core,
            });
            next_uid += 1;
        }
        if selected.len() >= target {
            break;
        }
    }

    if selected.is_empty() {
        return Err(CoreError::InvalidConfig(String::from(
            "no eligible non-CPU0 host cores available for partition allocation",
        )));
    }
    Ok((selected, core_counts))
}

/// Parses an ACPI binary `MCFG` table and returns `(segment -> ecam_base_bus0)` entries.
pub fn parse_acpi_mcfg_ecam_bases(mcfg: &[u8]) -> BTreeMap<u16, u64> {
    let mut out: BTreeMap<u16, u64> = BTreeMap::<u16, u64>::new();
    if mcfg.len() < 44 || &mcfg[0..4] != b"MCFG" {
        return out;
    }
    let mut off: usize = 44;
    while off + 16 <= mcfg.len() {
        let base: u64 = u64::from_le_bytes([
            mcfg[off],
            mcfg[off + 1],
            mcfg[off + 2],
            mcfg[off + 3],
            mcfg[off + 4],
            mcfg[off + 5],
            mcfg[off + 6],
            mcfg[off + 7],
        ]);
        let seg: u16 = u16::from_le_bytes([mcfg[off + 8], mcfg[off + 9]]);
        if base != 0 {
            out.insert(seg, base);
        }
        off += 16;
    }
    out
}

/// Parses `/proc/iomem` lines for `"PCI MMCONFIG <seg>"` fallback ECAM addresses.
pub fn parse_iomem_mmconfig_bases(iomem: &str) -> BTreeMap<u16, u64> {
    let mut out: BTreeMap<u16, u64> = BTreeMap::<u16, u64>::new();
    for line in iomem.lines() {
        if !line.contains("PCI MMCONFIG") {
            continue;
        }
        let Some((range_part, label_part)) = line.split_once(':') else {
            continue;
        };
        let Some((start_s, _)) = range_part.trim().split_once('-') else {
            continue;
        };
        let Ok(base) = u64::from_str_radix(start_s.trim(), 16) else {
            continue;
        };
        let seg: u16 = label_part
            .split_whitespace()
            .skip_while(|t: &&str| *t != "MMCONFIG")
            .nth(1)
            .and_then(|s: &str| u16::from_str_radix(s, 16).ok())
            .unwrap_or(0);
        if base != 0 {
            out.insert(seg, base);
        }
    }
    out
}

/// Parses Linux `/sys/bus/pci/devices/<bdf>/resource` lines into memory BARs (`0..6`) or bridge
/// forwarding windows (`13..16`).
pub fn parse_pci_resource_file(
    content: &str,
    line_range: std::ops::Range<usize>,
) -> Vec<(u64, u64, MemorySpaceKind)> {
    let mut out: Vec<(u64, u64, MemorySpaceKind)> = Vec::<(u64, u64, MemorySpaceKind)>::new();
    for (idx, line) in content.lines().enumerate() {
        if !line_range.contains(&idx) {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 {
            continue;
        }
        let Ok(start) = parse_u64_auto(toks[0]) else {
            continue;
        };
        let Ok(end) = parse_u64_auto(toks[1]) else {
            continue;
        };
        let Ok(flags) = parse_u64_auto(toks[2]) else {
            continue;
        };
        if start == 0 || end < start || (flags & IORESOURCE_MEM) == 0 {
            continue;
        }
        let Some(len) = end.checked_sub(start).and_then(|d: u64| d.checked_add(1)) else {
            continue;
        };
        // A 64-bit-capable BAR programmed below 4 GiB is physically forwarded through the
        // Root Port's 32-bit aperture (`Mem32` / `PrefetchMem32`), while >= 4 GiB uses 64-bit.
        let is_64: bool = end >= 0x1_0000_0000;
        let is_pref: bool = (flags & IORESOURCE_PREFETCH) != 0;
        let space: MemorySpaceKind = match (is_64, is_pref) {
            (false, false) => MemorySpaceKind::Mem32,
            (false, true) => MemorySpaceKind::PrefetchMem32,
            (true, false) => MemorySpaceKind::Mem64,
            (true, true) => MemorySpaceKind::PrefetchMem64,
        };
        out.push((start, len, space));
    }
    out
}

/// Discovers live Linux host `ram_pools`, CPU topology, ACPI MCFG, and requested PCIe BDFs from
/// `/sys` and `/proc`, returning a validated `NativeLaunchSpec` ready for `NativePartitionSession::launch_live()`.
pub fn discover_live_launch_spec(
    profile: &OsProfile,
    extra_pci_bdfs: &[String],
    nvram_seed_path: Option<&Path>,
    extra_kstg_blobs: Vec<KstgBlob>,
    generation: u64,
) -> Result<NativeLaunchSpec, CoreError> {
    let ram_pools_raw: String = fs::read_to_string(DEFAULT_RAM_POOLS_PARAM_PATH).map_err(|e| {
        CoreError::InvalidConfig(format!(
            "failed to read {DEFAULT_RAM_POOLS_PARAM_PATH} (is sidekernel.ko loaded?): {e}"
        ))
    })?;
    let registered_pools: Vec<RegisteredHostPool> = parse_kernel_ram_pools_param(&ram_pools_raw)?;

    let cpuinfo: String = fs::read_to_string("/proc/cpuinfo")
        .map_err(|e| CoreError::InvalidConfig(format!("failed to read /proc/cpuinfo: {e}")))?;
    let (cpus, host_core_thread_counts): (Vec<PartitionCpu>, HashMap<(u32, u32), u32>) =
        parse_proc_cpuinfo_partition_cpus(&cpuinfo, profile.resources.cpu_count)?;

    let mut ecam_by_seg: BTreeMap<u16, u64> = fs::read("/sys/firmware/acpi/tables/MCFG")
        .map(|raw: Vec<u8>| parse_acpi_mcfg_ecam_bases(&raw))
        .unwrap_or_default();
    if ecam_by_seg.is_empty()
        && let Ok(iomem) = fs::read_to_string("/proc/iomem")
    {
        ecam_by_seg = parse_iomem_mmconfig_bases(&iomem);
    }

    let mut pci_bdfs: Vec<String> = Vec::<String>::new();
    if let Some(ref gpu) = profile.resources.gpu_pci_address {
        pci_bdfs.push(gpu.clone());
    }
    for extra in extra_pci_bdfs {
        if !pci_bdfs.iter().any(|existing: &String| existing == extra) {
            pci_bdfs.push(extra.clone());
        }
    }

    let (pci_roots, devices): (Vec<PciRootBridge>, Vec<PciLease>) =
        discover_pci_leases_from_sysfs(&pci_bdfs, &ecam_by_seg)?;

    let initial_nvram_entries: Vec<AuthenticatedNvramEntry> = match nvram_seed_path {
        Some(path) => {
            let raw: Vec<u8> = fs::read(path).map_err(|e| {
                CoreError::InvalidConfig(format!(
                    "failed to read NVRAM seed {}: {e}",
                    path.display()
                ))
            })?;
            parse_authenticated_nvram_store(&raw).map_err(|e| {
                CoreError::InvalidConfig(format!("invalid NVRAM seed {}: {e}", path.display()))
            })?
        }
        None => Vec::<AuthenticatedNvramEntry>::new(),
    };

    build_launch_spec_from_pools(
        cpus,
        host_core_thread_counts,
        registered_pools,
        pci_roots,
        devices,
        initial_nvram_entries,
        extra_kstg_blobs,
        generation,
    )
}

/// Pure-software synthesizer assembling a validated `NativeLaunchSpec` from discovered CPU,
/// PCI, and `RegisteredHostPool` descriptors (100% unit-testable with zero sysfs I/O!).
#[allow(clippy::too_many_arguments)]
pub fn build_launch_spec_from_pools(
    cpus: Vec<PartitionCpu>,
    host_core_thread_counts: HashMap<(u32, u32), u32>,
    registered_pools: Vec<RegisteredHostPool>,
    pci_roots: Vec<PciRootBridge>,
    devices: Vec<PciLease>,
    initial_nvram_entries: Vec<AuthenticatedNvramEntry>,
    mut extra_kstg_blobs: Vec<KstgBlob>,
    generation: u64,
) -> Result<NativeLaunchSpec, CoreError> {
    let bsp_apic_id: u32 = cpus
        .first()
        .ok_or_else(|| CoreError::InvalidConfig(String::from("partition requires >= 1 CPU")))?
        .apic_id;

    let mut low_memory: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
    let mut ram: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
    let mut dma_ranges: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
    let mut acpi_reclaim: Option<PhysicalRange> = None;
    let mut clock_nvs_pool: Option<PhysicalRange> = None;
    let mut clock_rt_pools: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
    let mut display_pool: Option<PhysicalRange> = None;

    for hp in &registered_pools {
        match hp.range.kind {
            MemoryKind::LowConventionalRam => low_memory.push(hp.range),
            MemoryKind::UsableRam => {
                ram.push(hp.range);
                if hp.range.length >= MIN_DMA_USABLE_POOL_BYTES {
                    dma_ranges.push(hp.range);
                } else if !extra_kstg_blobs.iter().any(|b: &KstgBlob| match b {
                    KstgBlob::Data { phys_addr, .. } | KstgBlob::ZeroFill { phys_addr, .. } => {
                        *phys_addr == hp.range.base
                    }
                }) {
                    // Auto-zero small non-DMA scratch/probe UsableRam pools (e.g. 8 KiB probe page).
                    extra_kstg_blobs.push(KstgBlob::ZeroFill {
                        phys_addr: hp.range.base,
                        byte_len: PAGE_SIZE,
                    });
                }
            }
            MemoryKind::AcpiReclaim => {
                acpi_reclaim = Some(hp.range);
            }
            MemoryKind::ClockNvs => {
                clock_nvs_pool = Some(hp.range);
            }
            MemoryKind::ClockRuntime => {
                clock_rt_pools.push(hp.range);
            }
            MemoryKind::DisplayRing => {
                display_pool = Some(hp.range);
            }
            MemoryKind::Reserved => {}
        }
    }

    let acpi_reclaim: PhysicalRange = acpi_reclaim.ok_or_else(|| {
        CoreError::InvalidConfig(String::from("ram_pools missing AcpiReclaim pool (kind=2)"))
    })?;
    let clock_nvs: PhysicalRange = clock_nvs_pool.ok_or_else(|| {
        CoreError::InvalidConfig(String::from("ram_pools missing ClockNvs pool (kind=4)"))
    })?;
    if clock_nvs.length < 2 * PAGE_SIZE {
        return Err(CoreError::InvalidConfig(String::from(
            "ClockNvs pool must be at least 8 KiB",
        )));
    }
    clock_rt_pools.sort_by_key(|r: &PhysicalRange| r.base);

    let (uefi_snap, uefi_mbox, reset_mbox, nvram_phys, smbios_phys): (
        u64,
        u64,
        Option<u64>,
        Option<u64>,
        Option<u64>,
    ) = if clock_rt_pools.len() >= 2 {
        let p0: PhysicalRange = clock_rt_pools[0];
        let p1: PhysicalRange = clock_rt_pools[1];
        let rst: Option<u64> = if p0.length >= 3 * PAGE_SIZE {
            Some(p0.base + 2 * PAGE_SIZE)
        } else {
            None
        };
        let nv: Option<u64> = if p1.length >= NVRAM_STORE_SIZE_BYTES {
            Some(p1.base)
        } else {
            None
        };
        let smb: Option<u64> = if p1.length >= NVRAM_STORE_SIZE_BYTES + SMBIOS_TABLE_SIZE_BYTES {
            Some(p1.base + NVRAM_STORE_SIZE_BYTES)
        } else {
            None
        };
        (p0.base, p0.base + PAGE_SIZE, rst, nv, smb)
    } else if let Some(p0) = clock_rt_pools.first().copied() {
        if p0.length < 2 * PAGE_SIZE {
            return Err(CoreError::InvalidConfig(String::from(
                "ClockRuntime pool must be at least 8 KiB",
            )));
        }
        let rst: Option<u64> = if p0.length >= 3 * PAGE_SIZE {
            Some(p0.base + 2 * PAGE_SIZE)
        } else {
            None
        };
        let nv: Option<u64> = if p0.length >= 3 * PAGE_SIZE + NVRAM_STORE_SIZE_BYTES {
            Some(p0.base + 3 * PAGE_SIZE)
        } else {
            None
        };
        let smb: Option<u64> =
            if p0.length >= 3 * PAGE_SIZE + NVRAM_STORE_SIZE_BYTES + SMBIOS_TABLE_SIZE_BYTES {
                Some(p0.base + 3 * PAGE_SIZE + NVRAM_STORE_SIZE_BYTES)
            } else {
                None
            };
        (p0.base, p0.base + PAGE_SIZE, rst, nv, smb)
    } else {
        return Err(CoreError::InvalidConfig(String::from(
            "ram_pools missing ClockRuntime pool (kind=5)",
        )));
    };

    let phantom_ioapic_phys: Option<u64> = display_pool.and_then(|d: PhysicalRange| {
        if d.length >= PHANTOM_IOAPIC_SIZE_BYTES {
            Some(d.base)
        } else {
            None
        }
    });

    // Pick largest < 4 GiB UsableRam pool (>= 128 MiB) for firmware page tables, stack, FVs, and HOBs.
    let fw_pool: PhysicalRange = ram
        .iter()
        .copied()
        .filter(|r: &PhysicalRange| r.end_exclusive() <= 0x1_0000_0000 && r.length >= 0x0800_0000)
        .max_by_key(|r: &PhysicalRange| r.length)
        .ok_or_else(|| {
            CoreError::InvalidConfig(String::from(
                "ram_pools requires a >= 128 MiB UsableRam pool below 4 GiB for EDK II firmware staging",
            ))
        })?;

    let allow_no_pci: bool = pci_roots.is_empty();
    let plan: PartitionPlan = PartitionPlanBuilder {
        bsp_apic_id,
        cpus,
        host_core_thread_counts,
        ram,
        low_memory,
        acpi_reclaim,
        pci_roots,
        devices,
        dma_ranges,
        timer: TimerPolicy::default(),
        tpm: None,
        private_memory: Some(PrivateMemoryLayout {
            epoch: generation.max(1),
            clock: Some(ClockMemoryLayout {
                acpi_snapshot_phys: clock_nvs.base,
                acpi_mailbox_phys: clock_nvs.base + PAGE_SIZE,
                uefi_snapshot_phys: uefi_snap,
                uefi_mailbox_phys: uefi_mbox,
            }),
            display: None,
            reset_mailbox_phys: reset_mbox,
            nvram_store_phys: nvram_phys,
            smbios3_table_phys: smbios_phys,
            phantom_ioapic_phys,
        }),
        direct_physical_msi: true,
    }
    .build()
    .map_err(|e| CoreError::InvalidConfig(format!("synthesized PartitionPlan invalid: {e}")))?;

    let hob_layout: HobLayoutConfig = HobLayoutConfig {
        hob_pool: PhysicalRange::new(
            fw_pool.base + 0x0400_0000,
            0x0004_0000,
            MemoryKind::UsableRam,
        )
        .map_err(|e| CoreError::InvalidConfig(e.to_string()))?,
        fv_placements: vec![
            FirmwareVolumePlacement::new("uefi_fv", fw_pool.base + 0x0100_0000),
            FirmwareVolumePlacement::new("bds_fv", fw_pool.base + 0x0200_0000),
        ],
        stack_region: PhysicalRange::new(
            fw_pool.base + 0x0020_0000,
            0x0001_0000,
            MemoryKind::UsableRam,
        )
        .map_err(|e| CoreError::InvalidConfig(e.to_string()))?,
        page_table_region: PhysicalRange::new(
            fw_pool.base + 0x0010_0000,
            0x0001_0000,
            MemoryKind::UsableRam,
        )
        .map_err(|e| CoreError::InvalidConfig(e.to_string()))?,
        cpu_phys_address_bits: 39,
        profile: FirmwareProfile {
            cpu_supports_1g_pages: true,
            patched_multi_root_segment_info: true,
            clock_provider_wired: true,
            allow_no_pci,
            ..FirmwareProfile::default()
        },
        graphics: None,
    };

    Ok(NativeLaunchSpec {
        plan,
        hob_layout,
        registered_pools,
        initial_nvram_entries,
        smbios_identity: SmbiosHardwareIdentity::default_bare_metal_fallback(),
        initial_time: CivilTime {
            year: 2026,
            month: 12,
            day: 31,
            hour: 12,
            minute: 34,
            second: 56,
            nanosecond: 0,
            timezone: 0,
            daylight: 0,
        },
        identity_map_gib: 8,
        extra_kstg_blobs,
    })
}

fn discover_pci_leases_from_sysfs(
    bdfs: &[String],
    ecam_by_seg: &BTreeMap<u16, u64>,
) -> Result<(Vec<PciRootBridge>, Vec<PciLease>), CoreError> {
    let mut devices: Vec<PciLease> = Vec::<PciLease>::new();
    let mut root_windows: BTreeMap<(u16, u8), Vec<PciApertureWindow>> =
        BTreeMap::<(u16, u8), Vec<PciApertureWindow>>::new();

    for bdf_str in bdfs {
        let (seg, bus, devfn): (u16, u8, u8) = parse_pci_bdf(bdf_str)?;
        let canonical_bdf: String =
            format!("{seg:04x}:{bus:02x}:{:02x}.{}", devfn >> 3, devfn & 0x7);
        let dev_dir: PathBuf = PathBuf::from("/sys/bus/pci/devices").join(&canonical_bdf);

        let group_link: PathBuf = fs::read_link(dev_dir.join("iommu_group")).map_err(|e| {
            CoreError::InvalidConfig(format!(
                "PCI device {canonical_bdf} missing iommu_group: {e}"
            ))
        })?;
        let iommu_group: u32 = group_link
            .file_name()
            .and_then(|s: &std::ffi::OsStr| s.to_str())
            .and_then(|s: &str| s.parse::<u32>().ok())
            .ok_or_else(|| {
                CoreError::InvalidConfig(format!("failed to parse iommu_group for {canonical_bdf}"))
            })?;

        let class_code: Option<u32> = fs::read_to_string(dev_dir.join("class"))
            .ok()
            .and_then(|s: String| parse_u32_auto(s.trim()).ok());

        let res_txt: String = fs::read_to_string(dev_dir.join("resource")).map_err(|e| {
            CoreError::InvalidConfig(format!(
                "failed to read PCI resource for {canonical_bdf}: {e}"
            ))
        })?;
        let bars: Vec<DeviceBar> = parse_pci_resource_file(&res_txt, 0..6)
            .into_iter()
            .map(
                |(base, length, space): (u64, u64, MemorySpaceKind)| DeviceBar {
                    base,
                    length,
                    space,
                },
            )
            .collect();

        // Try parent PCIe root port bridge forwarding windows (lines 13..16 of parent `resource`).
        let mut parent_wins: Vec<PciApertureWindow> = Vec::<PciApertureWindow>::new();
        if let Ok(canon_dev) = fs::canonicalize(&dev_dir)
            && let Some(parent_dir) = canon_dev.parent()
            && let Ok(parent_res) = fs::read_to_string(parent_dir.join("resource"))
        {
            for (base, length, space) in parse_pci_resource_file(&parent_res, 13..16) {
                parent_wins.push(PciApertureWindow {
                    base,
                    length,
                    space,
                });
            }
        }
        if parent_wins.is_empty() {
            for bar in &bars {
                let aligned_base: u64 = bar.base & !0x001F_FFFF;
                let aligned_end: u64 = (bar.base + bar.length + 0x001F_FFFF) & !0x001F_FFFF;
                parent_wins.push(PciApertureWindow {
                    base: aligned_base,
                    length: aligned_end.saturating_sub(aligned_base).max(0x0020_0000),
                    space: bar.space,
                });
            }
        }

        let win_list: &mut Vec<PciApertureWindow> = root_windows.entry((seg, bus)).or_default();
        for w in parent_wins {
            if !win_list.contains(&w) {
                win_list.push(w);
            }
        }

        devices.push(PciLease {
            segment: seg,
            bus,
            devfn,
            iommu_group,
            class_code,
            bars,
        });
    }

    let mut pci_roots: Vec<PciRootBridge> = Vec::<PciRootBridge>::new();
    for (next_uid, ((seg, bus), mmio_windows)) in (1u32..).zip(root_windows) {
        let ecam_base_bus0: u64 = ecam_by_seg.get(&seg).copied().ok_or_else(|| {
            CoreError::InvalidConfig(format!(
                "failed to discover PCIe ECAM base for segment {seg} from MCFG or /proc/iomem"
            ))
        })?;
        pci_roots.push(PciRootBridge {
            segment: seg,
            start_bus: bus,
            end_bus: bus,
            acpi_uid: next_uid,
            ecam_base_bus0,
            osc_granted_control_mask: 0x15,
            mmio_windows,
        });
    }

    Ok((pci_roots, devices))
}

fn uapi_kind_to_memory_kind(code: u32) -> Result<MemoryKind, CoreError> {
    match code {
        SK_RAM_KIND_USABLE => Ok(MemoryKind::UsableRam),
        SK_RAM_KIND_LOW_CONVENTIONAL => Ok(MemoryKind::LowConventionalRam),
        SK_RAM_KIND_ACPI_RECLAIM => Ok(MemoryKind::AcpiReclaim),
        SK_RAM_KIND_CLOCK_NVS => Ok(MemoryKind::ClockNvs),
        SK_RAM_KIND_CLOCK_RUNTIME => Ok(MemoryKind::ClockRuntime),
        SK_RAM_KIND_DISPLAY_RING => Ok(MemoryKind::DisplayRing),
        _ => Err(CoreError::InvalidConfig(format!(
            "unsupported sidekernel.ko ram_pools kind code {code}"
        ))),
    }
}

fn parse_u32_auto(s: &str) -> Result<u32, CoreError> {
    let t: &str = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
    } else {
        t.parse::<u32>()
    }
    .map_err(|_| CoreError::InvalidConfig(format!("invalid u32 value '{t}'")))
}

fn parse_u64_auto(s: &str) -> Result<u64, CoreError> {
    let t: &str = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        t.parse::<u64>()
    }
    .map_err(|_| CoreError::InvalidConfig(format!("invalid u64 value '{t}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stage10_ram_pools_and_synthesizes_valid_launch_spec() {
        let param: &str = "0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x1e000000:0,3:0x5f000000:0x80000:2,4:0x5f100000:0x2000:4,5:0x5f102000:0x3000:5,6:0x5f140000:0x44000:5,7:0x5f190000:0x1000:6,8:0x5f200000:0x2000:0\n";
        let pools: Vec<RegisteredHostPool> =
            parse_kernel_ram_pools_param(param).expect("parse ram_pools");
        assert_eq!(pools.len(), 9);
        assert_eq!(pools[0].range.kind, MemoryKind::LowConventionalRam);
        assert_eq!(pools[6].range.kind, MemoryKind::ClockRuntime);
        assert_eq!(pools[7].range.kind, MemoryKind::DisplayRing);

        let cpuinfo: &str = "\
processor\t: 0
physical id\t: 0
core id\t\t: 0
apicid\t\t: 0

processor\t: 1
physical id\t: 0
core id\t\t: 1
apicid\t\t: 1

processor\t: 2
physical id\t: 0
core id\t\t: 2
apicid\t\t: 2
";
        let (cpus, counts): (Vec<PartitionCpu>, HashMap<(u32, u32), u32>) =
            parse_proc_cpuinfo_partition_cpus(cpuinfo, 2).expect("parse cpuinfo");
        assert_eq!(cpus.len(), 2);
        assert_eq!(cpus[0].linux_cpu_id, 1);
        assert_eq!(cpus[1].linux_cpu_id, 2);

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

        let spec: NativeLaunchSpec = build_launch_spec_from_pools(
            cpus,
            counts,
            pools,
            pci_roots,
            devices,
            Vec::new(),
            Vec::new(),
            1,
        )
        .expect("synthesize launch spec");
        assert_eq!(spec.plan.dma_ranges.len(), 2); // Only Pool 1 & Pool 2 (>= 1 MiB)!
        assert_eq!(spec.plan.ram.len(), 3); // Pool 1, Pool 2, Pool 8
        assert_eq!(spec.extra_kstg_blobs.len(), 1); // Auto-zeroed Pool 8 probe page
        let pm: PrivateMemoryLayout = spec.plan.private_memory.expect("private_memory");
        assert_eq!(pm.nvram_store_phys, Some(0x5F14_0000));
        assert_eq!(pm.smbios3_table_phys, Some(0x5F18_0000));
        assert_eq!(pm.reset_mailbox_phys, Some(0x5F10_4000));
        assert_eq!(pm.phantom_ioapic_phys, Some(0x5F19_0000));
    }

    #[test]
    fn parses_pci_bdf_mcfg_and_resource_lines() {
        assert_eq!(parse_pci_bdf("0000:01:00.0").expect("bdf"), (0, 1, 0));
        assert_eq!(
            parse_pci_bdf("0001:04:02.3").expect("bdf"),
            (1, 4, (2 << 3) | 3)
        );
        assert!(parse_pci_bdf("invalid").is_err());

        let mut mcfg: Vec<u8> = vec![0u8; 60];
        mcfg[0..4].copy_from_slice(b"MCFG");
        mcfg[44..52].copy_from_slice(&0xB000_0000u64.to_le_bytes());
        mcfg[52..54].copy_from_slice(&0u16.to_le_bytes());
        let bases: BTreeMap<u16, u64> = parse_acpi_mcfg_ecam_bases(&mcfg);
        assert_eq!(bases.get(&0), Some(&0xB000_0000));

        let iomem: &str = "b0000000-bfffffff : PCI MMCONFIG 0000 [bus 00-ff]\n";
        assert_eq!(
            parse_iomem_mmconfig_bases(iomem).get(&0),
            Some(&0xB000_0000)
        );

        let res: &str = "0x00000000fe600000 0x00000000fe603fff 0x0000000000140204\n\
                         0x0000000200000000 0x000000020fffffff 0x000000000014220c\n";
        let bars: Vec<(u64, u64, MemorySpaceKind)> = parse_pci_resource_file(res, 0..6);
        assert_eq!(
            bars,
            vec![
                (0xFE60_0000, 0x4000, MemorySpaceKind::Mem32),
                (0x2_0000_0000, 0x1000_0000, MemorySpaceKind::PrefetchMem64),
            ]
        );
    }
}
