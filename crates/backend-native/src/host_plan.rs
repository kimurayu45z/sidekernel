//! Live Linux host `ram_pools` & sysfs `PartitionPlan` synthesizer (`#![forbid(unsafe_code)]`).
//!
//! Translates live kernel module state (`/sys/module/sidekernel/parameters/ram_pools`,
//! `/proc/cpuinfo`, `/sys/firmware/acpi/tables/{MCFG,TPM2}`, `/proc/iomem`, and
//! `/sys/bus/pci/devices/<bdf>/`) plus an `OsProfile` into a validated `NativeLaunchSpec`
//! ready for `NativePartitionSession::launch_live()`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sidekernel_clock::CivilTime;
use sidekernel_core::{BootSource, CoreError, OsProfile};
use sidekernel_native_uapi::{
    KstgBlob, SK_RAM_KIND_ACPI_RECLAIM, SK_RAM_KIND_CLOCK_NVS, SK_RAM_KIND_CLOCK_RUNTIME,
    SK_RAM_KIND_DISPLAY_RING, SK_RAM_KIND_LOW_CONVENTIONAL, SK_RAM_KIND_USABLE,
};
use sidekernel_partition::{
    ClockMemoryLayout, DeviceBar, DisplayRingLayout, MemoryKind, MemorySpaceKind,
    NVRAM_STORE_SIZE_BYTES, PAGE_SIZE, PHANTOM_IOAPIC_SIZE_BYTES, PartitionCpu, PartitionPlan,
    PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
    PrivateMemoryLayout, SMBIOS_TABLE_SIZE_BYTES, TimerPolicy, Tpm2Interface,
};
use sidekernel_payload::{
    AuthenticatedNvramEntry, FirmwareProfile, FirmwareVolumePlacement, GraphicsInfoHob,
    HobLayoutConfig, SmbiosHardwareIdentity, parse_authenticated_nvram_store,
};

use crate::RegisteredHostPool;

/// Default sysfs path exposing `sidekernel.ko`'s active `ram_pools` module parameter.
pub const DEFAULT_RAM_POOLS_PARAM_PATH: &str = "/sys/module/sidekernel/parameters/ram_pools";

const IORESOURCE_MEM: u64 = 0x0000_0200;
const IORESOURCE_PREFETCH: u64 = 0x0000_2000;
const MIN_DMA_USABLE_POOL_BYTES: u64 = 0x0010_0000; // 1 MiB
const FALLBACK_UNIX_SECS: i64 = 1_798_720_496; // 2026-12-31T12:34:56Z

/// Parsed partition CPU list paired with host `(package_id, core_id) -> thread_count`.
pub type ParsedHostCpus = (Vec<PartitionCpu>, HashMap<(u32, u32), u32>);

type DiscoveredPciLeases = (Vec<PciRootBridge>, Vec<PciLease>, Option<(u16, u8, u8)>);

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

/// Optional platform parameters passed into `build_launch_spec_from_pools`.
#[derive(Debug, Clone, Copy)]
pub struct LaunchSynthesisOptions {
    pub cpu_phys_address_bits: u8,
    pub display_width: u32,
    pub display_height: u32,
    pub tpm: Option<Tpm2Interface>,
    pub initial_time: CivilTime,
    /// Explicit `(segment, bus, devfn)` of a QEMU `bochs-display` (`0x1234:0x1111`) adapter when
    /// running offline QEMU verification. Must stay `None` for real bare-metal NVIDIA/AMD/Intel
    /// GPUs so `UefiPayloadPkg/GraphicsOutputDxe` never hijacks uninitialized GDDR BAR1 (`Trap #1`).
    pub bochs_display_bdf: Option<(u16, u8, u8)>,
}

impl Default for LaunchSynthesisOptions {
    fn default() -> Self {
        Self {
            cpu_phys_address_bits: 39,
            display_width: 1024,
            display_height: 768,
            tpm: None,
            initial_time: CivilTime::from_civil_seconds(FALLBACK_UNIX_SECS, 0, 0, 0)
                .expect("fallback civil time"),
            bochs_display_bdf: None,
        }
    }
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

/// Canonicalizes a PCI BDF (`"01:00.0"` or `"0000:01:00.0"`) into lowercase `"ssss:bb:dd.f"`.
pub fn canonicalize_pci_bdf(raw: &str) -> Result<String, CoreError> {
    let (seg, bus, devfn): (u16, u8, u8) = parse_pci_bdf(raw)?;
    Ok(format!(
        "{seg:04x}:{bus:02x}:{:02x}.{}",
        devfn >> 3,
        devfn & 0x7
    ))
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

/// Parses physical address width (e.g. `address sizes : 39 bits physical, 48 bits virtual`)
/// from `/proc/cpuinfo`, falling back to `39` bits when absent.
pub fn parse_proc_cpuinfo_phys_bits(cpuinfo: &str) -> u8 {
    for line in cpuinfo.lines() {
        let trimmed: &str = line.trim();
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim() == "address sizes"
            && let Some(first_tok) = v.split_whitespace().next()
            && let Ok(bits) = first_tok.parse::<u8>()
            && (36..=52).contains(&bits)
        {
            return bits;
        }
    }
    39
}

/// Parses `/proc/cpuinfo` text into `(PartitionCpu, host_core_thread_counts)` excluding Host CPU 0
/// and all SMT siblings of Host CPU 0.
pub fn parse_proc_cpuinfo_partition_cpus(
    cpuinfo: &str,
    requested_cpus: u32,
) -> Result<ParsedHostCpus, CoreError> {
    parse_proc_cpuinfo_partition_cpus_with_hybrid(cpuinfo, requested_cpus, None)
}

/// Hybrid-aware variant of [`parse_proc_cpuinfo_partition_cpus`].
///
/// When `p_core_cpus` is `Some` and non-empty (e.g. parsed from `/sys/devices/cpu_core/cpus` on
/// Intel Alder Lake / Raptor Lake / Arrow Lake hybrid CPUs), whole physical Performance cores are
/// allocated exclusively in Tier 1 so Windows receives homogeneous high-boost P-cores while Host
/// Linux retains CPU 0 + E-cores. Tier 2 (non-P-core / E-core) is entered ONLY if `tier1_p_cores`
/// is empty or completely exhausted and `requested_cpus` still requires additional threads.
pub fn parse_proc_cpuinfo_partition_cpus_with_hybrid(
    cpuinfo: &str,
    requested_cpus: u32,
    p_core_cpus: Option<&BTreeSet<u32>>,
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

    type CoreThreads = ((u32, u32), Vec<(u32, u32)>);
    let p_set_opt: Option<&BTreeSet<u32>> =
        p_core_cpus.filter(|set: &&BTreeSet<u32>| !set.is_empty());
    let mut tier1_p_cores: Vec<CoreThreads> = Vec::<CoreThreads>::new();
    let mut tier2_other_cores: Vec<CoreThreads> = Vec::<CoreThreads>::new();

    for ((pkg, core), mut threads) in by_core {
        threads.sort_unstable_by_key(|&(cpu, _): &(u32, u32)| cpu);
        let is_p_core: bool = p_set_opt.is_some_and(|pset: &BTreeSet<u32>| {
            !threads.is_empty()
                && threads
                    .iter()
                    .all(|&(cpu, _): &(u32, u32)| pset.contains(&cpu))
        });
        if is_p_core {
            tier1_p_cores.push(((pkg, core), threads));
        } else {
            tier2_other_cores.push(((pkg, core), threads));
        }
    }

    let target: usize = usize::try_from(requested_cpus.max(1)).unwrap_or(1);
    let mut selected: Vec<PartitionCpu> = Vec::<PartitionCpu>::new();
    let mut next_uid: u32 = 0;

    let mut tier1_exhausted: bool = true;
    for ((pkg, core), threads) in &tier1_p_cores {
        if !selected.is_empty() && selected.len() + threads.len() > target {
            tier1_exhausted = false;
            break;
        }
        for &(cpu_id, apic_id) in threads {
            selected.push(PartitionCpu {
                linux_cpu_id: cpu_id,
                apic_id,
                acpi_uid: next_uid,
                package_id: *pkg,
                core_id: *core,
            });
            next_uid += 1;
        }
        if selected.len() >= target {
            tier1_exhausted = false;
            break;
        }
    }

    if selected.len() < target && tier1_exhausted {
        if !tier1_p_cores.is_empty() && !tier2_other_cores.is_empty() {
            eprintln!(
                "[sidekernel-cpu] WARN: requested {requested_cpus} CPUs exceeds available non-BSP P-core threads ({}); spilling into mixed P+E cores",
                selected.len()
            );
        }
        for ((pkg, core), threads) in &tier2_other_cores {
            if !selected.is_empty() && selected.len() + threads.len() > target {
                break;
            }
            for &(cpu_id, apic_id) in threads {
                selected.push(PartitionCpu {
                    linux_cpu_id: cpu_id,
                    apic_id,
                    acpi_uid: next_uid,
                    package_id: *pkg,
                    core_id: *core,
                });
                next_uid += 1;
            }
            if selected.len() >= target {
                break;
            }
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

/// Scans an ACPI tables directory (e.g. `/sys/firmware/acpi/tables`) for `MCFG` and all
/// numbered `MCFG1`, `MCFG2`, ... tables exposed by multi-MCFG motherboards (`R41-P0-01`).
pub fn discover_acpi_mcfg_ecam_bases_from_dir(acpi_tables_dir: &Path) -> BTreeMap<u16, u64> {
    let mut out: BTreeMap<u16, u64> = BTreeMap::<u16, u64>::new();
    let Ok(entries) = fs::read_dir(acpi_tables_dir) else {
        return out;
    };
    let mut matching_paths: Vec<PathBuf> = Vec::<PathBuf>::new();
    for entry in entries.flatten() {
        let name: String = entry.file_name().to_string_lossy().to_string();
        let is_mcfg: bool = name == "MCFG"
            || name.strip_prefix("MCFG").is_some_and(|suffix: &str| {
                !suffix.is_empty() && suffix.bytes().all(|b: u8| b.is_ascii_digit())
            });
        if is_mcfg && entry.path().is_file() {
            matching_paths.push(entry.path());
        }
    }
    matching_paths.sort();
    for path in matching_paths {
        if let Ok(raw) = fs::read(&path) {
            for (seg, base) in parse_acpi_mcfg_ecam_bases(&raw) {
                out.entry(seg).or_insert(base);
            }
        }
    }
    out
}

/// Parses `/proc/iomem` lines for `"PCI MMCONFIG <seg>"` or Linux 6.13+ `"PCI ECAM <seg>"`
/// fallback ECAM addresses (`R41-P0-01`).
pub fn parse_iomem_mmconfig_bases(iomem: &str) -> BTreeMap<u16, u64> {
    let mut out: BTreeMap<u16, u64> = BTreeMap::<u16, u64>::new();
    for line in iomem.lines() {
        let marker: &str = if line.contains("PCI MMCONFIG") {
            "MMCONFIG"
        } else if line.contains("PCI ECAM") {
            "ECAM"
        } else {
            continue;
        };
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
            .skip_while(|t: &&str| *t != marker)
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

/// Resolves host UTC `CivilTime` from `override_unix_secs` or live `SystemTime::now()` (`R31-P2-02`).
pub fn resolve_initial_civil_time(override_unix_secs: Option<i64>) -> CivilTime {
    let secs: i64 = override_unix_secs.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d: std::time::Duration| i64::try_from(d.as_secs()).ok())
            .unwrap_or(FALLBACK_UNIX_SECS)
    });
    CivilTime::from_civil_seconds(secs, 0, 0, 0).unwrap_or_else(|_| {
        CivilTime::from_civil_seconds(FALLBACK_UNIX_SECS, 0, 0, 0).expect("fallback civil time")
    })
}

/// Descriptor of one PCI function belonging to a Linux IOMMU group (`R32-P2-01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciGroupMemberInfo {
    /// Canonical PCI BDF (`"ssss:bb:dd.f"`).
    pub bdf: String,
    /// `true` for PCI-to-PCI / CardBus bridge headers (`header_type != 0x00`), which are never
    /// leased directly as partition endpoints.
    pub is_bridge: bool,
    /// `true` for host-critical chipset functions (e.g. PCH Shared SRAM `0x0500xx`, SMBus
    /// `0x0c05xx`, Host/ISA/LPC bridges, legacy System Peripherals `0x08xxxx`) that must NEVER
    /// be auto-expanded even when sharing a multi-function slot like `0000:00:14.{0,2}` (`Trap #3`).
    pub is_unsafe_host_companion: bool,
}

/// Returns `true` for host-critical PCI chipset classes that must never be swept into a guest
/// partition via same-slot IOMMU group expansion (`Trap #3`).
pub fn is_unsafe_host_companion_class(class_code: u32) -> bool {
    let base_class: u32 = (class_code >> 16) & 0xFF;
    let base_sub: u32 = (class_code >> 8) & 0xFFFF;
    base_class == 0x05 // Memory Controller / PCH Shared SRAM (e.g. 0000:00:14.2)
        || base_class == 0x08 // Base System Peripheral (PIC/DMA/Timer/RTC)
        || base_sub == 0x0600 // Host Bridge
        || base_sub == 0x0601 // ISA Bridge
        || base_sub == 0x0602 // EISA Bridge
        || base_sub == 0x0c05 // SMBus Controller
}

/// Expands requested PCIe BDFs to include all sibling endpoint functions sharing the same
/// `(segment, bus, device)` multi-function slot inside their IOMMU group (e.g. discrete GPU `.0`
/// plus HDMI Audio `.1`), skipping bridge functions and rejecting unisolated foreign-slot endpoints
/// (`R32-P2-01`).
pub fn expand_iommu_group_endpoints(
    requested_bdfs: &[String],
    groups: &BTreeMap<u32, Vec<PciGroupMemberInfo>>,
    bdf_to_group: &BTreeMap<String, u32>,
) -> Result<Vec<String>, CoreError> {
    let mut requested_canonical: Vec<String> = Vec::<String>::with_capacity(requested_bdfs.len());
    let mut requested_set: BTreeSet<String> = BTreeSet::<String>::new();
    let mut requested_slots: BTreeSet<(u16, u8, u8)> = BTreeSet::<(u16, u8, u8)>::new();

    for raw in requested_bdfs {
        let (seg, bus, devfn): (u16, u8, u8) = parse_pci_bdf(raw)?;
        let canon: String = format!("{seg:04x}:{bus:02x}:{:02x}.{}", devfn >> 3, devfn & 0x7);
        if requested_set.insert(canon.clone()) {
            requested_canonical.push(canon);
        }
        requested_slots.insert((seg, bus, devfn >> 3));
    }

    let mut expanded: Vec<String> = Vec::<String>::new();
    let mut seen: BTreeSet<String> = BTreeSet::<String>::new();

    for req_bdf in &requested_canonical {
        let Some(&group_id) = bdf_to_group.get(req_bdf) else {
            if seen.insert(req_bdf.clone()) {
                expanded.push(req_bdf.clone());
            }
            continue;
        };
        let Some(members) = groups.get(&group_id) else {
            if seen.insert(req_bdf.clone()) {
                expanded.push(req_bdf.clone());
            }
            continue;
        };
        let mut sorted_members: Vec<&PciGroupMemberInfo> = members.iter().collect();
        sorted_members
            .sort_by(|a: &&PciGroupMemberInfo, b: &&PciGroupMemberInfo| a.bdf.cmp(&b.bdf));

        for member in sorted_members {
            if member.is_bridge {
                continue;
            }
            let (m_seg, m_bus, m_devfn): (u16, u8, u8) = parse_pci_bdf(&member.bdf)?;
            let m_canon: String = format!(
                "{m_seg:04x}:{m_bus:02x}:{:02x}.{}",
                m_devfn >> 3,
                m_devfn & 0x7
            );
            if member.is_unsafe_host_companion {
                return Err(CoreError::InvalidConfig(format!(
                    "PCI device {req_bdf} shares IOMMU group {group_id} with host-critical chipset function {m_canon}; refusing passthrough to protect Host Linux"
                )));
            }
            let same_slot: bool = requested_slots.contains(&(m_seg, m_bus, m_devfn >> 3));
            let explicitly_requested: bool = requested_set.contains(&m_canon);
            if same_slot || explicitly_requested {
                if seen.insert(m_canon.clone()) {
                    expanded.push(m_canon);
                }
            } else {
                return Err(CoreError::InvalidConfig(format!(
                    "PCI device {req_bdf} shares IOMMU group {group_id} with unrequested non-bridge endpoint {m_canon}; assign both devices explicitly or move the device to an ACS-isolated PCIe slot"
                )));
            }
        }
    }

    Ok(expanded)
}

/// Discovers IOMMU group siblings from `sysfs_root` (typically `/sys`) and expands multi-function
/// endpoint groups via [`expand_iommu_group_endpoints`] (`R32-P2-01`).
pub fn expand_requested_pci_bdfs_from_sysfs(
    requested_bdfs: &[String],
    sysfs_root: &Path,
) -> Result<Vec<String>, CoreError> {
    if requested_bdfs.is_empty() {
        return Ok(Vec::<String>::new());
    }
    let mut groups: BTreeMap<u32, Vec<PciGroupMemberInfo>> =
        BTreeMap::<u32, Vec<PciGroupMemberInfo>>::new();
    let mut bdf_to_group: BTreeMap<String, u32> = BTreeMap::<String, u32>::new();

    for raw in requested_bdfs {
        let (seg, bus, devfn): (u16, u8, u8) = parse_pci_bdf(raw)?;
        let canon: String = format!("{seg:04x}:{bus:02x}:{:02x}.{}", devfn >> 3, devfn & 0x7);
        let dev_dir: PathBuf = sysfs_root.join("bus/pci/devices").join(&canon);
        let group_link: PathBuf = fs::read_link(dev_dir.join("iommu_group")).map_err(|e| {
            CoreError::InvalidConfig(format!("PCI device {canon} missing iommu_group: {e}"))
        })?;
        let group_id: u32 = group_link
            .file_name()
            .and_then(|s: &std::ffi::OsStr| s.to_str())
            .and_then(|s: &str| s.parse::<u32>().ok())
            .ok_or_else(|| {
                CoreError::InvalidConfig(format!("failed to parse iommu_group for {canon}"))
            })?;
        bdf_to_group.insert(canon.clone(), group_id);

        if groups.contains_key(&group_id) {
            continue;
        }
        let group_devs_dir: PathBuf = sysfs_root
            .join("kernel/iommu_groups")
            .join(group_id.to_string())
            .join("devices");
        let fallback_devs_dir: PathBuf = dev_dir.join("iommu_group/devices");
        let scan_dir: &Path = if group_devs_dir.is_dir() {
            &group_devs_dir
        } else {
            &fallback_devs_dir
        };
        let mut members: Vec<PciGroupMemberInfo> = Vec::<PciGroupMemberInfo>::new();
        if let Ok(entries) = fs::read_dir(scan_dir) {
            for entry in entries.flatten() {
                let name: String = entry.file_name().to_string_lossy().to_string();
                if parse_pci_bdf(&name).is_err() {
                    continue;
                }
                let m_dir: PathBuf = sysfs_root.join("bus/pci/devices").join(&name);
                let is_bridge: bool = is_pci_bridge_sysfs(&m_dir);
                let is_unsafe_host_companion: bool = is_unsafe_host_companion_sysfs(&m_dir);
                members.push(PciGroupMemberInfo {
                    bdf: name,
                    is_bridge,
                    is_unsafe_host_companion,
                });
            }
        }
        if members.is_empty() {
            members.push(PciGroupMemberInfo {
                bdf: canon,
                is_bridge: is_pci_bridge_sysfs(&dev_dir),
                is_unsafe_host_companion: is_unsafe_host_companion_sysfs(&dev_dir),
            });
        }
        groups.insert(group_id, members);
    }

    expand_iommu_group_endpoints(requested_bdfs, &groups, &bdf_to_group)
}

fn is_unsafe_host_companion_sysfs(dev_dir: &Path) -> bool {
    fs::read_to_string(dev_dir.join("class"))
        .ok()
        .and_then(|raw: String| parse_u32_auto(raw.trim()).ok())
        .is_some_and(is_unsafe_host_companion_class)
}

fn is_pci_bridge_sysfs(dev_dir: &Path) -> bool {
    // Prefer PCI config header type byte at offset 0x0e (`bits[6:0] != 0` => bridge).
    if let Ok(cfg) = fs::read(dev_dir.join("config"))
        && cfg.len() > 0x0e
    {
        return (cfg[0x0e] & 0x7f) != 0;
    }
    // Fallback to PCI class code (`0x0604xx` PCI-to-PCI bridge, `0x0607xx` CardBus bridge).
    if let Ok(raw) = fs::read_to_string(dev_dir.join("class"))
        && let Ok(cls) = parse_u32_auto(raw.trim())
    {
        let base_sub: u32 = (cls >> 8) & 0xFFFF;
        return base_sub == 0x0604 || base_sub == 0x0607;
    }
    false
}

/// Resolves the innermost owning PCIe endpoint BDF (`"ssss:bb:dd.f"`) for a Linux block device
/// path such as `"/dev/nvme1n1"` via `<sysfs_root>/class/block/<name>` (`R33-P1-03`).
///
/// Returns `None` for non-`/dev/` paths (e.g. image files) or virtual block devices without a
/// PCI parent.
pub fn resolve_pci_bdf_for_block_device(dev_path: &str, sysfs_root: &Path) -> Option<String> {
    let trimmed: &str = dev_path.trim();
    let leaf: &str = trimmed.strip_prefix("/dev/")?;
    if leaf.is_empty() || leaf.contains('/') {
        return None;
    }
    let class_entry: PathBuf = sysfs_root.join("class/block").join(leaf);
    let resolved: PathBuf = fs::canonicalize(&class_entry)
        .or_else(|_| fs::read_link(&class_entry))
        .ok()?;
    // Walk components in order and keep the LAST valid PCI BDF (innermost endpoint, not upstream bridge).
    let mut innermost: Option<String> = None;
    for comp in resolved.components() {
        let name: &str = comp.as_os_str().to_str()?;
        if let Ok((seg, bus, devfn)) = parse_pci_bdf(name) {
            innermost = Some(format!(
                "{seg:04x}:{bus:02x}:{:02x}.{}",
                devfn >> 3,
                devfn & 0x7
            ));
        }
    }
    innermost
}

/// Discovers live Linux host `ram_pools`, CPU topology, ACPI MCFG/TPM2, and requested PCIe BDFs
/// from `/sys` and `/proc`, returning a validated `NativeLaunchSpec` ready for
/// `NativePartitionSession::launch_live()`.
pub fn discover_live_launch_spec(
    profile: &OsProfile,
    extra_pci_bdfs: &[String],
    nvram_seed_path: Option<&Path>,
    clock_unix_secs_override: Option<i64>,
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
    let host_p_cores: BTreeSet<u32> = fs::read_to_string("/sys/devices/cpu_core/cpus")
        .map(|s: String| sidekernel_core::parse_linux_cpulist(&s))
        .unwrap_or_default();
    let p_cores_opt: Option<&BTreeSet<u32>> = if host_p_cores.is_empty() {
        None
    } else {
        Some(&host_p_cores)
    };
    let (cpus, host_core_thread_counts): ParsedHostCpus =
        parse_proc_cpuinfo_partition_cpus_with_hybrid(
            &cpuinfo,
            profile.resources.cpu_count,
            p_cores_opt,
        )?;
    let cpu_phys_address_bits: u8 = parse_proc_cpuinfo_phys_bits(&cpuinfo);

    let mut ecam_by_seg: BTreeMap<u16, u64> =
        discover_acpi_mcfg_ecam_bases_from_dir(Path::new("/sys/firmware/acpi/tables"));
    if ecam_by_seg.is_empty()
        && let Ok(iomem) = fs::read_to_string("/proc/iomem")
    {
        ecam_by_seg = parse_iomem_mmconfig_bases(&iomem);
    }

    let mut pci_bdfs: Vec<String> = Vec::<String>::new();
    let mut push_unique_bdf = |raw: &str| {
        let canonical: String = match parse_pci_bdf(raw) {
            Ok((seg, bus, devfn)) => {
                format!("{seg:04x}:{bus:02x}:{:02x}.{}", devfn >> 3, devfn & 0x7)
            }
            Err(_) => raw.trim().to_string(),
        };
        if !pci_bdfs
            .iter()
            .any(|existing: &String| existing == &canonical)
        {
            pci_bdfs.push(canonical);
        }
    };
    if let Some(ref gpu) = profile.resources.gpu_pci_address {
        push_unique_bdf(gpu);
    }
    for extra_profile_bdf in &profile.resources.extra_pci_addresses {
        push_unique_bdf(extra_profile_bdf);
    }
    // R33-P1-03 & R41-P1-04: Automatically resolve the owning PCIe storage controller for
    // `/dev/...` boot disks, and fail fast if `BootSource::InstallIso` points to a host `.iso`
    // file (zero-hypervisor bare-metal partitions have no virtual CD-ROM drive!).
    let boot_disk_path: &str = match &profile.boot_source {
        BootSource::ExistingDisk { disk_path, .. } => disk_path.as_str(),
        BootSource::InstallIso {
            iso_path,
            target_disk_path,
            ..
        } => {
            if !iso_path.trim().is_empty() && !iso_path.starts_with("/dev/") {
                return Err(CoreError::InvalidConfig(format!(
                    "bare-metal NativeBackend cannot attach host ISO file '{iso_path}' as a virtual CD-ROM (no hypervisor); flash the ISO to a physical USB drive on a leased xHCI controller or prepare a dedicated EFI SSD and use ExistingDisk"
                )));
            }
            target_disk_path.as_str()
        }
    };
    if let Some(storage_bdf) = resolve_pci_bdf_for_block_device(boot_disk_path, Path::new("/sys")) {
        push_unique_bdf(&storage_bdf);
    }
    for extra in extra_pci_bdfs {
        push_unique_bdf(extra);
    }

    let expanded_pci_bdfs: Vec<String> =
        expand_requested_pci_bdfs_from_sysfs(&pci_bdfs, Path::new("/sys"))?;
    let (pci_roots, devices, bochs_display_bdf): DiscoveredPciLeases =
        discover_pci_leases_from_sysfs(&expanded_pci_bdfs, &ecam_by_seg)?;

    // R44-P1-03: Verify that an explicit `gpu_pci_address` actually resolves to a leased PCI
    // Display Controller (class `0x03`) rather than an audio sibling, NVMe, or NIC BDF!
    if let Some(ref raw_gpu) = profile.resources.gpu_pci_address {
        let (gpu_seg, gpu_bus, gpu_devfn): (u16, u8, u8) = parse_pci_bdf(raw_gpu)?;
        let gpu_is_display: bool = devices.iter().any(|d: &PciLease| {
            d.segment == gpu_seg
                && d.bus == gpu_bus
                && d.devfn == gpu_devfn
                && d.is_display_controller()
        });
        if !gpu_is_display {
            return Err(CoreError::InvalidConfig(format!(
                "gpu_pci_address '{raw_gpu}' does not refer to a PCI Display Controller (class 0x03)"
            )));
        }
    }

    let tpm: Option<Tpm2Interface> = if profile.resources.tpm2_enabled {
        let acpi_tpm2_path: &Path = Path::new("/sys/firmware/acpi/tables/TPM2");
        if let Ok(raw_tpm2) = fs::read(acpi_tpm2_path) {
            match sidekernel_core::parse_acpi_tpm2_table(&raw_tpm2) {
                Some(info) if info.is_pure_mmio_crb() => Some(Tpm2Interface {
                    control_area_address: info.control_area_address,
                    start_method: info.start_method,
                    mmio_base: 0xFED4_0000,
                    mmio_length: 0x5000,
                }),
                Some(info) => {
                    eprintln!(
                        "[sidekernel-tpm] WARN: host ACPI TPM2 uses StartMethod={} ControlArea={:#x} (requires pure MMIO CRB StartMethod=7 at 0xFED40040); skipping physical TPM2 handoff",
                        info.start_method, info.control_area_address
                    );
                    None
                }
                None => {
                    eprintln!(
                        "[sidekernel-tpm] WARN: failed to parse /sys/firmware/acpi/tables/TPM2; skipping physical TPM2 handoff"
                    );
                    None
                }
            }
        } else {
            // Fallback for synthetic/QEMU environments exposing raw CRB MMIO in /proc/iomem without sysfs ACPI TPM2.
            let has_iomem_crb: bool = fs::read_to_string("/proc/iomem")
                .map(|s: String| s.contains("fed40000"))
                .unwrap_or(false);
            if has_iomem_crb {
                Some(Tpm2Interface {
                    control_area_address: 0xFED4_0040,
                    start_method: 7, // CRB
                    mmio_base: 0xFED4_0000,
                    mmio_length: 0x5000,
                })
            } else {
                None
            }
        }
    } else {
        None
    };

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
        None if profile.resources.secure_boot => {
            // Trap #2: Seed fresh bare-metal profiles with host factory UEFI `db`/`KEK` ESLs
            // (Microsoft Windows PCA + 3rd-Party UEFI CA 2011/2023 for NVIDIA/AMD GOP Option ROMs).
            crate::session_runtime::read_host_efivars_secure_boot_entries(Path::new(
                "/sys/firmware/efi/efivars",
            ))
        }
        None => Vec::<AuthenticatedNvramEntry>::new(),
    };

    let opts: LaunchSynthesisOptions = LaunchSynthesisOptions {
        cpu_phys_address_bits,
        display_width: profile.display.width,
        display_height: profile.display.height,
        tpm,
        initial_time: resolve_initial_civil_time(clock_unix_secs_override),
        bochs_display_bdf,
    };

    let mut spec: NativeLaunchSpec = build_launch_spec_from_pools_with_options(
        cpus,
        host_core_thread_counts,
        registered_pools,
        pci_roots,
        devices,
        initial_nvram_entries,
        extra_kstg_blobs,
        generation,
        opts,
    )?;
    // R41-P1-01: Forward genuine host motherboard/BIOS/CPU/DIMM identity from `/sys/firmware/dmi`
    // (or `/sys/class/dmi/id` + `/proc/cpuinfo` fallback) while keeping core/RAM counts partition-scoped.
    spec.smbios_identity = SmbiosHardwareIdentity::from_host_dmi_paths(
        Path::new("/sys/firmware/dmi/tables"),
        Path::new("/sys/class/dmi/id"),
        &cpuinfo,
    );
    Ok(spec)
}

/// Pure-software synthesizer assembling a validated `NativeLaunchSpec` with default options.
#[allow(clippy::too_many_arguments)]
pub fn build_launch_spec_from_pools(
    cpus: Vec<PartitionCpu>,
    host_core_thread_counts: HashMap<(u32, u32), u32>,
    registered_pools: Vec<RegisteredHostPool>,
    pci_roots: Vec<PciRootBridge>,
    devices: Vec<PciLease>,
    initial_nvram_entries: Vec<AuthenticatedNvramEntry>,
    extra_kstg_blobs: Vec<KstgBlob>,
    generation: u64,
) -> Result<NativeLaunchSpec, CoreError> {
    build_launch_spec_from_pools_with_options(
        cpus,
        host_core_thread_counts,
        registered_pools,
        pci_roots,
        devices,
        initial_nvram_entries,
        extra_kstg_blobs,
        generation,
        LaunchSynthesisOptions::default(),
    )
}

/// Pure-software synthesizer assembling a validated `NativeLaunchSpec` from discovered CPU,
/// PCI, `RegisteredHostPool`, graphics, TPM2, and UTC clock options (100% unit-testable!).
#[allow(clippy::too_many_arguments)]
pub fn build_launch_spec_from_pools_with_options(
    cpus: Vec<PartitionCpu>,
    host_core_thread_counts: HashMap<(u32, u32), u32>,
    registered_pools: Vec<RegisteredHostPool>,
    pci_roots: Vec<PciRootBridge>,
    devices: Vec<PciLease>,
    initial_nvram_entries: Vec<AuthenticatedNvramEntry>,
    mut extra_kstg_blobs: Vec<KstgBlob>,
    generation: u64,
    opts: LaunchSynthesisOptions,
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
    let mut display_pools: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();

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
                display_pools.push(hp.range);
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

    // Separate 4 KiB Phantom IOAPIC pool from a dedicated >= 1 MiB `SKFB` DisplayRing pool.
    let mut phantom_ioapic_phys: Option<u64> = None;
    let mut display_ring_layout: Option<DisplayRingLayout> = None;
    for d in &display_pools {
        if d.length >= 0x0010_0000 && display_ring_layout.is_none() {
            let slot_count: u32 = 3;
            let meta_bytes: u64 = sidekernel_display::RING_PIXEL_SLOTS_OFFSET;
            let raw_cap: u64 = d.length.saturating_sub(meta_bytes) / u64::from(slot_count);
            let slot_capacity: u64 = raw_cap & !(PAGE_SIZE - 1);
            if slot_capacity >= PAGE_SIZE {
                display_ring_layout = Some(DisplayRingLayout {
                    base: d.base,
                    slot_count,
                    slot_capacity,
                });
            }
        } else if d.length >= PHANTOM_IOAPIC_SIZE_BYTES
            && d.end_exclusive() <= 0x1_0000_0000
            && phantom_ioapic_phys.is_none()
        {
            phantom_ioapic_phys = Some(d.base);
        }
    }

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

    // Synthesize GraphicsInfoHob ONLY for QEMU `bochs-display` (`0x1234:0x1111`), NEVER for real
    // bare-metal NVIDIA/AMD/Intel GPUs whose VRAM BAR1 is uninitialized after FLR (`Trap #1`).
    let graphics: Option<GraphicsInfoHob> = synthesize_graphics_hob(
        &devices,
        opts.bochs_display_bdf,
        opts.display_width,
        opts.display_height,
    );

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
        tpm: opts.tpm,
        private_memory: Some(PrivateMemoryLayout {
            epoch: generation.max(1),
            clock: Some(ClockMemoryLayout {
                acpi_snapshot_phys: clock_nvs.base,
                acpi_mailbox_phys: clock_nvs.base + PAGE_SIZE,
                uefi_snapshot_phys: uefi_snap,
                uefi_mailbox_phys: uefi_mbox,
            }),
            display: display_ring_layout,
            reset_mailbox_phys: reset_mbox,
            nvram_store_phys: nvram_phys,
            smbios3_table_phys: smbios_phys,
            phantom_ioapic_phys,
        }),
        direct_physical_msi: true,
    }
    .build()
    .map_err(|e| CoreError::InvalidConfig(format!("synthesized PartitionPlan invalid: {e}")))?;

    let identity_map_gib: u64 = compute_identity_map_gib(&plan, opts.cpu_phys_address_bits);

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
        cpu_phys_address_bits: opts.cpu_phys_address_bits,
        profile: FirmwareProfile {
            cpu_supports_1g_pages: true,
            patched_multi_root_segment_info: true,
            clock_provider_wired: true,
            allow_no_pci,
            ..FirmwareProfile::default()
        },
        graphics,
    };

    Ok(NativeLaunchSpec {
        plan,
        hob_layout,
        registered_pools,
        initial_nvram_entries,
        smbios_identity: SmbiosHardwareIdentity::default_bare_metal_fallback(),
        initial_time: opts.initial_time,
        identity_map_gib,
        extra_kstg_blobs,
    })
}

fn synthesize_graphics_hob(
    devices: &[PciLease],
    bochs_display_bdf: Option<(u16, u8, u8)>,
    requested_width: u32,
    requested_height: u32,
) -> Option<GraphicsInfoHob> {
    let target_bdf: (u16, u8, u8) = bochs_display_bdf?;
    let width: u32 = requested_width.clamp(640, 1920);
    let height: u32 = requested_height.clamp(480, 1200);
    let fb_size_u64: u64 = u64::from(width) * u64::from(height) * 4;
    let fb_size: u32 = u32::try_from(fb_size_u64).ok()?;

    for dev in devices {
        if !dev.is_display_controller() || (dev.segment, dev.bus, dev.devfn) != target_bdf {
            continue;
        }
        if let Some(fb_bar) = dev
            .bars
            .iter()
            .filter(|b: &&DeviceBar| b.length >= fb_size_u64)
            .max_by_key(|b: &&DeviceBar| b.length)
        {
            return Some(GraphicsInfoHob {
                framebuffer_base: fb_bar.base,
                framebuffer_size: fb_size,
                width,
                height,
                pixels_per_scanline: width,
                display_bdf: (dev.segment, dev.bus, dev.devfn),
            });
        }
    }
    None
}

fn compute_identity_map_gib(plan: &PartitionPlan, cpu_phys_address_bits: u8) -> u64 {
    let mut max_end: u64 = 0x2_0000_0000; // Minimum 8 GiB
    for r in plan
        .ram
        .iter()
        .chain(plan.low_memory.iter())
        .chain(std::iter::once(&plan.acpi_reclaim))
    {
        max_end = max_end.max(r.end_exclusive());
    }
    for root in &plan.pci_roots {
        max_end = max_end.max(root.ecam_base_bus0.saturating_add(0x1000_0000));
        for w in &root.mmio_windows {
            max_end = max_end.max(w.base.saturating_add(w.length));
        }
    }
    for dev in &plan.devices {
        for bar in &dev.bars {
            max_end = max_end.max(bar.base.saturating_add(bar.length));
        }
    }
    if let Some(pm) = plan.private_memory
        && let Some(disp) = pm.display
        && let Ok(disp_range) = disp.as_physical_range()
    {
        max_end = max_end.max(disp_range.end_exclusive());
    }
    let cpu_max_gib: u64 = 1u64
        .checked_shl(u32::from(cpu_phys_address_bits.saturating_sub(30)))
        .unwrap_or(512)
        .min(512);
    max_end.div_ceil(1u64 << 30).clamp(8, cpu_max_gib.max(8))
}

fn discover_pci_leases_from_sysfs(
    bdfs: &[String],
    ecam_by_seg: &BTreeMap<u16, u64>,
) -> Result<DiscoveredPciLeases, CoreError> {
    let mut devices: Vec<PciLease> = Vec::<PciLease>::new();
    let mut root_windows: BTreeMap<(u16, u8), Vec<PciApertureWindow>> =
        BTreeMap::<(u16, u8), Vec<PciApertureWindow>>::new();
    let mut bochs_display_bdf: Option<(u16, u8, u8)> = None;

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
        let vendor_id: Option<u32> = fs::read_to_string(dev_dir.join("vendor"))
            .ok()
            .and_then(|s: String| parse_u32_auto(s.trim()).ok());
        let device_id: Option<u32> = fs::read_to_string(dev_dir.join("device"))
            .ok()
            .and_then(|s: String| parse_u32_auto(s.trim()).ok());
        if bochs_display_bdf.is_none() && vendor_id == Some(0x1234) && device_id == Some(0x1111) {
            bochs_display_bdf = Some((seg, bus, devfn));
        }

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
        // Ensure every device BAR has a matching-space aperture window even if firmware left a
        // bridge window implicit.
        for bar in &bars {
            let covered: bool = parent_wins.iter().any(|w: &PciApertureWindow| {
                w.space == bar.space
                    && w.base <= bar.base
                    && bar.base.saturating_add(bar.length) <= w.base.saturating_add(w.length)
            });
            if !covered {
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

    Ok((pci_roots, devices, bochs_display_bdf))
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
address sizes\t: 39 bits physical, 48 bits virtual

processor\t: 1
physical id\t: 0
core id\t\t: 1
apicid\t\t: 1

processor\t: 2
physical id\t: 0
core id\t\t: 2
apicid\t\t: 2
";
        let (cpus, counts): ParsedHostCpus =
            parse_proc_cpuinfo_partition_cpus(cpuinfo, 2).expect("parse cpuinfo");
        assert_eq!(cpus.len(), 2);
        assert_eq!(parse_proc_cpuinfo_phys_bits(cpuinfo), 39);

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
        assert_eq!(spec.plan.dma_ranges.len(), 2);
        assert_eq!(spec.plan.ram.len(), 3);
        assert_eq!(spec.extra_kstg_blobs.len(), 1);
        assert!(spec.hob_layout.graphics.is_none());
        let pm: PrivateMemoryLayout = spec.plan.private_memory.expect("private_memory");
        assert_eq!(pm.nvram_store_phys, Some(0x5F14_0000));
        assert_eq!(pm.smbios3_table_phys, Some(0x5F18_0000));
        assert_eq!(pm.reset_mailbox_phys, Some(0x5F10_4000));
        assert_eq!(pm.phantom_ioapic_phys, Some(0x5F19_0000));
    }

    #[test]
    fn synthesizes_graphics_hob_tpm2_and_scales_identity_map_for_high_ram_and_64bit_bars() {
        let param: &str = "0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x1e000000:0,3:0x100000000:0xa0000000:0,4:0x5f000000:0x80000:2,5:0x5f100000:0x2000:4,6:0x5f102000:0x3000:5,7:0x5f140000:0x44000:5,8:0x5f190000:0x1000:6";
        let pools: Vec<RegisteredHostPool> =
            parse_kernel_ram_pools_param(param).expect("parse high ram pools");
        let cpus: Vec<PartitionCpu> = vec![PartitionCpu {
            linux_cpu_id: 1,
            apic_id: 1,
            acpi_uid: 0,
            package_id: 0,
            core_id: 1,
        }];
        let pci_roots: Vec<PciRootBridge> = vec![PciRootBridge {
            segment: 0,
            start_bus: 2,
            end_bus: 2,
            acpi_uid: 1,
            ecam_base_bus0: 0xB000_0000,
            osc_granted_control_mask: 0x15,
            mmio_windows: vec![
                PciApertureWindow {
                    base: 0xFE40_0000,
                    length: 0x0020_0000,
                    space: MemorySpaceKind::Mem32,
                },
                PciApertureWindow {
                    base: 0x0000_0003_8000_0000,
                    length: 0x0200_0000,
                    space: MemorySpaceKind::PrefetchMem64,
                },
            ],
        }];
        let devices: Vec<PciLease> = vec![PciLease {
            segment: 0,
            bus: 2,
            devfn: 0,
            iommu_group: 4,
            class_code: Some(0x038000), // bochs-display
            bars: vec![
                DeviceBar {
                    base: 0x0000_0003_8000_0000,
                    length: 0x0100_0000,
                    space: MemorySpaceKind::PrefetchMem64,
                },
                DeviceBar {
                    base: 0xFE40_0000,
                    length: 0x1000,
                    space: MemorySpaceKind::Mem32,
                },
            ],
        }];
        let opts: LaunchSynthesisOptions = LaunchSynthesisOptions {
            cpu_phys_address_bits: 39,
            display_width: 1024,
            display_height: 768,
            tpm: Some(Tpm2Interface {
                control_area_address: 0xFED4_0040,
                start_method: 7,
                mmio_base: 0xFED4_0000,
                mmio_length: 0x5000,
            }),
            initial_time: resolve_initial_civil_time(Some(FALLBACK_UNIX_SECS)),
            bochs_display_bdf: Some((0, 2, 0)),
        };
        let spec: NativeLaunchSpec = build_launch_spec_from_pools_with_options(
            cpus.clone(),
            HashMap::<(u32, u32), u32>::new(),
            pools.clone(),
            pci_roots.clone(),
            devices.clone(),
            Vec::new(),
            Vec::new(),
            1,
            opts,
        )
        .expect("synthesize win11 spec");

        let gfx: GraphicsInfoHob = spec.hob_layout.graphics.expect("graphics hob synthesized");
        assert_eq!(gfx.framebuffer_base, 0x0000_0003_8000_0000);
        assert_eq!(gfx.width, 1024);
        assert_eq!(gfx.height, 768);
        assert_eq!(gfx.display_bdf, (0, 2, 0));
        assert!(spec.plan.tpm.is_some());
        assert!(spec.identity_map_gib >= 15);

        // Trap #1 regression proof: real bare-metal GPU (`bochs_display_bdf = None`) MUST NOT
        // emit `GraphicsInfoHob` over uninitialized GDDR BAR1!
        let bare_metal_opts: LaunchSynthesisOptions = LaunchSynthesisOptions {
            bochs_display_bdf: None,
            ..opts
        };
        let bare_spec: NativeLaunchSpec = build_launch_spec_from_pools_with_options(
            cpus,
            HashMap::<(u32, u32), u32>::new(),
            pools,
            pci_roots,
            devices,
            Vec::new(),
            Vec::new(),
            1,
            bare_metal_opts,
        )
        .expect("synthesize bare-metal gpu spec");
        assert!(bare_spec.hob_layout.graphics.is_none());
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
        // R41-P0-01: Linux 6.13+ renamed `PCI MMCONFIG` to `PCI ECAM` in `/proc/iomem`.
        let iomem_ecam: &str = "c0000000-cfffffff : PCI ECAM 0000 [bus 00-ff]\n";
        assert_eq!(
            parse_iomem_mmconfig_bases(iomem_ecam).get(&0),
            Some(&0xC000_0000)
        );

        // R41-P0-01: Multi-MCFG motherboard (`MCFG1` + `MCFG2` without bare `MCFG`).
        let mcfg_dir: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-mcfg-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&mcfg_dir);
        fs::create_dir_all(&mcfg_dir).expect("mkdir mcfg_dir");
        let mut mcfg1: Vec<u8> = vec![0u8; 60];
        mcfg1[0..4].copy_from_slice(b"MCFG");
        mcfg1[44..52].copy_from_slice(&0xC000_0000u64.to_le_bytes());
        mcfg1[52..54].copy_from_slice(&0u16.to_le_bytes());
        let mut mcfg2: Vec<u8> = vec![0u8; 60];
        mcfg2[0..4].copy_from_slice(b"MCFG");
        mcfg2[44..52].copy_from_slice(&0xD000_0000u64.to_le_bytes());
        mcfg2[52..54].copy_from_slice(&1u16.to_le_bytes());
        fs::write(mcfg_dir.join("MCFG1"), &mcfg1).expect("write MCFG1");
        fs::write(mcfg_dir.join("MCFG2"), &mcfg2).expect("write MCFG2");
        let dir_bases: BTreeMap<u16, u64> = discover_acpi_mcfg_ecam_bases_from_dir(&mcfg_dir);
        assert_eq!(dir_bases.get(&0), Some(&0xC000_0000));
        assert_eq!(dir_bases.get(&1), Some(&0xD000_0000));
        let _ = fs::remove_dir_all(&mcfg_dir);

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

    #[test]
    fn expands_multifunction_gpu_iommu_siblings_and_rejects_foreign_slot_endpoints() {
        let mut groups: BTreeMap<u32, Vec<PciGroupMemberInfo>> =
            BTreeMap::<u32, Vec<PciGroupMemberInfo>>::new();
        let mut bdf_to_group: BTreeMap<String, u32> = BTreeMap::<String, u32>::new();

        // Group 12: Upstream PCIe bridge + RTX GPU (.0) + GPU HDMI Audio (.1).
        groups.insert(
            12,
            vec![
                PciGroupMemberInfo {
                    bdf: String::from("0000:00:01.0"),
                    is_bridge: true,
                    is_unsafe_host_companion: false,
                },
                PciGroupMemberInfo {
                    bdf: String::from("0000:06:00.0"),
                    is_bridge: false,
                    is_unsafe_host_companion: false,
                },
                PciGroupMemberInfo {
                    bdf: String::from("0000:06:00.1"),
                    is_bridge: false,
                    is_unsafe_host_companion: false,
                },
            ],
        );
        bdf_to_group.insert(String::from("0000:06:00.0"), 12);

        let expanded: Vec<String> =
            expand_iommu_group_endpoints(&[String::from("0000:06:00.0")], &groups, &bdf_to_group)
                .expect("expand multi-function GPU");
        assert_eq!(
            expanded,
            vec![String::from("0000:06:00.0"), String::from("0000:06:00.1")]
        );

        // Group 15: Unisolated foreign-slot sibling endpoint (must reject unless explicitly listed!).
        groups.insert(
            15,
            vec![
                PciGroupMemberInfo {
                    bdf: String::from("0000:08:00.0"),
                    is_bridge: false,
                    is_unsafe_host_companion: false,
                },
                PciGroupMemberInfo {
                    bdf: String::from("0000:09:00.0"),
                    is_bridge: false,
                    is_unsafe_host_companion: false,
                },
            ],
        );
        bdf_to_group.insert(String::from("0000:08:00.0"), 15);
        bdf_to_group.insert(String::from("0000:09:00.0"), 15);

        let err: CoreError =
            expand_iommu_group_endpoints(&[String::from("0000:08:00.0")], &groups, &bdf_to_group)
                .expect_err("must reject unisolated foreign-slot sibling");
        assert!(err.to_string().contains("0000:09:00.0"));

        // Explicit opt-in for both devices succeeds cleanly.
        let both: Vec<String> = expand_iommu_group_endpoints(
            &[String::from("0000:08:00.0"), String::from("0000:09:00.0")],
            &groups,
            &bdf_to_group,
        )
        .expect("explicit both");
        assert_eq!(
            both,
            vec![String::from("0000:08:00.0"), String::from("0000:09:00.0")]
        );

        // Trap #3 regression proof: Intel PCH xHCI `0000:00:14.0` sharing same slot + IOMMU group 5
        // with PCH Shared SRAM `0000:00:14.2` (`is_unsafe_host_companion = true`) MUST BE REJECTED!
        groups.insert(
            5,
            vec![
                PciGroupMemberInfo {
                    bdf: String::from("0000:00:14.0"),
                    is_bridge: false,
                    is_unsafe_host_companion: false,
                },
                PciGroupMemberInfo {
                    bdf: String::from("0000:00:14.2"),
                    is_bridge: false,
                    is_unsafe_host_companion: true,
                },
            ],
        );
        bdf_to_group.insert(String::from("0000:00:14.0"), 5);
        let pch_err: CoreError =
            expand_iommu_group_endpoints(&[String::from("0000:00:14.0")], &groups, &bdf_to_group)
                .expect_err("must reject PCH xHCI sharing group with PCH Shared SRAM");
        assert!(pch_err.to_string().contains("0000:00:14.2"));
    }

    #[test]
    fn resolves_innermost_pci_bdf_for_block_device_via_sysfs() {
        use std::os::unix::fs::symlink;

        let root: PathBuf =
            std::env::temp_dir().join(format!("sidekernel-blk2pci-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sys: PathBuf = root.join("sys");
        let nvme_target: PathBuf =
            sys.join("devices/pci0000:00/0000:00:01.1/0000:01:00.0/nvme/nvme0/nvme0n1");
        fs::create_dir_all(&nvme_target).expect("mkdir nvme target");
        fs::create_dir_all(sys.join("class/block")).expect("mkdir class/block");
        symlink(&nvme_target, sys.join("class/block/nvme0n1")).expect("symlink nvme0n1");

        // Must pick innermost endpoint `0000:01:00.0`, NOT upstream bridge `0000:00:01.1`!
        assert_eq!(
            resolve_pci_bdf_for_block_device("/dev/nvme0n1", &sys),
            Some(String::from("0000:01:00.0"))
        );
        // Non-/dev image files cleanly return None.
        assert_eq!(
            resolve_pci_bdf_for_block_device("/var/lib/sidekernel/os.img", &sys),
            None
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn bare_metal_plan_ram_pools_round_trips_into_valid_native_launch_spec() {
        let e820: Vec<sidekernel_resource::E820Entry> = vec![
            sidekernel_resource::E820Entry {
                base: 0x0000_0000,
                end_exclusive: 0x0009_FC00,
                kind: String::from("System RAM"),
            },
            sidekernel_resource::E820Entry {
                base: 0x0010_0000,
                end_exclusive: 0x8000_0000,
                kind: String::from("System RAM"),
            },
            sidekernel_resource::E820Entry {
                base: 0x1_0000_0000,
                end_exclusive: 0x8_8000_0000,
                kind: String::from("System RAM"),
            },
        ];
        let planned: sidekernel_resource::PlannedBareMetalMemory =
            sidekernel_resource::plan_bare_metal_ram_pools(&e820, 16)
                .expect("plan 16 GiB workstation RAM");
        let pools: Vec<RegisteredHostPool> = parse_kernel_ram_pools_param(&planned.ram_pools_param)
            .expect("parse generated ram_pools");

        let cpus: Vec<PartitionCpu> = vec![
            PartitionCpu {
                linux_cpu_id: 2,
                apic_id: 4,
                acpi_uid: 0,
                package_id: 0,
                core_id: 1,
            },
            PartitionCpu {
                linux_cpu_id: 3,
                apic_id: 5,
                acpi_uid: 1,
                package_id: 0,
                core_id: 1,
            },
        ];
        let mut counts: HashMap<(u32, u32), u32> = HashMap::<(u32, u32), u32>::new();
        counts.insert((0, 1), 2);

        let opts: LaunchSynthesisOptions = LaunchSynthesisOptions {
            cpu_phys_address_bits: 39,
            display_width: 1920,
            display_height: 1080,
            tpm: Some(Tpm2Interface {
                control_area_address: 0xFED4_0040,
                start_method: 7,
                mmio_base: 0xFED4_0000,
                mmio_length: 0x5000,
            }),
            initial_time: resolve_initial_civil_time(Some(FALLBACK_UNIX_SECS)),
            bochs_display_bdf: None,
        };

        let spec: NativeLaunchSpec = build_launch_spec_from_pools_with_options(
            cpus,
            counts,
            pools,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            1,
            opts,
        )
        .expect("generated bare-metal-plan ram_pools MUST build a valid NativeLaunchSpec");

        assert!(spec.plan.validate().is_ok());
        assert!(spec.identity_map_gib >= 34);
        assert!(spec.plan.tpm.is_some());
        let pm: PrivateMemoryLayout = spec.plan.private_memory.expect("private_memory");
        assert!(pm.nvram_store_phys.is_some());
        assert!(pm.smbios3_table_phys.is_some());
        assert!(pm.reset_mailbox_phys.is_some());
        assert!(pm.phantom_ioapic_phys.is_some());

        // R34-P0-01: Prove end-to-end staging compatibility with fixed-address 0x4000_0000 ET_EXEC ELF!
        let elf_bytes: Vec<u8> = sidekernel_payload::build_spec_valid_universal_payload_elf(
            sidekernel_resource::bare_metal_plan::PAYLOAD_FIXED_LOAD_ADDR,
            0x0002_0000,
            Some(0x0001_0000),
        );
        let staged: crate::StagedPartitionArtifacts =
            crate::stage_partition_artifacts(&spec.plan, &elf_bytes, &spec.hob_layout).expect(
                "0x4000_0000 ET_EXEC ELF MUST stage cleanly inside bare-metal-plan fw_pool",
            );
        assert_eq!(
            staged.elf().entry_phys,
            sidekernel_resource::bare_metal_plan::PAYLOAD_FIXED_LOAD_ADDR
        );

        // R35-P2-01: Verify `--desktop-mode` appends a >= 4 GiB 112 MiB SKFB DisplayRing pool
        // that wires cleanly into `PrivateMemoryLayout::display` + `identity_map_gib` + `stage_partition_artifacts`!
        let desktop_plan: sidekernel_resource::PlannedBareMetalMemory =
            sidekernel_resource::plan_bare_metal_ram_pools_with_desktop(&e820, 16, true)
                .expect("plan desktop mode");
        assert_eq!(desktop_plan.pools.len(), 10);
        let desktop_pools: Vec<RegisteredHostPool> =
            parse_kernel_ram_pools_param(&desktop_plan.ram_pools_param)
                .expect("parse desktop ram_pools");
        let desktop_spec: NativeLaunchSpec = build_launch_spec_from_pools_with_options(
            vec![PartitionCpu {
                linux_cpu_id: 2,
                apic_id: 4,
                acpi_uid: 0,
                package_id: 0,
                core_id: 1,
            }],
            HashMap::from([((0u32, 1u32), 1u32)]),
            desktop_pools,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            1,
            opts,
        )
        .expect("desktop-mode spec must validate cleanly");
        let dpm: PrivateMemoryLayout = desktop_spec.plan.private_memory.expect("pm");
        let disp: DisplayRingLayout = dpm.display.expect("SKFB DisplayRing wired");
        assert!(disp.base >= 0x1_0000_0000);
        assert_eq!(disp.slot_count, 3);
        assert!(dpm.phantom_ioapic_phys.expect("ioapic") < 0x1_0000_0000);
        let disp_end_gib: u64 = disp
            .as_physical_range()
            .expect("disp range")
            .end_exclusive()
            .div_ceil(1u64 << 30);
        assert!(desktop_spec.identity_map_gib >= disp_end_gib);

        // Stage 15A: Verify BOTH LGA1700 ReBAR (`0x2000_0000`) AND compact laptop (`0x1000_0000`)
        // multi-slot E820 layouts round-trip cleanly into valid NativeLaunchSpec + staged ET_EXEC ELFs!
        let slot_cases: [(u64, u64); 2] = [
            (
                0x444C_9000,
                sidekernel_resource::bare_metal_plan::PAYLOAD_LOW_TOLUD_LOAD_ADDR,
            ),
            (
                0x3000_0000,
                sidekernel_resource::bare_metal_plan::PAYLOAD_COMPACT_LOAD_ADDR,
            ),
        ];
        for (tolud, expected_load_addr) in slot_cases {
            let slot_e820: Vec<sidekernel_resource::E820Entry> = vec![
                sidekernel_resource::E820Entry {
                    base: 0x0000_0000,
                    end_exclusive: 0x0009_E000,
                    kind: String::from("System RAM"),
                },
                sidekernel_resource::E820Entry {
                    base: 0x0010_0000,
                    end_exclusive: tolud,
                    kind: String::from("System RAM"),
                },
                sidekernel_resource::E820Entry {
                    base: 0x1_0000_0000,
                    end_exclusive: 0x8_8000_0000,
                    kind: String::from("System RAM"),
                },
            ];
            let slot_plan: sidekernel_resource::PlannedBareMetalMemory =
                sidekernel_resource::plan_bare_metal_ram_pools(&slot_e820, 16)
                    .expect("plan multi-slot E820");
            assert_eq!(slot_plan.payload_load_addr, expected_load_addr);
            let slot_pools: Vec<RegisteredHostPool> =
                parse_kernel_ram_pools_param(&slot_plan.ram_pools_param)
                    .expect("parse multi-slot ram_pools");
            let slot_spec: NativeLaunchSpec = build_launch_spec_from_pools_with_options(
                vec![PartitionCpu {
                    linux_cpu_id: 2,
                    apic_id: 4,
                    acpi_uid: 0,
                    package_id: 0,
                    core_id: 1,
                }],
                HashMap::from([((0u32, 1u32), 1u32)]),
                slot_pools,
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                1,
                opts,
            )
            .expect("multi-slot spec must validate cleanly");
            let slot_elf: Vec<u8> = sidekernel_payload::build_spec_valid_universal_payload_elf(
                expected_load_addr,
                0x0002_0000,
                Some(0x0001_0000),
            );
            let slot_staged: crate::StagedPartitionArtifacts =
                crate::stage_partition_artifacts(&slot_spec.plan, &slot_elf, &slot_spec.hob_layout)
                    .expect("multi-slot ET_EXEC ELF must stage cleanly");
            assert_eq!(slot_staged.elf().entry_phys, expected_load_addr);
        }
    }

    #[test]
    fn hybrid_p_core_selector_prefers_homogeneous_p_cores_on_alder_and_arrow_lake() {
        // 1. Intel Alder Lake i7-12700F topology: CPUs 0..=15 are 8 SMT P-cores (core_id 0..7),
        //    CPUs 16..=19 are 4 non-SMT E-cores (core_id 8..11).
        let mut alder_cpuinfo: String = String::new();
        for p_core in 0u32..8 {
            for smt in 0u32..2 {
                let cpu: u32 = p_core * 2 + smt;
                alder_cpuinfo.push_str(&format!(
                    "processor\t: {cpu}\nphysical id\t: 0\ncore id\t\t: {p_core}\napicid\t\t: {cpu}\n\n"
                ));
            }
        }
        for e_idx in 0u32..4 {
            let cpu: u32 = 16 + e_idx;
            let core: u32 = 8 + e_idx;
            alder_cpuinfo.push_str(&format!(
                "processor\t: {cpu}\nphysical id\t: 0\ncore id\t\t: {core}\napicid\t\t: {cpu}\n\n"
            ));
        }
        let alder_p: BTreeSet<u32> = sidekernel_resource::parse_linux_cpulist("0-15");

        // Request 10 threads -> 5 whole P-cores (2..=11), zero E-cores.
        let (sel10, _): ParsedHostCpus =
            parse_proc_cpuinfo_partition_cpus_with_hybrid(&alder_cpuinfo, 10, Some(&alder_p))
                .expect("alder 10");
        let ids10: Vec<u32> = sel10
            .iter()
            .map(|c: &PartitionCpu| c.linux_cpu_id)
            .collect();
        assert_eq!(ids10, vec![2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);

        // Odd request (9 threads) MUST NOT spill into a lone E-core while P-cores remain!
        let (sel9, _): ParsedHostCpus =
            parse_proc_cpuinfo_partition_cpus_with_hybrid(&alder_cpuinfo, 9, Some(&alder_p))
                .expect("alder 9");
        let ids9: Vec<u32> = sel9.iter().map(|c: &PartitionCpu| c.linux_cpu_id).collect();
        assert_eq!(ids9, vec![2, 3, 4, 5, 6, 7, 8, 9]);

        // Request 16 threads exceeds all 14 non-BSP P-threads -> takes all 14 P-threads + 2 E-cores.
        let (sel16, _): ParsedHostCpus =
            parse_proc_cpuinfo_partition_cpus_with_hybrid(&alder_cpuinfo, 16, Some(&alder_p))
                .expect("alder 16");
        let ids16: Vec<u32> = sel16
            .iter()
            .map(|c: &PartitionCpu| c.linux_cpu_id)
            .collect();
        assert_eq!(
            ids16,
            vec![2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
        );

        // 2. Intel Arrow Lake interleaved topology: P-cores at CPUs {0-1, 6-7, 12-15},
        //    interleaved E-cores at CPUs {2-5, 8-11}.
        let mut arrow_cpuinfo: String = String::new();
        let arrow_layout: [(u32, u32); 16] = [
            (0, 0),
            (1, 0), // P0 (host BSP)
            (2, 1),
            (3, 2),
            (4, 3),
            (5, 4), // E0..E3 interleaved!
            (6, 5),
            (7, 5), // P1
            (8, 6),
            (9, 7),
            (10, 8),
            (11, 9), // E4..E7 interleaved!
            (12, 10),
            (13, 10), // P2
            (14, 11),
            (15, 11), // P3
        ];
        for (cpu, core) in arrow_layout {
            arrow_cpuinfo.push_str(&format!(
                "processor\t: {cpu}\nphysical id\t: 0\ncore id\t\t: {core}\napicid\t\t: {cpu}\n\n"
            ));
        }
        let arrow_p: BTreeSet<u32> = sidekernel_resource::parse_linux_cpulist("0-1,6-7,12-15");
        let (arrow_sel, _): ParsedHostCpus =
            parse_proc_cpuinfo_partition_cpus_with_hybrid(&arrow_cpuinfo, 6, Some(&arrow_p))
                .expect("arrow 6");
        let arrow_ids: Vec<u32> = arrow_sel
            .iter()
            .map(|c: &PartitionCpu| c.linux_cpu_id)
            .collect();
        // MUST skip interleaved E-cores 2..5 and 8..11 and assign strictly P-cores!
        assert_eq!(arrow_ids, vec![6, 7, 12, 13, 14, 15]);
    }
}
