//! Read-only bare-metal Arch Linux workstation preflight planner (`#![forbid(unsafe_code)]`).
//!
//! Computes exact, E820-validated boot-time `memmap=` reservations and `sidekernel.ko`
//! `ram_pools=` strings for zero-hypervisor Windows 11 / second-OS coexistence without mutating
//! any host state.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use sidekernel_core::{
    GpuDevice, HardwareInventory, HostAcpiTpm2Info, NetworkControllerDevice, StorageDevice,
    UsbControllerDevice,
};

use crate::host_memory::{
    CONSERVATIVE_EBDA_FLOOR, E820Entry, MIN_SAFE_SIPI_WINDOW_BASE, WINDOWS_HAL_LOW_RAM_CEILING,
    ZONE_DMA_BASE,
};

const ALIGN_2M: u64 = 0x0020_0000;
/// Default fixed physical load address of the audited non-relocatable `ET_EXEC`
/// `SideKernelPayload.elf` (`0x4000_0000` = 1 GiB, classic desktops / workstations / QEMU).
pub const PAYLOAD_FIXED_LOAD_ADDR: u64 = 0x4000_0000;
/// Alternate fixed physical load address (`0x2000_0000` = 512 MiB) used automatically on modern
/// LGA1700 / LGA1851 / AM5 motherboards with ReBAR / Above-4G Decoding where TOLUD is ~1.0–1.5 GiB.
pub const PAYLOAD_LOW_TOLUD_LOAD_ADDR: u64 = 0x2000_0000;
/// Compact fixed physical load address (`0x1000_0000` = 256 MiB, 256 MiB total window = 240 MiB
/// usable + 16 MiB control plane) used automatically on low-TOLUD laptops and SFF motherboards.
pub const PAYLOAD_COMPACT_LOAD_ADDR: u64 = 0x1000_0000;

const LOW4G_STD_BLOCK_BYTES: u64 = 0x2000_0000; // 512 MiB
const LOW4G_STD_USABLE_BYTES: u64 = 0x1E00_0000; // 480 MiB
const LOW4G_STD_CTRL_OFF: u64 = 0x1F00_0000; // last 16 MiB of 512 MiB block
const LOW4G_COMPACT_BLOCK_BYTES: u64 = 0x1000_0000; // 256 MiB
const LOW4G_COMPACT_USABLE_BYTES: u64 = 0x0F00_0000; // 240 MiB
const LOW4G_COMPACT_CTRL_OFF: u64 = 0x0F00_0000; // last 16 MiB of 256 MiB block
const HIGH_RAM_TOP_HEADROOM: u64 = 0x0100_0000; // 16 MiB headroom below top-of-RAM
const MIN_HOST_REMAINING_RAM_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB minimum kept for Host Linux
/// Optional `>= 4 GiB` triple-buffered 4K UHD `SKFB` DisplayRing reservation (112 MiB, `R35-P2-01`).
pub const DESKTOP_MODE_SKFB_RING_BYTES: u64 = 112 * 1024 * 1024;

const SIPI_DEFAULT_BASE: u64 = 0x0001_0000;
const SIPI_DEFAULT_BYTES: u64 = 0x0004_0000; // 256 KiB
const HAL_LOW_DEFAULT_BASE: u64 = 0x0080_0000;
const HAL_LOW_DEFAULT_BYTES: u64 = 0x0080_0000; // 8 MiB

// Offsets inside the 16 MiB `< 4 GiB` control-plane tail (`ctrl_base = low4g_base + ctrl_rel_off`):
const CTRL_ACPI_RECLAIM_OFF: u64 = 0x0000_0000;
const ACPI_RECLAIM_BYTES: u64 = 0x0008_0000; // 512 KiB
const CTRL_CLOCK_NVS_OFF: u64 = 0x0010_0000;
const CLOCK_NVS_BYTES: u64 = 0x0000_2000; // 8 KiB
const CTRL_CLOCK_RT_CORE_OFF: u64 = 0x0010_2000;
const CLOCK_RT_CORE_BYTES: u64 = 0x0000_3000; // 12 KiB (SKCK + SKRS)
const CTRL_CLOCK_RT_NVRAM_OFF: u64 = 0x0014_0000;
const CLOCK_RT_NVRAM_BYTES: u64 = 0x0004_4000; // 272 KiB (256 KiB SKNV + 16 KiB SMBIOS3)
const CTRL_PHANTOM_IOAPIC_OFF: u64 = 0x0019_0000;
const PHANTOM_IOAPIC_BYTES: u64 = 0x0000_1000; // 4 KiB

/// Single `sidekernel.ko` `ram_pools` pool descriptor (`pool_id:base:len:kind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRamPool {
    pub pool_id: u32,
    pub base: u64,
    pub length: u64,
    pub uapi_kind: u32,
    pub role: &'static str,
}

/// Complete E820-backed `memmap=` and `ram_pools=` memory layout plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedBareMetalMemory {
    pub pools: Vec<PlannedRamPool>,
    pub memmap_args: Vec<String>,
    pub ram_pools_param: String,
    /// Physical load address (`0x4000_0000` default, `0x2000_0000` on ReBAR LGA1700/AM5 boards,
    /// or `0x1000_0000` on compact low-TOLUD laptops) matching the multi-slot `sidekernel-firmware` bundle.
    pub payload_load_addr: u64,
    /// Usable `< 4 GiB` firmware pool length (`0x1E00_0000` = 480 MiB for 512 MiB slots, or
    /// `0x0F00_0000` = 240 MiB for the compact `0x1000_0000` slot).
    pub payload_usable_bytes: u64,
    pub total_guest_usable_mib: u64,
    pub host_remaining_mib: u64,
}

/// Audit of currently active Linux kernel command-line parameters (`/proc/cmdline`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdlineAudit {
    pub has_iommu_on: bool,
    pub has_intremap_off: bool,
    pub has_iomem_relaxed: bool,
    pub memmap_arg_count: usize,
    /// `true` when EVERY planned `memmap=` argument is active verbatim in `/proc/cmdline` (`R34-P2-02`).
    pub planned_memmap_active: bool,
}

/// Full read-only bare-metal readiness report for `sidekernelctl bare-metal-plan`.
#[derive(Debug, Clone)]
pub struct BareMetalPreflightReport {
    pub cpu_model: String,
    pub logical_cpus: u32,
    pub performance_logical_cpus: u32,
    pub efficiency_logical_cpus: u32,
    pub scaling_driver: Option<String>,
    pub total_memory_mib: u64,
    pub iommu_enabled: bool,
    pub cmdline_audit: CmdlineAudit,
    pub host_primary_gpu: Option<GpuDevice>,
    pub guest_gpu: Option<GpuDevice>,
    /// `true` when `guest_gpu` is the host primary (`boot_vga=1`) GPU requiring Primary GPU Handoff.
    pub primary_gpu_handoff_required: bool,
    /// Optional remaining KMS-bound GPU that Host Linux GNOME falls back to during Primary GPU
    /// Handoff (`Some` -> `FallbackToSecondaryGpu`, `None` -> `SuspendHostDisplay`).
    pub primary_handoff_fallback_gpu: Option<GpuDevice>,
    /// `true` when a staged clean VBIOS Option ROM exists at `/var/lib/sidekernel/roms/<bdf>.rom`.
    pub primary_gpu_rom_staged: bool,
    pub guest_gpu_group_endpoints: Vec<String>,
    pub unmounted_disks: Vec<StorageDevice>,
    pub usb_controllers: Vec<UsbControllerDevice>,
    pub recommended_usb_controller: Option<UsbControllerDevice>,
    pub network_controllers: Vec<NetworkControllerDevice>,
    pub recommended_network_controller: Option<NetworkControllerDevice>,
    pub recommended_pci_bdfs: Vec<String>,
    pub tpm2_present: bool,
    /// Parsed host `/sys/firmware/acpi/tables/TPM2` metadata, when readable (`R41-P0-03`).
    pub host_tpm2_info: Option<HostAcpiTpm2Info>,
    pub kernel_device_ready: bool,
    pub firmware_bundle_ready: bool,
    /// Installed `SideKernelPayload.elf` entry point (`e_entry`), if readable (`R35-P2-02`).
    pub installed_firmware_entry: Option<u64>,
    /// `true` when installed `SideKernelPayload.elf` matches `memory_plan.payload_load_addr` (`R35-P2-02`).
    pub firmware_load_addr_matches: bool,
    pub memory_plan: Result<PlannedBareMetalMemory, String>,
    pub recommended_cmdline: Option<String>,
    pub recommended_modprobe_conf: Option<String>,
}

/// Reads the 64-bit `ET_EXEC` `EM_X86_64` ELF `e_entry` field (offset `24..32`) from an installed
/// `SideKernelPayload*.elf` without loading the entire binary (`R35-P2-02`, `R36-P2-03`).
pub fn read_elf64_entry_point(path: &Path) -> Option<u64> {
    use std::io::Read;
    let mut f: fs::File = fs::File::open(path).ok()?;
    let mut hdr: [u8; 64] = [0u8; 64];
    f.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != b"\x7fELF" || hdr[4] != 2 || hdr[5] != 1 {
        return None;
    }
    let e_type: u16 = u16::from_le_bytes([hdr[16], hdr[17]]);
    let e_machine: u16 = u16::from_le_bytes([hdr[18], hdr[19]]);
    if e_type != 2 || e_machine != 62 {
        return None;
    }
    Some(u64::from_le_bytes([
        hdr[24], hdr[25], hdr[26], hdr[27], hdr[28], hdr[29], hdr[30], hdr[31],
    ]))
}

/// Reads raw firmware E820 entries directly from `/sys/firmware/memmap` (read-only).
pub fn read_host_e820_memmap(sysfs_root: &Path) -> Result<Vec<E820Entry>, String> {
    let dir = sysfs_root.join("firmware/memmap");
    let rd = fs::read_dir(&dir).map_err(|e: std::io::Error| {
        format!(
            "cannot read {} (run with sudo for raw E820 addresses): {e}",
            dir.display()
        )
    })?;
    let mut indices: Vec<(u32, String)> = Vec::<(u32, String)>::new();
    for entry in rd.flatten() {
        let name: String = entry.file_name().to_string_lossy().to_string();
        if let Ok(idx) = name.parse::<u32>() {
            indices.push((idx, name));
        }
    }
    indices.sort_by_key(|pair: &(u32, String)| pair.0);

    let mut out: Vec<E820Entry> = Vec::<E820Entry>::with_capacity(indices.len());
    for (_, name) in indices {
        let entry_dir = dir.join(&name);
        let start_raw: String = fs::read_to_string(entry_dir.join("start"))
            .map_err(|e: std::io::Error| format!("failed to read memmap/{name}/start: {e}"))?;
        let end_raw: String = fs::read_to_string(entry_dir.join("end"))
            .map_err(|e: std::io::Error| format!("failed to read memmap/{name}/end: {e}"))?;
        let kind: String = fs::read_to_string(entry_dir.join("type"))
            .map_err(|e: std::io::Error| format!("failed to read memmap/{name}/type: {e}"))?
            .trim()
            .to_string();

        let start: u64 = parse_hex_u64_simple(&start_raw)?;
        let end_incl: u64 = parse_hex_u64_simple(&end_raw)?;
        if end_incl < start {
            continue;
        }
        let end_exclusive: u64 = end_incl
            .checked_add(1)
            .ok_or_else(|| format!("memmap/{name}/end overflow"))?;
        out.push(E820Entry {
            base: start,
            end_exclusive,
            kind,
        });
    }
    if out.is_empty() {
        return Err(String::from("no E820 entries found under firmware/memmap"));
    }
    Ok(out)
}

/// Audits `/proc/cmdline` for bare-metal SideKernel requirements.
pub fn audit_kernel_cmdline(cmdline: &str) -> CmdlineAudit {
    let mut has_iommu_on: bool = false;
    let mut has_intremap_off: bool = false;
    let mut has_iomem_relaxed: bool = false;
    let mut memmap_arg_count: usize = 0;

    for tok in cmdline.split_whitespace() {
        match tok {
            "intel_iommu=on" | "amd_iommu=on" => has_iommu_on = true,
            "intremap=off" => has_intremap_off = true,
            "iomem=relaxed" => has_iomem_relaxed = true,
            _ if tok.starts_with("memmap=") => memmap_arg_count += 1,
            _ => {}
        }
    }

    CmdlineAudit {
        has_iommu_on,
        has_intremap_off,
        has_iomem_relaxed,
        memmap_arg_count,
        planned_memmap_active: false,
    }
}

/// Sanitizes raw firmware E820 entries by coalescing adjacent/overlapping `"System RAM"`
/// descriptors and subtracting every non-`"System RAM"` carveout (`Reserved`, `ACPI NVS`, etc.)
/// (`R34-P0-01`).
fn sanitize_e820_system_ram(e820: &[E820Entry]) -> Vec<(u64, u64)> {
    let mut ram_raw: Vec<(u64, u64)> = e820
        .iter()
        .filter(|e: &&E820Entry| e.is_system_ram() && e.end_exclusive > e.base)
        .map(|e: &E820Entry| (e.base, e.end_exclusive))
        .collect();
    ram_raw.sort_unstable();

    let mut coalesced: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
    for (s, e) in ram_raw {
        if let Some(last) = coalesced.last_mut()
            && s <= last.1
        {
            last.1 = last.1.max(e);
            continue;
        }
        coalesced.push((s, e));
    }

    let blockers: Vec<(u64, u64)> = e820
        .iter()
        .filter(|e: &&E820Entry| !e.is_system_ram() && e.end_exclusive > e.base)
        .map(|e: &E820Entry| (e.base, e.end_exclusive))
        .collect();

    let mut current: Vec<(u64, u64)> = coalesced;
    for (bs, be) in blockers {
        let mut next: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
        for (s, e) in current {
            if be <= s || bs >= e {
                next.push((s, e));
            } else {
                if bs > s {
                    next.push((s, bs));
                }
                if be < e {
                    next.push((be, e));
                }
            }
        }
        current = next;
    }
    current.sort_unstable();
    current
}

/// Computes exact, non-overlapping, E820-validated `memmap=` reservations and `sidekernel.ko`
/// `ram_pools=` parameter for `requested_guest_ram_gib` GiB of guest RAM (Direct Mode default).
pub fn plan_bare_metal_ram_pools(
    e820: &[E820Entry],
    requested_guest_ram_gib: u64,
) -> Result<PlannedBareMetalMemory, String> {
    plan_bare_metal_ram_pools_with_desktop(e820, requested_guest_ram_gib, false)
}

/// Computes exact, non-overlapping, E820-validated `memmap=` reservations and `sidekernel.ko`
/// `ram_pools=` parameter, optionally appending a `>= 4 GiB` 112 MiB `SKFB` `DisplayRing` pool
/// inside the single high `memmap=` reservation when `desktop_mode == true` (`R35-P2-01`).
pub fn plan_bare_metal_ram_pools_with_desktop(
    e820: &[E820Entry],
    requested_guest_ram_gib: u64,
    desktop_mode: bool,
) -> Result<PlannedBareMetalMemory, String> {
    let sys_ram: Vec<(u64, u64)> = sanitize_e820_system_ram(e820);
    if sys_ram.is_empty() {
        return Err(String::from("E820 table contains no System RAM ranges"));
    }

    let total_e820_ram: u64 = sys_ram.iter().fold(0u64, |acc: u64, &(s, e): &(u64, u64)| {
        acc.saturating_add(e.saturating_sub(s))
    });

    // 1. `< 640 KiB` SIPI trampoline window (prefer 256 KiB at 0x0001_0000).
    let (sipi_base, sipi_len): (u64, u64) = if range_covered(
        &sys_ram,
        SIPI_DEFAULT_BASE,
        SIPI_DEFAULT_BASE + SIPI_DEFAULT_BYTES,
    ) {
        (SIPI_DEFAULT_BASE, SIPI_DEFAULT_BYTES)
    } else {
        find_low_slice(
            &sys_ram,
            MIN_SAFE_SIPI_WINDOW_BASE,
            CONSERVATIVE_EBDA_FLOOR,
            0x8000,
            SIPI_DEFAULT_BYTES,
        )
        .ok_or_else(|| {
            String::from("E820 has no usable < 512 KiB System RAM slice for AP SIPI trampoline")
        })?
    };

    // 2. `< 16 MiB` Windows HAL ACPI RAM slice (8 MiB at 0x0080_0000, leaving >= 7 MiB ZONE_DMA).
    let (hal_base, hal_len): (u64, u64) = if range_covered(
        &sys_ram,
        HAL_LOW_DEFAULT_BASE,
        HAL_LOW_DEFAULT_BASE + HAL_LOW_DEFAULT_BYTES,
    ) {
        (HAL_LOW_DEFAULT_BASE, HAL_LOW_DEFAULT_BYTES)
    } else {
        find_low_slice(
                &sys_ram,
                ZONE_DMA_BASE + 0x0040_0000,
                WINDOWS_HAL_LOW_RAM_CEILING,
                0x0040_0000,
                HAL_LOW_DEFAULT_BYTES,
            )
            .ok_or_else(|| {
                String::from(
                    "E820 has no usable [5 MiB..16 MiB) System RAM slice for Windows HAL ACPI allocation",
                )
            })?
    };

    // 3. `< 4 GiB` Firmware + Control-Plane + Low-4G UsableRam slot selection across all 3 standard
    //    multi-slot firmware archetypes packaged in `sidekernel-firmware`:
    //      1) `0x4000_0000` (512 MiB block = 480 MiB usable + 16 MiB ctrl) — classic desktops / QEMU
    //      2) `0x2000_0000` (512 MiB block = 480 MiB usable + 16 MiB ctrl) — ReBAR LGA1700 / AM5
    //      3) `0x1000_0000` (256 MiB block = 240 MiB usable + 16 MiB ctrl) — compact / laptop TOLUD
    let slot_candidates: [(u64, u64, u64, u64); 3] = [
        (
            PAYLOAD_FIXED_LOAD_ADDR,
            LOW4G_STD_BLOCK_BYTES,
            LOW4G_STD_USABLE_BYTES,
            LOW4G_STD_CTRL_OFF,
        ),
        (
            PAYLOAD_LOW_TOLUD_LOAD_ADDR,
            LOW4G_STD_BLOCK_BYTES,
            LOW4G_STD_USABLE_BYTES,
            LOW4G_STD_CTRL_OFF,
        ),
        (
            PAYLOAD_COMPACT_LOAD_ADDR,
            LOW4G_COMPACT_BLOCK_BYTES,
            LOW4G_COMPACT_USABLE_BYTES,
            LOW4G_COMPACT_CTRL_OFF,
        ),
    ];
    let (low4g_base, low4g_block_bytes, low4g_usable_bytes, low4g_ctrl_off): (u64, u64, u64, u64) =
        slot_candidates
            .iter()
            .copied()
            .find(|&(base, block, _, _): &(u64, u64, u64, u64)| {
                range_covered(&sys_ram, base, base + block)
            })
            .ok_or_else(|| {
                format!(
                    "sanitized E820 System RAM does not cover any standard SideKernel firmware slot: \
                     [{PAYLOAD_FIXED_LOAD_ADDR:#010x}..{:#010x}), [{PAYLOAD_LOW_TOLUD_LOAD_ADDR:#010x}..{:#010x}), \
                     or [{PAYLOAD_COMPACT_LOAD_ADDR:#010x}..{:#010x})",
                    PAYLOAD_FIXED_LOAD_ADDR + LOW4G_STD_BLOCK_BYTES,
                    PAYLOAD_LOW_TOLUD_LOAD_ADDR + LOW4G_STD_BLOCK_BYTES,
                    PAYLOAD_COMPACT_LOAD_ADDR + LOW4G_COMPACT_BLOCK_BYTES
                )
            })?;
    let ctrl_base: u64 = low4g_base + low4g_ctrl_off;

    // 4. `>= 4 GiB` High UsableRam block (requested_guest_ram_gib minus low usable RAM, 2 MiB aligned).
    let clamped_gib: u64 = requested_guest_ram_gib.clamp(2, 128);
    let requested_bytes: u64 = clamped_gib.saturating_mul(1024 * 1024 * 1024);
    let low_usable_total: u64 = hal_len + low4g_usable_bytes;
    let desired_high_bytes: u64 = requested_bytes
        .saturating_sub(low_usable_total)
        .div_ceil(ALIGN_2M)
        .saturating_mul(ALIGN_2M);

    let skfb_ring_bytes: u64 = if desktop_mode {
        DESKTOP_MODE_SKFB_RING_BYTES
    } else {
        0
    };
    let total_high_block_bytes: u64 = desired_high_bytes.saturating_add(skfb_ring_bytes);
    let total_reserved_target: u64 =
        sipi_len + hal_len + low4g_block_bytes + total_high_block_bytes;
    if total_e820_ram < total_reserved_target.saturating_add(MIN_HOST_REMAINING_RAM_BYTES) {
        return Err(format!(
            "requested {} GiB guest RAM leaves less than 4 GiB for Host Linux (total E820 RAM: {} MiB)",
            clamped_gib,
            total_e820_ram / (1024 * 1024)
        ));
    }

    let high_base_opt: Option<u64> = if total_high_block_bytes > 0 {
        let base: u64 = sys_ram
            .iter()
            .filter_map(|&(s, e): &(u64, u64)| {
                let cs: u64 = s.max(0x1_0000_0000);
                let ce: u64 = e.saturating_sub(HIGH_RAM_TOP_HEADROOM);
                if ce <= cs {
                    return None;
                }
                let cand_end: u64 = ce & !(ALIGN_2M - 1);
                let cand_base: u64 = cand_end.checked_sub(total_high_block_bytes)?;
                if cand_base >= cs {
                    Some((ce - cs, cand_base))
                } else {
                    None
                }
            })
            .max_by_key(|&(span, _): &(u64, u64)| span)
            .map(|(_, base): (u64, u64)| base)
            .ok_or_else(|| {
                format!(
                    "E820 has no contiguous >= {} MiB System RAM region above 4 GiB",
                    total_high_block_bytes / (1024 * 1024)
                )
            })?;
        Some(base)
    } else {
        None
    };

    let mut pools: Vec<PlannedRamPool> = vec![
        PlannedRamPool {
            pool_id: 0,
            base: sipi_base,
            length: sipi_len,
            uapi_kind: 1, // SK_RAM_KIND_LOW_CONVENTIONAL
            role: "AP SIPI Trampoline (<640K)",
        },
        PlannedRamPool {
            pool_id: 1,
            base: hal_base,
            length: hal_len,
            uapi_kind: 0, // SK_RAM_KIND_USABLE
            role: "Windows HAL Low RAM (<16M)",
        },
        PlannedRamPool {
            pool_id: 2,
            base: low4g_base,
            length: low4g_usable_bytes,
            uapi_kind: 0, // SK_RAM_KIND_USABLE
            role: "Firmware + Low-4G Usable RAM",
        },
    ];

    if let Some(high_base) = high_base_opt {
        pools.push(PlannedRamPool {
            pool_id: 3,
            base: high_base,
            length: desired_high_bytes,
            uapi_kind: 0, // SK_RAM_KIND_USABLE
            role: "High Guest Usable RAM (>=4G)",
        });
    }

    let next_id: u32 = pools.len() as u32;
    pools.push(PlannedRamPool {
        pool_id: next_id,
        base: ctrl_base + CTRL_ACPI_RECLAIM_OFF,
        length: ACPI_RECLAIM_BYTES,
        uapi_kind: 2, // SK_RAM_KIND_ACPI_RECLAIM
        role: "Synthetic ACPI 6.4 Tables",
    });
    pools.push(PlannedRamPool {
        pool_id: next_id + 1,
        base: ctrl_base + CTRL_CLOCK_NVS_OFF,
        length: CLOCK_NVS_BYTES,
        uapi_kind: 4, // SK_RAM_KIND_CLOCK_NVS
        role: "SKCK ACPI Clock NVS",
    });
    pools.push(PlannedRamPool {
        pool_id: next_id + 2,
        base: ctrl_base + CTRL_CLOCK_RT_CORE_OFF,
        length: CLOCK_RT_CORE_BYTES,
        uapi_kind: 5, // SK_RAM_KIND_CLOCK_RUNTIME
        role: "SKCK UEFI Runtime + SKRS Reset",
    });
    pools.push(PlannedRamPool {
        pool_id: next_id + 3,
        base: ctrl_base + CTRL_CLOCK_RT_NVRAM_OFF,
        length: CLOCK_RT_NVRAM_BYTES,
        uapi_kind: 5, // SK_RAM_KIND_CLOCK_RUNTIME
        role: "SKNV 256K NVRAM + SMBIOS 3.0",
    });
    pools.push(PlannedRamPool {
        pool_id: next_id + 4,
        base: ctrl_base + CTRL_PHANTOM_IOAPIC_OFF,
        length: PHANTOM_IOAPIC_BYTES,
        uapi_kind: 6, // SK_RAM_KIND_DISPLAY_RING
        role: "Phantom IOAPIC Page",
    });
    if desktop_mode && let Some(high_base) = high_base_opt {
        pools.push(PlannedRamPool {
            pool_id: next_id + 5,
            base: high_base + desired_high_bytes,
            length: skfb_ring_bytes,
            uapi_kind: 6, // SK_RAM_KIND_DISPLAY_RING
            role: "SKFB Desktop Mode Ring (>=4G, 4K triple-buffered)",
        });
    }

    let mut memmap_args: Vec<String> = vec![
        format_memmap_literal(sipi_base, sipi_len),
        format_memmap_literal(hal_base, hal_len),
        format_memmap_literal(low4g_base, low4g_block_bytes),
    ];
    if let Some(high_base) = high_base_opt {
        memmap_args.push(format_memmap_literal(high_base, total_high_block_bytes));
    }

    let ram_pools_param: String = pools
        .iter()
        .map(|p: &PlannedRamPool| {
            format!(
                "{}:{:#x}:{:#x}:{}",
                p.pool_id, p.base, p.length, p.uapi_kind
            )
        })
        .collect::<Vec<String>>()
        .join(",");

    let total_guest_usable_bytes: u64 = hal_len + low4g_usable_bytes + desired_high_bytes;
    let host_remaining_bytes: u64 = total_e820_ram.saturating_sub(total_reserved_target);

    Ok(PlannedBareMetalMemory {
        pools,
        memmap_args,
        ram_pools_param,
        payload_load_addr: low4g_base,
        payload_usable_bytes: low4g_usable_bytes,
        total_guest_usable_mib: total_guest_usable_bytes / (1024 * 1024),
        host_remaining_mib: host_remaining_bytes / (1024 * 1024),
    })
}

/// Builds a complete read-only `BareMetalPreflightReport` from pure inputs (100% unit-testable!).
#[allow(clippy::too_many_arguments)]
pub fn build_preflight_report(
    inventory: &HardwareInventory,
    e820_res: Result<Vec<E820Entry>, String>,
    cmdline: &str,
    requested_guest_ram_gib: Option<u64>,
    requested_gpu_bdf: Option<&str>,
    iommu_group_endpoints: &BTreeMap<u32, Vec<String>>,
    tpm2_present: bool,
    kernel_device_ready: bool,
    firmware_bundle_ready: bool,
) -> BareMetalPreflightReport {
    build_preflight_report_with_options(
        inventory,
        e820_res,
        cmdline,
        requested_guest_ram_gib,
        requested_gpu_bdf,
        iommu_group_endpoints,
        tpm2_present,
        kernel_device_ready,
        firmware_bundle_ready,
        None,
        false,
    )
}

/// Extended variant of [`build_preflight_report`] supporting optional Desktop Mode `SKFB` ring
/// planning (`R35-P2-01`) and installed firmware ELF `e_entry` verification (`R35-P2-02`).
#[allow(clippy::too_many_arguments)]
pub fn build_preflight_report_with_options(
    inventory: &HardwareInventory,
    e820_res: Result<Vec<E820Entry>, String>,
    cmdline: &str,
    requested_guest_ram_gib: Option<u64>,
    requested_gpu_bdf: Option<&str>,
    iommu_group_endpoints: &BTreeMap<u32, Vec<String>>,
    tpm2_present: bool,
    kernel_device_ready: bool,
    firmware_bundle_ready: bool,
    installed_firmware_entry: Option<u64>,
    desktop_mode: bool,
) -> BareMetalPreflightReport {
    let mut cmdline_audit: CmdlineAudit = audit_kernel_cmdline(cmdline);
    let host_primary_gpu: Option<GpuDevice> = inventory
        .gpus
        .iter()
        .find(|g: &&GpuDevice| g.is_primary_host_gpu)
        .cloned();

    let guest_gpu: Option<GpuDevice> = match requested_gpu_bdf {
        Some(bdf) => inventory
            .gpus
            .iter()
            .find(|g: &&GpuDevice| g.pci_address.eq_ignore_ascii_case(bdf))
            .cloned(),
        None => inventory
            .recommended_dedicated_gpu()
            .or_else(|| inventory.single_gpu_handoff_candidate())
            .cloned(),
    };

    let primary_gpu_handoff_required: bool = guest_gpu
        .as_ref()
        .is_some_and(|g: &GpuDevice| g.is_primary_host_gpu && g.passthrough_eligible);

    let primary_handoff_fallback_gpu: Option<GpuDevice> =
        if primary_gpu_handoff_required && let Some(ref g) = guest_gpu {
            inventory
                .host_display_fallback_gpu(&g.pci_address, &[])
                .cloned()
        } else {
            None
        };

    let primary_gpu_rom_staged: bool =
        if primary_gpu_handoff_required && let Some(ref g) = guest_gpu {
            Path::new("/var/lib/sidekernel/roms")
                .join(format!("{}.rom", g.pci_address))
                .is_file()
        } else {
            false
        };

    let guest_gpu_group_endpoints: Vec<String> = guest_gpu
        .as_ref()
        .and_then(|g: &GpuDevice| g.iommu_group)
        .and_then(|gid: u32| iommu_group_endpoints.get(&gid))
        .cloned()
        .unwrap_or_default();

    let unmounted_disks: Vec<StorageDevice> = inventory
        .storage_devices
        .iter()
        .filter(|d: &&StorageDevice| !d.has_mounted_partitions)
        .cloned()
        .collect();
    let usb_controllers: Vec<UsbControllerDevice> = inventory.usb_controllers.clone();
    let recommended_usb_controller: Option<UsbControllerDevice> =
        inventory.recommended_dedicated_usb_controller().cloned();
    let network_controllers: Vec<NetworkControllerDevice> = inventory.network_controllers.clone();
    let recommended_network_controller: Option<NetworkControllerDevice> = inventory
        .recommended_dedicated_network_controller()
        .cloned();
    let mut recommended_pci_bdfs: Vec<String> = Vec::<String>::new();
    if let Some(ref g) = guest_gpu {
        recommended_pci_bdfs.push(g.pci_address.clone());
    }
    if let Some(ref u) = recommended_usb_controller {
        recommended_pci_bdfs.push(u.pci_address.clone());
    }
    if let Some(ref n) = recommended_network_controller {
        recommended_pci_bdfs.push(n.pci_address.clone());
    }

    let default_ram_gib: u64 = ((inventory.total_memory_mib / 1024) / 2).clamp(4, 16);
    let target_ram_gib: u64 = requested_guest_ram_gib.unwrap_or(default_ram_gib);

    let memory_plan: Result<PlannedBareMetalMemory, String> =
        e820_res.and_then(|e820: Vec<E820Entry>| {
            plan_bare_metal_ram_pools_with_desktop(&e820, target_ram_gib, desktop_mode)
        });

    // R34-P2-02 & R35-P2-02: Verify post-reboot exact `memmap=` activation AND installed ELF `e_entry` alignment!
    let mut firmware_load_addr_matches: bool = firmware_bundle_ready;
    if let Ok(ref plan) = memory_plan {
        let cmd_tokens: Vec<&str> = cmdline.split_whitespace().collect();
        cmdline_audit.planned_memmap_active = !plan.memmap_args.is_empty()
            && plan
                .memmap_args
                .iter()
                .all(|arg: &String| cmd_tokens.contains(&arg.as_str()));
        if let Some(entry) = installed_firmware_entry {
            firmware_load_addr_matches = entry >= plan.payload_load_addr
                && entry < plan.payload_load_addr + plan.payload_usable_bytes;
        }
    }

    let is_amd: bool = inventory
        .cpu
        .model_name
        .to_ascii_lowercase()
        .contains("amd");
    let iommu_flag: &str = if is_amd {
        "amd_iommu=on"
    } else {
        "intel_iommu=on"
    };

    let (recommended_cmdline, recommended_modprobe_conf): (Option<String>, Option<String>) =
        match &memory_plan {
            Ok(plan) => {
                let mut parts: Vec<String> = vec![
                    iommu_flag.to_string(),
                    String::from("iommu=pt"),
                    String::from("intremap=off"),
                    String::from("iomem=relaxed"),
                ];
                parts.extend(plan.memmap_args.iter().cloned());
                let cmdline_str: String = parts.join(" ");
                let modprobe_str: String = format!(
                    "options sidekernel ram_pools=\"{}\" dry_run=0",
                    plan.ram_pools_param
                );
                (Some(cmdline_str), Some(modprobe_str))
            }
            Err(_) => (None, None),
        };

    BareMetalPreflightReport {
        cpu_model: inventory.cpu.model_name.clone(),
        logical_cpus: inventory.cpu.logical_cpus,
        performance_logical_cpus: inventory.cpu.performance_logical_cpus,
        efficiency_logical_cpus: inventory.cpu.efficiency_logical_cpus,
        scaling_driver: inventory.cpu.scaling_driver.clone(),
        total_memory_mib: inventory.total_memory_mib,
        iommu_enabled: inventory.cpu.iommu_enabled,
        cmdline_audit,
        host_primary_gpu,
        guest_gpu,
        primary_gpu_handoff_required,
        primary_handoff_fallback_gpu,
        primary_gpu_rom_staged,
        guest_gpu_group_endpoints,
        unmounted_disks,
        usb_controllers,
        recommended_usb_controller,
        network_controllers,
        recommended_network_controller,
        recommended_pci_bdfs,
        tpm2_present,
        host_tpm2_info: fs::read("/sys/firmware/acpi/tables/TPM2")
            .ok()
            .and_then(|raw: Vec<u8>| sidekernel_core::parse_acpi_tpm2_table(&raw)),
        kernel_device_ready,
        firmware_bundle_ready,
        installed_firmware_entry,
        firmware_load_addr_matches,
        memory_plan,
        recommended_cmdline,
        recommended_modprobe_conf,
    }
}

/// Discovers non-bridge PCI endpoints grouped by IOMMU group from `sysfs_root` (read-only).
pub fn discover_iommu_group_endpoints_read_only(sysfs_root: &Path) -> BTreeMap<u32, Vec<String>> {
    let mut map: BTreeMap<u32, Vec<String>> = BTreeMap::<u32, Vec<String>>::new();
    let groups_dir = sysfs_root.join("kernel/iommu_groups");
    let Ok(entries) = fs::read_dir(&groups_dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let Ok(gid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let devs_dir = entry.path().join("devices");
        let Ok(devs) = fs::read_dir(&devs_dir) else {
            continue;
        };
        let mut list: Vec<String> = Vec::<String>::new();
        for d in devs.flatten() {
            let bdf: String = d.file_name().to_string_lossy().to_string();
            let class_path = sysfs_root.join("bus/pci/devices").join(&bdf).join("class");
            let is_bridge: bool = fs::read_to_string(&class_path)
                .ok()
                .and_then(|s: String| parse_hex_u64_simple(&s).ok())
                .map(|cls: u64| {
                    let base_sub: u64 = (cls >> 8) & 0xFFFF;
                    base_sub == 0x0604 || base_sub == 0x0607
                })
                .unwrap_or(false);
            if !is_bridge {
                list.push(bdf);
            }
        }
        list.sort();
        if !list.is_empty() {
            map.insert(gid, list);
        }
    }
    map
}

fn format_memmap_literal(base: u64, length: u64) -> String {
    let addr: String = if base < 0x1_0000_0000 {
        format!("{base:#010x}")
    } else {
        format!("{base:#x}")
    };
    if length.is_multiple_of(1024 * 1024 * 1024) {
        format!("memmap={}G${addr}", length / (1024 * 1024 * 1024))
    } else if length.is_multiple_of(1024 * 1024) {
        format!("memmap={}M${addr}", length / (1024 * 1024))
    } else if length.is_multiple_of(1024) {
        format!("memmap={}K${addr}", length / 1024)
    } else {
        format!("memmap={length:#x}${addr}")
    }
}

fn range_covered(ram: &[(u64, u64)], start: u64, end: u64) -> bool {
    ram.iter()
        .any(|&(s, e): &(u64, u64)| s <= start && end <= e)
}

fn find_low_slice(
    ram: &[(u64, u64)],
    floor: u64,
    ceiling: u64,
    min_len: u64,
    preferred_len: u64,
) -> Option<(u64, u64)> {
    for &(s, e) in ram {
        let cs: u64 = s.max(floor).div_ceil(0x1000).saturating_mul(0x1000);
        let ce: u64 = (e.min(ceiling) / 0x1000).saturating_mul(0x1000);
        if ce >= cs.saturating_add(preferred_len) {
            return Some((cs, preferred_len));
        }
        if ce >= cs.saturating_add(min_len) {
            return Some((cs, ce - cs));
        }
    }
    None
}

fn parse_hex_u64_simple(raw: &str) -> Result<u64, String> {
    let trimmed: &str = raw.trim();
    let hex: &str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex integer '{trimmed}'"))
}

#[cfg(test)]
mod tests {
    use sidekernel_core::{CpuTopology, StorageTransport};

    use super::*;

    fn workstation_32g_e820() -> Vec<E820Entry> {
        vec![
            E820Entry {
                base: 0x0000_0000,
                end_exclusive: 0x0009_FC00,
                kind: String::from("System RAM"),
            },
            E820Entry {
                base: 0x0010_0000,
                end_exclusive: 0x8000_0000, // 2 GiB below 4 GiB
                kind: String::from("System RAM"),
            },
            E820Entry {
                base: 0x1_0000_0000,
                end_exclusive: 0x8_8000_0000, // 30 GiB above 4 GiB (32 GiB total)
                kind: String::from("System RAM"),
            },
        ]
    }

    #[test]
    fn plans_non_overlapping_32gib_workstation_memmap_and_ram_pools() {
        let e820: Vec<E820Entry> = workstation_32g_e820();
        let plan: PlannedBareMetalMemory =
            plan_bare_metal_ram_pools(&e820, 16).expect("plan 16 GiB guest on 32 GiB host");

        assert_eq!(plan.pools.len(), 9);
        assert_eq!(plan.memmap_args.len(), 4);
        assert_eq!(plan.memmap_args[0], "memmap=256K$0x00010000");
        assert_eq!(plan.memmap_args[1], "memmap=8M$0x00800000");
        assert_eq!(plan.memmap_args[2], "memmap=512M$0x40000000");
        assert!(plan.total_guest_usable_mib >= 16 * 1024);
        assert!(plan.host_remaining_mib >= 15 * 1024);

        // Verify strict pairwise disjointness across all 9 emitted pools!
        let mut sorted: Vec<(u64, u64)> = plan
            .pools
            .iter()
            .map(|p: &PlannedRamPool| (p.base, p.base + p.length))
            .collect();
        sorted.sort_unstable();
        for w in sorted.windows(2) {
            assert!(w[0].1 <= w[1].0, "pools overlap: {:?} vs {:?}", w[0], w[1]);
        }
    }

    #[test]
    fn selects_all_three_universal_firmware_slots_and_rejects_when_all_blocked() {
        // 1. Real Intel i7-12700F + RTX 5070 Ti LGA1700 E820 where TOLUD = 0x444c_9000 (~1.067 GiB)
        //    -> automatically selects 0x2000_0000 (512 MiB window).
        let lga1700_e820: Vec<E820Entry> = vec![
            E820Entry {
                base: 0x0,
                end_exclusive: 0x9_E000,
                kind: String::from("System RAM"),
            },
            E820Entry {
                base: 0x10_0000,
                end_exclusive: 0x444C_9000,
                kind: String::from("System RAM"),
            },
            E820Entry {
                base: 0x444C_9000,
                end_exclusive: 0x481C_9000,
                kind: String::from("Reserved"),
            },
            E820Entry {
                base: 0x1_0000_0000,
                end_exclusive: 0x8_AE00_0000,
                kind: String::from("System RAM"),
            },
        ];
        let plan_200: PlannedBareMetalMemory =
            plan_bare_metal_ram_pools(&lga1700_e820, 16).expect("LGA1700 low-TOLUD plan");
        assert_eq!(plan_200.payload_load_addr, PAYLOAD_LOW_TOLUD_LOAD_ADDR);
        assert_eq!(plan_200.payload_usable_bytes, LOW4G_STD_USABLE_BYTES);
        assert_eq!(plan_200.memmap_args[2], "memmap=512M$0x20000000");

        // 2. Compact laptop / SFF board where TOLUD is ~768 MiB (`0x3000_0000`, blocking both
        //    0x4000_0000 and 0x2000_0000 512 MiB slots) -> automatically selects 0x1000_0000 (256 MiB).
        let compact_e820: Vec<E820Entry> = vec![
            E820Entry {
                base: 0x0,
                end_exclusive: 0x9_E000,
                kind: String::from("System RAM"),
            },
            E820Entry {
                base: 0x10_0000,
                end_exclusive: 0x3000_0000,
                kind: String::from("System RAM"),
            },
            E820Entry {
                base: 0x1_0000_0000,
                end_exclusive: 0x8_8000_0000,
                kind: String::from("System RAM"),
            },
        ];
        let plan_100: PlannedBareMetalMemory =
            plan_bare_metal_ram_pools(&compact_e820, 16).expect("compact low-TOLUD plan");
        assert_eq!(plan_100.payload_load_addr, PAYLOAD_COMPACT_LOAD_ADDR);
        assert_eq!(plan_100.payload_usable_bytes, LOW4G_COMPACT_USABLE_BYTES);
        assert_eq!(plan_100.memmap_args[2], "memmap=256M$0x10000000");
        let mut sorted: Vec<(u64, u64)> = plan_100
            .pools
            .iter()
            .map(|p: &PlannedRamPool| (p.base, p.base + p.length))
            .collect();
        sorted.sort_unstable();
        for w in sorted.windows(2) {
            assert!(
                w[0].1 <= w[1].0,
                "compact pools overlap: {:?} vs {:?}",
                w[0],
                w[1]
            );
        }

        // 3. Inject Reserved holes inside ALL 3 windows -> must reject cleanly listing all 3 slots!
        let mut broken: Vec<E820Entry> = compact_e820;
        broken.push(E820Entry {
            base: 0x1500_0000,
            end_exclusive: 0x1510_0000,
            kind: String::from("Reserved"),
        });
        let err: String = plan_bare_metal_ram_pools(&broken, 16)
            .expect_err("must reject Reserved holes in all three firmware windows");
        assert!(err.contains("0x40000000"));
        assert!(err.contains("0x20000000"));
        assert!(err.contains("0x10000000"));
    }

    #[test]
    fn rejects_guest_ram_that_starves_host_linux() {
        let e820: Vec<E820Entry> = workstation_32g_e820();
        let err: String = plan_bare_metal_ram_pools(&e820, 30)
            .expect_err("must refuse leaving < 4 GiB for host Linux");
        assert!(err.contains("less than 4 GiB"));
    }

    #[test]
    fn builds_full_i7_12700f_dual_rtx_preflight_report() {
        let inv: HardwareInventory = HardwareInventory {
            cpu: CpuTopology {
                model_name: String::from("12th Gen Intel(R) Core(TM) i7-12700F"),
                physical_cores: 12,
                logical_cpus: 20,
                hardware_virt_supported: true,
                iommu_enabled: true,
                performance_logical_cpus: 16,
                efficiency_logical_cpus: 4,
                scaling_driver: Some(String::from("intel_pstate")),
            },
            total_memory_mib: 32_768,
            available_memory_mib: 26_000,
            gpus: vec![
                GpuDevice {
                    pci_address: String::from("0000:01:00.0"),
                    vendor_id: 0x10DE,
                    device_id: 0x2507,
                    vendor_name: String::from("NVIDIA"),
                    display_name: String::from("NVIDIA GeForce RTX 3050"),
                    bound_driver: Some(String::from("nvidia")),
                    is_primary_host_gpu: true,
                    passthrough_eligible: false,
                    iommu_group: Some(1),
                    option_rom_present: true,
                    option_rom_size_bytes: 512 * 1024,
                },
                GpuDevice {
                    pci_address: String::from("0000:06:00.0"),
                    vendor_id: 0x10DE,
                    device_id: 0x2C05,
                    vendor_name: String::from("NVIDIA"),
                    display_name: String::from("NVIDIA GeForce RTX 5070 Ti"),
                    bound_driver: Some(String::from("nvidia")),
                    is_primary_host_gpu: false,
                    passthrough_eligible: true,
                    iommu_group: Some(2),
                    option_rom_present: true,
                    option_rom_size_bytes: 512 * 1024,
                },
            ],
            storage_devices: vec![StorageDevice {
                device_path: String::from("/dev/nvme1n1"),
                model: String::from("Samsung SSD 990 PRO"),
                size_gib: 1000,
                transport: StorageTransport::Nvme,
                has_mounted_partitions: false,
                looks_like_windows_disk: true,
            }],
            usb_controllers: Vec::new(),
            network_controllers: Vec::new(),
        };

        let mut grp_map: BTreeMap<u32, Vec<String>> = BTreeMap::<u32, Vec<String>>::new();
        grp_map.insert(
            2,
            vec![String::from("0000:06:00.0"), String::from("0000:06:00.1")],
        );

        let report: BareMetalPreflightReport = build_preflight_report(
            &inv,
            Ok(workstation_32g_e820()),
            "root=/dev/nvme0n1p2 intel_iommu=on iommu=pt intremap=off iomem=relaxed",
            Some(16),
            None,
            &grp_map,
            true,
            false,
            true,
        );

        assert_eq!(report.performance_logical_cpus, 16);
        assert_eq!(report.efficiency_logical_cpus, 4);
        assert_eq!(report.scaling_driver.as_deref(), Some("intel_pstate"));
        assert!(report.cmdline_audit.has_iommu_on);
        assert!(report.cmdline_audit.has_intremap_off);
        assert!(report.cmdline_audit.has_iomem_relaxed);
        assert_eq!(report.cmdline_audit.memmap_arg_count, 0);
        assert!(!report.cmdline_audit.planned_memmap_active);

        // R34-P2-02: Re-running with the recommended cmdline marks planned_memmap_active = true!
        let rec_cmd: String = report
            .recommended_cmdline
            .clone()
            .expect("recommended cmdline");
        let report_after: BareMetalPreflightReport = build_preflight_report(
            &inv,
            Ok(workstation_32g_e820()),
            &rec_cmd,
            Some(16),
            None,
            &grp_map,
            true,
            true,
            true,
        );
        assert!(report_after.cmdline_audit.planned_memmap_active);
        assert_eq!(
            report
                .guest_gpu
                .as_ref()
                .map(|g: &GpuDevice| g.pci_address.as_str()),
            Some("0000:06:00.0")
        );
        assert_eq!(report.guest_gpu_group_endpoints.len(), 2);
        let cmdline: &str = report
            .recommended_cmdline
            .as_deref()
            .expect("recommended cmdline");
        assert!(cmdline.contains("intel_iommu=on"));
        assert!(cmdline.contains("intremap=off"));
        assert!(cmdline.contains("memmap=256K$0x00010000"));
        assert!(report.recommended_modprobe_conf.is_some());
    }
}
