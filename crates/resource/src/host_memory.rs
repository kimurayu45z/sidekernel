//! Bare-metal Linux low-memory (`< 640 KiB` SIPI window and `< 16 MiB` Windows HAL ACPI slice)
//! discovery and safety validation from offline `/sys/firmware/memmap` + `/proc/iomem` snapshots.
//!
//! Why this module exists (Stages 7C, 8B, & R26-P0-02):
//! - Unmodified Windows 11 `ntoskrnl.exe::HalpAcpiAllocateMemory` requires usable physical RAM
//!   below 16 MiB (`MaxPhysicalAddress = 0x0100_0000`), and x86 AP startup requires a clean
//!   page-aligned `< 640 KiB` (`< 0xA0000`) SIPI trampoline window.
//! - On a real Arch Linux x86-64 host, `[0x0001_0000 .. EBDA)` in `"System RAM"` is freed into
//!   host Linux's `ZONE_DMA` buddy allocator (`IORESOURCE_SYSTEM_RAM | IORESOURCE_BUSY`), and
//!   `memory0` (`[0..128 MiB)`) cannot be hot-unplugged after boot. Writing to live host
//!   `"System RAM"` below 640 KiB would corrupt host `ZONE_DMA` and cause `memremap()` to fail.
//! - Therefore, BOTH the `< 640 KiB` SIPI window (e.g. `memmap=256K$0x00010000`) AND the
//!   `< 16 MiB` Windows HAL ACPI slice (e.g. `memmap=8M$0x00800000`) MUST be reserved at boot
//!   via `memmap=`, appearing as `"System RAM"` in raw BIOS/UEFI E820 (`/sys/firmware/memmap`)
//!   and as `"Reserved"` (disjoint from active host `"System RAM"`) in `/proc/iomem`, while
//!   leaving at least 4 MiB of host `ZONE_DMA` (`[1 MiB..16 MiB)`).

use std::path::Path;

use sidekernel_partition::{MemoryKind, PAGE_SIZE, PhysicalRange};

use crate::topology::{IomemNode, SnapshotReader, TopologyError};

/// Lowest safe physical address for a partition SIPI trampoline (`0x0001_0000` = 64 KiB,
/// strictly above the real-mode IVT, BDA, and typical Linux `real_mode_header` reservation).
pub const MIN_SAFE_SIPI_WINDOW_BASE: u64 = 0x0001_0000;

/// Conservative upper ceiling below typical EBDA (`0x0008_0000` = 512 KiB).
pub const CONSERVATIVE_EBDA_FLOOR: u64 = 0x0008_0000;

/// Minimum required size for the `< 640 KiB` SIPI conventional memory window (32 KiB).
pub const MIN_SIPI_WINDOW_BYTES: u64 = 32 * 1024;

/// Lower bound of x86 `ZONE_DMA` above the legacy 1 MiB hole.
pub const ZONE_DMA_BASE: u64 = 0x0010_0000;

/// Upper bound of x86 `ZONE_DMA` / Windows `HalpAcpiAllocateMemory` `MaxPhysicalAddress` (16 MiB).
pub const WINDOWS_HAL_LOW_RAM_CEILING: u64 = 0x0100_0000;

/// Minimum usable RAM below 16 MiB required by Windows 11 `HalpAcpiAllocateMemory` (4 MiB).
pub const MIN_WINDOWS_HAL_LOW_RAM_BYTES: u64 = 4 * 1024 * 1024;

/// Minimum remaining host Linux `ZONE_DMA` (`[1 MiB..16 MiB)`) that must stay available to host drivers (4 MiB).
pub const MIN_HOST_ZONE_DMA_BYTES: u64 = 4 * 1024 * 1024;

/// Single raw firmware E820 entry parsed from `/sys/firmware/memmap/<n>/{start,end,type}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E820Entry {
    /// Inclusive physical start address.
    pub base: u64,
    /// Exclusive physical end address (`end_inclusive + 1`).
    pub end_exclusive: u64,
    /// Firmware type string (e.g. `"System RAM"`, `"Reserved"`, `"ACPI Tables"`).
    pub kind: String,
}

impl E820Entry {
    /// Returns `true` if BIOS/UEFI reported this physical range as usable `"System RAM"`.
    pub fn is_system_ram(&self) -> bool {
        self.kind == "System RAM"
    }
}

/// Validated bare-metal low-memory reservations for a SideKernel partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BareMetalLowMemoryPlan {
    /// Boot-time `memmap=`-reserved `< 640 KiB` SIPI trampoline window (`MemoryKind::LowConventionalRam`).
    pub sipi_low_ram: PhysicalRange,
    /// Boot-time `memmap=`-reserved `< 16 MiB` Windows HAL ACPI RAM slice (`MemoryKind::UsableRam`).
    pub windows_hal_low_ram: PhysicalRange,
    /// Remaining unreserved host Linux `"System RAM"` bytes inside `[1 MiB..16 MiB)`.
    pub host_zone_dma_remaining_bytes: u64,
    /// Matching Linux kernel boot parameter reproducing `sipi_low_ram`.
    pub sipi_memmap_arg: String,
    /// Matching Linux kernel boot parameter reproducing `windows_hal_low_ram`.
    pub kernel_memmap_arg: String,
}

fn parse_hex_u64(raw: &str, path: &str) -> Result<u64, TopologyError> {
    let trimmed: &str = raw.trim();
    let hex: &str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(hex, 16).map_err(|_| TopologyError::SnapshotFile {
        path: String::from(path),
        reason: format!("invalid hexadecimal integer '{trimmed}'"),
    })
}

/// Parses `/sys/firmware/memmap/<n>/{start,end,type}` from a `SnapshotReader`.
pub fn parse_e820_memmap(reader: &dyn SnapshotReader) -> Result<Vec<E820Entry>, TopologyError> {
    let dir: &Path = Path::new("sys/firmware/memmap");
    let entries_names: Vec<String> = reader.list_dir(dir)?;
    let mut numeric_entries: Vec<(u32, String)> = Vec::<(u32, String)>::new();
    for name in entries_names {
        let idx: u32 = name
            .parse::<u32>()
            .map_err(|_| TopologyError::SnapshotFile {
                path: format!("sys/firmware/memmap/{name}"),
                reason: String::from("non-numeric memmap index"),
            })?;
        numeric_entries.push((idx, name));
    }
    numeric_entries.sort_by_key(|pair: &(u32, String)| pair.0);

    let mut out: Vec<E820Entry> = Vec::<E820Entry>::with_capacity(numeric_entries.len());
    for (_, name) in numeric_entries {
        let start_path: String = format!("sys/firmware/memmap/{name}/start");
        let end_path: String = format!("sys/firmware/memmap/{name}/end");
        let type_path: String = format!("sys/firmware/memmap/{name}/type");

        let start: u64 =
            parse_hex_u64(&reader.read_to_string(Path::new(&start_path))?, &start_path)?;
        let end_incl: u64 =
            parse_hex_u64(&reader.read_to_string(Path::new(&end_path))?, &end_path)?;
        if end_incl < start {
            return Err(TopologyError::IomemError(format!(
                "inverted E820 memmap entry {name}: {start:#x}..={end_incl:#x}"
            )));
        }
        let end_exclusive: u64 = end_incl.checked_add(1).ok_or_else(|| {
            TopologyError::IomemError(format!("E820 memmap entry {name} end overflow"))
        })?;
        let kind: String = reader
            .read_to_string(Path::new(&type_path))?
            .trim()
            .to_string();
        if kind.is_empty() {
            return Err(TopologyError::SnapshotFile {
                path: type_path,
                reason: String::from("empty E820 type"),
            });
        }
        out.push(E820Entry {
            base: start,
            end_exclusive,
            kind,
        });
    }
    if out.is_empty() {
        return Err(TopologyError::IomemError(String::from(
            "sys/firmware/memmap contains no E820 entries",
        )));
    }
    Ok(out)
}

fn intervals_cover(intervals: &[(u64, u64)], target_start: u64, target_end: u64) -> bool {
    if target_end <= target_start {
        return false;
    }
    let mut clipped: Vec<(u64, u64)> = intervals
        .iter()
        .filter_map(|&(s, e): &(u64, u64)| {
            if s < target_end && target_start < e {
                Some((s.max(target_start), e.min(target_end)))
            } else {
                None
            }
        })
        .collect();
    clipped.sort_unstable();
    let mut cursor: u64 = target_start;
    for (s, e) in clipped {
        if s > cursor {
            return false;
        }
        cursor = cursor.max(e);
        if cursor >= target_end {
            return true;
        }
    }
    cursor >= target_end
}

fn subtract_intervals(base: &[(u64, u64)], blockers: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut current: Vec<(u64, u64)> = base.to_vec();
    for &(bs, be) in blockers {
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

fn collect_iomem_children(node: &IomemNode, out: &mut Vec<(u64, u64)>) {
    for child in &node.children {
        out.push((child.base, child.end_exclusive));
        collect_iomem_children(child, out);
    }
}

fn format_memmap_arg(range: PhysicalRange) -> String {
    if range.length.is_multiple_of(1024 * 1024) {
        format!(
            "memmap={}M${:#010x}",
            range.length / (1024 * 1024),
            range.base
        )
    } else if range.length.is_multiple_of(1024) {
        format!("memmap={}K${:#010x}", range.length / 1024, range.base)
    } else {
        format!("memmap={:#x}${:#010x}", range.length, range.base)
    }
}

fn is_memmap_reserved_label(label: &str) -> bool {
    label.eq_ignore_ascii_case("Reserved")
        || label.eq_ignore_ascii_case("reserved")
        || label.starts_with("SideKernel")
        || label.starts_with("Persistent Memory")
}

/// Computes remaining live host Linux `"System RAM"` bytes inside `ZONE_DMA` (`[1 MiB..16 MiB)`),
/// excluding child kernel allocations (such as kernel text/data or crashkernel).
pub fn host_zone_dma_available_bytes(iomem: &[IomemNode]) -> u64 {
    let mut total: u64 = 0;
    for node in iomem {
        if node.label != "System RAM" {
            continue;
        }
        let clipped_start: u64 = node.base.max(ZONE_DMA_BASE);
        let clipped_end: u64 = node.end_exclusive.min(WINDOWS_HAL_LOW_RAM_CEILING);
        if clipped_end <= clipped_start {
            continue;
        }
        let mut child_blockers: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
        collect_iomem_children(node, &mut child_blockers);
        let free_pieces: Vec<(u64, u64)> =
            subtract_intervals(&[(clipped_start, clipped_end)], &child_blockers);
        for (s, e) in free_pieces {
            total = total.saturating_add(e.saturating_sub(s));
        }
    }
    total
}

fn verify_memmap_reserved_disjoint_from_host_ram(
    iomem: &[IomemNode],
    range: PhysicalRange,
    end: u64,
    role_name: &str,
) -> Result<(), TopologyError> {
    let mut reserved_slices: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
    for node in iomem {
        if node.label == "System RAM" && node.base < end && range.base < node.end_exclusive {
            return Err(TopologyError::IomemError(format!(
                "{role_name} [{:#x}..{end:#x}) overlaps active host System RAM [{:#x}..{:#x}); add '{}' to kernel cmdline",
                range.base,
                node.base,
                node.end_exclusive,
                format_memmap_arg(range),
            )));
        }
        if is_memmap_reserved_label(&node.label) {
            let mut blockers: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
            collect_iomem_children(node, &mut blockers);
            let pieces: Vec<(u64, u64)> =
                subtract_intervals(&[(node.base, node.end_exclusive)], &blockers);
            reserved_slices.extend(pieces);
        }
    }
    if !intervals_cover(&reserved_slices, range.base, end) {
        return Err(TopologyError::IomemError(format!(
            "{role_name} [{:#x}..{end:#x}) is not backed by a clean boot-time memmap= reservation in /proc/iomem (recommend '{}')",
            range.base,
            format_memmap_arg(range),
        )));
    }
    Ok(())
}

/// Validates explicit `< 640 KiB` SIPI and `< 16 MiB` Windows HAL low-RAM selections against
/// raw firmware E820 (`e820`) and active kernel `/proc/iomem` (`iomem`).
pub fn validate_bare_metal_low_memory(
    e820: &[E820Entry],
    iomem: &[IomemNode],
    sipi_low_ram: PhysicalRange,
    windows_hal_low_ram: PhysicalRange,
) -> Result<BareMetalLowMemoryPlan, TopologyError> {
    if sipi_low_ram.kind != MemoryKind::LowConventionalRam {
        return Err(TopologyError::IomemError(String::from(
            "SIPI low window must have MemoryKind::LowConventionalRam",
        )));
    }
    if !sipi_low_ram.base.is_multiple_of(PAGE_SIZE)
        || !sipi_low_ram.length.is_multiple_of(PAGE_SIZE)
    {
        return Err(TopologyError::IomemError(String::from(
            "SIPI low window must be 4 KiB page aligned",
        )));
    }
    let sipi_end: u64 = sipi_low_ram
        .checked_end_exclusive()
        .ok_or_else(|| TopologyError::IomemError(String::from("SIPI low window overflow")))?;
    if sipi_low_ram.length < MIN_SIPI_WINDOW_BYTES {
        return Err(TopologyError::IomemError(format!(
            "SIPI low window length {:#x} is smaller than minimum {MIN_SIPI_WINDOW_BYTES:#x}",
            sipi_low_ram.length
        )));
    }
    if sipi_low_ram.base < MIN_SAFE_SIPI_WINDOW_BASE || sipi_end > CONSERVATIVE_EBDA_FLOOR {
        return Err(TopologyError::IomemError(format!(
            "SIPI low window [{:#x}..{sipi_end:#x}) must lie within [{MIN_SAFE_SIPI_WINDOW_BASE:#x}..{CONSERVATIVE_EBDA_FLOOR:#x}) away from IVT/BDA/EBDA",
            sipi_low_ram.base
        )));
    }

    if windows_hal_low_ram.kind != MemoryKind::UsableRam {
        return Err(TopologyError::IomemError(String::from(
            "Windows HAL low RAM slice must have MemoryKind::UsableRam",
        )));
    }
    if !windows_hal_low_ram.base.is_multiple_of(PAGE_SIZE)
        || !windows_hal_low_ram.length.is_multiple_of(PAGE_SIZE)
    {
        return Err(TopologyError::IomemError(String::from(
            "Windows HAL low RAM slice must be 4 KiB page aligned",
        )));
    }
    let hal_end: u64 = windows_hal_low_ram
        .checked_end_exclusive()
        .ok_or_else(|| TopologyError::IomemError(String::from("Windows HAL low RAM overflow")))?;
    if windows_hal_low_ram.length < MIN_WINDOWS_HAL_LOW_RAM_BYTES {
        return Err(TopologyError::IomemError(format!(
            "Windows HAL low RAM length {:#x} is smaller than minimum {MIN_WINDOWS_HAL_LOW_RAM_BYTES:#x}",
            windows_hal_low_ram.length
        )));
    }
    if windows_hal_low_ram.base < ZONE_DMA_BASE || hal_end > WINDOWS_HAL_LOW_RAM_CEILING {
        return Err(TopologyError::IomemError(format!(
            "Windows HAL low RAM [{:#x}..{hal_end:#x}) must lie inside [{ZONE_DMA_BASE:#x}..{WINDOWS_HAL_LOW_RAM_CEILING:#x})",
            windows_hal_low_ram.base
        )));
    }

    let e820_ram: Vec<(u64, u64)> = e820
        .iter()
        .filter(|e: &&E820Entry| e.is_system_ram())
        .map(|e: &E820Entry| (e.base, e.end_exclusive))
        .collect();
    if !intervals_cover(&e820_ram, sipi_low_ram.base, sipi_end) {
        return Err(TopologyError::IomemError(format!(
            "SIPI low window [{:#x}..{sipi_end:#x}) is not backed by raw firmware E820 System RAM",
            sipi_low_ram.base
        )));
    }
    if !intervals_cover(&e820_ram, windows_hal_low_ram.base, hal_end) {
        return Err(TopologyError::IomemError(format!(
            "Windows HAL low RAM [{:#x}..{hal_end:#x}) is not backed by raw firmware E820 System RAM",
            windows_hal_low_ram.base
        )));
    }

    // R26-P0-02: BOTH `< 640 KiB` SIPI window and `< 16 MiB` Windows HAL slice MUST be carved
    // out at boot via `memmap=` (disjoint from live host `System RAM` in `/proc/iomem`).
    verify_memmap_reserved_disjoint_from_host_ram(
        iomem,
        sipi_low_ram,
        sipi_end,
        "SIPI low window",
    )?;
    verify_memmap_reserved_disjoint_from_host_ram(
        iomem,
        windows_hal_low_ram,
        hal_end,
        "Windows HAL low RAM",
    )?;

    // Verify host Linux retains sufficient ZONE_DMA (`>= 4 MiB`) after carving out the slice.
    let remaining_dma: u64 = host_zone_dma_available_bytes(iomem);
    if remaining_dma < MIN_HOST_ZONE_DMA_BYTES {
        return Err(TopologyError::IomemError(format!(
            "host ZONE_DMA remaining ({remaining_dma:#x} bytes) is below safety floor {MIN_HOST_ZONE_DMA_BYTES:#x}"
        )));
    }

    Ok(BareMetalLowMemoryPlan {
        sipi_low_ram,
        windows_hal_low_ram,
        host_zone_dma_remaining_bytes: remaining_dma,
        sipi_memmap_arg: format_memmap_arg(sipi_low_ram),
        kernel_memmap_arg: format_memmap_arg(windows_hal_low_ram),
    })
}

/// Automatically discovers a boot-time `memmap=`-reserved `< 640 KiB` SIPI window and a
/// boot-time `memmap=`-reserved `< 16 MiB` Windows HAL slice from `/sys/firmware/memmap` + `/proc/iomem`.
pub fn discover_bare_metal_low_memory(
    reader: &dyn SnapshotReader,
    iomem: &[IomemNode],
    min_sipi_bytes: u64,
    min_hal_low_ram_bytes: u64,
) -> Result<BareMetalLowMemoryPlan, TopologyError> {
    let e820: Vec<E820Entry> = parse_e820_memmap(reader)?;
    let sipi_need: u64 = min_sipi_bytes.max(MIN_SIPI_WINDOW_BYTES);
    let hal_need: u64 = min_hal_low_ram_bytes.max(MIN_WINDOWS_HAL_LOW_RAM_BYTES);

    let e820_ram: Vec<(u64, u64)> = e820
        .iter()
        .filter(|e: &&E820Entry| e.is_system_ram())
        .map(|e: &E820Entry| (e.base, e.end_exclusive))
        .collect();

    // R26-P0-02: Discover a boot-time `memmap=`-reserved SIPI window strictly disjoint from
    // active host `"System RAM"` in [MIN_SAFE_SIPI_WINDOW_BASE .. CONSERVATIVE_EBDA_FLOOR).
    let mut sipi_candidate: Option<PhysicalRange> = None;
    for node in iomem {
        if !is_memmap_reserved_label(&node.label) {
            continue;
        }
        let mut blockers: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
        collect_iomem_children(node, &mut blockers);
        let pieces: Vec<(u64, u64)> =
            subtract_intervals(&[(node.base, node.end_exclusive)], &blockers);
        for (ps, pe) in pieces {
            let s: u64 = ps
                .max(MIN_SAFE_SIPI_WINDOW_BASE)
                .div_ceil(PAGE_SIZE)
                .saturating_mul(PAGE_SIZE);
            let e: u64 = (pe.min(CONSERVATIVE_EBDA_FLOOR) / PAGE_SIZE).saturating_mul(PAGE_SIZE);
            if e >= s.saturating_add(sipi_need) && intervals_cover(&e820_ram, s, s + sipi_need) {
                sipi_candidate = Some(
                    PhysicalRange::new(s, sipi_need, MemoryKind::LowConventionalRam)
                        .map_err(|err| TopologyError::IomemError(err.to_string()))?,
                );
                break;
            }
        }
        if sipi_candidate.is_some() {
            break;
        }
    }
    let sipi_low_ram: PhysicalRange = sipi_candidate.ok_or_else(|| {
        TopologyError::IomemError(format!(
            "no boot-time memmap= SIPI reservation >= {sipi_need:#x} bytes found in [{MIN_SAFE_SIPI_WINDOW_BASE:#x}..{CONSERVATIVE_EBDA_FLOOR:#x}) (recommend kernel parameter 'memmap=256K$0x00010000')"
        ))
    })?;

    // Discover a boot-time `memmap=`-reserved slice in [ZONE_DMA_BASE .. WINDOWS_HAL_LOW_RAM_CEILING)
    // backed by raw firmware E820 `"System RAM"`.
    let mut hal_candidate: Option<PhysicalRange> = None;
    for node in iomem {
        if !is_memmap_reserved_label(&node.label) {
            continue;
        }
        let mut blockers: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
        collect_iomem_children(node, &mut blockers);
        let pieces: Vec<(u64, u64)> =
            subtract_intervals(&[(node.base, node.end_exclusive)], &blockers);
        for (ps, pe) in pieces {
            let s: u64 = ps
                .max(ZONE_DMA_BASE)
                .div_ceil(PAGE_SIZE)
                .saturating_mul(PAGE_SIZE);
            let e: u64 =
                (pe.min(WINDOWS_HAL_LOW_RAM_CEILING) / PAGE_SIZE).saturating_mul(PAGE_SIZE);
            if e >= s.saturating_add(hal_need) {
                let len: u64 = e - s;
                if intervals_cover(&e820_ram, s, e) {
                    hal_candidate = Some(
                        PhysicalRange::new(s, len, MemoryKind::UsableRam)
                            .map_err(|err| TopologyError::IomemError(err.to_string()))?,
                    );
                    break;
                }
            }
        }
        if hal_candidate.is_some() {
            break;
        }
    }
    let windows_hal_low_ram: PhysicalRange = hal_candidate.ok_or_else(|| {
        TopologyError::IomemError(format!(
            "no boot-time memmap= reservation >= {hal_need:#x} bytes found below 16 MiB (recommend kernel parameter 'memmap=8M$0x00800000')"
        ))
    })?;

    validate_bare_metal_low_memory(&e820, iomem, sipi_low_ram, windows_hal_low_ram)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::topology::MemorySnapshot;

    fn arch_host_e820_snapshot() -> MemorySnapshot {
        let mut snap: MemorySnapshot = MemorySnapshot::new();
        // 0: [0x0000_0000 .. 0x0009_F000) System RAM
        snap.add_file("sys/firmware/memmap/0/start", "0x0\n");
        snap.add_file("sys/firmware/memmap/0/end", "0x9efff\n");
        snap.add_file("sys/firmware/memmap/0/type", "System RAM\n");
        // 1: [0x0009_F000 .. 0x0010_0000) Reserved (EBDA + legacy ROM)
        snap.add_file("sys/firmware/memmap/1/start", "0x9f000\n");
        snap.add_file("sys/firmware/memmap/1/end", "0xfffff\n");
        snap.add_file("sys/firmware/memmap/1/type", "Reserved\n");
        // 2: [0x0010_0000 .. 0x7E00_0000) System RAM (covers 1 MiB..2016 MiB)
        snap.add_file("sys/firmware/memmap/2/start", "0x100000\n");
        snap.add_file("sys/firmware/memmap/2/end", "0x7dffffff\n");
        snap.add_file("sys/firmware/memmap/2/type", "System RAM\n");
        snap
    }

    fn arch_host_iomem_with_memmap() -> Vec<IomemNode> {
        vec![
            IomemNode {
                base: 0x0000_1000,
                end_exclusive: 0x0001_0000,
                label: String::from("System RAM"),
                children: vec![IomemNode {
                    base: 0x0000_1000,
                    end_exclusive: 0x0001_0000,
                    label: String::from("real_mode_header"),
                    children: Vec::new(),
                }],
            },
            // Kernel cmdline `memmap=256K$0x00010000` carved out [0x10000 .. 0x50000)
            IomemNode {
                base: 0x0001_0000,
                end_exclusive: 0x0005_0000,
                label: String::from("Reserved"),
                children: Vec::new(),
            },
            IomemNode {
                base: 0x0005_0000,
                end_exclusive: 0x0009_F000,
                label: String::from("System RAM"),
                children: Vec::new(),
            },
            IomemNode {
                base: 0x0009_F000,
                end_exclusive: 0x0010_0000,
                label: String::from("Reserved"),
                children: Vec::new(),
            },
            // Host Linux ZONE_DMA retains [0x0010_0000 .. 0x0080_0000) = 7 MiB
            IomemNode {
                base: 0x0010_0000,
                end_exclusive: 0x0080_0000,
                label: String::from("System RAM"),
                children: Vec::new(),
            },
            // Kernel cmdline `memmap=8M$0x00800000` carved out [8 MiB .. 16 MiB)
            IomemNode {
                base: 0x0080_0000,
                end_exclusive: 0x0100_0000,
                label: String::from("Reserved"),
                children: Vec::new(),
            },
            IomemNode {
                base: 0x0100_0000,
                end_exclusive: 0x7E00_0000,
                label: String::from("System RAM"),
                children: vec![IomemNode {
                    base: 0x0200_0000,
                    end_exclusive: 0x0400_0000,
                    label: String::from("Kernel code"),
                    children: Vec::new(),
                }],
            },
        ]
    }

    #[test]
    fn discovers_valid_arch_linux_sipi_and_memmap_windows_hal_low_ram() {
        let snap: MemorySnapshot = arch_host_e820_snapshot();
        let iomem: Vec<IomemNode> = arch_host_iomem_with_memmap();
        let plan: BareMetalLowMemoryPlan = discover_bare_metal_low_memory(
            &snap,
            &iomem,
            0x0004_0000,
            MIN_WINDOWS_HAL_LOW_RAM_BYTES,
        )
        .expect("discover valid low memory");

        assert_eq!(plan.sipi_low_ram.base, 0x0001_0000);
        assert_eq!(plan.sipi_low_ram.length, 0x0004_0000);
        assert_eq!(plan.windows_hal_low_ram.base, 0x0080_0000);
        assert_eq!(plan.windows_hal_low_ram.length, 0x0080_0000);
        assert_eq!(plan.host_zone_dma_remaining_bytes, 7 * 1024 * 1024);
        assert_eq!(plan.sipi_memmap_arg, "memmap=256K$0x00010000");
        assert_eq!(plan.kernel_memmap_arg, "memmap=8M$0x00800000");
    }

    #[test]
    fn rejects_sipi_window_still_owned_by_host_system_ram() {
        let snap: MemorySnapshot = arch_host_e820_snapshot();
        let e820: Vec<E820Entry> = parse_e820_memmap(&snap).expect("e820");
        let iomem: Vec<IomemNode> = arch_host_iomem_with_memmap();
        let hal: PhysicalRange =
            PhysicalRange::new(0x0080_0000, 0x0080_0000, MemoryKind::UsableRam).expect("hal");

        // [0x50000..0x70000) is live host System RAM (not carved by memmap=) -> MUST REJECT!
        let live_sipi: PhysicalRange =
            PhysicalRange::new(0x0005_0000, 0x0002_0000, MemoryKind::LowConventionalRam)
                .expect("live sipi");
        let err: TopologyError = validate_bare_metal_low_memory(&e820, &iomem, live_sipi, hal)
            .expect_err("must reject unreserved < 640 KiB host System RAM");
        assert!(
            err.to_string().contains("memmap=128K$0x00050000"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_windows_hal_low_ram_still_owned_by_host_system_ram() {
        let snap: MemorySnapshot = arch_host_e820_snapshot();
        let e820: Vec<E820Entry> = parse_e820_memmap(&snap).expect("e820");
        // SIPI carved out, but [1 MiB..16 MiB) is live host System RAM (no HAL memmap=)!
        let iomem: Vec<IomemNode> = vec![
            IomemNode {
                base: 0x0001_0000,
                end_exclusive: 0x0005_0000,
                label: String::from("Reserved"),
                children: Vec::new(),
            },
            IomemNode {
                base: 0x0010_0000,
                end_exclusive: 0x7E00_0000,
                label: String::from("System RAM"),
                children: Vec::new(),
            },
        ];
        let sipi: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("sipi");
        let hal: PhysicalRange =
            PhysicalRange::new(0x0080_0000, 0x0080_0000, MemoryKind::UsableRam).expect("hal");

        let err: TopologyError = validate_bare_metal_low_memory(&e820, &iomem, sipi, hal)
            .expect_err("must reject live host System RAM");
        assert!(
            err.to_string().contains("memmap=8M$0x00800000"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_host_zone_dma_starvation_below_4_mib() {
        let snap: MemorySnapshot = arch_host_e820_snapshot();
        let e820: Vec<E820Entry> = parse_e820_memmap(&snap).expect("e820");
        // Only 2 MiB left for host ZONE_DMA ([1 MiB..3 MiB))!
        let iomem: Vec<IomemNode> = vec![
            IomemNode {
                base: 0x0001_0000,
                end_exclusive: 0x0005_0000,
                label: String::from("Reserved"),
                children: Vec::new(),
            },
            IomemNode {
                base: 0x0010_0000,
                end_exclusive: 0x0030_0000,
                label: String::from("System RAM"),
                children: Vec::new(),
            },
            IomemNode {
                base: 0x0030_0000,
                end_exclusive: 0x0100_0000,
                label: String::from("Reserved"),
                children: Vec::new(),
            },
        ];
        let sipi: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("sipi");
        let hal: PhysicalRange =
            PhysicalRange::new(0x0040_0000, 0x00C0_0000, MemoryKind::UsableRam).expect("hal");

        let err: TopologyError = validate_bare_metal_low_memory(&e820, &iomem, sipi, hal)
            .expect_err("must reject ZONE_DMA starvation");
        assert!(err.to_string().contains("ZONE_DMA"), "unexpected: {err}");
    }

    #[test]
    fn rejects_sipi_overlapping_child_reservation_or_ebda() {
        let snap: MemorySnapshot = arch_host_e820_snapshot();
        let e820: Vec<E820Entry> = parse_e820_memmap(&snap).expect("e820");
        let mut iomem: Vec<IomemNode> = arch_host_iomem_with_memmap();
        // Add a child reservation inside the reserved SIPI window at 0x20000..0x30000
        iomem[1].children.push(IomemNode {
            base: 0x0002_0000,
            end_exclusive: 0x0003_0000,
            label: String::from("Host Trampoline"),
            children: Vec::new(),
        });
        let hal: PhysicalRange =
            PhysicalRange::new(0x0080_0000, 0x0080_0000, MemoryKind::UsableRam).expect("hal");

        let overlap_child: PhysicalRange =
            PhysicalRange::new(0x0002_0000, 0x0002_0000, MemoryKind::LowConventionalRam)
                .expect("sipi child");
        assert!(validate_bare_metal_low_memory(&e820, &iomem, overlap_child, hal).is_err());

        let overlap_ebda: PhysicalRange =
            PhysicalRange::new(0x0007_8000, 0x0001_0000, MemoryKind::LowConventionalRam)
                .expect("sipi ebda");
        assert!(validate_bare_metal_low_memory(&e820, &iomem, overlap_ebda, hal).is_err());
    }
}
