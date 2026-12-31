//! Physical address ranges, checked arithmetic, Windows large-resource rules, SIPI & xAPIC MSI math.

use serde::{Deserialize, Serialize};

use crate::plan::PartitionError;

/// Page size constant on x86_64 (4 KiB).
pub const PAGE_SIZE: u64 = 0x1000;

/// Architectural x86 local APIC default MMIO base (`0xFEE0_0000`).
pub const LOCAL_APIC_DEFAULT_BASE: u64 = 0xFEE0_0000;

/// Upper bound of conventional low memory usable for real-mode SIPI startup (`640 KiB`).
pub const CONVENTIONAL_MEM_LIMIT: u64 = 0x000A_0000;

/// Upper bound of 4-level identity-mapped canonical x86_64 physical addressing (`1 << 47`).
pub const MAX_CANONICAL_4LEVEL_IDENTITY: u64 = 1u64 << 47;

/// Purpose of a physical memory range inside a partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MemoryKind {
    /// Usable general partition RAM (high or below-4GiB).
    UsableRam,
    /// Low conventional RAM (< 0xA0000) reserved for AP SIPI startup / EDK II wakeup.
    LowConventionalRam,
    /// Partition-owned ACPI Reclaim memory (`EfiACPIReclaimMemory`).
    AcpiReclaim,
    /// Reserved memory (host dispatch trampoline, ECAM aperture, MMIO, or firmware NVS).
    Reserved,
    /// Partition-private ACPI NVS pages (`EfiACPIMemoryNVS`, DMA & dispatch forbidden).
    ClockNvs,
    /// Partition-private UEFI Runtime Services Data pages (`EfiRuntimeServicesData`, DMA & dispatch forbidden).
    ClockRuntime,
    /// Partition-private shared framebuffer ring (`EfiReservedMemoryType`, DMA & dispatch forbidden).
    DisplayRing,
}

/// Half-open physical address interval `[base, base + length)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PhysicalRange {
    /// Inclusive starting physical address.
    pub base: u64,
    /// Non-zero byte length.
    pub length: u64,
    /// Intended role of the range.
    pub kind: MemoryKind,
}

impl PhysicalRange {
    /// Constructs a validated non-empty, non-overflowing physical range.
    pub fn new(base: u64, length: u64, kind: MemoryKind) -> Result<Self, PartitionError> {
        let range: Self = Self { base, length, kind };
        range.validate()?;
        Ok(range)
    }

    /// Re-validates range invariants (critical when deserialized or constructed directly).
    pub fn validate(self) -> Result<(), PartitionError> {
        if self.length == 0 {
            return Err(PartitionError::InvalidRange {
                base: self.base,
                length: self.length,
                reason: String::from("range length must be non-zero"),
            });
        }
        if self.base.checked_add(self.length).is_none() {
            return Err(PartitionError::InvalidRange {
                base: self.base,
                length: self.length,
                reason: String::from("base + length overflows u64"),
            });
        }
        Ok(())
    }

    /// Checked exclusive ending physical address (`base + length`).
    pub fn checked_end_exclusive(self) -> Option<u64> {
        if self.length == 0 {
            return None;
        }
        self.base.checked_add(self.length)
    }

    /// Exclusive ending physical address (`base + length`).
    pub fn end_exclusive(self) -> u64 {
        self.base.saturating_add(self.length)
    }

    /// Inclusive ending physical address (`base + length - 1`).
    pub fn end_inclusive(self) -> u64 {
        self.end_exclusive().saturating_sub(1)
    }

    /// Returns true if both `base` and `length` are 4 KiB page-aligned.
    pub fn is_page_aligned(self) -> bool {
        (self.base & (PAGE_SIZE - 1)) == 0 && (self.length & (PAGE_SIZE - 1)) == 0
    }

    /// Returns true if `self` overlaps `other` (using checked endpoints).
    pub fn overlaps(self, other: Self) -> bool {
        let Some(self_end) = self.checked_end_exclusive() else {
            return true;
        };
        let Some(other_end) = other.checked_end_exclusive() else {
            return true;
        };
        self.base < other_end && other.base < self_end
    }

    /// Returns true if `self` completely contains `other` (using checked endpoints).
    pub fn contains_range(self, other: Self) -> bool {
        let Some(self_end) = self.checked_end_exclusive() else {
            return false;
        };
        let Some(other_end) = other.checked_end_exclusive() else {
            return false;
        };
        self.base <= other.base && other_end <= self_end
    }
}

/// Validates that every range is valid and that no two ranges overlap.
pub fn validate_disjoint_ranges(ranges: &[PhysicalRange]) -> Result<(), PartitionError> {
    for r in ranges {
        r.validate()?;
    }
    let mut sorted: Vec<PhysicalRange> = ranges.to_vec();
    sorted.sort_by_key(|r: &PhysicalRange| (r.base, r.length));
    for pair in sorted.windows(2) {
        let prev: PhysicalRange = pair[0];
        let next: PhysicalRange = pair[1];
        if prev.overlaps(next) {
            return Err(PartitionError::OverlappingRanges {
                first_base: prev.base,
                first_end: prev.end_exclusive(),
                second_base: next.base,
                second_end: next.end_exclusive(),
            });
        }
    }
    Ok(())
}

/// Validates Windows `RtlIoEncodeMemIoResource` large-resource representability.
///
/// For a single encoding shift `s` in `{0, 8, 16, 32}` (ordinary 32-bit, Memory40, Memory48,
/// Memory64), BOTH `length` and `alignment` must have their low `s` bits clear AND fit in
/// `u32` after shifting right by `s`.
pub fn validate_windows_large_resource(length: u64, alignment: u64) -> Result<u8, PartitionError> {
    if length == 0 {
        return Err(PartitionError::InvalidPciConfig(String::from(
            "Windows memory resource length must be non-zero",
        )));
    }
    let eff_align: u64 = alignment.max(1);
    let shifts: [u8; 4] = [0, 8, 16, 32];
    for shift in shifts {
        let mask: u64 = if shift == 0 { 0 } else { (1u64 << shift) - 1 };
        let len_aligned: bool = (length & mask) == 0;
        let align_aligned: bool = (eff_align & mask) == 0;
        let len_fits: bool = (length >> shift) <= u64::from(u32::MAX);
        let align_fits: bool = (eff_align >> shift) <= u64::from(u32::MAX);
        if len_aligned && align_aligned && len_fits && align_fits {
            return Ok(shift);
        }
    }
    Err(PartitionError::InvalidPciConfig(format!(
        "memory resource length={length:#x} alignment={eff_align:#x} is not representable by Windows RtlIoEncodeMemIoResource (shifts 0/8/16/32)"
    )))
}

/// Computes the x86 Startup IPI (SIPI) 8-bit vector for a 4 KiB-aligned low-memory physical address.
pub fn sipi_vector(physical_addr: u64) -> Option<u8> {
    if !(PAGE_SIZE..CONVENTIONAL_MEM_LIMIT).contains(&physical_addr) {
        return None;
    }
    if (physical_addr & (PAGE_SIZE - 1)) != 0 {
        return None;
    }
    Some((physical_addr >> 12) as u8)
}

/// Computes the direct xAPIC physical MSI destination address (`0xFEE0_0000 | (apic_id << 12)`).
pub fn physical_msi_address(apic_id: u32) -> Result<u32, PartitionError> {
    if apic_id >= 0xFF {
        return Err(PartitionError::InvalidApicIdForDirectMsi(apic_id));
    }
    Ok(0xFEE0_0000u32 | (apic_id << 12))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_exact_physical_msi_address() {
        let addr_10: u32 = physical_msi_address(10).expect("APIC 10 valid");
        assert_eq!(addr_10, 0xFEE0_A000);
        assert!(physical_msi_address(255).is_err());
        assert!(physical_msi_address(256).is_err());
    }

    #[test]
    fn validates_sipi_vectors() {
        assert_eq!(sipi_vector(0x0000), None);
        assert_eq!(sipi_vector(0x1000), Some(0x01));
        assert_eq!(sipi_vector(0x8000), Some(0x08));
        assert_eq!(sipi_vector(0x8001), None);
        assert_eq!(sipi_vector(0x9F000), Some(0x9F));
        assert_eq!(sipi_vector(0xA0000), None);
    }

    #[test]
    fn validates_windows_large_resource_shift_boundaries() {
        // Ordinary 32-bit (shift 0).
        assert_eq!(
            validate_windows_large_resource(0x0100_0000, 0x0100_0000),
            Ok(0)
        );
        // Memory40 (shift 8): 4 GiB and 4 GiB + 256B.
        assert_eq!(
            validate_windows_large_resource(0x1_0000_0000, 0x1000),
            Ok(8)
        );
        assert_eq!(validate_windows_large_resource(0x1_0000_0100, 0x100), Ok(8));
        // Unaligned >4 GiB cannot encode in any shift!
        assert!(validate_windows_large_resource(0x1_0000_0001, 0x1000).is_err());
        // >1 TiB with only 256B alignment fails Memory40 (overflow) & Memory48 (low 16 bits nonzero).
        assert!(validate_windows_large_resource(0x100_0000_0100, 0x1000).is_err());
        // Memory48 (shift 16): >1 TiB with 64 KiB alignment.
        assert_eq!(
            validate_windows_large_resource(0x100_0001_0000, 0x1_0000),
            Ok(16)
        );
        // >256 TiB with only 64 KiB alignment fails Memory48 & Memory64.
        assert!(validate_windows_large_resource(0x1_0000_0001_0000, 0x1_0000).is_err());
        // Memory64 (shift 32): 4 GiB-aligned alignment AND length.
        assert_eq!(
            validate_windows_large_resource(0x1_0000_0000_0000, 0x1_0000_0000),
            Ok(32)
        );
        // Alignment mismatch: length fits shift 8, but alignment 0x1 fails shift 8!
        assert!(validate_windows_large_resource(0x1_0000_0000, 1).is_err());
    }

    #[test]
    fn detects_overlapping_ranges() {
        let a: PhysicalRange =
            PhysicalRange::new(0x1_0000_0000, 0x1000_0000, MemoryKind::UsableRam).expect("valid");
        let b: PhysicalRange =
            PhysicalRange::new(0x1_0FFF_0000, 0x1000_0000, MemoryKind::UsableRam).expect("valid");
        assert!(validate_disjoint_ranges(&[a, b]).is_err());

        let c: PhysicalRange =
            PhysicalRange::new(0x1_1000_0000, 0x1000_0000, MemoryKind::UsableRam).expect("valid");
        assert!(validate_disjoint_ranges(&[a, c]).is_ok());
    }
}
