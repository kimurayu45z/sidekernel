//! Immutable, validated `PartitionPlan` — single source of truth for bare-metal execution.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::address_space::{
    CONVENTIONAL_MEM_LIMIT, LOCAL_APIC_DEFAULT_BASE, MAX_CANONICAL_4LEVEL_IDENTITY, MemoryKind,
    PAGE_SIZE, PhysicalRange, physical_msi_address, validate_disjoint_ranges,
    validate_windows_large_resource,
};
use crate::topology::PartitionCpu;

/// Validation failures rejected when constructing or re-validating a `PartitionPlan`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PartitionError {
    /// Physical range was empty or overflowed `u64`.
    #[error("invalid physical range [{base:#x}, +{length:#x}): {reason}")]
    InvalidRange {
        /// Start address.
        base: u64,
        /// Byte length.
        length: u64,
        /// Human-readable reason.
        reason: String,
    },

    /// Two ranges overlap in physical address space.
    #[error(
        "overlapping physical ranges [{first_base:#x}..{first_end:#x}) and [{second_base:#x}..{second_end:#x})"
    )]
    OverlappingRanges {
        /// First range start.
        first_base: u64,
        /// First range exclusive end.
        first_end: u64,
        /// Second range start.
        second_base: u64,
        /// Second range exclusive end.
        second_end: u64,
    },

    /// Range was not 4 KiB page-aligned.
    #[error("physical range at {base:#x} (+{length:#x}) is not 4 KiB aligned")]
    UnalignedRange {
        /// Start address.
        base: u64,
        /// Byte length.
        length: u64,
    },

    /// Partition must contain at least one CPU and include `bsp_apic_id`.
    #[error("invalid CPU set: {0}")]
    InvalidCpuSet(String),

    /// Duplicate APIC ID, Linux CPU ID, or ACPI UID in partition CPU list.
    #[error("duplicate CPU identifier: {0}")]
    DuplicateCpuIdentifier(String),

    /// APIC ID >= 255 cannot be targeted in direct physical xAPIC MSI mode (`intremap=off`).
    #[error("APIC ID {0} is invalid for direct physical xAPIC MSI delivery (must be < 255)")]
    InvalidApicIdForDirectMsi(u32),

    /// Host Linux CPU 0 (hardware BSP) may not be assigned to a guest partition.
    #[error("host Linux BSP (linux_cpu_id 0) cannot be assigned to a partition")]
    HostBspNotAllowed,

    /// Incomplete physical core reservation (SMT sibling left on host).
    #[error("physical core ({package_id}, {core_id}) has unleased SMT sibling(s)")]
    IncompleteSmtCore {
        /// Package ID.
        package_id: u32,
        /// Core ID.
        core_id: u32,
    },

    /// Missing required memory pool (RAM or low conventional memory).
    #[error("missing required memory pool: {0}")]
    MissingMemoryPool(String),

    /// PCI root bridge or device configuration violates ACPI / ECAM / Windows Code 12 invariants.
    #[error("invalid PCI configuration: {0}")]
    InvalidPciConfig(String),

    /// TPM 2.0 configuration violates TCG ACPI or MMIO bounds.
    #[error("invalid TPM2 configuration: {0}")]
    InvalidTpmConfig(String),

    /// Windows-compatible CMOS-absent configuration requires `ACPI000E` Time and Alarm Device.
    #[error("CMOS RTC absent timer profile requires an ACPI000E Time and Alarm Device (TAD)")]
    MissingTimeAndAlarmDevice,

    /// DMA target range lies outside approved partition RAM.
    #[error("DMA range [{base:#x}..{end:#x}) is not backed by approved partition RAM")]
    DmaOutsidePartitionRam {
        /// DMA range start.
        base: u64,
        /// DMA range exclusive end.
        end: u64,
    },

    /// Partition-private clock or display memory reservation violates alignment, bounds, or isolation.
    #[error("invalid private memory layout: {0}")]
    InvalidPrivateMemory(String),
}

/// Four dedicated 4 KiB physical pages separating ACPI NVS (`TAD0`) and UEFI Runtime (`PrivateTimeRuntimeDxe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockMemoryLayout {
    /// `EfiACPIMemoryNVS` snapshot page for `TAD0`.
    pub acpi_snapshot_phys: u64,
    /// `EfiACPIMemoryNVS` writable mailbox page for `TAD0`.
    pub acpi_mailbox_phys: u64,
    /// `EfiRuntimeServicesData` snapshot page for `PrivateTimeRuntimeDxe`.
    pub uefi_snapshot_phys: u64,
    /// `EfiRuntimeServicesData` writable mailbox page for `PrivateTimeRuntimeDxe`.
    pub uefi_mailbox_phys: u64,
}

impl ClockMemoryLayout {
    /// Validates alignment, distinctness, and canonical 4-level physical bounds, returning the 4 typed ranges.
    pub fn typed_ranges(&self) -> Result<[PhysicalRange; 4], PartitionError> {
        let specs: [(u64, MemoryKind); 4] = [
            (self.acpi_snapshot_phys, MemoryKind::ClockNvs),
            (self.acpi_mailbox_phys, MemoryKind::ClockNvs),
            (self.uefi_snapshot_phys, MemoryKind::ClockRuntime),
            (self.uefi_mailbox_phys, MemoryKind::ClockRuntime),
        ];
        let mut out: Vec<PhysicalRange> = Vec::<PhysicalRange>::with_capacity(4);
        for (i, &(base, kind)) in specs.iter().enumerate() {
            if base == 0 || !base.is_multiple_of(PAGE_SIZE) {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "clock page {i} ({base:#x}) must be non-zero and 4 KiB aligned"
                )));
            }
            let r: PhysicalRange = PhysicalRange::new(base, PAGE_SIZE, kind)?;
            let end: u64 = r.checked_end_exclusive().ok_or_else(|| {
                PartitionError::InvalidPrivateMemory(String::from("clock page overflow"))
            })?;
            if end > MAX_CANONICAL_4LEVEL_IDENTITY {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "clock page {i} end {end:#x} exceeds 4-level canonical limit {MAX_CANONICAL_4LEVEL_IDENTITY:#x}"
                )));
            }
            for &(other_base, _) in &specs[i + 1..] {
                if base == other_base {
                    return Err(PartitionError::InvalidPrivateMemory(format!(
                        "duplicate clock page address {base:#x}"
                    )));
                }
            }
            out.push(r);
        }
        Ok([out[0], out[1], out[2], out[3]])
    }
}

/// Dedicated reserved physical framebuffer ring (`SKFB`, `EfiReservedMemoryType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayRingLayout {
    /// Page-aligned physical base of the `SKFB` ring (`0x0000` config header).
    pub base: u64,
    /// Number of frame slots (`2..=32`).
    pub slot_count: u32,
    /// Page-aligned byte capacity per slot (`> 0`).
    pub slot_capacity: u64,
}

/// Shared maximum supported total byte size (512 MiB) for a `SKFB` display framebuffer ring (`R8-P2-05`).
pub const DISPLAY_RING_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

impl DisplayRingLayout {
    /// Control page prefix size (`0x4000` = 4 pages: config, producer, consumer, descriptors).
    pub const CONTROL_PAGES_BYTES: u64 = 0x4000;

    /// Computes checked total physical byte length (`0x4000 + slot_count * slot_capacity`),
    /// enforcing the shared `DISPLAY_RING_MAX_TOTAL_BYTES` capacity contract (`R8-P2-05`).
    pub fn total_length(&self) -> Result<u64, PartitionError> {
        if !(2..=32).contains(&self.slot_count) {
            return Err(PartitionError::InvalidPrivateMemory(format!(
                "display ring slot_count {} outside 2..=32",
                self.slot_count
            )));
        }
        if self.slot_capacity == 0 || !self.slot_capacity.is_multiple_of(PAGE_SIZE) {
            return Err(PartitionError::InvalidPrivateMemory(format!(
                "display ring slot_capacity {:#x} must be non-zero and 4 KiB aligned",
                self.slot_capacity
            )));
        }
        let slots_bytes: u64 = u64::from(self.slot_count)
            .checked_mul(self.slot_capacity)
            .ok_or_else(|| {
                PartitionError::InvalidPrivateMemory(String::from("display ring slots overflow"))
            })?;
        let total: u64 = Self::CONTROL_PAGES_BYTES
            .checked_add(slots_bytes)
            .ok_or_else(|| {
                PartitionError::InvalidPrivateMemory(String::from(
                    "display ring total length overflow",
                ))
            })?;
        if total > DISPLAY_RING_MAX_TOTAL_BYTES {
            return Err(PartitionError::InvalidPrivateMemory(format!(
                "display ring total length ({total} bytes) exceeds DISPLAY_RING_MAX_TOTAL_BYTES ({DISPLAY_RING_MAX_TOTAL_BYTES} bytes)"
            )));
        }
        Ok(total)
    }

    /// Validates alignment and canonical bounds, returning the typed `MemoryKind::DisplayRing` range.
    pub fn as_physical_range(&self) -> Result<PhysicalRange, PartitionError> {
        if self.base == 0 || !self.base.is_multiple_of(PAGE_SIZE) {
            return Err(PartitionError::InvalidPrivateMemory(format!(
                "display ring base {:#x} must be non-zero and 4 KiB aligned",
                self.base
            )));
        }
        let total: u64 = self.total_length()?;
        let r: PhysicalRange = PhysicalRange::new(self.base, total, MemoryKind::DisplayRing)?;
        let end: u64 = r.checked_end_exclusive().ok_or_else(|| {
            PartitionError::InvalidPrivateMemory(String::from("display ring endpoint overflow"))
        })?;
        if end > MAX_CANONICAL_4LEVEL_IDENTITY {
            return Err(PartitionError::InvalidPrivateMemory(format!(
                "display ring end {end:#x} exceeds 4-level canonical limit {MAX_CANONICAL_4LEVEL_IDENTITY:#x}"
            )));
        }
        Ok(r)
    }
}

/// Dedicated 256 KiB per-profile persistent EMU NVRAM store size (`PcdVariableStoreSize = 0x40000`).
pub const NVRAM_STORE_SIZE_BYTES: u64 = 0x0004_0000;
/// Dedicated 16 KiB SMBIOS 3.0 (`_SM3_`) entry point + structure table region (`0x4000`).
pub const SMBIOS_TABLE_SIZE_BYTES: u64 = 0x0000_4000;
/// Dedicated 4 KiB zeroed private RAM page for Windows 11 phantom MADT Type 1 I/O APIC (`0x1000`).
///
/// Empirically verified on unmodified Windows 11 Build 26300.9457 (`ntoskrnl.exe`):
/// `HalpApicDiscover` only registers APIC `ControllerId=2` when MADT contains a Type 1 (`IOAPIC`)
/// entry, and `HalpApicInitializeIoUnit` reads `IOWIN` (`+0x10`) after writing `0`; seeing `0`
/// causes it to mark the IO unit `Disabled=1` and return `STATUS_SUCCESS`, enabling pure Local APIC
/// + MSI/MSI-X operation without ever touching the host's physical I/O APIC at `0xFEC0_0000`.
pub const PHANTOM_IOAPIC_SIZE_BYTES: u64 = PAGE_SIZE;

/// Authoritative partition-private cooperative memory reservations (clock, display ring, reset mailbox, NVRAM, SMBIOS 3.0, phantom I/O APIC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateMemoryLayout {
    /// Non-zero partition incarnation epoch bound into `TAD0`, `SKCL`, `SKRH`, `SKNV`, and `SKFB` headers.
    pub epoch: u64,
    /// Optional 4-page private clock layout (`TAD0` + `PrivateTimeRuntimeDxe`).
    pub clock: Option<ClockMemoryLayout>,
    /// Optional shared framebuffer ring layout (`SKFB`).
    pub display: Option<DisplayRingLayout>,
    /// Optional 4 KiB `EfiRuntimeServicesData | EFI_MEMORY_RUNTIME` `"SKRS"` v1 reset mailbox page.
    #[serde(default)]
    pub reset_mailbox_phys: Option<u64>,
    /// Optional 256 KiB `EfiRuntimeServicesData | EFI_MEMORY_RUNTIME` `"SKNV"` v1 EMU NVRAM store.
    #[serde(default)]
    pub nvram_store_phys: Option<u64>,
    /// Optional 16 KiB `EfiRuntimeServicesData` SMBIOS 3.0 (`_SM3_`) table region consumed by `SmbiosDxe`.
    #[serde(default)]
    pub smbios3_table_phys: Option<u64>,
    /// Optional 4 KiB below-4 GiB zeroed `EfiReservedMemoryType` phantom MADT Type 1 I/O APIC page
    /// for unmodified Windows 11 HAL APIC registration without touching host `0xFEC0_0000`.
    #[serde(default)]
    pub phantom_ioapic_phys: Option<u64>,
}

impl PrivateMemoryLayout {
    /// Validates epoch, alignment, bounds, and internal disjointness, returning all private ranges.
    pub fn validated_ranges(&self) -> Result<Vec<PhysicalRange>, PartitionError> {
        if self.epoch == 0 {
            return Err(PartitionError::InvalidPrivateMemory(String::from(
                "private memory layout epoch must be non-zero",
            )));
        }
        let mut ranges: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
        if let Some(clock) = self.clock {
            ranges.extend_from_slice(&clock.typed_ranges()?);
        }
        if let Some(display) = self.display {
            ranges.push(display.as_physical_range()?);
        }
        if let Some(reset_phys) = self.reset_mailbox_phys {
            if reset_phys == 0 || !reset_phys.is_multiple_of(PAGE_SIZE) {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "reset mailbox page ({reset_phys:#x}) must be non-zero and 4 KiB aligned"
                )));
            }
            let r: PhysicalRange =
                PhysicalRange::new(reset_phys, PAGE_SIZE, MemoryKind::ClockRuntime)?;
            let end: u64 = r.checked_end_exclusive().ok_or_else(|| {
                PartitionError::InvalidPrivateMemory(String::from("reset mailbox page overflow"))
            })?;
            if end > MAX_CANONICAL_4LEVEL_IDENTITY {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "reset mailbox end {end:#x} exceeds 4-level canonical limit {MAX_CANONICAL_4LEVEL_IDENTITY:#x}"
                )));
            }
            ranges.push(r);
        }
        if let Some(nvram_phys) = self.nvram_store_phys {
            if nvram_phys == 0 || !nvram_phys.is_multiple_of(PAGE_SIZE) {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "NVRAM store base ({nvram_phys:#x}) must be non-zero and 4 KiB aligned"
                )));
            }
            let r: PhysicalRange =
                PhysicalRange::new(nvram_phys, NVRAM_STORE_SIZE_BYTES, MemoryKind::ClockRuntime)?;
            let end: u64 = r.checked_end_exclusive().ok_or_else(|| {
                PartitionError::InvalidPrivateMemory(String::from("NVRAM store range overflow"))
            })?;
            if end > MAX_CANONICAL_4LEVEL_IDENTITY {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "NVRAM store end {end:#x} exceeds 4-level canonical limit {MAX_CANONICAL_4LEVEL_IDENTITY:#x}"
                )));
            }
            ranges.push(r);
        }
        if let Some(smbios_phys) = self.smbios3_table_phys {
            if smbios_phys == 0 || !smbios_phys.is_multiple_of(PAGE_SIZE) {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "SMBIOS 3.0 table base ({smbios_phys:#x}) must be non-zero and 4 KiB aligned"
                )));
            }
            let r: PhysicalRange = PhysicalRange::new(
                smbios_phys,
                SMBIOS_TABLE_SIZE_BYTES,
                MemoryKind::ClockRuntime,
            )?;
            let end: u64 = r.checked_end_exclusive().ok_or_else(|| {
                PartitionError::InvalidPrivateMemory(String::from("SMBIOS 3.0 range overflow"))
            })?;
            if end > MAX_CANONICAL_4LEVEL_IDENTITY {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "SMBIOS 3.0 end {end:#x} exceeds 4-level canonical limit {MAX_CANONICAL_4LEVEL_IDENTITY:#x}"
                )));
            }
            ranges.push(r);
        }
        if let Some(ioapic_phys) = self.phantom_ioapic_phys {
            if ioapic_phys == 0 || !ioapic_phys.is_multiple_of(PAGE_SIZE) {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "phantom IOAPIC page ({ioapic_phys:#x}) must be non-zero and 4 KiB aligned"
                )));
            }
            // R25-P1-01: Use `MemoryKind::DisplayRing` (`EfiReservedMemoryType`, NO `EFI_MEMORY_RUNTIME`)
            // so the OS never builds a Write-Back EFI runtime virtual alias to a page HAL maps Uncached.
            let r: PhysicalRange = PhysicalRange::new(
                ioapic_phys,
                PHANTOM_IOAPIC_SIZE_BYTES,
                MemoryKind::DisplayRing,
            )?;
            let end: u64 = r.checked_end_exclusive().ok_or_else(|| {
                PartitionError::InvalidPrivateMemory(String::from("phantom IOAPIC range overflow"))
            })?;
            // MADT Type 1 `IoApicAddress` is a 32-bit physical address.
            if end > 0x1_0000_0000u64 {
                return Err(PartitionError::InvalidPrivateMemory(format!(
                    "phantom IOAPIC end {end:#x} exceeds 32-bit MADT Type 1 address ceiling 0x1_0000_0000"
                )));
            }
            ranges.push(r);
        }
        validate_disjoint_ranges(&ranges)?;
        Ok(ranges)
    }
}

/// Timer & RTC contract exposed to the partitioned OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerPolicy {
    /// Experimental LAPIC + Invariant TSC only profile (no IO-APIC / no HPET / no PM timer).
    pub lapic_tsc_only: bool,
    /// Set `IAPC_BOOT_ARCH` bit 5 (`CMOS_RTC_NOT_PRESENT`).
    pub cmos_rtc_absent: bool,
    /// Expose `ACPI000E` Time and Alarm Device with `_GCP`, `_GRT`, and `_SRT`.
    pub expose_time_and_alarm_device: bool,
    /// Enforce Windows strict compatibility checks during plan construction.
    pub enforce_windows_rules: bool,
}

impl Default for TimerPolicy {
    fn default() -> Self {
        Self {
            lapic_tsc_only: true,
            cmos_rtc_absent: true,
            expose_time_and_alarm_device: true,
            enforce_windows_rules: true,
        }
    }
}

/// Physical TPM 2.0 CRB interface leased exclusively to the partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2Interface {
    /// Physical address of `TPM_CRB_CTRL_REQ_0` control area (must lie within `mmio_base..+mmio_length`).
    pub control_area_address: u64,
    /// TCG ACPI StartMethod (currently only `7` = Command Response Buffer is supported).
    pub start_method: u32,
    /// 4 KiB-aligned 32-bit MMIO base for `MSFT0101` `_CRS` (`Memory32Fixed`).
    pub mmio_base: u64,
    /// Non-zero MMIO region size in bytes (typically `0x5000` for CRB).
    pub mmio_length: u32,
}

/// PCI memory aperture classification separating 32-bit vs 64-bit and prefetchable vs non-prefetchable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemorySpaceKind {
    /// 32-bit non-prefetchable MMIO (`DWordMemory`, must end `<= 4 GiB`).
    Mem32,
    /// 32-bit prefetchable MMIO (`DWordMemory` prefetchable, must end `<= 4 GiB`).
    PrefetchMem32,
    /// 64-bit non-prefetchable MMIO (`QWordMemory` non-prefetchable).
    Mem64,
    /// 64-bit prefetchable MMIO (`QWordMemory` prefetchable).
    PrefetchMem64,
}

impl MemorySpaceKind {
    /// Returns true if this aperture is prefetchable.
    pub fn is_prefetchable(self) -> bool {
        matches!(self, Self::PrefetchMem32 | Self::PrefetchMem64)
    }

    /// Returns true if this aperture uses 64-bit addressing (`QWordMemory`).
    pub fn is_64bit(self) -> bool {
        matches!(self, Self::Mem64 | Self::PrefetchMem64)
    }
}

/// Root bridge forwarding aperture exposed in `_CRS` and EDK II `UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGE`.
///
/// Forwarding windows aggregate downstream BARs and need not themselves be a power of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PciApertureWindow {
    /// Inclusive starting physical address.
    pub base: u64,
    /// Non-zero byte length (`max = base + length - 1`).
    pub length: u64,
    /// Address-space class (32/64-bit, prefetchable/non-prefetchable).
    pub space: MemorySpaceKind,
}

impl PciApertureWindow {
    /// Checked exclusive ending address.
    pub fn checked_end_exclusive(self) -> Option<u64> {
        if self.length == 0 {
            return None;
        }
        self.base.checked_add(self.length)
    }

    /// Exclusive ending address.
    pub fn end_exclusive(self) -> u64 {
        self.base.saturating_add(self.length)
    }

    /// Inclusive ending address.
    pub fn end_inclusive(self) -> u64 {
        self.end_exclusive().saturating_sub(1)
    }

    /// Converts to a `PhysicalRange` marked as `MemoryKind::Reserved`.
    pub fn as_physical_range(self) -> Result<PhysicalRange, PartitionError> {
        PhysicalRange::new(self.base, self.length, MemoryKind::Reserved)
    }
}

/// Active PCIe device BAR currently programmed on hardware.
///
/// Unlike forwarding windows, a real PCIe BAR MUST have a power-of-two size and natural
/// base alignment (`base % length == 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceBar {
    /// Inclusive starting physical address (must be aligned to `length`).
    pub base: u64,
    /// Power-of-two BAR size in bytes (`>= 16`).
    pub length: u64,
    /// Address-space class of this BAR.
    pub space: MemorySpaceKind,
}

impl DeviceBar {
    /// Converts to a `PhysicalRange` marked as `MemoryKind::Reserved`.
    pub fn as_physical_range(self) -> Result<PhysicalRange, PartitionError> {
        PhysicalRange::new(self.base, self.length, MemoryKind::Reserved)
    }
}

/// Scoped PCIe root bridge (`PNP0A08`) exposed to the partition via MCFG + DSDT + EDK II HOBs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PciRootBridge {
    /// PCI segment group number (typically 0).
    pub segment: u16,
    /// Base bus number (`_BBN`, inclusive start bus).
    pub start_bus: u8,
    /// Inclusive end bus number (`>= start_bus`).
    pub end_bus: u8,
    /// ACPI `_UID` for this root bridge (globally unique per segment).
    pub acpi_uid: u32,
    /// Host ECAM physical base address **for bus 0** (per PCI Firmware Spec §4.1.2).
    pub ecam_base_bus0: u64,
    /// Allowed `_OSC` PCIe native control mask (subset of `0x1F`; `0x15` only if bridge is exclusively owned).
    pub osc_granted_control_mask: u32,
    /// Pre-assigned MMIO forwarding windows matching host upstream bridge apertures.
    pub mmio_windows: Vec<PciApertureWindow>,
}

impl PciRootBridge {
    /// Computes the actual ECAM MMIO aperture `[ecam_base_bus0 + (start_bus << 20), len)`.
    pub fn ecam_aperture(&self) -> Result<PhysicalRange, PartitionError> {
        if self.end_bus < self.start_bus {
            return Err(PartitionError::InvalidPciConfig(format!(
                "root bridge _UID {} has end_bus {} < start_bus {}",
                self.acpi_uid, self.end_bus, self.start_bus
            )));
        }
        // ECAM base must be 1 MiB aligned per PCIe specification.
        if (self.ecam_base_bus0 & 0x000F_FFFF) != 0 {
            return Err(PartitionError::InvalidPciConfig(format!(
                "ECAM bus-0 base {:#x} is not 1 MiB aligned",
                self.ecam_base_bus0
            )));
        }
        let bus_count: u64 = u64::from(self.end_bus - self.start_bus) + 1;
        let offset: u64 = u64::from(self.start_bus) << 20;
        let base: u64 = self
            .ecam_base_bus0
            .checked_add(offset)
            .ok_or_else(|| PartitionError::InvalidPciConfig(String::from("ECAM base overflow")))?;
        let length: u64 = bus_count << 20;
        PhysicalRange::new(base, length, MemoryKind::Reserved)
    }

    /// Computes exact ECAM physical address for a BDF + register within this bridge.
    pub fn config_address(&self, bus: u8, device: u8, function: u8, register: u16) -> Option<u64> {
        if bus < self.start_bus
            || bus > self.end_bus
            || device >= 32
            || function >= 8
            || register >= 4096
        {
            return None;
        }
        self.ecam_base_bus0
            .checked_add(u64::from(bus) << 20)?
            .checked_add(u64::from(device) << 15)?
            .checked_add(u64::from(function) << 12)?
            .checked_add(u64::from(register))
    }
}

/// Exclusively leased PCI function assigned to the partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PciLease {
    /// PCI segment group.
    pub segment: u16,
    /// PCI bus number.
    pub bus: u8,
    /// Encoded `(device << 3) | function`.
    pub devfn: u8,
    /// Host IOMMU group ID (entire group must belong to this partition).
    pub iommu_group: u32,
    /// Optional 24-bit PCI Class/Subclass/Prog-IF code (`0xCCSSPP`, e.g. `0x030000` VGA display).
    #[serde(default)]
    pub class_code: Option<u32>,
    /// Active BAR ranges currently programmed on hardware.
    pub bars: Vec<DeviceBar>,
}

impl PciLease {
    /// Returns true strictly when 24-bit PCI class evidence proves Base Class `0x03` (Display Controller).
    pub fn is_display_controller(&self) -> bool {
        self.class_code
            .is_some_and(|code: u32| code <= 0x00FF_FFFF && ((code >> 16) & 0xFF) == 0x03)
    }
}

/// Immutable, fully validated bare-metal partition blueprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionPlan {
    /// Physical APIC ID of the partition's Bootstrap Processor (first CPU in `cpus`).
    pub bsp_apic_id: u32,
    /// Assigned physical CPUs (partition BSP first).
    pub cpus: Vec<PartitionCpu>,
    /// Usable partition RAM ranges (`MemoryKind::UsableRam`).
    pub ram: Vec<PhysicalRange>,
    /// Conventional low-memory ranges (`< 0xA0000`, `MemoryKind::LowConventionalRam`).
    pub low_memory: Vec<PhysicalRange>,
    /// Dedicated ACPI Reclaim range (`MemoryKind::AcpiReclaim`) where synthetic ACPI tables live.
    pub acpi_reclaim: PhysicalRange,
    /// Scoped PCIe root bridges (`PNP0A08` + `MCFG`).
    pub pci_roots: Vec<PciRootBridge>,
    /// Exclusively leased PCI functions.
    pub devices: Vec<PciLease>,
    /// Explicit DMA allowlist mapped 1:1 into host VT-d `IOMMU_DOMAIN_UNMANAGED` paging domain.
    pub dma_ranges: Vec<PhysicalRange>,
    /// Timer & RTC policy.
    pub timer: TimerPolicy,
    /// Optional exclusively owned physical TPM 2.0 interface.
    pub tpm: Option<Tpm2Interface>,
    /// Optional partition-private cooperative memory reservations (clock NVS/runtime + SKFB ring).
    #[serde(default)]
    pub private_memory: Option<PrivateMemoryLayout>,
    /// Direct physical xAPIC MSI mode (`intremap=off`, requires all APIC IDs `< 255`).
    pub direct_physical_msi: bool,
}

impl PartitionPlan {
    /// Re-validates every architectural invariant on an existing or deserialized `PartitionPlan`.
    pub fn validate(&self) -> Result<(), PartitionError> {
        let empty_smt: HashMap<(u32, u32), u32> = HashMap::<(u32, u32), u32>::new();
        validate_plan_fields(
            self.bsp_apic_id,
            &self.cpus,
            &empty_smt,
            &self.ram,
            &self.low_memory,
            self.acpi_reclaim,
            &self.pci_roots,
            &self.devices,
            &self.dma_ranges,
            self.timer,
            self.tpm,
            self.private_memory,
            self.direct_physical_msi,
        )
    }

    /// Re-validates all plan invariants AND exact whole-core SMT sibling ownership against an
    /// authoritative host topology mapping `(package_id, core_id) -> set of Linux CPU IDs`.
    ///
    /// Rejects any split SMT core AND rejects leasing any sibling sharing a physical core with
    /// host Linux CPU 0.
    pub fn validate_against_smt(
        &self,
        host_core_siblings: &BTreeMap<(u32, u32), BTreeSet<u32>>,
    ) -> Result<(), PartitionError> {
        let counts: HashMap<(u32, u32), u32> = host_core_siblings
            .iter()
            .map(|(&k, v): (&(u32, u32), &BTreeSet<u32>)| (k, v.len() as u32))
            .collect();
        validate_plan_fields(
            self.bsp_apic_id,
            &self.cpus,
            &counts,
            &self.ram,
            &self.low_memory,
            self.acpi_reclaim,
            &self.pci_roots,
            &self.devices,
            &self.dma_ranges,
            self.timer,
            self.tpm,
            self.private_memory,
            self.direct_physical_msi,
        )?;
        let leased_linux_cpus: BTreeSet<u32> = self
            .cpus
            .iter()
            .map(|c: &PartitionCpu| c.linux_cpu_id)
            .collect();
        for cpu in &self.cpus {
            let core_key: (u32, u32) = (cpu.package_id, cpu.core_id);
            let siblings: &BTreeSet<u32> = host_core_siblings.get(&core_key).ok_or_else(|| {
                PartitionError::InvalidCpuSet(format!(
                    "CPU {} core ({}, {}) missing from authoritative host topology",
                    cpu.linux_cpu_id, cpu.package_id, cpu.core_id
                ))
            })?;
            if siblings.contains(&0) {
                return Err(PartitionError::HostBspNotAllowed);
            }
            if !siblings.contains(&cpu.linux_cpu_id) {
                return Err(PartitionError::InvalidCpuSet(format!(
                    "CPU {} does not belong to authoritative core ({}, {})",
                    cpu.linux_cpu_id, cpu.package_id, cpu.core_id
                )));
            }
            for &sib in siblings {
                if !leased_linux_cpus.contains(&sib) {
                    return Err(PartitionError::IncompleteSmtCore {
                        package_id: cpu.package_id,
                        core_id: cpu.core_id,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Builder for constructing and strictly validating a `PartitionPlan`.
#[derive(Debug, Clone)]
pub struct PartitionPlanBuilder {
    pub bsp_apic_id: u32,
    pub cpus: Vec<PartitionCpu>,
    /// Optional map of `(package_id, core_id) -> expected SMT thread count` to enforce whole-core leasing.
    pub host_core_thread_counts: HashMap<(u32, u32), u32>,
    pub ram: Vec<PhysicalRange>,
    pub low_memory: Vec<PhysicalRange>,
    pub acpi_reclaim: PhysicalRange,
    pub pci_roots: Vec<PciRootBridge>,
    pub devices: Vec<PciLease>,
    pub dma_ranges: Vec<PhysicalRange>,
    pub timer: TimerPolicy,
    pub tpm: Option<Tpm2Interface>,
    pub private_memory: Option<PrivateMemoryLayout>,
    pub direct_physical_msi: bool,
}

impl PartitionPlanBuilder {
    /// Validates all architectural, ACPI, Windows Code 12, TPM2, private memory, and DMA invariants.
    pub fn build(self) -> Result<PartitionPlan, PartitionError> {
        validate_plan_fields(
            self.bsp_apic_id,
            &self.cpus,
            &self.host_core_thread_counts,
            &self.ram,
            &self.low_memory,
            self.acpi_reclaim,
            &self.pci_roots,
            &self.devices,
            &self.dma_ranges,
            self.timer,
            self.tpm,
            self.private_memory,
            self.direct_physical_msi,
        )?;

        Ok(PartitionPlan {
            bsp_apic_id: self.bsp_apic_id,
            cpus: self.cpus,
            ram: self.ram,
            low_memory: self.low_memory,
            acpi_reclaim: self.acpi_reclaim,
            pci_roots: self.pci_roots,
            devices: self.devices,
            dma_ranges: self.dma_ranges,
            timer: self.timer,
            tpm: self.tpm,
            private_memory: self.private_memory,
            direct_physical_msi: self.direct_physical_msi,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_plan_fields(
    bsp_apic_id: u32,
    cpus: &[PartitionCpu],
    host_core_thread_counts: &HashMap<(u32, u32), u32>,
    ram: &[PhysicalRange],
    low_memory: &[PhysicalRange],
    acpi_reclaim: PhysicalRange,
    pci_roots: &[PciRootBridge],
    devices: &[PciLease],
    dma_ranges: &[PhysicalRange],
    timer: TimerPolicy,
    tpm: Option<Tpm2Interface>,
    private_memory: Option<PrivateMemoryLayout>,
    direct_physical_msi: bool,
) -> Result<(), PartitionError> {
    validate_cpus(
        bsp_apic_id,
        cpus,
        host_core_thread_counts,
        direct_physical_msi,
    )?;
    validate_timer_policy(timer, private_memory)?;
    validate_memory_pci_and_tpm(
        ram,
        low_memory,
        acpi_reclaim,
        pci_roots,
        devices,
        dma_ranges,
        tpm,
        private_memory,
    )
}

fn validate_cpus(
    bsp_apic_id: u32,
    cpus: &[PartitionCpu],
    host_core_thread_counts: &HashMap<(u32, u32), u32>,
    direct_physical_msi: bool,
) -> Result<(), PartitionError> {
    if cpus.is_empty() {
        return Err(PartitionError::InvalidCpuSet(String::from(
            "partition must include at least one CPU",
        )));
    }
    if cpus[0].apic_id != bsp_apic_id {
        return Err(PartitionError::InvalidCpuSet(format!(
            "first CPU APIC ID {} must match bsp_apic_id {}",
            cpus[0].apic_id, bsp_apic_id
        )));
    }

    let mut seen_apic: HashSet<u32> = HashSet::<u32>::new();
    let mut seen_linux: HashSet<u32> = HashSet::<u32>::new();
    let mut seen_uid: HashSet<u32> = HashSet::<u32>::new();
    let mut core_counts: HashMap<(u32, u32), u32> = HashMap::<(u32, u32), u32>::new();

    for cpu in cpus {
        if cpu.linux_cpu_id == 0 {
            return Err(PartitionError::HostBspNotAllowed);
        }
        if cpu.apic_id == u32::MAX {
            return Err(PartitionError::InvalidCpuSet(String::from(
                "x2APIC broadcast APIC ID 0xFFFFFFFF is invalid",
            )));
        }
        if direct_physical_msi {
            let _ = physical_msi_address(cpu.apic_id)?;
        }
        if cpu.apic_id < 0xFF && cpu.acpi_uid > u32::from(u8::MAX) {
            return Err(PartitionError::InvalidCpuSet(format!(
                "CPU APIC {} has ACPI _UID {} > 255, incompatible with MADT Type 0 Local APIC encoding",
                cpu.apic_id, cpu.acpi_uid
            )));
        }
        if !seen_apic.insert(cpu.apic_id) {
            return Err(PartitionError::DuplicateCpuIdentifier(format!(
                "APIC ID {}",
                cpu.apic_id
            )));
        }
        if !seen_linux.insert(cpu.linux_cpu_id) {
            return Err(PartitionError::DuplicateCpuIdentifier(format!(
                "linux_cpu_id {}",
                cpu.linux_cpu_id
            )));
        }
        if !seen_uid.insert(cpu.acpi_uid) {
            return Err(PartitionError::DuplicateCpuIdentifier(format!(
                "ACPI _UID {}",
                cpu.acpi_uid
            )));
        }
        let count: &mut u32 = core_counts
            .entry((cpu.package_id, cpu.core_id))
            .or_insert(0);
        *count = count.saturating_add(1);
    }

    for ((pkg, core), leased_threads) in core_counts {
        if let Some(expected_threads) = host_core_thread_counts.get(&(pkg, core))
            && leased_threads != *expected_threads
        {
            return Err(PartitionError::IncompleteSmtCore {
                package_id: pkg,
                core_id: core,
            });
        }
    }

    Ok(())
}

fn validate_timer_policy(
    policy: TimerPolicy,
    private_memory: Option<PrivateMemoryLayout>,
) -> Result<(), PartitionError> {
    if policy.enforce_windows_rules
        && policy.cmos_rtc_absent
        && !policy.expose_time_and_alarm_device
    {
        return Err(PartitionError::MissingTimeAndAlarmDevice);
    }
    // R6-02: Enforce timer/private-memory compatibility right at PartitionPlan construction!
    if policy.expose_time_and_alarm_device
        && private_memory
            .and_then(|pm: PrivateMemoryLayout| pm.clock)
            .is_none()
    {
        return Err(PartitionError::InvalidPrivateMemory(String::from(
            "expose_time_and_alarm_device=true requires ClockMemoryLayout in PartitionPlan::private_memory",
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_memory_pci_and_tpm(
    ram: &[PhysicalRange],
    low_memory: &[PhysicalRange],
    acpi_reclaim: PhysicalRange,
    pci_roots: &[PciRootBridge],
    devices: &[PciLease],
    dma_ranges: &[PhysicalRange],
    tpm: Option<Tpm2Interface>,
    private_memory: Option<PrivateMemoryLayout>,
) -> Result<(), PartitionError> {
    if ram.is_empty() {
        return Err(PartitionError::MissingMemoryPool(String::from(
            "at least one usable RAM range is required",
        )));
    }
    if low_memory.is_empty() {
        return Err(PartitionError::MissingMemoryPool(String::from(
            "low conventional memory (< 0xA0000) is required for AP startup",
        )));
    }

    let mut all_address_ranges: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
    let mut approved_ram: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();

    // Always reserve architectural Local APIC page so nothing overlaps 0xFEE0_0000.
    let lapic_page: PhysicalRange =
        PhysicalRange::new(LOCAL_APIC_DEFAULT_BASE, PAGE_SIZE, MemoryKind::Reserved)?;
    all_address_ranges.push(lapic_page);

    for r in ram {
        r.validate()?;
        if r.kind != MemoryKind::UsableRam {
            return Err(PartitionError::InvalidRange {
                base: r.base,
                length: r.length,
                reason: String::from("ram entries must use MemoryKind::UsableRam"),
            });
        }
        if r.base == 0 {
            return Err(PartitionError::InvalidRange {
                base: r.base,
                length: r.length,
                reason: String::from("UsableRam cannot start at physical address 0"),
            });
        }
        if !r.is_page_aligned() {
            return Err(PartitionError::UnalignedRange {
                base: r.base,
                length: r.length,
            });
        }
        all_address_ranges.push(*r);
        approved_ram.push(*r);
    }

    for low in low_memory {
        low.validate()?;
        if low.kind != MemoryKind::LowConventionalRam {
            return Err(PartitionError::InvalidRange {
                base: low.base,
                length: low.length,
                reason: String::from("low_memory entries must use MemoryKind::LowConventionalRam"),
            });
        }
        if !low.is_page_aligned() {
            return Err(PartitionError::UnalignedRange {
                base: low.base,
                length: low.length,
            });
        }
        let end_excl: u64 = low.checked_end_exclusive().unwrap_or(u64::MAX);
        if low.base < PAGE_SIZE || end_excl > CONVENTIONAL_MEM_LIMIT {
            return Err(PartitionError::InvalidRange {
                base: low.base,
                length: low.length,
                reason: String::from("low memory must lie within [0x1000, 0xA0000)"),
            });
        }
        all_address_ranges.push(*low);
        approved_ram.push(*low);
    }

    acpi_reclaim.validate()?;
    if !acpi_reclaim.is_page_aligned() || acpi_reclaim.kind != MemoryKind::AcpiReclaim {
        return Err(PartitionError::InvalidRange {
            base: acpi_reclaim.base,
            length: acpi_reclaim.length,
            reason: String::from(
                "ACPI reclaim range must be 4 KiB aligned with MemoryKind::AcpiReclaim",
            ),
        });
    }
    all_address_ranges.push(acpi_reclaim);

    // Validate partition-private memory reservations (clock pages + display ring) and add them
    // into the global disjointness set so they can NEVER overlap RAM, ACPI, ECAM, PCI, LAPIC, or TPM!
    if let Some(pm) = private_memory {
        let priv_ranges: Vec<PhysicalRange> = pm.validated_ranges()?;
        all_address_ranges.extend_from_slice(&priv_ranges);
    }

    // Validate TPM 2.0 CRB MMIO if assigned.
    if let Some(tpm_cfg) = tpm {
        if tpm_cfg.start_method != 7 {
            return Err(PartitionError::InvalidTpmConfig(format!(
                "only TPM2 CRB StartMethod=7 is supported (got {})",
                tpm_cfg.start_method
            )));
        }
        if tpm_cfg.mmio_length == 0 {
            return Err(PartitionError::InvalidTpmConfig(String::from(
                "TPM2 MMIO length must be non-zero",
            )));
        }
        if tpm_cfg.control_area_address == 0 {
            return Err(PartitionError::InvalidTpmConfig(String::from(
                "TPM2 ControlAreaAddress must be non-zero",
            )));
        }
        let tpm_mmio: PhysicalRange = PhysicalRange::new(
            tpm_cfg.mmio_base,
            u64::from(tpm_cfg.mmio_length),
            MemoryKind::Reserved,
        )?;
        if !tpm_mmio.is_page_aligned() {
            return Err(PartitionError::InvalidTpmConfig(String::from(
                "TPM2 MMIO base and length must be 4 KiB aligned",
            )));
        }
        let mmio_end: u64 = tpm_mmio.checked_end_exclusive().unwrap_or(u64::MAX);
        if mmio_end > 0x1_0000_0000u64 {
            return Err(PartitionError::InvalidTpmConfig(String::from(
                "TPM2 MMIO range must fit within 32-bit Memory32Fixed address space",
            )));
        }
        let ctrl_end: u64 = tpm_cfg
            .control_area_address
            .checked_add(0x40)
            .ok_or_else(|| {
                PartitionError::InvalidTpmConfig(String::from("TPM2 ControlAreaAddress overflow"))
            })?;
        if tpm_cfg.control_area_address < tpm_mmio.base || ctrl_end > mmio_end {
            return Err(PartitionError::InvalidTpmConfig(String::from(
                "TPM2 ControlAreaAddress must reside inside TPM2 MMIO window",
            )));
        }
        all_address_ranges.push(tpm_mmio);
    }

    // Validate PCI root bridges (ACPI _UID MUST be globally unique across all PCI root bridges).
    if pci_roots.len() > 255 {
        return Err(PartitionError::InvalidPciConfig(String::from(
            "at most 255 PCI root bridges are supported by Universal Payload HOB",
        )));
    }
    let mut seen_root_uids: HashSet<u32> = HashSet::<u32>::new();
    let mut bus_intervals: Vec<(u16, u8, u8)> = Vec::<(u16, u8, u8)>::new();

    for root in pci_roots {
        if !seen_root_uids.insert(root.acpi_uid) {
            return Err(PartitionError::InvalidPciConfig(format!(
                "duplicate PCI root bridge ACPI _UID {} (must be globally unique across segments)",
                root.acpi_uid
            )));
        }
        if (root.osc_granted_control_mask & !0x1Fu32) != 0 {
            return Err(PartitionError::InvalidPciConfig(format!(
                "PCI root bridge _UID {} has unsupported _OSC control bits {:#x}",
                root.acpi_uid, root.osc_granted_control_mask
            )));
        }
        if root.mmio_windows.is_empty() {
            return Err(PartitionError::InvalidPciConfig(format!(
                "PCI root bridge _UID {} must expose at least one MMIO forwarding window",
                root.acpi_uid
            )));
        }

        let ecam: PhysicalRange = root.ecam_aperture()?;
        let ecam_end: u64 = ecam.checked_end_exclusive().unwrap_or(u64::MAX);
        if ecam_end > 0x1_0000_0000u64 {
            return Err(PartitionError::InvalidPciConfig(format!(
                "ECAM aperture [{:#x}..{:#x}) exceeds 32-bit Memory32Fixed limit",
                ecam.base, ecam_end
            )));
        }
        all_address_ranges.push(ecam);

        for &(seg, sb, eb) in &bus_intervals {
            if seg == root.segment && root.start_bus <= eb && sb <= root.end_bus {
                return Err(PartitionError::InvalidPciConfig(format!(
                    "overlapping PCI bus ranges on segment {}: {}..={} and {}..={}",
                    seg, sb, eb, root.start_bus, root.end_bus
                )));
            }
        }
        bus_intervals.push((root.segment, root.start_bus, root.end_bus));

        for win in &root.mmio_windows {
            validate_aperture_window(*win)?;
            all_address_ranges.push(win.as_physical_range()?);
        }
    }

    // Verify all RAM + low RAM + ACPI + LAPIC + TPM + ECAM + PCI apertures are mutually disjoint.
    validate_disjoint_ranges(&all_address_ranges)?;

    // Validate leased PCI functions (no duplicate BDFs, valid power-of-two naturally-aligned BARs,
    // no overlapping BARs, each BAR contained inside a compatible root bridge forwarding window).
    let mut seen_bdfs: HashSet<(u16, u8, u8)> = HashSet::<(u16, u8, u8)>::new();
    let mut all_bars: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();

    for dev in devices {
        if !seen_bdfs.insert((dev.segment, dev.bus, dev.devfn)) {
            return Err(PartitionError::InvalidPciConfig(format!(
                "duplicate leased PCI function {:04x}:{:02x}:{:02x}.{}",
                dev.segment,
                dev.bus,
                dev.devfn >> 3,
                dev.devfn & 7
            )));
        }

        if let Some(code) = dev.class_code
            && code > 0x00FF_FFFF
        {
            return Err(PartitionError::InvalidPciConfig(format!(
                "PCI function {:04x}:{:02x}:{:02x}.{} class_code {code:#x} exceeds 24 bits",
                dev.segment,
                dev.bus,
                dev.devfn >> 3,
                dev.devfn & 7
            )));
        }

        let root: &PciRootBridge = pci_roots
            .iter()
            .find(|r: &&PciRootBridge| {
                r.segment == dev.segment && dev.bus >= r.start_bus && dev.bus <= r.end_bus
            })
            .ok_or_else(|| {
                PartitionError::InvalidPciConfig(format!(
                    "leased PCI device {:04x}:{:02x}:{:02x}.{} is outside all declared root bridges",
                    dev.segment,
                    dev.bus,
                    dev.devfn >> 3,
                    dev.devfn & 7
                ))
            })?;

        for bar in &dev.bars {
            validate_device_bar(*bar)?;
            let bar_range: PhysicalRange = bar.as_physical_range()?;
            all_bars.push(bar_range);

            let covered: bool = root.mmio_windows.iter().any(|win: &PciApertureWindow| {
                if win.space != bar.space {
                    return false;
                }
                match win.as_physical_range() {
                    Ok(win_range) => win_range.contains_range(bar_range),
                    Err(_) => false,
                }
            });
            if !covered {
                return Err(PartitionError::InvalidPciConfig(format!(
                    "BAR [{:#x}..{:#x}) ({:?}) on {:04x}:{:02x}:{:02x}.{} is not covered by root bridge _UID {} windows (Windows Code 12 risk)",
                    bar.base,
                    bar_range.end_exclusive(),
                    bar.space,
                    dev.segment,
                    dev.bus,
                    dev.devfn >> 3,
                    dev.devfn & 7,
                    root.acpi_uid
                )));
            }
        }
    }
    validate_disjoint_ranges(&all_bars)?;

    // Validate DMA ranges are disjoint, page-aligned, valid RAM kinds, and strictly inside approved RAM.
    validate_disjoint_ranges(dma_ranges)?;
    for dma in dma_ranges {
        if !matches!(
            dma.kind,
            MemoryKind::UsableRam | MemoryKind::LowConventionalRam
        ) {
            return Err(PartitionError::DmaOutsidePartitionRam {
                base: dma.base,
                end: dma.end_exclusive(),
            });
        }
        if !dma.is_page_aligned() {
            return Err(PartitionError::UnalignedRange {
                base: dma.base,
                length: dma.length,
            });
        }
        let allowed: bool = approved_ram.iter().any(|ram_region: &PhysicalRange| {
            ram_region.kind == dma.kind && ram_region.contains_range(*dma)
        });
        if !allowed {
            return Err(PartitionError::DmaOutsidePartitionRam {
                base: dma.base,
                end: dma.end_exclusive(),
            });
        }
    }

    Ok(())
}

fn validate_aperture_window(win: PciApertureWindow) -> Result<(), PartitionError> {
    let end_excl: u64 = win.checked_end_exclusive().ok_or_else(|| {
        PartitionError::InvalidPciConfig(String::from("invalid PCI aperture bounds"))
    })?;
    if !win.space.is_64bit() && end_excl > 0x1_0000_0000u64 {
        return Err(PartitionError::InvalidPciConfig(format!(
            "32-bit {:?} window [{:#x}..{:#x}) crosses 4 GiB boundary",
            win.space, win.base, end_excl
        )));
    }
    if win.space.is_64bit() && win.base < 0x1_0000_0000u64 {
        return Err(PartitionError::InvalidPciConfig(format!(
            "64-bit above-4G {:?} window [{:#x}..{:#x}) must start at or above 4 GiB (EDK II PciRootBridgeIo rejects MemAbove4G/PMemAbove4G < 4 GiB)",
            win.space, win.base, end_excl
        )));
    }
    // Verify Windows RtlIoEncodeMemIoResource representability for length + alignment.
    let align: u64 = if win.base == 0 {
        PAGE_SIZE
    } else {
        1u64 << win.base.trailing_zeros().min(32)
    };
    let _ = validate_windows_large_resource(win.length, align)?;
    Ok(())
}

fn validate_device_bar(bar: DeviceBar) -> Result<(), PartitionError> {
    if bar.length < 16 || !bar.length.is_power_of_two() {
        return Err(PartitionError::InvalidPciConfig(format!(
            "PCI BAR size {:#x} must be a power of two >= 16 bytes",
            bar.length
        )));
    }
    if (bar.base & (bar.length - 1)) != 0 {
        return Err(PartitionError::InvalidPciConfig(format!(
            "PCI BAR base {:#x} is not naturally aligned to size {:#x}",
            bar.base, bar.length
        )));
    }
    let end_excl: u64 = bar
        .base
        .checked_add(bar.length)
        .ok_or_else(|| PartitionError::InvalidPciConfig(String::from("PCI BAR overflow")))?;
    if !bar.space.is_64bit() && end_excl > 0x1_0000_0000u64 {
        return Err(PartitionError::InvalidPciConfig(format!(
            "32-bit BAR [{:#x}..{:#x}) crosses 4 GiB boundary",
            bar.base, end_excl
        )));
    }
    let _ = validate_windows_large_resource(bar.length, bar.length)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_builder() -> PartitionPlanBuilder {
        let mut core_threads: HashMap<(u32, u32), u32> = HashMap::<(u32, u32), u32>::new();
        core_threads.insert((0, 5), 2);
        core_threads.insert((0, 6), 1);

        let ram_high: PhysicalRange =
            PhysicalRange::new(0x1_0000_0000, 0x4_0000_0000, MemoryKind::UsableRam).expect("ram");
        let low_mem: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let acpi: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");

        let win32: PciApertureWindow = PciApertureWindow {
            base: 0xD000_0000,
            length: 0x0100_0000,
            space: MemorySpaceKind::Mem32,
        };
        let win64: PciApertureWindow = PciApertureWindow {
            base: 0x40_0000_0000,
            length: 0x02_0000_0000,
            space: MemorySpaceKind::PrefetchMem64,
        };

        PartitionPlanBuilder {
            bsp_apic_id: 10,
            cpus: vec![
                PartitionCpu {
                    linux_cpu_id: 10,
                    apic_id: 10,
                    acpi_uid: 0,
                    package_id: 0,
                    core_id: 5,
                },
                PartitionCpu {
                    linux_cpu_id: 11,
                    apic_id: 11,
                    acpi_uid: 1,
                    package_id: 0,
                    core_id: 5,
                },
                PartitionCpu {
                    linux_cpu_id: 12,
                    apic_id: 12,
                    acpi_uid: 2,
                    package_id: 0,
                    core_id: 6,
                },
            ],
            host_core_thread_counts: core_threads,
            ram: vec![ram_high],
            low_memory: vec![low_mem],
            acpi_reclaim: acpi,
            pci_roots: vec![PciRootBridge {
                segment: 0,
                start_bus: 3,
                end_bus: 3,
                acpi_uid: 3,
                ecam_base_bus0: 0xE000_0000,
                osc_granted_control_mask: 0x15,
                mmio_windows: vec![win32, win64],
            }],
            devices: vec![PciLease {
                segment: 0,
                bus: 3,
                devfn: 0,
                iommu_group: 18,
                class_code: Some(0x030000),
                bars: vec![
                    DeviceBar {
                        base: 0xD000_0000,
                        length: 0x0100_0000,
                        space: MemorySpaceKind::Mem32,
                    },
                    DeviceBar {
                        base: 0x40_0000_0000,
                        length: 0x02_0000_0000,
                        space: MemorySpaceKind::PrefetchMem64,
                    },
                ],
            }],
            dma_ranges: vec![ram_high],
            timer: TimerPolicy::default(),
            tpm: None,
            private_memory: Some(PrivateMemoryLayout {
                epoch: 1,
                clock: Some(ClockMemoryLayout {
                    acpi_snapshot_phys: 0x7F10_0000,
                    acpi_mailbox_phys: 0x7F10_1000,
                    uefi_snapshot_phys: 0x7F10_2000,
                    uefi_mailbox_phys: 0x7F10_3000,
                }),
                display: None,
                reset_mailbox_phys: None,
                nvram_store_phys: None,
                smbios3_table_phys: None,
                phantom_ioapic_phys: None,
            }),
            direct_physical_msi: true,
        }
    }

    #[test]
    fn builds_valid_partition_plan_and_ecam_math() {
        let plan: PartitionPlan = valid_builder().build().expect("valid plan");
        assert!(plan.validate().is_ok());
        let addr: u64 = plan.pci_roots[0]
            .config_address(3, 0, 0, 0)
            .expect("bus 3 valid");
        assert_eq!(addr, 0xE030_0000);
        assert_eq!(plan.pci_roots[0].config_address(0, 0, 0, 0), None);
    }

    #[test]
    fn rejects_non_power_of_two_or_unaligned_bar() {
        let mut b1: PartitionPlanBuilder = valid_builder();
        b1.devices[0].bars[0].length = 0x0030_0000; // Not power of two.
        assert!(matches!(
            b1.build(),
            Err(PartitionError::InvalidPciConfig(_))
        ));

        let mut b2: PartitionPlanBuilder = valid_builder();
        b2.devices[0].bars[0] = DeviceBar {
            base: 0xD001_0000,
            length: 0x0010_0000, // Base not aligned to 1 MiB.
            space: MemorySpaceKind::Mem32,
        };
        assert!(matches!(
            b2.build(),
            Err(PartitionError::InvalidPciConfig(_))
        ));
    }

    #[test]
    fn validates_tpm2_bounds_and_rejects_bad_method_or_overlap() {
        let mut b_ok: PartitionPlanBuilder = valid_builder();
        b_ok.tpm = Some(Tpm2Interface {
            control_area_address: 0xFED4_0040,
            start_method: 7,
            mmio_base: 0xFED4_0000,
            mmio_length: 0x5000,
        });
        assert!(b_ok.build().is_ok());

        let mut b_bad_method: PartitionPlanBuilder = valid_builder();
        b_bad_method.tpm = Some(Tpm2Interface {
            control_area_address: 0xFED4_0040,
            start_method: 2,
            mmio_base: 0xFED4_0000,
            mmio_length: 0x5000,
        });
        assert!(matches!(
            b_bad_method.build(),
            Err(PartitionError::InvalidTpmConfig(_))
        ));

        let mut b_lapic_overlap: PartitionPlanBuilder = valid_builder();
        b_lapic_overlap.tpm = Some(Tpm2Interface {
            control_area_address: 0xFEE0_0040,
            start_method: 7,
            mmio_base: 0xFEE0_0000,
            mmio_length: 0x5000,
        });
        assert!(matches!(
            b_lapic_overlap.build(),
            Err(PartitionError::OverlappingRanges { .. })
        ));
    }

    #[test]
    fn rejects_duplicate_apic_apic_255_and_host_bsp() {
        let mut b1: PartitionPlanBuilder = valid_builder();
        b1.cpus[2].apic_id = 10;
        assert!(matches!(
            b1.build(),
            Err(PartitionError::DuplicateCpuIdentifier(_))
        ));

        let mut b2: PartitionPlanBuilder = valid_builder();
        b2.cpus[2].apic_id = 255;
        assert_eq!(
            b2.build(),
            Err(PartitionError::InvalidApicIdForDirectMsi(255))
        );

        let mut b3: PartitionPlanBuilder = valid_builder();
        b3.cpus[2].linux_cpu_id = 0;
        assert_eq!(b3.build(), Err(PartitionError::HostBspNotAllowed));
    }

    #[test]
    fn rejects_incomplete_smt_core_and_missing_tad() {
        let mut b1: PartitionPlanBuilder = valid_builder();
        b1.cpus.remove(1);
        assert_eq!(
            b1.build(),
            Err(PartitionError::IncompleteSmtCore {
                package_id: 0,
                core_id: 5
            })
        );

        let mut b2: PartitionPlanBuilder = valid_builder();
        b2.timer.expose_time_and_alarm_device = false;
        assert_eq!(b2.build(), Err(PartitionError::MissingTimeAndAlarmDevice));
    }

    #[test]
    fn rejects_dma_outside_partition_ram_and_acpi_reclaim_dma() {
        let mut b1: PartitionPlanBuilder = valid_builder();
        b1.dma_ranges.push(
            PhysicalRange::new(0x0020_0000, 0x0010_0000, MemoryKind::UsableRam).expect("range"),
        );
        assert!(matches!(
            b1.build(),
            Err(PartitionError::DmaOutsidePartitionRam { .. })
        ));

        let mut b2: PartitionPlanBuilder = valid_builder();
        b2.dma_ranges.push(b2.acpi_reclaim);
        assert!(matches!(
            b2.build(),
            Err(PartitionError::DmaOutsidePartitionRam { .. })
        ));
    }

    #[test]
    fn validates_phantom_ioapic_alignment_and_32bit_madt_ceiling() {
        let mut b_ok: PartitionPlanBuilder = valid_builder();
        if let Some(ref mut pm) = b_ok.private_memory {
            pm.phantom_ioapic_phys = Some(0x7F19_0000);
        }
        assert!(b_ok.build().is_ok());

        let mut b_high: PartitionPlanBuilder = valid_builder();
        if let Some(ref mut pm) = b_high.private_memory {
            pm.phantom_ioapic_phys = Some(0x1_0000_0000);
        }
        assert!(matches!(
            b_high.build(),
            Err(PartitionError::InvalidPrivateMemory(_))
        ));

        let mut b_unaligned: PartitionPlanBuilder = valid_builder();
        if let Some(ref mut pm) = b_unaligned.private_memory {
            pm.phantom_ioapic_phys = Some(0x7F19_0100);
        }
        assert!(matches!(
            b_unaligned.build(),
            Err(PartitionError::InvalidPrivateMemory(_))
        ));
    }
}
