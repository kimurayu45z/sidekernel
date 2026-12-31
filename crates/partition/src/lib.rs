//! Immutable bare-metal `PartitionPlan` — single source of truth for ACPI, HOBs,
//! ELF payload staging, and Linux host kernel module leases.
//!
//! Pure software validation with zero live hardware access.

pub mod address_space;
pub mod plan;
pub mod topology;

pub use address_space::{
    LOCAL_APIC_DEFAULT_BASE, MAX_CANONICAL_4LEVEL_IDENTITY, MemoryKind, PAGE_SIZE, PhysicalRange,
    physical_msi_address, sipi_vector, validate_disjoint_ranges, validate_windows_large_resource,
};
pub use plan::{
    ClockMemoryLayout, DISPLAY_RING_MAX_TOTAL_BYTES, DeviceBar, DisplayRingLayout, MemorySpaceKind,
    NVRAM_STORE_SIZE_BYTES, PHANTOM_IOAPIC_SIZE_BYTES, PartitionError, PartitionPlan,
    PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PrivateMemoryLayout,
    SMBIOS_TABLE_SIZE_BYTES, TimerPolicy, Tpm2Interface,
};
pub use topology::PartitionCpu;
