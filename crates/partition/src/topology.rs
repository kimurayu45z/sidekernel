//! Physical CPU identity records for bare-metal partitioning.

use serde::{Deserialize, Serialize};

/// Single physical hardware thread assigned to a partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartitionCpu {
    /// Host Linux logical CPU number (`/sys/devices/system/cpu/cpuN`).
    pub linux_cpu_id: u32,
    /// Hardware physical APIC ID (from MADT / CPUID).
    pub apic_id: u32,
    /// ACPI processor `_UID` matching both `MADT` and DSDT `ACPI0007` devices.
    pub acpi_uid: u32,
    /// Physical package (socket) identifier.
    pub package_id: u32,
    /// Physical core identifier within the package (used to enforce full-core SMT reservation).
    pub core_id: u32,
}
