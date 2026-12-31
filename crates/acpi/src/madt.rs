//! ACPI 6.4 Multiple APIC Description Table (`APIC` / MADT, revision 5).

use sidekernel_partition::PartitionCpu;

use crate::bundle::AcpiError;
use crate::sdt::finalize_sdt;

/// Default x86 Local APIC physical MMIO base (`0xFEE0_0000`).
pub const LOCAL_APIC_ADDRESS: u32 = 0xFEE0_0000;

/// MADT Interrupt Controller Structure Type 0: Processor Local APIC.
pub const MADT_TYPE_LOCAL_APIC: u8 = 0;

/// MADT Interrupt Controller Structure Type 1: I/O APIC.
pub const MADT_TYPE_IO_APIC: u8 = 1;

/// MADT Interrupt Controller Structure Type 9: Processor Local x2APIC.
pub const MADT_TYPE_LOCAL_X2APIC: u8 = 9;

/// Processor Local APIC Flag bit 0: Enabled (bit 1 Online Capable MUST be 0 when Enabled is 1).
pub const LAPIC_FLAG_ENABLED: u32 = 1;

/// Serializes an ACPI 6.4 MADT (`APIC`, revision 5) listing exclusively the partition's CPUs
/// plus an optional phantom private-RAM Type 1 (`IOAPIC`) entry for unmodified Windows 11 HAL.
///
/// `PCAT_COMPAT` (bit 0 of MADT flags) is cleared (`0`) because legacy 8259 PICs are not exposed.
pub fn build_madt(
    cpus: &[PartitionCpu],
    direct_physical_msi: bool,
    phantom_ioapic_phys: Option<u32>,
) -> Result<Vec<u8>, AcpiError> {
    if cpus.is_empty() {
        return Err(AcpiError::Validation(String::from(
            "MADT requires at least one CPU",
        )));
    }

    let extra_ioapic: usize = if phantom_ioapic_phys.is_some() { 12 } else { 0 };
    let mut body: Vec<u8> = Vec::<u8>::with_capacity(8 + cpus.len() * 16 + extra_ioapic);
    body.extend_from_slice(&LOCAL_APIC_ADDRESS.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes()); // Flags = 0 (`PCAT_COMPAT` clear).

    for cpu in cpus {
        if cpu.apic_id < 0xFF {
            let uid_u8: u8 = u8::try_from(cpu.acpi_uid).map_err(|_| {
                AcpiError::Validation(format!(
                    "CPU ACPI _UID {} exceeds u8 for MADT Type 0 Local APIC entry",
                    cpu.acpi_uid
                ))
            })?;
            body.push(MADT_TYPE_LOCAL_APIC);
            body.push(8u8); // Length = 8 bytes.
            body.push(uid_u8);
            body.push(cpu.apic_id as u8);
            body.extend_from_slice(&LAPIC_FLAG_ENABLED.to_le_bytes());
        } else {
            if direct_physical_msi {
                return Err(AcpiError::Validation(format!(
                    "APIC ID {} is >= 255 and cannot be used with direct physical MSI mode",
                    cpu.apic_id
                )));
            }
            body.push(MADT_TYPE_LOCAL_X2APIC);
            body.push(16u8); // Length = 16 bytes.
            body.extend_from_slice(&0u16.to_le_bytes()); // Reserved.
            body.extend_from_slice(&cpu.apic_id.to_le_bytes());
            body.extend_from_slice(&LAPIC_FLAG_ENABLED.to_le_bytes());
            body.extend_from_slice(&cpu.acpi_uid.to_le_bytes());
        }
    }

    if let Some(ioapic_addr) = phantom_ioapic_phys {
        body.push(MADT_TYPE_IO_APIC);
        body.push(12u8); // Length = 12 bytes.
        body.push(0u8); // I/O APIC ID = 0.
        body.push(0u8); // Reserved.
        body.extend_from_slice(&ioapic_addr.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes()); // Global System Interrupt Base = 0.
    }

    finalize_sdt(*b"APIC", 5, &body)
}
