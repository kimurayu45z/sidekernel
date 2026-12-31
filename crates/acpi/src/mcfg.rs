//! PCI Express Memory Mapped Configuration Space Table (`MCFG`, revision 1).

use sidekernel_partition::PciRootBridge;

use crate::bundle::AcpiError;
use crate::sdt::finalize_sdt;

/// Serializes an ACPI `MCFG` table (revision 1) with one 16-byte allocation per root bridge.
///
/// Disjoint leased buses on the same segment emit **separate** 16-byte entries and are
/// never merged across unleased buses. Per PCI Firmware Spec §4.1.2, `base` is always
/// the physical ECAM base address for **bus 0** of that segment.
pub fn build_mcfg(pci_roots: &[PciRootBridge]) -> Result<Vec<u8>, AcpiError> {
    let mut body: Vec<u8> = Vec::<u8>::with_capacity(8 + pci_roots.len() * 16);
    body.extend_from_slice(&0u64.to_le_bytes()); // 8-byte reserved field after SDT header.

    for root in pci_roots {
        if root.end_bus < root.start_bus {
            return Err(AcpiError::Validation(format!(
                "MCFG root _UID {} has end_bus {} < start_bus {}",
                root.acpi_uid, root.end_bus, root.start_bus
            )));
        }
        body.extend_from_slice(&root.ecam_base_bus0.to_le_bytes());
        body.extend_from_slice(&root.segment.to_le_bytes());
        body.push(root.start_bus);
        body.push(root.end_bus);
        body.extend_from_slice(&0u32.to_le_bytes()); // Reserved.
    }

    finalize_sdt(*b"MCFG", 1, &body)
}
