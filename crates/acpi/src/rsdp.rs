//! ACPI 2.0+ Root System Description Pointer (RSDP, 36 bytes, revision 2).

use crate::sdt::{OEM_ID, acpi_checksum, verify_acpi_checksum};

/// EFI Configuration Table GUID for ACPI 2.0+ RSDP (`8868e871-e4f1-11d3-bc22-0080c73c8881`).
pub const EFI_ACPI_20_TABLE_GUID: [u8; 16] = [
    0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11, 0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81,
];

/// Exact serialized size of RSDP revision 2.
pub const RSDP_V2_LEN: usize = 36;

/// Serializes a 36-byte ACPI 2.0+ RSDP pointing to `xsdt_phys_addr`.
pub fn build_rsdp(xsdt_phys_addr: u64) -> [u8; RSDP_V2_LEN] {
    let mut buf: [u8; RSDP_V2_LEN] = [0u8; RSDP_V2_LEN];
    buf[0..8].copy_from_slice(b"RSD PTR ");
    buf[9..15].copy_from_slice(&OEM_ID);
    buf[15] = 2u8; // Revision 2 (ACPI 2.0+).
    // Offset 16..20: legacy RsdtAddress stays 0.
    buf[20..24].copy_from_slice(&(RSDP_V2_LEN as u32).to_le_bytes());
    buf[24..32].copy_from_slice(&xsdt_phys_addr.to_le_bytes());
    // Offset 32: ExtendedChecksum (computed after V1 checksum).
    // Offset 33..36: Reserved (zero).

    // V1 checksum covers [0..20).
    let csum_v1: u8 = acpi_checksum(&buf[0..20]);
    buf[8] = csum_v1;
    // Extended checksum covers [0..36) including V1 checksum.
    let csum_ext: u8 = acpi_checksum(&buf[0..RSDP_V2_LEN]);
    buf[32] = csum_ext;
    buf
}

/// Verifies both V1 (`[0..20)`) and extended (`[0..36)`) RSDP checksums, signature, length, and reserved bytes.
pub fn verify_rsdp(bytes: &[u8]) -> bool {
    if bytes.len() != RSDP_V2_LEN {
        return false;
    }
    if &bytes[0..8] != b"RSD PTR " || bytes[15] != 2 {
        return false;
    }
    let length: u32 = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if length != RSDP_V2_LEN as u32 || bytes[33..36] != [0u8, 0u8, 0u8] {
        return false;
    }
    verify_acpi_checksum(&bytes[0..20]) && verify_acpi_checksum(bytes)
}
