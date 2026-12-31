//! Common 36-byte ACPI System Description Table (SDT) header and checksum utilities.

use crate::bundle::AcpiError;

/// Standard ACPI OEM ID (6 bytes).
pub const OEM_ID: [u8; 6] = *b"SKERNL";

/// Standard ACPI OEM Table ID (8 bytes; must match across XSDT and FADT).
pub const OEM_TABLE_ID: [u8; 8] = *b"SKPART01";

/// Standard ACPI Creator ID (4 bytes).
pub const CREATOR_ID: [u8; 4] = *b"SKRN";

/// Standard 36-byte SDT header size.
pub const SDT_HEADER_LEN: usize = 36;

/// Computes the ACPI byte checksum so that the sum of all bytes modulo 256 equals 0.
pub fn acpi_checksum(bytes: &[u8]) -> u8 {
    bytes
        .iter()
        .fold(0u8, |acc: u8, b: &u8| acc.wrapping_sub(*b))
}

/// Returns true if all bytes in `bytes` sum to `0 mod 256`.
pub fn verify_acpi_checksum(bytes: &[u8]) -> bool {
    let sum: u8 = bytes
        .iter()
        .fold(0u8, |acc: u8, b: &u8| acc.wrapping_add(*b));
    sum == 0
}

/// Writes a 36-byte ACPI SDT header and finalizes its checksum byte at offset 9.
pub fn finalize_sdt(signature: [u8; 4], revision: u8, body: &[u8]) -> Result<Vec<u8>, AcpiError> {
    let total_len_usize: usize = SDT_HEADER_LEN
        .checked_add(body.len())
        .ok_or_else(|| AcpiError::Encoding(String::from("SDT length overflow")))?;
    let total_len: u32 = u32::try_from(total_len_usize)
        .map_err(|_| AcpiError::Encoding(String::from("SDT length exceeds u32")))?;

    let mut out: Vec<u8> = Vec::<u8>::with_capacity(total_len_usize);
    out.extend_from_slice(&signature);
    out.extend_from_slice(&total_len.to_le_bytes());
    out.push(revision);
    out.push(0u8); // Checksum placeholder at offset 9.
    out.extend_from_slice(&OEM_ID);
    out.extend_from_slice(&OEM_TABLE_ID);
    out.extend_from_slice(&1u32.to_le_bytes()); // OEM revision.
    out.extend_from_slice(&CREATOR_ID);
    out.extend_from_slice(&1u32.to_le_bytes()); // Creator revision.
    out.extend_from_slice(body);

    let csum: u8 = acpi_checksum(&out);
    out[9] = csum;
    Ok(out)
}

/// Builds an ACPI 6.4 XSDT (`"XSDT"`, revision 1) referencing `table_phys_addrs`.
pub fn build_xsdt(table_phys_addrs: &[u64]) -> Result<Vec<u8>, AcpiError> {
    let mut body: Vec<u8> = Vec::<u8>::with_capacity(table_phys_addrs.len() * 8);
    for addr in table_phys_addrs {
        body.extend_from_slice(&addr.to_le_bytes());
    }
    finalize_sdt(*b"XSDT", 1, &body)
}
