//! Windows SMM Security Mitigations Table (`WSMT`, revision 1, 40 bytes).
//!
//! Declares that the partition's SMI-free UEFI firmware enforces all three Microsoft
//! SMM mitigation invariants (`ProtectionFlags = 0x0000_0007`), matching modern UEFI
//! motherboards for Windows 11 VBS / Security Center compliance.

use crate::bundle::AcpiError;
use crate::sdt::finalize_sdt;

/// Total length of an ACPI `WSMT` table (36-byte header + 4-byte `ProtectionFlags`).
pub const WSMT_LEN: usize = 40;

/// Microsoft WSMT `ProtectionFlags` (`0x0000_0007`):
/// - Bit 0: `FIXED_COMM_BUFFERS`
/// - Bit 1: `COMM_BUFFER_NESTED_PTR_PROTECTION`
/// - Bit 2: `SYSTEM_RESOURCE_PROTECTION`
pub const WSMT_PROTECTION_FLAGS_ALL: u32 = (1 << 0) | (1 << 1) | (1 << 2);

/// Serializes a 40-byte ACPI `WSMT` table (revision 1) with valid checksum.
pub fn build_wsmt() -> Result<Vec<u8>, AcpiError> {
    let body: [u8; 4] = WSMT_PROTECTION_FLAGS_ALL.to_le_bytes();
    finalize_sdt(*b"WSMT", 1, &body)
}
