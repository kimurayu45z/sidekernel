//! TCG ACPI TPM 2.0 Table (`TPM2`, revision 4, 52 bytes).

use sidekernel_partition::Tpm2Interface;

use crate::bundle::AcpiError;
use crate::sdt::finalize_sdt;

/// Serializes a 52-byte TCG ACPI `TPM2` table (revision 4, CRB StartMethod = 7).
pub fn build_tpm2(tpm: Tpm2Interface) -> Result<Vec<u8>, AcpiError> {
    if tpm.start_method != 7 {
        return Err(AcpiError::Validation(format!(
            "52-byte TPM2 serializer supports only CRB StartMethod=7 (got {})",
            tpm.start_method
        )));
    }
    if tpm.control_area_address == 0 {
        return Err(AcpiError::Validation(String::from(
            "TPM2 ControlAreaAddress must be non-zero",
        )));
    }
    let mut body: Vec<u8> = Vec::<u8>::with_capacity(16);
    body.extend_from_slice(&0u16.to_le_bytes()); // PlatformClass = 0 (Client).
    body.extend_from_slice(&0u16.to_le_bytes()); // Reserved = 0.
    body.extend_from_slice(&tpm.control_area_address.to_le_bytes());
    body.extend_from_slice(&tpm.start_method.to_le_bytes());
    finalize_sdt(*b"TPM2", 4, &body)
}
