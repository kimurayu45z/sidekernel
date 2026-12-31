//! Pure-Rust (`#![forbid(unsafe_code)]`) EDK II Authenticated Variable Store (`gEfiAuthenticatedVariableGuid`)
//! serializer and parser for SideKernel Stage 6B pre-seeded persistent EMU NVRAM (`SKNV` v1).
//!
//! Matches `MdeModulePkg/Include/Guid/VariableFormat.h` (`VARIABLE_STORE_HEADER` +
//! `AUTHENTICATED_VARIABLE_HEADER`, `#pragma pack(1)`, 4-byte `HEADER_ALIGN` between entries)
//! so `VariableRuntimeDxe::InitEmuNonVolatileVariableStore()` adopts the buffer directly
//! (`FullyInitializeStore = FALSE`) and `AuthVariableLibInitialize()` boots directly into
//! `SetupMode = 0, SecureBoot = 1` BEFORE `BdsDxe` loads any OS bootloader.

use crate::elf::PayloadError;

/// `gEfiAuthenticatedVariableGuid` (`aaf32c78-947b-439a-a180-2e144ec37792`).
pub const GUID_EFI_AUTHENTICATED_VARIABLE: [u8; 16] = [
    0x78, 0x2C, 0xF3, 0xAA, 0x7B, 0x94, 0x9A, 0x43, 0xA1, 0x80, 0x2E, 0x14, 0x4E, 0xC3, 0x77, 0x92,
];

/// `gEfiGlobalVariableGuid` (`8be4df61-93ca-11d2-aa0d-00e098032b8c`).
pub const GUID_EFI_GLOBAL_VARIABLE: [u8; 16] = [
    0x61, 0xDF, 0xE4, 0x8B, 0xCA, 0x93, 0xD2, 0x11, 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C,
];

/// `gEfiImageSecurityDatabaseGuid` (`d719b2cb-3d3a-4596-a3bc-dad00e67656f`).
pub const GUID_EFI_IMAGE_SECURITY_DATABASE: [u8; 16] = [
    0xCB, 0xB2, 0x19, 0xD7, 0x3A, 0x3D, 0x96, 0x45, 0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F,
];

/// `gEfiCertX509Guid` (`a5c059a1-94e4-4aa7-87b5-ab155c2bf072`).
pub const GUID_EFI_CERT_X509: [u8; 16] = [
    0xA1, 0x59, 0xC0, 0xA5, 0xE4, 0x94, 0xA7, 0x4A, 0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72,
];

/// `gEfiCertSha256Guid` (`c1c41626-504c-4092-aca9-41f936934328`) for `dbx` SHA-256 revocation entries.
pub const GUID_EFI_CERT_SHA256: [u8; 16] = [
    0x26, 0x16, 0xC4, 0xC1, 0x4C, 0x50, 0x92, 0x40, 0xAC, 0xA9, 0x41, 0xF9, 0x36, 0x93, 0x43, 0x28,
];

/// Default SideKernel SignatureOwner GUID for pre-seeded Secure Boot ESLs.
pub const GUID_SIDEKERNEL_SIGNATURE_OWNER: [u8; 16] = [
    0x42, 0x53, 0x4B, 0x53, 0x81, 0x52, 0x4C, 0x4F, 0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x50,
];

/// `VARIABLE_STORE_FORMATTED` (`0x5A`).
pub const VARIABLE_STORE_FORMATTED: u8 = 0x5A;
/// `VARIABLE_STORE_HEALTHY` (`0xFE`).
pub const VARIABLE_STORE_HEALTHY: u8 = 0xFE;
/// `VARIABLE_DATA` entry magic (`0x55AA`).
pub const VARIABLE_DATA_START_ID: u16 = 0x55AA;
/// `VAR_ADDED` state (`0x3F`).
pub const VAR_STATE_ADDED: u8 = 0x3F;

/// `EFI_VARIABLE_NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS` (`0x07`).
pub const VAR_ATTR_NV_BS_RT: u32 = 0x0000_0007;
/// `EFI_VARIABLE_NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS | TIME_BASED_AUTHENTICATED_WRITE_ACCESS` (`0x27`).
pub const VAR_ATTR_AUTH_NV_BS_RT: u32 = 0x0000_0027;

/// Exact byte size of `VARIABLE_STORE_HEADER` (28 bytes).
pub const VARIABLE_STORE_HEADER_SIZE: usize = 28;
/// Exact byte size of `AUTHENTICATED_VARIABLE_HEADER` (60 bytes).
pub const AUTH_VARIABLE_HEADER_SIZE: usize = 60;

/// Single variable record to embed in or parsed from an EDK II authenticated NVRAM store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedNvramEntry {
    pub name: String,
    pub vendor_guid: [u8; 16],
    pub attributes: u32,
    pub timestamp: [u8; 16],
    pub data: Vec<u8>,
}

/// Encodes a canonical `EFI_TIME` timestamp (`YYYY-MM-DD 00:00:00 UTC`) for pre-seeded variables.
pub fn encode_efi_timestamp(year: u16, month: u8, day: u8) -> [u8; 16] {
    let mut ts: [u8; 16] = [0u8; 16];
    ts[0..2].copy_from_slice(&year.to_le_bytes());
    ts[2] = month;
    ts[3] = day;
    ts
}

/// Wraps a single DER-encoded X.509 certificate in a UEFI 2.10 `EFI_SIGNATURE_LIST`.
pub fn make_x509_efi_signature_list(
    owner_guid: [u8; 16],
    cert_der: &[u8],
) -> Result<Vec<u8>, PayloadError> {
    if cert_der.is_empty() {
        return Err(PayloadError::HobError(String::from(
            "X.509 certificate DER payload must be non-empty",
        )));
    }
    let sig_size: u32 =
        u32::try_from(16usize.checked_add(cert_der.len()).ok_or_else(|| {
            PayloadError::HobError(String::from("EFI_SIGNATURE_DATA size overflow"))
        })?)
        .map_err(|_| PayloadError::HobError(String::from("EFI_SIGNATURE_DATA exceeds u32")))?;
    let list_size: u32 = 28u32
        .checked_add(sig_size)
        .ok_or_else(|| PayloadError::HobError(String::from("EFI_SIGNATURE_LIST size overflow")))?;
    let mut out: Vec<u8> = Vec::<u8>::with_capacity(list_size as usize);
    out.extend_from_slice(&GUID_EFI_CERT_X509);
    out.extend_from_slice(&list_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // SignatureHeaderSize = 0
    out.extend_from_slice(&sig_size.to_le_bytes());
    out.extend_from_slice(&owner_guid);
    out.extend_from_slice(cert_der);
    Ok(out)
}

/// Wraps one or more 32-byte SHA-256 digests in a UEFI 2.10 `EFI_SIGNATURE_LIST` (`gEfiCertSha256Guid`),
/// used for baseline `dbx` (`EFI_IMAGE_SECURITY_DATABASE1`) revocation lists required by Windows 11.
pub fn make_sha256_efi_signature_list(
    owner_guid: [u8; 16],
    digests: &[[u8; 32]],
) -> Result<Vec<u8>, PayloadError> {
    if digests.is_empty() {
        return Err(PayloadError::HobError(String::from(
            "SHA-256 EFI_SIGNATURE_LIST requires at least one digest",
        )));
    }
    let sig_size: u32 = 16u32 + 32u32; // SignatureOwner (16) + SHA-256 (32) = 48 bytes
    let entries_bytes: u32 = u32::try_from(
        digests
            .len()
            .checked_mul(sig_size as usize)
            .ok_or_else(|| PayloadError::HobError(String::from("dbx ESL size overflow")))?,
    )
    .map_err(|_| PayloadError::HobError(String::from("dbx ESL exceeds u32")))?;
    let list_size: u32 = 28u32
        .checked_add(entries_bytes)
        .ok_or_else(|| PayloadError::HobError(String::from("dbx EFI_SIGNATURE_LIST overflow")))?;
    let mut out: Vec<u8> = Vec::<u8>::with_capacity(list_size as usize);
    out.extend_from_slice(&GUID_EFI_CERT_SHA256);
    out.extend_from_slice(&list_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // SignatureHeaderSize = 0
    out.extend_from_slice(&sig_size.to_le_bytes());
    for digest in digests {
        out.extend_from_slice(&owner_guid);
        out.extend_from_slice(digest);
    }
    Ok(out)
}

/// Serializes an EDK II `gEfiAuthenticatedVariableGuid` NVRAM store of exact byte size `store_size`
/// (e.g. `0x40000` = 256 KiB), initialized with `0xFF` erased flash polarity and `VAR_ADDED` records.
pub fn build_authenticated_nvram_store(
    store_size: usize,
    entries: &[AuthenticatedNvramEntry],
) -> Result<Vec<u8>, PayloadError> {
    let store_size_u32: u32 = u32::try_from(store_size)
        .map_err(|_| PayloadError::HobError(String::from("NVRAM store_size exceeds u32")))?;
    if store_size < VARIABLE_STORE_HEADER_SIZE || !store_size.is_multiple_of(4096) {
        return Err(PayloadError::HobError(format!(
            "NVRAM store_size {store_size:#x} must be 4 KiB aligned and >= {VARIABLE_STORE_HEADER_SIZE}"
        )));
    }

    // Erased flash/EMU variable store fill byte is 0xFF.
    let mut buf: Vec<u8> = vec![0xFFu8; store_size];
    buf[0..16].copy_from_slice(&GUID_EFI_AUTHENTICATED_VARIABLE);
    buf[16..20].copy_from_slice(&store_size_u32.to_le_bytes());
    buf[20] = VARIABLE_STORE_FORMATTED;
    buf[21] = VARIABLE_STORE_HEALTHY;
    buf[22..24].copy_from_slice(&0u16.to_le_bytes());
    buf[24..28].copy_from_slice(&0u32.to_le_bytes());

    let mut seen_keys: std::collections::BTreeSet<([u8; 16], String)> =
        std::collections::BTreeSet::<([u8; 16], String)>::new();
    let mut off: usize = VARIABLE_STORE_HEADER_SIZE;
    for entry in entries {
        if entry.name.is_empty() {
            return Err(PayloadError::HobError(String::from(
                "NVRAM variable name must not be empty",
            )));
        }
        // R23-P2-01: Reject duplicate (VendorGuid, Name) records in a freshly built store.
        if !seen_keys.insert((entry.vendor_guid, entry.name.clone())) {
            return Err(PayloadError::HobError(format!(
                "duplicate NVRAM variable entry '{}' for same VendorGuid",
                entry.name
            )));
        }
        let mut name_utf16: Vec<u8> = Vec::<u8>::with_capacity((entry.name.len() + 1) * 2);
        for cu in entry.name.encode_utf16() {
            name_utf16.extend_from_slice(&cu.to_le_bytes());
        }
        name_utf16.extend_from_slice(&0u16.to_le_bytes()); // NUL terminator included in NameSize

        let name_size: u32 = u32::try_from(name_utf16.len())
            .map_err(|_| PayloadError::HobError(String::from("variable name too large")))?;
        let data_size: u32 = u32::try_from(entry.data.len())
            .map_err(|_| PayloadError::HobError(String::from("variable data too large")))?;

        let rec_len: usize = AUTH_VARIABLE_HEADER_SIZE
            .checked_add(name_utf16.len())
            .and_then(|v: usize| v.checked_add(entry.data.len()))
            .ok_or_else(|| PayloadError::HobError(String::from("NVRAM record length overflow")))?;
        let aligned_end: usize = off
            .checked_add(rec_len)
            .and_then(|v: usize| v.checked_add(3))
            .map(|v: usize| v & !3)
            .ok_or_else(|| PayloadError::HobError(String::from("NVRAM offset overflow")))?;
        if aligned_end > store_size {
            return Err(PayloadError::HobError(format!(
                "NVRAM variable '{}' exceeds store capacity ({aligned_end:#x} > {store_size:#x})",
                entry.name
            )));
        }

        // Write AUTHENTICATED_VARIABLE_HEADER (60 bytes)
        buf[off..off + 2].copy_from_slice(&VARIABLE_DATA_START_ID.to_le_bytes());
        buf[off + 2] = VAR_STATE_ADDED;
        buf[off + 3] = 0u8;
        buf[off + 4..off + 8].copy_from_slice(&entry.attributes.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&0u64.to_le_bytes()); // MonotonicCount = 0
        buf[off + 16..off + 32].copy_from_slice(&entry.timestamp);
        buf[off + 32..off + 36].copy_from_slice(&0u32.to_le_bytes()); // PubKeyIndex = 0
        buf[off + 36..off + 40].copy_from_slice(&name_size.to_le_bytes());
        buf[off + 40..off + 44].copy_from_slice(&data_size.to_le_bytes());
        buf[off + 44..off + 60].copy_from_slice(&entry.vendor_guid);

        let name_start: usize = off + AUTH_VARIABLE_HEADER_SIZE;
        let data_start: usize = name_start + name_utf16.len();
        buf[name_start..data_start].copy_from_slice(&name_utf16);
        buf[data_start..data_start + entry.data.len()].copy_from_slice(&entry.data);

        off = aligned_end;
    }

    Ok(buf)
}

/// Parses all active (`VAR_ADDED`) entries from an EDK II `gEfiAuthenticatedVariableGuid` NVRAM image.
pub fn parse_authenticated_nvram_store(
    raw: &[u8],
) -> Result<Vec<AuthenticatedNvramEntry>, PayloadError> {
    if raw.len() < VARIABLE_STORE_HEADER_SIZE {
        return Err(PayloadError::HobError(String::from(
            "NVRAM image shorter than VARIABLE_STORE_HEADER",
        )));
    }
    if raw[0..16] != GUID_EFI_AUTHENTICATED_VARIABLE {
        return Err(PayloadError::HobError(String::from(
            "NVRAM store signature != gEfiAuthenticatedVariableGuid",
        )));
    }
    let declared_size: usize = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) as usize;
    if declared_size > raw.len()
        || declared_size < VARIABLE_STORE_HEADER_SIZE
        || raw[20] != VARIABLE_STORE_FORMATTED
        || raw[21] != VARIABLE_STORE_HEALTHY
    {
        return Err(PayloadError::HobError(String::from(
            "NVRAM store header invalid/unhealthy",
        )));
    }

    let mut out: Vec<AuthenticatedNvramEntry> = Vec::<AuthenticatedNvramEntry>::new();
    let mut off: usize = VARIABLE_STORE_HEADER_SIZE;
    while off + AUTH_VARIABLE_HEADER_SIZE <= declared_size {
        let start_id: u16 = u16::from_le_bytes([raw[off], raw[off + 1]]);
        if start_id != VARIABLE_DATA_START_ID {
            break;
        }
        let state: u8 = raw[off + 2];
        let attributes: u32 =
            u32::from_le_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]);
        let mut timestamp: [u8; 16] = [0u8; 16];
        timestamp.copy_from_slice(&raw[off + 16..off + 32]);
        let name_size: usize =
            u32::from_le_bytes([raw[off + 36], raw[off + 37], raw[off + 38], raw[off + 39]])
                as usize;
        let data_size: usize =
            u32::from_le_bytes([raw[off + 40], raw[off + 41], raw[off + 42], raw[off + 43]])
                as usize;
        let mut vendor_guid: [u8; 16] = [0u8; 16];
        vendor_guid.copy_from_slice(&raw[off + 44..off + 60]);

        let name_start: usize = off + AUTH_VARIABLE_HEADER_SIZE;
        let data_start: usize = name_start
            .checked_add(name_size)
            .ok_or_else(|| PayloadError::HobError(String::from("NVRAM name overflow")))?;
        let data_end: usize = data_start
            .checked_add(data_size)
            .ok_or_else(|| PayloadError::HobError(String::from("NVRAM data overflow")))?;
        if data_end > declared_size || name_size < 2 || !name_size.is_multiple_of(2) {
            return Err(PayloadError::HobError(String::from(
                "corrupt NVRAM variable entry bounds",
            )));
        }

        if state == VAR_STATE_ADDED {
            let mut u16s: Vec<u16> = Vec::<u16>::with_capacity(name_size / 2);
            let (pairs, _rem): (&[[u8; 2]], &[u8]) = raw[name_start..data_start].as_chunks::<2>();
            for pair in pairs {
                u16s.push(u16::from_le_bytes(*pair));
            }
            if u16s.last() == Some(&0u16) {
                u16s.pop();
            }
            let name: String = String::from_utf16(&u16s).map_err(|_| {
                PayloadError::HobError(String::from("invalid UTF-16LE NVRAM variable name"))
            })?;
            out.push(AuthenticatedNvramEntry {
                name,
                vendor_guid,
                attributes,
                timestamp,
                data: raw[data_start..data_end].to_vec(),
            });
        }

        let next_off: usize = data_end
            .checked_add(3)
            .map(|v: usize| v & !3)
            .ok_or_else(|| PayloadError::HobError(String::from("NVRAM align overflow")))?;
        if next_off <= off {
            break;
        }
        off = next_off;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_pre_seeded_authenticated_nvram_store() {
        let esl: Vec<u8> =
            make_x509_efi_signature_list(GUID_SIDEKERNEL_SIGNATURE_OWNER, b"FAKE_DER_CERT_BYTES")
                .expect("esl");
        let ts: [u8; 16] = encode_efi_timestamp(2026, 12, 31);
        let entries: Vec<AuthenticatedNvramEntry> = vec![
            AuthenticatedNvramEntry {
                name: String::from("db"),
                vendor_guid: GUID_EFI_IMAGE_SECURITY_DATABASE,
                attributes: VAR_ATTR_AUTH_NV_BS_RT,
                timestamp: ts,
                data: esl.clone(),
            },
            AuthenticatedNvramEntry {
                name: String::from("PK"),
                vendor_guid: GUID_EFI_GLOBAL_VARIABLE,
                attributes: VAR_ATTR_AUTH_NV_BS_RT,
                timestamp: ts,
                data: esl,
            },
        ];
        let image: Vec<u8> =
            build_authenticated_nvram_store(0x40000, &entries).expect("build nvram");
        assert_eq!(image.len(), 0x40000);
        let parsed: Vec<AuthenticatedNvramEntry> =
            parse_authenticated_nvram_store(&image).expect("parse nvram");
        assert_eq!(parsed, entries);

        // Verify baseline dbx SHA-256 EFI_SIGNATURE_LIST encoding
        let dbx_esl: Vec<u8> =
            make_sha256_efi_signature_list(GUID_SIDEKERNEL_SIGNATURE_OWNER, &[[0xA5u8; 32]])
                .expect("dbx esl");
        assert_eq!(dbx_esl.len(), 28 + 16 + 32);
        assert_eq!(&dbx_esl[0..16], &GUID_EFI_CERT_SHA256);

        // R23-P2-01: Duplicate (VendorGuid, Name) MUST be rejected!
        let dup_entries: Vec<AuthenticatedNvramEntry> = vec![
            entries[0].clone(),
            AuthenticatedNvramEntry {
                name: String::from("db"),
                vendor_guid: GUID_EFI_IMAGE_SECURITY_DATABASE,
                attributes: VAR_ATTR_AUTH_NV_BS_RT,
                timestamp: ts,
                data: dbx_esl,
            },
        ];
        assert!(build_authenticated_nvram_store(0x40000, &dup_entries).is_err());
    }
}
