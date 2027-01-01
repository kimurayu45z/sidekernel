//! Pure-Rust (`#![forbid(unsafe_code)]`) `"KSTG"` v1 staging file encoder and decoder.
//!
//! Matches `kernel/include/uapi/linux/sidekernel_stage.h::struct sk_stage_file_header`
//! byte-for-byte across x86_64 and i386 (exact 1856-byte header followed by raw blob bytes).
//! Designed to be written to a sealed, `O_RDONLY`-reopened `memfd` (`R27-P2-02`) and passed
//! to `/dev/sidekernel`'s `SK_STAGE` ioctl.

use sidekernel_partition::{MemoryKind, PhysicalRange};

use crate::abi::SK_RAM_KIND_USABLE;
use crate::lifecycle::UapiError;
use crate::mock_kernel::{SK_MAX_STAGED_RANGES, StagedDispatchImage};

/// `"KSTG"` little-endian magic (`0x4754_534B`).
pub const SK_STAGE_FILE_MAGIC: u32 = 0x4754_534B;

/// `"KSTG"` binary format version (`1`).
pub const SK_STAGE_FILE_VERSION: u32 = 1;

/// Maximum number of payload blobs encoded in one `"KSTG"` v1 header.
pub const SK_MAX_STAGE_BLOBS: usize = 32;

/// Maximum single blob byte size accepted by `sidekernel.ko` (256 MiB).
pub const SK_MAX_STAGE_BLOB_LEN: u64 = 256 * 1024 * 1024;

/// Blob flag requesting physical zero-fill + `clflush_cache_range` without reading file bytes.
pub const SK_STAGE_BLOB_FLAG_ZERO_FILL: u32 = 1 << 0;

/// Known blob flags mask.
pub const SK_STAGE_BLOB_FLAGS_KNOWN: u32 = SK_STAGE_BLOB_FLAG_ZERO_FILL;

/// Exact byte size of `struct sk_stage_range_wire`.
pub const SK_STAGE_RANGE_WIRE_SIZE: usize = 24;

/// Exact byte size of `struct sk_stage_manifest_wire` (`48 + 32 * 24 = 816`).
pub const SK_STAGE_MANIFEST_WIRE_SIZE: usize = 48 + SK_MAX_STAGED_RANGES * SK_STAGE_RANGE_WIRE_SIZE;

/// Exact byte size of `struct sk_stage_blob_desc`.
pub const SK_STAGE_BLOB_DESC_SIZE: usize = 32;

/// Exact byte size of `struct sk_stage_file_header` (`16 + 816 + 32 * 32 = 1856`).
pub const SK_STAGE_FILE_HEADER_SIZE: usize =
    16 + SK_STAGE_MANIFEST_WIRE_SIZE + SK_MAX_STAGE_BLOBS * SK_STAGE_BLOB_DESC_SIZE;

/// Single physical memory write or zero-fill operation staged by `SK_STAGE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KstgBlob {
    /// Copy raw `bytes` into physical address `phys_addr` and flush caches.
    Data {
        /// Destination physical address inside leased session RAM.
        phys_addr: u64,
        /// Payload bytes to copy.
        bytes: Vec<u8>,
    },
    /// Zero-fill `byte_len` bytes at `phys_addr` and flush caches (`SK_STAGE_BLOB_FLAG_ZERO_FILL`).
    ZeroFill {
        /// Destination physical address inside leased session RAM.
        phys_addr: u64,
        /// Non-zero byte length to zero-fill.
        byte_len: u64,
    },
}

/// Decoded `"KSTG"` v1 staging file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedKstgFile {
    /// Decoded dispatch manifest (`entry`, `stack_top`, `cr3`, `hob`, and usable staged ranges).
    pub manifest: StagedDispatchImage,
    /// Decoded payload / zero-fill blobs.
    pub blobs: Vec<KstgBlob>,
}

fn covered_by_staged_ranges(ranges: &[PhysicalRange], target_start: u64, target_end: u64) -> bool {
    if target_end <= target_start {
        return false;
    }
    let mut intervals: Vec<(u64, u64)> = ranges
        .iter()
        .filter(|r: &&PhysicalRange| r.kind == MemoryKind::UsableRam)
        .filter_map(|r: &PhysicalRange| {
            let re: u64 = r.checked_end_exclusive()?;
            if r.base < target_end && target_start < re {
                Some((r.base.max(target_start), re.min(target_end)))
            } else {
                None
            }
        })
        .collect();
    intervals.sort_unstable();
    let mut cursor: u64 = target_start;
    for (s, e) in intervals {
        if s > cursor {
            return false;
        }
        cursor = cursor.max(e);
        if cursor >= target_end {
            return true;
        }
    }
    cursor >= target_end
}

fn validate_manifest_for_kstg(manifest: &StagedDispatchImage) -> Result<(), UapiError> {
    if manifest.entry_phys == 0
        || manifest.entry_phys.checked_add(1).is_none()
        || manifest.stack_top_phys < 4096
        || !manifest.stack_top_phys.is_multiple_of(16)
        || manifest.cr3_phys == 0
        || !manifest.cr3_phys.is_multiple_of(4096)
        || manifest.cr3_phys > 0xFFFF_F000
        || manifest.hob_phys == 0
        || !manifest.hob_phys.is_multiple_of(8)
        || manifest.hob_phys.checked_add(64).is_none()
        || manifest.staged_ranges.is_empty()
        || manifest.staged_ranges.len() > SK_MAX_STAGED_RANGES
    {
        return Err(UapiError::OperationFailed(String::from(
            "KSTG manifest has invalid dispatch addresses (note: cr3_phys must be < 4 GiB) or range count",
        )));
    }
    for r in &manifest.staged_ranges {
        r.validate()
            .map_err(|e| UapiError::OperationFailed(e.to_string()))?;
        if r.kind != MemoryKind::UsableRam {
            return Err(UapiError::OperationFailed(String::from(
                "KSTG manifest ranges must have MemoryKind::UsableRam",
            )));
        }
    }
    // R28-P2-01: Match kernel `validate_stage()` and `SimulatedKernelSession` by requiring every
    // dispatch register to lie inside the declared staged usable ranges.
    if !covered_by_staged_ranges(
        &manifest.staged_ranges,
        manifest.entry_phys,
        manifest.entry_phys + 1,
    ) || !covered_by_staged_ranges(
        &manifest.staged_ranges,
        manifest.stack_top_phys - 4096,
        manifest.stack_top_phys,
    ) || !covered_by_staged_ranges(
        &manifest.staged_ranges,
        manifest.cr3_phys,
        manifest.cr3_phys + 4096,
    ) || !covered_by_staged_ranges(
        &manifest.staged_ranges,
        manifest.hob_phys,
        manifest.hob_phys + 64,
    ) {
        return Err(UapiError::OperationFailed(String::from(
            "KSTG dispatch registers (entry/stack/cr3/hob) must lie inside manifest staged_ranges",
        )));
    }
    Ok(())
}

/// Encodes `manifest` and `blobs` into a byte-exact `"KSTG"` v1 staging file ready for `SK_STAGE`.
pub fn encode_kstg_file(
    manifest: &StagedDispatchImage,
    blobs: &[KstgBlob],
) -> Result<Vec<u8>, UapiError> {
    validate_manifest_for_kstg(manifest)?;
    if blobs.len() > SK_MAX_STAGE_BLOBS {
        return Err(UapiError::OperationFailed(format!(
            "KSTG blob count {} exceeds SK_MAX_STAGE_BLOBS ({SK_MAX_STAGE_BLOBS})",
            blobs.len()
        )));
    }

    let mut payload_body: Vec<u8> = Vec::<u8>::new();
    let mut blob_descs: Vec<(u64, u64, u64, u32)> =
        Vec::<(u64, u64, u64, u32)>::with_capacity(blobs.len());

    for blob in blobs {
        match blob {
            KstgBlob::Data { phys_addr, bytes } => {
                let len: u64 = bytes.len() as u64;
                if len == 0 || len > SK_MAX_STAGE_BLOB_LEN || phys_addr.checked_add(len).is_none() {
                    return Err(UapiError::OperationFailed(format!(
                        "invalid KSTG data blob at {phys_addr:#x} (+{len:#x})"
                    )));
                }
                let file_off: u64 = (SK_STAGE_FILE_HEADER_SIZE as u64)
                    .checked_add(payload_body.len() as u64)
                    .ok_or_else(|| {
                        UapiError::OperationFailed(String::from("KSTG file offset overflow"))
                    })?;
                blob_descs.push((*phys_addr, file_off, len, 0u32));
                payload_body.extend_from_slice(bytes);
            }
            KstgBlob::ZeroFill {
                phys_addr,
                byte_len,
            } => {
                if *byte_len == 0
                    || *byte_len > SK_MAX_STAGE_BLOB_LEN
                    || phys_addr.checked_add(*byte_len).is_none()
                {
                    return Err(UapiError::OperationFailed(format!(
                        "invalid KSTG zero-fill blob at {phys_addr:#x} (+{byte_len:#x})"
                    )));
                }
                blob_descs.push((*phys_addr, 0u64, *byte_len, SK_STAGE_BLOB_FLAG_ZERO_FILL));
            }
        }
    }

    let mut out: Vec<u8> = Vec::<u8>::with_capacity(SK_STAGE_FILE_HEADER_SIZE + payload_body.len());

    // Header prefix (16 bytes)
    out.extend_from_slice(&SK_STAGE_FILE_MAGIC.to_le_bytes());
    out.extend_from_slice(&SK_STAGE_FILE_VERSION.to_le_bytes());
    out.extend_from_slice(&(blob_descs.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved

    // `struct sk_stage_manifest_wire` (816 bytes)
    out.extend_from_slice(&manifest.bsp_linux_cpu.to_le_bytes());
    out.extend_from_slice(&manifest.bsp_apic_id.to_le_bytes());
    out.extend_from_slice(&manifest.entry_phys.to_le_bytes());
    out.extend_from_slice(&manifest.stack_top_phys.to_le_bytes());
    out.extend_from_slice(&manifest.cr3_phys.to_le_bytes());
    out.extend_from_slice(&manifest.hob_phys.to_le_bytes());
    out.extend_from_slice(&(manifest.staged_ranges.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // reserved

    for idx in 0..SK_MAX_STAGED_RANGES {
        if let Some(r) = manifest.staged_ranges.get(idx) {
            out.extend_from_slice(&r.base.to_le_bytes());
            out.extend_from_slice(&r.length.to_le_bytes());
            out.extend_from_slice(&SK_RAM_KIND_USABLE.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // reserved
        } else {
            out.extend_from_slice(&[0u8; SK_STAGE_RANGE_WIRE_SIZE]);
        }
    }

    // `blobs[32]` (`32 * 32 = 1024` bytes)
    for idx in 0..SK_MAX_STAGE_BLOBS {
        if let Some(&(phys, foff, blen, flags)) = blob_descs.get(idx) {
            out.extend_from_slice(&phys.to_le_bytes());
            out.extend_from_slice(&foff.to_le_bytes());
            out.extend_from_slice(&blen.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes()); // reserved
        } else {
            out.extend_from_slice(&[0u8; SK_STAGE_BLOB_DESC_SIZE]);
        }
    }

    debug_assert_eq!(out.len(), SK_STAGE_FILE_HEADER_SIZE);
    out.extend_from_slice(&payload_body);
    Ok(out)
}

fn rd_u32(buf: &[u8], off: usize) -> Result<u32, UapiError> {
    let slice: &[u8] = buf
        .get(off..off + 4)
        .ok_or_else(|| UapiError::OperationFailed(format!("KSTG truncated u32 at offset {off}")))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn rd_u64(buf: &[u8], off: usize) -> Result<u64, UapiError> {
    let slice: &[u8] = buf
        .get(off..off + 8)
        .ok_or_else(|| UapiError::OperationFailed(format!("KSTG truncated u64 at offset {off}")))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Decodes and strictly validates a `"KSTG"` v1 staging file.
pub fn decode_kstg_file(raw: &[u8]) -> Result<DecodedKstgFile, UapiError> {
    if raw.len() < SK_STAGE_FILE_HEADER_SIZE {
        return Err(UapiError::OperationFailed(format!(
            "KSTG file length {} < header size {SK_STAGE_FILE_HEADER_SIZE}",
            raw.len()
        )));
    }

    let magic: u32 = rd_u32(raw, 0)?;
    let version: u32 = rd_u32(raw, 4)?;
    let blob_count: usize = rd_u32(raw, 8)? as usize;
    let hdr_reserved: u32 = rd_u32(raw, 12)?;
    if magic != SK_STAGE_FILE_MAGIC
        || version != SK_STAGE_FILE_VERSION
        || hdr_reserved != 0
        || blob_count > SK_MAX_STAGE_BLOBS
    {
        return Err(UapiError::OperationFailed(String::from(
            "invalid KSTG header magic, version, reserved, or blob_count",
        )));
    }

    let bsp_linux_cpu: u32 = rd_u32(raw, 16)?;
    let bsp_apic_id: u32 = rd_u32(raw, 20)?;
    let entry_phys: u64 = rd_u64(raw, 24)?;
    let stack_top_phys: u64 = rd_u64(raw, 32)?;
    let cr3_phys: u64 = rd_u64(raw, 40)?;
    let hob_phys: u64 = rd_u64(raw, 48)?;
    let range_count: usize = rd_u32(raw, 56)? as usize;
    let manifest_reserved: u32 = rd_u32(raw, 60)?;
    if manifest_reserved != 0 || range_count == 0 || range_count > SK_MAX_STAGED_RANGES {
        return Err(UapiError::OperationFailed(String::from(
            "invalid KSTG manifest reserved or range_count",
        )));
    }

    let mut staged_ranges: Vec<PhysicalRange> = Vec::<PhysicalRange>::with_capacity(range_count);
    for idx in 0..range_count {
        let base_off: usize = 64 + idx * SK_STAGE_RANGE_WIRE_SIZE;
        let base: u64 = rd_u64(raw, base_off)?;
        let len: u64 = rd_u64(raw, base_off + 8)?;
        let kind: u32 = rd_u32(raw, base_off + 16)?;
        let rsv: u32 = rd_u32(raw, base_off + 20)?;
        if kind != SK_RAM_KIND_USABLE || rsv != 0 {
            return Err(UapiError::OperationFailed(format!(
                "invalid KSTG staged range {idx} kind={kind} reserved={rsv}"
            )));
        }
        let pr: PhysicalRange = PhysicalRange::new(base, len, MemoryKind::UsableRam)
            .map_err(|e| UapiError::OperationFailed(e.to_string()))?;
        staged_ranges.push(pr);
    }

    let manifest: StagedDispatchImage = StagedDispatchImage {
        bsp_linux_cpu,
        bsp_apic_id,
        entry_phys,
        stack_top_phys,
        cr3_phys,
        hob_phys,
        staged_ranges,
    };
    validate_manifest_for_kstg(&manifest)?;

    let blobs_base: usize = 16 + SK_STAGE_MANIFEST_WIRE_SIZE;
    let mut blobs: Vec<KstgBlob> = Vec::<KstgBlob>::with_capacity(blob_count);
    for idx in 0..blob_count {
        let off: usize = blobs_base + idx * SK_STAGE_BLOB_DESC_SIZE;
        let phys_addr: u64 = rd_u64(raw, off)?;
        let file_offset: u64 = rd_u64(raw, off + 8)?;
        let byte_len: u64 = rd_u64(raw, off + 16)?;
        let flags: u32 = rd_u32(raw, off + 24)?;
        let rsv: u32 = rd_u32(raw, off + 28)?;
        if rsv != 0
            || (flags & !SK_STAGE_BLOB_FLAGS_KNOWN) != 0
            || byte_len == 0
            || byte_len > SK_MAX_STAGE_BLOB_LEN
            || phys_addr.checked_add(byte_len).is_none()
        {
            return Err(UapiError::OperationFailed(format!(
                "invalid KSTG blob descriptor {idx}"
            )));
        }

        if (flags & SK_STAGE_BLOB_FLAG_ZERO_FILL) != 0 {
            if file_offset != 0 {
                return Err(UapiError::OperationFailed(format!(
                    "KSTG zero-fill blob {idx} must have file_offset == 0 (got {file_offset:#x})"
                )));
            }
            blobs.push(KstgBlob::ZeroFill {
                phys_addr,
                byte_len,
            });
        } else {
            let end_off: u64 = file_offset.checked_add(byte_len).ok_or_else(|| {
                UapiError::OperationFailed(String::from("KSTG blob file offset overflow"))
            })?;
            if file_offset < SK_STAGE_FILE_HEADER_SIZE as u64 || end_off > raw.len() as u64 {
                return Err(UapiError::OperationFailed(format!(
                    "KSTG blob {idx} file range [{file_offset:#x}..{end_off:#x}) out of bounds"
                )));
            }
            let start_us: usize = usize::try_from(file_offset).map_err(|_| {
                UapiError::OperationFailed(String::from("KSTG file_offset exceeds usize"))
            })?;
            let end_us: usize = usize::try_from(end_off).map_err(|_| {
                UapiError::OperationFailed(String::from("KSTG blob end exceeds usize"))
            })?;
            blobs.push(KstgBlob::Data {
                phys_addr,
                bytes: raw[start_us..end_us].to_vec(),
            });
        }
    }

    Ok(DecodedKstgFile { manifest, blobs })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> StagedDispatchImage {
        StagedDispatchImage {
            bsp_linux_cpu: 1,
            bsp_apic_id: 1,
            entry_phys: 0x4010_0000,
            stack_top_phys: 0x4021_0000,
            cr3_phys: 0x4005_0000,
            hob_phys: 0x4400_0000,
            staged_ranges: vec![
                PhysicalRange::new(0x4005_0000, 0x0020_0000, MemoryKind::UsableRam)
                    .expect("pt+elf+stack"),
                PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam).expect("hob"),
            ],
        }
    }

    #[test]
    fn kstg_header_constants_match_uapi_c_layout() {
        assert_eq!(SK_STAGE_RANGE_WIRE_SIZE, 24);
        assert_eq!(SK_STAGE_MANIFEST_WIRE_SIZE, 816);
        assert_eq!(SK_STAGE_BLOB_DESC_SIZE, 32);
        assert_eq!(SK_STAGE_FILE_HEADER_SIZE, 1856);
    }

    #[test]
    fn kstg_round_trip_data_and_zero_fill_blobs() {
        let manifest: StagedDispatchImage = sample_manifest();
        let blobs: Vec<KstgBlob> = vec![
            KstgBlob::Data {
                phys_addr: 0x4010_0000,
                bytes: vec![0x90u8, 0xC3, 0x53, 0x4B],
            },
            KstgBlob::ZeroFill {
                phys_addr: 0x7F19_0000,
                byte_len: 4096,
            },
        ];

        let encoded: Vec<u8> = encode_kstg_file(&manifest, &blobs).expect("encode kstg");
        assert_eq!(encoded.len(), SK_STAGE_FILE_HEADER_SIZE + 4);
        assert_eq!(&encoded[0..4], b"KSTG");

        let decoded: DecodedKstgFile = decode_kstg_file(&encoded).expect("decode kstg");
        assert_eq!(decoded.manifest, manifest);
        assert_eq!(decoded.blobs, blobs);
    }

    #[test]
    fn kstg_rejects_cr3_above_4gib_and_nonzero_reserved_padding() {
        let mut bad: StagedDispatchImage = sample_manifest();
        bad.cr3_phys = 0x1_0005_0000;
        assert!(encode_kstg_file(&bad, &[]).is_err());

        let mut encoded: Vec<u8> = encode_kstg_file(&sample_manifest(), &[]).expect("encode");
        encoded[12] = 1; // Corrupt header reserved word
        assert!(decode_kstg_file(&encoded).is_err());

        // R28-P2-01: Dispatch register outside staged_ranges MUST be rejected.
        let mut uncovered: StagedDispatchImage = sample_manifest();
        uncovered.entry_phys = 0x5000_0000;
        assert!(encode_kstg_file(&uncovered, &[]).is_err());
    }
}
