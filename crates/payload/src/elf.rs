//! Pure-Rust x86_64 ELF64 Universal Payload parser validating fixed-address `ET_EXEC`
//! `PT_LOAD` segments (zero runtime relocations), identity-mapped entry semantics,
//! optional 56-byte `.upld_info`, multi-FV `.upld.*` sections (`uefi_fv`, `bds_fv`, ...),
//! and full PI `EFI_FIRMWARE_VOLUME_HEADER` (FFS2/FFS3 GUID, block map, extension header, checksum).

use std::collections::BTreeSet;

use sidekernel_partition::{MemoryKind, PartitionPlan, PhysicalRange, validate_disjoint_ranges};
use thiserror::Error;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PF_X: u32 = 1;
const SHT_PROGBITS: u32 = 1;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_DYNAMIC: u32 = 6;
const SHT_REL: u32 = 9;
const SHT_RELR: u32 = 19;

/// Maximum exclusive canonical 4-level identity-mapped address (`1 << 47`, low canonical half).
pub const MAX_CANONICAL_4LEVEL_IDENTITY: u64 = 1u64 << 47;

/// PI 1.10 `EFI_FIRMWARE_FILE_SYSTEM2_GUID` (`8C8CE578-8A3D-4F1C-9935-896185C32DD3`).
pub const EFI_FIRMWARE_FILE_SYSTEM2_GUID: [u8; 16] = [
    0x78, 0xE5, 0x8C, 0x8C, 0x3D, 0x8A, 0x1C, 0x4F, 0x99, 0x35, 0x89, 0x61, 0x85, 0xC3, 0x2D, 0xD3,
];

/// PI 1.10 `EFI_FIRMWARE_FILE_SYSTEM3_GUID` (`5473C07A-3DCB-4DCA-BD6F-1E9689E7349A`).
pub const EFI_FIRMWARE_FILE_SYSTEM3_GUID: [u8; 16] = [
    0x7A, 0xC0, 0x73, 0x54, 0xCB, 0x3D, 0xCA, 0x4D, 0xBD, 0x6F, 0x1E, 0x96, 0x89, 0xE7, 0x34, 0x9A,
];

/// Packed size of upstream `UNIVERSAL_PAYLOAD_INFO_HEADER` (`.upld_info` section).
pub const UNIVERSAL_PAYLOAD_INFO_HEADER_SIZE: usize = 56;

const KNOWN_FV_IDS: [&str; 4] = ["uefi_fv", "bds_fv", "sec_fv", "network_fv"];

/// Validation failures when parsing or placing an ELF Universal Payload or PI HOB list.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PayloadError {
    /// ELF header, program headers, or section table were truncated or invalid.
    #[error("malformed ELF64 payload: {0}")]
    MalformedElf(String),

    /// ELF segment overlaps another segment or falls outside approved partition RAM.
    #[error("ELF segment [{base:#x}..{end:#x}) violates partition memory bounds: {reason}")]
    SegmentOutOfBounds {
        /// Segment physical start.
        base: u64,
        /// Segment exclusive end.
        end: u64,
        /// Reason.
        reason: String,
    },

    /// Entry point does not reside inside initialized executable bytes of a `PT_LOAD` segment.
    #[error("ELF entry point {entry:#x} is not inside initialized executable PT_LOAD bytes")]
    EntryNotExecutable {
        /// Unverified entry address.
        entry: u64,
    },

    /// Missing, duplicate, or invalid `.upld.*` firmware volume or `_FVH` header.
    #[error("invalid embedded firmware volume: {0}")]
    InvalidFirmwareVolume(String),

    /// HOB serialization, workspace selection, placement, or alignment invariant failed.
    #[error("HOB build error: {0}")]
    HobError(String),
}

/// Validated loadable ELF64 segment (`PT_LOAD`) with zero-initialized BSS tail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfLoadSegment {
    /// Physical (and identity-mapped virtual) load address.
    pub phys_addr: u64,
    /// Offset in source ELF image (`p_offset`).
    pub file_offset: u64,
    /// Initialized bytes copied from file (`p_filesz`).
    pub file_size: u64,
    /// Total memory footprint (`p_memsz >= p_filesz`); tail is zeroed as BSS.
    pub mem_size: u64,
    /// Segment permission flags (`PF_X`, `PF_W`, `PF_R`).
    pub flags: u32,
}

impl ElfLoadSegment {
    /// Bytes to zero-fill after copying `file_size` bytes.
    pub fn bss_size(&self) -> u64 {
        self.mem_size.saturating_sub(self.file_size)
    }

    /// Returns this segment's full memory footprint as a `PhysicalRange`.
    pub fn as_physical_range(&self) -> Result<PhysicalRange, PayloadError> {
        PhysicalRange::new(self.phys_addr, self.mem_size, MemoryKind::UsableRam)
            .map_err(|e| PayloadError::MalformedElf(e.to_string()))
    }
}

/// Validated `.upld.<identifier>` embedded firmware volume located in ELF section headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedFirmwareVolume {
    /// 16-byte NUL-padded Universal Payload Extra Data identifier (e.g. `b"uefi_fv\0..."`, `b"bds_fv\0..."`).
    pub identifier: [u8; 16],
    /// Offset of the firmware volume bytes inside the source ELF image (`sh_offset`).
    pub file_offset: u64,
    /// Exact byte length of the section (verified equal to `_FVH.FvLength` and block map sum).
    pub fv_length: u64,
    /// Validated PI FV header length (`HeaderLength >= 72`).
    pub header_length: u16,
    /// Minimum physical alignment required by `EFI_FVB2_ALIGNMENT` (at least 4 KiB).
    pub required_alignment: u64,
}

impl EmbeddedFirmwareVolume {
    /// Returns the NUL-trimmed identifier string (e.g. `"uefi_fv"`).
    pub fn identifier_str(&self) -> &str {
        let nul: usize = self
            .identifier
            .iter()
            .position(|b: &u8| *b == 0)
            .unwrap_or(self.identifier.len());
        std::str::from_utf8(&self.identifier[..nul]).unwrap_or("")
    }
}

/// Validated x86_64 ELF Universal Payload ready for staging into partition RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedElfPayload {
    /// Verified identity-mapped physical 64-bit entry point (`_ModuleEntryPoint`).
    pub entry_phys: u64,
    /// Validated disjoint `PT_LOAD` segments contained strictly inside `plan.ram`.
    pub segments: Vec<ElfLoadSegment>,
    /// Ordered embedded firmware volumes extracted from `.upld.*` sections (`uefi_fv` guaranteed first).
    pub firmware_volumes: Vec<EmbeddedFirmwareVolume>,
    /// Whether a specification-valid 56-byte `.upld_info` (`"PLDH"`) section was present.
    pub has_upld_info: bool,
}

impl ValidatedElfPayload {
    /// Returns the primary `uefi_fv` firmware volume (always index 0).
    pub fn uefi_fv(&self) -> &EmbeddedFirmwareVolume {
        &self.firmware_volumes[0]
    }

    /// Looks up an embedded firmware volume by identifier (e.g., `"bds_fv"`).
    pub fn find_fv(&self, id: &str) -> Option<&EmbeddedFirmwareVolume> {
        self.firmware_volumes
            .iter()
            .find(|fv: &&EmbeddedFirmwareVolume| fv.identifier_str() == id)
    }
}

/// Parses and validates a fixed-address x86_64 ELF64 Universal Payload (`ET_EXEC`, zero runtime
/// relocations, identity-mapped `PT_LOAD` segments) and all embedded `.upld.*` firmware volumes.
pub fn validate_elf64_payload(
    image: &[u8],
    plan: &PartitionPlan,
) -> Result<ValidatedElfPayload, PayloadError> {
    if image.len() < 64 {
        return Err(PayloadError::MalformedElf(String::from(
            "image shorter than 64-byte ELF64 header",
        )));
    }
    if image[0..4] != ELF_MAGIC {
        return Err(PayloadError::MalformedElf(String::from("bad ELF magic")));
    }
    if image[4] != ELFCLASS64 || image[5] != ELFDATA2LSB || image[6] != EV_CURRENT {
        return Err(PayloadError::MalformedElf(String::from(
            "payload must be 64-bit little-endian ELF version 1",
        )));
    }
    let e_type: u16 = read_u16_le(image, 16)?;
    if e_type != ET_EXEC {
        return Err(PayloadError::MalformedElf(format!(
            "SideKernel fixed-address loader requires ET_EXEC (2), got e_type={e_type} (use SideKernel non-PIE linker profile instead of stock ET_DYN)"
        )));
    }
    let e_machine: u16 = read_u16_le(image, 18)?;
    if e_machine != EM_X86_64 {
        return Err(PayloadError::MalformedElf(format!(
            "unsupported e_machine {e_machine} (expected EM_X86_64 = 62)"
        )));
    }
    let e_version: u32 = read_u32_le(image, 20)?;
    if e_version != 1 {
        return Err(PayloadError::MalformedElf(format!(
            "unsupported e_version {e_version}"
        )));
    }

    let entry_phys: u64 = read_u64_le(image, 24)?;
    let e_phoff: u64 = read_u64_le(image, 32)?;
    let e_shoff: u64 = read_u64_le(image, 40)?;
    let e_ehsize: u16 = read_u16_le(image, 52)?;
    let e_phentsize: u16 = read_u16_le(image, 54)?;
    let e_phnum: u16 = read_u16_le(image, 56)?;
    let e_shentsize: u16 = read_u16_le(image, 58)?;
    let e_shnum: u16 = read_u16_le(image, 60)?;
    let e_shstrndx: u16 = read_u16_le(image, 62)?;

    if e_ehsize != 64 {
        return Err(PayloadError::MalformedElf(format!(
            "unexpected e_ehsize {e_ehsize} (expected 64)"
        )));
    }
    if e_phentsize != 56 || e_phnum == 0 {
        return Err(PayloadError::MalformedElf(format!(
            "invalid program headers: entsize={e_phentsize}, phnum={e_phnum}"
        )));
    }
    let ph_end: u64 = e_phoff
        .checked_add(u64::from(e_phentsize) * u64::from(e_phnum))
        .ok_or_else(|| PayloadError::MalformedElf(String::from("phoff overflow")))?;
    if ph_end > image.len() as u64 {
        return Err(PayloadError::MalformedElf(String::from(
            "program header table extends beyond image length",
        )));
    }

    let mut segments: Vec<ElfLoadSegment> = Vec::<ElfLoadSegment>::new();
    let mut phys_ranges: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
    let mut entry_executable: bool = false;

    for idx in 0..u64::from(e_phnum) {
        let off: usize = (e_phoff + idx * 56) as usize;
        let p_type: u32 = read_u32_le(image, off)?;
        if p_type == PT_DYNAMIC || p_type == PT_INTERP {
            return Err(PayloadError::MalformedElf(String::from(
                "PT_DYNAMIC and PT_INTERP segments forbidden in fixed-address ET_EXEC Universal Payload",
            )));
        }
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags: u32 = read_u32_le(image, off + 4)?;
        let p_offset: u64 = read_u64_le(image, off + 8)?;
        let p_vaddr: u64 = read_u64_le(image, off + 16)?;
        let p_paddr: u64 = read_u64_le(image, off + 24)?;
        let p_filesz: u64 = read_u64_le(image, off + 32)?;
        let p_memsz: u64 = read_u64_le(image, off + 40)?;
        let p_align: u64 = read_u64_le(image, off + 48)?;

        if p_vaddr != p_paddr {
            return Err(PayloadError::MalformedElf(format!(
                "PT_LOAD[{idx}] requires identity mapping (p_vaddr={p_vaddr:#x} != p_paddr={p_paddr:#x})"
            )));
        }
        if p_align > 1 {
            if !p_align.is_power_of_two() {
                return Err(PayloadError::MalformedElf(format!(
                    "PT_LOAD[{idx}] p_align {p_align:#x} is not a power of two"
                )));
            }
            if (p_vaddr % p_align) != (p_offset % p_align) {
                return Err(PayloadError::MalformedElf(format!(
                    "PT_LOAD[{idx}] violates ELF congruence p_vaddr % p_align == p_offset % p_align"
                )));
            }
        }
        if p_memsz == 0 || p_filesz > p_memsz {
            return Err(PayloadError::MalformedElf(format!(
                "PT_LOAD[{idx}] invalid sizes filesz={p_filesz}, memsz={p_memsz}"
            )));
        }
        let file_end: u64 = p_offset.checked_add(p_filesz).ok_or_else(|| {
            PayloadError::MalformedElf(String::from("p_offset + p_filesz overflow"))
        })?;
        if file_end > image.len() as u64 {
            return Err(PayloadError::MalformedElf(format!(
                "PT_LOAD[{idx}] file slice exceeds image length"
            )));
        }

        let seg_range: PhysicalRange = PhysicalRange::new(p_paddr, p_memsz, MemoryKind::UsableRam)
            .map_err(|e| PayloadError::MalformedElf(e.to_string()))?;
        let seg_end: u64 = seg_range
            .checked_end_exclusive()
            .ok_or_else(|| PayloadError::MalformedElf(String::from("segment end overflow")))?;
        if seg_end > MAX_CANONICAL_4LEVEL_IDENTITY {
            return Err(PayloadError::SegmentOutOfBounds {
                base: seg_range.base,
                end: seg_end,
                reason: String::from(
                    "segment exceeds 4-level canonical identity-map ceiling (0x0000_8000_0000_0000)",
                ),
            });
        }
        let in_partition_ram: bool = plan
            .ram
            .iter()
            .any(|ram_region: &PhysicalRange| ram_region.contains_range(seg_range));
        if !in_partition_ram {
            return Err(PayloadError::SegmentOutOfBounds {
                base: seg_range.base,
                end: seg_range.end_exclusive(),
                reason: String::from("segment falls outside approved PartitionPlan::ram"),
            });
        }

        // Entry point must lie within initialized executable bytes (`p_filesz`, NOT zeroed BSS).
        let init_end: u64 = p_paddr.checked_add(p_filesz).ok_or_else(|| {
            PayloadError::MalformedElf(String::from("p_paddr + p_filesz overflow"))
        })?;
        if (p_flags & PF_X) != 0 && entry_phys >= p_paddr && entry_phys < init_end {
            entry_executable = true;
        }

        phys_ranges.push(seg_range);
        segments.push(ElfLoadSegment {
            phys_addr: p_paddr,
            file_offset: p_offset,
            file_size: p_filesz,
            mem_size: p_memsz,
            flags: p_flags,
        });
    }

    if segments.is_empty() {
        return Err(PayloadError::MalformedElf(String::from(
            "ELF contains no PT_LOAD segments",
        )));
    }
    validate_disjoint_ranges(&phys_ranges)
        .map_err(|e| PayloadError::MalformedElf(e.to_string()))?;
    if !entry_executable {
        return Err(PayloadError::EntryNotExecutable { entry: entry_phys });
    }

    // Parse ELF64 section headers: reject runtime relocation sections, validate `.upld_info`,
    // and extract all `.upld.*` firmware volumes (`uefi_fv` ordered first).
    let (firmware_volumes, has_upld_info): (Vec<EmbeddedFirmwareVolume>, bool) =
        parse_embedded_sections(image, e_shoff, e_shentsize, e_shnum, e_shstrndx)?;

    Ok(ValidatedElfPayload {
        entry_phys,
        segments,
        firmware_volumes,
        has_upld_info,
    })
}

fn parse_embedded_sections(
    image: &[u8],
    e_shoff: u64,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
) -> Result<(Vec<EmbeddedFirmwareVolume>, bool), PayloadError> {
    if e_shoff == 0 || e_shentsize != 64 || e_shnum == 0 || e_shstrndx >= e_shnum {
        return Err(PayloadError::InvalidFirmwareVolume(String::from(
            "missing or invalid ELF64 section header table",
        )));
    }
    let sh_table_end: u64 = e_shoff
        .checked_add(u64::from(e_shentsize) * u64::from(e_shnum))
        .ok_or_else(|| PayloadError::InvalidFirmwareVolume(String::from("shoff overflow")))?;
    if sh_table_end > image.len() as u64 {
        return Err(PayloadError::InvalidFirmwareVolume(String::from(
            "section header table extends beyond image length",
        )));
    }

    let strtab_hdr_off: usize = (e_shoff + u64::from(e_shstrndx) * 64) as usize;
    let strtab_type: u32 = read_u32_le(image, strtab_hdr_off + 4)?;
    let strtab_off: u64 = read_u64_le(image, strtab_hdr_off + 24)?;
    let strtab_size: u64 = read_u64_le(image, strtab_hdr_off + 32)?;
    if strtab_type != SHT_STRTAB || strtab_size == 0 {
        return Err(PayloadError::InvalidFirmwareVolume(String::from(
            "invalid .shstrtab section type or empty size",
        )));
    }
    let strtab_end: u64 = strtab_off
        .checked_add(strtab_size)
        .ok_or_else(|| PayloadError::InvalidFirmwareVolume(String::from("shstrtab overflow")))?;
    if strtab_end > image.len() as u64 {
        return Err(PayloadError::InvalidFirmwareVolume(String::from(
            ".shstrtab extends beyond image length",
        )));
    }
    let strtab: &[u8] = &image[strtab_off as usize..strtab_end as usize];

    let mut seen_fv_ids: BTreeSet<String> = BTreeSet::<String>::new();
    let mut fvs: Vec<EmbeddedFirmwareVolume> = Vec::<EmbeddedFirmwareVolume>::new();
    let mut has_upld_info: bool = false;

    for idx in 0..u64::from(e_shnum) {
        let off: usize = (e_shoff + idx * 64) as usize;
        let sh_name: u32 = read_u32_le(image, off)?;
        let sh_type: u32 = read_u32_le(image, off + 4)?;
        let sh_offset: u64 = read_u64_le(image, off + 24)?;
        let sh_size: u64 = read_u64_le(image, off + 32)?;

        if matches!(sh_type, SHT_REL | SHT_RELA | SHT_RELR | SHT_DYNAMIC) {
            return Err(PayloadError::MalformedElf(format!(
                "outstanding runtime relocation/dynamic section (sh_type={sh_type}) forbidden in fixed-address ET_EXEC payload"
            )));
        }

        let name: &str = read_cstr(strtab, sh_name as usize)?;
        if name == ".upld_info" {
            if has_upld_info {
                return Err(PayloadError::MalformedElf(String::from(
                    "duplicate .upld_info section",
                )));
            }
            if sh_type != SHT_PROGBITS {
                return Err(PayloadError::MalformedElf(format!(
                    ".upld_info must have SHT_PROGBITS, got sh_type={sh_type}"
                )));
            }
            if sh_size != UNIVERSAL_PAYLOAD_INFO_HEADER_SIZE as u64 {
                return Err(PayloadError::MalformedElf(format!(
                    ".upld_info must be {UNIVERSAL_PAYLOAD_INFO_HEADER_SIZE} bytes (packed UNIVERSAL_PAYLOAD_INFO_HEADER), got {sh_size}"
                )));
            }
            let info_end: u64 = sh_offset
                .checked_add(sh_size)
                .ok_or_else(|| PayloadError::MalformedElf(String::from(".upld_info overflow")))?;
            if info_end > image.len() as u64 {
                return Err(PayloadError::MalformedElf(String::from(
                    ".upld_info extends beyond image length",
                )));
            }
            let info_bytes: &[u8] = &image[sh_offset as usize..info_end as usize];
            if &info_bytes[0..4] != b"PLDH"
                || read_u32_le(info_bytes, 4)? != UNIVERSAL_PAYLOAD_INFO_HEADER_SIZE as u32
            {
                return Err(PayloadError::MalformedElf(String::from(
                    ".upld_info missing PLDH identifier or HeaderLength != 56",
                )));
            }
            has_upld_info = true;
            continue;
        }

        if let Some(suffix) = name.strip_prefix(".upld.") {
            if !KNOWN_FV_IDS.contains(&suffix) {
                return Err(PayloadError::InvalidFirmwareVolume(format!(
                    "unrecognized .upld.* section '{name}'"
                )));
            }
            if !seen_fv_ids.insert(String::from(suffix)) {
                return Err(PayloadError::InvalidFirmwareVolume(format!(
                    "duplicate {name} section"
                )));
            }
            if sh_type != SHT_PROGBITS {
                return Err(PayloadError::InvalidFirmwareVolume(format!(
                    "{name} must be SHT_PROGBITS (1), got {sh_type}"
                )));
            }
            let fv_end: u64 = sh_offset.checked_add(sh_size).ok_or_else(|| {
                PayloadError::InvalidFirmwareVolume(format!("{name} offset overflow"))
            })?;
            if fv_end > image.len() as u64 {
                return Err(PayloadError::InvalidFirmwareVolume(format!(
                    "{name} extends beyond image length"
                )));
            }
            let fv_bytes: &[u8] = &image[sh_offset as usize..fv_end as usize];
            let (header_length, required_alignment): (u16, u64) =
                validate_pi_fv_header(fv_bytes, sh_size)?;
            let mut identifier: [u8; 16] = [0u8; 16];
            identifier[..suffix.len()].copy_from_slice(suffix.as_bytes());
            fvs.push(EmbeddedFirmwareVolume {
                identifier,
                file_offset: sh_offset,
                fv_length: sh_size,
                header_length,
                required_alignment,
            });
        }
    }

    // Require `uefi_fv` and guarantee it sits at index 0.
    let uefi_pos: usize = fvs
        .iter()
        .position(|fv: &EmbeddedFirmwareVolume| fv.identifier_str() == "uefi_fv")
        .ok_or_else(|| {
            PayloadError::InvalidFirmwareVolume(String::from(
                "missing required .upld.uefi_fv section in Universal Payload ELF",
            ))
        })?;
    if uefi_pos != 0 {
        fvs.swap(0, uefi_pos);
    }

    Ok((fvs, has_upld_info))
}

/// Validates a PI 1.10 `EFI_FIRMWARE_VOLUME_HEADER`:
/// - Minimum 72-byte header (56-byte base + >= 1 block-map entry + `(0,0)` terminator)
/// - Supported FFS2 or FFS3 `FileSystemGuid` at offset 16..32
/// - Exact `FvLength == section_size`, `_FVH` signature, revision 2
/// - Complete block map summing to `FvLength` with `(0,0)` terminator
/// - Bounded optional extension header (`ExtHeaderOffset`)
/// - Exact 16-bit header checksum summing to `0 mod 65536`
fn validate_pi_fv_header(fv: &[u8], section_size: u64) -> Result<(u16, u64), PayloadError> {
    if fv.len() < 72 {
        return Err(PayloadError::InvalidFirmwareVolume(String::from(
            "FV shorter than minimum 72-byte header + block map terminator",
        )));
    }
    let fs_guid: &[u8] = &fv[16..32];
    if fs_guid != EFI_FIRMWARE_FILE_SYSTEM2_GUID && fs_guid != EFI_FIRMWARE_FILE_SYSTEM3_GUID {
        return Err(PayloadError::InvalidFirmwareVolume(String::from(
            "FV FileSystemGuid must be EFI_FIRMWARE_FILE_SYSTEM2_GUID or EFI_FIRMWARE_FILE_SYSTEM3_GUID",
        )));
    }
    let fv_length: u64 = read_u64_le(fv, 32)?;
    if fv_length != section_size {
        return Err(PayloadError::InvalidFirmwareVolume(format!(
            "FV header FvLength ({fv_length:#x}) != ELF section size ({section_size:#x})"
        )));
    }
    if &fv[40..44] != b"_FVH" {
        return Err(PayloadError::InvalidFirmwareVolume(String::from(
            "missing _FVH signature at FV offset 40",
        )));
    }
    let attributes: u32 = read_u32_le(fv, 44)?;
    let align_exp: u32 = (attributes >> 16) & 0x1F;
    if align_exp > 24 {
        return Err(PayloadError::InvalidFirmwareVolume(format!(
            "unsupported EFI_FVB2_ALIGNMENT exponent {align_exp} (> 24)"
        )));
    }
    let required_alignment: u64 = (1u64 << align_exp).max(4096);
    let header_length: u16 = read_u16_le(fv, 48)?;
    let ext_header_offset: u16 = read_u16_le(fv, 52)?;
    let revision: u8 = fv[55];
    if revision != 2 {
        return Err(PayloadError::InvalidFirmwareVolume(format!(
            "unsupported FV header revision {revision} (expected 2)"
        )));
    }
    if header_length < 72
        || !(usize::from(header_length) - 56).is_multiple_of(8)
        || usize::from(header_length) > fv.len()
    {
        return Err(PayloadError::InvalidFirmwareVolume(format!(
            "invalid FV HeaderLength {header_length} (must be >= 72, 56 + 8*k, and <= FvLength)"
        )));
    }

    // Verify 16-bit header checksum sums to 0 mod 65536 across [0..header_length).
    let mut sum: u16 = 0;
    let mut pos: usize = 0;
    while pos < usize::from(header_length) {
        let word: u16 = u16::from_le_bytes([fv[pos], fv[pos + 1]]);
        sum = sum.wrapping_add(word);
        pos += 2;
    }
    if sum != 0 {
        return Err(PayloadError::InvalidFirmwareVolume(format!(
            "FV header 16-bit checksum invalid (sum={sum:#06x})"
        )));
    }

    // Walk block map starting at offset 56; require `(0, 0)` terminator and exact sum == fv_length.
    let mut map_pos: usize = 56;
    let mut total_bytes: u64 = 0;
    let mut saw_terminator: bool = false;
    while map_pos + 8 <= usize::from(header_length) {
        let num_blocks: u32 = read_u32_le(fv, map_pos)?;
        let block_len: u32 = read_u32_le(fv, map_pos + 4)?;
        map_pos += 8;
        if num_blocks == 0 && block_len == 0 {
            saw_terminator = true;
            break;
        }
        if num_blocks == 0 || block_len == 0 {
            return Err(PayloadError::InvalidFirmwareVolume(String::from(
                "FV block map contains degenerate zero count or zero length entry",
            )));
        }
        let span: u64 = u64::from(num_blocks)
            .checked_mul(u64::from(block_len))
            .ok_or_else(|| {
                PayloadError::InvalidFirmwareVolume(String::from(
                    "FV block map multiplication overflow",
                ))
            })?;
        total_bytes = total_bytes.checked_add(span).ok_or_else(|| {
            PayloadError::InvalidFirmwareVolume(String::from("FV block map sum overflow"))
        })?;
    }
    if !saw_terminator {
        return Err(PayloadError::InvalidFirmwareVolume(String::from(
            "FV block map missing (0,0) terminator within HeaderLength",
        )));
    }
    if total_bytes != fv_length {
        return Err(PayloadError::InvalidFirmwareVolume(format!(
            "FV block map total ({total_bytes:#x}) != FvLength ({fv_length:#x})"
        )));
    }

    // Validate optional extension header bounds if `ExtHeaderOffset != 0`.
    if ext_header_offset != 0 {
        let ext_off: usize = usize::from(ext_header_offset);
        if ext_off < usize::from(header_length) || ext_off + 20 > fv.len() {
            return Err(PayloadError::InvalidFirmwareVolume(format!(
                "FV ExtHeaderOffset {ext_off:#x} out of bounds"
            )));
        }
        let ext_size: u32 = read_u32_le(fv, ext_off + 16)?;
        if ext_size < 20
            || (ext_off as u64)
                .checked_add(u64::from(ext_size))
                .is_none_or(|e: u64| e > fv_length)
        {
            return Err(PayloadError::InvalidFirmwareVolume(format!(
                "FV ExtHeaderSize {ext_size:#x} invalid or exceeds FvLength"
            )));
        }
    }

    Ok((header_length, required_alignment))
}

/// Builds a shared, specification-valid synthetic x64 Universal Payload ELF64 image for pure-software
/// tests: fixed-address `ET_EXEC`, 56-byte `.upld_info` (`"PLDH"`), `.upld.uefi_fv`, and optional
/// `.upld.bds_fv`, each carrying a valid FFS2 GUID, valid block map + `(0,0)` terminator, and valid
/// 16-bit header checksum.
pub fn build_spec_valid_universal_payload_elf(
    entry_phys: u64,
    uefi_fv_size: usize,
    bds_fv_size: Option<usize>,
) -> Vec<u8> {
    let make_fv = |size: usize| -> Vec<u8> {
        assert!(size >= 4096 && size.is_multiple_of(4096));
        let mut fv: Vec<u8> = vec![0xFFu8; size];
        fv[0..16].fill(0); // ZeroVector.
        fv[16..32].copy_from_slice(&EFI_FIRMWARE_FILE_SYSTEM2_GUID);
        fv[32..40].copy_from_slice(&(size as u64).to_le_bytes()); // FvLength.
        fv[40..44].copy_from_slice(b"_FVH"); // Signature.
        // Attributes: EFI_FVB2_ALIGNMENT_4K (12 << 16 = 0x000C_0000) | basic read/write/sticky.
        fv[44..48].copy_from_slice(&0x000C_FEFFu32.to_le_bytes()); // Attributes.
        fv[48..50].copy_from_slice(&72u16.to_le_bytes()); // HeaderLength = 72.
        fv[50..52].copy_from_slice(&0u16.to_le_bytes()); // Checksum placeholder.
        fv[52..54].copy_from_slice(&0u16.to_le_bytes()); // ExtHeaderOffset = 0.
        fv[54] = 0u8; // Reserved.
        fv[55] = 2u8; // Revision = EFI_FVH_REVISION (2).
        // BlockMap[0]: (size / 4096 blocks of 4096 bytes).
        let num_blocks: u32 = (size / 4096) as u32;
        fv[56..60].copy_from_slice(&num_blocks.to_le_bytes());
        fv[60..64].copy_from_slice(&4096u32.to_le_bytes());
        // BlockMap[1]: (0, 0) terminator.
        fv[64..72].fill(0);
        // Compute 16-bit header checksum over [0..72).
        let mut sum: u16 = 0;
        let mut i: usize = 0;
        while i < 72 {
            if i != 50 {
                sum = sum.wrapping_add(u16::from_le_bytes([fv[i], fv[i + 1]]));
            }
            i += 2;
        }
        let csum: u16 = 0u16.wrapping_sub(sum);
        fv[50..52].copy_from_slice(&csum.to_le_bytes());
        fv
    };

    let uefi_fv: Vec<u8> = make_fv(uefi_fv_size);
    let bds_fv: Option<Vec<u8>> = bds_fv_size.map(make_fv);

    // Exact 56-byte packed `UNIVERSAL_PAYLOAD_INFO_HEADER`.
    let mut upld_info: [u8; UNIVERSAL_PAYLOAD_INFO_HEADER_SIZE] =
        [0u8; UNIVERSAL_PAYLOAD_INFO_HEADER_SIZE];
    upld_info[0..4].copy_from_slice(b"PLDH");
    upld_info[4..8].copy_from_slice(&(UNIVERSAL_PAYLOAD_INFO_HEADER_SIZE as u32).to_le_bytes());
    upld_info[8..10].copy_from_slice(&0x0070u16.to_le_bytes()); // SpecRevision 0.7.
    upld_info[12..16].copy_from_slice(&1u32.to_le_bytes()); // Revision.
    upld_info[24..34].copy_from_slice(b"SideKernel"); // ProducerId[16].
    upld_info[40..47].copy_from_slice(b"UefiPld"); // ImageId[16].

    let shstrtab: &[u8] = b"\0.shstrtab\0.text\0.upld_info\0.upld.uefi_fv\0.upld.bds_fv\0";
    // Offsets into shstrtab:
    // 1 = ".shstrtab", 11 = ".text", 17 = ".upld_info", 28 = ".upld.uefi_fv", 42 = ".upld.bds_fv"

    let ph_off: usize = 64;
    let text_off: usize = 4096; // Page-aligned so ELF congruence holds for 4 KiB p_align!
    let text_len: usize = 256;
    let info_off: usize = text_off + text_len;
    let uefi_fv_off: usize = info_off + upld_info.len();
    let bds_fv_off: usize = uefi_fv_off + uefi_fv.len();
    let after_fvs: usize = bds_fv_off + bds_fv.as_ref().map_or(0, Vec::len);
    let str_off: usize = after_fvs;
    let sh_off: usize = (str_off + shstrtab.len() + 7) & !7;
    let sh_count: usize = if bds_fv.is_some() { 6 } else { 5 };
    let total_len: usize = sh_off + sh_count * 64;

    let mut elf: Vec<u8> = vec![0u8; total_len];
    elf[0..4].copy_from_slice(&ELF_MAGIC);
    elf[4] = ELFCLASS64;
    elf[5] = ELFDATA2LSB;
    elf[6] = EV_CURRENT;
    elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&entry_phys.to_le_bytes());
    elf[32..40].copy_from_slice(&(ph_off as u64).to_le_bytes());
    elf[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[58..60].copy_from_slice(&64u16.to_le_bytes());
    elf[60..62].copy_from_slice(&(sh_count as u16).to_le_bytes());
    elf[62..64].copy_from_slice(&1u16.to_le_bytes());

    // PT_LOAD covering .text (PF_R | PF_X = 5, p_align = 4096).
    elf[ph_off..ph_off + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[ph_off + 4..ph_off + 8].copy_from_slice(&5u32.to_le_bytes());
    elf[ph_off + 8..ph_off + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
    elf[ph_off + 16..ph_off + 24].copy_from_slice(&entry_phys.to_le_bytes());
    elf[ph_off + 24..ph_off + 32].copy_from_slice(&entry_phys.to_le_bytes());
    elf[ph_off + 32..ph_off + 40].copy_from_slice(&(text_len as u64).to_le_bytes());
    elf[ph_off + 40..ph_off + 48].copy_from_slice(&4096u64.to_le_bytes());
    elf[ph_off + 48..ph_off + 56].copy_from_slice(&4096u64.to_le_bytes());

    // Populate `.text` with valid x86_64 machine code (`nop ... ret`) and mark `SHF_ALLOC | SHF_EXECINSTR`.
    elf[text_off..text_off + text_len].fill(0x90);
    elf[text_off + text_len - 1] = 0xC3;
    elf[info_off..info_off + upld_info.len()].copy_from_slice(&upld_info);
    elf[uefi_fv_off..uefi_fv_off + uefi_fv.len()].copy_from_slice(&uefi_fv);
    if let Some(ref bds) = bds_fv {
        elf[bds_fv_off..bds_fv_off + bds.len()].copy_from_slice(bds);
    }
    elf[str_off..str_off + shstrtab.len()].copy_from_slice(shstrtab);

    let write_shdr = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      sh_type: u32,
                      sh_flags: u64,
                      sh_addr: u64,
                      off: usize,
                      size: usize| {
        let s: usize = sh_off + idx * 64;
        buf[s..s + 4].copy_from_slice(&name.to_le_bytes());
        buf[s + 4..s + 8].copy_from_slice(&sh_type.to_le_bytes());
        buf[s + 8..s + 16].copy_from_slice(&sh_flags.to_le_bytes());
        buf[s + 16..s + 24].copy_from_slice(&sh_addr.to_le_bytes());
        buf[s + 24..s + 32].copy_from_slice(&(off as u64).to_le_bytes());
        buf[s + 32..s + 40].copy_from_slice(&(size as u64).to_le_bytes());
    };

    write_shdr(&mut elf, 1, 1, SHT_STRTAB, 0, 0, str_off, shstrtab.len());
    write_shdr(
        &mut elf,
        2,
        11,
        SHT_PROGBITS,
        0x6,
        entry_phys,
        text_off,
        text_len,
    );
    write_shdr(
        &mut elf,
        3,
        17,
        SHT_PROGBITS,
        0,
        0,
        info_off,
        upld_info.len(),
    );
    write_shdr(
        &mut elf,
        4,
        28,
        SHT_PROGBITS,
        0,
        0,
        uefi_fv_off,
        uefi_fv.len(),
    );
    if let Some(ref bds) = bds_fv {
        write_shdr(&mut elf, 5, 42, SHT_PROGBITS, 0, 0, bds_fv_off, bds.len());
    }

    elf
}

fn read_cstr(table: &[u8], offset: usize) -> Result<&str, PayloadError> {
    if offset >= table.len() {
        return Err(PayloadError::InvalidFirmwareVolume(format!(
            "section name offset {offset} out of .shstrtab bounds"
        )));
    }
    let tail: &[u8] = &table[offset..];
    let nul_pos: usize = tail.iter().position(|b: &u8| *b == 0).ok_or_else(|| {
        PayloadError::InvalidFirmwareVolume(String::from("unterminated section name in .shstrtab"))
    })?;
    std::str::from_utf8(&tail[..nul_pos]).map_err(|_| {
        PayloadError::InvalidFirmwareVolume(String::from("non-UTF8 section name in .shstrtab"))
    })
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, PayloadError> {
    let slice: &[u8] = buf
        .get(off..off + 2)
        .ok_or_else(|| PayloadError::MalformedElf(String::from("unexpected EOF")))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, PayloadError> {
    let slice: &[u8] = buf
        .get(off..off + 4)
        .ok_or_else(|| PayloadError::MalformedElf(String::from("unexpected EOF")))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, PayloadError> {
    let slice: &[u8] = buf
        .get(off..off + 8)
        .ok_or_else(|| PayloadError::MalformedElf(String::from("unexpected EOF")))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}
