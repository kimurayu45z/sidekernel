//! Independent `edk2-stable202511` PI HOB consumer decoder & verification test suite.
//!
//! Independently reproduces the exact size, version, GUID, cardinality, PHIT ordering,
//! checked-arithmetic, and offset checks performed by:
//! - `UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.c`
//! - `MdeModulePkg/Universal/Acpi/AcpiTableDxe/AcpiTableProtocol.c`
//! - `UefiPayloadPkg/Library/PciHostBridgeLib/PciHostBridgeLib.c`
//! - `UefiPayloadPkg/Library/PciSegmentInfoLibAcpiBoardInfo/PciSegmentInfoLibAcpiBoardInfo.c`
//! - `UefiPayloadPkg/GraphicsOutputDxe/GraphicsOutput.c`

use crate::elf::PayloadError;
use crate::hob::{
    EFI_ACPI_MEMORY_NVS, EFI_ACPI_RECLAIM_MEMORY, EFI_BOOT_SERVICES_DATA, EFI_CONVENTIONAL_MEMORY,
    EFI_HOB_HANDOFF_VERSION, EFI_HOB_TYPE_CPU, EFI_HOB_TYPE_END_OF_HOB_LIST,
    EFI_HOB_TYPE_GUID_EXTENSION, EFI_HOB_TYPE_HANDOFF, EFI_HOB_TYPE_MEMORY_ALLOCATION,
    EFI_HOB_TYPE_RESOURCE_DESCRIPTOR, EFI_MEMORY_RUNTIME, EFI_RUNTIME_SERVICES_DATA,
    GUID_EFI_GRAPHICS_INFO, GUID_SIDEKERNEL_CLOCK, GUID_SIDEKERNEL_NVRAM,
    GUID_SIDEKERNEL_OCCUPIED_RANGES, GUID_SIDEKERNEL_PCI_ROM, GUID_SIDEKERNEL_RESET,
    GUID_SIDEKERNEL_TPM, GUID_UNIVERSAL_PAYLOAD_ACPI_TABLE, GUID_UNIVERSAL_PAYLOAD_EXTRA_DATA,
    GUID_UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGE, GUID_UPL_PCI_SEGMENT_INFO, HobList,
    SIDEKERNEL_NVRAM_STORE_SIZE, SK_WS_MAX_OCCUPIED, SK_WS_MAX_RESOURCES, SYSTEM_MEMORY_ATTR,
    UEFI_EISA_PNP0A08,
};
use crate::pci_rom::MAX_PCI_OPTION_ROM_BYTES;

/// Decoded ExtraData firmware-volume entry parsed independently from `UNIVERSAL_PAYLOAD_EXTRA_DATA`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedExtraDataEntry {
    pub identifier: String,
    pub base: u64,
    pub size: u64,
}

/// Decoded PCI root bridge record parsed independently from `UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGES`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRootBridge {
    pub segment: u32,
    pub uid: u32,
    pub hid: u32,
    pub bus_base: u64,
    pub bus_limit: u64,
    pub io_available: bool,
    pub mem32: Option<(u64, u64)>,
    pub mem64: Option<(u64, u64)>,
    pub pmem32: Option<(u64, u64)>,
    pub pmem64: Option<(u64, u64)>,
}

/// Decoded PCI segment entry parsed independently from `UPL_PCI_SEGMENT_INFO_HOB`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedSegmentInfo {
    pub segment: u16,
    pub ecam_base_bus0: u64,
}

/// Decoded `SKCL` private clock discovery GUID HOB (`50434b53-5281-4f4c-91c8-d5d54f8b3b21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedClockHob {
    pub version: u16,
    pub epoch: u64,
    pub acpi_snapshot_phys: u64,
    pub acpi_mailbox_phys: u64,
    pub uefi_snapshot_phys: u64,
    pub uefi_mailbox_phys: u64,
}

/// Decoded `SKRH` private reset mailbox discovery GUID HOB (`534b5253-5281-4f4c-91c8-d5d54f8b3b23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedResetHob {
    pub version: u16,
    pub epoch: u64,
    pub mailbox_phys: u64,
}

/// Decoded `SKTP` lease-gated TPM 2.0 CRB discovery GUID HOB (`534b5450-5281-4f4c-91c8-d5d54f8b3b24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedTpmHob {
    pub version: u16,
    pub epoch: u64,
    pub mmio_base: u64,
    pub mmio_length: u32,
    pub start_method: u32,
}

/// Decoded `SKNV` pre-seeded persistent EMU NVRAM discovery GUID HOB (`534b4e56-5281-4f4c-91c8-d5d54f8b3b25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedNvramHob {
    pub version: u16,
    pub epoch: u64,
    pub store_phys: u64,
    pub store_size: u32,
}

/// Decoded Universal Payload SMBIOS 3.0 discovery GUID HOB (`92b7896c-3362-46ce-99b3-4f5e3c34eb42`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedSmbios3Hob {
    pub revision: u8,
    pub entry_point_phys: u64,
}

/// Decoded `SKOR` v1 staged PCIe Option ROM entry (`534b4f52-5281-4f4c-91c8-d5d54f8b3b26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedPciRomEntry {
    pub segment: u16,
    pub bus: u8,
    pub devfn: u8,
    pub rom_phys_base: u64,
    pub rom_byte_len: u64,
}

/// Decoded `SKOC` occupied-range entry communicated to Patch `0002` in the binary HOB stream (R6-05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedOccupiedRange {
    pub base: u64,
    pub length: u64,
    pub owner_kind: u32,
}

/// Simulated DXE/GCD EFI memory map descriptor derived from SystemMemory + MemoryAllocation HOBs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimulatedEfiMemoryDescriptor {
    pub physical_start: u64,
    pub length: u64,
    pub memory_type: u32,
    pub attributes: u64,
}

/// Summary extracted by an independent EDK II consumer decoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedHobSummary {
    pub phit_mem_bottom: u64,
    pub phit_mem_top: u64,
    pub phit_end_ptr: u64,
    pub phit_free_bottom: u64,
    pub acpi_rsdp: u64,
    pub extra_data: Vec<DecodedExtraDataEntry>,
    pub fv_boot_services_allocations: Vec<(u64, u64)>,
    pub root_bridges: Vec<DecodedRootBridge>,
    pub segment_infos: Vec<DecodedSegmentInfo>,
    pub graphics_pixels_per_scanline: Option<u32>,
    pub acpi_reclaim_alloc_base: u64,
    pub acpi_reclaim_alloc_len: u64,
    pub clock_hob: Option<DecodedClockHob>,
    pub reset_hob: Option<DecodedResetHob>,
    pub tpm_hob: Option<DecodedTpmHob>,
    pub nvram_hob: Option<DecodedNvramHob>,
    pub smbios3_hob: Option<DecodedSmbios3Hob>,
    pub pci_option_roms: Vec<DecodedPciRomEntry>,
    pub occupied_ranges: Vec<DecodedOccupiedRange>,
    pub system_memory_ranges: Vec<(u64, u64)>,
    pub simulated_efi_memory_map: Vec<SimulatedEfiMemoryDescriptor>,
    pub cpu_phys_bits: u8,
    pub system_memory_descriptor_count: usize,
}

impl DecodedHobSummary {
    /// Looks up a decoded ExtraData entry by identifier (e.g. `"uefi_fv"`, `"bds_fv"`).
    pub fn find_extra(&self, id: &str) -> Option<&DecodedExtraDataEntry> {
        self.extra_data
            .iter()
            .find(|e: &&DecodedExtraDataEntry| e.identifier == id)
    }

    /// Verifies that `[base, base + len)` is 100% covered in `simulated_efi_memory_map` by
    /// descriptors with exact `expected_type` and `expected_runtime` attribute (even across merges)
    /// and ZERO bytes aliased to `EfiConventionalMemory` (M7.2).
    pub fn verify_efi_memory_coverage(
        &self,
        base: u64,
        len: u64,
        expected_type: u32,
        expected_runtime: bool,
    ) -> bool {
        let Some(end) = base.checked_add(len) else {
            return false;
        };
        if len == 0 {
            return false;
        }
        let mut covered: u64 = base;
        for d in &self.simulated_efi_memory_map {
            let Some(d_end) = d.physical_start.checked_add(d.length) else {
                return false;
            };
            if d_end <= covered || d.physical_start >= end {
                continue;
            }
            if d.physical_start > covered {
                return false;
            }
            let has_rt: bool = (d.attributes & EFI_MEMORY_RUNTIME) != 0;
            if d.memory_type != expected_type || has_rt != expected_runtime {
                return false;
            }
            covered = d_end.min(end);
            if covered == end {
                return true;
            }
        }
        covered == end
    }
}

/// Independently decodes and validates an emitted `HobList` against `edk2-stable202511` rules:
/// - Rejects duplicate singleton HOBs (PHIT, CPU, ACPI, ExtraData, PCI roots, PCI segments, GOP)
/// - Enforces mandatory cardinalities (PHIT=1, CPU=1, ACPI=1, ExtraData=1, ACPI reclaim alloc=1)
/// - Enforces persistent `EfiBootServicesData` allocation HOB for every ExtraData FV
/// - Enforces full PHIT pointer ordering and agreement with `HobList` metadata
/// - Uses checked arithmetic throughout and enforces exact packed + padded lengths
pub fn decode_edk2_hob_list(hobs: &HobList) -> Result<DecodedHobSummary, PayloadError> {
    let b: &[u8] = &hobs.bytes;
    if b.len() < 64 || (hobs.base_phys & 7) != 0 || (b.len() & 7) != 0 {
        return Err(PayloadError::HobError(String::from(
            "HOB list unaligned or shorter than PHIT + End marker",
        )));
    }

    let first_type: u16 = rd_u16(b, 0)?;
    let first_len: u16 = rd_u16(b, 2)?;
    let first_ver: u32 = rd_u32(b, 8)?;
    if first_type != EFI_HOB_TYPE_HANDOFF || first_len != 56 || first_ver != EFI_HOB_HANDOFF_VERSION
    {
        return Err(PayloadError::HobError(String::from("invalid PHIT header")));
    }

    let phit_mem_top: u64 = rd_u64(b, 16)?;
    let phit_mem_bottom: u64 = rd_u64(b, 24)?;
    let phit_free_top: u64 = rd_u64(b, 32)?;
    let phit_free_bottom: u64 = rd_u64(b, 40)?;
    let phit_end_ptr: u64 = rd_u64(b, 48)?;

    // R9-P2-07: Match C `WorkspaceSelectionLib.c` exact PHIT geometry invariant (`phit_mem_bottom == hobs.base_phys`)!
    if !(phit_mem_bottom == hobs.base_phys
        && hobs.base_phys < phit_end_ptr
        && phit_end_ptr < phit_free_bottom
        && phit_free_bottom <= phit_free_top
        && phit_free_top <= phit_mem_top)
    {
        return Err(PayloadError::HobError(String::from(
            "PHIT memory/free/end pointer ordering invariant violated",
        )));
    }
    if phit_end_ptr != hobs.end_marker_phys || phit_free_bottom != hobs.free_memory_bottom {
        return Err(PayloadError::HobError(String::from(
            "PHIT pointers disagree with HobList metadata",
        )));
    }

    let mut acpi_rsdp: Option<u64> = None;
    let mut extra_data: Option<Vec<DecodedExtraDataEntry>> = None;
    let mut root_bridges: Option<Vec<DecodedRootBridge>> = None;
    let mut segment_infos: Option<Vec<DecodedSegmentInfo>> = None;
    let mut graphics_pixels_per_scanline: Option<u32> = None;
    let mut acpi_reclaim_alloc: Option<(u64, u64)> = None;
    let mut fv_boot_services_allocations: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
    let mut clock_hob: Option<DecodedClockHob> = None;
    let mut reset_hob: Option<DecodedResetHob> = None;
    let mut tpm_hob: Option<DecodedTpmHob> = None;
    let mut nvram_hob: Option<DecodedNvramHob> = None;
    let mut smbios3_hob: Option<DecodedSmbios3Hob> = None;
    let mut pci_option_roms: Option<Vec<DecodedPciRomEntry>> = None;
    let mut occupied_ranges: Option<Vec<DecodedOccupiedRange>> = None;
    let mut sys_mem_ranges: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
    let mut all_allocations: Vec<(u64, u64, u32)> = Vec::<(u64, u64, u32)>::new();
    let mut cpu_phys_bits: Option<u8> = None;
    let mut system_memory_descriptor_count: usize = 0;

    let mut off: usize = 0;
    let mut saw_end: bool = false;

    while off + 8 <= b.len() {
        let typ: u16 = rd_u16(b, off)?;
        let len: u16 = rd_u16(b, off + 2)?;
        let res: u32 = rd_u32(b, off + 4)?;
        let len_usize: usize = usize::from(len);
        let next_off: usize = off
            .checked_add(len_usize)
            .ok_or_else(|| PayloadError::HobError(String::from("HOB offset overflow")))?;
        if res != 0 || len < 8 || (len & 7) != 0 || next_off > b.len() {
            return Err(PayloadError::HobError(format!(
                "corrupt HOB header at offset {off}"
            )));
        }

        match typ {
            EFI_HOB_TYPE_HANDOFF => {
                if off != 0 {
                    return Err(PayloadError::HobError(String::from("duplicate PHIT HOB")));
                }
            }
            EFI_HOB_TYPE_RESOURCE_DESCRIPTOR => {
                if len != 48 {
                    return Err(PayloadError::HobError(String::from(
                        "ResourceDescriptor HOB must be 48 bytes",
                    )));
                }
                let res_type: u32 = rd_u32(b, off + 24)?;
                let attr: u32 = rd_u32(b, off + 28)?;
                if res_type == 0 {
                    if attr != SYSTEM_MEMORY_ATTR {
                        return Err(PayloadError::HobError(format!(
                            "unexpected SystemMemory attributes {attr:#x} (expected {SYSTEM_MEMORY_ATTR:#x})"
                        )));
                    }
                    let res_base: u64 = rd_u64(b, off + 32)?;
                    let res_len: u64 = rd_u64(b, off + 40)?;
                    let res_end: u64 = res_base.checked_add(res_len).ok_or_else(|| {
                        PayloadError::HobError(String::from("SystemMemory descriptor overflow"))
                    })?;
                    if res_len == 0 || (res_base & 0xFFF) != 0 || (res_len & 0xFFF) != 0 {
                        return Err(PayloadError::HobError(String::from(
                            "SystemMemory descriptor must be non-zero and 4 KiB aligned",
                        )));
                    }
                    sys_mem_ranges.push((res_base, res_end));
                    system_memory_descriptor_count += 1;
                }
            }
            EFI_HOB_TYPE_MEMORY_ALLOCATION => {
                if len != 48 {
                    return Err(PayloadError::HobError(String::from(
                        "MemoryAllocation HOB must be 48 bytes",
                    )));
                }
                let mem_base: u64 = rd_u64(b, off + 24)?;
                let mem_len: u64 = rd_u64(b, off + 32)?;
                let mem_type: u32 = rd_u32(b, off + 40)?;
                if mem_len == 0
                    || (mem_base & 0xFFF) != 0
                    || (mem_len & 0xFFF) != 0
                    || mem_base.checked_add(mem_len).is_none()
                {
                    return Err(PayloadError::HobError(String::from(
                        "MemoryAllocation HOB must be non-zero, 4 KiB aligned, and non-overflowing",
                    )));
                }
                all_allocations.push((mem_base, mem_len, mem_type));
                if mem_type == EFI_ACPI_RECLAIM_MEMORY {
                    if acpi_reclaim_alloc.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate ACPI reclaim allocation HOB",
                        )));
                    }
                    acpi_reclaim_alloc = Some((mem_base, mem_len));
                } else if mem_type == EFI_BOOT_SERVICES_DATA {
                    fv_boot_services_allocations.push((mem_base, mem_len));
                }
            }
            EFI_HOB_TYPE_CPU => {
                if len != 16 {
                    return Err(PayloadError::HobError(String::from(
                        "CPU HOB must be 16 bytes",
                    )));
                }
                if cpu_phys_bits.is_some() {
                    return Err(PayloadError::HobError(String::from("duplicate CPU HOB")));
                }
                cpu_phys_bits = Some(b[off + 8]);
            }
            EFI_HOB_TYPE_GUID_EXTENSION => {
                if len < 24 {
                    return Err(PayloadError::HobError(String::from("truncated GUID HOB")));
                }
                let mut guid: [u8; 16] = [0u8; 16];
                guid.copy_from_slice(&b[off + 8..off + 24]);
                let payload: &[u8] = &b[off + 24..next_off];

                if guid == GUID_UNIVERSAL_PAYLOAD_ACPI_TABLE {
                    if acpi_rsdp.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate UNIVERSAL_PAYLOAD_ACPI_TABLE HOB",
                        )));
                    }
                    if len != 40 || payload[0] != 1 || rd_u16(payload, 2)? != 12 {
                        return Err(PayloadError::HobError(String::from(
                            "UNIVERSAL_PAYLOAD_ACPI_TABLE layout mismatch (expected rev=1, len=12, outer=40)",
                        )));
                    }
                    acpi_rsdp = Some(rd_u64(payload, 4)?);
                } else if guid == GUID_UNIVERSAL_PAYLOAD_EXTRA_DATA {
                    if extra_data.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate UNIVERSAL_PAYLOAD_EXTRA_DATA HOB",
                        )));
                    }
                    if payload.len() < 8 || payload[0] != 1 {
                        return Err(PayloadError::HobError(String::from(
                            "UNIVERSAL_PAYLOAD_EXTRA_DATA header invalid",
                        )));
                    }
                    let packed_len: usize = usize::from(rd_u16(payload, 2)?);
                    let count: usize = usize::try_from(rd_u32(payload, 4)?).map_err(|_| {
                        PayloadError::HobError(String::from("ExtraData count overflow"))
                    })?;
                    let expected_packed: usize = count
                        .checked_mul(32)
                        .and_then(|v: usize| v.checked_add(8))
                        .ok_or_else(|| {
                            PayloadError::HobError(String::from("ExtraData size overflow"))
                        })?;
                    let expected_outer: usize = expected_packed
                        .checked_add(24)
                        .and_then(|v: usize| v.checked_add(7))
                        .map(|v: usize| v & !7)
                        .ok_or_else(|| {
                            PayloadError::HobError(String::from("ExtraData padded size overflow"))
                        })?;
                    if count == 0 || packed_len != expected_packed || len_usize != expected_outer {
                        return Err(PayloadError::HobError(format!(
                            "ExtraData length mismatch: packed={packed_len}, expected={expected_packed}, outer={len_usize}, expected_outer={expected_outer}"
                        )));
                    }
                    let mut entries: Vec<DecodedExtraDataEntry> =
                        Vec::<DecodedExtraDataEntry>::with_capacity(count);
                    let mut seen_ids: std::collections::BTreeSet<String> =
                        std::collections::BTreeSet::<String>::new();
                    let mut claimed_ranges: Vec<(u64, u64)> =
                        Vec::<(u64, u64)>::with_capacity(count);
                    for i in 0..count {
                        let rec_off: usize = 8 + i * 32;
                        let id_bytes: &[u8] = &payload[rec_off..rec_off + 16];
                        let nul: usize =
                            id_bytes.iter().position(|c: &u8| *c == 0).ok_or_else(|| {
                                PayloadError::HobError(String::from(
                                    "ExtraData entry identifier missing NUL terminator",
                                ))
                            })?;
                        let id_str: &str = std::str::from_utf8(&id_bytes[..nul]).map_err(|_| {
                            PayloadError::HobError(String::from("non-UTF8 ExtraData identifier"))
                        })?;
                        if id_str.is_empty() {
                            return Err(PayloadError::HobError(String::from(
                                "empty ExtraData identifier",
                            )));
                        }
                        if !seen_ids.insert(String::from(id_str)) {
                            return Err(PayloadError::HobError(format!(
                                "duplicate ExtraData identifier '{id_str}'"
                            )));
                        }
                        let entry_base: u64 = rd_u64(payload, rec_off + 16)?;
                        let entry_size: u64 = rd_u64(payload, rec_off + 24)?;
                        let entry_end: u64 =
                            entry_base.checked_add(entry_size).ok_or_else(|| {
                                PayloadError::HobError(String::from("ExtraData range overflow"))
                            })?;
                        if entry_size == 0
                            || claimed_ranges
                                .iter()
                                .any(|&(s, e): &(u64, u64)| entry_base < e && s < entry_end)
                        {
                            return Err(PayloadError::HobError(format!(
                                "ExtraData '{id_str}' overlaps another ExtraData FV range"
                            )));
                        }
                        claimed_ranges.push((entry_base, entry_end));
                        entries.push(DecodedExtraDataEntry {
                            identifier: String::from(id_str),
                            base: entry_base,
                            size: entry_size,
                        });
                    }
                    if entries[0].identifier != "uefi_fv" {
                        return Err(PayloadError::HobError(String::from(
                            "ExtraData entry 0 must be uefi_fv",
                        )));
                    }
                    extra_data = Some(entries);
                } else if guid == GUID_UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGE {
                    if root_bridges.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGES HOB",
                        )));
                    }
                    if payload.len() < 6 || payload[0] != 1 {
                        return Err(PayloadError::HobError(String::from(
                            "UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGES header invalid",
                        )));
                    }
                    let packed_len: usize = usize::from(rd_u16(payload, 2)?);
                    let count: usize = usize::from(payload[5]);
                    let expected_packed: usize = count
                        .checked_mul(182)
                        .and_then(|v: usize| v.checked_add(6))
                        .ok_or_else(|| {
                            PayloadError::HobError(String::from("PCI root bridges size overflow"))
                        })?;
                    let expected_outer: usize = expected_packed
                        .checked_add(24)
                        .and_then(|v: usize| v.checked_add(7))
                        .map(|v: usize| v & !7)
                        .ok_or_else(|| {
                            PayloadError::HobError(String::from(
                                "PCI root bridges padded size overflow",
                            ))
                        })?;
                    if count == 0 || packed_len != expected_packed || len_usize != expected_outer {
                        return Err(PayloadError::HobError(format!(
                            "PCI root bridges length mismatch: packed={packed_len}, expected={expected_packed}, outer={len_usize}"
                        )));
                    }
                    let mut parsed: Vec<DecodedRootBridge> =
                        Vec::<DecodedRootBridge>::with_capacity(count);
                    for i in 0..count {
                        let rec: &[u8] = &payload[6 + i * 182..6 + (i + 1) * 182];
                        let segment: u32 = rd_u32(rec, 0)?;
                        let bus_base: u64 = rd_u64(rec, 30)?;
                        let bus_limit: u64 = rd_u64(rec, 38)?;
                        let io_base: u64 = rd_u64(rec, 54)?;
                        let io_limit: u64 = rd_u64(rec, 62)?;
                        let m32_base: u64 = rd_u64(rec, 78)?;
                        let m32_limit: u64 = rd_u64(rec, 86)?;
                        let m64_base: u64 = rd_u64(rec, 102)?;
                        let m64_limit: u64 = rd_u64(rec, 110)?;
                        let pm32_base: u64 = rd_u64(rec, 126)?;
                        let pm32_limit: u64 = rd_u64(rec, 134)?;
                        let pm64_base: u64 = rd_u64(rec, 150)?;
                        let pm64_limit: u64 = rd_u64(rec, 158)?;
                        let hid: u32 = rd_u32(rec, 174)?;
                        let uid: u32 = rd_u32(rec, 178)?;
                        if hid != UEFI_EISA_PNP0A08 {
                            return Err(PayloadError::HobError(format!(
                                "expected UEFI EISA PNP0A08 (0x0A0841D0), got {hid:#x}"
                            )));
                        }
                        parsed.push(DecodedRootBridge {
                            segment,
                            uid,
                            hid,
                            bus_base,
                            bus_limit,
                            io_available: io_base <= io_limit,
                            mem32: if m32_base <= m32_limit {
                                Some((m32_base, m32_limit))
                            } else {
                                None
                            },
                            mem64: if m64_base <= m64_limit {
                                Some((m64_base, m64_limit))
                            } else {
                                None
                            },
                            pmem32: if pm32_base <= pm32_limit {
                                Some((pm32_base, pm32_limit))
                            } else {
                                None
                            },
                            pmem64: if pm64_base <= pm64_limit {
                                Some((pm64_base, pm64_limit))
                            } else {
                                None
                            },
                        });
                    }
                    root_bridges = Some(parsed);
                } else if guid == GUID_UPL_PCI_SEGMENT_INFO {
                    if segment_infos.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate UPL_PCI_SEGMENT_INFO_HOB",
                        )));
                    }
                    if payload.len() < 12 || payload[0] != 1 {
                        return Err(PayloadError::HobError(String::from(
                            "UPL_PCI_SEGMENT_INFO_HOB header invalid",
                        )));
                    }
                    let packed_len: usize = usize::from(rd_u16(payload, 2)?);
                    let count_u64: u64 = rd_u64(payload, 4)?;
                    let count: usize = usize::try_from(count_u64).map_err(|_| {
                        PayloadError::HobError(String::from("PCI segment count exceeds usize"))
                    })?;
                    let expected_packed: usize = count
                        .checked_mul(10)
                        .and_then(|v: usize| v.checked_add(12))
                        .ok_or_else(|| {
                            PayloadError::HobError(String::from("PCI segment size overflow"))
                        })?;
                    let expected_outer: usize = expected_packed
                        .checked_add(24)
                        .and_then(|v: usize| v.checked_add(7))
                        .map(|v: usize| v & !7)
                        .ok_or_else(|| {
                            PayloadError::HobError(String::from("PCI segment padded size overflow"))
                        })?;
                    if count == 0 || packed_len != expected_packed || len_usize != expected_outer {
                        return Err(PayloadError::HobError(format!(
                            "PCI segment HOB length mismatch: packed={packed_len}, expected={expected_packed}, outer={len_usize}"
                        )));
                    }
                    let mut segs: Vec<DecodedSegmentInfo> =
                        Vec::<DecodedSegmentInfo>::with_capacity(count);
                    for i in 0..count {
                        let rec: &[u8] = &payload[12 + i * 10..12 + (i + 1) * 10];
                        segs.push(DecodedSegmentInfo {
                            segment: rd_u16(rec, 0)?,
                            ecam_base_bus0: rd_u64(rec, 2)?,
                        });
                    }
                    segment_infos = Some(segs);
                } else if guid == GUID_SIDEKERNEL_CLOCK {
                    if clock_hob.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate SKCL private clock discovery GUID HOB",
                        )));
                    }
                    if len != 72 || payload.len() != 48 || &payload[0..4] != b"SKCL" {
                        return Err(PayloadError::HobError(String::from(
                            "SKCL clock GUID HOB must be 72 bytes outer / 48 bytes payload with 'SKCL' magic",
                        )));
                    }
                    let ver: u16 = rd_u16(payload, 4)?;
                    let plen: u16 = rd_u16(payload, 6)?;
                    if ver != 2 || plen != 48 {
                        return Err(PayloadError::HobError(format!(
                            "SKCL clock GUID HOB version/length mismatch (ver={ver}, len={plen})"
                        )));
                    }
                    clock_hob = Some(DecodedClockHob {
                        version: ver,
                        epoch: rd_u64(payload, 8)?,
                        acpi_snapshot_phys: rd_u64(payload, 16)?,
                        acpi_mailbox_phys: rd_u64(payload, 24)?,
                        uefi_snapshot_phys: rd_u64(payload, 32)?,
                        uefi_mailbox_phys: rd_u64(payload, 40)?,
                    });
                } else if guid == GUID_SIDEKERNEL_RESET {
                    if reset_hob.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate SKRH private reset mailbox discovery GUID HOB",
                        )));
                    }
                    if len != 56 || payload.len() != 32 || &payload[0..4] != b"SKRH" {
                        return Err(PayloadError::HobError(String::from(
                            "SKRH reset GUID HOB must be 56 bytes outer / 32 bytes payload with 'SKRH' magic",
                        )));
                    }
                    let ver: u16 = rd_u16(payload, 4)?;
                    let plen: u16 = rd_u16(payload, 6)?;
                    let reserved: u64 = rd_u64(payload, 24)?;
                    if ver != 1 || plen != 32 || reserved != 0 {
                        return Err(PayloadError::HobError(format!(
                            "SKRH reset GUID HOB header/reserved mismatch (ver={ver}, len={plen}, reserved={reserved:#x})"
                        )));
                    }
                    reset_hob = Some(DecodedResetHob {
                        version: ver,
                        epoch: rd_u64(payload, 8)?,
                        mailbox_phys: rd_u64(payload, 16)?,
                    });
                } else if guid == GUID_SIDEKERNEL_TPM {
                    if tpm_hob.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate SKTP TPM 2.0 CRB lease GUID HOB",
                        )));
                    }
                    if len != 56 || payload.len() != 32 || &payload[0..4] != b"SKTP" {
                        return Err(PayloadError::HobError(String::from(
                            "SKTP TPM GUID HOB must be 56 bytes outer / 32 bytes payload with 'SKTP' magic",
                        )));
                    }
                    let ver: u16 = rd_u16(payload, 4)?;
                    let plen: u16 = rd_u16(payload, 6)?;
                    if ver != 1 || plen != 32 {
                        return Err(PayloadError::HobError(format!(
                            "SKTP TPM GUID HOB version/length mismatch (ver={ver}, len={plen})"
                        )));
                    }
                    tpm_hob = Some(DecodedTpmHob {
                        version: ver,
                        epoch: rd_u64(payload, 8)?,
                        mmio_base: rd_u64(payload, 16)?,
                        mmio_length: rd_u32(payload, 24)?,
                        start_method: rd_u32(payload, 28)?,
                    });
                } else if guid == GUID_SIDEKERNEL_NVRAM {
                    if nvram_hob.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate SKNV NVRAM discovery GUID HOB",
                        )));
                    }
                    if len != 56 || payload.len() != 32 || &payload[0..4] != b"SKNV" {
                        return Err(PayloadError::HobError(String::from(
                            "SKNV NVRAM GUID HOB must be 56 bytes outer / 32 bytes payload with 'SKNV' magic",
                        )));
                    }
                    let ver: u16 = rd_u16(payload, 4)?;
                    let plen: u16 = rd_u16(payload, 6)?;
                    let reserved: u32 = rd_u32(payload, 28)?;
                    if ver != 1 || plen != 32 || reserved != 0 {
                        return Err(PayloadError::HobError(format!(
                            "SKNV NVRAM GUID HOB header/reserved mismatch (ver={ver}, len={plen}, reserved={reserved:#x})"
                        )));
                    }
                    nvram_hob = Some(DecodedNvramHob {
                        version: ver,
                        epoch: rd_u64(payload, 8)?,
                        store_phys: rd_u64(payload, 16)?,
                        store_size: rd_u32(payload, 24)?,
                    });
                } else if guid == crate::smbios::GUID_UNIVERSAL_PAYLOAD_SMBIOS3_TABLE {
                    if smbios3_hob.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate UNIVERSAL_PAYLOAD_SMBIOS_TABLE (SMBIOS 3.0) GUID HOB",
                        )));
                    }
                    if len != 40
                        || payload.len() < 12
                        || payload[0] != crate::smbios::UNIVERSAL_PAYLOAD_SMBIOS_TABLE_REVISION
                        || rd_u16(payload, 2)? != crate::smbios::UNIVERSAL_PAYLOAD_SMBIOS_TABLE_SIZE
                    {
                        return Err(PayloadError::HobError(String::from(
                            "UNIVERSAL_PAYLOAD_SMBIOS_TABLE layout mismatch (expected rev=1, len=12, outer=40)",
                        )));
                    }
                    smbios3_hob = Some(DecodedSmbios3Hob {
                        revision: payload[0],
                        entry_point_phys: rd_u64(payload, 4)?,
                    });
                } else if guid == GUID_SIDEKERNEL_PCI_ROM {
                    if pci_option_roms.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate SKOR PCI Option ROM GUID HOB",
                        )));
                    }
                    if payload.len() < 16 || &payload[0..4] != b"SKOR" {
                        return Err(PayloadError::HobError(String::from(
                            "SKOR PCI Option ROM GUID HOB header invalid",
                        )));
                    }
                    let ver: u16 = rd_u16(payload, 4)?;
                    let count: usize = usize::from(rd_u16(payload, 6)?);
                    let entry_sz: u32 = rd_u32(payload, 8)?;
                    let rsv: u32 = rd_u32(payload, 12)?;
                    let expected_payload: usize = count
                        .checked_mul(24)
                        .and_then(|v: usize| v.checked_add(16))
                        .ok_or_else(|| {
                            PayloadError::HobError(String::from("SKOR payload size overflow"))
                        })?;
                    let expected_outer: usize =
                        expected_payload.checked_add(24).ok_or_else(|| {
                            PayloadError::HobError(String::from("SKOR outer size overflow"))
                        })?;
                    if ver != 1
                        || count == 0
                        || count > 16
                        || entry_sz != 24
                        || rsv != 0
                        || payload.len() != expected_payload
                        || len_usize != expected_outer
                    {
                        return Err(PayloadError::HobError(format!(
                            "SKOR PCI Option ROM layout mismatch (ver={ver}, count={count}, entry_sz={entry_sz})"
                        )));
                    }
                    let mut parsed_roms: Vec<DecodedPciRomEntry> =
                        Vec::<DecodedPciRomEntry>::with_capacity(count);
                    for i in 0..count {
                        let rec_off: usize = 16 + i * 24;
                        let segment: u16 = rd_u16(payload, rec_off)?;
                        let bus: u8 = payload[rec_off + 2];
                        let devfn: u8 = payload[rec_off + 3];
                        let er: u32 = rd_u32(payload, rec_off + 4)?;
                        let rom_phys_base: u64 = rd_u64(payload, rec_off + 8)?;
                        let rom_byte_len: u64 = rd_u64(payload, rec_off + 16)?;
                        if er != 0
                            || rom_phys_base == 0
                            || (rom_phys_base & 0xFFF) != 0
                            || rom_byte_len < 512
                            || rom_byte_len > MAX_PCI_OPTION_ROM_BYTES as u64
                            || rom_phys_base.checked_add(rom_byte_len).is_none()
                        {
                            return Err(PayloadError::HobError(format!(
                                "invalid SKOR entry #{i} (base={rom_phys_base:#x}, len={rom_byte_len:#x})"
                            )));
                        }
                        parsed_roms.push(DecodedPciRomEntry {
                            segment,
                            bus,
                            devfn,
                            rom_phys_base,
                            rom_byte_len,
                        });
                    }
                    pci_option_roms = Some(parsed_roms);
                } else if guid == GUID_SIDEKERNEL_OCCUPIED_RANGES {
                    if occupied_ranges.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate SKOC occupied-ranges GUID HOB",
                        )));
                    }
                    if payload.len() < 16 || &payload[0..4] != b"SKOC" {
                        return Err(PayloadError::HobError(String::from(
                            "SKOC occupied-ranges GUID HOB header invalid",
                        )));
                    }
                    let ver: u16 = rd_u16(payload, 4)?;
                    let rsv0: u16 = rd_u16(payload, 6)?;
                    let count: usize = usize::try_from(rd_u32(payload, 8)?).map_err(|_| {
                        PayloadError::HobError(String::from("SKOC entry count exceeds usize"))
                    })?;
                    let rsv1: u32 = rd_u32(payload, 12)?;
                    let expected_payload: usize = count
                        .checked_mul(24)
                        .and_then(|v: usize| v.checked_add(16))
                        .ok_or_else(|| {
                            PayloadError::HobError(String::from("SKOC payload size overflow"))
                        })?;
                    let expected_outer: usize =
                        expected_payload.checked_add(24).ok_or_else(|| {
                            PayloadError::HobError(String::from("SKOC outer size overflow"))
                        })?;
                    if ver != 1
                        || rsv0 != 0
                        || rsv1 != 0
                        || count == 0
                        || payload.len() != expected_payload
                        || len_usize != expected_outer
                    {
                        return Err(PayloadError::HobError(format!(
                            "SKOC occupied-ranges layout mismatch (ver={ver}, count={count}, payload={}, expected={expected_payload})",
                            payload.len()
                        )));
                    }
                    let mut parsed_occ: Vec<DecodedOccupiedRange> =
                        Vec::<DecodedOccupiedRange>::with_capacity(count);
                    for i in 0..count {
                        let rec_off: usize = 16 + i * 24;
                        let base: u64 = rd_u64(payload, rec_off)?;
                        let length: u64 = rd_u64(payload, rec_off + 8)?;
                        let owner_kind: u32 = rd_u32(payload, rec_off + 16)?;
                        let flags: u32 = rd_u32(payload, rec_off + 20)?;
                        if length == 0
                            || (base & 0xFFF) != 0
                            || (length & 0xFFF) != 0
                            || base.checked_add(length).is_none()
                            || !(1..=10).contains(&owner_kind)
                            || flags != 0
                        {
                            return Err(PayloadError::HobError(format!(
                                "invalid SKOC entry {i}: base={base:#x}, length={length:#x}, owner={owner_kind}, flags={flags:#x}"
                            )));
                        }
                        parsed_occ.push(DecodedOccupiedRange {
                            base,
                            length,
                            owner_kind,
                        });
                    }
                    occupied_ranges = Some(parsed_occ);
                } else if guid == GUID_EFI_GRAPHICS_INFO {
                    if graphics_pixels_per_scanline.is_some() {
                        return Err(PayloadError::HobError(String::from(
                            "duplicate EFI_PEI_GRAPHICS_INFO_HOB",
                        )));
                    }
                    if len != 72 || payload.len() != 48 {
                        return Err(PayloadError::HobError(format!(
                            "EFI_PEI_GRAPHICS_INFO_HOB outer len must be 72 (payload 48), got {len}"
                        )));
                    }
                    graphics_pixels_per_scanline = Some(rd_u32(payload, 44)?);
                }
            }
            EFI_HOB_TYPE_END_OF_HOB_LIST => {
                if len != 8 {
                    return Err(PayloadError::HobError(String::from(
                        "End-of-HOB marker must be exactly 8 bytes",
                    )));
                }
                let actual_end: u64 = hobs
                    .base_phys
                    .checked_add(off as u64)
                    .ok_or_else(|| PayloadError::HobError(String::from("end ptr overflow")))?;
                let actual_free_bottom: u64 = actual_end
                    .checked_add(8)
                    .ok_or_else(|| PayloadError::HobError(String::from("free bottom overflow")))?;
                if actual_end != phit_end_ptr || actual_free_bottom != phit_free_bottom {
                    return Err(PayloadError::HobError(String::from(
                        "PHIT end/free pointers disagree with End-of-HOB marker",
                    )));
                }
                if next_off != b.len() {
                    return Err(PayloadError::HobError(String::from(
                        "trailing bytes after End-of-HOB marker",
                    )));
                }
                saw_end = true;
                break;
            }
            _ => {}
        }
        off = next_off;
    }

    if !saw_end {
        return Err(PayloadError::HobError(String::from(
            "missing End-of-HOB marker",
        )));
    }
    if system_memory_descriptor_count == 0 {
        return Err(PayloadError::HobError(String::from(
            "missing SystemMemory ResourceDescriptor HOB",
        )));
    }
    let acpi_rsdp: u64 =
        acpi_rsdp.ok_or_else(|| PayloadError::HobError(String::from("missing ACPI table HOB")))?;
    let extra_data: Vec<DecodedExtraDataEntry> =
        extra_data.ok_or_else(|| PayloadError::HobError(String::from("missing ExtraData HOB")))?;
    let (acpi_reclaim_alloc_base, acpi_reclaim_alloc_len): (u64, u64) = acpi_reclaim_alloc
        .ok_or_else(|| {
            PayloadError::HobError(String::from("missing ACPI reclaim MemoryAllocation HOB"))
        })?;
    // P1-16: Verify ACPI RSDP lies strictly inside the non-zero ACPI reclaim allocation!
    let rsdp_end: u64 = acpi_rsdp
        .checked_add(36)
        .ok_or_else(|| PayloadError::HobError(String::from("ACPI RSDP address overflow")))?;
    let reclaim_end: u64 = acpi_reclaim_alloc_base
        .checked_add(acpi_reclaim_alloc_len)
        .ok_or_else(|| PayloadError::HobError(String::from("ACPI reclaim range overflow")))?;
    if acpi_rsdp < acpi_reclaim_alloc_base || rsdp_end > reclaim_end {
        return Err(PayloadError::HobError(format!(
            "ACPI RSDP [{acpi_rsdp:#x}..{rsdp_end:#x}) lies outside ACPI reclaim allocation [{acpi_reclaim_alloc_base:#x}..{reclaim_end:#x})"
        )));
    }
    let cpu_phys_bits: u8 =
        cpu_phys_bits.ok_or_else(|| PayloadError::HobError(String::from("missing CPU HOB")))?;

    // Every ExtraData FV must have a matching persistent `EfiBootServicesData` allocation HOB!
    for entry in &extra_data {
        if !fv_boot_services_allocations.contains(&(entry.base, entry.size)) {
            return Err(PayloadError::HobError(format!(
                "ExtraData FV '{}' [{:#x}..+{:#x}) lacks persistent EfiBootServicesData allocation HOB",
                entry.identifier, entry.base, entry.size
            )));
        }
    }

    let roots_vec: Vec<DecodedRootBridge> = root_bridges.unwrap_or_default();
    let segs_vec: Vec<DecodedSegmentInfo> = segment_infos.unwrap_or_default();
    if roots_vec.is_empty() != segs_vec.is_empty() {
        return Err(PayloadError::HobError(String::from(
            "PCI root bridge HOB and PCI segment info HOB must either both be present or both omitted",
        )));
    }
    if roots_vec.len() != segs_vec.len() {
        return Err(PayloadError::HobError(format!(
            "PCI segment info HOB count ({}) must match root bridge count ({}) 1:1",
            segs_vec.len(),
            roots_vec.len()
        )));
    }
    for (idx, (root, seg)) in roots_vec.iter().zip(segs_vec.iter()).enumerate() {
        let expected_seg: u16 = u16::try_from(root.segment).map_err(|_| {
            PayloadError::HobError(format!(
                "PCI root bridge {idx} segment {} exceeds u16",
                root.segment
            ))
        })?;
        if seg.segment != expected_seg {
            return Err(PayloadError::HobError(format!(
                "PCI segment info entry {idx} segment {} disagrees with root bridge segment {expected_seg}",
                seg.segment
            )));
        }
    }

    // M7.2 + R6-05: Cross-check SKCL private clock HOB addresses against their exact typed
    // allocations AND require 4 distinct, non-zero, 4 KiB-aligned physical pages!
    if let Some(clk) = clock_hob {
        if clk.epoch == 0 {
            return Err(PayloadError::HobError(String::from(
                "SKCL clock HOB epoch must be non-zero",
            )));
        }
        let expected_pages: [(u64, u32, &str); 4] = [
            (clk.acpi_snapshot_phys, EFI_ACPI_MEMORY_NVS, "ACPI snapshot"),
            (clk.acpi_mailbox_phys, EFI_ACPI_MEMORY_NVS, "ACPI mailbox"),
            (
                clk.uefi_snapshot_phys,
                EFI_RUNTIME_SERVICES_DATA,
                "UEFI snapshot",
            ),
            (
                clk.uefi_mailbox_phys,
                EFI_RUNTIME_SERVICES_DATA,
                "UEFI mailbox",
            ),
        ];
        let mut distinct_addrs: std::collections::BTreeSet<u64> =
            std::collections::BTreeSet::<u64>::new();
        for (addr, ty, label) in expected_pages {
            if addr == 0 || (addr & 0xFFF) != 0 || !distinct_addrs.insert(addr) {
                return Err(PayloadError::HobError(format!(
                    "SKCL {label} page {addr:#x} must be non-zero, 4 KiB aligned, and distinct"
                )));
            }
            if !all_allocations.contains(&(addr, 4096, ty)) {
                return Err(PayloadError::HobError(format!(
                    "SKCL {label} page {addr:#x} missing exact 4 KiB MemoryAllocation HOB (type {ty})"
                )));
            }
        }
    }

    // R21-P2-01: Cross-check optional SKRH private reset mailbox HOB against its exact
    // EfiRuntimeServicesData allocation and verify non-aliasing with SKCL pages!
    if let Some(rst) = reset_hob {
        if rst.epoch == 0 {
            return Err(PayloadError::HobError(String::from(
                "SKRH reset HOB epoch must be non-zero",
            )));
        }
        if rst.mailbox_phys == 0 || (rst.mailbox_phys & 0xFFF) != 0 {
            return Err(PayloadError::HobError(format!(
                "SKRH reset mailbox page {:#x} must be non-zero and 4 KiB aligned",
                rst.mailbox_phys
            )));
        }
        if let Some(clk) = clock_hob {
            if rst.epoch != clk.epoch {
                return Err(PayloadError::HobError(format!(
                    "SKRH epoch ({}) disagrees with SKCL epoch ({})",
                    rst.epoch, clk.epoch
                )));
            }
            if [
                clk.acpi_snapshot_phys,
                clk.acpi_mailbox_phys,
                clk.uefi_snapshot_phys,
                clk.uefi_mailbox_phys,
            ]
            .contains(&rst.mailbox_phys)
            {
                return Err(PayloadError::HobError(format!(
                    "SKRH reset mailbox page {:#x} aliases an SKCL clock page",
                    rst.mailbox_phys
                )));
            }
        }
        if !all_allocations.contains(&(rst.mailbox_phys, 4096, EFI_RUNTIME_SERVICES_DATA)) {
            return Err(PayloadError::HobError(format!(
                "SKRH reset mailbox page {:#x} missing exact 4 KiB MemoryAllocation HOB (EfiRuntimeServicesData)",
                rst.mailbox_phys
            )));
        }
    }

    // R22-P1-01: Validate optional SKTP TPM 2.0 CRB lease HOB!
    if let Some(tpm) = tpm_hob {
        if tpm.epoch == 0
            || tpm.mmio_base == 0
            || (tpm.mmio_base & 0xFFF) != 0
            || tpm.mmio_length < 0x5000
            || tpm.start_method != 7
        {
            return Err(PayloadError::HobError(format!(
                "SKTP TPM lease HOB invalid (epoch={}, mmio_base={:#x}, len={:#x}, method={})",
                tpm.epoch, tpm.mmio_base, tpm.mmio_length, tpm.start_method
            )));
        }
        if let Some(clk) = clock_hob
            && tpm.epoch != clk.epoch
        {
            return Err(PayloadError::HobError(format!(
                "SKTP epoch ({}) disagrees with SKCL epoch ({})",
                tpm.epoch, clk.epoch
            )));
        }
    }

    // Stage 6B + R23-P2-01: Validate optional SKNV pre-seeded EMU NVRAM HOB against exact
    // EfiRuntimeServicesData allocation and non-overlap with SKCL / SKRH pages!
    let ranges_overlap = |a_start: u64, a_len: u64, b_start: u64, b_len: u64| -> bool {
        match (a_start.checked_add(a_len), b_start.checked_add(b_len)) {
            (Some(a_end), Some(b_end)) => a_start < b_end && b_start < a_end,
            _ => true,
        }
    };
    if let Some(nv) = nvram_hob {
        if nv.epoch == 0
            || nv.store_phys == 0
            || (nv.store_phys & 0xFFF) != 0
            || nv.store_size != SIDEKERNEL_NVRAM_STORE_SIZE
        {
            return Err(PayloadError::HobError(format!(
                "SKNV NVRAM HOB invalid (epoch={}, store_phys={:#x}, store_size={:#x})",
                nv.epoch, nv.store_phys, nv.store_size
            )));
        }
        let nv_len: u64 = u64::from(nv.store_size);
        if let Some(clk) = clock_hob {
            if nv.epoch != clk.epoch {
                return Err(PayloadError::HobError(format!(
                    "SKNV epoch ({}) disagrees with SKCL epoch ({})",
                    nv.epoch, clk.epoch
                )));
            }
            for clk_page in [
                clk.acpi_snapshot_phys,
                clk.acpi_mailbox_phys,
                clk.uefi_snapshot_phys,
                clk.uefi_mailbox_phys,
            ] {
                if ranges_overlap(nv.store_phys, nv_len, clk_page, 4096) {
                    return Err(PayloadError::HobError(format!(
                        "SKNV NVRAM store [{:#x}..+{nv_len:#x}) overlaps SKCL clock page {clk_page:#x}",
                        nv.store_phys
                    )));
                }
            }
        }
        if let Some(rst) = reset_hob
            && ranges_overlap(nv.store_phys, nv_len, rst.mailbox_phys, 4096)
        {
            return Err(PayloadError::HobError(format!(
                "SKNV NVRAM store [{:#x}..+{nv_len:#x}) overlaps SKRH reset page {:#x}",
                nv.store_phys, rst.mailbox_phys
            )));
        }
        if !all_allocations.contains(&(nv.store_phys, nv_len, EFI_RUNTIME_SERVICES_DATA)) {
            return Err(PayloadError::HobError(format!(
                "SKNV NVRAM store [{:#x}..+{:#x}) missing exact MemoryAllocation HOB (EfiRuntimeServicesData)",
                nv.store_phys, nv.store_size
            )));
        }
    }

    // Stage 7A: Validate optional Universal Payload SMBIOS 3.0 HOB against exact 16 KiB
    // EfiRuntimeServicesData allocation and non-overlap with SKCL / SKRH / SKNV!
    if let Some(smb) = smbios3_hob {
        let smb_len: u64 = sidekernel_partition::SMBIOS_TABLE_SIZE_BYTES;
        if smb.entry_point_phys == 0 || (smb.entry_point_phys & 0xFFF) != 0 {
            return Err(PayloadError::HobError(format!(
                "SMBIOS 3.0 HOB entry_point_phys ({:#x}) must be non-zero and 4 KiB aligned",
                smb.entry_point_phys
            )));
        }
        if let Some(clk) = clock_hob {
            for clk_page in [
                clk.acpi_snapshot_phys,
                clk.acpi_mailbox_phys,
                clk.uefi_snapshot_phys,
                clk.uefi_mailbox_phys,
            ] {
                if ranges_overlap(smb.entry_point_phys, smb_len, clk_page, 4096) {
                    return Err(PayloadError::HobError(format!(
                        "SMBIOS 3.0 region {:#x} overlaps SKCL clock page {clk_page:#x}",
                        smb.entry_point_phys
                    )));
                }
            }
        }
        if let Some(rst) = reset_hob
            && ranges_overlap(smb.entry_point_phys, smb_len, rst.mailbox_phys, 4096)
        {
            return Err(PayloadError::HobError(format!(
                "SMBIOS 3.0 region {:#x} overlaps SKRH reset page {:#x}",
                smb.entry_point_phys, rst.mailbox_phys
            )));
        }
        if let Some(nv) = nvram_hob
            && ranges_overlap(
                smb.entry_point_phys,
                smb_len,
                nv.store_phys,
                u64::from(nv.store_size),
            )
        {
            return Err(PayloadError::HobError(format!(
                "SMBIOS 3.0 region {:#x} overlaps SKNV NVRAM store {:#x}",
                smb.entry_point_phys, nv.store_phys
            )));
        }
        if !all_allocations.contains(&(smb.entry_point_phys, smb_len, EFI_RUNTIME_SERVICES_DATA)) {
            return Err(PayloadError::HobError(format!(
                "SMBIOS 3.0 region [{:#x}..+{smb_len:#x}) missing exact MemoryAllocation HOB (EfiRuntimeServicesData)",
                smb.entry_point_phys
            )));
        }
    }

    let pci_option_roms_vec: Vec<DecodedPciRomEntry> = pci_option_roms.unwrap_or_default();
    for (idx, rom) in pci_option_roms_vec.iter().enumerate() {
        let aligned_len: u64 = rom
            .rom_byte_len
            .checked_add(0xFFF)
            .map(|v: u64| v & !0xFFF)
            .ok_or_else(|| PayloadError::HobError(String::from("SKOR aligned length overflow")))?;
        if !all_allocations.contains(&(rom.rom_phys_base, aligned_len, EFI_BOOT_SERVICES_DATA)) {
            return Err(PayloadError::HobError(format!(
                "SKOR Option ROM [{:#x}..+{aligned_len:#x}) missing exact MemoryAllocation HOB (EfiBootServicesData)",
                rom.rom_phys_base
            )));
        }
        // R38-P2-01: Reject duplicate (segment, bus, devfn) and overlapping page-aligned ROM ranges!
        for prev in &pci_option_roms_vec[..idx] {
            if (prev.segment, prev.bus, prev.devfn) == (rom.segment, rom.bus, rom.devfn) {
                return Err(PayloadError::HobError(format!(
                    "duplicate SKOR entry for PCI {:04x}:{:02x}:{:02x}.{}",
                    rom.segment,
                    rom.bus,
                    rom.devfn >> 3,
                    rom.devfn & 0x7
                )));
            }
            let prev_aligned: u64 = prev
                .rom_byte_len
                .checked_add(0xFFF)
                .map(|v: u64| v & !0xFFF)
                .ok_or_else(|| {
                    PayloadError::HobError(String::from("SKOR aligned length overflow"))
                })?;
            if ranges_overlap(
                rom.rom_phys_base,
                aligned_len,
                prev.rom_phys_base,
                prev_aligned,
            ) {
                return Err(PayloadError::HobError(format!(
                    "SKOR Option ROM [{:#x}..+{aligned_len:#x}) overlaps [{:#x}..+{prev_aligned:#x})",
                    rom.rom_phys_base, prev.rom_phys_base
                )));
            }
        }
    }

    let occupied_vec: Vec<DecodedOccupiedRange> = occupied_ranges.ok_or_else(|| {
        PayloadError::HobError(String::from("missing SKOC occupied-ranges GUID HOB"))
    })?;
    if system_memory_descriptor_count > SK_WS_MAX_RESOURCES {
        return Err(PayloadError::HobError(format!(
            "SystemMemory descriptor count ({system_memory_descriptor_count}) exceeds SK_WS_MAX_RESOURCES ({SK_WS_MAX_RESOURCES})"
        )));
    }
    if occupied_vec.len() > SK_WS_MAX_OCCUPIED {
        return Err(PayloadError::HobError(format!(
            "SKOC occupied range count ({}) exceeds SK_WS_MAX_OCCUPIED ({SK_WS_MAX_OCCUPIED})",
            occupied_vec.len()
        )));
    }
    if all_allocations.len() > SK_WS_MAX_OCCUPIED {
        return Err(PayloadError::HobError(format!(
            "MemoryAllocation HOB count ({}) exceeds SK_WS_MAX_OCCUPIED ({SK_WS_MAX_OCCUPIED})",
            all_allocations.len()
        )));
    }

    // R7-P0-04: Verify SKOC completely covers BOTH the PHIT hob_pool AND EVERY MemoryAllocation HOB!
    let is_covered_by_skoc = |target_base: u64, target_end: u64| -> bool {
        let mut ov: Vec<(u64, u64)> = occupied_vec
            .iter()
            .filter_map(|o: &DecodedOccupiedRange| {
                let oe: u64 = o.base.checked_add(o.length)?;
                if o.base < target_end && target_base < oe {
                    Some((o.base.max(target_base), oe.min(target_end)))
                } else {
                    None
                }
            })
            .collect();
        ov.sort_unstable();
        let mut cursor: u64 = target_base;
        for (s, e) in ov {
            if s > cursor {
                return false;
            }
            cursor = cursor.max(e);
            if cursor >= target_end {
                return true;
            }
        }
        cursor >= target_end
    };
    if !is_covered_by_skoc(phit_mem_bottom, phit_mem_top) {
        return Err(PayloadError::HobError(String::from(
            "inconsistent SKOC: PHIT hob_pool is not covered by SKOC occupied ranges",
        )));
    }
    for &(ab, alen, _) in &all_allocations {
        let ae: u64 = ab
            .checked_add(alen)
            .ok_or_else(|| PayloadError::HobError(String::from("allocation overflow")))?;
        if !is_covered_by_skoc(ab, ae) {
            return Err(PayloadError::HobError(format!(
                "inconsistent SKOC: MemoryAllocation [{ab:#x}..{ae:#x}) is not covered by SKOC occupied ranges"
            )));
        }
    }

    let ws_base: u64 = hobs.selected_workspace.base;
    let ws_end: u64 = hobs
        .selected_workspace
        .checked_end_exclusive()
        .ok_or_else(|| PayloadError::HobError(String::from("selected_workspace overflow")))?;
    let ws_in_sysmem: bool = sys_mem_ranges
        .iter()
        .any(|&(mb, me): &(u64, u64)| ws_base >= mb && ws_end <= me);
    if !ws_in_sysmem {
        return Err(PayloadError::HobError(String::from(
            "selected_workspace lies outside decoded SystemMemory ResourceDescriptors",
        )));
    }
    for occ in &occupied_vec {
        let occ_end: u64 = occ.base + occ.length;
        if ws_base < occ_end && occ.base < ws_end {
            return Err(PayloadError::HobError(format!(
                "selected_workspace [{ws_base:#x}..{ws_end:#x}) overlaps SKOC occupied range [{:#x}..{occ_end:#x})",
                occ.base
            )));
        }
    }

    // M7.2: Simulate EDK II GCD + DXE EFI memory map (Gcd.c:2765-2794 + Page.c:2036-2047)!
    let simulated_efi_memory_map: Vec<SimulatedEfiMemoryDescriptor> =
        simulate_efi_memory_map(&sys_mem_ranges, &all_allocations)?;

    Ok(DecodedHobSummary {
        phit_mem_bottom,
        phit_mem_top,
        phit_end_ptr,
        phit_free_bottom,
        acpi_rsdp,
        extra_data,
        fv_boot_services_allocations,
        root_bridges: roots_vec,
        segment_infos: segs_vec,
        graphics_pixels_per_scanline,
        acpi_reclaim_alloc_base,
        acpi_reclaim_alloc_len,
        clock_hob,
        reset_hob,
        tpm_hob,
        nvram_hob,
        smbios3_hob,
        pci_option_roms: pci_option_roms_vec,
        occupied_ranges: occupied_vec,
        system_memory_ranges: sys_mem_ranges,
        simulated_efi_memory_map,
        cpu_phys_bits,
        system_memory_descriptor_count,
    })
}

/// Simulates EDK II DXE Core GCD initialization + EFI memory map generation:
/// - Rejects overlapping SystemMemory resource descriptors and overlapping allocations
/// - Rejects any allocation not completely backed by SystemMemory
/// - Overlays typed allocations onto `EfiConventionalMemory` (`7`)
/// - Sets `EFI_MEMORY_RUNTIME` strictly on `EfiRuntimeServicesData` (`6`) (matching `Page.c:2036-2047`)
/// - Coalesces adjacent descriptors with identical `(memory_type, attributes)`
fn simulate_efi_memory_map(
    sys_mem: &[(u64, u64)],
    allocs: &[(u64, u64, u32)],
) -> Result<Vec<SimulatedEfiMemoryDescriptor>, PayloadError> {
    let mut mem: Vec<(u64, u64)> = sys_mem.to_vec();
    mem.sort_unstable();
    for pair in mem.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(PayloadError::HobError(String::from(
                "overlapping SystemMemory ResourceDescriptor HOBs",
            )));
        }
    }
    let mut sorted_allocs: Vec<(u64, u64, u32)> = allocs
        .iter()
        .map(|&(b, l, t): &(u64, u64, u32)| (b, b + l, t))
        .collect();
    sorted_allocs.sort_unstable();
    for pair in sorted_allocs.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(PayloadError::HobError(String::from(
                "overlapping MemoryAllocation HOBs in EFI memory map simulation",
            )));
        }
    }
    for &(ab, ae, _) in &sorted_allocs {
        let covered: bool = mem
            .iter()
            .any(|&(mb, me): &(u64, u64)| ab >= mb && ae <= me);
        if !covered {
            return Err(PayloadError::HobError(format!(
                "MemoryAllocation [{ab:#x}..{ae:#x}) lies outside SystemMemory ResourceDescriptors"
            )));
        }
    }

    let mut raw_descs: Vec<SimulatedEfiMemoryDescriptor> =
        Vec::<SimulatedEfiMemoryDescriptor>::new();
    for &(mb, me) in &mem {
        let mut cursor: u64 = mb;
        for &(ab, ae, mem_type) in &sorted_allocs {
            if ae <= mb || ab >= me {
                continue;
            }
            if ab > cursor {
                raw_descs.push(SimulatedEfiMemoryDescriptor {
                    physical_start: cursor,
                    length: ab - cursor,
                    memory_type: EFI_CONVENTIONAL_MEMORY,
                    attributes: 0,
                });
            }
            let attrs: u64 = if mem_type == EFI_RUNTIME_SERVICES_DATA {
                EFI_MEMORY_RUNTIME
            } else {
                0
            };
            raw_descs.push(SimulatedEfiMemoryDescriptor {
                physical_start: ab,
                length: ae - ab,
                memory_type: mem_type,
                attributes: attrs,
            });
            cursor = ae;
        }
        if cursor < me {
            raw_descs.push(SimulatedEfiMemoryDescriptor {
                physical_start: cursor,
                length: me - cursor,
                memory_type: EFI_CONVENTIONAL_MEMORY,
                attributes: 0,
            });
        }
    }

    let mut merged: Vec<SimulatedEfiMemoryDescriptor> = Vec::<SimulatedEfiMemoryDescriptor>::new();
    for desc in raw_descs {
        if let Some(last) = merged.last_mut()
            && last.physical_start + last.length == desc.physical_start
            && last.memory_type == desc.memory_type
            && last.attributes == desc.attributes
        {
            last.length += desc.length;
            continue;
        }
        merged.push(desc);
    }
    Ok(merged)
}

fn rd_u16(buf: &[u8], off: usize) -> Result<u16, PayloadError> {
    let s: &[u8] = buf
        .get(off..off + 2)
        .ok_or_else(|| PayloadError::HobError(String::from("unexpected EOF reading u16")))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn rd_u32(buf: &[u8], off: usize) -> Result<u32, PayloadError> {
    let s: &[u8] = buf
        .get(off..off + 4)
        .ok_or_else(|| PayloadError::HobError(String::from("unexpected EOF reading u32")))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn rd_u64(buf: &[u8], off: usize) -> Result<u64, PayloadError> {
    let s: &[u8] = buf
        .get(off..off + 8)
        .ok_or_else(|| PayloadError::HobError(String::from("unexpected EOF reading u64")))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use sidekernel_acpi::{AcpiBundle, build_acpi_bundle};
    use sidekernel_partition::{
        ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, PartitionCpu, PartitionPlan,
        PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
        PrivateMemoryLayout, TimerPolicy,
    };

    use super::*;
    use crate::elf::{
        ValidatedElfPayload, build_spec_valid_universal_payload_elf, validate_elf64_payload,
    };
    use crate::hob::{
        EFI_RESERVED_MEMORY_TYPE, FirmwareProfile, FirmwareVolumePlacement, GraphicsInfoHob,
        HobLayoutConfig, build_universal_payload_hobs, required_edk2_workspace_size,
    };

    /// Sample plan with BOTH a below-4-GiB usable RAM pool (for stock X64 `MpInitLib` DXE
    /// workspace + staging) and a large high RAM pool above 4 GiB.
    fn sample_two_root_plan() -> PartitionPlan {
        let low_4g_ram: PhysicalRange =
            PhysicalRange::new(0x4000_0000, 0x2000_0000, MemoryKind::UsableRam).expect("below4g");
        let high_ram: PhysicalRange =
            PhysicalRange::new(0x1_0000_0000, 0x2_0000_0000, MemoryKind::UsableRam).expect("high");
        let low: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let acpi: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");
        let win32_a: PciApertureWindow = PciApertureWindow {
            base: 0xD000_0000,
            length: 0x0200_0000,
            space: MemorySpaceKind::Mem32,
        };
        let win64_a: PciApertureWindow = PciApertureWindow {
            base: 0x10_0000_0000,
            length: 0x04_0000_0000,
            space: MemorySpaceKind::PrefetchMem64,
        };
        let win32_b: PciApertureWindow = PciApertureWindow {
            base: 0xD400_0000,
            length: 0x0100_0000,
            space: MemorySpaceKind::Mem32,
        };
        let fb_bar: DeviceBar = DeviceBar {
            base: 0xD000_0000,
            length: 0x0100_0000,
            space: MemorySpaceKind::Mem32,
        };
        PartitionPlanBuilder {
            bsp_apic_id: 10,
            cpus: vec![PartitionCpu {
                linux_cpu_id: 10,
                apic_id: 10,
                acpi_uid: 0,
                package_id: 0,
                core_id: 5,
            }],
            host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
            ram: vec![low_4g_ram, high_ram],
            low_memory: vec![low],
            acpi_reclaim: acpi,
            pci_roots: vec![
                PciRootBridge {
                    segment: 0,
                    start_bus: 3,
                    end_bus: 3,
                    acpi_uid: 3,
                    ecam_base_bus0: 0xE000_0000,
                    osc_granted_control_mask: 0x15,
                    mmio_windows: vec![win32_a, win64_a],
                },
                PciRootBridge {
                    segment: 1,
                    start_bus: 3,
                    end_bus: 4,
                    acpi_uid: 4,
                    ecam_base_bus0: 0xF000_0000,
                    osc_granted_control_mask: 0x15,
                    mmio_windows: vec![win32_b],
                },
            ],
            devices: vec![PciLease {
                segment: 0,
                bus: 3,
                devfn: 0,
                iommu_group: 18,
                class_code: Some(0x030000),
                bars: vec![fb_bar],
            }],
            dma_ranges: vec![low_4g_ram, high_ram],
            timer: TimerPolicy::default(),
            tpm: None,
            private_memory: Some(PrivateMemoryLayout {
                epoch: 1,
                clock: Some(ClockMemoryLayout {
                    acpi_snapshot_phys: 0x7F10_0000,
                    acpi_mailbox_phys: 0x7F10_1000,
                    uefi_snapshot_phys: 0x7F10_2000,
                    uefi_mailbox_phys: 0x7F10_3000,
                }),
                display: None,
                reset_mailbox_phys: None,
                nvram_store_phys: None,
                smbios3_table_phys: None,
                phantom_ioapic_phys: None,
            }),
            direct_physical_msi: true,
        }
        .build()
        .expect("plan")
    }

    fn verified_test_profile() -> FirmwareProfile {
        FirmwareProfile {
            cpu_supports_1g_pages: true,
            patched_multi_root_segment_info: true,
            clock_provider_wired: true,
            ..FirmwareProfile::default()
        }
    }

    #[test]
    fn upl_guid_bytes_match_edk2_stable202511() {
        assert_eq!(
            GUID_UNIVERSAL_PAYLOAD_ACPI_TABLE,
            [
                0x06, 0x95, 0x9A, 0x9F, 0x97, 0x55, 0x15, 0x45, 0xBA, 0xB6, 0x8B, 0xCD, 0xE7, 0x84,
                0xBA, 0x87
            ]
        );
        assert_eq!(
            GUID_UNIVERSAL_PAYLOAD_EXTRA_DATA,
            [
                0xF6, 0xBA, 0xA5, 0x15, 0x91, 0x1C, 0x7D, 0x46, 0x9D, 0xFB, 0x31, 0x9D, 0x17, 0x8D,
                0x4B, 0xB4
            ]
        );
        assert_eq!(
            GUID_UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGE,
            [
                0xCB, 0xBA, 0x4E, 0xEC, 0x38, 0x26, 0x6E, 0x41, 0xBE, 0x80, 0xE5, 0xFA, 0x4B, 0x51,
                0x19, 0x01
            ]
        );
        assert_eq!(
            GUID_EFI_GRAPHICS_INFO,
            [
                0xCE, 0x2C, 0xF6, 0x39, 0x25, 0x68, 0x69, 0x46, 0xBB, 0x56, 0x54, 0x1A, 0xBA, 0x75,
                0x3A, 0x07
            ]
        );
        assert_eq!(
            GUID_UPL_PCI_SEGMENT_INFO,
            [
                0xA9, 0xE3, 0xE0, 0x37, 0xFC, 0xB3, 0x85, 0x4E, 0x97, 0x2B, 0x40, 0x82, 0xFC, 0x79,
                0x40, 0x54
            ]
        );
    }

    #[test]
    fn edk2_consumer_decodes_multi_fv_hobs_and_below_4g_workspace() {
        let plan: PartitionPlan = sample_two_root_plan();
        let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");
        // Place ELF, stack, page tables, uefi_fv, bds_fv in lower portion of 0x4000_0000..0x6000_0000,
        // and place PHIT hob_pool at 0x4400_0000..0x4404_0000 so EDK II Step 1 selects
        // [0x4404_0000..0x4804_0000) cleanly with ZERO overlap and strictly <= 4 GiB!
        let elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
        let elf: ValidatedElfPayload = validate_elf64_payload(&elf_bytes, &plan).expect("elf");
        assert!(elf.has_upld_info);
        assert_eq!(elf.firmware_volumes.len(), 2);
        assert_eq!(elf.uefi_fv().identifier_str(), "uefi_fv");
        assert!(elf.find_fv("bds_fv").is_some());

        let layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob_pool"),
            fv_placements: vec![
                FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
            ],
            stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(0x4005_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("pt"),
            cpu_phys_address_bits: 39,
            profile: verified_test_profile(),
            graphics: Some(GraphicsInfoHob {
                display_bdf: (0, 3, 0),
                framebuffer_base: 0xD000_0000,
                framebuffer_size: 1920 * 1080 * 4,
                width: 1920,
                height: 1080,
                pixels_per_scanline: 1920,
            }),
        };

        let hobs: HobList =
            build_universal_payload_hobs(&plan, &acpi, &elf, &layout).expect("hobs");
        // Verify Step 1 EDK II selection: immediately above hob_pool, ending <= 4 GiB!
        assert_eq!(hobs.selected_workspace.base, 0x4404_0000);
        assert_eq!(hobs.selected_workspace.length, 0x0400_0000);
        assert!(hobs.selected_workspace.end_exclusive() <= 0x1_0000_0000);

        let decoded: DecodedHobSummary = decode_edk2_hob_list(&hobs).expect("decode");
        assert_eq!(decoded.acpi_rsdp, acpi.rsdp_phys_addr);
        assert_eq!(decoded.extra_data.len(), 2);
        assert_eq!(decoded.extra_data[0].identifier, "uefi_fv");
        assert_eq!(decoded.extra_data[0].base, 0x4100_0000);
        assert_eq!(decoded.extra_data[1].identifier, "bds_fv");
        assert_eq!(decoded.extra_data[1].base, 0x4200_0000);
        assert_eq!(decoded.fv_boot_services_allocations.len(), 2);
        assert_eq!(decoded.root_bridges.len(), 2);
        assert_eq!(decoded.root_bridges[0].uid, 3);
        assert_eq!(decoded.root_bridges[1].uid, 4);
        assert_eq!(decoded.segment_infos.len(), 2);
        assert_eq!(decoded.graphics_pixels_per_scanline, Some(1920));
        assert_eq!(decoded.acpi_reclaim_alloc_base, plan.acpi_reclaim.base);
        assert_eq!(decoded.cpu_phys_bits, 39);

        // P1-17: Non-display PCI device (e.g. NVMe 0x010802 or missing class_code) MUST be rejected!
        let mut non_display_plan: PartitionPlan = plan.clone();
        non_display_plan.devices[0].class_code = Some(0x010802);
        assert!(build_universal_payload_hobs(&non_display_plan, &acpi, &elf, &layout).is_err());
        non_display_plan.devices[0].class_code = None;
        assert!(build_universal_payload_hobs(&non_display_plan, &acpi, &elf, &layout).is_err());
    }

    #[test]
    fn p0_1_regression_rejects_phit_workspace_colliding_with_live_allocations() {
        // Fragmented 68 MiB below-4G pool where ELF + stack + FVs split the pool so NO
        // collision-free 64 MiB workspace exists anywhere below 4 GiB -> MUST BE REJECTED!
        let mut plan: PartitionPlan = sample_two_root_plan();
        plan.ram[0] =
            PhysicalRange::new(0x4000_0000, 0x0440_0000, MemoryKind::UsableRam).expect("small");
        plan.dma_ranges[0] = plan.ram[0];
        let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");
        let elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
        let elf: ValidatedElfPayload = validate_elf64_payload(&elf_bytes, &plan).expect("elf");

        let colliding_layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x4008_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob_pool"),
            fv_placements: vec![
                FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
            ],
            stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(0x4005_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("pt"),
            cpu_phys_address_bits: 39,
            profile: verified_test_profile(),
            graphics: None,
        };

        let err: PayloadError = build_universal_payload_hobs(&plan, &acpi, &elf, &colliding_layout)
            .expect_err("fragmented pool with no collision-free 64 MiB workspace MUST fail");
        assert!(err.to_string().contains("collision-free"));
    }

    #[test]
    fn m7_2_skfb_largest_below_4g_never_wins_workspace_and_efi_memory_map_verified() {
        use crate::hob::select_edk2_workspace;
        use sidekernel_partition::DisplayRingLayout;

        // R6-05 TRUE Step-3 fallback test:
        // - ram[0] = 40 MiB [0x4000_0000..0x4280_0000): holds ELF + FVs + stack + PT + PHIT;
        //   smaller than 64 MiB so BOTH Step 1 AND Step 2 MUST fail!
        // - ram[1] = 128 MiB [0x5000_0000..0x5800_0000): clean below-4G alternate pool
        // - ram[2] = 8 GiB [0x1_0000_0000..0x3_0000_0000): above-4G pool
        // - SKFB   = ~256 MiB [0x8000_0000..0x9000_4000): LARGEST SystemMemory below 4 GiB!
        // Step 3 MUST subtract SKOC occupied ranges (including SKFB) and pick the top of ram[1]:
        // exact [0x5400_0000..0x5800_0000)!
        let mut plan: PartitionPlan = sample_two_root_plan();
        let small_phit_pool: PhysicalRange =
            PhysicalRange::new(0x4000_0000, 0x0280_0000, MemoryKind::UsableRam).expect("40m");
        let alt_low_pool: PhysicalRange =
            PhysicalRange::new(0x5000_0000, 0x0800_0000, MemoryKind::UsableRam).expect("128m");
        let high_pool: PhysicalRange = plan.ram[1];
        plan.ram = vec![small_phit_pool, alt_low_pool, high_pool];
        plan.dma_ranges = plan.ram.clone();
        let skfb_layout: DisplayRingLayout = DisplayRingLayout {
            base: 0x8000_0000,
            slot_count: 16,
            slot_capacity: 0x0100_0000,
        };
        if let Some(pm) = plan.private_memory.as_mut() {
            pm.display = Some(skfb_layout);
        }
        plan.validate().expect("valid plan with huge SKFB");

        let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");
        let elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
        let elf: ValidatedElfPayload = validate_elf64_payload(&elf_bytes, &plan).expect("elf");

        let layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x4240_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob"),
            fv_placements: vec![
                FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
            ],
            stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(0x4005_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("pt"),
            cpu_phys_address_bits: 39,
            profile: verified_test_profile(),
            graphics: None,
        };

        let hobs: HobList =
            build_universal_payload_hobs(&plan, &acpi, &elf, &layout).expect("hobs");
        let skfb_range: PhysicalRange = skfb_layout.as_physical_range().expect("skfb range");
        assert!(!hobs.selected_workspace.overlaps(skfb_range));
        assert_eq!(hobs.selected_workspace.base, 0x5400_0000);
        assert_eq!(hobs.selected_workspace.length, 0x0400_0000);

        let decoded: DecodedHobSummary = decode_edk2_hob_list(&hobs).expect("decode");
        assert!(decoded.occupied_ranges.len() >= 8);
        let clk: DecodedClockHob = decoded.clock_hob.expect("SKCL HOB present");
        assert_eq!(clk.version, 2);
        assert_eq!(clk.epoch, 1);

        // Re-run `select_edk2_workspace` purely from the decoded SKOC occupied ranges to prove
        // binary-HOB parity between host staging and Patch 0002's consumer!
        let mut sys_mem_from_plan: Vec<PhysicalRange> = plan.ram.clone();
        sys_mem_from_plan.extend_from_slice(&plan.low_memory);
        sys_mem_from_plan.push(plan.acpi_reclaim);
        sys_mem_from_plan.extend_from_slice(
            &plan
                .private_memory
                .expect("pm")
                .validated_ranges()
                .expect("priv"),
        );
        let decoded_occ_ranges: Vec<PhysicalRange> = decoded
            .occupied_ranges
            .iter()
            .map(|o: &DecodedOccupiedRange| {
                PhysicalRange::new(o.base, o.length, MemoryKind::UsableRam).expect("occ")
            })
            .collect();
        let replayed_ws: PhysicalRange = select_edk2_workspace(
            &sys_mem_from_plan,
            &decoded_occ_ranges,
            layout.hob_pool,
            0x0400_0000,
            0x1_0000_0000,
        )
        .expect("replayed Step 3");
        assert_eq!(replayed_ws, hobs.selected_workspace);

        assert!(decoded.verify_efi_memory_coverage(0x7F10_0000, 8192, EFI_ACPI_MEMORY_NVS, false));
        assert!(decoded.verify_efi_memory_coverage(
            0x7F10_2000,
            8192,
            EFI_RUNTIME_SERVICES_DATA,
            true
        ));
        assert!(decoded.verify_efi_memory_coverage(
            skfb_range.base,
            skfb_range.length,
            EFI_RESERVED_MEMORY_TYPE,
            false
        ));
        assert!(decoded.verify_efi_memory_coverage(
            plan.acpi_reclaim.base,
            plan.acpi_reclaim.length,
            EFI_ACPI_RECLAIM_MEMORY,
            false
        ));
        assert!(decoded.verify_efi_memory_coverage(
            0x4100_0000,
            0x0002_0000,
            EFI_BOOT_SERVICES_DATA,
            false
        ));
        assert!(!decoded.verify_efi_memory_coverage(
            0x7F10_0000,
            4096,
            EFI_CONVENTIONAL_MEMORY,
            false
        ));
        assert!(!decoded.verify_efi_memory_coverage(
            skfb_range.base,
            4096,
            EFI_CONVENTIONAL_MEMORY,
            false
        ));

        // R6-05: Also verify PHIT above 4 GiB falls back cleanly into alt_low_pool below 4 GiB!
        let high_elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x1_0010_0000, 0x0002_0000, Some(0x0001_0000));
        let high_elf: ValidatedElfPayload =
            validate_elf64_payload(&high_elf_bytes, &plan).expect("high elf");
        let high_phit_layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x1_0400_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("high hob"),
            fv_placements: vec![
                FirmwareVolumePlacement::new("uefi_fv", 0x1_0100_0000),
                FirmwareVolumePlacement::new("bds_fv", 0x1_0200_0000),
            ],
            stack_region: PhysicalRange::new(0x1_0020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("high stack"),
            page_table_region: PhysicalRange::new(
                0x1_0005_0000,
                0x0001_0000,
                MemoryKind::UsableRam,
            )
            .expect("high pt"),
            cpu_phys_address_bits: 39,
            profile: verified_test_profile(), // require_below_4g_workspace = true!
            graphics: None,
        };
        let high_phit_hobs: HobList =
            build_universal_payload_hobs(&plan, &acpi, &high_elf, &high_phit_layout)
                .expect("high PHIT should fall back cleanly to below-4G Step 3 pool");
        assert_eq!(high_phit_hobs.selected_workspace.base, 0x5400_0000);
        assert_eq!(high_phit_hobs.selected_workspace.length, 0x0400_0000);
    }

    #[test]
    fn p0_2_regression_rejects_above_4g_workspace_for_stock_mp_profile() {
        // Above-4G-only usable RAM: NO collision-free 64 MiB workspace exists <= 4 GiB!
        let mut plan: PartitionPlan = sample_two_root_plan();
        let high_only: PhysicalRange = plan.ram[1];
        plan.ram = vec![high_only];
        plan.dma_ranges = vec![high_only];
        plan.validate().expect("high-only plan valid");

        let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");
        let elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x1_0010_0000, 0x0002_0000, Some(0x0001_0000));
        let elf: ValidatedElfPayload = validate_elf64_payload(&elf_bytes, &plan).expect("elf");

        let above_4g_layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x1_0400_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob_pool"),
            fv_placements: vec![
                FirmwareVolumePlacement::new("uefi_fv", 0x1_0100_0000),
                FirmwareVolumePlacement::new("bds_fv", 0x1_0200_0000),
            ],
            stack_region: PhysicalRange::new(0x1_0020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(
                0x1_0005_0000,
                0x0001_0000,
                MemoryKind::UsableRam,
            )
            .expect("pt"),
            cpu_phys_address_bits: 39,
            profile: verified_test_profile(), // require_below_4g_workspace = true!
            graphics: None,
        };

        let err: PayloadError = build_universal_payload_hobs(&plan, &acpi, &elf, &above_4g_layout)
            .expect_err("above-4G-only RAM MUST be rejected under stock MpInitLib profile");
        assert!(err.to_string().contains("0x100000000"));
    }

    #[test]
    fn p0_3_p0_4_and_p1_1_regressions() {
        let plan: PartitionPlan = sample_two_root_plan();
        let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");

        // P1-1: 44-bit with 2 MiB pages requires > 64 MiB (16,417 PT pages + 16 MiB headroom).
        let ws_44_2m: u64 = required_edk2_workspace_size(44, false).expect("44b 2M");
        assert!(ws_44_2m > 0x0400_0000);

        // P0-3: Reject ET_DYN PIE ELF.
        let mut pie_elf: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
        pie_elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        assert!(validate_elf64_payload(&pie_elf, &plan).is_err());

        // P0-4: Missing bds_fv fails under default boot profile.
        let no_bds_elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, None);
        let no_bds_elf: ValidatedElfPayload =
            validate_elf64_payload(&no_bds_elf_bytes, &plan).expect("elf parses");
        let layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob"),
            fv_placements: vec![FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000)],
            stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(0x4005_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("pt"),
            cpu_phys_address_bits: 39,
            profile: verified_test_profile(),
            graphics: None,
        };
        assert!(build_universal_payload_hobs(&plan, &acpi, &no_bds_elf, &layout).is_err());

        // P0-7: Fail-closed FirmwareProfile::default() MUST reject Windows-strict CMOS-absent plan
        // when clock_provider_wired=false!
        let valid_elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
        let valid_elf: ValidatedElfPayload =
            validate_elf64_payload(&valid_elf_bytes, &plan).expect("valid elf");
        let default_layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob"),
            fv_placements: vec![
                FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
            ],
            stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(0x4005_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("pt"),
            cpu_phys_address_bits: 39,
            profile: FirmwareProfile::default(),
            graphics: None,
        };
        assert!(build_universal_payload_hobs(&plan, &acpi, &valid_elf, &default_layout).is_err());

        // R9-P0-01: Production evidence fails closed today; offline synthetic evidence requires
        // authenticated `firmware/` policies, real ELF64 header, and 100% per-module disassembly!
        use crate::hob::{CpuCapabilities, VerifiedFirmwareProfile};
        use sidekernel_firmware_audit::{
            EvidenceProvenance, LibraryPolicy, NormalizedBuildReport, REQUIRED_CORE_MODULES,
            SealedFirmwareAuditEvidence, mint_offline_synthetic_evidence,
            mint_production_firmware_evidence, parse_library_policy, sha256_bytes,
        };
        use std::collections::{BTreeMap, BTreeSet};
        use std::path::PathBuf;
        let fw_dir: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace")
            .join("firmware");
        let lib_pol: LibraryPolicy = parse_library_policy(
            &std::fs::read_to_string(fw_dir.join("policy/libraries.toml")).expect("lib"),
        )
        .expect("parse lib");
        let req = |cls: &str| -> (String, String) {
            (
                String::from(cls),
                lib_pol.required_bindings.get(cls).expect("cls").clone(),
            )
        };
        let norm_rep: NormalizedBuildReport = NormalizedBuildReport {
            resolved_modules: REQUIRED_CORE_MODULES
                .iter()
                .map(|s: &&str| (*s).to_string())
                .collect(),
            fv_modules: REQUIRED_CORE_MODULES
                .iter()
                .map(|s: &&str| (*s).to_string())
                .collect::<BTreeSet<String>>(),
            module_libraries: BTreeMap::from([
                (
                    String::from("UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf"),
                    BTreeMap::from([
                        req("WorkspaceSelectionLib"),
                        req("DebugLib"),
                        req("SerialPortLib"),
                    ]),
                ),
                (
                    String::from("OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf"),
                    BTreeMap::from([req("TimerLib"), req("DebugLib")]),
                ),
                (
                    String::from("SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf"),
                    BTreeMap::from([req("DebugLib")]),
                ),
                (
                    String::from("MdeModulePkg/Universal/BdsDxe/BdsDxe.inf"),
                    BTreeMap::from([
                        req("ResetSystemLib"),
                        req("MtrrLib"),
                        req("MicrocodeLib"),
                        req("Tpm2DeviceLib"),
                        req("Tcg2PhysicalPresenceLib"),
                        req("DebugLib"),
                    ]),
                ),
            ]),
            effective_pcds: BTreeMap::from([
                (
                    String::from("gUefiPayloadPkgTokenSpaceGuid.PcdHandOffFdtEnable"),
                    String::from("FALSE"),
                ),
                (
                    String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdPciDisableBusEnumeration"),
                    String::from("TRUE"),
                ),
                (
                    String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdPcieResizableBarSupport"),
                    String::from("FALSE"),
                ),
                (
                    String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdSrIovSupport"),
                    String::from("FALSE"),
                ),
                (
                    String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdEmuVariableNvModeEnable"),
                    String::from("TRUE"),
                ),
                (
                    String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdStatusCodeUseSerial"),
                    String::from("FALSE"),
                ),
                (
                    String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdAcpiS3Enable"),
                    String::from("FALSE"),
                ),
                (
                    String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdUse1GPageTable"),
                    String::from("TRUE"),
                ),
                (
                    String::from("gUefiCpuPkgTokenSpaceGuid.PcdFirstTimeWakeUpAPsBySipi"),
                    String::from("FALSE"),
                ),
                (
                    String::from("gUefiCpuPkgTokenSpaceGuid.PcdCpuMicrocodePatchAddress"),
                    String::from("0"),
                ),
                (
                    String::from("gUefiCpuPkgTokenSpaceGuid.PcdCpuMicrocodePatchRegionSize"),
                    String::from("0"),
                ),
                (
                    String::from("gUefiPayloadPkgTokenSpaceGuid.PcdSystemMemoryUefiRegionSize"),
                    String::from("0x04000000"),
                ),
                (
                    String::from("gEfiMdePkgTokenSpaceGuid.PcdFSBClock"),
                    String::from("24000000"),
                ),
                (
                    String::from("gUefiCpuPkgTokenSpaceGuid.PcdCpuCoreCrystalClockFrequency"),
                    String::from("24000000"),
                ),
            ]),
        };
        let full_disasm: BTreeMap<String, String> = REQUIRED_CORE_MODULES
            .iter()
            .map(|&m: &&str| (String::from(m), String::from("  401000:\t90\tnop\n")))
            .collect();
        // Production minting fails closed without upstream EDK II checkout, verified patches & build record!
        assert!(mint_production_firmware_evidence(&fw_dir, &fw_dir, &fw_dir).is_err());
        let sealed: SealedFirmwareAuditEvidence =
            mint_offline_synthetic_evidence(&fw_dir, &valid_elf_bytes, &norm_rep, &full_disasm)
                .expect("mint offline synthetic evidence");
        assert_eq!(
            sealed.provenance(),
            EvidenceProvenance::OfflineSyntheticFixture
        );
        let vfp: VerifiedFirmwareProfile =
            VerifiedFirmwareProfile::from_sealed_evidence(&sealed).expect("valid verified profile");
        assert_eq!(vfp.elf_sha256(), &sha256_bytes(&valid_elf_bytes));
        let resolved: FirmwareProfile = vfp.resolve_for_cpu(CpuCapabilities {
            supports_1g_pages: false,
        });
        assert!(!resolved.cpu_supports_1g_pages);
        assert!(resolved.clock_provider_wired);
    }

    #[test]
    fn p1_3_p1_4_fv_block_map_and_minimal_phit_rejection() {
        let plan: PartitionPlan = sample_two_root_plan();
        // Corrupt FV block map (zero out NumBlocks so sum != FvLength, recompute checksum).
        let mut bad_fv_elf: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
        // uefi_fv starts at 4096 + 256 + 56 = 4408.
        let fv_off: usize = 4096 + 256 + 56;
        bad_fv_elf[fv_off + 56..fv_off + 60].copy_from_slice(&0u32.to_le_bytes());
        bad_fv_elf[fv_off + 60..fv_off + 64].copy_from_slice(&0u32.to_le_bytes());
        let mut sum: u16 = 0;
        let mut i: usize = 0;
        while i < 72 {
            if i != 50 {
                sum = sum.wrapping_add(u16::from_le_bytes([
                    bad_fv_elf[fv_off + i],
                    bad_fv_elf[fv_off + i + 1],
                ]));
            }
            i += 2;
        }
        bad_fv_elf[fv_off + 50..fv_off + 52].copy_from_slice(&0u16.wrapping_sub(sum).to_le_bytes());
        assert!(validate_elf64_payload(&bad_fv_elf, &plan).is_err());

        // P1-4: Bare PHIT + End marker without CPU/ACPI/ExtraData MUST fail decode!
        let mut minimal: Vec<u8> = vec![0u8; 64];
        minimal[0..2].copy_from_slice(&EFI_HOB_TYPE_HANDOFF.to_le_bytes());
        minimal[2..4].copy_from_slice(&56u16.to_le_bytes());
        minimal[8..12].copy_from_slice(&EFI_HOB_HANDOFF_VERSION.to_le_bytes());
        minimal[16..24].copy_from_slice(&0x4404_0000u64.to_le_bytes());
        minimal[24..32].copy_from_slice(&0x4400_0000u64.to_le_bytes());
        minimal[32..40].copy_from_slice(&0x4404_0000u64.to_le_bytes());
        minimal[40..48].copy_from_slice(&0x4400_0040u64.to_le_bytes());
        minimal[48..56].copy_from_slice(&0x4400_0038u64.to_le_bytes());
        minimal[56..58].copy_from_slice(&EFI_HOB_TYPE_END_OF_HOB_LIST.to_le_bytes());
        minimal[58..60].copy_from_slice(&8u16.to_le_bytes());
        let bare_hobs: HobList = HobList {
            base_phys: 0x4400_0000,
            end_marker_phys: 0x4400_0038,
            free_memory_bottom: 0x4400_0040,
            selected_workspace: PhysicalRange::new(0x4404_0000, 0x0400_0000, MemoryKind::UsableRam)
                .expect("ws"),
            bytes: minimal,
        };
        assert!(decode_edk2_hob_list(&bare_hobs).is_err());
    }

    #[test]
    fn pi_hob_type_constants_match_edk2_pihob_h() {
        // Regression guard against Stage 2 live QEMU TCG finding where EFI_HOB_TYPE_CPU was 0x0009
        // (`EFI_HOB_TYPE_FV2`) instead of PI spec `0x0006`, causing DxeCore GCD to drop all HOBs.
        assert_eq!(EFI_HOB_TYPE_HANDOFF, 0x0001u16);
        assert_eq!(EFI_HOB_TYPE_MEMORY_ALLOCATION, 0x0002u16);
        assert_eq!(EFI_HOB_TYPE_RESOURCE_DESCRIPTOR, 0x0003u16);
        assert_eq!(EFI_HOB_TYPE_GUID_EXTENSION, 0x0004u16);
        assert_eq!(EFI_HOB_TYPE_CPU, 0x0006u16);
        assert_eq!(EFI_HOB_TYPE_END_OF_HOB_LIST, 0xFFFFu16);
    }

    #[test]
    fn m7_3a_c_and_rust_workspace_selection_match_bit_for_bit_over_binary_hobs() {
        use std::io::Write;
        use std::path::PathBuf;
        use std::process::{Child, Command, Output, Stdio};

        use sidekernel_partition::DisplayRingLayout;

        struct BinGuard(PathBuf);
        impl Drop for BinGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let crate_dir: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root: PathBuf = crate_dir
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let pkg_dir: PathBuf = repo_root.join("firmware/SideKernelPkg");
        let bin_path: PathBuf =
            repo_root.join(format!("target/sk_ws_parity_{}", std::process::id()));
        let _guard: BinGuard = BinGuard(bin_path.clone());

        let cc_status = Command::new("cc")
            .args([
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-DSIDEKERNEL_HOST_TEST=1",
                "-O1",
                "-g",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-fno-omit-frame-pointer",
            ])
            .arg(format!("-I{}", pkg_dir.join("Include").display()))
            .arg(pkg_dir.join("Library/WorkspaceSelectionLib/WorkspaceSelectionLib.c"))
            .arg(pkg_dir.join("Test/test_workspace_parity.c"))
            .arg("-o")
            .arg(&bin_path)
            .status()
            .expect("invoke cc");
        assert!(
            cc_status.success(),
            "C WorkspaceSelectionLib compile failed"
        );

        let run_c = |required_size: u64, max_end: u64, hob_bytes: &[u8]| -> String {
            let mut child: Child = Command::new(&bin_path)
                .arg("--hob-stdin")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn test_workspace_parity");
            let mut pkt: Vec<u8> = Vec::<u8>::with_capacity(20 + hob_bytes.len());
            pkt.extend_from_slice(&required_size.to_le_bytes());
            pkt.extend_from_slice(&max_end.to_le_bytes());
            pkt.extend_from_slice(&(hob_bytes.len() as u32).to_le_bytes());
            pkt.extend_from_slice(hob_bytes);
            child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(&pkt)
                .expect("write packet");
            let out: Output = child.wait_with_output().expect("wait C parity runner");
            assert!(
                out.status.success(),
                "C runner crashed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout)
                .expect("utf8 stdout")
                .trim()
                .to_string()
        };

        // Scenario A: Step 1 (immediately above PHIT pool).
        {
            let plan: PartitionPlan = sample_two_root_plan();
            let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");
            let elf_bytes: Vec<u8> =
                build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
            let elf: ValidatedElfPayload = validate_elf64_payload(&elf_bytes, &plan).expect("elf");
            let layout: HobLayoutConfig = HobLayoutConfig {
                hob_pool: PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam)
                    .expect("hob"),
                fv_placements: vec![
                    FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                    FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
                ],
                stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                    .expect("stack"),
                page_table_region: PhysicalRange::new(
                    0x4005_0000,
                    0x0001_0000,
                    MemoryKind::UsableRam,
                )
                .expect("pt"),
                cpu_phys_address_bits: 39,
                profile: verified_test_profile(),
                graphics: None,
            };
            let hobs: HobList =
                build_universal_payload_hobs(&plan, &acpi, &elf, &layout).expect("step1 hobs");
            let c_out: String = run_c(0x0400_0000, 0x1_0000_0000, &hobs.bytes);
            assert_eq!(
                c_out,
                format!(
                    "OK {:#x} {:#x}",
                    hobs.selected_workspace.base, hobs.selected_workspace.length
                )
            );
            assert_eq!(c_out, "OK 0x44040000 0x4000000");
        }

        // Scenario B: Step 2 (immediately below PHIT pool).
        {
            let mut plan: PartitionPlan = sample_two_root_plan();
            plan.ram[0] =
                PhysicalRange::new(0x4000_0000, 0x0800_0000, MemoryKind::UsableRam).expect("128m");
            plan.dma_ranges[0] = plan.ram[0];
            let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");
            let elf_bytes: Vec<u8> =
                build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
            let elf: ValidatedElfPayload = validate_elf64_payload(&elf_bytes, &plan).expect("elf");
            let layout: HobLayoutConfig = HobLayoutConfig {
                hob_pool: PhysicalRange::new(0x47FC_0000, 0x0004_0000, MemoryKind::UsableRam)
                    .expect("hob"),
                fv_placements: vec![
                    FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                    FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
                ],
                stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                    .expect("stack"),
                page_table_region: PhysicalRange::new(
                    0x4005_0000,
                    0x0001_0000,
                    MemoryKind::UsableRam,
                )
                .expect("pt"),
                cpu_phys_address_bits: 39,
                profile: verified_test_profile(),
                graphics: None,
            };
            let hobs: HobList =
                build_universal_payload_hobs(&plan, &acpi, &elf, &layout).expect("step2 hobs");
            let c_out: String = run_c(0x0400_0000, 0x1_0000_0000, &hobs.bytes);
            assert_eq!(
                c_out,
                format!(
                    "OK {:#x} {:#x}",
                    hobs.selected_workspace.base, hobs.selected_workspace.length
                )
            );
            assert_eq!(c_out, "OK 0x43fc0000 0x4000000");
        }

        // Scenario C: Step 3 SKFB fallback (huge 256 MiB SKFB below 4 GiB excluded) + PHIT above 4 GiB!
        {
            let mut plan: PartitionPlan = sample_two_root_plan();
            let small_pool: PhysicalRange =
                PhysicalRange::new(0x4000_0000, 0x0280_0000, MemoryKind::UsableRam).expect("40m");
            let alt_pool: PhysicalRange =
                PhysicalRange::new(0x5000_0000, 0x0800_0000, MemoryKind::UsableRam).expect("128m");
            let high_pool: PhysicalRange = plan.ram[1];
            plan.ram = vec![small_pool, alt_pool, high_pool];
            plan.dma_ranges = plan.ram.clone();
            if let Some(pm) = plan.private_memory.as_mut() {
                pm.display = Some(DisplayRingLayout {
                    base: 0x8000_0000,
                    slot_count: 16,
                    slot_capacity: 0x0100_0000,
                });
            }
            let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");
            let elf_bytes: Vec<u8> =
                build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
            let elf: ValidatedElfPayload = validate_elf64_payload(&elf_bytes, &plan).expect("elf");
            let layout: HobLayoutConfig = HobLayoutConfig {
                hob_pool: PhysicalRange::new(0x4240_0000, 0x0004_0000, MemoryKind::UsableRam)
                    .expect("hob"),
                fv_placements: vec![
                    FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                    FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
                ],
                stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                    .expect("stack"),
                page_table_region: PhysicalRange::new(
                    0x4005_0000,
                    0x0001_0000,
                    MemoryKind::UsableRam,
                )
                .expect("pt"),
                cpu_phys_address_bits: 39,
                profile: verified_test_profile(),
                graphics: None,
            };
            let hobs: HobList =
                build_universal_payload_hobs(&plan, &acpi, &elf, &layout).expect("step3 hobs");
            let c_out: String = run_c(0x0400_0000, 0x1_0000_0000, &hobs.bytes);
            assert_eq!(
                c_out,
                format!(
                    "OK {:#x} {:#x}",
                    hobs.selected_workspace.base, hobs.selected_workspace.length
                )
            );
            assert_eq!(c_out, "OK 0x54000000 0x4000000");

            // Negative test 1: corrupt SKOC GUID byte in binary HOB stream -> C rejects with ERR -3!
            let mut corrupted: Vec<u8> = hobs.bytes.clone();
            let pos: usize = corrupted
                .windows(16)
                .position(|w: &[u8]| w == GUID_SIDEKERNEL_OCCUPIED_RANGES)
                .expect("SKOC GUID present");
            corrupted[pos] ^= 0xFF;
            let c_err: String = run_c(0x0400_0000, 0x1_0000_0000, &corrupted);
            assert_eq!(c_err, "ERR -3");

            // Negative test 2 (R7-P0-04): shrink SKFB entry inside SKOC so it omits part of the
            // MemoryAllocation HOB for SKFB -> BOTH Rust decoder AND C selector MUST reject (ERR -7)!
            let mut shrunk_skoc: Vec<u8> = hobs.bytes.clone();
            let skfb_base_le: [u8; 8] = 0x8000_0000u64.to_le_bytes();
            let skoc_off: usize = pos + 16;
            let rel: usize = shrunk_skoc[skoc_off..]
                .windows(8)
                .position(|w: &[u8]| w == skfb_base_le)
                .expect("SKFB base in SKOC");
            let len_off: usize = skoc_off + rel + 8;
            shrunk_skoc[len_off..len_off + 8].copy_from_slice(&4096u64.to_le_bytes());
            let mut bad_hobs: HobList = hobs.clone();
            bad_hobs.bytes = shrunk_skoc.clone();
            assert!(decode_edk2_hob_list(&bad_hobs).is_err());
            assert_eq!(run_c(0x0400_0000, 0x1_0000_0000, &shrunk_skoc), "ERR -7");

            // Scenario D (R7-P2-05): GENUINE high PHIT above 4 GiB (0x1_0400_0000) falls back below 4 GiB!
            let high_elf_bytes: Vec<u8> = build_spec_valid_universal_payload_elf(
                0x1_0010_0000,
                0x0002_0000,
                Some(0x0001_0000),
            );
            let high_elf: ValidatedElfPayload =
                validate_elf64_payload(&high_elf_bytes, &plan).expect("high elf");
            let high_layout: HobLayoutConfig = HobLayoutConfig {
                hob_pool: PhysicalRange::new(0x1_0400_0000, 0x0004_0000, MemoryKind::UsableRam)
                    .expect("high hob"),
                fv_placements: vec![
                    FirmwareVolumePlacement::new("uefi_fv", 0x1_0100_0000),
                    FirmwareVolumePlacement::new("bds_fv", 0x1_0200_0000),
                ],
                stack_region: PhysicalRange::new(0x1_0020_0000, 0x0001_0000, MemoryKind::UsableRam)
                    .expect("high stack"),
                page_table_region: PhysicalRange::new(
                    0x1_0005_0000,
                    0x0001_0000,
                    MemoryKind::UsableRam,
                )
                .expect("high pt"),
                cpu_phys_address_bits: 39,
                profile: verified_test_profile(),
                graphics: None,
            };
            let high_hobs: HobList =
                build_universal_payload_hobs(&plan, &acpi, &high_elf, &high_layout)
                    .expect("high PHIT hobs");
            assert_eq!(high_hobs.selected_workspace.base, 0x5400_0000);
            assert_eq!(
                run_c(0x0400_0000, 0x1_0000_0000, &high_hobs.bytes),
                "OK 0x54000000 0x4000000"
            );

            // R8-P1-06: Raw selector parity — omitted hob_pool from raw occupied list MUST still
            // be subtracted in Step 3 in BOTH Rust and C!
            let raw_res: Vec<PhysicalRange> = vec![
                PhysicalRange::new(0x4000_0000, 0x0400_0000, MemoryKind::UsableRam).expect("64m"),
            ];
            let raw_hob: PhysicalRange =
                PhysicalRange::new(0x4200_0000, 0x0004_0000, MemoryKind::UsableRam).expect("hob");
            assert!(
                crate::select_edk2_workspace(&raw_res, &[], raw_hob, 0x0400_0000, 0x1_0000_0000)
                    .is_err()
            );

            // R8-P1-06 / R9-P2-06: Exact capacity boundaries (128 accepted, 129 rejected; 256 occupied
            // accepted, 257 rejected) using full >= 64 MiB descriptors so capacity is the ONLY gate!
            let cap_hob: PhysicalRange =
                PhysicalRange::new(0x1_0000_0000, 0x0004_0000, MemoryKind::UsableRam).expect("ch");
            let exact_128_res: Vec<PhysicalRange> = (0..SK_WS_MAX_RESOURCES)
                .map(|i: usize| {
                    PhysicalRange::new(
                        0x1_0000_0000 + (i as u64) * 0x0800_0000,
                        0x0500_0000, // 80 MiB (> 64 MiB workspace + 256 KiB PHIT!)
                        MemoryKind::UsableRam,
                    )
                    .expect("r128")
                })
                .collect();
            assert!(
                crate::select_edk2_workspace(
                    &exact_128_res,
                    &[],
                    cap_hob,
                    0x0400_0000,
                    0x100_0000_0000,
                )
                .is_ok()
            );
            let mut over_129_res: Vec<PhysicalRange> = exact_128_res;
            over_129_res.push(
                PhysicalRange::new(
                    0x1_0000_0000 + (SK_WS_MAX_RESOURCES as u64) * 0x0800_0000,
                    0x0500_0000,
                    MemoryKind::UsableRam,
                )
                .expect("r129"),
            );
            assert!(
                crate::select_edk2_workspace(
                    &over_129_res,
                    &[],
                    cap_hob,
                    0x0400_0000,
                    0x100_0000_0000,
                )
                .is_err()
            );
            let big_res: Vec<PhysicalRange> = vec![
                PhysicalRange::new(0x1_0000_0000, 0x2000_0000, MemoryKind::UsableRam)
                    .expect("512m"),
            ];
            let exact_256_occ: Vec<PhysicalRange> = (0..SK_WS_MAX_OCCUPIED)
                .map(|i: usize| {
                    PhysicalRange::new(
                        0x1_0004_0000 + (i as u64) * 0x1000,
                        0x1000,
                        MemoryKind::UsableRam,
                    )
                    .expect("o256")
                })
                .collect();
            assert!(
                crate::select_edk2_workspace(
                    &big_res,
                    &exact_256_occ,
                    cap_hob,
                    0x0400_0000,
                    0x100_0000_0000,
                )
                .is_ok()
            );
            let mut over_257_occ: Vec<PhysicalRange> = exact_256_occ;
            over_257_occ.push(
                PhysicalRange::new(
                    0x1_0004_0000 + (SK_WS_MAX_OCCUPIED as u64) * 0x1000,
                    0x1000,
                    MemoryKind::UsableRam,
                )
                .expect("o257"),
            );
            assert!(
                crate::select_edk2_workspace(
                    &big_res,
                    &over_257_occ,
                    cap_hob,
                    0x0400_0000,
                    0x100_0000_0000,
                )
                .is_err()
            );

            // R8-P1-06: Overlapping SystemMemory HOB descriptor in binary stream MUST fail in BOTH Rust & C!
            let mut ov_sysmem: Vec<u8> = hobs.bytes.clone();
            // Locate the second ResourceDescriptor (type=3, len=48) and shift its base to overlap the first!
            let mut off: usize = 0;
            let mut sysmem_offsets: Vec<usize> = Vec::<usize>::new();
            while off + 8 <= ov_sysmem.len() {
                let typ: u16 = u16::from_le_bytes([ov_sysmem[off], ov_sysmem[off + 1]]);
                let len: usize =
                    usize::from(u16::from_le_bytes([ov_sysmem[off + 2], ov_sysmem[off + 3]]));
                if typ == EFI_HOB_TYPE_RESOURCE_DESCRIPTOR && len == 48 {
                    let rt: u32 = u32::from_le_bytes([
                        ov_sysmem[off + 24],
                        ov_sysmem[off + 25],
                        ov_sysmem[off + 26],
                        ov_sysmem[off + 27],
                    ]);
                    if rt == 0 {
                        sysmem_offsets.push(off);
                    }
                }
                off += len;
            }
            assert!(sysmem_offsets.len() >= 2);
            let first_base: [u8; 8] = ov_sysmem[sysmem_offsets[0] + 32..sysmem_offsets[0] + 40]
                .try_into()
                .expect("base");
            ov_sysmem[sysmem_offsets[1] + 32..sysmem_offsets[1] + 40].copy_from_slice(&first_base);
            let mut ov_hobs: HobList = hobs.clone();
            ov_hobs.bytes = ov_sysmem.clone();
            assert!(decode_edk2_hob_list(&ov_hobs).is_err());
            assert_eq!(run_c(0x0400_0000, 0x1_0000_0000, &ov_sysmem), "ERR -2");
        }
    }

    #[test]
    fn r21_p2_01_decodes_skrh_reset_hob_and_enforces_1_to_1_pci_segment_cardinality() {
        let mut plan: PartitionPlan = sample_two_root_plan();
        plan.private_memory = Some(sidekernel_partition::PrivateMemoryLayout {
            epoch: 77,
            clock: Some(sidekernel_partition::ClockMemoryLayout {
                acpi_snapshot_phys: 0x7F20_0000,
                acpi_mailbox_phys: 0x7F20_1000,
                uefi_snapshot_phys: 0x7F20_2000,
                uefi_mailbox_phys: 0x7F20_3000,
            }),
            display: None,
            reset_mailbox_phys: Some(0x7F20_4000),
            nvram_store_phys: Some(0x7F24_0000),
            smbios3_table_phys: Some(0x7F28_0000),
            phantom_ioapic_phys: None,
        });
        plan.tpm = Some(sidekernel_partition::Tpm2Interface {
            control_area_address: 0xFED4_0040,
            start_method: 7,
            mmio_base: 0xFED4_0000,
            mmio_length: 0x5000,
        });
        let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");
        let elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
        let elf: ValidatedElfPayload = validate_elf64_payload(&elf_bytes, &plan).expect("elf");
        let layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob_pool"),
            fv_placements: vec![
                FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
            ],
            stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(0x4005_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("pt"),
            cpu_phys_address_bits: 39,
            profile: verified_test_profile(),
            graphics: None,
        };
        let hobs: HobList =
            build_universal_payload_hobs(&plan, &acpi, &elf, &layout).expect("hobs");
        let decoded: DecodedHobSummary = decode_edk2_hob_list(&hobs).expect("decode");
        assert_eq!(decoded.root_bridges.len(), 2);
        assert_eq!(decoded.segment_infos.len(), 2);
        assert_eq!(
            decoded.reset_hob,
            Some(DecodedResetHob {
                version: 1,
                epoch: 77,
                mailbox_phys: 0x7F20_4000,
            })
        );
        assert_eq!(
            decoded.tpm_hob,
            Some(DecodedTpmHob {
                version: 1,
                epoch: 77,
                mmio_base: 0xFED4_0000,
                mmio_length: 0x5000,
                start_method: 7,
            })
        );
        assert_eq!(
            decoded.nvram_hob,
            Some(DecodedNvramHob {
                version: 1,
                epoch: 77,
                store_phys: 0x7F24_0000,
                store_size: SIDEKERNEL_NVRAM_STORE_SIZE,
            })
        );
        assert!(decoded.verify_efi_memory_coverage(
            0x7F24_0000,
            u64::from(SIDEKERNEL_NVRAM_STORE_SIZE),
            EFI_RUNTIME_SERVICES_DATA,
            true
        ));
        assert!(decoded.verify_efi_memory_coverage(
            0x7F20_4000,
            4096,
            EFI_RUNTIME_SERVICES_DATA,
            true
        ));

        // Corrupt SKRH reserved tail -> must reject.
        let skrh_pos: usize = hobs
            .bytes
            .windows(4)
            .position(|w: &[u8]| w == b"SKRH")
            .expect("SKRH magic present");
        let mut bad_reserved: HobList = hobs.clone();
        bad_reserved.bytes[skrh_pos + 24] = 1u8;
        assert!(decode_edk2_hob_list(&bad_reserved).is_err());

        // Corrupt SKRH mailbox_phys to alias SKCL uefi_snapshot_phys -> must reject.
        let mut bad_alias: HobList = hobs.clone();
        bad_alias.bytes[skrh_pos + 16..skrh_pos + 24]
            .copy_from_slice(&0x7F20_2000u64.to_le_bytes());
        assert!(decode_edk2_hob_list(&bad_alias).is_err());

        // Corrupt UPL_PCI_SEGMENT_INFO segment number to disagree with root bridge -> must reject.
        let seg_guid_pos: usize = hobs
            .bytes
            .windows(16)
            .position(|w: &[u8]| w == GUID_UPL_PCI_SEGMENT_INFO)
            .expect("UPL_PCI_SEGMENT_INFO present");
        let mut bad_seg: HobList = hobs;
        // Payload starts at seg_guid_pos + 16; first segment entry is at payload + 12.
        bad_seg.bytes[seg_guid_pos + 16 + 12..seg_guid_pos + 16 + 14]
            .copy_from_slice(&9u16.to_le_bytes());
        assert!(decode_edk2_hob_list(&bad_seg).is_err());
    }
}
