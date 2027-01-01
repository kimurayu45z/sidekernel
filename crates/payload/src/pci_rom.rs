//! PCIe Expansion ROM (UEFI GOP Option ROM) sanitizer & placement helpers (`#![forbid(unsafe_code)]`).
//!
//! Strips vendor flash wrappers (such as NVIDIA `NVGI` IFR headers present in `nvflash` /
//! TechPowerUp `.rom` dumps), walks the 512-byte PCI Expansion ROM image chain (`0x55AA` /
//! `"PCIR"`), and requires at least one valid X64 UEFI Boot/Runtime Service Driver image
//! (`CodeType == 0x03`, `EfiSignature == 0x0EF1`, `EfiMachineType == 0x8664`) before staging into
//! partition RAM for `SideKernelPciRomDxe` (`gEfiPciOverrideProtocolGuid::GetPciRom`).

use crate::elf::PayloadError;

/// Maximum accepted sanitized PCI Option ROM byte length (2 MiB).
pub const MAX_PCI_OPTION_ROM_BYTES: usize = 2 * 1024 * 1024;

/// Fixed offset inside `< 4 GiB` `fw_pool` (`+8 MiB`, safely between `+2 MiB` stack and `+16 MiB`
/// `uefi_fv`) reserved for staged PCIe Option ROM blobs across all 3 standard firmware slots
/// (`0x4000_0000`, `0x2000_0000`, `0x1000_0000`).
pub const PCI_ROM_STAGE_OFFSET_IN_FW_POOL: u64 = 0x0080_0000;

/// Maximum combined Option ROM window inside `fw_pool` (`+8 MiB .. +12 MiB` = 4 MiB).
pub const PCI_ROM_STAGE_WINDOW_BYTES: u64 = 0x0040_0000;

const PCI_EXPANSION_ROM_SIGNATURE: u16 = 0xAA55;
const PCI_DATA_STRUCTURE_SIGNATURE: [u8; 4] = *b"PCIR";
const PCI_CODE_TYPE_EFI_IMAGE: u8 = 0x03;
const EFI_PCI_EXPANSION_ROM_HEADER_EFISIGNATURE: u16 = 0x0EF1;
const IMAGE_FILE_MACHINE_X64: u16 = 0x8664;
const EFI_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: u16 = 11;
const EFI_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER: u16 = 12;

/// Staged physical placement of one sanitized PCIe Option ROM image described by `"SKOR"` v1 HOB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciOptionRomPlacement {
    /// PCI segment group.
    pub segment: u16,
    /// PCI bus number.
    pub bus: u8,
    /// Encoded `(device << 3) | function`.
    pub devfn: u8,
    /// 4 KiB-aligned physical address where the sanitized `0x55AA` ROM blob is staged.
    pub rom_phys_base: u64,
    /// Exact byte length of the sanitized ROM blob (`> 0`, `<= MAX_PCI_OPTION_ROM_BYTES`).
    pub rom_byte_len: u64,
}

impl PciOptionRomPlacement {
    /// Returns the 4 KiB page-rounded allocation length covering `rom_byte_len`.
    pub fn aligned_page_len(&self) -> Option<u64> {
        if self.rom_byte_len == 0 {
            return None;
        }
        self.rom_byte_len
            .checked_add(0xFFF)
            .map(|v: u64| v & !0xFFF)
    }
}

/// Summary of a validated PCI Expansion ROM image chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedPciOptionRom {
    /// Trimmed ROM image starting directly at the first valid `0x55AA` PCI Expansion ROM header.
    pub bytes: Vec<u8>,
    /// Leading wrapper bytes stripped (non-zero when stripping NVIDIA `NVGI` IFR flash headers).
    pub stripped_prefix_bytes: usize,
    /// Number of PCI ROM sub-images walked in the chain.
    pub image_count: usize,
    /// Number of X64 UEFI Driver sub-images (`CodeType == 0x03`, `X64`) discovered.
    pub efi_x64_driver_count: usize,
    /// True if at least one X64 UEFI Driver sub-image uses EFI compression (`CompressionType == 1`).
    pub has_compressed_efi_image: bool,
}

fn rd_le_u16(buf: &[u8], off: usize) -> Option<u16> {
    let slice: &[u8] = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

/// Validates and sanitizes a raw PCIe Expansion ROM dump (from sysfs `rom` or `--gpu-rom` `.rom`).
pub fn sanitize_efi_pci_option_rom(raw: &[u8]) -> Result<SanitizedPciOptionRom, PayloadError> {
    if raw.len() < 512 {
        return Err(PayloadError::HobError(format!(
            "PCI Option ROM too short ({} bytes, minimum 512)",
            raw.len()
        )));
    }
    if raw.len() > MAX_PCI_OPTION_ROM_BYTES + 0x20000 {
        return Err(PayloadError::HobError(format!(
            "PCI Option ROM raw size ({} bytes) exceeds safety cap",
            raw.len()
        )));
    }

    // Scan 512-byte boundaries to locate the first valid `0x55AA` header with a DWORD-aligned
    // `"PCIR"` PCI Data Structure (automatically strips NVIDIA `NVGI` IFR flash wrappers).
    let mut start_off: Option<usize> = None;
    let max_scan: usize = raw.len().min(0x20000);
    let mut probe: usize = 0;
    while probe + 64 <= max_scan {
        if rd_le_u16(raw, probe) == Some(PCI_EXPANSION_ROM_SIGNATURE)
            && let Some(pcir_rel) = rd_le_u16(raw, probe + 0x18).map(usize::from)
            && pcir_rel >= 0x1A
            && pcir_rel.is_multiple_of(4)
            && let Some(pcir_off) = probe.checked_add(pcir_rel)
            && raw.get(pcir_off..pcir_off + 4) == Some(&PCI_DATA_STRUCTURE_SIGNATURE)
        {
            start_off = Some(probe);
            break;
        }
        probe += 512;
    }

    let base_off: usize = start_off.ok_or_else(|| {
        PayloadError::HobError(String::from(
            "PCI Option ROM missing valid 0x55AA / 'PCIR' expansion ROM header",
        ))
    })?;
    let trimmed: &[u8] = &raw[base_off..];

    let mut cur: usize = 0;
    let mut image_count: usize = 0;
    let mut efi_x64_driver_count: usize = 0;
    let mut has_compressed_efi_image: bool = false;
    let mut chain_end: usize = 0;

    while cur + 64 <= trimmed.len() && image_count < 32 {
        if rd_le_u16(trimmed, cur) != Some(PCI_EXPANSION_ROM_SIGNATURE) {
            break;
        }
        let pcir_rel: usize = match rd_le_u16(trimmed, cur + 0x18) {
            Some(v) if v >= 0x1A && (v & 3) == 0 => usize::from(v),
            _ => {
                return Err(PayloadError::HobError(format!(
                    "PCI Option ROM image #{image_count} has invalid PCIR offset"
                )));
            }
        };
        let pcir_off: usize = cur
            .checked_add(pcir_rel)
            .ok_or_else(|| PayloadError::HobError(String::from("PCI Option ROM PCIR overflow")))?;
        if pcir_off + 24 > trimmed.len()
            || &trimmed[pcir_off..pcir_off + 4] != PCI_DATA_STRUCTURE_SIGNATURE.as_slice()
        {
            return Err(PayloadError::HobError(format!(
                "PCI Option ROM image #{image_count} missing 'PCIR' signature at +{pcir_off:#x}"
            )));
        }

        let img_len_blocks: usize = usize::from(rd_le_u16(trimmed, pcir_off + 0x10).unwrap_or(0));
        if img_len_blocks == 0 {
            return Err(PayloadError::HobError(format!(
                "PCI Option ROM image #{image_count} has zero ImageLength"
            )));
        }
        let img_len_bytes: usize = img_len_blocks.checked_mul(512).ok_or_else(|| {
            PayloadError::HobError(String::from("PCI Option ROM ImageLength overflow"))
        })?;
        let next_cur: usize = cur.checked_add(img_len_bytes).ok_or_else(|| {
            PayloadError::HobError(String::from("PCI Option ROM chain offset overflow"))
        })?;
        if next_cur > trimmed.len() {
            return Err(PayloadError::HobError(format!(
                "PCI Option ROM image #{image_count} end ({next_cur:#x}) exceeds buffer ({:#x})",
                trimmed.len()
            )));
        }

        let code_type: u8 = trimmed[pcir_off + 0x14];
        let indicator: u8 = trimmed[pcir_off + 0x15];
        image_count += 1;
        chain_end = next_cur;

        if code_type == PCI_CODE_TYPE_EFI_IMAGE {
            // Validate EFI_PCI_EXPANSION_ROM_HEADER fields (UEFI Spec 2.10 §14.4.2):
            //   +0x02: InitializationSize (in 512-byte units)
            //   +0x04: EfiSignature (0x0EF1)
            //   +0x06: EfiSubsystem (11 = BootServiceDriver, 12 = RuntimeDriver)
            //   +0x08: EfiMachineType (0x8664 = X64)
            //   +0x0A: CompressionType (0 = uncompressed, 1 = EFI compressed)
            //   +0x16: EfiImageHeaderOffset
            let init_blocks: usize = usize::from(rd_le_u16(trimmed, cur + 0x02).unwrap_or(0));
            let init_bytes: usize = init_blocks.saturating_mul(512);
            let efi_sig: u16 = rd_le_u16(trimmed, cur + 0x04).unwrap_or(0);
            let efi_subsys: u16 = rd_le_u16(trimmed, cur + 0x06).unwrap_or(0);
            let efi_machine: u16 = rd_le_u16(trimmed, cur + 0x08).unwrap_or(0);
            let comp_type: u16 = rd_le_u16(trimmed, cur + 0x0A).unwrap_or(0xFFFF);
            let efi_hdr_off: usize = usize::from(rd_le_u16(trimmed, cur + 0x16).unwrap_or(0));

            let valid_subsys: bool = efi_subsys == EFI_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER
                || efi_subsys == EFI_IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER;
            if efi_sig == EFI_PCI_EXPANSION_ROM_HEADER_EFISIGNATURE
                && valid_subsys
                && efi_machine == IMAGE_FILE_MACHINE_X64
                && comp_type <= 1
                && init_bytes > efi_hdr_off
                && init_bytes <= img_len_bytes
            {
                efi_x64_driver_count += 1;
                if comp_type == 1 {
                    has_compressed_efi_image = true;
                }
            }
        }

        cur = next_cur;
        if (indicator & 0x80) != 0 {
            break;
        }
    }

    if efi_x64_driver_count == 0 {
        return Err(PayloadError::HobError(String::from(
            "PCI Option ROM contains no valid X64 UEFI GOP/Driver image (CodeType=0x03, EfiSig=0x0EF1, Machine=0x8664)",
        )));
    }
    if chain_end == 0 || chain_end > MAX_PCI_OPTION_ROM_BYTES {
        return Err(PayloadError::HobError(format!(
            "sanitized PCI Option ROM length ({chain_end} bytes) exceeds 2 MiB limit"
        )));
    }

    Ok(SanitizedPciOptionRom {
        bytes: trimmed[..chain_end].to_vec(),
        stripped_prefix_bytes: base_off,
        image_count,
        efi_x64_driver_count,
        has_compressed_efi_image,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_rom_subimage(code_type: u8, last: bool, compressed: bool) -> Vec<u8> {
        let mut img: Vec<u8> = vec![0u8; 1024]; // 2 blocks = 1024 bytes
        img[0..2].copy_from_slice(&PCI_EXPANSION_ROM_SIGNATURE.to_le_bytes());
        img[2..4].copy_from_slice(&2u16.to_le_bytes()); // InitializationSize = 2 blocks
        if code_type == PCI_CODE_TYPE_EFI_IMAGE {
            img[4..6].copy_from_slice(&EFI_PCI_EXPANSION_ROM_HEADER_EFISIGNATURE.to_le_bytes());
            img[6..8].copy_from_slice(&EFI_IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER.to_le_bytes());
            img[8..10].copy_from_slice(&IMAGE_FILE_MACHINE_X64.to_le_bytes());
            img[10..12].copy_from_slice(&(u16::from(compressed)).to_le_bytes());
            img[0x16..0x18].copy_from_slice(&0x40u16.to_le_bytes()); // EfiImageHeaderOffset
        }
        let pcir_off: usize = 0x1C;
        img[0x18..0x1A].copy_from_slice(&(pcir_off as u16).to_le_bytes());
        img[pcir_off..pcir_off + 4].copy_from_slice(&PCI_DATA_STRUCTURE_SIGNATURE);
        img[pcir_off + 0x10..pcir_off + 0x12].copy_from_slice(&2u16.to_le_bytes()); // ImageLength = 2
        img[pcir_off + 0x14] = code_type;
        img[pcir_off + 0x15] = if last { 0x80 } else { 0x00 };
        img
    }

    #[test]
    fn strips_nvidia_nvgi_prefix_and_accepts_legacy_plus_compressed_efi_gop_chain() {
        let mut dump: Vec<u8> = vec![0u8; 0x1000];
        dump[0..4].copy_from_slice(b"NVGI");
        dump.extend_from_slice(&build_rom_subimage(0x00, false, false)); // Legacy x86 VBIOS
        dump.extend_from_slice(&build_rom_subimage(0x03, true, true)); // Compressed X64 EFI GOP

        let san: SanitizedPciOptionRom =
            sanitize_efi_pci_option_rom(&dump).expect("sanitize NVGI-wrapped dual-image ROM");
        assert_eq!(san.stripped_prefix_bytes, 0x1000);
        assert_eq!(san.image_count, 2);
        assert_eq!(san.efi_x64_driver_count, 1);
        assert!(san.has_compressed_efi_image);
        assert_eq!(san.bytes.len(), 2048);
        assert_eq!(&san.bytes[0..2], &[0x55, 0xAA]);
    }

    #[test]
    fn rejects_legacy_only_and_corrupt_option_roms() {
        let legacy_only: Vec<u8> = build_rom_subimage(0x00, true, false);
        assert!(sanitize_efi_pci_option_rom(&legacy_only).is_err());
        assert!(sanitize_efi_pci_option_rom(&vec![0u8; 1024]).is_err());
        assert!(sanitize_efi_pci_option_rom(&[0x55, 0xAA]).is_err());
    }
}
