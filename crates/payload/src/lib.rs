//! x64 ELF Universal Payload loader/validator, PI HOB binary builder, and independent
//! `edk2-stable202511` consumer decoder.

pub mod decoder;
pub mod elf;
pub mod hob;
pub mod nvram;
pub mod pci_rom;
pub mod smbios;

pub use decoder::{
    DecodedClockHob, DecodedExtraDataEntry, DecodedHobSummary, DecodedNvramHob,
    DecodedOccupiedRange, DecodedPciRomEntry, DecodedResetHob, DecodedRootBridge,
    DecodedSegmentInfo, DecodedSmbios3Hob, DecodedTpmHob, SimulatedEfiMemoryDescriptor,
    decode_edk2_hob_list,
};
pub use elf::{
    EFI_FIRMWARE_FILE_SYSTEM2_GUID, EFI_FIRMWARE_FILE_SYSTEM3_GUID, ElfLoadSegment,
    EmbeddedFirmwareVolume, PayloadError, ValidatedElfPayload,
    build_spec_valid_universal_payload_elf, validate_elf64_payload,
};
pub use hob::{
    CpuCapabilities, EFI_ACPI_MEMORY_NVS, EFI_ACPI_RECLAIM_MEMORY, EFI_BOOT_SERVICES_DATA,
    EFI_CONVENTIONAL_MEMORY, EFI_HOB_TYPE_CPU, EFI_HOB_TYPE_END_OF_HOB_LIST,
    EFI_HOB_TYPE_GUID_EXTENSION, EFI_HOB_TYPE_HANDOFF, EFI_HOB_TYPE_MEMORY_ALLOCATION,
    EFI_HOB_TYPE_RESOURCE_DESCRIPTOR, EFI_MEMORY_RUNTIME, EFI_RESERVED_MEMORY_TYPE,
    EFI_RUNTIME_SERVICES_DATA, FirmwareProfile, FirmwareVolumePlacement, GUID_EFI_GRAPHICS_INFO,
    GUID_SIDEKERNEL_CLOCK, GUID_SIDEKERNEL_NVRAM, GUID_SIDEKERNEL_OCCUPIED_RANGES,
    GUID_SIDEKERNEL_PCI_ROM, GUID_SIDEKERNEL_RESET, GUID_SIDEKERNEL_TPM,
    GUID_UNIVERSAL_PAYLOAD_ACPI_TABLE, GUID_UNIVERSAL_PAYLOAD_EXTRA_DATA,
    GUID_UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGE, GUID_UPL_PCI_SEGMENT_INFO, GraphicsInfoHob,
    HobLayoutConfig, HobList, ResolvedVerifiedFirmwareProfile, SIDEKERNEL_NVRAM_STORE_SIZE,
    SK_WS_MAX_OCCUPIED, SK_WS_MAX_RESOURCES, SKOC_OWNER_ACPI_RECLAIM, SKOC_OWNER_CLOCK_NVS,
    SKOC_OWNER_CLOCK_RUNTIME, SKOC_OWNER_DISPLAY_RING, SKOC_OWNER_ELF_SEGMENT,
    SKOC_OWNER_FIRMWARE_VOLUME, SKOC_OWNER_HOB_POOL, SKOC_OWNER_PAGE_TABLES,
    SKOC_OWNER_PCI_OPTION_ROM, SKOC_OWNER_STACK, VerifiedFirmwareProfile,
    build_universal_payload_hobs, build_universal_payload_hobs_with_roms,
    required_edk2_workspace_size, select_edk2_workspace,
};
pub use nvram::{
    AuthenticatedNvramEntry, GUID_EFI_AUTHENTICATED_VARIABLE, GUID_EFI_CERT_SHA256,
    GUID_EFI_CERT_X509, GUID_EFI_GLOBAL_VARIABLE, GUID_EFI_IMAGE_SECURITY_DATABASE,
    GUID_SIDEKERNEL_SIGNATURE_OWNER, VAR_ATTR_AUTH_NV_BS_RT, VAR_ATTR_NV_BS_RT,
    build_authenticated_nvram_store, encode_efi_timestamp, make_sha256_efi_signature_list,
    make_x509_efi_signature_list, parse_authenticated_nvram_store,
};
pub use pci_rom::{
    MAX_PCI_OPTION_ROM_BYTES, PCI_ROM_STAGE_OFFSET_IN_FW_POOL, PCI_ROM_STAGE_WINDOW_BYTES,
    PciOptionRomPlacement, SanitizedPciOptionRom, sanitize_efi_pci_option_rom,
};
pub use smbios::{
    GUID_UNIVERSAL_PAYLOAD_SMBIOS3_TABLE, SMBIOS3_ENTRY_POINT_ANCHOR, SMBIOS3_ENTRY_POINT_SIZE,
    SMBIOS3_TABLE_OFFSET_IN_REGION, SmbiosHardwareIdentity,
    UNIVERSAL_PAYLOAD_SMBIOS_TABLE_REVISION, UNIVERSAL_PAYLOAD_SMBIOS_TABLE_SIZE,
    ValidatedSmbios3Summary, build_smbios3_region, validate_smbios3_region,
};
