//! Exact `edk2-stable202511` PI HOB (Hand-Off Block) binary serializer and EDK II workspace
//! selector for x64 Universal Payload entry.
//!
//! Verified against upstream `edk2-stable202511` (`46548b1adac82211d8d11da12dd914f41e7aa775`):
//! - Exact 3-step `select_edk2_workspace` reproducing `UniversalPayloadEntry.c:327-384`
//! - Below-4-GiB DXE workspace & `< 0x88000` wakeup buffer enforcement for stock X64 `MpFuncs.nasm`
//! - Dynamic page-table workspace budget matching `VirtualMemory.c` (1G vs 2M paging)
//! - Multi-FV `UNIVERSAL_PAYLOAD_EXTRA_DATA` (`uefi_fv`, `bds_fv`, ...) + persistent
//!   `EFI_HOB_TYPE_MEMORY_ALLOCATION` (`EfiBootServicesData`) records protecting RAM-backed FVs
//! - Exact `EFI_PEI_GRAPHICS_INFO_HOB` BAR matching against an assigned display PCI device

use sidekernel_acpi::AcpiBundle;
use sidekernel_firmware_audit::{EvidenceProvenance, SealedFirmwareAuditEvidence};
use sidekernel_partition::{
    MemoryKind, MemorySpaceKind, PartitionPlan, PciLease, PciRootBridge, PhysicalRange,
    validate_disjoint_ranges,
};

use crate::elf::{
    EmbeddedFirmwareVolume, MAX_CANONICAL_4LEVEL_IDENTITY, PayloadError, ValidatedElfPayload,
};
use crate::pci_rom::{MAX_PCI_OPTION_ROM_BYTES, PciOptionRomPlacement};

/// PI HOB Type: PHIT (Phase Handoff Information Table).
pub const EFI_HOB_TYPE_HANDOFF: u16 = 0x0001;
/// PI HOB Type: Memory Allocation.
pub const EFI_HOB_TYPE_MEMORY_ALLOCATION: u16 = 0x0002;
/// PI HOB Type: Resource Descriptor.
pub const EFI_HOB_TYPE_RESOURCE_DESCRIPTOR: u16 = 0x0003;
/// PI HOB Type: GUID Extension.
pub const EFI_HOB_TYPE_GUID_EXTENSION: u16 = 0x0004;
/// PI HOB Type: CPU (`PiHob.h`: `EFI_HOB_TYPE_CPU = 0x0006`).
pub const EFI_HOB_TYPE_CPU: u16 = 0x0006;
/// PI HOB Type: End of HOB List.
pub const EFI_HOB_TYPE_END_OF_HOB_LIST: u16 = 0xFFFF;

/// `EFI_HOB_HANDOFF_TABLE_VERSION` (`0x0009`).
pub const EFI_HOB_HANDOFF_VERSION: u32 = 0x0009;

/// `EFI_RESOURCE_SYSTEM_MEMORY`.
pub const EFI_RESOURCE_SYSTEM_MEMORY: u32 = 0x0000_0000;
/// `EFI_RESOURCE_MEMORY_MAPPED_IO`.
pub const EFI_RESOURCE_MEMORY_MAPPED_IO: u32 = 0x0000_0001;

/// `EfiReservedMemoryType` (type 0) for `SKFB` shared display ring.
pub const EFI_RESERVED_MEMORY_TYPE: u32 = 0;
/// `EfiBootServicesData` (type 4) for persistent RAM-backed firmware volume allocations.
pub const EFI_BOOT_SERVICES_DATA: u32 = 4;
/// `EfiRuntimeServicesData` (type 6) for UEFI Runtime clock pages (`EFI_MEMORY_RUNTIME` applied by DXE).
pub const EFI_RUNTIME_SERVICES_DATA: u32 = 6;
/// `EfiConventionalMemory` (type 7) for unallocated tested system memory.
pub const EFI_CONVENTIONAL_MEMORY: u32 = 7;
/// `EfiACPIReclaimMemory` (type 9) for `EFI_HOB_MEMORY_ALLOCATION`.
pub const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
/// `EfiACPIMemoryNVS` (type 10) for ACPI `TAD0` clock pages.
pub const EFI_ACPI_MEMORY_NVS: u32 = 10;

/// UEFI memory attribute bit indicating the OS must map this region into virtual address space.
pub const EFI_MEMORY_RUNTIME: u64 = 0x8000_0000_0000_0000;

/// SideKernel private clock discovery GUID HOB (`50434b53-5281-4f4c-91c8-d5d54f8b3b21`).
pub const GUID_SIDEKERNEL_CLOCK: [u8; 16] = [
    0x53, 0x4B, 0x43, 0x50, 0x81, 0x52, 0x4C, 0x4F, 0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x21,
];

/// SideKernel occupied-range metadata GUID HOB (`434f4b53-5281-4f4c-91c8-d5d54f8b3b22`, magic `"SKOC"`, R6-05).
///
/// Communicates EVERY page-rounded occupied physical allocation (HOB pool, bootstrap stack,
/// page tables, ELF segments, FVs, ACPI reclaim, private clock/display extents) directly in the
/// binary HOB stream so Patch `0002` in EDK II executes the EXACT same workspace selection as Rust.
pub const GUID_SIDEKERNEL_OCCUPIED_RANGES: [u8; 16] = [
    0x53, 0x4B, 0x4F, 0x43, 0x81, 0x52, 0x4C, 0x4F, 0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x22,
];

/// SideKernel private reset mailbox discovery GUID HOB (`534b5253-5281-4f4c-91c8-d5d54f8b3b23`, magic `"SKRH"`).
pub const GUID_SIDEKERNEL_RESET: [u8; 16] = [
    0x53, 0x52, 0x4B, 0x53, 0x81, 0x52, 0x4C, 0x4F, 0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x23,
];

/// SideKernel lease-gated TPM 2.0 CRB discovery GUID HOB (`534b5450-5281-4f4c-91c8-d5d54f8b3b24`, magic `"SKTP"`).
pub const GUID_SIDEKERNEL_TPM: [u8; 16] = [
    0x50, 0x54, 0x4B, 0x53, 0x81, 0x52, 0x4C, 0x4F, 0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x24,
];

/// SideKernel pre-seeded persistent EMU NVRAM discovery GUID HOB (`534b4e56-5281-4f4c-91c8-d5d54f8b3b25`, magic `"SKNV"`).
pub const GUID_SIDEKERNEL_NVRAM: [u8; 16] = [
    0x56, 0x4E, 0x4B, 0x53, 0x81, 0x52, 0x4C, 0x4F, 0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x25,
];

/// SideKernel staged PCIe Option ROM override discovery GUID HOB (`534b4f52-5281-4f4c-91c8-d5d54f8b3b26`, magic `"SKOR"` v1).
pub const GUID_SIDEKERNEL_PCI_ROM: [u8; 16] = [
    0x52, 0x4F, 0x4B, 0x53, 0x81, 0x52, 0x4C, 0x4F, 0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x26,
];

/// Fixed 256 KiB pre-seeded EMU NVRAM store size matching `PcdVariableStoreSize = 0x40000`.
pub const SIDEKERNEL_NVRAM_STORE_SIZE: u32 = 0x0004_0000;

/// Owner-kind tags inside the `SKOC` occupied-range GUID HOB (`version = 1`).
pub const SKOC_OWNER_HOB_POOL: u32 = 1;
pub const SKOC_OWNER_STACK: u32 = 2;
pub const SKOC_OWNER_PAGE_TABLES: u32 = 3;
pub const SKOC_OWNER_ELF_SEGMENT: u32 = 4;
pub const SKOC_OWNER_FIRMWARE_VOLUME: u32 = 5;
pub const SKOC_OWNER_ACPI_RECLAIM: u32 = 6;
pub const SKOC_OWNER_CLOCK_NVS: u32 = 7;
pub const SKOC_OWNER_CLOCK_RUNTIME: u32 = 8;
pub const SKOC_OWNER_DISPLAY_RING: u32 = 9;
pub const SKOC_OWNER_PCI_OPTION_ROM: u32 = 10;

/// System memory attributes: PRESENT | INITIALIZED | TESTED | UC | WC | WT | WB (`0x3C07`).
pub const SYSTEM_MEMORY_ATTR: u32 = 0x0000_3C07;

/// UEFI `EISA_PNP_ID(0x0A08)` for `PNP0A08`: `(0x0A08 << 16) | 0x41D0 = 0x0A08_41D0`.
pub const UEFI_EISA_PNP0A08: u32 = 0x0A08_41D0;

/// `EFI_PCI_HOST_BRIDGE_MEM64_DECODE` allocation attribute bit (`0x0000_0002`).
pub const EFI_PCI_HOST_BRIDGE_MEM64_DECODE: u64 = 0x0000_0002;

/// `gUniversalPayloadAcpiTableGuid` (`edk2-stable202511` `MdeModulePkg.dec`).
pub const GUID_UNIVERSAL_PAYLOAD_ACPI_TABLE: [u8; 16] = [
    0x06, 0x95, 0x9A, 0x9F, 0x97, 0x55, 0x15, 0x45, 0xBA, 0xB6, 0x8B, 0xCD, 0xE7, 0x84, 0xBA, 0x87,
];

/// `gUniversalPayloadExtraDataGuid` (`edk2-stable202511` `MdeModulePkg.dec`).
pub const GUID_UNIVERSAL_PAYLOAD_EXTRA_DATA: [u8; 16] = [
    0xF6, 0xBA, 0xA5, 0x15, 0x91, 0x1C, 0x7D, 0x46, 0x9D, 0xFB, 0x31, 0x9D, 0x17, 0x8D, 0x4B, 0xB4,
];

/// `gUniversalPayloadPciRootBridgeInfoGuid` (`edk2-stable202511` `MdeModulePkg.dec`).
pub const GUID_UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGE: [u8; 16] = [
    0xCB, 0xBA, 0x4E, 0xEC, 0x38, 0x26, 0x6E, 0x41, 0xBE, 0x80, 0xE5, 0xFA, 0x4B, 0x51, 0x19, 0x01,
];

/// `gEfiGraphicsInfoHobGuid` (`edk2-stable202511` `MdePkg.dec`).
pub const GUID_EFI_GRAPHICS_INFO: [u8; 16] = [
    0xCE, 0x2C, 0xF6, 0x39, 0x25, 0x68, 0x69, 0x46, 0xBB, 0x56, 0x54, 0x1A, 0xBA, 0x75, 0x3A, 0x07,
];

/// `gUplPciSegmentInfoHobGuid` (`edk2-stable202511` `UefiPayloadPkg.dec`).
pub const GUID_UPL_PCI_SEGMENT_INFO: [u8; 16] = [
    0xA9, 0xE3, 0xE0, 0x37, 0xFC, 0xB3, 0x85, 0x4E, 0x97, 0x2B, 0x40, 0x82, 0xFC, 0x79, 0x40, 0x54,
];

/// Floor EDK II `PcdSystemMemoryUefiRegionSize` workspace requirement (64 MiB).
pub const EDK2_MIN_WORKSPACE_SIZE: u64 = 0x0400_0000;
/// Maximum SystemMemory descriptors accepted identically by Rust and C `WorkspaceSelectionLib` (`R7-P1-11`).
pub const SK_WS_MAX_RESOURCES: usize = 128;
/// Maximum `SKOC` occupied ranges accepted identically by Rust and C `WorkspaceSelectionLib` (`R7-P1-11`).
pub const SK_WS_MAX_OCCUPIED: usize = 256;
/// Minimum bootstrap stack size (64 KiB).
pub const MIN_BOOTSTRAP_STACK_SIZE: u64 = 0x0001_0000;
/// Minimum 4-level identity page table region size (6 pages = 24 KiB).
pub const MIN_PAGE_TABLE_SIZE: u64 = 0x0000_6000;
/// Upstream `DxeMpLib` AP wakeup buffer ceiling (`0x88000`).
pub const EDK2_MP_WAKEUP_CEILING: u64 = 0x0008_8000;

/// Explicit firmware profile governing EDK II compatibility constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareProfile {
    /// Enforce below-4-GiB DXE workspace and `< 0x88000` wakeup buffer for stock X64 `MpInitLib`.
    pub require_below_4g_workspace: bool,
    /// Require `.upld.bds_fv` (`BdsDxe`) alongside `.upld.uefi_fv`.
    pub require_bds_fv: bool,
    /// Require `.upld_info` (`UNIVERSAL_PAYLOAD_INFO_HEADER`) in the Universal Payload ELF (Patch 0001).
    pub require_upld_info: bool,
    /// Allow empty PCI root lists (omits root/segment HOBs instead of emitting zero-count HOBs).
    pub allow_no_pci: bool,
    /// Resolved DSC `PcdSystemMemoryUefiRegionSize` baked into the firmware binary.
    pub configured_uefi_region_size: u64,
    /// Whether `PcdUse1GPageTable` is enabled in the firmware DSC.
    pub use_1g_page_tables: bool,
    /// Whether the target physical CPU actually supports 1 GiB pages (`CPUID.80000001h:EDX[26]`).
    pub cpu_supports_1g_pages: bool,
    /// Whether patch `0006` (`PciSegmentInfoLibAcpiBoardInfo` multi-root fix) is applied.
    pub patched_multi_root_segment_info: bool,
    /// Whether patch `0007` + shared progressing clock (`TAD0` + `PrivateTimeRuntimeDxe`) are wired.
    pub clock_provider_wired: bool,
    /// Optional audited Universal Payload ELF SHA-256 digest bound by `VerifiedFirmwareProfile` (`R7-P0-03`).
    pub expected_elf_sha256: Option<[u8; 32]>,
}

impl Default for FirmwareProfile {
    /// Fail-closed defaults (P0-7): assumes NO unverified CPU 1 GiB paging, NO patch 0006, and
    /// NO wired private clock provider until supplied by verified firmware & hardware evidence.
    fn default() -> Self {
        Self {
            require_below_4g_workspace: true,
            require_bds_fv: true,
            require_upld_info: true,
            allow_no_pci: false,
            configured_uefi_region_size: EDK2_MIN_WORKSPACE_SIZE,
            use_1g_page_tables: true,
            cpu_supports_1g_pages: false,
            patched_multi_root_segment_info: false,
            clock_provider_wired: false,
            expected_elf_sha256: None,
        }
    }
}

/// Target physical CPU capability evidence kept strictly separate from firmware build evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuCapabilities {
    /// `CPUID.80000001h:EDX[26]` (1 GiB page support).
    pub supports_1g_pages: bool,
}

/// Evidence-bound firmware profile (M7.3c / `R9-P0-01`) whose fields are privately frozen and
/// cryptographically bound to a `SealedFirmwareAuditEvidence` minted exclusively by either:
/// - `sidekernel_firmware_audit::mint_production_firmware_evidence` (`EvidenceProvenance::ProductionVerified`), or
/// - `sidekernel_firmware_audit::mint_offline_synthetic_evidence` (`EvidenceProvenance::OfflineSyntheticFixture`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedFirmwareProfile {
    provenance: EvidenceProvenance,
    elf_sha256: [u8; 32],
    build_report_digest: [u8; 32],
    configured_uefi_region_size: u64,
    use_1g_page_tables: bool,
    require_below_4g_workspace: bool,
    require_bds_fv: bool,
    allow_no_pci: bool,
    patched_multi_root_segment_info: bool,
    clock_provider_wired: bool,
}

impl VerifiedFirmwareProfile {
    /// Mints an immutable `VerifiedFirmwareProfile` strictly from sealed audit output (`R9-P0-01`).
    ///
    /// Preserves `EvidenceProvenance` (`ProductionVerified` vs `OfflineSyntheticFixture`) privately
    /// so production staging can reject offline synthetic fixtures unconditionally.
    pub fn from_sealed_evidence(ev: &SealedFirmwareAuditEvidence) -> Result<Self, PayloadError> {
        let elf_sha256: [u8; 32] = *ev.elf_sha256();
        let build_report_digest: [u8; 32] = *ev.build_report_digest();
        let configured_uefi_region_size: u64 = ev.configured_uefi_region_size();
        if elf_sha256 == [0u8; 32] || build_report_digest == [0u8; 32] {
            return Err(PayloadError::HobError(String::from(
                "VerifiedFirmwareProfile requires non-zero audited ELF and build-report digests",
            )));
        }
        if configured_uefi_region_size < EDK2_MIN_WORKSPACE_SIZE
            || !configured_uefi_region_size.is_multiple_of(4096)
        {
            return Err(PayloadError::HobError(String::from(
                "VerifiedFirmwareProfile configured_uefi_region_size must be >= 64 MiB and 4 KiB aligned",
            )));
        }
        Ok(Self {
            provenance: ev.provenance(),
            elf_sha256,
            build_report_digest,
            configured_uefi_region_size,
            use_1g_page_tables: ev.use_1g_page_tables(),
            require_below_4g_workspace: ev.require_below_4g_workspace(),
            require_bds_fv: ev.require_bds_fv(),
            allow_no_pci: ev.allow_no_pci(),
            patched_multi_root_segment_info: ev.patched_multi_root_segment_info(),
            clock_provider_wired: ev.clock_provider_wired(),
        })
    }

    /// Returns the explicit provenance of this sealed firmware profile.
    pub fn provenance(&self) -> EvidenceProvenance {
        self.provenance
    }

    /// Returns the bound audited Universal Payload ELF SHA-256 digest.
    pub fn elf_sha256(&self) -> &[u8; 32] {
        &self.elf_sha256
    }

    /// Returns the bound canonical evidence-bundle SHA-256 digest.
    pub fn build_report_digest(&self) -> &[u8; 32] {
        &self.build_report_digest
    }

    /// Combines this firmware-only profile with separate target `CpuCapabilities` evidence into an
    /// immutable, private-field `ResolvedVerifiedFirmwareProfile` (`R8-P0-02` / `R9-P0-01`).
    pub fn resolve_verified(&self, cpu: CpuCapabilities) -> ResolvedVerifiedFirmwareProfile {
        ResolvedVerifiedFirmwareProfile {
            provenance: self.provenance,
            elf_sha256: self.elf_sha256,
            build_report_digest: self.build_report_digest,
            configured_uefi_region_size: self.configured_uefi_region_size,
            use_1g_page_tables: self.use_1g_page_tables,
            cpu_supports_1g_pages: cpu.supports_1g_pages,
            require_below_4g_workspace: self.require_below_4g_workspace,
            require_bds_fv: self.require_bds_fv,
            allow_no_pci: self.allow_no_pci,
            patched_multi_root_segment_info: self.patched_multi_root_segment_info,
            clock_provider_wired: self.clock_provider_wired,
        }
    }

    /// Produces a read-only `FirmwareProfile` snapshot for inspection or synthetic HOB tests.
    /// Production/verified staging MUST use `resolve_verified` with `stage_verified_partition_artifacts`.
    pub fn resolve_for_cpu(&self, cpu: CpuCapabilities) -> FirmwareProfile {
        self.resolve_verified(cpu).as_firmware_profile()
    }
}

/// Immutable, evidence-bound resolved firmware + CPU configuration (`R8-P0-02` / `R9-P0-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedVerifiedFirmwareProfile {
    provenance: EvidenceProvenance,
    elf_sha256: [u8; 32],
    build_report_digest: [u8; 32],
    configured_uefi_region_size: u64,
    use_1g_page_tables: bool,
    cpu_supports_1g_pages: bool,
    require_below_4g_workspace: bool,
    require_bds_fv: bool,
    allow_no_pci: bool,
    patched_multi_root_segment_info: bool,
    clock_provider_wired: bool,
}

impl ResolvedVerifiedFirmwareProfile {
    /// Returns the explicit provenance (`ProductionVerified` vs `OfflineSyntheticFixture`).
    pub fn provenance(&self) -> EvidenceProvenance {
        self.provenance
    }

    /// Returns the cryptographically bound audited Universal Payload ELF SHA-256 digest.
    pub fn elf_sha256(&self) -> &[u8; 32] {
        &self.elf_sha256
    }

    /// Returns the cryptographically bound audited evidence-bundle SHA-256 digest.
    pub fn build_report_digest(&self) -> &[u8; 32] {
        &self.build_report_digest
    }

    /// Returns the effective `PcdSystemMemoryUefiRegionSize` bound by firmware audit evidence.
    pub fn configured_uefi_region_size(&self) -> u64 {
        self.configured_uefi_region_size
    }

    /// Returns an immutable `FirmwareProfile` view strictly derived from this verified evidence.
    pub fn as_firmware_profile(&self) -> FirmwareProfile {
        FirmwareProfile {
            require_below_4g_workspace: self.require_below_4g_workspace,
            require_bds_fv: self.require_bds_fv,
            require_upld_info: true,
            allow_no_pci: self.allow_no_pci,
            configured_uefi_region_size: self.configured_uefi_region_size,
            use_1g_page_tables: self.use_1g_page_tables,
            cpu_supports_1g_pages: self.cpu_supports_1g_pages,
            patched_multi_root_segment_info: self.patched_multi_root_segment_info,
            clock_provider_wired: self.clock_provider_wired,
            expected_elf_sha256: Some(self.elf_sha256),
        }
    }
}

/// Physical placement of one embedded firmware volume from the Universal Payload ELF.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareVolumePlacement {
    /// 16-byte NUL-padded identifier matching `EmbeddedFirmwareVolume::identifier` (e.g. `b"uefi_fv\0..."`).
    pub identifier: [u8; 16],
    /// Page-aligned physical base inside `plan.ram` where this FV will be staged.
    pub physical_base: u64,
}

impl FirmwareVolumePlacement {
    /// Helper creating a placement from an ASCII identifier string (<= 15 bytes).
    pub fn new(name: &str, physical_base: u64) -> Self {
        let mut identifier: [u8; 16] = [0u8; 16];
        let copy_len: usize = name.len().min(15);
        identifier[..copy_len].copy_from_slice(&name.as_bytes()[..copy_len]);
        Self {
            identifier,
            physical_base,
        }
    }
}

/// Optional initial framebuffer description handed to EDK II `GraphicsOutputDxe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphicsInfoHob {
    /// Assigned display PCI device `(segment, bus, devfn)` whose BAR backs this framebuffer.
    pub display_bdf: (u16, u8, u8),
    /// Physical address of linear framebuffer (must match the display device's BAR base).
    pub framebuffer_base: u64,
    /// Size of framebuffer in bytes.
    pub framebuffer_size: u32,
    /// Horizontal resolution in pixels (`> 0`).
    pub width: u32,
    /// Vertical resolution in pixels (`> 0`).
    pub height: u32,
    /// Pixels per scanline (`>= width`).
    pub pixels_per_scanline: u32,
}

/// Physical layout parameters for building and cross-validating a complete PI HOB + payload stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HobLayoutConfig {
    /// Page-aligned PHIT producer region containing the HOB list at its start.
    pub hob_pool: PhysicalRange,
    /// Page-aligned physical destinations for EVERY embedded FV in `elf.firmware_volumes`.
    pub fv_placements: Vec<FirmwareVolumePlacement>,
    /// Page-aligned private bootstrap stack (`>= 64 KiB`, `stack_top % 16 == 0`).
    pub stack_region: PhysicalRange,
    /// Page-aligned 4-level identity page tables (`>= 24 KiB`).
    pub page_table_region: PhysicalRange,
    /// CPU physical address width in bits (`36..=48` for 4-level canonical identity paging).
    pub cpu_phys_address_bits: u8,
    /// Firmware compatibility profile.
    pub profile: FirmwareProfile,
    /// Optional initial linear framebuffer info.
    pub graphics: Option<GraphicsInfoHob>,
}

/// Serialized PI HOB list placed at `base_phys`, along with the exact EDK II workspace selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HobList {
    /// Physical address where PHIT starts (`RCX` on Universal Payload entry).
    pub base_phys: u64,
    /// Physical address of the `0xFFFF` end marker (matches `PHIT.EfiEndOfHobList`).
    pub end_marker_phys: u64,
    /// `PHIT.EfiFreeMemoryBottom` (immediately after the 8-byte end marker).
    pub free_memory_bottom: u64,
    /// Exact DXE workspace selected by reproducing `UniversalPayloadEntry.c:327-384`.
    pub selected_workspace: PhysicalRange,
    /// Complete 8-byte-aligned binary HOB stream.
    pub bytes: Vec<u8>,
}

/// Computes the required EDK II DXE workspace size from `cpu_phys_address_bits` and paging mode,
/// matching `UefiPayloadPkg/UefiPayloadEntry/X64/VirtualMemory.c:645-739` plus DXE image/stack/pool headroom.
pub fn required_edk2_workspace_size(
    cpu_phys_address_bits: u8,
    use_1g_page_tables: bool,
) -> Result<u64, PayloadError> {
    if !(36..=48).contains(&cpu_phys_address_bits) {
        return Err(PayloadError::HobError(format!(
            "cpu_phys_address_bits {cpu_phys_address_bits} outside 4-level canonical range 36..=48"
        )));
    }
    let pdpt_pages: u64 = 1u64 << u32::from(cpu_phys_address_bits.saturating_sub(39));
    let pt_pages: u64 = if use_1g_page_tables {
        1u64 + pdpt_pages
    } else {
        let pd_pages: u64 = 1u64 << u32::from(cpu_phys_address_bits.saturating_sub(30));
        1u64 + pdpt_pages + pd_pages
    };
    let pt_bytes: u64 = pt_pages.checked_mul(4096).ok_or_else(|| {
        PayloadError::HobError(String::from("page table byte calculation overflow"))
    })?;
    // Add 16 MiB headroom for DXE Core image, stack, HOB copy, and pool alignment.
    let raw: u64 = pt_bytes
        .checked_add(0x0100_0000)
        .ok_or_else(|| PayloadError::HobError(String::from("workspace size overflow")))?;
    let aligned_2m: u64 = (raw + 0x001F_FFFF) & !0x001F_FFFF;
    Ok(aligned_2m.max(EDK2_MIN_WORKSPACE_SIZE))
}

/// Subtracts `occupied` half-open intervals from a single `[base, end)` interval, returning sorted free pieces.
fn subtract_occupied(base: u64, end: u64, occupied: &[PhysicalRange]) -> Vec<(u64, u64)> {
    let mut occ: Vec<(u64, u64)> = occupied
        .iter()
        .filter_map(|r: &PhysicalRange| {
            let re: u64 = r.checked_end_exclusive()?;
            if r.base < end && re > base {
                Some((r.base.max(base), re.min(end)))
            } else {
                None
            }
        })
        .collect();
    occ.sort_unstable();
    let mut free: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
    let mut cursor: u64 = base;
    for (s, e) in occ {
        if s > cursor {
            free.push((cursor, s));
        }
        if e > cursor {
            cursor = e;
        }
    }
    if cursor < end {
        free.push((cursor, end));
    }
    free
}

/// Reproduces allocation-aware `edk2-stable202511` + Patch `0002` 3-step workspace selection
/// with `max_end` ceiling enforced on ALL THREE candidate steps (R6-06!):
/// 1. Immediately ABOVE `hob_pool` inside the containing tested-memory descriptor (`<= max_end`, free of `occupied`).
/// 2. Immediately BELOW `hob_pool` inside the containing tested-memory descriptor (`<= max_end`, free of `occupied`).
/// 3. At the TOP of the highest remaining free sub-interval ending `<= max_end` after subtracting ALL
///    `occupied` allocation intervals (conveyed to firmware via the `SKOC` GUID HOB).
pub fn select_edk2_workspace(
    resources: &[PhysicalRange],
    occupied: &[PhysicalRange],
    hob_pool: PhysicalRange,
    required_size: u64,
    max_end: u64,
) -> Result<PhysicalRange, PayloadError> {
    if resources.is_empty()
        || !hob_pool.is_page_aligned()
        || required_size == 0
        || !required_size.is_multiple_of(4096)
    {
        return Err(PayloadError::HobError(String::from(
            "PHIT hob_pool and required workspace size must be non-empty and 4 KiB page aligned",
        )));
    }
    if resources.len() > SK_WS_MAX_RESOURCES {
        return Err(PayloadError::HobError(format!(
            "resource descriptor count ({}) exceeds SK_WS_MAX_RESOURCES ({SK_WS_MAX_RESOURCES})",
            resources.len()
        )));
    }
    if occupied.len() > SK_WS_MAX_OCCUPIED {
        return Err(PayloadError::HobError(format!(
            "occupied interval count ({}) exceeds SK_WS_MAX_OCCUPIED ({SK_WS_MAX_OCCUPIED})",
            occupied.len()
        )));
    }
    let hob_end: u64 = hob_pool
        .checked_end_exclusive()
        .ok_or_else(|| PayloadError::HobError(String::from("hob_pool endpoint overflow")))?;

    // R8-P1-06: Validate EVERY resource and occupied endpoint upfront identically to C WorkspaceSelectionLib!
    for occ in occupied {
        if occ.length == 0 || occ.checked_end_exclusive().is_none() {
            return Err(PayloadError::HobError(String::from(
                "occupied interval has zero length or endpoint overflow",
            )));
        }
    }
    for res in resources {
        if res.length == 0 || res.checked_end_exclusive().is_none() {
            return Err(PayloadError::HobError(String::from(
                "resource descriptor has zero length or endpoint overflow",
            )));
        }
    }

    let is_tested_sys_mem = |r: &PhysicalRange| -> bool {
        matches!(
            r.kind,
            MemoryKind::UsableRam
                | MemoryKind::LowConventionalRam
                | MemoryKind::AcpiReclaim
                | MemoryKind::ClockNvs
                | MemoryKind::ClockRuntime
                | MemoryKind::DisplayRing
        )
    };
    let overlaps_occupied = |cand: PhysicalRange| -> bool {
        occupied
            .iter()
            .any(|occ: &PhysicalRange| cand.overlaps(*occ))
    };

    let containing: PhysicalRange = *resources
        .iter()
        .find(|r: &&PhysicalRange| is_tested_sys_mem(r) && r.contains_range(hob_pool))
        .ok_or_else(|| {
            PayloadError::HobError(String::from(
                "PHIT hob_pool is not contained inside any tested SystemMemory resource descriptor",
            ))
        })?;
    let cont_end: u64 = containing
        .checked_end_exclusive()
        .ok_or_else(|| PayloadError::HobError(String::from("containing RAM overflow")))?;

    // Step 1: Immediately above PHIT pool inside containing descriptor (`<= max_end` and collision-free).
    if let Some(above_end) = hob_end.checked_add(required_size)
        && above_end <= cont_end
        && above_end <= max_end
    {
        let cand: PhysicalRange = PhysicalRange::new(hob_end, required_size, MemoryKind::UsableRam)
            .map_err(|e| PayloadError::HobError(e.to_string()))?;
        if !overlaps_occupied(cand) {
            return Ok(cand);
        }
    }

    // Step 2: Immediately below PHIT pool inside containing descriptor (`<= max_end` and collision-free).
    if hob_pool.base <= max_end
        && let Some(below_start) = hob_pool.base.checked_sub(required_size)
        && below_start >= containing.base
    {
        let cand: PhysicalRange =
            PhysicalRange::new(below_start, required_size, MemoryKind::UsableRam)
                .map_err(|e| PayloadError::HobError(e.to_string()))?;
        if !overlaps_occupied(cand) {
            return Ok(cand);
        }
    }

    // Step 3: Subtract ALL occupied allocation intervals AND `hob_pool` independently (R8-P1-06 parity
    // with C `WorkspaceSelectionLib`) from EVERY tested SystemMemory descriptor, then choose the top of
    // the highest free sub-interval <= max_end!
    let mut occ_with_hob: Vec<PhysicalRange> =
        Vec::<PhysicalRange>::with_capacity(occupied.len() + 1);
    occ_with_hob.extend_from_slice(occupied);
    occ_with_hob.push(hob_pool);

    let mut best_alt: Option<PhysicalRange> = None;
    for res in resources {
        if !is_tested_sys_mem(res) {
            continue;
        }
        let res_end: u64 = res
            .checked_end_exclusive()
            .ok_or_else(|| PayloadError::HobError(String::from("resource descriptor overflow")))?;
        for (free_start, free_end) in subtract_occupied(res.base, res_end, &occ_with_hob) {
            let clamped_end: u64 = free_end.min(max_end);
            if clamped_end <= free_start {
                continue;
            }
            let free_len: u64 = clamped_end - free_start;
            if free_len >= required_size {
                let cand_start: u64 = (clamped_end - required_size) & !0xFFF;
                if cand_start >= free_start {
                    let cand_end: u64 = cand_start + required_size;
                    let replace: bool = match best_alt {
                        None => true,
                        Some(prev) => cand_end > prev.end_exclusive(),
                    };
                    if replace {
                        best_alt = Some(
                            PhysicalRange::new(cand_start, required_size, MemoryKind::UsableRam)
                                .map_err(|e| PayloadError::HobError(e.to_string()))?,
                        );
                    }
                }
            }
        }
    }

    best_alt.ok_or_else(|| {
        PayloadError::HobError(format!(
            "EDK II UniversalPayloadEntry cannot select a collision-free {required_size:#x}-byte workspace within {max_end:#x}"
        ))
    })
}

/// Builds and cross-validates a complete `edk2-stable202511` PI HOB list (no staged PCI Option ROMs).
pub fn build_universal_payload_hobs(
    plan: &PartitionPlan,
    acpi: &AcpiBundle,
    elf: &ValidatedElfPayload,
    layout: &HobLayoutConfig,
) -> Result<HobList, PayloadError> {
    build_universal_payload_hobs_with_roms(plan, acpi, elf, layout, &[])
}

/// Builds and cross-validates a complete `edk2-stable202511` PI HOB list with optional host-staged
/// PCIe Option ROM placements (`"SKOR"` v1 GUID HOB + `EfiBootServicesData` MemoryAllocation HOBs).
pub fn build_universal_payload_hobs_with_roms(
    plan: &PartitionPlan,
    acpi: &AcpiBundle,
    elf: &ValidatedElfPayload,
    layout: &HobLayoutConfig,
    pci_option_roms: &[PciOptionRomPlacement],
) -> Result<HobList, PayloadError> {
    plan.validate()
        .map_err(|e| PayloadError::HobError(e.to_string()))?;

    // P0-7 & M7.0 invariant 7: Windows-strict CMOS-absent plan requires BOTH clock projections
    // in `plan.private_memory` AND verified patch 0007 (`clock_provider_wired`).
    if plan.timer.enforce_windows_rules && plan.timer.cmos_rtc_absent {
        if !layout.profile.clock_provider_wired {
            return Err(PayloadError::HobError(String::from(
                "Windows-strict CMOS-absent plan requires a wired progressing TAD/UEFI runtime clock (patch 0007)",
            )));
        }
        if plan.private_memory.and_then(|pm| pm.clock).is_none() {
            return Err(PayloadError::HobError(String::from(
                "Windows-strict CMOS-absent plan requires ClockMemoryLayout in PartitionPlan::private_memory",
            )));
        }
    }

    // P1-12: Explicit PCI profile check.
    if plan.pci_roots.is_empty() && !layout.profile.allow_no_pci {
        return Err(PayloadError::HobError(String::from(
            "empty pci_roots rejected under normal PCI firmware profile (set allow_no_pci=true for no-PCI profile)",
        )));
    }

    // P0-4 & Patch 0001: Require `.upld_info` and `.upld.bds_fv` when active in profile.
    if layout.profile.require_upld_info && !elf.has_upld_info {
        return Err(PayloadError::HobError(String::from(
            "firmware profile requires .upld_info (UNIVERSAL_PAYLOAD_INFO_HEADER) in Universal Payload ELF",
        )));
    }
    if layout.profile.require_bds_fv && elf.find_fv("bds_fv").is_none() {
        return Err(PayloadError::HobError(String::from(
            "firmware profile requires .upld.bds_fv (BdsDxe) in Universal Payload ELF",
        )));
    }

    // P0-3: Unpatched `PciSegmentInfoLibAcpiBoardInfo` cannot handle multiple roots sharing one
    // segment (it indexes by root index and widens bus intervals). Reject unless patch 0006 is active!
    if !layout.profile.patched_multi_root_segment_info {
        let mut seen_segs: std::collections::BTreeSet<u16> =
            std::collections::BTreeSet::<u16>::new();
        for root in &plan.pci_roots {
            if !seen_segs.insert(root.segment) {
                return Err(PayloadError::HobError(format!(
                    "multiple PCI root bridges on segment {} require patch 0006 (patched_multi_root_segment_info=true)",
                    root.segment
                )));
            }
        }
    }

    // P0-2 & P1-1: Compute minimum required workspace (using effective 1 GiB paging only when BOTH
    // DSC and target CPU support 1 GiB pages!) and validate against actual DSC `configured_uefi_region_size`.
    let effective_1g: bool =
        layout.profile.use_1g_page_tables && layout.profile.cpu_supports_1g_pages;
    let required_min_workspace: u64 =
        required_edk2_workspace_size(layout.cpu_phys_address_bits, effective_1g)?;
    let configured_workspace: u64 = layout.profile.configured_uefi_region_size;
    if configured_workspace < required_min_workspace || !configured_workspace.is_multiple_of(4096) {
        return Err(PayloadError::HobError(format!(
            "configured firmware PcdSystemMemoryUefiRegionSize ({configured_workspace:#x}) is smaller than required minimum ({required_min_workspace:#x}) for {}-bit CPU (effective_1g={effective_1g})",
            layout.cpu_phys_address_bits
        )));
    }
    // P1-1: 4-level identity paging cannot map addresses >= 0x0000_8000_0000_0000 (47-bit canonical ceiling).
    let max_phys_addr: u64 =
        (1u64 << layout.cpu_phys_address_bits).min(MAX_CANONICAL_4LEVEL_IDENTITY);

    if layout.hob_pool.base == 0
        || !layout.hob_pool.is_page_aligned()
        || layout.hob_pool.kind != MemoryKind::UsableRam
    {
        return Err(PayloadError::HobError(String::from(
            "PHIT hob_pool must be non-zero, 4 KiB page aligned, with MemoryKind::UsableRam",
        )));
    }
    if layout.stack_region.base == 0
        || !layout.stack_region.is_page_aligned()
        || layout.stack_region.kind != MemoryKind::UsableRam
        || layout.stack_region.length < MIN_BOOTSTRAP_STACK_SIZE
    {
        return Err(PayloadError::HobError(String::from(
            "bootstrap stack_region must be non-zero, 4 KiB page aligned, UsableRam, and >= 64 KiB",
        )));
    }
    let stack_top: u64 = layout
        .stack_region
        .checked_end_exclusive()
        .ok_or_else(|| PayloadError::HobError(String::from("stack_region overflow")))?;
    if !stack_top.is_multiple_of(16) {
        return Err(PayloadError::HobError(String::from(
            "bootstrap stack_top must be 16-byte aligned",
        )));
    }
    if layout.page_table_region.base == 0
        || !layout.page_table_region.is_page_aligned()
        || layout.page_table_region.kind != MemoryKind::UsableRam
        || layout.page_table_region.length < MIN_PAGE_TABLE_SIZE
    {
        return Err(PayloadError::HobError(String::from(
            "page_table_region must be non-zero, 4 KiB page aligned, UsableRam, and >= 24 KiB",
        )));
    }

    // P0-2: Below-4-GiB MP wakeup buffer check (`DxeMpLib.c:115-181`).
    if layout.profile.require_below_4g_workspace {
        let has_wakeup_page: bool = plan.low_memory.iter().any(|low: &PhysicalRange| {
            low.base < EDK2_MP_WAKEUP_CEILING
                && low.end_exclusive().min(EDK2_MP_WAKEUP_CEILING) >= low.base.saturating_add(4096)
        });
        if !has_wakeup_page {
            return Err(PayloadError::HobError(String::from(
                "stock X64 MpInitLib requires at least one 4 KiB conventional-memory wakeup page below 0x88000",
            )));
        }
    }

    // Validate address width across ALL advertised RAM, low RAM, ACPI, ECAM, and PCI MMIO windows.
    for r in plan
        .ram
        .iter()
        .chain(plan.low_memory.iter())
        .chain(std::iter::once(&plan.acpi_reclaim))
    {
        let end: u64 = r
            .checked_end_exclusive()
            .ok_or_else(|| PayloadError::HobError(String::from("memory range overflow")))?;
        if end > max_phys_addr {
            return Err(PayloadError::HobError(format!(
                "advertised range [{:#x}..{end:#x}) exceeds {}-bit CPU physical address width",
                r.base, layout.cpu_phys_address_bits
            )));
        }
    }
    for root in &plan.pci_roots {
        let ecam: PhysicalRange = root
            .ecam_aperture()
            .map_err(|e| PayloadError::HobError(e.to_string()))?;
        if ecam.end_exclusive() > max_phys_addr {
            return Err(PayloadError::HobError(String::from(
                "ECAM aperture exceeds CPU physical address width",
            )));
        }
        for w in &root.mmio_windows {
            let wr: PhysicalRange = w
                .as_physical_range()
                .map_err(|e| PayloadError::HobError(e.to_string()))?;
            if wr.end_exclusive() > max_phys_addr {
                return Err(PayloadError::HobError(String::from(
                    "PCI MMIO window exceeds CPU physical address width",
                )));
            }
        }
    }

    // Resolve and validate physical placements for EVERY embedded FV in `elf.firmware_volumes`.
    if layout.fv_placements.len() != elf.firmware_volumes.len() {
        return Err(PayloadError::HobError(format!(
            "fv_placements count ({}) must match ELF firmware_volumes count ({})",
            layout.fv_placements.len(),
            elf.firmware_volumes.len()
        )));
    }
    let mut staged_fvs: Vec<(&EmbeddedFirmwareVolume, PhysicalRange)> =
        Vec::<(&EmbeddedFirmwareVolume, PhysicalRange)>::with_capacity(elf.firmware_volumes.len());
    for (fv, placement) in elf.firmware_volumes.iter().zip(layout.fv_placements.iter()) {
        if fv.identifier != placement.identifier {
            return Err(PayloadError::HobError(format!(
                "fv_placements identifier mismatch for '{}'",
                fv.identifier_str()
            )));
        }
        let fv_range: PhysicalRange =
            PhysicalRange::new(placement.physical_base, fv.fv_length, MemoryKind::UsableRam)
                .map_err(|e| PayloadError::HobError(e.to_string()))?;
        if !fv_range.is_page_aligned() || !fv_range.base.is_multiple_of(fv.required_alignment) {
            return Err(PayloadError::HobError(format!(
                "staged FV '{}' base {:#x} fails required EFI_FVB2_ALIGNMENT ({:#x})",
                fv.identifier_str(),
                fv_range.base,
                fv.required_alignment
            )));
        }
        staged_fvs.push((fv, fv_range));
    }

    if pci_option_roms.len() > 16 {
        return Err(PayloadError::HobError(format!(
            "pci_option_roms count ({}) exceeds SKOR v1 limit (16)",
            pci_option_roms.len()
        )));
    }
    let mut staged_rom_ranges: Vec<(PciOptionRomPlacement, PhysicalRange)> =
        Vec::<(PciOptionRomPlacement, PhysicalRange)>::with_capacity(pci_option_roms.len());
    for rom in pci_option_roms {
        if rom.rom_phys_base == 0
            || (rom.rom_phys_base & 0xFFF) != 0
            || rom.rom_byte_len < 512
            || rom.rom_byte_len > MAX_PCI_OPTION_ROM_BYTES as u64
        {
            return Err(PayloadError::HobError(format!(
                "invalid SKOR PCI Option ROM placement base={:#x} len={:#x}",
                rom.rom_phys_base, rom.rom_byte_len
            )));
        }
        let aligned_len: u64 = rom
            .aligned_page_len()
            .ok_or_else(|| PayloadError::HobError(String::from("PCI Option ROM size overflow")))?;
        let rom_range: PhysicalRange =
            PhysicalRange::new(rom.rom_phys_base, aligned_len, MemoryKind::UsableRam)
                .map_err(|e| PayloadError::HobError(e.to_string()))?;
        staged_rom_ranges.push((*rom, rom_range));
    }

    // Collect ALL live allocations and verify every one resides in `plan.ram`, within address width,
    // and is mutually disjoint.
    let mut live_allocations: Vec<PhysicalRange> = vec![
        layout.hob_pool,
        layout.stack_region,
        layout.page_table_region,
    ];
    for (_, fv_range) in &staged_fvs {
        live_allocations.push(*fv_range);
    }
    for (_, rom_range) in &staged_rom_ranges {
        live_allocations.push(*rom_range);
    }
    for seg in &elf.segments {
        live_allocations.push(seg.as_physical_range()?);
    }

    for alloc in &live_allocations {
        let end_excl: u64 = alloc
            .checked_end_exclusive()
            .ok_or_else(|| PayloadError::HobError(String::from("allocation overflow")))?;
        if end_excl > max_phys_addr {
            return Err(PayloadError::HobError(format!(
                "live allocation [{:#x}..{end_excl:#x}) exceeds {}-bit CPU physical address width",
                alloc.base, layout.cpu_phys_address_bits
            )));
        }
        let in_ram: bool = plan
            .ram
            .iter()
            .any(|r: &PhysicalRange| r.contains_range(*alloc));
        if !in_ram {
            return Err(PayloadError::HobError(format!(
                "live allocation [{:#x}..{end_excl:#x}) falls outside PartitionPlan::ram",
                alloc.base
            )));
        }
    }
    validate_disjoint_ranges(&live_allocations)
        .map_err(|e| PayloadError::HobError(format!("overlapping staged allocations: {e}")))?;

    // Collect partition-private memory extents (ClockNvs, ClockRuntime, DisplayRing) and enforce bounds.
    let private_extents: Vec<PhysicalRange> = match plan.private_memory {
        Some(pm) => pm
            .validated_ranges()
            .map_err(|e| PayloadError::HobError(e.to_string()))?,
        None => Vec::<PhysicalRange>::new(),
    };
    for priv_r in &private_extents {
        let end_excl: u64 = priv_r
            .checked_end_exclusive()
            .ok_or_else(|| PayloadError::HobError(String::from("private extent overflow")))?;
        if end_excl > max_phys_addr {
            return Err(PayloadError::HobError(format!(
                "private extent {:?} [{:#x}..{end_excl:#x}) exceeds {}-bit CPU physical address width",
                priv_r.kind, priv_r.base, layout.cpu_phys_address_bits
            )));
        }
    }

    // M7.2: Allocation-aware workspace selection over ALL emitted SystemMemory descriptors
    // (`plan.ram` + `plan.low_memory` + `plan.acpi_reclaim` + `private_extents`), subtracting
    // EVERY occupied allocation (`live_allocations` + `acpi_reclaim` + `private_extents`)!
    let mut emitted_sys_mem: Vec<PhysicalRange> = Vec::<PhysicalRange>::with_capacity(
        plan.ram.len() + plan.low_memory.len() + 1 + private_extents.len(),
    );
    emitted_sys_mem.extend_from_slice(&plan.ram);
    emitted_sys_mem.extend_from_slice(&plan.low_memory);
    emitted_sys_mem.push(plan.acpi_reclaim);
    emitted_sys_mem.extend_from_slice(&private_extents);

    let mut occupied_with_owners: Vec<(PhysicalRange, u32)> = vec![
        (layout.hob_pool, SKOC_OWNER_HOB_POOL),
        (layout.stack_region, SKOC_OWNER_STACK),
        (layout.page_table_region, SKOC_OWNER_PAGE_TABLES),
        (plan.acpi_reclaim, SKOC_OWNER_ACPI_RECLAIM),
    ];
    for (_, fv_range) in &staged_fvs {
        occupied_with_owners.push((*fv_range, SKOC_OWNER_FIRMWARE_VOLUME));
    }
    for (_, rom_range) in &staged_rom_ranges {
        occupied_with_owners.push((*rom_range, SKOC_OWNER_PCI_OPTION_ROM));
    }
    for seg in &elf.segments {
        let seg_r: PhysicalRange = seg.as_physical_range()?;
        // Page-round ELF segment bounds so occupied-range subtraction matches 4 KiB page granularity!
        let p_base: u64 = seg_r.base & !0xFFF;
        let p_end: u64 = seg_r
            .checked_end_exclusive()
            .and_then(|e: u64| e.checked_add(0xFFF))
            .map(|e: u64| e & !0xFFF)
            .ok_or_else(|| {
                PayloadError::HobError(String::from("ELF segment page-round overflow"))
            })?;
        occupied_with_owners.push((
            PhysicalRange::new(p_base, p_end - p_base, MemoryKind::UsableRam)
                .map_err(|e| PayloadError::HobError(e.to_string()))?,
            SKOC_OWNER_ELF_SEGMENT,
        ));
    }
    for priv_r in &private_extents {
        let owner: u32 = match priv_r.kind {
            MemoryKind::ClockNvs => SKOC_OWNER_CLOCK_NVS,
            MemoryKind::ClockRuntime => SKOC_OWNER_CLOCK_RUNTIME,
            MemoryKind::DisplayRing => SKOC_OWNER_DISPLAY_RING,
            _ => SKOC_OWNER_ACPI_RECLAIM,
        };
        occupied_with_owners.push((*priv_r, owner));
    }
    occupied_with_owners.sort_by_key(|(r, _): &(PhysicalRange, u32)| r.base);

    // R7-P1-11: Enforce identical capacity limits between Rust producer/decoder and C WorkspaceSelectionLib!
    if emitted_sys_mem.len() > SK_WS_MAX_RESOURCES {
        return Err(PayloadError::HobError(format!(
            "emitted SystemMemory descriptor count ({}) exceeds SK_WS_MAX_RESOURCES ({SK_WS_MAX_RESOURCES})",
            emitted_sys_mem.len()
        )));
    }
    if occupied_with_owners.len() > SK_WS_MAX_OCCUPIED {
        return Err(PayloadError::HobError(format!(
            "SKOC occupied range count ({}) exceeds SK_WS_MAX_OCCUPIED ({SK_WS_MAX_OCCUPIED})",
            occupied_with_owners.len()
        )));
    }

    let occupied_allocations: Vec<PhysicalRange> = occupied_with_owners
        .iter()
        .map(|(r, _): &(PhysicalRange, u32)| *r)
        .collect();

    let workspace_ceiling: u64 = if layout.profile.require_below_4g_workspace {
        0x1_0000_0000u64.min(max_phys_addr)
    } else {
        max_phys_addr
    };

    let selected_workspace: PhysicalRange = select_edk2_workspace(
        &emitted_sys_mem,
        &occupied_allocations,
        layout.hob_pool,
        configured_workspace,
        workspace_ceiling,
    )?;
    let ws_end: u64 = selected_workspace
        .checked_end_exclusive()
        .ok_or_else(|| PayloadError::HobError(String::from("workspace overflow")))?;
    if ws_end > max_phys_addr {
        return Err(PayloadError::HobError(format!(
            "EDK II selected workspace [{:#x}..{ws_end:#x}) exceeds {}-bit CPU physical address width",
            selected_workspace.base, layout.cpu_phys_address_bits
        )));
    }
    if layout.profile.require_below_4g_workspace && ws_end > 0x1_0000_0000u64 {
        return Err(PayloadError::HobError(format!(
            "EDK II selected workspace [{:#x}..{ws_end:#x}) exceeds 4 GiB (breaks 32-bit CR3 load in stock MpFuncs.nasm)",
            selected_workspace.base
        )));
    }
    for alloc in &occupied_allocations {
        if selected_workspace.overlaps(*alloc) {
            return Err(PayloadError::HobError(format!(
                "EDK II selected workspace [{:#x}..{ws_end:#x}) collides with occupied allocation [{:#x}..{:#x})",
                selected_workspace.base,
                alloc.base,
                alloc.end_exclusive()
            )));
        }
    }

    // P1-13: Validate optional framebuffer strictly against assigned display PCI device BAR.
    if let Some(gfx) = layout.graphics {
        validate_graphics_hob(plan, gfx, max_phys_addr)?;
    }

    let hob_base_phys: u64 = layout.hob_pool.base;
    let mut out: Vec<u8> = Vec::<u8>::new();

    // 1. PHIT HOB (56 bytes). FreeMemoryBottom (40..48) and EndOfHobList (48..56) patched at end.
    out.extend_from_slice(&EFI_HOB_TYPE_HANDOFF.to_le_bytes());
    out.extend_from_slice(&56u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&EFI_HOB_HANDOFF_VERSION.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // BOOT_WITH_FULL_CONFIGURATION.
    out.extend_from_slice(&layout.hob_pool.end_exclusive().to_le_bytes()); // EfiMemoryTop (16..24)
    out.extend_from_slice(&layout.hob_pool.base.to_le_bytes()); // EfiMemoryBottom (24..32)
    out.extend_from_slice(&layout.hob_pool.end_exclusive().to_le_bytes()); // EfiFreeMemoryTop (32..40)
    out.extend_from_slice(&0u64.to_le_bytes()); // EfiFreeMemoryBottom placeholder (40..48)
    out.extend_from_slice(&0u64.to_le_bytes()); // EfiEndOfHobList placeholder (48..56)

    // 2. Resource Descriptor HOBs: RAM + Low RAM + ACPI Reclaim (as System Memory) + ECAM MMIO.
    for ram in &plan.ram {
        append_resource_hob(
            &mut out,
            EFI_RESOURCE_SYSTEM_MEMORY,
            SYSTEM_MEMORY_ATTR,
            *ram,
        );
    }
    for low in &plan.low_memory {
        append_resource_hob(
            &mut out,
            EFI_RESOURCE_SYSTEM_MEMORY,
            SYSTEM_MEMORY_ATTR,
            *low,
        );
    }
    append_resource_hob(
        &mut out,
        EFI_RESOURCE_SYSTEM_MEMORY,
        SYSTEM_MEMORY_ATTR,
        plan.acpi_reclaim,
    );
    append_memory_allocation_hob(&mut out, plan.acpi_reclaim, EFI_ACPI_RECLAIM_MEMORY);

    // M7.2: Emit non-overlapping SystemMemory resource descriptors + matching typed
    // MemoryAllocation HOBs for EVERY partition-private extent (`ClockNvs`, `ClockRuntime`, `DisplayRing`).
    for priv_r in &private_extents {
        append_resource_hob(
            &mut out,
            EFI_RESOURCE_SYSTEM_MEMORY,
            SYSTEM_MEMORY_ATTR,
            *priv_r,
        );
        let efi_type: u32 = match priv_r.kind {
            MemoryKind::ClockNvs => EFI_ACPI_MEMORY_NVS,
            MemoryKind::ClockRuntime => EFI_RUNTIME_SERVICES_DATA,
            MemoryKind::DisplayRing => EFI_RESERVED_MEMORY_TYPE,
            _ => {
                return Err(PayloadError::HobError(String::from(
                    "unexpected MemoryKind in private_extents",
                )));
            }
        };
        append_memory_allocation_hob(&mut out, *priv_r, efi_type);
    }

    // P0-5: Emit persistent page-aligned `EFI_HOB_TYPE_MEMORY_ALLOCATION` (`EfiBootServicesData`)
    // records for EVERY RAM-backed firmware volume and staged PCIe Option ROM so DXE Core GCD
    // never allocates over them before `SideKernelPciRomDxe::GetPciRom()` copies them!
    for (_, fv_range) in &staged_fvs {
        append_memory_allocation_hob(&mut out, *fv_range, EFI_BOOT_SERVICES_DATA);
    }
    for (_, rom_range) in &staged_rom_ranges {
        append_memory_allocation_hob(&mut out, *rom_range, EFI_BOOT_SERVICES_DATA);
    }

    for root in &plan.pci_roots {
        let ecam: PhysicalRange = root
            .ecam_aperture()
            .map_err(|e| PayloadError::HobError(e.to_string()))?;
        append_resource_hob(&mut out, EFI_RESOURCE_MEMORY_MAPPED_IO, 0x0000_0007, ecam);
    }

    // 3. CPU HOB (16 bytes).
    out.extend_from_slice(&EFI_HOB_TYPE_CPU.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.push(layout.cpu_phys_address_bits);
    out.push(16u8); // SizeOfIoSpace.
    out.extend_from_slice(&[0u8; 6]);

    // 4. `UNIVERSAL_PAYLOAD_ACPI_TABLE` (#pragma pack(1), 12-byte payload, 40-byte outer HOB).
    let mut acpi_payload: [u8; 12] = [0u8; 12];
    acpi_payload[0] = 1u8;
    acpi_payload[1] = 0u8;
    acpi_payload[2..4].copy_from_slice(&12u16.to_le_bytes());
    acpi_payload[4..12].copy_from_slice(&acpi.rsdp_phys_addr.to_le_bytes());
    append_guid_hob(&mut out, GUID_UNIVERSAL_PAYLOAD_ACPI_TABLE, &acpi_payload)?;

    // 5. `UNIVERSAL_PAYLOAD_EXTRA_DATA` (#pragma pack(1), 8 + 32*N bytes, `uefi_fv` first).
    let extra_len: usize = 8usize
        .checked_add(
            staged_fvs
                .len()
                .checked_mul(32)
                .ok_or_else(|| PayloadError::HobError(String::from("ExtraData length overflow")))?,
        )
        .ok_or_else(|| PayloadError::HobError(String::from("ExtraData length overflow")))?;
    let extra_len_u16: u16 = u16::try_from(extra_len)
        .map_err(|_| PayloadError::HobError(String::from("ExtraData exceeds u16 length")))?;
    let mut extra_payload: Vec<u8> = Vec::<u8>::with_capacity(extra_len);
    extra_payload.push(1u8); // Revision.
    extra_payload.push(0u8); // Reserved.
    extra_payload.extend_from_slice(&extra_len_u16.to_le_bytes());
    extra_payload.extend_from_slice(&(staged_fvs.len() as u32).to_le_bytes());
    for (fv, fv_range) in &staged_fvs {
        extra_payload.extend_from_slice(&fv.identifier);
        extra_payload.extend_from_slice(&fv_range.base.to_le_bytes());
        extra_payload.extend_from_slice(&fv_range.length.to_le_bytes());
    }
    append_guid_hob(&mut out, GUID_UNIVERSAL_PAYLOAD_EXTRA_DATA, &extra_payload)?;

    // 6 & 7. PCI Root Bridges & PCI Segment Info HOBs (emitted only when `!pci_roots.is_empty()`).
    if !plan.pci_roots.is_empty() {
        let root_bridge_payload: Vec<u8> = encode_pci_root_bridges_payload(&plan.pci_roots)?;
        append_guid_hob(
            &mut out,
            GUID_UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGE,
            &root_bridge_payload,
        )?;

        let segment_payload: Vec<u8> = encode_pci_segment_info_payload(&plan.pci_roots)?;
        append_guid_hob(&mut out, GUID_UPL_PCI_SEGMENT_INFO, &segment_payload)?;
    }

    // 8. Optional `EFI_PEI_GRAPHICS_INFO_HOB` (48-byte payload, 72-byte outer HOB).
    if let Some(gfx) = layout.graphics {
        let mut gfx_payload: [u8; 48] = [0u8; 48];
        gfx_payload[0..8].copy_from_slice(&gfx.framebuffer_base.to_le_bytes());
        gfx_payload[8..12].copy_from_slice(&gfx.framebuffer_size.to_le_bytes());
        gfx_payload[12..16].copy_from_slice(&0u32.to_le_bytes()); // Version = 0.
        gfx_payload[16..20].copy_from_slice(&gfx.width.to_le_bytes());
        gfx_payload[20..24].copy_from_slice(&gfx.height.to_le_bytes());
        gfx_payload[24..28].copy_from_slice(&1u32.to_le_bytes()); // PixelBlueGreenRedReserved8BitPerColor.
        // Offsets 28..44: EFI_PIXEL_BITMASK (zeros for format 1).
        gfx_payload[44..48].copy_from_slice(&gfx.pixels_per_scanline.to_le_bytes());
        append_guid_hob(&mut out, GUID_EFI_GRAPHICS_INFO, &gfx_payload)?;
    }

    // 8b. Private clock discovery GUID HOB (`SKCL`, exact 72 bytes outer / 48 bytes payload).
    if let Some(pm) = plan.private_memory
        && let Some(clk) = pm.clock
    {
        let mut skcl_payload: [u8; 48] = [0u8; 48];
        skcl_payload[0..4].copy_from_slice(b"SKCL");
        skcl_payload[4..6].copy_from_slice(&2u16.to_le_bytes()); // Version 2
        skcl_payload[6..8].copy_from_slice(&48u16.to_le_bytes()); // Payload length 48
        skcl_payload[8..16].copy_from_slice(&pm.epoch.to_le_bytes());
        skcl_payload[16..24].copy_from_slice(&clk.acpi_snapshot_phys.to_le_bytes());
        skcl_payload[24..32].copy_from_slice(&clk.acpi_mailbox_phys.to_le_bytes());
        skcl_payload[32..40].copy_from_slice(&clk.uefi_snapshot_phys.to_le_bytes());
        skcl_payload[40..48].copy_from_slice(&clk.uefi_mailbox_phys.to_le_bytes());
        append_guid_hob(&mut out, GUID_SIDEKERNEL_CLOCK, &skcl_payload)?;
    }

    // 8b2. Private reset mailbox discovery GUID HOB (`SKRH` v1, 56 bytes outer / 32 bytes payload).
    if let Some(pm) = plan.private_memory
        && let Some(reset_phys) = pm.reset_mailbox_phys
    {
        let mut skrh_payload: [u8; 32] = [0u8; 32];
        skrh_payload[0..4].copy_from_slice(b"SKRH");
        skrh_payload[4..6].copy_from_slice(&1u16.to_le_bytes()); // Version 1
        skrh_payload[6..8].copy_from_slice(&32u16.to_le_bytes()); // Payload length 32
        skrh_payload[8..16].copy_from_slice(&pm.epoch.to_le_bytes());
        skrh_payload[16..24].copy_from_slice(&reset_phys.to_le_bytes());
        // Bytes 24..32: Reserved = 0.
        append_guid_hob(&mut out, GUID_SIDEKERNEL_RESET, &skrh_payload)?;
    }

    // 8b3. Lease-gated TPM 2.0 CRB discovery GUID HOB (`SKTP` v1, R22-P1-01):
    //      Emitted STRICTLY when `plan.tpm == Some(tpm)` so unleased partitions NEVER touch host 0xFED4_0000!
    if let Some(tpm) = plan.tpm {
        let tpm_epoch: u64 = plan.private_memory.map_or(1u64, |pm| pm.epoch);
        let mut sktp_payload: [u8; 32] = [0u8; 32];
        sktp_payload[0..4].copy_from_slice(b"SKTP");
        sktp_payload[4..6].copy_from_slice(&1u16.to_le_bytes()); // Version 1
        sktp_payload[6..8].copy_from_slice(&32u16.to_le_bytes()); // Payload length 32
        sktp_payload[8..16].copy_from_slice(&tpm_epoch.to_le_bytes());
        sktp_payload[16..24].copy_from_slice(&tpm.mmio_base.to_le_bytes());
        sktp_payload[24..28].copy_from_slice(&tpm.mmio_length.to_le_bytes());
        sktp_payload[28..32].copy_from_slice(&tpm.start_method.to_le_bytes());
        append_guid_hob(&mut out, GUID_SIDEKERNEL_TPM, &sktp_payload)?;
    }

    // 8b4. Pre-seeded persistent EMU NVRAM store discovery GUID HOB (`SKNV` v1, Stage 6B).
    if let Some(pm) = plan.private_memory
        && let Some(nvram_phys) = pm.nvram_store_phys
    {
        let mut sknv_payload: [u8; 32] = [0u8; 32];
        sknv_payload[0..4].copy_from_slice(b"SKNV");
        sknv_payload[4..6].copy_from_slice(&1u16.to_le_bytes()); // Version 1
        sknv_payload[6..8].copy_from_slice(&32u16.to_le_bytes()); // Payload length 32
        sknv_payload[8..16].copy_from_slice(&pm.epoch.to_le_bytes());
        sknv_payload[16..24].copy_from_slice(&nvram_phys.to_le_bytes());
        sknv_payload[24..28].copy_from_slice(&SIDEKERNEL_NVRAM_STORE_SIZE.to_le_bytes());
        // Bytes 28..32: Reserved = 0.
        append_guid_hob(&mut out, GUID_SIDEKERNEL_NVRAM, &sknv_payload)?;
    }

    // 8b5. Universal Payload SMBIOS 3.0 table discovery GUID HOB (`gUniversalPayloadSmbios3TableGuid`, Stage 7A).
    //      Matches `UNIVERSAL_PAYLOAD_SMBIOS_TABLE` (12 bytes packed, Revision 1, Length 12) consumed by `SmbiosDxe`.
    if let Some(pm) = plan.private_memory
        && let Some(smbios_phys) = pm.smbios3_table_phys
    {
        let mut smbios_payload: [u8; 12] = [0u8; 12];
        smbios_payload[0] = crate::smbios::UNIVERSAL_PAYLOAD_SMBIOS_TABLE_REVISION;
        smbios_payload[1] = 0u8; // Reserved
        smbios_payload[2..4]
            .copy_from_slice(&crate::smbios::UNIVERSAL_PAYLOAD_SMBIOS_TABLE_SIZE.to_le_bytes());
        smbios_payload[4..12].copy_from_slice(&smbios_phys.to_le_bytes());
        append_guid_hob(
            &mut out,
            crate::smbios::GUID_UNIVERSAL_PAYLOAD_SMBIOS3_TABLE,
            &smbios_payload,
        )?;
    }

    // 8b6. Optional Staged PCIe Option ROM Override GUID HOB (`SKOR` v1, Stage 16).
    if !staged_rom_ranges.is_empty() {
        let mut skor_payload: Vec<u8> = Vec::<u8>::with_capacity(16 + staged_rom_ranges.len() * 24);
        skor_payload.extend_from_slice(b"SKOR");
        skor_payload.extend_from_slice(&1u16.to_le_bytes()); // Version 1
        skor_payload.extend_from_slice(&(staged_rom_ranges.len() as u16).to_le_bytes());
        skor_payload.extend_from_slice(&24u32.to_le_bytes()); // EntrySize = 24
        skor_payload.extend_from_slice(&0u32.to_le_bytes()); // Reserved = 0
        for (rom, _) in &staged_rom_ranges {
            skor_payload.extend_from_slice(&rom.segment.to_le_bytes());
            skor_payload.push(rom.bus);
            skor_payload.push(rom.devfn);
            skor_payload.extend_from_slice(&0u32.to_le_bytes()); // Reserved = 0
            skor_payload.extend_from_slice(&rom.rom_phys_base.to_le_bytes());
            skor_payload.extend_from_slice(&rom.rom_byte_len.to_le_bytes());
        }
        append_guid_hob(&mut out, GUID_SIDEKERNEL_PCI_ROM, &skor_payload)?;
    }

    // 8c. Occupied-Range Metadata GUID HOB (`SKOC`, R6-05): communicates ALL page-rounded live
    //     occupied intervals directly in the HOB stream so Patch `0002` selects the exact same workspace!
    let mut skoc_payload: Vec<u8> = Vec::<u8>::with_capacity(16 + occupied_with_owners.len() * 24);
    skoc_payload.extend_from_slice(b"SKOC");
    skoc_payload.extend_from_slice(&1u16.to_le_bytes()); // Version 1
    skoc_payload.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    skoc_payload.extend_from_slice(&(occupied_with_owners.len() as u32).to_le_bytes());
    skoc_payload.extend_from_slice(&0u32.to_le_bytes()); // Reserved2
    for (r, owner_kind) in &occupied_with_owners {
        skoc_payload.extend_from_slice(&r.base.to_le_bytes());
        skoc_payload.extend_from_slice(&r.length.to_le_bytes());
        skoc_payload.extend_from_slice(&owner_kind.to_le_bytes());
        skoc_payload.extend_from_slice(&0u32.to_le_bytes()); // Flags
    }
    append_guid_hob(&mut out, GUID_SIDEKERNEL_OCCUPIED_RANGES, &skoc_payload)?;

    // 9. End of HOB list marker (exact 8 bytes).
    let end_marker_phys: u64 = hob_base_phys
        .checked_add(out.len() as u64)
        .ok_or_else(|| PayloadError::HobError(String::from("HOB end address overflow")))?;
    out.extend_from_slice(&EFI_HOB_TYPE_END_OF_HOB_LIST.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    let free_memory_bottom: u64 = hob_base_phys
        .checked_add(out.len() as u64)
        .ok_or_else(|| PayloadError::HobError(String::from("free_memory_bottom overflow")))?;
    if free_memory_bottom > layout.hob_pool.end_exclusive() {
        return Err(PayloadError::HobError(String::from(
            "HOB list exceeds allocated hob_pool length",
        )));
    }

    out[40..48].copy_from_slice(&free_memory_bottom.to_le_bytes());
    out[48..56].copy_from_slice(&end_marker_phys.to_le_bytes());

    Ok(HobList {
        base_phys: hob_base_phys,
        end_marker_phys,
        free_memory_bottom,
        selected_workspace,
        bytes: out,
    })
}

fn validate_graphics_hob(
    plan: &PartitionPlan,
    gfx: GraphicsInfoHob,
    max_phys_addr: u64,
) -> Result<(), PayloadError> {
    if gfx.width == 0 || gfx.height == 0 || gfx.pixels_per_scanline < gfx.width {
        return Err(PayloadError::HobError(String::from(
            "invalid GraphicsInfoHob dimensions or scanline stride",
        )));
    }
    let min_bytes: u64 = u64::from(gfx.pixels_per_scanline)
        .checked_mul(u64::from(gfx.height))
        .and_then(|px: u64| px.checked_mul(4))
        .ok_or_else(|| PayloadError::HobError(String::from("framebuffer size overflow")))?;
    if u64::from(gfx.framebuffer_size) < min_bytes {
        return Err(PayloadError::HobError(String::from(
            "framebuffer_size smaller than pixels_per_scanline * height * 4",
        )));
    }
    let fb_range: PhysicalRange = PhysicalRange::new(
        gfx.framebuffer_base,
        u64::from(gfx.framebuffer_size),
        MemoryKind::Reserved,
    )
    .map_err(|e| PayloadError::HobError(e.to_string()))?;
    if fb_range.end_exclusive() > max_phys_addr {
        return Err(PayloadError::HobError(String::from(
            "framebuffer exceeds CPU physical address width",
        )));
    }

    // P1-13: Require matching assigned display PCI device whose BAR base matches framebuffer_base
    // and whose BAR length covers framebuffer_size (matching `GraphicsOutputDxe.c:387-453`).
    let (seg, bus, devfn): (u16, u8, u8) = gfx.display_bdf;
    let display_dev: &PciLease = plan
        .devices
        .iter()
        .find(|d: &&PciLease| d.segment == seg && d.bus == bus && d.devfn == devfn)
        .ok_or_else(|| {
            PayloadError::HobError(format!(
                "GraphicsInfoHob display_bdf {:04x}:{:02x}:{:02x}.{} is not an assigned PCI device",
                seg,
                bus,
                devfn >> 3,
                devfn & 7
            ))
        })?;
    // P1-17: Require PCI Base Class 0x03 (Display Controller) evidence on `display_bdf` so non-display
    // PCI devices (NVMe, audio, NIC, or devices missing class evidence) can NEVER be handed to GOP!
    if !display_dev.is_display_controller() {
        return Err(PayloadError::HobError(format!(
            "GraphicsInfoHob display_bdf {:04x}:{:02x}:{:02x}.{} lacks PCI Display Controller class 0x03 (got {:?})",
            seg,
            bus,
            devfn >> 3,
            devfn & 7,
            display_dev.class_code
        )));
    }
    let bar_matches: bool = display_dev.bars.iter().any(|bar| {
        bar.base == gfx.framebuffer_base && bar.length >= u64::from(gfx.framebuffer_size)
    });
    if !bar_matches {
        return Err(PayloadError::HobError(String::from(
            "GraphicsInfoHob framebuffer does not match any BAR base/length on display_bdf",
        )));
    }
    Ok(())
}

fn append_resource_hob(
    out: &mut Vec<u8>,
    resource_type: u32,
    attributes: u32,
    range: PhysicalRange,
) {
    out.extend_from_slice(&EFI_HOB_TYPE_RESOURCE_DESCRIPTOR.to_le_bytes());
    out.extend_from_slice(&48u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]); // Owner GUID = zero.
    out.extend_from_slice(&resource_type.to_le_bytes());
    out.extend_from_slice(&attributes.to_le_bytes());
    out.extend_from_slice(&range.base.to_le_bytes());
    out.extend_from_slice(&range.length.to_le_bytes());
}

fn append_memory_allocation_hob(out: &mut Vec<u8>, range: PhysicalRange, memory_type: u32) {
    out.extend_from_slice(&EFI_HOB_TYPE_MEMORY_ALLOCATION.to_le_bytes());
    out.extend_from_slice(&48u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 16]); // AllocDescriptor.Name = zero GUID.
    out.extend_from_slice(&range.base.to_le_bytes());
    out.extend_from_slice(&range.length.to_le_bytes());
    out.extend_from_slice(&memory_type.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // Reserved.
}

fn append_guid_hob(out: &mut Vec<u8>, guid: [u8; 16], payload: &[u8]) -> Result<(), PayloadError> {
    let raw_len: usize = 24usize
        .checked_add(payload.len())
        .ok_or_else(|| PayloadError::HobError(String::from("GUID HOB length overflow")))?;
    let padded_len: usize = (raw_len + 7) & !7;
    let len_u16: u16 = u16::try_from(padded_len)
        .map_err(|_| PayloadError::HobError(String::from("GUID HOB exceeds u16 length")))?;
    out.extend_from_slice(&EFI_HOB_TYPE_GUID_EXTENSION.to_le_bytes());
    out.extend_from_slice(&len_u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&guid);
    out.extend_from_slice(payload);
    let pad: usize = padded_len - raw_len;
    for _ in 0..pad {
        out.push(0u8);
    }
    Ok(())
}

/// Encodes `UNIVERSAL_PAYLOAD_PCI_ROOT_BRIDGES` (`#pragma pack(1)`, `6 + 182 * N` bytes).
fn encode_pci_root_bridges_payload(roots: &[PciRootBridge]) -> Result<Vec<u8>, PayloadError> {
    let count: u8 = u8::try_from(roots.len())
        .map_err(|_| PayloadError::HobError(String::from("more than 255 PCI root bridges")))?;
    let total_len: usize = 6 + roots.len() * 182;
    let total_len_u16: u16 = u16::try_from(total_len)
        .map_err(|_| PayloadError::HobError(String::from("PCI root bridges HOB > 64 KiB")))?;

    let mut out: Vec<u8> = Vec::<u8>::with_capacity(total_len);
    out.push(1u8); // Revision = 1.
    out.push(0u8); // Reserved = 0.
    out.extend_from_slice(&total_len_u16.to_le_bytes());
    out.push(1u8); // ResourceAssigned = TRUE (1).
    out.push(count);

    for root in roots {
        let mut mem32: Option<(u64, u64)> = None;
        let mut pmem32: Option<(u64, u64)> = None;
        let mut mem64: Option<(u64, u64)> = None;
        let mut pmem64: Option<(u64, u64)> = None;

        for win in &root.mmio_windows {
            let slot: &mut Option<(u64, u64)> = match win.space {
                MemorySpaceKind::Mem32 => &mut mem32,
                MemorySpaceKind::PrefetchMem32 => &mut pmem32,
                MemorySpaceKind::Mem64 => &mut mem64,
                MemorySpaceKind::PrefetchMem64 => &mut pmem64,
            };
            if slot.is_some() {
                return Err(PayloadError::HobError(format!(
                    "PCI root bridge _UID {} declares multiple {:?} windows; Universal Payload HOB supports at most one aperture per class",
                    root.acpi_uid, win.space
                )));
            }
            *slot = Some((win.base, win.end_inclusive()));
        }

        let has_above_4g: bool = mem64.is_some() || pmem64.is_some();
        let alloc_attrs: u64 = if has_above_4g {
            EFI_PCI_HOST_BRIDGE_MEM64_DECODE
        } else {
            0u64
        };

        out.extend_from_slice(&u32::from(root.segment).to_le_bytes()); // Segment (0..4)
        out.extend_from_slice(&0u64.to_le_bytes()); // Supports (4..12)
        out.extend_from_slice(&0u64.to_le_bytes()); // Attributes (12..20)
        out.push(0u8); // DmaAbove4G (20)
        out.push(1u8); // NoExtendedConfigSpace = FALSE? No: 0 = ExtendedConfigSpace supported!
        out.extend_from_slice(&alloc_attrs.to_le_bytes()); // AllocationAttributes (22..30)

        // Fix offset 21: NoExtendedConfigSpace = 0 (FALSE, PCIe ECAM is available).
        let rec_start: usize = out.len() - 30;
        out[rec_start + 21] = 0u8;

        write_aperture(
            &mut out,
            Some((u64::from(root.start_bus), u64::from(root.end_bus))),
        ); // Bus (30..54)
        write_aperture(&mut out, None); // Io (54..78)
        write_aperture(&mut out, mem32); // Mem (78..102)
        write_aperture(&mut out, mem64); // MemAbove4G (102..126)
        write_aperture(&mut out, pmem32); // PMem (126..150)
        write_aperture(&mut out, pmem64); // PMemAbove4G (150..174)
        out.extend_from_slice(&UEFI_EISA_PNP0A08.to_le_bytes()); // HID (174..178)
        out.extend_from_slice(&root.acpi_uid.to_le_bytes()); // UID (178..182)
    }

    Ok(out)
}

fn write_aperture(out: &mut Vec<u8>, bounds: Option<(u64, u64)>) {
    match bounds {
        Some((base, limit)) => {
            out.extend_from_slice(&base.to_le_bytes());
            out.extend_from_slice(&limit.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes()); // Translation = 0.
        }
        None => {
            out.extend_from_slice(&u64::MAX.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes());
        }
    }
}

/// Encodes `UPL_PCI_SEGMENT_INFO_HOB` (`#pragma pack(1)` X64, `12 + 10 * N` bytes).
///
/// Emits one entry per root bridge (matching upstream EDK II `PciSegmentInfoLibAcpiBoardInfo`
/// 1:1 `IndexForRb` indexing) while still enforcing identical `ecam_base_bus0` across any
/// root bridges sharing a segment.
fn encode_pci_segment_info_payload(roots: &[PciRootBridge]) -> Result<Vec<u8>, PayloadError> {
    let mut seen_bases: Vec<(u16, u64)> = Vec::<(u16, u64)>::new();
    for root in roots {
        if let Some(&(_, existing_base)) = seen_bases
            .iter()
            .find(|&&(seg, _): &&(u16, u64)| seg == root.segment)
        {
            if existing_base != root.ecam_base_bus0 {
                return Err(PayloadError::HobError(format!(
                    "segment {} has conflicting ECAM bus-0 bases ({:#x} vs {:#x})",
                    root.segment, existing_base, root.ecam_base_bus0
                )));
            }
        } else {
            seen_bases.push((root.segment, root.ecam_base_bus0));
        }
    }

    let total_len: usize = 12 + roots.len() * 10;
    let total_len_u16: u16 = u16::try_from(total_len)
        .map_err(|_| PayloadError::HobError(String::from("PCI segment HOB > 64 KiB")))?;
    let mut out: Vec<u8> = Vec::<u8>::with_capacity(total_len);
    out.push(1u8); // Revision = 1.
    out.push(0u8); // Reserved = 0.
    out.extend_from_slice(&total_len_u16.to_le_bytes());
    out.extend_from_slice(&(roots.len() as u64).to_le_bytes()); // Count (UINTN = 8B on X64).
    for root in roots {
        out.extend_from_slice(&root.segment.to_le_bytes());
        out.extend_from_slice(&root.ecam_base_bus0.to_le_bytes());
    }
    Ok(out)
}
