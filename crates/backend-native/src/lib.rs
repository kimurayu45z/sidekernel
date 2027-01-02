//! Zero-hypervisor bare-metal physical resource partitioning backend.
//!
//! Orchestrates:
//! 1. `sidekernel-partition`: immutable validated `PartitionPlan`
//! 2. `sidekernel-acpi`: ACPI 6.4 binary table bundle + DSDT AML encoder
//! 3. `sidekernel-payload`: x86_64 ELF Universal Payload validator + PI HOB binary list + EDK II consumer decoder
//! 4. `sidekernel-native-uapi` & `sidekernel-native-sys`: Linux host kernel module UAPI contract,
//!    deterministic lease simulator, and live `/dev/sidekernel` + sealed `memfd` transport.

pub mod control_plane;
pub mod display_handoff;
pub mod host_driver;
pub mod host_plan;
pub mod kstg_bundle;
pub mod live_worker;
pub mod session_runtime;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sidekernel_acpi::{AcpiBundle, build_acpi_bundle};
use sidekernel_boot::prepare_boot_plan;
use sidekernel_core::{
    BackendCapabilities, BackendKind, BootProgress, BootStage, CoreError, ExecutionBackend,
    HardwareInventory, InputEvent, InstanceHandle, InstanceStatus, OsProfile, ShutdownMode,
    ValidationIssue, ValidationReport, ValidationSeverity,
};
use sidekernel_firmware_audit::{EvidenceProvenance, sha256_bytes};
use sidekernel_native_uapi::{
    SK_MAX_CPUS, SK_MAX_GROUP_MEMBERS, SK_MAX_PCI_GROUPS, SK_MAX_PCI_LEASES, SK_MAX_RAM_LEASES,
    SK_MAX_RAM_POOLS, SK_MAX_STAGED_RANGES, SK_RAM_FLAG_ALLOW_DMA, SK_RAM_KIND_ACPI_RECLAIM,
    SK_RAM_KIND_CLOCK_NVS, SK_RAM_KIND_CLOCK_RUNTIME, SK_RAM_KIND_DISPLAY_RING,
    SK_RAM_KIND_LOW_CONVENTIONAL, SK_RAM_KIND_USABLE, SkCpu, SkPci, SkRam, StagedDispatchImage,
};
use sidekernel_partition::{
    MemoryKind, MemorySpaceKind, PartitionPlan, PhysicalRange, validate_disjoint_ranges,
};
use sidekernel_payload::{
    DecodedHobSummary, DecodedOccupiedRange, EFI_ACPI_MEMORY_NVS, EFI_RESERVED_MEMORY_TYPE,
    EFI_RUNTIME_SERVICES_DATA, FirmwareVolumePlacement, GraphicsInfoHob, HobLayoutConfig, HobList,
    PciOptionRomPlacement, ResolvedVerifiedFirmwareProfile, SKOC_OWNER_ACPI_RECLAIM,
    SKOC_OWNER_CLOCK_NVS, SKOC_OWNER_CLOCK_RUNTIME, SKOC_OWNER_DISPLAY_RING,
    SKOC_OWNER_ELF_SEGMENT, SKOC_OWNER_FIRMWARE_VOLUME, SKOC_OWNER_HOB_POOL,
    SKOC_OWNER_PAGE_TABLES, SKOC_OWNER_PCI_OPTION_ROM, SKOC_OWNER_STACK, ValidatedElfPayload,
    build_universal_payload_hobs_with_roms, decode_edk2_hob_list, select_edk2_workspace,
    validate_elf64_payload,
};
use tokio::sync::mpsc;

/// Layout inputs for verified firmware staging (`R8-P0-02`).
///
/// Intentionally omits any mutable `FirmwareProfile`: firmware policy flags, workspace size,
/// and the audited Universal Payload ELF SHA-256 digest come exclusively from an immutable
/// `ResolvedVerifiedFirmwareProfile`.
#[derive(Debug, Clone)]
pub struct VerifiedHobLayout {
    pub hob_pool: PhysicalRange,
    pub fv_placements: Vec<FirmwareVolumePlacement>,
    pub stack_region: PhysicalRange,
    pub page_table_region: PhysicalRange,
    pub cpu_phys_address_bits: u8,
    pub graphics: Option<GraphicsInfoHob>,
}

/// Immutable, fully cross-validated bare-metal handoff artifacts ready to stage into a kernel session.
///
/// All fields are frozen privately (R6-04) and `dispatch_manifest` is constructed and preflighted
/// ONCE during staging so post-validation mutation is impossible.
#[derive(Debug, Clone)]
pub struct StagedPartitionArtifacts {
    acpi: AcpiBundle,
    elf: ValidatedElfPayload,
    hobs: HobList,
    decoded_hobs: DecodedHobSummary,
    dispatch_manifest: StagedDispatchImage,
    verified_elf_sha256: Option<[u8; 32]>,
    verified_build_report_digest: Option<[u8; 32]>,
}

impl StagedPartitionArtifacts {
    /// Immutable view of the validated ACPI 6.4 table bundle.
    pub fn acpi(&self) -> &AcpiBundle {
        &self.acpi
    }

    /// Immutable view of the validated Universal Payload ELF.
    pub fn elf(&self) -> &ValidatedElfPayload {
        &self.elf
    }

    /// Immutable view of the emitted PI HOB list.
    pub fn hobs(&self) -> &HobList {
        &self.hobs
    }

    /// Immutable view of the independent EDK II consumer decode summary.
    pub fn decoded_hobs(&self) -> &DecodedHobSummary {
        &self.decoded_hobs
    }

    /// Audited Universal Payload ELF SHA-256 digest when staged through `stage_verified_partition_artifacts` (`R8-P0-02` / `R9-P0-01`).
    pub fn verified_elf_sha256(&self) -> Option<&[u8; 32]> {
        self.verified_elf_sha256.as_ref()
    }

    /// Audited canonical `NormalizedBuildReport` SHA-256 digest when staged through `stage_verified_partition_artifacts` (`R9-P0-01`).
    pub fn verified_build_report_digest(&self) -> Option<&[u8; 32]> {
        self.verified_build_report_digest.as_ref()
    }

    /// Returns a clone of the immutable, pre-validated kernel dispatch manifest constructed during staging.
    pub fn build_dispatch_manifest(&self) -> Result<StagedDispatchImage, CoreError> {
        Ok(self.dispatch_manifest.clone())
    }
}

/// Verifies that `[target_base, target_end)` is completely covered by `SKOC` entries carrying `expected_owner` (`R8-P1-05`).
fn verify_skoc_owner_coverage(
    occupied: &[DecodedOccupiedRange],
    target_base: u64,
    target_end: u64,
    expected_owner: u32,
) -> bool {
    let mut intervals: Vec<(u64, u64)> = occupied
        .iter()
        .filter(|o: &&DecodedOccupiedRange| o.owner_kind == expected_owner)
        .filter_map(|o: &DecodedOccupiedRange| {
            let oe: u64 = o.base.checked_add(o.length)?;
            if o.base < target_end && target_base < oe {
                Some((o.base.max(target_base), oe.min(target_end)))
            } else {
                None
            }
        })
        .collect();
    intervals.sort_unstable();
    let mut cursor: u64 = target_base;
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

/// Builds and cross-validates bare-metal handoff artifacts bound to a `ProductionVerified`
/// `ResolvedVerifiedFirmwareProfile` (`R8-P0-02` / `R9-P0-01`).
///
/// Unconditionally rejects `EvidenceProvenance::OfflineSyntheticFixture` so offline synthetic
/// fixtures can NEVER claim production firmware verification!
pub fn stage_verified_partition_artifacts(
    plan: &PartitionPlan,
    elf_image: &[u8],
    verified_profile: &ResolvedVerifiedFirmwareProfile,
    layout: &VerifiedHobLayout,
) -> Result<StagedPartitionArtifacts, CoreError> {
    if verified_profile.provenance() != EvidenceProvenance::ProductionVerified {
        return Err(CoreError::InvalidConfig(String::from(
            "stage_verified_partition_artifacts requires ProductionVerified firmware evidence (upstream M7.3b.2/M7.3c pending)",
        )));
    }
    stage_sealed_partition_artifacts_inner(plan, elf_image, verified_profile, layout)
}

/// Offline synthetic fixture staging helper exercising exact sealed ELF + evidence-bundle digest
/// binding strictly for `EvidenceProvenance::OfflineSyntheticFixture` (`R9-P0-01`).
pub fn stage_synthetic_verified_fixture(
    plan: &PartitionPlan,
    elf_image: &[u8],
    synthetic_profile: &ResolvedVerifiedFirmwareProfile,
    layout: &VerifiedHobLayout,
) -> Result<StagedPartitionArtifacts, CoreError> {
    if synthetic_profile.provenance() != EvidenceProvenance::OfflineSyntheticFixture {
        return Err(CoreError::InvalidConfig(String::from(
            "stage_synthetic_verified_fixture requires OfflineSyntheticFixture provenance",
        )));
    }
    stage_sealed_partition_artifacts_inner(plan, elf_image, synthetic_profile, layout)
}

fn stage_sealed_partition_artifacts_inner(
    plan: &PartitionPlan,
    elf_image: &[u8],
    verified_profile: &ResolvedVerifiedFirmwareProfile,
    layout: &VerifiedHobLayout,
) -> Result<StagedPartitionArtifacts, CoreError> {
    let expected_digest: [u8; 32] = *verified_profile.elf_sha256();
    let actual_digest: [u8; 32] = sha256_bytes(elf_image);
    if actual_digest != expected_digest {
        return Err(CoreError::InvalidConfig(String::from(
            "staged Universal Payload ELF SHA-256 digest does not match ResolvedVerifiedFirmwareProfile evidence",
        )));
    }
    let hob_layout: HobLayoutConfig = HobLayoutConfig {
        hob_pool: layout.hob_pool,
        fv_placements: layout.fv_placements.clone(),
        stack_region: layout.stack_region,
        page_table_region: layout.page_table_region,
        cpu_phys_address_bits: layout.cpu_phys_address_bits,
        profile: verified_profile.as_firmware_profile(),
        graphics: layout.graphics,
    };
    stage_partition_artifacts_inner(
        plan,
        elf_image,
        &hob_layout,
        &[],
        Some(expected_digest),
        Some(*verified_profile.build_report_digest()),
    )
}

/// Builds and cross-validates synthetic offline bare-metal handoff artifacts strictly in software
/// (no hardware I/O). Production/verified firmware staging MUST use `stage_verified_partition_artifacts`.
pub fn stage_partition_artifacts(
    plan: &PartitionPlan,
    elf_image: &[u8],
    hob_layout: &HobLayoutConfig,
) -> Result<StagedPartitionArtifacts, CoreError> {
    stage_partition_artifacts_inner(plan, elf_image, hob_layout, &[], None, None)
}

/// Variant of [`stage_partition_artifacts`] accepting host-staged PCIe Option ROM placements
/// (`"SKOR"` v1 GUID HOB + `EfiBootServicesData` MemoryAllocation HOBs, Stage 16).
pub fn stage_partition_artifacts_with_roms(
    plan: &PartitionPlan,
    elf_image: &[u8],
    hob_layout: &HobLayoutConfig,
    pci_option_roms: &[PciOptionRomPlacement],
) -> Result<StagedPartitionArtifacts, CoreError> {
    stage_partition_artifacts_inner(plan, elf_image, hob_layout, pci_option_roms, None, None)
}

fn stage_partition_artifacts_inner(
    plan: &PartitionPlan,
    elf_image: &[u8],
    hob_layout: &HobLayoutConfig,
    pci_option_roms: &[PciOptionRomPlacement],
    verified_elf_sha256: Option<[u8; 32]>,
    verified_build_report_digest: Option<[u8; 32]>,
) -> Result<StagedPartitionArtifacts, CoreError> {
    plan.validate()
        .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;

    // R7-P0-03: If the profile carries an expected ELF SHA-256 digest, enforce exact byte identity!
    if let Some(expected_sha256) = hob_layout.profile.expected_elf_sha256 {
        let actual_sha256: [u8; 32] = sha256_bytes(elf_image);
        if actual_sha256 != expected_sha256 {
            return Err(CoreError::InvalidConfig(String::from(
                "staged Universal Payload ELF SHA-256 digest does not match VerifiedFirmwareProfile evidence",
            )));
        }
    }

    let acpi: AcpiBundle =
        build_acpi_bundle(plan).map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
    let elf: ValidatedElfPayload = validate_elf64_payload(elf_image, plan)
        .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
    let hobs: HobList =
        build_universal_payload_hobs_with_roms(plan, &acpi, &elf, hob_layout, pci_option_roms)
            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;

    if !acpi.verify_all_checksums() {
        return Err(CoreError::InvalidConfig(String::from(
            "ACPI bundle checksum self-verification failed",
        )));
    }
    let decoded_hobs: DecodedHobSummary = decode_edk2_hob_list(&hobs).map_err(|e| {
        CoreError::InvalidConfig(format!("independent EDK II HOB decode failed: {e}"))
    })?;

    // R8-P1-05: Compare decoded PHIT geometry and CPU width against staging layout, then recompute
    // workspace selection PURELY from decoded binary HOB fields (zero producer-side fallbacks!).
    if decoded_hobs.phit_mem_bottom != hob_layout.hob_pool.base
        || decoded_hobs.phit_mem_top != hob_layout.hob_pool.end_exclusive()
    {
        return Err(CoreError::InvalidConfig(String::from(
            "decoded PHIT memory pool disagrees with staging hob_pool",
        )));
    }
    if decoded_hobs.cpu_phys_bits != hob_layout.cpu_phys_address_bits {
        return Err(CoreError::InvalidConfig(String::from(
            "decoded CPU HOB physical address width disagrees with staging cpu_phys_address_bits",
        )));
    }
    let decoded_phit_pool: PhysicalRange = PhysicalRange::new(
        decoded_hobs.phit_mem_bottom,
        decoded_hobs
            .phit_mem_top
            .checked_sub(decoded_hobs.phit_mem_bottom)
            .ok_or_else(|| {
                CoreError::InvalidConfig(String::from("decoded PHIT range underflow"))
            })?,
        MemoryKind::UsableRam,
    )
    .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
    let decoded_sys_mem: Vec<PhysicalRange> = decoded_hobs
        .system_memory_ranges
        .iter()
        .map(|&(s, e): &(u64, u64)| {
            PhysicalRange::new(s, e - s, MemoryKind::UsableRam)
                .map_err(|err| CoreError::InvalidConfig(err.to_string()))
        })
        .collect::<Result<Vec<PhysicalRange>, CoreError>>()?;
    let decoded_occ: Vec<PhysicalRange> = decoded_hobs
        .occupied_ranges
        .iter()
        .map(|o: &DecodedOccupiedRange| {
            PhysicalRange::new(o.base, o.length, MemoryKind::UsableRam)
                .map_err(|err| CoreError::InvalidConfig(err.to_string()))
        })
        .collect::<Result<Vec<PhysicalRange>, CoreError>>()?;
    let max_phys_addr: u64 = (1u64 << decoded_hobs.cpu_phys_bits).min(0x0000_8000_0000_0000);
    let ws_ceiling: u64 = if hob_layout.profile.require_below_4g_workspace {
        0x1_0000_0000u64.min(max_phys_addr)
    } else {
        max_phys_addr
    };
    let recomputed_ws: PhysicalRange = select_edk2_workspace(
        &decoded_sys_mem,
        &decoded_occ,
        decoded_phit_pool,
        hob_layout.profile.configured_uefi_region_size,
        ws_ceiling,
    )
    .map_err(|e| {
        CoreError::InvalidConfig(format!("decoded HOB workspace recomputation failed: {e}"))
    })?;
    if recomputed_ws != hobs.selected_workspace {
        return Err(CoreError::InvalidConfig(String::from(
            "recomputed workspace from decoded binary HOBs disagrees with staged selected_workspace",
        )));
    }

    // R8-P1-05: Independently reconstruct expected SKOC occupied intervals AND owner kinds from
    // staging inputs (HOB pool, stack, page tables, page-rounded ELF segments, FVs, ACPI, private memory)!
    let mut expected_skoc: Vec<(u64, u64, u32, &'static str)> = vec![
        (
            hob_layout.hob_pool.base,
            hob_layout.hob_pool.end_exclusive(),
            SKOC_OWNER_HOB_POOL,
            "hob_pool",
        ),
        (
            hob_layout.stack_region.base,
            hob_layout.stack_region.end_exclusive(),
            SKOC_OWNER_STACK,
            "stack_region",
        ),
        (
            hob_layout.page_table_region.base,
            hob_layout.page_table_region.end_exclusive(),
            SKOC_OWNER_PAGE_TABLES,
            "page_table_region",
        ),
        (
            plan.acpi_reclaim.base,
            plan.acpi_reclaim.end_exclusive(),
            SKOC_OWNER_ACPI_RECLAIM,
            "acpi_reclaim",
        ),
    ];
    for seg in &elf.segments {
        let seg_r: PhysicalRange = seg
            .as_physical_range()
            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        let p_base: u64 = seg_r.base & !0xFFF;
        let p_end: u64 = seg_r
            .checked_end_exclusive()
            .and_then(|e: u64| e.checked_add(0xFFF))
            .map(|e: u64| e & !0xFFF)
            .ok_or_else(|| {
                CoreError::InvalidConfig(String::from("ELF segment page-round overflow"))
            })?;
        expected_skoc.push((p_base, p_end, SKOC_OWNER_ELF_SEGMENT, "elf_segment"));
    }
    for fv in &elf.firmware_volumes {
        if let Some(placement) = hob_layout
            .fv_placements
            .iter()
            .find(|p: &&FirmwareVolumePlacement| p.identifier == fv.identifier)
        {
            let fv_end: u64 = placement
                .physical_base
                .checked_add(fv.fv_length)
                .ok_or_else(|| CoreError::InvalidConfig(String::from("FV placement overflow")))?;
            expected_skoc.push((
                placement.physical_base,
                fv_end,
                SKOC_OWNER_FIRMWARE_VOLUME,
                "firmware_volume",
            ));
        }
    }
    for rom in pci_option_roms {
        let aligned_len: u64 = rom.aligned_page_len().ok_or_else(|| {
            CoreError::InvalidConfig(String::from("PCI Option ROM placement overflow"))
        })?;
        let rom_end: u64 = rom
            .rom_phys_base
            .checked_add(aligned_len)
            .ok_or_else(|| CoreError::InvalidConfig(String::from("PCI Option ROM end overflow")))?;
        expected_skoc.push((
            rom.rom_phys_base,
            rom_end,
            SKOC_OWNER_PCI_OPTION_ROM,
            "pci_option_rom",
        ));
    }
    if let Some(pm) = plan.private_memory {
        if let Some(clk) = pm.clock {
            expected_skoc.push((
                clk.acpi_snapshot_phys,
                clk.acpi_snapshot_phys + 4096,
                SKOC_OWNER_CLOCK_NVS,
                "clock_acpi_snapshot",
            ));
            expected_skoc.push((
                clk.acpi_mailbox_phys,
                clk.acpi_mailbox_phys + 4096,
                SKOC_OWNER_CLOCK_NVS,
                "clock_acpi_mailbox",
            ));
            expected_skoc.push((
                clk.uefi_snapshot_phys,
                clk.uefi_snapshot_phys + 4096,
                SKOC_OWNER_CLOCK_RUNTIME,
                "clock_uefi_snapshot",
            ));
            expected_skoc.push((
                clk.uefi_mailbox_phys,
                clk.uefi_mailbox_phys + 4096,
                SKOC_OWNER_CLOCK_RUNTIME,
                "clock_uefi_mailbox",
            ));
        }
        if let Some(disp) = pm.display {
            let r: PhysicalRange = disp
                .as_physical_range()
                .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
            expected_skoc.push((
                r.base,
                r.end_exclusive(),
                SKOC_OWNER_DISPLAY_RING,
                "display_ring",
            ));
        }
        if let Some(rst) = pm.reset_mailbox_phys {
            expected_skoc.push((rst, rst + 4096, SKOC_OWNER_CLOCK_RUNTIME, "reset_mailbox"));
        }
        if let Some(nv) = pm.nvram_store_phys {
            expected_skoc.push((
                nv,
                nv + sidekernel_partition::NVRAM_STORE_SIZE_BYTES,
                SKOC_OWNER_CLOCK_RUNTIME,
                "nvram_store",
            ));
        }
        if let Some(smb) = pm.smbios3_table_phys {
            expected_skoc.push((
                smb,
                smb + sidekernel_partition::SMBIOS_TABLE_SIZE_BYTES,
                SKOC_OWNER_CLOCK_RUNTIME,
                "smbios3_table",
            ));
        }
        if let Some(ioapic) = pm.phantom_ioapic_phys {
            expected_skoc.push((
                ioapic,
                ioapic + sidekernel_partition::PHANTOM_IOAPIC_SIZE_BYTES,
                SKOC_OWNER_DISPLAY_RING,
                "phantom_ioapic",
            ));
        }
    }
    for (eb, ee, owner, label) in expected_skoc {
        if !verify_skoc_owner_coverage(&decoded_hobs.occupied_ranges, eb, ee, owner) {
            return Err(CoreError::InvalidConfig(format!(
                "decoded SKOC missing owner-classified coverage for {label} [{eb:#x}..{ee:#x}) (owner={owner})"
            )));
        }
    }

    if decoded_hobs.acpi_rsdp != acpi.rsdp_phys_addr {
        return Err(CoreError::InvalidConfig(String::from(
            "decoded ACPI HOB RSDP does not match AcpiBundle",
        )));
    }
    if decoded_hobs.acpi_reclaim_alloc_base != plan.acpi_reclaim.base
        || decoded_hobs.acpi_reclaim_alloc_len != plan.acpi_reclaim.length
    {
        return Err(CoreError::InvalidConfig(String::from(
            "decoded ACPI reclaim allocation HOB does not match PartitionPlan",
        )));
    }
    // P1-16: Verify every normalized root bridge, segment info, and FV entry against `plan` & `elf`!
    if decoded_hobs.root_bridges.len() != plan.pci_roots.len() {
        return Err(CoreError::InvalidConfig(String::from(
            "decoded PCI root bridge HOB count does not match PartitionPlan",
        )));
    }
    for (dec_root, plan_root) in decoded_hobs.root_bridges.iter().zip(plan.pci_roots.iter()) {
        if dec_root.segment != u32::from(plan_root.segment)
            || dec_root.uid != plan_root.acpi_uid
            || dec_root.bus_base != u64::from(plan_root.start_bus)
            || dec_root.bus_limit != u64::from(plan_root.end_bus)
        {
            return Err(CoreError::InvalidConfig(format!(
                "decoded PCI root bridge (seg={}, uid={}) disagrees with PartitionPlan",
                dec_root.segment, dec_root.uid
            )));
        }
        let mut exp_m32: Option<(u64, u64)> = None;
        let mut exp_m64: Option<(u64, u64)> = None;
        let mut exp_pm32: Option<(u64, u64)> = None;
        let mut exp_pm64: Option<(u64, u64)> = None;
        for w in &plan_root.mmio_windows {
            let bounds: (u64, u64) = (w.base, w.end_inclusive());
            match w.space {
                MemorySpaceKind::Mem32 => exp_m32 = Some(bounds),
                MemorySpaceKind::Mem64 => exp_m64 = Some(bounds),
                MemorySpaceKind::PrefetchMem32 => exp_pm32 = Some(bounds),
                MemorySpaceKind::PrefetchMem64 => exp_pm64 = Some(bounds),
            }
        }
        if dec_root.mem32 != exp_m32
            || dec_root.mem64 != exp_m64
            || dec_root.pmem32 != exp_pm32
            || dec_root.pmem64 != exp_pm64
        {
            return Err(CoreError::InvalidConfig(format!(
                "decoded PCI root bridge apertures (seg={}, uid={}) disagree with PartitionPlan",
                dec_root.segment, dec_root.uid
            )));
        }
        let seg_match: bool = decoded_hobs.segment_infos.iter().any(|s| {
            s.segment == plan_root.segment && s.ecam_base_bus0 == plan_root.ecam_base_bus0
        });
        if !seg_match {
            return Err(CoreError::InvalidConfig(format!(
                "decoded PCI segment info missing exact ECAM match for root seg={}",
                plan_root.segment
            )));
        }
    }
    if decoded_hobs.extra_data.len() != elf.firmware_volumes.len() {
        return Err(CoreError::InvalidConfig(String::from(
            "decoded ExtraData FV count does not match ELF firmware_volumes",
        )));
    }
    for fv in &elf.firmware_volumes {
        let placement = hob_layout
            .fv_placements
            .iter()
            .find(|p| p.identifier == fv.identifier)
            .ok_or_else(|| {
                CoreError::InvalidConfig(format!(
                    "missing placement for FV '{}'",
                    fv.identifier_str()
                ))
            })?;
        let dec = decoded_hobs
            .find_extra(fv.identifier_str())
            .ok_or_else(|| {
                CoreError::InvalidConfig(format!(
                    "decoded ExtraData HOB missing FV '{}'",
                    fv.identifier_str()
                ))
            })?;
        if dec.base != placement.physical_base || dec.size != fv.fv_length {
            return Err(CoreError::InvalidConfig(format!(
                "decoded ExtraData FV '{}' base/size mismatch",
                fv.identifier_str()
            )));
        }
    }

    // M7.2: Verify every partition-private memory extent has exact EFI memory type & runtime
    // attribute coverage in the simulated EFI memory map (and exact SKCL clock HOB match!).
    if let Some(pm) = plan.private_memory {
        if let Some(clk) = pm.clock {
            let dec_clk = decoded_hobs.clock_hob.ok_or_else(|| {
                CoreError::InvalidConfig(String::from("decoded HOB list missing SKCL clock HOB"))
            })?;
            if dec_clk.epoch != pm.epoch
                || dec_clk.acpi_snapshot_phys != clk.acpi_snapshot_phys
                || dec_clk.acpi_mailbox_phys != clk.acpi_mailbox_phys
                || dec_clk.uefi_snapshot_phys != clk.uefi_snapshot_phys
                || dec_clk.uefi_mailbox_phys != clk.uefi_mailbox_phys
            {
                return Err(CoreError::InvalidConfig(String::from(
                    "decoded SKCL clock HOB disagrees with PartitionPlan::private_memory",
                )));
            }
            for addr in [clk.acpi_snapshot_phys, clk.acpi_mailbox_phys] {
                if !decoded_hobs.verify_efi_memory_coverage(addr, 4096, EFI_ACPI_MEMORY_NVS, false)
                {
                    return Err(CoreError::InvalidConfig(format!(
                        "ACPI clock page {addr:#x} lacks EfiACPIMemoryNVS coverage in simulated EFI memory map"
                    )));
                }
            }
            for addr in [clk.uefi_snapshot_phys, clk.uefi_mailbox_phys] {
                if !decoded_hobs.verify_efi_memory_coverage(
                    addr,
                    4096,
                    EFI_RUNTIME_SERVICES_DATA,
                    true,
                ) {
                    return Err(CoreError::InvalidConfig(format!(
                        "UEFI clock page {addr:#x} lacks EfiRuntimeServicesData|EFI_MEMORY_RUNTIME coverage"
                    )));
                }
            }
        }
        if let Some(disp) = pm.display {
            let r: PhysicalRange = disp
                .as_physical_range()
                .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
            if !decoded_hobs.verify_efi_memory_coverage(
                r.base,
                r.length,
                EFI_RESERVED_MEMORY_TYPE,
                false,
            ) {
                return Err(CoreError::InvalidConfig(format!(
                    "SKFB display ring [{:#x}..+{:#x}) lacks EfiReservedMemoryType coverage",
                    r.base, r.length
                )));
            }
        }
        match pm.reset_mailbox_phys {
            Some(reset_phys) => {
                let dec_rst = decoded_hobs.reset_hob.ok_or_else(|| {
                    CoreError::InvalidConfig(String::from(
                        "decoded HOB list missing SKRH reset mailbox HOB",
                    ))
                })?;
                if dec_rst.version != 1
                    || dec_rst.epoch != pm.epoch
                    || dec_rst.mailbox_phys != reset_phys
                {
                    return Err(CoreError::InvalidConfig(String::from(
                        "decoded SKRH reset HOB disagrees with PartitionPlan::private_memory",
                    )));
                }
                if !decoded_hobs.verify_efi_memory_coverage(
                    reset_phys,
                    4096,
                    EFI_RUNTIME_SERVICES_DATA,
                    true,
                ) {
                    return Err(CoreError::InvalidConfig(format!(
                        "SKRS reset mailbox page {reset_phys:#x} lacks EfiRuntimeServicesData|EFI_MEMORY_RUNTIME coverage"
                    )));
                }
            }
            None => {
                if decoded_hobs.reset_hob.is_some() {
                    return Err(CoreError::InvalidConfig(String::from(
                        "decoded HOB list contains unexpected SKRH reset mailbox HOB",
                    )));
                }
            }
        }
    } else if decoded_hobs.clock_hob.is_some()
        || decoded_hobs.reset_hob.is_some()
        || decoded_hobs.nvram_hob.is_some()
        || decoded_hobs.smbios3_hob.is_some()
    {
        return Err(CoreError::InvalidConfig(String::from(
            "decoded HOB list contains private SKCL/SKRH/SKNV/SMBIOS3 HOB without PartitionPlan::private_memory",
        )));
    }
    if let Some(pm) = plan.private_memory {
        match pm.nvram_store_phys {
            Some(nvram_phys) => {
                let dec_nv = decoded_hobs.nvram_hob.ok_or_else(|| {
                    CoreError::InvalidConfig(String::from(
                        "decoded HOB list missing SKNV NVRAM HOB",
                    ))
                })?;
                if dec_nv.version != 1
                    || dec_nv.epoch != pm.epoch
                    || dec_nv.store_phys != nvram_phys
                    || u64::from(dec_nv.store_size) != sidekernel_partition::NVRAM_STORE_SIZE_BYTES
                {
                    return Err(CoreError::InvalidConfig(String::from(
                        "decoded SKNV NVRAM HOB disagrees with PartitionPlan::private_memory",
                    )));
                }
                if !decoded_hobs.verify_efi_memory_coverage(
                    nvram_phys,
                    sidekernel_partition::NVRAM_STORE_SIZE_BYTES,
                    EFI_RUNTIME_SERVICES_DATA,
                    true,
                ) {
                    return Err(CoreError::InvalidConfig(format!(
                        "SKNV NVRAM store {nvram_phys:#x} lacks EfiRuntimeServicesData|EFI_MEMORY_RUNTIME coverage"
                    )));
                }
            }
            None => {
                if decoded_hobs.nvram_hob.is_some() {
                    return Err(CoreError::InvalidConfig(String::from(
                        "decoded HOB list contains unexpected SKNV NVRAM HOB",
                    )));
                }
            }
        }
        match pm.smbios3_table_phys {
            Some(smbios_phys) => {
                let dec_smb = decoded_hobs.smbios3_hob.ok_or_else(|| {
                    CoreError::InvalidConfig(String::from(
                        "decoded HOB list missing Universal Payload SMBIOS 3.0 HOB",
                    ))
                })?;
                if dec_smb.revision != sidekernel_payload::UNIVERSAL_PAYLOAD_SMBIOS_TABLE_REVISION
                    || dec_smb.entry_point_phys != smbios_phys
                {
                    return Err(CoreError::InvalidConfig(String::from(
                        "decoded SMBIOS 3.0 HOB disagrees with PartitionPlan::private_memory",
                    )));
                }
                if !decoded_hobs.verify_efi_memory_coverage(
                    smbios_phys,
                    sidekernel_partition::SMBIOS_TABLE_SIZE_BYTES,
                    EFI_RUNTIME_SERVICES_DATA,
                    true,
                ) {
                    return Err(CoreError::InvalidConfig(format!(
                        "SMBIOS 3.0 region {smbios_phys:#x} lacks EfiRuntimeServicesData|EFI_MEMORY_RUNTIME coverage"
                    )));
                }
            }
            None => {
                if decoded_hobs.smbios3_hob.is_some() {
                    return Err(CoreError::InvalidConfig(String::from(
                        "decoded HOB list contains unexpected SMBIOS 3.0 HOB",
                    )));
                }
            }
        }
        if let Some(ioapic_phys) = pm.phantom_ioapic_phys
            && !decoded_hobs.verify_efi_memory_coverage(
                ioapic_phys,
                sidekernel_partition::PHANTOM_IOAPIC_SIZE_BYTES,
                EFI_RESERVED_MEMORY_TYPE,
                false,
            )
        {
            return Err(CoreError::InvalidConfig(format!(
                "phantom IOAPIC page {ioapic_phys:#x} lacks EfiReservedMemoryType coverage"
            )));
        }
    }

    // R22-P1-01: Cross-check lease-gated SKTP TPM 2.0 CRB HOB strictly against plan.tpm!
    match plan.tpm {
        Some(tpm) => {
            let dec_tpm = decoded_hobs.tpm_hob.ok_or_else(|| {
                CoreError::InvalidConfig(String::from(
                    "decoded HOB list missing SKTP TPM 2.0 lease HOB",
                ))
            })?;
            let expected_epoch: u64 = plan.private_memory.map_or(1u64, |pm| pm.epoch);
            if dec_tpm.version != 1
                || dec_tpm.epoch != expected_epoch
                || dec_tpm.mmio_base != tpm.mmio_base
                || dec_tpm.mmio_length != tpm.mmio_length
                || dec_tpm.start_method != tpm.start_method
            {
                return Err(CoreError::InvalidConfig(String::from(
                    "decoded SKTP TPM HOB disagrees with PartitionPlan::tpm",
                )));
            }
        }
        None => {
            if decoded_hobs.tpm_hob.is_some() {
                return Err(CoreError::InvalidConfig(String::from(
                    "decoded HOB list contains unexpected SKTP TPM HOB when plan.tpm == None",
                )));
            }
        }
    }

    let bsp_cpu = plan
        .cpus
        .first()
        .ok_or_else(|| CoreError::InvalidConfig(String::from("partition plan has no BSP CPU")))?;

    // R6-04: Construct and preflight the immutable dispatch manifest ONCE inside staging!
    if elf.firmware_volumes.len() != hob_layout.fv_placements.len() {
        return Err(CoreError::InvalidConfig(format!(
            "FV placement count ({}) does not match ELF FV count ({})",
            hob_layout.fv_placements.len(),
            elf.firmware_volumes.len()
        )));
    }
    let mut staged_ranges: Vec<PhysicalRange> = vec![
        hob_layout.hob_pool,
        hob_layout.stack_region,
        hob_layout.page_table_region,
        hobs.selected_workspace,
    ];
    for fv in &elf.firmware_volumes {
        let placement = hob_layout
            .fv_placements
            .iter()
            .find(|p| p.identifier == fv.identifier)
            .ok_or_else(|| {
                CoreError::InvalidConfig(format!(
                    "missing FV placement for '{}'",
                    fv.identifier_str()
                ))
            })?;
        staged_ranges.push(
            PhysicalRange::new(placement.physical_base, fv.fv_length, MemoryKind::UsableRam)
                .map_err(|e| CoreError::InvalidConfig(e.to_string()))?,
        );
    }
    for seg in &elf.segments {
        staged_ranges.push(
            seg.as_physical_range()
                .map_err(|e| CoreError::InvalidConfig(e.to_string()))?,
        );
    }
    if staged_ranges.len() > SK_MAX_STAGED_RANGES {
        return Err(CoreError::InvalidConfig(format!(
            "staged manifest has {} ranges (exceeds SK_MAX_STAGED_RANGES={SK_MAX_STAGED_RANGES})",
            staged_ranges.len()
        )));
    }
    let stack_top_phys: u64 = hob_layout
        .stack_region
        .checked_end_exclusive()
        .ok_or_else(|| CoreError::InvalidConfig(String::from("stack_region overflow")))?;
    if elf.entry_phys == 0 || hob_layout.page_table_region.base == 0 || hobs.base_phys == 0 {
        return Err(CoreError::InvalidConfig(String::from(
            "dispatch manifest entry_phys, cr3_phys, and hob_phys must all be non-zero (R7-P1-09)",
        )));
    }
    let dispatch_manifest: StagedDispatchImage = StagedDispatchImage {
        bsp_linux_cpu: bsp_cpu.linux_cpu_id,
        bsp_apic_id: bsp_cpu.apic_id,
        entry_phys: elf.entry_phys,
        stack_top_phys,
        cr3_phys: hob_layout.page_table_region.base,
        hob_phys: hobs.base_phys,
        staged_ranges,
    };

    Ok(StagedPartitionArtifacts {
        acpi,
        elf,
        hobs,
        decoded_hobs,
        dispatch_manifest,
        verified_elf_sha256,
        verified_build_report_digest,
    })
}

/// Explicit host kernel physical reservation pool registered with the host kernel module (M7.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisteredHostPool {
    /// Kernel-assigned pool identifier.
    pub pool_id: u32,
    /// Exact page-aligned physical extent and `MemoryKind` of this pool.
    pub range: PhysicalRange,
}

/// Pre-encoded Linux UAPI lease requests derived deterministically from a `PartitionPlan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UapiLeasePlan {
    /// CPU reservation requests (partition BSP first).
    pub cpus: Vec<SkCpu>,
    /// Pool-relative RAM reservation requests with exact `SK_RAM_KIND_*` & `SK_RAM_FLAG_ALLOW_DMA` bits.
    pub ram: Vec<SkRam>,
    /// PCI function lease requests.
    pub pci: Vec<SkPci>,
}

fn kind_to_uapi_code(kind: MemoryKind) -> Result<u32, CoreError> {
    match kind {
        MemoryKind::UsableRam => Ok(SK_RAM_KIND_USABLE),
        MemoryKind::LowConventionalRam => Ok(SK_RAM_KIND_LOW_CONVENTIONAL),
        MemoryKind::AcpiReclaim => Ok(SK_RAM_KIND_ACPI_RECLAIM),
        MemoryKind::ClockNvs => Ok(SK_RAM_KIND_CLOCK_NVS),
        MemoryKind::ClockRuntime => Ok(SK_RAM_KIND_CLOCK_RUNTIME),
        MemoryKind::DisplayRing => Ok(SK_RAM_KIND_DISPLAY_RING),
        MemoryKind::Reserved => Err(CoreError::InvalidConfig(String::from(
            "generic Reserved memory cannot be leased directly via SK_ADD_RAM",
        ))),
    }
}

/// Translates an immutable `PartitionPlan` into exact kernel UAPI lease requests for `generation`
/// against explicit `RegisteredHostPool` descriptors, splitting along pool & DMA boundaries and
/// leasing ACPI reclaim + private clock/display extents strictly WITHOUT `SK_RAM_FLAG_ALLOW_DMA`.
pub fn build_uapi_lease_plan(
    plan: &PartitionPlan,
    generation: u64,
    pools: &[RegisteredHostPool],
) -> Result<UapiLeasePlan, CoreError> {
    plan.validate()
        .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;

    // R6-04: Preflight RegisteredHostPool slice against the exact kernel registration contract!
    if pools.len() > SK_MAX_RAM_POOLS {
        return Err(CoreError::InvalidConfig(format!(
            "host pool count ({}) exceeds SK_MAX_RAM_POOLS ({SK_MAX_RAM_POOLS})",
            pools.len()
        )));
    }
    let mut seen_pool_ids: BTreeSet<u32> = BTreeSet::<u32>::new();
    let mut pool_ranges: Vec<PhysicalRange> = Vec::<PhysicalRange>::with_capacity(pools.len());
    for hp in pools {
        if !seen_pool_ids.insert(hp.pool_id) {
            return Err(CoreError::InvalidConfig(format!(
                "duplicate RegisteredHostPool pool_id {}",
                hp.pool_id
            )));
        }
        hp.range
            .validate()
            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        if !hp.range.is_page_aligned() {
            return Err(CoreError::InvalidConfig(format!(
                "RegisteredHostPool {} must be 4 KiB page aligned",
                hp.pool_id
            )));
        }
        if hp.range.kind == MemoryKind::LowConventionalRam
            && (hp.range.base < 0x1000 || hp.range.end_exclusive() > 0x000A_0000)
        {
            return Err(CoreError::InvalidConfig(format!(
                "low conventional RegisteredHostPool {} outside [0x1000, 0xA0000)",
                hp.pool_id
            )));
        }
        let _ = kind_to_uapi_code(hp.range.kind)?;
        pool_ranges.push(hp.range);
    }
    validate_disjoint_ranges(&pool_ranges)
        .map_err(|e| CoreError::InvalidConfig(format!("overlapping host pools: {e}")))?;

    let mut cpus: Vec<SkCpu> = Vec::<SkCpu>::with_capacity(plan.cpus.len());
    for cpu in &plan.cpus {
        cpus.push(SkCpu {
            generation,
            cpu: cpu.linux_cpu_id,
            apic: cpu.apic_id,
        });
    }

    let mut all_required: Vec<PhysicalRange> = Vec::<PhysicalRange>::new();
    all_required.extend_from_slice(&plan.ram);
    all_required.extend_from_slice(&plan.low_memory);
    all_required.push(plan.acpi_reclaim);
    if let Some(pm) = plan.private_memory {
        let priv_ranges: Vec<PhysicalRange> = pm
            .validated_ranges()
            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        all_required.extend_from_slice(&priv_ranges);
    }

    let mut ram: Vec<SkRam> = Vec::<SkRam>::new();
    for range in all_required {
        let kind_code: u32 = kind_to_uapi_code(range.kind)?;
        let r_end: u64 = range
            .checked_end_exclusive()
            .ok_or_else(|| CoreError::InvalidConfig(String::from("RAM range overflow")))?;
        // Find same-kind host pools overlapping `range` and verify 100% coverage!
        let mut matching: Vec<&RegisteredHostPool> = pools
            .iter()
            .filter(|p: &&RegisteredHostPool| p.range.kind == range.kind && p.range.overlaps(range))
            .collect();
        matching.sort_by_key(|p: &&RegisteredHostPool| p.range.base);

        let mut cursor: u64 = range.base;
        for pool in matching {
            let p_end: u64 = pool
                .range
                .checked_end_exclusive()
                .ok_or_else(|| CoreError::InvalidConfig(String::from("host pool overflow")))?;
            if pool.range.base > cursor {
                return Err(CoreError::InvalidConfig(format!(
                    "uncovered {:?} gap [{cursor:#x}..{:#x}) in host pools",
                    range.kind, pool.range.base
                )));
            }
            let piece_end: u64 = p_end.min(r_end);
            if piece_end > cursor {
                let piece: PhysicalRange =
                    PhysicalRange::new(cursor, piece_end - cursor, range.kind)
                        .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
                append_policy_split_ram(
                    &mut ram,
                    generation,
                    piece,
                    pool.pool_id,
                    pool.range.base,
                    kind_code,
                    &plan.dma_ranges,
                )?;
                cursor = piece_end;
            }
        }
        if cursor < r_end {
            return Err(CoreError::InvalidConfig(format!(
                "requested {:?} extent [{cursor:#x}..{r_end:#x}) is not covered by any same-kind RegisteredHostPool",
                range.kind
            )));
        }
    }

    let mut pci: Vec<SkPci> = Vec::<SkPci>::with_capacity(plan.devices.len());
    for dev in &plan.devices {
        pci.push(SkPci {
            generation,
            seg: dev.segment,
            bus: dev.bus,
            devfn: dev.devfn,
            group: dev.iommu_group,
        });
    }

    // P2-5 & R7-P1-09: Preflight ALL kernel lease & IOMMU group capacity limits BEFORE submitting!
    if cpus.len() > SK_MAX_CPUS {
        return Err(CoreError::InvalidConfig(format!(
            "CPU lease count ({}) exceeds SK_MAX_CPUS ({SK_MAX_CPUS})",
            cpus.len()
        )));
    }
    if ram.len() > SK_MAX_RAM_LEASES {
        return Err(CoreError::InvalidConfig(format!(
            "split RAM lease count ({}) exceeds SK_MAX_RAM_LEASES ({SK_MAX_RAM_LEASES})",
            ram.len()
        )));
    }
    if pci.len() > SK_MAX_PCI_LEASES {
        return Err(CoreError::InvalidConfig(format!(
            "PCI lease count ({}) exceeds SK_MAX_PCI_LEASES ({SK_MAX_PCI_LEASES})",
            pci.len()
        )));
    }
    let mut group_member_counts: BTreeMap<u32, usize> = BTreeMap::<u32, usize>::new();
    for dev in &pci {
        let count: &mut usize = group_member_counts.entry(dev.group).or_insert(0);
        *count += 1;
        if *count > SK_MAX_GROUP_MEMBERS {
            return Err(CoreError::InvalidConfig(format!(
                "IOMMU group {} member count ({}) exceeds SK_MAX_GROUP_MEMBERS ({SK_MAX_GROUP_MEMBERS})",
                dev.group, *count
            )));
        }
    }
    if group_member_counts.len() > SK_MAX_PCI_GROUPS {
        return Err(CoreError::InvalidConfig(format!(
            "distinct IOMMU group count ({}) exceeds SK_MAX_PCI_GROUPS ({SK_MAX_PCI_GROUPS})",
            group_member_counts.len()
        )));
    }

    Ok(UapiLeasePlan { cpus, ram, pci })
}

fn append_policy_split_ram(
    out: &mut Vec<SkRam>,
    generation: u64,
    range: PhysicalRange,
    pool_id: u32,
    pool_base: u64,
    kind_code: u32,
    dma_ranges: &[PhysicalRange],
) -> Result<(), CoreError> {
    let range_end: u64 = range
        .checked_end_exclusive()
        .ok_or_else(|| CoreError::InvalidConfig(String::from("RAM range endpoint overflow")))?;

    let mut cuts: Vec<u64> = vec![range.base, range_end];
    for dma in dma_ranges {
        if dma.kind != range.kind {
            continue;
        }
        let dma_end: u64 = dma
            .checked_end_exclusive()
            .ok_or_else(|| CoreError::InvalidConfig(String::from("DMA range endpoint overflow")))?;
        if dma.base > range.base && dma.base < range_end {
            cuts.push(dma.base);
        }
        if dma_end > range.base && dma_end < range_end {
            cuts.push(dma_end);
        }
    }
    cuts.sort_unstable();
    cuts.dedup();

    for window in cuts.windows(2) {
        let seg_start: u64 = window[0];
        let seg_end: u64 = window[1];
        let seg_len: u64 = seg_end - seg_start;
        let seg_range: PhysicalRange = PhysicalRange::new(seg_start, seg_len, range.kind)
            .map_err(|e| CoreError::InvalidConfig(e.to_string()))?;
        let off: u64 = seg_start.checked_sub(pool_base).ok_or_else(|| {
            CoreError::InvalidConfig(format!(
                "RAM slice {seg_start:#x} lies below pool {pool_id} base {pool_base:#x}"
            ))
        })?;
        // Require BOTH matching MemoryKind AND containment.
        let dma_allowed: bool = dma_ranges
            .iter()
            .any(|d: &PhysicalRange| d.kind == range.kind && d.contains_range(seg_range));
        let kind_field: u32 = if dma_allowed
            && matches!(
                range.kind,
                MemoryKind::UsableRam | MemoryKind::LowConventionalRam
            ) {
            kind_code | SK_RAM_FLAG_ALLOW_DMA
        } else {
            kind_code
        };
        out.push(SkRam {
            generation,
            off,
            len: seg_len,
            pool: pool_id,
            kind: kind_field,
        });
    }
    Ok(())
}

/// Zero-hypervisor bare-metal physical partitioning backend.
///
/// Safety gate: live hardware execution (`allow_live_hardware`) defaults to `false` so creating
/// or validating `NativeBackend` on a workstation never mutates host CPUs, memory, or PCI devices
/// without explicit operator opt-in (`--allow-live-hardware`).
#[derive(Debug, Default, Clone)]
pub struct NativeBackend {
    firmware_dir: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    nvram_seed_path: Option<PathBuf>,
    gpu_rom_path: Option<PathBuf>,
    initial_clock_unix_secs: Option<i64>,
    extra_pci_bdfs: Vec<String>,
    allow_live_hardware: bool,
    allow_single_gpu_handoff: bool,
    runtime: Arc<Mutex<live_worker::NativeRuntimeRegistry>>,
}

impl NativeBackend {
    /// Creates a new `NativeBackend` handle using default system discovery paths (live execution disabled).
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a `NativeBackend` configured with explicit firmware bundle and profile state directories.
    pub fn with_paths(firmware_dir: Option<PathBuf>, state_dir: Option<PathBuf>) -> Self {
        Self {
            firmware_dir,
            state_dir,
            nvram_seed_path: None,
            gpu_rom_path: None,
            initial_clock_unix_secs: None,
            extra_pci_bdfs: Vec::<String>::new(),
            allow_live_hardware: false,
            allow_single_gpu_handoff: false,
            runtime: Arc::new(Mutex::new(live_worker::NativeRuntimeRegistry::default())),
        }
    }

    /// Explicitly enables or disables live `/dev/sidekernel` hardware execution.
    pub fn with_live_hardware(mut self, allow: bool) -> Self {
        self.allow_live_hardware = allow;
        self
    }

    /// Explicitly enables or disables Primary GPU Handoff mode (`--allow-primary-gpu-handoff`).
    pub fn with_primary_gpu_handoff(mut self, allow: bool) -> Self {
        self.allow_single_gpu_handoff = allow;
        self
    }

    /// Backwards-compatible alias for [`Self::with_primary_gpu_handoff`].
    pub fn with_single_gpu_handoff(self, allow: bool) -> Self {
        self.with_primary_gpu_handoff(allow)
    }

    /// Configures an optional pre-seeded 256 KiB authenticated NVRAM template for first boot.
    pub fn with_nvram_seed(mut self, nvram_seed_path: Option<PathBuf>) -> Self {
        self.nvram_seed_path = nvram_seed_path;
        self
    }

    /// Configures an optional explicit GPU PCIe Option ROM / VBIOS `.rom` override (`--gpu-rom`).
    pub fn with_gpu_rom_path(mut self, gpu_rom_path: Option<PathBuf>) -> Self {
        self.gpu_rom_path = gpu_rom_path;
        self
    }

    /// Configures an optional deterministic UTC Unix timestamp override for `ClockAuthority`.
    pub fn with_initial_clock_unix_secs(mut self, unix_secs: Option<i64>) -> Self {
        self.initial_clock_unix_secs = unix_secs;
        self
    }

    /// Configures explicit extra PCIe BDFs (`"0000:01:00.0"`) to lease alongside `gpu_pci_address`.
    pub fn with_extra_pci_bdfs(mut self, extra_pci_bdfs: Vec<String>) -> Self {
        self.extra_pci_bdfs = extra_pci_bdfs;
        self
    }

    /// Installs an offline simulated launch hook strictly for unit tests (zero host hardware access).
    pub fn with_simulated_hook(self, hook: live_worker::SimulatedLaunchHook) -> Self {
        if let Ok(mut reg) = self.runtime.lock() {
            reg.set_simulated_hook(hook);
        }
        self
    }

    /// Installs an offline fake `DisplayHandoffOps` factory strictly for unit tests.
    pub fn with_simulated_handoff_factory(
        self,
        factory: live_worker::SimulatedDisplayHandoffFactory,
    ) -> Self {
        if let Ok(mut reg) = self.runtime.lock() {
            reg.set_simulated_handoff_factory(factory);
        }
        self
    }

    /// Returns `true` when explicit live hardware opt-in is enabled.
    pub fn live_hardware_allowed(&self) -> bool {
        self.allow_live_hardware
    }

    /// Returns `true` when explicit Single-GPU Handoff opt-in is enabled.
    pub fn single_gpu_handoff_allowed(&self) -> bool {
        self.allow_single_gpu_handoff
    }

    /// Discovers the audited SideKernel firmware bundle (`SideKernelPayload.elf` + `edk2.lock`).
    pub fn firmware_bundle(&self) -> Option<sidekernel_boot::SideKernelFirmwareBundle> {
        match &self.firmware_dir {
            Some(dir) => sidekernel_boot::discover_sidekernel_firmware_in(dir),
            None => sidekernel_boot::discover_sidekernel_firmware(),
        }
    }

    /// Returns `true` when `/dev/sidekernel` is loaded and visible on the current Linux host.
    pub fn kernel_device_ready(&self) -> bool {
        sidekernel_native_sys::sidekernel_device_exists()
    }

    /// Returns live or archived control-plane telemetry for `profile_id`.
    pub fn telemetry_for(&self, profile_id: &str) -> Option<live_worker::WorkerTelemetry> {
        self.runtime
            .lock()
            .ok()
            .and_then(|mut reg| reg.telemetry_for(profile_id))
    }

    /// Returns the currently active (starting/running/stopping) profile ID, if any.
    pub fn active_profile_id(&self) -> Option<String> {
        self.runtime
            .lock()
            .ok()
            .and_then(|mut reg| reg.active_profile_id())
    }

    /// Returns an `O(1)` shared handle to the most recent `SKFB` display frame captured for
    /// `profile_id` without cloning pixel data (`R35-P1-02`).
    pub fn latest_frame_for(
        &self,
        profile_id: &str,
    ) -> Option<Arc<sidekernel_display::SoftwareFrame>> {
        self.runtime
            .lock()
            .ok()
            .and_then(|mut reg| reg.latest_frame_for(profile_id))
    }

    /// Resolves the per-profile persistent 256 KiB NVRAM store path when `state_dir` is configured.
    pub fn nvram_store_for_profile(
        &self,
        profile_id: &str,
    ) -> Result<Option<session_runtime::ProfileNvramStore>, CoreError> {
        match &self.state_dir {
            Some(dir) => session_runtime::ProfileNvramStore::for_profile(dir, profile_id).map(Some),
            None => Ok(None),
        }
    }

    fn resolve_firmware_dir(&self) -> Result<PathBuf, CoreError> {
        if let Some(ref dir) = self.firmware_dir {
            return Ok(dir.clone());
        }
        let bundle: sidekernel_boot::SideKernelFirmwareBundle =
            sidekernel_boot::discover_sidekernel_firmware().ok_or_else(|| {
                CoreError::InvalidConfig(String::from(
                    "SideKernelPayload.elf + edk2.lock firmware bundle not found",
                ))
            })?;
        bundle
            .payload_elf_path
            .parent()
            .map(PathBuf::from)
            .ok_or_else(|| CoreError::InvalidConfig(String::from("invalid firmware bundle path")))
    }

    fn resolve_state_dir(&self) -> PathBuf {
        if let Some(ref dir) = self.state_dir {
            return dir.clone();
        }
        PathBuf::from("/var/lib/sidekernel")
    }
}

#[async_trait]
impl ExecutionBackend for NativeBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Native
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            kind: BackendKind::Native,
            supports_uefi: true,
            supports_tpm2: true,
            supports_gpu_passthrough: true,
            supports_desktop_mode: true,
            supports_direct_mode: true,
            supports_pause: false,
        }
    }

    fn validate_profile(
        &self,
        profile: &OsProfile,
        inventory: &HardwareInventory,
    ) -> ValidationReport {
        let mut issues: Vec<ValidationIssue> = Vec::<ValidationIssue>::new();
        if let Err(err) = prepare_boot_plan(profile) {
            issues.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                code: String::from("NATIVE_INVALID_BOOT_PLAN"),
                message: err.to_string(),
            });
        }
        if !self.kernel_device_ready() {
            issues.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                code: String::from("NATIVE_MODULE_NOT_LOADED"),
                message: String::from(
                    "/dev/sidekernel is not loaded; load kernel/sidekernel.ko with reserved memmap= pools (see docs/architecture/kernel-module.md).",
                ),
            });
        }
        if self.firmware_bundle().is_none() {
            issues.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                code: String::from("NATIVE_FIRMWARE_BUNDLE_MISSING"),
                message: String::from(
                    "Audited SideKernelPayload.elf + edk2.lock firmware bundle not found in configured or standard search paths.",
                ),
            });
        }
        if !inventory.cpu.iommu_enabled {
            issues.push(ValidationIssue {
                severity: ValidationSeverity::Error,
                code: String::from("NATIVE_MISSING_IOMMU"),
                message: String::from(
                    "Bare-metal device DMA confinement requires Intel VT-d / AMD-Vi (recommended kernel params: `intel_iommu=on intremap=off`).",
                ),
            });
        }
        if profile.resources.primary_gpu_handoff {
            if profile.resources.gpu_pci_address.is_none() {
                issues.push(ValidationIssue {
                    severity: ValidationSeverity::Error,
                    code: String::from("NATIVE_HANDOFF_MISSING_GPU"),
                    message: String::from(
                        "Primary GPU Handoff requires selecting a passthrough-eligible primary GPU.",
                    ),
                });
            }
            if !self.allow_single_gpu_handoff {
                issues.push(ValidationIssue {
                    severity: ValidationSeverity::Warning,
                    code: String::from("NATIVE_PRIMARY_GPU_HANDOFF_DISABLED"),
                    message: String::from(
                        "Primary GPU Handoff requires starting sidekerneld with --allow-primary-gpu-handoff.",
                    ),
                });
            }
        } else if profile.resources.gpu_pci_address.is_none() {
            issues.push(ValidationIssue {
                severity: ValidationSeverity::Warning,
                code: String::from("NATIVE_DEDICATED_GPU_RECOMMENDED"),
                message: String::from(
                    "Bare-metal Windows execution requires a dedicated secondary physical GPU or Primary GPU Handoff.",
                ),
            });
        }
        ValidationReport { issues }
    }

    async fn start(
        &self,
        profile: &OsProfile,
        progress_tx: Option<mpsc::Sender<BootProgress>>,
    ) -> Result<InstanceHandle, CoreError> {
        let has_sim_hook: bool = self
            .runtime
            .lock()
            .map(|reg| reg.has_simulated_hook())
            .unwrap_or(false);
        if !self.allow_live_hardware && !has_sim_hook {
            return Err(CoreError::UnsupportedBackend(String::from(
                "NativeBackend live hardware execution requires explicit --allow-live-hardware opt-in",
            )));
        }
        if profile.resources.primary_gpu_handoff && !self.allow_single_gpu_handoff && !has_sim_hook
        {
            return Err(CoreError::UnsupportedBackend(String::from(
                "Primary GPU Handoff requires explicit --allow-primary-gpu-handoff opt-in on sidekerneld",
            )));
        }
        if !has_sim_hook && !self.kernel_device_ready() {
            return Err(CoreError::InvalidConfig(String::from(
                "/dev/sidekernel is not loaded on this host",
            )));
        }

        if let Some(ref tx) = progress_tx {
            let _ = tx
                .send(BootProgress {
                    stage: BootStage::AllocatingResources,
                    fraction: 0.2,
                })
                .await;
        }

        let firmware_dir: PathBuf = self.resolve_firmware_dir()?;
        let state_dir: PathBuf = self.resolve_state_dir();
        let nvram_seed: Option<PathBuf> = self.nvram_seed_path.clone();
        let gpu_rom: Option<PathBuf> = self.gpu_rom_path.clone();
        let clock_unix_secs: Option<i64> = self.initial_clock_unix_secs;
        let extra_pci: Vec<String> = self.extra_pci_bdfs.clone();
        let profile_clone: OsProfile = profile.clone();
        let runtime_arc: Arc<Mutex<live_worker::NativeRuntimeRegistry>> = Arc::clone(&self.runtime);

        if let Some(ref tx) = progress_tx {
            let _ = tx
                .send(BootProgress {
                    stage: BootStage::InitializingFirmware,
                    fraction: 0.5,
                })
                .await;
        }

        let launch_res: Result<(), CoreError> = tokio::task::spawn_blocking(move || {
            let mut reg = runtime_arc.lock().map_err(|_| {
                CoreError::InvalidConfig(String::from("NativeBackend runtime registry poisoned"))
            })?;
            reg.launch_worker(
                profile_clone,
                firmware_dir,
                state_dir,
                nvram_seed,
                gpu_rom,
                clock_unix_secs,
                extra_pci,
            )
        })
        .await
        .map_err(|e| CoreError::InvalidConfig(format!("launch task panicked: {e}")))?;

        launch_res?;

        if let Some(ref tx) = progress_tx {
            let _ = tx
                .send(BootProgress {
                    stage: BootStage::StartingKernel,
                    fraction: 0.85,
                })
                .await;
            let _ = tx
                .send(BootProgress {
                    stage: BootStage::Ready,
                    fraction: 1.0,
                })
                .await;
        }

        Ok(InstanceHandle {
            profile_id: profile.id.clone(),
            backend: BackendKind::Native,
        })
    }

    async fn stop(&self, profile_id: &str, mode: ShutdownMode) -> Result<(), CoreError> {
        let handle_opt: Option<std::thread::JoinHandle<()>> = {
            let mut reg = self.runtime.lock().map_err(|_| {
                CoreError::InvalidConfig(String::from("NativeBackend runtime registry poisoned"))
            })?;
            reg.begin_stop_worker(profile_id, mode)?
        };
        if let Some(handle) = handle_opt {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
        if let Ok(mut reg) = self.runtime.lock() {
            reg.finish_stopped_worker(profile_id);
        }
        Ok(())
    }

    async fn reboot(&self, profile_id: &str) -> Result<(), CoreError> {
        let mut reg = self.runtime.lock().map_err(|_| {
            CoreError::InvalidConfig(String::from("NativeBackend runtime registry poisoned"))
        })?;
        reg.request_reboot(profile_id)
    }

    async fn status(&self, profile_id: &str) -> Result<InstanceStatus, CoreError> {
        let mut reg = self.runtime.lock().map_err(|_| {
            CoreError::InvalidConfig(String::from("NativeBackend runtime registry poisoned"))
        })?;
        Ok(reg.status_for(profile_id))
    }

    async fn send_input(&self, _profile_id: &str, _event: InputEvent) -> Result<(), CoreError> {
        Err(CoreError::UnsupportedBackend(String::from(
            "NativeBackend software input forwarding is pending Direct/USB-passthrough integration",
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    use sidekernel_native_uapi::{
        SessionState, SimulatedKernelSession, SkCpu, SkId, SkImage, StagedDispatchImage,
    };
    use sidekernel_partition::{
        ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, PartitionCpu,
        PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
        PrivateMemoryLayout, TimerPolicy,
    };
    use sidekernel_payload::{
        FirmwareProfile, FirmwareVolumePlacement, build_spec_valid_universal_payload_elf,
    };

    use super::*;

    #[test]
    fn end_to_end_pipeline_preserves_acpi_multi_fv_hobs_and_exact_dma_policy() {
        let low_4g_ram: PhysicalRange =
            PhysicalRange::new(0x4000_0000, 0x2000_0000, MemoryKind::UsableRam).expect("below4g");
        let high_ram: PhysicalRange =
            PhysicalRange::new(0x1_0000_0000, 0x2_0000_0000, MemoryKind::UsableRam).expect("high");
        let low_conv: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let acpi: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");
        let win32: PciApertureWindow = PciApertureWindow {
            base: 0xD000_0000,
            length: 0x0200_0000,
            space: MemorySpaceKind::Mem32,
        };
        let gpu_bar: DeviceBar = DeviceBar {
            base: 0xD000_0000,
            length: 0x0100_0000,
            space: MemorySpaceKind::Mem32,
        };
        let audio_bar: DeviceBar = DeviceBar {
            base: 0xD100_0000,
            length: 0x0000_4000,
            space: MemorySpaceKind::Mem32,
        };

        // Plan allows DMA on `low_4g_ram` and `high_ram`, EXCLUDING low conventional & ACPI reclaim!
        let plan: PartitionPlan = PartitionPlanBuilder {
            bsp_apic_id: 10,
            cpus: vec![
                PartitionCpu {
                    linux_cpu_id: 10,
                    apic_id: 10,
                    acpi_uid: 0,
                    package_id: 0,
                    core_id: 5,
                },
                PartitionCpu {
                    linux_cpu_id: 11,
                    apic_id: 11,
                    acpi_uid: 1,
                    package_id: 0,
                    core_id: 5,
                },
            ],
            host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
            ram: vec![low_4g_ram, high_ram],
            low_memory: vec![low_conv],
            acpi_reclaim: acpi,
            pci_roots: vec![PciRootBridge {
                segment: 0,
                start_bus: 3,
                end_bus: 3,
                acpi_uid: 3,
                ecam_base_bus0: 0xE000_0000,
                osc_granted_control_mask: 0x15,
                mmio_windows: vec![win32],
            }],
            devices: vec![
                PciLease {
                    segment: 0,
                    bus: 3,
                    devfn: 0,
                    iommu_group: 18,
                    class_code: Some(0x030000),
                    bars: vec![gpu_bar],
                },
                PciLease {
                    segment: 0,
                    bus: 3,
                    devfn: 1,
                    iommu_group: 18,
                    class_code: Some(0x040300),
                    bars: vec![audio_bar],
                },
            ],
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
        .expect("plan");

        // Shared specification-valid ELF fixture with 56-byte .upld_info, FFS2 .upld.uefi_fv + .upld.bds_fv!
        let elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
        let hob_pool: PhysicalRange =
            PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam).expect("hob_pool");
        let stack_region: PhysicalRange =
            PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam).expect("stack");
        let page_table_region: PhysicalRange =
            PhysicalRange::new(0x4005_0000, 0x0001_0000, MemoryKind::UsableRam).expect("pt");

        let staged: StagedPartitionArtifacts = stage_partition_artifacts(
            &plan,
            &elf_bytes,
            &HobLayoutConfig {
                hob_pool,
                fv_placements: vec![
                    FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
                    FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
                ],
                stack_region,
                page_table_region,
                cpu_phys_address_bits: 39,
                profile: FirmwareProfile {
                    cpu_supports_1g_pages: true,
                    patched_multi_root_segment_info: true,
                    clock_provider_wired: true,
                    ..FirmwareProfile::default()
                },
                graphics: None,
            },
        )
        .expect("staging + independent EDK II decode should succeed");

        assert!(staged.acpi().verify_all_checksums());
        assert_eq!(
            staged.decoded_hobs().acpi_rsdp,
            staged.acpi().rsdp_phys_addr
        );
        assert_eq!(staged.decoded_hobs().root_bridges.len(), 1);
        assert_eq!(staged.decoded_hobs().segment_infos.len(), 1);
        assert_eq!(staged.decoded_hobs().extra_data.len(), 2);
        assert_eq!(staged.decoded_hobs().fv_boot_services_allocations.len(), 2);
        assert!(staged.hobs().selected_workspace.end_exclusive() <= 0x1_0000_0000);

        let clock_nvs_pool: PhysicalRange =
            PhysicalRange::new(0x7F10_0000, 0x2000, MemoryKind::ClockNvs).expect("nvs");
        let clock_rt_pool: PhysicalRange =
            PhysicalRange::new(0x7F10_2000, 0x2000, MemoryKind::ClockRuntime).expect("rt");

        let host_pools: Vec<RegisteredHostPool> = vec![
            RegisteredHostPool {
                pool_id: 0,
                range: low_4g_ram,
            },
            RegisteredHostPool {
                pool_id: 1,
                range: low_conv,
            },
            RegisteredHostPool {
                pool_id: 2,
                range: acpi,
            },
            RegisteredHostPool {
                pool_id: 3,
                range: high_ram,
            },
            RegisteredHostPool {
                pool_id: 4,
                range: clock_nvs_pool,
            },
            RegisteredHostPool {
                pool_id: 5,
                range: clock_rt_pool,
            },
        ];

        let lease_plan: UapiLeasePlan =
            build_uapi_lease_plan(&plan, 1, &host_pools).expect("uapi lease plan");
        // 4 base slices (low_4g, high, low_conv, acpi) + 4 private clock pages (2 NVS + 2 Runtime) = 8!
        assert_eq!(lease_plan.ram.len(), 8);

        let mut groups: BTreeMap<u32, BTreeSet<(u16, u8, u8)>> =
            BTreeMap::<u32, BTreeSet<(u16, u8, u8)>>::new();
        let mut grp18: BTreeSet<(u16, u8, u8)> = BTreeSet::<(u16, u8, u8)>::new();
        grp18.insert((0, 3, 0));
        grp18.insert((0, 3, 1));
        groups.insert(18, grp18);

        let mut pools: BTreeMap<u32, PhysicalRange> = BTreeMap::<u32, PhysicalRange>::new();
        for hp in &host_pools {
            pools.insert(hp.pool_id, hp.range);
        }

        let mut sess: SimulatedKernelSession = SimulatedKernelSession::new(groups, pools);
        for cpu in &lease_plan.cpus {
            sess.add_cpu(*cpu).expect("add cpu");
        }
        for slice in &lease_plan.ram {
            sess.add_ram(*slice).expect("add ram");
        }
        for pci in &lease_plan.pci {
            sess.add_pci(*pci).expect("add pci");
        }

        // P0-6: Exercise the actual production zero-arg manifest builder directly!
        let dispatch_manifest: StagedDispatchImage = staged
            .build_dispatch_manifest()
            .expect("production build_dispatch_manifest");
        sess.stage_image(
            SkImage {
                generation: 1,
                fd: 9,
                reserved: 0,
            },
            dispatch_manifest,
        )
        .expect("stage");

        sess.park(SkId { generation: 1 }).expect("park");
        assert!(sess.is_dma_active());
        // Private clock pages & ACPI reclaim MUST NOT appear in DMA allowlist/active mappings!
        assert!(sess.verify_dma_policy_exact(&plan.dma_ranges));
        assert_eq!(sess.leased_ram().len(), 8);

        sess.start(SkCpu {
            generation: 1,
            cpu: 10,
            apic: 10,
        })
        .expect("start");
        assert_eq!(sess.session_state(), SessionState::Running);

        sess.stop(SkId { generation: 1 }).expect("stop");
        assert!(!sess.is_dma_active());
        sess.release(SkId { generation: 1 }).expect("release");
        assert_eq!(sess.session_state(), SessionState::Released);
    }

    #[test]
    fn lease_translation_splits_partial_dma_subrange_exactly() {
        let ram: PhysicalRange =
            PhysicalRange::new(0x1_0000_0000, 0x2_0000_0000, MemoryKind::UsableRam).expect("ram");
        let low: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0002_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let dma_half: PhysicalRange =
            PhysicalRange::new(0x1_8000_0000, 0x0_8000_0000, MemoryKind::UsableRam).expect("dma");
        let acpi: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");
        let nvs_pool: PhysicalRange =
            PhysicalRange::new(0x7F10_0000, 0x2000, MemoryKind::ClockNvs).expect("nvs");
        let rt_pool: PhysicalRange =
            PhysicalRange::new(0x7F10_2000, 0x2000, MemoryKind::ClockRuntime).expect("rt");
        let plan: PartitionPlan = PartitionPlanBuilder {
            bsp_apic_id: 10,
            cpus: vec![PartitionCpu {
                linux_cpu_id: 10,
                apic_id: 10,
                acpi_uid: 0,
                package_id: 0,
                core_id: 5,
            }],
            host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
            ram: vec![ram],
            low_memory: vec![low],
            acpi_reclaim: acpi,
            pci_roots: Vec::<PciRootBridge>::new(),
            devices: Vec::<PciLease>::new(),
            dma_ranges: vec![dma_half],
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
        .expect("plan");

        let lease: UapiLeasePlan = build_uapi_lease_plan(
            &plan,
            1,
            &[
                RegisteredHostPool {
                    pool_id: 1,
                    range: low,
                },
                RegisteredHostPool {
                    pool_id: 2,
                    range: acpi,
                },
                RegisteredHostPool {
                    pool_id: 3,
                    range: ram,
                },
                RegisteredHostPool {
                    pool_id: 4,
                    range: nvs_pool,
                },
                RegisteredHostPool {
                    pool_id: 5,
                    range: rt_pool,
                },
            ],
        )
        .expect("lease");
        // 3 split UsableRam + 1 LowConv + 1 AcpiReclaim + 4 private clock pages = 9!
        assert_eq!(lease.ram.len(), 9);
        assert_eq!(lease.ram[0].kind, SK_RAM_KIND_USABLE);
        assert_eq!(
            lease.ram[1].kind,
            SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA
        );
        assert_eq!(lease.ram[1].off, 0x0_8000_0000);
        assert_eq!(lease.ram[1].len, 0x0_8000_0000);
        assert_eq!(lease.ram[2].kind, SK_RAM_KIND_USABLE);
        assert_eq!(lease.ram[3].kind, SK_RAM_KIND_LOW_CONVENTIONAL);
        assert_eq!(lease.ram[4].kind, SK_RAM_KIND_ACPI_RECLAIM);
        assert_eq!(lease.ram[5].kind, SK_RAM_KIND_CLOCK_NVS);
        assert_eq!(lease.ram[7].kind, SK_RAM_KIND_CLOCK_RUNTIME);
    }

    #[test]
    fn r6_02_zero_mutation_topology_to_acpi_hob_manifest_and_kernel_session() {
        use sidekernel_resource::{
            HostTopology, MemorySnapshot, PartitionSelection, ReservationManifest,
            build_partition_plan_from_topology, parse_host_topology_from_reader,
        };

        let mut snap: MemorySnapshot = MemorySnapshot::new();
        snap.add_file("sys/devices/system/cpu/present", "0-1,10-11\n");
        snap.add_file("sys/devices/system/cpu/online", "0-1,10-11\n");
        for (id, pkg, core, sibs) in [
            (0, 0, 0, "0-1"),
            (1, 0, 0, "0-1"),
            (10, 0, 5, "10-11"),
            (11, 0, 5, "10-11"),
        ] {
            snap.add_file(
                format!("sys/devices/system/cpu/cpu{id}/topology/physical_package_id"),
                format!("{pkg}\n"),
            );
            snap.add_file(
                format!("sys/devices/system/cpu/cpu{id}/topology/core_id"),
                format!("{core}\n"),
            );
            snap.add_file(
                format!("sys/devices/system/cpu/cpu{id}/topology/core_cpus_list"),
                format!("{sibs}\n"),
            );
        }
        snap.add_file(
            "proc/cpuinfo",
            "processor\t: 0\napicid\t\t: 0\n\nprocessor\t: 1\napicid\t\t: 1\n\nprocessor\t: 10\napicid\t\t: 10\n\nprocessor\t: 11\napicid\t\t: 11\n",
        );
        let empty_res: &str =
            "0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n";
        snap.add_file("sys/bus/pci/devices/0000:00:01.0/resource", empty_res);
        snap.add_file(
            "sys/bus/pci/devices/0000:00:01.0/bridge_windows",
            "0xd0000000 0xd1ffffff 0x00000200\n",
        );
        snap.add_file("sys/bus/pci/devices/0000:03:00.0/class", "0x030000\n");
        snap.add_file(
            "sys/bus/pci/devices/0000:03:00.0/resource",
            "0x00000000d0000000 0x00000000d0ffffff 0x00040200\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n0x0 0x0 0x0\n",
        );
        snap.add_symlink("sys/bus/pci/devices/0000:03:00.0/parent", "../0000:00:01.0");
        snap.add_symlink(
            "sys/bus/pci/devices/0000:03:00.0/iommu_group",
            "../../../kernel/iommu_groups/18",
        );
        snap.add_file("sys/kernel/iommu_groups/18/devices/0000:03:00.0", "");
        snap.add_file(
            "proc/iomem",
            concat!(
                "00001000-0009ffff : System RAM\n",
                "40000000-5fffffff : System RAM\n",
                "7f000000-7f103fff : System RAM\n",
            ),
        );

        // Minimal checksum-valid MADT & MCFG.
        let mut madt: Vec<u8> = vec![0u8; 44 + 4 * 8];
        madt[0..4].copy_from_slice(b"APIC");
        let mlen: u32 = madt.len() as u32;
        madt[4..8].copy_from_slice(&mlen.to_le_bytes());
        madt[8] = 6;
        for (i, (apic, uid)) in [(0u8, 0u8), (1, 1), (10, 5), (11, 6)]
            .into_iter()
            .enumerate()
        {
            let o: usize = 44 + i * 8;
            madt[o] = 0;
            madt[o + 1] = 8;
            madt[o + 2] = uid;
            madt[o + 3] = apic;
            madt[o + 4..o + 8].copy_from_slice(&1u32.to_le_bytes());
        }
        let msum: u8 = madt.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        madt[9] = 0u8.wrapping_sub(msum);

        let mut mcfg: Vec<u8> = vec![0u8; 44 + 16];
        mcfg[0..4].copy_from_slice(b"MCFG");
        let mclen: u32 = mcfg.len() as u32;
        mcfg[4..8].copy_from_slice(&mclen.to_le_bytes());
        mcfg[8] = 1;
        mcfg[44..52].copy_from_slice(&0xE000_0000u64.to_le_bytes());
        mcfg[54] = 0;
        mcfg[55] = 15;
        let mcsum: u8 = mcfg.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        mcfg[9] = 0u8.wrapping_sub(mcsum);

        let ram_4g: PhysicalRange =
            PhysicalRange::new(0x4000_0000, 0x2000_0000, MemoryKind::UsableRam).expect("ram");
        let low_conv: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let acpi_rec: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");
        let clk_nvs: PhysicalRange =
            PhysicalRange::new(0x7F10_0000, 0x2000, MemoryKind::ClockNvs).expect("nvs");
        let clk_rt: PhysicalRange =
            PhysicalRange::new(0x7F10_2000, 0x2000, MemoryKind::ClockRuntime).expect("rt");

        let manifest: ReservationManifest = ReservationManifest {
            reserved_ranges: vec![ram_4g, low_conv, acpi_rec, clk_nvs, clk_rt],
        };
        let topo: HostTopology =
            parse_host_topology_from_reader(&snap, &mcfg, &madt, &manifest).expect("topo");
        // ZERO mutation of `plan` after `build_partition_plan_from_topology`!
        let plan: PartitionPlan = build_partition_plan_from_topology(
            &topo,
            PartitionSelection {
                linux_cpus: vec![10, 11],
                pci_bdfs: vec![(0, 3, 0)],
                ram: vec![ram_4g],
                low_memory: vec![low_conv],
                acpi_reclaim: acpi_rec,
                dma_ranges: vec![ram_4g],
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
            },
        )
        .expect("topology -> plan");

        let elf_bytes: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4010_0000, 0x0002_0000, Some(0x0001_0000));
        let staged: StagedPartitionArtifacts = stage_partition_artifacts(
            &plan,
            &elf_bytes,
            &HobLayoutConfig {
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
                profile: FirmwareProfile {
                    cpu_supports_1g_pages: true,
                    patched_multi_root_segment_info: true,
                    clock_provider_wired: true,
                    ..FirmwareProfile::default()
                },
                graphics: None,
            },
        )
        .expect("topology plan -> ACPI + ELF + HOBs + decode");

        let host_pools: Vec<RegisteredHostPool> = vec![
            RegisteredHostPool {
                pool_id: 0,
                range: ram_4g,
            },
            RegisteredHostPool {
                pool_id: 1,
                range: low_conv,
            },
            RegisteredHostPool {
                pool_id: 2,
                range: acpi_rec,
            },
            RegisteredHostPool {
                pool_id: 4,
                range: clk_nvs,
            },
            RegisteredHostPool {
                pool_id: 5,
                range: clk_rt,
            },
        ];
        let lease_plan: UapiLeasePlan =
            build_uapi_lease_plan(&plan, 1, &host_pools).expect("uapi leases");
        let mut groups: BTreeMap<u32, BTreeSet<(u16, u8, u8)>> =
            BTreeMap::<u32, BTreeSet<(u16, u8, u8)>>::new();
        let mut g18: BTreeSet<(u16, u8, u8)> = BTreeSet::<(u16, u8, u8)>::new();
        g18.insert((0, 3, 0));
        groups.insert(18, g18);
        let pools_map: BTreeMap<u32, PhysicalRange> = host_pools
            .iter()
            .map(|p: &RegisteredHostPool| (p.pool_id, p.range))
            .collect();

        let mut sess: SimulatedKernelSession = SimulatedKernelSession::new(groups, pools_map);
        for c in &lease_plan.cpus {
            sess.add_cpu(*c).expect("cpu");
        }
        for r in &lease_plan.ram {
            sess.add_ram(*r).expect("ram");
        }
        for p in &lease_plan.pci {
            sess.add_pci(*p).expect("pci");
        }
        sess.stage_image(
            SkImage {
                generation: 1,
                fd: 3,
                reserved: 0,
            },
            staged.build_dispatch_manifest().expect("manifest"),
        )
        .expect("stage");
        sess.park(SkId { generation: 1 }).expect("park");
        sess.start(SkCpu {
            generation: 1,
            cpu: 10,
            apic: 10,
        })
        .expect("start");
        assert_eq!(sess.session_state(), SessionState::Running);
        sess.stop(SkId { generation: 1 }).expect("stop");
        sess.release(SkId { generation: 1 }).expect("release");

        // R8-P0-02 / R9-P0-01 / R8-P2-10: Production minting fails closed today; offline synthetic
        // sealed evidence tests ELF + evidence-bundle digest binding and is rejected by production staging!
        use sidekernel_firmware_audit::{
            LibraryPolicy, NormalizedBuildReport, REQUIRED_CORE_MODULES,
            SealedFirmwareAuditEvidence, mint_offline_synthetic_evidence,
            mint_production_firmware_evidence, parse_library_policy,
        };
        use sidekernel_payload::{
            CpuCapabilities, ResolvedVerifiedFirmwareProfile, VerifiedFirmwareProfile,
        };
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
        let audited_digest: [u8; 32] = sha256_bytes(&elf_bytes);
        // R9-P0-01: Production evidence minting MUST fail closed before M7.3b.2/M7.3c!
        assert!(mint_production_firmware_evidence(&fw_dir, &fw_dir, &fw_dir).is_err());
        // Mint explicit offline synthetic evidence (authenticated firmware/ policies + 100% disassembly).
        let sealed: SealedFirmwareAuditEvidence =
            mint_offline_synthetic_evidence(&fw_dir, &elf_bytes, &norm_rep, &full_disasm)
                .expect("mint offline synthetic evidence");
        // Changing effective policy under the EXACT SAME ELF fails minting AND changing permissible
        // workspace size changes build_report_digest!
        let mut altered_policy_rep: NormalizedBuildReport = norm_rep.clone();
        altered_policy_rep.effective_pcds.insert(
            String::from("gEfiMdeModulePkgTokenSpaceGuid.PcdPciDisableBusEnumeration"),
            String::from("FALSE"),
        );
        assert!(
            mint_offline_synthetic_evidence(&fw_dir, &elf_bytes, &altered_policy_rep, &full_disasm)
                .is_err()
        );
        let mut larger_ws_rep: NormalizedBuildReport = norm_rep.clone();
        larger_ws_rep.effective_pcds.insert(
            String::from("gUefiPayloadPkgTokenSpaceGuid.PcdSystemMemoryUefiRegionSize"),
            String::from("0x08000000"),
        );
        let sealed_larger: SealedFirmwareAuditEvidence =
            mint_offline_synthetic_evidence(&fw_dir, &elf_bytes, &larger_ws_rep, &full_disasm)
                .expect("mint larger ws");
        assert_ne!(
            sealed.build_report_digest(),
            sealed_larger.build_report_digest()
        );

        let vfp: VerifiedFirmwareProfile =
            VerifiedFirmwareProfile::from_sealed_evidence(&sealed).expect("verified profile");
        let resolved_synthetic: ResolvedVerifiedFirmwareProfile =
            vfp.resolve_verified(CpuCapabilities {
                supports_1g_pages: true,
            });
        let verified_layout: VerifiedHobLayout = VerifiedHobLayout {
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
            graphics: None,
        };
        // R9-P0-01: Production `stage_verified_partition_artifacts` MUST REJECT OfflineSyntheticFixture!
        assert!(
            stage_verified_partition_artifacts(
                &plan,
                &elf_bytes,
                &resolved_synthetic,
                &verified_layout,
            )
            .is_err()
        );
        // Explicit offline synthetic fixture staging succeeds and binds both ELF & bundle digests!
        let verified_staged: StagedPartitionArtifacts = stage_synthetic_verified_fixture(
            &plan,
            &elf_bytes,
            &resolved_synthetic,
            &verified_layout,
        )
        .expect("synthetic verified staging");
        assert_eq!(verified_staged.verified_elf_sha256(), Some(&audited_digest));
        assert_eq!(
            verified_staged.verified_build_report_digest(),
            Some(sealed.build_report_digest())
        );
        // Unverified synthetic staging carries None for both digests!
        assert_eq!(staged.verified_elf_sha256(), None);
        assert_eq!(staged.verified_build_report_digest(), None);

        // R8-P1-05: Verify independent owner-classified SKOC coverage rejects omitted stack/PT/ELF!
        let mut without_stack: Vec<DecodedOccupiedRange> =
            verified_staged.decoded_hobs().occupied_ranges.clone();
        without_stack.retain(|o: &DecodedOccupiedRange| o.owner_kind != SKOC_OWNER_STACK);
        assert!(!verify_skoc_owner_coverage(
            &without_stack,
            verified_layout.stack_region.base,
            verified_layout.stack_region.end_exclusive(),
            SKOC_OWNER_STACK
        ));
        let mut without_pt: Vec<DecodedOccupiedRange> =
            verified_staged.decoded_hobs().occupied_ranges.clone();
        without_pt.retain(|o: &DecodedOccupiedRange| o.owner_kind != SKOC_OWNER_PAGE_TABLES);
        assert!(!verify_skoc_owner_coverage(
            &without_pt,
            verified_layout.page_table_region.base,
            verified_layout.page_table_region.end_exclusive(),
            SKOC_OWNER_PAGE_TABLES
        ));
        let mut without_elf: Vec<DecodedOccupiedRange> =
            verified_staged.decoded_hobs().occupied_ranges.clone();
        without_elf.retain(|o: &DecodedOccupiedRange| o.owner_kind != SKOC_OWNER_ELF_SEGMENT);
        let seg0: PhysicalRange = verified_staged.elf().segments[0]
            .as_physical_range()
            .expect("seg0");
        assert!(!verify_skoc_owner_coverage(
            &without_elf,
            seg0.base & !0xFFF,
            (seg0.end_exclusive() + 0xFFF) & !0xFFF,
            SKOC_OWNER_ELF_SEGMENT
        ));

        // R8-P2-10: Independently validate alternate ELF BEFORE asserting verified digest rejects it!
        let other_valid_elf: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4011_0000, 0x0002_0000, Some(0x0001_0000));
        validate_elf64_payload(&other_valid_elf, &plan)
            .expect("alternate ELF MUST be independently valid before digest mismatch check");
        let mismatch_err: CoreError = stage_synthetic_verified_fixture(
            &plan,
            &other_valid_elf,
            &resolved_synthetic,
            &verified_layout,
        )
        .expect_err("different independently valid ELF MUST fail verified digest check");
        assert!(mismatch_err.to_string().contains("SHA-256"));
    }

    #[test]
    fn r8_p2_10_uapi_lease_plan_enforces_group_member_and_group_count_boundaries() {
        use sidekernel_partition::{
            DeviceBar, PartitionCpu, PartitionPlanBuilder, PciApertureWindow, PciLease,
            PciRootBridge, TimerPolicy,
        };
        use std::collections::HashMap;

        let ram_range: PhysicalRange =
            PhysicalRange::new(0x4000_0000, 0x4000_0000, MemoryKind::UsableRam).expect("ram");
        let low_range: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0008_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let acpi_range: PhysicalRange =
            PhysicalRange::new(0x3F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");

        let make_plan_with_pci = |devices: Vec<PciLease>| -> PartitionPlan {
            let roots: Vec<PciRootBridge> = vec![PciRootBridge {
                segment: 0,
                start_bus: 0,
                end_bus: 0x3F,
                ecam_base_bus0: 0xE000_0000,
                acpi_uid: 0,
                mmio_windows: vec![PciApertureWindow {
                    space: MemorySpaceKind::Mem64,
                    base: 0x10_0000_0000,
                    length: 0x10_0000_0000,
                }],
                osc_granted_control_mask: 0x1F,
            }];
            PartitionPlanBuilder {
                bsp_apic_id: 2,
                cpus: vec![PartitionCpu {
                    linux_cpu_id: 2,
                    apic_id: 2,
                    acpi_uid: 0,
                    package_id: 0,
                    core_id: 1,
                }],
                host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
                low_memory: vec![low_range],
                ram: vec![ram_range],
                acpi_reclaim: acpi_range,
                pci_roots: roots,
                devices,
                dma_ranges: vec![ram_range],
                timer: TimerPolicy {
                    enforce_windows_rules: false,
                    expose_time_and_alarm_device: false,
                    ..TimerPolicy::default()
                },
                tpm: None,
                private_memory: None,
                direct_physical_msi: true,
            }
            .build()
            .expect("boundary plan")
        };

        let host_pools: Vec<RegisteredHostPool> = vec![
            RegisteredHostPool {
                pool_id: 1,
                range: low_range,
            },
            RegisteredHostPool {
                pool_id: 2,
                range: acpi_range,
            },
            RegisteredHostPool {
                pool_id: 3,
                range: ram_range,
            },
        ];

        // 1) Exactly 16 members in one IOMMU group -> OK; 17 members -> ERR!
        let mut sixteen_members: Vec<PciLease> = Vec::<PciLease>::new();
        for i in 0u8..16u8 {
            sixteen_members.push(PciLease {
                segment: 0,
                bus: 1,
                devfn: i,
                class_code: Some(0x03_00_00),
                iommu_group: 7,
                bars: vec![DeviceBar {
                    space: MemorySpaceKind::Mem64,
                    base: 0x10_0000_0000 + u64::from(i) * 0x0010_0000,
                    length: 0x0010_0000,
                }],
            });
        }
        let plan_16: PartitionPlan = make_plan_with_pci(sixteen_members.clone());
        assert!(build_uapi_lease_plan(&plan_16, 1, &host_pools).is_ok());

        let mut seventeen_members: Vec<PciLease> = sixteen_members;
        seventeen_members.push(PciLease {
            segment: 0,
            bus: 1,
            devfn: 16,
            class_code: Some(0x03_00_00),
            iommu_group: 7,
            bars: vec![DeviceBar {
                space: MemorySpaceKind::Mem64,
                base: 0x10_1000_0000,
                length: 0x0010_0000,
            }],
        });
        let plan_17: PartitionPlan = make_plan_with_pci(seventeen_members);
        assert!(build_uapi_lease_plan(&plan_17, 1, &host_pools).is_err());

        // 2) Exactly 32 distinct IOMMU groups -> OK; 33 distinct IOMMU groups -> ERR!
        let mut thirty_two_groups: Vec<PciLease> = Vec::<PciLease>::new();
        for g in 0u32..32u32 {
            thirty_two_groups.push(PciLease {
                segment: 0,
                bus: (2 + g) as u8,
                devfn: 0,
                class_code: Some(0x01_08_02),
                iommu_group: 100 + g,
                bars: vec![DeviceBar {
                    space: MemorySpaceKind::Mem64,
                    base: 0x11_0000_0000 + u64::from(g) * 0x0010_0000,
                    length: 0x0010_0000,
                }],
            });
        }
        let plan_32g: PartitionPlan = make_plan_with_pci(thirty_two_groups.clone());
        assert!(build_uapi_lease_plan(&plan_32g, 1, &host_pools).is_ok());

        let mut thirty_three_groups: Vec<PciLease> = thirty_two_groups;
        thirty_three_groups.push(PciLease {
            segment: 0,
            bus: 34,
            devfn: 0,
            class_code: Some(0x01_08_02),
            iommu_group: 132,
            bars: vec![DeviceBar {
                space: MemorySpaceKind::Mem64,
                base: 0x11_2000_0000,
                length: 0x0010_0000,
            }],
        });
        let plan_33g: PartitionPlan = make_plan_with_pci(thirty_three_groups);
        assert!(build_uapi_lease_plan(&plan_33g, 1, &host_pools).is_err());

        // 3) R9-P2-08: First prove a COMPLETE valid non-zero manifest SUCCEEDS, then isolate each
        //    zero-address guard (`entry_phys == 0`, `cr3_phys == 0`, `hob_phys == 0`) independently!
        let mut groups: BTreeMap<u32, BTreeSet<(u16, u8, u8)>> =
            BTreeMap::<u32, BTreeSet<(u16, u8, u8)>>::new();
        let mut g9: BTreeSet<(u16, u8, u8)> = BTreeSet::<(u16, u8, u8)>::new();
        g9.insert((0, 1, 0));
        groups.insert(9, g9);
        let pools_map: BTreeMap<u32, PhysicalRange> = host_pools
            .iter()
            .map(|p: &RegisteredHostPool| (p.pool_id, p.range))
            .collect();
        let complete_staged_ranges: Vec<PhysicalRange> = vec![
            PhysicalRange::new(0x4005_0000, 0x0001_0000, MemoryKind::UsableRam).expect("cr3"),
            PhysicalRange::new(0x4010_0000, 0x0002_0000, MemoryKind::UsableRam).expect("entry"),
            PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam).expect("stack"),
            PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam).expect("hob"),
        ];
        // Positive baseline: valid non-zero addresses with complete coverage MUST SUCCEED!
        {
            let mut ok_sess: SimulatedKernelSession =
                SimulatedKernelSession::new(groups.clone(), pools_map.clone());
            ok_sess
                .add_cpu(SkCpu {
                    generation: 1,
                    cpu: 2,
                    apic: 2,
                })
                .expect("cpu");
            ok_sess
                .add_ram(SkRam {
                    generation: 1,
                    pool: 3,
                    kind: SK_RAM_KIND_USABLE,
                    off: 0,
                    len: ram_range.length,
                })
                .expect("ram");
            let valid_manifest: StagedDispatchImage = StagedDispatchImage {
                bsp_linux_cpu: 2,
                bsp_apic_id: 2,
                entry_phys: 0x4010_0000,
                stack_top_phys: 0x4021_0000,
                cr3_phys: 0x4005_0000,
                hob_phys: 0x4400_0000,
                staged_ranges: complete_staged_ranges.clone(),
            };
            ok_sess
                .stage_image(
                    SkImage {
                        generation: 1,
                        fd: 3,
                        reserved: 0,
                    },
                    valid_manifest,
                )
                .expect("valid complete non-zero manifest MUST succeed");
        }
        // Negative cases: zeroing ONLY entry_phys, cr3_phys, or hob_phys MUST fail specifically on zero-address!
        for (entry_phys, cr3_phys, hob_phys) in [
            (0u64, 0x4005_0000u64, 0x4400_0000u64),
            (0x4010_0000u64, 0u64, 0x4400_0000u64),
            (0x4010_0000u64, 0x4005_0000u64, 0u64),
        ] {
            let mut sess: SimulatedKernelSession =
                SimulatedKernelSession::new(groups.clone(), pools_map.clone());
            sess.add_cpu(SkCpu {
                generation: 1,
                cpu: 2,
                apic: 2,
            })
            .expect("cpu");
            sess.add_ram(SkRam {
                generation: 1,
                pool: 3,
                kind: SK_RAM_KIND_USABLE,
                off: 0,
                len: ram_range.length,
            })
            .expect("ram");
            let bad_manifest: StagedDispatchImage = StagedDispatchImage {
                bsp_linux_cpu: 2,
                bsp_apic_id: 2,
                entry_phys,
                stack_top_phys: 0x4021_0000,
                cr3_phys,
                hob_phys,
                staged_ranges: complete_staged_ranges.clone(),
            };
            let err_msg: String = sess
                .stage_image(
                    SkImage {
                        generation: 1,
                        fd: 3,
                        reserved: 0,
                    },
                    bad_manifest,
                )
                .expect_err("zero dispatch address MUST fail")
                .to_string();
            assert!(
                err_msg.contains("invalid addresses"),
                "unexpected error for zero dispatch address: {err_msg}"
            );
        }
    }
}
