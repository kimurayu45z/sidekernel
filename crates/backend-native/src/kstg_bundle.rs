//! Production `"KSTG"` v1 staging bundle builder (`#![forbid(unsafe_code)]`).
//!
//! Converts a validated `PartitionPlan` + `StagedPartitionArtifacts` + ELF bytes + optional
//! pre-seeded `"SKNV"` NVRAM / SMBIOS 3.0 / initial `"SKCK"` snapshot into a single sealed
//! `"KSTG"` v1 byte stream ready for `/dev/sidekernel`'s `SK_STAGE` ioctl.

use sidekernel_acpi::AcpiBundle;
use sidekernel_core::CoreError;
use sidekernel_native_uapi::{KstgBlob, StagedDispatchImage, encode_kstg_file};
use sidekernel_partition::{
    NVRAM_STORE_SIZE_BYTES, PAGE_SIZE, PHANTOM_IOAPIC_SIZE_BYTES, PartitionPlan,
    SMBIOS_TABLE_SIZE_BYTES,
};
use sidekernel_payload::FirmwareVolumePlacement;

use crate::StagedPartitionArtifacts;

/// Builds 4-level x86_64 identity page tables at `cr3_phys` mapping `[0 .. gigabytes GiB)`
/// using 1 GiB huge pages (`P | RW | PS`) so all low RAM, PCIe MMIO, ECAM, LAPIC, and high RAM
/// are identity-mapped when `sidekernel_trampoline.S` enters `SideKernelPayload.elf`.
pub fn build_identity_page_tables_1g(cr3_phys: u64, gigabytes: u64) -> Result<Vec<u8>, CoreError> {
    if cr3_phys == 0 || !cr3_phys.is_multiple_of(PAGE_SIZE) || cr3_phys > 0xFFFF_F000 {
        return Err(CoreError::InvalidConfig(format!(
            "bootstrap CR3 {cr3_phys:#x} must be non-zero, 4 KiB aligned, and < 4 GiB"
        )));
    }
    if !(4..=512).contains(&gigabytes) {
        return Err(CoreError::InvalidConfig(format!(
            "identity map size {gigabytes} GiB must be within 4..=512"
        )));
    }
    let pdpt_phys: u64 = cr3_phys + PAGE_SIZE;
    let mut pt: Vec<u8> = vec![0u8; 0x2000];
    let pml4e: u64 = pdpt_phys | 0x03; // PRESENT | WRITABLE
    pt[0..8].copy_from_slice(&pml4e.to_le_bytes());

    for gb in 0..gigabytes {
        let pdpte: u64 = (gb << 30) | 0x83; // PRESENT | WRITABLE | PS (1 GiB)
        let off: usize = 0x1000 + (gb as usize) * 8;
        pt[off..off + 8].copy_from_slice(&pdpte.to_le_bytes());
    }
    Ok(pt)
}

/// Optional host-managed private memory payloads to include in a `"KSTG"` v1 staging bundle.
#[derive(Debug, Default)]
pub struct KstgBundleExtras<'a> {
    /// Identity-mapped 1 GiB coverage in GiB (default `8`, must be `4..=512`).
    pub identity_map_gib: u64,
    /// Optional 4 KiB initial `"SKCK"` v2 clock snapshot written to both ACPI and UEFI snapshot pages.
    pub initial_clock_snapshot: Option<&'a [u8]>,
    /// Optional 256 KiB pre-seeded authenticated `"SKNV"` NVRAM image.
    pub nvram_store: Option<&'a [u8]>,
    /// Optional 16 KiB SMBIOS 3.0 (`_SM3_`) table region.
    pub smbios3_region: Option<&'a [u8]>,
    /// Additional explicit data or zero-fill blobs (e.g. test/oracle scratch pages).
    pub extra_blobs: &'a [KstgBlob],
}

/// Serializes all validated partition handoff artifacts into a single `"KSTG"` v1 binary file
/// accepted directly by `kernel/sidekernel.ko`'s `SK_STAGE` ioctl.
pub fn build_partition_kstg_image(
    plan: &PartitionPlan,
    staged: &StagedPartitionArtifacts,
    elf_bytes: &[u8],
    fv_placements: &[FirmwareVolumePlacement],
    extras: KstgBundleExtras<'_>,
) -> Result<Vec<u8>, CoreError> {
    let manifest: StagedDispatchImage = staged.build_dispatch_manifest()?;
    let mut blobs: Vec<KstgBlob> = Vec::<KstgBlob>::new();

    // 1. 4-level identity page tables at `manifest.cr3_phys` (< 4 GiB, full 8 KiB PML4 + PDPT).
    if !is_covered_by_usable_staged_ranges(&manifest.staged_ranges, manifest.cr3_phys, 0x2000) {
        return Err(CoreError::InvalidConfig(format!(
            "bootstrap CR3 8 KiB page-table range [{:#x}..{:#x}) is not covered by UsableRam staged_ranges",
            manifest.cr3_phys,
            manifest.cr3_phys.saturating_add(0x2000),
        )));
    }
    let map_gib: u64 = if extras.identity_map_gib == 0 {
        8
    } else {
        extras.identity_map_gib
    };
    let pt_bytes: Vec<u8> = build_identity_page_tables_1g(manifest.cr3_phys, map_gib)?;
    blobs.push(KstgBlob::Data {
        phys_addr: manifest.cr3_phys,
        bytes: pt_bytes,
    });

    // 2. ELF `PT_LOAD` segments (including zeroed BSS tails)
    for seg in &staged.elf().segments {
        let mem_len: usize = usize::try_from(seg.mem_size)
            .map_err(|_| CoreError::InvalidConfig(String::from("ELF segment mem_size overflow")))?;
        let file_off: usize = usize::try_from(seg.file_offset).map_err(|_| {
            CoreError::InvalidConfig(String::from("ELF segment file_offset overflow"))
        })?;
        let file_len: usize = usize::try_from(seg.file_size).map_err(|_| {
            CoreError::InvalidConfig(String::from("ELF segment file_size overflow"))
        })?;
        let file_end: usize = file_off
            .checked_add(file_len)
            .ok_or_else(|| CoreError::InvalidConfig(String::from("ELF segment end overflow")))?;
        if file_end > elf_bytes.len() || file_len > mem_len {
            return Err(CoreError::InvalidConfig(String::from(
                "ELF segment out of bounds of elf_bytes",
            )));
        }
        let mut buf: Vec<u8> = vec![0u8; mem_len];
        buf[..file_len].copy_from_slice(&elf_bytes[file_off..file_end]);
        blobs.push(KstgBlob::Data {
            phys_addr: seg.phys_addr,
            bytes: buf,
        });
    }

    // 3. Embedded firmware volumes (`uefi_fv`, `bds_fv`, ...)
    for fvp in fv_placements {
        let id_end: usize = fvp
            .identifier
            .iter()
            .position(|b: &u8| *b == 0)
            .unwrap_or(fvp.identifier.len());
        let id_str: &str = std::str::from_utf8(&fvp.identifier[..id_end]).map_err(|_| {
            CoreError::InvalidConfig(String::from("non-UTF8 FirmwareVolumePlacement identifier"))
        })?;
        let fv = staged.elf().find_fv(id_str).ok_or_else(|| {
            CoreError::InvalidConfig(format!("missing ELF FV section '{id_str}'"))
        })?;
        let start: usize = usize::try_from(fv.file_offset)
            .map_err(|_| CoreError::InvalidConfig(String::from("FV file_offset overflow")))?;
        let len: usize = usize::try_from(fv.fv_length)
            .map_err(|_| CoreError::InvalidConfig(String::from("FV fv_length overflow")))?;
        let end: usize = start
            .checked_add(len)
            .ok_or_else(|| CoreError::InvalidConfig(String::from("FV end overflow")))?;
        if end > elf_bytes.len() {
            return Err(CoreError::InvalidConfig(format!(
                "FV '{id_str}' out of bounds of elf_bytes"
            )));
        }
        blobs.push(KstgBlob::Data {
            phys_addr: fvp.physical_base,
            bytes: elf_bytes[start..end].to_vec(),
        });
    }

    // 4. PI HOB list at `manifest.hob_phys`
    blobs.push(KstgBlob::Data {
        phys_addr: manifest.hob_phys,
        bytes: staged.hobs().bytes.clone(),
    });

    // 5. Relocated ACPI 6.4 bundle coalesced into one contiguous `AcpiReclaim` blob
    let acpi: &AcpiBundle = staged.acpi();
    let acpi_base: u64 = plan.acpi_reclaim.base;
    let acpi_len: usize = usize::try_from(plan.acpi_reclaim.length)
        .map_err(|_| CoreError::InvalidConfig(String::from("acpi_reclaim length overflow")))?;
    let mut acpi_buf: Vec<u8> = vec![0u8; acpi_len];
    let rsdp_rel: usize = usize::try_from(
        acpi.rsdp_phys_addr
            .checked_sub(acpi_base)
            .ok_or_else(|| CoreError::InvalidConfig(String::from("RSDP below acpi_reclaim")))?,
    )
    .map_err(|_| CoreError::InvalidConfig(String::from("RSDP rel overflow")))?;
    let rsdp_end: usize = rsdp_rel
        .checked_add(acpi.rsdp_bytes.len())
        .ok_or_else(|| CoreError::InvalidConfig(String::from("RSDP end overflow")))?;
    let rsdp_dst: &mut [u8] = acpi_buf.get_mut(rsdp_rel..rsdp_end).ok_or_else(|| {
        CoreError::InvalidConfig(String::from("RSDP exceeds acpi_reclaim buffer bounds"))
    })?;
    rsdp_dst.copy_from_slice(&acpi.rsdp_bytes);
    for t in &acpi.tables {
        let rel: usize = usize::try_from(t.phys_addr.checked_sub(acpi_base).ok_or_else(|| {
            CoreError::InvalidConfig(String::from("ACPI table below acpi_reclaim"))
        })?)
        .map_err(|_| CoreError::InvalidConfig(String::from("ACPI table rel overflow")))?;
        let end: usize = rel
            .checked_add(t.bytes.len())
            .ok_or_else(|| CoreError::InvalidConfig(String::from("ACPI table end overflow")))?;
        let dst: &mut [u8] = acpi_buf.get_mut(rel..end).ok_or_else(|| {
            CoreError::InvalidConfig(String::from(
                "ACPI table exceeds acpi_reclaim buffer bounds",
            ))
        })?;
        dst.copy_from_slice(&t.bytes);
    }
    blobs.push(KstgBlob::Data {
        phys_addr: acpi_base,
        bytes: acpi_buf,
    });

    // 6. Private memory regions (SKCK snapshots/mailboxes, SKRS, SKNV NVRAM, SMBIOS 3.0, phantom IOAPIC)
    if let Some(pm) = plan.private_memory {
        if let Some(clk) = pm.clock {
            if let Some(snap) = extras.initial_clock_snapshot {
                if snap.len() != PAGE_SIZE as usize {
                    return Err(CoreError::InvalidConfig(format!(
                        "initial_clock_snapshot length {} != {PAGE_SIZE}",
                        snap.len()
                    )));
                }
                blobs.push(KstgBlob::Data {
                    phys_addr: clk.acpi_snapshot_phys,
                    bytes: snap.to_vec(),
                });
                blobs.push(KstgBlob::Data {
                    phys_addr: clk.uefi_snapshot_phys,
                    bytes: snap.to_vec(),
                });
            } else {
                blobs.push(KstgBlob::ZeroFill {
                    phys_addr: clk.acpi_snapshot_phys,
                    byte_len: PAGE_SIZE,
                });
                blobs.push(KstgBlob::ZeroFill {
                    phys_addr: clk.uefi_snapshot_phys,
                    byte_len: PAGE_SIZE,
                });
            }
            blobs.push(KstgBlob::ZeroFill {
                phys_addr: clk.acpi_mailbox_phys,
                byte_len: PAGE_SIZE,
            });
            blobs.push(KstgBlob::ZeroFill {
                phys_addr: clk.uefi_mailbox_phys,
                byte_len: PAGE_SIZE,
            });
        }
        if let Some(reset_phys) = pm.reset_mailbox_phys {
            blobs.push(KstgBlob::ZeroFill {
                phys_addr: reset_phys,
                byte_len: PAGE_SIZE,
            });
        }
        if let Some(nvram_phys) = pm.nvram_store_phys {
            if let Some(nv) = extras.nvram_store {
                if nv.len() as u64 != NVRAM_STORE_SIZE_BYTES {
                    return Err(CoreError::InvalidConfig(format!(
                        "nvram_store length {} != {NVRAM_STORE_SIZE_BYTES}",
                        nv.len()
                    )));
                }
                blobs.push(KstgBlob::Data {
                    phys_addr: nvram_phys,
                    bytes: nv.to_vec(),
                });
            } else {
                blobs.push(KstgBlob::ZeroFill {
                    phys_addr: nvram_phys,
                    byte_len: NVRAM_STORE_SIZE_BYTES,
                });
            }
        }
        if let Some(smbios_phys) = pm.smbios3_table_phys {
            if let Some(sm) = extras.smbios3_region {
                if sm.len() as u64 != SMBIOS_TABLE_SIZE_BYTES {
                    return Err(CoreError::InvalidConfig(format!(
                        "smbios3_region length {} != {SMBIOS_TABLE_SIZE_BYTES}",
                        sm.len()
                    )));
                }
                blobs.push(KstgBlob::Data {
                    phys_addr: smbios_phys,
                    bytes: sm.to_vec(),
                });
            } else {
                blobs.push(KstgBlob::ZeroFill {
                    phys_addr: smbios_phys,
                    byte_len: SMBIOS_TABLE_SIZE_BYTES,
                });
            }
        }
        if let Some(disp) = pm.display {
            // R35-P2-01: Zero-fill all 4 SKFB control/descriptor pages (16 KiB = 0x4000).
            blobs.push(KstgBlob::ZeroFill {
                phys_addr: disp.base,
                byte_len: sidekernel_partition::DisplayRingLayout::CONTROL_PAGES_BYTES,
            });
        }
        if let Some(ioapic_phys) = pm.phantom_ioapic_phys {
            blobs.push(KstgBlob::ZeroFill {
                phys_addr: ioapic_phys,
                byte_len: PHANTOM_IOAPIC_SIZE_BYTES,
            });
        }
    }

    blobs.extend_from_slice(extras.extra_blobs);
    validate_disjoint_kstg_blobs(&blobs)?;

    encode_kstg_file(&manifest, &blobs)
        .map_err(|e| CoreError::InvalidConfig(format!("failed to encode KSTG v1 bundle: {e}")))
}

fn is_covered_by_usable_staged_ranges(
    ranges: &[sidekernel_partition::PhysicalRange],
    base: u64,
    len: u64,
) -> bool {
    let Some(end) = base.checked_add(len) else {
        return false;
    };
    let mut intervals: Vec<(u64, u64)> = ranges
        .iter()
        .filter(|r: &&sidekernel_partition::PhysicalRange| {
            r.kind == sidekernel_partition::MemoryKind::UsableRam
        })
        .filter_map(|r: &sidekernel_partition::PhysicalRange| {
            let r_end: u64 = r.checked_end_exclusive()?;
            Some((r.base, r_end))
        })
        .collect();
    intervals.sort_unstable();
    let mut cursor: u64 = base;
    for (s, e) in intervals {
        if e <= cursor {
            continue;
        }
        if s > cursor {
            return false;
        }
        cursor = cursor.max(e);
        if cursor >= end {
            return true;
        }
    }
    cursor >= end
}

fn validate_disjoint_kstg_blobs(blobs: &[KstgBlob]) -> Result<(), CoreError> {
    let mut spans: Vec<(u64, u64)> = Vec::<(u64, u64)>::with_capacity(blobs.len());
    for blob in blobs {
        let (base, len): (u64, u64) = match blob {
            KstgBlob::Data { phys_addr, bytes } => (*phys_addr, bytes.len() as u64),
            KstgBlob::ZeroFill {
                phys_addr,
                byte_len,
            } => (*phys_addr, *byte_len),
        };
        if len == 0 {
            return Err(CoreError::InvalidConfig(format!(
                "zero-length KSTG blob at {base:#x}"
            )));
        }
        let end: u64 = base.checked_add(len).ok_or_else(|| {
            CoreError::InvalidConfig(format!("KSTG blob overflow at {base:#x}+{len:#x}"))
        })?;
        spans.push((base, end));
    }
    spans.sort_unstable();
    for pair in spans.windows(2) {
        let (a_start, a_end): (u64, u64) = pair[0];
        let (b_start, b_end): (u64, u64) = pair[1];
        if b_start < a_end {
            return Err(CoreError::InvalidConfig(format!(
                "overlapping KSTG blobs [{a_start:#x}..{a_end:#x}) and [{b_start:#x}..{b_end:#x})"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use sidekernel_native_uapi::{DecodedKstgFile, decode_kstg_file};
    use sidekernel_partition::{
        ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, PartitionCpu,
        PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
        PrivateMemoryLayout, TimerPolicy,
    };
    use sidekernel_payload::{
        FirmwareProfile, HobLayoutConfig, SmbiosHardwareIdentity, build_smbios3_region,
        build_spec_valid_universal_payload_elf,
    };

    use crate::stage_partition_artifacts;

    use super::*;

    #[test]
    fn bundles_staged_partition_artifacts_into_validated_kstg_v1_file() {
        let elf: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4000_0000, 0x0002_0000, Some(0x0001_0000));
        let low_ram: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let main_ram: PhysicalRange =
            PhysicalRange::new(0x4000_0000, 0x1E00_0000, MemoryKind::UsableRam).expect("main");
        let acpi_reclaim: PhysicalRange =
            PhysicalRange::new(0x5F00_0000, 0x0008_0000, MemoryKind::AcpiReclaim).expect("acpi");

        let plan: PartitionPlan = PartitionPlanBuilder {
            bsp_apic_id: 1,
            cpus: vec![
                PartitionCpu {
                    linux_cpu_id: 1,
                    apic_id: 1,
                    acpi_uid: 0,
                    package_id: 0,
                    core_id: 1,
                },
                PartitionCpu {
                    linux_cpu_id: 2,
                    apic_id: 2,
                    acpi_uid: 1,
                    package_id: 0,
                    core_id: 2,
                },
            ],
            host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
            ram: vec![main_ram],
            low_memory: vec![low_ram],
            acpi_reclaim,
            pci_roots: vec![PciRootBridge {
                segment: 0,
                start_bus: 1,
                end_bus: 1,
                acpi_uid: 1,
                ecam_base_bus0: 0xB000_0000,
                osc_granted_control_mask: 0x15,
                mmio_windows: vec![PciApertureWindow {
                    base: 0xFE80_0000,
                    length: 0x0020_0000,
                    space: MemorySpaceKind::Mem32,
                }],
            }],
            devices: vec![PciLease {
                segment: 0,
                bus: 1,
                devfn: 0,
                iommu_group: 3,
                class_code: Some(0x010802),
                bars: vec![DeviceBar {
                    base: 0xFE80_0000,
                    length: 0x4000,
                    space: MemorySpaceKind::Mem32,
                }],
            }],
            dma_ranges: vec![main_ram],
            timer: TimerPolicy::default(),
            tpm: None,
            private_memory: Some(PrivateMemoryLayout {
                epoch: 1,
                clock: Some(ClockMemoryLayout {
                    acpi_snapshot_phys: 0x5F10_0000,
                    acpi_mailbox_phys: 0x5F10_1000,
                    uefi_snapshot_phys: 0x5F10_2000,
                    uefi_mailbox_phys: 0x5F10_3000,
                }),
                display: None,
                reset_mailbox_phys: Some(0x5F10_4000),
                nvram_store_phys: Some(0x5F14_0000),
                smbios3_table_phys: Some(0x5F18_0000),
                phantom_ioapic_phys: Some(0x5F19_0000),
            }),
            direct_physical_msi: true,
        }
        .build()
        .expect("plan");

        let fv_placements: Vec<FirmwareVolumePlacement> = vec![
            FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
            FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
        ];
        let hob_layout: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob"),
            fv_placements: fv_placements.clone(),
            stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(0x4010_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("pt"),
            cpu_phys_address_bits: 39,
            profile: FirmwareProfile {
                use_1g_page_tables: true,
                configured_uefi_region_size: 0x0400_0000,
                require_below_4g_workspace: true,
                require_bds_fv: true,
                require_upld_info: false,
                allow_no_pci: false,
                cpu_supports_1g_pages: true,
                patched_multi_root_segment_info: true,
                clock_provider_wired: true,
                expected_elf_sha256: None,
            },
            graphics: None,
        };

        let staged: StagedPartitionArtifacts =
            stage_partition_artifacts(&plan, &elf, &hob_layout).expect("stage");
        let smbios_id: SmbiosHardwareIdentity =
            SmbiosHardwareIdentity::default_bare_metal_fallback();
        let smbios_bytes: Vec<u8> =
            build_smbios3_region(0x5F18_0000, &plan, &smbios_id).expect("smbios");
        let nvram_bytes: Vec<u8> = vec![0xFFu8; NVRAM_STORE_SIZE_BYTES as usize];

        let kstg: Vec<u8> = build_partition_kstg_image(
            &plan,
            &staged,
            &elf,
            &fv_placements,
            KstgBundleExtras {
                identity_map_gib: 8,
                initial_clock_snapshot: None,
                nvram_store: Some(&nvram_bytes),
                smbios3_region: Some(&smbios_bytes),
                extra_blobs: &[],
            },
        )
        .expect("build kstg");

        let decoded: DecodedKstgFile = decode_kstg_file(&kstg).expect("decode kstg");
        assert_eq!(decoded.manifest.cr3_phys, 0x4010_0000);
        assert!(decoded.blobs.iter().any(|b: &KstgBlob| matches!(
            b,
            KstgBlob::ZeroFill {
                phys_addr: 0x5F19_0000,
                byte_len: 4096
            }
        )));
        assert!(decoded.blobs.iter().any(|b: &KstgBlob| matches!(
            b,
            KstgBlob::ZeroFill {
                phys_addr: 0x5F10_4000,
                byte_len: 4096
            }
        )));

        // R29-P2-01: overlapping extra_blob must be rejected cleanly.
        let overlap_err: Result<Vec<u8>, CoreError> = build_partition_kstg_image(
            &plan,
            &staged,
            &elf,
            &fv_placements,
            KstgBundleExtras {
                identity_map_gib: 8,
                initial_clock_snapshot: None,
                nvram_store: Some(&nvram_bytes),
                smbios3_region: Some(&smbios_bytes),
                extra_blobs: &[KstgBlob::ZeroFill {
                    phys_addr: 0x5F10_4000,
                    byte_len: 4096,
                }],
            },
        );
        assert!(overlap_err.is_err());
    }

    #[test]
    fn r29_p2_01_rejects_4k_only_page_table_region_and_zero_fills_skfb_header() {
        let elf: Vec<u8> =
            build_spec_valid_universal_payload_elf(0x4000_0000, 0x0002_0000, Some(0x0001_0000));
        let low_ram: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let main_ram: PhysicalRange =
            PhysicalRange::new(0x4000_0000, 0x1E00_0000, MemoryKind::UsableRam).expect("main");
        let acpi_reclaim: PhysicalRange =
            PhysicalRange::new(0x5F00_0000, 0x0008_0000, MemoryKind::AcpiReclaim).expect("acpi");

        let plan: PartitionPlan = PartitionPlanBuilder {
            bsp_apic_id: 1,
            cpus: vec![PartitionCpu {
                linux_cpu_id: 1,
                apic_id: 1,
                acpi_uid: 0,
                package_id: 0,
                core_id: 1,
            }],
            host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
            ram: vec![main_ram],
            low_memory: vec![low_ram],
            acpi_reclaim,
            pci_roots: Vec::new(),
            devices: Vec::new(),
            dma_ranges: vec![main_ram],
            timer: TimerPolicy::default(),
            tpm: None,
            private_memory: Some(PrivateMemoryLayout {
                epoch: 1,
                clock: Some(ClockMemoryLayout {
                    acpi_snapshot_phys: 0x5F10_0000,
                    acpi_mailbox_phys: 0x5F10_1000,
                    uefi_snapshot_phys: 0x5F10_2000,
                    uefi_mailbox_phys: 0x5F10_3000,
                }),
                display: Some(sidekernel_partition::DisplayRingLayout {
                    base: 0x5F20_0000,
                    slot_count: 3,
                    slot_capacity: 64 * 1024,
                }),
                reset_mailbox_phys: None,
                nvram_store_phys: None,
                smbios3_table_phys: None,
                phantom_ioapic_phys: None,
            }),
            direct_physical_msi: true,
        }
        .build()
        .expect("plan");

        let fv_placements: Vec<FirmwareVolumePlacement> = vec![
            FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
            FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
        ];
        // 1) Directly verify the 8 KiB CR3 coverage helper rejects a 4 KiB-only UsableRam slice
        //    and accepts an 8 KiB slice (defense-in-depth alongside HOB >= 24 KiB enforcement).
        let pt_4k: PhysicalRange =
            PhysicalRange::new(0x4010_0000, 0x0000_1000, MemoryKind::UsableRam).expect("pt4k");
        let pt_8k: PhysicalRange =
            PhysicalRange::new(0x4010_0000, 0x0000_2000, MemoryKind::UsableRam).expect("pt8k");
        assert!(!is_covered_by_usable_staged_ranges(
            &[pt_4k],
            0x4010_0000,
            0x2000
        ));
        assert!(is_covered_by_usable_staged_ranges(
            &[pt_8k],
            0x4010_0000,
            0x2000
        ));

        // 2) Full 64 KiB page_table_region -> succeeds and emits SKFB 4 KiB ZeroFill header!
        let full_pt_hob: HobLayoutConfig = HobLayoutConfig {
            hob_pool: PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam)
                .expect("hob"),
            fv_placements: fv_placements.clone(),
            stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("stack"),
            page_table_region: PhysicalRange::new(0x4010_0000, 0x0001_0000, MemoryKind::UsableRam)
                .expect("pt64k"),
            cpu_phys_address_bits: 39,
            profile: FirmwareProfile {
                use_1g_page_tables: true,
                configured_uefi_region_size: 0x0400_0000,
                require_below_4g_workspace: true,
                require_bds_fv: true,
                require_upld_info: false,
                allow_no_pci: true,
                cpu_supports_1g_pages: true,
                patched_multi_root_segment_info: true,
                clock_provider_wired: true,
                expected_elf_sha256: None,
            },
            graphics: None,
        };
        let staged_full: StagedPartitionArtifacts =
            stage_partition_artifacts(&plan, &elf, &full_pt_hob).expect("stage full pt");
        let kstg: Vec<u8> = build_partition_kstg_image(
            &plan,
            &staged_full,
            &elf,
            &fv_placements,
            KstgBundleExtras::default(),
        )
        .expect("build kstg with skfb");
        let decoded: DecodedKstgFile = decode_kstg_file(&kstg).expect("decode");
        assert!(decoded.blobs.iter().any(|b: &KstgBlob| matches!(
            b,
            KstgBlob::ZeroFill {
                phys_addr: 0x5F20_0000,
                byte_len: 16384
            }
        )));
    }
}
