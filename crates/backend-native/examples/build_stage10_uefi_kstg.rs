//! Stage 10 End-to-End `"KSTG"` v1 Generator for Live Two-Kernel Execution.
//!
//! Bundles the real audited 37-module `SideKernelPayload.elf`, ACPI 6.4 tables, PI HOBs,
//! 4-level 1 GiB identity page tables (`< 4 GiB`), SMBIOS 3.0 `_SM3_`, pre-seeded 256 KiB
//! authenticated `"SKNV"` NVRAM, initial `"SKCK"` v2 clock snapshots, and zero-filled
//! `"SKRS"` / `phantom_ioapic_phys` / probe pages into a single `"KSTG"` v1 file targeting
//! the disposable Debian Linux 6.12 QEMU Q35 VT-d VM (`memmap=512M$0x40000000`).
//!
//! Usage:
//!   cargo run -p sidekernel-backend-native --example build_stage10_uefi_kstg -- \
//!     <SideKernelPayload.elf> <nvram_256k.bin> <out.kstg>

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use sidekernel_backend_native::kstg_bundle::{KstgBundleExtras, build_partition_kstg_image};
use sidekernel_backend_native::{StagedPartitionArtifacts, stage_partition_artifacts};
use sidekernel_native_uapi::{DecodedKstgFile, KstgBlob, decode_kstg_file};
use sidekernel_partition::{
    ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, NVRAM_STORE_SIZE_BYTES,
    PartitionCpu, PartitionPlan, PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge,
    PhysicalRange, PrivateMemoryLayout, TimerPolicy,
};
use sidekernel_payload::{
    FirmwareProfile, FirmwareVolumePlacement, HobLayoutConfig, SmbiosHardwareIdentity,
    build_smbios3_region, validate_smbios3_region,
};

// Matches disposable QEMU Q35 SeaBIOS + Debian Linux 6.12 `memmap=` geometry:
//   memmap=256K$0x00010000  -> Pool 0: SIPI low conventional RAM
//   memmap=8M$0x00800000    -> Pool 1: < 16 MiB HAL UsableRam
//   memmap=512M$0x40000000  -> Pools 2..8:
//     Pool 2: [0x4000_0000 .. 0x5E00_0000) 480 MiB UsableRam (ELF, PT, Stack, HOB, 64M DXE)
//     Pool 3: [0x5F00_0000 .. 0x5F08_0000) 512 KiB AcpiReclaim
//     Pool 4: [0x5F10_0000 .. 0x5F10_2000)   8 KiB ClockNvs (TAD0 SKCK)
//     Pool 5: [0x5F10_2000 .. 0x5F10_5000)  12 KiB ClockRuntime (UEFI SKCK + SKRS @ 0x5F10_4000)
//     Pool 6: [0x5F14_0000 .. 0x5F18_4000) 272 KiB ClockRuntime (SKNV @ 0x5F14_0000 + SMBIOS3 @ 0x5F18_0000)
//     Pool 7: [0x5F19_0000 .. 0x5F19_1000)   4 KiB DisplayRing (phantom_ioapic_phys)
//     Pool 8: [0x5F20_0000 .. 0x5F20_2000)   8 KiB UsableRam (Stage 10 guest probe result page)
const PAGE_TABLE_BASE: u64 = 0x4010_0000;
const STACK_BASE: u64 = 0x4020_0000;
const STACK_SIZE: u64 = 0x0001_0000;
const UEFI_FV_BASE: u64 = 0x4100_0000;
const BDS_FV_BASE: u64 = 0x4200_0000;
const HOB_POOL_BASE: u64 = 0x4400_0000;
const HOB_POOL_SIZE: u64 = 0x0004_0000;
const ACPI_RECLAIM_BASE: u64 = 0x5F00_0000;
const ACPI_RECLAIM_SIZE: u64 = 0x0008_0000;
const CLOCK_ACPI_SNAP: u64 = 0x5F10_0000;
const CLOCK_ACPI_MBOX: u64 = 0x5F10_1000;
const CLOCK_UEFI_SNAP: u64 = 0x5F10_2000;
const CLOCK_UEFI_MBOX: u64 = 0x5F10_3000;
const RESET_MBOX_PHYS: u64 = 0x5F10_4000;
const NVRAM_STORE_PHYS: u64 = 0x5F14_0000;
const SMBIOS_TABLE_PHYS: u64 = 0x5F18_0000;
const PHANTOM_IOAPIC_PHYS: u64 = 0x5F19_0000;
const PROBE_RESULT_PHYS: u64 = 0x5F20_0000;
const PARTITION_EPOCH: u64 = 1;

// Exact SeaBIOS + Debian Linux 6.12 QEMU Q35 PCIe layout (probed empirically):
const Q35_SEABIOS_ECAM_BASE: u64 = 0xB000_0000;
const RP0_MEM32_BASE: u64 = 0xFE60_0000;
const RP0_MEM32_LEN: u64 = 0x0020_0000;
const NVME_BAR0_BASE: u64 = 0xFE60_0000;
const NVME_BAR0_LEN: u64 = 0x0000_4000;

fn build_initial_clock_snapshot(epoch: u64) -> Vec<u8> {
    let civil_secs: i64 = 20818i64 * 86_400i64 + 12 * 3600 + 34 * 60 + 56;
    let mut page: Vec<u8> = vec![0u8; 4096];
    page[0..4].copy_from_slice(b"SKCK");
    page[4..6].copy_from_slice(&2u16.to_le_bytes());
    page[6..8].copy_from_slice(&80u16.to_le_bytes());
    page[8..16].copy_from_slice(&epoch.to_le_bytes());
    page[16..20].copy_from_slice(&2u32.to_le_bytes()); // Even seqlock = stable
    page[20..24].copy_from_slice(&0x7u32.to_le_bytes()); // VALID | PROGRESSING | SET_SUPPORTED
    page[24..32].copy_from_slice(&1_000_000u64.to_le_bytes());
    page[32..40].copy_from_slice(&1_000_000u64.to_le_bytes());
    page[40..48].copy_from_slice(&civil_secs.to_le_bytes());
    page[56..58].copy_from_slice(&2026u16.to_le_bytes());
    page[58] = 12;
    page[59] = 31;
    page[60] = 12;
    page[61] = 34;
    page[62] = 56;
    page[63] = 1;
    page[64..66].copy_from_slice(&1u16.to_le_bytes());
    page
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!(
            "usage: {} <SideKernelPayload.elf> <nvram_256k.bin> <out.kstg>",
            args[0]
        );
        std::process::exit(2);
    }

    let elf_path: PathBuf = PathBuf::from(&args[1]);
    let nvram_path: PathBuf = PathBuf::from(&args[2]);
    let out_path: PathBuf = PathBuf::from(&args[3]);

    let elf_bytes: Vec<u8> = fs::read(&elf_path).expect("read SideKernelPayload.elf");
    let nvram_bytes: Vec<u8> = fs::read(&nvram_path).expect("read nvram_256k.bin");
    assert_eq!(
        nvram_bytes.len() as u64,
        NVRAM_STORE_SIZE_BYTES,
        "nvram_256k.bin must be exactly 256 KiB"
    );

    let low_trampoline: PhysicalRange =
        PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
            .expect("low_trampoline");
    let low_16m_ram: PhysicalRange =
        PhysicalRange::new(0x0080_0000, 0x0080_0000, MemoryKind::UsableRam).expect("low_16m_ram");
    let main_ram: PhysicalRange =
        PhysicalRange::new(0x4000_0000, 0x1E00_0000, MemoryKind::UsableRam).expect("main_ram");
    let acpi_reclaim: PhysicalRange = PhysicalRange::new(
        ACPI_RECLAIM_BASE,
        ACPI_RECLAIM_SIZE,
        MemoryKind::AcpiReclaim,
    )
    .expect("acpi_reclaim");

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
        ram: vec![low_16m_ram, main_ram],
        low_memory: vec![low_trampoline],
        acpi_reclaim,
        pci_roots: vec![PciRootBridge {
            segment: 0,
            start_bus: 1,
            end_bus: 1,
            acpi_uid: 1,
            ecam_base_bus0: Q35_SEABIOS_ECAM_BASE,
            osc_granted_control_mask: 0x15,
            mmio_windows: vec![PciApertureWindow {
                base: RP0_MEM32_BASE,
                length: RP0_MEM32_LEN,
                space: MemorySpaceKind::Mem32,
            }],
        }],
        devices: vec![PciLease {
            segment: 0,
            bus: 1,
            devfn: 0,
            iommu_group: 3,
            class_code: Some(0x010802), // NVMe mass storage controller
            bars: vec![DeviceBar {
                base: NVME_BAR0_BASE,
                length: NVME_BAR0_LEN,
                space: MemorySpaceKind::Mem32,
            }],
        }],
        dma_ranges: vec![low_16m_ram, main_ram],
        timer: TimerPolicy::default(),
        tpm: None,
        private_memory: Some(PrivateMemoryLayout {
            epoch: PARTITION_EPOCH,
            clock: Some(ClockMemoryLayout {
                acpi_snapshot_phys: CLOCK_ACPI_SNAP,
                acpi_mailbox_phys: CLOCK_ACPI_MBOX,
                uefi_snapshot_phys: CLOCK_UEFI_SNAP,
                uefi_mailbox_phys: CLOCK_UEFI_MBOX,
            }),
            display: None,
            reset_mailbox_phys: Some(RESET_MBOX_PHYS),
            nvram_store_phys: Some(NVRAM_STORE_PHYS),
            smbios3_table_phys: Some(SMBIOS_TABLE_PHYS),
            phantom_ioapic_phys: Some(PHANTOM_IOAPIC_PHYS),
        }),
        direct_physical_msi: true,
    }
    .build()
    .expect("build Stage 10 PartitionPlan");

    let fv_placements: Vec<FirmwareVolumePlacement> = vec![
        FirmwareVolumePlacement::new("uefi_fv", UEFI_FV_BASE),
        FirmwareVolumePlacement::new("bds_fv", BDS_FV_BASE),
    ];
    let hob_layout: HobLayoutConfig = HobLayoutConfig {
        hob_pool: PhysicalRange::new(HOB_POOL_BASE, HOB_POOL_SIZE, MemoryKind::UsableRam)
            .expect("hob_pool"),
        fv_placements: fv_placements.clone(),
        stack_region: PhysicalRange::new(STACK_BASE, STACK_SIZE, MemoryKind::UsableRam)
            .expect("stack_region"),
        page_table_region: PhysicalRange::new(PAGE_TABLE_BASE, 0x0001_0000, MemoryKind::UsableRam)
            .expect("page_table_region"),
        cpu_phys_address_bits: 39,
        profile: FirmwareProfile {
            cpu_supports_1g_pages: true,
            patched_multi_root_segment_info: true,
            clock_provider_wired: true,
            ..FirmwareProfile::default()
        },
        graphics: None,
    };

    let staged: StagedPartitionArtifacts =
        stage_partition_artifacts(&plan, &elf_bytes, &hob_layout)
            .expect("stage_partition_artifacts");

    let smbios_identity: SmbiosHardwareIdentity =
        SmbiosHardwareIdentity::default_bare_metal_fallback();
    let smbios_blob: Vec<u8> =
        build_smbios3_region(SMBIOS_TABLE_PHYS, &plan, &smbios_identity).expect("build SMBIOS 3.0");
    validate_smbios3_region(SMBIOS_TABLE_PHYS, &smbios_blob).expect("validate SMBIOS 3.0");

    let clock_snap: Vec<u8> = build_initial_clock_snapshot(PARTITION_EPOCH);
    let extra_blobs: [KstgBlob; 1] = [KstgBlob::ZeroFill {
        phys_addr: PROBE_RESULT_PHYS,
        byte_len: 4096,
    }];

    let kstg_bytes: Vec<u8> = build_partition_kstg_image(
        &plan,
        &staged,
        &elf_bytes,
        &fv_placements,
        KstgBundleExtras {
            identity_map_gib: 8,
            initial_clock_snapshot: Some(&clock_snap),
            nvram_store: Some(&nvram_bytes),
            smbios3_region: Some(&smbios_blob),
            extra_blobs: &extra_blobs,
        },
    )
    .expect("build_partition_kstg_image");

    let decoded: DecodedKstgFile = decode_kstg_file(&kstg_bytes).expect("self-verify KSTG");
    fs::write(&out_path, &kstg_bytes).expect("write out.kstg");
    println!(
        "[OK] Built Stage 10 SideKernelPayload KSTG v1 ({} bytes, {} blobs, entry={:#x}, workspace=[{:#x}..{:#x})) -> {}",
        kstg_bytes.len(),
        decoded.blobs.len(),
        decoded.manifest.entry_phys,
        staged.hobs().selected_workspace.base,
        staged.hobs().selected_workspace.end_exclusive(),
        out_path.display()
    );
}
