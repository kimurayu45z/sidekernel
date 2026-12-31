//! Stage 2 QEMU TCG Boot Stager.
//!
//! Invokes the real `sidekernel_backend_native::stage_partition_artifacts` pipeline on a
//! Docker-built `SideKernelPayload.elf` (`0x4000_0000` fixed load base) for a 2-CPU Q35
//! partition with an isolated Bus 1 NVMe device (`01:00.0`, BAR0 `0xD000_0000`), and emits
//! raw physical memory blobs + `stage_manifest.json` for unprivileged QEMU TCG testing.
//!
//! Usage:
//!   cargo run -p sidekernel-backend-native --example stage_qemu_boot -- <SideKernelPayload.elf> <out_dir>

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use sidekernel_acpi::AcpiBundle;
use sidekernel_backend_native::{StagedPartitionArtifacts, stage_partition_artifacts};
use sidekernel_partition::{
    ClockMemoryLayout, DeviceBar, DisplayRingLayout, MemoryKind, MemorySpaceKind, PartitionCpu,
    PartitionPlan, PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
    PrivateMemoryLayout, TimerPolicy, Tpm2Interface,
};
use sidekernel_payload::{
    FirmwareProfile, FirmwareVolumePlacement, GraphicsInfoHob, HobLayoutConfig,
};

const PAGE_TABLE_BASE: u64 = 0x4010_0000;
const BOOT_PARAMS_BASE: u64 = 0x4010_F000;
const STACK_BASE: u64 = 0x4020_0000;
const STACK_SIZE: u64 = 0x0001_0000;
const UEFI_FV_BASE: u64 = 0x4100_0000;
const BDS_FV_BASE: u64 = 0x4200_0000;
const HOB_POOL_BASE: u64 = 0x4400_0000;
const HOB_POOL_SIZE: u64 = 0x0004_0000;
const ACPI_RECLAIM_BASE: u64 = 0x7F00_0000;
const ACPI_RECLAIM_SIZE: u64 = 0x0008_0000;
const CLOCK_ACPI_SNAP: u64 = 0x7F10_0000;
const CLOCK_ACPI_MBOX: u64 = 0x7F10_1000;
const CLOCK_UEFI_SNAP: u64 = 0x7F10_2000;
const CLOCK_UEFI_MBOX: u64 = 0x7F10_3000;
const RESET_MBOX_PHYS: u64 = 0x7F10_4000;
const NVRAM_STORE_PHYS: u64 = 0x7F14_0000;
const SMBIOS_TABLE_PHYS: u64 = 0x7F18_0000;
const PHANTOM_IOAPIC_PHYS: u64 = 0x7F19_0000;
const ORACLE_RESULT_BASE: u64 = 0x7F20_0000;
const DISPLAY_RING_BASE: u64 = 0x7F30_0000;
const PARTITION_EPOCH: u64 = 1;

/// Builds 4-level x86_64 identity page tables at `PAGE_TABLE_BASE` mapping `[0 .. 8 GiB)`
/// using 1 GiB huge pages (`P | RW | PS`) so all low RAM, PCIe MMIO, ECAM, LAPIC, and high RAM
/// are identity-mapped at entry to `_ModuleEntryPoint`.
fn build_identity_page_tables(base: u64) -> Vec<u8> {
    let mut pt: Vec<u8> = vec![0u8; 0x2000]; // PML4 @ +0x0000, PDPT @ +0x1000
    let pdpt_phys: u64 = base + 0x1000;
    // PML4[0] -> PDPT (Present | Write)
    let pml4e: u64 = pdpt_phys | 0x3;
    pt[0..8].copy_from_slice(&pml4e.to_le_bytes());

    // PDPT[0..8] -> 1 GiB identity pages covering [0 .. 8 GiB)
    for idx in 0..8u64 {
        let phys: u64 = idx * 0x4000_0000u64;
        // Present (0x1) | Read/Write (0x2) | Page Size 1G (0x80) = 0x83
        let pdpte: u64 = phys | 0x83;
        let off: usize = 0x1000 + (idx as usize) * 8;
        pt[off..off + 8].copy_from_slice(&pdpte.to_le_bytes());
    }
    pt
}

/// Encodes an initial 4 KiB `SKCK` v2 clock snapshot page for `2026-12-31T12:34:56Z`.
fn build_initial_clock_snapshot(epoch: u64) -> Vec<u8> {
    // 2026-12-31 12:34:56 UTC in Unix seconds:
    // Days from 1970-01-01 to 2026-12-31 = 20818
    let civil_secs: i64 = 20818i64 * 86_400i64 + 12 * 3600 + 34 * 60 + 56;
    let mut page: Vec<u8> = vec![0u8; 4096];
    page[0..4].copy_from_slice(b"SKCK");
    page[4..6].copy_from_slice(&2u16.to_le_bytes()); // Version = 2
    page[6..8].copy_from_slice(&80u16.to_le_bytes()); // HeaderSize = 80
    page[8..16].copy_from_slice(&epoch.to_le_bytes()); // Epoch
    page[16..20].copy_from_slice(&2u32.to_le_bytes()); // Even seqlock = stable
    page[20..24].copy_from_slice(&0x7u32.to_le_bytes()); // VALID | PROGRESSING | SET_SUPPORTED
    page[24..32].copy_from_slice(&1_000_000u64.to_le_bytes()); // MonotonicTickAnchor
    page[32..40].copy_from_slice(&1_000_000u64.to_le_bytes()); // FrequencyHz
    page[40..48].copy_from_slice(&civil_secs.to_le_bytes()); // LocalCivilSeconds
    page[48..52].copy_from_slice(&0u32.to_le_bytes()); // Nanoseconds
    page[52..54].copy_from_slice(&0i16.to_le_bytes()); // Timezone = UTC (0)
    page[54] = 0; // Daylight
    page[55] = 0; // Reserved0
    // ACPI _GRT pre-encoded buffer (bytes 56..72)
    page[56..58].copy_from_slice(&2026u16.to_le_bytes());
    page[58] = 12;
    page[59] = 31;
    page[60] = 12;
    page[61] = 34;
    page[62] = 56;
    page[63] = 1; // Valid
    page[64..66].copy_from_slice(&1u16.to_le_bytes()); // Milliseconds (1..=1000)
    page[66..68].copy_from_slice(&0i16.to_le_bytes()); // Timezone
    page[68] = 0; // Daylight
    // AcknowledgedRequestId = 0, RequestResult = 0 (bytes 72..80 already 0)
    page
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "Usage: {} <SideKernelPayload.elf> <out_dir> [--win11-peripherals] [--no-tpm] [--nvram-file <256KiB.bin>] [--high-ram-gib <1..=4>]",
            args[0]
        );
        std::process::exit(2);
    }
    let elf_path: PathBuf = PathBuf::from(&args[1]);
    let out_dir: PathBuf = PathBuf::from(&args[2]);
    let mut win11_peripherals: bool = false;
    let mut no_tpm: bool = false;
    let mut nvram_file: Option<PathBuf> = None;
    let mut high_ram_gib: u64 = 1;
    let mut idx: usize = 3;
    while idx < args.len() {
        match args[idx].as_str() {
            "--win11-peripherals" => {
                win11_peripherals = true;
                idx += 1;
            }
            "--no-tpm" => {
                no_tpm = true;
                idx += 1;
            }
            "--nvram-file" => {
                if idx + 1 >= args.len() {
                    eprintln!("--nvram-file requires a path argument");
                    std::process::exit(2);
                }
                nvram_file = Some(PathBuf::from(&args[idx + 1]));
                idx += 2;
            }
            "--high-ram-gib" => {
                if idx + 1 >= args.len() {
                    eprintln!("--high-ram-gib requires a number (1..=4)");
                    std::process::exit(2);
                }
                high_ram_gib = args[idx + 1].parse::<u64>().expect("valid high_ram_gib");
                assert!(
                    (1..=4).contains(&high_ram_gib),
                    "high_ram_gib must be 1..=4"
                );
                idx += 2;
            }
            other => {
                eprintln!("Unknown flag: {other}");
                std::process::exit(2);
            }
        }
    }
    let elf_bytes: Vec<u8> = fs::read(&elf_path).expect("read SideKernelPayload.elf");
    fs::create_dir_all(&out_dir).expect("mkdir out_dir");

    // QEMU Q35 `-smp 3 -m 3G` geometry:
    // - Low RAM [0x4000_0000 .. 0x7E00_0000) (992 MiB below 4 GiB, leaves 0x7F00_0000+ for ACPI/Clock/Reset/Oracle/SKFB)
    // - High RAM [0x1_0000_0000 .. 0x1_4000_0000) (1 GiB above 4 GiB)
    // - AP wakeup trampoline [0x0001_0000 .. 0x0005_0000)
    // - Bus 1 behind root port 00:02.0 -> NVMe 01:00.0 @ BAR0 0xD000_0000
    // - Optional (`--win11-peripherals`):
    //   * Bus 2 behind root port 00:03.0 -> bochs-display 02:00.0 @ BAR0 0xD200_0000 (16 MiB), BAR2 0xD300_0000 (4 KiB)
    //   * Bus 3 behind root port 00:04.0 -> qemu-xhci 03:00.0 @ BAR0 0xD400_0000 (16 KiB)
    //   * Physical TPM 2.0 CRB @ 0xFED4_0000 (control area 0xFED4_0040, start_method 7)
    //   * SKFB shared display ring @ 0x7F30_0000
    let low_trampoline: PhysicalRange =
        PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam).expect("low");
    // Unmodified Windows 11 `ntoskrnl.exe` (`HalpAcpiAllocateMemory`) hardcodes a 16 MiB
    // (`0x0100_0000`) ceiling when calling `HalpAllocPhysicalMemory` for `ACPI_BIOS_MULTI_NODE`
    // and early ACPI table caching. Reserve a clean 12 MiB slice `[4 MiB .. 16 MiB)` above the
    // 1 MiB shim and below 16 MiB so Windows 11 HAL initializes ACPI cleanly without touching
    // host memory or the 64 MiB DXE workspace inside `low_4g_ram`.
    let low_16m_ram: PhysicalRange =
        PhysicalRange::new(0x0040_0000, 0x00C0_0000, MemoryKind::UsableRam).expect("low16m");
    let low_4g_ram: PhysicalRange =
        PhysicalRange::new(0x4000_0000, 0x3E00_0000, MemoryKind::UsableRam).expect("low4g");
    let high_ram: PhysicalRange = PhysicalRange::new(
        0x1_0000_0000,
        high_ram_gib * 0x4000_0000,
        MemoryKind::UsableRam,
    )
    .expect("high");
    let acpi_reclaim: PhysicalRange = PhysicalRange::new(
        ACPI_RECLAIM_BASE,
        ACPI_RECLAIM_SIZE,
        MemoryKind::AcpiReclaim,
    )
    .expect("acpi");
    let mmio_win32_nvme: PciApertureWindow = PciApertureWindow {
        base: 0xD000_0000,
        length: 0x0200_0000,
        space: MemorySpaceKind::Mem32,
    };
    let nvme_bar0: DeviceBar = DeviceBar {
        base: 0xD000_0000,
        length: 0x0000_4000,
        space: MemorySpaceKind::Mem32,
    };

    let mut pci_roots: Vec<PciRootBridge> = vec![PciRootBridge {
        segment: 0,
        start_bus: 1,
        end_bus: 1,
        acpi_uid: 1,
        ecam_base_bus0: 0xE000_0000,
        osc_granted_control_mask: 0x15,
        mmio_windows: vec![mmio_win32_nvme],
    }];
    let mut devices: Vec<PciLease> = vec![PciLease {
        segment: 0,
        bus: 1,
        devfn: 0,
        iommu_group: 1,
        class_code: Some(0x010802), // NVMe mass storage controller
        bars: vec![nvme_bar0],
    }];
    let mut tpm: Option<Tpm2Interface> = None;
    let mut display_ring: Option<DisplayRingLayout> = None;
    let mut graphics: Option<GraphicsInfoHob> = None;

    if win11_peripherals {
        pci_roots.push(PciRootBridge {
            segment: 0,
            start_bus: 2,
            end_bus: 2,
            acpi_uid: 2,
            ecam_base_bus0: 0xE000_0000,
            osc_granted_control_mask: 0x15,
            mmio_windows: vec![PciApertureWindow {
                base: 0xD200_0000,
                length: 0x0200_0000,
                space: MemorySpaceKind::Mem32,
            }],
        });
        pci_roots.push(PciRootBridge {
            segment: 0,
            start_bus: 3,
            end_bus: 3,
            acpi_uid: 3,
            ecam_base_bus0: 0xE000_0000,
            osc_granted_control_mask: 0x15,
            mmio_windows: vec![PciApertureWindow {
                base: 0xD400_0000,
                length: 0x0200_0000,
                space: MemorySpaceKind::Mem32,
            }],
        });
        devices.push(PciLease {
            segment: 0,
            bus: 2,
            devfn: 0,
            iommu_group: 2,
            class_code: Some(0x038000), // Display controller (bochs-display)
            bars: vec![
                DeviceBar {
                    base: 0xD200_0000,
                    length: 0x0100_0000, // 16 MiB linear framebuffer
                    space: MemorySpaceKind::Mem32,
                },
                DeviceBar {
                    base: 0xD300_0000,
                    length: 0x0000_1000, // 4 KiB DISPI MMIO regs
                    space: MemorySpaceKind::Mem32,
                },
            ],
        });
        devices.push(PciLease {
            segment: 0,
            bus: 3,
            devfn: 0,
            iommu_group: 3,
            class_code: Some(0x0C0330), // xHCI USB 3.0 controller
            bars: vec![DeviceBar {
                base: 0xD400_0000,
                length: 0x0000_4000,
                space: MemorySpaceKind::Mem32,
            }],
        });
        if !no_tpm {
            tpm = Some(Tpm2Interface {
                control_area_address: 0xFED4_0040,
                start_method: 7, // CRB
                mmio_base: 0xFED4_0000,
                mmio_length: 0x5000,
            });
        }
        display_ring = Some(DisplayRingLayout {
            base: DISPLAY_RING_BASE,
            slot_count: 2,
            slot_capacity: 0x0001_0000,
        });
        graphics = Some(GraphicsInfoHob {
            framebuffer_base: 0xD200_0000,
            framebuffer_size: 1024 * 768 * 4,
            width: 1024,
            height: 768,
            pixels_per_scanline: 1024,
            display_bdf: (0, 2, 0),
        });
    }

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
        ram: vec![low_16m_ram, low_4g_ram, high_ram],
        low_memory: vec![low_trampoline],
        acpi_reclaim,
        pci_roots,
        devices,
        dma_ranges: vec![low_16m_ram, low_4g_ram, high_ram],
        timer: TimerPolicy::default(),
        tpm,
        private_memory: Some(PrivateMemoryLayout {
            epoch: PARTITION_EPOCH,
            clock: Some(ClockMemoryLayout {
                acpi_snapshot_phys: CLOCK_ACPI_SNAP,
                acpi_mailbox_phys: CLOCK_ACPI_MBOX,
                uefi_snapshot_phys: CLOCK_UEFI_SNAP,
                uefi_mailbox_phys: CLOCK_UEFI_MBOX,
            }),
            display: display_ring,
            reset_mailbox_phys: Some(RESET_MBOX_PHYS),
            nvram_store_phys: nvram_file.as_ref().map(|_| NVRAM_STORE_PHYS),
            smbios3_table_phys: Some(SMBIOS_TABLE_PHYS),
            phantom_ioapic_phys: win11_peripherals.then_some(PHANTOM_IOAPIC_PHYS),
        }),
        direct_physical_msi: true,
    }
    .build()
    .expect("build PartitionPlan");

    let hob_layout: HobLayoutConfig = HobLayoutConfig {
        hob_pool: PhysicalRange::new(HOB_POOL_BASE, HOB_POOL_SIZE, MemoryKind::UsableRam)
            .expect("hob_pool"),
        fv_placements: vec![
            FirmwareVolumePlacement::new("uefi_fv", UEFI_FV_BASE),
            FirmwareVolumePlacement::new("bds_fv", BDS_FV_BASE),
        ],
        stack_region: PhysicalRange::new(STACK_BASE, STACK_SIZE, MemoryKind::UsableRam)
            .expect("stack"),
        page_table_region: PhysicalRange::new(PAGE_TABLE_BASE, 0x0001_0000, MemoryKind::UsableRam)
            .expect("pt"),
        cpu_phys_address_bits: 39,
        profile: FirmwareProfile {
            cpu_supports_1g_pages: true,
            patched_multi_root_segment_info: true,
            clock_provider_wired: true,
            ..FirmwareProfile::default()
        },
        graphics,
    };

    let staged: StagedPartitionArtifacts =
        stage_partition_artifacts(&plan, &elf_bytes, &hob_layout)
            .expect("stage_partition_artifacts");

    let mut blobs: Vec<(u64, String)> = Vec::new();

    // 1. ELF PT_LOAD segments (exact memory footprint including zeroed BSS)
    for (idx, seg) in staged.elf().segments.iter().enumerate() {
        let mut buf: Vec<u8> = vec![0u8; seg.mem_size as usize];
        let src_start: usize = seg.file_offset as usize;
        let src_end: usize = src_start + (seg.file_size as usize);
        buf[..seg.file_size as usize].copy_from_slice(&elf_bytes[src_start..src_end]);
        let fname: String = format!("elf_seg_{idx}.bin");
        fs::write(out_dir.join(&fname), &buf).expect("write elf seg");
        blobs.push((seg.phys_addr, fname));
    }

    // 2. Embedded firmware volumes (`uefi_fv`, `bds_fv`)
    for (fv_id, base_addr) in [("uefi_fv", UEFI_FV_BASE), ("bds_fv", BDS_FV_BASE)] {
        let fv = staged
            .elf()
            .find_fv(fv_id)
            .unwrap_or_else(|| panic!("missing FV {fv_id}"));
        let start: usize = fv.file_offset as usize;
        let end: usize = start + (fv.fv_length as usize);
        let fname: String = format!("{fv_id}.bin");
        fs::write(out_dir.join(&fname), &elf_bytes[start..end]).expect("write fv");
        blobs.push((base_addr, fname));
    }

    // 3. PI HOB list at HOB_POOL_BASE
    fs::write(out_dir.join("hobs.bin"), &staged.hobs().bytes).expect("write hobs.bin");
    blobs.push((HOB_POOL_BASE, String::from("hobs.bin")));

    // 4. Relocated ACPI 6.4 bundle at ACPI_RECLAIM_BASE
    let acpi: &AcpiBundle = staged.acpi();
    let mut acpi_buf: Vec<u8> = vec![0u8; ACPI_RECLAIM_SIZE as usize];
    let rsdp_rel: usize = (acpi.rsdp_phys_addr - ACPI_RECLAIM_BASE) as usize;
    acpi_buf[rsdp_rel..rsdp_rel + acpi.rsdp_bytes.len()].copy_from_slice(&acpi.rsdp_bytes);
    for t in &acpi.tables {
        let rel: usize = (t.phys_addr - ACPI_RECLAIM_BASE) as usize;
        acpi_buf[rel..rel + t.bytes.len()].copy_from_slice(&t.bytes);
    }
    fs::write(out_dir.join("acpi_reclaim.bin"), &acpi_buf).expect("write acpi_reclaim.bin");
    blobs.push((ACPI_RECLAIM_BASE, String::from("acpi_reclaim.bin")));

    // 5. 4-level identity page tables at PAGE_TABLE_BASE
    let pt_bytes: Vec<u8> = build_identity_page_tables(PAGE_TABLE_BASE);
    fs::write(out_dir.join("page_tables.bin"), &pt_bytes).expect("write page_tables.bin");
    blobs.push((PAGE_TABLE_BASE, String::from("page_tables.bin")));

    // 6. Boot parameter block at BOOT_PARAMS_BASE (read by shim64.S before jumping to _ModuleEntryPoint)
    let entry_phys: u64 = staged.elf().entry_phys;
    let stack_top_phys: u64 = STACK_BASE + STACK_SIZE;
    let mut boot_params: [u8; 32] = [0u8; 32];
    boot_params[0..8].copy_from_slice(&entry_phys.to_le_bytes());
    boot_params[8..16].copy_from_slice(&HOB_POOL_BASE.to_le_bytes());
    boot_params[16..24].copy_from_slice(&stack_top_phys.to_le_bytes());
    boot_params[24..32].copy_from_slice(&PAGE_TABLE_BASE.to_le_bytes());
    fs::write(out_dir.join("boot_params.bin"), boot_params).expect("write boot_params.bin");
    blobs.push((BOOT_PARAMS_BASE, String::from("boot_params.bin")));

    // 7. Initial SKCK v2 clock snapshot pages (ACPI + UEFI)
    let clock_snap: Vec<u8> = build_initial_clock_snapshot(PARTITION_EPOCH);
    fs::write(out_dir.join("clock_acpi_snap.bin"), &clock_snap).expect("write acpi clock snap");
    fs::write(out_dir.join("clock_uefi_snap.bin"), &clock_snap).expect("write uefi clock snap");
    blobs.push((CLOCK_ACPI_SNAP, String::from("clock_acpi_snap.bin")));
    blobs.push((CLOCK_UEFI_SNAP, String::from("clock_uefi_snap.bin")));

    // 7b. Optional pre-seeded 256 KiB authenticated EMU NVRAM store (Stage 6B)
    let nvram_phys_json: u64 = if let Some(ref nv_path) = nvram_file {
        let nv_bytes: Vec<u8> = fs::read(nv_path).expect("read nvram file");
        assert_eq!(
            nv_bytes.len() as u64,
            sidekernel_partition::NVRAM_STORE_SIZE_BYTES,
            "NVRAM file must be exactly 256 KiB (0x40000)"
        );
        fs::write(out_dir.join("nvram_store.bin"), &nv_bytes).expect("write nvram_store.bin");
        blobs.push((NVRAM_STORE_PHYS, String::from("nvram_store.bin")));
        NVRAM_STORE_PHYS
    } else {
        0u64
    };

    // 7c. Partition-scoped SMBIOS 3.0 (`_SM3_`) table region (Stage 7A)
    let smbios_identity: sidekernel_payload::SmbiosHardwareIdentity =
        sidekernel_payload::SmbiosHardwareIdentity::default_bare_metal_fallback();
    let smbios_blob: Vec<u8> =
        sidekernel_payload::build_smbios3_region(SMBIOS_TABLE_PHYS, &plan, &smbios_identity)
            .expect("build SMBIOS 3.0 region");
    sidekernel_payload::validate_smbios3_region(SMBIOS_TABLE_PHYS, &smbios_blob)
        .expect("validate SMBIOS 3.0 region");
    fs::write(out_dir.join("smbios3_table.bin"), &smbios_blob).expect("write smbios3_table.bin");
    blobs.push((SMBIOS_TABLE_PHYS, String::from("smbios3_table.bin")));

    // 7d. Zeroed 4 KiB phantom MADT Type 1 I/O APIC page for Windows 11 HAL (Stage 7C)
    let phantom_ioapic_json: u64 = if win11_peripherals {
        let zero_page: [u8; 4096] = [0u8; 4096];
        fs::write(out_dir.join("phantom_ioapic.bin"), zero_page).expect("write phantom_ioapic.bin");
        blobs.push((PHANTOM_IOAPIC_PHYS, String::from("phantom_ioapic.bin")));
        PHANTOM_IOAPIC_PHYS
    } else {
        0u64
    };

    // 8. Emit JSON manifest for QEMU harnesses
    let mut json: String = String::from("{\n");
    json.push_str(&format!("  \"entry_phys\": {entry_phys},\n"));
    json.push_str(&format!("  \"hob_phys\": {HOB_POOL_BASE},\n"));
    json.push_str(&format!("  \"stack_top_phys\": {stack_top_phys},\n"));
    json.push_str(&format!("  \"cr3_phys\": {PAGE_TABLE_BASE},\n"));
    json.push_str(&format!("  \"boot_params_phys\": {BOOT_PARAMS_BASE},\n"));
    json.push_str(&format!("  \"clock_acpi_snap_phys\": {CLOCK_ACPI_SNAP},\n"));
    json.push_str(&format!("  \"clock_acpi_mbox_phys\": {CLOCK_ACPI_MBOX},\n"));
    json.push_str(&format!("  \"clock_uefi_snap_phys\": {CLOCK_UEFI_SNAP},\n"));
    json.push_str(&format!("  \"clock_uefi_mbox_phys\": {CLOCK_UEFI_MBOX},\n"));
    json.push_str(&format!("  \"reset_mailbox_phys\": {RESET_MBOX_PHYS},\n"));
    json.push_str(&format!("  \"nvram_store_phys\": {nvram_phys_json},\n"));
    json.push_str(&format!("  \"smbios3_table_phys\": {SMBIOS_TABLE_PHYS},\n"));
    json.push_str(&format!(
        "  \"phantom_ioapic_phys\": {phantom_ioapic_json},\n"
    ));
    json.push_str(&format!("  \"display_ring_phys\": {DISPLAY_RING_BASE},\n"));
    json.push_str(&format!(
        "  \"oracle_result_phys\": {ORACLE_RESULT_BASE},\n"
    ));
    json.push_str(&format!("  \"partition_epoch\": {PARTITION_EPOCH},\n"));
    json.push_str("  \"blobs\": [\n");
    for (i, (addr, fname)) in blobs.iter().enumerate() {
        let comma: &str = if i + 1 < blobs.len() { "," } else { "" };
        json.push_str(&format!(
            "    {{\"addr\": {addr}, \"file\": \"{fname}\"}}{comma}\n"
        ));
    }
    json.push_str("  ]\n}\n");
    fs::write(out_dir.join("stage_manifest.json"), json.as_bytes()).expect("write manifest");

    println!(
        "[OK] Staged Stage 2 QEMU artifacts in {}: entry={:#x}, workspace=[{:#x}..{:#x}), {} blobs",
        out_dir.display(),
        entry_phys,
        staged.hobs().selected_workspace.base,
        staged.hobs().selected_workspace.end_exclusive(),
        blobs.len()
    );
}
