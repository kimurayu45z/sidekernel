//! Offline verification that `sidekernel-payload` parses a real Docker-built `SideKernelPayload.elf`,
//! builds a complete PI 1.10 Universal Payload HOB list, and round-trip decodes it cleanly.
//!
//! Usage:
//!   cargo run -p sidekernel-payload --example verify_real_elf -- <path/to/SideKernelPayload.elf>

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use sidekernel_acpi::{AcpiBundle, build_acpi_bundle};
use sidekernel_partition::{
    ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, PartitionCpu, PartitionPlan,
    PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
    PrivateMemoryLayout, TimerPolicy,
};
use sidekernel_payload::{
    DecodedHobSummary, FirmwareProfile, FirmwareVolumePlacement, HobLayoutConfig, HobList,
    ValidatedElfPayload, build_universal_payload_hobs, decode_edk2_hob_list,
    validate_elf64_payload,
};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: {} <SideKernelPayload.elf>", args[0]);
        std::process::exit(2);
    }
    let elf_path: PathBuf = PathBuf::from(&args[1]);
    let elf_bytes: Vec<u8> = fs::read(&elf_path).expect("read SideKernelPayload.elf");

    // Partition RAM at 0x4000_0000..0x8000_0000 (1 GiB .. 2 GiB, covering 0x4000_0000 ELF load base)
    // plus 4 GiB above 4 GiB, plus AP trampoline below 1 MiB.
    let low_trampoline: PhysicalRange =
        PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam).expect("low");
    let low_4g_ram: PhysicalRange =
        PhysicalRange::new(0x4000_0000, 0x3E00_0000, MemoryKind::UsableRam).expect("low ram");
    let high_ram: PhysicalRange =
        PhysicalRange::new(0x1_0000_0000, 0x1_0000_0000, MemoryKind::UsableRam).expect("high ram");
    let acpi_reclaim: PhysicalRange =
        PhysicalRange::new(0x7F00_0000, 0x0008_0000, MemoryKind::AcpiReclaim).expect("acpi");
    let win32: PciApertureWindow = PciApertureWindow {
        space: MemorySpaceKind::Mem32,
        base: 0xD000_0000,
        length: 0x0200_0000,
    };
    let fb_bar: DeviceBar = DeviceBar {
        base: 0xD000_0000,
        length: 0x0100_0000,
        space: MemorySpaceKind::Mem32,
    };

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
        ram: vec![low_4g_ram, high_ram],
        low_memory: vec![low_trampoline],
        acpi_reclaim,
        pci_roots: vec![PciRootBridge {
            segment: 0,
            start_bus: 3,
            end_bus: 3,
            acpi_uid: 3,
            ecam_base_bus0: 0xE000_0000,
            osc_granted_control_mask: 0x15,
            mmio_windows: vec![win32],
        }],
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
    .expect("plan");

    let acpi: AcpiBundle = build_acpi_bundle(&plan).expect("acpi");
    let validated: ValidatedElfPayload =
        validate_elf64_payload(&elf_bytes, &plan).expect("validate_elf64_payload");
    println!(
        "[OK] validate_elf64_payload: entry={:#x}, segments={}, fvs={}, has_upld_info={}",
        validated.entry_phys,
        validated.segments.len(),
        validated.firmware_volumes.len(),
        validated.has_upld_info
    );
    for (i, seg) in validated.segments.iter().enumerate() {
        println!(
            "  PT_LOAD[{i}]: phys={:#x} file_sz={:#x} mem_sz={:#x} flags={:#x}",
            seg.phys_addr, seg.file_size, seg.mem_size, seg.flags
        );
    }
    for fv in &validated.firmware_volumes {
        println!(
            "  FV '{}': file_off={:#x} len={:#x} hdr_len={:#x} align={:#x}",
            fv.identifier_str(),
            fv.file_offset,
            fv.fv_length,
            fv.header_length,
            fv.required_alignment
        );
    }

    let layout: HobLayoutConfig = HobLayoutConfig {
        hob_pool: PhysicalRange::new(0x4400_0000, 0x0004_0000, MemoryKind::UsableRam)
            .expect("hob_pool"),
        fv_placements: vec![
            FirmwareVolumePlacement::new("uefi_fv", 0x4100_0000),
            FirmwareVolumePlacement::new("bds_fv", 0x4200_0000),
        ],
        stack_region: PhysicalRange::new(0x4020_0000, 0x0001_0000, MemoryKind::UsableRam)
            .expect("stack"),
        page_table_region: PhysicalRange::new(0x4010_0000, 0x0001_0000, MemoryKind::UsableRam)
            .expect("pt"),
        cpu_phys_address_bits: 39,
        profile: FirmwareProfile {
            cpu_supports_1g_pages: true,
            patched_multi_root_segment_info: true,
            clock_provider_wired: true,
            ..FirmwareProfile::default()
        },
        graphics: None,
    };

    let hobs: HobList =
        build_universal_payload_hobs(&plan, &acpi, &validated, &layout).expect("hobs");
    let decoded: DecodedHobSummary = decode_edk2_hob_list(&hobs).expect("decode_edk2_hob_list");
    println!(
        "[OK] HOB round-trip: {} bytes, {} extra_data FVs, workspace=[{:#x}..{:#x}), {} occupied ranges",
        hobs.bytes.len(),
        decoded.extra_data.len(),
        hobs.selected_workspace.base,
        hobs.selected_workspace.end_exclusive(),
        decoded.occupied_ranges.len()
    );
}
