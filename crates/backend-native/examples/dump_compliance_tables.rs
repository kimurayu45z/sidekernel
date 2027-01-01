//! Dumps SideKernel's real synthesized ACPI 6.4 (`RSDP`, `XSDT`, `FACP`, `DSDT`, `APIC`, `MCFG`,
//! `TPM2`, `WSMT`) and DMTF SMBIOS 3.0 binary tables into an output directory so containerized
//! `iasl` (ACPICA), `dmidecode`, and `fwts` can audit them offline with zero host mutation.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use sidekernel_acpi::{AcpiBundle, build_acpi_bundle};
use sidekernel_partition::{
    ClockMemoryLayout, DeviceBar, MemoryKind, MemorySpaceKind, PartitionCpu, PartitionPlan,
    PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
    PrivateMemoryLayout, TimerPolicy, Tpm2Interface,
};
use sidekernel_payload::{
    SMBIOS3_ENTRY_POINT_SIZE, SMBIOS3_TABLE_OFFSET_IN_REGION, SmbiosHardwareIdentity,
    build_smbios3_region, validate_smbios3_region,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir: PathBuf = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/scratch/worktrees/agy/sidekernel-stage18c-work/tables"));
    fs::create_dir_all(&out_dir)?;

    let low_ram: PhysicalRange =
        PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)?;
    let main_ram: PhysicalRange =
        PhysicalRange::new(0x2000_0000, 0x1E00_0000, MemoryKind::UsableRam)?;
    let high_ram: PhysicalRange =
        PhysicalRange::new(0x1_0000_0000, 0x4_0000_0000, MemoryKind::UsableRam)?;
    let acpi_reclaim: PhysicalRange =
        PhysicalRange::new(0x3F00_0000, 0x0008_0000, MemoryKind::AcpiReclaim)?;

    // 5 SMT P-cores (10 logical threads) matching real i7-12700F bare-metal partition layout.
    let mut cpus: Vec<PartitionCpu> = Vec::<PartitionCpu>::new();
    let mut host_core_thread_counts: HashMap<(u32, u32), u32> = HashMap::<(u32, u32), u32>::new();
    let mut uid: u32 = 0;
    for core_id in 1u32..=5 {
        host_core_thread_counts.insert((0, core_id), 2);
        for smt in 0u32..2 {
            let cpu_id: u32 = core_id * 2 + smt;
            cpus.push(PartitionCpu {
                linux_cpu_id: cpu_id,
                apic_id: cpu_id,
                acpi_uid: uid,
                package_id: 0,
                core_id,
            });
            uid += 1;
        }
    }

    let smbios_base: u64 = 0x3F18_0000;
    let plan: PartitionPlan = PartitionPlanBuilder {
        bsp_apic_id: 2,
        cpus,
        host_core_thread_counts,
        ram: vec![main_ram, high_ram],
        low_memory: vec![low_ram],
        acpi_reclaim,
        pci_roots: vec![PciRootBridge {
            segment: 0,
            start_bus: 1,
            end_bus: 1,
            acpi_uid: 1,
            ecam_base_bus0: 0xC000_0000,
            osc_granted_control_mask: 0x15,
            mmio_windows: vec![PciApertureWindow {
                base: 0x8400_0000,
                length: 0x0400_0000,
                space: MemorySpaceKind::Mem32,
            }],
        }],
        devices: vec![PciLease {
            segment: 0,
            bus: 1,
            devfn: 0,
            iommu_group: 18,
            class_code: Some(0x030000),
            bars: vec![DeviceBar {
                base: 0x8400_0000,
                length: 0x0100_0000,
                space: MemorySpaceKind::Mem32,
            }],
        }],
        dma_ranges: vec![main_ram, high_ram],
        timer: TimerPolicy::default(),
        tpm: Some(Tpm2Interface {
            control_area_address: 0xFED4_0040,
            start_method: 7,
            mmio_base: 0xFED4_0000,
            mmio_length: 0x5000,
        }),
        private_memory: Some(PrivateMemoryLayout {
            epoch: 1,
            clock: Some(ClockMemoryLayout {
                acpi_snapshot_phys: 0x3F10_0000,
                acpi_mailbox_phys: 0x3F10_1000,
                uefi_snapshot_phys: 0x3F10_2000,
                uefi_mailbox_phys: 0x3F10_3000,
            }),
            display: None,
            reset_mailbox_phys: Some(0x3F10_4000),
            nvram_store_phys: Some(0x3F14_0000),
            smbios3_table_phys: Some(smbios_base),
            phantom_ioapic_phys: Some(0x3F19_0000),
        }),
        direct_physical_msi: true,
    }
    .build()?;

    let bundle: AcpiBundle = build_acpi_bundle(&plan)?;
    assert!(
        bundle.verify_all_checksums(),
        "ACPI checksums must be valid"
    );
    fs::write(out_dir.join("RSDP.dat"), bundle.rsdp_bytes)?;
    for tbl in &bundle.tables {
        let sig: &str = std::str::from_utf8(&tbl.signature)?;
        fs::write(out_dir.join(format!("{sig}.dat")), &tbl.bytes)?;
    }

    // Harvest real read-only host DMI/cpuinfo identity (falls back gracefully when root-only).
    let cpuinfo: String = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let identity: SmbiosHardwareIdentity = SmbiosHardwareIdentity::from_host_dmi_paths(
        Path::new("/sys/firmware/dmi/tables"),
        Path::new("/sys/class/dmi/id"),
        &cpuinfo,
    );
    let smbios_region: Vec<u8> = build_smbios3_region(smbios_base, &plan, &identity)?;
    let smbios_summary = validate_smbios3_region(smbios_base, &smbios_region)?;

    // Build a `dmidecode --from-dump` compatible binary dump (32-byte entry point slot at 0x00,
    // table immediately at 0x20 with EntryPoint.TableAddress = 0x20 and recomputed checksum!).
    let table_off: usize = SMBIOS3_TABLE_OFFSET_IN_REGION as usize;
    let table_len: usize = smbios_summary.table_size as usize;
    let mut dump: Vec<u8> = vec![0u8; 32 + table_len];
    dump[0..SMBIOS3_ENTRY_POINT_SIZE].copy_from_slice(&smbios_region[0..SMBIOS3_ENTRY_POINT_SIZE]);
    dump[16..24].copy_from_slice(&32u64.to_le_bytes());
    dump[5] = 0u8;
    let sum: u8 = dump[0..SMBIOS3_ENTRY_POINT_SIZE]
        .iter()
        .fold(0u8, |acc: u8, b: &u8| acc.wrapping_add(*b));
    dump[5] = 0u8.wrapping_sub(sum);
    dump[32..32 + table_len].copy_from_slice(&smbios_region[table_off..table_off + table_len]);
    fs::write(out_dir.join("smbios3.dump"), &dump)?;

    println!(
        "[OK] Dumped {} ACPI tables + SMBIOS 3.0 ({} bytes, board='{}', cpu='{}') to {}",
        bundle.tables.len() + 1,
        table_len,
        identity.board_product,
        identity.cpu_version,
        out_dir.display()
    );
    Ok(())
}
