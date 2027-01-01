//! High-level ACPI bundle builder placing all tables into `PartitionPlan::acpi_reclaim`.

use sidekernel_partition::PartitionPlan;
use thiserror::Error;

use crate::aml::build_dsdt;
use crate::fadt::build_fadt;
use crate::madt::build_madt;
use crate::mcfg::build_mcfg;
use crate::rsdp::{RSDP_V2_LEN, build_rsdp, verify_rsdp};
use crate::sdt::{build_xsdt, verify_acpi_checksum};
use crate::tpm2::build_tpm2;
use crate::wsmt::build_wsmt;

/// Errors produced during ACPI table generation or verification.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AcpiError {
    /// Plan violated an ACPI 6.4 or Windows compatibility rule.
    #[error("ACPI validation error: {0}")]
    Validation(String),

    /// AML or binary encoding overflow.
    #[error("ACPI encoding error: {0}")]
    Encoding(String),

    /// Generated tables exceeded the allocated `acpi_reclaim` region.
    #[error("ACPI tables require {required} bytes but acpi_reclaim has only {available} bytes")]
    InsufficientAcpiReclaim {
        /// Bytes required.
        required: u64,
        /// Bytes available.
        available: u64,
    },
}

/// A single serialized ACPI table placed at a 16-byte-aligned physical address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlacedTable {
    /// 4-byte ASCII signature (e.g. `"DSDT"`, `"FACP"`, `"APIC"`, `"MCFG"`, `"TPM2"`, `"XSDT"`).
    pub signature: [u8; 4],
    /// Assigned physical address inside `acpi_reclaim`.
    pub phys_addr: u64,
    /// Exact serialized table bytes (with valid checksum).
    pub bytes: Vec<u8>,
}

/// Complete, physically relocated ACPI 6.4 table set ready to copy into `acpi_reclaim`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcpiBundle {
    /// Physical address where the 36-byte RSDP resides.
    pub rsdp_phys_addr: u64,
    /// Exact 36-byte RSDP v2 payload.
    pub rsdp_bytes: [u8; RSDP_V2_LEN],
    /// Physical address of the XSDT.
    pub xsdt_phys_addr: u64,
    /// All placed SDTs (`DSDT`, `FACP`, `APIC`, `MCFG`, optional `TPM2`, `XSDT`).
    pub tables: Vec<PlacedTable>,
    /// Total contiguous bytes consumed from `acpi_reclaim.base`.
    pub total_bytes_used: u64,
}

impl AcpiBundle {
    /// Looks up a placed table by its 4-byte ASCII signature.
    pub fn find_table(&self, sig: &[u8; 4]) -> Option<&PlacedTable> {
        self.tables
            .iter()
            .find(|t: &&PlacedTable| &t.signature == sig)
    }

    /// Verifies RSDP and every placed SDT checksum independently.
    pub fn verify_all_checksums(&self) -> bool {
        if !verify_rsdp(&self.rsdp_bytes) {
            return false;
        }
        self.tables
            .iter()
            .all(|t: &PlacedTable| verify_acpi_checksum(&t.bytes))
    }
}

fn align_up_16(addr: u64) -> Result<u64, AcpiError> {
    addr.checked_add(15)
        .map(|v: u64| v & !15u64)
        .ok_or_else(|| AcpiError::Encoding(String::from("ACPI placement address overflow")))
}

/// Generates and lays out all partitioned ACPI 6.4 tables inside `plan.acpi_reclaim`.
pub fn build_acpi_bundle(plan: &PartitionPlan) -> Result<AcpiBundle, AcpiError> {
    plan.validate()
        .map_err(|e| AcpiError::Validation(e.to_string()))?;

    let base: u64 = plan.acpi_reclaim.base;
    let limit: u64 = plan
        .acpi_reclaim
        .checked_end_exclusive()
        .ok_or_else(|| AcpiError::Validation(String::from("invalid acpi_reclaim bounds")))?;
    let mut cursor: u64 = align_up_16(base)?;

    let place_table = |cursor: &mut u64, len: usize| -> Result<u64, AcpiError> {
        let addr: u64 = *cursor;
        let next: u64 = addr
            .checked_add(len as u64)
            .ok_or_else(|| AcpiError::Encoding(String::from("ACPI placement cursor overflow")))?;
        *cursor = align_up_16(next)?;
        Ok(addr)
    };

    let rsdp_phys_addr: u64 = place_table(&mut cursor, RSDP_V2_LEN)?;

    let mut tables: Vec<PlacedTable> = Vec::<PlacedTable>::new();
    let mut xsdt_entries: Vec<u64> = Vec::<u64>::new();

    // 1. DSDT (referenced by FADT, NOT listed in XSDT).
    let dsdt_bytes: Vec<u8> = build_dsdt(plan)?;
    let dsdt_phys: u64 = place_table(&mut cursor, dsdt_bytes.len())?;
    tables.push(PlacedTable {
        signature: *b"DSDT",
        phys_addr: dsdt_phys,
        bytes: dsdt_bytes,
    });

    // 2. FADT (`FACP`).
    let reset_mailbox_phys: Option<u64> = plan.private_memory.and_then(|pm| pm.reset_mailbox_phys);
    let fadt_bytes: Vec<u8> = build_fadt(dsdt_phys, plan.timer, reset_mailbox_phys)?;
    let fadt_phys: u64 = place_table(&mut cursor, fadt_bytes.len())?;
    xsdt_entries.push(fadt_phys);
    tables.push(PlacedTable {
        signature: *b"FACP",
        phys_addr: fadt_phys,
        bytes: fadt_bytes,
    });

    // 3. MADT (`APIC`).
    let phantom_ioapic_u32: Option<u32> =
        match plan.private_memory.and_then(|pm| pm.phantom_ioapic_phys) {
            Some(phys) => Some(u32::try_from(phys).map_err(|_| {
                AcpiError::Validation(format!(
                    "phantom IOAPIC physical address {phys:#x} exceeds 32-bit MADT Type 1 field"
                ))
            })?),
            None => None,
        };
    let madt_bytes: Vec<u8> = build_madt(&plan.cpus, plan.direct_physical_msi, phantom_ioapic_u32)?;
    let madt_phys: u64 = place_table(&mut cursor, madt_bytes.len())?;
    xsdt_entries.push(madt_phys);
    tables.push(PlacedTable {
        signature: *b"APIC",
        phys_addr: madt_phys,
        bytes: madt_bytes,
    });

    // 4. MCFG.
    if !plan.pci_roots.is_empty() {
        let mcfg_bytes: Vec<u8> = build_mcfg(&plan.pci_roots)?;
        let mcfg_phys: u64 = place_table(&mut cursor, mcfg_bytes.len())?;
        xsdt_entries.push(mcfg_phys);
        tables.push(PlacedTable {
            signature: *b"MCFG",
            phys_addr: mcfg_phys,
            bytes: mcfg_bytes,
        });
    }

    // 5. Optional TPM2.
    if let Some(tpm) = plan.tpm {
        let tpm2_bytes: Vec<u8> = build_tpm2(tpm)?;
        let tpm2_phys: u64 = place_table(&mut cursor, tpm2_bytes.len())?;
        xsdt_entries.push(tpm2_phys);
        tables.push(PlacedTable {
            signature: *b"TPM2",
            phys_addr: tpm2_phys,
            bytes: tpm2_bytes,
        });
    }

    // 5b. WSMT (Windows SMM Security Mitigations Table, rev 1, 40 bytes, R41-P2-01).
    let wsmt_bytes: Vec<u8> = build_wsmt()?;
    let wsmt_phys: u64 = place_table(&mut cursor, wsmt_bytes.len())?;
    xsdt_entries.push(wsmt_phys);
    tables.push(PlacedTable {
        signature: *b"WSMT",
        phys_addr: wsmt_phys,
        bytes: wsmt_bytes,
    });

    // 6. XSDT.
    let xsdt_bytes: Vec<u8> = build_xsdt(&xsdt_entries)?;
    let xsdt_phys_addr: u64 = place_table(&mut cursor, xsdt_bytes.len())?;
    tables.push(PlacedTable {
        signature: *b"XSDT",
        phys_addr: xsdt_phys_addr,
        bytes: xsdt_bytes,
    });

    let total_bytes_used: u64 = cursor
        .checked_sub(base)
        .ok_or_else(|| AcpiError::Encoding(String::from("ACPI cursor underflow")))?;
    if cursor > limit {
        return Err(AcpiError::InsufficientAcpiReclaim {
            required: total_bytes_used,
            available: plan.acpi_reclaim.length,
        });
    }

    let rsdp_bytes: [u8; RSDP_V2_LEN] = build_rsdp(xsdt_phys_addr);

    Ok(AcpiBundle {
        rsdp_phys_addr,
        rsdp_bytes,
        xsdt_phys_addr,
        tables,
        total_bytes_used,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use sidekernel_partition::{
        ClockMemoryLayout, DeviceBar, DisplayRingLayout, MemoryKind, MemorySpaceKind, PartitionCpu,
        PartitionPlanBuilder, PciApertureWindow, PciLease, PciRootBridge, PhysicalRange,
        PrivateMemoryLayout, TimerPolicy, Tpm2Interface,
    };

    use super::*;
    use crate::aml::{
        PCI_OSC_UUID_BYTES, PCIE_NATIVE_CONTROL_MASK, encode_eisa_id, encode_pci_osc_method,
        encode_pci_root_crs_bytes, encode_pkg_length, encode_skfb_device, encode_tad_device_v2,
    };
    use crate::fadt::{
        FADT_FLAG_RESET_REG_SUP, FADT_FLAGS_HW_REDUCED, FADT_LEN, FADT_P_LVL2_LAT_UNSUPPORTED,
        FADT_P_LVL3_LAT_UNSUPPORTED, FADT_RESET_DOORBELL_OFFSET, FADT_RESET_DOORBELL_VALUE,
        FADT_SLEEP_CONTROL_OFFSET, FADT_SLEEP_STATUS_OFFSET,
    };
    use crate::wsmt::{WSMT_LEN, WSMT_PROTECTION_FLAGS_ALL};

    fn sample_plan(with_tpm: bool) -> PartitionPlan {
        let ram_high: PhysicalRange =
            PhysicalRange::new(0x1_0000_0000, 0x4_0000_0000, MemoryKind::UsableRam).expect("ram");
        let low_mem: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let acpi: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");

        let gpu_win32: PciApertureWindow = PciApertureWindow {
            base: 0xD000_0000,
            length: 0x0100_0000,
            space: MemorySpaceKind::Mem32,
        };
        let gpu_win64: PciApertureWindow = PciApertureWindow {
            base: 0x40_0000_0000,
            length: 0x02_0000_0000,
            space: MemorySpaceKind::PrefetchMem64,
        };
        let nvme_win32: PciApertureWindow = PciApertureWindow {
            base: 0xD200_0000,
            length: 0x0001_0000,
            space: MemorySpaceKind::Mem32,
        };

        PartitionPlanBuilder {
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
                    linux_cpu_id: 12,
                    apic_id: 12,
                    acpi_uid: 1,
                    package_id: 0,
                    core_id: 6,
                },
                PartitionCpu {
                    linux_cpu_id: 18,
                    apic_id: 18,
                    acpi_uid: 2,
                    package_id: 0,
                    core_id: 9,
                },
            ],
            host_core_thread_counts: HashMap::<(u32, u32), u32>::new(),
            ram: vec![ram_high],
            low_memory: vec![low_mem],
            acpi_reclaim: acpi,
            pci_roots: vec![
                PciRootBridge {
                    segment: 0,
                    start_bus: 3,
                    end_bus: 3,
                    acpi_uid: 3,
                    ecam_base_bus0: 0xE000_0000,
                    osc_granted_control_mask: PCIE_NATIVE_CONTROL_MASK,
                    mmio_windows: vec![gpu_win32, gpu_win64],
                },
                PciRootBridge {
                    segment: 0,
                    start_bus: 8,
                    end_bus: 8,
                    acpi_uid: 8,
                    ecam_base_bus0: 0xE000_0000,
                    osc_granted_control_mask: 0x00,
                    mmio_windows: vec![nvme_win32],
                },
            ],
            devices: vec![
                PciLease {
                    segment: 0,
                    bus: 3,
                    devfn: 0,
                    iommu_group: 18,
                    class_code: Some(0x030000),
                    bars: vec![
                        DeviceBar {
                            base: 0xD000_0000,
                            length: 0x0100_0000,
                            space: MemorySpaceKind::Mem32,
                        },
                        DeviceBar {
                            base: 0x40_0000_0000,
                            length: 0x02_0000_0000,
                            space: MemorySpaceKind::PrefetchMem64,
                        },
                    ],
                },
                PciLease {
                    segment: 0,
                    bus: 8,
                    devfn: 0,
                    iommu_group: 22,
                    class_code: Some(0x010802),
                    bars: vec![DeviceBar {
                        base: 0xD200_0000,
                        length: 0x0001_0000,
                        space: MemorySpaceKind::Mem32,
                    }],
                },
            ],
            dma_ranges: vec![ram_high],
            timer: TimerPolicy::default(),
            tpm: if with_tpm {
                Some(Tpm2Interface {
                    control_area_address: 0xFED4_0040,
                    start_method: 7,
                    mmio_base: 0xFED4_0000,
                    mmio_length: 0x5000,
                })
            } else {
                None
            },
            private_memory: Some(PrivateMemoryLayout {
                epoch: 1,
                clock: Some(ClockMemoryLayout {
                    acpi_snapshot_phys: 0x7F10_0000,
                    acpi_mailbox_phys: 0x7F10_1000,
                    uefi_snapshot_phys: 0x7F10_2000,
                    uefi_mailbox_phys: 0x7F10_3000,
                }),
                display: Some(DisplayRingLayout {
                    base: 0x6_0000_0000,
                    slot_count: 3,
                    slot_capacity: 0x0100_0000,
                }),
                reset_mailbox_phys: None,
                nvram_store_phys: None,
                smbios3_table_phys: None,
                phantom_ioapic_phys: None,
            }),
            direct_physical_msi: true,
        }
        .build()
        .expect("valid plan")
    }

    #[test]
    fn generates_valid_acpi_bundle_with_exact_headers_and_checksums() {
        let plan: PartitionPlan = sample_plan(true);
        let bundle: AcpiBundle = build_acpi_bundle(&plan).expect("acpi bundle");
        assert!(bundle.verify_all_checksums());

        let fadt: &PlacedTable = bundle.find_table(b"FACP").expect("FADT present");
        assert_eq!(fadt.bytes.len(), FADT_LEN);
        assert_eq!(fadt.bytes[8], 6);
        assert_eq!(fadt.bytes[131], 4);
        assert_eq!(
            u16::from_le_bytes([fadt.bytes[96], fadt.bytes[97]]),
            FADT_P_LVL2_LAT_UNSUPPORTED
        );
        assert_eq!(
            u16::from_le_bytes([fadt.bytes[98], fadt.bytes[99]]),
            FADT_P_LVL3_LAT_UNSUPPORTED
        );
        assert_eq!(
            u16::from_le_bytes([fadt.bytes[109], fadt.bytes[110]]),
            0x0034
        );
        assert_eq!(
            u32::from_le_bytes([
                fadt.bytes[112],
                fadt.bytes[113],
                fadt.bytes[114],
                fadt.bytes[115]
            ]),
            FADT_FLAGS_HW_REDUCED
        );

        let madt: &PlacedTable = bundle.find_table(b"APIC").expect("MADT present");
        assert_eq!(madt.bytes.len(), 44 + 3 * 8);
        assert_eq!(&madt.bytes[44..52], &[0x00, 0x08, 0x00, 10, 1, 0, 0, 0]);
        assert_eq!(&madt.bytes[52..60], &[0x00, 0x08, 0x01, 12, 1, 0, 0, 0]);
        assert_eq!(&madt.bytes[60..68], &[0x00, 0x08, 0x02, 18, 1, 0, 0, 0]);

        let mcfg: &PlacedTable = bundle.find_table(b"MCFG").expect("MCFG present");
        assert_eq!(mcfg.bytes.len(), 44 + 2 * 16);
        assert_eq!(mcfg.bytes[44 + 10], 3);
        assert_eq!(mcfg.bytes[44 + 11], 3);
        assert_eq!(mcfg.bytes[44 + 16 + 10], 8);
        assert_eq!(mcfg.bytes[44 + 16 + 11], 8);

        let wsmt: &PlacedTable = bundle.find_table(b"WSMT").expect("WSMT present");
        assert_eq!(wsmt.bytes.len(), WSMT_LEN);
        assert_eq!(
            u32::from_le_bytes([
                wsmt.bytes[36],
                wsmt.bytes[37],
                wsmt.bytes[38],
                wsmt.bytes[39]
            ]),
            WSMT_PROTECTION_FLAGS_ALL
        );

        let mut corrupted: AcpiBundle = bundle.clone();
        corrupted.tables[0].bytes[12] ^= 0x01;
        assert!(!corrupted.verify_all_checksums());

        // R41-P0-04: Verify SystemMemory FADT RESET_REG / SLEEP_CONTROL_REG / SLEEP_STATUS_REG
        // and root-scope DSDT `\_S5_` package when `reset_mailbox_phys` is populated.
        let mut reset_plan: PartitionPlan = sample_plan(true);
        let mut pm: PrivateMemoryLayout = reset_plan.private_memory.expect("pm");
        let rst_phys: u64 = 0x7F10_4000;
        pm.reset_mailbox_phys = Some(rst_phys);
        reset_plan.private_memory = Some(pm);
        let reset_bundle: AcpiBundle = build_acpi_bundle(&reset_plan).expect("reset acpi bundle");
        assert!(reset_bundle.verify_all_checksums());
        let rfadt: &PlacedTable = reset_bundle.find_table(b"FACP").expect("FADT");
        assert_eq!(
            u32::from_le_bytes([
                rfadt.bytes[112],
                rfadt.bytes[113],
                rfadt.bytes[114],
                rfadt.bytes[115]
            ]),
            FADT_FLAGS_HW_REDUCED | FADT_FLAG_RESET_REG_SUP
        );
        // RESET_REG GAS at 116..128: SystemMemory (0), 8-bit, AccessSize=1, Address=rst+0x40
        assert_eq!(&rfadt.bytes[116..120], &[0x00, 8, 0, 1]);
        assert_eq!(
            u64::from_le_bytes(rfadt.bytes[120..128].try_into().expect("8B")),
            rst_phys + FADT_RESET_DOORBELL_OFFSET
        );
        assert_eq!(rfadt.bytes[128], FADT_RESET_DOORBELL_VALUE);
        // SLEEP_CONTROL_REG at 244..256 and SLEEP_STATUS_REG at 256..268
        assert_eq!(&rfadt.bytes[244..248], &[0x00, 8, 0, 1]);
        assert_eq!(
            u64::from_le_bytes(rfadt.bytes[248..256].try_into().expect("8B")),
            rst_phys + FADT_SLEEP_CONTROL_OFFSET
        );
        assert_eq!(&rfadt.bytes[256..260], &[0x00, 8, 0, 1]);
        assert_eq!(
            u64::from_le_bytes(rfadt.bytes[260..268].try_into().expect("8B")),
            rst_phys + FADT_SLEEP_STATUS_OFFSET
        );
        let rdsdt: &PlacedTable = reset_bundle.find_table(b"DSDT").expect("DSDT");
        assert!(rdsdt.bytes.windows(14).any(|w: &[u8]| w
            == [
                0x08, b'_', b'S', b'5', b'_', 0x12, 0x08, 0x04, 0x0A, 0x05, 0x0A, 0x05, 0x00, 0x00
            ]));
    }

    #[test]
    fn pci_crs_matches_exact_90_byte_spec_encoding() {
        let root: PciRootBridge = PciRootBridge {
            segment: 0,
            start_bus: 3,
            end_bus: 3,
            acpi_uid: 3,
            ecam_base_bus0: 0xE000_0000,
            osc_granted_control_mask: PCIE_NATIVE_CONTROL_MASK,
            mmio_windows: vec![
                PciApertureWindow {
                    base: 0xD000_0000,
                    length: 0x0100_0000,
                    space: MemorySpaceKind::Mem32,
                },
                PciApertureWindow {
                    base: 0x40_0000_0000,
                    length: 0x02_0000_0000,
                    space: MemorySpaceKind::PrefetchMem64,
                },
            ],
        };
        let encoded: Vec<u8> = encode_pci_root_crs_bytes(&root).expect("crs");
        let expected: [u8; 90] = [
            0x88, 0x0D, 0x00, 0x02, 0x0C, 0x00, 0x00, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00, 0x00,
            0x01, 0x00, 0x87, 0x17, 0x00, 0x00, 0x0C, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0xD0, 0xFF, 0xFF, 0xFF, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x41, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x02, 0x00, 0x00, 0x00, 0x79, 0x00,
        ];
        assert_eq!(encoded.as_slice(), &expected);
    }

    #[test]
    fn pkg_length_all_boundaries_and_eisa_strict_hex() {
        assert_eq!(encode_pkg_length(0).expect("0"), vec![0x01]);
        assert_eq!(encode_pkg_length(62).expect("62"), vec![0x3F]);
        assert_eq!(encode_pkg_length(63).expect("63"), vec![0x41, 0x04]);
        assert_eq!(encode_pkg_length(4093).expect("4093"), vec![0x4F, 0xFF]);
        assert_eq!(
            encode_pkg_length(4094).expect("4094"),
            vec![0x81, 0x00, 0x01]
        );
        assert_eq!(
            encode_pkg_length(0x000F_FFFC).expect("max3"),
            vec![0x8F, 0xFF, 0xFF]
        );
        assert_eq!(
            encode_pkg_length(0x000F_FFFD).expect("min4"),
            vec![0xC1, 0x00, 0x00, 0x01]
        );
        assert_eq!(
            encode_pkg_length(0x0FFF_FFFB).expect("max4"),
            vec![0xCF, 0xFF, 0xFF, 0xFF]
        );
        assert!(encode_pkg_length(0x0FFF_FFFC).is_err());
        assert!(encode_pkg_length(usize::MAX).is_err());

        assert_eq!(encode_eisa_id("PNP0A08").expect("pnp0a08"), 0x080A_D041);
        assert_eq!(encode_eisa_id("PNP0A03").expect("pnp0a03"), 0x030A_D041);
        assert_eq!(encode_eisa_id("PNP0C02").expect("pnp0c02"), 0x020C_D041);
        // Must reject leading '+' which u32::from_str_radix would otherwise accept!
        assert!(encode_eisa_id("PNP+A08").is_err());
    }

    #[test]
    fn tad_capabilities_match_namespace_methods_and_osc_bytecode_valid() {
        let tad: Vec<u8> = encode_tad_device_v2(1, 0x7F10_0000, 0x7F10_1000).expect("tad");
        assert_eq!(tad.len(), 652);
        assert!(tad.windows(8).any(|w: &[u8]| w == b"ACPI000E"));
        assert!(tad.windows(4).any(|w: &[u8]| w == b"_GCP"));
        assert!(tad.windows(4).any(|w: &[u8]| w == b"_GRT"));
        assert!(tad.windows(4).any(|w: &[u8]| w == b"_SRT"));

        let skfb: Vec<u8> = encode_skfb_device(DisplayRingLayout {
            base: 0x2_0000_0000,
            slot_count: 3,
            slot_capacity: 0x0100_0000,
        })
        .expect("skfb");
        assert_eq!(skfb.len(), 93);
        assert!(skfb.windows(8).any(|w: &[u8]| w == b"SKRN0001"));

        // Verify emitted _OSC AML bytecode header, UUID, Multiply(Arg2,4,Local1), and control mask.
        let osc: Vec<u8> = encode_pci_osc_method(PCIE_NATIVE_CONTROL_MASK).expect("osc");
        assert_eq!(osc[0], 0x14); // MethodOp
        assert!(osc.windows(4).any(|w: &[u8]| w == b"_OSC"));
        assert!(osc.windows(16).any(|w: &[u8]| w == PCI_OSC_UUID_BYTES));
        assert!(
            osc.windows(5)
                .any(|w: &[u8]| w == [0x77, 0x6A, 0x0A, 0x04, 0x61])
        );
    }

    #[test]
    fn pci_roots_same_bus_different_segments_get_unique_aml_names() {
        let ram: PhysicalRange =
            PhysicalRange::new(0x1_0000_0000, 0x2_0000_0000, MemoryKind::UsableRam).expect("ram");
        let low: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let acpi: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0010_0000, MemoryKind::AcpiReclaim).expect("acpi");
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
            pci_roots: vec![
                PciRootBridge {
                    segment: 0,
                    start_bus: 3,
                    end_bus: 3,
                    acpi_uid: 3,
                    ecam_base_bus0: 0xE000_0000,
                    osc_granted_control_mask: 0x15,
                    mmio_windows: vec![PciApertureWindow {
                        base: 0xD000_0000,
                        length: 0x0100_0000,
                        space: MemorySpaceKind::Mem32,
                    }],
                },
                PciRootBridge {
                    segment: 1,
                    start_bus: 3,
                    end_bus: 3,
                    acpi_uid: 4,
                    ecam_base_bus0: 0xF000_0000,
                    osc_granted_control_mask: 0x15,
                    mmio_windows: vec![PciApertureWindow {
                        base: 0xD100_0000,
                        length: 0x0100_0000,
                        space: MemorySpaceKind::Mem32,
                    }],
                },
            ],
            devices: Vec::<PciLease>::new(),
            dma_ranges: vec![ram],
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
        .expect("multi-segment plan");

        let bundle: AcpiBundle = build_acpi_bundle(&plan).expect("bundle");
        let dsdt: &PlacedTable = bundle.find_table(b"DSDT").expect("DSDT");
        assert!(dsdt.bytes.windows(4).any(|w: &[u8]| w == b"PC00"));
        assert!(dsdt.bytes.windows(4).any(|w: &[u8]| w == b"PC01"));
    }

    #[test]
    fn madt_emits_phantom_ioapic_type1_entry_when_configured() {
        let mut plan: PartitionPlan = sample_plan(true);
        let mut pm: PrivateMemoryLayout = plan.private_memory.expect("pm");
        pm.phantom_ioapic_phys = Some(0x7F19_0000);
        plan.private_memory = Some(pm);

        let bundle: AcpiBundle = build_acpi_bundle(&plan).expect("bundle with phantom ioapic");
        assert!(bundle.verify_all_checksums());
        let madt: &PlacedTable = bundle.find_table(b"APIC").expect("MADT present");
        assert_eq!(madt.bytes.len(), 44 + 3 * 8 + 12);
        let ioapic_entry: &[u8] = &madt.bytes[44 + 3 * 8..44 + 3 * 8 + 12];
        assert_eq!(
            ioapic_entry,
            &[
                0x01, 0x0C, 0x00, 0x00, // Type=1 (IOAPIC), Length=12, Id=0, Reserved=0
                0x00, 0x00, 0x19, 0x7F, // Address=0x7F19_0000
                0x00, 0x00, 0x00, 0x00, // GsiBase=0
            ]
        );
    }
}
