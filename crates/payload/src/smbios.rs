//! Pure-Rust (`#![forbid(unsafe_code)]`) DMTF SMBIOS 3.0 (`_SM3_`) table builder,
//! host DMI sanitizer, and independent validator for SideKernel Stage 7A.
//!
//! Produces a 16 KiB (`0x4000`) physical memory region containing:
//! - Offset `0x00`: 24-byte SMBIOS 3.0 Entry Point (`_SM3_`, rev `3.0`, exact zero checksum)
//! - Offset `0x40`: Partition-scoped SMBIOS 3.0 Structure Table containing Types
//!   `0` (BIOS), `1` (System), `2` (Baseboard), `3` (Chassis), `4` (Processor, core/thread
//!   counts scoped to `PartitionPlan::cpus`), `16` (Physical Memory Array), `17` (Memory Device,
//!   size scoped to `PartitionPlan::ram_ranges`), `19` (Memory Array Mapped Address),
//!   `32` (System Boot Information), and `127` (End-of-Table).
//!
//! Consumed natively by EDK II `MdeModulePkg/Universal/SmbiosDxe/SmbiosDxe.inf` via
//! `gUniversalPayloadSmbios3TableGuid` (`UNIVERSAL_PAYLOAD_SMBIOS_TABLE`, Revision `1`)
//! with zero port I/O or MSR accesses.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use sidekernel_partition::{MemoryKind, PartitionPlan, SMBIOS_TABLE_SIZE_BYTES};

use crate::elf::PayloadError;

/// `gUniversalPayloadSmbios3TableGuid` (`92b7896c-3362-46ce-99b3-4f5e3c34eb42`).
pub const GUID_UNIVERSAL_PAYLOAD_SMBIOS3_TABLE: [u8; 16] = [
    0x6C, 0x89, 0xB7, 0x92, 0x62, 0x33, 0xCE, 0x46, 0x99, 0xB3, 0x4F, 0x5E, 0x3C, 0x34, 0xEB, 0x42,
];

/// `UNIVERSAL_PAYLOAD_SMBIOS_TABLE_REVISION` (`1`) from EDK II `UniversalPayload/SmbiosTable.h`.
pub const UNIVERSAL_PAYLOAD_SMBIOS_TABLE_REVISION: u8 = 1;
/// Exact byte size of `UNIVERSAL_PAYLOAD_SMBIOS_TABLE` (`Header` 4B + `SmBiosEntryPoint` 8B).
pub const UNIVERSAL_PAYLOAD_SMBIOS_TABLE_SIZE: u16 = 12;

/// 5-byte SMBIOS 3.0 Entry Point anchor (`"_SM3_"`).
pub const SMBIOS3_ENTRY_POINT_ANCHOR: [u8; 5] = *b"_SM3_";
/// Exact byte size of the SMBIOS 3.0 64-bit Entry Point structure (`0x18` = 24 bytes).
pub const SMBIOS3_ENTRY_POINT_SIZE: usize = 24;
/// Offset of the SMBIOS 3.0 structure table inside the 16 KiB `smbios3_table_phys` region.
pub const SMBIOS3_TABLE_OFFSET_IN_REGION: u64 = 0x40;

/// Hardware identity strings forwarded into a partition's SMBIOS 3.0 table.
///
/// On bare metal, populate via `from_host_smbios3_tables()` from `/sys/firmware/dmi/tables/`
/// so the partitioned OS observes the real physical motherboard, BIOS, chassis, and CPU
/// identity while CPU core counts and RAM capacity remain scoped to the partition lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmbiosHardwareIdentity {
    pub bios_vendor: String,
    pub bios_version: String,
    pub bios_release_date: String,
    pub sys_manufacturer: String,
    pub sys_product_name: String,
    pub sys_version: String,
    pub sys_serial_number: String,
    pub sys_uuid: [u8; 16],
    pub sys_sku: String,
    pub sys_family: String,
    pub board_manufacturer: String,
    pub board_product: String,
    pub board_version: String,
    pub board_serial: String,
    pub chassis_manufacturer: String,
    pub chassis_version: String,
    pub chassis_serial: String,
    pub cpu_manufacturer: String,
    pub cpu_version: String,
    pub cpu_max_mhz: u16,
    /// Raw 8-byte DMTF Type 4 `Processor ID` (`{ CPUID(1).EAX, CPUID(1).EDX }`, `R41-P1-02`).
    pub cpu_processor_id: [u8; 8],
    /// DMTF Type 4 `Processor Family 2` code (e.g. `0x00CD` Intel Core i7, `0x006B` AMD Zen).
    pub cpu_family2: u16,
    pub memory_manufacturer: String,
    pub memory_speed_mts: u16,
    /// DMTF Type 17 `Memory Type` byte (e.g. `0x1A` DDR4, `0x22` DDR5, `R41-P1-02`).
    pub memory_type: u8,
    /// DMTF Type 17 `Part Number` string (forwarded from host populated DIMM when available).
    pub memory_part_number: String,
}

impl Default for SmbiosHardwareIdentity {
    fn default() -> Self {
        Self::default_bare_metal_fallback()
    }
}

impl SmbiosHardwareIdentity {
    /// Clean non-hypervisor default identity used when host DMI tables are unavailable
    /// (e.g., offline QEMU TCG harnesses and unit tests).
    pub fn default_bare_metal_fallback() -> Self {
        Self {
            bios_vendor: String::from("SideKernel Partition Firmware"),
            bios_version: String::from("SK-UEFI-2025.11"),
            bios_release_date: String::from("12/31/2026"),
            sys_manufacturer: String::from("SideKernel System Board"),
            sys_product_name: String::from("Desktop Workstation"),
            sys_version: String::from("1.0"),
            sys_serial_number: String::from("SK00010001"),
            sys_uuid: [
                0x53, 0x4B, 0x37, 0x41, 0x10, 0x20, 0x40, 0x30, 0x80, 0x90, 0xAA, 0xBB, 0xCC, 0xDD,
                0xEE, 0x01,
            ],
            sys_sku: String::from("SK-DESKTOP-01"),
            sys_family: String::from("Desktop"),
            board_manufacturer: String::from("SideKernel System Board"),
            board_product: String::from("SK-B660-ATX"),
            board_version: String::from("Rev 1.0"),
            board_serial: String::from("SKMB00010001"),
            chassis_manufacturer: String::from("SideKernel Chassis"),
            chassis_version: String::from("1.0"),
            chassis_serial: String::from("SKCH00010001"),
            cpu_manufacturer: String::from("GenuineIntel"),
            cpu_version: String::from("x86-64 Partition Processor"),
            cpu_max_mhz: 4900,
            cpu_processor_id: [0x55, 0x06, 0x09, 0x00, 0xFF, 0xFB, 0xEB, 0xBF],
            cpu_family2: 0x00C6, // DMTF DSP0134: Intel Core i7 (overridden by host DMI Type 4)
            memory_manufacturer: String::from("DDR5-SDRAM"),
            memory_speed_mts: 4800,
            memory_type: 0x22,
            memory_part_number: String::from("SK-DIMM-01"),
        }
    }

    /// Reads genuine host motherboard/BIOS/CPU/DIMM identity from `/sys/firmware/dmi/tables`
    /// (preferred SMBIOS 3.0 binary tables), falling back to `/sys/class/dmi/id/*` and
    /// `/proc/cpuinfo` when SMBIOS 2.x or unprivileged sysfs is encountered (`R41-P1-01`).
    pub fn from_host_dmi_paths(dmi_tables_dir: &Path, dmi_id_dir: &Path, cpuinfo: &str) -> Self {
        let ep_path = dmi_tables_dir.join("smbios_entry_point");
        let dmi_path = dmi_tables_dir.join("DMI");
        let mut id: Self = if let (Ok(ep), Ok(dmi)) = (fs::read(&ep_path), fs::read(&dmi_path)) {
            Self::from_host_smbios3_tables(&ep, &dmi)
                .unwrap_or_else(|_| Self::default_bare_metal_fallback())
        } else {
            Self::default_bare_metal_fallback()
        };

        // Supplement any missing strings from `/sys/class/dmi/id/*` (handles SMBIOS 2.x `_SM_`
        // hosts or unprivileged preflight environments where binary `/sys/firmware/dmi/tables/DMI`
        // is root-only).
        let read_dmi_file = |name: &str| -> Option<String> {
            fs::read_to_string(dmi_id_dir.join(name))
                .ok()
                .map(|s: String| sanitize_ascii(&s))
                .filter(|s: &String| !s.is_empty())
        };
        let fill_if_default = |dst: &mut String, default_val: &str, cand: Option<String>| {
            if *dst == default_val
                && let Some(val) = cand
            {
                *dst = val;
            }
        };
        let fallback: Self = Self::default_bare_metal_fallback();
        fill_if_default(
            &mut id.bios_vendor,
            &fallback.bios_vendor,
            read_dmi_file("bios_vendor"),
        );
        fill_if_default(
            &mut id.bios_version,
            &fallback.bios_version,
            read_dmi_file("bios_version"),
        );
        fill_if_default(
            &mut id.bios_release_date,
            &fallback.bios_release_date,
            read_dmi_file("bios_date"),
        );
        fill_if_default(
            &mut id.sys_manufacturer,
            &fallback.sys_manufacturer,
            read_dmi_file("sys_vendor"),
        );
        fill_if_default(
            &mut id.sys_product_name,
            &fallback.sys_product_name,
            read_dmi_file("product_name"),
        );
        fill_if_default(
            &mut id.sys_version,
            &fallback.sys_version,
            read_dmi_file("product_version"),
        );
        fill_if_default(
            &mut id.sys_serial_number,
            &fallback.sys_serial_number,
            read_dmi_file("product_serial"),
        );
        fill_if_default(
            &mut id.sys_sku,
            &fallback.sys_sku,
            read_dmi_file("product_sku"),
        );
        fill_if_default(
            &mut id.sys_family,
            &fallback.sys_family,
            read_dmi_file("product_family"),
        );
        fill_if_default(
            &mut id.board_manufacturer,
            &fallback.board_manufacturer,
            read_dmi_file("board_vendor"),
        );
        fill_if_default(
            &mut id.board_product,
            &fallback.board_product,
            read_dmi_file("board_name"),
        );
        fill_if_default(
            &mut id.board_version,
            &fallback.board_version,
            read_dmi_file("board_version"),
        );
        fill_if_default(
            &mut id.board_serial,
            &fallback.board_serial,
            read_dmi_file("board_serial"),
        );
        fill_if_default(
            &mut id.chassis_manufacturer,
            &fallback.chassis_manufacturer,
            read_dmi_file("chassis_vendor"),
        );
        fill_if_default(
            &mut id.chassis_version,
            &fallback.chassis_version,
            read_dmi_file("chassis_version"),
        );
        fill_if_default(
            &mut id.chassis_serial,
            &fallback.chassis_serial,
            read_dmi_file("chassis_serial"),
        );

        if let Some(uuid_str) = read_dmi_file("product_uuid")
            && id.sys_uuid == fallback.sys_uuid
            && let Some(parsed_uuid) = parse_dmi_uuid_bytes(&uuid_str)
        {
            id.sys_uuid = parsed_uuid;
        }

        // Supplement CPU vendor/model from `/proc/cpuinfo` if host DMI Type 4 wasn't readable.
        for line in cpuinfo.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let key: &str = k.trim();
                let val: String = sanitize_ascii(v);
                if key == "vendor_id"
                    && !val.is_empty()
                    && id.cpu_manufacturer == fallback.cpu_manufacturer
                {
                    id.cpu_manufacturer = val.clone();
                    if val == "AuthenticAMD" && id.cpu_family2 == fallback.cpu_family2 {
                        id.cpu_family2 = 0x006B; // AMD Zen family
                    }
                } else if key == "model name"
                    && !val.is_empty()
                    && id.cpu_version == fallback.cpu_version
                {
                    id.cpu_version = val;
                }
            }
        }
        id
    }

    /// Parses genuine host SMBIOS 3.0 bytes (e.g. `/sys/firmware/dmi/tables/smbios_entry_point`
    /// and `/sys/firmware/dmi/tables/DMI`) and extracts sanitized printable ASCII hardware strings,
    /// falling back to `default_bare_metal_fallback()` for any missing or empty field.
    pub fn from_host_smbios3_tables(
        entry_point: &[u8],
        dmi_table: &[u8],
    ) -> Result<Self, PayloadError> {
        if entry_point.len() < SMBIOS3_ENTRY_POINT_SIZE
            || entry_point[0..5] != SMBIOS3_ENTRY_POINT_ANCHOR
        {
            return Err(PayloadError::HobError(String::from(
                "host SMBIOS entry point does not start with _SM3_",
            )));
        }
        let ep_len: usize = usize::from(entry_point[6]);
        if ep_len < SMBIOS3_ENTRY_POINT_SIZE || ep_len > entry_point.len() {
            return Err(PayloadError::HobError(String::from(
                "invalid host SMBIOS 3.0 entry point length",
            )));
        }
        let sum: u8 = entry_point[..ep_len]
            .iter()
            .fold(0u8, |acc: u8, b: &u8| acc.wrapping_add(*b));
        if sum != 0 {
            return Err(PayloadError::HobError(String::from(
                "host SMBIOS 3.0 entry point checksum mismatch",
            )));
        }
        let max_size: usize = u32::from_le_bytes([
            entry_point[12],
            entry_point[13],
            entry_point[14],
            entry_point[15],
        ]) as usize;
        let table_slice: &[u8] = if max_size <= dmi_table.len() {
            &dmi_table[..max_size]
        } else {
            dmi_table
        };

        let mut id: Self = Self::default_bare_metal_fallback();
        for rec in parse_smbios_structures(table_slice)? {
            match rec.rec_type {
                0 if rec.formatted.len() >= 9 => {
                    assign_sanitized(&mut id.bios_vendor, rec.string_at(rec.formatted[4]));
                    assign_sanitized(&mut id.bios_version, rec.string_at(rec.formatted[5]));
                    assign_sanitized(&mut id.bios_release_date, rec.string_at(rec.formatted[8]));
                }
                1 if rec.formatted.len() >= 24 => {
                    assign_sanitized(&mut id.sys_manufacturer, rec.string_at(rec.formatted[4]));
                    assign_sanitized(&mut id.sys_product_name, rec.string_at(rec.formatted[5]));
                    assign_sanitized(&mut id.sys_version, rec.string_at(rec.formatted[6]));
                    assign_sanitized(&mut id.sys_serial_number, rec.string_at(rec.formatted[7]));
                    let mut uuid: [u8; 16] = [0u8; 16];
                    uuid.copy_from_slice(&rec.formatted[8..24]);
                    if uuid.iter().any(|b: &u8| *b != 0 && *b != 0xFF) {
                        id.sys_uuid = uuid;
                    }
                    if rec.formatted.len() >= 27 {
                        assign_sanitized(&mut id.sys_sku, rec.string_at(rec.formatted[25]));
                        assign_sanitized(&mut id.sys_family, rec.string_at(rec.formatted[26]));
                    }
                }
                2 if rec.formatted.len() >= 8 => {
                    assign_sanitized(&mut id.board_manufacturer, rec.string_at(rec.formatted[4]));
                    assign_sanitized(&mut id.board_product, rec.string_at(rec.formatted[5]));
                    assign_sanitized(&mut id.board_version, rec.string_at(rec.formatted[6]));
                    assign_sanitized(&mut id.board_serial, rec.string_at(rec.formatted[7]));
                }
                3 if rec.formatted.len() >= 8 => {
                    assign_sanitized(
                        &mut id.chassis_manufacturer,
                        rec.string_at(rec.formatted[4]),
                    );
                    assign_sanitized(&mut id.chassis_version, rec.string_at(rec.formatted[6]));
                    assign_sanitized(&mut id.chassis_serial, rec.string_at(rec.formatted[7]));
                }
                4 if rec.formatted.len() >= 22 => {
                    assign_sanitized(&mut id.cpu_manufacturer, rec.string_at(rec.formatted[7]));
                    assign_sanitized(&mut id.cpu_version, rec.string_at(rec.formatted[16]));
                    let mut proc_id: [u8; 8] = [0u8; 8];
                    proc_id.copy_from_slice(&rec.formatted[8..16]);
                    if proc_id.iter().any(|b: &u8| *b != 0) {
                        id.cpu_processor_id = proc_id;
                    }
                    let fam1: u8 = rec.formatted[6];
                    if fam1 == 0xFE && rec.formatted.len() >= 42 {
                        let fam2: u16 = u16::from_le_bytes([rec.formatted[40], rec.formatted[41]]);
                        if fam2 != 0 {
                            id.cpu_family2 = fam2;
                        }
                    } else if fam1 != 0 && fam1 != 0xFE {
                        id.cpu_family2 = u16::from(fam1);
                    }
                    let max_mhz: u16 = u16::from_le_bytes([rec.formatted[20], rec.formatted[21]]);
                    if max_mhz > 0 {
                        id.cpu_max_mhz = max_mhz;
                    }
                }
                17 if rec.formatted.len() >= 24 => {
                    // R24-P2-01: Skip unpopulated DIMM slots (Size == 0) so empty slots do not
                    // overwrite populated DIMM manufacturer/speed strings.
                    let dimm_size: u16 = u16::from_le_bytes([rec.formatted[12], rec.formatted[13]]);
                    if dimm_size != 0 {
                        if rec.formatted[18] != 0 {
                            id.memory_type = rec.formatted[18];
                        }
                        let speed: u16 = u16::from_le_bytes([rec.formatted[21], rec.formatted[22]]);
                        if speed > 0 {
                            id.memory_speed_mts = speed;
                        }
                        assign_sanitized(
                            &mut id.memory_manufacturer,
                            rec.string_at(rec.formatted[23]),
                        );
                        if rec.formatted.len() >= 27 {
                            assign_sanitized(
                                &mut id.memory_part_number,
                                rec.string_at(rec.formatted[26]),
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(id)
    }
}

fn parse_dmi_uuid_bytes(uuid_str: &str) -> Option<[u8; 16]> {
    let hex_only: String = uuid_str
        .chars()
        .filter(|c: &char| c.is_ascii_hexdigit())
        .collect();
    if hex_only.len() != 32 {
        return None;
    }
    let mut raw: [u8; 16] = [0u8; 16];
    for (idx, slot) in raw.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex_only[idx * 2..idx * 2 + 2], 16).ok()?;
    }
    // SMBIOS 2.6+ stores time_low (4B), time_mid (2B), time_hi_and_version (2B) little-endian.
    raw[0..4].reverse();
    raw[4..6].reverse();
    raw[6..8].reverse();
    if raw.iter().all(|b: &u8| *b == 0 || *b == 0xFF) {
        return None;
    }
    Some(raw)
}

fn sanitize_ascii(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c: &char| c.is_ascii() && !c.is_ascii_control())
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.len() > 64 {
        cleaned[..64].to_string()
    } else {
        cleaned
    }
}

fn assign_sanitized(dst: &mut String, src: Option<&str>) {
    if let Some(raw) = src {
        let cleaned: String = sanitize_ascii(raw);
        if !cleaned.is_empty() {
            *dst = cleaned;
        }
    }
}

fn push_structure(out: &mut Vec<u8>, formatted: &[u8], strings: &[&str]) {
    out.extend_from_slice(formatted);
    if strings.is_empty() {
        out.extend_from_slice(&[0u8, 0u8]);
        return;
    }
    for s in strings {
        let clean: String = sanitize_ascii(s);
        let text: &str = if clean.is_empty() { "N/A" } else { &clean };
        out.extend_from_slice(text.as_bytes());
        out.push(0u8);
    }
    out.push(0u8);
}

/// Builds a 16 KiB (`SMBIOS_TABLE_SIZE_BYTES`) SMBIOS 3.0 region for `base_phys`,
/// scoping processor cores/threads and memory array sizes strictly to `plan`.
pub fn build_smbios3_region(
    base_phys: u64,
    plan: &PartitionPlan,
    identity: &SmbiosHardwareIdentity,
) -> Result<Vec<u8>, PayloadError> {
    if base_phys == 0 || !base_phys.is_multiple_of(4096) {
        return Err(PayloadError::HobError(format!(
            "SMBIOS 3.0 base_phys ({base_phys:#x}) must be non-zero and 4 KiB aligned"
        )));
    }
    let table_phys: u64 = base_phys
        .checked_add(SMBIOS3_TABLE_OFFSET_IN_REGION)
        .ok_or_else(|| PayloadError::HobError(String::from("SMBIOS 3.0 table address overflow")))?;

    let thread_count: u16 = u16::try_from(plan.cpus.len()).unwrap_or(u16::MAX).max(1);
    let thread_count_u8: u8 = u8::try_from(thread_count).unwrap_or(0xFF);
    let distinct_cores: BTreeSet<(u32, u32)> = plan
        .cpus
        .iter()
        .map(|c| (c.package_id, c.core_id))
        .collect();
    let core_count: u16 = u16::try_from(distinct_cores.len())
        .unwrap_or(thread_count)
        .max(1)
        .min(thread_count);
    let core_count_u8: u8 = u8::try_from(core_count).unwrap_or(0xFF);
    let usable_ram_bytes: u64 = plan
        .ram
        .iter()
        .filter(|r| r.kind == MemoryKind::UsableRam)
        .fold(0u64, |acc: u64, r| acc.saturating_add(r.length));
    let usable_ram_mib: u32 = u32::try_from((usable_ram_bytes / (1024 * 1024)).max(1))
        .unwrap_or(u32::MAX)
        .max(1);
    let usable_ram_kib: u64 = (usable_ram_bytes / 1024).max(1024);

    let mut table: Vec<u8> = Vec::<u8>::with_capacity(2048);

    // 1. Type 0: BIOS Information (24 bytes formatted, SMBIOS 2.4+)
    let mut t0: [u8; 24] = [0u8; 24];
    t0[0] = 0; // Type 0
    t0[1] = 24; // Length
    t0[2..4].copy_from_slice(&0x0000u16.to_le_bytes()); // Handle 0x0000
    t0[4] = 1; // Vendor string #1
    t0[5] = 2; // BIOS Version string #2
    t0[6..8].copy_from_slice(&0xF000u16.to_le_bytes()); // BIOS Starting Address Segment
    t0[8] = 3; // BIOS Release Date string #3
    t0[9] = 0xFF; // BIOS ROM Size (16 MiB)
    // BIOS Characteristics: PCI supported (bit 7) | BIOS shadowing (bit 10) | Boot from CD (bit 15) | Selectable boot (bit 16)
    let chars: u64 = (1u64 << 7) | (1u64 << 10) | (1u64 << 15) | (1u64 << 16);
    t0[10..18].copy_from_slice(&chars.to_le_bytes());
    t0[18] = 0x01; // CharacteristicsExt1: ACPI supported (bit 0)
    t0[19] = 0x0C; // CharacteristicsExt2: Targeted Content Distribution (bit 2) | UEFI Spec Supported (bit 3) — NO VM bit 4!
    t0[20] = 1; // System BIOS Major Release
    t0[21] = 0; // System BIOS Minor Release
    t0[22] = 0xFF; // Embedded Controller Major (N/A)
    t0[23] = 0xFF; // Embedded Controller Minor (N/A)
    push_structure(
        &mut table,
        &t0,
        &[
            &identity.bios_vendor,
            &identity.bios_version,
            &identity.bios_release_date,
        ],
    );

    // 2. Type 1: System Information (27 bytes formatted)
    let mut t1: [u8; 27] = [0u8; 27];
    t1[0] = 1;
    t1[1] = 27;
    t1[2..4].copy_from_slice(&0x0001u16.to_le_bytes());
    t1[4] = 1; // Manufacturer
    t1[5] = 2; // Product Name
    t1[6] = 3; // Version
    t1[7] = 4; // Serial Number
    t1[8..24].copy_from_slice(&identity.sys_uuid);
    t1[24] = 0x06; // Wake-up Type: Power Switch
    t1[25] = 5; // SKU Number
    t1[26] = 6; // Family
    push_structure(
        &mut table,
        &t1,
        &[
            &identity.sys_manufacturer,
            &identity.sys_product_name,
            &identity.sys_version,
            &identity.sys_serial_number,
            &identity.sys_sku,
            &identity.sys_family,
        ],
    );

    // 3. Type 2: Baseboard / Motherboard Information (15 bytes formatted)
    let mut t2: [u8; 15] = [0u8; 15];
    t2[0] = 2;
    t2[1] = 15;
    t2[2..4].copy_from_slice(&0x0002u16.to_le_bytes());
    t2[4] = 1; // Manufacturer
    t2[5] = 2; // Product
    t2[6] = 3; // Version
    t2[7] = 4; // Serial Number
    t2[8] = 0; // Asset Tag (none)
    t2[9] = 0x09; // Feature Flags: Hosting board | Replaceable
    t2[10] = 0; // Location in Chassis
    t2[11..13].copy_from_slice(&0x0003u16.to_le_bytes()); // Chassis Handle
    t2[13] = 0x0A; // Board Type: Motherboard
    t2[14] = 0; // Number of Contained Object Handles
    push_structure(
        &mut table,
        &t2,
        &[
            &identity.board_manufacturer,
            &identity.board_product,
            &identity.board_version,
            &identity.board_serial,
        ],
    );

    // 4. Type 3: System Enclosure / Chassis (21 bytes formatted)
    let mut t3: [u8; 21] = [0u8; 21];
    t3[0] = 3;
    t3[1] = 21;
    t3[2..4].copy_from_slice(&0x0003u16.to_le_bytes());
    t3[4] = 1; // Manufacturer
    t3[5] = 0x03; // Type: Desktop
    t3[6] = 2; // Version
    t3[7] = 3; // Serial Number
    t3[8] = 0; // Asset Tag
    t3[9] = 0x03; // Boot-up State: Safe
    t3[10] = 0x03; // Power Supply State: Safe
    t3[11] = 0x03; // Thermal State: Safe
    t3[12] = 0x03; // Security Status: None
    push_structure(
        &mut table,
        &t3,
        &[
            &identity.chassis_manufacturer,
            &identity.chassis_version,
            &identity.chassis_serial,
        ],
    );

    // 5. Type 4: Processor Information (48 bytes formatted, SMBIOS 3.0)
    let mut t4: [u8; 48] = [0u8; 48];
    t4[0] = 4;
    t4[1] = 48;
    t4[2..4].copy_from_slice(&0x0004u16.to_le_bytes());
    t4[4] = 1; // Socket Designation
    t4[5] = 0x03; // Processor Type: Central Processor
    t4[6] = 0xFE; // Processor Family: Use Family2
    t4[7] = 2; // Processor Manufacturer
    t4[8..16].copy_from_slice(&identity.cpu_processor_id); // Processor ID ({CPUID(1).EAX, EDX})
    t4[16] = 3; // Processor Version
    t4[17] = 0x8C; // Voltage (1.2V)
    t4[18..20].copy_from_slice(&100u16.to_le_bytes()); // External Clock (100 MHz)
    t4[20..22].copy_from_slice(&identity.cpu_max_mhz.to_le_bytes()); // Max Speed
    t4[22..24].copy_from_slice(&identity.cpu_max_mhz.to_le_bytes()); // Current Speed
    t4[24] = 0x41; // Status: Socket Populated (0x40) | CPU Enabled (0x01)
    t4[25] = 0x02; // Upgrade: Unknown
    t4[26..28].copy_from_slice(&0xFFFFu16.to_le_bytes()); // L1 Cache Handle: Not Provided
    t4[28..30].copy_from_slice(&0xFFFFu16.to_le_bytes()); // L2 Cache Handle: Not Provided
    t4[30..32].copy_from_slice(&0xFFFFu16.to_le_bytes()); // L3 Cache Handle: Not Provided
    t4[35] = core_count_u8; // Core Count (distinct physical cores)
    t4[36] = core_count_u8; // Core Enabled
    t4[37] = thread_count_u8; // Thread Count (logical SMT threads)
    // Processor Characteristics: 64-bit Capable (bit 2) | Multi-Core (bit 3) | Hardware Thread (bit 4 if SMT) | Execute Protection (bit 5) | Enhanced Virt (bit 6)
    let smt_bit: u16 = if thread_count > core_count {
        1u16 << 4
    } else {
        0u16
    };
    let cpu_chars: u16 = (1u16 << 2) | (1u16 << 3) | smt_bit | (1u16 << 5) | (1u16 << 6);
    t4[38..40].copy_from_slice(&cpu_chars.to_le_bytes());
    t4[40..42].copy_from_slice(&identity.cpu_family2.to_le_bytes()); // Processor Family 2
    t4[42..44].copy_from_slice(&core_count.to_le_bytes()); // Core Count 2
    t4[44..46].copy_from_slice(&core_count.to_le_bytes()); // Core Enabled 2
    t4[46..48].copy_from_slice(&thread_count.to_le_bytes()); // Thread Count 2
    push_structure(
        &mut table,
        &t4,
        &["CPU0", &identity.cpu_manufacturer, &identity.cpu_version],
    );

    // 6. Type 16: Physical Memory Array (23 bytes formatted)
    let mut t16: [u8; 23] = [0u8; 23];
    t16[0] = 16;
    t16[1] = 23;
    t16[2..4].copy_from_slice(&0x0010u16.to_le_bytes());
    t16[4] = 0x03; // Location: System Board / Motherboard
    t16[5] = 0x03; // Use: System Memory
    t16[6] = 0x03; // Memory Error Correction: None
    t16[7..11].copy_from_slice(&0x8000_0000u32.to_le_bytes()); // Use Extended Maximum Capacity
    t16[11..13].copy_from_slice(&0xFFFEu16.to_le_bytes()); // Error Information Handle: Not Provided
    t16[13..15].copy_from_slice(&1u16.to_le_bytes()); // Number of Memory Devices
    t16[15..23].copy_from_slice(&usable_ram_bytes.to_le_bytes()); // Extended Maximum Capacity (bytes)
    push_structure(&mut table, &t16, &[]);

    // 7. Type 17: Memory Device (40 bytes formatted, SMBIOS 2.8+)
    let mut t17: [u8; 40] = [0u8; 40];
    t17[0] = 17;
    t17[1] = 40;
    t17[2..4].copy_from_slice(&0x0011u16.to_le_bytes());
    t17[4..6].copy_from_slice(&0x0010u16.to_le_bytes()); // Physical Memory Array Handle
    t17[6..8].copy_from_slice(&0xFFFEu16.to_le_bytes()); // Error Info Handle: Not Provided
    t17[8..10].copy_from_slice(&64u16.to_le_bytes()); // Total Width (bits)
    t17[10..12].copy_from_slice(&64u16.to_le_bytes()); // Data Width (bits)
    if usable_ram_mib < 0x7FFF {
        t17[12..14].copy_from_slice(&(usable_ram_mib as u16).to_le_bytes());
    } else {
        t17[12..14].copy_from_slice(&0x7FFFu16.to_le_bytes());
        t17[28..32].copy_from_slice(&usable_ram_mib.to_le_bytes()); // Extended Size (MiB)
    }
    t17[14] = 0x09; // Form Factor: DIMM
    t17[15] = 0x00; // Device Set
    t17[16] = 1; // Device Locator
    t17[17] = 2; // Bank Locator
    t17[18] = identity.memory_type; // Memory Type (e.g. DDR4=0x1A, DDR5=0x22)
    t17[19..21].copy_from_slice(&0x0080u16.to_le_bytes()); // Type Detail: Synchronous
    t17[21..23].copy_from_slice(&identity.memory_speed_mts.to_le_bytes()); // Speed (MT/s)
    t17[23] = 3; // Manufacturer
    t17[26] = 4; // Part Number
    t17[32..34].copy_from_slice(&identity.memory_speed_mts.to_le_bytes()); // Configured Memory Speed
    push_structure(
        &mut table,
        &t17,
        &[
            "DIMM_A1",
            "BANK 0",
            &identity.memory_manufacturer,
            &identity.memory_part_number,
        ],
    );

    // 8. Type 19: Memory Array Mapped Address (31 bytes formatted)
    let mut t19: [u8; 31] = [0u8; 31];
    t19[0] = 19;
    t19[1] = 31;
    t19[2..4].copy_from_slice(&0x0013u16.to_le_bytes());
    let end_kib: u64 = usable_ram_kib.saturating_sub(1);
    if end_kib <= u64::from(u32::MAX - 1) {
        t19[4..8].copy_from_slice(&0u32.to_le_bytes());
        t19[8..12].copy_from_slice(&(end_kib as u32).to_le_bytes());
    } else {
        t19[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        t19[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        t19[15..23].copy_from_slice(&0u64.to_le_bytes());
        t19[23..31].copy_from_slice(&usable_ram_bytes.saturating_sub(1).to_le_bytes());
    }
    t19[12..14].copy_from_slice(&0x0010u16.to_le_bytes()); // Memory Array Handle
    t19[14] = 1; // Partition Width
    push_structure(&mut table, &t19, &[]);

    // 9. Type 32: System Boot Information (11 bytes formatted)
    let mut t32: [u8; 11] = [0u8; 11];
    t32[0] = 32;
    t32[1] = 11;
    t32[2..4].copy_from_slice(&0x0020u16.to_le_bytes());
    t32[10] = 0x00; // Boot Status: No errors detected
    push_structure(&mut table, &t32, &[]);

    // 10. Type 127: End-of-Table (4 bytes formatted + double NUL)
    let t127: [u8; 4] = [127, 4, 0x7F, 0x00];
    push_structure(&mut table, &t127, &[]);

    let total_size: usize = (SMBIOS3_TABLE_OFFSET_IN_REGION as usize)
        .checked_add(table.len())
        .ok_or_else(|| PayloadError::HobError(String::from("SMBIOS 3.0 table overflow")))?;
    if total_size > SMBIOS_TABLE_SIZE_BYTES as usize {
        return Err(PayloadError::HobError(format!(
            "SMBIOS 3.0 table ({total_size} bytes) exceeds region capacity ({SMBIOS_TABLE_SIZE_BYTES})"
        )));
    }

    let table_len_u32: u32 = u32::try_from(table.len())
        .map_err(|_| PayloadError::HobError(String::from("SMBIOS table length exceeds u32")))?;

    // Build 24-byte SMBIOS 3.0 Entry Point (`_SM3_`)
    let mut ep: [u8; SMBIOS3_ENTRY_POINT_SIZE] = [0u8; SMBIOS3_ENTRY_POINT_SIZE];
    ep[0..5].copy_from_slice(&SMBIOS3_ENTRY_POINT_ANCHOR);
    ep[5] = 0u8; // Checksum placeholder
    ep[6] = SMBIOS3_ENTRY_POINT_SIZE as u8; // 0x18
    ep[7] = 3u8; // Major Version = 3
    ep[8] = 0u8; // Minor Version = 0
    ep[9] = 0u8; // DocRev = 0
    ep[10] = 0x01u8; // Entry Point Revision = 1 (SMBIOS 3.0)
    ep[11] = 0u8; // Reserved
    ep[12..16].copy_from_slice(&table_len_u32.to_le_bytes());
    ep[16..24].copy_from_slice(&table_phys.to_le_bytes());
    let partial_sum: u8 = ep.iter().fold(0u8, |acc: u8, b: &u8| acc.wrapping_add(*b));
    ep[5] = 0u8.wrapping_sub(partial_sum);

    let mut region: Vec<u8> = vec![0u8; SMBIOS_TABLE_SIZE_BYTES as usize];
    region[0..SMBIOS3_ENTRY_POINT_SIZE].copy_from_slice(&ep);
    let table_off: usize = SMBIOS3_TABLE_OFFSET_IN_REGION as usize;
    region[table_off..table_off + table.len()].copy_from_slice(&table);
    Ok(region)
}

#[derive(Debug)]
struct RawSmbiosRecord<'a> {
    rec_type: u8,
    handle: u16,
    formatted: &'a [u8],
    strings: Vec<&'a str>,
}

impl<'a> RawSmbiosRecord<'a> {
    fn string_at(&self, index_1based: u8) -> Option<&'a str> {
        if index_1based == 0 {
            return None;
        }
        self.strings.get(usize::from(index_1based - 1)).copied()
    }
}

fn parse_smbios_structures(table: &[u8]) -> Result<Vec<RawSmbiosRecord<'_>>, PayloadError> {
    let mut out: Vec<RawSmbiosRecord<'_>> = Vec::<RawSmbiosRecord<'_>>::new();
    let mut off: usize = 0;
    while off < table.len() {
        if off + 4 > table.len() {
            return Err(PayloadError::HobError(String::from(
                "truncated SMBIOS structure header",
            )));
        }
        let rec_type: u8 = table[off];
        let rec_len: usize = usize::from(table[off + 1]);
        let handle: u16 = u16::from_le_bytes([table[off + 2], table[off + 3]]);
        if rec_len < 4 || off + rec_len + 2 > table.len() {
            return Err(PayloadError::HobError(format!(
                "invalid SMBIOS structure length {rec_len} for type {rec_type}"
            )));
        }
        let formatted: &[u8] = &table[off..off + rec_len];
        let mut cur: usize = off + rec_len;
        let mut strings: Vec<&str> = Vec::<&str>::new();
        if table[cur] == 0 && table[cur + 1] == 0 {
            cur += 2;
        } else {
            loop {
                let start: usize = cur;
                while cur < table.len() && table[cur] != 0 {
                    cur += 1;
                }
                if cur + 1 >= table.len() {
                    return Err(PayloadError::HobError(String::from(
                        "unterminated SMBIOS string table",
                    )));
                }
                let s: &str = std::str::from_utf8(&table[start..cur]).unwrap_or("");
                strings.push(s);
                cur += 1; // skip NUL terminator
                if table[cur] == 0 {
                    cur += 1; // skip second NUL ending structure
                    break;
                }
            }
        }
        out.push(RawSmbiosRecord {
            rec_type,
            handle,
            formatted,
            strings,
        });
        off = cur;
        if rec_type == 127 {
            break;
        }
    }
    Ok(out)
}

/// Summary produced by `validate_smbios3_region()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSmbios3Summary {
    pub major_version: u8,
    pub minor_version: u8,
    pub table_phys: u64,
    pub table_size: u32,
    pub structure_types: Vec<u8>,
}

/// Independently validates an SMBIOS 3.0 region against EDK II `SmbiosDxe::IsValidSmbios30Table`
/// and `ParseAndAddExistingSmbiosTable`.
pub fn validate_smbios3_region(
    base_phys: u64,
    region: &[u8],
) -> Result<ValidatedSmbios3Summary, PayloadError> {
    if region.len() < (SMBIOS3_TABLE_OFFSET_IN_REGION as usize) + 6 {
        return Err(PayloadError::HobError(String::from(
            "SMBIOS 3.0 region too small",
        )));
    }
    let ep: &[u8] = &region[0..SMBIOS3_ENTRY_POINT_SIZE];
    if ep[0..5] != SMBIOS3_ENTRY_POINT_ANCHOR || ep[6] != SMBIOS3_ENTRY_POINT_SIZE as u8 {
        return Err(PayloadError::HobError(String::from(
            "invalid SMBIOS 3.0 _SM3_ anchor or length",
        )));
    }
    let checksum: u8 = ep.iter().fold(0u8, |acc: u8, b: &u8| acc.wrapping_add(*b));
    if checksum != 0 {
        return Err(PayloadError::HobError(String::from(
            "SMBIOS 3.0 entry point checksum != 0",
        )));
    }
    let major_version: u8 = ep[7];
    let minor_version: u8 = ep[8];
    if major_version < 3 {
        return Err(PayloadError::HobError(format!(
            "SMBIOS major version {major_version} < 3"
        )));
    }
    let table_size: u32 = u32::from_le_bytes([ep[12], ep[13], ep[14], ep[15]]);
    let table_phys: u64 = u64::from_le_bytes([
        ep[16], ep[17], ep[18], ep[19], ep[20], ep[21], ep[22], ep[23],
    ]);
    let expected_table_phys: u64 = base_phys
        .checked_add(SMBIOS3_TABLE_OFFSET_IN_REGION)
        .ok_or_else(|| PayloadError::HobError(String::from("SMBIOS table_phys overflow")))?;
    if table_phys != expected_table_phys {
        return Err(PayloadError::HobError(format!(
            "SMBIOS 3.0 TableAddress {table_phys:#x} != expected {expected_table_phys:#x}"
        )));
    }
    let table_off: usize = SMBIOS3_TABLE_OFFSET_IN_REGION as usize;
    let table_end: usize = table_off
        .checked_add(table_size as usize)
        .ok_or_else(|| PayloadError::HobError(String::from("SMBIOS table_end overflow")))?;
    if table_size == 0 || table_end > region.len() {
        return Err(PayloadError::HobError(String::from(
            "SMBIOS 3.0 table bounds exceed region",
        )));
    }

    let records: Vec<RawSmbiosRecord<'_>> = parse_smbios_structures(&region[table_off..table_end])?;
    let mut handles: BTreeSet<u16> = BTreeSet::<u16>::new();
    let mut types: Vec<u8> = Vec::<u8>::with_capacity(records.len());
    for rec in &records {
        if !handles.insert(rec.handle) {
            return Err(PayloadError::HobError(format!(
                "duplicate SMBIOS handle {:#x}",
                rec.handle
            )));
        }
        types.push(rec.rec_type);
    }
    if types.last() != Some(&127u8) {
        return Err(PayloadError::HobError(String::from(
            "SMBIOS 3.0 structure table missing Type 127 End-of-Table",
        )));
    }

    Ok(ValidatedSmbios3Summary {
        major_version,
        minor_version,
        table_phys,
        table_size,
        structure_types: types,
    })
}

#[cfg(test)]
mod tests {
    use sidekernel_partition::{
        ClockMemoryLayout, DeviceBar, MemorySpaceKind, PartitionCpu, PartitionPlanBuilder,
        PciApertureWindow, PciLease, PciRootBridge, PhysicalRange, PrivateMemoryLayout,
        TimerPolicy,
    };

    use super::*;

    fn sample_plan() -> PartitionPlan {
        let low_ram: PhysicalRange =
            PhysicalRange::new(0x0001_0000, 0x0004_0000, MemoryKind::LowConventionalRam)
                .expect("low");
        let main_ram: PhysicalRange =
            PhysicalRange::new(0x4000_0000, 0x3E00_0000, MemoryKind::UsableRam).expect("ram");
        let acpi_reclaim: PhysicalRange =
            PhysicalRange::new(0x7F00_0000, 0x0008_0000, MemoryKind::AcpiReclaim).expect("acpi");
        PartitionPlanBuilder {
            bsp_apic_id: 2,
            cpus: vec![
                PartitionCpu {
                    linux_cpu_id: 2,
                    apic_id: 2,
                    acpi_uid: 0,
                    package_id: 0,
                    core_id: 1,
                },
                PartitionCpu {
                    linux_cpu_id: 3,
                    apic_id: 3,
                    acpi_uid: 1,
                    package_id: 0,
                    core_id: 2,
                },
            ],
            host_core_thread_counts: std::collections::HashMap::<(u32, u32), u32>::new(),
            ram: vec![main_ram],
            low_memory: vec![low_ram],
            acpi_reclaim,
            pci_roots: vec![PciRootBridge {
                segment: 0,
                start_bus: 1,
                end_bus: 1,
                acpi_uid: 1,
                ecam_base_bus0: 0xE000_0000,
                osc_granted_control_mask: 0x15,
                mmio_windows: vec![PciApertureWindow {
                    base: 0xD000_0000,
                    length: 0x0200_0000,
                    space: MemorySpaceKind::Mem32,
                }],
            }],
            devices: vec![PciLease {
                segment: 0,
                bus: 1,
                devfn: 0,
                iommu_group: 1,
                class_code: Some(0x010802),
                bars: vec![DeviceBar {
                    base: 0xD000_0000,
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
                    acpi_snapshot_phys: 0x7F10_0000,
                    acpi_mailbox_phys: 0x7F10_1000,
                    uefi_snapshot_phys: 0x7F10_2000,
                    uefi_mailbox_phys: 0x7F10_3000,
                }),
                display: None,
                reset_mailbox_phys: Some(0x7F10_4000),
                nvram_store_phys: Some(0x7F14_0000),
                smbios3_table_phys: Some(0x7F18_0000),
                phantom_ioapic_phys: None,
            }),
            direct_physical_msi: true,
        }
        .build()
        .expect("valid plan")
    }

    #[test]
    fn builds_valid_smbios3_region_and_roundtrips_host_dmi_sanitizer() {
        let plan: PartitionPlan = sample_plan();
        let custom: SmbiosHardwareIdentity = SmbiosHardwareIdentity {
            sys_manufacturer: String::from("ASUSTeK COMPUTER INC.\x07"),
            sys_product_name: String::from("ROG STRIX Z690-F GAMING WIFI"),
            board_product: String::from("PRIME Z690-A"),
            cpu_version: String::from("12th Gen Intel(R) Core(TM) i7-12700F"),
            ..SmbiosHardwareIdentity::default()
        };

        let base_phys: u64 = 0x7F18_0000;
        let region: Vec<u8> =
            build_smbios3_region(base_phys, &plan, &custom).expect("build smbios3");
        assert_eq!(region.len(), SMBIOS_TABLE_SIZE_BYTES as usize);

        let summary: ValidatedSmbios3Summary =
            validate_smbios3_region(base_phys, &region).expect("validate smbios3");
        assert_eq!(summary.major_version, 3);
        assert_eq!(summary.minor_version, 0);
        assert_eq!(
            summary.table_phys,
            base_phys + SMBIOS3_TABLE_OFFSET_IN_REGION
        );
        assert_eq!(
            summary.structure_types,
            vec![0, 1, 2, 3, 4, 16, 17, 19, 32, 127]
        );

        // Round-trip through host DMI parser & verify control character stripped!
        let parsed: SmbiosHardwareIdentity = SmbiosHardwareIdentity::from_host_smbios3_tables(
            &region[0..SMBIOS3_ENTRY_POINT_SIZE],
            &region[SMBIOS3_TABLE_OFFSET_IN_REGION as usize..],
        )
        .expect("parse host smbios3");
        assert_eq!(parsed.sys_manufacturer, "ASUSTeK COMPUTER INC.");
        assert_eq!(parsed.sys_product_name, "ROG STRIX Z690-F GAMING WIFI");
        assert_eq!(parsed.board_product, "PRIME Z690-A");
        assert_eq!(parsed.cpu_version, "12th Gen Intel(R) Core(TM) i7-12700F");
        assert_eq!(parsed.cpu_processor_id, custom.cpu_processor_id);
        assert_eq!(parsed.cpu_family2, custom.cpu_family2);
        assert_eq!(parsed.memory_type, custom.memory_type);
        assert_eq!(parsed.memory_part_number, custom.memory_part_number);
    }

    #[test]
    fn r41_p1_02_smbios_type4_distinguishes_smt_cores_from_threads_and_reads_sys_class_dmi_id() {
        // 1 physical core with 2 SMT threads (same package_id=0, core_id=1) -> Core Count=1, Thread Count=2!
        let mut plan: PartitionPlan = sample_plan();
        plan.cpus[1].core_id = 1;
        let custom: SmbiosHardwareIdentity = SmbiosHardwareIdentity {
            cpu_processor_id: [0x72, 0x06, 0x09, 0x00, 0xFF, 0xFB, 0xEB, 0xBF],
            cpu_family2: 0x006B, // AMD Zen
            memory_type: 0x1A,   // DDR4
            memory_part_number: String::from("CMK32GX4M2D3600C18"),
            ..SmbiosHardwareIdentity::default()
        };
        let region: Vec<u8> = build_smbios3_region(0x7F18_0000, &plan, &custom).expect("smbios");
        let records: Vec<RawSmbiosRecord<'_>> =
            parse_smbios_structures(&region[SMBIOS3_TABLE_OFFSET_IN_REGION as usize..])
                .expect("parse");
        let t4: &RawSmbiosRecord<'_> = records
            .iter()
            .find(|r: &&RawSmbiosRecord<'_>| r.rec_type == 4)
            .expect("Type 4");
        assert_eq!(&t4.formatted[8..16], &custom.cpu_processor_id);
        assert_eq!(t4.formatted[35], 1); // Core Count = 1
        assert_eq!(t4.formatted[37], 2); // Thread Count = 2
        assert_eq!(
            u16::from_le_bytes([t4.formatted[40], t4.formatted[41]]),
            0x006B
        );

        let t17: &RawSmbiosRecord<'_> = records
            .iter()
            .find(|r: &&RawSmbiosRecord<'_>| r.rec_type == 17)
            .expect("Type 17");
        assert_eq!(t17.formatted[18], 0x1A); // DDR4
        assert_eq!(t17.string_at(t17.formatted[26]), Some("CMK32GX4M2D3600C18"));

        // Verify `/sys/class/dmi/id/*` + `/proc/cpuinfo` fallback reader (`R41-P1-01`).
        let tmp: std::path::PathBuf =
            std::env::temp_dir().join(format!("sidekernel-dmi-id-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let dmi_id: std::path::PathBuf = tmp.join("id");
        fs::create_dir_all(&dmi_id).expect("mkdir dmi/id");
        fs::write(dmi_id.join("bios_vendor"), "American Megatrends Inc.\n").expect("bios_vendor");
        fs::write(dmi_id.join("board_name"), "PRIME Z690-A\n").expect("board_name");
        let id: SmbiosHardwareIdentity = SmbiosHardwareIdentity::from_host_dmi_paths(
            &tmp.join("missing_tables"),
            &dmi_id,
            "vendor_id\t: AuthenticAMD\nmodel name\t: AMD Ryzen 9 9950X\n",
        );
        assert_eq!(id.bios_vendor, "American Megatrends Inc.");
        assert_eq!(id.board_product, "PRIME Z690-A");
        assert_eq!(id.cpu_manufacturer, "AuthenticAMD");
        assert_eq!(id.cpu_version, "AMD Ryzen 9 9950X");
        assert_eq!(id.cpu_family2, 0x006B);
        let _ = fs::remove_dir_all(&tmp);
    }
}
