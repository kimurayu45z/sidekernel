//! Pure-Rust ACPI Machine Language (AML) bytecode encoder for partitioned DSDT generation.
//!
//! Fixes and invariants audited against ACPI 6.4 and Microsoft WDK:
//! - Checked `PkgLength` arithmetic across all 1/2/3/4-byte boundaries
//! - Strict ASCII hex validation in `encode_eisa_id` (rejecting `+` prefixes)
//! - Globally unique PCI root bridge AML device names (`PC00`, `PC01`, ...) across segments
//! - Complete `ACPI000E` Time and Alarm Device (`_GCP`, `_GRT(0)` 16-byte buffer, `_SRT(1)`)
//! - Serialized `_OSC` verifying `SizeOf(Arg3) >= Arg2 * 4` and masking control DWORD

use sidekernel_partition::{
    DisplayRingLayout, MemorySpaceKind, PartitionPlan, PciApertureWindow, PciRootBridge,
    PhysicalRange, Tpm2Interface,
};

use crate::bundle::AcpiError;
use crate::sdt::finalize_sdt;

/// PCI Host Bridge `_OSC` UUID (`33DB4D5B-1FF7-401C-9657-7441C03DD766`) in mixed-endian ACPI Buffer order.
pub const PCI_OSC_UUID_BYTES: [u8; 16] = [
    0x5B, 0x4D, 0xDB, 0x33, 0xF7, 0x1F, 0x1C, 0x40, 0x96, 0x57, 0x74, 0x41, 0xC0, 0x3D, 0xD7, 0x66,
];

/// Standard Windows PCIe Native Control mandatory mask: Hotplug (0) | PME (2) | PCIe Cap (4) = `0x15`.
pub const PCIE_NATIVE_CONTROL_MASK: u32 = (1 << 0) | (1 << 2) | (1 << 4);

/// Encodes an ACPI `PkgLength` with checked arithmetic (rejects `> 0x0FFF_FFFB`).
pub fn encode_pkg_length(payload_len: usize) -> Result<Vec<u8>, AcpiError> {
    if payload_len <= 62 {
        let total: u8 = (payload_len + 1) as u8;
        return Ok(vec![total]);
    }
    if payload_len <= 0x0FFF - 2 {
        let total: usize = payload_len + 2;
        let b0: u8 = 0x40u8 | ((total & 0x0F) as u8);
        let b1: u8 = ((total >> 4) & 0xFF) as u8;
        return Ok(vec![b0, b1]);
    }
    if payload_len <= 0x000F_FFFF - 3 {
        let total: usize = payload_len + 3;
        let b0: u8 = 0x80u8 | ((total & 0x0F) as u8);
        let b1: u8 = ((total >> 4) & 0xFF) as u8;
        let b2: u8 = ((total >> 12) & 0xFF) as u8;
        return Ok(vec![b0, b1, b2]);
    }
    if payload_len <= 0x0FFF_FFFF - 4 {
        let total: usize = payload_len + 4;
        let b0: u8 = 0xC0u8 | ((total & 0x0F) as u8);
        let b1: u8 = ((total >> 4) & 0xFF) as u8;
        let b2: u8 = ((total >> 12) & 0xFF) as u8;
        let b3: u8 = ((total >> 20) & 0xFF) as u8;
        return Ok(vec![b0, b1, b2, b3]);
    }
    Err(AcpiError::Encoding(format!(
        "AML PkgLength overflow for payload_len {payload_len}"
    )))
}

/// Encodes a 7-character EISA ID string (e.g. `"PNP0A08"`, `"PNP0C02"`) into an AML DWORD integer.
pub fn encode_eisa_id(id: &str) -> Result<u32, AcpiError> {
    let bytes: &[u8] = id.as_bytes();
    if bytes.len() != 7 {
        return Err(AcpiError::Encoding(format!("invalid EISA ID length: {id}")));
    }
    for &b in &bytes[0..3] {
        if !b.is_ascii_uppercase() {
            return Err(AcpiError::Encoding(format!(
                "invalid EISA vendor char: {id}"
            )));
        }
    }
    for &b in &bytes[3..7] {
        if !b.is_ascii_hexdigit() {
            return Err(AcpiError::Encoding(format!("invalid EISA hex char: {id}")));
        }
    }
    let c0: u32 = u32::from(bytes[0] - 0x40);
    let c1: u32 = u32::from(bytes[1] - 0x40);
    let c2: u32 = u32::from(bytes[2] - 0x40);
    let hex_val: u32 = u32::from_str_radix(&id[3..7], 16)
        .map_err(|_| AcpiError::Encoding(format!("invalid EISA hex digits: {id}")))?;

    let b0: u8 = ((c0 << 2) | (c1 >> 3)) as u8;
    let b1: u8 = (((c1 & 0x07) << 5) | c2) as u8;
    let b2: u8 = ((hex_val >> 8) & 0xFF) as u8;
    let b3: u8 = (hex_val & 0xFF) as u8;
    Ok(u32::from_le_bytes([b0, b1, b2, b3]))
}

/// Encodes an AML integer constant (`ZeroOp`, `OneOp`, `BytePrefix`, `WordPrefix`, `DWordPrefix`, `QWordPrefix`).
pub fn encode_integer(val: u64) -> Vec<u8> {
    if val == 0 {
        return vec![0x00];
    }
    if val == 1 {
        return vec![0x01];
    }
    if val <= u64::from(u8::MAX) {
        return vec![0x0A, val as u8];
    }
    if val <= u64::from(u16::MAX) {
        let mut out: Vec<u8> = vec![0x0B];
        out.extend_from_slice(&(val as u16).to_le_bytes());
        return out;
    }
    if val <= u64::from(u32::MAX) {
        let mut out: Vec<u8> = vec![0x0C];
        out.extend_from_slice(&(val as u32).to_le_bytes());
        return out;
    }
    let mut out: Vec<u8> = vec![0x0E];
    out.extend_from_slice(&val.to_le_bytes());
    out
}

/// Encodes an AML `DWordPrefix` unconditionally (used for EISA IDs).
pub fn encode_dword_const(val: u32) -> [u8; 5] {
    let le: [u8; 4] = val.to_le_bytes();
    [0x0C, le[0], le[1], le[2], le[3]]
}

/// Encodes an AML string literal (`0x0D <ascii...> 0x00`).
pub fn encode_string(s: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::<u8>::with_capacity(s.len() + 2);
    out.push(0x0D);
    out.extend_from_slice(s.as_bytes());
    out.push(0x00);
    out
}

/// Encodes an AML `BufferOp` (`0x11 PkgLength BufferSize Data...`).
pub fn encode_buffer(data: &[u8]) -> Result<Vec<u8>, AcpiError> {
    let size_aml: Vec<u8> = encode_integer(data.len() as u64);
    let mut payload: Vec<u8> = Vec::<u8>::with_capacity(size_aml.len() + data.len());
    payload.extend_from_slice(&size_aml);
    payload.extend_from_slice(data);
    let pkg_len: Vec<u8> = encode_pkg_length(payload.len())?;
    let mut out: Vec<u8> = Vec::<u8>::with_capacity(1 + pkg_len.len() + payload.len());
    out.push(0x11);
    out.extend_from_slice(&pkg_len);
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Encodes an AML `NameOp` (`0x08 NameSeg DataObject`).
pub fn encode_name(name4: [u8; 4], object: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::<u8>::with_capacity(5 + object.len());
    out.push(0x08);
    out.extend_from_slice(&name4);
    out.extend_from_slice(object);
    out
}

/// Encodes an AML `DeviceOp` (`0x5B 0x82 PkgLength NameSeg Body...`).
pub fn encode_device(name4: [u8; 4], body: &[u8]) -> Result<Vec<u8>, AcpiError> {
    let pkg_len: Vec<u8> = encode_pkg_length(4 + body.len())?;
    let mut out: Vec<u8> = Vec::<u8>::with_capacity(2 + pkg_len.len() + 4 + body.len());
    out.push(0x5B);
    out.push(0x82);
    out.extend_from_slice(&pkg_len);
    out.extend_from_slice(&name4);
    out.extend_from_slice(body);
    Ok(out)
}

/// Encodes an AML `ScopeOp` (`0x10 PkgLength NameString Body...`).
pub fn encode_scope(name_bytes: &[u8], body: &[u8]) -> Result<Vec<u8>, AcpiError> {
    let pkg_len: Vec<u8> = encode_pkg_length(name_bytes.len() + body.len())?;
    let mut out: Vec<u8> =
        Vec::<u8>::with_capacity(1 + pkg_len.len() + name_bytes.len() + body.len());
    out.push(0x10);
    out.extend_from_slice(&pkg_len);
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(body);
    Ok(out)
}

/// Encodes an AML `MethodOp` (`0x14 PkgLength NameSeg Flags Body...`).
pub fn encode_method(name4: [u8; 4], flags: u8, body: &[u8]) -> Result<Vec<u8>, AcpiError> {
    let pkg_len: Vec<u8> = encode_pkg_length(5 + body.len())?;
    let mut out: Vec<u8> = Vec::<u8>::with_capacity(1 + pkg_len.len() + 5 + body.len());
    out.push(0x14);
    out.extend_from_slice(&pkg_len);
    out.extend_from_slice(&name4);
    out.push(flags);
    out.extend_from_slice(body);
    Ok(out)
}

/// Encodes an AML `IfOp` (`0xA0 PkgLength Predicate Body...`).
fn encode_if(predicate: &[u8], body: &[u8]) -> Result<Vec<u8>, AcpiError> {
    let pkg_len: Vec<u8> = encode_pkg_length(predicate.len() + body.len())?;
    let mut out: Vec<u8> =
        Vec::<u8>::with_capacity(1 + pkg_len.len() + predicate.len() + body.len());
    out.push(0xA0);
    out.extend_from_slice(&pkg_len);
    out.extend_from_slice(predicate);
    out.extend_from_slice(body);
    Ok(out)
}

/// Encodes an AML `Memory32Fixed` resource descriptor (12 bytes).
pub fn encode_memory32_fixed(base: u32, length: u32, read_write: bool) -> [u8; 12] {
    let mut out: [u8; 12] = [0u8; 12];
    out[0] = 0x86; // Memory32Fixed tag.
    out[1] = 0x09; // Payload length = 9.
    out[2] = 0x00;
    out[3] = if read_write { 0x01 } else { 0x00 };
    out[4..8].copy_from_slice(&base.to_le_bytes());
    out[8..12].copy_from_slice(&length.to_le_bytes());
    out
}

/// Encodes a PCI root bridge `_CRS` resource template (`WordBusNumber` + `DWordMemory`/`QWordMemory` + `EndTag`).
pub fn encode_pci_root_crs_bytes(root: &PciRootBridge) -> Result<Vec<u8>, AcpiError> {
    let mut buf: Vec<u8> = Vec::<u8>::new();

    // WordBusNumber (ResourceProducer, MinFixed, MaxFixed, PosDecode): tag 0x88, len 0x000D.
    let bus_min: u16 = u16::from(root.start_bus);
    let bus_max: u16 = u16::from(root.end_bus);
    let bus_len: u16 = (bus_max - bus_min) + 1;
    buf.extend_from_slice(&[0x88, 0x0D, 0x00, 0x02, 0x0C, 0x00]);
    buf.extend_from_slice(&0u16.to_le_bytes()); // Granularity.
    buf.extend_from_slice(&bus_min.to_le_bytes());
    buf.extend_from_slice(&bus_max.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // Translation.
    buf.extend_from_slice(&bus_len.to_le_bytes());

    for win in &root.mmio_windows {
        encode_pci_mmio_window(&mut buf, *win)?;
    }

    // EndTag (0x79, checksum 0x00).
    buf.extend_from_slice(&[0x79, 0x00]);
    Ok(buf)
}

fn encode_pci_mmio_window(buf: &mut Vec<u8>, win: PciApertureWindow) -> Result<(), AcpiError> {
    let type_flags: u8 = if win.space.is_prefetchable() {
        0x07u8 // Prefetchable (0x06) | ReadWrite (0x01).
    } else {
        0x01u8 // NonCacheable (0x00) | ReadWrite (0x01).
    };

    match win.space {
        MemorySpaceKind::Mem32 | MemorySpaceKind::PrefetchMem32 => {
            let min32: u32 = u32::try_from(win.base)
                .map_err(|_| AcpiError::Validation(String::from("DWordMemory base > u32")))?;
            let max32: u32 = u32::try_from(win.end_inclusive())
                .map_err(|_| AcpiError::Validation(String::from("DWordMemory max > u32")))?;
            let len32: u32 = u32::try_from(win.length)
                .map_err(|_| AcpiError::Validation(String::from("DWordMemory len > u32")))?;
            // Tag 0x87, len 0x0017, res_type 0x00 (Memory), gen_flags 0x0C, type_flags.
            buf.extend_from_slice(&[0x87, 0x17, 0x00, 0x00, 0x0C, type_flags]);
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&min32.to_le_bytes());
            buf.extend_from_slice(&max32.to_le_bytes());
            buf.extend_from_slice(&0u32.to_le_bytes());
            buf.extend_from_slice(&len32.to_le_bytes());
        }
        MemorySpaceKind::Mem64 | MemorySpaceKind::PrefetchMem64 => {
            // Tag 0x8A, len 0x002B, res_type 0x00 (Memory), gen_flags 0x0C, type_flags.
            buf.extend_from_slice(&[0x8A, 0x2B, 0x00, 0x00, 0x0C, type_flags]);
            buf.extend_from_slice(&0u64.to_le_bytes());
            buf.extend_from_slice(&win.base.to_le_bytes());
            buf.extend_from_slice(&win.end_inclusive().to_le_bytes());
            buf.extend_from_slice(&0u64.to_le_bytes());
            buf.extend_from_slice(&win.length.to_le_bytes());
        }
    }
    Ok(())
}

/// Encodes the serialized `_OSC` PCIe negotiation method granting `allowed_control_mask`.
pub fn encode_pci_osc_method(allowed_control_mask: u32) -> Result<Vec<u8>, AcpiError> {
    if (allowed_control_mask & !0x1Fu32) != 0 {
        return Err(AcpiError::Validation(format!(
            "unsupported _OSC allowed control bits: {allowed_control_mask:#x}"
        )));
    }
    let mut body: Vec<u8> = Vec::<u8>::new();

    // If (LLess (SizeOf (Arg3), 4)) { Return (Arg3) }
    let mut pred_tiny: Vec<u8> = vec![0x95, 0x87, 0x6B];
    pred_tiny.extend_from_slice(&encode_integer(4));
    body.extend_from_slice(&encode_if(&pred_tiny, &[0xA4, 0x6B])?);

    // CreateDWordField (Arg3, 0, STS0)
    body.extend_from_slice(&[0x8A, 0x6B, 0x00]);
    body.extend_from_slice(b"STS0");

    // If (LNotEqual (Arg0, ToUUID("33DB4D5B-1FF7-401C-9657-7441C03DD766"))) { STS0 = 4; Return(Arg3) }
    let uuid_buf: Vec<u8> = encode_buffer(&PCI_OSC_UUID_BYTES)?;
    let mut pred_uuid: Vec<u8> = vec![0x92, 0x93, 0x68];
    pred_uuid.extend_from_slice(&uuid_buf);
    let mut bad_uuid_body: Vec<u8> = vec![0x70];
    bad_uuid_body.extend_from_slice(&encode_integer(4));
    bad_uuid_body.extend_from_slice(b"STS0");
    bad_uuid_body.extend_from_slice(&[0xA4, 0x6B]);
    body.extend_from_slice(&encode_if(&pred_uuid, &bad_uuid_body)?);

    // Bound Arg2 first (`3 <= Arg2 <= 64`) BEFORE multiplying by 4 so 64-bit MultiplyOp can never wrap!
    // If (LOr (LLess (Arg2, 3), LGreater (Arg2, 64))) { STS0 = 2; Return (Arg3) }
    let mut pred_count_bounds: Vec<u8> = vec![0x91, 0x95, 0x6A];
    pred_count_bounds.extend_from_slice(&encode_integer(3));
    pred_count_bounds.extend_from_slice(&[0x94, 0x6A]); // LGreater(Arg2, 64)
    pred_count_bounds.extend_from_slice(&encode_integer(64));
    let mut bad_len_body: Vec<u8> = vec![0x70];
    bad_len_body.extend_from_slice(&encode_integer(2));
    bad_len_body.extend_from_slice(b"STS0");
    bad_len_body.extend_from_slice(&[0xA4, 0x6B]);
    body.extend_from_slice(&encode_if(&pred_count_bounds, &bad_len_body)?);

    // Local1 = Multiply(Arg2, 4)
    body.push(0x77); // MultiplyOp
    body.push(0x6A); // Arg2
    body.extend_from_slice(&encode_integer(4));
    body.push(0x61); // Local1

    // If (LLess (SizeOf (Arg3), Local1)) { STS0 = 2; Return (Arg3) }
    let pred_buf_short: [u8; 4] = [0x95, 0x87, 0x6B, 0x61];
    body.extend_from_slice(&encode_if(&pred_buf_short, &bad_len_body)?);

    // STS0 = 0 (also clears incoming bit 0 query flag per ACPI 6.4 §6.2.11).
    body.extend_from_slice(&[0x70, 0x00]);
    body.extend_from_slice(b"STS0");

    // If (LNotEqual (Arg1, 1)) { STS0 |= 8 } (continue to mask unsupported capabilities per ACPI §6.2.11!).
    let pred_rev: [u8; 4] = [0x92, 0x93, 0x69, 0x01];
    let mut bad_rev_body: Vec<u8> = vec![0x7D];
    bad_rev_body.extend_from_slice(b"STS0");
    bad_rev_body.extend_from_slice(&encode_integer(8));
    bad_rev_body.extend_from_slice(b"STS0");
    body.extend_from_slice(&encode_if(&pred_rev, &bad_rev_body)?);

    // CreateDWordField (Arg3, 8, CTL0)
    body.push(0x8A);
    body.push(0x6B);
    body.extend_from_slice(&encode_integer(8));
    body.extend_from_slice(b"CTL0");

    // Local0 = CTL0 & allowed_control_mask
    body.push(0x7B);
    body.extend_from_slice(b"CTL0");
    body.extend_from_slice(&encode_integer(u64::from(allowed_control_mask)));
    body.push(0x60);

    // If (LNotEqual (Local0, CTL0)) { STS0 |= 0x10 }
    let mut pred_masked: Vec<u8> = vec![0x92, 0x93, 0x60];
    pred_masked.extend_from_slice(b"CTL0");
    let mut masked_body: Vec<u8> = vec![0x7D];
    masked_body.extend_from_slice(b"STS0");
    masked_body.extend_from_slice(&encode_integer(0x10));
    masked_body.extend_from_slice(b"STS0");
    body.extend_from_slice(&encode_if(&pred_masked, &masked_body)?);

    // CTL0 = Local0; Return (Arg3)
    body.extend_from_slice(&[0x70, 0x60]);
    body.extend_from_slice(b"CTL0");
    body.extend_from_slice(&[0xA4, 0x6B]);

    encode_method(*b"_OSC", 0x0C, &body)
}

/// Exact byte length of the relocatable `TAD0` (`ACPI000E`) v2 AML device.
pub const TAD0_AML_LEN: usize = 652;
/// Exact byte length of the relocatable `SKFB` (`SKRN0001`) AML device.
pub const SKFB_AML_LEN: usize = 93;

/// Encodes the exact 652-byte relocatable `Device (TAD0)` (`ACPI000E`) AML template backed by
/// dedicated `EfiACPIMemoryNVS` snapshot (`acpi_snapshot_phys`) and mailbox (`acpi_mailbox_phys`)
/// pages under Clock ABI v2 (`_GCP = 0x0C`, `_GRT`, `_SRT`, `CKMX`, `CHCK`, `XACT`, `CXFR`).
pub fn encode_tad_device_v2(
    epoch: u64,
    acpi_snapshot_phys: u64,
    acpi_mailbox_phys: u64,
) -> Result<Vec<u8>, AcpiError> {
    if epoch == 0
        || acpi_snapshot_phys == 0
        || acpi_mailbox_phys == 0
        || !acpi_snapshot_phys.is_multiple_of(4096)
        || !acpi_mailbox_phys.is_multiple_of(4096)
        || acpi_snapshot_phys == acpi_mailbox_phys
    {
        return Err(AcpiError::Validation(String::from(
            "TAD0 requires non-zero epoch and distinct 4 KiB aligned snapshot/mailbox pages",
        )));
    }

    let mut out: Vec<u8> = Vec::<u8>::with_capacity(TAD0_AML_LEN);
    // Device (TAD0) { ... } — PkgLength = 0x4A 0x28 => 650 bytes + 2 bytes (5B 82) = 652 bytes.
    out.extend_from_slice(&[0x5B, 0x82, 0x4A, 0x28]);
    out.extend_from_slice(b"TAD0");

    // Name (_HID, "ACPI000E"), Name (_UID, Zero), Name (CEPO, QWord(epoch))
    out.push(0x08);
    out.extend_from_slice(b"_HID");
    out.push(0x0D);
    out.extend_from_slice(b"ACPI000E");
    out.push(0x00);
    out.push(0x08);
    out.extend_from_slice(b"_UID");
    out.push(0x00);
    out.push(0x08);
    out.extend_from_slice(b"CEPO");
    out.push(0x0E);
    debug_assert_eq!(out.len(), 35);
    out.extend_from_slice(&epoch.to_le_bytes());

    // Method (_GCP, 0, NotSerialized) { Return (0x0C) }
    out.extend_from_slice(&[0x14, 0x09]);
    out.extend_from_slice(b"_GCP");
    out.extend_from_slice(&[0x00, 0xA4, 0x0A, 0x0C]);

    // OperationRegion (CKSS, SystemMemory, acpi_snapshot_phys, 0x1000)
    out.extend_from_slice(&[0x5B, 0x80]);
    out.extend_from_slice(b"CKSS");
    out.extend_from_slice(&[0x00, 0x0E]);
    debug_assert_eq!(out.len(), 61);
    out.extend_from_slice(&acpi_snapshot_phys.to_le_bytes());
    out.extend_from_slice(&[0x0B, 0x00, 0x10]);

    // OperationRegion (CKMB, SystemMemory, acpi_mailbox_phys, 0x1000)
    out.extend_from_slice(&[0x5B, 0x80]);
    out.extend_from_slice(b"CKMB");
    out.extend_from_slice(&[0x00, 0x0E]);
    debug_assert_eq!(out.len(), 80);
    out.extend_from_slice(&acpi_mailbox_phys.to_le_bytes());
    out.extend_from_slice(&[0x0B, 0x00, 0x10]);

    // Mutex (CKMX, 0)
    out.extend_from_slice(&[0x5B, 0x01]);
    out.extend_from_slice(b"CKMX");
    out.push(0x00);

    // Field (CKSS, DWordAcc, NoLock, Preserve) { ... }
    out.extend_from_slice(&[0x5B, 0x81, 0x3F]);
    out.extend_from_slice(b"CKSS");
    out.push(0x03);
    out.extend_from_slice(b"SMAG");
    out.push(0x20);
    out.extend_from_slice(b"SHDR");
    out.push(0x20);
    out.extend_from_slice(b"SEPO");
    out.extend_from_slice(&[0x40, 0x04]);
    out.extend_from_slice(b"SSEQ");
    out.push(0x20);
    out.extend_from_slice(b"SFLG");
    out.push(0x20);
    out.extend_from_slice(b"STIK");
    out.extend_from_slice(&[0x40, 0x04]);
    out.extend_from_slice(b"SHZ_");
    out.extend_from_slice(&[0x40, 0x04]);
    out.extend_from_slice(&[0x00, 0x40, 0x08]); // Offset skip 16 bytes (civil_secs + ns + tz + dl)
    out.extend_from_slice(b"STIM");
    out.extend_from_slice(&[0x40, 0x08]); // 128 bits = 16 bytes ACPI _GRT
    out.extend_from_slice(b"SACK");
    out.push(0x20);
    out.extend_from_slice(b"SRES");
    out.push(0x20);

    // Field (CKMB, DWordAcc, NoLock, Preserve) { ... }
    out.extend_from_slice(&[0x5B, 0x81, 0x27]);
    out.extend_from_slice(b"CKMB");
    out.push(0x03);
    out.extend_from_slice(b"MEPO");
    out.extend_from_slice(&[0x40, 0x04]);
    out.extend_from_slice(b"MRID");
    out.push(0x20);
    out.extend_from_slice(b"MOP_");
    out.push(0x20);
    out.extend_from_slice(b"MTIM");
    out.extend_from_slice(&[0x40, 0x08]);
    out.extend_from_slice(b"MEXP");
    out.extend_from_slice(&[0x40, 0x04]);
    out.extend_from_slice(b"MPUB");
    out.push(0x20);

    // Method (CHCK, 1, NotSerialized) — Arg0 = required flags mask (0x03 GET, 0x07 SET, R9-P1-02).
    out.extend_from_slice(&[0x14, 0x3B]);
    out.extend_from_slice(b"CHCK");
    out.push(0x01);
    out.extend_from_slice(&[0xA4, 0x90, 0x93]);
    out.extend_from_slice(b"SMAG");
    out.extend_from_slice(&[0x0C, 0x53, 0x4B, 0x43, 0x4B]);
    out.extend_from_slice(&[0x90, 0x93]);
    out.extend_from_slice(b"SHDR");
    out.extend_from_slice(&[0x0C, 0x02, 0x00, 0x50, 0x00]);
    out.extend_from_slice(&[0x90, 0x93]);
    out.extend_from_slice(b"SEPO");
    out.extend_from_slice(b"CEPO");
    out.extend_from_slice(&[0x90, 0x93]);
    out.extend_from_slice(b"SHZ_");
    out.extend_from_slice(&[0x0C, 0x40, 0x42, 0x0F, 0x00]);
    out.extend_from_slice(&[0x93, 0x7B]);
    out.extend_from_slice(b"SFLG");
    // R9-P1-02: Enforce operation-specific capability mask `(SFLG & Arg0) == Arg0` BEFORE mailbox write!
    out.extend_from_slice(&[0x68, 0x00, 0x68]);

    // Method (XACT, 2, NotSerialized)
    out.extend_from_slice(&[0x14, 0x4E, 0x10]);
    out.extend_from_slice(b"XACT");
    out.push(0x02);
    // Local7 = 0x03 (VALID | PROGRESSING); if Arg0 == 0x02 (SET) { Local7 = 0x07 (+ SET_SUPPORTED) }
    out.extend_from_slice(&[0x70, 0x0A, 0x03, 0x67]);
    out.extend_from_slice(&[0xA0, 0x09, 0x93, 0x68, 0x0A, 0x02, 0x70, 0x0A, 0x07, 0x67]);
    out.extend_from_slice(&[0x70, 0x0A, 0x08, 0x60]);
    out.extend_from_slice(&[0xA2, 0x4F, 0x0E, 0x60]);
    out.extend_from_slice(&[0x76, 0x60, 0x70]);
    out.extend_from_slice(b"SSEQ");
    out.extend_from_slice(&[0x61, 0xA0, 0x06, 0x7B, 0x61, 0x01, 0x00, 0x9F]);
    out.push(0x70);
    out.extend_from_slice(b"CHCK");
    out.push(0x67);
    out.extend_from_slice(&[0x62, 0x70]);
    out.extend_from_slice(b"SACK");
    out.extend_from_slice(&[0x63, 0x70]);
    out.extend_from_slice(b"STIK");
    out.push(0x64);
    out.extend_from_slice(&[0xA0, 0x09, 0x92, 0x93, 0x61]);
    out.extend_from_slice(b"SSEQ");
    out.push(0x9F);
    out.extend_from_slice(&[0xA0, 0x08, 0x92, 0x62, 0xA4, 0x11, 0x03, 0x0A, 0x10]);
    out.extend_from_slice(&[0xA0, 0x0D, 0x92, 0x93, 0x63]);
    out.extend_from_slice(b"MPUB");
    out.extend_from_slice(&[0xA4, 0x11, 0x03, 0x0A, 0x10]);
    out.extend_from_slice(&[0xA0, 0x0D, 0x93, 0x63, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF]);
    out.extend_from_slice(&[0xA4, 0x11, 0x03, 0x0A, 0x10]);
    out.extend_from_slice(&[0x72, 0x64, 0x0B, 0x10, 0x27, 0x65]);
    out.extend_from_slice(&[0xA0, 0x09, 0x95, 0x65, 0x64, 0xA4, 0x11, 0x03, 0x0A, 0x10]);
    out.extend_from_slice(&[0x75, 0x63]);
    out.extend_from_slice(&[0x70, 0x00]);
    out.extend_from_slice(b"MPUB");
    out.push(0x70);
    out.extend_from_slice(b"CEPO");
    out.extend_from_slice(b"MEPO");
    out.extend_from_slice(&[0x70, 0x63]);
    out.extend_from_slice(b"MRID");
    out.extend_from_slice(&[0x70, 0x68]);
    out.extend_from_slice(b"MOP_");
    out.extend_from_slice(&[0x70, 0x69]);
    out.extend_from_slice(b"MTIM");
    out.extend_from_slice(&[0x70, 0x65]);
    out.extend_from_slice(b"MEXP");
    out.extend_from_slice(&[0x70, 0x63]);
    out.extend_from_slice(b"MPUB");
    out.extend_from_slice(&[0x70, 0x0A, 0x10, 0x60]);
    out.extend_from_slice(&[0xA2, 0x42, 0x05, 0x60]);
    out.extend_from_slice(&[0x76, 0x60, 0x5B, 0x22, 0x01]);
    out.push(0x70);
    out.extend_from_slice(b"SSEQ");
    out.extend_from_slice(&[0x61, 0xA0, 0x06, 0x7B, 0x61, 0x01, 0x00, 0x9F]);
    out.push(0x70);
    out.extend_from_slice(b"CHCK");
    out.push(0x67);
    out.extend_from_slice(&[0x62, 0x70]);
    out.extend_from_slice(b"SACK");
    out.extend_from_slice(&[0x64, 0x70]);
    out.extend_from_slice(b"SRES");
    out.extend_from_slice(&[0x65, 0x70]);
    out.extend_from_slice(b"STIM");
    out.push(0x66);
    out.extend_from_slice(&[0xA0, 0x09, 0x92, 0x93, 0x61]);
    out.extend_from_slice(b"SSEQ");
    out.push(0x9F);
    out.extend_from_slice(&[0xA0, 0x08, 0x92, 0x62, 0xA4, 0x11, 0x03, 0x0A, 0x10]);
    out.extend_from_slice(&[0xA0, 0x06, 0x92, 0x93, 0x64, 0x63, 0x9F]);
    out.extend_from_slice(&[0xA0, 0x07, 0x65, 0xA4, 0x11, 0x03, 0x0A, 0x10]);
    out.extend_from_slice(&[0xA4, 0x66]);
    out.extend_from_slice(&[0xA4, 0x11, 0x03, 0x0A, 0x10]);
    out.extend_from_slice(&[0xA4, 0x11, 0x03, 0x0A, 0x10]);

    // Method (CXFR, 2, NotSerialized)
    out.extend_from_slice(&[0x14, 0x25]);
    out.extend_from_slice(b"CXFR");
    out.push(0x02);
    out.extend_from_slice(&[0xA0, 0x0E, 0x5B, 0x23]);
    out.extend_from_slice(b"CKMX");
    out.extend_from_slice(&[0x05, 0x00, 0xA4, 0x11, 0x03, 0x0A, 0x10]);
    out.push(0x70);
    out.extend_from_slice(b"XACT");
    out.extend_from_slice(&[0x68, 0x69, 0x60, 0x5B, 0x27]);
    out.extend_from_slice(b"CKMX");
    out.extend_from_slice(&[0xA4, 0x60]);

    // Method (_GRT, 0, NotSerialized)
    out.extend_from_slice(&[0x14, 0x10]);
    out.extend_from_slice(b"_GRT");
    out.extend_from_slice(&[0x00, 0xA4]);
    out.extend_from_slice(b"CXFR");
    out.extend_from_slice(&[0x01, 0x11, 0x03, 0x0A, 0x10]);

    // Method (_SRT, 1, NotSerialized)
    out.extend_from_slice(&[0x14, 0x3D]);
    out.extend_from_slice(b"_SRT");
    out.push(0x01);
    out.extend_from_slice(&[0xA0, 0x0D, 0x92, 0x93, 0x8E, 0x68, 0x0A, 0x03]);
    out.extend_from_slice(&[0xA4, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF]);
    out.extend_from_slice(&[0xA0, 0x0D, 0x92, 0x93, 0x87, 0x68, 0x0A, 0x10]);
    out.extend_from_slice(&[0xA4, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF]);
    out.push(0x70);
    out.extend_from_slice(b"CXFR");
    out.extend_from_slice(&[0x0A, 0x02, 0x68, 0x60]);
    out.extend_from_slice(&[
        0xA0, 0x0B, 0x93, 0x83, 0x88, 0x60, 0x0A, 0x07, 0x00, 0x01, 0xA4, 0x00,
    ]);
    out.extend_from_slice(&[0xA4, 0x0C, 0xFF, 0xFF, 0xFF, 0xFF]);

    if out.len() != TAD0_AML_LEN {
        return Err(AcpiError::Encoding(format!(
            "TAD0 AML length mismatch: expected {TAD0_AML_LEN}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// Encodes the exact 93-byte relocatable `Device (SKFB)` (`SKRN0001`) AML declaring a single
/// fixed `QWordMemory` consumer resource covering the shared framebuffer ring.
pub fn encode_skfb_device(display: DisplayRingLayout) -> Result<Vec<u8>, AcpiError> {
    let range: PhysicalRange = display
        .as_physical_range()
        .map_err(|e| AcpiError::Validation(e.to_string()))?;
    let base: u64 = range.base;
    let length: u64 = range.length;
    let inclusive_end: u64 = range
        .checked_end_exclusive()
        .ok_or_else(|| AcpiError::Validation(String::from("SKFB range overflow")))?
        - 1;

    let mut out: Vec<u8> = Vec::<u8>::with_capacity(SKFB_AML_LEN);
    // Device (SKFB) — PkgLength = 0x4B 0x05 => 91 bytes + 2 bytes (5B 82) = 93 bytes.
    out.extend_from_slice(&[0x5B, 0x82, 0x4B, 0x05]);
    out.extend_from_slice(b"SKFB");
    out.push(0x08);
    out.extend_from_slice(b"_HID");
    out.push(0x0D);
    out.extend_from_slice(b"SKRN0001");
    out.push(0x00);
    out.push(0x08);
    out.extend_from_slice(b"_UID");
    out.push(0x00);
    out.push(0x08);
    out.extend_from_slice(b"_STA");
    out.extend_from_slice(&[0x0A, 0x0F]);
    out.push(0x08);
    out.extend_from_slice(b"_CRS");
    out.extend_from_slice(&[0x11, 0x33, 0x0A, 0x30]);
    out.extend_from_slice(&[0x8A, 0x2B, 0x00, 0x00, 0x0D, 0x03]);
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&base.to_le_bytes());
    out.extend_from_slice(&inclusive_end.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&[0x79, 0x00]);

    if out.len() != SKFB_AML_LEN {
        return Err(AcpiError::Encoding(format!(
            "SKFB AML length mismatch: expected {SKFB_AML_LEN}, got {}",
            out.len()
        )));
    }
    Ok(out)
}

/// Builds the complete ACPI 6.4 DSDT binary (`"DSDT"`, revision 2) from a validated `PartitionPlan`.
pub fn build_dsdt(plan: &PartitionPlan) -> Result<Vec<u8>, AcpiError> {
    let mut sb_body: Vec<u8> = Vec::<u8>::new();

    // 1. CPU Devices: CP00..CPnn with _HID = "ACPI0007" and matching _UID.
    for (idx, cpu) in plan.cpus.iter().enumerate() {
        let name: [u8; 4] = indexed_name(b"CP", idx)?;
        let mut dev_body: Vec<u8> = Vec::<u8>::new();
        dev_body.extend_from_slice(&encode_name(*b"_HID", &encode_string("ACPI0007")));
        dev_body.extend_from_slice(&encode_name(
            *b"_UID",
            &encode_integer(u64::from(cpu.acpi_uid)),
        ));
        sb_body.extend_from_slice(&encode_device(name, &dev_body)?);
    }

    // 2. Motherboard Resource Device (MB00, PNP0C02) declaring every leased ECAM aperture.
    if !plan.pci_roots.is_empty() {
        let mut mb_crs: Vec<u8> = Vec::<u8>::new();
        for root in &plan.pci_roots {
            let ecam: PhysicalRange = root
                .ecam_aperture()
                .map_err(|e| AcpiError::Validation(e.to_string()))?;
            let ecam_end: u64 = ecam
                .checked_end_exclusive()
                .ok_or_else(|| AcpiError::Validation(String::from("ECAM aperture overflow")))?;
            if ecam_end > 0x1_0000_0000u64 {
                return Err(AcpiError::Validation(String::from(
                    "ECAM aperture inclusive end exceeds 32-bit Memory32Fixed limit",
                )));
            }
            mb_crs.extend_from_slice(&encode_memory32_fixed(
                ecam.base as u32,
                ecam.length as u32,
                true,
            ));
        }
        mb_crs.extend_from_slice(&[0x79, 0x00]); // EndTag.

        let mut mb_body: Vec<u8> = Vec::<u8>::new();
        let pnp0c02: u32 = encode_eisa_id("PNP0C02")?;
        mb_body.extend_from_slice(&encode_name(*b"_HID", &encode_dword_const(pnp0c02)));
        mb_body.extend_from_slice(&encode_name(*b"_CRS", &encode_buffer(&mb_crs)?));
        sb_body.extend_from_slice(&encode_device(*b"MB00", &mb_body)?);
    }

    // 3. Time and Alarm Device (`ACPI000E`) backed by real Clock ABI v2 NVS pages (P1-12).
    if plan.timer.expose_time_and_alarm_device {
        let pm = plan.private_memory.ok_or_else(|| {
            AcpiError::Validation(String::from(
                "TAD0 (ACPI000E) requires PartitionPlan::private_memory with ClockMemoryLayout",
            ))
        })?;
        let clk = pm.clock.ok_or_else(|| {
            AcpiError::Validation(String::from(
                "TAD0 (ACPI000E) requires ClockMemoryLayout in PartitionPlan::private_memory",
            ))
        })?;
        sb_body.extend_from_slice(&encode_tad_device_v2(
            pm.epoch,
            clk.acpi_snapshot_phys,
            clk.acpi_mailbox_phys,
        )?);
    }

    // 3b. Optional shared framebuffer ring ACPI device (`SKFB` / `SKRN0001`).
    if let Some(display) = plan.private_memory.and_then(|pm| pm.display) {
        sb_body.extend_from_slice(&encode_skfb_device(display)?);
    }

    // 4. Optional physical TPM 2.0 ACPI Device (`MSFT0101`).
    if let Some(tpm) = plan.tpm {
        sb_body.extend_from_slice(&encode_tpm_device(tpm)?);
    }

    // 5. Scoped PCIe Root Bridges (`PNP0A08` / `PNP0A03`) with globally unique names `PC00`, `PC01`, ...
    let pnp0a08: u32 = encode_eisa_id("PNP0A08")?;
    let pnp0a03: u32 = encode_eisa_id("PNP0A03")?;
    for (root_idx, root) in plan.pci_roots.iter().enumerate() {
        let name: [u8; 4] = indexed_name(b"PC", root_idx)?;
        let mut pci_body: Vec<u8> = Vec::<u8>::new();
        pci_body.extend_from_slice(&encode_name(*b"_HID", &encode_dword_const(pnp0a08)));
        pci_body.extend_from_slice(&encode_name(*b"_CID", &encode_dword_const(pnp0a03)));
        pci_body.extend_from_slice(&encode_name(
            *b"_UID",
            &encode_integer(u64::from(root.acpi_uid)),
        ));
        pci_body.extend_from_slice(&encode_name(
            *b"_SEG",
            &encode_integer(u64::from(root.segment)),
        ));
        pci_body.extend_from_slice(&encode_name(
            *b"_BBN",
            &encode_integer(u64::from(root.start_bus)),
        ));

        let crs_raw: Vec<u8> = encode_pci_root_crs_bytes(root)?;
        pci_body.extend_from_slice(&encode_name(*b"_CRS", &encode_buffer(&crs_raw)?));

        // Per ACPI 6.4 §6.2.13, `_PRT` is strictly for legacy INTx routing and must not be
        // an empty `Package(0){}`. SideKernel partitions expose zero I/O APICs and rely on
        // native PCIe MSI/MSI-X, so omitting `_PRT` yields zero warnings on Linux and Windows.

        pci_body.extend_from_slice(&encode_pci_osc_method(root.osc_granted_control_mask)?);

        sb_body.extend_from_slice(&encode_device(name, &pci_body)?);
    }

    let mut dsdt_body: Vec<u8> = encode_scope(b"\\_SB_", &sb_body)?;

    // R41-P0-04: Expose root-scope `Name (\_S5_, Package (4) { 5, 5, 0, 0 })` when the SKRS
    // reset/sleep mailbox page is configured so Windows `acpi.sys` & Linux ACPICA route S5
    // Soft Off directly to the `SystemMemory` `FADT.SLEEP_CONTROL_REG` doorbell (zero port I/O).
    if plan
        .private_memory
        .and_then(|pm| pm.reset_mailbox_phys)
        .is_some()
    {
        const S5_PACKAGE_AML: [u8; 14] = [
            0x08, b'_', b'S', b'5', b'_', // NameOp "_S5_"
            0x12, 0x08, 0x04, // PackageOp, PkgLen=8, NumElements=4
            0x0A, 0x05, // BytePrefix 5 (SLP_TYPa)
            0x0A, 0x05, // BytePrefix 5 (SLP_TYPb)
            0x00, // ZeroOp (Reserved)
            0x00, // ZeroOp (Reserved)
        ];
        dsdt_body.extend_from_slice(&S5_PACKAGE_AML);
    }

    finalize_sdt(*b"DSDT", 2, &dsdt_body)
}

fn encode_tpm_device(tpm: Tpm2Interface) -> Result<Vec<u8>, AcpiError> {
    let end_excl: u64 = tpm
        .mmio_base
        .checked_add(u64::from(tpm.mmio_length))
        .ok_or_else(|| AcpiError::Validation(String::from("TPM2 MMIO overflow")))?;
    if end_excl > 0x1_0000_0000u64 {
        return Err(AcpiError::Validation(String::from(
            "TPM2 MMIO range exceeds 32-bit Memory32Fixed limit",
        )));
    }
    let mut crs: Vec<u8> = Vec::<u8>::with_capacity(14);
    crs.extend_from_slice(&encode_memory32_fixed(
        tpm.mmio_base as u32,
        tpm.mmio_length,
        true,
    ));
    crs.extend_from_slice(&[0x79, 0x00]);

    let mut body: Vec<u8> = Vec::<u8>::new();
    body.extend_from_slice(&encode_name(*b"_HID", &encode_string("MSFT0101")));
    body.extend_from_slice(&encode_name(*b"_UID", &encode_integer(0)));
    body.extend_from_slice(&encode_name(*b"_CRS", &encode_buffer(&crs)?));
    encode_device(*b"TPM0", &body)
}

fn indexed_name(prefix: &[u8; 2], index: usize) -> Result<[u8; 4], AcpiError> {
    if index > 0xFF {
        return Err(AcpiError::Encoding(format!(
            "ACPI device index {index} exceeds 2-hex-digit name space"
        )));
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    Ok([
        prefix[0],
        prefix[1],
        HEX[(index >> 4) & 0x0F],
        HEX[index & 0x0F],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent minimal AML bytecode decoder/interpreter specifically verifying the exact
    /// bytecode emitted by `encode_pci_osc_method()` without sharing any encoder helpers.
    struct AmlCursor<'a> {
        bytes: &'a [u8],
        pos: usize,
    }

    impl<'a> AmlCursor<'a> {
        fn new(bytes: &'a [u8]) -> Self {
            Self { bytes, pos: 0 }
        }

        fn next_u8(&mut self) -> u8 {
            let b: u8 = self.bytes[self.pos];
            self.pos += 1;
            b
        }

        fn read_pkg_end(&mut self) -> usize {
            let start: usize = self.pos;
            let lead: u8 = self.next_u8();
            let follow: usize = usize::from(lead >> 6);
            let len: usize = if follow == 0 {
                usize::from(lead & 0x3F)
            } else {
                let mut acc: usize = usize::from(lead & 0x0F);
                for i in 0..follow {
                    let b: usize = usize::from(self.next_u8());
                    acc |= b << (4 + i * 8);
                }
                acc
            };
            start + len
        }

        fn read_name4(&mut self) -> [u8; 4] {
            let out: [u8; 4] = [
                self.bytes[self.pos],
                self.bytes[self.pos + 1],
                self.bytes[self.pos + 2],
                self.bytes[self.pos + 3],
            ];
            self.pos += 4;
            out
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum AmlVal {
        Int(u64),
        Buf(Vec<u8>),
    }

    struct OscVm {
        arg0: Vec<u8>,
        arg1: u64,
        arg2: u64,
        arg3: Vec<u8>,
        local0: u64,
        local1: u64,
        fields: Vec<([u8; 4], usize)>,
        returned: Option<Vec<u8>>,
    }

    impl OscVm {
        fn read_field(&self, name: [u8; 4]) -> u64 {
            let off: usize = self
                .fields
                .iter()
                .find(|(n, _)| *n == name)
                .expect("field defined")
                .1;
            u64::from(u32::from_le_bytes([
                self.arg3[off],
                self.arg3[off + 1],
                self.arg3[off + 2],
                self.arg3[off + 3],
            ]))
        }

        fn write_field(&mut self, name: [u8; 4], val: u64) {
            let off: usize = self
                .fields
                .iter()
                .find(|(n, _)| *n == name)
                .expect("field defined")
                .1;
            self.arg3[off..off + 4].copy_from_slice(&(val as u32).to_le_bytes());
        }

        fn eval_expr(&mut self, cur: &mut AmlCursor<'_>) -> AmlVal {
            let op: u8 = cur.next_u8();
            match op {
                0x00 => AmlVal::Int(0),
                0x01 => AmlVal::Int(1),
                0x0A => AmlVal::Int(u64::from(cur.next_u8())),
                0x0B => {
                    let lo: u8 = cur.next_u8();
                    let hi: u8 = cur.next_u8();
                    AmlVal::Int(u64::from(u16::from_le_bytes([lo, hi])))
                }
                0x0C => {
                    let b: [u8; 4] = [cur.next_u8(), cur.next_u8(), cur.next_u8(), cur.next_u8()];
                    AmlVal::Int(u64::from(u32::from_le_bytes(b)))
                }
                0x11 => {
                    let end: usize = cur.read_pkg_end();
                    let AmlVal::Int(sz) = self.eval_expr(cur) else {
                        panic!("buffer size must be int");
                    };
                    let data: Vec<u8> = cur.bytes[cur.pos..end].to_vec();
                    cur.pos = end;
                    assert_eq!(data.len(), sz as usize);
                    AmlVal::Buf(data)
                }
                0x60 => AmlVal::Int(self.local0),
                0x61 => AmlVal::Int(self.local1),
                0x68 => AmlVal::Buf(self.arg0.clone()),
                0x69 => AmlVal::Int(self.arg1),
                0x6A => AmlVal::Int(self.arg2),
                0x6B => AmlVal::Buf(self.arg3.clone()),
                0x87 => {
                    let AmlVal::Buf(b) = self.eval_expr(cur) else {
                        panic!("SizeOf expects buffer");
                    };
                    AmlVal::Int(b.len() as u64)
                }
                0x91 => {
                    let AmlVal::Int(a) = self.eval_expr(cur) else {
                        panic!("LOr lhs");
                    };
                    let AmlVal::Int(b) = self.eval_expr(cur) else {
                        panic!("LOr rhs");
                    };
                    AmlVal::Int(u64::from(a != 0 || b != 0))
                }
                0x92 => {
                    let AmlVal::Int(a) = self.eval_expr(cur) else {
                        panic!("LNot");
                    };
                    AmlVal::Int(u64::from(a == 0))
                }
                0x93 => {
                    let a: AmlVal = self.eval_expr(cur);
                    let b: AmlVal = self.eval_expr(cur);
                    AmlVal::Int(u64::from(a == b))
                }
                0x94 => {
                    let AmlVal::Int(a) = self.eval_expr(cur) else {
                        panic!("LGreater lhs");
                    };
                    let AmlVal::Int(b) = self.eval_expr(cur) else {
                        panic!("LGreater rhs");
                    };
                    AmlVal::Int(u64::from(a > b))
                }
                0x95 => {
                    let AmlVal::Int(a) = self.eval_expr(cur) else {
                        panic!("LLess lhs");
                    };
                    let AmlVal::Int(b) = self.eval_expr(cur) else {
                        panic!("LLess rhs");
                    };
                    AmlVal::Int(u64::from(a < b))
                }
                b'A'..=b'Z' | b'_' => {
                    cur.pos -= 1;
                    let name: [u8; 4] = cur.read_name4();
                    AmlVal::Int(self.read_field(name))
                }
                other => panic!("unexpected expr opcode {other:#x}"),
            }
        }

        fn write_target(&mut self, cur: &mut AmlCursor<'_>, val: u64) {
            let op: u8 = cur.next_u8();
            match op {
                0x60 => self.local0 = val,
                0x61 => self.local1 = val,
                b'A'..=b'Z' | b'_' => {
                    cur.pos -= 1;
                    let name: [u8; 4] = cur.read_name4();
                    self.write_field(name, val);
                }
                other => panic!("unexpected target opcode {other:#x}"),
            }
        }

        fn exec_block(&mut self, cur: &mut AmlCursor<'_>, end: usize) {
            while cur.pos < end && self.returned.is_none() {
                let op: u8 = cur.next_u8();
                match op {
                    0x8A => {
                        // CreateDWordField(SourceBuf, ByteIndex, NameSeg)
                        assert_eq!(cur.next_u8(), 0x6B);
                        let AmlVal::Int(off) = self.eval_expr(cur) else {
                            panic!("field offset");
                        };
                        let name: [u8; 4] = cur.read_name4();
                        self.fields.push((name, off as usize));
                    }
                    0x70 => {
                        // StoreOp(Src, Target)
                        let AmlVal::Int(v) = self.eval_expr(cur) else {
                            panic!("store int");
                        };
                        self.write_target(cur, v);
                    }
                    0x77 => {
                        // MultiplyOp(A, B, Target)
                        let AmlVal::Int(a) = self.eval_expr(cur) else {
                            panic!("mul a");
                        };
                        let AmlVal::Int(b) = self.eval_expr(cur) else {
                            panic!("mul b");
                        };
                        self.write_target(cur, a.wrapping_mul(b));
                    }
                    0x7B => {
                        // AndOp(A, B, Target)
                        let AmlVal::Int(a) = self.eval_expr(cur) else {
                            panic!("and a");
                        };
                        let AmlVal::Int(b) = self.eval_expr(cur) else {
                            panic!("and b");
                        };
                        self.write_target(cur, a & b);
                    }
                    0x7D => {
                        // OrOp(A, B, Target)
                        let AmlVal::Int(a) = self.eval_expr(cur) else {
                            panic!("or a");
                        };
                        let AmlVal::Int(b) = self.eval_expr(cur) else {
                            panic!("or b");
                        };
                        self.write_target(cur, a | b);
                    }
                    0xA0 => {
                        // IfOp(PkgLength, Predicate, Body)
                        let if_end: usize = cur.read_pkg_end();
                        let AmlVal::Int(cond) = self.eval_expr(cur) else {
                            panic!("if pred");
                        };
                        if cond != 0 {
                            self.exec_block(cur, if_end);
                        }
                        cur.pos = if_end;
                    }
                    0xA4 => {
                        // ReturnOp(Arg3)
                        let AmlVal::Buf(b) = self.eval_expr(cur) else {
                            panic!("return buf");
                        };
                        self.returned = Some(b);
                    }
                    other => panic!("unexpected statement opcode {other:#x}"),
                }
            }
        }
    }

    fn execute_emitted_osc(
        aml: &[u8],
        uuid: [u8; 16],
        rev: u64,
        count: u64,
        buf: Vec<u8>,
    ) -> Vec<u8> {
        let mut cur: AmlCursor<'_> = AmlCursor::new(aml);
        assert_eq!(cur.next_u8(), 0x14); // MethodOp
        let method_end: usize = cur.read_pkg_end();
        assert_eq!(method_end, aml.len());
        assert_eq!(cur.read_name4(), *b"_OSC");
        assert_eq!(cur.next_u8(), 0x0C); // 4 args, Serialized
        let mut vm: OscVm = OscVm {
            arg0: uuid.to_vec(),
            arg1: rev,
            arg2: count,
            arg3: buf,
            local0: 0,
            local1: 0,
            fields: Vec::<([u8; 4], usize)>::new(),
            returned: None,
        };
        vm.exec_block(&mut cur, method_end);
        vm.returned.expect("_OSC must execute Return(Arg3)")
    }

    fn make_osc_buf(status: u32, support: u32, control: u32) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::<u8>::with_capacity(12);
        out.extend_from_slice(&status.to_le_bytes());
        out.extend_from_slice(&support.to_le_bytes());
        out.extend_from_slice(&control.to_le_bytes());
        out
    }

    #[test]
    fn decoded_osc_matches_reference_contract() {
        let aml: Vec<u8> = encode_pci_osc_method(PCIE_NATIVE_CONTROL_MASK).expect("osc aml");

        // 1. Exact grant: status 0, control preserved.
        let r1: Vec<u8> =
            execute_emitted_osc(&aml, PCI_OSC_UUID_BYTES, 1, 3, make_osc_buf(0, 0x3F, 0x15));
        assert_eq!(u32::from_le_bytes(r1[0..4].try_into().unwrap()), 0x00);
        assert_eq!(u32::from_le_bytes(r1[8..12].try_into().unwrap()), 0x15);

        // 2. Masked request (0x1F -> 0x15): sets bit 4 (0x10).
        let r2: Vec<u8> =
            execute_emitted_osc(&aml, PCI_OSC_UUID_BYTES, 1, 3, make_osc_buf(0, 0x3F, 0x1F));
        assert_eq!(u32::from_le_bytes(r2[0..4].try_into().unwrap()), 0x10);
        assert_eq!(u32::from_le_bytes(r2[8..12].try_into().unwrap()), 0x15);

        // 3. Wrong UUID: sets bit 2 (0x04), leaves control untouched.
        let r3: Vec<u8> = execute_emitted_osc(&aml, [0xAAu8; 16], 1, 3, make_osc_buf(0, 0, 0x1F));
        assert_eq!(u32::from_le_bytes(r3[0..4].try_into().unwrap()), 0x04);
        assert_eq!(u32::from_le_bytes(r3[8..12].try_into().unwrap()), 0x1F);

        // 4. Wrong revision: sets bit 3 (0x08) AND still masks unsupported control bits (0x10 -> 0x18)!
        let r4: Vec<u8> =
            execute_emitted_osc(&aml, PCI_OSC_UUID_BYTES, 2, 3, make_osc_buf(0, 0, 0x1F));
        assert_eq!(u32::from_le_bytes(r4[0..4].try_into().unwrap()), 0x18);
        assert_eq!(u32::from_le_bytes(r4[8..12].try_into().unwrap()), 0x15);

        // 5. Count too small (2), SizeOf(Arg3) < Arg2 * 4, OR oversized wrapping count -> status 0x02.
        let r5a: Vec<u8> =
            execute_emitted_osc(&aml, PCI_OSC_UUID_BYTES, 1, 2, make_osc_buf(0, 0, 0x15));
        assert_eq!(u32::from_le_bytes(r5a[0..4].try_into().unwrap()), 0x02);
        let r5b: Vec<u8> =
            execute_emitted_osc(&aml, PCI_OSC_UUID_BYTES, 1, 4, make_osc_buf(0, 0, 0x15));
        assert_eq!(u32::from_le_bytes(r5b[0..4].try_into().unwrap()), 0x02);
        let r5c: Vec<u8> = execute_emitted_osc(
            &aml,
            PCI_OSC_UUID_BYTES,
            1,
            (u64::MAX / 4) + 1,
            make_osc_buf(0, 0, 0x15),
        );
        assert_eq!(u32::from_le_bytes(r5c[0..4].try_into().unwrap()), 0x02);

        // 6. Query bit (bit 0) set in incoming status is cleared on return, and extended 16-byte buffer succeeds.
        let mut ext_buf: Vec<u8> = make_osc_buf(1, 0x3F, 0x15);
        ext_buf.extend_from_slice(&0u32.to_le_bytes());
        let r6q: Vec<u8> = execute_emitted_osc(&aml, PCI_OSC_UUID_BYTES, 1, 4, ext_buf);
        assert_eq!(u32::from_le_bytes(r6q[0..4].try_into().unwrap()), 0x00);
        assert_eq!(u32::from_le_bytes(r6q[8..12].try_into().unwrap()), 0x15);

        // 7. Tiny buffer (< 4 bytes): returned unchanged.
        let r7: Vec<u8> = execute_emitted_osc(&aml, PCI_OSC_UUID_BYTES, 1, 3, vec![0xDE, 0xAD]);
        assert_eq!(r7, vec![0xDE, 0xAD]);
    }
}
