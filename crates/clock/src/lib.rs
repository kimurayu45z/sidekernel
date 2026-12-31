//! Partition-private progressing clock authority (`SKCK` ABI v2) synchronizing ACPI 6.4
//! `TAD0` (`ACPI000E` `_GRT`/`_SRT`) and UEFI 2.10 `PrivateTimeRuntimeDxe` (`GetTime`/`SetTime`).
//!
//! Architecture:
//! - Four dedicated 4 KiB physical pages excluded from general RAM, DXE workspace, and DMA:
//!   - ACPI snapshot + ACPI mailbox (`EfiACPIMemoryNVS`)
//!   - UEFI snapshot + UEFI mailbox (`EfiRuntimeServicesData | EFI_MEMORY_RUNTIME`)
//! - Single `ClockAuthority` serializes both channels with independent per-channel acknowledgement
//!   state, observable odd -> ordered payload -> even seqlock publication, nanosecond-precision
//!   checked `i128` calendar anchors, separate ACPI (`1..=1000` ms) and UEFI (`EFI_TIME`) codecs,
//!   and atomic virtual descriptor map pointer conversion (`SetVirtualAddressMap`).
//! - Zero `unsafe` Rust (`#![forbid(unsafe_code)]`).

use thiserror::Error;

/// Magic signature for the 80-byte clock snapshot header (`SKCK`).
pub const CLOCK_SNAPSHOT_MAGIC: [u8; 4] = *b"SKCK";
/// Clock snapshot ABI version (v2: distinct ACPI/UEFI codecs + nanosecond anchor + idempotent acks).
pub const CLOCK_ABI_VERSION: u16 = 2;
/// Exact byte size of the clock snapshot header.
pub const CLOCK_SNAPSHOT_SIZE: usize = 80;
/// Exact byte size of the writable clock request mailbox.
pub const CLOCK_MAILBOX_SIZE: usize = 44;
/// Dedicated page size (4 KiB); unused remainder of every page is zeroed.
pub const CLOCK_PAGE_SIZE: usize = 4096;
/// Standard monotonic tick frequency (`1_000_000 Hz` = 1 microsecond per tick).
pub const CLOCK_DEFAULT_HZ: u64 = 1_000_000;

/// Snapshot flag: snapshot fields contain valid coherent time.
pub const CLOCK_FLAG_VALID: u32 = 1 << 0;
/// Snapshot flag: clock progresses monotonically from host anchor.
pub const CLOCK_FLAG_PROGRESSING: u32 = 1 << 1;
/// Snapshot flag: partition clock supports `SET` updates.
pub const CLOCK_FLAG_SET_SUPPORTED: u32 = 1 << 2;

/// Mailbox operation: refresh snapshot (`GET`).
pub const MAILBOX_OP_GET: u32 = 1;
/// Mailbox operation: commit new civil time (`SET`).
pub const MAILBOX_OP_SET: u32 = 2;

/// ACPI / UEFI unspecified timezone sentinel (`0x07FF = 2047`).
pub const TIMEZONE_UNSPECIFIED: i16 = 0x07FF;

/// Typed errors for clock validation, seqlock reads, mailbox execution, and virtual address conversion.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ClockError {
    /// Calendar date/time, timezone, daylight, or ACPI/UEFI reserved field is invalid.
    #[error("invalid calendar/time field: {0}")]
    InvalidTime(String),

    /// Snapshot page magic, version, header size, or seqlock stability check failed.
    #[error("incoherent or corrupt clock snapshot: {0}")]
    IncoherentSnapshot(String),

    /// Mailbox request had stale epoch, expired tick, duplicate/out-of-order ID, or domain mismatch.
    #[error("rejected mailbox request: {0}")]
    RejectedRequest(String),

    /// Dedicated 4-page physical clock memory layout is unaligned or overlapping.
    #[error("invalid clock physical layout: {0}")]
    InvalidLayout(String),

    /// UEFI `SetVirtualAddressMap` / `ConvertPointer` failure.
    #[error("UEFI virtual pointer conversion failed: {0}")]
    VirtualMapError(String),

    /// UEFI runtime service unsupported (e.g., wake alarm).
    #[error("UEFI time operation unsupported")]
    Unsupported,
}

/// Four dedicated 4 KiB physical pages separating ACPI NVS and UEFI Runtime projections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockMemoryLayout {
    /// `EfiACPIMemoryNVS` read-only-by-protocol snapshot page for `TAD0`.
    pub acpi_snapshot_phys: u64,
    /// `EfiACPIMemoryNVS` writable request mailbox for `TAD0._GRT`/`_SRT`.
    pub acpi_mailbox_phys: u64,
    /// `EfiRuntimeServicesData | EFI_MEMORY_RUNTIME` snapshot page for `PrivateTimeRuntimeDxe`.
    pub uefi_snapshot_phys: u64,
    /// `EfiRuntimeServicesData | EFI_MEMORY_RUNTIME` writable request mailbox for UEFI runtime.
    pub uefi_mailbox_phys: u64,
}

impl ClockMemoryLayout {
    /// Validates that all 4 pages are non-zero, 4 KiB aligned, and mutually distinct.
    pub fn validate(&self) -> Result<(), ClockError> {
        let pages: [u64; 4] = [
            self.acpi_snapshot_phys,
            self.acpi_mailbox_phys,
            self.uefi_snapshot_phys,
            self.uefi_mailbox_phys,
        ];
        for (i, &p) in pages.iter().enumerate() {
            if p == 0 || !p.is_multiple_of(4096) || p.checked_add(4096).is_none() {
                return Err(ClockError::InvalidLayout(format!(
                    "clock page {i} ({p:#x}) is zero, unaligned, or overflows"
                )));
            }
            for &other in &pages[i + 1..] {
                if p == other {
                    return Err(ClockError::InvalidLayout(format!(
                        "duplicate clock page address {p:#x}"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Calendar civil time shared across ACPI 6.4 §9.18.3 and UEFI 2.10 §8.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CivilTime {
    /// Year `1900..=9999`.
    pub year: u16,
    /// Month `1..=12`.
    pub month: u8,
    /// Day `1..=days_in_month(year, month)`.
    pub day: u8,
    /// Hour `0..=23`.
    pub hour: u8,
    /// Minute `0..=59`.
    pub minute: u8,
    /// Second `0..=59`.
    pub second: u8,
    /// Nanosecond `0..=999_999_999`.
    pub nanosecond: u32,
    /// Minutes offset from UTC (`-1440..=1440`, `LocalTime = UTC - TimeZone`) or `2047`.
    pub timezone: i16,
    /// Daylight savings bitmask (only bits 0 and 1 defined).
    pub daylight: u8,
}

impl CivilTime {
    /// Validates Gregorian calendar bounds (including century leap years 2000 vs 2100),
    /// timezone range, daylight flags, and nanoseconds.
    pub fn validate(&self) -> Result<(), ClockError> {
        if !(1900..=9999).contains(&self.year) {
            return Err(ClockError::InvalidTime(format!(
                "year {} out of 1900..=9999",
                self.year
            )));
        }
        if !(1..=12).contains(&self.month) {
            return Err(ClockError::InvalidTime(format!(
                "month {} out of 1..=12",
                self.month
            )));
        }
        let max_day: u8 = days_in_month(self.year, self.month);
        if self.day < 1 || self.day > max_day {
            return Err(ClockError::InvalidTime(format!(
                "day {} out of 1..={max_day} for {:04}-{:02}",
                self.day, self.year, self.month
            )));
        }
        if self.hour > 23 || self.minute > 59 || self.second > 59 {
            return Err(ClockError::InvalidTime(String::from(
                "hour/minute/second out of bounds",
            )));
        }
        if self.nanosecond >= 1_000_000_000 {
            return Err(ClockError::InvalidTime(format!(
                "nanosecond {} >= 1_000_000_000",
                self.nanosecond
            )));
        }
        if self.timezone != TIMEZONE_UNSPECIFIED && !(-1440..=1440).contains(&self.timezone) {
            return Err(ClockError::InvalidTime(format!(
                "timezone {} outside -1440..=1440 and != 0x07FF",
                self.timezone
            )));
        }
        if (self.daylight & !0x03u8) != 0 {
            return Err(ClockError::InvalidTime(format!(
                "reserved daylight bits set: {:#x}",
                self.daylight
            )));
        }
        Ok(())
    }

    /// Converts validated civil time into local civil seconds since `1970-01-01 00:00:00`.
    pub fn to_civil_seconds(&self) -> Result<i64, ClockError> {
        self.validate()?;
        let days: i64 = days_from_civil(
            i64::from(self.year),
            u32::from(self.month),
            u32::from(self.day),
        );
        days.checked_mul(86_400)
            .and_then(|s: i64| s.checked_add(i64::from(self.hour) * 3_600))
            .and_then(|s: i64| s.checked_add(i64::from(self.minute) * 60))
            .and_then(|s: i64| s.checked_add(i64::from(self.second)))
            .ok_or_else(|| ClockError::InvalidTime(String::from("civil seconds overflow")))
    }

    /// Converts validated civil time into signed `i128` local civil nanoseconds since `1970-01-01`.
    pub fn to_civil_ns(&self) -> Result<i128, ClockError> {
        let secs: i64 = self.to_civil_seconds()?;
        i128::from(secs)
            .checked_mul(1_000_000_000i128)
            .and_then(|ns: i128| ns.checked_add(i128::from(self.nanosecond)))
            .ok_or_else(|| ClockError::InvalidTime(String::from("civil nanoseconds overflow")))
    }

    /// Converts signed `i128` local civil nanoseconds back into a validated `CivilTime`.
    pub fn from_civil_ns(civil_ns: i128, timezone: i16, daylight: u8) -> Result<Self, ClockError> {
        let secs_128: i128 = civil_ns.div_euclid(1_000_000_000i128);
        let ns_128: i128 = civil_ns.rem_euclid(1_000_000_000i128);
        let secs: i64 = i64::try_from(secs_128)
            .map_err(|_| ClockError::InvalidTime(String::from("civil seconds out of i64")))?;
        let nanosecond: u32 = u32::try_from(ns_128)
            .map_err(|_| ClockError::InvalidTime(String::from("nanosecond conversion error")))?;
        Self::from_civil_seconds(secs, nanosecond, timezone, daylight)
    }

    /// Converts local civil seconds since `1970-01-01 00:00:00` back into a `CivilTime`.
    pub fn from_civil_seconds(
        secs: i64,
        nanosecond: u32,
        timezone: i16,
        daylight: u8,
    ) -> Result<Self, ClockError> {
        let days: i64 = secs.div_euclid(86_400);
        let rem: i64 = secs.rem_euclid(86_400);
        let (y, m, d): (i64, u32, u32) = civil_from_days(days);
        let year: u16 = u16::try_from(y)
            .map_err(|_| ClockError::InvalidTime(format!("year {y} out of u16 range")))?;
        let time: Self = Self {
            year,
            month: m as u8,
            day: d as u8,
            hour: (rem / 3_600) as u8,
            minute: ((rem % 3_600) / 60) as u8,
            second: (rem % 60) as u8,
            nanosecond,
            timezone,
            daylight,
        };
        time.validate()?;
        Ok(time)
    }

    /// Encodes the exact 16-byte ACPI 6.4 §9.18.3 `_GRT` / `_SRT` buffer.
    ///
    /// Per ACPI 6.4 §9.18 (`Milliseconds` range `1..=1000`), encodes `1 + floor(ns / 1_000_000)` (P1-7).
    pub fn to_acpi_grt_bytes(&self, valid: bool) -> Result<[u8; 16], ClockError> {
        self.validate()?;
        let mut out: [u8; 16] = [0u8; 16];
        let ms: u16 = 1u16 + (self.nanosecond / 1_000_000) as u16;
        out[0..2].copy_from_slice(&self.year.to_le_bytes());
        out[2] = self.month;
        out[3] = self.day;
        out[4] = self.hour;
        out[5] = self.minute;
        out[6] = self.second;
        out[7] = u8::from(valid);
        out[8..10].copy_from_slice(&ms.to_le_bytes());
        out[10..12].copy_from_slice(&self.timezone.to_le_bytes());
        out[12] = self.daylight;
        // Bytes 13..16 reserved = 0.
        Ok(out)
    }

    /// Decodes and strictly validates an ACPI 6.4 §9.18.3 `_SRT` 16-byte buffer (P1-7).
    ///
    /// Requires `Milliseconds` in `1..=1000` (converting `(ms - 1) * 1_000_000` ns) and zero reserved bytes.
    pub fn from_acpi_srt_bytes(raw: &[u8; 16]) -> Result<Self, ClockError> {
        if raw[13] != 0 || raw[14] != 0 || raw[15] != 0 {
            return Err(ClockError::InvalidTime(String::from(
                "ACPI _SRT reserved bytes 13..16 must be zero",
            )));
        }
        let ms: u16 = u16::from_le_bytes([raw[8], raw[9]]);
        if !(1..=1000).contains(&ms) {
            return Err(ClockError::InvalidTime(format!(
                "ACPI _SRT milliseconds {ms} out of 1..=1000"
            )));
        }
        let time: Self = Self {
            year: u16::from_le_bytes([raw[0], raw[1]]),
            month: raw[2],
            day: raw[3],
            hour: raw[4],
            minute: raw[5],
            second: raw[6],
            nanosecond: u32::from(ms - 1) * 1_000_000,
            timezone: i16::from_le_bytes([raw[10], raw[11]]),
            daylight: raw[12],
        };
        time.validate()?;
        Ok(time)
    }

    /// Encodes the exact 16-byte UEFI 2.10 §8.3 `EFI_TIME` structure preserving full nanoseconds (P1-7).
    pub fn to_efi_time_bytes(&self) -> Result<[u8; 16], ClockError> {
        self.validate()?;
        let mut out: [u8; 16] = [0u8; 16];
        out[0..2].copy_from_slice(&self.year.to_le_bytes());
        out[2] = self.month;
        out[3] = self.day;
        out[4] = self.hour;
        out[5] = self.minute;
        out[6] = self.second;
        out[7] = 0; // Pad1
        out[8..12].copy_from_slice(&self.nanosecond.to_le_bytes());
        out[12..14].copy_from_slice(&self.timezone.to_le_bytes());
        out[14] = self.daylight;
        out[15] = 0; // Pad2
        Ok(out)
    }

    /// Decodes a public UEFI 2.10 §§8.3-8.4 `EFI_TIME` caller argument, ignoring unspecified
    /// `Pad1`/`Pad2` bytes (`raw[7]`, `raw[15]`) so OS callers passing uninitialized padding succeed
    /// while canonical internal mailbox encoding (`to_efi_time_bytes`) always zero-normalizes them.
    pub fn from_efi_time_public_bytes(raw: &[u8; 16]) -> Result<Self, ClockError> {
        let mut normalized: [u8; 16] = *raw;
        normalized[7] = 0;
        normalized[15] = 0;
        Self::from_efi_time_bytes(&normalized)
    }

    /// Decodes and strictly validates a canonical internal 16-byte UEFI `EFI_TIME` mailbox buffer
    /// preserving full nanoseconds and requiring zeroed `Pad1`/`Pad2` bytes (P1-7).
    pub fn from_efi_time_bytes(raw: &[u8; 16]) -> Result<Self, ClockError> {
        if raw[7] != 0 || raw[15] != 0 {
            return Err(ClockError::InvalidTime(String::from(
                "EFI_TIME Pad1/Pad2 bytes must be zero",
            )));
        }
        let time: Self = Self {
            year: u16::from_le_bytes([raw[0], raw[1]]),
            month: raw[2],
            day: raw[3],
            hour: raw[4],
            minute: raw[5],
            second: raw[6],
            nanosecond: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            timezone: i16::from_le_bytes([raw[12], raw[13]]),
            daylight: raw[14],
        };
        time.validate()?;
        Ok(time)
    }
}

/// Exact 80-byte ABI v2 shared-memory clock snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockSnapshot {
    pub magic: [u8; 4],
    pub version: u16,
    pub header_size: u16,
    pub epoch: u64,
    pub sequence: u32,
    pub flags: u32,
    pub monotonic_tick_anchor: u64,
    pub frequency_hz: u64,
    pub local_civil_seconds: i64,
    pub nanoseconds: u32,
    pub timezone: i16,
    pub daylight: u8,
    pub reserved0: u8,
    pub acpi_grt: [u8; 16],
    pub acknowledged_request_id: u32,
    pub request_result: i32,
}

impl ClockSnapshot {
    /// Serializes the exact 80-byte little-endian snapshot wire header.
    pub fn to_bytes(&self) -> [u8; CLOCK_SNAPSHOT_SIZE] {
        let mut out: [u8; CLOCK_SNAPSHOT_SIZE] = [0u8; CLOCK_SNAPSHOT_SIZE];
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.header_size.to_le_bytes());
        out[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        out[16..20].copy_from_slice(&self.sequence.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out[24..32].copy_from_slice(&self.monotonic_tick_anchor.to_le_bytes());
        out[32..40].copy_from_slice(&self.frequency_hz.to_le_bytes());
        out[40..48].copy_from_slice(&self.local_civil_seconds.to_le_bytes());
        out[48..52].copy_from_slice(&self.nanoseconds.to_le_bytes());
        out[52..54].copy_from_slice(&self.timezone.to_le_bytes());
        out[54] = self.daylight;
        out[55] = self.reserved0;
        out[56..72].copy_from_slice(&self.acpi_grt);
        out[72..76].copy_from_slice(&self.acknowledged_request_id.to_le_bytes());
        out[76..80].copy_from_slice(&self.request_result.to_le_bytes());
        out
    }

    /// Parses an 80-byte snapshot header without validating seqlock stability.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, ClockError> {
        if raw.len() < CLOCK_SNAPSHOT_SIZE {
            return Err(ClockError::IncoherentSnapshot(String::from(
                "clock snapshot truncated",
            )));
        }
        let mut magic: [u8; 4] = [0u8; 4];
        magic.copy_from_slice(&raw[0..4]);
        let mut acpi_grt: [u8; 16] = [0u8; 16];
        acpi_grt.copy_from_slice(&raw[56..72]);
        Ok(Self {
            magic,
            version: u16::from_le_bytes([raw[4], raw[5]]),
            header_size: u16::from_le_bytes([raw[6], raw[7]]),
            epoch: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            sequence: u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]),
            flags: u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]),
            monotonic_tick_anchor: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            frequency_hz: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            local_civil_seconds: i64::from_le_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
            nanoseconds: u32::from_le_bytes([raw[48], raw[49], raw[50], raw[51]]),
            timezone: i16::from_le_bytes([raw[52], raw[53]]),
            daylight: raw[54],
            reserved0: raw[55],
            acpi_grt,
            acknowledged_request_id: u32::from_le_bytes([raw[72], raw[73], raw[74], raw[75]]),
            request_result: i32::from_le_bytes([raw[76], raw[77], raw[78], raw[79]]),
        })
    }

    /// Reconstructs the `CivilTime` projected inside this snapshot.
    pub fn civil_time(&self) -> Result<CivilTime, ClockError> {
        CivilTime::from_civil_seconds(
            self.local_civil_seconds,
            self.nanoseconds,
            self.timezone,
            self.daylight,
        )
    }
}

/// Exact 44-byte ABI v2 writable clock request mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockMailbox {
    pub epoch: u64,
    pub request_id: u32,
    pub op: u32,
    pub time_input: [u8; 16],
    pub expiry_tick: u64,
    pub published_request_id: u32,
}

impl ClockMailbox {
    /// Serializes the exact 44-byte little-endian mailbox wire layout.
    pub fn to_bytes(&self) -> [u8; CLOCK_MAILBOX_SIZE] {
        let mut out: [u8; CLOCK_MAILBOX_SIZE] = [0u8; CLOCK_MAILBOX_SIZE];
        out[0..8].copy_from_slice(&self.epoch.to_le_bytes());
        out[8..12].copy_from_slice(&self.request_id.to_le_bytes());
        out[12..16].copy_from_slice(&self.op.to_le_bytes());
        out[16..32].copy_from_slice(&self.time_input);
        out[32..40].copy_from_slice(&self.expiry_tick.to_le_bytes());
        out[40..44].copy_from_slice(&self.published_request_id.to_le_bytes());
        out
    }

    /// Parses a 44-byte mailbox header.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, ClockError> {
        if raw.len() < CLOCK_MAILBOX_SIZE {
            return Err(ClockError::RejectedRequest(String::from(
                "clock mailbox truncated",
            )));
        }
        let mut time_input: [u8; 16] = [0u8; 16];
        time_input.copy_from_slice(&raw[16..32]);
        Ok(Self {
            epoch: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            request_id: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            op: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            time_input,
            expiry_tick: u64::from_le_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            published_request_id: u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]]),
        })
    }
}

/// Which channel (`Acpi` = `TAD0` NVS, `Uefi` = `PrivateTimeRuntimeDxe` RuntimeData) owns a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockChannel {
    Acpi,
    Uefi,
}

/// Four zero-padded 4 KiB pages backing the ACPI NVS and UEFI Runtime clock projections.
#[derive(Debug, Clone)]
pub struct SharedClockPages {
    pub acpi_snapshot: Vec<u8>,
    pub acpi_mailbox: Vec<u8>,
    pub uefi_snapshot: Vec<u8>,
    pub uefi_mailbox: Vec<u8>,
}

impl Default for SharedClockPages {
    fn default() -> Self {
        Self {
            acpi_snapshot: vec![0u8; CLOCK_PAGE_SIZE],
            acpi_mailbox: vec![0u8; CLOCK_PAGE_SIZE],
            uefi_snapshot: vec![0u8; CLOCK_PAGE_SIZE],
            uefi_mailbox: vec![0u8; CLOCK_PAGE_SIZE],
        }
    }
}

impl SharedClockPages {
    /// Returns an immutable slice for a channel's snapshot page.
    pub fn snapshot_page(&self, channel: ClockChannel) -> &[u8] {
        match channel {
            ClockChannel::Acpi => &self.acpi_snapshot,
            ClockChannel::Uefi => &self.uefi_snapshot,
        }
    }

    /// Returns a mutable slice for a channel's snapshot page.
    pub fn snapshot_page_mut(&mut self, channel: ClockChannel) -> &mut [u8] {
        match channel {
            ClockChannel::Acpi => &mut self.acpi_snapshot,
            ClockChannel::Uefi => &mut self.uefi_snapshot,
        }
    }

    /// Returns an immutable slice for a channel's mailbox page.
    pub fn mailbox_page(&self, channel: ClockChannel) -> &[u8] {
        match channel {
            ClockChannel::Acpi => &self.acpi_mailbox,
            ClockChannel::Uefi => &self.uefi_mailbox,
        }
    }

    /// Returns a mutable slice for a channel's mailbox page.
    pub fn mailbox_page_mut(&mut self, channel: ClockChannel) -> &mut [u8] {
        match channel {
            ClockChannel::Acpi => &mut self.acpi_mailbox,
            ClockChannel::Uefi => &mut self.uefi_mailbox,
        }
    }

    /// Writes a mailbox request following the exact publication ordering:
    /// clear `published_request_id` (offset 40) -> write request fields -> publish nonzero ID last.
    pub fn publish_mailbox_request(
        &mut self,
        channel: ClockChannel,
        req: ClockMailbox,
    ) -> Result<(), ClockError> {
        if req.request_id == 0 || req.published_request_id != req.request_id {
            return Err(ClockError::RejectedRequest(String::from(
                "mailbox request_id and published_request_id must match and be non-zero",
            )));
        }
        let page: &mut [u8] = self.mailbox_page_mut(channel);
        // R9-P2-05: Validate backing mailbox slice length before indexing!
        if page.len() < CLOCK_MAILBOX_SIZE {
            return Err(ClockError::InvalidLayout(format!(
                "clock mailbox page length {} is smaller than {CLOCK_MAILBOX_SIZE}",
                page.len()
            )));
        }
        page[40..44].copy_from_slice(&0u32.to_le_bytes());
        let bytes: [u8; CLOCK_MAILBOX_SIZE] = req.to_bytes();
        page[0..40].copy_from_slice(&bytes[0..40]);
        page[40..44].copy_from_slice(&req.published_request_id.to_le_bytes());
        Ok(())
    }
}

/// Persisted partition clock state across restarts with explicit clock-domain identity (P1-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedClockState {
    /// Local civil nanoseconds since `1970-01-01 00:00:00` at the anchor instant.
    pub anchor_civil_ns: i128,
    /// Host monotonic tick at the anchor instant.
    pub anchor_ticks: u64,
    /// Host monotonic tick frequency in Hz (`1_000_000`).
    pub frequency_hz: u64,
    /// Timezone minutes offset from UTC (`-1440..=1440` or `2047`).
    pub timezone: i16,
    /// Daylight savings bitmask.
    pub daylight: u8,
    /// Monotonic clock-domain identity (changes on host reboot / clock source reset).
    pub clock_domain_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ChannelAckState {
    sequence: u32,
    last_committed_request_id: u32,
    last_result: i32,
    /// Complete canonical identity `(op, time_input, expiry_tick)` of `last_committed_request_id`
    /// so changed-content replays with the same ID are strictly rejected (`R8-P0-01`).
    last_committed_identity: Option<(u32, [u8; 16], u64)>,
}

impl ChannelAckState {
    fn new() -> Self {
        Self {
            sequence: 0,
            last_committed_request_id: 0,
            last_result: 0,
            last_committed_identity: None,
        }
    }
}

/// Single authoritative partition clock writer synchronizing ACPI NVS and UEFI Runtime projections.
#[derive(Debug, Clone)]
pub struct ClockAuthority {
    epoch: u64,
    clock_domain_id: u64,
    frequency_hz: u64,
    anchor_civil_ns: i128,
    anchor_ticks: u64,
    /// Monotonic publication history separate from adjustable civil-time anchor (`R8-P1-04`).
    last_published_tick: Option<u64>,
    stalled_publications: u32,
    timezone: i16,
    daylight: u8,
    set_supported: bool,
    valid: bool,
    acpi_state: ChannelAckState,
    uefi_state: ChannelAckState,
}

impl ClockAuthority {
    /// Maximum consecutive identical-tick publications allowed before clearing `CLOCK_FLAG_PROGRESSING` (`R8-P1-04`).
    pub const MAX_SAME_TICK_BURST: u32 = 8;

    /// Creates a new progressing clock authority anchored at `(initial_time, now_ticks)`.
    pub fn new(
        epoch: u64,
        clock_domain_id: u64,
        initial_time: CivilTime,
        now_ticks: u64,
        frequency_hz: u64,
    ) -> Result<Self, ClockError> {
        if epoch == 0 || clock_domain_id == 0 || frequency_hz != CLOCK_DEFAULT_HZ {
            return Err(ClockError::InvalidLayout(format!(
                "ABI v2 requires non-zero epoch, clock_domain_id, and frequency_hz == {CLOCK_DEFAULT_HZ}"
            )));
        }
        let anchor_civil_ns: i128 = initial_time.to_civil_ns()?;
        Ok(Self {
            epoch,
            clock_domain_id,
            frequency_hz,
            anchor_civil_ns,
            anchor_ticks: now_ticks,
            last_published_tick: None,
            stalled_publications: 0,
            timezone: initial_time.timezone,
            daylight: initial_time.daylight,
            set_supported: true,
            valid: true,
            acpi_state: ChannelAckState::new(),
            uefi_state: ChannelAckState::new(),
        })
    }

    /// Configures whether `SET` updates are advertised and accepted (for read-only clock tests).
    pub fn with_set_supported(mut self, enabled: bool) -> Self {
        self.set_supported = enabled;
        self
    }

    /// Exports durable anchor state including fractional nanoseconds, frequency, and clock-domain ID.
    pub fn persist_state(&self) -> PersistedClockState {
        PersistedClockState {
            anchor_civil_ns: self.anchor_civil_ns,
            anchor_ticks: self.anchor_ticks,
            frequency_hz: self.frequency_hz,
            timezone: self.timezone,
            daylight: self.daylight,
            clock_domain_id: self.clock_domain_id,
        }
    }

    /// Restores a persisted clock anchor for a new partition `epoch` (P1-10).
    ///
    /// - Same `clock_domain_id`: verifies `now_ticks >= persisted.anchor_ticks` and continues seamlessly.
    /// - Different `clock_domain_id` (e.g. after host reboot): REQUIRES `Some(trusted_elapsed_ns >= 0)`
    ///   from a trusted external time source, otherwise rejects cleanly!
    pub fn restore(
        epoch: u64,
        persisted: PersistedClockState,
        current_clock_domain_id: u64,
        now_ticks: u64,
        trusted_elapsed_ns: Option<i128>,
    ) -> Result<Self, ClockError> {
        if epoch == 0 || current_clock_domain_id == 0 || persisted.frequency_hz != CLOCK_DEFAULT_HZ
        {
            return Err(ClockError::InvalidLayout(format!(
                "restore requires non-zero epoch, clock_domain_id, and frequency_hz == {CLOCK_DEFAULT_HZ}"
            )));
        }
        let (new_civil_ns, new_anchor_ticks): (i128, u64) =
            if current_clock_domain_id == persisted.clock_domain_id {
                if now_ticks < persisted.anchor_ticks {
                    return Err(ClockError::RejectedRequest(String::from(
                        "monotonic tick regressed within persisted clock domain",
                    )));
                }
                (persisted.anchor_civil_ns, persisted.anchor_ticks)
            } else {
                let elapsed_ns: i128 = trusted_elapsed_ns.ok_or_else(|| {
                    ClockError::RejectedRequest(String::from(
                        "clock domain changed without trusted elapsed-time source",
                    ))
                })?;
                if elapsed_ns < 0 {
                    return Err(ClockError::RejectedRequest(String::from(
                        "negative trusted elapsed time rejected",
                    )));
                }
                let advanced: i128 = persisted
                    .anchor_civil_ns
                    .checked_add(elapsed_ns)
                    .ok_or_else(|| {
                        ClockError::InvalidTime(String::from("restored civil_ns overflow"))
                    })?;
                (advanced, now_ticks)
            };

        let auth: Self = Self {
            epoch,
            clock_domain_id: current_clock_domain_id,
            frequency_hz: persisted.frequency_hz,
            anchor_civil_ns: new_civil_ns,
            anchor_ticks: new_anchor_ticks,
            last_published_tick: None,
            stalled_publications: 0,
            timezone: persisted.timezone,
            daylight: persisted.daylight,
            set_supported: true,
            valid: true,
            acpi_state: ChannelAckState::new(),
            uefi_state: ChannelAckState::new(),
        };
        // Verify restored time is still within valid Gregorian calendar range at `now_ticks`.
        if auth.current_civil_time(now_ticks).is_err() {
            return Err(ClockError::InvalidTime(String::from(
                "restored clock time outside valid 1900..=9999 calendar range",
            )));
        }
        Ok(auth)
    }

    /// Returns the active partition epoch.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Computes exact current `CivilTime` at `now_ticks` using checked `i128` nanosecond math (P1-9).
    pub fn current_civil_time(&self, now_ticks: u64) -> Result<CivilTime, ClockError> {
        if !self.valid {
            return Err(ClockError::IncoherentSnapshot(String::from(
                "clock authority is invalidated",
            )));
        }
        let delta_ticks: u64 = now_ticks.checked_sub(self.anchor_ticks).ok_or_else(|| {
            ClockError::InvalidTime(format!(
                "now_ticks ({now_ticks}) < anchor_ticks ({})",
                self.anchor_ticks
            ))
        })?;
        let delta_ns: i128 = i128::from(delta_ticks)
            .checked_mul(1_000_000_000i128)
            .ok_or_else(|| ClockError::InvalidTime(String::from("delta_ticks * 1e9 overflow")))?
            / i128::from(self.frequency_hz);
        let civil_ns: i128 = self
            .anchor_civil_ns
            .checked_add(delta_ns)
            .ok_or_else(|| ClockError::InvalidTime(String::from("civil_ns overflow")))?;
        CivilTime::from_civil_ns(civil_ns, self.timezone, self.daylight)
    }

    /// Publishes synchronized ABI v2 snapshots into BOTH ACPI NVS and UEFI Runtime pages using
    /// observable `odd -> ordered payload write -> even` seqlock transitions (P1-6).
    ///
    /// On calendar overflow / publication failure, explicitly invalidates BOTH projections (P1-9).
    pub fn publish_both(
        &mut self,
        pages: &mut SharedClockPages,
        now_ticks: u64,
    ) -> Result<(), ClockError> {
        self.publish_both_with_observer(pages, now_ticks, |_, _| {})
    }

    /// Same as `publish_both`, invoking `on_odd_phase(channel, page_bytes)` while the sequence
    /// number is ODD so unit tests can directly observe mid-write seqlock protection (P1-6).
    pub fn publish_both_with_observer<F>(
        &mut self,
        pages: &mut SharedClockPages,
        now_ticks: u64,
        mut on_odd_phase: F,
    ) -> Result<(), ClockError>
    where
        F: FnMut(ClockChannel, &[u8]),
    {
        // R8-P1-04: Track monotonic publication history independently from adjustable civil anchor!
        if let Some(prev_tick) = self.last_published_tick {
            if now_ticks < prev_tick {
                self.valid = false;
                let _ = self.write_channel_snapshot(
                    ClockChannel::Acpi,
                    pages,
                    prev_tick,
                    None,
                    false,
                    &mut on_odd_phase,
                );
                let _ = self.write_channel_snapshot(
                    ClockChannel::Uefi,
                    pages,
                    prev_tick,
                    None,
                    false,
                    &mut on_odd_phase,
                );
                return Err(ClockError::InvalidTime(format!(
                    "monotonic tick regressed during publish ({now_ticks} < {prev_tick})"
                )));
            } else if now_ticks == prev_tick {
                self.stalled_publications = self.stalled_publications.saturating_add(1);
            } else {
                self.stalled_publications = 0;
            }
        }
        let progressing: bool = self.stalled_publications <= Self::MAX_SAME_TICK_BURST;

        match self.current_civil_time(now_ticks) {
            Ok(civil) => {
                self.last_published_tick = Some(now_ticks);
                self.write_channel_snapshot(
                    ClockChannel::Acpi,
                    pages,
                    now_ticks,
                    Some(civil),
                    progressing,
                    &mut on_odd_phase,
                )?;
                self.write_channel_snapshot(
                    ClockChannel::Uefi,
                    pages,
                    now_ticks,
                    Some(civil),
                    progressing,
                    &mut on_odd_phase,
                )?;
                Ok(())
            }
            Err(err) => {
                self.valid = false;
                let _ = self.write_channel_snapshot(
                    ClockChannel::Acpi,
                    pages,
                    now_ticks,
                    None,
                    false,
                    &mut on_odd_phase,
                );
                let _ = self.write_channel_snapshot(
                    ClockChannel::Uefi,
                    pages,
                    now_ticks,
                    None,
                    false,
                    &mut on_odd_phase,
                );
                Err(err)
            }
        }
    }

    fn write_channel_snapshot<F>(
        &mut self,
        channel: ClockChannel,
        pages: &mut SharedClockPages,
        now_ticks: u64,
        civil: Option<CivilTime>,
        progressing: bool,
        on_odd_phase: &mut F,
    ) -> Result<(), ClockError>
    where
        F: FnMut(ClockChannel, &[u8]),
    {
        let st: &mut ChannelAckState = match channel {
            ClockChannel::Acpi => &mut self.acpi_state,
            ClockChannel::Uefi => &mut self.uefi_state,
        };
        let odd_seq: u32 = st.sequence.wrapping_add(1) | 1;
        let even_seq: u32 = odd_seq.wrapping_add(1);
        st.sequence = even_seq;

        let ack_id: u32 = st.last_committed_request_id;
        let ack_res: i32 = st.last_result;

        let (flags, secs, ns, tz, dl, acpi_grt): (u32, i64, u32, i16, u8, [u8; 16]) =
            if let Some(c) = civil {
                let mut f: u32 = CLOCK_FLAG_VALID;
                if progressing {
                    f |= CLOCK_FLAG_PROGRESSING;
                }
                if self.set_supported {
                    f |= CLOCK_FLAG_SET_SUPPORTED;
                }
                let secs: i64 = c.to_civil_seconds()?;
                let grt: [u8; 16] = c.to_acpi_grt_bytes(true)?;
                (f, secs, c.nanosecond, c.timezone, c.daylight, grt)
            } else {
                (0, 0, 0, TIMEZONE_UNSPECIFIED, 0, [0u8; 16])
            };

        let snap: ClockSnapshot = ClockSnapshot {
            magic: CLOCK_SNAPSHOT_MAGIC,
            version: CLOCK_ABI_VERSION,
            header_size: CLOCK_SNAPSHOT_SIZE as u16,
            epoch: self.epoch,
            sequence: even_seq,
            flags,
            monotonic_tick_anchor: now_ticks,
            frequency_hz: self.frequency_hz,
            local_civil_seconds: secs,
            nanoseconds: ns,
            timezone: tz,
            daylight: dl,
            reserved0: 0,
            acpi_grt,
            acknowledged_request_id: ack_id,
            request_result: ack_res,
        };

        let page: &mut [u8] = pages.snapshot_page_mut(channel);
        // R9-P2-05: Validate backing page length before indexing so shortened vectors return Err (never panic!).
        if page.len() < CLOCK_SNAPSHOT_SIZE {
            return Err(ClockError::InvalidLayout(format!(
                "clock snapshot page length {} is smaller than {CLOCK_SNAPSHOT_SIZE}",
                page.len()
            )));
        }
        // Step 1: Write ODD sequence so concurrent readers detect write-in-progress!
        page[16..20].copy_from_slice(&odd_seq.to_le_bytes());
        on_odd_phase(channel, page);

        // Step 2: Write ordered payload bytes (keep sequence odd until complete), zero unused page tail.
        let mut wire: [u8; CLOCK_SNAPSHOT_SIZE] = snap.to_bytes();
        wire[16..20].copy_from_slice(&odd_seq.to_le_bytes());
        page[0..CLOCK_SNAPSHOT_SIZE].copy_from_slice(&wire);
        page[CLOCK_SNAPSHOT_SIZE..].fill(0);

        // Step 3: Commit EVEN sequence!
        page[16..20].copy_from_slice(&even_seq.to_le_bytes());
        Ok(())
    }

    /// Executes `apply_state` followed by `publish_both(pages, now_ticks)` transactionally:
    /// if publication fails (e.g. civil calendar overflow), EVERY authority field and BOTH
    /// snapshot page buffers are rolled back atomically (`R9-P1-01`).
    fn publish_both_transactional<F>(
        &mut self,
        pages: &mut SharedClockPages,
        now_ticks: u64,
        apply_state: F,
    ) -> Result<(), ClockError>
    where
        F: FnOnce(&mut Self),
    {
        let prev_anchor_ns: i128 = self.anchor_civil_ns;
        let prev_anchor_ticks: u64 = self.anchor_ticks;
        let prev_tz: i16 = self.timezone;
        let prev_dl: u8 = self.daylight;
        let prev_valid: bool = self.valid;
        let prev_last_published_tick: Option<u64> = self.last_published_tick;
        let prev_stalled_publications: u32 = self.stalled_publications;
        let prev_acpi_state: ChannelAckState = self.acpi_state;
        let prev_uefi_state: ChannelAckState = self.uefi_state;
        let prev_acpi_snap: Vec<u8> = pages.acpi_snapshot.clone();
        let prev_uefi_snap: Vec<u8> = pages.uefi_snapshot.clone();

        apply_state(self);

        if let Err(err) = self.publish_both(pages, now_ticks) {
            self.anchor_civil_ns = prev_anchor_ns;
            self.anchor_ticks = prev_anchor_ticks;
            self.timezone = prev_tz;
            self.daylight = prev_dl;
            self.valid = prev_valid;
            self.last_published_tick = prev_last_published_tick;
            self.stalled_publications = prev_stalled_publications;
            self.acpi_state = prev_acpi_state;
            self.uefi_state = prev_uefi_state;
            pages.acpi_snapshot = prev_acpi_snap;
            pages.uefi_snapshot = prev_uefi_snap;
            return Err(err);
        }
        Ok(())
    }

    /// Processes a pending mailbox request on `channel` with double-sampled publication ID,
    /// per-channel idempotency (at-most-once SET), expiry acknowledgement, and synchronized
    /// republication to BOTH channels (P1-7, P1-8, R9-P1-01).
    ///
    /// Returns `Ok(true)` if a request was processed/acknowledged, or `Ok(false)` if idle.
    pub fn poll_mailbox(
        &mut self,
        channel: ClockChannel,
        pages: &mut SharedClockPages,
        now_ticks: u64,
    ) -> Result<bool, ClockError> {
        // R9-P2-05: Validate all backing page slices before indexing!
        if pages.acpi_snapshot.len() < CLOCK_SNAPSHOT_SIZE
            || pages.uefi_snapshot.len() < CLOCK_SNAPSHOT_SIZE
            || pages.mailbox_page(channel).len() < CLOCK_MAILBOX_SIZE
        {
            return Err(ClockError::InvalidLayout(String::from(
                "SharedClockPages backing slice shorter than clock ABI structure",
            )));
        }
        let mb_page: &[u8] = pages.mailbox_page(channel);
        let pub1: u32 = u32::from_le_bytes([mb_page[40], mb_page[41], mb_page[42], mb_page[43]]);
        if pub1 == 0 {
            return Ok(false);
        }
        let req: ClockMailbox = ClockMailbox::from_bytes(mb_page)?;
        let pub2: u32 = u32::from_le_bytes([mb_page[40], mb_page[41], mb_page[42], mb_page[43]]);
        if pub1 != pub2 || req.request_id != pub1 {
            // Torn mailbox write in progress; ignore until stable.
            return Ok(false);
        }
        if req.epoch != self.epoch {
            return Err(ClockError::RejectedRequest(format!(
                "stale mailbox epoch {} (active {})",
                req.epoch, self.epoch
            )));
        }

        // R9-P1-01: Validate monotonic tick progression TRANSACTIONALLY BEFORE mutating ANY state,
        // including BEFORE first publication (falling back to `self.anchor_ticks`)!
        let min_monotonic_tick: u64 = self.last_published_tick.unwrap_or(self.anchor_ticks);
        if now_ticks < min_monotonic_tick {
            return Err(ClockError::InvalidTime(format!(
                "monotonic tick regressed during mailbox poll ({now_ticks} < {min_monotonic_tick})"
            )));
        }

        let (last_committed, last_identity): (u32, Option<(u32, [u8; 16], u64)>) = match channel {
            ClockChannel::Acpi => (
                self.acpi_state.last_committed_request_id,
                self.acpi_state.last_committed_identity,
            ),
            ClockChannel::Uefi => (
                self.uefi_state.last_committed_request_id,
                self.uefi_state.last_committed_identity,
            ),
        };

        // P1-8 / R8-P0-01 / R9-P1-01: Idempotent replay ONLY when `(op, time_input, expiry_tick)`
        // matches the exact canonical committed request, routed through the SAME transactional
        // publication helper so calendar overflow cannot invalidate live projections!
        if req.request_id == last_committed {
            if last_identity != Some((req.op, req.time_input, req.expiry_tick)) {
                return Err(ClockError::RejectedRequest(format!(
                    "changed-content replay for already-committed request_id {}",
                    req.request_id
                )));
            }
            self.publish_both_transactional(pages, now_ticks, |_| {})?;
            return Ok(true);
        }
        // Strictly monotonic next expected request_id (no wrap-around within an epoch!).
        let expected_next: u32 = last_committed.checked_add(1).ok_or_else(|| {
            ClockError::RejectedRequest(String::from("request_id exhausted; epoch reset required"))
        })?;
        if req.request_id != expected_next {
            return Err(ClockError::RejectedRequest(format!(
                "unexpected request_id {} (expected {expected_next})",
                req.request_id
            )));
        }

        // Compute candidate civil-time transition first so a failed publish cannot leave partial state!
        let mut pending_civil_update: Option<(i128, i16, u8)> = None;
        let res_code: i32 = if now_ticks >= req.expiry_tick {
            // Acknowledge expired request explicitly with -ETIMEDOUT without mutating clock!
            -110
        } else {
            match req.op {
                MAILBOX_OP_GET => 0,
                MAILBOX_OP_SET => {
                    if !self.set_supported {
                        -95 // -EOPNOTSUPP
                    } else {
                        let parsed: Result<CivilTime, ClockError> = match channel {
                            ClockChannel::Acpi => CivilTime::from_acpi_srt_bytes(&req.time_input),
                            ClockChannel::Uefi => CivilTime::from_efi_time_bytes(&req.time_input),
                        };
                        match parsed.and_then(|t: CivilTime| Ok((t, t.to_civil_ns()?))) {
                            Ok((new_time, new_ns)) => {
                                pending_civil_update =
                                    Some((new_ns, new_time.timezone, new_time.daylight));
                                0
                            }
                            Err(_) => -22, // -EINVAL
                        }
                    }
                }
                _ => -22, // -EINVAL
            }
        };

        self.publish_both_transactional(pages, now_ticks, |auth: &mut Self| {
            if let Some((new_ns, new_tz, new_dl)) = pending_civil_update {
                auth.anchor_civil_ns = new_ns;
                auth.anchor_ticks = now_ticks;
                auth.timezone = new_tz;
                auth.daylight = new_dl;
                auth.valid = true;
            }
            let st: &mut ChannelAckState = match channel {
                ClockChannel::Acpi => &mut auth.acpi_state,
                ClockChannel::Uefi => &mut auth.uefi_state,
            };
            st.last_committed_request_id = req.request_id;
            st.last_result = res_code;
            st.last_committed_identity = Some((req.op, req.time_input, req.expiry_tick));
        })?;
        Ok(true)
    }
}

/// Reads and verifies a coherent snapshot with explicit ordered sequence-1 load -> payload copy
/// -> sequence-2 load and bounded retries (P1-6 / M7.2.2).
pub fn read_coherent_snapshot_ordered<FSeq1, FPayload, FSeq2>(
    expected_epoch: u64,
    max_retries: usize,
    mut load_seq1: FSeq1,
    mut load_payload: FPayload,
    mut load_seq2: FSeq2,
) -> Result<ClockSnapshot, ClockError>
where
    FSeq1: FnMut(usize) -> u32,
    FPayload: FnMut(usize) -> [u8; CLOCK_SNAPSHOT_SIZE],
    FSeq2: FnMut(usize) -> u32,
{
    for attempt in 0..max_retries.max(1) {
        let seq1: u32 = load_seq1(attempt);
        if (seq1 & 1) != 0 {
            continue;
        }
        let mut payload: [u8; CLOCK_SNAPSHOT_SIZE] = load_payload(attempt);
        let seq2: u32 = load_seq2(attempt);
        if seq1 != seq2 {
            continue;
        }
        payload[16..20].copy_from_slice(&seq1.to_le_bytes());
        let snap: ClockSnapshot = ClockSnapshot::from_bytes(&payload)?;
        // R9-P2-04: Match C `ReadCoherentSnapshot` validation (nanoseconds, timezone, daylight)!
        let tz_ok: bool =
            snap.timezone == TIMEZONE_UNSPECIFIED || (-1440..=1440).contains(&snap.timezone);
        let dl_ok: bool = (snap.daylight & !0x03) == 0;
        if snap.magic != CLOCK_SNAPSHOT_MAGIC
            || snap.version != CLOCK_ABI_VERSION
            || snap.header_size != CLOCK_SNAPSHOT_SIZE as u16
            || snap.epoch != expected_epoch
            || snap.frequency_hz != CLOCK_DEFAULT_HZ
            || (snap.flags & CLOCK_FLAG_VALID) == 0
            || (snap.flags & CLOCK_FLAG_PROGRESSING) == 0
            || snap.nanoseconds > 999_999_999
            || !tz_ok
            || !dl_ok
        {
            return Err(ClockError::IncoherentSnapshot(String::from(
                "snapshot header, epoch, frequency, flags, or civil metadata invalid",
            )));
        }
        return Ok(snap);
    }
    Err(ClockError::IncoherentSnapshot(String::from(
        "exceeded bounded seqlock retries due to odd or changing sequence",
    )))
}

/// Convenience helper reading a coherent snapshot from a 4 KiB page slice.
pub fn read_coherent_snapshot(
    page: &[u8],
    expected_epoch: u64,
) -> Result<ClockSnapshot, ClockError> {
    if page.len() < CLOCK_SNAPSHOT_SIZE {
        return Err(ClockError::IncoherentSnapshot(String::from(
            "snapshot page shorter than 80 bytes",
        )));
    }
    read_coherent_snapshot_ordered(
        expected_epoch,
        4,
        |_| u32::from_le_bytes([page[16], page[17], page[18], page[19]]),
        |_| {
            let mut buf: [u8; CLOCK_SNAPSHOT_SIZE] = [0u8; CLOCK_SNAPSHOT_SIZE];
            buf.copy_from_slice(&page[0..CLOCK_SNAPSHOT_SIZE]);
            buf
        },
        |_| u32::from_le_bytes([page[16], page[17], page[18], page[19]]),
    )
}

/// One EFI memory map descriptor entry passed to `SetVirtualAddressMap` (P1-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualMemoryDescriptor {
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    /// True iff `EFI_MEMORY_RUNTIME` attribute is set on this descriptor.
    pub runtime_attribute: bool,
}

impl VirtualMemoryDescriptor {
    /// Validates alignment and non-overflowing physical & virtual intervals of this descriptor.
    pub fn validate(&self) -> Result<(u64, u64, u64, u64), ClockError> {
        if self.number_of_pages == 0
            || !self.physical_start.is_multiple_of(4096)
            || !self.virtual_start.is_multiple_of(4096)
        {
            return Err(ClockError::VirtualMapError(String::from(
                "descriptor must be 4 KiB aligned with number_of_pages > 0",
            )));
        }
        let byte_len: u64 = self.number_of_pages.checked_mul(4096).ok_or_else(|| {
            ClockError::VirtualMapError(String::from("descriptor byte length overflow"))
        })?;
        let phys_end: u64 = self.physical_start.checked_add(byte_len).ok_or_else(|| {
            ClockError::VirtualMapError(String::from("descriptor physical end overflow"))
        })?;
        let virt_end: u64 = self.virtual_start.checked_add(byte_len).ok_or_else(|| {
            ClockError::VirtualMapError(String::from("descriptor virtual end overflow"))
        })?;
        Ok((self.physical_start, phys_end, self.virtual_start, virt_end))
    }

    /// Converts an entire 4 KiB physical page `[phys, phys + 4096)` into its mapped virtual page.
    pub fn convert_phys_to_virt(&self, phys: u64) -> Option<u64> {
        if !self.runtime_attribute || !phys.is_multiple_of(4096) {
            return None;
        }
        let (ps, pe, vs, _ve): (u64, u64, u64, u64) = self.validate().ok()?;
        let p_end: u64 = phys.checked_add(4096)?;
        if phys < ps || p_end > pe {
            return None;
        }
        vs.checked_add(phys - ps)
    }

    /// Resolves an entire 4 KiB virtual page `[virt, virt + 4096)` back to its physical page.
    pub fn resolve_virt_to_phys(&self, virt: u64) -> Option<u64> {
        if !self.runtime_attribute || !virt.is_multiple_of(4096) {
            return None;
        }
        let (ps, _pe, vs, ve): (u64, u64, u64, u64) = self.validate().ok()?;
        let v_end: u64 = virt.checked_add(4096)?;
        if virt < vs || v_end > ve {
            return None;
        }
        ps.checked_add(virt - vs)
    }
}

/// Pure-Rust behavioral model of `SideKernelPkg/PrivateTimeRuntimeDxe` with full virtual memory
/// descriptor-map validation, atomic dual-pointer commit, and pending-request reconciliation (M7.2.2).
#[derive(Debug, Clone)]
pub struct PrivateTimeRuntimeModel {
    epoch: u64,
    phys_snapshot: u64,
    phys_mailbox: u64,
    active_snapshot_ptr: u64,
    active_mailbox_ptr: u64,
    virtual_map: Option<Vec<VirtualMemoryDescriptor>>,
    disabled: bool,
    /// `Some(id)` for the next fresh ID (`1..=u32::MAX`), or `None` when permanently exhausted (`R8-P0-01`).
    next_request_id: Option<u32>,
    /// Unreconciled request `(req_id, op, time_input, original_expiry_tick)` retained across
    /// retries so an unobserved timeout never leaves a sequence gap, never silently extends expiry,
    /// and never allows changed-content duplicates (P1-8 / R7-P1-02).
    pending_request: Option<(u32, u32, [u8; 16], u64)>,
}

impl PrivateTimeRuntimeModel {
    /// Initializes runtime driver state from a validated `ClockMemoryLayout` (physical mode).
    pub fn new(epoch: u64, layout: ClockMemoryLayout) -> Result<Self, ClockError> {
        layout.validate()?;
        if epoch == 0 {
            return Err(ClockError::InvalidLayout(String::from(
                "epoch must be non-zero",
            )));
        }
        Ok(Self {
            epoch,
            phys_snapshot: layout.uefi_snapshot_phys,
            phys_mailbox: layout.uefi_mailbox_phys,
            active_snapshot_ptr: layout.uefi_snapshot_phys,
            active_mailbox_ptr: layout.uefi_mailbox_phys,
            virtual_map: None,
            disabled: false,
            next_request_id: Some(1),
            pending_request: None,
        })
    }

    /// Returns the currently active `(snapshot_ptr, mailbox_ptr)` addresses (physical before
    /// `SetVirtualAddressMap`, virtual after).
    pub fn active_pointers(&self) -> (u64, u64) {
        (self.active_snapshot_ptr, self.active_mailbox_ptr)
    }

    /// Models `EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE` validating complete, aligned, non-overlapping,
    /// reversible runtime descriptors, committing BOTH pointers atomically, and making failure
    /// permanently terminal (P1-11 / M7.2.2).
    pub fn set_virtual_address_map(
        &mut self,
        descriptors: &[VirtualMemoryDescriptor],
    ) -> Result<(), ClockError> {
        // R8-P1-03: Duplicate conversion attempt is permanently terminal (matching C DXE!).
        if self.virtual_map.is_some() || self.disabled {
            self.disabled = true;
            return Err(ClockError::VirtualMapError(String::from(
                "SetVirtualAddressMap already attempted or runtime driver terminally disabled",
            )));
        }

        // Validate EVERY runtime descriptor for alignment, non-overflow, and physical & virtual disjointness!
        let mut phys_ranges: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
        let mut virt_ranges: Vec<(u64, u64)> = Vec::<(u64, u64)>::new();
        for d in descriptors
            .iter()
            .filter(|d: &&VirtualMemoryDescriptor| d.runtime_attribute)
        {
            let Ok((ps, pe, vs, ve)) = d.validate() else {
                self.disabled = true;
                return Err(ClockError::VirtualMapError(String::from(
                    "invalid runtime descriptor alignment or overflow",
                )));
            };
            phys_ranges.push((ps, pe));
            virt_ranges.push((vs, ve));
        }
        phys_ranges.sort_unstable();
        virt_ranges.sort_unstable();
        for pair in phys_ranges.windows(2) {
            if pair[0].1 > pair[1].0 {
                self.disabled = true;
                return Err(ClockError::VirtualMapError(String::from(
                    "overlapping physical runtime descriptors",
                )));
            }
        }
        for pair in virt_ranges.windows(2) {
            if pair[0].1 > pair[1].0 {
                self.disabled = true;
                return Err(ClockError::VirtualMapError(String::from(
                    "overlapping virtual runtime descriptors (non-reversible map)",
                )));
            }
        }

        let ss_matches: Vec<u64> = descriptors
            .iter()
            .filter_map(|d: &VirtualMemoryDescriptor| d.convert_phys_to_virt(self.phys_snapshot))
            .collect();
        let mb_matches: Vec<u64> = descriptors
            .iter()
            .filter_map(|d: &VirtualMemoryDescriptor| d.convert_phys_to_virt(self.phys_mailbox))
            .collect();

        if ss_matches.len() != 1
            || mb_matches.len() != 1
            || ss_matches[0] == 0
            || mb_matches[0] == 0
            || ss_matches[0] == mb_matches[0]
        {
            self.disabled = true;
            return Err(ClockError::VirtualMapError(String::from(
                "missing, null, or ambiguous EFI_MEMORY_RUNTIME descriptor for snapshot or mailbox page",
            )));
        }

        // Commit BOTH pointers together atomically!
        self.active_snapshot_ptr = ss_matches[0];
        self.active_mailbox_ptr = mb_matches[0];
        self.virtual_map = Some(descriptors.to_vec());
        Ok(())
    }

    /// Resolves both active pointers through the active virtual map (if virtual) and verifies they
    /// still map back to the exact physical UEFI clock pages (P1-11).
    fn resolve_active_pages(&self) -> Result<(), ClockError> {
        if self.disabled {
            return Err(ClockError::VirtualMapError(String::from(
                "runtime time driver disabled after failed virtual conversion",
            )));
        }
        if let Some(map) = &self.virtual_map {
            let p_ss: Option<u64> = map.iter().find_map(|d: &VirtualMemoryDescriptor| {
                d.resolve_virt_to_phys(self.active_snapshot_ptr)
            });
            let p_mb: Option<u64> = map.iter().find_map(|d: &VirtualMemoryDescriptor| {
                d.resolve_virt_to_phys(self.active_mailbox_ptr)
            });
            if p_ss != Some(self.phys_snapshot) || p_mb != Some(self.phys_mailbox) {
                return Err(ClockError::VirtualMapError(String::from(
                    "converted virtual pointers do not resolve to backing physical pages",
                )));
            }
        } else if self.active_snapshot_ptr != self.phys_snapshot
            || self.active_mailbox_ptr != self.phys_mailbox
        {
            return Err(ClockError::VirtualMapError(String::from(
                "physical pointers corrupted",
            )));
        }
        Ok(())
    }

    /// Reconciles or acquires `(request_id, expiry_tick)` against the latest snapshot (`R8-P0-01` / `R8-P1-02`):
    /// - Late ACK at `u32::MAX` records permanent exhaustion (`next_request_id = None`) on EVERY path.
    /// - Late ACK of a pending `SET` matching `(MAILBOX_OP_SET, time_input)` resolves directly
    ///   (`Ok(None)`) without submitting a duplicate `SET`.
    /// - Late ACK of a pending `GET` advances to a fresh ID so a dead publisher cannot hide behind a stale GET ACK.
    /// - Fresh allocation NEVER reuses a preexisting `current_snap.acknowledged_request_id` (`max(next, ack + 1)`).
    /// - Deadline origin is unified with C & AML: `current_snap.monotonic_tick_anchor + 10_000`.
    fn begin_request(
        &mut self,
        op: u32,
        time_input: [u8; 16],
        current_snap: &ClockSnapshot,
    ) -> Result<Option<(u32, u64)>, ClockError> {
        if let Some((pending_id, pending_op, pending_input, pending_expiry)) = self.pending_request
        {
            if current_snap.acknowledged_request_id == pending_id {
                self.pending_request = None;
                self.next_request_id = pending_id.checked_add(1);
                if pending_op == MAILBOX_OP_SET
                    && op == MAILBOX_OP_SET
                    && pending_input == time_input
                {
                    return Ok(None);
                }
            } else if current_snap.acknowledged_request_id > pending_id {
                return Err(ClockError::RejectedRequest(String::from(
                    "snapshot acknowledged_request_id jumped ahead of pending_request",
                )));
            } else if pending_op == op && pending_input == time_input {
                return Ok(Some((pending_id, pending_expiry)));
            } else {
                return Err(ClockError::RejectedRequest(format!(
                    "unreconciled pending request_id {pending_id} blocks different operation"
                )));
            }
        }
        let Some(next_id) = self.next_request_id else {
            return Err(ClockError::RejectedRequest(String::from(
                "UEFI request_id exhausted",
            )));
        };
        let Some(min_after_ack) = current_snap.acknowledged_request_id.checked_add(1) else {
            self.next_request_id = None;
            return Err(ClockError::RejectedRequest(String::from(
                "snapshot preexisting acknowledged_request_id == u32::MAX; epoch exhausted",
            )));
        };
        let id: u32 = next_id.max(min_after_ack);
        let expiry_tick: u64 = current_snap
            .monotonic_tick_anchor
            .checked_add(10_000)
            .ok_or_else(|| {
                ClockError::RejectedRequest(String::from("UEFI request expiry tick overflow"))
            })?;
        self.pending_request = Some((id, op, time_input, expiry_tick));
        Ok(Some((id, expiry_tick)))
    }

    /// Models UEFI `GetTime` requiring fresh mailbox acknowledgement (catches abrupt publisher death!).
    pub fn get_time(
        &mut self,
        pages: &mut SharedClockPages,
        authority: Option<&mut ClockAuthority>,
        now_ticks: u64,
    ) -> Result<CivilTime, ClockError> {
        self.resolve_active_pages()?;
        let pre_snap: ClockSnapshot = read_coherent_snapshot(&pages.uefi_snapshot, self.epoch)?;
        let (req_id, expiry_tick): (u32, u64) = self
            .begin_request(MAILBOX_OP_GET, [0u8; 16], &pre_snap)?
            .expect("GET always requires a fresh transaction");
        let req: ClockMailbox = ClockMailbox {
            epoch: self.epoch,
            request_id: req_id,
            op: MAILBOX_OP_GET,
            time_input: [0u8; 16],
            expiry_tick,
            published_request_id: req_id,
        };
        pages.publish_mailbox_request(ClockChannel::Uefi, req)?;
        if let Some(auth) = authority {
            let _ = auth.poll_mailbox(ClockChannel::Uefi, pages, now_ticks)?;
        }
        let snap: ClockSnapshot = read_coherent_snapshot(&pages.uefi_snapshot, self.epoch)?;
        if snap.acknowledged_request_id != req_id {
            return Err(ClockError::IncoherentSnapshot(format!(
                "UEFI GetTime fresh acknowledgement missing (expected id={req_id}, got id={})",
                snap.acknowledged_request_id
            )));
        }
        self.pending_request = None;
        self.next_request_id = req_id.checked_add(1);
        if snap.request_result != 0 {
            return Err(ClockError::RejectedRequest(format!(
                "UEFI GetTime returned error {}",
                snap.request_result
            )));
        }
        snap.civil_time()
    }

    /// Models UEFI `SetTime` using the full-nanosecond `EFI_TIME` codec (P1-7 / R8-P1-02).
    pub fn set_time(
        &mut self,
        time: CivilTime,
        pages: &mut SharedClockPages,
        authority: Option<&mut ClockAuthority>,
        now_ticks: u64,
    ) -> Result<(), ClockError> {
        self.resolve_active_pages()?;
        let pre_snap: ClockSnapshot = read_coherent_snapshot(&pages.uefi_snapshot, self.epoch)?;
        if (pre_snap.flags & CLOCK_FLAG_SET_SUPPORTED) == 0 {
            return Err(ClockError::Unsupported);
        }
        let encoded: [u8; 16] = time.to_efi_time_bytes()?;
        let Some((req_id, expiry_tick)) = self.begin_request(MAILBOX_OP_SET, encoded, &pre_snap)?
        else {
            if pre_snap.request_result != 0 {
                return Err(ClockError::RejectedRequest(format!(
                    "late-acknowledged UEFI SetTime failed with {}",
                    pre_snap.request_result
                )));
            }
            return Ok(());
        };
        let req: ClockMailbox = ClockMailbox {
            epoch: self.epoch,
            request_id: req_id,
            op: MAILBOX_OP_SET,
            time_input: encoded,
            expiry_tick,
            published_request_id: req_id,
        };
        pages.publish_mailbox_request(ClockChannel::Uefi, req)?;
        if let Some(auth) = authority {
            let _ = auth.poll_mailbox(ClockChannel::Uefi, pages, now_ticks)?;
        }
        let snap: ClockSnapshot = read_coherent_snapshot(&pages.uefi_snapshot, self.epoch)?;
        if snap.acknowledged_request_id != req_id {
            return Err(ClockError::RejectedRequest(format!(
                "UEFI SetTime acknowledgement missing (expected id={req_id}, got id={})",
                snap.acknowledged_request_id
            )));
        }
        self.pending_request = None;
        self.next_request_id = req_id.checked_add(1);
        if snap.request_result != 0 {
            return Err(ClockError::RejectedRequest(format!(
                "UEFI SetTime rejected with error {}",
                snap.request_result
            )));
        }
        Ok(())
    }

    /// Models UEFI `GetWakeupTime` -> `EFI_UNSUPPORTED`.
    pub fn get_wakeup_time(&self) -> Result<(), ClockError> {
        Err(ClockError::Unsupported)
    }

    /// Models UEFI `SetWakeupTime` -> `EFI_UNSUPPORTED`.
    pub fn set_wakeup_time(&self) -> Result<(), ClockError> {
        Err(ClockError::Unsupported)
    }
}

/// Returns true iff `year` is a Gregorian leap year (divisible by 4, except centuries not divisible by 400).
pub const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Returns the exact number of days in `(year, month)`.
pub const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's exact Gregorian civil-to-days algorithm (days since `1970-01-01`).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y: i64 = year - i64::from(month <= 2);
    let era: i64 = y.div_euclid(400);
    let yoe: i64 = y - era * 400;
    let m: i64 = i64::from(month);
    let doy: i64 = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe: i64 = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's exact days-to-Gregorian-civil inverse.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z: i64 = z + 719_468;
    let era: i64 = z.div_euclid(146_097);
    let doe: i64 = z - era * 146_097;
    let yoe: i64 = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y: i64 = yoe + era * 400;
    let doy: i64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp: i64 = (5 * doy + 2) / 153;
    let d: u32 = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m: u32 = (mp + if mp < 10 { 3 } else { -9 }) as u32;
    let year: i64 = y + i64::from(m <= 2);
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leap_years_midnight_rollover_and_distinct_acpi_uefi_codecs() {
        assert!(is_leap_year(2000));
        assert!(!is_leap_year(2100));
        assert!(is_leap_year(2024));

        // 2000-02-29 valid, 2100-02-29 rejected!
        let leap_2000: CivilTime = CivilTime {
            year: 2000,
            month: 2,
            day: 29,
            hour: 23,
            minute: 59,
            second: 59,
            nanosecond: 999_123_456,
            timezone: -540, // JST (UTC+9 => LocalTime = UTC - (-540))
            daylight: 0,
        };
        assert!(leap_2000.validate().is_ok());

        let bad_2100: CivilTime = CivilTime {
            year: 2100,
            ..leap_2000
        };
        assert!(bad_2100.validate().is_err());

        // P1-7: ACPI _GRT encodes 1..=1000 ms (999_123_456 ns -> ms=1000), while UEFI EFI_TIME preserves exact ns!
        let acpi_buf: [u8; 16] = leap_2000.to_acpi_grt_bytes(true).expect("acpi");
        assert_eq!(u16::from_le_bytes([acpi_buf[8], acpi_buf[9]]), 1000);
        let from_acpi: CivilTime = CivilTime::from_acpi_srt_bytes(&acpi_buf).expect("srt");
        assert_eq!(from_acpi.nanosecond, 999_000_000);

        // ACPI milliseconds=0 or 1001 MUST be rejected!
        let mut bad_ms: [u8; 16] = acpi_buf;
        bad_ms[8..10].copy_from_slice(&0u16.to_le_bytes());
        assert!(CivilTime::from_acpi_srt_bytes(&bad_ms).is_err());
        bad_ms[8..10].copy_from_slice(&1001u16.to_le_bytes());
        assert!(CivilTime::from_acpi_srt_bytes(&bad_ms).is_err());

        // UEFI EFI_TIME round-trips exact 999_123_456 nanoseconds!
        let efi_buf: [u8; 16] = leap_2000.to_efi_time_bytes().expect("efi");
        let from_efi: CivilTime = CivilTime::from_efi_time_bytes(&efi_buf).expect("from_efi");
        assert_eq!(from_efi, leap_2000);

        // Midnight rollover across 2000-02-29 23:59:59.500_000_000 + 1 second -> 2000-03-01 00:00:00.500_000_000!
        let base_ns: i128 = CivilTime {
            nanosecond: 500_000_000,
            ..leap_2000
        }
        .to_civil_ns()
        .expect("ns");
        let rolled: CivilTime =
            CivilTime::from_civil_ns(base_ns + 1_000_000_000, -540, 0).expect("rolled");
        assert_eq!((rolled.year, rolled.month, rolled.day), (2000, 3, 1));
        assert_eq!(
            (rolled.hour, rolled.minute, rolled.second, rolled.nanosecond),
            (0, 0, 0, 500_000_000)
        );
    }

    #[test]
    fn clock_v2_odd_seqlock_idempotent_set_domain_persistence_and_virtual_map() {
        let layout: ClockMemoryLayout = ClockMemoryLayout {
            acpi_snapshot_phys: 0x7F10_0000,
            acpi_mailbox_phys: 0x7F10_1000,
            uefi_snapshot_phys: 0x7F10_2000,
            uefi_mailbox_phys: 0x7F10_3000,
        };
        let t0: CivilTime = CivilTime {
            year: 2026,
            month: 12,
            day: 31,
            hour: 23,
            minute: 59,
            second: 50,
            nanosecond: 250_000_000,
            timezone: 0,
            daylight: 0,
        };
        let mut pages: SharedClockPages = SharedClockPages::default();
        let mut auth: ClockAuthority =
            ClockAuthority::new(1, 0xABCD_0001, t0, 1_000_000, CLOCK_DEFAULT_HZ).expect("auth");

        // P1-6: Verify observable odd seqlock sequence DURING publication!
        let mut observed_odd: usize = 0;
        auth.publish_both_with_observer(&mut pages, 1_000_000, |_ch, page_bytes| {
            let seq: u32 = u32::from_le_bytes([
                page_bytes[16],
                page_bytes[17],
                page_bytes[18],
                page_bytes[19],
            ]);
            assert_eq!(seq & 1, 1, "sequence MUST be odd during write phase");
            observed_odd += 1;
        })
        .expect("pub");
        assert_eq!(observed_odd, 2);

        // P1-6 / M7.2.2: Ordered seq1 -> payload -> seq2 sampling detects odd sequence AND mid-read tears!
        let coherent_copy: [u8; CLOCK_SNAPSHOT_SIZE] = pages.uefi_snapshot[0..CLOCK_SNAPSHOT_SIZE]
            .try_into()
            .expect("80B");
        assert!(read_coherent_snapshot_ordered(1, 3, |_| 3, |_| coherent_copy, |_| 3).is_err());
        // Tear between seq1=2 and seq2=4 on attempts 0..2, coherent on attempt 2 -> recovers cleanly!
        let recovered: ClockSnapshot = read_coherent_snapshot_ordered(
            1,
            4,
            |_| 2,
            |_| coherent_copy,
            |i| if i < 2 { 4 } else { 2 },
        )
        .expect("recovers on attempt 2");
        assert_eq!(recovered.sequence, 2);

        // P1-11 / M7.2.2: Virtual descriptor map conversion — atomic failure is terminally disabling!
        let mut broken_rt: PrivateTimeRuntimeModel =
            PrivateTimeRuntimeModel::new(1, layout).expect("rt");
        let partial_map: Vec<VirtualMemoryDescriptor> = vec![VirtualMemoryDescriptor {
            physical_start: 0x7F10_2000,
            virtual_start: 0xFFFF_8000_7F10_2000,
            number_of_pages: 1, // Covers ONLY snapshot, NOT mailbox!
            runtime_attribute: true,
        }];
        assert!(broken_rt.set_virtual_address_map(&partial_map).is_err());
        assert_eq!(broken_rt.active_pointers(), (0x7F10_2000, 0x7F10_3000));
        // Even calling set_virtual_address_map again with a valid map MUST fail (terminal disability)!
        let full_map: Vec<VirtualMemoryDescriptor> = vec![
            VirtualMemoryDescriptor {
                physical_start: 0x7F10_2000,
                virtual_start: 0xFFFF_9000_0000_0000,
                number_of_pages: 1,
                runtime_attribute: true,
            },
            VirtualMemoryDescriptor {
                physical_start: 0x7F10_3000,
                virtual_start: 0xFFFF_A000_0000_0000,
                number_of_pages: 1,
                runtime_attribute: true,
            },
        ];
        assert!(broken_rt.set_virtual_address_map(&full_map).is_err());
        assert!(
            broken_rt
                .get_time(&mut pages, Some(&mut auth), 2_000_000)
                .is_err()
        );

        // R8-P1-03 / R9-P2-03: Demonstrate BOTH virtual-only GET and virtual-only SET succeeding on
        // the SAME converted instance, THEN duplicate conversion permanently disables BOTH GET and SET!
        let mut dup_rt: PrivateTimeRuntimeModel =
            PrivateTimeRuntimeModel::new(1, layout).expect("dup_rt");
        dup_rt.set_virtual_address_map(&full_map).expect("vmap ok");
        assert_eq!(
            dup_rt.active_pointers(),
            (0xFFFF_9000_0000_0000, 0xFFFF_A000_0000_0000)
        );
        let mut dup_auth: ClockAuthority =
            ClockAuthority::new(1, 0xDEAD_BEEF, t0, 1_000_000, CLOCK_DEFAULT_HZ).expect("dup auth");
        let mut dup_pages: SharedClockPages = SharedClockPages::default();
        dup_auth
            .publish_both(&mut dup_pages, 1_000_000)
            .expect("dup pub");
        let _ = dup_rt
            .get_time(&mut dup_pages, Some(&mut dup_auth), 1_001_000)
            .expect("virtual GET MUST succeed before duplicate map");
        dup_rt
            .set_time(t0, &mut dup_pages, Some(&mut dup_auth), 1_002_000)
            .expect("virtual SET MUST succeed before duplicate map");
        // Duplicate conversion MUST fail and permanently disable BOTH get_time and set_time!
        assert!(dup_rt.set_virtual_address_map(&full_map).is_err());
        assert!(
            dup_rt
                .get_time(&mut dup_pages, Some(&mut dup_auth), 1_003_000)
                .is_err()
        );
        assert!(
            dup_rt
                .set_time(t0, &mut dup_pages, Some(&mut dup_auth), 1_004_000)
                .is_err()
        );

        let mut rt: PrivateTimeRuntimeModel = PrivateTimeRuntimeModel::new(1, layout).expect("rt");
        rt.set_virtual_address_map(&full_map).expect("vmap ok");
        assert_eq!(
            rt.active_pointers(),
            (0xFFFF_9000_0000_0000, 0xFFFF_A000_0000_0000)
        );

        // Advance host heartbeat so snapshot anchor is fresh (within 10 ms deadline, R8-P1-02).
        auth.publish_both(&mut pages, 15_999_000).expect("hb16");
        // UEFI GetTime after +15s crosses into 2027-01-01 00:00:05.250_000_000!
        let got: CivilTime = rt
            .get_time(&mut pages, Some(&mut auth), 16_000_000)
            .expect("get_time");
        assert_eq!(
            (
                got.year,
                got.month,
                got.day,
                got.hour,
                got.minute,
                got.second,
                got.nanosecond
            ),
            (2027, 1, 1, 0, 0, 5, 250_000_000)
        );

        // P1-6 & M7.2.2: Stopped publisher (authority=None) fails GetTime AND retains request_id=2
        // without creating a permanent sequence gap; retrying GetTime once authority resumes succeeds!
        auth.publish_both(&mut pages, 16_999_000).expect("hb17");
        assert!(rt.get_time(&mut pages, None, 17_000_000).is_err());
        let set_t: CivilTime = CivilTime {
            year: 2028,
            month: 6,
            day: 15,
            hour: 12,
            minute: 30,
            second: 0,
            nanosecond: 765_432_100,
            timezone: -540,
            daylight: 0,
        };
        // Attempting a DIFFERENT operation while GetTime id=2 is unreconciled MUST be rejected!
        assert!(
            rt.set_time(set_t, &mut pages, Some(&mut auth), 17_004_000)
                .is_err()
        );
        // Retrying the SAME GetTime within its original 10 ms deadline reconciles id=2 cleanly!
        let got_retry: CivilTime = rt
            .get_time(&mut pages, Some(&mut auth), 17_005_000)
            .expect("retry reconciles id=2");
        assert_eq!(got_retry.second, 6);
        assert_eq!(got_retry.nanosecond, 255_000_000);

        // P1-7 & P1-8: UEFI SetTime preserves exact nanoseconds, and replaying the SAME request_id
        // later MUST NOT move the progressing clock backward!
        let set_req: ClockMailbox = ClockMailbox {
            epoch: 1,
            request_id: 3,
            op: MAILBOX_OP_SET,
            time_input: set_t.to_efi_time_bytes().expect("efi"),
            expiry_tick: 25_000_000,
            published_request_id: 3,
        };
        pages
            .publish_mailbox_request(ClockChannel::Uefi, set_req)
            .expect("pub mb");
        assert!(
            auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 20_000_000)
                .expect("poll1")
        );
        let after_set: CivilTime = auth.current_civil_time(20_000_000).expect("t");
        assert_eq!(after_set, set_t);

        // Re-poll the SAME request_id=2 at 24_000_000 (+4s later): MUST NOT reset back to 12:30:00!
        assert!(
            auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 24_000_000)
                .expect("replay")
        );
        let after_replay: CivilTime = auth.current_civil_time(24_000_000).expect("t2");
        assert_eq!(after_replay.second, 4);
        assert_eq!(after_replay.nanosecond, 765_432_100);

        // P1-9: Publishing beyond year 9999 invalidates BOTH snapshots!
        let mut overflow_auth: ClockAuthority = ClockAuthority::new(
            1,
            1,
            CivilTime {
                year: 9999,
                month: 12,
                day: 31,
                hour: 23,
                minute: 59,
                second: 59,
                nanosecond: 0,
                timezone: 0,
                daylight: 0,
            },
            1000,
            CLOCK_DEFAULT_HZ,
        )
        .expect("9999");
        let mut ov_pages: SharedClockPages = SharedClockPages::default();
        assert!(
            overflow_auth
                .publish_both(&mut ov_pages, 5_000_000)
                .is_err()
        );
        assert!(read_coherent_snapshot(&ov_pages.acpi_snapshot, 1).is_err());
        assert!(read_coherent_snapshot(&ov_pages.uefi_snapshot, 1).is_err());

        // P1-10: Persisted state across DIFFERENT clock domain without trusted elapsed time MUST fail!
        let saved: PersistedClockState = auth.persist_state();
        assert!(ClockAuthority::restore(2, saved, 0xDEAD_BEEF, 500, None).is_err());
        // With trusted elapsed time (+10 seconds), restores cleanly on new domain!
        let restored: ClockAuthority =
            ClockAuthority::restore(2, saved, 0xDEAD_BEEF, 500, Some(10_000_000_000))
                .expect("restored");
        let rt_civil: CivilTime = restored.current_civil_time(500).expect("rt civil");
        assert_eq!(
            (
                rt_civil.year,
                rt_civil.month,
                rt_civil.day,
                rt_civil.minute,
                rt_civil.second
            ),
            (2028, 6, 15, 30, 10)
        );
        assert_eq!(rt_civil.nanosecond, 765_432_100);

        // UEFI 2.10 §§8.3-8.4: public EFI_TIME allows arbitrary Pad1/Pad2 while canonical mailbox
        // encoding strictly zero-normalizes Pad1/Pad2!
        let mut raw_pub: [u8; 16] = rt_civil.to_efi_time_bytes().expect("efi bytes");
        raw_pub[7] = 0x5A; // Pad1
        raw_pub[15] = 0xA5; // Pad2
        assert!(CivilTime::from_efi_time_bytes(&raw_pub).is_err());
        let parsed_pub: CivilTime =
            CivilTime::from_efi_time_public_bytes(&raw_pub).expect("public EFI_TIME ignores Pad");
        assert_eq!(parsed_pub, rt_civil);
        let canonical_back: [u8; 16] = parsed_pub.to_efi_time_bytes().expect("canonical");
        assert_eq!(canonical_back[7], 0);
        assert_eq!(canonical_back[15], 0);
    }

    #[test]
    fn r7_p0_01_02_actual_c_runtime_dxe_round_trips_against_rust_clock_authority() {
        use std::io::{BufRead, BufReader, Write};
        use std::path::PathBuf;
        use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

        struct BinGuard(PathBuf);
        impl Drop for BinGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        let crate_dir: PathBuf = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root: PathBuf = crate_dir
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf();
        let pkg_dir: PathBuf = repo_root.join("firmware/SideKernelPkg");
        let bin_path: PathBuf =
            repo_root.join(format!("target/sk_clock_dxe_rt_{}", std::process::id()));
        let _guard: BinGuard = BinGuard(bin_path.clone());

        let cc_status = Command::new("cc")
            .args([
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-DSIDEKERNEL_HOST_TEST=1",
                "-O1",
                "-g",
                "-fsanitize=address,undefined",
                "-fno-sanitize-recover=all",
                "-fno-omit-frame-pointer",
            ])
            .arg(format!("-I{}", pkg_dir.join("Include").display()))
            .arg(pkg_dir.join("PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.c"))
            .arg(pkg_dir.join("Test/test_clock_runtime.c"))
            .arg("-o")
            .arg(&bin_path)
            .status()
            .expect("invoke cc");
        assert!(
            cc_status.success(),
            "C PrivateTimeRuntimeDxe compile failed"
        );

        let to_hex = |bytes: &[u8]| -> String {
            let mut s: String = String::with_capacity(bytes.len() * 2);
            for b in bytes {
                s.push_str(&format!("{b:02x}"));
            }
            s
        };
        let from_hex = |hex: &str| -> Vec<u8> {
            assert_eq!(hex.len() % 2, 0);
            (0..hex.len())
                .step_by(2)
                .map(|i: usize| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
                .collect()
        };

        let mut child: Child = Command::new(&bin_path)
            .arg("--rpc-stdio")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn test_clock_runtime");
        let mut stdin: ChildStdin = child.stdin.take().expect("stdin");
        let mut stdout: BufReader<ChildStdout> =
            BufReader::new(child.stdout.take().expect("stdout"));
        let mut line: String = String::new();

        let init_time: CivilTime = CivilTime {
            year: 2027,
            month: 3,
            day: 14,
            hour: 9,
            minute: 26,
            second: 53,
            nanosecond: 123_456_789,
            timezone: -480,
            daylight: 0x01,
        };
        let mut auth: ClockAuthority =
            ClockAuthority::new(1, 0xCAFE_BABE, init_time, 1_000_000, CLOCK_DEFAULT_HZ)
                .expect("auth");
        let mut pages: SharedClockPages = SharedClockPages::default();
        auth.publish_both(&mut pages, 1_000_000).expect("pub");

        // 1. Initialize C PrivateTimeRuntimeDxe for epoch 1 and load initial UEFI snapshot.
        writeln!(stdin, "INIT 1").expect("init");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("read init");
        assert_eq!(line.trim(), "RES 0x0");

        writeln!(
            stdin,
            "LOAD_SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("load snap");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("read ok");
        assert_eq!(line.trim(), "OK");

        // 2. Host heartbeat advances to +4.999s; fresh C GetTime() -> Rust polls OP_GET_TIME (1)
        //    at +5.000s (within 10 ms deadline) -> C receives progressed time!
        auth.publish_both(&mut pages, 5_999_000).expect("heartbeat");
        writeln!(
            stdin,
            "LOAD_SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("load hb");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("ok");
        assert_eq!(line.trim(), "OK");

        writeln!(stdin, "GET").expect("get");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("read mbox");
        let mbox_hex: &str = line.trim().strip_prefix("MBOX ").expect("MBOX");
        let mbox_bytes: Vec<u8> = from_hex(mbox_hex);
        pages.uefi_mailbox[..CLOCK_MAILBOX_SIZE].copy_from_slice(&mbox_bytes);
        // Verify C used exact OP_GET_TIME = 1!
        let parsed_get_mbox: ClockMailbox = ClockMailbox::from_bytes(&mbox_bytes).expect("mbox");
        assert_eq!(parsed_get_mbox.op, MAILBOX_OP_GET);
        auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 6_000_000)
            .expect("poll get");
        writeln!(
            stdin,
            "SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("snap");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("read get res");
        assert_eq!(
            line.trim(),
            "GET_RES 0x0 2027 3 14 9 26 58 123456789 -480 1"
        );

        // 3. R7-P0-01: C SetTime() with non-zero Pad1/Pad2 MUST send OP_SET_TIME (2) and update BOTH
        //    UEFI and ACPI projections with exact nanoseconds, timezone, and daylight!
        writeln!(stdin, "SET 2028 11 5 22 45 19 987654321 540 3 170 85").expect("set");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("read set mbox");
        let set_hex: &str = line.trim().strip_prefix("MBOX ").expect("MBOX");
        let set_bytes: Vec<u8> = from_hex(set_hex);
        let parsed_set_mbox: ClockMailbox = ClockMailbox::from_bytes(&set_bytes).expect("set mbox");
        assert_eq!(parsed_set_mbox.op, MAILBOX_OP_SET);
        assert_eq!(parsed_set_mbox.time_input[7], 0); // Pad1 normalized to 0!
        assert_eq!(parsed_set_mbox.time_input[15], 0); // Pad2 normalized to 0!
        pages.uefi_mailbox[..CLOCK_MAILBOX_SIZE].copy_from_slice(&set_bytes);
        auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 6_001_000)
            .expect("poll set");
        writeln!(
            stdin,
            "SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("snap");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("read set res");
        assert_eq!(line.trim(), "SET_RES 0x0");

        // Verify BOTH UEFI and ACPI projections were updated to 2028-11-05 22:45:19.987654321 +540 DL=3!
        let uefi_after: ClockSnapshot =
            read_coherent_snapshot(&pages.uefi_snapshot, 1).expect("uefi after");
        let acpi_after: ClockSnapshot =
            read_coherent_snapshot(&pages.acpi_snapshot, 1).expect("acpi after");
        let uefi_ct: CivilTime = uefi_after.civil_time().expect("uefi ct");
        assert_eq!(acpi_after.acpi_grt[7], 1); // ACPI 6.4 _GRT Valid byte!
        let acpi_ct: CivilTime =
            CivilTime::from_acpi_srt_bytes(&acpi_after.acpi_grt).expect("acpi ct");
        assert_eq!(
            (
                uefi_ct.year,
                uefi_ct.month,
                uefi_ct.day,
                uefi_ct.hour,
                uefi_ct.minute,
                uefi_ct.second
            ),
            (2028, 11, 5, 22, 45, 19)
        );
        // R8-P2-02: Verify UEFI snapshot has exact 987_654_321 ns, ACPI snapshot header retains
        // exact 987_654_321 ns, AND decoded ACPI _GRT projects 1 ms precision (987_000_000 ns)!
        assert_eq!(uefi_ct.nanosecond, 987_654_321);
        assert_eq!(acpi_after.nanoseconds, 987_654_321);
        assert_eq!(acpi_ct.nanosecond, 987_000_000);
        assert_eq!(uefi_ct.timezone, 540);
        assert_eq!(uefi_ct.daylight, 3);
        assert_eq!(
            (
                acpi_ct.year,
                acpi_ct.month,
                acpi_ct.day,
                acpi_ct.hour,
                acpi_ct.minute,
                acpi_ct.second
            ),
            (2028, 11, 5, 22, 45, 19)
        );
        assert_eq!(acpi_ct.timezone, 540);
        assert_eq!(acpi_ct.daylight, 3);

        // R8-P0-01: Changed-content replay on already-committed request_id MUST be rejected by ClockAuthority!
        let mut bad_replay: ClockMailbox = parsed_set_mbox;
        bad_replay.time_input[0] ^= 0x01;
        pages
            .publish_mailbox_request(ClockChannel::Uefi, bad_replay)
            .expect("pub bad replay");
        assert!(
            auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 6_001_500)
                .is_err()
        );

        // 4. R7-P0-02: Publisher dies (never updates snapshot) -> C GetTime() MUST return EFI_TIMEOUT,
        //    NEVER a frozen clock!
        writeln!(stdin, "GET").expect("dead get");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("dead mbox");
        assert!(line.starts_with("MBOX "));
        // Reply with UNCHANGED snapshot (simulating dead publisher!).
        writeln!(
            stdin,
            "SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("unchanged snap");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("dead get res");
        assert!(line.starts_with("GET_RES 0x8000000000000012 ")); // EFI_TIMEOUT!

        // 5. While that GET is still unacknowledged, a changed-content SET MUST fail (EFI_DEVICE_ERROR)!
        writeln!(stdin, "SET 2029 1 1 0 0 0 0 0 0 0 0").expect("changed set");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("changed set res");
        assert_eq!(line.trim(), "SET_RES 0x8000000000000007"); // EFI_DEVICE_ERROR!

        // 6. Authority wakes up and processes the delayed GET; then a NEW C GetTime() STILL requires
        //    a brand-new transaction (does not mistake stale GET ack for live publisher)!
        // First retry the pending GET so C finishes reconciling it cleanly:
        writeln!(stdin, "GET").expect("retry get");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("retry mbox");
        let retry_bytes: Vec<u8> = from_hex(line.trim().strip_prefix("MBOX ").expect("MBOX"));
        pages.uefi_mailbox[..CLOCK_MAILBOX_SIZE].copy_from_slice(&retry_bytes);
        auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 6_002_000)
            .expect("poll retry");
        writeln!(
            stdin,
            "SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("snap");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("retry res");
        assert!(line.starts_with("GET_RES 0x0 "));

        // 7. Unsupported SET (FLAG_SET_SUPPORTED cleared) -> C returns EFI_UNSUPPORTED (0x8000000000000003)!
        let mut ro_snap: [u8; CLOCK_SNAPSHOT_SIZE] = [0u8; CLOCK_SNAPSHOT_SIZE];
        ro_snap.copy_from_slice(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE]);
        let old_flags: u32 =
            u32::from_le_bytes([ro_snap[20], ro_snap[21], ro_snap[22], ro_snap[23]]);
        let ro_flags: u32 = old_flags & !CLOCK_FLAG_SET_SUPPORTED;
        ro_snap[20..24].copy_from_slice(&ro_flags.to_le_bytes());
        writeln!(stdin, "LOAD_SNAP {}", to_hex(&ro_snap)).expect("load ro");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("ok");
        writeln!(stdin, "SET 2030 1 1 0 0 0 0 0 0 0 0").expect("ro set");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("ro set res");
        assert_eq!(line.trim(), "SET_RES 0x8000000000000003"); // EFI_UNSUPPORTED!

        // 8. Expired SET: restore valid snapshot, let authority jump past expiry_tick -> EFI_DEVICE_ERROR!
        writeln!(
            stdin,
            "LOAD_SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("restore snap");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("ok");
        writeln!(stdin, "SET 2030 1 1 0 0 0 0 0 0 0 0").expect("exp set");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("exp mbox");
        let exp_bytes: Vec<u8> = from_hex(line.trim().strip_prefix("MBOX ").expect("MBOX"));
        pages.uefi_mailbox[..CLOCK_MAILBOX_SIZE].copy_from_slice(&exp_bytes);
        // Poll far past `expiry_tick` (+50_000 ticks > 10_000 timeout)!
        auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 6_100_000)
            .expect("poll expired");
        writeln!(
            stdin,
            "SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("snap");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("exp set res");
        assert_eq!(line.trim(), "SET_RES 0x8000000000000007"); // EFI_DEVICE_ERROR!

        // R8-P2-03: True preexisting late-ACK test!
        // 1) C issues SET and times out (publisher does not respond yet).
        auth.publish_both(&mut pages, 6_200_000).expect("hb late");
        writeln!(
            stdin,
            "LOAD_SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("load hb late");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("ok");
        writeln!(stdin, "SET 2031 7 4 10 20 30 0 0 0 0 0").expect("late set");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("late set mbox");
        let late_set_bytes: Vec<u8> = from_hex(line.trim().strip_prefix("MBOX ").expect("MBOX"));
        // Reply with UNCHANGED snapshot -> C times out!
        writeln!(
            stdin,
            "SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("unchanged");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("timeout res");
        assert_eq!(line.trim(), "SET_RES 0x8000000000000012"); // EFI_TIMEOUT!
        // 2) Host authority NOW commits the timed-out SET BEFORE C's next call, and we load the
        //    updated snapshot into C via LOAD_SNAP!
        pages.uefi_mailbox[..CLOCK_MAILBOX_SIZE].copy_from_slice(&late_set_bytes);
        auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 6_201_000)
            .expect("late commit");
        writeln!(
            stdin,
            "LOAD_SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("load late ack");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("ok");
        // 3) C retries the IDENTICAL SET -> MUST return SET_RES 0x0 DIRECTLY without emitting ANY MBOX!
        writeln!(stdin, "SET 2031 7 4 10 20 30 0 0 0 0 0").expect("retry late set");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("direct set_res");
        assert_eq!(line.trim(), "SET_RES 0x0");

        // R8-P2-03 (GET): Preexisting late GET acknowledgement BEFORE C retries GET!
        auth.publish_both(&mut pages, 6_300_000)
            .expect("hb late get");
        writeln!(
            stdin,
            "LOAD_SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("load hb late get");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("ok");
        writeln!(stdin, "GET").expect("late get");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("late get mbox");
        let late_get_bytes: Vec<u8> = from_hex(line.trim().strip_prefix("MBOX ").expect("MBOX"));
        let late_get_parsed: ClockMailbox =
            ClockMailbox::from_bytes(&late_get_bytes).expect("late get parsed");
        writeln!(
            stdin,
            "SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("unchanged get");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("get timeout res");
        assert!(line.starts_with("GET_RES 0x8000000000000012 "));
        pages.uefi_mailbox[..CLOCK_MAILBOX_SIZE].copy_from_slice(&late_get_bytes);
        auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 6_301_000)
            .expect("late get commit");
        writeln!(
            stdin,
            "LOAD_SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("load late get ack");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("ok");
        // Next C GET reconciles preexisting late GET ACK and issues a BRAND-NEW GET with request_id + 1
        // (never returning a stale past GET snapshot without proving publisher liveness!).
        writeln!(stdin, "GET").expect("retry late get");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("fresh get mbox");
        let fresh_get_bytes: Vec<u8> =
            from_hex(line.trim().strip_prefix("MBOX ").expect("fresh MBOX"));
        let fresh_get_parsed: ClockMailbox =
            ClockMailbox::from_bytes(&fresh_get_bytes).expect("fresh get parsed");
        assert_eq!(fresh_get_parsed.op, MAILBOX_OP_GET);
        assert_eq!(fresh_get_parsed.request_id, late_get_parsed.request_id + 1);
        pages.uefi_mailbox[..CLOCK_MAILBOX_SIZE].copy_from_slice(&fresh_get_bytes);
        auth.poll_mailbox(ClockChannel::Uefi, &mut pages, 6_302_000)
            .expect("fresh get commit");
        writeln!(
            stdin,
            "SNAP {}",
            to_hex(&pages.uefi_snapshot[..CLOCK_SNAPSHOT_SIZE])
        )
        .expect("fresh snap");
        stdin.flush().expect("flush");
        line.clear();
        stdout.read_line(&mut line).expect("fresh get_res");
        assert!(line.starts_with("GET_RES 0x0 "));

        // R8-P1-02: Exact deadline boundary checks (9,999 elapsed ticks accepted; 10,000 expired!).
        let mut dl_auth: ClockAuthority =
            ClockAuthority::new(1, 0xCAFE_3333, init_time, 1_000_000, CLOCK_DEFAULT_HZ)
                .expect("dl");
        let mut dl_pages: SharedClockPages = SharedClockPages::default();
        dl_auth
            .publish_both(&mut dl_pages, 1_000_000)
            .expect("dl pub");
        let dl_layout: ClockMemoryLayout = ClockMemoryLayout {
            acpi_snapshot_phys: 0x1000_0000,
            acpi_mailbox_phys: 0x1000_1000,
            uefi_snapshot_phys: 0x1000_2000,
            uefi_mailbox_phys: 0x1000_3000,
        };
        let mut dl_rt: PrivateTimeRuntimeModel =
            PrivateTimeRuntimeModel::new(1, dl_layout).expect("dl rt");
        // Request 1 anchored at 1_000_000 -> expiry = 1_010_000. At 1_009_999 (9,999 elapsed): SUCCEEDS!
        dl_rt
            .get_time(&mut dl_pages, Some(&mut dl_auth), 1_009_999)
            .expect("9,999 elapsed ticks MUST be accepted before deadline");
        // Request 2 anchored at 1_009_999 -> expiry = 1_019_999. At 1_019_999 (10,000 elapsed): EXPIRED!
        let expired_err: ClockError = dl_rt
            .get_time(&mut dl_pages, Some(&mut dl_auth), 1_019_999)
            .expect_err("10,000 elapsed ticks MUST expire at deadline equality");
        assert!(matches!(expired_err, ClockError::RejectedRequest(_)));

        // R8-A: Invalid civil seconds outside supported UEFI year range [1900..=9999] MUST fail closed!
        // 1899-12-31T23:59:59Z = -2_208_988_801 s; 10000-01-01T00:00:00Z = 253_402_300_800 s.
        assert!(CivilTime::from_civil_seconds(-2_208_988_801, 0, 0, 0).is_err());
        assert!(CivilTime::from_civil_seconds(253_402_300_800, 0, 0, 0).is_err());

        // R8-P1-04 / R9-P1-01: Verify monotonic tick regression is TRANSACTIONAL on poll_mailbox
        // (leaves persisted anchor, valid snapshot & committed request ID completely unchanged!) & prolonged stall!
        let mut mon_auth: ClockAuthority =
            ClockAuthority::new(1, 0xCAFE_1111, init_time, 1_000, CLOCK_DEFAULT_HZ).expect("mon");
        let mut mon_pages: SharedClockPages = SharedClockPages::default();
        mon_auth.publish_both(&mut mon_pages, 2_000).expect("p1");
        assert!(mon_auth.publish_both(&mut mon_pages, 1_999).is_err()); // Regressing direct publish fails!
        // Separate valid authority published at 2_000 -> poll a valid SET at regressed tick (1_999 < 2_000):
        let mut tx_mon_auth: ClockAuthority =
            ClockAuthority::new(1, 0xCAFE_1112, init_time, 1_000, CLOCK_DEFAULT_HZ).expect("txm");
        let mut tx_mon_pages: SharedClockPages = SharedClockPages::default();
        tx_mon_auth
            .publish_both(&mut tx_mon_pages, 2_000)
            .expect("tx p1");
        let persisted_before: PersistedClockState = tx_mon_auth.persist_state();
        let new_set_time: CivilTime = CivilTime {
            year: 2033,
            month: 5,
            day: 6,
            hour: 7,
            minute: 8,
            second: 9,
            nanosecond: 0,
            timezone: 120,
            daylight: 1,
        };
        let regress_mbox: ClockMailbox = ClockMailbox {
            epoch: 1,
            request_id: 1,
            op: MAILBOX_OP_SET,
            time_input: new_set_time.to_efi_time_bytes().expect("efi bytes"),
            expiry_tick: 12_000,
            published_request_id: 1,
        };
        tx_mon_pages
            .publish_mailbox_request(ClockChannel::Uefi, regress_mbox)
            .expect("pub regress set");
        assert!(
            tx_mon_auth
                .poll_mailbox(ClockChannel::Uefi, &mut tx_mon_pages, 1_999)
                .is_err()
        );
        // Persisted civil state AND snapshot acknowledged_request_id MUST remain 100% untouched!
        assert_eq!(tx_mon_auth.persist_state(), persisted_before);
        let snap_after_regress: ClockSnapshot =
            read_coherent_snapshot(&tx_mon_pages.uefi_snapshot, 1).expect("snap unchanged");
        assert_eq!(snap_after_regress.acknowledged_request_id, 0);

        // R9-P1-01 (pre-first-publication regression): BEFORE any publish_both, polling SET with
        // `now_ticks < anchor_ticks` MUST fail without mutating civil state or committed request ID!
        let mut fresh_unpub_auth: ClockAuthority =
            ClockAuthority::new(1, 0xCAFE_1113, init_time, 5_000, CLOCK_DEFAULT_HZ).expect("fua");
        let fresh_persisted: PersistedClockState = fresh_unpub_auth.persist_state();
        let mut fresh_unpub_pages: SharedClockPages = SharedClockPages::default();
        fresh_unpub_pages
            .publish_mailbox_request(ClockChannel::Uefi, regress_mbox)
            .expect("pub unpub");
        assert!(
            fresh_unpub_auth
                .poll_mailbox(ClockChannel::Uefi, &mut fresh_unpub_pages, 4_999)
                .is_err()
        );
        assert_eq!(fresh_unpub_auth.persist_state(), fresh_persisted);
        assert_eq!(fresh_unpub_auth.uefi_state.last_committed_request_id, 0);

        // R9-P1-01 (full rollback branch): Trigger `publish_both` civil-year > 9999 overflow during
        // `poll_mailbox` GET and prove ALL fields + BOTH snapshot pages roll back bit-for-bit!
        let near_max_time: CivilTime = CivilTime {
            year: 9999,
            month: 12,
            day: 31,
            hour: 23,
            minute: 59,
            second: 59,
            nanosecond: 0,
            timezone: 0,
            daylight: 0,
        };
        let mut rb_auth: ClockAuthority =
            ClockAuthority::new(1, 0xCAFE_1114, near_max_time, 1_000_000, CLOCK_DEFAULT_HZ)
                .expect("rb");
        let mut rb_pages: SharedClockPages = SharedClockPages::default();
        rb_auth
            .publish_both(&mut rb_pages, 1_000_000)
            .expect("rb p");
        let rb_persisted_before: PersistedClockState = rb_auth.persist_state();
        let rb_acpi_before: Vec<u8> = rb_pages.acpi_snapshot.clone();
        let rb_uefi_before: Vec<u8> = rb_pages.uefi_snapshot.clone();
        let rb_get_mbox: ClockMailbox = ClockMailbox {
            epoch: 1,
            request_id: 1,
            op: MAILBOX_OP_GET,
            time_input: [0u8; 16],
            expiry_tick: 5_000_000,
            published_request_id: 1,
        };
        rb_pages
            .publish_mailbox_request(ClockChannel::Uefi, rb_get_mbox)
            .expect("pub rb get");
        // Advance 2 seconds past 9999-12-31T23:59:59Z -> overflows supported civil year inside publish_both!
        assert!(
            rb_auth
                .poll_mailbox(ClockChannel::Uefi, &mut rb_pages, 3_000_000)
                .is_err()
        );
        assert_eq!(rb_auth.persist_state(), rb_persisted_before);
        assert_eq!(rb_auth.last_published_tick, Some(1_000_000));
        assert_eq!(rb_auth.stalled_publications, 0);
        assert_eq!(rb_auth.uefi_state.last_committed_request_id, 0);
        assert_eq!(rb_pages.acpi_snapshot, rb_acpi_before);
        assert_eq!(rb_pages.uefi_snapshot, rb_uefi_before);

        // R9-P1-01 (exact-replay rollback): Commit request_id=1 cleanly at valid tick 1_000_500,
        // then replay the EXACT SAME committed request at an overflowing year-9999+ tick (3_000_000):
        // validity, both channel states, publication history, AND both snapshot buffers MUST roll back!
        assert!(
            rb_auth
                .poll_mailbox(ClockChannel::Uefi, &mut rb_pages, 1_000_500)
                .expect("commit req 1")
        );
        let replay_valid_before: bool = rb_auth.valid;
        let replay_persisted_before: PersistedClockState = rb_auth.persist_state();
        let replay_acpi_state_before: ChannelAckState = rb_auth.acpi_state;
        let replay_uefi_state_before: ChannelAckState = rb_auth.uefi_state;
        let replay_last_tick_before: Option<u64> = rb_auth.last_published_tick;
        let replay_stalled_before: u32 = rb_auth.stalled_publications;
        let replay_acpi_snap_before: Vec<u8> = rb_pages.acpi_snapshot.clone();
        let replay_uefi_snap_before: Vec<u8> = rb_pages.uefi_snapshot.clone();
        assert!(replay_valid_before);
        assert_eq!(replay_uefi_state_before.last_committed_request_id, 1);

        assert!(
            rb_auth
                .poll_mailbox(ClockChannel::Uefi, &mut rb_pages, 3_000_000)
                .is_err()
        );
        assert_eq!(rb_auth.valid, replay_valid_before);
        assert_eq!(rb_auth.persist_state(), replay_persisted_before);
        assert_eq!(rb_auth.acpi_state, replay_acpi_state_before);
        assert_eq!(rb_auth.uefi_state, replay_uefi_state_before);
        assert_eq!(rb_auth.last_published_tick, replay_last_tick_before);
        assert_eq!(rb_auth.stalled_publications, replay_stalled_before);
        assert_eq!(rb_pages.acpi_snapshot, replay_acpi_snap_before);
        assert_eq!(rb_pages.uefi_snapshot, replay_uefi_snap_before);

        // R9-P2-05: Shortened SharedClockPages snapshot AND mailbox vectors return Err cleanly (never panic!).
        let mut short_pages: SharedClockPages = SharedClockPages::default();
        short_pages.uefi_snapshot.truncate(16);
        assert!(mon_auth.publish_both(&mut short_pages, 3_000).is_err());
        assert!(
            mon_auth
                .poll_mailbox(ClockChannel::Uefi, &mut short_pages, 3_000)
                .is_err()
        );
        let mut short_mbox_pages: SharedClockPages = SharedClockPages::default();
        short_mbox_pages.uefi_mailbox.truncate(20);
        assert!(
            short_mbox_pages
                .publish_mailbox_request(ClockChannel::Uefi, regress_mbox)
                .is_err()
        );

        // R9-P2-02: Rust PrivateTimeRuntimeModel u32::MAX normal & late-SET exhaustion parity!
        let mut max_pages: SharedClockPages = SharedClockPages::default();
        let mut max_auth: ClockAuthority =
            ClockAuthority::new(1, 0xCAFE_4444, init_time, 1_000, CLOCK_DEFAULT_HZ).expect("max");
        max_auth.uefi_state.last_committed_request_id = u32::MAX - 1;
        max_auth
            .publish_both(&mut max_pages, 2_000)
            .expect("pub max");
        let mut max_rt: PrivateTimeRuntimeModel =
            PrivateTimeRuntimeModel::new(1, dl_layout).expect("max rt");
        // Normal completion at u32::MAX succeeds once, then permanently exhausts!
        let _ = max_rt
            .get_time(&mut max_pages, Some(&mut max_auth), 2_500)
            .expect("u32::MAX normal GET succeeds");
        assert!(
            max_rt
                .get_time(&mut max_pages, Some(&mut max_auth), 3_000)
                .is_err()
        );
        // Late-SET completion at u32::MAX reconciles once, then permanently exhausts!
        let mut late_max_pages: SharedClockPages = SharedClockPages::default();
        let mut late_max_auth: ClockAuthority =
            ClockAuthority::new(1, 0xCAFE_5555, init_time, 1_000, CLOCK_DEFAULT_HZ).expect("lmax");
        late_max_auth.uefi_state.last_committed_request_id = u32::MAX - 1;
        late_max_auth
            .publish_both(&mut late_max_pages, 2_000)
            .expect("pub lmax");
        let mut late_max_rt: PrivateTimeRuntimeModel =
            PrivateTimeRuntimeModel::new(1, dl_layout).expect("lmax rt");
        // First SET at u32::MAX times out (authority = None).
        assert!(
            late_max_rt
                .set_time(new_set_time, &mut late_max_pages, None, 2_500)
                .is_err()
        );
        // Authority commits u32::MAX late!
        late_max_auth
            .poll_mailbox(ClockChannel::Uefi, &mut late_max_pages, 2_600)
            .expect("late max commit");
        // Retrying identical SET reconciles the late u32::MAX ACK cleanly!
        late_max_rt
            .set_time(new_set_time, &mut late_max_pages, None, 2_700)
            .expect("reconcile late u32::MAX SET");
        // Subsequent call MUST fail closed with permanent exhaustion!
        assert!(
            late_max_rt
                .get_time(&mut late_max_pages, Some(&mut late_max_auth), 2_800)
                .is_err()
        );

        let mut stall_auth: ClockAuthority =
            ClockAuthority::new(1, 0xCAFE_2222, init_time, 1_000, CLOCK_DEFAULT_HZ).expect("st");
        for _ in 0..=ClockAuthority::MAX_SAME_TICK_BURST {
            stall_auth
                .publish_both(&mut mon_pages, 5_000)
                .expect("burst");
        }
        // One more identical-tick publication exceeds MAX_SAME_TICK_BURST -> clears PROGRESSING!
        stall_auth
            .publish_both(&mut mon_pages, 5_000)
            .expect("stalled");
        assert!(read_coherent_snapshot(&mon_pages.uefi_snapshot, 1).is_err());

        writeln!(stdin, "QUIT").expect("quit");
        stdin.flush().expect("flush");
        assert!(child.wait().expect("wait").success());
    }
}
