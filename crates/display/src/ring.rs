//! IVSHMEM-free shared-memory framebuffer ring v1 (`FREE -> WRITING -> READY -> READING -> FREE`).
//!
//! Designed for zero-hypervisor Desktop Mode where a Windows-side companion captures the
//! dedicated GPU via DXGI Desktop Duplication and copies frames into a reserved physical
//! RAM ring enumerated via ACPI `_CRS`, while Linux consumes frames via DMA-BUF / `GdkMemoryTexture`
//! without ever overwriting a displayed or GPU-referenced slot.
//!
//! Physical layout v1 (`#![forbid(unsafe_code)]`, byte-offset-addressed backing store):
//! - `0x0000..0x1000`: negotiated config page (`SKFB` header, 64 bytes, remainder zeroed)
//! - `0x1000..0x2000`: producer control & doorbell page (`u64` at `0x1000`)
//! - `0x2000..0x3000`: consumer control & ack page (`u64` at `0x2000`)
//! - `0x3000..0x4000`: 128-byte `FrameDescriptor` array (up to 32 slots)
//! - `0x4000..`: page-aligned pixel storage (`slot_capacity * slot_count`)

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::{DmabufDescriptor, PixelFormat, SoftwareFrame};

/// DRM FourCC `DRM_FORMAT_XRGB8888` (`'X','R','2','4'` little-endian = `0x3432_5258`).
pub const DRM_FORMAT_XRGB8888: u32 = u32::from_le_bytes(*b"XR24");
/// Linear DRM format modifier (`0`).
pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;

/// Physical ring layout v1 byte offsets.
pub const RING_CONFIG_OFFSET: u64 = 0x0000;
pub const RING_PRODUCER_CTRL_OFFSET: u64 = 0x1000;
pub const RING_CONSUMER_CTRL_OFFSET: u64 = 0x2000;
pub const RING_DESCRIPTORS_OFFSET: u64 = 0x3000;
pub const RING_PIXEL_SLOTS_OFFSET: u64 = 0x4000;
pub const RING_MAX_SLOTS: usize = 32;
pub const RING_DESCRIPTOR_STRIDE: usize = 128;
pub const RING_ABI_VERSION: u16 = 1;
pub const RING_HEADER_SIZE: u16 = 64;

static NEXT_RING_ID: AtomicU64 = AtomicU64::new(1);

/// Ownership state of a single ring slot.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotState {
    Free = 0,
    Writing = 1,
    Ready = 2,
    Reading = 3,
}

impl SlotState {
    /// Decodes a raw `u32` atomic state value.
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::Free),
            1 => Some(Self::Writing),
            2 => Some(Self::Ready),
            3 => Some(Self::Reading),
            _ => None,
        }
    }
}

/// Exact 128-byte, 64-byte-aligned shared-memory frame slot descriptor.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct FrameDescriptor {
    pub epoch: u64,
    pub sequence: u64,
    pub timestamp_ns: u64,
    pub pixel_offset: u64,
    pub pixel_length: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub fourcc: u32,
    pub modifier: u64,
    pub state: AtomicU32,
    pub flags: u32,
    pub reserved: [u8; 56],
}

impl FrameDescriptor {
    /// Reads the current `SlotState` with `Acquire` ordering.
    pub fn load_state(&self) -> SlotState {
        SlotState::from_u32(self.state.load(Ordering::Acquire)).unwrap_or(SlotState::Reading)
    }
}

/// Validation and runtime errors for `SharedFrameRing`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingError {
    InvalidConfig(String),
    InvalidFrame(String),
    InvalidLease(String),
    SequenceExhausted,
}

impl std::fmt::Display for RingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfig(s) | Self::InvalidFrame(s) | Self::InvalidLease(s) => {
                f.write_str(s)
            }
            Self::SequenceExhausted => {
                f.write_str("frame sequence exhausted; quiescent epoch transition required")
            }
        }
    }
}

impl std::error::Error for RingError {}

/// Outcome of a producer publish attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Frame copied and published to `slot_index` with `sequence`.
    Published { slot_index: usize, sequence: u64 },
    /// No `Free` slot available; incoming frame dropped safely without overwriting active slots.
    DroppedRingFull,
}

/// Outcome of attempting to release a single-use `FrameLease` by value.
#[derive(Debug, PartialEq, Eq)]
pub enum ReleaseOutcome {
    /// Fence satisfied (or software-only) and slot recycled cleanly to `Free`.
    Freed,
    /// DMA fence is still outstanding; slot stays `Reading` and the unique lease is returned.
    StillFenced(FrameLease),
}

/// Opaque, non-`Clone`, single-use consumer lease on a `Reading` frame slot (P0-3).
#[derive(Debug, PartialEq, Eq)]
pub struct FrameLease {
    ring_id: u64,
    lease_token: u64,
    slot_index: usize,
    epoch: u64,
    sequence: u64,
    timestamp_ns: u64,
    dmabuf: DmabufDescriptor,
    pending_fence_id: Option<u64>,
    fallback_pixels: Vec<u8>,
}

impl FrameLease {
    /// Slot index owned by this lease.
    pub fn slot_index(&self) -> usize {
        self.slot_index
    }

    /// Epoch of the leased frame.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Monotonic sequence number of the leased frame.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Producer timestamp in nanoseconds.
    pub fn timestamp_ns(&self) -> u64 {
        self.timestamp_ns
    }

    /// Zero-copy DMA-BUF descriptor metadata (slot-scoped offset 0).
    pub fn dmabuf(&self) -> &DmabufDescriptor {
        &self.dmabuf
    }

    /// Pending nonzero DMA fence ID attached to this lease, if any.
    pub fn pending_fence_id(&self) -> Option<u64> {
        self.pending_fence_id
    }

    /// Validated copied pixel bytes for software texture presentation.
    pub fn fallback_pixels(&self) -> &[u8] {
        &self.fallback_pixels
    }

    /// Converts this lease into a `SoftwareFrame` (`PixelFormat::Bgrx8888`) for `GdkMemoryTexture`.
    pub fn to_software_frame(&self) -> SoftwareFrame {
        SoftwareFrame {
            width: self.dmabuf.width,
            height: self.dmabuf.height,
            stride: self.dmabuf.stride,
            format: PixelFormat::Bgrx8888,
            sequence: self.sequence,
            pixels: self.fallback_pixels.clone(),
        }
    }
}

/// Host-side ownership bookkeeping kept strictly outside the shared ABI physical bytes.
#[derive(Debug, Clone, Copy)]
struct SlotBookkeeping {
    active_lease_token: u64,
    active_epoch: u64,
    active_sequence: u64,
    pending_fence_id: u64,
}

impl SlotBookkeeping {
    fn empty() -> Self {
        Self {
            active_lease_token: 0,
            active_epoch: 0,
            active_sequence: 0,
            pending_fence_id: 0,
        }
    }
}

/// Synchronized backing state for the byte-addressed physical ring + external host bookkeeping.
struct RingInner {
    /// Flat shared physical memory bytes (`0x0000..total_len`).
    bytes: Vec<u8>,
    /// External host-side lease/fence bookkeeping per slot (never exposed in guest RAM).
    bookkeeping: Vec<SlotBookkeeping>,
    /// Current active epoch written into the config header.
    current_epoch: u64,
    /// Next sequence number to allocate within `current_epoch` (saturates -> `SequenceExhausted`).
    next_sequence: u64,
    /// Monotonic lease token unique to each consumer acquisition.
    next_lease_token: u64,
}

impl RingInner {
    fn desc_offset(slot_idx: usize) -> usize {
        (RING_DESCRIPTORS_OFFSET as usize) + slot_idx * RING_DESCRIPTOR_STRIDE
    }

    fn pixel_offset(&self, slot_idx: usize, slot_capacity: usize) -> usize {
        (RING_PIXEL_SLOTS_OFFSET as usize) + slot_idx * slot_capacity
    }

    fn rd_u32(&self, off: usize) -> u32 {
        u32::from_le_bytes([
            self.bytes[off],
            self.bytes[off + 1],
            self.bytes[off + 2],
            self.bytes[off + 3],
        ])
    }

    fn rd_u64(&self, off: usize) -> u64 {
        u64::from_le_bytes([
            self.bytes[off],
            self.bytes[off + 1],
            self.bytes[off + 2],
            self.bytes[off + 3],
            self.bytes[off + 4],
            self.bytes[off + 5],
            self.bytes[off + 6],
            self.bytes[off + 7],
        ])
    }

    fn wr_u16(&mut self, off: usize, val: u16) {
        self.bytes[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }

    fn wr_u32(&mut self, off: usize, val: u32) {
        self.bytes[off..off + 4].copy_from_slice(&val.to_le_bytes());
    }

    fn wr_u64(&mut self, off: usize, val: u64) {
        self.bytes[off..off + 8].copy_from_slice(&val.to_le_bytes());
    }

    fn slot_state_raw(&self, slot_idx: usize) -> u32 {
        self.rd_u32(Self::desc_offset(slot_idx) + 64)
    }

    fn slot_state(&self, slot_idx: usize) -> Option<SlotState> {
        SlotState::from_u32(self.slot_state_raw(slot_idx))
    }

    fn set_slot_state(&mut self, slot_idx: usize, state: SlotState) {
        self.wr_u32(Self::desc_offset(slot_idx) + 64, state as u32);
    }

    fn write_config_header(&mut self, epoch: u64, slot_count: u32, slot_capacity: u64) {
        let total_len: u64 = self.bytes.len() as u64;
        self.bytes[0..4].copy_from_slice(b"SKFB");
        self.wr_u16(0x0004, RING_ABI_VERSION);
        self.wr_u16(0x0006, RING_HEADER_SIZE);
        self.wr_u64(0x0008, epoch);
        self.wr_u32(0x0010, slot_count);
        self.wr_u32(0x0014, RING_DESCRIPTOR_STRIDE as u32);
        self.wr_u64(0x0018, slot_capacity);
        self.wr_u64(0x0020, total_len);
        self.wr_u32(0x0028, DRM_FORMAT_XRGB8888);
        self.wr_u32(0x002C, 0);
        self.wr_u64(0x0030, DRM_FORMAT_MOD_LINEAR);
        self.wr_u64(0x0038, RING_PIXEL_SLOTS_OFFSET);
    }
}

/// Pure-Rust byte-addressed physical-memory model of the framebuffer ring v1 (`#![forbid(unsafe_code)]`).
pub struct SharedFrameRing {
    ring_id: u64,
    slot_count: usize,
    slot_capacity_bytes: usize,
    /// Serializes single active producer AND guarantees producer quiescence before crash recovery (P0-4).
    producer_gate: Mutex<()>,
    /// Serializes single active consumer to prevent concurrent consumer scans/ABA (P0-4).
    consumer_gate: Mutex<()>,
    /// Shared byte buffer + external host bookkeeping.
    inner: Mutex<RingInner>,
}

impl SharedFrameRing {
    /// Allocates a validated `slot_count`-slot ring (`2..=32`, page-aligned `slot_capacity_bytes`)
    /// initialized to explicit partition `initial_epoch` (`!= 0`) with all reserved bytes zeroed (R6-03).
    pub fn new(
        initial_epoch: u64,
        slot_count: usize,
        slot_capacity_bytes: usize,
    ) -> Result<Self, RingError> {
        if initial_epoch == 0 {
            return Err(RingError::InvalidConfig(String::from(
                "initial_epoch must be non-zero",
            )));
        }
        if !(2..=RING_MAX_SLOTS).contains(&slot_count) {
            return Err(RingError::InvalidConfig(format!(
                "slot_count {slot_count} outside 2..={RING_MAX_SLOTS}"
            )));
        }
        if slot_capacity_bytes == 0 || !slot_capacity_bytes.is_multiple_of(4096) {
            return Err(RingError::InvalidConfig(String::from(
                "slot_capacity_bytes must be non-zero and 4 KiB page aligned",
            )));
        }
        let total_u64: u64 = RING_PIXEL_SLOTS_OFFSET
            .checked_add(
                (slot_count as u64)
                    .checked_mul(slot_capacity_bytes as u64)
                    .ok_or_else(|| RingError::InvalidConfig(String::from("ring size overflow")))?,
            )
            .ok_or_else(|| RingError::InvalidConfig(String::from("ring total size overflow")))?;
        let total_usize: usize = usize::try_from(total_u64)
            .map_err(|_| RingError::InvalidConfig(String::from("ring size exceeds usize")))?;
        // R7-P2-01 / R8-P2-05: Enforce shared DISPLAY_RING_MAX_TOTAL_BYTES (512 MiB) & fallible allocation!
        if total_u64 > sidekernel_partition::DISPLAY_RING_MAX_TOTAL_BYTES {
            return Err(RingError::InvalidConfig(format!(
                "ring total size ({total_u64} bytes) exceeds supported maximum ({} bytes)",
                sidekernel_partition::DISPLAY_RING_MAX_TOTAL_BYTES
            )));
        }
        let mut bytes: Vec<u8> = Vec::<u8>::new();
        bytes.try_reserve_exact(total_usize).map_err(|_| {
            RingError::InvalidConfig(format!(
                "failed to allocate {total_usize}-byte ring backing"
            ))
        })?;
        bytes.resize(total_usize, 0u8);

        let mut inner: RingInner = RingInner {
            bytes,
            bookkeeping: vec![SlotBookkeeping::empty(); slot_count],
            current_epoch: initial_epoch,
            next_sequence: 1,
            next_lease_token: 1,
        };
        inner.write_config_header(initial_epoch, slot_count as u32, slot_capacity_bytes as u64);
        for i in 0..slot_count {
            let off: usize = RingInner::desc_offset(i);
            let pix_off: u64 = RING_PIXEL_SLOTS_OFFSET + (i as u64) * (slot_capacity_bytes as u64);
            inner.wr_u64(off + 24, pix_off);
            inner.set_slot_state(i, SlotState::Free);
        }

        let ring_id: u64 = NEXT_RING_ID.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            ring_id,
            slot_count,
            slot_capacity_bytes,
            producer_gate: Mutex::new(()),
            consumer_gate: Mutex::new(()),
            inner: Mutex::new(inner),
        })
    }

    /// Total physical byte footprint required in the reserved ACPI `_CRS` memory region.
    pub fn total_physical_bytes(&self) -> Option<u64> {
        let slots_total: u64 =
            (self.slot_count as u64).checked_mul(self.slot_capacity_bytes as u64)?;
        RING_PIXEL_SLOTS_OFFSET.checked_add(slots_total)
    }

    /// Current producer doorbell value read from shared offset `0x1000`.
    pub fn producer_doorbell(&self) -> u64 {
        let inner = self.inner.lock().expect("ring inner lock");
        inner.rd_u64(RING_PRODUCER_CTRL_OFFSET as usize)
    }

    /// Current consumer acknowledgement counter read from shared offset `0x2000`.
    pub fn consumer_ack(&self) -> u64 {
        let inner = self.inner.lock().expect("ring inner lock");
        inner.rd_u64(RING_CONSUMER_CTRL_OFFSET as usize)
    }

    /// Inspects the current `SlotState` of slot `idx` from shared descriptor bytes.
    pub fn slot_state(&self, idx: usize) -> Option<SlotState> {
        if idx >= self.slot_count {
            return None;
        }
        let inner = self.inner.lock().expect("ring inner lock");
        inner.slot_state(idx)
    }

    /// Windows producer path: acquires the single-producer gate, claims a `Free` slot, validates
    /// geometry with checked arithmetic, writes pixels and all 128 descriptor bytes into the flat
    /// shared memory model, publishes `Ready`, and increments the shared doorbell at `0x1000`.
    #[allow(clippy::too_many_arguments)]
    pub fn producer_publish(
        &self,
        epoch: u64,
        width: u32,
        height: u32,
        stride: u32,
        fourcc: u32,
        timestamp_ns: u64,
        pixels: &[u8],
    ) -> Result<PublishOutcome, RingError> {
        let _prod_guard = self.producer_gate.lock().expect("producer gate");

        if epoch == 0 || width == 0 || height == 0 {
            return Err(RingError::InvalidFrame(String::from(
                "epoch, width, and height must be non-zero",
            )));
        }
        if fourcc != DRM_FORMAT_XRGB8888 {
            return Err(RingError::InvalidFrame(format!(
                "unsupported fourcc {fourcc:#010x} (v1 requires DRM_FORMAT_XRGB8888)"
            )));
        }
        let min_stride: u32 = width
            .checked_mul(4)
            .ok_or_else(|| RingError::InvalidFrame(String::from("stride width*4 overflow")))?;
        if stride < min_stride || !stride.is_multiple_of(64) {
            return Err(RingError::InvalidFrame(format!(
                "stride {stride} must be >= {min_stride} and 64-byte aligned"
            )));
        }
        let required_bytes: usize = usize::try_from(
            u64::from(stride)
                .checked_mul(u64::from(height))
                .ok_or_else(|| RingError::InvalidFrame(String::from("frame byte size overflow")))?,
        )
        .map_err(|_| RingError::InvalidFrame(String::from("frame size exceeds usize")))?;
        if required_bytes > self.slot_capacity_bytes || pixels.len() < required_bytes {
            return Err(RingError::InvalidFrame(format!(
                "frame requires {required_bytes} bytes (slot_capacity={}, input={})",
                self.slot_capacity_bytes,
                pixels.len()
            )));
        }

        let mut inner = self.inner.lock().expect("ring inner lock");
        if epoch != inner.current_epoch {
            return Err(RingError::InvalidFrame(format!(
                "stale producer epoch {epoch} (active epoch is {})",
                inner.current_epoch
            )));
        }
        // P1-14: Reject sequence exhaustion cleanly instead of wrapping!
        let seq: u64 = inner.next_sequence;
        let next_seq: u64 = seq.checked_add(1).ok_or(RingError::SequenceExhausted)?;

        // Claim first `Free` slot (`Free -> Writing`).
        let mut claimed: Option<usize> = None;
        for idx in 0..self.slot_count {
            if inner.slot_state(idx) == Some(SlotState::Free) {
                inner.set_slot_state(idx, SlotState::Writing);
                claimed = Some(idx);
                break;
            }
        }
        let Some(slot_idx) = claimed else {
            return Ok(PublishOutcome::DroppedRingFull);
        };

        // Write pixel bytes into flat shared physical buffer at `0x4000 + slot_idx * capacity`.
        let pix_off: usize = inner.pixel_offset(slot_idx, self.slot_capacity_bytes);
        inner.bytes[pix_off..pix_off + required_bytes].copy_from_slice(&pixels[..required_bytes]);

        // Re-verify slot is still `Writing` before publishing `Ready` (P0-4).
        if inner.slot_state(slot_idx) != Some(SlotState::Writing) {
            return Err(RingError::InvalidLease(String::from(
                "slot lost Writing ownership before publication",
            )));
        }

        let desc_off: usize = RingInner::desc_offset(slot_idx);
        inner.wr_u64(desc_off, epoch);
        inner.wr_u64(desc_off + 8, seq);
        inner.wr_u64(desc_off + 16, timestamp_ns);
        inner.wr_u64(desc_off + 24, pix_off as u64);
        inner.wr_u64(desc_off + 32, required_bytes as u64);
        inner.wr_u32(desc_off + 40, width);
        inner.wr_u32(desc_off + 44, height);
        inner.wr_u32(desc_off + 48, stride);
        inner.wr_u32(desc_off + 52, fourcc);
        inner.wr_u64(desc_off + 56, DRM_FORMAT_MOD_LINEAR);
        inner.wr_u32(desc_off + 68, 0);
        inner.bytes[desc_off + 72..desc_off + 128].fill(0);
        inner.set_slot_state(slot_idx, SlotState::Ready);

        inner.next_sequence = next_seq;
        let db: u64 = inner
            .rd_u64(RING_PRODUCER_CTRL_OFFSET as usize)
            .wrapping_add(1);
        inner.wr_u64(RING_PRODUCER_CTRL_OFFSET as usize, db);

        Ok(PublishOutcome::Published {
            slot_index: slot_idx,
            sequence: seq,
        })
    }

    /// Linux consumer path: single-consumer-serialized, ABA-free acquisition of the newest `Ready`
    /// slot for `expected_epoch`. Independently validates ALL 11 descriptor fields from raw shared
    /// memory bytes before slicing pixels (P1-13) and rejects `Some(0)` fence IDs (P0-3).
    pub fn consumer_acquire_latest(
        &self,
        expected_epoch: u64,
        dma_fence_id: Option<u64>,
    ) -> Result<Option<FrameLease>, RingError> {
        if expected_epoch == 0 {
            return Err(RingError::InvalidFrame(String::from(
                "expected_epoch must be non-zero",
            )));
        }
        if dma_fence_id == Some(0) {
            return Err(RingError::InvalidLease(String::from(
                "dma_fence_id must be non-zero when present",
            )));
        }

        let _cons_guard = self.consumer_gate.lock().expect("consumer gate");
        let mut inner = self.inner.lock().expect("ring inner lock");

        // R6-03: If the consumer is lagging behind a newer recovered epoch, NEVER discard newer
        // frames! Return None cleanly so the consumer refreshes its epoch.
        if expected_epoch < inner.current_epoch {
            return Ok(None);
        }

        let mut ready_candidates: Vec<(usize, u64, u64)> = Vec::<(usize, u64, u64)>::new();
        for idx in 0..self.slot_count {
            if inner.slot_state(idx) == Some(SlotState::Ready) {
                let d: usize = RingInner::desc_offset(idx);
                let ep: u64 = inner.rd_u64(d);
                let seq: u64 = inner.rd_u64(d + 8);
                ready_candidates.push((idx, ep, seq));
            }
        }

        // Discard ONLY strictly older (`ep < expected_epoch`) Ready slots; never touch newer epochs!
        let mut best: Option<(usize, u64)> = None;
        for &(idx, ep, seq) in &ready_candidates {
            if ep < expected_epoch {
                let d: usize = RingInner::desc_offset(idx);
                if inner.slot_state(idx) == Some(SlotState::Ready)
                    && inner.rd_u64(d) == ep
                    && inner.rd_u64(d + 8) == seq
                {
                    inner.set_slot_state(idx, SlotState::Free);
                }
                continue;
            }
            if ep > expected_epoch {
                continue;
            }
            if best.is_none_or(|(_, best_seq): (usize, u64)| seq > best_seq) {
                best = Some((idx, seq));
            }
        }

        let Some((winner_idx, winner_seq)) = best else {
            return Ok(None);
        };

        // Discard superseded older Ready slots of `expected_epoch` verifying `(state, epoch, seq)`.
        for &(idx, ep, seq) in &ready_candidates {
            if ep == expected_epoch && idx != winner_idx {
                let d: usize = RingInner::desc_offset(idx);
                if inner.slot_state(idx) == Some(SlotState::Ready)
                    && inner.rd_u64(d) == ep
                    && inner.rd_u64(d + 8) == seq
                {
                    inner.set_slot_state(idx, SlotState::Free);
                }
            }
        }

        // Transition winner `Ready -> Reading` verifying `(state, epoch, seq)`.
        let d: usize = RingInner::desc_offset(winner_idx);
        if inner.slot_state(winner_idx) != Some(SlotState::Ready)
            || inner.rd_u64(d) != expected_epoch
            || inner.rd_u64(d + 8) != winner_seq
        {
            return Ok(None);
        }
        inner.set_slot_state(winner_idx, SlotState::Reading);

        // P1-13: Independently validate EVERY descriptor field from raw shared bytes before slicing!
        let epoch: u64 = inner.rd_u64(d);
        let sequence: u64 = inner.rd_u64(d + 8);
        let timestamp_ns: u64 = inner.rd_u64(d + 16);
        let pixel_offset: u64 = inner.rd_u64(d + 24);
        let pixel_length: u64 = inner.rd_u64(d + 32);
        let width: u32 = inner.rd_u32(d + 40);
        let height: u32 = inner.rd_u32(d + 44);
        let stride: u32 = inner.rd_u32(d + 48);
        let fourcc: u32 = inner.rd_u32(d + 52);
        let modifier: u64 = inner.rd_u64(d + 56);
        let flags: u32 = inner.rd_u32(d + 68);

        let expected_pix_off: u64 =
            RING_PIXEL_SLOTS_OFFSET + (winner_idx as u64) * (self.slot_capacity_bytes as u64);
        let min_stride: Option<u32> = width.checked_mul(4);
        let expected_pix_len: Option<u64> = u64::from(stride).checked_mul(u64::from(height));

        let descriptor_valid: bool = epoch == expected_epoch
            && sequence != 0
            && pixel_offset == expected_pix_off
            && width > 0
            && height > 0
            && min_stride.is_some_and(|ms: u32| stride >= ms)
            && stride.is_multiple_of(64)
            && expected_pix_len == Some(pixel_length)
            && pixel_length <= self.slot_capacity_bytes as u64
            && fourcc == DRM_FORMAT_XRGB8888
            && modifier == DRM_FORMAT_MOD_LINEAR
            && flags == 0;

        if !descriptor_valid {
            // Reject corrupt guest-written descriptor safely and recycle slot to Free.
            inner.set_slot_state(winner_idx, SlotState::Free);
            return Err(RingError::InvalidFrame(format!(
                "corrupt shared descriptor in slot {winner_idx}"
            )));
        }

        let start: usize = pixel_offset as usize;
        let len: usize = pixel_length as usize;
        let end: usize = start
            .checked_add(len)
            .filter(|&e: &usize| e <= inner.bytes.len())
            .ok_or_else(|| {
                inner.set_slot_state(winner_idx, SlotState::Free);
                RingError::InvalidFrame(String::from("pixel slice out of ring bounds"))
            })?;

        let fallback_pixels: Vec<u8> = inner.bytes[start..end].to_vec();
        let lease_token: u64 = inner.next_lease_token;
        inner.next_lease_token = inner.next_lease_token.wrapping_add(1).max(1);

        inner.bookkeeping[winner_idx] = SlotBookkeeping {
            active_lease_token: lease_token,
            active_epoch: epoch,
            active_sequence: sequence,
            pending_fence_id: dma_fence_id.unwrap_or(0),
        };

        let dmabuf: DmabufDescriptor = DmabufDescriptor {
            fourcc,
            modifier,
            width,
            height,
            stride,
            offset: 0,
            y0_top: true,
        };
        Ok(Some(FrameLease {
            ring_id: self.ring_id,
            lease_token,
            slot_index: winner_idx,
            epoch,
            sequence,
            timestamp_ns,
            dmabuf,
            pending_fence_id: dma_fence_id,
            fallback_pixels,
        }))
    }

    /// Signals completion of the active DMA fence bound to `lease`, validating ring identity,
    /// slot ownership, generation `(epoch, sequence, lease_token)`, and exact nonzero `fence_id` (P0-3).
    pub fn signal_dma_fence(&self, lease: &FrameLease, fence_id: u64) -> Result<(), RingError> {
        if lease.ring_id != self.ring_id {
            return Err(RingError::InvalidLease(String::from(
                "lease belongs to a different SharedFrameRing",
            )));
        }
        if fence_id == 0 {
            return Err(RingError::InvalidLease(String::from(
                "fence_id must be non-zero",
            )));
        }
        let mut inner = self.inner.lock().expect("ring inner lock");
        if lease.slot_index >= self.slot_count {
            return Err(RingError::InvalidLease(format!(
                "bad slot {}",
                lease.slot_index
            )));
        }
        if inner.slot_state(lease.slot_index) != Some(SlotState::Reading) {
            return Err(RingError::InvalidLease(String::from(
                "slot is not in Reading state",
            )));
        }
        let bk: &mut SlotBookkeeping = &mut inner.bookkeeping[lease.slot_index];
        if bk.active_lease_token != lease.lease_token
            || bk.active_epoch != lease.epoch
            || bk.active_sequence != lease.sequence
            || bk.pending_fence_id != fence_id
        {
            return Err(RingError::InvalidLease(String::from(
                "stale lease or mismatched DMA fence_id",
            )));
        }
        bk.pending_fence_id = 0;
        Ok(())
    }

    /// Consumes a single-use `FrameLease` by value and recycles its slot to `Free` ONLY if
    /// ring identity, slot generation, lease token, and DMA fence completion all match (P0-3 / R6-03).
    ///
    /// On a recoverable wrong-ring error, returns `Err(Box::new((err, lease)))` so the originating
    /// ring's unique lease is NEVER stranded while keeping `Result` small on the hot path!
    pub fn release_lease(
        &self,
        lease: FrameLease,
    ) -> Result<ReleaseOutcome, Box<(RingError, FrameLease)>> {
        if lease.ring_id != self.ring_id {
            return Err(Box::new((
                RingError::InvalidLease(String::from(
                    "lease belongs to a different SharedFrameRing",
                )),
                lease,
            )));
        }
        let mut inner = self.inner.lock().expect("ring inner lock");
        if lease.slot_index >= self.slot_count {
            let msg: String = format!("bad slot {}", lease.slot_index);
            return Err(Box::new((RingError::InvalidLease(msg), lease)));
        }
        if inner.slot_state(lease.slot_index) != Some(SlotState::Reading) {
            return Err(Box::new((
                RingError::InvalidLease(String::from("slot not in Reading state")),
                lease,
            )));
        }
        let bk: SlotBookkeeping = inner.bookkeeping[lease.slot_index];
        if bk.active_lease_token != lease.lease_token
            || bk.active_epoch != lease.epoch
            || bk.active_sequence != lease.sequence
        {
            return Err(Box::new((
                RingError::InvalidLease(String::from(
                    "stale lease token or slot generation mismatch",
                )),
                lease,
            )));
        }
        if bk.pending_fence_id != 0 {
            return Ok(ReleaseOutcome::StillFenced(lease));
        }

        inner.bookkeeping[lease.slot_index] = SlotBookkeeping::empty();
        inner.set_slot_state(lease.slot_index, SlotState::Free);
        let ack: u64 = inner
            .rd_u64(RING_CONSUMER_CTRL_OFFSET as usize)
            .wrapping_add(1);
        inner.wr_u64(RING_CONSUMER_CTRL_OFFSET as usize, ack);
        Ok(ReleaseOutcome::Freed)
    }

    /// Recovers the ring after proven producer quiescence on a strictly newer epoch `new_epoch`:
    /// acquires `producer_gate`, advances `current_epoch`, resets `next_sequence` to `1` (P1-14),
    /// and reclaims abandoned `Writing` or stale-epoch `Ready` slots without touching `Reading` slots (P0-4).
    pub fn recover_after_producer_crash(&self, new_epoch: u64) -> Result<(), RingError> {
        let _prod_guard = self.producer_gate.lock().expect("producer gate");
        let mut inner = self.inner.lock().expect("ring inner lock");
        if new_epoch <= inner.current_epoch {
            return Err(RingError::InvalidConfig(format!(
                "recovery new_epoch ({new_epoch}) must be > current_epoch ({})",
                inner.current_epoch
            )));
        }
        inner.current_epoch = new_epoch;
        inner.next_sequence = 1;
        inner.wr_u64(0x0008, new_epoch);

        for idx in 0..self.slot_count {
            let st: Option<SlotState> = inner.slot_state(idx);
            let d: usize = RingInner::desc_offset(idx);
            let ep: u64 = inner.rd_u64(d);
            if st == Some(SlotState::Writing) || (st == Some(SlotState::Ready) && ep < new_epoch) {
                inner.set_slot_state(idx, SlotState::Free);
            }
        }
        Ok(())
    }

    /// Test-only helper allowing unit tests to simulate sequence exhaustion or corrupt shared bytes.
    #[cfg(test)]
    fn mutate_raw_for_test<F: FnOnce(&mut RingInner)>(&self, f: F) {
        let mut inner = self.inner.lock().expect("ring inner lock");
        f(&mut inner);
    }
}

#[cfg(test)]
mod tests {
    use core::mem::{align_of, offset_of, size_of};
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::{Arc, Barrier};
    use std::thread;

    use super::*;

    #[test]
    fn frame_descriptor_exact_128_byte_abi_layout() {
        assert_eq!(size_of::<FrameDescriptor>(), 128);
        assert_eq!(align_of::<FrameDescriptor>(), 64);
        assert_eq!(offset_of!(FrameDescriptor, epoch), 0);
        assert_eq!(offset_of!(FrameDescriptor, sequence), 8);
        assert_eq!(offset_of!(FrameDescriptor, timestamp_ns), 16);
        assert_eq!(offset_of!(FrameDescriptor, pixel_offset), 24);
        assert_eq!(offset_of!(FrameDescriptor, pixel_length), 32);
        assert_eq!(offset_of!(FrameDescriptor, width), 40);
        assert_eq!(offset_of!(FrameDescriptor, height), 44);
        assert_eq!(offset_of!(FrameDescriptor, stride), 48);
        assert_eq!(offset_of!(FrameDescriptor, fourcc), 52);
        assert_eq!(offset_of!(FrameDescriptor, modifier), 56);
        assert_eq!(offset_of!(FrameDescriptor, state), 64);
        assert_eq!(offset_of!(FrameDescriptor, flags), 68);
        assert_eq!(offset_of!(FrameDescriptor, reserved), 72);
    }

    #[test]
    fn full_ring_drops_fence_gating_supersede_resolution_change_and_crash_recovery() {
        assert!(SharedFrameRing::new(0, 3, 65_536).is_err());
        let ring: SharedFrameRing = SharedFrameRing::new(1, 3, 65_536).expect("ring");
        assert_eq!(ring.total_physical_bytes(), Some(0x4000 + 3 * 65_536));

        let px_a: Vec<u8> = vec![0xAAu8; 256 * 64];
        let px_b: Vec<u8> = vec![0xBBu8; 256 * 64];
        let px_c: Vec<u8> = vec![0xCCu8; 256 * 64];
        let px_d: Vec<u8> = vec![0xDDu8; 256 * 64];

        assert!(matches!(
            ring.producer_publish(1, 64, 64, 256, DRM_FORMAT_XRGB8888, 100, &px_a)
                .expect("p1"),
            PublishOutcome::Published { sequence: 1, .. }
        ));
        assert!(matches!(
            ring.producer_publish(1, 64, 64, 256, DRM_FORMAT_XRGB8888, 200, &px_b)
                .expect("p2"),
            PublishOutcome::Published { sequence: 2, .. }
        ));
        assert!(matches!(
            ring.producer_publish(1, 64, 64, 256, DRM_FORMAT_XRGB8888, 300, &px_c)
                .expect("p3"),
            PublishOutcome::Published { sequence: 3, .. }
        ));
        assert_eq!(
            ring.producer_publish(1, 64, 64, 256, DRM_FORMAT_XRGB8888, 400, &px_d)
                .expect("p4"),
            PublishOutcome::DroppedRingFull
        );
        assert_eq!(ring.producer_doorbell(), 3);

        // P0-3: Fence ID Some(0) MUST be rejected!
        assert!(ring.consumer_acquire_latest(1, Some(0)).is_err());

        // Consumer acquires newest (seq 3) with outstanding DMA fence 77.
        let lease: FrameLease = ring
            .consumer_acquire_latest(1, Some(77))
            .expect("acquire ok")
            .expect("lease");
        assert_eq!(lease.sequence(), 3);
        assert_eq!(lease.fallback_pixels()[0], 0xCC);
        assert_eq!(
            ring.slot_state(lease.slot_index()),
            Some(SlotState::Reading)
        );

        // Wrong fence ID MUST return Err (never silently succeed!).
        assert!(ring.signal_dma_fence(&lease, 999).is_err());
        assert!(ring.signal_dma_fence(&lease, 0).is_err());

        // Attempt to recycle before DMA fence 77 signals -> StillFenced(lease)!
        let lease: FrameLease = match ring.release_lease(lease).expect("still fenced") {
            ReleaseOutcome::StillFenced(l) => l,
            ReleaseOutcome::Freed => panic!("must not free while fenced"),
        };
        assert_eq!(
            ring.slot_state(lease.slot_index()),
            Some(SlotState::Reading)
        );

        // R6-03: Cross-ring release MUST fail AND return the unique lease so the originating slot is NOT stranded!
        let other_ring: SharedFrameRing = SharedFrameRing::new(1, 2, 4096).expect("other");
        assert!(other_ring.signal_dma_fence(&lease, 77).is_err());
        let (_, lease): (RingError, FrameLease) = *other_ring
            .release_lease(lease)
            .expect_err("wrong ring must return lease");

        // Signal exact DMA fence 77 -> release consumes lease and recycles slot to Free!
        let slot_idx: usize = lease.slot_index();
        ring.signal_dma_fence(&lease, 77).expect("sig");
        assert_eq!(
            ring.release_lease(lease).expect("freed"),
            ReleaseOutcome::Freed
        );
        assert_eq!(ring.slot_state(slot_idx), Some(SlotState::Free));
        assert_eq!(ring.consumer_ack(), 1);

        // Resolution change + stale epoch filtering + quiescent producer crash recovery.
        let px_small: Vec<u8> = vec![0x55u8; 128 * 32];
        assert!(matches!(
            ring.producer_publish(1, 32, 32, 128, DRM_FORMAT_XRGB8888, 500, &px_small)
                .expect("small"),
            PublishOutcome::Published { sequence: 4, .. }
        ));
        assert!(
            ring.consumer_acquire_latest(2, None)
                .expect("stale discard")
                .is_none()
        );
        // Recovery to same or older epoch rejected!
        assert!(ring.recover_after_producer_crash(1).is_err());
        ring.recover_after_producer_crash(2).expect("recover ep2");
        // Stale epoch 1 producer rejected after recovery!
        assert!(
            ring.producer_publish(1, 32, 32, 128, DRM_FORMAT_XRGB8888, 550, &px_small)
                .is_err()
        );
        assert!(matches!(
            ring.producer_publish(2, 32, 32, 128, DRM_FORMAT_XRGB8888, 600, &px_small)
                .expect("ep2"),
            PublishOutcome::Published { sequence: 1, .. }
        ));
        // R6-03: Stale consumer polling old epoch 1 after recovery to epoch 2 MUST NOT discard epoch 2's Ready frame!
        assert!(
            ring.consumer_acquire_latest(1, None)
                .expect("stale consumer")
                .is_none()
        );
        let lease2: FrameLease = ring
            .consumer_acquire_latest(2, None)
            .expect("acq2")
            .expect("epoch 2 frame preserved!");
        assert_eq!(lease2.epoch(), 2);
        assert_eq!((lease2.dmabuf().width, lease2.dmabuf().height), (32, 32));
        // P2-1: XR24 ring frames map to PixelFormat::Bgrx8888 (never discarding genuine BGRA alpha!).
        let sw: SoftwareFrame = lease2.to_software_frame();
        assert_eq!(sw.format, PixelFormat::Bgrx8888);
        assert_eq!(
            ring.release_lease(lease2).expect("free2"),
            ReleaseOutcome::Freed
        );

        // P1-14: Sequence exhaustion rejects cleanly until quiescent epoch change!
        ring.mutate_raw_for_test(|inner: &mut RingInner| {
            inner.next_sequence = u64::MAX;
        });
        assert_eq!(
            ring.producer_publish(2, 32, 32, 128, DRM_FORMAT_XRGB8888, 700, &px_small),
            Err(RingError::SequenceExhausted)
        );
        ring.recover_after_producer_crash(3).expect("recover ep3");
        assert!(matches!(
            ring.producer_publish(3, 32, 32, 128, DRM_FORMAT_XRGB8888, 800, &px_small)
                .expect("ep3"),
            PublishOutcome::Published { sequence: 1, .. }
        ));

        // P1-13: Corrupt guest-written descriptor (pixel_length > slot_capacity) is rejected safely!
        ring.mutate_raw_for_test(|inner: &mut RingInner| {
            let d: usize = RingInner::desc_offset(0);
            inner.wr_u64(d + 32, 0xFFFF_FFFFu64);
        });
        assert!(ring.consumer_acquire_latest(3, None).is_err());

        // R7-P2-01: Oversized ring allocation MUST return Err instead of panicking!
        assert!(SharedFrameRing::new(1, 16, 64 * 1024 * 1024).is_err());

        // R7-P2-02: Non-default initial epoch (37) AND identical-shape cross-ring lease rejection!
        let ring_a: SharedFrameRing = SharedFrameRing::new(37, 3, 65_536).expect("ring_a");
        let ring_b: SharedFrameRing = SharedFrameRing::new(37, 3, 65_536).expect("ring_b");
        let _ = ring_a
            .producer_publish(37, 32, 32, 128, DRM_FORMAT_XRGB8888, 10, &px_small)
            .expect("pub_a");
        let _ = ring_b
            .producer_publish(37, 32, 32, 128, DRM_FORMAT_XRGB8888, 10, &px_small)
            .expect("pub_b");
        let lease_a: FrameLease = ring_a
            .consumer_acquire_latest(37, None)
            .expect("acq_a")
            .expect("lease_a");
        let lease_b: FrameLease = ring_b
            .consumer_acquire_latest(37, None)
            .expect("acq_b")
            .expect("lease_b");
        assert_eq!(lease_a.epoch(), 37);
        assert_eq!(lease_a.slot_index(), lease_b.slot_index());
        assert_eq!(lease_a.sequence(), lease_b.sequence());
        let (_, lease_a): (RingError, FrameLease) = *ring_b
            .release_lease(lease_a)
            .expect_err("identical-shape cross-ring release MUST fail and return lease");
        assert_eq!(
            ring_a.release_lease(lease_a).expect("orig ring frees"),
            ReleaseOutcome::Freed
        );
        assert_eq!(
            ring_b.release_lease(lease_b).expect("ring_b frees"),
            ReleaseOutcome::Freed
        );
        assert_eq!(ring.slot_state(0), Some(SlotState::Free));
    }

    #[test]
    fn concurrent_producer_consumer_preserves_frame_coherence() {
        let ring: Arc<SharedFrameRing> = Arc::new(SharedFrameRing::new(1, 3, 8192).expect("ring"));
        let barrier: Arc<Barrier> = Arc::new(Barrier::new(2));
        let producer_done: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
        let published_count: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));

        let prod_ring: Arc<SharedFrameRing> = Arc::clone(&ring);
        let prod_bar: Arc<Barrier> = Arc::clone(&barrier);
        let prod_done_flag: Arc<AtomicBool> = Arc::clone(&producer_done);
        let prod_pub: Arc<AtomicUsize> = Arc::clone(&published_count);

        let producer = thread::spawn(move || {
            prod_bar.wait();
            let mut sent: u64 = 0;
            while sent < 200 {
                let next_id: u64 = sent + 1;
                let tag: u8 = (next_id & 0xFF) as u8;
                let frame: Vec<u8> = vec![tag; 64 * 16];
                match prod_ring
                    .producer_publish(1, 16, 16, 64, DRM_FORMAT_XRGB8888, next_id * 1000, &frame)
                    .expect("publish")
                {
                    PublishOutcome::Published { .. } => {
                        sent += 1;
                        prod_pub.fetch_add(1, Ordering::Release);
                    }
                    PublishOutcome::DroppedRingFull => {
                        thread::yield_now();
                    }
                }
            }
            prod_done_flag.store(true, Ordering::Release);
        });

        barrier.wait();
        let mut last_seq: u64 = 0;
        let mut received: usize = 0;
        loop {
            if let Some(lease) = ring.consumer_acquire_latest(1, None).expect("acquire") {
                assert!(lease.sequence() > last_seq);
                assert_eq!(lease.timestamp_ns(), lease.sequence() * 1000);
                let expected_tag: u8 = (lease.sequence() & 0xFF) as u8;
                assert!(
                    lease
                        .fallback_pixels()
                        .iter()
                        .all(|&b: &u8| b == expected_tag),
                    "torn pixel payload detected for sequence {}",
                    lease.sequence()
                );
                last_seq = lease.sequence();
                received += 1;
                assert_eq!(
                    ring.release_lease(lease).expect("release"),
                    ReleaseOutcome::Freed
                );
            } else if producer_done.load(Ordering::Acquire) {
                break;
            } else {
                thread::yield_now();
            }
        }
        producer.join().expect("producer join");
        assert_eq!(published_count.load(Ordering::Acquire), 200);
        assert!(
            received >= 50,
            "expected >= 50 coherent frames, got {received}"
        );
    }

    #[test]
    fn r8_p2_05_display_ring_layout_and_allocator_agree_on_512mib_capacity_ceiling() {
        use sidekernel_partition::DisplayRingLayout;
        // 32 * 16 MiB + 0x4000 control prefix = 512 MiB + 16 KiB > 512 MiB -> BOTH reject!
        let oversized_layout: DisplayRingLayout = DisplayRingLayout {
            base: 0x2_0000_0000,
            slot_count: 32,
            slot_capacity: 16 * 1024 * 1024,
        };
        assert!(oversized_layout.total_length().is_err());
        assert!(SharedFrameRing::new(1, 32, 16 * 1024 * 1024).is_err());

        // 31 * 16 MiB + 0x4000 <= 512 MiB -> layout accepts!
        let fitting_layout: DisplayRingLayout = DisplayRingLayout {
            base: 0x2_0000_0000,
            slot_count: 31,
            slot_capacity: 16 * 1024 * 1024,
        };
        assert!(fitting_layout.total_length().is_ok());
    }
}
