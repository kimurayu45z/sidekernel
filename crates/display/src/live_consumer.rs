//! Physical-memory `"SKFB"` v1 framebuffer ring consumer (`#![forbid(unsafe_code)]`).
//!
//! Bridges guest-published frames inside reserved physical RAM (enumerated via ACPI `_CRS`)
//! into host `SoftwareFrame` snapshots using strict `Ready -> Reading -> Free` release/acquire
//! state transitions and bounds checking, without copying any pixel data when the ring is idle.

use crate::ring::{
    DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_XRGB8888, RING_ABI_VERSION, RING_CONSUMER_CTRL_OFFSET,
    RING_DESCRIPTOR_STRIDE, RING_DESCRIPTORS_OFFSET, RING_HEADER_SIZE, RING_MAX_SLOTS,
    RING_PIXEL_SLOTS_OFFSET, RingError, SlotState,
};
use crate::{PixelFormat, SoftwareFrame};

/// Maximum single frame pixel payload accepted by the host display consumer (36 MiB, covers 4K UHD).
pub const MAX_SKFB_FRAME_BYTES: usize = 36 * 1024 * 1024;

/// Physical-memory read/write hooks for `LiveSkfbConsumer`, keeping `sidekernel-display`
/// 100% `#![forbid(unsafe_code)]`.
pub trait SkfbPhysTransport {
    /// Reads `dst.len()` bytes from physical address `phys_addr`.
    fn read_phys(&self, phys_addr: u64, dst: &mut [u8]) -> Result<(), String>;
    /// Writes `src` to physical address `phys_addr`.
    fn write_phys(&mut self, phys_addr: u64, src: &[u8]) -> Result<(), String>;
    /// Aligned `u32` acquire load at `phys_addr`.
    fn read_u32_acquire(&self, phys_addr: u64) -> Result<u32, String>;
    /// Aligned `u32` release store at `phys_addr`.
    fn write_u32_release(&mut self, phys_addr: u64, value: u32) -> Result<(), String>;
}

/// Physical `"SKFB"` v1 ring consumer polling guest frames directly over shared physical memory.
#[derive(Debug, Clone)]
pub struct LiveSkfbConsumer {
    ring_base: u64,
    epoch: u64,
    slot_count: u32,
    slot_capacity: u64,
    total_len: u64,
    last_sequence: u64,
    consumer_ack: u64,
}

impl LiveSkfbConsumer {
    /// Validates layout parameters and constructs a physical `"SKFB"` v1 ring consumer.
    pub fn new(
        ring_base: u64,
        epoch: u64,
        slot_count: u32,
        slot_capacity: u64,
    ) -> Result<Self, RingError> {
        if epoch == 0 {
            return Err(RingError::InvalidConfig(String::from(
                "SKFB epoch must be non-zero",
            )));
        }
        if slot_count < 2 || (slot_count as usize) > RING_MAX_SLOTS {
            return Err(RingError::InvalidConfig(format!(
                "SKFB slot_count {slot_count} outside 2..={RING_MAX_SLOTS}"
            )));
        }
        if slot_capacity == 0 || !slot_capacity.is_multiple_of(4096) {
            return Err(RingError::InvalidConfig(format!(
                "SKFB slot_capacity {slot_capacity:#x} must be non-zero 4 KiB aligned"
            )));
        }
        let total_len: u64 = RING_PIXEL_SLOTS_OFFSET
            .checked_add(u64::from(slot_count).saturating_mul(slot_capacity))
            .ok_or_else(|| RingError::InvalidConfig(String::from("SKFB total_len overflow")))?;
        Ok(Self {
            ring_base,
            epoch,
            slot_count,
            slot_capacity,
            total_len,
            last_sequence: 0,
            consumer_ack: 0,
        })
    }

    /// Physical base address of the `"SKFB"` ring.
    pub fn ring_base(&self) -> u64 {
        self.ring_base
    }

    /// Total byte length of the `"SKFB"` ring (metadata + all pixel slots).
    pub fn total_len(&self) -> u64 {
        self.total_len
    }

    /// Initializes the 16 KiB metadata prefix (`0x0000..0x4000`) in physical RAM before guest start:
    /// writes the 64-byte `"SKFB"` v1 config header and zeroes doorbell, ack, and slot descriptors.
    pub fn init_ring<T: SkfbPhysTransport>(&self, transport: &mut T) -> Result<(), String> {
        let mut meta: Vec<u8> = vec![0u8; RING_PIXEL_SLOTS_OFFSET as usize];
        meta[0..4].copy_from_slice(b"SKFB");
        meta[4..6].copy_from_slice(&RING_ABI_VERSION.to_le_bytes());
        meta[6..8].copy_from_slice(&RING_HEADER_SIZE.to_le_bytes());
        meta[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        meta[16..20].copy_from_slice(&self.slot_count.to_le_bytes());
        meta[20..24].copy_from_slice(&(RING_DESCRIPTOR_STRIDE as u32).to_le_bytes());
        meta[24..32].copy_from_slice(&self.slot_capacity.to_le_bytes());
        meta[32..40].copy_from_slice(&self.total_len.to_le_bytes());
        meta[40..44].copy_from_slice(&DRM_FORMAT_XRGB8888.to_le_bytes());
        meta[44..48].copy_from_slice(&0u32.to_le_bytes());
        meta[48..56].copy_from_slice(&DRM_FORMAT_MOD_LINEAR.to_le_bytes());
        meta[56..64].copy_from_slice(&RING_PIXEL_SLOTS_OFFSET.to_le_bytes());
        transport.write_phys(self.ring_base, &meta)
    }

    /// Polls all slot states (~15 ns on `MmapPhysWindow` when idle), acquires the newest valid
    /// `Ready` frame, copies pixels safely within bounds, recycles obsolete and consumed slots to
    /// `Free`, and returns the captured `SoftwareFrame`.
    pub fn poll_latest_frame<T: SkfbPhysTransport>(
        &mut self,
        transport: &mut T,
    ) -> Result<Option<SoftwareFrame>, String> {
        let mut ready_candidates: Vec<(u32, ParsedDescriptor)> =
            Vec::<(u32, ParsedDescriptor)>::new();
        let mut invalid_slots: Vec<u32> = Vec::<u32>::new();

        for slot_idx in 0..self.slot_count {
            let desc_phys: u64 = self.slot_desc_phys(slot_idx);
            let state_raw: u32 = transport.read_u32_acquire(desc_phys + 64)?;
            if state_raw != (SlotState::Ready as u32) {
                continue;
            }
            let mut raw_desc: [u8; RING_DESCRIPTOR_STRIDE] = [0u8; RING_DESCRIPTOR_STRIDE];
            transport.read_phys(desc_phys, &mut raw_desc)?;
            match self.validate_descriptor(slot_idx, &raw_desc) {
                Some(parsed) => ready_candidates.push((slot_idx, parsed)),
                None => invalid_slots.push(slot_idx),
            }
        }

        // Recycle any malformed/stale-epoch Ready slots immediately without reading pixels.
        for bad_slot in invalid_slots {
            let state_phys: u64 = self.slot_desc_phys(bad_slot) + 64;
            transport.write_u32_release(state_phys, SlotState::Free as u32)?;
        }

        if ready_candidates.is_empty() {
            return Ok(None);
        }

        // Select highest monotonic sequence strictly newer than `self.last_sequence`.
        let best_pos: usize = ready_candidates
            .iter()
            .enumerate()
            .max_by_key(|&(_, (_, d)): &(usize, &(u32, ParsedDescriptor))| d.sequence)
            .map(|(i, _): (usize, &(u32, ParsedDescriptor))| i)
            .unwrap_or(0);

        let (best_slot, best_desc): (u32, ParsedDescriptor) =
            ready_candidates.swap_remove(best_pos);

        // Recycle superseded older Ready slots so the guest producer never stalls on ring-full.
        for (stale_slot, _) in ready_candidates {
            let state_phys: u64 = self.slot_desc_phys(stale_slot) + 64;
            transport.write_u32_release(state_phys, SlotState::Free as u32)?;
        }

        if best_desc.sequence <= self.last_sequence {
            let state_phys: u64 = self.slot_desc_phys(best_slot) + 64;
            transport.write_u32_release(state_phys, SlotState::Free as u32)?;
            return Ok(None);
        }

        let best_state_phys: u64 = self.slot_desc_phys(best_slot) + 64;
        transport.write_u32_release(best_state_phys, SlotState::Reading as u32)?;

        let mut pixels: Vec<u8> = vec![0u8; best_desc.pixel_length];
        let read_res: Result<(), String> =
            transport.read_phys(self.ring_base + best_desc.pixel_offset, &mut pixels);

        // Always transition slot back to Free even if read failed!
        let _ = transport.write_u32_release(best_state_phys, SlotState::Free as u32);
        read_res?;

        self.last_sequence = best_desc.sequence;
        self.consumer_ack = self.consumer_ack.saturating_add(1);
        let _ = transport.write_phys(
            self.ring_base + RING_CONSUMER_CTRL_OFFSET,
            &self.consumer_ack.to_le_bytes(),
        );

        Ok(Some(SoftwareFrame {
            width: best_desc.width,
            height: best_desc.height,
            stride: best_desc.stride,
            format: PixelFormat::Bgrx8888,
            sequence: best_desc.sequence,
            pixels,
        }))
    }

    fn slot_desc_phys(&self, slot_idx: u32) -> u64 {
        self.ring_base
            + RING_DESCRIPTORS_OFFSET
            + u64::from(slot_idx) * (RING_DESCRIPTOR_STRIDE as u64)
    }

    fn validate_descriptor(
        &self,
        slot_idx: u32,
        raw: &[u8; RING_DESCRIPTOR_STRIDE],
    ) -> Option<ParsedDescriptor> {
        let epoch: u64 = rd_u64(raw, 0);
        let sequence: u64 = rd_u64(raw, 8);
        let pixel_offset: u64 = rd_u64(raw, 24);
        let pixel_length: u64 = rd_u64(raw, 32);
        let width: u32 = rd_u32(raw, 40);
        let height: u32 = rd_u32(raw, 44);
        let stride: u32 = rd_u32(raw, 48);
        let fourcc: u32 = rd_u32(raw, 52);
        let modifier: u64 = rd_u64(raw, 56);

        if epoch != self.epoch
            || sequence == 0
            || width == 0
            || height == 0
            || fourcc != DRM_FORMAT_XRGB8888
            || modifier != DRM_FORMAT_MOD_LINEAR
        {
            return None;
        }
        let min_stride: u64 = u64::from(width).checked_mul(4)?;
        if u64::from(stride) < min_stride {
            return None;
        }
        let expected_len: u64 = u64::from(stride).checked_mul(u64::from(height))?;
        if expected_len == 0
            || pixel_length != expected_len
            || pixel_length > self.slot_capacity
            || pixel_length > (MAX_SKFB_FRAME_BYTES as u64)
        {
            return None;
        }

        // Enforce strict containment inside this exact slot's pre-allocated pixel slice.
        let slot_start: u64 = RING_PIXEL_SLOTS_OFFSET
            .checked_add(u64::from(slot_idx).checked_mul(self.slot_capacity)?)?;
        let slot_end: u64 = slot_start.checked_add(self.slot_capacity)?;
        let pixel_end: u64 = pixel_offset.checked_add(pixel_length)?;
        if pixel_offset < slot_start || pixel_end > slot_end || pixel_end > self.total_len {
            return None;
        }

        let pixel_len_usize: usize = usize::try_from(pixel_length).ok()?;
        Some(ParsedDescriptor {
            sequence,
            pixel_offset,
            pixel_length: pixel_len_usize,
            width,
            height,
            stride,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct ParsedDescriptor {
    sequence: u64,
    pixel_offset: u64,
    pixel_length: usize,
    width: u32,
    height: u32,
    stride: u32,
}

fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn rd_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemPhys {
        base: u64,
        buf: Vec<u8>,
    }

    impl SkfbPhysTransport for MemPhys {
        fn read_phys(&self, phys_addr: u64, dst: &mut [u8]) -> Result<(), String> {
            let off: usize = usize::try_from(phys_addr - self.base).map_err(|e| e.to_string())?;
            dst.copy_from_slice(&self.buf[off..off + dst.len()]);
            Ok(())
        }

        fn write_phys(&mut self, phys_addr: u64, src: &[u8]) -> Result<(), String> {
            let off: usize = usize::try_from(phys_addr - self.base).map_err(|e| e.to_string())?;
            self.buf[off..off + src.len()].copy_from_slice(src);
            Ok(())
        }

        fn read_u32_acquire(&self, phys_addr: u64) -> Result<u32, String> {
            let mut raw: [u8; 4] = [0u8; 4];
            self.read_phys(phys_addr, &mut raw)?;
            Ok(u32::from_le_bytes(raw))
        }

        fn write_u32_release(&mut self, phys_addr: u64, value: u32) -> Result<(), String> {
            self.write_phys(phys_addr, &value.to_le_bytes())
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_guest_slot(
        mem: &mut MemPhys,
        slot_idx: u32,
        slot_capacity: u64,
        epoch: u64,
        seq: u64,
        width: u32,
        height: u32,
        pixel_fill: u8,
    ) {
        let stride: u32 = width * 4;
        let pixel_len: u64 = u64::from(stride) * u64::from(height);
        let pixel_off: u64 = RING_PIXEL_SLOTS_OFFSET + u64::from(slot_idx) * slot_capacity;
        let pixels: Vec<u8> = vec![pixel_fill; pixel_len as usize];
        mem.write_phys(mem.base + pixel_off, &pixels)
            .expect("write pixels");

        let mut desc: [u8; RING_DESCRIPTOR_STRIDE] = [0u8; RING_DESCRIPTOR_STRIDE];
        desc[0..8].copy_from_slice(&epoch.to_le_bytes());
        desc[8..16].copy_from_slice(&seq.to_le_bytes());
        desc[24..32].copy_from_slice(&pixel_off.to_le_bytes());
        desc[32..40].copy_from_slice(&pixel_len.to_le_bytes());
        desc[40..44].copy_from_slice(&width.to_le_bytes());
        desc[44..48].copy_from_slice(&height.to_le_bytes());
        desc[48..52].copy_from_slice(&stride.to_le_bytes());
        desc[52..56].copy_from_slice(&DRM_FORMAT_XRGB8888.to_le_bytes());
        desc[56..64].copy_from_slice(&DRM_FORMAT_MOD_LINEAR.to_le_bytes());
        desc[64..68].copy_from_slice(&(SlotState::Ready as u32).to_le_bytes());

        let desc_phys: u64 = mem.base
            + RING_DESCRIPTORS_OFFSET
            + u64::from(slot_idx) * (RING_DESCRIPTOR_STRIDE as u64);
        mem.write_phys(desc_phys, &desc).expect("write desc");
    }

    #[test]
    fn consumes_newest_ready_frame_recycles_stale_slots_and_rejects_oob() {
        let base: u64 = 0x5F20_0000;
        let slot_cap: u64 = 64 * 1024;
        let mut consumer: LiveSkfbConsumer =
            LiveSkfbConsumer::new(base, 7, 3, slot_cap).expect("consumer");
        let mut mem: MemPhys = MemPhys {
            base,
            buf: vec![0xAAu8; consumer.total_len() as usize],
        };
        consumer.init_ring(&mut mem).expect("init_ring");
        assert_eq!(&mem.buf[0..4], b"SKFB");

        // Idle poll returns None cleanly.
        assert!(
            consumer
                .poll_latest_frame(&mut mem)
                .expect("idle")
                .is_none()
        );

        // Guest publishes slot 0 (seq=1) and slot 1 (seq=2); consumer must pick seq=2 and free BOTH!
        write_guest_slot(&mut mem, 0, slot_cap, 7, 1, 32, 16, 0x11);
        write_guest_slot(&mut mem, 1, slot_cap, 7, 2, 32, 16, 0x77);
        let frame: SoftwareFrame = consumer
            .poll_latest_frame(&mut mem)
            .expect("poll")
            .expect("frame seq=2");
        assert_eq!(frame.sequence, 2);
        assert_eq!(frame.width, 32);
        assert_eq!(frame.height, 16);
        assert_eq!(frame.stride, 128);
        assert_eq!(frame.format, PixelFormat::Bgrx8888);
        assert!(frame.pixels.iter().all(|&b: &u8| b == 0x77));

        // Both slot 0 and slot 1 must be recycled to Free (0).
        assert_eq!(
            mem.read_u32_acquire(base + RING_DESCRIPTORS_OFFSET + 64)
                .expect("s0"),
            0
        );
        assert_eq!(
            mem.read_u32_acquire(base + RING_DESCRIPTORS_OFFSET + 128 + 64)
                .expect("s1"),
            0
        );

        // Rogue guest writes an OOB pixel_offset pointing outside slot 2 -> rejected & freed safely!
        write_guest_slot(&mut mem, 2, slot_cap, 7, 3, 32, 16, 0x99);
        let bad_off_phys: u64 = base + RING_DESCRIPTORS_OFFSET + 2 * 128 + 24;
        mem.write_phys(bad_off_phys, &(consumer.total_len() + 4096).to_le_bytes())
            .expect("corrupt offset");
        assert!(
            consumer
                .poll_latest_frame(&mut mem)
                .expect("reject oob")
                .is_none()
        );
        assert_eq!(
            mem.read_u32_acquire(base + RING_DESCRIPTORS_OFFSET + 2 * 128 + 64)
                .expect("s2 freed"),
            0
        );
    }
}
