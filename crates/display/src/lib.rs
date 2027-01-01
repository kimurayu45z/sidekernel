//! Backend-agnostic display surface, DMA-BUF metadata, IVSHMEM-free shared-memory frame ring,
//! and software frame renderer.

pub mod live_consumer;
pub mod mock_renderer;
pub mod ring;

use serde::{Deserialize, Serialize};

pub use live_consumer::{LiveSkfbConsumer, MAX_SKFB_FRAME_BYTES, SkfbPhysTransport};

pub use ring::{
    DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_XRGB8888, FrameDescriptor, FrameLease, PublishOutcome,
    RING_PIXEL_SLOTS_OFFSET, ReleaseOutcome, RingError, SharedFrameRing, SlotState,
};

/// Pixel memory layout for software or DMA-BUF frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PixelFormat {
    /// 32-bit R8G8B8A8 (byte order R, G, B, A).
    Rgba8888,
    /// 32-bit B8G8R8A8 with genuine alpha channel (byte order B, G, R, A).
    Bgra8888,
    /// 32-bit B8G8R8X8 / DRM `XR24` little-endian opaque RGBX (byte order B, G, R, X).
    Bgrx8888,
}

/// Metadata describing a zero-copy Linux DMA-BUF scanout (mirrored from `libmks`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmabufDescriptor {
    /// DRM FourCC pixel format code.
    pub fourcc: u32,
    /// DRM format modifier.
    pub modifier: u64,
    /// Visible width in pixels.
    pub width: u32,
    /// Visible height in pixels.
    pub height: u32,
    /// Row stride in bytes for plane 0.
    pub stride: u32,
    /// Byte offset for plane 0.
    pub offset: u32,
    /// True if origin `(0, 0)` is top-left.
    pub y0_top: bool,
}

/// CPU-accessible framebuffer used by `MockBackend` and early-boot fallback.
#[derive(Debug, Clone)]
pub struct SoftwareFrame {
    /// Frame width in pixels.
    pub width: u32,
    /// Frame height in pixels.
    pub height: u32,
    /// Bytes per scanline (`>= width * 4`).
    pub stride: u32,
    /// Pixel format.
    pub format: PixelFormat,
    /// Monotonically increasing frame sequence number.
    pub sequence: u64,
    /// Tightly packed pixel data (`stride * height` bytes).
    pub pixels: Vec<u8>,
}

/// Unified frame payload delivered to the GTK4 desktop viewport.
#[derive(Debug, Clone)]
pub enum DisplayFrame {
    /// Software pixel buffer rendered via `gdk::MemoryTexture`.
    Software(SoftwareFrame),
    /// Zero-copy DMA-BUF metadata (FD transferred separately via SCM_RIGHTS / D-Bus).
    DmabufMetadata(DmabufDescriptor),
}
