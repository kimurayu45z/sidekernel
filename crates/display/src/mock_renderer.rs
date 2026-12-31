//! Crisp procedural framebuffer renderer for `MockBackend` Desktop Mode validation.

use sidekernel_core::DetectedOs;

use crate::{PixelFormat, SoftwareFrame};

/// Dynamic visual state rendered into the mock guest desktop surface.
#[derive(Debug, Clone)]
pub struct MockSurfaceState {
    /// Automatically detected OS family (adjusts wallpaper palette and taskbar/panel layout).
    pub detected_os: DetectedOs,
    /// Current viewport width.
    pub width: u32,
    /// Current viewport height.
    pub height: u32,
    /// Current cursor X coordinate.
    pub cursor_x: f64,
    /// Current cursor Y coordinate.
    pub cursor_y: f64,
    /// True while primary pointer button is pressed.
    pub pointer_down: bool,
    /// Frame sequence counter.
    pub sequence: u64,
    /// Last key press count for subtle live activity feedback.
    pub key_events: u64,
}

impl MockSurfaceState {
    /// Initializes a clean mock desktop state.
    pub fn new(detected_os: DetectedOs, width: u32, height: u32) -> Self {
        let clamped_w: u32 = width.clamp(320, 1920);
        let clamped_h: u32 = height.clamp(200, 1080);
        Self {
            detected_os,
            width: clamped_w,
            height: clamped_h,
            cursor_x: (clamped_w as f64) * 0.5,
            cursor_y: (clamped_h as f64) * 0.5,
            pointer_down: false,
            sequence: 0,
            key_events: 0,
        }
    }

    /// Renders a clean RGBA8888 guest desktop frame matching the OS family.
    pub fn render_frame(&mut self) -> SoftwareFrame {
        self.sequence = self.sequence.saturating_add(1);
        let w: u32 = self.width;
        let h: u32 = self.height;
        let stride: u32 = w.saturating_mul(4);
        let byte_len: usize = (stride as usize).saturating_mul(h as usize);
        let mut pixels: Vec<u8> = vec![0u8; byte_len];

        // Choose calm, OS-authentic desktop backdrop colors.
        let (top_rgb, bot_rgb, accent_rgb): ([u8; 3], [u8; 3], [u8; 3]) = match self.detected_os {
            DetectedOs::Windows => ([18, 36, 68], [10, 18, 36], [53, 132, 228]),
            DetectedOs::Linux => ([28, 30, 36], [18, 19, 24], [46, 194, 126]),
            DetectedOs::Bsd | DetectedOs::Unknown => ([26, 26, 30], [15, 15, 18], [145, 65, 172]),
        };

        // Background vertical gradient + subtle geometric bloom.
        let cx: f32 = (w as f32) * 0.52;
        let cy: f32 = (h as f32) * 0.44;
        let max_r: f32 = (w.min(h) as f32) * 0.45;

        for y in 0..h {
            let fy: f32 = (y as f32) / (h.max(1) as f32);
            let row_offset: usize = (y as usize) * (stride as usize);
            let dy: f32 = (y as f32) - cy;
            for x in 0..w {
                let dx: f32 = (x as f32) - cx;
                let dist: f32 = (dx * dx + dy * dy).sqrt();
                let glow: f32 = (1.0 - (dist / max_r).min(1.0)).powi(2) * 0.42;

                let r: u8 = lerp_u8(top_rgb[0], bot_rgb[0], fy)
                    .saturating_add(((accent_rgb[0] as f32) * glow) as u8);
                let g: u8 = lerp_u8(top_rgb[1], bot_rgb[1], fy)
                    .saturating_add(((accent_rgb[1] as f32) * glow) as u8);
                let b: u8 = lerp_u8(top_rgb[2], bot_rgb[2], fy)
                    .saturating_add(((accent_rgb[2] as f32) * glow) as u8);

                let idx: usize = row_offset + (x as usize) * 4;
                pixels[idx] = r;
                pixels[idx + 1] = g;
                pixels[idx + 2] = b;
                pixels[idx + 3] = 255;
            }
        }

        // Draw a minimal centered desktop window preview card.
        let card_w: u32 = (w * 44 / 100).clamp(240, 680);
        let card_h: u32 = (h * 42 / 100).clamp(140, 380);
        let card_x: u32 = (w.saturating_sub(card_w)) / 2;
        let card_y: u32 = (h.saturating_sub(card_h)) / 2;
        fill_rect(
            &mut pixels,
            w,
            h,
            card_x,
            card_y,
            card_w,
            card_h,
            [30, 34, 42, 235],
        );
        fill_rect(
            &mut pixels,
            w,
            h,
            card_x,
            card_y,
            card_w,
            30,
            [42, 47, 58, 255],
        );
        // Window control dots / accent stripe.
        fill_rect(
            &mut pixels,
            w,
            h,
            card_x + 16,
            card_y + 48,
            card_w.saturating_sub(32),
            6,
            [accent_rgb[0], accent_rgb[1], accent_rgb[2], 255],
        );
        // Live activity bar reacting to key events / frames.
        let bar_max: u32 = card_w.saturating_sub(32);
        let pulse: u32 = (((self.sequence + self.key_events * 7) % 100) as u32 * bar_max) / 100;
        fill_rect(
            &mut pixels,
            w,
            h,
            card_x + 16,
            card_y + 72,
            pulse.max(24),
            10,
            [98, 160, 234, 220],
        );

        // Draw OS-specific bottom taskbar (Windows centered dock) or top bar.
        match self.detected_os {
            DetectedOs::Windows => {
                let bar_h: u32 = 44.min(h / 10);
                let bar_y: u32 = h.saturating_sub(bar_h);
                fill_rect(&mut pixels, w, h, 0, bar_y, w, bar_h, [20, 24, 34, 245]);
                // Centered Windows 11-style icon cluster.
                let icons: u32 = 5;
                let icon_sz: u32 = 20;
                let gap: u32 = 12;
                let total_w: u32 = icons * icon_sz + (icons - 1) * gap;
                let start_x: u32 = w.saturating_sub(total_w) / 2;
                let icon_y: u32 = bar_y + (bar_h.saturating_sub(icon_sz)) / 2;
                for i in 0..icons {
                    let color: [u8; 4] = if i == 0 {
                        [accent_rgb[0], accent_rgb[1], accent_rgb[2], 255]
                    } else {
                        [180, 190, 210, 210]
                    };
                    fill_rect(
                        &mut pixels,
                        w,
                        h,
                        start_x + i * (icon_sz + gap),
                        icon_y,
                        icon_sz,
                        icon_sz,
                        color,
                    );
                }
            }
            DetectedOs::Linux | DetectedOs::Bsd | DetectedOs::Unknown => {
                let bar_h: u32 = 28.min(h / 12);
                fill_rect(&mut pixels, w, h, 0, 0, w, bar_h, [16, 18, 22, 245]);
            }
        }

        // Draw responsive guest pointer indicator.
        let px: u32 = (self.cursor_x.clamp(0.0, (w.saturating_sub(1)) as f64)) as u32;
        let py: u32 = (self.cursor_y.clamp(0.0, (h.saturating_sub(1)) as f64)) as u32;
        let cursor_color: [u8; 4] = if self.pointer_down {
            [accent_rgb[0], accent_rgb[1], accent_rgb[2], 255]
        } else {
            [245, 247, 250, 255]
        };
        fill_rect(&mut pixels, w, h, px, py, 10, 10, cursor_color);

        SoftwareFrame {
            width: w,
            height: h,
            stride,
            format: PixelFormat::Rgba8888,
            sequence: self.sequence,
            pixels,
        }
    }
}

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    let af: f32 = a as f32;
    let bf: f32 = b as f32;
    (af + (bf - af) * t).clamp(0.0, 255.0) as u8
}

#[allow(clippy::too_many_arguments)]
fn fill_rect(
    pixels: &mut [u8],
    fb_w: u32,
    fb_h: u32,
    x: u32,
    y: u32,
    rect_w: u32,
    rect_h: u32,
    rgba: [u8; 4],
) {
    let x_end: u32 = x.saturating_add(rect_w).min(fb_w);
    let y_end: u32 = y.saturating_add(rect_h).min(fb_h);
    let alpha: u32 = rgba[3] as u32;
    let inv_alpha: u32 = 255u32.saturating_sub(alpha);

    for row in y..y_end {
        let row_base: usize = (row as usize) * (fb_w as usize) * 4;
        for col in x..x_end {
            let idx: usize = row_base + (col as usize) * 4;
            pixels[idx] =
                (((rgba[0] as u32) * alpha + (pixels[idx] as u32) * inv_alpha) / 255) as u8;
            pixels[idx + 1] =
                (((rgba[1] as u32) * alpha + (pixels[idx + 1] as u32) * inv_alpha) / 255) as u8;
            pixels[idx + 2] =
                (((rgba[2] as u32) * alpha + (pixels[idx + 2] as u32) * inv_alpha) / 255) as u8;
            pixels[idx + 3] = 255;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_rgba_buffer() {
        let mut state: MockSurfaceState = MockSurfaceState::new(DetectedOs::Windows, 640, 360);
        let frame: SoftwareFrame = state.render_frame();
        assert_eq!(frame.width, 640);
        assert_eq!(frame.height, 360);
        assert_eq!(frame.stride, 640 * 4);
        assert_eq!(frame.pixels.len(), (640 * 360 * 4) as usize);
        assert_eq!(frame.sequence, 1);
    }
}
