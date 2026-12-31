//! Crisp HiDPI original GNOME-HIG SVG badges for automatically detected OS families.
//!
//! Used purely to enrich installed OS profiles visually (never hardcoded OS presets).

use gtk4::gdk;
use gtk4::glib;
use sidekernel_core::DetectedOs;

/// Clean 4-pane luminous blue tile emblem for detected Windows installations.
const WINDOWS_SVG: &[u8] = br##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="winBg" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#3584e4"/>
      <stop offset="100%" stop-color="#1a5fb4"/>
    </linearGradient>
  </defs>
  <rect x="4" y="4" width="56" height="56" rx="14" fill="url(#winBg)"/>
  <rect x="5" y="5" width="54" height="54" rx="13" fill="none" stroke="#ffffff" stroke-opacity="0.16" stroke-width="1.5"/>
  <rect x="16" y="16" width="14" height="14" rx="2.5" fill="#ffffff" fill-opacity="0.96"/>
  <rect x="34" y="16" width="14" height="14" rx="2.5" fill="#ffffff" fill-opacity="0.88"/>
  <rect x="16" y="34" width="14" height="14" rx="2.5" fill="#ffffff" fill-opacity="0.88"/>
  <rect x="34" y="34" width="14" height="14" rx="2.5" fill="#ffffff" fill-opacity="0.96"/>
</svg>"##;

/// Clean slate-emerald kernel/terminal badge for detected Linux installations.
const LINUX_SVG: &[u8] = br##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="linBg" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#2ec27e"/>
      <stop offset="100%" stop-color="#1c714d"/>
    </linearGradient>
  </defs>
  <rect x="4" y="4" width="56" height="56" rx="14" fill="url(#linBg)"/>
  <rect x="5" y="5" width="54" height="54" rx="13" fill="none" stroke="#ffffff" stroke-opacity="0.16" stroke-width="1.5"/>
  <path d="M18 22 L30 32 L18 42" fill="none" stroke="#ffffff" stroke-width="4.5" stroke-linecap="round" stroke-linejoin="round"/>
  <line x1="33" y1="42" x2="46" y2="42" stroke="#ffffff" stroke-width="4.5" stroke-linecap="round"/>
</svg>"##;

/// Clean crimson-rose geometric crest badge for detected BSD installations.
const BSD_SVG: &[u8] = br##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="bsdBg" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#e01b24"/>
      <stop offset="100%" stop-color="#8b1420"/>
    </linearGradient>
  </defs>
  <rect x="4" y="4" width="56" height="56" rx="14" fill="url(#bsdBg)"/>
  <rect x="5" y="5" width="54" height="54" rx="13" fill="none" stroke="#ffffff" stroke-opacity="0.16" stroke-width="1.5"/>
  <circle cx="32" cy="34" r="13" fill="none" stroke="#ffffff" stroke-width="4"/>
  <path d="M21 23 L17 16 L26 20 M43 23 L47 16 L38 20" fill="none" stroke="#ffffff" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"##;

/// Clean neutral slate silicon/UEFI partition badge for unclassified UEFI operating systems.
const UNKNOWN_SVG: &[u8] = br##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="unkBg" x1="0" y1="0" x2="64" y2="64" gradientUnits="userSpaceOnUse">
      <stop offset="0%" stop-color="#5e5c64"/>
      <stop offset="100%" stop-color="#3d3846"/>
    </linearGradient>
  </defs>
  <rect x="4" y="4" width="56" height="56" rx="14" fill="url(#unkBg)"/>
  <rect x="5" y="5" width="54" height="54" rx="13" fill="none" stroke="#ffffff" stroke-opacity="0.16" stroke-width="1.5"/>
  <rect x="20" y="20" width="24" height="24" rx="5" fill="none" stroke="#ffffff" stroke-width="3.5"/>
  <rect x="27" y="27" width="10" height="10" rx="2" fill="#ffffff" fill-opacity="0.92"/>
</svg>"##;

/// Returns the embedded SVG bytes for a detected OS family.
pub fn os_svg_bytes(detected: &DetectedOs) -> &'static [u8] {
    match detected {
        DetectedOs::Windows => WINDOWS_SVG,
        DetectedOs::Linux => LINUX_SVG,
        DetectedOs::Bsd => BSD_SVG,
        DetectedOs::Unknown => UNKNOWN_SVG,
    }
}

/// Decodes the embedded OS-family SVG into a `gdk::Texture` if supported by the image loader.
pub fn os_icon_texture(detected: &DetectedOs) -> Option<gdk::Texture> {
    let bytes: glib::Bytes = glib::Bytes::from_static(os_svg_bytes(detected));
    gdk::Texture::from_bytes(&bytes).ok()
}

/// Builds a crisp HiDPI `gtk4::Image` for `detected` at `pixel_size`, falling back to symbolic icon.
pub fn os_icon_widget(detected: &DetectedOs, pixel_size: i32) -> gtk4::Image {
    let img: gtk4::Image = gtk4::Image::builder().pixel_size(pixel_size).build();
    apply_os_icon(&img, detected);
    img
}

/// Updates an existing `gtk4::Image` in place to show the rich icon for `detected`.
pub fn apply_os_icon(img: &gtk4::Image, detected: &DetectedOs) {
    if let Some(tex) = os_icon_texture(detected) {
        img.set_paintable(Some(&tex));
    } else {
        img.set_icon_name(Some(detected.icon_name()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_detected_os_svgs_are_distinct_valid_xml() {
        let variants: [DetectedOs; 4] = [
            DetectedOs::Windows,
            DetectedOs::Linux,
            DetectedOs::Bsd,
            DetectedOs::Unknown,
        ];
        let mut seen: Vec<&[u8]> = Vec::<&[u8]>::new();
        for variant in &variants {
            let raw: &[u8] = os_svg_bytes(variant);
            let text: &str = std::str::from_utf8(raw).expect("SVG must be valid UTF-8");
            assert!(text.starts_with("<?xml"));
            assert!(text.contains("<svg"));
            assert!(text.contains("</svg>"));
            assert!(!seen.contains(&raw), "duplicate SVG for {variant:?}");
            seen.push(raw);
        }
    }
}
