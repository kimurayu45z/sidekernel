# Display, Input, and Audio Architecture

SideKernel supports two first-class display modes while keeping the GNOME desktop experience consistent and responsive.

## 1. Desktop Mode (GTK4 Native Window)

Windows (or any guest OS) renders directly inside a native GTK4 / libadwaita window that behaves like any standard Wayland application.

### Rendering Pipeline (Mirrored from `GNOME/libmks`)

Based on direct study of `libmks/lib/mks-dmabuf-paintable.c` and `mks-display.c`:

1. **Zero-Copy DMA-BUF Import (Phases 2–3):**
   - Receive DMA-BUF FD(s), FourCC pixel format, DRM modifier, plane strides/offsets, and damage region from `sidekerneld` / display bridge.
   - Duplicate FDs (`F_DUPFD_CLOEXEC`) to decouple lifetime from IPC transport.
   - Accumulate pending damage rects and build `gdk::Texture` lazily inside `gdk::Paintable::snapshot()` via `gdk::DmabufTextureBuilder` (passing the prior texture as `update_texture`).
   - Wrap the display widget in `gtk4::GraphicsOffload` so GTK4 + Mutter/Wayland can promote fullscreen or unoccluded windows to direct hardware scanout planes.
2. **Software / Memory Frame Fallback (Phase 1 `MockBackend` & Early Boot):**
   - Uses `gdk::MemoryTexture` feeding the exact same `GuestDisplayWidget` (`GdkPaintable` / `Picture` + `GraphicsOffload` container), ensuring Phase 1 UI layout, scaling, aspect ratio, letterboxing, and fullscreen auto-hide chrome match production behavior identically.

### Dedicated GPU Frame Transport (Phase 3)

When a dedicated secondary GPU (e.g., NVIDIA RTX 5070 Ti) is exclusively assigned to Windows:
- **Desktop Mode** requires moving frames from the dedicated GPU's VRAM to Linux's compositor. SideKernel will support `/dev/kvmfrN`-compatible shared-memory DMA-BUF export paired with an **optional, explicitly bounded Windows companion service** using standard Windows Indirect Display Driver (IDD) / DXGI Desktop Duplication APIs.
- **Direct Mode** requires **no** Windows-side capture component at all.

## 2. Direct Mode (Dedicated External Display)

- The dedicated physical GPU drives an external monitor directly over DisplayPort/HDMI for absolute minimum latency and maximum refresh rate (e.g., 144Hz–240Hz VRR).
- SideKernel's GTK4 window switches to a minimal control/status surface while routing keyboard/mouse (via seamless hotkey/edge switching or virtual HID) and PipeWire audio automatically.

## 3. Input & Shortcut Handling

- Pointer coordinates map cleanly from GTK4 widget space to guest framebuffer coordinates with HiDPI scale-factor awareness and aspect-preserving letterboxing.
- Keyboard events translate to hardware-independent scancodes (`DisplayKeyEvent` / `qnum` mapping), with Wayland shortcut inhibition (`GtkWindow` / `MksInhibitor` pattern) active while focused in fullscreen and a clear ungrab shortcut (`Ctrl+Alt+G`).

## 4. Audio (PipeWire)

- `sidekernel-audio` abstracts host audio routing over **PipeWire**, presenting a dedicated audio stream labeled with the active OS profile name (e.g., "SideKernel — Windows 11") so volume, output device switching, and microphone mute integrate natively with GNOME Quick Settings.

## 5. Clipboard Synchronization

- Opt-in per profile (`clipboard_sharing: bool`, configurable in `AdwPreferencesDialog`).
- Uses serial-arbitrated clipboard ownership (inspired by `org.qemu.Display1.Clipboard`) to avoid feedback loops between GNOME Wayland and the guest OS.
