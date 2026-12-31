# ADR-004: Native GTK4 + libadwaita UI with Clean-Room Rust DMA-BUF Display Pipeline

- **Date:** 2026-12-31
- **Status:** Accepted

## Context

SideKernel must feel like a first-class GNOME application (comparable to GNOME Boxes, Console, Settings, and Loupe) with HiDPI, Wayland-native rendering, automatic light/dark/accent theming, and ultra-low-latency guest video display — without Electron, Tauri, or WebView overhead.

Inspection of `GNOME/libmks` (`LGPL-2.1-or-later`) revealed a clean ~366-line GTK4 pattern (`MksDmabufPaintable` + `GdkDmabufTextureBuilder` + lazy build in `snapshot()` + `GtkGraphicsOffload`) coupled to QEMU's `org.qemu.Display1` peer-to-peer D-Bus interface.

## Decision

1. Build `sidekernel-desktop` purely in Rust using `gtk4-rs` and `libadwaita-rs`, relying on standard libadwaita widgets (`AdwApplicationWindow`, `AdwNavigationView`, `AdwStatusPage`, `AdwPreferencesDialog`, `AdwToastOverlay`) with minimal custom CSS and uncluttered layouts (avoiding redundant secondary labels and explanatory clutter).
2. Implement SideKernel's display widget natively in Rust mirroring `libmks`'s `GdkDmabufTextureBuilder` + `GtkGraphicsOffload` pipeline over SideKernel's backend-agnostic `DisplayFrame` abstraction rather than coupling the UI directly to QEMU's `org.qemu.Display1` protocol.

## Consequences

- **Positive:** Native Wayland performance and GNOME HIG fidelity; zero QEMU lock-in so `MockBackend`, `KvmBackend`, and `NativeBackend` share one display pipeline; avoids C/Vala bindings maintenance for `libmks`.
- **Negative:** Requires implementing scancode translation, Wayland shortcut inhibition, and DMA-BUF FD import directly in `sidekernel-display` / `sidekernel-desktop`.
