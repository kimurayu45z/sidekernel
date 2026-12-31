# SideKernel Architecture

SideKernel separates unprivileged desktop presentation, privileged resource/lifecycle orchestration, and execution backends (`MockBackend` for UI/unit tests and `NativeBackend` for zero-hypervisor bare-metal hardware partitioning).

## Component Map

```text
+-------------------------------------------------------------------+
|  User Session (Unprivileged)                                      |
|  +-----------------------------+   +---------------------------+  |
|  | sidekernel-desktop          |   | sidekernel-cli            |  |
|  | GTK4 + libadwaita + GDK     |   | sidekernelctl             |  |
|  +--------------+--------------+   +-------------+-------------+  |
|                 |   D-Bus (zbus) + polkit        |                |
+-----------------|--------------------------------|----------------+
                  v                                v
+-------------------------------------------------------------------+
|  System Service (sidekerneld)                                     |
|  +-------------------------------------------------------------+  |
|  | sidekernel-daemon  (lifecycle state machine, IPC server)    |  |
|  +------+---------------+----------------+---------------+-----+  |
|         |               |                |               |        |
|         v               v                v               v        |
|  +-------------+ +-------------+ +--------------+ +------------+  |
|  | resource    | | boot        | | display      | | audio      |  |
|  | (CPU/RAM/   | | (bare-metal | | (DMA-BUF/    | | (PipeWire) |  |
|  |  PCI/IOMMU) | |  EDK II)    | |  input/clip) | |            |  |
|  +------+------+ +------+------+ +-------+------+ +-----+------+  |
|         +---------------+----------------+--------------+         |
|                                 |                                 |
|                                 v                                 |
|                 +-------------------------------+                 |
|                 | ExecutionBackend Trait (core) |                 |
|                 +---------------+---------------+                 |
|                                 |                                 |
|                   +-------------+-------------+                   |
|                   v                           v                   |
|           +---------------+           +----------------+          |
|           | backend-mock  |           | backend-native |          |
|           | (UI & unit    |           | (Zero-hyper-   |          |
|           |  tests only)  |           |  visor bare-   |          |
|           |               |           |  metal split)  |          |
|           +---------------+           +----------------+          |
+-------------------------------------------------------------------+
```

## Detailed Design Documents

Architecture specifications are split by subsystem under `docs/architecture/`:

- [System Overview](docs/architecture/system-overview.md) — Process boundaries, crate graph, lifecycle state machine, and configuration storage
- [Execution Backends](docs/architecture/backends.md) — `ExecutionBackend` trait contract, `MockBackend`, and `NativeBackend` zero-hypervisor architecture
- [Display, Input, and Audio](docs/architecture/display-and-input.md) — Desktop Mode (`GdkDmabufTextureBuilder` + `GtkGraphicsOffload`) vs Direct Mode, PipeWire audio, and clipboard
- [Security and Resource Management](docs/architecture/security-and-resources.md) — Privilege separation, D-Bus/polkit, IOMMU groups, non-destructive disk access, and `unsafe` Rust rules

## Architecture Decision Records (ADRs)

- [2026-12-31-001: Pluggable Execution Backends (`MockBackend` + `NativeBackend`)](docs/architecture/decisions/2026-12-31-001-pluggable-execution-backends.md)
- [2026-12-31-002: Zero-Hypervisor Bare-Metal Partitioning for `NativeBackend`](docs/architecture/decisions/2026-12-31-002-zero-hypervisor-bare-metal-partitioning.md)
- [2026-12-31-003: Privilege Separation via `sidekerneld`, D-Bus, and polkit](docs/architecture/decisions/2026-12-31-003-privilege-separation-dbus-polkit.md)
- [2026-12-31-004: Native GTK4 + libadwaita UI with DMA-BUF Graphics Offload](docs/architecture/decisions/2026-12-31-004-gtk4-libadwaita-dmabuf-display.md)
- [2026-12-31-005: Installed-OS Discovery & Zero-Friction Default Launch](docs/architecture/decisions/2026-12-31-005-multi-os-profile-model-and-zero-friction-launch.md)
