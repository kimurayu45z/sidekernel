# SideKernel

**Two kernels. One machine. No reboot.**

SideKernel runs a second operating system directly on dedicated physical hardware (CPU, RAM, GPU, NVMe, USB) alongside a live Linux desktop — with **zero hypervisor** (no KVM, no VT-x/VMX non-root mode, no EPT) and native GNOME integration — without rebooting your host OS.

## Goals

- Keep Linux as the primary host OS at all times.
- Launch an installed second OS (such as Windows 11 or another UEFI OS) from a desktop icon with zero reboot and native GNOME UX.
- Dedicate physical hardware (CPUs, RAM, secondary GPU, NVMe, USB) directly in Ring 0 via `NativeBackend` (no hypervisor).
- Maintain strict privilege separation: the GTK4 desktop app never runs as root.
- Show only the user's actually installed OSes (with automatic OS detection to enrich icons/metadata, never locking into fixed presets).

## Non-Goals

- Using KVM or any hardware-virtualization hypervisor for guest execution.
- Bypassing OS security mechanisms, anti-cheat systems, or spoofing execution environments.
- Modifying the Windows kernel.

## Repository Layout

```text
sidekernel/
├── Cargo.toml                 # Cargo workspace root
├── crates/
│   ├── core/                  # Domain models, installed OS profiles, OS detection, backend traits
│   ├── protocol/              # Shared IPC/D-Bus message & state definitions
│   ├── resource/              # Read-only hardware discovery, IOMMU/GPU/storage inventory & leases
│   ├── boot/                  # Bare-metal UEFI payload & boot plan orchestration
│   ├── display/               # Display pipeline, DMA-BUF descriptors, mock frame renderer
│   ├── audio/                 # PipeWire audio bridge abstractions
│   ├── backend-mock/          # Deterministic mock backend for UI dev & unit tests
│   ├── backend-native/        # Zero-hypervisor bare-metal physical partitioning backend
│   ├── daemon/                # Privileged sidekerneld service (D-Bus + polkit)
│   ├── desktop/               # Unprivileged GTK4 + libadwaita GNOME application
│   └── cli/                   # Command-line control tool (sidekernelctl)
├── data/                      # Original SVG icon, desktop entry, GSettings schema
├── packaging/                 # Arch Linux PKGBUILD, systemd unit, polkit policy
└── docs/
    ├── architecture/          # Split architecture specifications
    │   └── decisions/         # Dated Architecture Decision Records (ADRs)
    └── research/              # Source-backed feasibility & OSS studies
```

## Build & Unit Tests

Requirements on Arch Linux:

```bash
paru -S rust gtk4 libadwaita pkgconf
```

Format, lint, and run pure unit tests (no live hardware or bare-metal execution):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
```

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — High-level architecture and index to detailed design specs
- [ROADMAP.md](ROADMAP.md) — Phased development roadmap
- [docs/research/feasibility.md](docs/research/feasibility.md) — Zero-hypervisor bare-metal feasibility & OSS analysis
- [docs/research/multikernel.md](docs/research/multikernel.md) — Multikernel Linux & `kerf` source code analysis
- [docs/research/windows-boot.md](docs/research/windows-boot.md) — Unmodified Windows 11 UEFI, ACPI, TPM, and display analysis
- [docs/architecture/decisions/](docs/architecture/decisions/) — Architecture Decision Records (ADRs)
