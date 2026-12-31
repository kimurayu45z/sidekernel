# SideKernel Roadmap

SideKernel targets **zero-hypervisor bare-metal coexistence** (`NativeBackend`) without relying on KVM or any virtualization layer, while using `MockBackend` strictly for safe Phase 1 desktop UI development and unit tests.

## Phase 0 — Source Research, Feasibility & Architecture (Complete)

- Read and analyze reference OSS codebases: Multikernel Linux, `kerf`, Jailhouse, ACRN, EDK II (`OvmfPkg` and `UefiPayloadPkg`), `rust-vmm`, Cloud Hypervisor, `libmks`, and Looking Glass.
- Verify upstream project licenses and define zero-hypervisor bare-metal partitioning architecture (`NativeBackend`).
- Publish split architecture specs (`docs/architecture/`) and dated ADRs (`docs/architecture/decisions/`).

## Phase 1 — Desktop Application, Core Domain & MockBackend (Current)

- Implement `sidekernel-core` domain types (installed OS profiles, heuristic OS detection for rich icons, hardware inventory, TOML config, `ExecutionBackend` trait).
- Implement `sidekernel-resource` read-only host hardware discovery and exclusive resource lease accounting with unit tests.
- Implement `sidekernel-backend-mock` for deterministic UI development and automated unit testing.
- Build `sidekernel-desktop` (GTK4 + libadwaita) with installed-OS switcher, ISO/existing-disk setup, zero-friction direct launch, fullscreen auto-hide chrome, `AdwPreferencesDialog`, original SVG icon, and EN/JA localization.
- Pass `cargo fmt --check`, `cargo clippy --workspace --all-targets`, and `cargo test --workspace`.

## Phase 2 — Bare-Metal Host Kernel Module & Synthetic ACPI/UEFI Builder

- Implement pure-Rust synthetic partitioned ACPI table generator (`RSDP`, `XSDT`, `FADT` with `HW_REDUCED_ACPI`, partitioned `MADT`, scoped non-zero `_BBN` `PNP0A08` DSDT + `MCFG`, optional `TPM2`) with exhaustive unit tests (binary checksums, AML encoding, bus/APIC filtering).
- Implement `sidekernel-kernel` host Linux module (`kernel/`):
  - Physical CPU offline + park table (`mk_cell_park` pattern) + bare-metal trampoline launch.
  - Boot-reserved physical RAM (`memmap=`) + clean low-1MB AP trampoline slice reservation.
  - Exclusive PCIe device leasing (GPU, NVMe, USB controller), 1:1 identity-mapped VT-d DMA confinement (`intel_iommu=on,intremap=off`), and FLR teardown.
- Implement `sidekerneld` full D-Bus + polkit control plane wired to `NativeBackend`.

## Phase 3 — Bare-Metal EDK II (`UefiPayloadPkg`) & Unmodified Windows 11 Boot PoC

- Build custom bare-metal EDK II (`firmware/`) running inside Windows's reserved RAM:
  - Isolated in-RAM UEFI Runtime Services (`GetVariable`/`SetVariable`, TSC-backed `GetTime`, `ResetSystem()` parking CPUs back to Linux instead of hitting `0xCF9`).
  - Dedicated GPU UEFI GOP Option ROM initialization and NVMe boot (`bootmgfw.efi`).
- Validate on isolated test hardware (never on an unbacked-up daily workstation!):
  - Windows 11 `hal.dll` + `pci.sys` boot under `HW_REDUCED_ACPI` + Bus-0-less `PNP0A08` + direct xAPIC MSI-X.
  - Dedicated USB controller input and physical TPM 2.0 behavior.

## Phase 4 — Desktop Mode Zero-Copy Display, PipeWire Audio & Polish

- Shared physical RAM ring buffer exported as Linux DMA-BUF FD into GTK4 `GdkDmabufTextureBuilder` + `GtkGraphicsOffload`.
- Direct Mode (dedicated GPU -> external monitor) + Desktop Mode seamless switching, PipeWire audio routing, clipboard sync, and Arch Linux `PKGBUILD` distribution.
