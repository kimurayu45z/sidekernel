# Execution Backends

SideKernel uses a clean `ExecutionBackend` async trait in `sidekernel-core` with exactly two backends:

1. **`MockBackend` (`crates/backend-mock`):** Deterministic in-process mock for safe UI development and pure software unit tests.
2. **`NativeBackend` (`crates/backend-native`):** The sole production execution backend — **zero-hypervisor bare-metal physical resource partitioning** (no KVM, no VT-x/VMX non-root mode, no EPT).

## `ExecutionBackend` Trait Contract

- `kind() -> BackendKind` (`Mock` | `Native`)
- `capabilities() -> BackendCapabilities`
- `validate_profile(profile, inventory) -> ValidationReport`
- `start(profile, progress_tx) -> Result<InstanceHandle, CoreError>`
- `stop(id, mode: ShutdownMode) -> Result<(), CoreError>` (`Graceful` | `Force`)
- `reboot(id) -> Result<(), CoreError>`
- `status(id) -> Result<InstanceStatus, CoreError>`
- `send_input(id, event: InputEvent) -> Result<(), CoreError>`

## `NativeBackend` Architecture

See [feasibility.md](../research/feasibility.md) and [ADR-002](decisions/2026-12-31-002-zero-hypervisor-bare-metal-partitioning.md):

- **Host Linux Kernel Module (`kernel/`):** Offlines dedicated physical CPUs into a park table, hands over boot-reserved contiguous RAM (`memmap=`) plus a clean low-1MB AP trampoline slice, leases dedicated PCIe devices (GPU, NVMe, USB controller) behind 1:1 identity-mapped VT-d DMA domains (`intel_iommu=on,intremap=off`), and runs PCI FLR on teardown.
- **Synthetic Partitioned ACPI + Bare-Metal EDK II (`firmware/`):** Generates per-partition `RSDP`, `XSDT`, `FADT` (`HW_REDUCED_ACPI`), partitioned `MADT` (Windows APIC IDs only), scoped non-zero `_BBN` `PNP0A08` DSDT + `MCFG`, and runs a fresh EDK II `UefiPayloadPkg` inside Windows's RAM with isolated in-RAM UEFI Runtime Services (`ResetSystem()` parks CPUs back to Linux).
- **Display:** Direct Mode (dedicated GPU -> external monitor) and Desktop Mode (reserved shared physical RAM exported as Linux DMA-BUF into GTK4).
