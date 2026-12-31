# ADR-002: Zero-Hypervisor Bare-Metal Partitioning for `NativeBackend`

- **Date:** 2026-12-31
- **Status:** Accepted (Revised)

## Context

SideKernel's defining research goal is executing an unmodified second OS (specifically Windows 11) concurrently alongside a live Linux host **without any hypervisor (zero VT-x/VMX non-root mode, zero EPT, zero virtualization layer)**.

Running Windows inside VMX non-root mode — even under a thin static-partitioning hypervisor like Jailhouse or ACRN — is still hardware virtualization and does not fulfill workloads or OS/software environments that require genuine bare-metal Ring-0 execution.

Direct source analysis of `multikernel/linux` and `tianocore/edk2` revealed:
1. Multikernel Linux's existing spawn path cannot boot unmodified Windows because it relies on modified Linux spawn drivers (`pcifront`, `mk_msi_route`, `mk_spawn_reboot_init`, no ACPI, no EFI).
2. However, a **genuinely hypervisor-free bare-metal path** can be systematically researched and prototyped by combining:
   - Static physical CPU partitioning (Linux offlines dedicated APIC IDs; synthetic `MADT` exposes only those APIC IDs so Windows `INIT-SIPI-SIPI` targets only its own CPUs).
   - Boot-reserved physical RAM (`memmap=`) plus a clean reserved low-1MB AP trampoline slice.
   - An independent bare-metal **EDK II (`UefiPayloadPkg`)** running inside Windows's RAM with isolated in-RAM UEFI Runtime Services (`ResetSystem()` parks CPUs back to Linux instead of hitting `0xCF9`).
   - Scoped PCIe enumeration via synthetic ACPI **`HW_REDUCED_ACPI`** + non-zero `_BBN` `PNP0A08` root bridges + scoped `MCFG` ECAM bus windows for dedicated GPU, NVMe, and USB controllers.
   - Direct hardware MSI-X delivery via host Linux `intel_iommu=on,intremap=off` (physical xAPIC APIC IDs `< 255`), while keeping host VT-d DMA remapping active with a 1:1 identity-mapped `IOMMU_DOMAIN_UNMANAGED` per assigned device.

## Decision

1. Keep **`NativeBackend` strictly hypervisor-free (zero VT-x/VMX, zero EPT, zero virtualization)** — do **not** pivot `NativeBackend` to a Jailhouse/ACRN-style VT-x hypervisor.
2. Explicitly accept and document the hardware realities of Ring-0 bare-metal coexistence:
   - No hardware CPU-to-RAM firewall (host safety relies on separate physical NVMe controllers, host VT-d DMA confinement, and clean `ResetSystem()` handling; hard crashes/triple-faults in the second OS can still affect host stability).
   - Physical TPM 2.0 static PCRs `0..7` cannot be reset in software after cold boot without a platform reset (SideKernel will never spoof TPM or security state).
3. Treat the unresolved Windows bare-metal assumptions (`HW_REDUCED_ACPI` + Bus-0-less `PNP0A08` + MSI-X-only `hal.dll` boot + GPU GOP cold-init) as explicit experimental milestones to prove or disprove on isolated test hardware.
4. Do **not** maintain a `KvmBackend`; keep `MockBackend` solely for safe UI development and software unit tests.

## Consequences

- **Positive:** Preserves SideKernel's true mission ("Two kernels. One machine. No reboot." on genuine bare metal without hypervisor overhead or virtualization layers) and defines a concrete, falsifiable engineering roadmap for Phase 4.
- **Negative:** Significantly higher engineering difficulty and real hardware risk; must be developed and validated strictly on isolated test hardware without touching production host disks.
