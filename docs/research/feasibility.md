# SideKernel Technical Feasibility Study

> **Epistemic Standard:** Every technical claim in this document separates **Verified Facts** (observed directly in upstream source code or hardware specs) from **Engineering Hypotheses & Unverified Risks** (which require bare-metal hardware experiments in Phase 4).

## Executive Summary

SideKernel's core research objective is **`NativeBackend`**: running unmodified Windows 11 concurrently alongside a live Linux host **without any hypervisor (zero VT-x/VMX non-root mode, zero EPT, zero virtualization layer)** by statically partitioning physical CPUs, physical RAM, and dedicated PCIe devices (GPU, NVMe, USB controller).

Direct source inspection of `multikernel/linux` proves that Multikernel's existing design cannot boot unmodified Windows because its spawn side relies on modified Linux kernel code (`pcifront`, `mk_msi_route`, `mk_spawn_reboot_init`, `mk_cell_park`, and stripped ACPI/EFI).

However, **rejecting a hypervisor does NOT mean bare-metal coexistence is automatically impossible.** Instead, it forces a strict distinction between two categories of constraints:

1. **Isolation / Security Tradeoffs (Inherent to No-Hypervisor Ring-0 Execution):**
   Without EPT/NPT and VMX I/O bitmaps, there is **no hardware-enforced CPU-to-RAM or I/O-port firewall** between Ring-0 Windows and Ring-0 Linux. A buggy Windows kernel driver, rogue `outb 0xcf9`, or triple-fault can crash or reboot the Linux host. SideKernel treats this as an explicit, documented property of bare-metal partitioning (analogous to trusting both OSes on a single-user workstation), while confining *device DMA* via host-managed Intel VT-d.
2. **Functional Bare-Metal Boot Requirements (Solvable or Testable Without Any Hypervisor):**
   To boot unmodified Windows 11 directly in Ring 0 without VT-x, SideKernel must synthesize a clean, partitioned bare-metal platform view via an independent EDK II UEFI payload + partitioned ACPI tables + `intremap=off` xAPIC MSI-X routing + dedicated PCIe buses.

---

## Zero-Hypervisor Bare-Metal Partitioning Architecture (`NativeBackend`)

The table below maps each subsystem from `multikernel/linux`'s Linux-only mechanism to the **hypervisor-free** mechanism required for unmodified Windows 11 on consumer x86_64 hardware (e.g., Intel Core i7-12700F, 32 GiB RAM, dual GPU, multiple NVMe SSDs):

| Subsystem | `multikernel/linux` (Requires Modified Spawn) | Zero-Hypervisor Bare-Metal Strategy for Unmodified Windows 11 | Status / Risk |
|---|---|---|---|
| **CPU Partitioning** | Host offlines CPUs -> `mk_park_table` -> `mk_park_dispatch` | Host offlines dedicated CPUs (e.g., APIC IDs `10..19`), boots Windows BSP via park trampoline or `INIT-SIPI-SIPI`; synthetic ACPI `MADT` lists **only** Windows APIC IDs so Windows sends `INIT-SIPI-SIPI` exclusively to its own APs | **High Feasibility** (requires reserved low-1MB slice for 16-bit SIPI trampoline) |
| **Memory Partitioning** | Boot-reserved pool (`memmap=`) + E820 | Boot-reserved contiguous RAM (`memmap=16G$...`) + tiny reserved low-1MB slice (`< 0xA0000`, avoiding Linux `real_mode_header`); EDK II exposes only those ranges in UEFI Memory Map | **High Feasibility** (requires boot-time `memmap=` reservation) |
| **UEFI Firmware** | Stripped (`efi_info = 0`) | Custom-adapted **EDK II (`UefiPayloadPkg`, pinned `edk2-stable202511`)** running inside Windows's reserved RAM (`>= 64 MiB` UEFI workspace), patched to remove 8259 PIC masking (`DxeLoadFunc.c`), replace broadcast AP `INIT-SIPI-SIPI` (`MpInitLib`) with leased APIC-ID list, switch HPET timer to LAPIC, fail-closed `PciHostBridgeLib`, preserve disjoint ECAM buses in `PciSegmentInfoLib`, and handle all `MCFG` allocations in `AcpiTable.c` | **Feasible with mandatory EDK II patches** (stock `UefiPayloadPkg` is unsafe on shared hardware) |
| **PCIe Ownership** | `pcifront`/`pciback` RPC over shared ring | Host unbinds dedicated GPU, NVMe, and USB controller; synthetic ACPI `DSDT` exposes **only** their non-zero PCIe buses via scoped `PNP0A08` root bridges (`_BBN`) + scoped `MCFG` ECAM ranges; BARs pre-assigned by BIOS/Linux (`_CRS`); Linux uses ECAM only (never `0xCF8`) | **Unverified Risk** — must verify empirically that Windows `pci.sys` boots cleanly without Bus 0 / chipset bridge |
| **Interrupts (MSI/MSI-X)** | `mk_msi_route` RPC into host VT-d IRTE | Boot host Linux with **`intel_iommu=on intremap=off`** (two separate kernel parameters) so PCIe devices write physical xAPIC MSI-X (`0xFEE0_0000 \| (apic_id << 12)`, rejecting `apic_id >= 255`) directly to Windows's physical APIC IDs (`< 255` on 20-thread i7-12700F). Note: `intremap=off` removes interrupt-remapping isolation (DMA translation alone cannot confine MSI destinations). | **High Feasibility** (requires `intremap=off` and `< 255` APIC IDs; no IR isolation) |
| **Legacy Timers & IO-APIC** | Host passes pre-calibrated TSC/LAPIC in `mk_spawn_context` | Set **`HW_REDUCED_ACPI`** (`FADT.flags = 0x0010_0071`, `IAPC_BOOT_ARCH = 0x0034` with CMOS RTC absent -> requires `ACPI000E` Time and Alarm Device); LAPIC-only `MADT` (no IO-APIC) is explicitly experimental (`ACPI 6.4 §5.2.12.3` expects >=1 IO-APIC) and must be verified on real Windows 11 HAL | **Unverified Risk** — LAPIC/TSC-only boot without IO-APIC or platform timer fallback is unverified on Windows 11 x64 |
| **IOMMU DMA Isolation** | Host-owned identity-mapped `IOMMU_DOMAIN_UNMANAGED` (`iommu.c`) | Same mechanism: host keeps VT-d DMA translation active (`intel_iommu=on intremap=off`) using a translated `IOMMU_DOMAIN_UNMANAGED` paging domain populated with explicit 1:1 mappings of approved partition RAM (never `IOMMU_DOMAIN_IDENTITY`), omitting `DMAR` from Windows ACPI | **High Feasibility** (proven in `multikernel/linux/kernel/multikernel/iommu.c`) |
| **Shutdown & Reboot** | Spawn overrides `machine_ops` (`spawn.c`) | Under `HW_REDUCED_ACPI` (omitting `FADT->RESET_REG` / PM1a), normal Windows shutdown/reboot calls UEFI `RuntimeServices->ResetSystem()`, which our bare-metal EDK II intercepts to park Windows CPUs and notify Linux | **Feasible for normal shutdown**; hard crash / `0xCF9` fallback still reboots host |
| **TPM 2.0 & Secure Boot** | N/A | Dedicated ownership of physical TPM 2.0 (Linux unbinds `tpm_crb`/`tpm_tis` and does not use TPM) + EDK II Secure Boot verification of `bootmgfw.efi` | **Hard Hardware Limit** — physical TPM static PCRs 0–7 are already extended by host cold boot and cannot be cleared by software without a physical platform reset |
| **Crash Recovery** | Cooperative NMI handler -> `mk_cell_park` | No VMX preemption exists; an unresponsive/triple-faulted Windows CPU cannot be forcibly reclaimed without risking machine check / reboot; device DMA can still be fenced via host VT-d blocking domain + PCI FLR | **Hard Hardware Limit** of hypervisor-less x86 Ring-0 execution |

---

## Detailed Evaluation of the 13 Research Questions

### 1. Dynamic Partitioning of Physical CPUs and RAM on Live Linux
- **Verified (`multikernel/linux`, `jailhouse`):** Linux cleanly offlines non-zero CPUs (`cpu_down` / `depart_cpu`) at runtime. Contiguous multi-GB RAM carving works reliably when reserved at boot (`memmap=`), whereas dynamic runtime carving of multi-GB contiguous physical RAM suffers from kernel fragmentation.

### 2. Scope of Required Linux Kernel Changes
- **Zero-Hypervisor `NativeBackend`:** Requires either a small out-of-tree Linux kernel module (to allocate/park CPUs into a physical trampoline, manage identity-mapped VT-d `IOMMU_DOMAIN_UNMANAGED` leases like `multikernel/linux/kernel/multikernel/{lease.c,iommu.c}`, reserve a low-1MB AP trampoline slice, and mediate safe PCI unbind/FLR) plus boot parameters (`memmap=...`, `intel_iommu=on,intremap=off`). Does **not** require forking the entire Linux kernel if implemented as a focused module + minimal hooks.
- **`KvmBackend`:** Works on unmodified mainline Linux with zero kernel changes (serves as a secondary/optional backend for GUI development or non-bare-metal workloads).

### 3. Independent UEFI Environment for the Second OS
- **Verified (`edk2/UefiPayloadPkg`, `kexec-bzimage64.c`):** Sharing motherboard UEFI Runtime Services concurrently corrupts firmware state. Running a fresh EDK II `UefiPayloadPkg` (or custom bare-metal EDK II DXE) strictly inside Windows's reserved physical RAM with software-backed Runtime Services and Option ROM execution for the dedicated GPU (RTX 5070 Ti) is technically sound without a hypervisor.

### 4. Compatibility with Windows ACPI & Multiprocessor Initialization
- **Verified & Key Experiment Target:** Unmodified Windows requires synthetic per-partition ACPI (`RSDP`, `XSDT`, `FADT`, `MADT`, `MCFG`, `TPM2`). Limiting `MADT` to Windows's offlined APIC IDs ensures `INIT-SIPI-SIPI` targets only Windows CPUs. Whether unmodified Windows 11 `hal.dll` accepts x86_64 `HW_REDUCED_ACPI` (no IO-APIC, no PIC, no PM1a fixed registers) + non-zero `_BBN` PCIe root bridges must be validated directly on real hardware in Phase 4.

### 5. Exclusive Ownership of PCI Devices
- **Verified (`multikernel/linux/kernel/multikernel/lease.c`):** Host Linux unbinds drivers and binds a dummy lease driver (`driver_managed_dma = true`) so Linux never touches the assigned GPU, NVMe, or USB controller. On the Windows side, exposing only the assigned PCIe buses via scoped `PNP0A08` + `MCFG` prevents normal `pci.sys` enumeration from touching Bus 0 or host devices (though Ring-0 hardware enforcement does not exist without VT-x).

### 6. IOMMU DMA Isolation
- **Verified (`multikernel/linux/kernel/multikernel/iommu.c`):** Keeping VT-d DMA translation enabled on the host (`intel_iommu=on,intremap=off`) with a 1:1 identity-mapped `IOMMU_DOMAIN_UNMANAGED` covering only Windows's RAM protects host Linux RAM from errant GPU/NVMe DMA, while remaining completely transparent to unmodified Windows.

### 7. Interrupt Management Conflicts
- **Verified (`multikernel/linux/kernel/multikernel/msi.c`):** With VT-d Interrupt Remapping enabled, the host owns the IRTE and unmodified Windows cannot program raw MSI-X. Disabling only Interrupt Remapping (`intremap=off`) on hosts with `< 255` physical APIC IDs (i7-12700F has 20 threads) allows direct hardware MSI-X delivery to Windows's dedicated CPUs with zero host intervention and zero hypervisor.

### 8. Power Management and Reboot Independence
- **Verified (`multikernel/linux/arch/x86/multikernel/spawn.c`):** Direct writes to `0xCF9` or ACPI PM1 registers reset/power off the entire physical PC. Using `HW_REDUCED_ACPI` + custom bare-metal EDK II `ResetSystem()` handles orderly Windows shutdown/restart cleanly by parking CPUs back to Linux. Uncaught kernel crashes that fall back to `0xCF9` remain an un-trappable hardware risk without VMX.

### 9. Host OS and Second OS Memory Protection
- **Hard Hardware Limit:** Without EPT/NPT, x86 Ring-0 provides **no CPU-to-RAM hardware memory boundary** between Linux and Windows. Memory isolation relies on Windows honoring its UEFI Memory Map / E820 and VT-d confining device DMA. Host data protection therefore requires keeping host Linux storage on separate physical NVMe controllers never exposed in Windows's `MCFG`/`DSDT`.

### 10. Crash Recovery When the Second OS Crashes
- **Hard Hardware Limit:** Without `PIN_BASED_NMI_EXITING`, an unexpected NMI triggers a Windows bugcheck (`NMI_HARDWARE_FAILURE`) rather than parking CPUs. If Windows hangs or triple-faults, host Linux can fence device DMA (VT-d blocking domain) and reset PCIe devices (FLR), but reclaiming hung physical CPUs without a host reboot is not guaranteed.

### 11. Windows 11 Official Security Requirements
- **UEFI 64-bit:** Provided by bare-metal EDK II payload.
- **TPM 2.0:** Physical TPM 2.0 can be handed exclusively to Windows if Linux releases it, **but** static PCRs `0..7` retain measurements from the initial cold boot and cannot be reset in software without a full hardware platform reset. Impact on Windows 11 boot vs. BitLocker vs. remote attestation must be tested empirically (SideKernel will never spoof TPM/Secure Boot state).
- **Secure Boot:** EDK II can perform genuine PE/COFF signature verification of `bootmgfw.efi`; however, motherboard-locked UEFI flash / SMRAM cannot be shared concurrently with host Linux.

### 12. Pure Userspace Scope
- All UI (`sidekernel-desktop`), D-Bus orchestration (`sidekerneld`), read-only hardware inventory (`sidekernel-resource`), profile storage, and `MockBackend` run purely in userspace.
- Bare-metal `NativeBackend` requires a small kernel module for CPU parking/launching, `memmap=` region handoff, and VT-d identity-domain PCI leasing.

### 13. Unmodified Upstream Linux Kernel Scope
- **Out-of-tree kernel module** (no core Linux kernel fork required if using standard `remove_cpu` / `iommu_device_claim_dma_owner` / `iommu_paging_domain_alloc` / `pci_try_reset_function` APIs) + boot parameters (`memmap=`, `intel_iommu=on,intremap=off`). Note: launching a bare-metal trampoline on an offlined physical CPU cleanly may require checking whether upstream kernel exports sufficient LAPIC ICR / `memblock` symbols or needs a tiny upstreamable hook.

---

## Reference OSS License Verification & Reuse Strategy

| Reference Project | Verified License | Reuse Decision for SideKernel |
|---|---|---|
| `multikernel/linux` | `GPL-2.0 WITH Linux-syscall-note` (`GPL-2.0-only` on `kernel/multikernel/*`) | **Primary reference for `NativeBackend` host module:** CPU parking (`park.c`, `direct_boot.S`), PCI leasing (`lease.c`), identity-mapped VT-d DMA confinement (`iommu.c`). Do not fork the whole kernel. |
| `multikernel/kerf` | `Apache-2.0` | **Design reference:** physical CPU topology inspection (ACPI MADT/SRAT) and declarative resource validation. |
| `siemens/jailhouse` | `GPL-2.0` with cell/hypercall exception | **Reference for host driver mechanics only** (`driver/cell.c` CPU offline & `memmap=` handling). Do **not** adopt its VMX/EPT hypervisor architecture for `NativeBackend`. |
| `projectacrn/acrn-hypervisor` | `BSD-3-Clause` (`vpci.c` `BSD-2-Clause`) | **Reference for synthetic ACPI (`build_vrsdp`)** and GPU/TPM2 MMIO layout. Do **not** adopt its VMX hypervisor layer for `NativeBackend`. |
| `tianocore/edk2` | `BSD-2-Clause-Patent` | **Reuse directly:** `UefiPayloadPkg` (custom bare-metal UEFI payload for `NativeBackend`) and `OvmfPkg` (optional `KvmBackend`). |
| `rust-vmm` | Mostly `Apache-2.0`, `vmm-sys-util` `BSD-3-Clause` | **Reuse selectively:** `acpi_tables` (generating synthetic partitioned ACPI tables for `NativeBackend`!), plus optional `KvmBackend` crates. |
| `cloud-hypervisor` | `Apache-2.0` / `BSD-3-Clause` (docs `CC-BY-4.0`) | **Reference:** Windows 11 UEFI/ACPI/physical-address-width (`<= 39-bit`) requirements. |
| `GNOME/libmks` | `LGPL-2.1-or-later` | **Mirror architecture in Rust:** `GdkDmabufTextureBuilder` + `GtkGraphicsOffload` + lazy snapshot build for Desktop Mode. |
| `gnif/LookingGlass` | `GPL-2.0-or-later` (`kvmfr.c` is `GPL v2`) | **Reference for shared-memory DMA-BUF Desktop Mode:** reserved physical shared RAM window mapped to Linux via `dma_buf_export` + optional Windows IDD/DXGI frame relay (works without KVM/IVSHMEM if backed by shared physical RAM!). |
