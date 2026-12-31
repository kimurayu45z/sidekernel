# Multikernel Linux & `kerf` Source Code Analysis

This document summarizes findings from direct inspection of `multikernel/linux` (`master` branch) and `multikernel/kerf` (`main` branch). All symbol names and behaviors below are verified directly in source code.

## 1. Verified Licenses

- **`multikernel/linux`:** `GPL-2.0 WITH Linux-syscall-note` (`COPYING`); all inspected multikernel files carry `SPDX-License-Identifier: GPL-2.0-only`.
- **`multikernel/kerf`:** `Apache-2.0` (`LICENSE`, Copyright 2025 Multikernel Technologies, Inc.).

## 2. File-by-File Analysis of `multikernel/linux`

### Resource Accounting & Lifecycle

- **`kernel/multikernel/resources.c`:**
  - Models every resource holder (the free pool `mk_pool`, the host `mk_self->res`, and each child `instance->res`) uniformly via `struct mk_resources` (holding `cpus`, `pci_devices`, and `memory`).
  - Protects atomic ownership moves with `mk_resources_lock`, while long-running transitions (CPU offline, remote RPCs) are serialized by `mk_overlay_mutex`.
  - Key operations: `mk_cpus_move()` (all-or-nothing transfer), `mk_pci_insert()`, `mk_pci_move()`, `mk_pci_move_one()`.
- **`kernel/multikernel/core.c`:**
  - Manages instance lifecycle (`MK_STATE_READY` -> `MK_STATE_LOADED` -> `MK_STATE_ACTIVE` -> `MK_STATE_FENCED`), reference counting (`mk_instance_get/put`), and startup (`mk_instance_start()`).
  - `mk_instance_start()` clears inter-kernel rings (`mk_instance_clear_channel`), fences leftover PCI leases from prior crashes (`mk_instance_fence_devices`), grants new PCI leases (`mk_instance_grant_devices`), and invokes `mk_arch_spawn_instance()`.
  - Shutdown supports two paths:
    1. **Graceful (`mk_instance_halt`):** Sends `MK_MSG_SYSTEM` / `MK_SYS_SHUTDOWN`; the spawn kernel calls `orderly_poweroff(true)` -> `mk_halt_to_pool()`, notifies parent (`MK_SYS_HALTED`), and parks all CPUs in the park table. Parent verifies every CPU parked via `mk_instance_confirm_parked()`.
    2. **Forcible (`mk_instance_force_halt`):** Sets `stop_tx->requested = 1` (`mk_stop_request`), sends NMIs to spawn CPUs (`mk_fence_cpus` -> `mk_arch_fence_cpu`), cuts off the channel and PCI leases (`mk_instance_cut_off`), and requires the spawn's own NMI handler to recognize `mk_stop_in` and park.
  - Also implements host takeover/promotion (`mk_fence_host`, `mk_promote`), which is out of scope for SideKernel.
- **`kernel/multikernel/mem.c`:**
  - Allocates instance memory from `mk_pool` via `mk_instance_alloc_memory()`, preserving contiguity by halving chunk sizes only when fragmented.
  - Backed per-region by a `gen_pool` (`mk_instance_pool_alloc`) for kexec segment placement, tracked in `/proc/iomem`, with two-phase live removal (`mk_instance_begin_memory_removal` / `finish` / `abort`).
- **`kernel/multikernel/hotplug.c`:**
  - Implements dynamic CPU, memory, and PCI hotplug between host and running spawn via `MK_MSG_RESOURCE` (`MK_RES_CPU_ADD/REMOVE`, `MK_RES_MEM_ADD/REMOVE`, `MK_RES_DEVICE_ADD/REMOVE`).
  - Explicitly refuses hot-adding/removing PCI bridges (`pci_is_bridge` -> `-EINVAL`) and devices sharing an IOMMU group (`mk_iommu_group_shared` -> `-EOPNOTSUPP`).

### Boot Manifest & Image Loading

- **`kernel/multikernel/manifest.c`:**
  - Builds a Flattened Device Tree (FDT) manifest in `instance->manifest_phys` (`mk_manifest_finalize()`), even on x86, carrying `/chosen` properties: `multikernel,reserved-memory`, `multikernel,preserved-memory`, `MK_DT_CHANNEL` (shared-memory ring physical address), framebuffer info, and `multikernel,host-tree` (possible CPUs for future hotplug).
  - The spawn kernel reads this FDT via `mk_manifest_populate()` during early boot from x86 `setup_data` (`SETUP_MULTIKERNEL`).
- **`kernel/kexec_multikernel.c`:**
  - Extends `kexec_file_load()` with `KEXEC_TYPE_MULTIKERNEL`, returning an anonymous inode FD (`[mk-instance]`) supporting ioctls: `KEXEC_MK_IOC_START`, `KEXEC_MK_IOC_HALT`, `KEXEC_MK_IOC_INFO`, `KEXEC_MK_IOC_CMDLINE`, and `KEXEC_MK_IOC_FENCE`.
  - Retains original load-time segment buffers (`kimage_recopy_multikernel()`) so a stopped instance can be cleanly re-spawned from a pristine copy without reloading.
- **`arch/x86/kernel/kexec-vmlinux.c` & `arch/x86/kernel/kexec-bzimage64.c`:**
  - `bzImage64_load()` explicitly **rejects** `KEXEC_TYPE_MULTIKERNEL` (`bzimage64.c:552-555`).
  - Only `kexec-vmlinux.c` loads x86 multikernel images: it requires an uncompressed 64-bit ELF `vmlinux` containing a custom `.note.multikernel` ELF note (`type = 0x4d4b`, `name = "Linux"`, created in `direct_boot.S:388-396`) naming the direct entry offset (`startup_64 - __START_KERNEL_map`).
  - `setup_boot_parameters()` (`bzimage64.c:337-413`) explicitly:
    - Zeroes `screen_info` (no low-1MB VGA framebuffer).
    - Zeroes `acpi_rsdp_addr` (**no ACPI tables**).
    - Zeroes `efi_info` (**no EFI runtime/memory map**).
    - Sets `hardware_subarch = X86_SUBARCH_MULTIKERNEL` (`kexec-vmlinux.c:369`).

### x86 CPU Parking & Direct Boot

- **`arch/x86/multikernel/park.c` & `arch/x86/multikernel/direct_boot.S`:**
  - Allocates a permanent physical `struct mk_park_table` containing an executable read-only code page (`mk_cell_park`), one `struct mk_park_cell` page per CPU, and a minimal identity page table (`park_cr3`).
  - Parked CPUs run in **64-bit long mode** with interrupts off (`cli`), CR4.CET/PGE cleared, local GDT/IDT installed (where NMI returns via `iretq` and faults print to COM1 and halt), waiting in `MONITOR/MWAIT` or `PAUSE`.
  - `mk_park_dispatch()` atomically transitions `cell->word` from `(PARKED, NONE)` to `(PARKED, cmd)` via `cmpxchg`; the waiting CPU switches `CR3` to the target identity page table and jumps to `multikernel_relocate_kernel`, which loads a flat 64-bit GDT, zeroes FS/GS MSRs, and jumps directly to `startup_64` with `RSI = &ctx->bp`.
- **`arch/x86/multikernel/spawn.c`:**
  - Builds `mk_spawn_context`, identity page tables (`mk_spawn_ident_pgtable`), and trampoline in pool memory.
  - Passes pre-calibrated timing from host to spawn (`boot_lps`, `boot_cpu_khz`, `boot_tsc_khz`, `boot_apic_hz`, `boot_wall_tsc`, `boot_wall_ns`) because the spawn cannot access host-owned PIT/HPET/CMOS timers (`mk_spawn_calibration`).
  - In the spawn kernel (`mk_spawn_reboot_init`), overrides `machine_ops.{halt,power_off,restart,emergency_restart}` and `smp_ops.stop_this_cpu` to park CPUs back into `mk_park_table` instead of hitting `0xCF9` or ACPI PM1 registers (which would reset/power off the entire host machine!).

### PCI Leasing, Config Filtering, IOMMU, and MSI Remapping

- **`kernel/multikernel/lease.c`:**
  - Registers dummy PCI driver `mk_lease` with `.driver_managed_dma = true` and `.suppress_bind_attrs = true`.
  - Uses `devres_open_group()` / `devres_release_group()` to tie PCI config access (`mk_pciback_lend`), IOMMU confinement (`mk_iommu_confine`), and MSI vectors (`mk_msi_lease_grant`) to a lease's lifetime.
  - On lease end (`mk_lease_end`), disables bus mastering (`pci_clear_master`), tears down devres (blocking DMA and revoking MSIs), and calls `pci_try_reset_function()`.
- **`kernel/multikernel/iommu.c`:**
  - Claims DMA ownership via `iommu_device_claim_dma_owner()` (placing idle devices in the IOMMU blocking domain).
  - Enforces that all `mk_lease`-held functions in an IOMMU group belong to the same instance (`-EXDEV` otherwise).
  - Allocates an identity-mapped (`iova == phys`) `IOMMU_DOMAIN_UNMANAGED` covering only the instance's RAM and MSI doorbells (`mk_iommu_domain_alloc`).
- **`kernel/multikernel/pciback.c` & `kernel/multikernel/pcifront.c`:**
  - Host (`pciback.c`) serves PCI config space over `MK_MSG_PCI`, filtering writes so spawns cannot relocate BARs or modify fabric capabilities (ACS, AER, SR-IOV, ATS, Resizable BAR), permitting only Command bits, PM, MSI/MSI-X, vendor caps, and safe Device Control bits (including FLR).
  - Spawn (`pcifront.c`) registers synthetic per-bus root host bridges (`MK_PCI_HOST_BRIDGE`) whose `pci_ops` poll the shared-memory ring (`mk_pcifront_ask`) rather than issuing `0xCF8/0xCFC` or ECAM cycles while the host is alive.
- **`kernel/multikernel/msi.c`:**
  - Host allocates MSI/MSI-X vectors (`pci_alloc_irq_vectors`) so host VT-d Interrupt Remapping creates validated IRTE entries.
  - Spawn calls `mk_msi_route()` (`MK_IO_MSI_ROUTE` RPC) to ask the host to retarget an IRTE to one of the spawn's own physical CPU APIC IDs and vectors (`mk_arch_msi_retarget`), receiving back the remapped MSI address/data to program into the device.
- **`arch/x86/multikernel/dmar.c` & `ioapic.c`:**
  - Only used when a successor kernel fences and replaces a dead host (constructing synthetic DRHD tables for `dmar_hotplug_add_units` and masking leftover IO-APIC pins via `clear_IO_APIC`).

## 3. Userspace Orchestration (`multikernel/kerf`)

- Exposes a dedicated kernel filesystem at `/sys/fs/multikernel/` (`device_tree`, `overlays/new`, `overlays/tx_XXX/`, `instances/<name>/`).
- Uses `libfdt` (`pylibfdt`) to validate every topology change against baseline + active overlays before emitting minimal DTBOs.
- Reads physical CPU topology from ACPI SRAT/MADT because host Linux forgets pooled CPUs; validates exclusive CPU, NUMA RAM, and PCI allocation.
- Unpacks compressed Linux kernels into ELF `vmlinux` in userspace before calling `kexec_file_load()`, and opens an instance FD to invoke `start`/`halt`.

## 4. Why Multikernel Linux Cannot Boot Unmodified Windows

Every critical isolation boundary in `multikernel/linux` depends on **explicit spawn-side kernel code**:

1. **Custom Boot ABI:** Requires ELF `vmlinux` with `.note.multikernel` (`0x4d4b`), Linux `boot_params`, and FDT manifest — Windows boots as a PE/COFF UEFI application (`bootmgfw.efi`) requiring UEFI Boot/Runtime Services.
2. **No ACPI / No EFI / No Low-1MB RAM:** Multikernel explicitly strips ACPI, EFI, and low memory; Windows cannot initialize without ACPI (`MADT`, `FADT`, `MCFG`, `TPM2`) and UEFI.
3. **Custom SMP Bring-up & Timer Handoff:** Spawns use `mk_park_dispatch` and `mk_spawn_context` calibration instead of `INIT-SIPI-SIPI` and ACPI/HPET/Hyper-V timers.
4. **Custom PCI & MSI Proxies:** Unmodified Windows cannot use `mk_pcifront` or `mk_msi_route`; it directly touches ECAM/`0xCF8` and MSI-X tables.
5. **Custom Shutdown & NMI Hooks:** Unmodified Windows cannot override `0xCF9`/PM1 shutdown or handle host-sent fence NMIs by jumping to `mk_cell_park`.
6. **Zero CPU Memory Protection:** Both kernels run in Ring-0 without EPT; any Windows bugcheck or errant write can corrupt host Linux RAM.

## 5. Patterns Worth Adopting in SideKernel

Even without forking `multikernel/linux`, several of its engineering patterns directly inform SideKernel's design:
- **Transactional Resource Leasing (`lease.c`, `resources.c`):** Atomic all-or-nothing CPU/RAM/PCI ownership transfer, strict IOMMU group validation, and deterministic teardown ordering (`clear_master` -> block DMA -> revoke IRQs -> PCI FLR).
- **Declarative Topology Validation (`kerf`):** Validating physical CPU topology, NUMA alignment, and whole-IOMMU-group exclusivity before touching hardware.
- **Explicit Crash Fencing:** Always assuming a guest may hang silently and enforcing host-side resource reclamation timeouts and device resets.
