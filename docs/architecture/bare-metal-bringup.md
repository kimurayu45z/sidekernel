# Bare-Metal Physical Hardware Bring-Up Checklist

This guide defines the staged, lowest-risk bring-up sequence for testing SideKernel on physical dual-GPU x86-64 hardware (Arch Linux host + unmodified Windows 11 second OS, Direct Mode).

## Prerequisites

- **Two physical GPUs** in separate IOMMU groups (host keeps `boot_vga=1` primary GPU; second OS receives secondary GPU connected directly to an external monitor).
- **Dedicated unmounted NVMe / SATA SSD** (zero mounted partitions, zero active swap, zero LUKS/LVM/dm-crypt/RAID holders).
- **Isolated PCIe xHCI USB controller** (`class 0x0c0330`, not sharing an IOMMU group with PCH Shared SRAM / SMBus or hosting Linux's keyboard/mouse).
- **Isolated PCIe NIC** (Ethernet or Wi-Fi not owning Host Linux's active default route).
- **VT-d / AMD-Vi enabled** in motherboard UEFI Setup.

## CPU Power, Frequency Scaling & Hybrid Core Coexistence

- **Per-core autonomous Turbo across `cpu_down`**: On Linux `intel_pstate` and `amd-pstate-epp`, CPU hot-unplug clamps both `MIN_PERF` and `MAX_PERF` to the lowest P-state (e.g., 800 MHz), and hardware `INIT#` preserves HWP/CPPC MSRs. `sidekernel.ko` probes core-local HWP (`MSR_IA32_HWP_REQUEST = 0x774`) or AMD Zen CPPC (`MSR_AMD_CPPC_REQ = 0xC00102B3`) before unplug, restores full autonomous `[lowest..highest]` boost with `Package_Control = 0` inside the SIPI trampoline on guest launch, and restores Linux's exact saved MSR before `add_cpu()` on stop.
- **No shared package/C-state contention**: Synthetic ACPI `FADT` sets `HW_REDUCED_ACPI`, `P_LVL2_LAT = 101`, and `P_LVL3_LAT = 1001` (ACPI 6.4 §5.2.9), while DSDT `ACPI0007` omits `_CST`/`_CPC`/`_PSS` so Windows never races Host Linux on package-wide P-state registers or legacy I/O C-state ports.
- **Hybrid P-Core preference**: On Intel hybrid CPUs (Alder Lake / Raptor Lake / Arrow Lake), `sidekerneld` reads `/sys/devices/cpu_core/cpus` and allocates whole homogeneous P-cores to the second OS first, leaving Host Linux with CPU 0 + E-cores.

## Stage A — Read-Only Preflight & Bootloader Setup

1. Run the strictly read-only preflight planner (mutates nothing):
   ```bash
   sudo sidekernelctl bare-metal-plan --ram-gib 16
   ```
2. Confirm all hardware prerequisites in the report:
   - `[OK] IOMMU active`
   - `[OK] TPM 2.0 device detected`
   - `[OK] Firmware bundle (/usr/share/sidekernel/firmware)` — automatically selects `SideKernelPayload-0x40000000.elf`, `SideKernelPayload-0x20000000.elf`, or `SideKernelPayload-0x10000000.elf` based on motherboard TOLUD.
   - Secondary GPU shows `passthrough_eligible` and Option ROM (`GOP`) presence.
   - At least one `[READY]` USB xHCI controller and one `[READY]` NIC appear under `Recommended Guest PCIe Passthrough Flags`.
3. Create a **separate bootloader entry** (never overwrite your default Arch Linux boot entry so rollback is 1 keystroke at boot!) appending the exact `intel_iommu=on iommu=pt intremap=off iomem=relaxed memmap=...` line printed by `bare-metal-plan`.
   - **Tip for NVIDIA / AMD secondary GPU reset stability**: prevent the host GPU driver from binding the secondary GPU at boot (e.g., `pci-stub.ids=VEN:DEV` or `vfio-pci.ids=VEN:DEV` on the secondary GPU's PCI IDs) so the secondary GPU enters FLR cleanly without prior host WDDM/DRM state.
4. Boot into the SideKernel bootloader entry and re-run `sudo sidekernelctl bare-metal-plan --ram-gib 16` to confirm `planned memmap= reservations (exact match=true)`.

## Stage B — `sidekernel.ko` Dry-Run & Solo UEFI Firmware Verification

1. Install `/etc/modprobe.d/sidekernel.conf` with the exact `ram_pools="..."` string from `bare-metal-plan`, initially setting `dry_run=1`:
   ```bash
   sudo modprobe sidekernel
   dmesg | grep -i sidekernel
   ```
2. Verify `/dev/sidekernel` appears with zero kernel warnings, then switch to `dry_run=0` (`sudo rmmod sidekernel && sudo modprobe sidekernel dry_run=0`).
3. Boot a minimal no-GPU / no-disk test profile with `--timeout-secs 15 --stop-on-timeout-ok` to confirm AP `INIT-SIPI-SIPI` dispatch, `SideKernelPayload` entry, `SKCK` 1 ms clock ticks, and clean CPU re-online (`cat /sys/devices/system/cpu/online`).

## Stage C — Secondary GPU UEFI GOP Option ROM & Direct Mode Display

1. Connect the external monitor to the secondary GPU.
2. Launch `sidekerneld` with `--allow-live-hardware` and the secondary GPU assigned:
   - `sidekerneld` automatically reads `/sys/bus/pci/devices/<bdf>/rom` strictly after unbinding any host driver and before FLR, strips any vendor flash header (e.g., NVIDIA `NVGI`), stages it into `< 4 GiB` `fw_pool + 8 MiB` (`SKOR` v1 HOB), and serves it via `SideKernelPciRomDxe` (`gEfiPciOverrideProtocolGuid::GetPciRom`).
   - If your GPU's sysfs `rom` returns `EIO` or lacks a UEFI GOP image, pass a clean VBIOS `.rom` dump explicitly via `--gpu-rom /path/to/vbios.rom`.
   - When `secure_boot = true`, fresh profiles automatically inherit the host motherboard's factory `/sys/firmware/efi/efivars/{db,KEK}` ESLs so Microsoft 3rd-Party UEFI CA (2011/2023)-signed NVIDIA/AMD GOP drivers pass `DxeImageVerificationLib`.

## Stage D — Dedicated USB xHCI & NIC Passthrough

1. Plug a second keyboard/mouse (or KVM switch input) into a port owned by the `[READY]` xHCI controller (e.g., `--pci 0000:3e:00.0`).
2. Add the `[READY]` NIC (`--pci 0000:06:00.0`) so Windows has native networking without interrupting Host Linux's active default route.

## Stage E — Physical TPM 2.0 CRB Bring-Up Audit

1. Check `sidekernelctl bare-metal-plan`: verify the host ACPI `TPM2` table reports `StartMethod=7, ControlArea=0xFED40040` (pure MMIO PTP CRB). Boards using ACPI-Start fTPM (`StartMethod=2/8`) or non-`0xFED40040` NVS control areas are skipped safely rather than hanging `Tcg2Dxe`.
2. Enable `tpm2_enabled = true` on the profile (verify Host Linux does not actively rely on runtime `/dev/tpm0` PCR7 unsealing while running).
3. Confirm `HostDriverUnbindGuard` cleanly detaches `/sys/class/tpm/tpm*` (`tpm_crb_acpi` / `tpm_crb`), Windows Device Manager shows **Trusted Platform Module 2.0** healthy, and `tpm.msc` reports `The TPM is ready for use`.
4. **Single-TPM SRTM PCR[0..7] note**: Because the host motherboard BIOS already executed `TPM2_Startup(TPM_SU_CLEAR)` and extended hardware PCR[0..7] at cold boot (and SRTM PCRs 0–7 cannot be reset without a platform reset), `SideKernelPayload`'s `Tcg2Dxe` appends guest measurements on top of Host Linux's PCR[0..7]. Windows 11 TPM 2.0 hardware/EK checks and kernel-level anti-cheat TPM requirements work cleanly, whereas BitLocker PCR7 WBCL log-replay auto-unlock will note the shared PCR7 base.
5. **Windows 11 VBS / HVCI (`hvix64.exe`) note**: Leased P-cores enter Windows with real `CPUID.VMX=1`, `CPUID.HYPERVISOR=0`, and `CR4.VMXE=0` (even when Arch Linux auto-loads `kvm_intel` with `enable_virt_at_load=Y`), plus ACPI `WSMT` (`ProtectionFlags=0x07`). If VBS/HVCI is active and you force-stop without clean OS shutdown, Intel hardware blocks `INIT#` while in VMX root mode and `sidekernel.ko` safely transitions the slot to `QUARANTINED` (IOMMU DMA fenced) until host reboot.

## Stage F — Windows 11 Installation & Daily Direct Mode Use

1. Attach the dedicated unmounted NVMe SSD and boot your Windows 11 installation media (flashed to a physical USB drive on your leased xHCI controller, or an existing Windows 11 NVMe installation — bare-metal `NativeBackend` has no virtual CD-ROM for `.iso` files).
2. Install official GPU, chipset, and network drivers inside Windows 11.
3. To close or restart Windows 11 cleanly: select **Start -> Shut down** or **Restart** inside Windows (both UEFI `RT->ResetSystem` `SKRS` and zero-port-I/O ACPI `SystemMemory` `FADT.RESET_REG` / `SLEEP_CONTROL_REG` / `\_S5_` route directly to `sidekerneld` with zero `0xCF9` whole-machine resets), or use the SideKernel GNOME header power menu / `sidekernelctl stop`.

## Emergency Recovery / Rollback

- If a hardware experiment hangs or quarantines a slot (`dmesg | grep sidekernel`), reboot and select your untouched default Arch Linux bootloader entry (no `memmap=`, no `sidekernel.ko`).
- Host Linux filesystems and disks are never modified by SideKernel (`HostDriverUnbindGuard` hard-blocks `boot_vga` unless explicitly authorized by an active Single-GPU Handoff guard, mounted disks, active swap, and LUKS/LVM/RAID holders).

## Primary GPU Handoff Checklist (1-GPU Hosts & 2+ GPU Primary-Swap Mode)

SideKernel supports handing the host's primary (`boot_vga=1`) GPU to the second OS on both **1-GPU hosts** (`SuspendHostDisplay`: pauses GNOME and resumes on exit) and **2+ GPU hosts** (`FallbackToSecondaryGpu`: switches GNOME onto a remaining KMS-bound iGPU or secondary GPU while the second OS uses the main GPU). Before running live Primary GPU Handoff:

1. **Keep remote SSH active** (`sshd.service` / Tailscale) so you can inspect `journalctl -u sidekerneld` or reboot cleanly if a guest BSOD wedges the GPU in suspend mode (in 2+ GPU fallback mode, GNOME stays alive on the secondary GPU even on quarantine).
2. **Stage a clean UEFI GOP VBIOS dump** at `/var/lib/sidekernel/roms/<canonical_bdf>.rom` (e.g. `/var/lib/sidekernel/roms/0000:01:00.0.rom`) because Linux sysfs `rom` reads on `boot_vga=1` GPUs often fail or return a POST-shadowed image.
3. **Assign an isolated USB xHCI controller** (shown under `Dedicated USB xHCI Controllers` in `sidekernelctl bare-metal-plan`, via `extra_pci_addresses`) so Windows has physical keyboard/mouse input during direct handoff.
4. **Enable both opt-ins** in `/etc/sidekernel/sidekerneld.conf`:
   ```bash
   SIDEKERNEL_EXTRA_ARGS="--allow-live-hardware --allow-primary-gpu-handoff"
   ```
5. See [single-gpu-handoff.md](single-gpu-handoff.md) and [ADR-006](decisions/2027-01-02-006-single-gpu-handoff.md) for the complete unified teardown, fallback, rollback, and quarantine specification.
