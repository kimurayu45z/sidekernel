# Unmodified Windows 11 Boot, Firmware, and Display Research

This report synthesizes verified findings from `tianocore/edk2`, `cloud-hypervisor/cloud-hypervisor`, `projectacrn/acrn-hypervisor`, `siemens/jailhouse`, `GNOME/libmks`, and `gnif/LookingGlass` to define what an unmodified Windows 11 installation requires to boot, run reliably, and integrate seamlessly into a GNOME Wayland desktop.

---

## 1. Firmware Requirements: EDK II `OvmfPkg` vs. `UefiPayloadPkg`

### Verified Facts from `tianocore/edk2` (`BSD-2-Clause-Patent`)

- **`OvmfPkg`** (`OvmfPkg/README`, `OvmfPkg/PlatformPei/Platform.c`):
  - Provides a complete x86 firmware image from the 16-bit reset vector (`SECFV` at top of 4 GiB) through SEC -> PEI -> DXE -> BDS.
  - Discovers platform topology (Q35/i440FX host bridge, RAM size, address width, boot/max CPU counts via `MaxCpuCountInitialization`) from the VMM (`fw_cfg` / CMOS / CloudHv PVH).
  - Ships built-in `Virtio*Dxe`, `PciHotPlugInitDxe`, `QemuVideoDxe` / `QemuRamfbDxe`, `AcpiPlatformDxe`, `SmbiosPlatformDxe`, and `Tcg/` (TPM 2.0).
  - **Secure Boot & SMM (`OvmfPkg/README:120-251`):**
    - Requires split pflash images (`OVMF_CODE.fd` read-only + `OVMF_VARS.fd` writable) so UEFI variables persist across reboots (`-bios` discards NVRAM changes).
    - Requires `-D SECURE_BOOT_ENABLE` plus either **SMM** (`-D SMM_REQUIRE`, Q35 TSEG/SMRAM, `cfi.pflash01,secure=on`) or **Standalone MM** (`-D STANDALONE_MM_ENABLE`, e.g., 32 MiB TSEG) so the runtime OS cannot bypass Secure Boot by writing directly to flash.
- **`UefiPayloadPkg`** (`UefiPayloadPkg/UefiPayloadEntry/UefiPayloadEntry.c`):
  - Skips SEC/PEI hardware bring-up and enters DXE directly (`_ModuleEntryPoint(BootloaderParameter)`), parsing bootloader-provided E820 memory map, `gUniversalPayloadAcpiTableGuid` (`Rsdp`), `gUniversalPayloadSmbiosTableGuid`, `gEfiGraphicsInfoHobGuid` (GOP), and `gEfiSmmStoreInfoHobGuid` (`SmmStore`).
  - Does **not** include a `Tcg/` directory directly inside `UefiPayloadPkg`; enabling TPM 2.0 and Secure Boot requires integrating EDK II `SecurityPkg` modules and providing an isolated `SmmStore` backing store.

### SideKernel Firmware Selection

- **`KvmBackend` (Phases 2–3):** Reuse upstream **`OvmfPkg`** (`OVMF_CODE.secboot.fd` + per-profile `OVMF_VARS.fd` copy) directly. It is battle-tested with retail Windows 11, supports Secure Boot + SMM + TPM 2.0 out of the box, and is distributed as an Arch Linux package (`edk2-ovmf`).
- **`NativeBackend` (Phase 4+):** Evaluate **`UefiPayloadPkg`** (or a stripped `OvmfPkg` variant like `OvmfPkg/CloudHv`) launched directly inside the partitioned VMX non-root cell, fed synthetic per-partition E820, ACPI, SMBIOS, and GOP HOBs from the thin partitioning hypervisor.

---

## 2. Unmodified Windows 11 Platform Requirements

Verified from `cloud-hypervisor/docs/windows.md`, `edk2/OvmfPkg/README`, and `acrn/hypervisor/arch/x86/guest/vm.c`:

| Requirement | Concrete Specification | SideKernel Plan |
|---|---|---|
| **Architecture & Firmware** | 64-bit UEFI (`OVMF.fd` / `CLOUDHV.fd`); legacy BIOS unsupported for modern Windows 11 | Mandatory UEFI 64-bit per OS profile |
| **TPM 2.0** | TPM 2.0 device exposed via TIS or CRB (`swtpm --tpm2`) | Per-profile `swtpm` instance owned by `sidekerneld` (never touches host physical TPM) |
| **Secure Boot** | UEFI Secure Boot with Microsoft KEK/db enrolled + protected NV varstore (SMM / pflash) | Per-profile `OVMF_VARS.fd` initialized from Arch `edk2-ovmf` template |
| **Minimum Compute / Disk** | >= 2 logical CPUs, >= 4 GiB RAM (16 GiB recommended on 32 GiB host), >= 64 GiB storage | Hardware auto-detector recommends 50% of host RAM & isolated P-core/thread set |
| **Physical Address Width** | Tested >= 39-bit physical address space (`max_phys_bits=X` on hosts > 39-bit; note i7-12700F reports 39-bit physical natively) | Match host physical address width (`<= 39` or host native) |
| **Hyper-V Enlightenments** | `kvm_hyperv=on` required in Cloud Hypervisor (`docs_windows.md:134`) and supported in ACRN (`CONFIG_HYPERV_ENABLED`) for timer stability, spinlocks, and TLB shootdowns | Enable standard KVM Hyper-V enlightenments (`hv_relaxed`, `hv_vapic`, `hv_spinlocks`, `hv_time`, `hv_vpindex`, `hv_synic`, `hv_stimer`) |
| **ACPI & SMBIOS** | Complete `RSDP`/`XSDT`, `FADT`, `MADT`, `MCFG`, `TPM2`, timer tables, and SMBIOS | Generated cleanly per instance by VMM / backend |
| **Storage & Network Drivers** | Physical NVMe passthrough uses inbox Windows `stornvme.sys` (zero extra drivers!); VirtIO storage/net requires signed `virtio-win` (`viostor`, `NetKvm`) | Prefer direct NVMe passthrough or signed VirtIO 1.0 (`disable-legacy=on`) with automated ISO staging for install |
| **Early Boot Display** | GOP framebuffer before GPU driver loads (`QemuRamfb` / `virtio-gpu` / passed-through GPU UEFI GOP ROM) | Virtual GOP during install/early boot, seamless handoff to dedicated GPU |

---

## 3. Display, Input, Audio, and Clipboard Transport

### Verified Findings from `GNOME/libmks` (`LGPL-2.1-or-later`)

- `lib/mks-dmabuf-paintable.c` proves the ideal GTK4 Wayland zero-copy rendering pipeline:
  1. Receive DMA-BUF FD(s), FourCC format, DRM modifier, plane strides/offsets, and damage rect.
  2. Duplicate FDs (`F_DUPFD_CLOEXEC`) to decouple lifetime from IPC messages.
  3. Accumulate damage in a `cairo_region_t` and configure `GdkDmabufTextureBuilder`.
  4. **Lazy texture build** inside `GdkPaintable::snapshot()` only when `dmabuf_updated` is set, passing the prior texture via `set_update_texture()` for incremental compositor upload.
- `lib/mks-display.c` wraps the picture widget inside **`GtkGraphicsOffload`** (`gtk_graphics_offload_new()`), enabling GTK4 + Mutter/Wayland to offload DMA-BUF surfaces directly to hardware scanout planes when possible, and uses `MksInhibitor` to capture GNOME shortcuts cleanly.
- `lib/dbus-display1.xml` uses a peer-to-peer Unix-socket D-Bus channel (`org.qemu.Display1.*`) for `ScanoutDMABUF`/`ScanoutDMABUF2`, `ScanoutMap`, keyboard (`qnum`), mouse (absolute/relative), clipboard (serial-arbitrated), and audio.

### Verified Findings from `gnif/LookingGlass` (`GPL-2.0-or-later`)

- `module/kvmfr.c` & `module/kvmfr.h` implement `/dev/kvmfrN` backed by either an IVSHMEM PCI BAR 2 (`0x1af4:0x1110` via `devm_memremap_pages`) or static host memory (`vmalloc_user`).
- Exports frame ranges as zero-copy Linux **DMA-BUF FDs** via `KVMFR_DMABUF_CREATE` ioctl (`dma_buf_export` + `dma_buf_fd`).
- On Windows, the recommended path (`LookingGlass/README.md`) is the **Looking Glass Indirect Display Driver (IDD)** + Windows capture host writing frames directly into shared memory so the Linux host GPU imports them via DMA-BUF with sub-frame latency.

### SideKernel Display Strategy

1. **Desktop Mode (Windowed / Fullscreen inside GNOME):**
   - Implement a clean-room Rust `GdkPaintable` in `sidekernel-desktop` mirroring `libmks`'s proven `GdkDmabufTextureBuilder` + lazy snapshot + `GtkGraphicsOffload` pipeline.
   - **Phase 1 (`MockBackend`):** Software/texture frame producer feeding the exact same `DisplaySurface` trait.
   - **Phase 2 (`KvmBackend` MVP):** VirtIO-GPU / `ramfb` DMA-BUF FD import (or `org.qemu.Display1` bridge).
   - **Phase 3 (Dedicated GPU Desktop Mode):** Zero-copy DMA-BUF import from `/dev/kvmfrN` (or SideKernel shared-memory transport) paired with an **optional, explicitly scoped Windows companion agent** (IDD/DXGI frame capture + clipboard sync + graceful shutdown/resize notifications).
2. **Direct Mode (Dedicated Monitor Output):**
   - Dedicated secondary GPU (e.g., RTX 5070 Ti on the target dual-GPU system) drives an external monitor directly over DisplayPort/HDMI with zero frame-copy overhead.
   - SideKernel provides seamless input switching (evdev / virtual HID / hotkey toggle) and PipeWire audio routing while requiring **zero** Windows-side display capture software.
3. **Windows-Side Companion Scope (Explicitly Bounded):**
   - **Not required** for booting Windows, installing from ISO, or Direct Mode.
   - **Optional for Desktop Mode with GPU passthrough:** Needed only because a dedicated physical GPU renders into its own VRAM and does not natively share its framebuffer back to the Linux compositor without either a hardware capture card or a Windows-side DXGI/IDD frame relay.
   - Never injects into games, never modifies the Windows kernel, and uses only documented Windows APIs (WDDM IDD / DXGI Desktop Duplication / Win32 clipboard).
