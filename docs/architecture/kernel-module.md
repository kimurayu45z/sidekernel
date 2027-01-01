# SideKernel Linux Kernel Module (`kernel/sidekernel.ko`) & Bare-Metal Bring-Up Architecture

## 1. Overview

`kernel/sidekernel.ko` is an out-of-tree Linux x86_64 kernel module that exposes `/dev/sidekernel` (mode `0600`, `CAP_SYS_ADMIN` required) to `sidekerneld` and executes the hardware-isolation side effects authorized by the verified pure-C state machine in `kernel/sidekernel_state.c`.

All state-machine transition rules, generation counters (`-ESTALE` replay protection), two-phase commit receipts, whole-IOMMU-group checks, and quarantine invariants live in `kernel/sidekernel_state.c` — shared verbatim between:
- Userspace ASan + UBSan test suite (`make -C kernel/tests test`, 54/54 tests + 32-bit/64-bit UAPI ABI parity), and
- Out-of-tree Linux kernel module (`kernel/sidekernel.ko`, verified offline against Linux 6.12 headers via `tools/kbuild-docker/build-ko.sh` with `KCFLAGS="-Wall -Werror"`).

### Module Source Layout

| File | Responsibility |
| --- | --- |
| `kernel/include/uapi/linux/sidekernel.h` | Stable UAPI contract (`SK_MAGIC = 0xD9`, `SK_STATE`..`SK_RELEASE`), byte-identical to `crates/native-uapi/src/abi.rs`. |
| `kernel/include/uapi/linux/sidekernel_stage.h` | Stable `"KSTG"` v1 staging file UAPI wire header (1856 bytes, `-m64`/`-m32`/Rust `stage_file.rs` byte parity). |
| `kernel/sidekernel_state.h` / `sidekernel_state.c` | Pure-C two-phase commit state machine (`sk_prepare_transition` -> hardware effect -> `sk_complete_transition`). |
| `kernel/sidekernel_internal.h` | Kernel-private session structures and 4-mode SIPI trampoline parameter ABI. |
| `kernel/sidekernel_main.c` | `/dev/sidekernel` `miscdevice`, `CAP_SYS_ADMIN` guard, global single-session cross-FD lock (`atomic_t`), per-fd mutex, read-only VMXE/APIC preflight canceling cleanly, and allocation-free fail-safe `release()` with module pinning on quarantine. |
| `kernel/sidekernel_mem.c` | `ram_pools` duplicate/overlap parser, `region_intersects` host-RAM guard (`< 1 MiB` `do_mark_busy()` safe), single-`fget` read-only two-phase `SK_STAGE`, and WB zero-fill + `clflush_cache_range` + `mb` helper. |
| `kernel/sidekernel_cpu.c` | Host CPU APIC discovery, non-preemptible `CR4.VMXE == 0` preflight, `remove_cpu()` / `add_cpu()` isolation, post-offline directed physical `INIT-SIPI-SIPI` dispatch, unconditional halt-before-return handshake (`x2APIC` + `xAPIC`), and CPU quarantine on timeout. |
| `kernel/sidekernel_trampoline.S` | Relocatable 16-bit -> 32-bit -> 64-bit SIPI trampoline stored in `.rodata` (copied to `< 0xA0000` page) implementing the 4-mode APIC/return lifecycle, zero-limit 64-bit `IDTR`, and 64-bit `CR3` reload. |
| `kernel/sidekernel_pci.c` | Internal `sidekernel-pci` stub driver binding (blocking host udev auto-probe races), `iommu_paging_domain_alloc`, exact mapped-range tracking, strict empty-0-page-IOMMU-fence-before-FLR teardown, and deferred `iommu_detach_group` (never detaching quarantined devices back to host `default_domain`). |

## 2. Stage 8A Empirical Finding: Pre-Enabled Hardware `x2APIC` & Core-Local Step-Down

Modern Intel (12th–15th Gen) and AMD (Zen 4/5) UEFI BIOSes boot Arch Linux with hardware `x2APIC` enabled (`IA32_APIC_BASE.EXTD = 1`, `MSR 0x1B = 0xFEE00D00` on BSP, `0xFEE00C00` on APs).

Empirical testing in Stage 8A against bit-for-bit unmodified Microsoft Windows 11 Client x64 Build `26300.9457` established two hardware facts:

1. **Keeping `EXTD = 1` without a DMAR/Interrupt Remapping table stalls Windows 11 `ntoskrnl.exe`**:
   - When CPU 1 and CPU 2 entered `SideKernelPayload.elf` -> `bootx64.efi` -> `winload.efi` -> `ntoskrnl.exe` with `MSR 0x1B = 0xFEE00C00` (`EXTD = 1`) and direct-physical MADT Type 0 entries (no DMAR), `ntoskrnl.exe` hung before bringing up AP CPU 2.
2. **Core-local Intel SDM Vol. 3A §10.12.5.1 step-down works while Host CPU 0 stays in `x2APIC`**:
   - Executing the two-write local transition `EXTD=1,EN=1 -> EN=0,EXTD=0 -> EN=1,EXTD=0` (`0xFEE00800`) + xAPIC SVR `0x1FF` on **every leased partition CPU** (both BSP CPU 1 and AP CPU 2) allowed unmodified Windows 11 Build `26300.9457` to boot all the way to the SMP Win32k Japanese Setup GUI while **Host CPU 0 remained completely untouched in hardware `x2APIC` (`MSR 0x1B = 0xFEE00D00`, `undisturbed = 1`)**.

### Critical Kernel-Safety Ordering Invariants

- **Never step down `EXTD` while a CPU is online in Linux**: Host Linux's `x2apic_phys` driver uses x2APIC MSRs (`0x800..0x83F`) during `remove_cpu()` hotplug teardown. Clearing `EXTD` while online would trigger `#GP` in the host kernel.
- **Hardware `INIT` does NOT clear `IA32_APIC_BASE.EXTD`** (Intel SDM Vol. 3A Table 10-5): Every offlined Partition AP must also step down before `SideKernelPayload.elf` sends `INIT-SIPI-SIPI` via `MpInitLib`.
- **4-Mode Post-Offline SIPI Trampoline (`kernel/sidekernel_trampoline.S`)**:
  1. During `SK_PARK`: `sidekernel.ko` runs a pure read-only preflight across all leased CPUs (`CR4.VMXE == 0` + `MSR_IA32_APICBASE` snapshot) and allocates/attaches the IOMMU paging domain; if either fails before touching CPUs, `sk_cancel_transition()` cleanly restores `SK_STATE_CONFIGURING` without false quarantine. Otherwise it calls `remove_cpu(cpu)` cleanly in native host APIC mode.
  2. During `SK_START`: Host CPU (still in `x2APIC`, sending directed IPIs via `MSR 0x830`) runs `SK_TRAMP_MODE_AP_STEPDOWN` on every offlined Partition AP first (stepping it down to xAPIC and parking in `cli; hlt` ready for EDK II/Windows), then runs `SK_TRAMP_MODE_BSP_BOOT` on the Partition BSP (stepping it down to xAPIC, installing a zero-limit 64-bit IDT, validating/loading `< 4 GiB` `CR3` and reloading full 64-bit `CR3`, and entering `SideKernelPayload.elf`).
  3. During `SK_STOP`: Strictly **after** PCI DMA is unmapped while keeping endpoints trapped in the empty 0-page `iommu_domain` (and FLR executed), `sidekernel.ko` unconditionally halts and acknowledges every offlined CPU via `SK_TRAMP_MODE_RETURN_X2APIC` (on x2APIC hosts) or `SK_TRAMP_MODE_RETURN_XAPIC` (on xAPIC hosts), confirms `entered_flag == 1`, and only then calls `add_cpu(cpu)`. Any CPU that fails to acknowledge is permanently quarantined and never re-onlined (and on `close(fd)`, `THIS_MODULE` is pinned until reboot).

## 3. Bare-Metal Low-RAM Reservation & `SKCK` 1 ms Cadence (Stage 8B)

Real Arch Linux hosts cannot hot-unplug `memory0` (`[0..128 MiB)`), yet unmodified Windows 11 `ntoskrnl.exe::HalpAcpiAllocateMemory` requires usable RAM below `16 MiB` (`0x0100_0000`) and x86 AP startup requires a clean `< 640 KiB` (`< 0xA0000`) SIPI window.

- **Boot-Time Kernel Parameters**: Reserve BOTH the `< 640 KiB` SIPI window and 8 MiB below 16 MiB (plus the main partition RAM pool above 4 GiB) via Linux `memmap=` so neither region overlaps live host Linux `ZONE_DMA` (`System RAM`):
  ```text
  memmap=256K$0x00010000 memmap=8M$0x00800000 memmap=16G$0x200000000
  ```
- **Userspace Validation (`crates/resource/src/host_memory.rs`)**:
  - Cross-checks raw firmware E820 (`/sys/firmware/memmap`) against active `/proc/iomem`.
  - Rejects any `< 640 KiB` SIPI window or `< 16 MiB` Windows HAL slice still claimed as live host `"System RAM"` (prevents host `ZONE_DMA` corruption and `memremap()` failure).
  - Enforces a safety floor of at least `4 MiB` remaining host `ZONE_DMA` (`[1 MiB..16 MiB)`).
  - Verifies the `< 640 KiB` SIPI window lies strictly inside `[0x0001_0000 .. 0x0008_0000)` disjoint from host `real_mode_header` and EBDA.
  - Because Linux `arch/x86/kernel/e820.c::do_mark_busy()` unconditionally sets `IORESOURCE_BUSY` on all E820 entries `< 1 MiB` (even `memmap=`), `sidekernel_mem.c` verifies `region_intersects(..., IORESOURCE_SYSTEM_RAM, ...) == REGION_DISJOINT` for every slice and uses `request_mem_region()` above `1 MiB` while enforcing `/dev/sidekernel` global single-session exclusivity below `1 MiB`.
- **Phantom MADT Type 1 I/O APIC Cache Coherency**:
  - `sidekernel_mem.c::sk_hw_mem_zero_and_flush()` maps the 4 KiB `phantom_ioapic_phys` page (`SK_RAM_KIND_DISPLAY_RING`), zeros it, executes `clflush_cache_range()` + `mb()`, and unmaps it before guest entry, eliminating WB+UC PAT aliasing against Windows HAL's Uncached MMIO mapping.
- **Control-Plane `SKCK` Cadence (`CONTROL_PLANE_POLL_INTERVAL_MS = 1`)**:
  - `sidekerneld` polls the `SKCK` UEFI/ACPI clock mailboxes at `<= 1 ms` independent of `SKRS`, preventing Windows 11 `bootx64.efi::BlTimeInitialize` `0xc0000185` timeouts.

## 4. Safe Offline Verification & Stage 9 Live Ring-0 QEMU Linux 6.12 Proof

To verify `kernel/sidekernel.ko` with **zero host impact** (never loading modules on the development workstation):

```bash
make -C kernel/tests test              # 54/54 userspace ASan+UBSan + 32/64-bit UAPI & KSTG ABI parity
bash tools/kbuild-docker/build-ko.sh   # Offline Debian Linux 6.12 Kbuild (-Wall -Werror + modinfo + nm)
bash tools/stage9-ko-qemu/run-stage9.sh # Live Ring-0 insmod + VT-d + remove_cpu/SK_START/add_cpu in disposable QEMU VM
```

### Stage 9 Empirical Ring-0 Proof (`tools/stage9-ko-qemu/`)

Inside a disposable `--network=none` Debian Linux `6.12.123+deb13-amd64` QEMU Q35 TCG VM with Intel VT-d (`intel_iommu=on iommu=pt intremap=off`), PCIe `edu` endpoint (`0000:01:00.0`, IOMMU group 3), and `memmap=256K$0x00010000 memmap=8M$0x00800000 memmap=64M$0x40000000`:

1. **`dry_run=1` (7/7 PASS)**: Verified `/dev/sidekernel` mode `0600`, `SK_STATE`, cross-FD `-EBUSY` (`R26-P0-05`), writable `O_RDWR` `memfd` rejection `-EACCES` (`R26-P1-01`), `cr3_phys >= 4 GiB` rejection `-EINVAL` (`R26-P0-03`), full `CONFIGURING -> PARKED -> RUNNING -> STOPPED -> RELEASED (gen=2)` lifecycle using a Rust-encoded sealed `O_RDONLY` `"KSTG"` v1 image (`crates/native-uapi/src/stage_file.rs`), and abrupt `close(fd)` while `SK_STATE_RUNNING` automatic stop/release (`R26-P0-01`).
2. **`dry_run=0` Live Hardware Isolation (7/7 PASS)**:
   - Verified `R27-P2-01` / `R26-P1-03` missing `< 640 KiB` SIPI lease cancels `SK_PARK` cleanly in `SK_STATE_CONFIGURING` without false quarantine.
   - Verified `R26-P0-02` `< 1 MiB` `memmap=256K$0x00010000` succeeds past Linux `e820.c::do_mark_busy()`, `request_mem_region` claims `"sidekernel"` in `/proc/iomem`, and leasing live host `"System RAM"` fails with `-EBUSY`.
   - Verified `R26-P1-02` `SK_ADD_PCI` binds `0000:01:00.0` to `sidekernel-pci` (`.driver_managed_dma = true`), and `SK_PARK` claims DMA ownership (`iommu_group_claim_dma_owner`), allocates a VT-d paging domain, maps 64 MiB 1:1, and offlines physical CPUs 1 and 2 (`online: 0`).
   - Verified **live concurrent 64-bit bare-metal execution**: `SK_START` dispatched CPU 1 through `sidekernel_trampoline.S` (`0x00010000`) into 64-bit long mode using the Rust-staged 4-level 1 GiB identity page table (`0x40050000`), writing `magic="OKS9"` and `MSR_IA32_APICBASE=0x00000000fee00800` (`EN=1, EXTD=0` xAPIC) at `0x40300100` **concurrently while Linux 6.12 Host CPU 0 stayed alive and undisturbed**.
   - Verified `SK_STOP` fenced VT-d DMA to 0 pages, executed FLR on `0000:01:00.0`, halted and acknowledged CPUs 1 and 2 via SIPI return trampoline, and re-onlined both cores (`online: 0-2`); `SK_RELEASE` unbound `sidekernel-pci` and released `/proc/iomem`; `rmmod sidekernel` unloaded cleanly with `STAGE9_DMESG_FAULTS=0`.

### Stage 10 Live Two-Kernel End-to-End Proof (`tools/stage10-live-uefi/`)

Unifies **live Debian Linux `6.12.123+deb13-amd64` + `kernel/sidekernel.ko` (`dry_run=0`) + Intel VT-d IOMMU** on Host CPU 0 with **the real 37-module `SideKernelPayload.elf` + Authenticode-signed UEFI guest** on Partition CPUs 1 & 2 + VT-d-isolated PCIe NVMe `0000:01:00.0` (`memmap=256K$0x00010000 memmap=8M$0x00800000 memmap=512M$0x40000000`, `4,338,153`-byte Rust-bundled `"KSTG"` v1 image via `crates/backend-native/src/kstg_bundle.rs`):

- Host Linux 6.12 CPU 0 leased CPUs 1 & 2, 9 `memmap=` pools, and PCIe NVMe `0000:01:00.0` (VT-d group 3, bound to `sidekernel-pci`), staged `SideKernelPayload.elf` via sealed `O_RDONLY` `memfd`, called `SK_PARK` (488 MiB 1:1 VT-d DMA + `remove_cpu(1..2)` -> `online: 0`), and dispatched `SK_START(1, 1)`.
- In `417 ms` (concurrently with live Linux 6.12 CPU 0 running a `1 ms` `"SKCK"` / `"SKRS"` control-plane loop), `SideKernelPayload.elf` woke AP CPU 2 (`MP=2/2`), initialized VT-d-isolated PCIe NVMe `0000:01:00.0`, verified Authenticode-signed `BOOTX64.EFI` (`SecureBoot=1`, `SetupMode=0`), completed a live `gRT->GetTime()` RPC (`year=2026`, `SKCK serviced: uefi=1`), verified SMBIOS 3.0 (`_SM3_`), persisted `Sk10Live = "SK10_LIVE_OK"` into `"SKNV"` NVRAM, and triggered `gRT->ResetSystem(EfiResetShutdown)` (`"SKRS"` v1).
- Host Linux 6.12 CPU 0 immediately fenced VT-d DMA to 0 pages, FLR'd NVMe `0000:01:00.0`, returned and re-onlined CPUs 1 & 2 (`online: 0-2`), unbound `sidekernel-pci`, released `/proc/iomem`, stamped `SKRS = Reclaimed`, and unloaded `sidekernel.ko` cleanly (`STAGE10_DMESG_FAULTS=0`, `STAGE10_ALL_PASS=1`).

### Stage 11 Production Rust Live Two-Kernel Proof (`crates/native-sys/`, `tools/stage11-rust-live-uefi/`)

Replaces the Stage 10 C prototype launcher with the production Rust orchestration stack running natively as a static `x86_64-unknown-linux-musl` binary on live Debian Linux `6.12.123+deb13-amd64` Host CPU 0:

- **Minimal Audited Syscall Boundary (`crates/native-sys`)**: Isolates the only `unsafe` Linux syscalls (`memfd_create`, `fcntl(F_ADD_SEALS)`, typed `_IOR`/`_IOW` `/dev/sidekernel` ioctls, and RAII `MmapPhysWindow` volatile+fence accessors) under crate-local `unsafe_code = "deny"` so all other workspace crates remain `#![forbid(unsafe_code)]`.
- **Empirical Lock-Free Seqlock Finding**: Initial Stage 11 live runs proved that splitting `odd -> payload -> even` `"SKCK"` v2 snapshot writes across 3 separate `pwrite(/dev/mem)` syscalls allows concurrent guest `PrivateTimeRuntimeDxe::ReadCoherentSnapshot()` loops (`SIDEKERNEL_CLOCK_MAX_READ_RETRY = 64`) to observe an odd sequence across all 64 retries and return `EFI_DEVICE_ERROR`. Upgrading `MappedDevMemSharedMemory` to use `MmapPhysWindow::write_skck_snapshot_seqlock()` reduces the odd-sequence critical section to ~30 ns with zero syscalls, making live `gRT->GetTime()` pass deterministically (`GetTimeOk=1`, `year=2026`, `req_res=0`).
- **End-to-End Live Rust Verification (`bash tools/stage11-rust-live-uefi/run-stage11.sh`)**:
  - `NativePartitionSession::launch_live()` discovers `SideKernelPayload.elf` + `edk2.lock`, synthesizes ACPI 6.4 + PI HOBs + SMBIOS 3.0 + 1 GiB identity page tables + `"KSTG"` v1 on the fly inside live Linux 6.12, leases CPUs 1–2, 9 `memmap=` pools, and VT-d PCIe NVMe `0000:01:00.0`, stages `"KSTG"` via sealed `O_RDONLY` `memfd`, parks & starts CPUs 1–2, services live `1 ms` `PartitionControlPlane` ticks, automatically executes `SK_STOP + SK_RELEASE + SKRS=Reclaimed`, and atomically validates & commits post-shutdown 256 KiB `"SKNV"` NVRAM (`20` UEFI variables including guest-written `Sk10Live = "SK10_LIVE_OK"`) via `ProfileNvramStore::commit_post_shutdown()` (`online: 0-2`, `STAGE11_DMESG_FAULTS=0`, `STAGE11_ALL_PASS=1`).

### Stage 12A Real `sidekerneld` Daemon & Dynamic Sysfs/Pool Discovery Proof (`tools/stage12a-daemon-live-uefi/`)

Lifts the `NATIVE_UNIMPLEMENTED` stub in `NativeBackend` (`crates/backend-native/src/{host_plan.rs,live_worker.rs,lib.rs}`) and wires the production `sidekerneld` daemon and `sidekernelctl` CLI:

- **Explicit Live Hardware Opt-In Safety Gate**: `NativeBackend::allow_live_hardware` defaults to `false`; running `sidekerneld --backend native` without `--allow-live-hardware` cleanly refuses with `CoreError::UnsupportedBackend`, preventing accidental host mutation.
- **Zero-Hardcode Dynamic Discovery (`host_plan.rs`)**: Reads `/sys/module/sidekernel/parameters/ram_pools`, `/proc/cpuinfo` (excluding Host CPU 0 and its SMT siblings), ACPI `MCFG` / `/proc/iomem`, and `/sys/bus/pci/devices/<bdf>/{iommu_group,resource,class}` + parent bridge windows at launch time to synthesize `PartitionPlan`, `HobLayoutConfig`, and `UapiLeasePlan` automatically from a declarative TOML `OsProfile`.
- **Dedicated `1 ms` OS Control-Plane Thread (`live_worker.rs`)**: Owns `NativePartitionSession` off the Tokio executor, streams `BootProgress`, enforces global single-session exclusivity, handles `ResetReason::{Cold,Warm}` automatic re-launch and `ResetReason::Shutdown` reclamation, and guards `R30-P2-02` against duplicate `force_stop()` after hardware reclamation.
- **End-to-End Live Daemon Proof (`bash tools/stage12a-daemon-live-uefi/run-stage12a.sh`)**: Verified static-musl `sidekerneld` on live Debian Linux `6.12.123+deb13-amd64` + `sidekernel.ko` (`dry_run=0`): refused launch without `--allow-live-hardware`, then with `--allow-live-hardware` dynamically discovered all 9 pools + CPUs 1–2 + VT-d NVMe `0000:01:00.0`, booted the real 37-module `SideKernelPayload.elf`, serviced `SKCK` (`uefi_skck=2`), observed `SKRS` `Shutdown`, reclaimed CPUs (`online=0-2`), persisted `SK10_LIVE_OK` in `nvram_256k.bin` (`20` vars), and unloaded `sidekernel.ko` (`STAGE12A_DMESG_FAULTS=0`, `STAGE12A_ALL_PASS=1`).

### Stage 12B Crown-Jewel Proof: Live Debian Linux 6.12 + `sidekerneld` + Unmodified Windows 11 Build `26300.9457` (`tools/stage12b-daemon-live-win11/`)

Demonstrates the complete **"Two kernels. One machine. No reboot."** product architecture end-to-end inside a disposable `--network=none --memory=6g` QEMU Q35 VT-d VM (zero hypervisor `-hypervisor`, `CR4.VMXE == 0`, zero host impact):

- **Automatic Platform Synthesis (`crates/backend-native/src/host_plan.rs`, `session_runtime.rs`)**:
  - Dynamically discovers `cpu_phys_address_bits` from `/proc/cpuinfo`, synthesizes `GraphicsInfoHob` (`1024x768x32`) from leased PCI Display Controller (`class 0x03`, `bochs-display`), attaches `Tpm2Interface::crb_default()` (`0xFED4_0000`) when `tpm2_enabled = true`, scales `identity_map_gib` dynamically across high RAM (`>= 4 GiB`) and 64-bit BARs, and initializes `ClockAuthority` from real host UTC `SystemTime::now()` (`R31-P2-02`).
  - For QEMU `bochs-display` (`0x1234:0x1111`), enables `PCI_COMMAND_MEMORY` and programs 16-bit VBE DISPI MMIO registers (`BAR2 + 0x500`) via `MmapPhysWindow::write_u16_release()` strictly after `SK_ADD_PCI`'s FLR (complete no-op on physical NVIDIA/AMD/Intel GPUs).
- **Verified Empirical Execution (`bash tools/stage12b-daemon-live-win11/run-stage12b.sh`)**:
  - Live Debian Linux `6.12.123+deb13-amd64` + `sidekernel.ko` (`dry_run=0`) + static-musl `sidekerneld --backend native --allow-live-hardware` ran continuously on Host CPU 0 (`x2APIC`), dynamically leasing CPUs 1–2 (`x2APIC -> xAPIC` core-local step-down), 3.0 GiB `UsableRam` (`8 MiB < 16 MiB` + `480 MiB < 4 GiB` + `2560 MiB >= 4 GiB`), VT-d PCIe NVMe (`0000:01:00.0`), `bochs-display` (`0000:02:00.0`), `qemu-xhci` + `usb-kbd` (`0000:03:00.0`), and TPM 2.0 CRB (`swtpm`, host `tpm_crb` unbound).
  - Bit-for-bit unmodified Microsoft Windows 11 Client x64 Build `26300.9457` passed Microsoft Production PCA 2011 Secure Boot verification, decompressed `boot.wim`, booted SMP `ntoskrnl.exe` + `win32k` into the Japanese **Windows 11 セットアップ** GUI (`1024x768`, verified visually via QMP `screendump`), while `sidekerneld` serviced `uefi_skck=145,972` and `acpi_skck=121,108` live cross-kernel clock ticks over `MmapPhysWindow`.
  - On stop, `sidekerneld` executed `SK_STOP` (0-page VT-d fence -> FLR all 3 PCIe endpoints -> SIPI return ack -> `add_cpu(1..2)`) -> `SK_RELEASE` -> atomic `ProfileNvramStore` persistence (`28` UEFI variables preserved) -> `online=0-2` -> `rmmod sidekernel` cleanly with **`STAGE12B_DMESG_FAULTS=0`** and **`STAGE12B_ALL_PASS=1`**.

### Future Bare-Metal Bring-Up Checklist

Before ever loading `sidekernel.ko` on a dedicated test machine:
1. Verify BIOS VT-d / AMD-Vi is enabled and boot Linux with `intel_iommu=on iommu=pt intremap=off` (direct physical xAPIC MSI mode) plus `memmap=256K$0x00010000 memmap=8M$0x00800000` and the main high-RAM `memmap=` reservation.
2. Start with `dry_run=1` (the compiled-in default) to exercise `/dev/sidekernel` ioctls and topology discovery without mutating CPUs, memory regions, or PCI devices.
3. Unbind every function in the target PCIe IOMMU group(s) from host drivers (`nvidia`, `nvme`, `xhci_hcd`) before switching to `dry_run=0`.
4. Never assign Host CPU 0 or any SMT sibling of Host CPU 0, and always assign whole physical cores and whole PCIe buses / IOMMU groups.
