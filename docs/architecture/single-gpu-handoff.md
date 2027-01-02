# Single-GPU Handoff Mode (`Stage 19`)

## 1. Purpose & Hardware Scope

Consumer PCIe GPUs (such as NVIDIA GeForce RTX 50-series Blackwell) expose a single PCIe Function (`01:00.0`) with a single BAR0 MMIO register window, display engine, and signed GSP firmware instance; neither SR-IOV nor MIG is enabled on consumer GeForce silicon. Two independent OS kernels cannot share one physical GPU concurrently.

SideKernel adapts automatically to the host GPU topology:

| Host GPU Count | Default Policy | Host `boot_vga=1` Protection | Display Modes |
|---|---|---|---|
| **2+ GPUs** (dGPU + dGPU or iGPU + dGPU) | Multi-GPU assignment (`single_gpu_handoff = false`) | **Unconditionally protected** — Host Linux keeps `boot_vga=1`; guest leases secondary GPU(s) | Desktop Mode (`SKFB`) or Direct Mode |
| **1 GPU** (e.g., `i7-12700F` + single `RTX 5070 Ti`) | **Single-GPU Handoff** (`single_gpu_handoff = true`, opt-in) | Temporarily yielded ONLY after `HostDisplayHandoffGuard` quiesces the display stack and mints a sealed `SingleGpuHandoffToken` | `DisplayMode::Direct` locked (host GNOME pauses during guest run) |

## 2. Four Independent Safety Gates

`boot_vga == 1` unbind is permitted ONLY when ALL four independent gates pass:

1. **Inventory Gate (`HardwareInventory::single_gpu_handoff_candidate`)**: Strictly requires `gpus.len() == 1 && gpus[0].passthrough_eligible`. Always returns `None` on multi-GPU hosts.
2. **Lease Gate (`ResourceLeaseManager::acquire`)**: Rejects `single_gpu_handoff == true` whenever `inventory.gpus.len() != 1`.
3. **Daemon Opt-In (`sidekerneld --allow-single-gpu-handoff`)**: Disabled by default (`false`). Also requires `--allow-live-hardware` and exposes `SingleGpuHandoffAllowed` on `org.sidekernel.Manager1`.
4. **Sealed Driver Token (`PrimaryGpuPolicy::AuthorizedSingleGpu(&SingleGpuHandoffToken)`)**: `HostDriverUnbindGuard::acquire_for_plan_with_policy` refuses `boot_vga == 1` unless presented with a private-field `SingleGpuHandoffToken` matching the exact BDF, minted exclusively by an active `HostDisplayHandoffGuard`.

## 3. Linux Teardown & LIFO Restore Sequence (`HostDisplayHandoffGuard`)

Implemented in `crates/backend-native/src/display_handoff.rs` (`#![forbid(unsafe_code)]`) behind the mockable `DisplayHandoffOps` trait:

1. **Step 0 — Runtime Single-GPU Check (Zero Mutation)**: Verify `/sys/bus/pci/devices` contains exactly 1 PCI display controller (class `0x03`) and record the GPU's bound driver.
2. **Step 1 — Display Manager Stop**: Resolve `/etc/systemd/system/display-manager.service` symlink (e.g. `gdm.service`) and stop the active DM via `systemctl stop`.
3. **Step 2 — NVIDIA Helper Daemons**: Stop `nvidia-persistenced.service` and `nvidia-powerd.service` if active (they hold `/dev/nvidiactl` + `/dev/nvidia0` open even after GDM exits).
4. **Step 3 — Bounded Holder Drain (5 s)**: Poll `/proc/<pid>/{fd,maps}` for open `/dev/nvidia*` and `/dev/dri/{card*,renderD*}` handles. **Never kills user processes** — fails closed and automatically restores GDM via LIFO rollback if any process lingers.
5. **Step 4 — Modular VT Console Unbind**: Unbind only `/sys/class/vtconsole/vtcon*` entries where `bind == "1"` AND `name` contains `"(M)"` (skipping `"(S) dummy device"` `vtcon0`).
6. **Step 5 — Boot Platform Framebuffer Unbind**: Unbind any bound `efi-framebuffer`, `simple-framebuffer`, or `vesa-framebuffer` platform device.
7. **Step 6 — Vendor Module Unload (NVIDIA Only)**:
   - For `nvidia`: unload `nvidia_drm` → `nvidia_modeset` → `nvidia_uvm` → `nvidia_peermem` → `nvidia` via `modprobe -r` (bounded retries for DRM async workqueue flush). This releases `nvidia_drm fbdev=1` and GSP firmware state cleanly.
   - For `amdgpu` / `xe` / `i915` / `nouveau`: skip module unload; `HostDriverUnbindGuard` performs per-BDF sysfs PCI `unbind` / `bind`.
   - **Never unloads `snd_hda_intel` globally** (shared with onboard motherboard audio); `HostDriverUnbindGuard` detaches only the GPU HDMI audio function (e.g. `0000:01:00.1`) via per-BDF sysfs `unbind`.

### Drop Order, Guest Reboot Continuity, & Quarantine Invariant

- `HostDisplayHandoffGuard` lives **outside** the reboot loop in `run_control_plane_worker()` (`crates/backend-native/src/live_worker.rs`), so Windows `"Restart"` (`SessionExit::Reboot`) transitions `generation N -> N+1` without bouncing GDM or reloading `nvidia`.
- On normal guest shutdown (`SKRS` / ACPI S5 / `stop`):
  1. `NativePartitionSession` drops first (`/dev/sidekernel` closes, hardware reclaims, `HostDriverUnbindGuard` rebinds `0000:01:00.1` audio & `tpm_crb`).
  2. `HostDisplayHandoffGuard` drops second, running LIFO restore (`modprobe nvidia -> nvidia_uvm -> nvidia_modeset -> nvidia_drm` → rebind `(M)` `vtcon*` → `systemctl start nvidia-persistenced` → `systemctl start gdm`).
- On **partition quarantine** (`SK_STOP` or `SK_RELEASE` failure, e.g. GPU wedged by guest BSOD):
  - `display_handoff_guard.disarm()` is invoked **strictly before** dropping `session`, suppressing `nvidia` reload and GDM restart so Host Linux kernel stability and remote SSH (`sshd` / `tailscaled`) remain intact for a clean operator reboot.
- On **pre-launch failure** (e.g. missing Option ROM, `SK_ADD_PCI`, `SK_STAGE` before `SK_START`):
  - `display_handoff_guard` stays armed and automatically restores GNOME.

## 4. `boot_vga=1` UEFI GOP Option ROM Policy (`SKOR` v1)

Linux sysfs `/sys/bus/pci/devices/<bdf>/rom` reads on a `boot_vga=1` primary GPU often return `-EIO` or a POST-patched shadow ROM. `resolve_and_stage_gpu_option_roms()` uses a 3-tier resolution order:

1. Explicit `--gpu-rom <path>` override
2. Staged VBIOS image at `/var/lib/sidekernel/roms/<canonical_bdf>.rom` (e.g. `/var/lib/sidekernel/roms/0000:01:00.0.rom`)
3. Live sysfs `/sys/bus/pci/devices/<bdf>/rom`

In Single-GPU Handoff mode, if no valid X64 UEFI GOP Option ROM is obtained from Tiers 1–3, launch **fails closed before `SK_ADD_PCI` / `SK_START`** so `HostDisplayHandoffGuard` immediately restores GNOME instead of leaving the sole monitor dark.

## 5. D-Bus Decoupling & Desktop UX Safeguards

- **Two-Phase Detached Launch**: Because `systemctl stop gdm.service` terminates Wayland clients including `sidekernel-desktop`, `NativeRuntimeRegistry::launch_worker()` runs non-destructive preflight synchronously before returning from `StartProfileToml`, then lets the detached `sidekernel-cp` OS thread wait 150 ms (flushing the D-Bus reply) before acquiring `HostDisplayHandoffGuard`.
- **No Startup Auto-Kill Loop**: `sidekernel-desktop` never auto-launches Single-GPU Handoff profiles on window open, disables `autostart` for handoff profiles in Preferences, and prompts with an explicit `AdwAlertDialog` before pausing GNOME.
- **Systemd Packaging**: `packaging/systemd/sidekerneld.service` includes `CAP_SYS_MODULE` (for `modprobe -r` / `modprobe`), `CAP_SYS_PTRACE` (for cross-UID `/proc/<pid>/{fd,maps}` GPU holder drain under `PTRACE_MODE_READ_FSCREDS`), and `ReadWritePaths=-/sys/class/vtconsole`.
