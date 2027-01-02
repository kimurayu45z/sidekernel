# Unified Primary GPU Handoff (`Stage 19` / `Stage 19B`)

## 1. Purpose & Unified Topology Matrix

Consumer PCIe GPUs (such as NVIDIA GeForce RTX 50-series Blackwell) expose a single PCIe Function (`01:00.0`) with one BAR0 MMIO window, display engine, and signed GSP firmware instance; neither SR-IOV nor MIG is enabled on consumer GeForce silicon, so two kernels cannot share one physical GPU concurrently.

SideKernel unifies **1-GPU Suspend** and **2+ GPU Primary-to-Sub Fallback Swap** inside a single shared `HostDisplayHandoffGuard` component (`crates/backend-native/src/display_handoff.rs`, `#![forbid(unsafe_code)]`):

| Host Topology & User Selection | Strategy | Host Linux Display While Guest Runs | Allowed Guest Display Modes |
|---|---|---|---|
| **2+ GPUs — Secondary GPU selected** (`primary_gpu_handoff = false`, default) | None (zero DM bounce) | Stays on primary (`boot_vga=1`) GPU | Desktop (`SKFB`) or Direct |
| **2+ GPUs — Primary (`boot_vga=1`) GPU selected** (`primary_gpu_handoff = true`) with a remaining KMS-bound secondary GPU (`/drm/card*`) | `FallbackToSecondaryGpu` | **GNOME restarts automatically on the secondary GPU** (iGPU or sub-dGPU) | Direct (default) or Desktop (`SKFB`) |
| **1 GPU** (or 2+ GPUs where no remaining KMS fallback GPU exists) — Primary GPU selected (`primary_gpu_handoff = true`) | `SuspendHostDisplay` | Display manager pauses cleanly and resumes when the guest shuts down | Direct locked |

## 2. Four Independent Safety Gates

Unbinding `boot_vga == 1` requires ALL four independent gates:

1. **Profile Opt-In (`ResourceAllocation.primary_gpu_handoff`)**: Defaults to `false` (backwards-compatible `#[serde(default, alias = "single_gpu_handoff")]`). Auto-recommended ONLY on 1-GPU hosts; on 2+ GPU hosts, `recommend_allocation()` prefers a secondary GPU (zero DM bounce) while Preferences lets the user explicitly pick `<Primary GPU> (Handoff)`.
2. **Lease Gate (`ResourceLeaseManager::acquire`)**: Rejects `boot_vga=1` whenever `!primary_gpu_handoff`, and rejects `primary_gpu_handoff=true` when pointing to a secondary GPU or `None`.
3. **Daemon Opt-In (`sidekerneld --allow-primary-gpu-handoff`)**: Disabled by default (`false`, alias `--allow-single-gpu-handoff`), alongside `--allow-live-hardware`, exposed as `PrimaryGpuHandoffAllowed` / `SingleGpuHandoffAllowed` on `org.sidekernel.Manager1`.
4. **Sealed Driver Token (`PrimaryGpuPolicy::AuthorizedSingleGpu(&PrimaryGpuHandoffToken)`)**: `HostDriverUnbindGuard` refuses `boot_vga == 1` unless presented with a private-field `PrimaryGpuHandoffToken` minted exclusively by an active `HostDisplayHandoffGuard`.

## 3. Shared Teardown, `driver_override` Fence, & Strategy Branch (`R45-P0-01..04`)

1. **Step 0 — Class `0x03` Verification & Strategy Selection (Zero Mutation)**: Verify `primary_gpu_bdf` is a PCI Display Controller (class `0x03`). Select `FallbackToSecondaryGpu` strictly when another non-leased GPU has an active host KMS driver (`nvidia` / `amdgpu` / `xe` / `i915` / `nouveau`) AND `/sys/bus/pci/devices/<bdf>/drm/card*`.
2. **Step 1 — Stop Display Manager**: Stop active DM (`gdm.service` / `sddm.service` / `lightdm.service` / `greetd.service` / `ly.service`).
3. **Step 2 — Stop NVIDIA Helper Daemons**: When primary is `nvidia`, stop active `nvidia-persistenced.service` / `nvidia-powerd.service`.
4. **Step 3 — Bounded Holder Drain (5 s, Zero `kill`)**: Poll `/proc/<pid>/{fd,maps}` (normalizing `" (deleted)"`, enabled under systemd via `CAP_SYS_PTRACE`). Fail closed into LIFO rollback if any process lingers.
5. **Step 4 — Modular `(M)` VT Console & Platform Framebuffer Detach**: Unbind only `(M)` `vtcon*` (never `(S) dummy device`) and `efi-framebuffer` / `simple-framebuffer` / `vesa-framebuffer`.
6. **Step 5 — `driver_override` Fence & Primary GPU Driver Detach**:
   - Write `"sidekernel-handoff\n"` to `/sys/bus/pci/devices/<primary_bdf>/driver_override` (never `"sidekernel-pci"`, which `sidekernel.ko` overwrites on `SK_ADD_PCI` — zero C changes needed). Clearing always writes 1-byte `b"\n"` (never 0-byte `b""`).
   - NVIDIA primary: ordered `modprobe -r nvidia_drm` → `nvidia_modeset` → `nvidia_uvm` → `nvidia_peermem` → `nvidia` (never unloads `snd_hda_intel` globally; per-BDF sysfs unbind in `HostDriverUnbindGuard` handles `.1` HDMI audio).
   - Non-NVIDIA primary (`amdgpu` / `xe` / `i915` / `nouveau`): per-BDF sysfs `unbind`.
7. **Step 6 — Strategy Branch**:
   - **`SuspendHostDisplay`**: Keep DM stopped until guest exits; LIFO restore clears `driver_override` first, reloads/probes primary GPU, rebinds `(M)` `vtcon*`, and restarts DM.
   - **`FallbackToSecondaryGpu`**:
     - Homogeneous dual-NVIDIA (`nvidia` + `nvidia`): reload `nvidia` → `nvidia_uvm` → `nvidia_modeset` → `nvidia_drm` immediately; `driver_override="sidekernel-handoff"` keeps `primary_bdf` unbound while `nvidia` binds exclusively to `fallback_bdf`, then restart `nvidia-persistenced`.
     - Rebind `(M)` `vtcon*` and start `dm_unit` so **GNOME runs on `fallback_bdf` while the guest runs on `primary_bdf`**.

### Reboot Continuity, Live-Session Preservation, & Quarantine

- **Guest Reboot (`R45-P0-01`)**: `HostDisplayHandoffGuard` lives outside the reboot loop in `run_control_plane_worker()`. Right after `drop(session)` runs `SK_RELEASE` (which clears `driver_override` to `NULL`), `reassert_after_reboot()` re-writes `"sidekernel-handoff\n"` before generation `N+1`.
- **Guest Exit in Fallback Mode (`R45-P0-03`)**: Clears `driver_override`, reloads heterogeneous `nvidia` (if unloaded), and writes `primary_bdf` to `/sys/bus/pci/drivers_probe`. Only bounces `dm_unit` when `loginctl` confirms **no** active logged-in `Class=user` graphical session is running on `fallback_bdf` (idle greeter); an active user GNOME session on the secondary GPU is **never** killed.
- **Quarantine (`R45-P0-04`)**: On `SK_STOP`/`SK_RELEASE` failure, `disarm()` suppresses primary GPU reprobe/reload. In `SuspendHostDisplay`, SSH (`sshd`/`tailscaled`) stays alive; in `FallbackToSecondaryGpu`, **GNOME stays alive on the secondary GPU** while the wedged primary GPU stays fenced in `sidekernel.ko`'s 0-page IOMMU domain.

## 4. `boot_vga=1` VBIOS Option ROM (`SKOR` v1) & Systemd Packaging

- 3-tier Option ROM resolution (`--gpu-rom` → `/var/lib/sidekernel/roms/<bdf>.rom` → sysfs `rom`), failing closed before `SK_ADD_PCI`/`SK_START` if no valid X64 UEFI GOP ROM is staged.
- `packaging/systemd/sidekerneld.service` grants `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, and `ReadWritePaths=-/sys/devices -/sys/bus/pci -/sys/bus/acpi/drivers -/sys/bus/platform/drivers -/sys/class/vtconsole`.
