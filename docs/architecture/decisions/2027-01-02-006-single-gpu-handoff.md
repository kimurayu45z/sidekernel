# ADR-006: Unified Primary GPU Handoff Mode (1-GPU Suspend & 2+ GPU Fallback)

- **Date**: 2027-01-02
- **Status**: Accepted (Updated in Stage 19B)

## Context

SideKernel's zero-hypervisor bare-metal partitioning gives the second OS exclusive physical ownership of its assigned PCIe devices. Because consumer GeForce GPUs expose a single PCIe Function without SR-IOV or MIG hardware partitioning, two kernels cannot share one physical GPU concurrently.

Two real-world host configurations need Host Linux to yield its primary (`boot_vga=1`) GPU:
1. **Single-GPU workstations** (e.g. Intel F-series CPU + sole RTX 5070 Ti): no secondary GPU exists for Host Linux.
2. **Multi-GPU workstations where Linux boots on the main dGPU** (e.g. RTX 5070 Ti as `boot_vga=1` for daily Linux 3D/AI work + secondary iGPU or RTX 3050): the user wants to hand the main dGPU to Windows on demand and have Linux GNOME fall back to the secondary GPU without changing BIOS settings or rebooting.

## Decision

1. **Single Shared Handoff Component (`HostDisplayHandoffGuard`)**:
   - Unify both topologies under `ResourceAllocation.primary_gpu_handoff: bool` (`#[serde(default, alias = "single_gpu_handoff")]`) and `--allow-primary-gpu-handoff` (alias `--allow-single-gpu-handoff`).
   - At runtime, inspect host PCI class `0x03` devices to choose `PrimaryGpuHandoffStrategy`:
     - `FallbackToSecondaryGpu` when another non-leased GPU has an active host KMS driver (`nvidia` / `amdgpu` / `xe` / `i915` / `nouveau`) and `/drm/card*`.
     - `SuspendHostDisplay` otherwise (1-GPU hosts or 2+ GPU hosts without a KMS fallback GPU).
2. **`driver_override` Fencing Without Kernel C Changes**:
   - Write `"sidekernel-handoff\n"` to `/sys/bus/pci/devices/<primary_bdf>/driver_override` (clear strictly with 1-byte `b"\n"`), enabling both heterogeneous (`nvidia` + `i915`/`amdgpu`) and homogeneous dual-NVIDIA (`nvidia` + `nvidia`) fallback swaps without touching `kernel/sidekernel.ko`.
   - Re-assert `"sidekernel-handoff\n"` via `reassert_after_reboot()` after `SK_RELEASE` clears `driver_override` during guest restarts.
3. **Preserve Live User Sessions & Quarantine Safety**:
   - During fallback restore, hot-rebind `primary_bdf` via `/sys/bus/pci/drivers_probe` and only restart the display manager when `loginctl` confirms no active `Class=user` graphical session is running on the fallback GPU.
   - On partition quarantine, `disarm()` suppresses primary GPU reload/reprobe — preserving SSH in suspend mode and keeping GNOME fully usable on the fallback GPU in fallback mode.
4. **Desktop UX & Defaults**:
   - Keep secondary GPU assignment as the zero-bounce default on 2+ GPU hosts while exposing `<Primary GPU> (Handoff)` in Preferences on all hosts with a passthrough-eligible primary GPU.
   - Lock `DisplayMode::Direct` only when no fallback GPU exists; keep `autostart` disabled and prompt with `AdwAlertDialog` before bouncing the display manager.

## Consequences

- Both 1-GPU and 2+ GPU users share one audited handoff state machine (`display_handoff.rs`) with zero duplication and zero kernel module changes.
- `packaging/systemd/sidekerneld.service` includes `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, and `ReadWritePaths=-/sys/bus/pci` (for `drivers_probe`) + `-/sys/class/vtconsole`.
