# ADR-006: Single-GPU Handoff Mode for Single-GPU Hosts

- **Date**: 2027-01-02
- **Status**: Accepted

## Context

SideKernel's zero-hypervisor bare-metal partitioning gives the second OS exclusive physical ownership of its assigned PCIe devices. On multi-GPU hosts (dual dGPU or iGPU + dGPU), Host Linux retains `boot_vga=1` while the second OS leases a secondary GPU.

However, workstations with a single discrete GPU and no integrated GPU (such as Intel F-series CPUs paired with a single NVIDIA RTX 5070 Ti) have no secondary display controller. Consumer GeForce GPUs do not expose SR-IOV or MIG hardware partitioning, making concurrent dual-kernel GPU sharing physically impossible.

## Decision

1. **Topology-Driven Policy Split**:
   - **2+ GPUs**: Keep strict multi-GPU mode (`boot_vga=1` unconditionally reserved for Host Linux; user chooses among passthrough-eligible secondary GPUs or Virtual Display).
   - **1 GPU (`gpus.len() == 1 && passthrough_eligible`)**: Support **Single-GPU Handoff Mode**, in which `sidekerneld` temporarily stops the host display manager (e.g. `gdm.service`), stops NVIDIA helper daemons (`nvidia-persistenced`), unbinds modular `(M)` VT consoles and boot platform framebuffers, unloads NVIDIA kernel modules (`nvidia_drm` → `nvidia`), hands the sole GPU exclusively to the second OS in `DisplayMode::Direct`, and restores host graphics cleanly upon guest exit.
2. **Defense-in-Depth Safety Gates**:
   - Require four independent approvals before unbinding `boot_vga=1`: 1-GPU inventory check, `ResourceLeaseManager` single-GPU check, daemon `--allow-single-gpu-handoff` opt-in, and a sealed `SingleGpuHandoffToken` minted only by an active `HostDisplayHandoffGuard`.
   - Hold `HostDisplayHandoffGuard` outside the worker reboot loop so guest restarts do not bounce GDM, and disarm restore strictly on partition quarantine so `nvidia` / GDM are never reloaded onto a wedged GPU (preserving SSH access).
   - Fail closed before `SK_ADD_PCI` / `SK_START` if no valid X64 UEFI GOP Option ROM is available (via `--gpu-rom`, `/var/lib/sidekernel/roms/<bdf>.rom`, or sysfs), automatically rolling back to GNOME.
3. **Desktop UX & Loop Prevention**:
   - Lock Single-GPU Handoff profiles to `DisplayMode::Direct`, disable `autostart`, suppress startup auto-launch on GDM restart, and require explicit confirmation via `AdwAlertDialog` before pausing GNOME.

## Consequences

- Single-GPU workstations can run unmodified bare-metal Windows 11 with full GPU acceleration and zero hypervisor without rebooting Host Linux, while multi-GPU hosts retain uninterrupted dual-desktop isolation with zero regression to `boot_vga=1` safety guarantees.
- `packaging/systemd/sidekerneld.service` adds `CAP_SYS_MODULE`, `CAP_SYS_PTRACE`, and `ReadWritePaths=-/sys/class/vtconsole` so ordered NVIDIA module unload/reload and cross-UID `/proc/<pid>/{fd,maps}` holder drain work cleanly under systemd sandboxing.
- If a guest BSOD leaves the sole GPU in an unresettable state, Host Linux remains reachable via `sshd` / `tailscaled`, though a host reboot is required to recover local display output.
