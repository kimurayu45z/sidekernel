# System Overview

SideKernel is organized as a Cargo workspace enforcing strict boundaries between presentation, control-plane state, hardware resource management, and execution engines.

## Process & Privilege Architecture

1. **`sidekernel-desktop` (Unprivileged User Process)**
   - Runs as the logged-in desktop user inside the GNOME Wayland session.
   - Never opens `/dev/kvm`, `/dev/vfio/*`, raw block devices, or sysfs driver-bind files directly.
   - Communicates exclusively through the `ExecutionController` abstraction: in-process `MockBackend` in Phase 1 / tests, or over system D-Bus (`org.sidekernel.Manager1`) to `sidekerneld` in Phases 2+.
   - Closing the GUI window does **not** have to terminate a running OS; users configure close behavior (`KeepRunningInBackground`, `Suspend`, or `PowerOff`).

2. **`sidekerneld` (Privileged System Daemon)**
   - Managed by `systemd` (`sidekerneld.service`), running with the minimum Linux capabilities required to manage VFIO/KVM/IOMMU/CPU pinning and spawning isolated worker processes.
   - Authorizes every state-mutating D-Bus request via **polkit** (`org.sidekernel.instance.control`, `org.sidekernel.hardware.assign`).
   - Owns the authoritative `InstanceState` machine, resource leases, and crash-recovery supervisor so OS instances outlive GUI restarts.

3. **`sidekernelctl` (CLI Client)**
   - Thin unprivileged client speaking the same domain/protocol types as `sidekernel-desktop` for scripting, diagnostics, and CI verification.

## Crate Dependency Graph

```text
sidekernel-desktop ──┬──> sidekernel-core
                     ├──> sidekernel-protocol
                     ├──> sidekernel-resource (read-only discovery)
                     ├──> sidekernel-display
                     ├──> sidekernel-audio
                     └──> sidekernel-backend-mock (Phase 1 dev/test)

sidekernel-daemon  ──┬──> sidekernel-core
                     ├──> sidekernel-protocol
                     ├──> sidekernel-resource
                     ├──> sidekernel-boot
                     ├──> sidekernel-display
                     ├──> sidekernel-audio
                     ├──> sidekernel-backend-mock
                     ├──> sidekernel-backend-kvm
                     └──> sidekernel-backend-native

sidekernel-cli     ──┬──> sidekernel-core
                     ├──> sidekernel-protocol
                     ├──> sidekernel-resource
                     └──> sidekernel-backend-mock
```

**Strict Dependency Rules:**
- `sidekernel-desktop` MUST NEVER depend on `sidekernel-backend-kvm` or `sidekernel-backend-native`.
- `sidekernel-core` MUST NOT contain KVM, QEMU, or VFIO-specific types.
- `sidekernel-protocol` contains only serializable D-Bus/IPC DTOs and error codes.

## Instance Lifecycle State Machine

```text
                 create / configure
  [Unconfigured] ------------------> [Stopped]
                                        |   ^
                                  start |   | shutdown complete / force stop
                                        v   |
                                   [Starting] ---> [Failed] ---> [Stopped] (reset)
                                        |
                               boot ok  |
                                        v
                   +--------------> [Running] <--------------+
                   |                    |                    |
            resume |              pause |       reboot /     |
                   v                    v       shutdown     |
               [Paused]            [Stopping] ---------------+
```

Every transition emits a typed `LifecycleEvent` (including `BootStage` progress updates for the desktop launch screen) and updates resource reservation state atomically.

## Configuration Storage

- **User Preferences (UI-level):** Stored via TOML (`$XDG_CONFIG_HOME/sidekernel/config.toml`) with GSettings schema (`org.sidekernel.Desktop`) provided under `data/schemas/` for GNOME integration.
- **OS Profiles (`OsProfile`):** Stored under `$XDG_CONFIG_HOME/sidekernel/profiles/<id>.toml` (or daemon state directory in Phase 2+), supporting multiple profiles (Windows 11, Linux distributions, Custom UEFI OS) with a single `default_profile_id` for zero-friction single-click launch.
