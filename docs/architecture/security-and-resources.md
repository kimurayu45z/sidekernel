# Security and Resource Management

Host OS stability and user data integrity are non-negotiable invariants in SideKernel.

## 1. Privilege Separation

- **`sidekernel-desktop` NEVER runs as root.** Attempting to launch it as UID 0 should warn and remain unsupported.
- All privileged operations (VFIO driver rebinding, IOMMU group claiming, CPU isolation/pinning, `swtpm` lifecycle, launching VMM workers) live exclusively inside `sidekerneld`.
- Every privileged D-Bus method on `org.sidekernel.Manager1` is gated by **polkit** actions (`packaging/polkit/org.sidekernel.policy`), allowing local active desktop sessions to authorize cleanly via GNOME's native authentication dialog without blanket root privileges.

## 2. Safe Hardware Discovery (`sidekernel-resource`)

- Read-only host inspection runs safely as an unprivileged user by parsing standard kernel virtual filesystems:
  - `/proc/cpuinfo` and `/sys/devices/system/cpu/` (logical CPUs, physical cores, topology, P-core/E-core frequencies on hybrid CPUs like Intel Core i7-12700F)
  - `/proc/meminfo` (total and available RAM)
  - `/sys/bus/pci/devices/` and `/sys/kernel/iommu_groups/` (GPU vendor/device IDs, boot VGA detection, bound driver, IOMMU group membership)
  - `/sys/block/` (physical NVMe/SATA drives, model, capacity, mounted-partition detection)
- **Auto-Detection & Recommendation Engine:**
  - Automatically identifies the primary host GPU (boot VGA / active desktop compositor GPU) and marks it **protected** so it is never auto-selected for passthrough on a dual-GPU machine.
  - Recommends secondary discrete GPUs (e.g., RTX 5070 Ti alongside RTX 3050) only when their IOMMU group contains no host-critical devices.
  - Recommends safe CPU and RAM allocations (typically 50% of logical CPUs leaving CPU 0 with Linux, and ~50% of host RAM leaving >= 8 GiB for Linux).

## 3. Non-Destructive Storage Policy

- **Existing physical Windows disks are NEVER modified without explicit user confirmation.**
- Discovery is strictly read-only (`sysfs` metadata only; no raw disk writes, no partition table probing that alters GPT/MBR).
- Mounted partitions or the host Linux root filesystem disk are automatically flagged as **ineligible** for exclusive raw disk assignment.
- For ISO installs, SideKernel defaults to creating an isolated virtual disk image inside the user's designated storage directory unless the user explicitly assigns a dedicated unmounted physical SSD/NVMe.

## 4. Exclusive Resource Leasing & Crash Recovery

Drawing directly from `multikernel/linux/kernel/multikernel/lease.c` and `iommu.c`:
- Every resource allocation (CPU set, RAM reservation, PCI IOMMU group, storage device) is tracked as an exclusive lease in `sidekerneld`.
- Allocation is atomic (all-or-nothing); any mid-startup failure rolls back every acquired lease in reverse order.
- On guest crash or forced stop, `sidekerneld` follows strict teardown order:
  1. Terminate guest CPU execution.
  2. Disable PCI bus mastering / drop VFIO DMA mappings (IOMMU blocking domain).
  3. Trigger PCI Function Level Reset (FLR) or Secondary Bus Reset.
  4. Reclaim memory and CPU reservations and optionally rebind host driver safely.

## 5. `unsafe` Rust Policy

- All crates default to `#![forbid(unsafe_code)]` unless explicitly required for FFI / low-level hardware access (`backend-kvm`, `backend-native`, or DMA-BUF FD wrappers in `display`).
- Every `unsafe` block must include a `// SAFETY:` comment documenting the exact invariants, lifetime bounds, and why safe Rust cannot express the operation.
- In Phase 1, **zero `unsafe` blocks** are used across the entire workspace.
