# ADR-001: Pluggable Execution Backends (`MockBackend` and `NativeBackend`)

- **Date:** 2026-12-31
- **Status:** Accepted (Revised)

## Context

SideKernel's sole real execution goal is running an unmodified second OS directly on bare-metal partitioned hardware (`NativeBackend`) with **no hypervisor** (KVM and other hypervisors run guests in VMX non-root mode and cannot satisfy bare-metal workloads). At the same time, desktop UI development and CI unit testing must run completely safely without touching host hardware or kernel modules.

## Decision

Define a backend-agnostic `ExecutionBackend` trait in `sidekernel-core` with two backend crates:

1. **`sidekernel-backend-mock`:** Pure software mock backend for Phase 1 desktop development and deterministic unit tests.
2. **`sidekernel-backend-native`:** Zero-hypervisor bare-metal physical partitioning backend.

Do **not** maintain a `KvmBackend`.

## Consequences

- **Positive:** All engineering effort focuses squarely on the true bare-metal architecture without maintaining a parallel virtualization stack, while keeping UI and unit tests 100% safe and hardware-free.
- **Negative:** Real OS execution depends directly on completing the bare-metal host module, synthetic ACPI generator, and EDK II payload milestones.
