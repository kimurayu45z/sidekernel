# ADR-003: Privilege Separation via `sidekerneld`, D-Bus (`zbus`), and `polkit`

- **Date:** 2026-12-31
- **Status:** Accepted

## Context

Launching a secondary OS with dedicated PCI/GPU hardware, CPU pinning, and IOMMU isolation requires privileged system operations, while the GNOME desktop application renders complex untrusted UI/graphics and runs inside a regular user session. Additionally, closing the desktop window must not force-kill a running OS instance.

## Decision

Split SideKernel into an unprivileged GTK4 application (`sidekernel-desktop`) and a systemd-managed system daemon (`sidekerneld`), communicating over system D-Bus (`org.sidekernel.Manager1`) using Rust's `zbus` crate with **polkit** authorization for privileged state transitions.

## Consequences

- **Positive:** Minimizes the trusted computing base (GUI never runs as root); aligns natively with Arch Linux, systemd, and GNOME authentication UX; OS instances survive GUI exit or crash and can be re-attached seamlessly.
- **Negative:** Requires designing a clean serializable protocol (`sidekernel-protocol`) and handling daemon connection lifecycle / FD passing (DMA-BUF FDs) across process boundaries.
