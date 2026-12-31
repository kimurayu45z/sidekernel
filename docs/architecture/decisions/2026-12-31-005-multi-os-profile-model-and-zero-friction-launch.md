# ADR-005: Installed-OS Selection with Heuristic OS Detection & Zero-Friction Launch

- **Date:** 2026-12-31
- **Status:** Accepted (Revised)

## Context

SideKernel must not lock users into hardcoded OS presets (such as a fixed "Windows 11 / Linux / Custom" picker), while still providing a rich, native GNOME visual experience and single-click daily launching.

## Decision

1. **No OS Presets:** Setup and OS switching operate strictly on the user's **installed OS entries** (`OsProfile`) created from either an installation ISO or an existing disk installation.
2. **Automatic Heuristic Detection (`DetectedOs`):** SideKernel inspects the chosen ISO filename, disk label, or EFI layout to classify the OS family (`Windows`, `Linux`, `Bsd`, `Unknown`) purely to display a richer icon and smarter hardware defaults (such as TPM 2.0 preference for Windows).
3. **Zero-Friction Default Launch:** Once at least one installed OS exists, opening SideKernel immediately launches the default installed OS; switching between installed OSes or adding another OS is available from the header bar switcher.

## Consequences

- **Positive:** Clean, honest UI representing actual installed systems with zero vendor lock-in and rich visual polish.
- **Negative:** Accurate detection on raw physical disks requires careful read-only GPT/EFI inspection in later phases.
