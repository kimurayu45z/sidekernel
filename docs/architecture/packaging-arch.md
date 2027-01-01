# Arch Linux Packaging & Bare-Metal Preflight Workflow

This document defines SideKernel's Arch Linux split-package layout (`packaging/arch/PKGBUILD`),
system service integration (`systemd` / D-Bus / `polkit`), and read-only host preflight workflow
(`sidekernelctl bare-metal-plan`).

## Split Packages (`packaging/arch/PKGBUILD`)

| Package | Contents | Notes |
|---|---|---|
| `sidekernel` | `sidekernel-desktop`, `sidekerneld`, `sidekernelctl`, `.desktop`, SVG icon, GSettings schema, `sidekerneld.service`, `/etc/sidekernel/sidekerneld.conf`, D-Bus system policy, `polkit` policy | Live hardware execution defaults to **disabled** (`SIDEKERNEL_EXTRA_ARGS=""`) until operator opt-in. |
| `sidekernel-dkms` | `/usr/src/sidekernel-<pkgver>/{Kbuild,Makefile,dkms.conf,include/,*.c,*.h,*.S}` + `sidekernel.conf.example` | Builds `sidekernel.ko` via DKMS on kernel upgrades. Does **not** auto-load `sidekernel.ko` on install. |
| `sidekernel-firmware` | `/usr/share/sidekernel/firmware/{SideKernelPayload.elf,SideKernelPayload-0x40000000.elf,SideKernelPayload-0x20000000.elf,SideKernelPayload-0x10000000.elf,edk2.lock}` | Multi-slot audited hermetic EDK II `ET_EXEC` bundle (`tools/edk2-builder/`) covering high-TOLUD desktops/QEMU (`0x40000000`), ReBAR LGA1700/AM5 (`0x20000000`), and compact laptops (`0x10000000`). `sidekerneld` and `sidekernelctl bare-metal-plan` select the matching slot automatically from the host E820 / `ram_pools` layout. |

## System Bus & Hardening Boundaries

- **D-Bus policy & activation (`packaging/dbus/org.sidekernel.Manager1.{conf,service}`)**:
  - `root` owns `org.sidekernel.Manager1`, activated on demand by `dbus-broker` via `org.sidekernel.Manager1.service`.
  - `org.sidekernel.Manager1.conf` (`group="wheel"`) is the active D-Bus enforcement gate for lifecycle control (`StartProfileToml`, `StopProfile`, `RebootProfile`), while `packaging/polkit/org.sidekernel.policy` installs the reserved polkit action definitions.
  - Other local accounts are limited to read-only readiness/status queries.
- **`systemd` unit (`packaging/systemd/sidekerneld.service`)**:
  - Runs with `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=true`, `NoNewPrivileges=true`,
    `DevicePolicy=closed` (`DeviceAllow=char-misc rw`, `/dev/sidekernel rw`, `/dev/mem rw`), and minimal
    capabilities (`CAP_SYS_ADMIN CAP_SYS_RAWIO CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH`).
  - `ReadWritePaths` grants optional scoped write access to sysfs PCI/ACPI/platform driver `bind`/`unbind`
    and `/sys/devices` paths (while `StateDirectory=sidekernel` manages `/var/lib/sidekernel`).

## Read-Only Host Preflight (`sidekernelctl bare-metal-plan`)

Before enabling bare-metal partitioning on a workstation, run the strictly read-only planner:

```bash
sudo sidekernelctl bare-metal-plan --ram-gib 16
```

`bare-metal-plan` inspects `/sys/firmware/memmap`, `/proc/cmdline`, `/sys/kernel/iommu_groups`, GPUs,
unmounted storage, TPM 2.0, `/usr/share/sidekernel/firmware`, and `/dev/sidekernel`, then outputs:

1. A pass/todo readiness checklist.
2. Exact, pairwise-disjoint E820-backed `memmap=` kernel command-line parameters (both `systemd-boot`
   literal `$` syntax and GRUB2 `\$` escaping reminder) preserving host `ZONE_DMA` (`>= 7 MiB`) and at
   least 4 GiB of host RAM.
3. Exact `/etc/modprobe.d/sidekernel.conf` `options sidekernel ram_pools="..." dry_run=0` configuration.
