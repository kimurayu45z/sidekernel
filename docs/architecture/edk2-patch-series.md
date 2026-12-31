# EDK II `edk2-stable202511` Mandatory Patch Series Specification (M7.3b.2 / M7.3c)

This document specifies the exact 8 ordered upstream patches checked into `firmware/patches/` and locked in [edk2.lock](../../firmware/edk2.lock) against pinned `edk2-stable202511` (`46548b1adac82211d8d11da12dd914f41e7aa775`), together with their verification criteria in `sidekernel-firmware-audit`.

## 1. Supply-Chain & Verification Contract

1. **Pinned Upstream Tree**: `edk2-stable202511` @ `46548b1adac82211d8d11da12dd914f41e7aa775` (verified with `git --no-optional-locks` across parent and all recursive submodules).
2. **Checked-In Overlay**: `firmware/SideKernelPkg/` (including `WorkspaceSelectionLib`, `PrivateResetSystemLib`, `PrivateTimeRuntimeDxe`, `ReadOnlyMtrrLib`, `MicrocodeLibNull`, `MmioOnlyCpuIo2Dxe`), `firmware/SideKernelPayload.dsc.in`, `firmware/policy/{modules,libraries}.toml`, and `firmware/patches/0001..0008` (all raw-byte SHA-256 digests locked in `firmware/edk2.lock`).
3. **Production Attestation (M7.3c)**:
   - Reproducible offline container (`tools/edk2-builder/Dockerfile.edk2-builder`, run with `--network=none --memory=6g --cpus=4` and zero private keys mounted) uses a 4-directory topology (`/inputs/edk2:ro`, `/inputs/firmware:ro`, `/work/stage_hash`, `/work/build_ws` with `PACKAGES_PATH=/work/build_ws:/inputs/firmware`) to compute `patched_source_tree_sha256` (`SKTREE-V1`), compile `CLANGDWARF-NOPIE` (`-flto`, `-ffile-prefix-map`, `-Wl,--build-id=none`, `--gc-sections`), emit raw `BuildReport.raw.txt` (`-Y PCD -Y LIBRARY -Y FLASH -Y DEPEX`), and package fixed-address `SideKernelPayload.elf` at `--LoadAddress 0x40000000` (1 GiB physical base).
   - **Flat Uncompressed FV Requirement**: `[FV.DXEFV]` and `[FV.BDSFV]` are flat uncompressed PI 1.10 FFS2 volumes (`FvForceRebase = FALSE`, zero outer LZMA `EFI_SECTION_GUID_DEFINED` -> `EFI_SECTION_FIRMWARE_VOLUME_IMAGE` wrapper) so `enumerate_pi_fv_ffs_members` audits every multi-section PI FFS2/FFS3 file (`DXE_DEPEX` + `PE32` + `UI`/`VERSION`, plus `PcdDxe`'s `RAW` PCD DB and `APRIORI DXE` GUID validation) byte-for-byte against each compiled `.efi` module.
   - Detached host signing (`tools/edk2-builder/sign-build-record.sh`) produces the 64-byte raw Ed25519 signature (`build-record.toml.sig`) over `"sidekernel-edk2-build-record-v1\n<sha256>\n"`.
   - `mint_production_firmware_evidence` enforces all 8 patches `"verified"` (with exact unified-diff header targets matching `edk2.lock`), `attestation.status == "verified"`, Ed25519 verification, exact `SKTREE-V1` `patched_source_tree_sha256` match, 1:1 ELF64/PI FFS2+FFS3 bijection across all 35 resolved modules, and `LC_ALL=C objdump -d -M intel` confirming zero forbidden I/O (`in`/`out`/`ins*`/`outs*`), zero HPET MMIO (`0xFED00000..=0xFED003FF`), zero forbidden platform MSRs (`0x1B`, `0x79`, `0x200..0x2FF` excl. `0x277`), and zero broadcast IPIs across all 36 x86-64 binaries.

## 2. Ordered Patch Specifications (`0001`–`0008`)

### `0001-fixed-address-elf.patch`
- **Targets**: `BaseTools/Conf/tools_def.template`, `BaseTools/Scripts/GccBase.lds`, `UefiPayloadPkg/UniversalPayloadBuild.py`
- **Change**: Add `CLANGDWARF-NOPIE` toolchain and fixed-address `ET_EXEC` packager (`--package-only`, default `--LoadAddress 0x40000000`) with zero `PT_DYNAMIC`/`PT_INTERP`/`SHT_RELA`, mandatory 56-byte `.upld_info` (`PLDH`), `.upld.uefi_fv`, and `.upld.bds_fv`. Enforce W^X separation by moving `.rodata` + `AutoGen` GUIDs out of `.text` in both `SideKernelFixedExec.lds` (dedicated `R` `PT_LOAD`) and `BaseTools/Scripts/GccBase.lds` (into `.data` for PE32+ `.efi` drivers).
- **Gate**: `validate_universal_payload_elf_structure` enforces `ET_EXEC`, disjoint identity-mapped `PT_LOAD`, `.upld_info`, `.upld.bds_fv`, and exact `PT_LOAD`/`SHF_EXECINSTR` file-byte correspondence.

### `0002-hob-workspace.patch`
- **Targets**: `UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.c`, `UefiPayloadPkg/UefiPayloadEntry/UniversalPayloadEntry.inf`
- **Change**: Consume `gSideKernelOccupiedRangesHobGuid` (`SKOC`) via `SideKernelPkg/Library/WorkspaceSelectionLib` (`SkSelectWorkspaceFromHobBytes`) and fail closed (`CpuDeadLoop()`) on any workspace error (including missing `SKOC` HOB), missing `gUniversalPayloadExtraDataGuid`, or `BuildHobs`/`UniversalLoadDxeCore` failure without relying on `ASSERT_EFI_ERROR` under `BaseDebugLibNull`.
- **Gate**: Host C parity test `firmware/SideKernelPkg/Test/test_workspace_parity.c` + Rust `crates/payload` decoder tests.

### `0003-remove-legacy-pic.patch`
- **Targets**: `UefiPayloadPkg/UefiPayloadEntry/X64/DxeLoadFunc.c`
- **Change**: Remove `IoWrite8(0x21, 0xFF)` and `IoWrite8(0xA1, 0xFF)` legacy 8259A PIC masking writes that would clobber the host Linux PIC mask.
- **Gate**: `audit_x86_disassembly` forbids all I/O to ports `0x20`, `0x21`, `0xA0`, `0xA1` (`AuditCategory::LegacyPicIo`).

### `0004-scoped-mp-init.patch`
- **Targets**: `UefiCpuPkg/CpuDxe/CpuDxe.c`, `UefiCpuPkg/Library/BaseXApicX2ApicLib/BaseXApicX2ApicLib.c`, `UefiCpuPkg/Library/MpInitLib/MpLib.c`, `UefiCpuPkg/Library/MpInitLib/X64/AmdSev.nasm`
- **Change**: Eliminate broadcast `INIT-SIPI-SIPI` (`Destination Shorthand = 0b10 / 0b11`) AP discovery; enumerate APs from MADT with directed physical IPIs; guard `CpuDxe` `InitInterruptDescriptorTable()` against hardware-reset `IDTR { Base = 0, Limit = 0xFFFF }` so `CpuDxe` always allocates a partition-private IDT and never reads or overwrites host Linux physical page 0; disable `SetApicMode`/`SetLocalApicBaseAddress`/`SwitchBSPWorker` `IA32_APIC_BASE (0x1B)` writes; replace AMD SEV-ES GHCB (`0xC0010130`)/`vmgexit` routines with bare-metal stubs while preserving `SwitchToRealProc`; dispatch only the 7 core-local x2APIC MSRs (`0x80B`, `0x80F`, `0x832`, `0x835`, `0x836`, `0x838`, `0x83E`) with compile-time constant `ECX`; enforce `NO_SHORTHAND` (`andl $0xfff3ffff, %eax`) immediately before `wrmsr 0x830` in `SendIpi`.
- **Gate**: `PcdFirstTimeWakeUpAPsBySipi = FALSE` + `audit_x86_disassembly` basic-block tracking (`push <imm>; pop rcx`, `rdmsr`-preserving `ecx`, and hardware-masked `0x830`) + Stage 2 QEMU TCG 3-CPU multikernel verification.

### `0005-local-timers.patch`
- **Targets**: `UefiCpuPkg/Library/CpuTimerLib/CpuTimerLib.c`, `UefiPayloadPkg/UefiPayloadPkg.dsc`, `UefiPayloadPkg/UefiPayloadPkg.fdf`
- **Change**: Bind `TimerLib` to `UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf`, check `CPUID.00H:EAX` (`MaxLeaf >= 0x15`) before querying CPUID leaf `0x15`, and add CPUID leaf `0x16` / nominal `PcdCpuCoreCrystalClockFrequency * 100` fallback when leaf `0x15` is unavailable or returns zero (preventing 0 Hz `CheckTimeout` deadlock in `MpInitLib` on AMD, pre-Skylake Intel, and TCG), include `OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf`, and exclude HPET, ACPI PM Timer, 8254 PIT (`0x40..0x43`), and legacy RTC timer paths.
- **Gate**: Level C library/module policy + `PcdFSBClock` / `PcdCpuCoreCrystalClockFrequency` validation + `audit_x86_disassembly` (`AuditCategory::HpetAccess` / `ForbiddenLegacyIo`).

### `0006-scoped-pci.patch`
- **Targets**: `MdePkg/Library/PciSegmentLibSegmentInfo/PciSegmentLibCommon.c`, `UefiPayloadPkg/BlSupportDxe/BlSupportDxe.c`, `UefiPayloadPkg/Library/PciHostBridgeLib/PciHostBridgeLib.c`, `UefiPayloadPkg/Library/PciHostBridgeLib/PciHostBridgeSupport.c`, `UefiPayloadPkg/Library/PciSegmentInfoLibAcpiBoardInfo/PciSegmentInfoLibAcpiBoardInfo.c`, `UefiPayloadPkg/UefiPayloadEntry/AcpiTable.c`
- **Change**: Disable legacy `0xCF8`/`0xCFC` fallback scanning, preserve disjoint PCIe bus intervals per segment from `SKPR` / MCFG, and prevent single-base ECAM widening across unowned host buses.
- **Gate**: `PcdPciDisableBusEnumeration = TRUE`, `PcdPcieResizableBarSupport = FALSE`, `PcdSrIovSupport = FALSE`, and zero `0xCF8`/`0xCFC..0xCFF` port I/O in disassembly (`AuditCategory::UnscopedPci`).

### `0007-private-runtime.patch`
- **Targets**: `UefiPayloadPkg/UefiPayloadPkg.dsc`, `UefiPayloadPkg/UefiPayloadPkg.fdf`
- **Change**: Replace `ResetSystemLib` with `SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf`, replace `PcatRealTimeClockRuntimeDxe` with `SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf` (`[Depex] gEfiRuntimeArchProtocolGuid` so `gBS->CalculateCrc32` is registered by `RuntimeDxe` first), and enable `PcdEmuVariableNvModeEnable = TRUE` (zero host SPI flash / CMOS `0x70`/`0x71` / `0xCF9` access).
- **Gate**: Mandatory 7-class Level C policy + host ASan/UBSan C tests (`test_clock_runtime.c` 12/12, `test_reset_lib.c` 6/6) + zero `0x70`/`0x71`/`0xCF9` I/O + Stage 2 live `SKCK` v2 `GetTime` verification.

### `0008-remove-shared-platform-io.patch`
- **Targets**: `UefiPayloadPkg/UefiPayloadPkg.dsc`, `UefiPayloadPkg/UefiPayloadPkg.fdf`
- **Change**: Bind `DebugLib` -> `BaseDebugLibNull`, `SerialPortLib` -> `BaseSerialPortLibNull`, `MtrrLib` -> `SideKernelPkg/Library/ReadOnlyMtrrLib`, `MicrocodeLib` -> `SideKernelPkg/Library/MicrocodeLibNull`; include `SideKernelPkg/MmioOnlyCpuIo2Dxe`, `CapsuleRuntimeDxe` (backed by `DxeCapsuleLibNull` for zero I/O, satisfying `CoreAllEfiServicesAvailable()`'s mandatory `gEfiCapsuleArchProtocolGuid`), `HiiDatabaseDxe`, and `EnglishDxe` for complete 35-module DXE/UEFI/BDS/FAT32 runtime dispatch; include `BDSFV` in `[FD.UefiPayload]`; exclude SIO, PS/2 (`0x60`/`0x64`), COM UART (`0x3F8`/`0x2F8`), Option ROM execution, microcode updates (`PcdCpuMicrocodePatchAddress = 0`, `PcdCpuMicrocodePatchRegionSize = 0`), and global MTRR mutation.
- **Gate**: Mandatory 7-class Level C policy + 14-PCD policy + 36-binary disassembly audit (0 errors, 0 manual reviews).

## 3. Stage 2 Dynamic Boot Verification (Unprivileged Offline Docker + QEMU TCG)

The real Stage 1 ELF (`SideKernelPayload.elf` @ `0x40000000`) and real `stage_partition_artifacts` (`crates/backend-native/examples/stage_qemu_boot.rs`) are verified dynamically inside an unprivileged offline Docker container (`tools/stage2-qemu-harness/Dockerfile.stage2-qemu`, `--network=none --memory=4g --cpus=4`, zero `/dev/kvm`, pure software QEMU TCG `-machine q35,accel=tcg -smp 3 -m 3G`):

- **CPU 0 (Host Linux Sentinel)**: Parks in `cli; hlt` after directed INIT-SIPI-SIPI to APIC ID 1; verified `sentinel=b"HOST"` & `undisturbed=1` after full partition lifecycle.
- **CPUs 1–2 (Partition BSP + AP)**: Boot `SideKernelPayload.elf` -> `UniversalPayloadEntry` -> `SKOC` workspace -> `DxeCore` -> all 35 DXE/UEFI/BDS modules -> isolated Bus 1 NVMe `01:00.0` (64 MiB GPT+FAT32 ESP) -> `\EFI\BOOT\BOOTX64.EFI` verification oracle (`tools/stage2-qemu-harness/boot_oracle.c`).
- **Verified Live Assertions (`AllPassed = 1`, `triple_fault = False`)**:
  1. `EFI_MP_SERVICES_PROTOCOL.GetNumberOfProcessors()` = `(2, 2)` via MADT-scoped directed INIT-SIPI-SIPI.
  2. `gRT->GetTime()` = `EFI_SUCCESS` (`2026-12-31 12:34:59 UTC`) serviced live over `SKCK` v2 shared pages (`ClockAuthority` seqlock responder, zero CMOS I/O).
  3. `gRT->SetVariable` / `GetVariable` EMU NV round-trip = `EFI_SUCCESS` (`0x534B3256`).
  4. `EFI_CPU_IO2_PROTOCOL->Io.Read(0x21)` = `EFI_UNSUPPORTED` (`0x8000000000000003`, fail-closed `MmioOnlyCpuIo2Dxe`).
  5. `gRT->ResetSystem(EfiResetShutdown)` parks cleanly in `PrivateResetSystemLib` (`cli; hlt`, zero host reset I/O).

## 4. Stage 3 OS-Handoff & Post-`ExitBootServices` Verification (Offline Docker + QEMU TCG)

Stage 3 (`tools/stage3-qemu-harness/`, run strictly with `--network=none --memory=4g --cpus=4`, zero `/dev/kvm`) extends Stage 2 across the full OS-kernel handoff boundary required by Windows 11 (`winload.efi` / `ntoskrnl.exe`) and Linux `efistub`:

- **Stage 3A (Pre-Enabled Hardware `x2APIC` Mode Boot, `shim64_stage3.S -DSTAGE3_X2APIC=1`)**:
  - Host CPU 0 pre-enables `IA32_APIC_BASE.EXTD = 1` on CPUs 0, 1, and 2 (`0xfee00d00`, `0xfee00c00`, `0xfee00c00`) and wakes Partition BSP (CPU 1) strictly via directed x2APIC `MSR 0x830`.
  - Exercises every Patch `0004` constant-`ECX` x2APIC `wrmsr` (`0x80B`, `0x80F`, `0x832..0x83E`) and hardware-masked `0x830` (`andl $0xfff3ffff, %eax`). Both CPU 1 and CPU 2 (verified via `EFI_MP_SERVICES_PROTOCOL.StartupThisAP`) remain in x2APIC mode (`0xfee00c00`) with Host CPU 0 undisturbed (`sentinel=b"HOST"`, `undisturbed=1`, `cpu1_entered=1`).
- **Stage 3B (`GetMemoryMap` -> `ExitBootServices` -> Non-Identity `SetVirtualAddressMap` Torture, `stage3_runtime_oracle.c`)**:
  - Verified in **both** xAPIC and x2APIC modes: asserts exact EFI memory map descriptors (`0x7F10_2000..0x7F10_3FFF` = `EfiRuntimeServicesData | EFI_MEMORY_RUNTIME`, `0x7F10_0000..0x7F10_1FFF` = `EfiACPIMemoryNVS` without `EFI_MEMORY_RUNTIME`, `0x7F00_0000..0x7F07_FFFF` = `EfiACPIReclaimMemory`), calls `ExitBootServices()` (`EFI_SUCCESS`), calls `SetVirtualAddressMap()` shifting all runtime descriptors by `+0x0000_0080_0000_0000`, builds fresh 4-level page tables that **unmap all 514 `EFI_MEMORY_RUNTIME` 4 KiB physical pages from `PML4[0]`** (so any unconverted physical pointer immediately `#PF` traps), switches `CR3`, and passes virtualized `gRT_virt->GetTime()` (`2026`), `gRT_virt->SetTime(2027-01-01 00:15:30 UTC)` -> `gRT_virt->GetTime()` (`2027-01-01 00:15`), `gRT_virt->GetVariable()` (pre-EBS `0x534B3256`), `gRT_virt->SetVariable()` / `GetVariable()` (post-EBS NV `0x534B3356`), and `gRT_virt->ResetSystem(EfiResetShutdown)` with zero `#PF`/`#GP` faults.
- **Stage 3C (Intel ACPICA `iasl`/`acpiexec` + Unmodified Debian Linux 6.12 `vmlinuz` EFI-Stub Boot)**:
  - **ACPICA `iasl` + `acpiexec`**: Verifies RSDP/XSDT/FACP/APIC/MCFG/DSDT checksums, disassembles `sidekernel-acpi` DSDT with zero errors, and evaluates `\_SB.TAD0._GCP` (`0x0C`), `\_SB.PC00._CRS` (44-byte Bus 1 + MMIO `0xD000_0000..0xD1FF_FFFF`), and `\_SB.PC00._OSC` (`STS0=0x10` masked, `CTL0=0x15` granted) with zero AML exceptions or leaks.
  - **Unmodified Debian `linux-image-cloud-amd64` (6.12.123) Boot**: Chainloaded from isolated PCIe Bus 1 NVMe FAT32 ESP (`stage3c_linux_launcher.c`), traverses `SideKernelPayload.elf` -> `ExitBootServices` -> `SetVirtualAddressMap` -> `sidekernel-acpi` -> PCIe `0000:01:00.0` (`nvme0n1p1`) -> BusyBox `/init` -> live `efivarfs.ko` UEFI runtime variable write/read (`SK3C`) -> `acpi_tad.ko` `_GCP` evaluation -> `reboot: Power down` (`PrivateResetSystemLib`) while Host CPU 0 stays 100% undisturbed.
  - **Empirical Linux vs. Windows OS-Kernel Notes Observed in Stage 3C**:
    - Unmodified Linux 6.12 `arch/x86/kernel/cpu/topology.c` checks `MSR_IA32_APICBASE.BSP` (bit 8, hardware-pinned to CPU 0) and applies its kdump 1-CPU clamp (`Assuming crash kernel. Limiting to one CPU`); Windows 11 HAL does not impose this kdump clamp and enumerates all MADT CPUs (matching Stage 3A/3B `MpInitLib` 2/2 SMP on APIC IDs 1 & 2).
    - Upstream Linux `drivers/acpi/acpi_tad.c` requires `_GCP` bit 0 (`ACPI_TAD_AC_WAKE`), rejecting real-time-only `_GCP = 0x0C` (`Unsupported capabilities`) while Windows `acpitime.sys` consumes `_GCP = 0x0C` (`_GRT`/`_SRT`) directly.
