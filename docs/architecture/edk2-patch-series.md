# EDK II `edk2-stable202511` Mandatory Patch Series Specification (M7.3b.2 / M7.3c)

This document specifies the exact 8 ordered upstream patches checked into `firmware/patches/` and locked in [edk2.lock](../../firmware/edk2.lock) against pinned `edk2-stable202511` (`46548b1adac82211d8d11da12dd914f41e7aa775`), together with their verification criteria in `sidekernel-firmware-audit`.

## 1. Supply-Chain & Verification Contract

1. **Pinned Upstream Tree**: `edk2-stable202511` @ `46548b1adac82211d8d11da12dd914f41e7aa775` (verified with `git --no-optional-locks` across parent and all recursive submodules).
2. **Checked-In Overlay**: `firmware/SideKernelPkg/` (including `WorkspaceSelectionLib`, `PrivateResetSystemLib`, `PrivateTimeRuntimeDxe`, `ReadOnlyMtrrLib`, `MicrocodeLibNull`, `MmioOnlyCpuIo2Dxe`, `Tcg2PhysicalPresenceLibNull`, `Tpm2StartupLib`), `firmware/SideKernelPayload.dsc.in`, `firmware/policy/{modules,libraries}.toml`, and `firmware/patches/0001..0008` (all raw-byte SHA-256 digests locked in `firmware/edk2.lock`).
3. **Production Attestation (M7.3c)**:
   - Reproducible offline container (`tools/edk2-builder/Dockerfile.edk2-builder`, run with `--network=none --memory=6g --cpus=4` and zero private keys mounted) uses a 4-directory topology (`/inputs/edk2:ro`, `/inputs/firmware:ro`, `/work/stage_hash`, `/work/build_ws` with `PACKAGES_PATH=/work/build_ws:/inputs/firmware`) to compute `patched_source_tree_sha256` (`SKTREE-V1`), compile `CLANGDWARF-NOPIE` (`-flto`, `-ffile-prefix-map`, `-Wl,--build-id=none`, `--gc-sections`), emit raw `BuildReport.raw.txt` (`-Y PCD -Y LIBRARY -Y FLASH -Y DEPEX`), and package fixed-address `SideKernelPayload.elf` at `--LoadAddress 0x40000000` (1 GiB physical base).
   - **Flat Uncompressed FV Requirement**: `[FV.DXEFV]` and `[FV.BDSFV]` are flat uncompressed PI 1.10 FFS2 volumes (`FvForceRebase = FALSE`, zero outer LZMA `EFI_SECTION_GUID_DEFINED` -> `EFI_SECTION_FIRMWARE_VOLUME_IMAGE` wrapper) so `enumerate_pi_fv_ffs_members` audits every multi-section PI FFS2/FFS3 file (`DXE_DEPEX` + `PE32` + `UI`/`VERSION`, plus `PcdDxe`'s `RAW` PCD DB and `APRIORI DXE` GUID validation) byte-for-byte against each compiled `.efi` module.
   - Detached host signing (`tools/edk2-builder/sign-build-record.sh`) produces the 64-byte raw Ed25519 signature (`build-record.toml.sig`) over `"sidekernel-edk2-build-record-v1\n<sha256>\n"`.
   - `mint_production_firmware_evidence` enforces all 8 patches `"verified"` (with exact unified-diff header targets matching `edk2.lock`), `attestation.status == "verified"`, Ed25519 verification, exact `SKTREE-V1` `patched_source_tree_sha256` match, 1:1 ELF64/PI FFS2+FFS3 bijection across all 36 resolved modules, and `LC_ALL=C objdump -d -M intel` confirming zero forbidden I/O (`in`/`out`/`ins*`/`outs*`), zero HPET MMIO (`0xFED00000..=0xFED003FF`), zero forbidden platform MSRs (`0x1B`, `0x79`, `0x200..0x2FF` excl. `0x277`), and zero broadcast IPIs across all 37 x86-64 binaries.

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
- **Targets**: `MdePkg/Library/PciSegmentLibSegmentInfo/BasePciSegmentLib.c`, `MdePkg/Library/PciSegmentLibSegmentInfo/DxeRuntimePciSegmentLib.c`, `MdePkg/Library/PciSegmentLibSegmentInfo/PciSegmentLibCommon.c`, `MdePkg/Library/PciSegmentLibSegmentInfo/PciSegmentLibCommon.h`, `UefiPayloadPkg/BlSupportDxe/BlSupportDxe.c`, `UefiPayloadPkg/Library/PciHostBridgeLib/PciHostBridgeLib.c`, `UefiPayloadPkg/Library/PciHostBridgeLib/PciHostBridgeSupport.c`, `UefiPayloadPkg/Library/PciSegmentInfoLibAcpiBoardInfo/PciSegmentInfoLibAcpiBoardInfo.c`, `UefiPayloadPkg/UefiPayloadEntry/AcpiTable.c`
- **Change**: Disable legacy `0xCF8`/`0xCFC` fallback scanning, preserve disjoint PCIe bus intervals per segment from `SKPR` / MCFG, prevent single-base ECAM widening across unowned host buses, match `UplSegmentInfo->SegmentInfo[0..Count)` strictly by `SegmentNumber`, and replace `PciSegmentLibGetEcamAddress` with fail-closed `PciSegmentLibTryGetEcamAddress` (`R21-P1-01`) so unowned `(Segment, Bus)` probes under `BaseDebugLibNull` never perform OOB `SegmentInfo` reads or touch ECAM MMIO (returning all-ones on reads and no-oping on writes).
- **Gate**: `PcdPciDisableBusEnumeration = TRUE`, `PcdPcieResizableBarSupport = FALSE`, `PcdSrIovSupport = FALSE`, and zero `0xCF8`/`0xCFC..0xCFF` port I/O in disassembly (`AuditCategory::UnscopedPci`).

### `0007-private-runtime.patch`
- **Targets**: `UefiPayloadPkg/UefiPayloadPkg.dsc`, `UefiPayloadPkg/UefiPayloadPkg.fdf`
- **Change**: Replace `ResetSystemLib` with `SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf` (`DXE_RUNTIME_DRIVER` constructor discovering unique `gSideKernelResetHobGuid` `"SKRH"` v1 HOB and converting `mResetMailbox` via `EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE` `EfiConvertPointer`), replace `PcatRealTimeClockRuntimeDxe` with `SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf` (`[Depex] gEfiRuntimeArchProtocolGuid` so `gBS->CalculateCrc32` is registered by `RuntimeDxe` first), and enable `PcdEmuVariableNvModeEnable = TRUE` (zero host SPI flash / CMOS `0x70`/`0x71` / `0xCF9` access).
- **Gate**: Mandatory 7-class Level C policy + host ASan/UBSan C tests (`test_clock_runtime.c` 12/12, `test_reset_lib.c` 8/8) + zero `0x70`/`0x71`/`0xCF9` I/O + Stage 2/3/4 live `SKCK` v2 & `SKRS` v1 verification.

### `0008-remove-shared-platform-io.patch`
- **Targets**: `CryptoPkg/Library/OpensslLib/OpensslLib.inf`, `UefiPayloadPkg/UefiPayloadPkg.dsc`, `UefiPayloadPkg/UefiPayloadPkg.fdf`
- **Change**: Bind `DebugLib` -> `BaseDebugLibNull`, `SerialPortLib` -> `BaseSerialPortLibNull`, `MtrrLib` -> `SideKernelPkg/Library/ReadOnlyMtrrLib`, `MicrocodeLib` -> `SideKernelPkg/Library/MicrocodeLibNull`; include `SideKernelPkg/MmioOnlyCpuIo2Dxe`, `CapsuleRuntimeDxe` (backed by `DxeCapsuleLibNull`), `HiiDatabaseDxe`, and `EnglishDxe`; enable **SMI-free UEFI Secure Boot** (`DEFINE SECURE_BOOT_ENABLE = TRUE`, `AuthVariableLib` + `RuntimeCryptLib` + `OpensslLib` over 256 KiB RAM-backed `PcdEmuVariableNvModeEnable = TRUE`, `DxeImageVerificationLib` + `DxeTpm2MeasureBootLib` in `SecurityStubDxe`, `SecureBootConfigDxe` UI excluded); include **CRB-only TPM 2.0 Measured Boot** (`SecurityPkg/Tcg/Tcg2Dxe/Tcg2Dxe.inf` with `SideKernelPkg/Library/Tpm2StartupLib`, `SideKernelPkg/Library/Tcg2PhysicalPresenceLibNull`, `HashInstanceLibSha256`, `HashInstanceLibSha384`, `DxeTpmMeasurementLib`, `PcdTpmBaseAddress = 0xFED40000`, `PcdTpmInstanceGuid = gEfiTpmDeviceInstanceTpm20DtpmGuid`); include `BDSFV` in `[FD.UefiPayload]`; exclude SIO, PS/2 (`0x60`/`0x64`), COM UART (`0x3F8`/`0x2F8`), Option ROM execution, microcode updates, and global MTRR mutation.
- **Gate**: Mandatory 7-class Level C policy + 14-PCD policy + 37-binary disassembly audit (0 errors, 0 manual reviews).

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
    - Unmodified Linux 6.12 `arch/x86/kernel/cpu/topology.c` checks `MSR_IA32_APICBASE.BSP` (bit 8, read-only `0` on non-CPU0 vCPUs in QEMU TCG; software R/W per core per Intel SDM Vol. 3A §10.4.4 on bare-metal Intel CPUs) and applies its kdump 1-CPU clamp when bit 8 is `0`; Windows 11 HAL does not impose this kdump clamp and enumerates all MADT CPUs (matching Stage 3A/3B `MpInitLib` 2/2 SMP on APIC IDs 1 & 2).
    - Upstream Linux `drivers/acpi/acpi_tad.c` requires `_GCP` bit 0 (`ACPI_TAD_AC_WAKE`), rejecting real-time-only `_GCP = 0x0C` (`Unsupported capabilities`) while Windows `acpitime.sys` consumes `_GCP = 0x0C` (`_GRT`/`_SRT`) directly.

## 5. Stage 4 Windows 11 Peripherals, Runtime `"SKRS"` Reset Mailbox & Signing Ceremony

Stage 4 (`tools/stage4-qemu-harness/` + `tools/edk2-builder/rehearse-signing-ceremony.sh`, 100% offline with zero `/dev/kvm`, zero `/dev/tpm*`, zero host kernel risk) closes the remaining Windows 11 boot peripheral and supply-chain gates:

- **Stage 4A (Zero-Warning ACPI & Handoff Hardening)**:
  - Omitted empty `Name(_PRT, Package(){})` on MSI/MSI-X-only PCIe root bridges in `crates/acpi/src/aml.rs` (per ACPI 6.4 §6.2.13), eliminating all `ACPI Warning` lines in unmodified Linux 6.12 `dmesg` (`ZERO_ACPI_WARNINGS: PASS`).
  - Added core-local `IA32_APIC_BASE.BSP` write+readback to `shim64_stage3.S` (recording bare-metal save/set/restore contract for Partition BSP authenticity) and closed `R20-P2-01` (`OP_SET_TIME` handling in `run-stage3c-in-container.sh`).
- **Stage 4B (Windows 11 Mandatory Peripherals in QEMU Q35 TCG, `tools/stage4-qemu-harness/`)**:
  - Multi-root 3-bridge Q35 topology: `rp0` -> Bus 1 NVMe (`01:00.0`), `rp1` -> Bus 2 `bochs-display` (`02:00.0`, `1024x768x32` linear FB @ `0xD200_0000`, zero legacy VGA I/O), `rp2` -> Bus 3 `qemu-xhci` (`03:00.0` + `usb-kbd`), plus unprivileged userspace `swtpm` TPM 2.0 CRB (`0xFED4_0000`, `ACPI TPM2` + `MSFT0101`) and `SKFB` (`SKRN0001`).
  - Caught & fixed a real multi-root same-segment out-of-bounds read in `encode_pci_segment_info_payload` (`crates/payload/src/hob.rs`) and `PciSegmentInfoLibAcpiBoardInfo.c` (`Patch 0006`) that `#GP` faulted in `PciHostBridgeDxe` when `>= 2` root bridges shared Segment 0.
  - Live Stage 4B oracle (`stage4_win11_oracle.c`) passes `EFI_GRAPHICS_OUTPUT_PROTOCOL` (`1024x768`, `0xD200_0000`, `Blt` pixel readback `0x00112233`), `XhciDxe`/`UsbBusDxe` (`EFI_USB_IO_PROTOCOL` on Bus 3), `ACPI TPM2` (`ControlArea=0xFED4_0040`, `StartMethod=7`) + live `swtpm` CRB (`INTF_ID=0x25811`, `LOC_STATE=0x83`), post-EBS 515-page physical unmap `SetVirtualAddressMap`, and Host CPU 0 undisturbed.
- **Stage 4C (Runtime `"SKRS"` v1 Reset Mailbox Wiring)**:
  - Added `PrivateMemoryLayout::reset_mailbox_phys`, `gSideKernelResetHobGuid` (`"SKRH"` v1), and `PrivateResetSystemLibConstructor` + `EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE` `EfiConvertPointer` in `SideKernelPkg/Library/PrivateResetSystemLib`.
  - Dynamically verified in Stage 3A/3B (both xAPIC and x2APIC, 515 physical runtime pages unmapped), Stage 3C (unmodified Linux 6.12 `poweroff -f`), and Stage 4B: `ResetSystem(EfiResetShutdown)` publishes the exact 32-byte `"SKRS"` v1 record (`Magic="SKRS"`, `Version=1`, `Epoch=1`, `ReasonCode=3`, `RequestId=1`, `PublishedId=1`, `HostState=0`) through virtual memory with zero `#PF`.
- **Stage 4D (Offline Ed25519 Detached-Signature Ceremony Rehearsal)**:
  - `tools/edk2-builder/rehearse-signing-ceremony.sh` exercises `sign-build-record.sh` -> raw 64-byte `.sig` -> `mint_production_firmware_evidence` (`ProductionVerified`) + independent `openssl pkeyutl -verify` + 1-bit tamper rejection inside scratch without modifying `firmware/edk2.lock`.

## 6. Stage 5 Hardening, SMI-Free Secure Boot + `Tcg2Dxe`, & Host Control-Plane Integration

Stage 5 completes the full Windows 11 security-gate closure and host control-plane shared-memory loop (100% offline with zero `/dev/kvm`, zero `/dev/tpm*`, zero host kernel risk):

- **Stage 5A (Round 21 P1 + P2 Closure)**:
  - `R21-P1-01`: Replaced `PciSegmentLibGetEcamAddress` with fail-closed `PciSegmentLibTryGetEcamAddress` across `MdePkg/Library/PciSegmentLibSegmentInfo/{PciSegmentLibCommon.{c,h},BasePciSegmentLib.c,DxeRuntimePciSegmentLib.c}` (Patch `0006`), preventing OOB `SegmentInfo` reads or unowned-bus ECAM MMIO under `BaseDebugLibNull`.
  - `R21-P2-01`: Added `DecodedResetHob` (`"SKRH"` v1) decoding, `EfiRuntimeServicesData` + non-aliasing validation, and 1:1 `UPL_PCI_SEGMENT_INFO` cardinality/segment matching in `crates/payload/src/decoder.rs`, plus matching `stage_native_partition` verification in `crates/backend-native/src/lib.rs`.
  - `R21-P2-02`: Refactored `crates/boot/src/lib.rs` to discover audited `SideKernelPayload.elf` + `edk2.lock` firmware bundles (`SideKernelFirmwareBundle`), removing legacy OVMF/SMM/`swtpm` references.
- **Stage 5B (SMI-Free UEFI Secure Boot + CRB-Only `Tcg2Dxe`, `tools/stage5-qemu-harness/`)**:
  - Wired `DEFINE SECURE_BOOT_ENABLE = TRUE` (`AuthVariableLib`, `RuntimeCryptLib`, `OpensslLib`, `DxeImageVerificationLib`, `DxeTpm2MeasureBootLib` over 256 KiB RAM-backed `PcdEmuVariableNvModeEnable = TRUE`) and `SecurityPkg/Tcg/Tcg2Dxe/Tcg2Dxe.inf` (`SideKernelPkg/Library/Tpm2StartupLib` CRB-only startup, `SideKernelPkg/Library/Tcg2PhysicalPresenceLibNull`, SHA-256 + SHA-384 `HashInstanceLib`, `DxeTpmMeasurementLib`) into `SideKernelPayload.elf` (36 modules / 37 binaries: `audit_real_build` 0 errors, 0 manual reviews; `rehearse-signing-ceremony.sh` `ProductionVerified`).
  - Live Stage 5B QEMU Q35 TCG + unprivileged `swtpm` verification (`stage5_secboot_tpm_oracle.c`, offline OpenSSL RSA-2048 PK/KEK/db + Authenticode signer `sign_uefi_fixtures.py`):
    - `EFI_TCG2_PROTOCOL` (`LocateProtocol = 0x0`, `TPMPresentFlag = 1`, `ActivePcrBanks = 0x6` SHA-256|SHA-384, `HashLogExtendEvent = 0x0`, live `TPM2_PCR_Read` proves non-zero SHA-256 PCR 7 & PCR 4).
    - SMI-free Secure Boot enrollment (`db` -> `KEK` -> self-signed `PK`) transitions `SetupMode: 1 -> 0` and `SecureBoot: 0 -> 1`; unauthenticated `PK` tamper fails (`EFI_SECURITY_VIOLATION`).
    - `DxeImageVerificationLib` rejects `UNSIGNED.EFI` (`EFI_ACCESS_DENIED`, child marker `0x0`) and verifies + executes Authenticode-signed `SIGNED.EFI` (`EFI_SUCCESS`, child marker `0x534B3553`).
    - Post-`ExitBootServices` non-identity `SetVirtualAddressMap` unmaps all 791 `EFI_MEMORY_RUNTIME` 4 KiB pages, reads `SecureBoot == 1` virtually via `VariableRuntimeDxe` + `AuthVariableLib`, and publishes `"SKRS"` v1 shutdown (`reason=3, req=1, pub=1`) with zero `#PF` and Host CPU 0 undisturbed.
- **Stage 5C (Host Control-Plane Shared-Memory Integration, `crates/backend-native/src/control_plane.rs`)**:
  - Added `#![forbid(unsafe_code)]` `"SKRS"` v1 `ResetMailboxWatcher` and `PartitionControlPlane` unifying `ClockAuthority` (`SKCK` v2), `SharedFrameRing` (`SKFB` v1), and `ResetMailboxWatcher` (`SKRS` v1), verified end-to-end across `Running -> Stopping (HostState=Observed)` -> host teardown fence -> `Stopped (HostState=Reclaimed)`.

## 7. Stage 6 Lease-Gated TPM Isolation, Pre-Seeded Persistent `"SKNV"` NVRAM, & Live End-to-End Integration

Stage 6 (`tools/stage6-qemu-harness/`, 100% offline with zero `/dev/kvm`, zero `/dev/tpm*`, zero host kernel risk) closes all Round 22 findings and delivers persistent SMI-free Secure Boot + live Rust `PartitionControlPlane` verification:

- **Stage 6A (Round 22 P1 + P2 Closure — Bare-Metal TPM Isolation & Host Force-Stop)**:
  - `R22-P1-01`: Added `SideKernelTpmAbi.h` (`gSideKernelTpmHobGuid` / `"SKTP"` v1) and pure CRB-only `SideKernelPkg/Library/PrivateTpm2DeviceLibCrb` (zero `Tpm2Tis.c`). `PrivateTpm2DeviceLibCrb` requires a unique valid `"SKTP"` v1 HOB emitted ONLY when `PartitionPlan.tpm.is_some()` and performs **zero MMIO reads/writes to `0xFED4_0000`** when absent (`Tpm2StartupLib` delegates strictly to `Tpm2RequestUseTpm()`).
  - `R22-P2-01`: Added `PartitionControlPlane::begin_host_stop()` (`Running -> Stopping`) and updated `ResetMailboxWatcher::mark_reclaimed()` to accept both guest-initiated (`Observed`) and host-initiated Force Power Off (`Idle`, with header/epoch verification) teardown paths.
  - `R22-P2-02`: Locked `Tpm2DeviceLib = PrivateTpm2DeviceLibCrb` and `Tcg2PhysicalPresenceLib = Tcg2PhysicalPresenceLibNull` in `firmware/policy/libraries.toml` (forbidding upstream `Tpm2DeviceLibDTpm` and `DxeTcg2PhysicalPresenceLib`) and added `Tcg2Dxe.inf` consumer binding verification in `crates/firmware-audit`.
- **Stage 6B (Pre-Seeded Persistent 256 KiB Authenticated EMU NVRAM — `"SKNV"` v1)**:
  - Added `SideKernelNvramAbi.h` (`gSideKernelNvramHobGuid` / `"SKNV"` v1), `PrivateMemoryLayout::nvram_store_phys` (256 KiB `MemoryKind::ClockRuntime` / `EfiRuntimeServicesData`), `SideKernelPkg/Library/PrivateNvramHobLib` (`NULL` constructor on `VariableRuntimeDxe` setting `PcdEmuVariableNvStoreReserved` from the validated `"SKNV"` v1 HOB), and pure-Rust `#![forbid(unsafe_code)]` EDK II `gEfiAuthenticatedVariableGuid` serializer/parser in `crates/payload/src/nvram.rs` (`build_preseeded_nvram`).
  - Rebuilt `SideKernelPayload.elf` offline in `sidekernel-edk2-builder:202511`: `audit_real_build` confirms `36 resolved_modules`, `37 x86-64 binaries`, `total_errors=0`, `total_manual_review=0`, Level C clean (`0` findings), and `rehearse-signing-ceremony.sh` -> `ProductionVerified`.
- **Stage 6C (Offline QEMU Q35 TCG + `swtpm` + Live Rust `PartitionControlPlane` End-to-End Proofs, `tools/stage6-qemu-harness/run-stage6.sh`)**:
  - **6C-1 (Bare-Metal TPM Isolation Gate)**: Booting `--no-tpm` (`plan.tpm == None`) against a live QEMU `-device tpm-crb` (`swtpm` active at `0xFED4_0000`) proves `LocateProtocol(&gEfiTcg2ProtocolGuid) == EFI_NOT_FOUND`, zero ACPI `TPM2` table, **0 guest TPM2 commands sent to `swtpm` after SeaBIOS handoff**, `"SKRS"` v1 shutdown, and Host CPU 0 undisturbed.
  - **6C-2a (Negative Pre-Seeded Secure Boot Gate)**: Booting with pre-seeded `"SKNV"` NVRAM (`PK`, `KEK`, `db`) blocks unsigned `BOOTX64.EFI` inside `BdsDxe` BEFORE `EfiMain` runs (`SecureBoot == 1, SetupMode == 0` active from first instruction of `BdsDxe`).
  - **6C-2b (Full Signed Unmodified OS + Live Rust `PartitionControlPlane` + NVRAM Persistence)**: Pre-seeding `db` with both the test chainloader cert and Debian's leaf signer X.509 cert (`Debian Secure Boot Signer 2022 - linux`) boots **bit-for-bit unmodified Debian `/boot/vmlinuz-6.12.123+deb13-cloud-amd64`** with `[0.000000] secureboot: Secure boot enabled`, all 3 PCIe Root Bridges (`01:00.0` NVMe, `02:00.0` `bochs-display`, `03:00.0` `qemu-xhci`), `ACPI000E`, built-in `tpm_crb` (`/dev/tpm0`, non-zero SHA-256 PCR 4 & PCR 7), `efivarfs` (`SecureBoot=1`, `SetupMode=0`, runtime write `Sk6cPersist=SK6C` verified post-shutdown by Rust `parse_authenticated_nvram_store`), zero ACPI warnings, and live Rust `run_control_plane_on_ram` (`PartitionControlPlane`) transitioning `Running -> Stopping (HostState=Observed)` -> `Stopped (HostState=Reclaimed)`.

## 8. Stage 7 SMBIOS 3.0 (`SmbiosDxe`), Baseline `dbx`, & Turnkey Daemon/Session Control-Plane Wiring

Stage 7 (100% offline with zero `/dev/kvm`, zero `/dev/tpm*`, zero host kernel risk) closes Round 23 P2 polish items and delivers the remaining Windows 11 / Ring-0 anti-cheat SMBIOS + `dbx` firmware contracts and turnkey host session wiring:

- **Stage 7A (Pure-Memory SMBIOS 3.0 + Baseline `dbx` + Round 23 P2 Closure)**:
  - `R23-P2-01` & `R23-P2-02`: Added `"SKNV"` vs. `"SKCL"`/`"SKRH"` range non-overlap validation in `crates/payload/src/decoder.rs`, duplicate `(VendorGuid, Name)` rejection in `crates/payload/src/nvram.rs`, and explicit `MmioBase + MmioLength` wraparound protection in `PrivateTpm2DeviceLibCrb.c`.
  - Added `#![forbid(unsafe_code)]` DMTF SMBIOS 3.0 (`_SM3_`) table builder, host DMI parser/sanitizer, and independent validator in `crates/payload/src/smbios.rs` (Types `0, 1, 2, 3, 4, 16, 17, 19, 32, 127` with CPU core/thread counts and RAM sizes scoped strictly to `PartitionPlan`), wired through `PrivateMemoryLayout::smbios3_table_phys` (`16 KiB` `EfiRuntimeServicesData`) and `gUniversalPayloadSmbios3TableGuid` (`UNIVERSAL_PAYLOAD_SMBIOS_TABLE` rev 1).
  - Enabled pure-memory `MdeModulePkg/Universal/SmbiosDxe/SmbiosDxe.inf` in `firmware/policy/modules.toml`, Patch `0008`, and `firmware/edk2.lock`, and rebuilt `SideKernelPayload.elf` offline: `audit_real_build` confirms **37 resolved modules / 38 x86-64 binaries, Level C clean (0 findings), 0 errors, 0 manual reviews**, and `rehearse-signing-ceremony.sh` -> `ProductionVerified`.
  - Added `make_sha256_efi_signature_list` (`gEfiCertSha256Guid`) baseline `dbx` variable in `crates/payload/src/nvram.rs` + `build_preseeded_nvram.rs`.
  - Live Stage 6C/7A QEMU Q35 TCG verification proves unmodified Debian 6.12 boots under `SecureBoot=1` with `efi: SMBIOS 3.0=...`, `_SM3_` at `/sys/firmware/dmi/tables/smbios_entry_point`, exact `/sys/class/dmi/id/{bios_vendor,sys_vendor,product_name,board_name}` strings (zero `dmi: Firmware registration failed`), 80-byte `dbx` readable via `efivarfs`, and 21 active `VAR_ADDED` variables persisted in `"SKNV"`.
- **Stage 7B (Turnkey Host Session Runtime & `sidekerneld` Integration, `crates/backend-native/src/session_runtime.rs` & `crates/daemon/src/main.rs`)**:
  - Added `ProfileNvramStore` (strict profile-ID traversal guard, atomic `.tmp` + `rename` persistence, and post-shutdown NVRAM header/variable integrity validation so corrupt guest RAM can never clobber known-good on-disk `nvram_256k.bin`).
  - Added `NativePartitionSession` unifying `SideKernelFirmwareBundle`, `ProfileNvramStore`, SMBIOS 3.0 synthesis, `stage_partition_artifacts`, `UapiLeasePlan` -> `SimulatedKernelSession` (`add_cpu`/`add_ram`/`add_pci`/`stage_image`/`park`/`start`/`stop`/`release`), and `PartitionControlPlane` (`SKCK` + `SKFB` + `SKRS`), verified end-to-end across both guest-initiated `"SKRS"` shutdown and host-initiated Force Power Off (`R22-P2-01`) plus corrupt-NVRAM protection.
  - Wired `--firmware-dir`, `--state-dir`, `firmware_bundle_ready()`, and `profile_nvram_exists()` into `sidekerneld` (`org.sidekernel.Manager1`) with async unit tests.
