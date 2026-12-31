# EDK II `edk2-stable202511` Mandatory Patch Series Specification (M7.3b.2 / M7.3c)

This document specifies the exact 8 ordered upstream patches checked into `firmware/patches/` and locked in [edk2.lock](../../firmware/edk2.lock) against pinned `edk2-stable202511` (`46548b1adac82211d8d11da12dd914f41e7aa775`), together with their verification criteria in `sidekernel-firmware-audit`.

## 1. Supply-Chain & Verification Contract

1. **Pinned Upstream Tree**: `edk2-stable202511` @ `46548b1adac82211d8d11da12dd914f41e7aa775` (verified with `git --no-optional-locks` across parent and all recursive submodules).
2. **Checked-In Overlay**: `firmware/SideKernelPkg/` (including `WorkspaceSelectionLib`, `PrivateResetSystemLib`, `PrivateTimeRuntimeDxe`, `ReadOnlyMtrrLib`, `MicrocodeLibNull`, `MmioOnlyCpuIo2Dxe`), `firmware/SideKernelPayload.dsc.in`, `firmware/policy/{modules,libraries}.toml`, and `firmware/patches/0001..0008` (all raw-byte SHA-256 digests locked in `firmware/edk2.lock`).
3. **Production Attestation (M7.3c)**:
   - Reproducible offline container (`tools/edk2-builder/Dockerfile.edk2-builder`, run with `--network=none --memory=6g --cpus=4` and zero private keys mounted) uses a 4-directory topology (`/inputs/edk2:ro`, `/inputs/firmware:ro`, `/work/stage_hash`, `/work/build_ws` with `PACKAGES_PATH=/work/build_ws:/inputs/firmware`) to compute `patched_source_tree_sha256` (`SKTREE-V1`), compile `CLANGDWARF-NOPIE` (`-flto`, `-ffile-prefix-map`, `-Wl,--build-id=none`, `--gc-sections`), emit raw `BuildReport.raw.txt` (`-Y PCD -Y LIBRARY -Y FLASH -Y DEPEX`), and package fixed-address `SideKernelPayload.elf` at `--LoadAddress 0x40000000` (1 GiB physical base).
   - **Flat Uncompressed FV Requirement**: `[FV.DXEFV]` and `[FV.BDSFV]` are flat uncompressed PI 1.10 FFS2 volumes (`FvForceRebase = FALSE`, zero outer LZMA `EFI_SECTION_GUID_DEFINED` -> `EFI_SECTION_FIRMWARE_VOLUME_IMAGE` wrapper) so `enumerate_pi_fv_ffs_members` audits every multi-section PI FFS2/FFS3 file (`DXE_DEPEX` + `PE32` + `UI`/`VERSION`, plus `PcdDxe`'s `RAW` PCD DB and `APRIORI DXE` GUID validation) byte-for-byte against each compiled `.efi` module.
   - Detached host signing (`tools/edk2-builder/sign-build-record.sh`) produces the 64-byte raw Ed25519 signature (`build-record.toml.sig`) over `"sidekernel-edk2-build-record-v1\n<sha256>\n"`.
   - `mint_production_firmware_evidence` enforces all 8 patches `"verified"` (with exact unified-diff header targets matching `edk2.lock`), `attestation.status == "verified"`, Ed25519 verification, exact `SKTREE-V1` `patched_source_tree_sha256` match, 1:1 ELF64/PI FFS2+FFS3 bijection across all 34 resolved modules, and `LC_ALL=C objdump -d -M intel` confirming zero forbidden I/O (`in`/`out`/`ins*`/`outs*`), zero HPET MMIO (`0xFED00000..=0xFED003FF`), zero forbidden platform MSRs (`0x1B`, `0x79`, `0x200..0x2FF` excl. `0x277`), and zero broadcast IPIs across all 35 x86-64 binaries.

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
- **Targets**: `UefiCpuPkg/Library/BaseXApicX2ApicLib/BaseXApicX2ApicLib.c`, `UefiCpuPkg/Library/MpInitLib/MpLib.c`, `UefiCpuPkg/Library/MpInitLib/X64/AmdSev.nasm`
- **Change**: Eliminate broadcast `INIT-SIPI-SIPI` (`Destination Shorthand = 0b10 / 0b11`) AP discovery; enumerate APs from MADT with directed physical IPIs; disable `SetApicMode`/`SetLocalApicBaseAddress`/`SwitchBSPWorker` `IA32_APIC_BASE (0x1B)` writes; replace AMD SEV-ES GHCB (`0xC0010130`)/`vmgexit` routines with bare-metal stubs while preserving `SwitchToRealProc`; dispatch only the 7 core-local x2APIC MSRs (`0x80B`, `0x80F`, `0x832`, `0x835`, `0x836`, `0x838`, `0x83E`) with compile-time constant `ECX`; enforce `NO_SHORTHAND` (`andl $0xfff3ffff, %eax`) immediately before `wrmsr 0x830` in `SendIpi`.
- **Gate**: `PcdFirstTimeWakeUpAPsBySipi = FALSE` + `audit_x86_disassembly` basic-block tracking (`push <imm>; pop rcx`, `rdmsr`-preserving `ecx`, and hardware-masked `0x830`).

### `0005-local-timers.patch`
- **Targets**: `UefiPayloadPkg/UefiPayloadPkg.dsc`, `UefiPayloadPkg/UefiPayloadPkg.fdf`
- **Change**: Bind `TimerLib` to `UefiCpuPkg/Library/CpuTimerLib/BaseCpuTimerLib.inf`, include `OvmfPkg/LocalApicTimerDxe/LocalApicTimerDxe.inf`, and exclude HPET, ACPI PM Timer, 8254 PIT (`0x40..0x43`), and legacy RTC timer paths.
- **Gate**: Level C library/module policy + `PcdFSBClock` / `PcdCpuCoreCrystalClockFrequency` validation + `audit_x86_disassembly` (`AuditCategory::HpetAccess` / `ForbiddenLegacyIo`).

### `0006-scoped-pci.patch`
- **Targets**: `MdePkg/Library/PciSegmentLibSegmentInfo/PciSegmentLibCommon.c`, `UefiPayloadPkg/BlSupportDxe/BlSupportDxe.c`, `UefiPayloadPkg/Library/PciHostBridgeLib/PciHostBridgeLib.c`, `UefiPayloadPkg/Library/PciHostBridgeLib/PciHostBridgeSupport.c`, `UefiPayloadPkg/Library/PciSegmentInfoLibAcpiBoardInfo/PciSegmentInfoLibAcpiBoardInfo.c`, `UefiPayloadPkg/UefiPayloadEntry/AcpiTable.c`
- **Change**: Disable legacy `0xCF8`/`0xCFC` fallback scanning, preserve disjoint PCIe bus intervals per segment from `SKPR` / MCFG, and prevent single-base ECAM widening across unowned host buses.
- **Gate**: `PcdPciDisableBusEnumeration = TRUE`, `PcdPcieResizableBarSupport = FALSE`, `PcdSrIovSupport = FALSE`, and zero `0xCF8`/`0xCFC..0xCFF` port I/O in disassembly (`AuditCategory::UnscopedPci`).

### `0007-private-runtime.patch`
- **Targets**: `UefiPayloadPkg/UefiPayloadPkg.dsc`, `UefiPayloadPkg/UefiPayloadPkg.fdf`
- **Change**: Replace `ResetSystemLib` with `SideKernelPkg/Library/PrivateResetSystemLib/PrivateResetSystemLib.inf`, replace `PcatRealTimeClockRuntimeDxe` with `SideKernelPkg/PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.inf`, and enable `PcdEmuVariableNvModeEnable = TRUE` (zero host SPI flash / CMOS `0x70`/`0x71` / `0xCF9` access).
- **Gate**: Mandatory 7-class Level C policy + host ASan/UBSan C tests (`test_clock_runtime.c` 12/12, `test_reset_lib.c` 6/6) + zero `0x70`/`0x71`/`0xCF9` I/O.

### `0008-remove-shared-platform-io.patch`
- **Targets**: `UefiPayloadPkg/UefiPayloadPkg.dsc`, `UefiPayloadPkg/UefiPayloadPkg.fdf`
- **Change**: Bind `DebugLib` -> `BaseDebugLibNull`, `SerialPortLib` -> `BaseSerialPortLibNull`, `MtrrLib` -> `SideKernelPkg/Library/ReadOnlyMtrrLib`, `MicrocodeLib` -> `SideKernelPkg/Library/MicrocodeLibNull`; include `SideKernelPkg/MmioOnlyCpuIo2Dxe`, `HiiDatabaseDxe`, and `EnglishDxe` for complete 34-module DXE/BDS/FAT32 runtime dispatch; include `BDSFV` in `[FD.UefiPayload]`; exclude SIO, PS/2 (`0x60`/`0x64`), COM UART (`0x3F8`/`0x2F8`), Option ROM execution, microcode updates (`PcdCpuMicrocodePatchAddress = 0`, `PcdCpuMicrocodePatchRegionSize = 0`), and global MTRR mutation.
- **Gate**: Mandatory 7-class Level C policy + 14-PCD policy + 35-binary disassembly audit (0 errors, 0 manual reviews).
