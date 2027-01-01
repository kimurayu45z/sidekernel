/** @file
  SideKernel staged PCIe Option ROM override DXE driver (`SKOR` v1, Stage 16).

  Populates ALL 4 function pointers of `EFI_PCI_OVERRIDE_PROTOCOL` (`PlatformNotify`,
  `PlatformPrepController`, `GetPlatformPolicy`, `GetPciRom`) because upstream
  `PciBusDxe` invokes them without NULL checks.

  Zero port I/O, zero MSRs, zero direct MMIO, zero PCI bridge reprogramming.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <PiDxe.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/HobLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/PciIo.h>
#include <Protocol/PciOverride.h>

#include <IndustryStandard/SideKernelPciRomAbi.h>

STATIC SIDEKERNEL_PCI_ROM_HOB_ENTRY  *mRomEntries    = NULL;
STATIC UINT16                        mRomEntryCount  = 0;

STATIC
EFI_STATUS
EFIAPI
SideKernelPlatformNotify (
  IN EFI_PCI_PLATFORM_PROTOCOL                      *This,
  IN EFI_HANDLE                                     HostBridge,
  IN EFI_PCI_HOST_BRIDGE_RESOURCE_ALLOCATION_PHASE  Phase,
  IN EFI_PCI_EXECUTION_PHASE                        ExecPhase
  )
{
  (VOID)This;
  (VOID)HostBridge;
  (VOID)Phase;
  (VOID)ExecPhase;
  return EFI_UNSUPPORTED;
}

STATIC
EFI_STATUS
EFIAPI
SideKernelPlatformPrepController (
  IN EFI_PCI_PLATFORM_PROTOCOL                     *This,
  IN EFI_HANDLE                                    HostBridge,
  IN EFI_HANDLE                                    RootBridge,
  IN EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL_PCI_ADDRESS   PciAddress,
  IN EFI_PCI_CONTROLLER_RESOURCE_ALLOCATION_PHASE  Phase,
  IN EFI_PCI_EXECUTION_PHASE                       ExecPhase
  )
{
  (VOID)This;
  (VOID)HostBridge;
  (VOID)RootBridge;
  (VOID)PciAddress;
  (VOID)Phase;
  (VOID)ExecPhase;
  return EFI_UNSUPPORTED;
}

STATIC
EFI_STATUS
EFIAPI
SideKernelGetPlatformPolicy (
  IN  CONST EFI_PCI_PLATFORM_PROTOCOL  *This,
  OUT EFI_PCI_PLATFORM_POLICY          *PciPolicy
  )
{
  (VOID)This;
  if (PciPolicy == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  *PciPolicy = 0;
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
SideKernelGetPciRom (
  IN  CONST EFI_PCI_PLATFORM_PROTOCOL  *This,
  IN  EFI_HANDLE                       PciHandle,
  OUT VOID                             **RomImage,
  OUT UINTN                            *RomSize
  )
{
  EFI_STATUS                           Status;
  EFI_PCI_IO_PROTOCOL                  *PciIo;
  UINTN                                Segment;
  UINTN                                Bus;
  UINTN                                Device;
  UINTN                                Function;
  UINT8                                DevFn;
  CONST SIDEKERNEL_PCI_ROM_HOB_ENTRY   *Match;
  VOID                                 *RomCopy;

  (VOID)This;

  if ((PciHandle == NULL) || (RomImage == NULL) || (RomSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  *RomImage = NULL;
  *RomSize  = 0;

  if ((mRomEntries == NULL) || (mRomEntryCount == 0)) {
    return EFI_NOT_FOUND;
  }

  Status = gBS->HandleProtocol (
                  PciHandle,
                  &gEfiPciIoProtocolGuid,
                  (VOID **)&PciIo
                  );
  if (EFI_ERROR (Status) || (PciIo == NULL)) {
    return EFI_NOT_FOUND;
  }

  Status = PciIo->GetLocation (PciIo, &Segment, &Bus, &Device, &Function);
  if (EFI_ERROR (Status) || (Segment > 0xFFFFU) || (Bus > 0xFFU) || (Device > 0x1FU) || (Function > 0x07U)) {
    return EFI_NOT_FOUND;
  }

  DevFn = (UINT8)((Device << 3) | Function);
  Match = SideKernelPciRomLookup (
            mRomEntries,
            mRomEntryCount,
            (UINT16)Segment,
            (UINT8)Bus,
            DevFn
            );
  if (Match == NULL) {
    return EFI_NOT_FOUND;
  }

  // UEFI PI specification requires Boot Services pool allocation so PciBusDxe owns the buffer.
  RomCopy = AllocateCopyPool ((UINTN)Match->RomByteLen, (CONST VOID *)(UINTN)Match->RomPhysBase);
  if (RomCopy == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  *RomImage = RomCopy;
  *RomSize  = (UINTN)Match->RomByteLen;
  return EFI_SUCCESS;
}

STATIC EFI_PCI_OVERRIDE_PROTOCOL  mSideKernelPciOverrideProtocol = {
  SideKernelPlatformNotify,
  SideKernelPlatformPrepController,
  SideKernelGetPlatformPolicy,
  SideKernelGetPciRom
};

EFI_STATUS
EFIAPI
SideKernelPciRomDxeEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_HOB_GUID_TYPE  *GuidHob;
  CONST VOID         *Payload;
  UINT32             PayloadBytes;
  UINT16             EntryCount;
  UINTN              TableBytes;
  EFI_HANDLE         ProtocolHandle;
  EFI_STATUS         Status;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  GuidHob = GetFirstGuidHob (&gSideKernelPciRomHobGuid);
  if (GuidHob == NULL) {
    // Zero behavior change on partitions with no staged PCI Option ROMs.
    return EFI_SUCCESS;
  }

  // R38-P2-01: Reject ambiguous duplicate SKOR GUID HOBs fail-closed.
  if (GetNextGuidHob (&gSideKernelPciRomHobGuid, GET_NEXT_HOB (GuidHob)) != NULL) {
    return EFI_SUCCESS;
  }

  Payload      = GET_GUID_HOB_DATA (GuidHob);
  PayloadBytes = (UINT32)GET_GUID_HOB_DATA_SIZE (GuidHob);
  EntryCount   = 0;

  if (!SideKernelPciRomValidatePayload (Payload, PayloadBytes, &EntryCount)) {
    return EFI_SUCCESS;
  }

  TableBytes  = (UINTN)EntryCount * sizeof (SIDEKERNEL_PCI_ROM_HOB_ENTRY);
  mRomEntries = AllocateCopyPool (
                  TableBytes,
                  (CONST UINT8 *)Payload + SIDEKERNEL_PCI_ROM_HEADER_SIZE
                  );
  if (mRomEntries == NULL) {
    return EFI_OUT_OF_RESOURCES;
  }

  mRomEntryCount = EntryCount;
  ProtocolHandle = NULL;
  Status         = gBS->InstallMultipleProtocolInterfaces (
                          &ProtocolHandle,
                          &gEfiPciOverrideProtocolGuid,
                          &mSideKernelPciOverrideProtocol,
                          NULL
                          );
  if (EFI_ERROR (Status)) {
    FreePool (mRomEntries);
    mRomEntries    = NULL;
    mRomEntryCount = 0;
    return Status;
  }

  return EFI_SUCCESS;
}
