/** @file
  SideKernel Null MicrocodeLib implementation.

  Never writes IA32_BIOS_UPDT_TRIG (0x79) or IA32_BIOS_SIGN_ID (0x8B).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi/UefiBaseType.h>
#include <Register/Intel/Microcode.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MicrocodeLib.h>
#include <Ppi/ShadowMicrocode.h>

UINT32
EFIAPI
GetProcessorMicrocodeSignature (
  VOID
  )
{
  return 0;
}

VOID
EFIAPI
GetProcessorMicrocodeCpuId (
  OUT EDKII_PEI_MICROCODE_CPU_ID  *MicrocodeCpuId
  )
{
  if (MicrocodeCpuId != NULL) {
    ZeroMem (MicrocodeCpuId, sizeof (*MicrocodeCpuId));
  }
}

UINT32
EFIAPI
GetMicrocodeLength (
  IN CPU_MICROCODE_HEADER  *Microcode
  )
{
  if (Microcode == NULL) {
    return 0;
  }
  return (Microcode->DataSize != 0) ? Microcode->TotalSize : 2048u;
}

VOID
EFIAPI
LoadMicrocode (
  IN CPU_MICROCODE_HEADER  *Microcode
  )
{
  (VOID)Microcode;
}

BOOLEAN
EFIAPI
IsValidMicrocode (
  IN CPU_MICROCODE_HEADER        *Microcode,
  IN UINTN                       MicrocodeLength,
  IN UINT32                      MinimumRevision,
  IN EDKII_PEI_MICROCODE_CPU_ID  *MicrocodeCpuIds,
  IN UINTN                       MicrocodeCpuIdCount,
  IN BOOLEAN                     VerifyChecksum
  )
{
  (VOID)Microcode;
  (VOID)MicrocodeLength;
  (VOID)MinimumRevision;
  (VOID)MicrocodeCpuIds;
  (VOID)MicrocodeCpuIdCount;
  (VOID)VerifyChecksum;
  return FALSE;
}
