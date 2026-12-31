/** @file
  SideKernel Read-Only / No-Write MtrrLib implementation.

  Never executes WRMSR on MTRR MSRs (0x200..0x2FF), never clears CR0.CD, and
  never executes WBINVD. Reports IsMtrrSupported() == FALSE so CpuDxe and
  MpInitLib leave host-programmed platform MTRRs untouched.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Base.h>
#include <Library/BaseMemoryLib.h>
#include <Library/MtrrLib.h>

UINT32
EFIAPI
GetVariableMtrrCount (
  VOID
  )
{
  return 0;
}

UINT32
EFIAPI
GetFirmwareVariableMtrrCount (
  VOID
  )
{
  return 0;
}

RETURN_STATUS
EFIAPI
MtrrSetMemoryAttribute (
  IN PHYSICAL_ADDRESS        BaseAddress,
  IN UINT64                  Length,
  IN MTRR_MEMORY_CACHE_TYPE  Attribute
  )
{
  (VOID)BaseAddress;
  (VOID)Length;
  (VOID)Attribute;
  return RETURN_UNSUPPORTED;
}

MTRR_MEMORY_CACHE_TYPE
EFIAPI
MtrrGetMemoryAttribute (
  IN PHYSICAL_ADDRESS  Address
  )
{
  (VOID)Address;
  return CacheWriteBack;
}

MTRR_FIXED_SETTINGS *
EFIAPI
MtrrGetFixedMtrr (
  OUT MTRR_FIXED_SETTINGS  *FixedSettings
  )
{
  if (FixedSettings != NULL) {
    ZeroMem (FixedSettings, sizeof (*FixedSettings));
  }
  return FixedSettings;
}

MTRR_SETTINGS *
EFIAPI
MtrrGetAllMtrrs (
  OUT MTRR_SETTINGS  *MtrrSetting
  )
{
  if (MtrrSetting != NULL) {
    ZeroMem (MtrrSetting, sizeof (*MtrrSetting));
    MtrrSetting->MtrrDefType = (UINT64)CacheWriteBack;
  }
  return MtrrSetting;
}

MTRR_SETTINGS *
EFIAPI
MtrrSetAllMtrrs (
  IN MTRR_SETTINGS  *MtrrSetting
  )
{
  return MtrrSetting;
}

UINT32
EFIAPI
MtrrGetMemoryAttributeInVariableMtrr (
  IN  UINT64         MtrrValidBitsMask,
  IN  UINT64         MtrrValidAddressMask,
  OUT VARIABLE_MTRR  *VariableMtrr
  )
{
  (VOID)MtrrValidBitsMask;
  (VOID)MtrrValidAddressMask;
  (VOID)VariableMtrr;
  return 0;
}

VOID
EFIAPI
MtrrDebugPrintAllMtrrs (
  VOID
  )
{
}

BOOLEAN
EFIAPI
IsMtrrSupported (
  VOID
  )
{
  return FALSE;
}

MTRR_MEMORY_CACHE_TYPE
EFIAPI
MtrrGetDefaultMemoryType (
  VOID
  )
{
  return CacheWriteBack;
}

RETURN_STATUS
EFIAPI
MtrrSetMemoryAttributeInMtrrSettings (
  IN OUT MTRR_SETTINGS       *MtrrSetting,
  IN PHYSICAL_ADDRESS        BaseAddress,
  IN UINT64                  Length,
  IN MTRR_MEMORY_CACHE_TYPE  Attribute
  )
{
  (VOID)MtrrSetting;
  (VOID)BaseAddress;
  (VOID)Length;
  (VOID)Attribute;
  return RETURN_UNSUPPORTED;
}

RETURN_STATUS
EFIAPI
MtrrSetMemoryAttributesInMtrrSettings (
  IN OUT MTRR_SETTINGS            *MtrrSetting,
  IN     VOID                     *Scratch,
  IN OUT UINTN                    *ScratchSize,
  IN     CONST MTRR_MEMORY_RANGE  *Ranges,
  IN     UINTN                    RangeCount
  )
{
  (VOID)MtrrSetting;
  (VOID)Scratch;
  (VOID)ScratchSize;
  (VOID)Ranges;
  (VOID)RangeCount;
  return RETURN_UNSUPPORTED;
}

RETURN_STATUS
EFIAPI
MtrrGetMemoryAttributesInMtrrSettings (
  IN CONST MTRR_SETTINGS      *MtrrSetting OPTIONAL,
  OUT      MTRR_MEMORY_RANGE  *Ranges,
  IN OUT   UINTN              *RangeCount
  )
{
  (VOID)MtrrSetting;
  (VOID)Ranges;
  if (RangeCount == NULL) {
    return RETURN_INVALID_PARAMETER;
  }
  *RangeCount = 0;
  return RETURN_SUCCESS;
}
