/** @file
  Pre-seeded persistent EMU NVRAM discovery constructor for SideKernelPkg (Stage 6B).
**/

#include <Uefi.h>
#include <IndustryStandard/SideKernelNvramAbi.h>
#include <Library/HobLib.h>
#include <Library/PcdLib.h>

EFI_STATUS
EFIAPI
SideKernelNvramHobLibConstructor (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_HOB_GUID_TYPE             *FirstHob;
  EFI_HOB_GUID_TYPE             *DupHob;
  SIDEKERNEL_NVRAM_HOB_PAYLOAD  *Payload;
  UINT32                        ExpectedSize;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  FirstHob = GetFirstGuidHob (&gSideKernelNvramHobGuid);
  if (FirstHob == NULL) {
    return EFI_SUCCESS;
  }

  DupHob = GetNextGuidHob (&gSideKernelNvramHobGuid, GET_NEXT_HOB (FirstHob));
  if ((DupHob != NULL) ||
      (GET_GUID_HOB_DATA_SIZE (FirstHob) != SIDEKERNEL_NVRAM_HOB_PAYLOAD_SIZE))
  {
    return EFI_SUCCESS;
  }

  Payload      = (SIDEKERNEL_NVRAM_HOB_PAYLOAD *)GET_GUID_HOB_DATA (FirstHob);
  ExpectedSize = PcdGet32 (PcdVariableStoreSize);

  if ((Payload->Magic[0] != SIDEKERNEL_NVRAM_HOB_MAGIC_0) ||
      (Payload->Magic[1] != SIDEKERNEL_NVRAM_HOB_MAGIC_1) ||
      (Payload->Magic[2] != SIDEKERNEL_NVRAM_HOB_MAGIC_2) ||
      (Payload->Magic[3] != SIDEKERNEL_NVRAM_HOB_MAGIC_3) ||
      (Payload->Version != SIDEKERNEL_NVRAM_HOB_VERSION) ||
      (Payload->PayloadLength != SIDEKERNEL_NVRAM_HOB_PAYLOAD_SIZE) ||
      (Payload->Epoch == 0ULL) ||
      (Payload->StorePhys == 0ULL) ||
      ((Payload->StorePhys & 0xFFFULL) != 0ULL) ||
      (Payload->StoreSize != ExpectedSize) ||
      (Payload->Reserved != 0U))
  {
    return EFI_SUCCESS;
  }

  (VOID)PcdSet64S (PcdEmuVariableNvStoreReserved, Payload->StorePhys);
  return EFI_SUCCESS;
}
