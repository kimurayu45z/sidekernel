/** @file
  Lease-gated TPM 2.0 DXE startup constructor for SideKernelPkg Universal Payload.
**/

#include <Uefi.h>
#include <IndustryStandard/Tpm20.h>
#include <Library/Tpm2CommandLib.h>
#include <Library/Tpm2DeviceLib.h>

EFI_STATUS
EFIAPI
SideKernelTpm2StartupConstructor (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  // PrivateTpm2DeviceLibCrb returns EFI_NOT_FOUND with ZERO MMIO when no valid SKTP lease HOB exists.
  Status = Tpm2RequestUseTpm ();
  if (EFI_ERROR (Status)) {
    return EFI_SUCCESS;
  }

  // Upstream Tpm2Startup treats both TPM_RC_SUCCESS and TPM_RC_INITIALIZE as EFI_SUCCESS.
  (VOID)Tpm2Startup (TPM_SU_CLEAR);
  (VOID)Tpm2SelfTest (NO);

  return EFI_SUCCESS;
}
