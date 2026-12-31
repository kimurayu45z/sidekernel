/** @file
  CRB-only TPM 2.0 DXE startup constructor for SideKernelPkg Universal Payload.
**/

#include <Uefi.h>
#include <IndustryStandard/Tpm20.h>
#include <Library/IoLib.h>
#include <Library/PcdLib.h>
#include <Library/Tpm2CommandLib.h>
#include <Library/Tpm2DeviceLib.h>

#define SIDEKERNEL_PTP_CRB_INTF_ID_OFFSET  0x30U
#define SIDEKERNEL_PTP_INTF_TYPE_MASK      0x0FU
#define SIDEKERNEL_PTP_INTF_TYPE_CRB       0x01U
#define SIDEKERNEL_TPM_INTF_NONE           0xFFU

/**
  Ensures an assigned PTP CRB TPM 2.0 at PcdTpmBaseAddress is started before
  Tcg2Dxe queries capabilities. Non-TPM boots and non-CRB interfaces fail
  closed without halting DXE dispatch.

  @param[in]  ImageHandle  The firmware allocated handle for the EFI image.
  @param[in]  SystemTable  A pointer to the EFI System Table.

  @retval EFI_SUCCESS      Always returns EFI_SUCCESS so Tcg2Dxe handles
                           TPM absence cleanly.
**/
EFI_STATUS
EFIAPI
SideKernelTpm2StartupConstructor (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  UINT64      TpmBase;
  UINT8       LocState;
  UINT32      InterfaceId;
  EFI_STATUS  Status;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  TpmBase = PcdGet64 (PcdTpmBaseAddress);
  if (TpmBase == 0) {
    return EFI_SUCCESS;
  }

  LocState = MmioRead8 ((UINTN)TpmBase);
  if (LocState == 0xFFU) {
    // No TPM MMIO window mapped (e.g. non-TPM test boot).
    return EFI_SUCCESS;
  }

  InterfaceId = MmioRead32 ((UINTN)(TpmBase + SIDEKERNEL_PTP_CRB_INTF_ID_OFFSET));
  if ((InterfaceId & SIDEKERNEL_PTP_INTF_TYPE_MASK) != SIDEKERNEL_PTP_INTF_TYPE_CRB) {
    // SideKernel enforces strict CRB-only MMIO TPM 2.0 (reject legacy TIS/FIFO).
    (VOID)PcdSet8S (PcdActiveTpmInterfaceType, SIDEKERNEL_TPM_INTF_NONE);
    return EFI_SUCCESS;
  }

  Status = Tpm2RequestUseTpm ();
  if (EFI_ERROR (Status)) {
    return EFI_SUCCESS;
  }

  // Upstream Tpm2Startup treats both TPM_RC_SUCCESS and TPM_RC_INITIALIZE as EFI_SUCCESS.
  (VOID)Tpm2Startup (TPM_SU_CLEAR);
  (VOID)Tpm2SelfTest (NO);

  return EFI_SUCCESS;
}
