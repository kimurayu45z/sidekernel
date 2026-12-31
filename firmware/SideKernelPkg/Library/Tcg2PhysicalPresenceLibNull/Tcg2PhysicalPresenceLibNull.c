/** @file
  Fail-closed non-interactive Tcg2PhysicalPresenceLib for SideKernelPkg.
**/

#include <Library/Tcg2PhysicalPresenceLib.h>

VOID
EFIAPI
Tcg2PhysicalPresenceLibProcessRequest (
  IN      TPM2B_AUTH  *PlatformAuth  OPTIONAL
  )
{
  (VOID)PlatformAuth;
}

BOOLEAN
EFIAPI
Tcg2PhysicalPresenceLibNeedUserConfirm (
  VOID
  )
{
  return FALSE;
}

UINT32
EFIAPI
Tcg2PhysicalPresenceLibGetManagementFlags (
  VOID
  )
{
  return 0;
}

UINT32
EFIAPI
Tcg2PhysicalPresenceLibReturnOperationResponseToOsFunction (
  OUT UINT32  *MostRecentRequest,
  OUT UINT32  *Response
  )
{
  if (MostRecentRequest != NULL) {
    *MostRecentRequest = 0;
  }

  if (Response != NULL) {
    *Response = 0;
  }

  return TCG_PP_RETURN_TPM_OPERATION_RESPONSE_SUCCESS;
}

UINT32
Tcg2PhysicalPresenceLibSubmitRequestToPreOSFunctionEx (
  IN OUT UINT32  *OperationRequest,
  IN OUT UINT32  *RequestParameter
  )
{
  (VOID)OperationRequest;
  (VOID)RequestParameter;
  return TCG_PP_SUBMIT_REQUEST_TO_PREOS_NOT_IMPLEMENTED;
}

UINT32
EFIAPI
Tcg2PhysicalPresenceLibSubmitRequestToPreOSFunction (
  IN UINT32  OperationRequest,
  IN UINT32  RequestParameter
  )
{
  (VOID)OperationRequest;
  (VOID)RequestParameter;
  return TCG_PP_SUBMIT_REQUEST_TO_PREOS_NOT_IMPLEMENTED;
}

UINT32
EFIAPI
Tcg2PhysicalPresenceLibGetUserConfirmationStatusFunction (
  IN UINT32  OperationRequest
  )
{
  (VOID)OperationRequest;
  return TCG_PP_GET_USER_CONFIRMATION_NOT_IMPLEMENTED;
}
