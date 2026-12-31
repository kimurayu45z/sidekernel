/** @file
  Lease-gated CRB-only TPM 2.0 Device Library for SideKernelPkg (R22-P1-01).

  Guarantees ZERO MMIO probes against host-owned physical TPM hardware
  (`0xFED4_0000`) when no valid singleton `gSideKernelTpmHobGuid` ("SKTP" v1)
  lease HOB is present. Supports PTP CRB only (zero TIS/FIFO code).
**/

#include <Uefi.h>
#include <IndustryStandard/Tpm20.h>
#include <IndustryStandard/TpmPtp.h>
#include <IndustryStandard/SideKernelTpmAbi.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/HobLib.h>
#include <Library/IoLib.h>
#include <Library/TimerLib.h>
#include <Library/Tpm2DeviceLib.h>

#define SK_PTP_TIMEOUT_MAX  (90000U * 1000U)
#define SK_RETRY_CNT_MAX    3U

STATIC UINT64  mCrbBase    = 0;
STATIC UINT8   mIdleByPass = 0;

STATIC
EFI_STATUS
SkCrbWaitRegisterBits (
  IN UINT32  *Register,
  IN UINT32  BitSet,
  IN UINT32  BitClear,
  IN UINT32  TimeOutUs
  )
{
  UINT32  RegRead;
  UINT32  WaitTime;

  for (WaitTime = 0; WaitTime < TimeOutUs; WaitTime += 30U) {
    RegRead = MmioRead32 ((UINTN)Register);
    if (((RegRead & BitSet) == BitSet) && ((RegRead & BitClear) == 0U)) {
      return EFI_SUCCESS;
    }

    MicroSecondDelay (30);
  }

  return EFI_TIMEOUT;
}

STATIC
BOOLEAN
SkValidateTpmHobPayload (
  IN CONST SIDEKERNEL_TPM_HOB_PAYLOAD  *Hob
  )
{
  if (Hob == NULL) {
    return FALSE;
  }

  if ((Hob->Magic[0] != SIDEKERNEL_TPM_HOB_MAGIC_0) ||
      (Hob->Magic[1] != SIDEKERNEL_TPM_HOB_MAGIC_1) ||
      (Hob->Magic[2] != SIDEKERNEL_TPM_HOB_MAGIC_2) ||
      (Hob->Magic[3] != SIDEKERNEL_TPM_HOB_MAGIC_3))
  {
    return FALSE;
  }

  if ((Hob->Version != SIDEKERNEL_TPM_HOB_VERSION) ||
      (Hob->PayloadLength != SIDEKERNEL_TPM_HOB_PAYLOAD_SIZE))
  {
    return FALSE;
  }

  if ((Hob->Epoch == 0ULL) ||
      (Hob->MmioBase == 0ULL) ||
      ((Hob->MmioBase & 0xFFFULL) != 0ULL) ||
      (Hob->MmioLength < SIDEKERNEL_TPM_MIN_MMIO_LENGTH) ||
      (Hob->MmioBase > (MAX_UINT64 - (UINT64)Hob->MmioLength)) ||
      (Hob->StartMethod != SIDEKERNEL_TPM_START_METHOD_CRB))
  {
    return FALSE;
  }

  return TRUE;
}

EFI_STATUS
EFIAPI
PrivateTpm2DeviceLibCrbConstructor (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_HOB_GUID_TYPE             *FirstHob;
  EFI_HOB_GUID_TYPE             *DupHob;
  SIDEKERNEL_TPM_HOB_PAYLOAD    *Payload;
  PTP_CRB_REGISTERS_PTR         CrbReg;
  PTP_CRB_INTERFACE_IDENTIFIER  IntfId;

  (VOID)ImageHandle;
  (VOID)SystemTable;

  mCrbBase    = 0;
  mIdleByPass = 0;

  FirstHob = GetFirstGuidHob (&gSideKernelTpmHobGuid);
  if (FirstHob == NULL) {
    // No TPM lease HOB: strictly zero MMIO reads/writes to physical 0xFED4_0000!
    return EFI_SUCCESS;
  }

  // Reject duplicate or wrong-sized SKTP HOBs (fail closed).
  DupHob = GetNextGuidHob (&gSideKernelTpmHobGuid, GET_NEXT_HOB (FirstHob));
  if ((DupHob != NULL) ||
      (GET_GUID_HOB_DATA_SIZE (FirstHob) != SIDEKERNEL_TPM_HOB_PAYLOAD_SIZE))
  {
    return EFI_SUCCESS;
  }

  Payload = (SIDEKERNEL_TPM_HOB_PAYLOAD *)GET_GUID_HOB_DATA (FirstHob);
  if (!SkValidateTpmHobPayload (Payload)) {
    return EFI_SUCCESS;
  }

  CrbReg = (PTP_CRB_REGISTERS_PTR)(UINTN)Payload->MmioBase;
  if (MmioRead8 ((UINTN)CrbReg) == 0xFFU) {
    return EFI_SUCCESS;
  }

  IntfId.Uint32 = MmioRead32 ((UINTN)&CrbReg->InterfaceId);
  if (IntfId.Bits.InterfaceType != PTP_INTERFACE_IDENTIFIER_INTERFACE_TYPE_CRB) {
    // Reject non-CRB (TIS/FIFO) devices.
    return EFI_SUCCESS;
  }

  mCrbBase    = Payload->MmioBase;
  mIdleByPass = (UINT8)IntfId.Bits.CapCRBIdleBypass;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
Tpm2RequestUseTpm (
  VOID
  )
{
  PTP_CRB_REGISTERS_PTR  CrbReg;

  if (mCrbBase == 0ULL) {
    return EFI_NOT_FOUND;
  }

  CrbReg = (PTP_CRB_REGISTERS_PTR)(UINTN)mCrbBase;
  if (MmioRead8 ((UINTN)CrbReg) == 0xFFU) {
    return EFI_NOT_FOUND;
  }

  MmioWrite32 ((UINTN)&CrbReg->LocalityControl, PTP_CRB_LOCALITY_CONTROL_REQUEST_ACCESS);
  return SkCrbWaitRegisterBits (
           &CrbReg->LocalityStatus,
           PTP_CRB_LOCALITY_STATUS_GRANTED,
           0U,
           PTP_TIMEOUT_A
           );
}

EFI_STATUS
EFIAPI
Tpm2SubmitCommand (
  IN     UINT32  InputParameterBlockSize,
  IN     UINT8   *InputParameterBlock,
  IN OUT UINT32  *OutputParameterBlockSize,
  IN     UINT8   *OutputParameterBlock
  )
{
  PTP_CRB_REGISTERS_PTR  CrbReg;
  EFI_STATUS             Status;
  UINT32                 Index;
  UINT32                 TpmOutSize;
  UINT16                 Data16;
  UINT32                 Data32;
  UINT8                  RetryCnt;

  if (mCrbBase == 0ULL) {
    return EFI_NOT_FOUND;
  }

  if ((InputParameterBlock == NULL) ||
      (OutputParameterBlock == NULL) ||
      (OutputParameterBlockSize == NULL) ||
      (InputParameterBlockSize == 0U))
  {
    return EFI_INVALID_PARAMETER;
  }

  CrbReg = (PTP_CRB_REGISTERS_PTR)(UINTN)mCrbBase;
  if (InputParameterBlockSize > sizeof (CrbReg->CrbDataBuffer)) {
    return EFI_INVALID_PARAMETER;
  }

  RetryCnt = 0;
  while (TRUE) {
    if ((mIdleByPass == 0U) &&
        ((MmioRead32 ((UINTN)&CrbReg->CrbControlStatus) & PTP_CRB_CONTROL_AREA_STATUS_TPM_IDLE) == 0U))
    {
      Status = SkCrbWaitRegisterBits (
                 &CrbReg->CrbControlStatus,
                 PTP_CRB_CONTROL_AREA_STATUS_TPM_IDLE,
                 0U,
                 PTP_TIMEOUT_C
                 );
      if (EFI_ERROR (Status)) {
        RetryCnt++;
        if (RetryCnt < SK_RETRY_CNT_MAX) {
          MmioWrite32 ((UINTN)&CrbReg->CrbControlRequest, PTP_CRB_CONTROL_AREA_REQUEST_GO_IDLE);
          continue;
        }

        Status = EFI_DEVICE_ERROR;
        goto GoIdleExit;
      }
    }

    MmioWrite32 ((UINTN)&CrbReg->CrbControlRequest, PTP_CRB_CONTROL_AREA_REQUEST_COMMAND_READY);
    Status = SkCrbWaitRegisterBits (
               &CrbReg->CrbControlRequest,
               0U,
               PTP_CRB_CONTROL_AREA_REQUEST_COMMAND_READY,
               PTP_TIMEOUT_C
               );
    if (EFI_ERROR (Status)) {
      RetryCnt++;
      if (RetryCnt < SK_RETRY_CNT_MAX) {
        MmioWrite32 ((UINTN)&CrbReg->CrbControlRequest, PTP_CRB_CONTROL_AREA_REQUEST_GO_IDLE);
        continue;
      }

      Status = EFI_DEVICE_ERROR;
      goto GoIdleExit;
    }

    Status = SkCrbWaitRegisterBits (
               &CrbReg->CrbControlStatus,
               0U,
               PTP_CRB_CONTROL_AREA_STATUS_TPM_IDLE,
               PTP_TIMEOUT_C
               );
    if (EFI_ERROR (Status)) {
      RetryCnt++;
      if (RetryCnt < SK_RETRY_CNT_MAX) {
        MmioWrite32 ((UINTN)&CrbReg->CrbControlRequest, PTP_CRB_CONTROL_AREA_REQUEST_GO_IDLE);
        continue;
      }

      Status = EFI_DEVICE_ERROR;
      goto GoIdleExit;
    }

    break;
  }

  for (Index = 0; Index < InputParameterBlockSize; Index++) {
    MmioWrite8 ((UINTN)&CrbReg->CrbDataBuffer[Index], InputParameterBlock[Index]);
  }

  MmioWrite32 ((UINTN)&CrbReg->CrbControlCommandAddressHigh, (UINT32)RShiftU64 ((UINTN)CrbReg->CrbDataBuffer, 32));
  MmioWrite32 ((UINTN)&CrbReg->CrbControlCommandAddressLow, (UINT32)(UINTN)CrbReg->CrbDataBuffer);
  MmioWrite32 ((UINTN)&CrbReg->CrbControlCommandSize, sizeof (CrbReg->CrbDataBuffer));
  MmioWrite64 ((UINTN)&CrbReg->CrbControlResponseAddrss, (UINT64)(UINTN)CrbReg->CrbDataBuffer);
  MmioWrite32 ((UINTN)&CrbReg->CrbControlResponseSize, sizeof (CrbReg->CrbDataBuffer));

  MmioWrite32 ((UINTN)&CrbReg->CrbControlStart, PTP_CRB_CONTROL_START);
  Status = SkCrbWaitRegisterBits (
             &CrbReg->CrbControlStart,
             0U,
             PTP_CRB_CONTROL_START,
             SK_PTP_TIMEOUT_MAX
             );
  if (EFI_ERROR (Status)) {
    MmioWrite32 ((UINTN)&CrbReg->CrbControlCancel, PTP_CRB_CONTROL_CANCEL);
    Status = SkCrbWaitRegisterBits (
               &CrbReg->CrbControlStart,
               0U,
               PTP_CRB_CONTROL_START,
               PTP_TIMEOUT_B
               );
    MmioWrite32 ((UINTN)&CrbReg->CrbControlCancel, 0U);
    if (EFI_ERROR (Status)) {
      Status = EFI_DEVICE_ERROR;
      goto GoIdleExit;
    }
  }

  if (*OutputParameterBlockSize < sizeof (TPM2_RESPONSE_HEADER)) {
    Status = EFI_BUFFER_TOO_SMALL;
    goto GoIdleExit;
  }

  for (Index = 0; Index < sizeof (TPM2_RESPONSE_HEADER); Index++) {
    OutputParameterBlock[Index] = MmioRead8 ((UINTN)&CrbReg->CrbDataBuffer[Index]);
  }

  CopyMem (&Data16, OutputParameterBlock, sizeof (UINT16));
  if (SwapBytes16 (Data16) == TPM_ST_RSP_COMMAND) {
    Status = EFI_UNSUPPORTED;
    goto GoIdleExit;
  }

  CopyMem (&Data32, OutputParameterBlock + 2, sizeof (UINT32));
  TpmOutSize = SwapBytes32 (Data32);
  if ((TpmOutSize < sizeof (TPM2_RESPONSE_HEADER)) ||
      (TpmOutSize > sizeof (CrbReg->CrbDataBuffer)))
  {
    Status = EFI_DEVICE_ERROR;
    goto GoIdleExit;
  }

  if (*OutputParameterBlockSize < TpmOutSize) {
    *OutputParameterBlockSize = TpmOutSize;
    Status                    = EFI_BUFFER_TOO_SMALL;
    goto GoIdleExit;
  }

  *OutputParameterBlockSize = TpmOutSize;
  for (Index = sizeof (TPM2_RESPONSE_HEADER); Index < TpmOutSize; Index++) {
    OutputParameterBlock[Index] = MmioRead8 ((UINTN)&CrbReg->CrbDataBuffer[Index]);
  }

  Status = EFI_SUCCESS;

GoIdleExit:
  MmioWrite32 ((UINTN)&CrbReg->CrbControlRequest, PTP_CRB_CONTROL_AREA_REQUEST_GO_IDLE);
  return Status;
}

EFI_STATUS
EFIAPI
Tpm2RegisterTpm2DeviceLib (
  IN TPM2_DEVICE_INTERFACE  *Tpm2Device
  )
{
  (VOID)Tpm2Device;
  return EFI_UNSUPPORTED;
}
