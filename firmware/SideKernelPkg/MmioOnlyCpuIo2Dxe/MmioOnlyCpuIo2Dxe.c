/** @file
  SideKernel MMIO-only EFI_CPU_IO2_PROTOCOL DXE driver.

  Implements EFI_CPU_IO2_PROTOCOL.Mem.{Read,Write} via volatile MMIO helpers
  and fails closed on EFI_CPU_IO2_PROTOCOL.Io.{Read,Write} (EFI_UNSUPPORTED)
  so zero x86 IN/OUT instructions exist in the driver binary.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <PiDxe.h>
#include <Protocol/CpuIo2.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/UefiBootServicesTableLib.h>

STATIC EFI_HANDLE  mCpuIo2Handle = NULL;

STATIC CONST UINT8  mInStride[EfiCpuIoWidthMaximum] = {
  1, // EfiCpuIoWidthUint8
  2, // EfiCpuIoWidthUint16
  4, // EfiCpuIoWidthUint32
  8, // EfiCpuIoWidthUint64
  0, // EfiCpuIoWidthFifoUint8
  0, // EfiCpuIoWidthFifoUint16
  0, // EfiCpuIoWidthFifoUint32
  0, // EfiCpuIoWidthFifoUint64
  1, // EfiCpuIoWidthFillUint8
  2, // EfiCpuIoWidthFillUint16
  4, // EfiCpuIoWidthFillUint32
  8  // EfiCpuIoWidthFillUint64
};

STATIC CONST UINT8  mOutStride[EfiCpuIoWidthMaximum] = {
  1, // EfiCpuIoWidthUint8
  2, // EfiCpuIoWidthUint16
  4, // EfiCpuIoWidthUint32
  8, // EfiCpuIoWidthUint64
  1, // EfiCpuIoWidthFifoUint8
  2, // EfiCpuIoWidthFifoUint16
  4, // EfiCpuIoWidthFifoUint32
  8, // EfiCpuIoWidthFifoUint64
  0, // EfiCpuIoWidthFillUint8
  0, // EfiCpuIoWidthFillUint16
  0, // EfiCpuIoWidthFillUint32
  0  // EfiCpuIoWidthFillUint64
};

STATIC
EFI_STATUS
SkCpuIoCheckMmioParameter (
  IN EFI_CPU_IO_PROTOCOL_WIDTH  Width,
  IN UINT64                     Address,
  IN UINTN                      Count,
  IN VOID                       *Buffer
  )
{
  UINT64                     MaxCount;
  EFI_CPU_IO_PROTOCOL_WIDTH  BaseWidth;

  if (Buffer == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if ((UINT32)Width >= (UINT32)EfiCpuIoWidthMaximum) {
    return EFI_INVALID_PARAMETER;
  }

  if ((Width >= EfiCpuIoWidthFifoUint8) && (Width <= EfiCpuIoWidthFifoUint64)) {
    Count = 1;
  }

  BaseWidth = (EFI_CPU_IO_PROTOCOL_WIDTH)((UINT32)Width & 0x03u);

  if ((Address & ((UINT64)mInStride[BaseWidth] - 1u)) != 0u) {
    return EFI_UNSUPPORTED;
  }

  if (Count == 0u) {
    if (Address > (UINT64)MAX_ADDRESS) {
      return EFI_UNSUPPORTED;
    }
  } else {
    MaxCount = RShiftU64 ((UINT64)MAX_ADDRESS, (UINTN)BaseWidth);
    if (MaxCount < (UINT64)(Count - 1u)) {
      return EFI_UNSUPPORTED;
    }

    if (Address > LShiftU64 (MaxCount - (UINT64)Count + 1u, (UINTN)BaseWidth)) {
      return EFI_UNSUPPORTED;
    }
  }

  if (((UINTN)Buffer & ((MIN (sizeof (UINTN), (UINTN)mInStride[BaseWidth])) - 1u)) != 0u) {
    return EFI_UNSUPPORTED;
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
SkCpuMemoryServiceRead (
  IN  EFI_CPU_IO2_PROTOCOL       *This,
  IN  EFI_CPU_IO_PROTOCOL_WIDTH  Width,
  IN  UINT64                     Address,
  IN  UINTN                      Count,
  OUT VOID                       *Buffer
  )
{
  EFI_STATUS                 Status;
  UINT8                      InStride;
  UINT8                      OutStride;
  EFI_CPU_IO_PROTOCOL_WIDTH  OperationWidth;
  UINT8                      *Uint8Buffer;

  (VOID)This;

  Status = SkCpuIoCheckMmioParameter (Width, Address, Count, Buffer);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  InStride       = mInStride[Width];
  OutStride      = mOutStride[Width];
  OperationWidth = (EFI_CPU_IO_PROTOCOL_WIDTH)((UINT32)Width & 0x03u);

  for (Uint8Buffer = (UINT8 *)Buffer; Count > 0u; Address += InStride, Uint8Buffer += OutStride, Count--) {
    if (OperationWidth == EfiCpuIoWidthUint8) {
      *Uint8Buffer = MmioRead8 ((UINTN)Address);
    } else if (OperationWidth == EfiCpuIoWidthUint16) {
      *((UINT16 *)Uint8Buffer) = MmioRead16 ((UINTN)Address);
    } else if (OperationWidth == EfiCpuIoWidthUint32) {
      *((UINT32 *)Uint8Buffer) = MmioRead32 ((UINTN)Address);
    } else if (OperationWidth == EfiCpuIoWidthUint64) {
      *((UINT64 *)Uint8Buffer) = MmioRead64 ((UINTN)Address);
    }
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
SkCpuMemoryServiceWrite (
  IN EFI_CPU_IO2_PROTOCOL       *This,
  IN EFI_CPU_IO_PROTOCOL_WIDTH  Width,
  IN UINT64                     Address,
  IN UINTN                      Count,
  IN VOID                       *Buffer
  )
{
  EFI_STATUS                 Status;
  UINT8                      InStride;
  UINT8                      OutStride;
  EFI_CPU_IO_PROTOCOL_WIDTH  OperationWidth;
  UINT8                      *Uint8Buffer;

  (VOID)This;

  Status = SkCpuIoCheckMmioParameter (Width, Address, Count, Buffer);
  if (EFI_ERROR (Status)) {
    return Status;
  }

  InStride       = mInStride[Width];
  OutStride      = mOutStride[Width];
  OperationWidth = (EFI_CPU_IO_PROTOCOL_WIDTH)((UINT32)Width & 0x03u);

  for (Uint8Buffer = (UINT8 *)Buffer; Count > 0u; Address += InStride, Uint8Buffer += OutStride, Count--) {
    if (OperationWidth == EfiCpuIoWidthUint8) {
      MmioWrite8 ((UINTN)Address, *Uint8Buffer);
    } else if (OperationWidth == EfiCpuIoWidthUint16) {
      MmioWrite16 ((UINTN)Address, *((UINT16 *)Uint8Buffer));
    } else if (OperationWidth == EfiCpuIoWidthUint32) {
      MmioWrite32 ((UINTN)Address, *((UINT32 *)Uint8Buffer));
    } else if (OperationWidth == EfiCpuIoWidthUint64) {
      MmioWrite64 ((UINTN)Address, *((UINT64 *)Uint8Buffer));
    }
  }

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
SkCpuIoPortServiceUnsupported (
  IN EFI_CPU_IO2_PROTOCOL       *This,
  IN EFI_CPU_IO_PROTOCOL_WIDTH  Width,
  IN UINT64                     Address,
  IN UINTN                      Count,
  IN OUT VOID                   *Buffer
  )
{
  (VOID)This;
  (VOID)Width;
  (VOID)Address;
  (VOID)Count;
  (VOID)Buffer;
  return EFI_UNSUPPORTED;
}

STATIC EFI_CPU_IO2_PROTOCOL  mMmioOnlyCpuIo2 = {
  {
    SkCpuMemoryServiceRead,
    SkCpuMemoryServiceWrite
  },
  {
    SkCpuIoPortServiceUnsupported,
    SkCpuIoPortServiceUnsupported
  }
};

EFI_STATUS
EFIAPI
MmioOnlyCpuIo2Initialize (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  (VOID)ImageHandle;
  (VOID)SystemTable;

  return gBS->InstallMultipleProtocolInterfaces (
                &mCpuIo2Handle,
                &gEfiCpuIo2ProtocolGuid,
                &mMmioOnlyCpuIo2,
                NULL
                );
}
