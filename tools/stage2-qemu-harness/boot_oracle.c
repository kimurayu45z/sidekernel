/*
 * SideKernel Stage 2 UEFI Verification Oracle (`\EFI\BOOT\BOOTX64.EFI`).
 *
 * Compiled offline as a freestanding PE32+ x86_64 EFI application and placed on
 * an emulated NVMe FAT32 ESP. Reaching `EfiMain` proves end-to-end execution of
 * UniversalPayloadEntry -> DxeMain -> HiiDatabaseDxe -> MmioOnlyCpuIo2Dxe ->
 * PciHostBridgeDxe -> PciBusDxe -> NvmExpressDxe -> DiskIoDxe -> PartitionDxe ->
 * EnglishDxe -> Fat -> BdsDxe.
 *
 * Writes a structured `SK_STAGE2_RESULT` record to physical `0x7F20_0000` verifying:
 *   1. Entry reached
 *   2. EFI_MP_SERVICES_PROTOCOL: 2/2 CPUs online (Patch 0004 MADT-scoped AP bring-up)
 *   3. gRT->GetTime(): returns EFI_SUCCESS with SKCK-seeded year 2026 (Patch 0007)
 *   4. gRT->SetVariable() + GetVariable(): EMU NV variable round-trip
 *   5. EFI_CPU_IO2_PROTOCOL->Io.Read(0x21): fails closed with EFI_UNSUPPORTED
 *   6. gRT->ResetSystem(EfiResetShutdown): invokes PrivateResetSystemLib cleanly.
 */

#include <stdint.h>
#include <stddef.h>

#define EFIAPI __attribute__((ms_abi))
#define EFI_SUCCESS            0ULL
#define EFI_UNSUPPORTED        (0x8000000000000000ULL | 3ULL)
#define EFI_VARIABLE_BOOTSERVICE_ACCESS 0x00000002U
#define EFI_VARIABLE_RUNTIME_ACCESS     0x00000004U
#define EFI_RESET_SHUTDOWN     2U

#define ORACLE_RESULT_PHYS     0x7F200000ULL

typedef uint64_t EFI_STATUS;
typedef void    *EFI_HANDLE;

typedef struct {
  uint32_t Data1;
  uint16_t Data2;
  uint16_t Data3;
  uint8_t  Data4[8];
} EFI_GUID;

typedef struct {
  uint64_t Signature;
  uint32_t Revision;
  uint32_t HeaderSize;
  uint32_t CRC32;
  uint32_t Reserved;
} EFI_TABLE_HEADER;

typedef struct {
  uint16_t Year;
  uint8_t  Month;
  uint8_t  Day;
  uint8_t  Hour;
  uint8_t  Minute;
  uint8_t  Second;
  uint8_t  Pad1;
  uint32_t Nanosecond;
  int16_t  TimeZone;
  uint8_t  Daylight;
  uint8_t  Pad2;
} EFI_TIME;

typedef EFI_STATUS (EFIAPI *EFI_GET_TIME)(EFI_TIME *Time, void *Capabilities);
typedef EFI_STATUS (EFIAPI *EFI_GET_VARIABLE)(uint16_t *Name, EFI_GUID *VendorGuid, uint32_t *Attrs, uint64_t *DataSize, void *Data);
typedef EFI_STATUS (EFIAPI *EFI_SET_VARIABLE)(uint16_t *Name, EFI_GUID *VendorGuid, uint32_t Attrs, uint64_t DataSize, void *Data);
typedef void       (EFIAPI *EFI_RESET_SYSTEM)(uint32_t ResetType, EFI_STATUS ResetStatus, uint64_t DataSize, void *ResetData);

typedef struct {
  EFI_TABLE_HEADER Hdr;
  EFI_GET_TIME     GetTime;
  void            *SetTime;
  void            *GetWakeupTime;
  void            *SetWakeupTime;
  void            *SetVirtualAddressMap;
  void            *ConvertPointer;
  EFI_GET_VARIABLE GetVariable;
  void            *GetNextVariableName;
  EFI_SET_VARIABLE SetVariable;
  void            *GetNextHighMonotonicCount;
  EFI_RESET_SYSTEM ResetSystem;
} EFI_RUNTIME_SERVICES;

typedef EFI_STATUS (EFIAPI *EFI_LOCATE_PROTOCOL)(EFI_GUID *Protocol, void *Registration, void **Interface);

typedef struct {
  EFI_TABLE_HEADER    Hdr;
  void               *RaiseTPL;
  void               *RestoreTPL;
  void               *AllocatePages;
  void               *FreePages;
  void               *GetMemoryMap;
  void               *AllocatePool;
  void               *FreePool;
  void               *CreateEvent;
  void               *SetTimer;
  void               *WaitForEvent;
  void               *SignalEvent;
  void               *CloseEvent;
  void               *CheckEvent;
  void               *InstallProtocolInterface;
  void               *ReinstallProtocolInterface;
  void               *UninstallProtocolInterface;
  void               *HandleProtocol;
  void               *Reserved;
  void               *RegisterProtocolNotify;
  void               *LocateHandle;
  void               *LocateDevicePath;
  void               *InstallConfigurationTable;
  void               *LoadImage;
  void               *StartImage;
  void               *Exit;
  void               *UnloadImage;
  void               *ExitBootServices;
  void               *GetNextMonotonicCount;
  void               *Stall;
  void               *SetWatchdogTimer;
  void               *ConnectController;
  void               *DisconnectController;
  void               *OpenProtocol;
  void               *CloseProtocol;
  void               *OpenProtocolInformation;
  void               *ProtocolsPerHandle;
  void               *LocateHandleBuffer;
  EFI_LOCATE_PROTOCOL LocateProtocol;
} EFI_BOOT_SERVICES;

typedef struct {
  EFI_TABLE_HEADER      Hdr;
  uint16_t             *FirmwareVendor;
  uint32_t              FirmwareRevision;
  EFI_HANDLE            ConsoleInHandle;
  void                 *ConIn;
  EFI_HANDLE            ConsoleOutHandle;
  void                 *ConOut;
  EFI_HANDLE            StandardErrorHandle;
  void                 *StdErr;
  EFI_RUNTIME_SERVICES *RuntimeServices;
  EFI_BOOT_SERVICES    *BootServices;
} EFI_SYSTEM_TABLE;

typedef struct _EFI_MP_SERVICES_PROTOCOL EFI_MP_SERVICES_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_GET_NUMBER_OF_PROCESSORS)(
  EFI_MP_SERVICES_PROTOCOL *This,
  uint64_t                 *NumberOfProcessors,
  uint64_t                 *NumberOfEnabledProcessors
);
struct _EFI_MP_SERVICES_PROTOCOL {
  EFI_MP_SERVICES_GET_NUMBER_OF_PROCESSORS GetNumberOfProcessors;
};

typedef struct _EFI_CPU_IO2_PROTOCOL EFI_CPU_IO2_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_CPU_IO2_PROTOCOL_IO_MEM)(
  EFI_CPU_IO2_PROTOCOL *This,
  uint32_t              Width,
  uint64_t              Address,
  uint64_t              Count,
  void                 *Buffer
);
typedef struct {
  EFI_CPU_IO2_PROTOCOL_IO_MEM Read;
  EFI_CPU_IO2_PROTOCOL_IO_MEM Write;
} EFI_CPU_IO2_PROTOCOL_ACCESS;
struct _EFI_CPU_IO2_PROTOCOL {
  EFI_CPU_IO2_PROTOCOL_ACCESS Mem;
  EFI_CPU_IO2_PROTOCOL_ACCESS Io;
};

typedef struct {
  uint8_t  Magic[4];           /* "SK2!" */
  uint32_t Version;            /* 1 */
  uint32_t StageReached;       /* 1..6 */
  uint32_t AllPassed;          /* 1 iff all 5 checks passed before ResetSystem */
  uint64_t MpLocateStatus;
  uint64_t MpCountStatus;
  uint64_t MpNumCpus;
  uint64_t MpNumEnabled;
  uint64_t GetTimeStatus;
  uint16_t TimeYear;
  uint8_t  TimeMonth;
  uint8_t  TimeDay;
  uint8_t  TimeHour;
  uint8_t  TimeMinute;
  uint8_t  TimeSecond;
  uint8_t  Pad0;
  uint64_t SetVarStatus;
  uint64_t GetVarStatus;
  uint32_t VarRoundTripVal;
  uint32_t Pad1;
  uint64_t CpuIo2LocateStatus;
  uint64_t CpuIo2PortReadStatus;
  uint32_t Done;               /* Written last with release fence */
} SK_STAGE2_RESULT;

static EFI_GUID gMpServicesGuid = {
  0x3fdda605U, 0xa76eU, 0x4f46U, { 0xad, 0x29, 0x12, 0xf4, 0x53, 0x1b, 0x3d, 0x08 }
};
static EFI_GUID gCpuIo2Guid = {
  0xad61f191U, 0xae5fU, 0x4c0eU, { 0xb9, 0xfa, 0xe8, 0x69, 0xd2, 0x88, 0xc6, 0x4f }
};
static EFI_GUID gProbeVarGuid = {
  0x534b3250U, 0x726fU, 0x6265U, { 0x81, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 }
};

EFI_STATUS EFIAPI EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  (void)ImageHandle;
  volatile SK_STAGE2_RESULT *Res = (volatile SK_STAGE2_RESULT *)(uintptr_t)ORACLE_RESULT_PHYS;

  Res->Done = 0U;
  Res->AllPassed = 0U;
  Res->Magic[0] = 'S';
  Res->Magic[1] = 'K';
  Res->Magic[2] = '2';
  Res->Magic[3] = '!';
  Res->Version = 1U;
  Res->StageReached = 1U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  int ok_mp = 0;
  int ok_time = 0;
  int ok_var = 0;
  int ok_cpuio2 = 0;

  /* Check 2: EFI_MP_SERVICES_PROTOCOL -> 2/2 CPUs online */
  EFI_MP_SERVICES_PROTOCOL *Mp = NULL;
  EFI_STATUS st = SystemTable->BootServices->LocateProtocol(&gMpServicesGuid, NULL, (void **)&Mp);
  Res->MpLocateStatus = st;
  if (st == EFI_SUCCESS && Mp != NULL) {
    uint64_t total = 0, enabled = 0;
    EFI_STATUS st2 = Mp->GetNumberOfProcessors(Mp, &total, &enabled);
    Res->MpCountStatus = st2;
    Res->MpNumCpus = total;
    Res->MpNumEnabled = enabled;
    if (st2 == EFI_SUCCESS && total == 2ULL && enabled == 2ULL) {
      ok_mp = 1;
    }
  }
  Res->StageReached = 2U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Check 3: gRT->GetTime() -> live SKCK v2 clock snapshot (2026-12-31) */
  EFI_TIME now = { 0 };
  EFI_STATUS tst = SystemTable->RuntimeServices->GetTime(&now, NULL);
  Res->GetTimeStatus = tst;
  Res->TimeYear = now.Year;
  Res->TimeMonth = now.Month;
  Res->TimeDay = now.Day;
  Res->TimeHour = now.Hour;
  Res->TimeMinute = now.Minute;
  Res->TimeSecond = now.Second;
  if (tst == EFI_SUCCESS && now.Year == 2026U && now.Month == 12U && now.Day == 31U) {
    ok_time = 1;
  }
  Res->StageReached = 3U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Check 4: gRT->SetVariable / GetVariable EMU NV round-trip */
  uint16_t var_name[] = { 'S','k','P','r','o','b','e', 0 };
  uint32_t write_val = 0x534B3256U;
  uint32_t read_val = 0U;
  uint64_t data_sz = sizeof(read_val);
  EFI_STATUS sv = SystemTable->RuntimeServices->SetVariable(
    var_name,
    &gProbeVarGuid,
    EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
    sizeof(write_val),
    &write_val
  );
  Res->SetVarStatus = sv;
  EFI_STATUS gv = SystemTable->RuntimeServices->GetVariable(
    var_name,
    &gProbeVarGuid,
    NULL,
    &data_sz,
    &read_val
  );
  Res->GetVarStatus = gv;
  Res->VarRoundTripVal = read_val;
  if (sv == EFI_SUCCESS && gv == EFI_SUCCESS && read_val == write_val) {
    ok_var = 1;
  }
  Res->StageReached = 4U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Check 5: EFI_CPU_IO2_PROTOCOL->Io.Read(0x21) MUST fail closed with EFI_UNSUPPORTED */
  EFI_CPU_IO2_PROTOCOL *CpuIo2 = NULL;
  EFI_STATUS io_loc = SystemTable->BootServices->LocateProtocol(&gCpuIo2Guid, NULL, (void **)&CpuIo2);
  Res->CpuIo2LocateStatus = io_loc;
  if (io_loc == EFI_SUCCESS && CpuIo2 != NULL) {
    uint8_t dummy = 0x5A;
    EFI_STATUS io_rd = CpuIo2->Io.Read(CpuIo2, 0U, 0x21ULL, 1ULL, &dummy);
    Res->CpuIo2PortReadStatus = io_rd;
    if (io_rd == EFI_UNSUPPORTED) {
      ok_cpuio2 = 1;
    }
  }
  Res->StageReached = 5U;
  Res->AllPassed = (uint32_t)(ok_mp && ok_time && ok_var && ok_cpuio2);
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  Res->Done = 1U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Check 6: Clean PrivateResetSystemLib shutdown (cli; hlt — never triggers 0xCF9 reset) */
  SystemTable->RuntimeServices->ResetSystem(EFI_RESET_SHUTDOWN, EFI_SUCCESS, 0ULL, NULL);

  for (;;) {
    __asm__ __volatile__("cli; hlt");
  }
}
