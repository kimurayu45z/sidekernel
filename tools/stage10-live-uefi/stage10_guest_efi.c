/*
 * SideKernel Stage 10 Signed UEFI Guest Verification Application (`BOOTX64.EFI`).
 *
 * Loaded from an exclusively VT-d-isolated PCIe NVMe ESP (`0000:01:00.0`) by the real
 * 37-module `SideKernelPayload.elf` running on CPUs 1 & 2, WHILE Host Debian Linux
 * 6.12 + `sidekernel.ko` (`dry_run=0`) runs LIVE on Host CPU 0!
 *
 * Verifies end-to-end two-kernel invariants:
 *   1. `SecureBoot == 1` and `SetupMode == 0` (proving `SideKernelPayload.elf` verified
 *      this Authenticode-signed `BOOTX64.EFI` against pre-seeded `"SKNV"` `db`/`KEK`/`PK`).
 *   2. `EFI_MP_SERVICES_PROTOCOL::GetNumberOfProcessors() == 2` (BSP CPU 1 + AP CPU 2).
 *   3. `gRT->GetTime()` (`PrivateTimeRuntimeDxe` -> `"SKCK"` v2 serviced live by Host
 *      Debian Linux 6.12 CPU 0) returns `EFI_SUCCESS` with `Year == 2026`.
 *   4. SMBIOS 3.0 (`_SM3_`) table present in `SystemTable->ConfigurationTable`.
 *   5. `gRT->SetVariable(L"Sk10Live", ...)` writes `"SK10_LIVE_OK"` into `"SKNV"` NVRAM.
 *   6. Publishes structured proof sentinel (`"SK10"`) to `0x5F20_0000` + `clflush` + `mfence`.
 *   7. Invokes `gRT->ResetSystem(EfiResetShutdown)` -> `"SKRS"` v1 so Host Linux 6.12
 *      reclaims VT-d NVMe + CPUs 1 & 2 cleanly (`online: 0-2`)!
 */
#include <stddef.h>
#include <stdint.h>

#define EFIAPI __attribute__((ms_abi))
#define EFI_SUCCESS 0ULL

#define PROBE_BASE_PHYS 0x5F200000ULL

#define VAR_ATTR_NV_BS_RT 0x00000007U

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
typedef EFI_STATUS (EFIAPI *EFI_GET_VARIABLE)(
  const uint16_t *VariableName, EFI_GUID *VendorGuid, uint32_t *Attributes,
  uint64_t *DataSize, void *Data
);
typedef EFI_STATUS (EFIAPI *EFI_SET_VARIABLE)(
  const uint16_t *VariableName, EFI_GUID *VendorGuid, uint32_t Attributes,
  uint64_t DataSize, const void *Data
);
typedef void (EFIAPI *EFI_RESET_SYSTEM)(
  uint32_t ResetType, EFI_STATUS ResetStatus, uint64_t DataSize, void *ResetData
);
typedef EFI_STATUS (EFIAPI *EFI_LOCATE_PROTOCOL)(
  EFI_GUID *Protocol, void *Registration, void **Interface
);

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

typedef struct {
  EFI_TABLE_HEADER    Hdr;
  void               *pad0[37];
  EFI_LOCATE_PROTOCOL LocateProtocol;
} EFI_BOOT_SERVICES;

typedef struct {
  EFI_GUID VendorGuid;
  void    *VendorTable;
} EFI_CONFIGURATION_TABLE;

typedef struct {
  EFI_TABLE_HEADER         Hdr;
  uint16_t                *FirmwareVendor;
  uint32_t                 FirmwareRevision;
  EFI_HANDLE               ConsoleInHandle;
  void                    *ConIn;
  EFI_HANDLE               ConsoleOutHandle;
  void                    *ConOut;
  EFI_HANDLE               StandardErrorHandle;
  void                    *StdErr;
  EFI_RUNTIME_SERVICES    *RuntimeServices;
  EFI_BOOT_SERVICES       *BootServices;
  uint64_t                 NumberOfTableEntries;
  EFI_CONFIGURATION_TABLE *ConfigurationTable;
} EFI_SYSTEM_TABLE;

typedef EFI_STATUS (EFIAPI *EFI_MP_GET_NUM_PROCS)(
  void *This, uint64_t *NumberOfProcessors, uint64_t *NumberOfEnabledProcessors
);

typedef struct {
  EFI_MP_GET_NUM_PROCS GetNumberOfProcessors;
} EFI_MP_SERVICES_PROTOCOL;

typedef struct {
  uint8_t  Magic[4];        /* "SK10" */
  uint32_t Version;         /* 1 */
  uint32_t SecureBoot;      /* MUST be 1 */
  uint32_t SetupMode;       /* MUST be 0 */
  uint32_t MpTotalCpus;     /* MUST be 2 */
  uint32_t MpEnabledCpus;   /* MUST be 2 */
  uint32_t GetTimeOk;       /* MUST be 1 */
  uint32_t TimeYear;        /* MUST be 2026 */
  uint32_t Smbios3Ok;       /* MUST be 1 */
  uint32_t NvramSetOk;      /* MUST be 1 */
  uint32_t AllPassed;       /* MUST be 1 */
  uint32_t Done;            /* MUST be 1 */
} STAGE10_RESULT;

static EFI_GUID gEfiGlobalVariableGuid = {
  0x8BE4DF61U, 0x93CAU, 0x11D2U, { 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C }
};
static EFI_GUID gEfiMpServiceProtocolGuid = {
  0x3FDDA605U, 0xA76EU, 0x4F46U, { 0xAD, 0x29, 0x12, 0xF4, 0x53, 0x1B, 0x3D, 0x08 }
};
static EFI_GUID gEfiSmbios3TableGuid = {
  0xF2FD1544U, 0x9794U, 0x4A2CU, { 0x99, 0x2E, 0xE5, 0xBB, 0xCF, 0x20, 0xE3, 0x94 }
};
static EFI_GUID gSideKernelTestVarGuid = {
  0x534B3130U, 0x2027U, 0x4A10U, { 0x90, 0x10, 0x53, 0x4B, 0x4C, 0x49, 0x56, 0x45 }
};

static int guid_eq(const EFI_GUID *a, const EFI_GUID *b) {
  if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) return 0;
  for (int i = 0; i < 8; ++i) {
    if (a->Data4[i] != b->Data4[i]) return 0;
  }
  return 1;
}

EFI_STATUS EFIAPI EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  (void)ImageHandle;
  volatile STAGE10_RESULT *res = (volatile STAGE10_RESULT *)PROBE_BASE_PHYS;
  res->Magic[0] = 'S';
  res->Magic[1] = 'K';
  res->Magic[2] = '1';
  res->Magic[3] = '0';
  res->Version = 1U;
  res->SecureBoot = 0xFFU;
  res->SetupMode = 0xFFU;
  res->MpTotalCpus = 0U;
  res->MpEnabledCpus = 0U;
  res->GetTimeOk = 0U;
  res->TimeYear = 0U;
  res->Smbios3Ok = 0U;
  res->NvramSetOk = 0U;
  res->AllPassed = 0U;
  res->Done = 0U;

  /* 1. Verify SecureBoot == 1 and SetupMode == 0 */
  uint8_t sb_val = 0U, sm_val = 1U;
  uint64_t sb_sz = sizeof(sb_val), sm_sz = sizeof(sm_val);
  static const uint16_t name_sb[] = u"SecureBoot";
  static const uint16_t name_sm[] = u"SetupMode";
  if (SystemTable->RuntimeServices->GetVariable(name_sb, &gEfiGlobalVariableGuid, NULL, &sb_sz, &sb_val) == EFI_SUCCESS) {
    res->SecureBoot = (uint32_t)sb_val;
  }
  if (SystemTable->RuntimeServices->GetVariable(name_sm, &gEfiGlobalVariableGuid, NULL, &sm_sz, &sm_val) == EFI_SUCCESS) {
    res->SetupMode = (uint32_t)sm_val;
  }

  /* 2. Verify SMP: 2 partition CPUs (CPU 1 BSP + CPU 2 AP) */
  EFI_MP_SERVICES_PROTOCOL *mp = NULL;
  if (SystemTable->BootServices->LocateProtocol(&gEfiMpServiceProtocolGuid, NULL, (void **)&mp) == EFI_SUCCESS && mp != NULL) {
    uint64_t total = 0ULL, enabled = 0ULL;
    if (mp->GetNumberOfProcessors(mp, &total, &enabled) == EFI_SUCCESS) {
      res->MpTotalCpus = (uint32_t)total;
      res->MpEnabledCpus = (uint32_t)enabled;
    }
  }

  /* 3. Call live gRT->GetTime() serviced by Host Debian Linux 6.12 CPU 0 over SKCK v2! */
  EFI_TIME now;
  now.Year = 0U;
  if (SystemTable->RuntimeServices->GetTime(&now, NULL) == EFI_SUCCESS &&
      now.Year == 2026U && now.Month == 12U && now.Day == 31U) {
    res->GetTimeOk = 1U;
    res->TimeYear = (uint32_t)now.Year;
  }

  /* 4. Verify SMBIOS 3.0 ("_SM3_") table present */
  for (uint64_t i = 0; i < SystemTable->NumberOfTableEntries; ++i) {
    if (guid_eq(&SystemTable->ConfigurationTable[i].VendorGuid, &gEfiSmbios3TableGuid)) {
      const uint8_t *ep = (const uint8_t *)SystemTable->ConfigurationTable[i].VendorTable;
      if (ep != NULL && ep[0] == '_' && ep[1] == 'S' && ep[2] == 'M' && ep[3] == '3' && ep[4] == '_') {
        res->Smbios3Ok = 1U;
      }
      break;
    }
  }

  /* 5. Write persistent UEFI variable into SKNV NVRAM store */
  static const uint16_t var_name[] = u"Sk10Live";
  static const uint8_t var_data[12] = { 'S','K','1','0','_','L','I','V','E','_','O','K' };
  if (SystemTable->RuntimeServices->SetVariable(
        var_name, &gSideKernelTestVarGuid, VAR_ATTR_NV_BS_RT, sizeof(var_data), var_data) == EFI_SUCCESS) {
    res->NvramSetOk = 1U;
  }

  res->AllPassed = (res->SecureBoot == 1U &&
                    res->SetupMode == 0U &&
                    res->MpTotalCpus == 2U &&
                    res->MpEnabledCpus == 2U &&
                    res->GetTimeOk == 1U &&
                    res->Smbios3Ok == 1U &&
                    res->NvramSetOk == 1U) ? 1U : 0U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  res->Done = 1U;
  __asm__ __volatile__("mfence; clflush (%0); mfence" :: "r"(res) : "memory");

  /* 6. Trigger clean SKRS v1 Shutdown so Host Linux 6.12 reclaims VT-d NVMe & CPUs 1..2! */
  SystemTable->RuntimeServices->ResetSystem(2U /* EfiResetShutdown */, EFI_SUCCESS, 0ULL, NULL);
  for (;;) {
    __asm__ __volatile__("cli; hlt");
  }
}
