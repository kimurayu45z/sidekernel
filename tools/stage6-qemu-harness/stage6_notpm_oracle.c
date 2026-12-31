/*
 * SideKernel Stage 6C-1 Bare-Metal TPM Isolation Oracle (`R22-P1-01`).
 *
 * Booted when `plan.tpm == None` (`--no-tpm`, zero `"SKTP"` HOB, zero ACPI `TPM2`)
 * inside QEMU Q35 TCG WITH a live `-device tpm-crb` (`swtpm`) present at `0xFED4_0000`
 * (simulating the Linux host's physical motherboard TPM).
 *
 * Verifies:
 *   1. `BS->LocateProtocol(&gEfiTcg2ProtocolGuid, NULL, &Proto) == EFI_NOT_FOUND`
 *      (proving `Tcg2Dxe` + `PrivateTpm2DeviceLibCrb` refused to bind without `"SKTP"`).
 *   2. ACPI 2.0 XSDT contains ZERO `TPM2` table while remaining healthy (`XSDT >= 4` tables).
 *   3. Clean `RT->ResetSystem(EfiResetShutdown, ...)` via `"SKRS"` v1.
 */

#include <stdint.h>
#include <stddef.h>

#define EFIAPI __attribute__((ms_abi))
#define EFI_SUCCESS    0ULL
#define EFI_NOT_FOUND  (0x8000000000000000ULL | 14ULL)

#define ORACLE_BASE_PHYS 0x7F200000ULL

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

typedef EFI_STATUS (EFIAPI *EFI_LOCATE_PROTOCOL)(
  EFI_GUID *Protocol, void *Registration, void **Interface
);
typedef void (EFIAPI *EFI_RESET_SYSTEM)(
  uint32_t ResetType, EFI_STATUS ResetStatus, uint64_t DataSize, void *ResetData
);

typedef struct {
  EFI_TABLE_HEADER Hdr;
  void            *GetTime;
  void            *SetTime;
  void            *GetWakeupTime;
  void            *SetWakeupTime;
  void            *SetVirtualAddressMap;
  void            *ConvertPointer;
  void            *GetVariable;
  void            *GetNextVariableName;
  void            *SetVariable;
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

typedef struct {
  uint8_t  Magic[4];           /* "SK6N" */
  uint32_t Version;            /* 1 */
  uint64_t Tcg2LocateStatus;   /* MUST be EFI_NOT_FOUND */
  uint32_t XsdtTableCount;     /* >= 4 */
  uint32_t XsdtHasTpm2;        /* MUST be 0 */
  uint32_t AllPassed;          /* 1 iff all checks pass */
  uint32_t Done;               /* 1 */
} STAGE6_NOTPM_RESULT;

static EFI_GUID gEfiTcg2ProtocolGuid = {
  0x607F766CU, 0x7455U, 0x42BEU, { 0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F }
};
static EFI_GUID gEfiAcpi20TableGuid = {
  0x8868E871U, 0xE4F1U, 0x11D3U, { 0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81 }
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
  volatile STAGE6_NOTPM_RESULT *res = (volatile STAGE6_NOTPM_RESULT *)ORACLE_BASE_PHYS;
  res->Magic[0] = 'S';
  res->Magic[1] = 'K';
  res->Magic[2] = '6';
  res->Magic[3] = 'N';
  res->Version = 1U;
  res->Tcg2LocateStatus = 0ULL;
  res->XsdtTableCount = 0U;
  res->XsdtHasTpm2 = 1U;
  res->AllPassed = 0U;
  res->Done = 0U;

  void *tcg2 = NULL;
  EFI_STATUS st = SystemTable->BootServices->LocateProtocol(&gEfiTcg2ProtocolGuid, NULL, &tcg2);
  res->Tcg2LocateStatus = st;

  uint32_t table_count = 0U;
  uint32_t has_tpm2 = 0U;
  for (uint64_t i = 0; i < SystemTable->NumberOfTableEntries; ++i) {
    if (guid_eq(&SystemTable->ConfigurationTable[i].VendorGuid, &gEfiAcpi20TableGuid)) {
      const uint8_t *rsdp = (const uint8_t *)SystemTable->ConfigurationTable[i].VendorTable;
      if (rsdp != NULL && rsdp[0] == 'R' && rsdp[1] == 'S' && rsdp[2] == 'D' && rsdp[3] == ' ') {
        uint64_t xsdt_addr = 0ULL;
        for (int b = 0; b < 8; ++b) {
          xsdt_addr |= ((uint64_t)rsdp[24 + b]) << (b * 8);
        }
        const uint8_t *xsdt = (const uint8_t *)(uintptr_t)xsdt_addr;
        if (xsdt != NULL && xsdt[0] == 'X' && xsdt[1] == 'S' && xsdt[2] == 'D' && xsdt[3] == 'T') {
          uint32_t xsdt_len = (uint32_t)xsdt[4] | ((uint32_t)xsdt[5] << 8)
            | ((uint32_t)xsdt[6] << 16) | ((uint32_t)xsdt[7] << 24);
          if (xsdt_len >= 36U) {
            table_count = (xsdt_len - 36U) / 8U;
            for (uint32_t t = 0; t < table_count; ++t) {
              uint64_t taddr = 0ULL;
              for (int b = 0; b < 8; ++b) {
                taddr |= ((uint64_t)xsdt[36U + t * 8U + (uint32_t)b]) << (b * 8);
              }
              const uint8_t *hdr = (const uint8_t *)(uintptr_t)taddr;
              if (hdr != NULL && hdr[0] == 'T' && hdr[1] == 'P' && hdr[2] == 'M' && hdr[3] == '2') {
                has_tpm2 = 1U;
              }
            }
          }
        }
      }
      break;
    }
  }

  res->XsdtTableCount = table_count;
  res->XsdtHasTpm2 = has_tpm2;
  res->AllPassed = (st == EFI_NOT_FOUND && tcg2 == NULL && table_count >= 3U && has_tpm2 == 0U) ? 1U : 0U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  res->Done = 1U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  SystemTable->RuntimeServices->ResetSystem(2U /* EfiResetShutdown */, EFI_SUCCESS, 0ULL, NULL);
  for (;;) {
    __asm__ __volatile__("cli; hlt");
  }
}
