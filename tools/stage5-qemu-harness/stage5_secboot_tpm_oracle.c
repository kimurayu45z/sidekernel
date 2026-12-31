/*
 * SideKernel Stage 5B Live UEFI Oracle:
 *   SMI-Free UEFI Secure Boot (`AuthVariableLib` + `DxeImageVerificationLib`)
 *   + CRB-Only TPM 2.0 Measured Boot (`Tcg2Dxe` + `DxeTpm2MeasureBootLib` + `swtpm`)
 *   + Post-EBS Non-Identity `SetVirtualAddressMap` + `"SKRS"` v1 Shutdown.
 */

#include <stdint.h>
#include <stddef.h>

#define EFIAPI __attribute__((ms_abi))
#define EFI_SUCCESS            0ULL
#define EFI_LOAD_ERROR         (0x8000000000000000ULL | 1ULL)
#define EFI_INVALID_PARAMETER  (0x8000000000000000ULL | 2ULL)
#define EFI_ACCESS_DENIED      (0x8000000000000000ULL | 15ULL)
#define EFI_SECURITY_VIOLATION (0x8000000000000000ULL | 26ULL)

#define EFI_LOADER_DATA              2U
#define EFI_RUNTIME_SERVICES_DATA    6U
#define EFI_MEMORY_RUNTIME     0x8000000000000000ULL
#define ALLOCATE_ANY_PAGES     0U
#define EFI_RESET_SHUTDOWN     2U

#define EFI_VARIABLE_NON_VOLATILE                           0x00000001U
#define EFI_VARIABLE_BOOTSERVICE_ACCESS                     0x00000002U
#define EFI_VARIABLE_RUNTIME_ACCESS                         0x00000004U
#define EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS  0x00000020U
#define VAR_ATTR_AUTH_NV_BS_RT (EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS)

#define EFI_FILE_MODE_READ     0x0000000000000001ULL

#define ORACLE_RESULT_PHYS     0x7F200000ULL
#define CHILD_MARKER_PHYS      0x7F200100ULL
#define CHILD_MARKER_MAGIC     0x534B3553U /* "SK5S" */
#define VIRT_OFFSET            0x0000008000000000ULL
#define PTE_P                  0x001ULL
#define PTE_RW                 0x002ULL
#define PTE_PS                 0x080ULL
#define PAGE_SIZE_4K           4096ULL
#define PAGE_SIZE_2M           (2ULL * 1024ULL * 1024ULL)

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
  uint32_t Type;
  uint32_t Pad;
  uint64_t PhysicalStart;
  uint64_t VirtualStart;
  uint64_t NumberOfPages;
  uint64_t Attribute;
} EFI_MEMORY_DESCRIPTOR;

typedef struct {
  uint8_t  Type;
  uint8_t  SubType;
  uint8_t  Length[2];
} EFI_DEVICE_PATH_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_SET_VIRTUAL_ADDRESS_MAP)(
  uint64_t MemoryMapSize, uint64_t DescriptorSize,
  uint32_t DescriptorVersion, EFI_MEMORY_DESCRIPTOR *VirtualMap
);
typedef EFI_STATUS (EFIAPI *EFI_GET_VARIABLE)(
  uint16_t *VariableName, EFI_GUID *VendorGuid,
  uint32_t *Attributes, uint64_t *DataSize, void *Data
);
typedef EFI_STATUS (EFIAPI *EFI_SET_VARIABLE)(
  uint16_t *VariableName, EFI_GUID *VendorGuid,
  uint32_t Attributes, uint64_t DataSize, void *Data
);
typedef void (EFIAPI *EFI_RESET_SYSTEM)(
  uint32_t ResetType, EFI_STATUS ResetStatus, uint64_t DataSize, void *ResetData
);

typedef struct {
  EFI_TABLE_HEADER            Hdr;
  void                       *GetTime;
  void                       *SetTime;
  void                       *GetWakeupTime;
  void                       *SetWakeupTime;
  EFI_SET_VIRTUAL_ADDRESS_MAP SetVirtualAddressMap;
  void                       *ConvertPointer;
  EFI_GET_VARIABLE            GetVariable;
  void                       *GetNextVariableName;
  EFI_SET_VARIABLE            SetVariable;
  void                       *GetNextHighMonotonicCount;
  EFI_RESET_SYSTEM            ResetSystem;
} EFI_RUNTIME_SERVICES;

typedef EFI_STATUS (EFIAPI *EFI_ALLOCATE_PAGES)(uint32_t Type, uint32_t MemoryType, uint64_t Pages, uint64_t *Memory);
typedef EFI_STATUS (EFIAPI *EFI_GET_MEMORY_MAP)(
  uint64_t *MemoryMapSize, EFI_MEMORY_DESCRIPTOR *MemoryMap,
  uint64_t *MapKey, uint64_t *DescriptorSize, uint32_t *DescriptorVersion
);
typedef EFI_STATUS (EFIAPI *EFI_ALLOCATE_POOL)(uint32_t PoolType, uint64_t Size, void **Buffer);
typedef EFI_STATUS (EFIAPI *EFI_FREE_POOL)(void *Buffer);
typedef EFI_STATUS (EFIAPI *EFI_HANDLE_PROTOCOL)(EFI_HANDLE Handle, EFI_GUID *Protocol, void **Interface);
typedef EFI_STATUS (EFIAPI *EFI_LOAD_IMAGE)(
  uint8_t BootPolicy, EFI_HANDLE ParentImageHandle, EFI_DEVICE_PATH_PROTOCOL *DevicePath,
  void *SourceBuffer, uint64_t SourceSize, EFI_HANDLE *ImageHandle
);
typedef EFI_STATUS (EFIAPI *EFI_START_IMAGE)(EFI_HANDLE ImageHandle, uint64_t *ExitDataSize, uint16_t **ExitData);
typedef EFI_STATUS (EFIAPI *EFI_EXIT_BOOT_SERVICES)(EFI_HANDLE ImageHandle, uint64_t MapKey);
typedef EFI_STATUS (EFIAPI *EFI_LOCATE_PROTOCOL)(EFI_GUID *Protocol, void *Registration, void **Interface);

typedef struct {
  EFI_TABLE_HEADER       Hdr;
  void                  *RaiseTPL;
  void                  *RestoreTPL;
  EFI_ALLOCATE_PAGES     AllocatePages;
  void                  *FreePages;
  EFI_GET_MEMORY_MAP     GetMemoryMap;
  EFI_ALLOCATE_POOL      AllocatePool;
  EFI_FREE_POOL          FreePool;
  void                  *CreateEvent;
  void                  *SetTimer;
  void                  *WaitForEvent;
  void                  *SignalEvent;
  void                  *CloseEvent;
  void                  *CheckEvent;
  void                  *InstallProtocolInterface;
  void                  *ReinstallProtocolInterface;
  void                  *UninstallProtocolInterface;
  EFI_HANDLE_PROTOCOL    HandleProtocol;
  void                  *Reserved;
  void                  *RegisterProtocolNotify;
  void                  *LocateHandle;
  void                  *LocateDevicePath;
  void                  *InstallConfigurationTable;
  EFI_LOAD_IMAGE         LoadImage;
  EFI_START_IMAGE        StartImage;
  void                  *Exit;
  void                  *UnloadImage;
  EFI_EXIT_BOOT_SERVICES ExitBootServices;
  void                  *GetNextMonotonicCount;
  void                  *Stall;
  void                  *SetWatchdogTimer;
  void                  *ConnectController;
  void                  *DisconnectController;
  void                  *OpenProtocol;
  void                  *CloseProtocol;
  void                  *OpenProtocolInformation;
  void                  *ProtocolsPerHandle;
  void                  *LocateHandleBuffer;
  EFI_LOCATE_PROTOCOL    LocateProtocol;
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
  uint64_t              NumberOfTableEntries;
  void                 *ConfigurationTable;
} EFI_SYSTEM_TABLE;

/* EFI_LOADED_IMAGE_PROTOCOL */
typedef struct {
  uint32_t                  Revision;
  EFI_HANDLE                ParentHandle;
  EFI_SYSTEM_TABLE         *SystemTable;
  EFI_HANDLE                DeviceHandle;
  EFI_DEVICE_PATH_PROTOCOL *FilePath;
  void                     *Reserved;
  uint32_t                  LoadOptionsSize;
  void                     *LoadOptions;
  void                     *ImageBase;
  uint64_t                  ImageSize;
  uint32_t                  ImageCodeType;
  uint32_t                  ImageDataType;
  void                     *Unload;
} EFI_LOADED_IMAGE_PROTOCOL;

/* EFI_FILE_PROTOCOL & EFI_SIMPLE_FILE_SYSTEM_PROTOCOL */
typedef struct _EFI_FILE_PROTOCOL EFI_FILE_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_FILE_OPEN)(
  EFI_FILE_PROTOCOL *This, EFI_FILE_PROTOCOL **NewHandle,
  uint16_t *FileName, uint64_t OpenMode, uint64_t Attributes
);
typedef EFI_STATUS (EFIAPI *EFI_FILE_CLOSE)(EFI_FILE_PROTOCOL *This);
typedef EFI_STATUS (EFIAPI *EFI_FILE_READ)(EFI_FILE_PROTOCOL *This, uint64_t *BufferSize, void *Buffer);
typedef EFI_STATUS (EFIAPI *EFI_FILE_GET_INFO)(
  EFI_FILE_PROTOCOL *This, EFI_GUID *InformationType, uint64_t *BufferSize, void *Buffer
);
struct _EFI_FILE_PROTOCOL {
  uint64_t          Revision;
  EFI_FILE_OPEN     Open;
  EFI_FILE_CLOSE    Close;
  void             *Delete;
  EFI_FILE_READ     Read;
  void             *Write;
  void             *GetPosition;
  void             *SetPosition;
  EFI_FILE_GET_INFO GetInfo;
};

typedef struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_SIMPLE_FILE_SYSTEM_OPEN_VOLUME)(
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This, EFI_FILE_PROTOCOL **Root
);
struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
  uint64_t                           Revision;
  EFI_SIMPLE_FILE_SYSTEM_OPEN_VOLUME OpenVolume;
};

/* EFI_TCG2_PROTOCOL */
typedef struct {
  uint8_t Major;
  uint8_t Minor;
} EFI_TCG2_VERSION;

typedef struct {
  uint8_t          Size;
  EFI_TCG2_VERSION StructureVersion;
  EFI_TCG2_VERSION ProtocolVersion;
  uint32_t         HashAlgorithmBitmap;
  uint32_t         SupportedEventLogs;
  uint8_t          TPMPresentFlag;
  uint16_t         MaxCommandSize;
  uint16_t         MaxResponseSize;
  uint32_t         ManufacturerID;
  uint32_t         NumberOfPcrBanks;
  uint32_t         ActivePcrBanks;
} EFI_TCG2_BOOT_SERVICE_CAPABILITY;

typedef struct __attribute__((packed)) {
  uint32_t HeaderSize;
  uint16_t HeaderVersion;
  uint32_t PCRIndex;
  uint32_t EventType;
} EFI_TCG2_EVENT_HEADER;

typedef struct __attribute__((packed)) {
  uint32_t              Size;
  EFI_TCG2_EVENT_HEADER Header;
  uint8_t               Event[32];
} EFI_TCG2_EVENT_BUF;

typedef struct _EFI_TCG2_PROTOCOL EFI_TCG2_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_TCG2_GET_CAPABILITY)(
  EFI_TCG2_PROTOCOL *This, EFI_TCG2_BOOT_SERVICE_CAPABILITY *ProtocolCapability
);
typedef EFI_STATUS (EFIAPI *EFI_TCG2_HASH_LOG_EXTEND_EVENT)(
  EFI_TCG2_PROTOCOL *This, uint64_t Flags, uint64_t DataToHash,
  uint64_t DataToHashLen, EFI_TCG2_EVENT_BUF *EfiTcgEvent
);
typedef EFI_STATUS (EFIAPI *EFI_TCG2_SUBMIT_COMMAND)(
  EFI_TCG2_PROTOCOL *This,
  uint32_t InputParameterBlockSize, uint8_t *InputParameterBlock,
  uint32_t OutputParameterBlockSize, uint8_t *OutputParameterBlock
);
struct _EFI_TCG2_PROTOCOL {
  EFI_TCG2_GET_CAPABILITY        GetCapability;
  void                          *GetEventLog;
  EFI_TCG2_HASH_LOG_EXTEND_EVENT HashLogExtendEvent;
  EFI_TCG2_SUBMIT_COMMAND        SubmitCommand;
  void                          *GetActivePcrBanks;
  void                          *SetActivePcrBanks;
  void                          *GetResultOfSetActivePcrBanks;
};

/* Result structure at 0x7F20_0000 */
typedef struct {
  uint8_t  Magic[4];             /* +0:   "SK5!" */
  uint32_t Version;              /* +4:   1 */
  uint32_t StageReached;         /* +8:   1..6 */
  uint32_t AllPassed;            /* +12 */
  uint64_t Tcg2LocateStatus;     /* +16 */
  uint32_t TpmPresent;           /* +24 */
  uint32_t TpmActivePcrBanks;    /* +28 */
  uint32_t TpmManufacturerId;    /* +32 */
  uint32_t Pcr7NonZero;          /* +36 */
  uint64_t Tcg2ExtendStatus;     /* +40 */
  uint32_t InitialSetupMode;     /* +48 */
  uint32_t InitialSecureBoot;    /* +52 */
  uint64_t EnrollDbStatus;       /* +56 */
  uint64_t EnrollKekStatus;      /* +64 */
  uint64_t EnrollPkStatus;       /* +72 */
  uint32_t EnrolledSetupMode;    /* +80 */
  uint32_t EnrolledSecureBoot;   /* +84 */
  uint64_t TamperPkStatus;       /* +88 */
  uint64_t UnsignedLoadStatus;   /* +96 */
  uint32_t MarkerAfterUnsigned;  /* +104 */
  uint32_t MarkerAfterSigned;    /* +108 */
  uint64_t SignedLoadStatus;     /* +112 */
  uint64_t SignedStartStatus;    /* +120 */
  uint32_t Pcr4NonZero;          /* +128 */
  uint32_t VirtSecureBootVal;    /* +132 */
  uint64_t VirtGetVarStatus;     /* +136 */
  uint64_t EbsStatus;            /* +144 */
  uint64_t SetVirtStatus;        /* +152 */
  uint64_t UnmappedRtPages;      /* +160 */
  uint32_t Done;                 /* +168 */
  uint32_t Pad0;                 /* +172 */
  uint64_t FaultVector;          /* +176 */
  uint64_t FaultRip;             /* +184 */
  uint64_t FaultCr2;             /* +192 */
} SK_STAGE5_RESULT;

_Static_assert(offsetof(SK_STAGE5_RESULT, Done) == 168, "Done offset");
_Static_assert(offsetof(SK_STAGE5_RESULT, FaultVector) == 176, "FaultVector offset");
_Static_assert(offsetof(SK_STAGE5_RESULT, FaultRip) == 184, "FaultRip offset");
_Static_assert(offsetof(SK_STAGE5_RESULT, FaultCr2) == 192, "FaultCr2 offset");

extern void sk5_trap_pf(void);
__asm__(
  ".text\n"
  ".global sk5_trap_pf\n"
  "sk5_trap_pf:\n"
  "  movq $0x7F200000, %rdi\n"
  "  movq $14, 176(%rdi)\n"
  "  movq 8(%rsp), %rax\n"
  "  movq %rax, 184(%rdi)\n"
  "  movq %cr2, %rax\n"
  "  movq %rax, 192(%rdi)\n"
  "  mfence\n"
  "  movl $2, 168(%rdi)\n"
  "  mfence\n"
  "1: cli; hlt; jmp 1b\n"
);

static EFI_GUID gTcg2Guid = {
  0x607F766CU, 0x7455U, 0x42BEU, { 0x93, 0x0B, 0xE4, 0xD7, 0x6D, 0xB2, 0x72, 0x0F }
};
static EFI_GUID gLoadedImageGuid = {
  0x5B1B31A1U, 0x9562U, 0x11D2U, { 0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }
};
static EFI_GUID gSimpleFsGuid = {
  0x0964E5B22U, 0x6459U, 0x11D2U, { 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }
};
static EFI_GUID gDevicePathGuid = {
  0x09576E91U, 0x6D3FU, 0x11D2U, { 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }
};
static EFI_GUID gFileInfoGuid = {
  0x09576E92U, 0x6D3FU, 0x11D2U, { 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }
};
static EFI_GUID gEfiGlobalVarGuid = {
  0x8BE4DF61U, 0x93CAU, 0x11D2U, { 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C }
};
static EFI_GUID gEfiImgSecDbGuid = {
  0xD719B2CBU, 0x3D3AU, 0x4596U, { 0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F }
};

static void zero_vol(void *dst, uint64_t len) {
  volatile uint8_t *p = (volatile uint8_t *)dst;
  for (uint64_t i = 0; i < len; ++i) p[i] = 0;
}

static void copy_mem(void *dst, const void *src, uint64_t len) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (uint64_t i = 0; i < len; ++i) d[i] = s[i];
}

static uint32_t tpm2_read_sha256_pcr_nonzero(EFI_TCG2_PROTOCOL *Tcg2, uint8_t pcr_idx) {
  uint8_t cmd[20] = {
    0x80, 0x01,             /* TPM_ST_NO_SESSIONS */
    0x00, 0x00, 0x00, 0x14, /* size = 20 */
    0x00, 0x00, 0x01, 0x7E, /* TPM_CC_PCR_Read */
    0x00, 0x00, 0x00, 0x01, /* count = 1 */
    0x00, 0x0B,             /* TPM_ALG_SHA256 */
    0x03,                   /* sizeofSelect = 3 */
    0x00, 0x00, 0x00
  };
  cmd[17 + (pcr_idx / 8)] = (uint8_t)(1U << (pcr_idx % 8));
  uint8_t resp[128];
  zero_vol(resp, sizeof(resp));
  EFI_STATUS st = Tcg2->SubmitCommand(Tcg2, sizeof(cmd), cmd, sizeof(resp), resp);
  if (st != EFI_SUCCESS) return 0U;
  /* Check TPM_RC_SUCCESS at offset 6..10 */
  uint32_t rc = ((uint32_t)resp[6] << 24) | ((uint32_t)resp[7] << 16) |
                ((uint32_t)resp[8] << 8) | (uint32_t)resp[9];
  if (rc != 0U) return 0U;
  /*
   * Response layout:
   *  0..9:  TPM2_RESPONSE_HEADER (10B)
   * 10..13: pcrUpdateCounter (4B)
   * 14..23: pcrSelectionOut (count=4B, alg=2B, sz=1B, sel=3B -> 10B)
   * 24..27: pcrValues.count (4B, == 1)
   * 28..29: digests[0].size (2B, == 32)
   * 30..61: SHA-256 digest (32B)
   */
  uint16_t dlen = (uint16_t)(((uint16_t)resp[28] << 8) | (uint16_t)resp[29]);
  if (dlen != 32U) return 0U;
  uint8_t acc = 0U;
  for (uint32_t i = 0; i < 32U; ++i) acc |= resp[30U + i];
  return acc != 0U ? 1U : 0U;
}

static EFI_STATUS read_esp_file(
  EFI_BOOT_SERVICES *BS, EFI_FILE_PROTOCOL *Root,
  uint16_t *Path, uint8_t **OutBuf, uint64_t *OutSize
) {
  EFI_FILE_PROTOCOL *F = NULL;
  EFI_STATUS st = Root->Open(Root, &F, Path, EFI_FILE_MODE_READ, 0ULL);
  if (st != EFI_SUCCESS) return st;

  uint8_t info_buf[256];
  uint64_t info_sz = sizeof(info_buf);
  st = F->GetInfo(F, &gFileInfoGuid, &info_sz, info_buf);
  if (st != EFI_SUCCESS) { F->Close(F); return st; }

  /* EFI_FILE_INFO.FileSize is at offset 8 (uint64_t) */
  uint64_t fsz = 0;
  copy_mem(&fsz, info_buf + 8, sizeof(fsz));
  if (fsz == 0 || fsz > 1024ULL * 1024ULL) { F->Close(F); return EFI_LOAD_ERROR; }

  void *buf = NULL;
  st = BS->AllocatePool(EFI_LOADER_DATA, fsz, &buf);
  if (st != EFI_SUCCESS) { F->Close(F); return st; }

  uint64_t rsz = fsz;
  st = F->Read(F, &rsz, buf);
  F->Close(F);
  if (st != EFI_SUCCESS || rsz != fsz) { BS->FreePool(buf); return EFI_LOAD_ERROR; }
  *OutBuf = (uint8_t *)buf;
  *OutSize = fsz;
  return EFI_SUCCESS;
}

/* Builds DevicePath = DevPath(DeviceHandle) + FilePathMediaNode(FilePath) + EndNode */
static EFI_DEVICE_PATH_PROTOCOL *build_file_dev_path(
  EFI_BOOT_SERVICES *BS, EFI_DEVICE_PATH_PROTOCOL *DevPath, const uint16_t *FilePath
) {
  uint64_t dev_len = 0;
  EFI_DEVICE_PATH_PROTOCOL *p = DevPath;
  while (!(p->Type == 0x7FU && p->SubType == 0xFFU)) {
    uint16_t nlen = (uint16_t)p->Length[0] | ((uint16_t)p->Length[1] << 8);
    if (nlen < 4U) return NULL;
    dev_len += nlen;
    p = (EFI_DEVICE_PATH_PROTOCOL *)((uint8_t *)p + nlen);
  }
  uint64_t chars = 0;
  while (FilePath[chars] != 0) chars++;
  uint16_t fnode_len = (uint16_t)(4U + (chars + 1U) * 2U);
  uint64_t total = dev_len + fnode_len + 4U;

  uint8_t *buf = NULL;
  if (BS->AllocatePool(EFI_LOADER_DATA, total, (void **)&buf) != EFI_SUCCESS) return NULL;
  copy_mem(buf, DevPath, dev_len);
  uint8_t *fn = buf + dev_len;
  fn[0] = 0x04U; /* MEDIA_DEVICE_PATH */
  fn[1] = 0x04U; /* MEDIA_FILEPATH_DP */
  fn[2] = (uint8_t)(fnode_len & 0xFFU);
  fn[3] = (uint8_t)((fnode_len >> 8) & 0xFFU);
  copy_mem(fn + 4, FilePath, (chars + 1U) * 2U);
  uint8_t *end = fn + fnode_len;
  end[0] = 0x7FU;
  end[1] = 0xFFU;
  end[2] = 0x04U;
  end[3] = 0x00U;
  return (EFI_DEVICE_PATH_PROTOCOL *)buf;
}

typedef struct { uint64_t Base; uint64_t Next; uint64_t Max; } PT_ALLOC;
static uint64_t *pt_alloc(PT_ALLOC *a) {
  if (a->Next >= a->Max) return NULL;
  uint64_t *p = (uint64_t *)(uintptr_t)(a->Base + a->Next * PAGE_SIZE_4K);
  a->Next++;
  zero_vol(p, PAGE_SIZE_4K);
  return p;
}

static int pt_ensure_4k(PT_ALLOC *a, uint64_t *pml4, uint64_t virt, uint64_t **out_pte) {
  uint64_t i4 = (virt >> 39) & 0x1FFULL;
  uint64_t i3 = (virt >> 30) & 0x1FFULL;
  uint64_t i2 = (virt >> 21) & 0x1FFULL;
  uint64_t i1 = (virt >> 12) & 0x1FFULL;
  uint64_t *pdpt = (pml4[i4] & PTE_P) ? (uint64_t *)(uintptr_t)(pml4[i4] & ~0xFFFULL) : pt_alloc(a);
  if (!pdpt) return 0;
  if (!(pml4[i4] & PTE_P)) pml4[i4] = ((uint64_t)(uintptr_t)pdpt) | PTE_P | PTE_RW;
  uint64_t *pd = (pdpt[i3] & PTE_P) ? (uint64_t *)(uintptr_t)(pdpt[i3] & ~0xFFFULL) : pt_alloc(a);
  if (!pd) return 0;
  if (!(pdpt[i3] & PTE_P)) pdpt[i3] = ((uint64_t)(uintptr_t)pd) | PTE_P | PTE_RW;
  uint64_t *pt;
  if (!(pd[i2] & PTE_P)) {
    pt = pt_alloc(a);
    if (!pt) return 0;
    pd[i2] = ((uint64_t)(uintptr_t)pt) | PTE_P | PTE_RW;
  } else if (pd[i2] & PTE_PS) {
    uint64_t hb = pd[i2] & ~0x1FFFFFULL;
    pt = pt_alloc(a);
    if (!pt) return 0;
    for (uint64_t k = 0; k < 512ULL; ++k) pt[k] = (hb + k * PAGE_SIZE_4K) | PTE_P | PTE_RW;
    pd[i2] = ((uint64_t)(uintptr_t)pt) | PTE_P | PTE_RW;
  } else {
    pt = (uint64_t *)(uintptr_t)(pd[i2] & ~0xFFFULL);
  }
  *out_pte = &pt[i1];
  return 1;
}

typedef struct __attribute__((packed)) {
  uint16_t OffsetLo; uint16_t Selector; uint8_t Ist; uint8_t TypeAttr;
  uint16_t OffsetMid; uint32_t OffsetHi; uint32_t Zero;
} IDT_GATE64;
typedef struct __attribute__((packed)) { uint16_t Limit; uint64_t Base; } IDTR64;

static void install_pf_idt(uint64_t idt_phys) {
  IDT_GATE64 *idt = (IDT_GATE64 *)(uintptr_t)idt_phys;
  zero_vol(idt, PAGE_SIZE_4K);
  uint16_t cs = 0;
  __asm__ __volatile__("mov %%cs, %0" : "=r"(cs));
  uint64_t h = (uint64_t)(uintptr_t)&sk5_trap_pf;
  idt[14].OffsetLo = (uint16_t)(h & 0xFFFFULL);
  idt[14].Selector = cs;
  idt[14].TypeAttr = 0x8EU;
  idt[14].OffsetMid = (uint16_t)((h >> 16) & 0xFFFFULL);
  idt[14].OffsetHi = (uint32_t)((h >> 32) & 0xFFFFFFFFULL);
  IDTR64 idtr = { (uint16_t)(256U * sizeof(IDT_GATE64) - 1U), idt_phys };
  __asm__ __volatile__("lidt %0" : : "m"(idtr));
}

static uint8_t get_u8_var(EFI_RUNTIME_SERVICES *RT, uint16_t *Name, EFI_GUID *Guid, uint8_t fallback) {
  uint8_t val = fallback;
  uint64_t sz = sizeof(val);
  EFI_STATUS st = RT->GetVariable(Name, Guid, NULL, &sz, &val);
  return (st == EFI_SUCCESS && sz == 1ULL) ? val : fallback;
}

EFI_STATUS EFIAPI EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  EFI_BOOT_SERVICES *BS = SystemTable->BootServices;
  EFI_RUNTIME_SERVICES *RT = SystemTable->RuntimeServices;

  volatile SK_STAGE5_RESULT *Res = (volatile SK_STAGE5_RESULT *)(uintptr_t)ORACLE_RESULT_PHYS;
  zero_vol((void *)(uintptr_t)ORACLE_RESULT_PHYS, sizeof(SK_STAGE5_RESULT));
  volatile uint32_t *ChildMarker = (volatile uint32_t *)(uintptr_t)CHILD_MARKER_PHYS;
  *ChildMarker = 0U;

  Res->Magic[0] = 'S'; Res->Magic[1] = 'K'; Res->Magic[2] = '5'; Res->Magic[3] = '!';
  Res->Version = 1U;
  Res->StageReached = 1U;
  __asm__ __volatile__("mfence" ::: "memory");

  /* ---- Stage 1: EFI_TCG2_PROTOCOL + real TPM 2.0 CRB PCR 7 extend & readback ---- */
  EFI_TCG2_PROTOCOL *Tcg2 = NULL;
  Res->Tcg2LocateStatus = BS->LocateProtocol(&gTcg2Guid, NULL, (void **)&Tcg2);
  if (Res->Tcg2LocateStatus == EFI_SUCCESS && Tcg2 != NULL) {
    EFI_TCG2_BOOT_SERVICE_CAPABILITY Cap;
    zero_vol(&Cap, sizeof(Cap));
    Cap.Size = (uint8_t)sizeof(Cap);
    if (Tcg2->GetCapability(Tcg2, &Cap) == EFI_SUCCESS) {
      Res->TpmPresent = Cap.TPMPresentFlag;
      Res->TpmActivePcrBanks = Cap.ActivePcrBanks;
      Res->TpmManufacturerId = Cap.ManufacturerID;
    }
    static const char kMsg[] = "SIDEKERNEL-STAGE5B-PCR7";
    EFI_TCG2_EVENT_BUF Ev;
    zero_vol(&Ev, sizeof(Ev));
    Ev.Header.HeaderSize = (uint32_t)sizeof(EFI_TCG2_EVENT_HEADER);
    Ev.Header.HeaderVersion = 1U;
    Ev.Header.PCRIndex = 7U;
    Ev.Header.EventType = 0x80000001U; /* EV_EFI_VARIABLE_DRIVER_CONFIG */
    copy_mem(Ev.Event, kMsg, sizeof(kMsg) - 1U);
    Ev.Size = (uint32_t)(sizeof(uint32_t) + sizeof(EFI_TCG2_EVENT_HEADER) + (sizeof(kMsg) - 1U));
    Res->Tcg2ExtendStatus = Tcg2->HashLogExtendEvent(Tcg2, 0ULL, (uint64_t)(uintptr_t)kMsg, sizeof(kMsg) - 1U, &Ev);
    Res->Pcr7NonZero = tpm2_read_sha256_pcr_nonzero(Tcg2, 7U);
  }
  Res->StageReached = 2U;
  __asm__ __volatile__("mfence" ::: "memory");

  /* ---- Stage 2: SMI-free UEFI Secure Boot enrollment (db -> KEK -> PK) ---- */
  Res->InitialSetupMode = get_u8_var(RT, (uint16_t *)L"SetupMode", &gEfiGlobalVarGuid, 0xFFU);
  Res->InitialSecureBoot = get_u8_var(RT, (uint16_t *)L"SecureBoot", &gEfiGlobalVarGuid, 0xFFU);

  EFI_LOADED_IMAGE_PROTOCOL *Loaded = NULL;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs = NULL;
  EFI_DEVICE_PATH_PROTOCOL *DevPath = NULL;
  EFI_FILE_PROTOCOL *Root = NULL;
  if (BS->HandleProtocol(ImageHandle, &gLoadedImageGuid, (void **)&Loaded) == EFI_SUCCESS &&
      Loaded != NULL &&
      BS->HandleProtocol(Loaded->DeviceHandle, &gSimpleFsGuid, (void **)&Fs) == EFI_SUCCESS &&
      BS->HandleProtocol(Loaded->DeviceHandle, &gDevicePathGuid, (void **)&DevPath) == EFI_SUCCESS &&
      Fs->OpenVolume(Fs, &Root) == EFI_SUCCESS) {
    uint8_t *buf = NULL;
    uint64_t sz = 0;

    if (read_esp_file(BS, Root, (uint16_t *)L"\\EFI\\BOOT\\DB.AUTH", &buf, &sz) == EFI_SUCCESS) {
      Res->EnrollDbStatus = RT->SetVariable((uint16_t *)L"db", &gEfiImgSecDbGuid, VAR_ATTR_AUTH_NV_BS_RT, sz, buf);
      BS->FreePool(buf);
    } else {
      Res->EnrollDbStatus = EFI_LOAD_ERROR;
    }

    if (read_esp_file(BS, Root, (uint16_t *)L"\\EFI\\BOOT\\KEK.AUTH", &buf, &sz) == EFI_SUCCESS) {
      Res->EnrollKekStatus = RT->SetVariable((uint16_t *)L"KEK", &gEfiGlobalVarGuid, VAR_ATTR_AUTH_NV_BS_RT, sz, buf);
      BS->FreePool(buf);
    } else {
      Res->EnrollKekStatus = EFI_LOAD_ERROR;
    }

    if (read_esp_file(BS, Root, (uint16_t *)L"\\EFI\\BOOT\\PK.AUTH", &buf, &sz) == EFI_SUCCESS) {
      Res->EnrollPkStatus = RT->SetVariable((uint16_t *)L"PK", &gEfiGlobalVarGuid, VAR_ATTR_AUTH_NV_BS_RT, sz, buf);
      BS->FreePool(buf);
    } else {
      Res->EnrollPkStatus = EFI_LOAD_ERROR;
    }

    Res->EnrolledSetupMode = get_u8_var(RT, (uint16_t *)L"SetupMode", &gEfiGlobalVarGuid, 0xFFU);
    Res->EnrolledSecureBoot = get_u8_var(RT, (uint16_t *)L"SecureBoot", &gEfiGlobalVarGuid, 0xFFU);

    /* Negative check: unauthenticated PK overwrite in User Mode MUST fail! */
    uint8_t bogus[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
    Res->TamperPkStatus = RT->SetVariable((uint16_t *)L"PK", &gEfiGlobalVarGuid, VAR_ATTR_AUTH_NV_BS_RT, sizeof(bogus), bogus);
    Res->StageReached = 3U;
    __asm__ __volatile__("mfence" ::: "memory");

    /* ---- Stage 3: DxeImageVerificationLib enforces Secure Boot on LoadImage() ---- */
    EFI_DEVICE_PATH_PROTOCOL *UnsignedDp = build_file_dev_path(BS, DevPath, (const uint16_t *)L"\\EFI\\BOOT\\UNSIGNED.EFI");
    EFI_HANDLE ChildHandle = NULL;
    Res->UnsignedLoadStatus = (UnsignedDp != NULL)
      ? BS->LoadImage(1U, ImageHandle, UnsignedDp, NULL, 0ULL, &ChildHandle)
      : EFI_LOAD_ERROR;
    if (Res->UnsignedLoadStatus == EFI_SUCCESS && ChildHandle != NULL) {
      BS->StartImage(ChildHandle, NULL, NULL);
    }
    Res->MarkerAfterUnsigned = *ChildMarker;

    EFI_DEVICE_PATH_PROTOCOL *SignedDp = build_file_dev_path(BS, DevPath, (const uint16_t *)L"\\EFI\\BOOT\\SIGNED.EFI");
    ChildHandle = NULL;
    Res->SignedLoadStatus = (SignedDp != NULL)
      ? BS->LoadImage(1U, ImageHandle, SignedDp, NULL, 0ULL, &ChildHandle)
      : EFI_LOAD_ERROR;
    if (Res->SignedLoadStatus == EFI_SUCCESS && ChildHandle != NULL) {
      Res->SignedStartStatus = BS->StartImage(ChildHandle, NULL, NULL);
    } else {
      Res->SignedStartStatus = EFI_LOAD_ERROR;
    }
    Res->MarkerAfterSigned = *ChildMarker;

    if (Tcg2 != NULL) {
      Res->Pcr4NonZero = tpm2_read_sha256_pcr_nonzero(Tcg2, 4U);
    }
    Root->Close(Root);
  }
  Res->StageReached = 4U;
  __asm__ __volatile__("mfence" ::: "memory");

  /* ---- Stage 4: ExitBootServices -> Non-Identity SetVirtualAddressMap -> Virtual GetVariable("SecureBoot") + SKRS ---- */
  uint64_t pt_base = 0, idt_base = 0, map_base = 0;
  if (BS->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 512ULL, &pt_base) != EFI_SUCCESS ||
      BS->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 1ULL, &idt_base) != EFI_SUCCESS ||
      BS->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 16ULL, &map_base) != EFI_SUCCESS) {
    Res->Done = 1U;
    for (;;) __asm__ __volatile__("cli; hlt");
  }

  uint64_t map_sz = 16ULL * PAGE_SIZE_4K, map_key = 0, desc_sz = 0;
  uint32_t desc_ver = 0;
  EFI_MEMORY_DESCRIPTOR *mmap = (EFI_MEMORY_DESCRIPTOR *)(uintptr_t)map_base;
  EFI_STATUS st = BS->GetMemoryMap(&map_sz, mmap, &map_key, &desc_sz, &desc_ver);
  if (st == EFI_SUCCESS) {
    st = BS->ExitBootServices(ImageHandle, map_key);
    if (st != EFI_SUCCESS) {
      map_sz = 16ULL * PAGE_SIZE_4K;
      if (BS->GetMemoryMap(&map_sz, mmap, &map_key, &desc_sz, &desc_ver) == EFI_SUCCESS) {
        st = BS->ExitBootServices(ImageHandle, map_key);
      }
    }
  }
  Res->EbsStatus = st;
  if (st != EFI_SUCCESS) {
    Res->Done = 1U;
    for (;;) __asm__ __volatile__("cli; hlt");
  }

  PT_ALLOC alloc = { pt_base, 0ULL, 512ULL };
  uint64_t *pml4 = pt_alloc(&alloc);
  uint64_t *pdpt_low = pt_alloc(&alloc);
  pml4[0] = ((uint64_t)(uintptr_t)pdpt_low) | PTE_P | PTE_RW;
  for (uint64_t g = 0; g < 4ULL; ++g) {
    uint64_t *pd = pt_alloc(&alloc);
    pdpt_low[g] = ((uint64_t)(uintptr_t)pd) | PTE_P | PTE_RW;
    for (uint64_t e = 0; e < 512ULL; ++e) {
      pd[e] = (g * 0x40000000ULL + e * PAGE_SIZE_2M) | PTE_P | PTE_RW | PTE_PS;
    }
  }

  uint64_t n_desc = map_sz / desc_sz;
  uint64_t unmapped_pages = 0ULL;
  for (uint64_t i = 0; i < n_desc; ++i) {
    EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((uint8_t *)mmap + i * desc_sz);
    if (d->Attribute & EFI_MEMORY_RUNTIME) {
      d->VirtualStart = d->PhysicalStart + VIRT_OFFSET;
      for (uint64_t p = 0; p < d->NumberOfPages; ++p) {
        uint64_t pa = d->PhysicalStart + p * PAGE_SIZE_4K;
        uint64_t va = pa + VIRT_OFFSET;
        uint64_t *pte_hi = NULL, *pte_lo = NULL;
        if (pt_ensure_4k(&alloc, pml4, va, &pte_hi)) *pte_hi = pa | PTE_P | PTE_RW;
        if (pa < 0x100000000ULL && pt_ensure_4k(&alloc, pml4, pa, &pte_lo)) {
          *pte_lo = 0ULL;
          unmapped_pages++;
        }
      }
    }
  }

  Res->SetVirtStatus = RT->SetVirtualAddressMap(map_sz, desc_sz, desc_ver, mmap);
  Res->UnmappedRtPages = unmapped_pages;
  Res->StageReached = 5U;

  install_pf_idt(idt_base);
  __asm__ __volatile__("mov %0, %%cr3" : : "r"((uint64_t)(uintptr_t)pml4) : "memory");

  EFI_RUNTIME_SERVICES *RT_virt = (EFI_RUNTIME_SERVICES *)(uintptr_t)((uint64_t)(uintptr_t)RT + VIRT_OFFSET);
  uint8_t sb_virt = 0xFFU;
  uint64_t sb_sz = sizeof(sb_virt);
  Res->VirtGetVarStatus = RT_virt->GetVariable((uint16_t *)L"SecureBoot", &gEfiGlobalVarGuid, NULL, &sb_sz, &sb_virt);
  Res->VirtSecureBootVal = sb_virt;

  Res->AllPassed = (
    Res->Tcg2LocateStatus == EFI_SUCCESS &&
    Res->TpmPresent == 1U &&
    (Res->TpmActivePcrBanks & 0x02U) != 0U &&
    Res->Tcg2ExtendStatus == EFI_SUCCESS &&
    Res->Pcr7NonZero == 1U &&
    Res->InitialSetupMode == 1U &&
    Res->InitialSecureBoot == 0U &&
    Res->EnrollDbStatus == EFI_SUCCESS &&
    Res->EnrollKekStatus == EFI_SUCCESS &&
    Res->EnrollPkStatus == EFI_SUCCESS &&
    Res->EnrolledSetupMode == 0U &&
    Res->EnrolledSecureBoot == 1U &&
    Res->TamperPkStatus != EFI_SUCCESS &&
    (Res->UnsignedLoadStatus == EFI_SECURITY_VIOLATION || Res->UnsignedLoadStatus == EFI_ACCESS_DENIED) &&
    Res->MarkerAfterUnsigned == 0U &&
    Res->SignedLoadStatus == EFI_SUCCESS &&
    Res->SignedStartStatus == EFI_SUCCESS &&
    Res->MarkerAfterSigned == CHILD_MARKER_MAGIC &&
    Res->Pcr4NonZero == 1U &&
    Res->EbsStatus == EFI_SUCCESS &&
    Res->SetVirtStatus == EFI_SUCCESS &&
    Res->UnmappedRtPages > 0ULL &&
    Res->VirtGetVarStatus == EFI_SUCCESS &&
    Res->VirtSecureBootVal == 1U
  ) ? 1U : 0U;

  Res->StageReached = 6U;
  Res->Done = 1U;
  __asm__ __volatile__("mfence" ::: "memory");

  RT_virt->ResetSystem(EFI_RESET_SHUTDOWN, EFI_SUCCESS, 0ULL, NULL);
  for (;;) __asm__ __volatile__("cli; hlt");
}
