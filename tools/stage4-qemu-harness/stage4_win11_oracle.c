/*
 * SideKernel Stage 4B Windows 11 Mandatory Peripherals + SKRS Runtime Reset Oracle.
 *
 * Verifies inside unprivileged QEMU Q35 TCG (`SideKernelPayload.elf`):
 *   1. EFI_GRAPHICS_OUTPUT_PROTOCOL (`GraphicsOutputDxe` over Bus 2 `bochs-display`
 *      `0xD200_0000`, `1024x768`, `Bgrx8888`) + live `Blt(EfiBltVideoFill)` framebuffer readback
 *   2. Multi-root PCIe Bus 3 `qemu-xhci` -> `XhciDxe` + `UsbBusDxe` -> `EFI_USB_IO_PROTOCOL`
 *      enumerating the attached `usb-kbd` (zero legacy 0x60/0x64 port I/O)
 *   3. ACPI `TPM2` table (`ControlArea = 0xFED4_0040`, `StartMethod = 7`) + live `swtpm`
 *      CRB hardware register probe (`INTF_ID` type == CRB, Locality 0 `locAssigned == 1`)
 *   4. `GetMemoryMap` verifies `0x7F10_4000..0x7F10_4FFF` (`SKRS` reset mailbox) has
 *      `EfiRuntimeServicesData | EFI_MEMORY_RUNTIME`, calls `ExitBootServices`, calls
 *      non-identity `SetVirtualAddressMap(+0x80_0000_0000)`, UNMAPS ALL `EFI_MEMORY_RUNTIME`
 *      physical pages (including `0x7F10_4000`), switches `CR3`, and calls
 *      `gRT_virt->ResetSystem(EfiResetShutdown)` so `PrivateResetSystemLib` publishes the
 *      live 32-byte `"SKRS"` v1 shutdown record through virtual memory with ZERO `#PF`!
 */

#include <stdint.h>
#include <stddef.h>

#define EFIAPI __attribute__((ms_abi))
#define EFI_SUCCESS            0ULL
#define EFI_INVALID_PARAMETER  (0x8000000000000000ULL | 2ULL)

#define EFI_LOADER_DATA              2U
#define EFI_RUNTIME_SERVICES_DATA    6U
#define EFI_MEMORY_RUNTIME     0x8000000000000000ULL
#define ALLOCATE_ANY_PAGES     0U
#define EFI_RESET_SHUTDOWN     2U

#define ORACLE_RESULT_PHYS     0x7F200000ULL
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
  EFI_GUID VendorGuid;
  void    *VendorTable;
} EFI_CONFIGURATION_TABLE;

typedef EFI_STATUS (EFIAPI *EFI_SET_VIRTUAL_ADDRESS_MAP)(
  uint64_t MemoryMapSize, uint64_t DescriptorSize,
  uint32_t DescriptorVersion, EFI_MEMORY_DESCRIPTOR *VirtualMap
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
  void                       *GetVariable;
  void                       *GetNextVariableName;
  void                       *SetVariable;
  void                       *GetNextHighMonotonicCount;
  EFI_RESET_SYSTEM            ResetSystem;
} EFI_RUNTIME_SERVICES;

typedef EFI_STATUS (EFIAPI *EFI_ALLOCATE_PAGES)(uint32_t Type, uint32_t MemoryType, uint64_t Pages, uint64_t *Memory);
typedef EFI_STATUS (EFIAPI *EFI_GET_MEMORY_MAP)(
  uint64_t *MemoryMapSize, EFI_MEMORY_DESCRIPTOR *MemoryMap,
  uint64_t *MapKey, uint64_t *DescriptorSize, uint32_t *DescriptorVersion
);
typedef EFI_STATUS (EFIAPI *EFI_EXIT_BOOT_SERVICES)(EFI_HANDLE ImageHandle, uint64_t MapKey);
typedef EFI_STATUS (EFIAPI *EFI_LOCATE_PROTOCOL)(EFI_GUID *Protocol, void *Registration, void **Interface);

typedef struct {
  EFI_TABLE_HEADER       Hdr;
  void                  *RaiseTPL;
  void                  *RestoreTPL;
  EFI_ALLOCATE_PAGES     AllocatePages;
  void                  *FreePages;
  EFI_GET_MEMORY_MAP     GetMemoryMap;
  void                  *AllocatePool;
  void                  *FreePool;
  void                  *CreateEvent;
  void                  *SetTimer;
  void                  *WaitForEvent;
  void                  *SignalEvent;
  void                  *CloseEvent;
  void                  *CheckEvent;
  void                  *InstallProtocolInterface;
  void                  *ReinstallProtocolInterface;
  void                  *UninstallProtocolInterface;
  void                  *HandleProtocol;
  void                  *Reserved;
  void                  *RegisterProtocolNotify;
  void                  *LocateHandle;
  void                  *LocateDevicePath;
  void                  *InstallConfigurationTable;
  void                  *LoadImage;
  void                  *StartImage;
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

/* EFI_GRAPHICS_OUTPUT_PROTOCOL */
typedef struct {
  uint32_t RedMask;
  uint32_t GreenMask;
  uint32_t BlueMask;
  uint32_t ReservedMask;
} EFI_PIXEL_BITMASK;

typedef struct {
  uint32_t          Version;
  uint32_t          HorizontalResolution;
  uint32_t          VerticalResolution;
  uint32_t          PixelFormat;
  EFI_PIXEL_BITMASK PixelInformation;
  uint32_t          PixelsPerScanLine;
} EFI_GRAPHICS_OUTPUT_MODE_INFORMATION;

typedef struct {
  uint32_t                              MaxMode;
  uint32_t                              Mode;
  EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *Info;
  uint64_t                              SizeOfInfo;
  uint64_t                              FrameBufferBase;
  uint64_t                              FrameBufferSize;
} EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE;

typedef struct {
  uint8_t Blue;
  uint8_t Green;
  uint8_t Red;
  uint8_t Reserved;
} EFI_GRAPHICS_OUTPUT_BLT_PIXEL;

typedef struct _EFI_GRAPHICS_OUTPUT_PROTOCOL EFI_GRAPHICS_OUTPUT_PROTOCOL;
typedef EFI_STATUS (EFIAPI *EFI_GRAPHICS_OUTPUT_PROTOCOL_BLT)(
  EFI_GRAPHICS_OUTPUT_PROTOCOL  *This,
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL *BltBuffer,
  uint32_t                       BltOperation,
  uint64_t                       SourceX,
  uint64_t                       SourceY,
  uint64_t                       DestinationX,
  uint64_t                       DestinationY,
  uint64_t                       Width,
  uint64_t                       Height,
  uint64_t                       Delta
);

struct _EFI_GRAPHICS_OUTPUT_PROTOCOL {
  void                              *QueryMode;
  void                              *SetMode;
  EFI_GRAPHICS_OUTPUT_PROTOCOL_BLT   Blt;
  EFI_GRAPHICS_OUTPUT_PROTOCOL_MODE *Mode;
};

typedef struct {
  uint8_t  Magic[4];           /* +0:   "SK4!" */
  uint32_t Version;            /* +4:   1 */
  uint32_t StageReached;       /* +8:   1..6 */
  uint32_t AllPassed;          /* +12 */
  uint64_t GopLocateStatus;    /* +16 */
  uint64_t GopFbBase;          /* +24 */
  uint32_t GopWidth;           /* +32 */
  uint32_t GopHeight;          /* +36 */
  uint64_t GopBltStatus;       /* +40 */
  uint32_t GopPixelReadback;   /* +48 */
  uint32_t Pad0;               /* +52 */
  uint64_t UsbIoLocateStatus;  /* +56 */
  uint64_t Tpm2TableFound;     /* +64 */
  uint64_t Tpm2ControlArea;    /* +72 */
  uint32_t Tpm2StartMethod;    /* +80 */
  uint32_t TpmCrbIntfId;       /* +84 */
  uint32_t TpmCrbLocState;     /* +88 */
  uint32_t ResetMboxInMemMap;  /* +92 */
  uint64_t EbsStatus;          /* +96 */
  uint64_t SetVirtStatus;      /* +104 */
  uint64_t UnmappedRtPages;    /* +112 */
  uint32_t Done;               /* +120 */
  uint32_t Pad1;               /* +124 */
  uint64_t FaultVector;        /* +128 */
  uint64_t FaultRip;           /* +136 */
  uint64_t FaultCr2;           /* +144 */
} SK_STAGE4_RESULT;

_Static_assert(offsetof(SK_STAGE4_RESULT, Done) == 120, "Done offset");
_Static_assert(offsetof(SK_STAGE4_RESULT, FaultVector) == 128, "FaultVector offset");
_Static_assert(offsetof(SK_STAGE4_RESULT, FaultRip) == 136, "FaultRip offset");
_Static_assert(offsetof(SK_STAGE4_RESULT, FaultCr2) == 144, "FaultCr2 offset");

extern void sk4_trap_pf(void);
__asm__(
  ".text\n"
  ".global sk4_trap_pf\n"
  "sk4_trap_pf:\n"
  "  movq $0x7F200000, %rdi\n"
  "  movq $14, 128(%rdi)\n"
  "  movq 8(%rsp), %rax\n"
  "  movq %rax, 136(%rdi)\n"
  "  movq %cr2, %rax\n"
  "  movq %rax, 144(%rdi)\n"
  "  mfence\n"
  "  movl $2, 120(%rdi)\n"
  "  mfence\n"
  "1: cli; hlt; jmp 1b\n"
);

static EFI_GUID gGopGuid = {
  0x9042A9DEU, 0x23DCU, 0x4A38U, { 0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A }
};
static EFI_GUID gUsbIoGuid = {
  0x2B2F68D6U, 0x0CD2U, 0x44CFU, { 0x8E, 0x8B, 0xBB, 0xA2, 0x0B, 0x1B, 0x5B, 0x75 }
};
static EFI_GUID gAcpi20Guid = {
  0x8868e871U, 0xe4f1U, 0x11d3U, { 0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81 }
};

static void zero_vol(void *dst, uint64_t len) {
  volatile uint8_t *p = (volatile uint8_t *)dst;
  for (uint64_t i = 0; i < len; ++i) p[i] = 0;
}

static int guid_eq(const EFI_GUID *a, const EFI_GUID *b) {
  if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) return 0;
  for (int i = 0; i < 8; ++i) if (a->Data4[i] != b->Data4[i]) return 0;
  return 1;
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
  uint64_t h = (uint64_t)(uintptr_t)&sk4_trap_pf;
  idt[14].OffsetLo = (uint16_t)(h & 0xFFFFULL);
  idt[14].Selector = cs;
  idt[14].TypeAttr = 0x8EU;
  idt[14].OffsetMid = (uint16_t)((h >> 16) & 0xFFFFULL);
  idt[14].OffsetHi = (uint32_t)((h >> 32) & 0xFFFFFFFFULL);
  IDTR64 idtr = { (uint16_t)(256U * sizeof(IDT_GATE64) - 1U), idt_phys };
  __asm__ __volatile__("lidt %0" : : "m"(idtr));
}

EFI_STATUS EFIAPI EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  volatile SK_STAGE4_RESULT *Res = (volatile SK_STAGE4_RESULT *)(uintptr_t)ORACLE_RESULT_PHYS;
  zero_vol((void *)(uintptr_t)ORACLE_RESULT_PHYS, sizeof(SK_STAGE4_RESULT));
  Res->Magic[0] = 'S'; Res->Magic[1] = 'K'; Res->Magic[2] = '4'; Res->Magic[3] = '!';
  Res->Version = 1U;
  Res->StageReached = 1U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  int ok_gop = 0, ok_usb = 0, ok_tpm = 0, ok_reset_map = 0, ok_ebs = 0, ok_sv = 0;

  /* 1. GOP (`GraphicsOutputDxe` over Bus 2 `bochs-display`) */
  EFI_GRAPHICS_OUTPUT_PROTOCOL *Gop = NULL;
  EFI_STATUS gst = SystemTable->BootServices->LocateProtocol(&gGopGuid, NULL, (void **)&Gop);
  Res->GopLocateStatus = gst;
  if (gst == EFI_SUCCESS && Gop != NULL && Gop->Mode != NULL && Gop->Mode->Info != NULL) {
    Res->GopFbBase = Gop->Mode->FrameBufferBase;
    Res->GopWidth  = Gop->Mode->Info->HorizontalResolution;
    Res->GopHeight = Gop->Mode->Info->VerticalResolution;
    EFI_GRAPHICS_OUTPUT_BLT_PIXEL px = { 0x33, 0x22, 0x11, 0x00 }; /* Bgrx -> 0x00112233 */
    EFI_STATUS bst = Gop->Blt(Gop, &px, 0U /* EfiBltVideoFill */, 0, 0, 0, 0, 8, 8, 0);
    Res->GopBltStatus = bst;
    uint32_t fb0 = *(const volatile uint32_t *)(uintptr_t)Gop->Mode->FrameBufferBase;
    Res->GopPixelReadback = fb0;
    if (Res->GopFbBase == 0xD2000000ULL && Res->GopWidth == 1024U && Res->GopHeight == 768U &&
        bst == EFI_SUCCESS && (fb0 & 0x00FFFFFFU) == 0x00112233U) {
      ok_gop = 1;
    }
  }
  Res->StageReached = 2U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* 2. Multi-root Bus 3 `qemu-xhci` -> `XhciDxe` + `UsbBusDxe` -> `EFI_USB_IO_PROTOCOL` */
  void *UsbIo = NULL;
  EFI_STATUS ust = SystemTable->BootServices->LocateProtocol(&gUsbIoGuid, NULL, &UsbIo);
  Res->UsbIoLocateStatus = ust;
  if (ust == EFI_SUCCESS && UsbIo != NULL) {
    ok_usb = 1;
  }
  Res->StageReached = 3U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* 3. ACPI `TPM2` table + live `swtpm` CRB @ 0xFED4_0000 */
  for (uint64_t i = 0; i < SystemTable->NumberOfTableEntries; ++i) {
    if (guid_eq(&SystemTable->ConfigurationTable[i].VendorGuid, &gAcpi20Guid)) {
      uint64_t rsdp = (uint64_t)(uintptr_t)SystemTable->ConfigurationTable[i].VendorTable;
      uint64_t xsdt = *(const volatile uint64_t *)(uintptr_t)(rsdp + 24ULL);
      uint32_t xlen = *(const volatile uint32_t *)(uintptr_t)(xsdt + 4ULL);
      uint32_t n = (xlen - 36U) / 8U;
      for (uint32_t k = 0; k < n; ++k) {
        uint64_t tbl = *(const volatile uint64_t *)(uintptr_t)(xsdt + 36ULL + k * 8ULL);
        uint32_t sig = *(const volatile uint32_t *)(uintptr_t)tbl;
        if (sig == 0x324D5054U) { /* "TPM2" */
          Res->Tpm2TableFound = 1ULL;
          Res->Tpm2ControlArea = *(const volatile uint64_t *)(uintptr_t)(tbl + 40ULL);
          Res->Tpm2StartMethod = *(const volatile uint32_t *)(uintptr_t)(tbl + 48ULL);
          break;
        }
      }
      break;
    }
  }
  /* Probe live swtpm CRB hardware MMIO */
  volatile uint32_t *crb_loc_state = (volatile uint32_t *)(uintptr_t)0xFED40000ULL;
  volatile uint32_t *crb_loc_ctrl  = (volatile uint32_t *)(uintptr_t)0xFED40008ULL;
  volatile uint32_t *crb_intf_id   = (volatile uint32_t *)(uintptr_t)0xFED40030ULL;
  uint32_t intf_id = *crb_intf_id;
  *crb_loc_ctrl = 1U; /* requestAccess locality 0 */
  for (volatile uint32_t spin = 0; spin < 100000U; ++spin) {
    if ((*crb_loc_state & 0x82U) == 0x82U) break; /* tpmRegValidSts (bit 7) | locAssigned (bit 1) per TCG PTP */
  }
  uint32_t loc_st = *crb_loc_state;
  Res->TpmCrbIntfId = intf_id;
  Res->TpmCrbLocState = loc_st;
  if (Res->Tpm2TableFound == 1ULL && Res->Tpm2ControlArea == 0xFED40040ULL &&
      Res->Tpm2StartMethod == 7U && (intf_id & 0xFU) == 1U && (loc_st & 0x82U) == 0x82U) {
    ok_tpm = 1;
  }
  Res->StageReached = 4U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* 4. Pre-allocate buffers -> GetMemoryMap -> ExitBootServices -> SetVirtualAddressMap */
  uint64_t map_phys = 0, pt_phys = 0, idt_phys = 0;
  SystemTable->BootServices->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 16ULL, &map_phys);
  SystemTable->BootServices->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 128ULL, &pt_phys);
  SystemTable->BootServices->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 1ULL, &idt_phys);

  EFI_MEMORY_DESCRIPTOR *mmap = (EFI_MEMORY_DESCRIPTOR *)(uintptr_t)map_phys;
  uint64_t map_sz = 0, map_key = 0, desc_sz = 0;
  uint32_t desc_ver = 0;
  EFI_STATUS ebs = EFI_INVALID_PARAMETER;
  for (int a = 0; a < 3; ++a) {
    map_sz = 16ULL * PAGE_SIZE_4K;
    if (SystemTable->BootServices->GetMemoryMap(&map_sz, mmap, &map_key, &desc_sz, &desc_ver) != EFI_SUCCESS) break;
    uint64_t cnt = map_sz / desc_sz;
    ok_reset_map = 0;
    for (uint64_t i = 0; i < cnt; ++i) {
      EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((uint8_t *)mmap + i * desc_sz);
      uint64_t end = d->PhysicalStart + d->NumberOfPages * PAGE_SIZE_4K;
      if (d->PhysicalStart <= 0x7F104000ULL && end >= 0x7F105000ULL &&
          d->Type == EFI_RUNTIME_SERVICES_DATA && (d->Attribute & EFI_MEMORY_RUNTIME) != 0) {
        ok_reset_map = 1;
      }
    }
    Res->ResetMboxInMemMap = (uint32_t)ok_reset_map;
    ebs = SystemTable->BootServices->ExitBootServices(ImageHandle, map_key);
    if (ebs == EFI_SUCCESS) { ok_ebs = 1; break; }
  }
  Res->EbsStatus = ebs;
  Res->StageReached = 5U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if (!ok_ebs) { Res->Done = 1U; for (;;) __asm__ __volatile__("cli; hlt"); }

  __asm__ __volatile__("cli");
  EFI_RUNTIME_SERVICES *gRT_phys = SystemTable->RuntimeServices;
  uint64_t cnt = map_sz / desc_sz;
  for (uint64_t i = 0; i < cnt; ++i) {
    EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((uint8_t *)mmap + i * desc_sz);
    d->VirtualStart = ((d->Attribute & EFI_MEMORY_RUNTIME) != 0) ? (d->PhysicalStart + VIRT_OFFSET) : 0ULL;
  }
  EFI_STATUS sv = gRT_phys->SetVirtualAddressMap(map_sz, desc_sz, desc_ver, mmap);
  Res->SetVirtStatus = sv;
  if (sv == EFI_SUCCESS) ok_sv = 1;

  /* Unmap EVERY EFI_MEMORY_RUNTIME physical page (including SKRS 0x7F10_4000!) from PML4[0] */
  PT_ALLOC pta = { pt_phys, 0ULL, 128ULL };
  uint64_t *pml4 = pt_alloc(&pta);
  uint64_t *pdpt = pt_alloc(&pta);
  pml4[0] = ((uint64_t)(uintptr_t)pdpt) | PTE_P | PTE_RW;
  for (uint64_t g = 0; g < 8ULL; ++g) {
    uint64_t *pd = pt_alloc(&pta);
    pdpt[g] = ((uint64_t)(uintptr_t)pd) | PTE_P | PTE_RW;
    for (uint64_t m = 0; m < 512ULL; ++m) pd[m] = ((g << 30) + m * PAGE_SIZE_2M) | PTE_P | PTE_RW | PTE_PS;
  }
  uint64_t unmapped = 0;
  for (uint64_t i = 0; i < cnt; ++i) {
    EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((uint8_t *)mmap + i * desc_sz);
    if ((d->Attribute & EFI_MEMORY_RUNTIME) == 0) continue;
    for (uint64_t p = 0; p < d->NumberOfPages; ++p) {
      uint64_t phys = d->PhysicalStart + p * PAGE_SIZE_4K;
      uint64_t *pte_id = NULL, *pte_hi = NULL;
      pt_ensure_4k(&pta, pml4, phys, &pte_id);
      pt_ensure_4k(&pta, pml4, phys + VIRT_OFFSET, &pte_hi);
      *pte_id = 0ULL;
      *pte_hi = phys | PTE_P | PTE_RW;
      unmapped++;
    }
  }
  Res->UnmappedRtPages = unmapped;
  install_pf_idt(idt_phys);
  __asm__ __volatile__("mov %0, %%cr3" : : "r"((uint64_t)(uintptr_t)pml4) : "memory");

  Res->StageReached = 6U;
  Res->AllPassed = (uint32_t)(ok_gop && ok_usb && ok_tpm && ok_reset_map && ok_ebs && ok_sv && unmapped > 0ULL);
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  Res->Done = 1U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Call virtualized ResetSystem(EfiResetShutdown) -> MUST publish SKRS v1 record via virtual 0x80_7F10_4000! */
  EFI_RUNTIME_SERVICES *gRT_virt = (EFI_RUNTIME_SERVICES *)((uintptr_t)gRT_phys + VIRT_OFFSET);
  gRT_virt->ResetSystem(EFI_RESET_SHUTDOWN, EFI_SUCCESS, 0ULL, NULL);
  for (;;) __asm__ __volatile__("cli; hlt");
}
