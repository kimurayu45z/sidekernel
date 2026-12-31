/*
 * SideKernel Stage 3A / 3B UEFI Runtime & Virtual-Address Torture Oracle (`\EFI\BOOT\BOOTX64.EFI`).
 *
 * Exercises the full OS-kernel handoff boundary required by Windows 11 (`winload.efi` /
 * `ntoskrnl.exe`) and Linux `efistub`:
 *   1. MP Services (`2/2` CPUs) + `IA32_APIC_BASE` (MSR `0x1B`) inspection on BOTH CPU 1 and CPU 2
 *   2. ACPI 2.0 RSDP configuration table check (`0x7F00_0000`, `"RSD PTR "`)
 *   3. Pre-EBS `GetTime`, `SetVariable`/`GetVariable`, `MmioOnlyCpuIo2Dxe` fail-closed
 *   4. `GetMemoryMap()` exact descriptor types & attributes for `0x7F10_2000..0x7F10_3FFF`
 *      (`EfiRuntimeServicesData | EFI_MEMORY_RUNTIME`), `0x7F10_0000..0x7F10_1FFF`
 *      (`EfiACPIMemoryNVS`, NO `EFI_MEMORY_RUNTIME`), and `0x7F00_0000..0x7F07_FFFF`
 *      (`EfiACPIReclaimMemory`)
 *   5. `ExitBootServices()`
 *   6. Non-identity `SetVirtualAddressMap()` with `VirtualStart = PhysicalStart + 0x0000_0080_0000_0000`
 *   7. Fresh 4-level x86_64 page tables (`CR3` switch) that UNMAP EVERY `EFI_MEMORY_RUNTIME`
 *      physical page from `PML4[0]` (including `0x7F10_2000..0x7F10_3FFF`, `gRT`, and all runtime
 *      DXE driver code/data) and map them ONLY at `PML4[1]` (`+0x0000_0080_0000_0000`)!
 *      Any unconverted physical pointer anywhere in runtime firmware immediately fires `#PF`.
 *   8. Post-EBS virtualized `gRT_virt->GetTime()`, `gRT_virt->SetTime(2027-01-01 00:15:30 UTC)`,
 *      re-verified `gRT_virt->GetTime()`, `gRT_virt->GetVariable()` / `SetVariable()`, and
 *      `gRT_virt->ResetSystem(EfiResetShutdown)`.
 */

#include <stdint.h>
#include <stddef.h>

#define EFIAPI __attribute__((ms_abi))
#define EFI_SUCCESS            0ULL
#define EFI_INVALID_PARAMETER  (0x8000000000000000ULL | 2ULL)
#define EFI_UNSUPPORTED        (0x8000000000000000ULL | 3ULL)
#define EFI_BUFFER_TOO_SMALL   (0x8000000000000000ULL | 5ULL)

#define EFI_VARIABLE_NON_VOLATILE       0x00000001U
#define EFI_VARIABLE_BOOTSERVICE_ACCESS 0x00000002U
#define EFI_VARIABLE_RUNTIME_ACCESS     0x00000004U
#define EFI_RESET_SHUTDOWN     2U

#define EFI_LOADER_DATA              2U
#define EFI_RUNTIME_SERVICES_CODE    5U
#define EFI_RUNTIME_SERVICES_DATA    6U
#define EFI_ACPI_RECLAIM_MEMORY      9U
#define EFI_ACPI_MEMORY_NVS         10U
#define EFI_MEMORY_RUNTIME     0x8000000000000000ULL

#define ALLOCATE_ANY_PAGES     0U

#define ORACLE_RESULT_PHYS     0x7F200000ULL
#define VIRT_OFFSET            0x0000008000000000ULL /* 512 GiB -> PML4[1] */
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

typedef EFI_STATUS (EFIAPI *EFI_GET_TIME)(EFI_TIME *Time, void *Capabilities);
typedef EFI_STATUS (EFIAPI *EFI_SET_TIME)(EFI_TIME *Time);
typedef EFI_STATUS (EFIAPI *EFI_SET_VIRTUAL_ADDRESS_MAP)(
  uint64_t MemoryMapSize,
  uint64_t DescriptorSize,
  uint32_t DescriptorVersion,
  EFI_MEMORY_DESCRIPTOR *VirtualMap
);
typedef EFI_STATUS (EFIAPI *EFI_GET_VARIABLE)(uint16_t *Name, EFI_GUID *VendorGuid, uint32_t *Attrs, uint64_t *DataSize, void *Data);
typedef EFI_STATUS (EFIAPI *EFI_SET_VARIABLE)(uint16_t *Name, EFI_GUID *VendorGuid, uint32_t Attrs, uint64_t DataSize, void *Data);
typedef void       (EFIAPI *EFI_RESET_SYSTEM)(uint32_t ResetType, EFI_STATUS ResetStatus, uint64_t DataSize, void *ResetData);

typedef struct {
  EFI_TABLE_HEADER            Hdr;
  EFI_GET_TIME                GetTime;
  EFI_SET_TIME                SetTime;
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
  uint64_t *MemoryMapSize,
  EFI_MEMORY_DESCRIPTOR *MemoryMap,
  uint64_t *MapKey,
  uint64_t *DescriptorSize,
  uint32_t *DescriptorVersion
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

typedef struct _EFI_MP_SERVICES_PROTOCOL EFI_MP_SERVICES_PROTOCOL;
typedef void (EFIAPI *EFI_AP_PROCEDURE)(void *ProcedureArgument);
typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_GET_NUMBER_OF_PROCESSORS)(
  EFI_MP_SERVICES_PROTOCOL *This,
  uint64_t                 *NumberOfProcessors,
  uint64_t                 *NumberOfEnabledProcessors
);
typedef EFI_STATUS (EFIAPI *EFI_MP_SERVICES_STARTUP_THIS_AP)(
  EFI_MP_SERVICES_PROTOCOL *This,
  EFI_AP_PROCEDURE          Procedure,
  uint64_t                  ProcessorNumber,
  void                     *WaitEvent,
  uint64_t                  TimeoutInMicroseconds,
  void                     *ProcedureArgument,
  uint8_t                  *Finished
);
struct _EFI_MP_SERVICES_PROTOCOL {
  EFI_MP_SERVICES_GET_NUMBER_OF_PROCESSORS GetNumberOfProcessors;
  void                                    *GetProcessorInfo;
  void                                    *StartupAllAPs;
  EFI_MP_SERVICES_STARTUP_THIS_AP          StartupThisAP;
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

/* Structured Stage 3 oracle record at physical 0x7F20_0000 (280 bytes). */
typedef struct {
  uint8_t  Magic[4];                 /* +0:   "SK3!" */
  uint32_t Version;                  /* +4:   1 */
  uint32_t StageReached;             /* +8:   1..11 */
  uint32_t AllPassed;                /* +12:  1 iff every check passed */

  /* Stage 2: MP Services + APIC base MSRs */
  uint64_t MpNumCpus;                /* +16 */
  uint64_t MpNumEnabled;             /* +24 */
  uint64_t BspApicBase;              /* +32 */
  uint64_t ApApicBase;               /* +40 */
  uint64_t ApStartupStatus;          /* +48 */

  /* Stage 3: ACPI 2.0 RSDP */
  uint64_t AcpiRsdpAddr;             /* +56 */
  uint64_t AcpiRsdpSig;              /* +64 */

  /* Stage 4: Pre-EBS checks */
  uint64_t PreGetTimeStatus;         /* +72 */
  uint64_t PreVarStatus;             /* +80 */
  uint64_t CpuIo2PortReadStatus;     /* +88 */

  /* Stage 5: Memory Map descriptor assertions */
  uint32_t MemMapOkFlags;            /* +96: bit0=uefi_clock_rt, bit1=acpi_clock_nvs, bit2=acpi_reclaim */
  uint32_t RuntimeDescCount;         /* +100 */

  /* Stage 6-8: ExitBootServices + SetVirtualAddressMap + CR3 switch */
  uint64_t EbsStatus;                /* +104 */
  uint64_t SetVirtStatus;            /* +112 */
  uint64_t UnmappedRuntimePages;     /* +120 */

  /* Stage 9: Post-EBS virtualized GetTime -> SetTime -> GetTime */
  uint64_t PostGetTime1Status;       /* +128 */
  uint64_t PostSetTimeStatus;        /* +136 */
  uint64_t PostGetTime2Status;       /* +144 */
  uint16_t PostTime1Year;            /* +152 */
  uint16_t PostTime2Year;            /* +154 */
  uint8_t  PostTime2Month;           /* +156 */
  uint8_t  PostTime2Day;             /* +157 */
  uint8_t  PostTime2Hour;            /* +158 */
  uint8_t  PostTime2Minute;          /* +159 */

  /* Stage 10: Post-EBS virtualized GetVariable / SetVariable */
  uint64_t PostGetPreVarStatus;      /* +160 */
  uint32_t PostGetPreVarVal;         /* +168 */
  uint32_t PostGetNewVarVal;         /* +172 */
  uint64_t PostSetNewVarStatus;      /* +176 */
  uint64_t PostGetNewVarStatus;      /* +184 */

  /* Reserved padding up to +232 */
  uint64_t Reserved[5];              /* +192..+231 */

  /* Completion & exception trap diagnostics (exact offsets used by asm trap stubs) */
  uint32_t Done;                     /* +232: 1=pass/finished, 2=CPU fault trapped */
  uint32_t PadDone;                  /* +236 */
  uint64_t FaultVector;              /* +240 */
  uint64_t FaultErrorCode;           /* +248 */
  uint64_t FaultRip;                 /* +256 */
  uint64_t FaultCr2;                 /* +264 */
} SK_STAGE3_RESULT;

_Static_assert(offsetof(SK_STAGE3_RESULT, Done) == 232, "Done offset mismatch");
_Static_assert(offsetof(SK_STAGE3_RESULT, FaultVector) == 240, "FaultVector offset mismatch");
_Static_assert(offsetof(SK_STAGE3_RESULT, FaultErrorCode) == 248, "FaultErrorCode offset mismatch");
_Static_assert(offsetof(SK_STAGE3_RESULT, FaultRip) == 256, "FaultRip offset mismatch");
_Static_assert(offsetof(SK_STAGE3_RESULT, FaultCr2) == 264, "FaultCr2 offset mismatch");

/* Minimal 64-bit exception trap stubs for #GP (13) and #PF (14) after CR3 switch. */
extern void sk3_trap_gp(void);
extern void sk3_trap_pf(void);

__asm__(
  ".text\n"
  ".global sk3_trap_gp\n"
  "sk3_trap_gp:\n"
  "  movq $0x7F200000, %rdi\n"
  "  movq $13, 240(%rdi)\n"
  "  movq 0(%rsp), %rax\n"
  "  movq %rax, 248(%rdi)\n"
  "  movq 8(%rsp), %rax\n"
  "  movq %rax, 256(%rdi)\n"
  "  movq %cr2, %rax\n"
  "  movq %rax, 264(%rdi)\n"
  "  mfence\n"
  "  movl $2, 232(%rdi)\n"
  "  mfence\n"
  "1: cli; hlt; jmp 1b\n"
  ".global sk3_trap_pf\n"
  "sk3_trap_pf:\n"
  "  movq $0x7F200000, %rdi\n"
  "  movq $14, 240(%rdi)\n"
  "  movq 0(%rsp), %rax\n"
  "  movq %rax, 248(%rdi)\n"
  "  movq 8(%rsp), %rax\n"
  "  movq %rax, 256(%rdi)\n"
  "  movq %cr2, %rax\n"
  "  movq %rax, 264(%rdi)\n"
  "  mfence\n"
  "  movl $2, 232(%rdi)\n"
  "  mfence\n"
  "2: cli; hlt; jmp 2b\n"
);

static EFI_GUID gMpServicesGuid = {
  0x3fdda605U, 0xa76eU, 0x4f46U, { 0xad, 0x29, 0x12, 0xf4, 0x53, 0x1b, 0x3d, 0x08 }
};
static EFI_GUID gCpuIo2Guid = {
  0xad61f191U, 0xae5fU, 0x4c0eU, { 0xb9, 0xfa, 0xe8, 0x69, 0xd2, 0x88, 0xc6, 0x4f }
};
static EFI_GUID gAcpi20Guid = {
  0x8868e871U, 0xe4f1U, 0x11d3U, { 0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81 }
};
static EFI_GUID gProbeVarGuid = {
  0x534b3250U, 0x726fU, 0x6265U, { 0x81, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 }
};

static inline uint64_t rdmsr64(uint32_t msr) {
  uint32_t lo = 0, hi = 0;
  __asm__ __volatile__("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
  return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static void zero_mem_vol(void *dst, uint64_t len) {
  volatile uint8_t *p = (volatile uint8_t *)dst;
  for (uint64_t i = 0; i < len; ++i) {
    p[i] = 0;
  }
}

static int guid_eq(const EFI_GUID *a, const EFI_GUID *b) {
  if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) {
    return 0;
  }
  for (int i = 0; i < 8; ++i) {
    if (a->Data4[i] != b->Data4[i]) {
      return 0;
    }
  }
  return 1;
}

static void EFIAPI ap_read_apic_base(void *arg) {
  volatile uint64_t *out = (volatile uint64_t *)arg;
  *out = rdmsr64(0x1BU);
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

/* Simple bump allocator over pre-allocated 4 KiB pages for lethal post-EBS page tables. */
typedef struct {
  uint64_t Base;
  uint64_t NextIdx;
  uint64_t MaxPages;
} PT_ALLOC;

static uint64_t *pt_alloc_page(PT_ALLOC *a) {
  if (a->NextIdx >= a->MaxPages) {
    return NULL;
  }
  uint64_t phys = a->Base + a->NextIdx * PAGE_SIZE_4K;
  a->NextIdx++;
  uint64_t *ptr = (uint64_t *)(uintptr_t)phys;
  zero_mem_vol(ptr, PAGE_SIZE_4K);
  return ptr;
}

static int pt_ensure_4k_leaf(PT_ALLOC *a, uint64_t *pml4, uint64_t virt, uint64_t **out_pte) {
  uint64_t i4 = (virt >> 39) & 0x1FFULL;
  uint64_t i3 = (virt >> 30) & 0x1FFULL;
  uint64_t i2 = (virt >> 21) & 0x1FFULL;
  uint64_t i1 = (virt >> 12) & 0x1FFULL;

  uint64_t *pdpt;
  if ((pml4[i4] & PTE_P) == 0) {
    pdpt = pt_alloc_page(a);
    if (!pdpt) return 0;
    pml4[i4] = ((uint64_t)(uintptr_t)pdpt) | PTE_P | PTE_RW;
  } else {
    pdpt = (uint64_t *)(uintptr_t)(pml4[i4] & ~0xFFFULL);
  }

  uint64_t *pd;
  if ((pdpt[i3] & PTE_P) == 0) {
    pd = pt_alloc_page(a);
    if (!pd) return 0;
    pdpt[i3] = ((uint64_t)(uintptr_t)pd) | PTE_P | PTE_RW;
  } else {
    pd = (uint64_t *)(uintptr_t)(pdpt[i3] & ~0xFFFULL);
  }

  uint64_t *pt;
  if ((pd[i2] & PTE_P) == 0) {
    pt = pt_alloc_page(a);
    if (!pt) return 0;
    pd[i2] = ((uint64_t)(uintptr_t)pt) | PTE_P | PTE_RW;
  } else if ((pd[i2] & PTE_PS) != 0) {
    /* Split existing 2 MiB huge page into 512 x 4 KiB entries preserving identity map. */
    uint64_t huge_base = pd[i2] & ~0x1FFFFFULL;
    pt = pt_alloc_page(a);
    if (!pt) return 0;
    for (uint64_t k = 0; k < 512ULL; ++k) {
      pt[k] = (huge_base + k * PAGE_SIZE_4K) | PTE_P | PTE_RW;
    }
    pd[i2] = ((uint64_t)(uintptr_t)pt) | PTE_P | PTE_RW;
  } else {
    pt = (uint64_t *)(uintptr_t)(pd[i2] & ~0xFFFULL);
  }

  *out_pte = &pt[i1];
  return 1;
}

typedef struct __attribute__((packed)) {
  uint16_t OffsetLo;
  uint16_t Selector;
  uint8_t  Ist;
  uint8_t  TypeAttr;
  uint16_t OffsetMid;
  uint32_t OffsetHi;
  uint32_t Zero;
} IDT_GATE64;

typedef struct __attribute__((packed)) {
  uint16_t Limit;
  uint64_t Base;
} IDTR64;

static void set_idt_gate(IDT_GATE64 *idt, uint32_t vec, uint64_t handler, uint16_t cs) {
  idt[vec].OffsetLo  = (uint16_t)(handler & 0xFFFFULL);
  idt[vec].Selector  = cs;
  idt[vec].Ist       = 0;
  idt[vec].TypeAttr  = 0x8EU; /* Present, DPL=0, 64-bit Interrupt Gate */
  idt[vec].OffsetMid = (uint16_t)((handler >> 16) & 0xFFFFULL);
  idt[vec].OffsetHi  = (uint32_t)((handler >> 32) & 0xFFFFFFFFULL);
  idt[vec].Zero      = 0;
}

static void install_fault_idt(uint64_t idt_page_phys) {
  IDT_GATE64 *idt = (IDT_GATE64 *)(uintptr_t)idt_page_phys;
  zero_mem_vol(idt, PAGE_SIZE_4K);
  uint16_t cs = 0;
  __asm__ __volatile__("mov %%cs, %0" : "=r"(cs));
  set_idt_gate(idt, 13U, (uint64_t)(uintptr_t)&sk3_trap_gp, cs);
  set_idt_gate(idt, 14U, (uint64_t)(uintptr_t)&sk3_trap_pf, cs);
  IDTR64 idtr = { (uint16_t)(256U * sizeof(IDT_GATE64) - 1U), idt_page_phys };
  __asm__ __volatile__("lidt %0" : : "m"(idtr));
}

EFI_STATUS EFIAPI EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  volatile SK_STAGE3_RESULT *Res = (volatile SK_STAGE3_RESULT *)(uintptr_t)ORACLE_RESULT_PHYS;
  zero_mem_vol((void *)(uintptr_t)ORACLE_RESULT_PHYS, sizeof(SK_STAGE3_RESULT));

  Res->Magic[0] = 'S';
  Res->Magic[1] = 'K';
  Res->Magic[2] = '3';
  Res->Magic[3] = '!';
  Res->Version = 1U;
  Res->StageReached = 1U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  int ok_mp = 0;
  int ok_acpi = 0;
  int ok_pre_time = 0;
  int ok_pre_var = 0;
  int ok_cpuio2 = 0;
  int ok_memmap = 0;
  int ok_ebs = 0;
  int ok_setvirt = 0;
  int ok_post_time = 0;
  int ok_post_var = 0;

  /* Stage 2: MP Services + IA32_APIC_BASE inspection on both CPU 1 (BSP) and CPU 2 (AP) */
  Res->BspApicBase = rdmsr64(0x1BU);
  EFI_MP_SERVICES_PROTOCOL *Mp = NULL;
  EFI_STATUS st = SystemTable->BootServices->LocateProtocol(&gMpServicesGuid, NULL, (void **)&Mp);
  if (st == EFI_SUCCESS && Mp != NULL) {
    uint64_t total = 0, enabled = 0;
    EFI_STATUS st2 = Mp->GetNumberOfProcessors(Mp, &total, &enabled);
    Res->MpNumCpus = total;
    Res->MpNumEnabled = enabled;
    volatile uint64_t ap_msr = 0;
    EFI_STATUS st3 = Mp->StartupThisAP(Mp, ap_read_apic_base, 1ULL, NULL, 1000000ULL, (void *)&ap_msr, NULL);
    Res->ApStartupStatus = st3;
    Res->ApApicBase = ap_msr;
    if (st2 == EFI_SUCCESS && total == 2ULL && enabled == 2ULL && st3 == EFI_SUCCESS) {
      ok_mp = 1;
    }
  }
  Res->StageReached = 2U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Stage 3: ACPI 2.0 RSDP Configuration Table */
  for (uint64_t i = 0; i < SystemTable->NumberOfTableEntries; ++i) {
    if (guid_eq(&SystemTable->ConfigurationTable[i].VendorGuid, &gAcpi20Guid)) {
      uint64_t rsdp = (uint64_t)(uintptr_t)SystemTable->ConfigurationTable[i].VendorTable;
      Res->AcpiRsdpAddr = rsdp;
      if (rsdp != 0) {
        uint64_t sig = *(const volatile uint64_t *)(uintptr_t)rsdp;
        uint64_t xsdt = *(const volatile uint64_t *)(uintptr_t)(rsdp + 24ULL);
        Res->AcpiRsdpSig = sig;
        /* "RSD PTR " little-endian = 0x2052545020445352ULL, valid XSDT ("XSDT" = 0x54445358) */
        if (sig == 0x2052545020445352ULL && xsdt != 0ULL) {
          uint32_t xsdt_sig = *(const volatile uint32_t *)(uintptr_t)xsdt;
          if (xsdt_sig == 0x54445358U) {
            ok_acpi = 1;
          }
        }
      }
      break;
    }
  }
  Res->StageReached = 3U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Stage 4: Pre-EBS GetTime, SetVariable/GetVariable, MmioOnlyCpuIo2Dxe */
  EFI_TIME t0;
  zero_mem_vol(&t0, sizeof(t0));
  EFI_STATUS tst0 = SystemTable->RuntimeServices->GetTime(&t0, NULL);
  Res->PreGetTimeStatus = tst0;
  if (tst0 == EFI_SUCCESS && t0.Year == 2026U && t0.Month == 12U && t0.Day == 31U) {
    ok_pre_time = 1;
  }

  uint16_t var_pre[] = { 'S','k','P','r','o','b','e', 0 };
  uint32_t pre_wval = 0x534B3256U;
  uint32_t pre_rval = 0U;
  uint64_t pre_sz = sizeof(pre_rval);
  EFI_STATUS sv0 = SystemTable->RuntimeServices->SetVariable(
    var_pre, &gProbeVarGuid,
    EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
    sizeof(pre_wval), &pre_wval
  );
  EFI_STATUS gv0 = SystemTable->RuntimeServices->GetVariable(
    var_pre, &gProbeVarGuid, NULL, &pre_sz, &pre_rval
  );
  Res->PreVarStatus = (sv0 != EFI_SUCCESS) ? sv0 : gv0;
  if (sv0 == EFI_SUCCESS && gv0 == EFI_SUCCESS && pre_rval == pre_wval) {
    ok_pre_var = 1;
  }

  EFI_CPU_IO2_PROTOCOL *CpuIo2 = NULL;
  if (SystemTable->BootServices->LocateProtocol(&gCpuIo2Guid, NULL, (void **)&CpuIo2) == EFI_SUCCESS && CpuIo2 != NULL) {
    uint8_t dummy = 0x5A;
    EFI_STATUS io_rd = CpuIo2->Io.Read(CpuIo2, 0U, 0x21ULL, 1ULL, &dummy);
    Res->CpuIo2PortReadStatus = io_rd;
    if (io_rd == EFI_UNSUPPORTED) {
      ok_cpuio2 = 1;
    }
  }
  Res->StageReached = 4U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Pre-allocate static pages BEFORE final GetMemoryMap + ExitBootServices */
  uint64_t map_buf_phys = 0;
  uint64_t pt_pool_phys = 0;
  uint64_t idt_page_phys = 0;
  EFI_STATUS a1 = SystemTable->BootServices->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 16ULL, &map_buf_phys);
  EFI_STATUS a2 = SystemTable->BootServices->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 128ULL, &pt_pool_phys);
  EFI_STATUS a3 = SystemTable->BootServices->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, 1ULL, &idt_page_phys);
  if (a1 != EFI_SUCCESS || a2 != EFI_SUCCESS || a3 != EFI_SUCCESS) {
    Res->EbsStatus = 0xDEAD0001ULL;
    Res->Done = 1U;
    for (;;) { __asm__ __volatile__("cli; hlt"); }
  }

  /* Stage 5 & 6: Inspect EFI Memory Map & call ExitBootServices (retry up to 3 times) */
  EFI_MEMORY_DESCRIPTOR *mmap = (EFI_MEMORY_DESCRIPTOR *)(uintptr_t)map_buf_phys;
  uint64_t map_size = 0;
  uint64_t map_key = 0;
  uint64_t desc_size = 0;
  uint32_t desc_ver = 0;
  EFI_STATUS ebs_st = EFI_INVALID_PARAMETER;

  for (int attempt = 0; attempt < 3; ++attempt) {
    map_size = 16ULL * PAGE_SIZE_4K;
    EFI_STATUS gm = SystemTable->BootServices->GetMemoryMap(&map_size, mmap, &map_key, &desc_size, &desc_ver);
    if (gm != EFI_SUCCESS || desc_size < sizeof(EFI_MEMORY_DESCRIPTOR)) {
      ebs_st = gm;
      break;
    }

    uint32_t flags = 0;
    uint32_t rt_cnt = 0;
    uint64_t count = map_size / desc_size;
    for (uint64_t i = 0; i < count; ++i) {
      EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((uint8_t *)mmap + i * desc_size);
      uint64_t start = d->PhysicalStart;
      uint64_t end = start + d->NumberOfPages * PAGE_SIZE_4K;
      if ((d->Attribute & EFI_MEMORY_RUNTIME) != 0) {
        rt_cnt++;
      }
      /* UEFI clock snapshot+mailbox [0x7F10_2000..0x7F10_4000) MUST be RuntimeData | RUNTIME */
      if (start <= 0x7F102000ULL && end >= 0x7F104000ULL) {
        if (d->Type == EFI_RUNTIME_SERVICES_DATA && (d->Attribute & EFI_MEMORY_RUNTIME) != 0) {
          flags |= 1U;
        }
      }
      /* ACPI clock snapshot+mailbox [0x7F10_0000..0x7F10_2000) MUST be ACPIMemoryNVS, NO RUNTIME */
      if (start <= 0x7F100000ULL && end >= 0x7F102000ULL) {
        if (d->Type == EFI_ACPI_MEMORY_NVS && (d->Attribute & EFI_MEMORY_RUNTIME) == 0) {
          flags |= 2U;
        }
      }
      /* ACPI Reclaim [0x7F00_0000..0x7F08_0000) MUST be ACPIReclaimMemory */
      if (start <= 0x7F000000ULL && end >= 0x7F080000ULL) {
        if (d->Type == EFI_ACPI_RECLAIM_MEMORY) {
          flags |= 4U;
        }
      }
    }
    Res->MemMapOkFlags = flags;
    Res->RuntimeDescCount = rt_cnt;
    ok_memmap = (flags == 7U && rt_cnt > 0U);
    Res->StageReached = 5U;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);

    ebs_st = SystemTable->BootServices->ExitBootServices(ImageHandle, map_key);
    if (ebs_st == EFI_SUCCESS) {
      ok_ebs = 1;
      break;
    }
  }
  Res->EbsStatus = ebs_st;
  Res->StageReached = 6U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  if (!ok_ebs) {
    Res->Done = 1U;
    for (;;) { __asm__ __volatile__("cli; hlt"); }
  }

  /* Post-EBS: disable interrupts strictly before SetVirtualAddressMap & CR3 switch */
  __asm__ __volatile__("cli");

  /* Save physical gRT pointer BEFORE SetVirtualAddressMap mutates SystemTable->RuntimeServices */
  EFI_RUNTIME_SERVICES *gRT_phys = SystemTable->RuntimeServices;

  /* Stage 7: Set VirtualStart = PhysicalStart + VIRT_OFFSET for every EFI_MEMORY_RUNTIME descriptor */
  uint64_t desc_count = map_size / desc_size;
  for (uint64_t i = 0; i < desc_count; ++i) {
    EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((uint8_t *)mmap + i * desc_size);
    if ((d->Attribute & EFI_MEMORY_RUNTIME) != 0) {
      d->VirtualStart = d->PhysicalStart + VIRT_OFFSET;
    } else {
      d->VirtualStart = 0ULL;
    }
  }

  EFI_STATUS sv_st = gRT_phys->SetVirtualAddressMap(map_size, desc_size, desc_ver, mmap);
  Res->SetVirtStatus = sv_st;
  if (sv_st == EFI_SUCCESS) {
    ok_setvirt = 1;
  }
  Res->StageReached = 7U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  if (!ok_setvirt) {
    Res->Done = 1U;
    for (;;) { __asm__ __volatile__("cli; hlt"); }
  }

  /* Stage 8: Build lethal non-identity 4-level page table:
   *   - PML4[0]: identity map [0..8 GiB) with 2 MiB pages, EXCEPT EVERY 4 KiB page of EVERY
   *              EFI_MEMORY_RUNTIME descriptor is explicitly UNMAPPED (P = 0)!
   *   - PML4[1]: map every EFI_MEMORY_RUNTIME 4 KiB page at PhysicalStart + VIRT_OFFSET!
   */
  PT_ALLOC pta = { pt_pool_phys, 0ULL, 128ULL };
  uint64_t *pml4 = pt_alloc_page(&pta);
  uint64_t *pdpt_lo = pt_alloc_page(&pta);
  if (!pml4 || !pdpt_lo) {
    Res->Done = 1U;
    for (;;) { __asm__ __volatile__("cli; hlt"); }
  }
  pml4[0] = ((uint64_t)(uintptr_t)pdpt_lo) | PTE_P | PTE_RW;

  /* Map [0..8 GiB) using 2 MiB identity pages */
  for (uint64_t g = 0; g < 8ULL; ++g) {
    uint64_t *pd = pt_alloc_page(&pta);
    if (!pd) { Res->Done = 1U; for (;;) { __asm__ __volatile__("cli; hlt"); } }
    pdpt_lo[g] = ((uint64_t)(uintptr_t)pd) | PTE_P | PTE_RW;
    for (uint64_t m = 0; m < 512ULL; ++m) {
      uint64_t phys = (g << 30) + (m * PAGE_SIZE_2M);
      pd[m] = phys | PTE_P | PTE_RW | PTE_PS;
    }
  }

  uint64_t unmapped_pages = 0;
  for (uint64_t i = 0; i < desc_count; ++i) {
    EFI_MEMORY_DESCRIPTOR *d = (EFI_MEMORY_DESCRIPTOR *)((uint8_t *)mmap + i * desc_size);
    if ((d->Attribute & EFI_MEMORY_RUNTIME) == 0) {
      continue;
    }
    for (uint64_t p = 0; p < d->NumberOfPages; ++p) {
      uint64_t phys = d->PhysicalStart + p * PAGE_SIZE_4K;
      uint64_t virt = phys + VIRT_OFFSET;
      uint64_t *pte_id = NULL;
      uint64_t *pte_hi = NULL;
      if (!pt_ensure_4k_leaf(&pta, pml4, phys, &pte_id) ||
          !pt_ensure_4k_leaf(&pta, pml4, virt, &pte_hi)) {
        Res->Done = 1U;
        for (;;) { __asm__ __volatile__("cli; hlt"); }
      }
      /* Unmap physical runtime page from identity map so any unconverted pointer #PFs! */
      *pte_id = 0ULL;
      /* Map runtime page at its non-identity VirtualStart */
      *pte_hi = phys | PTE_P | PTE_RW;
      unmapped_pages++;
    }
  }
  Res->UnmappedRuntimePages = unmapped_pages;

  /* Install our #GP/#PF diagnostic IDT and switch CR3 (flushes TLB!) */
  install_fault_idt(idt_page_phys);
  uint64_t new_cr3 = (uint64_t)(uintptr_t)pml4;
  __asm__ __volatile__("mov %0, %%cr3" : : "r"(new_cr3) : "memory");
  Res->StageReached = 8U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* From this point onward, gRT and ALL runtime drivers exist ONLY at +VIRT_OFFSET! */
  EFI_RUNTIME_SERVICES *gRT_virt = (EFI_RUNTIME_SERVICES *)((uintptr_t)gRT_phys + VIRT_OFFSET);

  /* Stage 9: Post-EBS virtualized GetTime -> SetTime(2027-01-01 00:15:30 UTC) -> GetTime */
  EFI_TIME vt1;
  zero_mem_vol(&vt1, sizeof(vt1));
  EFI_STATUS vt1_st = gRT_virt->GetTime(&vt1, NULL);
  Res->PostGetTime1Status = vt1_st;
  Res->PostTime1Year = vt1.Year;

  EFI_TIME vset;
  zero_mem_vol(&vset, sizeof(vset));
  vset.Year = 2027U;
  vset.Month = 1U;
  vset.Day = 1U;
  vset.Hour = 0U;
  vset.Minute = 15U;
  vset.Second = 30U;
  vset.Nanosecond = 0U;
  vset.TimeZone = 0;
  vset.Daylight = 0U;
  EFI_STATUS vset_st = gRT_virt->SetTime(&vset);
  Res->PostSetTimeStatus = vset_st;

  EFI_TIME vt2;
  zero_mem_vol(&vt2, sizeof(vt2));
  EFI_STATUS vt2_st = gRT_virt->GetTime(&vt2, NULL);
  Res->PostGetTime2Status = vt2_st;
  Res->PostTime2Year = vt2.Year;
  Res->PostTime2Month = vt2.Month;
  Res->PostTime2Day = vt2.Day;
  Res->PostTime2Hour = vt2.Hour;
  Res->PostTime2Minute = vt2.Minute;

  if (vt1_st == EFI_SUCCESS && vt1.Year == 2026U &&
      vset_st == EFI_SUCCESS &&
      vt2_st == EFI_SUCCESS &&
      vt2.Year == 2027U && vt2.Month == 1U && vt2.Day == 1U &&
      vt2.Hour == 0U && vt2.Minute == 15U) {
    ok_post_time = 1;
  }
  Res->StageReached = 9U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Stage 10: Post-EBS virtualized GetVariable (pre-EBS var) + SetVariable/GetVariable (new var) */
  uint32_t post_pre_val = 0U;
  uint64_t post_pre_sz = sizeof(post_pre_val);
  EFI_STATUS pg_pre = gRT_virt->GetVariable(var_pre, &gProbeVarGuid, NULL, &post_pre_sz, &post_pre_val);
  Res->PostGetPreVarStatus = pg_pre;
  Res->PostGetPreVarVal = post_pre_val;

  uint16_t var_post[] = { 'S','k','P','o','s','t', 0 };
  uint32_t post_wval = 0x534B3356U; /* "SK3V" */
  uint32_t post_rval = 0U;
  uint64_t post_sz = sizeof(post_rval);
  EFI_STATUS ps_new = gRT_virt->SetVariable(
    var_post, &gProbeVarGuid,
    EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS,
    sizeof(post_wval), &post_wval
  );
  EFI_STATUS pg_new = gRT_virt->GetVariable(var_post, &gProbeVarGuid, NULL, &post_sz, &post_rval);
  Res->PostSetNewVarStatus = ps_new;
  Res->PostGetNewVarStatus = pg_new;
  Res->PostGetNewVarVal = post_rval;

  if (pg_pre == EFI_SUCCESS && post_pre_val == pre_wval &&
      ps_new == EFI_SUCCESS && pg_new == EFI_SUCCESS && post_rval == post_wval) {
    ok_post_var = 1;
  }
  Res->StageReached = 10U;
  Res->AllPassed = (uint32_t)(
    ok_mp && ok_acpi && ok_pre_time && ok_pre_var && ok_cpuio2 &&
    ok_memmap && ok_ebs && ok_setvirt && (unmapped_pages > 0ULL) &&
    ok_post_time && ok_post_var
  );
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  Res->Done = 1U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  /* Stage 11: Post-EBS virtualized ResetSystem(EfiResetShutdown) via PrivateResetSystemLib */
  gRT_virt->ResetSystem(EFI_RESET_SHUTDOWN, EFI_SUCCESS, 0ULL, NULL);

  for (;;) {
    __asm__ __volatile__("cli; hlt");
  }
}
