/*
 * SideKernel Stage 3C Freestanding UEFI Linux Chainloader (`\EFI\BOOT\BOOTX64.EFI`).
 *
 * Loads an unmodified Linux EFI-stub kernel (`\vmlinuz`) from the same isolated
 * PCIe Bus 1 NVMe FAT32 ESP, attaches the serial console + initrd command line
 * (`initrd=\initrd.img rdinit=/init`), and invokes `gBS->StartImage()`.
 *
 * Writes progress milestones to `0x7F20_0000` ("SK3C") so the Stage 3C harness
 * can distinguish UEFI chainload errors from Linux kernel boot progress.
 */

#include <stdint.h>
#include <stddef.h>

#define EFIAPI __attribute__((ms_abi))
#define EFI_SUCCESS            0ULL
#define EFI_LOADER_DATA        2U
#define ALLOCATE_ANY_PAGES     0U
#define EFI_FILE_MODE_READ     0x0000000000000001ULL
#define PAGE_SIZE_4K           4096ULL
#define STAGE3C_STATUS_PHYS    0x7F200000ULL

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

typedef EFI_STATUS (EFIAPI *EFI_ALLOCATE_PAGES)(uint32_t Type, uint32_t MemoryType, uint64_t Pages, uint64_t *Memory);
typedef EFI_STATUS (EFIAPI *EFI_HANDLE_PROTOCOL)(EFI_HANDLE Handle, EFI_GUID *Protocol, void **Interface);
typedef EFI_STATUS (EFIAPI *EFI_LOAD_IMAGE)(
  uint8_t BootPolicy,
  EFI_HANDLE ParentImageHandle,
  void *DevicePath,
  void *SourceBuffer,
  uint64_t SourceSize,
  EFI_HANDLE *ImageHandle
);
typedef EFI_STATUS (EFIAPI *EFI_START_IMAGE)(EFI_HANDLE ImageHandle, uint64_t *ExitDataSize, uint16_t **ExitData);

typedef struct {
  EFI_TABLE_HEADER    Hdr;
  void               *RaiseTPL;
  void               *RestoreTPL;
  EFI_ALLOCATE_PAGES  AllocatePages;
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
  EFI_HANDLE_PROTOCOL HandleProtocol;
  void               *Reserved;
  void               *RegisterProtocolNotify;
  void               *LocateHandle;
  void               *LocateDevicePath;
  void               *InstallConfigurationTable;
  EFI_LOAD_IMAGE      LoadImage;
  EFI_START_IMAGE     StartImage;
} EFI_BOOT_SERVICES;

typedef struct {
  EFI_TABLE_HEADER   Hdr;
  uint16_t          *FirmwareVendor;
  uint32_t           FirmwareRevision;
  EFI_HANDLE         ConsoleInHandle;
  void              *ConIn;
  EFI_HANDLE         ConsoleOutHandle;
  void              *ConOut;
  EFI_HANDLE         StandardErrorHandle;
  void              *StdErr;
  void              *RuntimeServices;
  EFI_BOOT_SERVICES *BootServices;
} EFI_SYSTEM_TABLE;

typedef struct {
  uint32_t          Revision;
  EFI_HANDLE        ParentHandle;
  EFI_SYSTEM_TABLE *SystemTable;
  EFI_HANDLE        DeviceHandle;
  void             *FilePath;
  void             *Reserved;
  uint32_t          LoadOptionsSize;
  void             *LoadOptions;
  void             *ImageBase;
  uint64_t          ImageSize;
  uint32_t          ImageCodeType;
  uint32_t          ImageDataType;
  void             *Unload;
} EFI_LOADED_IMAGE_PROTOCOL;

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

typedef struct {
  uint8_t  Magic[4];   /* "SK3C" */
  uint32_t Stage;      /* 1..6 */
  uint64_t LastStatus;
  uint64_t KernelSize;
} SK_STAGE3C_STATUS;

static EFI_GUID gLoadedImageGuid = {
  0x5B1B31A1U, 0x9562U, 0x11d2U, { 0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }
};
static EFI_GUID gSimpleFsGuid = {
  0x964E5B22U, 0x6459U, 0x11d2U, { 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }
};
static EFI_GUID gFileInfoGuid = {
  0x09576E92U, 0x6D3FU, 0x11D2U, { 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }
};

static uint16_t gKernelPath[] = u"\\vmlinuz";
static uint16_t gCmdline[] =
  u"vmlinuz earlycon=uart,io,0x3f8,115200n8 keep_bootcon printk.devkmsg=on "
  u"initrd=\\initrd.img rdinit=/init no_timer_check tsc_early_khz=2100000 "
  u"lpj=10000000 acpi=force reboot=efi loglevel=7";

static void fail_halt(volatile SK_STAGE3C_STATUS *st, uint32_t stage, EFI_STATUS err) {
  st->Stage = stage;
  st->LastStatus = err;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  for (;;) {
    __asm__ __volatile__("cli; hlt");
  }
}

EFI_STATUS EFIAPI EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  volatile SK_STAGE3C_STATUS *St = (volatile SK_STAGE3C_STATUS *)(uintptr_t)STAGE3C_STATUS_PHYS;
  St->Magic[0] = 'S';
  St->Magic[1] = 'K';
  St->Magic[2] = '3';
  St->Magic[3] = 'C';
  St->Stage = 1U;
  St->LastStatus = 0ULL;
  St->KernelSize = 0ULL;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  EFI_LOADED_IMAGE_PROTOCOL *SelfLi = NULL;
  EFI_STATUS rc = SystemTable->BootServices->HandleProtocol(ImageHandle, &gLoadedImageGuid, (void **)&SelfLi);
  if (rc != EFI_SUCCESS || SelfLi == NULL) {
    fail_halt(St, 1U, rc);
  }

  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs = NULL;
  rc = SystemTable->BootServices->HandleProtocol(SelfLi->DeviceHandle, &gSimpleFsGuid, (void **)&Fs);
  if (rc != EFI_SUCCESS || Fs == NULL) {
    fail_halt(St, 2U, rc);
  }

  EFI_FILE_PROTOCOL *Root = NULL;
  rc = Fs->OpenVolume(Fs, &Root);
  if (rc != EFI_SUCCESS || Root == NULL) {
    fail_halt(St, 2U, rc);
  }

  EFI_FILE_PROTOCOL *KernFile = NULL;
  rc = Root->Open(Root, &KernFile, gKernelPath, EFI_FILE_MODE_READ, 0ULL);
  if (rc != EFI_SUCCESS || KernFile == NULL) {
    fail_halt(St, 3U, rc);
  }

  uint8_t info_buf[256];
  uint64_t info_sz = sizeof(info_buf);
  rc = KernFile->GetInfo(KernFile, &gFileInfoGuid, &info_sz, info_buf);
  if (rc != EFI_SUCCESS) {
    fail_halt(St, 3U, rc);
  }
  uint64_t kern_sz = *(uint64_t *)(info_buf + 8);
  St->KernelSize = kern_sz;
  St->Stage = 3U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  uint64_t pages = (kern_sz + PAGE_SIZE_4K - 1ULL) / PAGE_SIZE_4K;
  uint64_t kern_phys = 0;
  rc = SystemTable->BootServices->AllocatePages(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, pages, &kern_phys);
  if (rc != EFI_SUCCESS) {
    fail_halt(St, 4U, rc);
  }

  uint64_t read_sz = kern_sz;
  rc = KernFile->Read(KernFile, &read_sz, (void *)(uintptr_t)kern_phys);
  KernFile->Close(KernFile);
  Root->Close(Root);
  if (rc != EFI_SUCCESS || read_sz != kern_sz) {
    fail_halt(St, 4U, rc);
  }
  St->Stage = 4U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  EFI_HANDLE KernHandle = NULL;
  rc = SystemTable->BootServices->LoadImage(
    0U, ImageHandle, NULL, (void *)(uintptr_t)kern_phys, kern_sz, &KernHandle
  );
  if (rc != EFI_SUCCESS || KernHandle == NULL) {
    fail_halt(St, 5U, rc);
  }

  EFI_LOADED_IMAGE_PROTOCOL *KernLi = NULL;
  rc = SystemTable->BootServices->HandleProtocol(KernHandle, &gLoadedImageGuid, (void **)&KernLi);
  if (rc != EFI_SUCCESS || KernLi == NULL) {
    fail_halt(St, 5U, rc);
  }

  KernLi->DeviceHandle = SelfLi->DeviceHandle;
  KernLi->LoadOptions = (void *)gCmdline;
  KernLi->LoadOptionsSize = (uint32_t)sizeof(gCmdline);
  St->Stage = 5U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  rc = SystemTable->BootServices->StartImage(KernHandle, NULL, NULL);
  fail_halt(St, 6U, rc);
  return rc;
}
