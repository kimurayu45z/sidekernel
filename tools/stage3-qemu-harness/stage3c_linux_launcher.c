/*
 * SideKernel Stage 3C UEFI Chainloader -> Unmodified Debian Linux vmlinuz (EFI-stub).
 *
 * Loaded by SideKernelPayload.elf (`BdsDxe` -> Bus 1 NVMe GPT+FAT32 ESP -> `\EFI\BOOT\BOOTX64.EFI`).
 * Builds a proper UEFI FilePath DevicePath (`DevPath(DeviceHandle) + \vmlinuz`) so
 * `DxeImageVerificationLib` and `DxeTpm2MeasureBootLib` handle the image per UEFI 2.10,
 * loads `\vmlinuz` via `BS->LoadImage`, attaches the Linux command line, and executes
 * `BS->StartImage` so unmodified Linux runs its own EFI stub, `ExitBootServices`,
 * `SetVirtualAddressMap`, `sidekernel-acpi`, `nvme`, `efivarfs`, and `poweroff` (`SKRS` v1).
 */

#include <stdint.h>
#include <stddef.h>

#define EFIAPI __attribute__((ms_abi))
#define EFI_SUCCESS         0ULL
#define EFI_LOAD_ERROR      (0x8000000000000000ULL | 1ULL)
#define EFI_LOADER_DATA     2U

#define STAGE3C_STATUS_PHYS 0x7F200000ULL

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
  uint8_t Type;
  uint8_t SubType;
  uint8_t Length[2];
} EFI_DEVICE_PATH_PROTOCOL;

typedef EFI_STATUS (EFIAPI *EFI_ALLOCATE_POOL)(uint32_t PoolType, uint64_t Size, void **Buffer);
typedef EFI_STATUS (EFIAPI *EFI_HANDLE_PROTOCOL)(
  EFI_HANDLE Handle, EFI_GUID *Protocol, void **Interface
);
typedef EFI_STATUS (EFIAPI *EFI_LOAD_IMAGE)(
  uint8_t BootPolicy, EFI_HANDLE ParentImageHandle, EFI_DEVICE_PATH_PROTOCOL *DevicePath,
  void *SourceBuffer, uint64_t SourceSize, EFI_HANDLE *ImageHandle
);
typedef EFI_STATUS (EFIAPI *EFI_START_IMAGE)(
  EFI_HANDLE ImageHandle, uint64_t *ExitDataSize, uint16_t **ExitData
);

typedef struct {
  EFI_TABLE_HEADER    Hdr;
  void               *RaiseTPL;
  void               *RestoreTPL;
  void               *AllocatePages;
  void               *FreePages;
  void               *GetMemoryMap;
  EFI_ALLOCATE_POOL   AllocatePool;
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
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct {
  uint8_t  Magic[4];   /* "SK3C" */
  uint32_t Stage;      /* 1..6 */
  uint64_t LastStatus;
  uint64_t KernelSize;
} SK_STAGE3C_STATUS;

static EFI_GUID gLoadedImageGuid = {
  0x5B1B31A1U, 0x9562U, 0x11d2U, { 0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }
};
static EFI_GUID gDevicePathGuid = {
  0x09576E91U, 0x6D3FU, 0x11D2U, { 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B }
};

static const uint16_t gKernelPath[] = u"\\vmlinuz";
static uint16_t gCmdline[] =
  u"vmlinuz earlycon=uart,io,0x3f8,115200n8 keep_bootcon printk.devkmsg=on "
  u"initrd=\\initrd.img rdinit=/init no_timer_check tsc_early_khz=2100000 "
  u"lpj=10000000 acpi=force reboot=efi loglevel=7";

static void copy_mem(void *dst, const void *src, uint64_t len) {
  uint8_t *d = (uint8_t *)dst;
  const uint8_t *s = (const uint8_t *)src;
  for (uint64_t i = 0; i < len; ++i) d[i] = s[i];
}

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

static void fail_halt(volatile SK_STAGE3C_STATUS *st, uint32_t stage, EFI_STATUS err) {
  st->Stage = stage;
  st->LastStatus = err;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  for (;;) {
    __asm__ __volatile__("cli; hlt");
  }
}

EFI_STATUS EFIAPI EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
  EFI_BOOT_SERVICES *BS = SystemTable->BootServices;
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
  EFI_STATUS rc = BS->HandleProtocol(ImageHandle, &gLoadedImageGuid, (void **)&SelfLi);
  if (rc != EFI_SUCCESS || SelfLi == NULL) {
    fail_halt(St, 1U, rc);
  }

  EFI_DEVICE_PATH_PROTOCOL *DevPath = NULL;
  rc = BS->HandleProtocol(SelfLi->DeviceHandle, &gDevicePathGuid, (void **)&DevPath);
  if (rc != EFI_SUCCESS || DevPath == NULL) {
    fail_halt(St, 2U, rc);
  }

  EFI_DEVICE_PATH_PROTOCOL *KernDp = build_file_dev_path(BS, DevPath, gKernelPath);
  if (KernDp == NULL) {
    fail_halt(St, 3U, EFI_LOAD_ERROR);
  }
  St->Stage = 4U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  EFI_HANDLE KernHandle = NULL;
  rc = BS->LoadImage(1U, ImageHandle, KernDp, NULL, 0ULL, &KernHandle);
  if (rc != EFI_SUCCESS || KernHandle == NULL) {
    fail_halt(St, 5U, rc);
  }

  EFI_LOADED_IMAGE_PROTOCOL *KernLi = NULL;
  rc = BS->HandleProtocol(KernHandle, &gLoadedImageGuid, (void **)&KernLi);
  if (rc != EFI_SUCCESS || KernLi == NULL) {
    fail_halt(St, 5U, rc);
  }

  St->KernelSize = KernLi->ImageSize;
  KernLi->LoadOptions = (void *)gCmdline;
  KernLi->LoadOptionsSize = (uint32_t)sizeof(gCmdline);
  St->Stage = 5U;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);

  rc = BS->StartImage(KernHandle, NULL, NULL);
  fail_halt(St, 6U, rc);
  return rc;
}
