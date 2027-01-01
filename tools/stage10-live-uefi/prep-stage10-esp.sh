#!/usr/bin/env bash
# Stage 10 Prep Worker (runs inside `sidekernel-stage4-qemu:trixie`, `--network=none`).
# Compiles `stage10_guest_efi.c`, generates PK/KEK/db keys, Authenticode-signs `BOOTX64.EFI`,
# and builds a 64 MiB GPT+FAT32 NVMe ESP image (`stage10_nvme.img`).
set -euo pipefail

mkdir -p /work_shared/build /work_shared/keys

echo "================ [Stage 10 Prep: Build & Authenticode-Sign BOOTX64.EFI + 64 MiB NVMe ESP] ================"
clang --target=x86_64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mno-red-zone -O2 -Wall -Wextra -Werror \
  -c /inputs/stage10/stage10_guest_efi.c -o /work_shared/build/stage10_guest_efi.obj

lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib \
  /out:/work_shared/build/UNSIGNED_BOOTX64.EFI /work_shared/build/stage10_guest_efi.obj

python3 /inputs/stage5/sign_uefi_fixtures.py \
  /work_shared/keys \
  /work_shared/build/UNSIGNED_BOOTX64.EFI \
  /work_shared/build/SIGNED_BOOTX64.EFI

python3 - <<'PY'
import os, struct, subprocess, zlib

DISK_PATH = "/work_shared/build/stage10_nvme.img"
FAT_PATH = "/work_shared/build/stage10_fat.img"
EFI_BIN = "/work_shared/build/SIGNED_BOOTX64.EFI"
SECTOR = 512
TOTAL_SECTORS = 131072  # 64 MiB
PSTART = 2048
PSEC = TOTAL_SECTORS - 2048 - 34

with open(FAT_PATH, "wb") as f:
    f.truncate(PSEC * SECTOR)
subprocess.run(["mkfs.vfat", "-F", "32", "-s", "1", "-n", "SK10ESP", FAT_PATH], check=True)
subprocess.run(["mmd", "-i", FAT_PATH, "::/EFI"], check=True)
subprocess.run(["mmd", "-i", FAT_PATH, "::/EFI/BOOT"], check=True)
subprocess.run(["mcopy", "-i", FAT_PATH, EFI_BIN, "::/EFI/BOOT/BOOTX64.EFI"], check=True)
subprocess.run(["mdir", "-i", FAT_PATH, "::/EFI/BOOT"], check=True)

esp_t = bytes([0x28,0x73,0x2A,0xC1,0x1F,0xF8,0xD2,0x11,0xBA,0x4B,0x00,0xA0,0xC9,0x3E,0xC9,0x3B])
pguid = bytes([0x53,0x4B,0x31,0x30,2,3,4,5,6,7,8,9,10,11,12,13])
dguid = bytes([0x53,0x4B,0x31,0xFF,17,34,51,68,85,102,119,136,153,170,187,204])
pe = bytearray(128 * 128)
pe[0:128] = (
    esp_t + pguid + struct.pack("<QQQ", PSTART, PSTART + PSEC - 1, 0)
    + "SK10ESP".encode("utf-16le").ljust(72, b"\x00")
)
ecrc = zlib.crc32(pe) & 0xFFFFFFFF

def hdr(my, alt, ent):
    h = bytearray(92)
    struct.pack_into("<8sIIIIQQQQ16sQIII", h, 0, b"EFI PART", 0x10000, 92, 0, 0, my, alt, 34, TOTAL_SECTORS - 34, dguid, ent, 128, 128, ecrc)
    struct.pack_into("<I", h, 16, zlib.crc32(h) & 0xFFFFFFFF)
    return h

mbr = bytearray(SECTOR)
mbr[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, TOTAL_SECTORS - 1)
mbr[510:512] = b"\x55\xAA"

with open(DISK_PATH, "wb") as out:
    out.truncate(TOTAL_SECTORS * SECTOR)
    out.seek(0); out.write(mbr)
    out.seek(SECTOR); out.write(hdr(1, TOTAL_SECTORS - 1, 2))
    out.seek(2 * SECTOR); out.write(pe)
    out.seek(PSTART * SECTOR)
    out.write(open(FAT_PATH, "rb").read())
    out.seek((TOTAL_SECTORS - 33) * SECTOR); out.write(pe)
    out.seek((TOTAL_SECTORS - 1) * SECTOR); out.write(hdr(TOTAL_SECTORS - 1, 1, TOTAL_SECTORS - 33))

os.unlink(FAT_PATH)
print(f"[OK] Built 64 MiB signed Stage 10 NVMe ESP image at {DISK_PATH}")
PY
