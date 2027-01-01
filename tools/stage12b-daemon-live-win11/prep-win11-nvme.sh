#!/usr/bin/env bash
# Stage 12B Prep Worker (runs inside `sidekernel-stage4-qemu:trixie`, `--network=none`).
# Extracts Microsoft Authenticode signer certs from unmodified Windows 11 `bootx64.efi`,
# generates offline PK/KEK certs, and builds a 1024 MiB GPT+FAT32 Windows 11 NVMe ESP image.
set -euo pipefail

mkdir -p /work_shared/build /work_shared/keys

echo "================ [Stage 12B Prep] Extract Real Microsoft Signer Certs & Build 1 GiB Win11 NVMe ESP ================"
for pair in "pk:SideKernel Stage12B PK" "kek:SideKernel Stage12B KEK"; do
  name="${pair%%:*}"
  cn="${pair#*:}"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "/work_shared/keys/${name}.key" -out "/work_shared/keys/${name}.pem" \
    -days 3650 -sha256 -subj "/CN=${cn}" >/dev/null 2>&1
  openssl x509 -in "/work_shared/keys/${name}.pem" -outform DER -out "/work_shared/keys/${name}.der"
done

python3 - <<'PY'
import os, pathlib, re, struct, subprocess, zlib

SRC_DIR = pathlib.Path("/work_shared/iso_boot")
BOOTX64 = SRC_DIR / "efi" / "boot" / "bootx64.efi"
if not BOOTX64.is_file():
    # Handle case-insensitive ISO extraction paths
    for p in SRC_DIR.rglob("*"):
        if p.is_file() and p.name.lower() == "bootx64.efi":
            BOOTX64 = p
            break
assert BOOTX64.is_file(), f"missing bootx64.efi under {SRC_DIR}"

pe = BOOTX64.read_bytes()
pe_off = struct.unpack_from("<I", pe, 0x3C)[0]
assert pe[pe_off:pe_off+4] == b"PE\x00\x00"
magic = struct.unpack_from("<H", pe, pe_off + 24)[0]
assert magic == 0x20B, f"expected PE32+ (0x20b), got {magic:#x}"
# Security DataDirectory is index 4 in PE32+ optional header (offset 112 + 4*8 = 144 from opt hdr)
cert_off, cert_len = struct.unpack_from("<II", pe, pe_off + 24 + 112 + 4 * 8)
assert cert_off > 0 and cert_len > 8, "bootx64.efi has no Authenticode certificate table"
dw_len = struct.unpack_from("<I", pe, cert_off)[0]
pkcs7_der = pe[cert_off + 8 : cert_off + dw_len]

pkcs7_path = "/tmp/bootx64.p7b"
open(pkcs7_path, "wb").write(pkcs7_der)
pems = subprocess.check_output(
    ["openssl", "pkcs7", "-inform", "DER", "-in", pkcs7_path, "-print_certs"]
).decode("utf-8", errors="replace")
blocks = re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pems, re.S)
assert len(blocks) >= 1, "failed to extract Microsoft certs from bootx64.efi"
for idx, blk in enumerate(blocks):
    pem_p = f"/work_shared/keys/ms_cert_{idx}.pem"
    der_p = f"/work_shared/keys/ms_cert_{idx}.der"
    open(pem_p, "w").write(blk + "\n")
    subprocess.run(["openssl", "x509", "-in", pem_p, "-outform", "DER", "-out", der_p], check=True)
    subj = subprocess.check_output(["openssl", "x509", "-in", pem_p, "-noout", "-subject"]).decode().strip()
    print(f"[Stage12B Cert {idx}] {subj}")

DISK_PATH = "/work_shared/build/win11_nvme.img"
FAT_PATH = "/work_shared/build/win11_fat.img"
SECTOR = 512
TOTAL_SECTORS = 2097152  # 1024 MiB
PSTART = 2048
PSEC = TOTAL_SECTORS - 2048 - 34

with open(FAT_PATH, "wb") as f:
    f.truncate(PSEC * SECTOR)
subprocess.run(["mkfs.vfat", "-F", "32", "-s", "8", "-n", "WIN11BOOT", FAT_PATH], check=True)

for item in sorted(SRC_DIR.iterdir()):
    subprocess.run(["mcopy", "-s", "-i", FAT_PATH, str(item), "::/"], check=True)

subprocess.run(["mdir", "-i", FAT_PATH, "::/efi/boot"], check=True)
subprocess.run(["mdir", "-i", FAT_PATH, "::/sources"], check=True)

esp_t = bytes([0x28,0x73,0x2A,0xC1,0x1F,0xF8,0xD2,0x11,0xBA,0x4B,0x00,0xA0,0xC9,0x3E,0xC9,0x3B])
pguid = bytes([0x53,0x4B,0x12,0x42,2,3,4,5,6,7,8,9,10,11,12,13])
dguid = bytes([0x53,0x4B,0x12,0xFF,17,34,51,68,85,102,119,136,153,170,187,204])
pe_tbl = bytearray(128 * 128)
pe_tbl[0:128] = (
    esp_t + pguid + struct.pack("<QQQ", PSTART, PSTART + PSEC - 1, 0)
    + "Win11ESP".encode("utf-16le").ljust(72, b"\x00")
)
ecrc = zlib.crc32(pe_tbl) & 0xFFFFFFFF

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
    out.seek(2 * SECTOR); out.write(pe_tbl)
    out.seek(PSTART * SECTOR)
    with open(FAT_PATH, "rb") as fin:
        while True:
            chunk = fin.read(4 * 1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
    out.seek((TOTAL_SECTORS - 33) * SECTOR); out.write(pe_tbl)
    out.seek((TOTAL_SECTORS - 1) * SECTOR); out.write(hdr(TOTAL_SECTORS - 1, 1, TOTAL_SECTORS - 33))

os.unlink(FAT_PATH)
print(f"[OK] Built 1024 MiB GPT+FAT32 Windows 11 NVMe ESP image at {DISK_PATH}")
PY
