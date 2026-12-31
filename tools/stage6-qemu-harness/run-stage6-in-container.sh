#!/usr/bin/env bash
# Stage 6C Container Worker (runs inside `sidekernel-stage4-qemu:trixie`, `--network=none`).
# Modes:
#   prep  : Build shims, oracles, signed/unsigned BOOTX64.EFI, keys (PK/KEK/db), extract Debian
#           `vmlinuz` Authenticode signer cert, and build NVMe ESP images into `/work_shared`.
#   6c1   : Bare-metal TPM isolation proof (`--no-tpm` vs live QEMU `-device tpm-crb` / `swtpm`).
#   6c2a  : Negative pre-seeded Secure Boot gate (unsigned BOOTX64.EFI blocked by BdsDxe).
#   6c2b  : Full signed unmodified Debian Linux 6.12 + 3-Root-Bridge + leased `swtpm` CRB +
#           pre-seeded `"SKNV"` NVRAM + live Rust `PartitionControlPlane` on `/ram/qemu-ram-6c2.bin`.
set -euo pipefail

MODE="${1:-}"
if [[ -z "${MODE}" ]]; then
  echo "Usage: $0 <prep|6c1|6c2a|6c2b>" >&2
  exit 2
fi

mkdir -p /work_shared/build /work_shared/keys /work_shared/out /tmp/swtpm

case "${MODE}" in
  prep)
    echo "================ [Stage 6C Prep: Build Shims, Oracles, Keys, & Signed ESP Images] ================"
    clang -target i386-pc-linux-gnu -m32 -c /inputs/stage4/shim64_stage4.S -o /work_shared/build/shim64_6.o
    ld.lld -m elf_i386 -T /inputs/stage4/shim64_stage4.lds /work_shared/build/shim64_6.o -o /work_shared/build/shim64_6.elf

    # 1. Stage 6C-1 No-TPM isolation oracle
    clang --target=x86_64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
      -fshort-wchar -mno-red-zone -O2 -Wall -Wextra -Werror \
      -c /inputs/stage6/stage6_notpm_oracle.c -o /work_shared/build/stage6_notpm.obj
    lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib \
      /out:/work_shared/build/NOTPM_BOOTX64.EFI /work_shared/build/stage6_notpm.obj

    # 2. Stage 6C-2a Unsigned negative Secure Boot probe
    clang --target=x86_64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
      -fshort-wchar -mno-red-zone -O2 -Wall -Wextra -Werror \
      -c /inputs/stage6/stage6_unsigned_probe.c -o /work_shared/build/stage6_unsigned.obj
    lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib \
      /out:/work_shared/build/UNSIGNED_BOOTX64.EFI /work_shared/build/stage6_unsigned.obj

    # 3. Stage 6C-2b Linux EFI chainloader (reusing stage3c_linux_launcher.c -> signed with test db!)
    clang --target=x86_64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
      -fshort-wchar -mno-red-zone -O2 -Wall -Wextra -Werror \
      -c /inputs/stage3/stage3c_linux_launcher.c -o /work_shared/build/stage6_launcher.obj
    lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib \
      /out:/work_shared/build/UNSIGNED_LINUX_LAUNCHER.EFI /work_shared/build/stage6_launcher.obj

    # 4. Generate PK/KEK/db keys + Authenticode-sign LINUX_LAUNCHER.EFI + extract Debian vmlinuz signer cert
    python3 /inputs/stage5/sign_uefi_fixtures.py \
      /work_shared/keys /work_shared/build/UNSIGNED_LINUX_LAUNCHER.EFI /work_shared/build/SIGNED_LINUX_LAUNCHER.EFI

    python3 - <<'PY'
import glob, pathlib, struct, subprocess

vmlinuz = pathlib.Path(sorted(glob.glob("/boot/vmlinuz-*"))[0])
raw = vmlinuz.read_bytes()
pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
sec_rva, sec_sz = struct.unpack_from("<II", raw, pe_off + 24 + 144)
assert sec_rva > 0 and sec_sz > 8, "Expected signed Debian vmlinuz"
wlen, wrev, wtype = struct.unpack_from("<IHH", raw, sec_rva)
assert wtype == 2, f"Expected WIN_CERT_TYPE_PKCS_SIGNED_DATA, got {wtype}"
pkcs7 = raw[sec_rva + 8 : sec_rva + wlen]
pem = subprocess.run(
    ["openssl", "pkcs7", "-inform", "DER", "-print_certs"],
    input=pkcs7, check=True, capture_output=True,
).stdout
der = subprocess.run(
    ["openssl", "x509", "-outform", "DER"],
    input=pem, check=True, capture_output=True,
).stdout
out = pathlib.Path("/work_shared/keys/debian_signer.der")
out.write_bytes(der)
print(f"[OK] Extracted unmodified Debian kernel signer X.509 DER ({len(der)} bytes) from {vmlinuz.name}")
PY

    # 5. Build minimal BusyBox initramfs (`initrd6.img`) verifying SecureBoot=1, SetupMode=0,
    #    3-Root-Bridge PCIe (NVMe + bochs-display + xHCI), built-in tpm_crb (/dev/tpm0 + PCR7),
    #    efivarfs persistent write (`Sk6cPersist`), ZERO_ACPI_WARNINGS, and `poweroff -f`!
    rm -rf /tmp/initrd6 && mkdir -p /tmp/initrd6/{bin,dev,proc,sys,mnt,modules}
    cp /bin/busybox /tmp/initrd6/bin/busybox
    chmod 0755 /tmp/initrd6/bin/busybox
    for cmd in sh mount grep awk tr ls cat echo sleep poweroff head uname dmesg wc printf od insmod hexdump; do
      ln -sf /bin/busybox "/tmp/initrd6/bin/${cmd}"
    done
    python3 - <<'PY'
import glob, lzma, pathlib
for name in ("efivarfs.ko.xz", "acpi_tad.ko.xz"):
    matches = glob.glob(f"/lib/modules/*/kernel/**/{name}", recursive=True)
    assert matches, f"missing kernel module {name}"
    raw = lzma.decompress(pathlib.Path(matches[0]).read_bytes())
    (pathlib.Path("/tmp/initrd6/modules") / name[:-3]).write_bytes(raw)
PY
    cat <<'EOF' > /tmp/initrd6/init
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

insmod /modules/efivarfs.ko 2>/dev/null || true
insmod /modules/acpi_tad.ko 2>/dev/null || true
mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true

exec > /dev/kmsg 2>&1
echo "=== STAGE6C_LINUX_INIT_START ==="
echo "STAGE6C_UNAME=$(uname -a)"
CPUS=$(grep -c '^processor' /proc/cpuinfo || echo 0)
APICS=$(grep '^apicid' /proc/cpuinfo | awk '{print $3}' | tr '\n' ',')
echo "STAGE6C_CPUS=${CPUS}"
echo "STAGE6C_APIC_IDS=${APICS}"
echo "STAGE6C_ACPI_TAD=$(ls -d /sys/bus/acpi/devices/ACPI000E* 2>/dev/null | head -n1)"
echo "STAGE6C_ACPI_TPM=$(ls -d /sys/bus/acpi/devices/MSFT0101* 2>/dev/null | head -n1)"
echo "STAGE6C_PCI_DEVS=$(ls /sys/bus/pci/devices 2>/dev/null | tr '\n' ',')"
echo "STAGE6C_NVME_DEVS=$(ls /sys/class/block 2>/dev/null | grep nvme | tr '\n' ',')"
echo "STAGE6C_TPM_DEV=$(ls /dev/tpm* 2>/dev/null | tr '\n' ',')"
echo "STAGE6C_TPM_PCR7=$(cat /sys/class/tpm/tpm0/pcr-sha256/7 2>/dev/null || echo MISSING)"
echo "STAGE6C_TPM_PCR4=$(cat /sys/class/tpm/tpm0/pcr-sha256/4 2>/dev/null || echo MISSING)"
SB_HEX=$(od -An -tx1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' \n')
SM_HEX=$(od -An -tx1 /sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null | tr -d ' \n')
DBX_LEN=$(wc -c < /sys/firmware/efi/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f 2>/dev/null || echo 0)
SM3_HDR=$(head -c 5 /sys/firmware/dmi/tables/smbios_entry_point 2>/dev/null || echo MISSING)
DMI_SYS_VENDOR=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || echo MISSING)
DMI_PRODUCT=$(cat /sys/class/dmi/id/product_name 2>/dev/null || echo MISSING)
DMI_BOARD=$(cat /sys/class/dmi/id/board_name 2>/dev/null || echo MISSING)
DMI_BIOS=$(cat /sys/class/dmi/id/bios_vendor 2>/dev/null || echo MISSING)
echo "STAGE6C_SECUREBOOT_HEX=${SB_HEX}"
echo "STAGE6C_SETUPMODE_HEX=${SM_HEX}"
echo "STAGE6C_DBX_BYTES=${DBX_LEN}"
echo "STAGE6C_SMBIOS3_HDR=${SM3_HDR}"
echo "STAGE6C_DMI_SYS_VENDOR=${DMI_SYS_VENDOR}"
echo "STAGE6C_DMI_PRODUCT=${DMI_PRODUCT}"
echo "STAGE6C_DMI_BOARD=${DMI_BOARD}"
echo "STAGE6C_DMI_BIOS=${DMI_BIOS}"
printf '\x07\x00\x00\x00SK6C' > /sys/firmware/efi/efivars/Sk6cPersist-534b3643-726f-6265-8102-030405060708 2>/dev/null && \
  echo "STAGE6C_EFIVAR_PERSIST=$(cat /sys/firmware/efi/efivars/Sk6cPersist-534b3643-726f-6265-8102-030405060708 | tr -cd 'A-Z0-9')" || \
  echo "STAGE6C_EFIVAR_PERSIST=FAIL"
echo "STAGE6C_ALL_DONE=1"
echo "=== STAGE6C_LINUX_INIT_END ==="
poweroff -f
EOF
    chmod 0755 /tmp/initrd6/init
    (cd /tmp/initrd6 && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > /work_shared/build/initrd6.img)

    # 6. Build all three 64 MiB GPT+FAT32 NVMe ESP images
    python3 - <<'PY'
import glob, struct, subprocess, zlib

VMLINUZ = sorted(glob.glob("/boot/vmlinuz-*"))[0]

def make_esp(disk_path: str, files: list):
    fat_path = disk_path + ".fat"
    sector, total, pstart = 512, 131072, 2048
    psec = total - 2048 - 34
    with open(fat_path, "wb") as f: f.truncate(psec * sector)
    subprocess.run(["mkfs.vfat", "-F", "32", "-s", "1", "-n", "SIDEKERNEL", fat_path], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["mmd", "-i", fat_path, "::/EFI"], check=True)
    subprocess.run(["mmd", "-i", fat_path, "::/EFI/BOOT"], check=True)
    for src, dst in files:
        subprocess.run(["mcopy", "-i", fat_path, src, dst], check=True)
    disk = bytearray(total * sector)
    disk[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, total - 1)
    disk[510:512] = b"\x55\xAA"
    esp_t = bytes([0x28,0x73,0x2A,0xC1,0x1F,0xF8,0xD2,0x11,0xBA,0x4B,0x00,0xA0,0xC9,0x3E,0xC9,0x3B])
    pguid = bytes([0x53,0x4B,0x36,1,2,3,4,5,6,7,8,9,10,11,12,13])
    dguid = bytes([0x53,0x4B,0x36,0xFF,17,34,51,68,85,102,119,136,153,170,187,204])
    pe = bytearray(128 * 128)
    pe[0:128] = esp_t + pguid + struct.pack("<QQQ", pstart, pstart + psec - 1, 0) + "SideKernelESP".encode("utf-16le").ljust(72, b"\x00")
    ecrc = zlib.crc32(pe) & 0xFFFFFFFF
    def hdr(my, alt, ent):
        h = bytearray(92)
        struct.pack_into("<8sIIIIQQQQ16sQIII", h, 0, b"EFI PART", 0x10000, 92, 0, 0, my, alt, 34, total - 34, dguid, ent, 128, 128, ecrc)
        struct.pack_into("<I", h, 16, zlib.crc32(h) & 0xFFFFFFFF)
        return h
    disk[sector:sector+92] = hdr(1, total-1, 2)
    disk[2*sector:2*sector+len(pe)] = pe
    disk[pstart*sector:pstart*sector+psec*sector] = open(fat_path, "rb").read()
    disk[(total-33)*sector:(total-33)*sector+len(pe)] = pe
    disk[(total-1)*sector:(total-1)*sector+92] = hdr(total-1, 1, total-33)
    open(disk_path, "wb").write(disk)
    print(f"[OK] Built ESP image {disk_path} ({len(files)} files)")

make_esp("/work_shared/build/esp_6c1_notpm.img", [
    ("/work_shared/build/NOTPM_BOOTX64.EFI", "::/EFI/BOOT/BOOTX64.EFI"),
])
make_esp("/work_shared/build/esp_6c2a_unsigned.img", [
    ("/work_shared/build/UNSIGNED_BOOTX64.EFI", "::/EFI/BOOT/BOOTX64.EFI"),
])
make_esp("/work_shared/build/esp_6c2b_signed_linux.img", [
    ("/work_shared/build/SIGNED_LINUX_LAUNCHER.EFI", "::/EFI/BOOT/BOOTX64.EFI"),
    (VMLINUZ, "::/vmlinuz"),
    ("/work_shared/build/initrd6.img", "::/initrd.img"),
])
PY
    ;;

  6c1)
    echo "================ [Stage 6C-1: Bare-Metal TPM Isolation Gate (--no-tpm vs LIVE swtpm at 0xFED4_0000)] ================"
    rm -rf /tmp/swtpm6c1 /tmp/swtpm6c1.sock && mkdir -p /tmp/swtpm6c1
    swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm6c1 --ctrl type=unixio,path=/tmp/swtpm6c1.sock \
      --log file=/work_shared/out/swtpm-6c1.log,level=20 &
    SWTPM_PID=$!
    trap 'kill ${SWTPM_PID} 2>/dev/null || true' EXIT
    for _ in $(seq 1 50); do [[ -S /tmp/swtpm6c1.sock ]] && break; sleep 0.05; done

    python3 - <<'PY'
import json, mmap, os, struct, subprocess, sys, time

manifest = json.load(open("/inputs/staged_6c1/stage_manifest.json"))
RAM_PATH, RAM_SIZE = "/tmp/qemu-ram-6c1.bin", 3 * 1024 * 1024 * 1024
with open(RAM_PATH, "wb") as f: f.truncate(RAM_SIZE)

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,accel=tcg,memory-backend=ram0",
    "-object", f"memory-backend-file,id=ram0,size=3G,mem-path={RAM_PATH},share=on",
    "-cpu", "max,x2apic=on,tsc-frequency=2100000000",
    "-smp", "3", "-m", "3G", "-nographic", "-nic", "none", "-vga", "none",
    "-serial", "file:/work_shared/out/serial-6c1.log",
    "-no-reboot", "-d", "guest_errors,cpu_reset", "-D", "/work_shared/out/qemu-6c1.log",
    # LIVE physical TPM emulator present at 0xFED4_0000 even though plan.tpm == None!
    "-chardev", "socket,id=chrtpm,path=/tmp/swtpm6c1.sock",
    "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
    "-device", "tpm-crb,tpmdev=tpm0",
    "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
    "-drive", "if=none,id=esp,format=raw,file=/work_shared/build/esp_6c1_notpm.img",
    "-device", "nvme,drive=esp,serial=SK6NVME1,bus=rp0",
    "-device", "pcie-root-port,id=rp1,slot=2,chassis=2,bus=pcie.0,addr=0x3",
    "-device", "bochs-display,bus=rp1,vgamem=16777216",
    "-device", "pcie-root-port,id=rp2,slot=3,chassis=3,bus=pcie.0,addr=0x4",
    "-device", "qemu-xhci,id=xhci0,bus=rp2",
    "-device", "usb-kbd,bus=xhci0.0",
    "-kernel", "/work_shared/build/shim64_6.elf",
]
for b in manifest["blobs"]:
    qemu_cmd += ["-device", f"loader,file=/inputs/staged_6c1/{b['file']},addr={hex(b['addr'])},force-raw=on"]

proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
ram_fd = os.open(RAM_PATH, os.O_RDWR)
mm = mmap.mmap(ram_fd, RAM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

res_off = manifest["oracle_result_phys"]
rst_off = manifest["reset_mailbox_phys"]
deadline = time.monotonic() + 20.0
oracle = None
while time.monotonic() < deadline:
    if proc.poll() is not None:
        _, err = proc.communicate()
        print(f"[6C-1] QEMU exited early rc={proc.returncode}\n{err.decode(errors='replace')}")
        break
    raw = mm[res_off:res_off + 32]
    if raw[0:4] == b"SK6N":
        done = struct.unpack_from("<I", raw, 28)[0]
        if done == 1:
            time.sleep(0.4)
            oracle = mm[res_off:res_off + 32]
            break
    time.sleep(0.05)

if proc.poll() is None:
    proc.terminate()
    try: proc.wait(timeout=3)
    except subprocess.TimeoutExpired: proc.kill(); proc.wait()

sent = mm[res_off + 0x1000:res_off + 0x1010]
rst_raw = mm[rst_off:rst_off + 32]
mm.close(); os.close(ram_fd)
try: os.unlink(RAM_PATH)
except OSError: pass

if oracle is None:
    print("[FAIL] Stage 6C-1 oracle did not complete within 20s")
    sys.exit(1)

magic, ver, tcg2_st, xsdt_cnt, has_tpm2, all_p, done = struct.unpack_from("<4sIQIIII", oracle, 0)
rmagic, rver, rflags, repoch, rreason, rreq, rpub, rhost = struct.unpack_from("<4sHHQIIII", rst_raw, 0)
host_magic = sent[0:4]
host_undist, cpu1_entered = struct.unpack_from("<II", sent, 4)

swtpm_log = open("/work_shared/out/swtpm-6c1.log", errors="replace").read()
# QEMU's SeaBIOS (CPU 0 host firmware) always extends EV_SEPARATOR (0x00000000) into PCRs 0..7
# right before jumping to `-kernel shim64_6.elf`. The SHA-256 of 4 zero bytes is
# `AD 95 13 1B C0 B7 99 C0 B1 AF 47 7F B1 4F CF 26 ...` on PCR 7 (`00 00 01 82 00 00 00 07`).
# After that final SeaBIOS PCR 7 EV_SEPARATOR, SideKernelPayload.elf MUST issue ZERO TPM2 commands!
sep_marker = "80 02 00 00 00 CB 00 00 01 82 00 00 00 07"
idx = swtpm_log.find(sep_marker)
assert idx != -1, "Expected SeaBIOS PCR 7 EV_SEPARATOR baseline in swtpm log"
after_seabios = swtpm_log[idx + len(sep_marker):]
post_seabios_reads = [ln for ln in after_seabios.splitlines() if "SWTPM_IO_Read:" in ln]
print(f"  Oracle       : magic={magic!r} Tcg2Locate={tcg2_st:#x} xsdt_tables={xsdt_cnt} xsdt_has_tpm2={has_tpm2} all_passed={all_p}")
print(f"  SKRS Mailbox : magic={rmagic!r} ver={rver} epoch={repoch} reason={rreason} req={rreq} pub={rpub}")
print(f"  Host CPU 0   : magic={host_magic!r} undisturbed={host_undist} cpu1_entered={cpu1_entered}")
print(f"  swtpm log    : {len(swtpm_log)} bytes, post_seabios_guest_tpm2_cmds={len(post_seabios_reads)}")

assert all_p == 1 and tcg2_st == 0x800000000000000E and has_tpm2 == 0 and xsdt_cnt >= 3
assert rmagic == b"SKRS" and rver == 1 and repoch == manifest["partition_epoch"] and rreason == 3 and rreq == 1 and rpub == 1
assert host_magic == b"HOST" and host_undist == 1 and cpu1_entered == 1
assert len(post_seabios_reads) == 0, f"Unexpected guest TPM2 commands after SeaBIOS handoff: {post_seabios_reads}"
print("[PASS] Stage 6C-1: Bare-Metal TPM Isolation Proven (plan.tpm=None -> EFI_NOT_FOUND, 0 ACPI TPM2, ZERO guest TPM2 commands to live 0xFED4_0000 swtpm after SeaBIOS handoff)!")
PY
    ;;

  6c2a)
    echo "================ [Stage 6C-2a: Negative Pre-Seeded Secure Boot Gate (Unsigned BOOTX64.EFI Blocked by BdsDxe)] ================"
    rm -rf /tmp/swtpm6c2a /tmp/swtpm6c2a.sock && mkdir -p /tmp/swtpm6c2a
    swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm6c2a --ctrl type=unixio,path=/tmp/swtpm6c2a.sock --log level=0 &
    SWTPM_PID=$!
    trap 'kill ${SWTPM_PID} 2>/dev/null || true' EXIT
    for _ in $(seq 1 50); do [[ -S /tmp/swtpm6c2a.sock ]] && break; sleep 0.05; done

    python3 - <<'PY'
import json, mmap, os, struct, subprocess, sys, time

manifest = json.load(open("/inputs/staged_6c2/stage_manifest.json"))
RAM_PATH, RAM_SIZE = "/tmp/qemu-ram-6c2a.bin", 3 * 1024 * 1024 * 1024
with open(RAM_PATH, "wb") as f: f.truncate(RAM_SIZE)

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,accel=tcg,memory-backend=ram0",
    "-object", f"memory-backend-file,id=ram0,size=3G,mem-path={RAM_PATH},share=on",
    "-cpu", "max,x2apic=on,tsc-frequency=2100000000",
    "-smp", "3", "-m", "3G", "-nographic", "-nic", "none", "-vga", "none",
    "-serial", "file:/work_shared/out/serial-6c2a.log",
    "-no-reboot", "-d", "guest_errors,cpu_reset", "-D", "/work_shared/out/qemu-6c2a.log",
    "-chardev", "socket,id=chrtpm,path=/tmp/swtpm6c2a.sock",
    "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
    "-device", "tpm-crb,tpmdev=tpm0",
    "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
    "-drive", "if=none,id=esp,format=raw,file=/work_shared/build/esp_6c2a_unsigned.img",
    "-device", "nvme,drive=esp,serial=SK6NVME2A,bus=rp0",
    "-device", "pcie-root-port,id=rp1,slot=2,chassis=2,bus=pcie.0,addr=0x3",
    "-device", "bochs-display,bus=rp1,vgamem=16777216",
    "-device", "pcie-root-port,id=rp2,slot=3,chassis=3,bus=pcie.0,addr=0x4",
    "-device", "qemu-xhci,id=xhci0,bus=rp2",
    "-device", "usb-kbd,bus=xhci0.0",
    "-kernel", "/work_shared/build/shim64_6.elf",
]
for b in manifest["blobs"]:
    qemu_cmd += ["-device", f"loader,file=/inputs/staged_6c2/{b['file']},addr={hex(b['addr'])},force-raw=on"]

proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
ram_fd = os.open(RAM_PATH, os.O_RDWR)
mm = mmap.mmap(ram_fd, RAM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

res_off = manifest["oracle_result_phys"]
# Allow 6 seconds for full DXE -> BdsDxe -> NVMe -> DxeImageVerificationLib attempt.
time.sleep(6.0)

probe = mm[res_off:res_off + 4]
sent = mm[res_off + 0x1000:res_off + 0x1010]
if proc.poll() is None:
    proc.terminate()
    try: proc.wait(timeout=3)
    except subprocess.TimeoutExpired: proc.kill(); proc.wait()
mm.close(); os.close(ram_fd)
try: os.unlink(RAM_PATH)
except OSError: pass

host_magic = sent[0:4]
host_undist, cpu1_entered = struct.unpack_from("<II", sent, 4)
print(f"  Unsigned probe @ {res_off:#x}: {probe!r} (MUST NOT be b'UNSG')")
print(f"  Host CPU 0   : magic={host_magic!r} undisturbed={host_undist} cpu1_entered={cpu1_entered}")
assert host_magic == b"HOST" and host_undist == 1 and cpu1_entered == 1
assert probe != b"UNSG", "CRITICAL: Unsigned BOOTX64.EFI executed despite pre-seeded SecureBoot=1!"
print("[PASS] Stage 6C-2a: Pre-Seeded SKNV SecureBoot=1 Blocked Unsigned BOOTX64.EFI Before Execution!")
PY
    ;;

  6c2b)
    echo "================ [Stage 6C-2b: Signed Unmodified Debian Linux 6.12 + Pre-Seeded SecureBoot=1 + 3-Root-Bridge + Leased swtpm + Live Rust PartitionControlPlane] ================"
    rm -rf /tmp/swtpm6c2b /tmp/swtpm6c2b.sock && mkdir -p /tmp/swtpm6c2b
    swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm6c2b --ctrl type=unixio,path=/tmp/swtpm6c2b.sock --log level=0 &
    SWTPM_PID=$!
    trap 'kill ${SWTPM_PID} 2>/dev/null || true' EXIT
    for _ in $(seq 1 50); do [[ -S /tmp/swtpm6c2b.sock ]] && break; sleep 0.05; done

    python3 - <<'PY'
import json, mmap, os, struct, subprocess, sys, time

manifest = json.load(open("/inputs/staged_6c2/stage_manifest.json"))
RAM_PATH = "/ram/qemu-ram-6c2.bin"
RAM_SIZE = 3 * 1024 * 1024 * 1024
SLOG = "/work_shared/out/serial-6c2b.log"
QLOG = "/work_shared/out/qemu-6c2b.log"
open(SLOG, "wb").close()

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,accel=tcg,memory-backend=ram0",
    "-object", f"memory-backend-file,id=ram0,size=3G,mem-path={RAM_PATH},share=on",
    "-cpu", "max,x2apic=on,tsc-frequency=2100000000",
    "-smp", "3", "-m", "3G", "-nographic", "-nic", "none", "-vga", "none",
    "-serial", f"file:{SLOG}",
    "-no-reboot", "-d", "guest_errors,cpu_reset", "-D", QLOG,
    "-chardev", "socket,id=chrtpm,path=/tmp/swtpm6c2b.sock",
    "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
    "-device", "tpm-crb,tpmdev=tpm0",
    "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
    "-drive", "if=none,id=esp,format=raw,file=/work_shared/build/esp_6c2b_signed_linux.img",
    "-device", "nvme,drive=esp,serial=SK6NVME2B,bus=rp0",
    "-device", "pcie-root-port,id=rp1,slot=2,chassis=2,bus=pcie.0,addr=0x3",
    "-device", "bochs-display,bus=rp1,vgamem=16777216",
    "-device", "pcie-root-port,id=rp2,slot=3,chassis=3,bus=pcie.0,addr=0x4",
    "-device", "qemu-xhci,id=xhci0,bus=rp2",
    "-device", "usb-kbd,bus=xhci0.0",
    "-kernel", "/work_shared/build/shim64_6.elf",
]
for b in manifest["blobs"]:
    qemu_cmd += ["-device", f"loader,file=/inputs/staged_6c2/{b['file']},addr={hex(b['addr'])},force-raw=on"]

proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
ram_fd = os.open(RAM_PATH, os.O_RDWR)
mm = mmap.mmap(ram_fd, RAM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

res_off = manifest["oracle_result_phys"]
rst_off = manifest["reset_mailbox_phys"]
nv_off = manifest["nvram_store_phys"]
deadline = time.monotonic() + 85.0
reclaimed = False
while time.monotonic() < deadline:
    if proc.poll() is not None:
        _, err = proc.communicate()
        print(f"[6C-2b] QEMU exited rc={proc.returncode}\n{err.decode(errors='replace')}")
        break
    rst_raw = mm[rst_off:rst_off + 32]
    if rst_raw[0:4] == b"SKRS":
        rhost = struct.unpack_from("<I", rst_raw, 28)[0]
        if rhost == 3:  # HostState::Reclaimed stamped by live Rust PartitionControlPlane!
            reclaimed = True
            time.sleep(0.2)
            break
    time.sleep(0.1)

# Snapshot post-boot 256 KiB NVRAM + SKRS + Host CPU 0 sentinel before stopping QEMU
nvram_after = mm[nv_off:nv_off + 0x40000]
open("/work_shared/out/post_boot_nvram.bin", "wb").write(nvram_after)
sent = mm[res_off + 0x1000:res_off + 0x1010]
rst_raw = mm[rst_off:rst_off + 32]
launcher_raw = mm[res_off:res_off + 24]

if proc.poll() is None:
    proc.terminate()
    try: proc.wait(timeout=3)
    except subprocess.TimeoutExpired: proc.kill(); proc.wait()
mm.close(); os.close(ram_fd)

slog = open(SLOG, errors="replace").read()
qlog = open(QLOG, errors="replace").read() if os.path.exists(QLOG) else ""
triple_fault = "triple fault" in qlog.lower()

rmagic, rver, rflags, repoch, rreason, rreq, rpub, rhost = struct.unpack_from("<4sHHQIIII", rst_raw, 0)
host_magic = sent[0:4]
host_undist, cpu1_entered = struct.unpack_from("<II", sent, 4)

print("=== Stage 6C-2b Linux Init Output ===")
for ln in slog.splitlines():
    if "STAGE6C_" in ln or "Secure boot" in ln or "tpm" in ln.lower() or "ACPI Error" in ln or "ACPI Warning" in ln:
        print(" ", ln)

acpi_warns = [ln for ln in slog.splitlines() if "ACPI Error" in ln or "ACPI Warning" in ln or "AE_AML_" in ln]
print(f"  Launcher     : magic={launcher_raw[0:4]!r}")
print(f"  SKRS Mailbox : magic={rmagic!r} ver={rver} epoch={repoch} reason={rreason} req={rreq} pub={rpub} host_state={rhost}")
print(f"  Host CPU 0   : magic={host_magic!r} undisturbed={host_undist} cpu1_entered={cpu1_entered}")
print(f"  ACPI Warns   : {len(acpi_warns)}, triple_fault={triple_fault}, host_reclaimed={reclaimed}")

assert "STAGE6C_ALL_DONE=1" in slog, "Unmodified Debian Linux 6.12 did not complete init!"
assert "STAGE6C_APIC_IDS=1," in slog or "STAGE6C_APIC_IDS=1,2," in slog, "Expected APIC ID 1 (or 1,2) and NEVER Host CPU 0!"
assert "ACPI000E" in slog, "Missing ACPI000E TAD0"
assert "MSFT0101" in slog, "Missing MSFT0101 TPM2 ACPI device"
assert "0000:01:00.0" in slog and "0000:02:00.0" in slog and "0000:03:00.0" in slog, "Missing 3-root-bridge PCIe devices!"
assert "nvme0n1p1" in slog, "Missing nvme0n1p1"
assert "/dev/tpm0" in slog, "Built-in Linux tpm_crb did not expose /dev/tpm0!"
# SecureBoot = 0700000001 (4-byte attr + 1-byte value 0x01) or 0600000001 (BS|RT + 0x01)
assert "STAGE6C_SECUREBOOT_HEX=0600000001" in slog or "STAGE6C_SECUREBOOT_HEX=0700000001" in slog, "SecureBoot != 1 in Linux efivarfs!"
assert "STAGE6C_SETUPMODE_HEX=0600000000" in slog or "STAGE6C_SETUPMODE_HEX=0700000000" in slog, "SetupMode != 0 in Linux efivarfs!"
assert "STAGE6C_DBX_BYTES=80" in slog, "Baseline dbx variable missing or wrong length (expected 4B attr + 76B SHA-256 ESL = 80B)!"
assert "STAGE6C_SMBIOS3_HDR=_SM3_" in slog, "SMBIOS 3.0 _SM3_ entry point missing in /sys/firmware/dmi/tables/smbios_entry_point!"
assert "STAGE6C_DMI_SYS_VENDOR=SideKernel System Board" in slog, "SMBIOS 3.0 sys_vendor mismatch!"
assert "STAGE6C_DMI_PRODUCT=Desktop Workstation" in slog, "SMBIOS 3.0 product_name mismatch!"
assert "STAGE6C_DMI_BOARD=SK-B660-ATX" in slog, "SMBIOS 3.0 board_name mismatch!"
assert "STAGE6C_DMI_BIOS=SideKernel Partition Firmware" in slog, "SMBIOS 3.0 bios_vendor mismatch!"
assert "dmi: Firmware registration failed" not in slog, "Linux DMI firmware registration failed!"
assert "STAGE6C_EFIVAR_PERSIST=SK6C" in slog, "efivarfs runtime write Sk6cPersist failed!"
# Verify PCR 7 and PCR 4 are non-zero 64-hex-char SHA-256 digests!
for pcr_key in ("STAGE6C_TPM_PCR7=", "STAGE6C_TPM_PCR4="):
    m = [ln.split(pcr_key, 1)[1].strip() for ln in slog.splitlines() if pcr_key in ln]
    assert m and len(m[0]) == 64 and m[0] != "0" * 64, f"Expected non-zero SHA-256 digest for {pcr_key}, got {m}"
assert len(acpi_warns) == 0, f"Unexpected ACPI warnings: {acpi_warns}"
assert not triple_fault
assert reclaimed and rmagic == b"SKRS" and rver == 1 and repoch == manifest["partition_epoch"] and rreason == 3 and rreq == 1 and rpub == 1 and rhost == 3
assert host_magic == b"HOST" and host_undist == 1 and cpu1_entered == 1
print("[PASS] Stage 6C-2b: Signed Unmodified Debian 6.12 + Pre-Seeded SecureBoot=1 + 3-Root-Bridge + Leased tpm_crb (/dev/tpm0, PCR4/7) + Live Rust PartitionControlPlane (Reclaimed) + Host CPU 0 Undisturbed!")
PY
    ;;

  *)
    echo "Unknown mode: ${MODE}" >&2
    exit 2
    ;;
esac
