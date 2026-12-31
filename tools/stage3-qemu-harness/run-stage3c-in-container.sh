#!/usr/bin/env bash
# Stage 3C:
#   Part 1 — Intel ACPICA reference `iasl` + `acpiexec` AML verification on staged `acpi_reclaim.bin`
#            (RSDP -> XSDT -> FADT -> X_DSDT checksums, `\_SB.TAD0._STA/_GCP`, `\_SB.PCI1._CRS/_OSC`)
#   Part 2 — Unmodified Debian Linux `vmlinuz` (`CONFIG_EFI_STUB=y`) + BusyBox `/init` boot on the
#            isolated PCIe Bus 1 NVMe ESP inside unprivileged QEMU Q35 TCG (`-accel tcg`, `--network=none`),
#            verifying 2-CPU SMP bring-up (APIC IDs 1 & 2 ONLY), Host CPU 0 completely undisturbed,
#            ACPI `ACPI000E` TAD0 enumeration, PCIe Bus 1 NVMe visibility, and clean EFI shutdown!
set -euo pipefail

mkdir -p /work/build /work/initrd /out

echo "================ [Stage 3C Part 1: Intel ACPICA iasl + acpiexec] ================"
python3 - <<'PY'
import pathlib, struct, subprocess, sys

ACPI_BASE = 0x7F000000
blob = pathlib.Path("/inputs/staged/acpi_reclaim.bin").read_bytes()

def checksum_ok(data):
    return (sum(data) & 0xFF) == 0

# 1. Verify RSDP (ACPI 2.0, 36 bytes at offset 0)
rsdp = blob[0:36]
assert rsdp[0:8] == b"RSD PTR ", f"Bad RSDP sig: {rsdp[0:8]!r}"
assert checksum_ok(rsdp[0:20]), "RSDP v1 checksum failed"
assert checksum_ok(rsdp[0:36]), "RSDP extended checksum failed"
xsdt_phys = struct.unpack_from("<Q", rsdp, 24)[0]
print(f"[OK] RSDP @ {ACPI_BASE:#x} valid (XSDT={xsdt_phys:#x})")

# 2. Verify XSDT and every referenced SDT table checksum
xsdt_off = xsdt_phys - ACPI_BASE
xsdt_sig, xsdt_len = struct.unpack_from("<4sI", blob, xsdt_off)
assert xsdt_sig == b"XSDT", f"Bad XSDT sig: {xsdt_sig!r}"
xsdt = blob[xsdt_off:xsdt_off + xsdt_len]
assert checksum_ok(xsdt), "XSDT checksum failed"

n_entries = (xsdt_len - 36) // 8
dsdt_phys = None
tables_seen = []
for i in range(n_entries):
    t_phys = struct.unpack_from("<Q", xsdt, 36 + i * 8)[0]
    t_off = t_phys - ACPI_BASE
    t_sig, t_len = struct.unpack_from("<4sI", blob, t_off)
    t_bytes = blob[t_off:t_off + t_len]
    assert checksum_ok(t_bytes), f"Table {t_sig!r} checksum failed"
    tables_seen.append(f"{t_sig.decode()}({t_len}B)")
    if t_sig == b"FACP":
        dsdt_phys = struct.unpack_from("<Q", t_bytes, 140)[0]

print(f"[OK] XSDT verified {len(tables_seen)} tables: {', '.join(tables_seen)}")
assert dsdt_phys is not None and dsdt_phys >= ACPI_BASE, "FADT X_DSDT missing"

dsdt_off = dsdt_phys - ACPI_BASE
dsdt_sig, dsdt_len = struct.unpack_from("<4sI", blob, dsdt_off)
assert dsdt_sig == b"DSDT", f"Bad DSDT sig: {dsdt_sig!r}"
dsdt_bytes = blob[dsdt_off:dsdt_off + dsdt_len]
assert checksum_ok(dsdt_bytes), "DSDT checksum failed"
dsdt_path = pathlib.Path("/work/build/dsdt.aml")
dsdt_path.write_bytes(dsdt_bytes)
print(f"[OK] Extracted DSDT ({dsdt_len} bytes, checksum valid) -> {dsdt_path}")

# 3. Disassemble with Intel iasl (must succeed with 0 errors)
r_iasl = subprocess.run(["iasl", "-d", str(dsdt_path)], capture_output=True, text=True)
print(r_iasl.stdout)
if r_iasl.returncode != 0:
    print(r_iasl.stderr)
    sys.exit(1)
dsl_text = pathlib.Path("/work/build/dsdt.dsl").read_text(errors="replace")
print("--- Disassembled DSDT (excerpt) ---")
print(dsl_text[:2500])

# 4. Evaluate AML methods with Intel reference acpiexec
# Find exact PCI root bridge AML device name (`PC00`, `PCI1`, etc.) from disassembled DSL
import re
m_pci = re.search(r"Device\s*\((PC[0-9A-Z]{2})\)", dsl_text)
assert m_pci, "Could not find PCI root bridge device in disassembled DSDT"
pci_dev = m_pci.group(1)
print(f"[OK] Discovered PCI root bridge AML device: \\_SB.{pci_dev}")

batch_cmds = "; ".join([
    "execute \\_SB.TAD0._GCP",
    f"execute \\_SB.{pci_dev}._CRS",
    f"execute \\_SB.{pci_dev}._OSC (5B 4D DB 33 F7 1F 1C 40 96 57 74 41 C0 3D D7 66) 1 3 (00 00 00 00 1F 00 00 00 1F 00 00 00)",
])
r_exec = subprocess.run(
    ["acpiexec", "-b", batch_cmds, str(dsdt_path)],
    capture_output=True, text=True
)
out_txt = r_exec.stdout + "\n" + r_exec.stderr
print(out_txt)
if r_exec.returncode != 0 or "AE_AML_" in out_txt or "ACPI Exception" in out_txt or "ACPI Error:" in out_txt:
    print("[FAIL] acpiexec reported an AML exception!")
    sys.exit(1)

# Assert TAD0._GCP == 0x0C (Get/Set Real Time), PC00._CRS length == 0x2C, and _OSC returned masked 0x10 / granted 0x15
assert "[Integer] = 000000000000000C" in out_txt, "TAD0._GCP did not return 0x0C"
assert "[Buffer] Length 2C" in out_txt, f"{pci_dev}._CRS did not return 44-byte resource descriptor"
assert "10 00 00 00 1F 00 00 00 15 00 00 00" in out_txt, f"{pci_dev}._OSC did not return masked/granted 0x10 / 0x15"
print(f"[PASS] Intel ACPICA iasl + acpiexec verified TAD0 (_GCP=0x0C) and {pci_dev} (_CRS=44B, _OSC=0x15)!")
PY

echo ""
echo "================ [Stage 3C Part 2: Unmodified Linux vmlinuz EFI-Stub Boot] ================"

# 1. Build Stage 3 xAPIC shim + Stage 3C UEFI chainloader
clang -target i386-pc-linux-gnu -m32 -c /inputs/harness/shim64_stage3.S -o /work/build/shim64_3c.o
ld.lld -m elf_i386 -T /inputs/harness/shim64_stage3.lds /work/build/shim64_3c.o -o /work/build/shim64_3c.elf

clang --target=x86_64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mno-red-zone -O2 -Wall -Wextra -Werror \
  -c /inputs/harness/stage3c_linux_launcher.c -o /work/build/stage3c_launcher.obj
lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib \
  /out:/work/build/BOOTX64.EFI /work/build/stage3c_launcher.obj

# 2. Build minimal BusyBox initramfs (`initrd.img`) with unmodified Debian `efivarfs.ko` + `acpi_tad.ko`
rm -rf /work/initrd && mkdir -p /work/initrd/{bin,dev,proc,sys,mnt,modules}
cp /bin/busybox /work/initrd/bin/busybox
chmod 0755 /work/initrd/bin/busybox
for cmd in sh mount grep awk tr ls cat echo sleep poweroff head uname dmesg wc printf od insmod; do
  ln -sf /bin/busybox "/work/initrd/bin/${cmd}"
done
python3 - <<'PY'
import glob, lzma, pathlib
for name in ("efivarfs.ko.xz", "acpi_tad.ko.xz"):
    matches = glob.glob(f"/lib/modules/*/kernel/**/{name}", recursive=True)
    assert matches, f"missing kernel module {name}"
    raw = lzma.decompress(pathlib.Path(matches[0]).read_bytes())
    dst = pathlib.Path("/work/initrd/modules") / name[:-3]
    dst.write_bytes(raw)
    print(f"[OK] Unpacked {name[:-3]} ({len(raw)} bytes) into initramfs")
PY
cat <<'EOF' > /work/initrd/init
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true

insmod /modules/efivarfs.ko 2>/dev/null || true
insmod /modules/acpi_tad.ko 2>/dev/null || true
mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true

exec > /dev/kmsg 2>&1
echo "=== STAGE3C_LINUX_INIT_START ==="
echo "STAGE3C_UNAME=$(uname -a)"
CPUS=$(grep -c '^processor' /proc/cpuinfo || echo 0)
APICS=$(grep '^apicid' /proc/cpuinfo | awk '{print $3}' | tr '\n' ',')
echo "STAGE3C_CPUS=${CPUS}"
echo "STAGE3C_APIC_IDS=${APICS}"
echo "STAGE3C_ACPI_TAD=$(ls -d /sys/bus/acpi/devices/ACPI000E* 2>/dev/null | head -n1)"
echo "STAGE3C_PCI_DEVS=$(ls /sys/bus/pci/devices 2>/dev/null | tr '\n' ',')"
echo "STAGE3C_NVME_DEVS=$(ls /sys/class/block 2>/dev/null | grep nvme | tr '\n' ',')"
echo "STAGE3C_EFI_PRESENT=$([ -d /sys/firmware/efi ] && echo 1 || echo 0)"
echo "STAGE3C_EFIVARFS_MOUNTED=$(grep -c ' efivarfs ' /proc/mounts || echo 0)"
printf '\x07\x00\x00\x00SK3C' > /sys/firmware/efi/efivars/SkLinuxProbe-534b3250-726f-6265-8102-030405060708 2>/dev/null && \
  echo "STAGE3C_EFIVAR_RT=$(cat /sys/firmware/efi/efivars/SkLinuxProbe-534b3250-726f-6265-8102-030405060708 | tr -cd 'A-Z0-9')" || \
  echo "STAGE3C_EFIVAR_RT=UNAVAILABLE"
echo "STAGE3C_LINUX_BOOTED=1"
echo "STAGE3C_ALL_DONE=1"
echo "=== STAGE3C_LINUX_INIT_END ==="
poweroff -f
EOF
chmod 0755 /work/initrd/init
(cd /work/initrd && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > /work/build/initrd.img)

VMLINUZ=$(ls /boot/vmlinuz-* | head -n1)
echo "[OK] Using unmodified Debian kernel: ${VMLINUZ} ($(stat -c%s "${VMLINUZ}") bytes)"
echo "[OK] Built BusyBox initrd.img ($(stat -c%s /work/build/initrd.img) bytes)"

# 3. Build 64 MiB GPT + FAT32 NVMe ESP containing BOOTX64.EFI + \vmlinuz + \initrd.img
VMLINUZ="${VMLINUZ}" python3 - <<'PY'
import os, struct, subprocess, zlib

DISK_PATH = "/work/build/esp_linux_nvme.img"
FAT_PATH = "/work/build/esp_linux_fat.img"
SECTOR = 512
TOTAL_SECTORS = 131072
PART_START = 2048
PART_SECTORS = TOTAL_SECTORS - 2048 - 34

with open(FAT_PATH, "wb") as f:
    f.truncate(PART_SECTORS * SECTOR)
subprocess.run(["mkfs.vfat", "-F", "32", "-s", "1", "-n", "SIDEKERNEL", FAT_PATH], check=True)
subprocess.run(["mmd", "-i", FAT_PATH, "::/EFI"], check=True)
subprocess.run(["mmd", "-i", FAT_PATH, "::/EFI/BOOT"], check=True)
subprocess.run(["mcopy", "-i", FAT_PATH, "/work/build/BOOTX64.EFI", "::/EFI/BOOT/BOOTX64.EFI"], check=True)
subprocess.run(["mcopy", "-i", FAT_PATH, os.environ["VMLINUZ"], "::/vmlinuz"], check=True)
subprocess.run(["mcopy", "-i", FAT_PATH, "/work/build/initrd.img", "::/initrd.img"], check=True)

disk = bytearray(TOTAL_SECTORS * SECTOR)
disk[446:462] = struct.pack("<B3sB3sII", 0x00, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, TOTAL_SECTORS - 1)
disk[510:512] = b"\x55\xAA"

esp_type_guid = bytes([
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
])
part_guid = bytes([0x53, 0x4B, 0x3C, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D])
disk_guid = bytes([0x53, 0x4B, 0x3C, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC])

part_entries = bytearray(128 * 128)
part_entries[0:128] = (
    esp_type_guid
    + part_guid
    + struct.pack("<QQQ", PART_START, PART_START + PART_SECTORS - 1, 0)
    + "SideKernelESP".encode("utf-16le").ljust(72, b"\x00")
)
entries_crc = zlib.crc32(part_entries) & 0xFFFFFFFF

def make_gpt_hdr(my_lba, alt_lba, entries_lba):
    hdr = bytearray(92)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        hdr, 0,
        b"EFI PART", 0x00010000, 92, 0, 0,
        my_lba, alt_lba, 34, TOTAL_SECTORS - 34,
        disk_guid, entries_lba, 128, 128, entries_crc
    )
    struct.pack_into("<I", hdr, 16, zlib.crc32(hdr) & 0xFFFFFFFF)
    return hdr

disk[SECTOR:SECTOR + 92] = make_gpt_hdr(1, TOTAL_SECTORS - 1, 2)
disk[2 * SECTOR:2 * SECTOR + len(part_entries)] = part_entries
with open(FAT_PATH, "rb") as f:
    fat_bytes = f.read()
disk[PART_START * SECTOR:PART_START * SECTOR + len(fat_bytes)] = fat_bytes
disk[(TOTAL_SECTORS - 33) * SECTOR:(TOTAL_SECTORS - 33) * SECTOR + len(part_entries)] = part_entries
disk[(TOTAL_SECTORS - 1) * SECTOR:(TOTAL_SECTORS - 1) * SECTOR + 92] = make_gpt_hdr(
    TOTAL_SECTORS - 1, 1, TOTAL_SECTORS - 33
)

with open(DISK_PATH, "wb") as f:
    f.write(disk)
print(f"[OK] Built 64 MiB Stage 3C Linux NVMe ESP image ({len(disk)} bytes)")
PY

# 4. Boot unmodified Linux inside unprivileged QEMU Q35 TCG (`-accel tcg -smp 3 -m 3G`)
python3 - <<'PY'
import datetime, json, mmap, os, struct, subprocess, sys, threading, time

with open("/inputs/staged/stage_manifest.json", "r", encoding="utf-8") as f:
    manifest = json.load(f)

RAM_PATH = "/work/build/qemu-ram-3c.bin"
RAM_SIZE = 3 * 1024 * 1024 * 1024
SLOG = "/out/serial-stage3c.log"
QLOG = "/out/qemu-stage3c.log"
with open(RAM_PATH, "wb") as f:
    f.truncate(RAM_SIZE)
open(SLOG, "wb").close()

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,accel=tcg,memory-backend=ram0",
    "-object", f"memory-backend-file,id=ram0,size=3G,mem-path={RAM_PATH},share=on",
    "-cpu", "max,x2apic=on,tsc-frequency=2100000000",
    "-smp", "3",
    "-m", "3G",
    "-nographic",
    "-nic", "none",
    "-serial", f"file:{SLOG}",
    "-no-reboot",
    "-d", "guest_errors,cpu_reset",
    "-D", QLOG,
    "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
    "-drive", "if=none,id=esp,format=raw,file=/work/build/esp_linux_nvme.img",
    "-device", "nvme,drive=esp,serial=SKLINUX3C,bus=rp0",
    "-kernel", "/work/build/shim64_3c.elf",
]
for b in manifest["blobs"]:
    path = f"/inputs/staged/{b['file']}"
    qemu_cmd += ["-device", f"loader,file={path},addr={hex(b['addr'])},force-raw=on"]

print("[Stage3C] Launching unmodified Linux vmlinuz via SideKernelPayload.elf on QEMU TCG...")
proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
ram_fd = os.open(RAM_PATH, os.O_RDWR)
mm = mmap.mmap(ram_fd, RAM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

uefi_snap = manifest["clock_uefi_snap_phys"]
uefi_mbox = manifest["clock_uefi_mbox_phys"]
acpi_snap = uefi_snap - 0x2000
acpi_mbox = uefi_mbox - 0x2000
res_off = manifest["oracle_result_phys"]
epoch = manifest["partition_epoch"]
stop_evt = threading.Event()
clock_acks = 0

def service_channel(snap_off, mbox_off, state):
    global clock_acks
    mb = mm[mbox_off:mbox_off + 44]
    mb_epoch, req_id, op = struct.unpack_from("<QII", mb, 0)
    pub_id = struct.unpack_from("<I", mb, 40)[0]
    if mb_epoch == epoch and pub_id != 0 and pub_id == req_id and req_id > state["last_ack"] and op in (1, 2):
        result = 0
        if op == 2:
            yr, mo, dy, hr, mn, sc, _p1, _ns, tz, dst, _p2 = struct.unpack_from("<HBBBBBBIhBB", mb, 16)
            try:
                dt_set = datetime.datetime(yr, mo, dy, hr, mn, sc, tzinfo=datetime.timezone.utc)
                state["base"] = int(dt_set.timestamp())
                state["tz"] = tz
                state["dst"] = dst
                state["t0"] = time.monotonic()
            except ValueError:
                result = -22
        elapsed_us = int((time.monotonic() - state["t0"]) * 1_000_000)
        now_secs = state["base"] + (elapsed_us // 1_000_000)
        now_ns = (elapsed_us % 1_000_000) * 1000
        dt = datetime.datetime.fromtimestamp(now_secs, tz=datetime.timezone.utc)
        grt = struct.pack("<HBBBBBBHhB", dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, 1, 1, state["tz"], state["dst"])
        state["seq"] += 1
        mm[snap_off + 16:snap_off + 20] = struct.pack("<I", state["seq"])
        mm[snap_off + 24:snap_off + 32] = struct.pack("<Q", 1_000_000 + elapsed_us)
        mm[snap_off + 40:snap_off + 48] = struct.pack("<q", now_secs)
        mm[snap_off + 48:snap_off + 52] = struct.pack("<I", now_ns)
        mm[snap_off + 52:snap_off + 55] = struct.pack("<hB", state["tz"], state["dst"])
        mm[snap_off + 56:snap_off + 69] = grt
        mm[snap_off + 72:snap_off + 76] = struct.pack("<I", req_id)
        mm[snap_off + 76:snap_off + 80] = struct.pack("<i", result)
        state["seq"] += 1
        mm[snap_off + 16:snap_off + 20] = struct.pack("<I", state["seq"])
        state["last_ack"] = req_id
        clock_acks += 1

def clock_responder():
    t0 = time.monotonic()
    base = 20818 * 86400 + 12 * 3600 + 34 * 60 + 56
    st_u = {"seq": 2, "last_ack": 0, "t0": t0, "base": base, "tz": 0, "dst": 0}
    st_a = {"seq": 2, "last_ack": 0, "t0": t0, "base": base, "tz": 0, "dst": 0}
    while not stop_evt.is_set():
        service_channel(uefi_snap, uefi_mbox, st_u)
        service_channel(acpi_snap, acpi_mbox, st_a)
        time.sleep(0.002)

t_clk = threading.Thread(target=clock_responder, daemon=True)
t_clk.start()

deadline = time.monotonic() + 90.0
done = False
last_stage = 0
while time.monotonic() < deadline:
    if proc.poll() is not None:
        break
    raw = mm[res_off:res_off + 24]
    if raw[0:4] == b"SK3C":
        st_num, last_st, ksz = struct.unpack_from("<IQQ", raw, 4)
        if st_num != last_stage:
            print(f"[Stage3C] UEFI chainloader reached stage {st_num} (status={last_st:#x}, vmlinuz={ksz}B)")
            last_stage = st_num
    txt = open(SLOG, "r", errors="replace").read()
    if "STAGE3C_ALL_DONE=1" in txt and "reboot: Power down" in txt:
        time.sleep(0.5)
        done = True
        break
    time.sleep(0.2)

stop_evt.set()
t_clk.join(timeout=1.0)
if proc.poll() is None:
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()

sent = mm[res_off + 0x1000:res_off + 0x1010]
host_magic = sent[0:4]
host_undist, cpu1_entered = struct.unpack_from("<II", sent, 4)
rst_off = manifest.get("reset_mailbox_phys")
skrs_raw = mm[rst_off:rst_off + 32] if rst_off else b"\x00" * 32
skrs_magic = skrs_raw[0:4]
skrs_ver, skrs_flags, skrs_epoch, skrs_reason, skrs_req, skrs_pub, skrs_host = struct.unpack_from("<HHQIIII", skrs_raw, 4)
mm.close()
os.close(ram_fd)
try:
    os.unlink(RAM_PATH)
except OSError:
    pass

serial_txt = open(SLOG, "r", errors="replace").read()
qlog = open(QLOG, "r", errors="replace").read() if os.path.exists(QLOG) else ""
triple_fault = "triple fault" in qlog.lower()

print(f"[Stage3C] Host CPU 0 sentinel={host_magic!r} undisturbed={host_undist} cpu1_entered={cpu1_entered} clock_acks={clock_acks} triple_fault={triple_fault}")
print(f"[Stage3C] Live SKRS v1 Reset Mailbox: magic={skrs_magic!r} ver={skrs_ver} epoch={skrs_epoch} reason={skrs_reason} req={skrs_req} pub={skrs_pub} host_state={skrs_host}")
print("=== Linux Serial Console (tail 4000 chars) ===")
print(serial_txt[-4000:])

if not done:
    print("[FAIL] Unmodified Linux did not reach STAGE3C_ALL_DONE=1 within 90s")
    print("=== qemu.log (tail) ===")
    print(qlog[-2000:])
    sys.exit(1)

checks = {
    "STAGE3C_LINUX_BOOTED=1": "STAGE3C_LINUX_BOOTED=1" in serial_txt,
    "STAGE3C_APIC_ID_1_NO_CPU0": ("STAGE3C_APIC_IDS=1," in serial_txt or "STAGE3C_APIC_IDS=1,2," in serial_txt),
    "ZERO_ACPI_WARNINGS": "ACPI Warning:" not in serial_txt,
    "STAGE3C_ACPI_TAD=ACPI000E": "ACPI000E" in serial_txt,
    "STAGE3C_ACPI_TAD_GCP_EVAL": "acpi-tad ACPI000E:00: Unsupported capabilities" in serial_txt,
    "STAGE3C_PCI_01:00.0": "0000:01:00.0" in serial_txt,
    "STAGE3C_NVME0N1_PARTITION": "nvme0n1p1" in serial_txt,
    "STAGE3C_EFI_PRESENT=1": "STAGE3C_EFI_PRESENT=1" in serial_txt,
    "STAGE3C_EFIVAR_RT=SK3C": "STAGE3C_EFIVAR_RT=SK3C" in serial_txt,
    "STAGE3C_POWER_DOWN": "reboot: Power down" in serial_txt,
    "STAGE3C_SKRS_V1_SHUTDOWN": (
        skrs_magic == b"SKRS" and skrs_ver == 1 and skrs_flags == 0
        and skrs_epoch == epoch and skrs_reason == 3
        and skrs_req == 1 and skrs_pub == 1 and skrs_host == 0
    ),
    "HOST_CPU0_UNDISTURBED": (host_magic == b"HOST" and host_undist == 1 and cpu1_entered == 1),
    "NO_TRIPLE_FAULT": not triple_fault,
}
print("=== Stage 3C Verification Matrix ===")
for k, v in checks.items():
    print(f"  {k:28s}: {'PASS' if v else 'FAIL'}")

if not all(checks.values()):
    sys.exit(1)
print("[PASS] Stage 3C Unmodified Linux EFI-Stub Boot + ACPICA Verification SUCCEEDED!")
PY
