#!/usr/bin/env bash
# Stage 4B (Windows 11 Peripherals: Multi-Root PCIe + GOP bochs-display + XhciDxe USB +
# swtpm TPM 2.0 CRB + SKFB Display Ring + Stage 4C Runtime SKRS v1 Reset Mailbox).
# Runs inside `sidekernel-stage4-qemu:trixie` with `--network=none --memory=4g --cpus=4`.
# Zero `/dev/kvm`, zero `/dev/tpm*`, zero host kernel access.
set -euo pipefail

mkdir -p /work/build /work/swtpm /out

echo "================ [Stage 4B Part 1: Intel ACPICA Multi-Root + TPM2 + SKFB Verification] ================"
python3 - <<'PY'
import pathlib, struct, subprocess, sys

ACPI_BASE = 0x7F000000
blob = pathlib.Path("/inputs/staged/acpi_reclaim.bin").read_bytes()

def csum_ok(b): return (sum(b) & 0xFF) == 0

rsdp = blob[0:36]
assert rsdp[0:8] == b"RSD PTR " and csum_ok(rsdp[0:20]) and csum_ok(rsdp[0:36])
xsdt_off = struct.unpack_from("<Q", rsdp, 24)[0] - ACPI_BASE
xsdt_len = struct.unpack_from("<I", blob, xsdt_off + 4)[0]
assert blob[xsdt_off:xsdt_off + 4] == b"XSDT" and csum_ok(blob[xsdt_off:xsdt_off + xsdt_len])

tables = {}
dsdt_phys = None
for i in range((xsdt_len - 36) // 8):
    t_off = struct.unpack_from("<Q", blob, xsdt_off + 36 + i * 8)[0] - ACPI_BASE
    sig, tlen = struct.unpack_from("<4sI", blob, t_off)
    tbytes = blob[t_off:t_off + tlen]
    assert csum_ok(tbytes), f"{sig!r} bad checksum"
    tables[sig.decode()] = tbytes
    if sig == b"FACP":
        dsdt_phys = struct.unpack_from("<Q", tbytes, 140)[0]

print(f"[OK] XSDT tables ({len(tables)}): {', '.join(sorted(tables.keys()))}")
assert "TPM2" in tables, "Missing ACPI TPM2 table!"
ctrl_area, start_method = struct.unpack_from("<QI", tables["TPM2"], 40)
assert ctrl_area == 0xFED40040 and start_method == 7, f"Bad TPM2: {ctrl_area:#x}, {start_method}"
print(f"[OK] ACPI TPM2 table valid: ControlArea={ctrl_area:#x}, StartMethod={start_method} (CRB)")

dsdt_off = dsdt_phys - ACPI_BASE
dsdt_len = struct.unpack_from("<I", blob, dsdt_off + 4)[0]
dsdt = blob[dsdt_off:dsdt_off + dsdt_len]
assert dsdt[0:4] == b"DSDT" and csum_ok(dsdt)
dsdt_path = pathlib.Path("/work/build/dsdt4.aml")
dsdt_path.write_bytes(dsdt)

subprocess.run(["iasl", "-d", str(dsdt_path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
dsl = pathlib.Path("/work/build/dsdt4.dsl").read_text(errors="replace")
for needle in ['"MSFT0101"', '"SKRN0001"', '"ACPI000E"', "Device (PC00)", "Device (PC01)", "Device (PC02)"]:
    assert needle in dsl, f"Missing {needle} in disassembled DSDT"

batch = "; ".join([
    "execute \\_SB.TAD0._GCP",
    "execute \\_SB.TPM0._CRS",
    "execute \\_SB.SKFB._CRS",
    "execute \\_SB.PC00._CRS",
    "execute \\_SB.PC01._CRS",
    "execute \\_SB.PC02._CRS",
    "execute \\_SB.PC02._OSC (5B 4D DB 33 F7 1F 1C 40 96 57 74 41 C0 3D D7 66) 1 3 (00 00 00 00 1F 00 00 00 1F 00 00 00)",
])
r = subprocess.run(["acpiexec", "-b", batch, str(dsdt_path)], capture_output=True, text=True)
out = r.stdout + "\n" + r.stderr
if r.returncode != 0 or "AE_AML_" in out or "ACPI Error:" in out:
    print(out)
    sys.exit(1)
assert "[Integer] = 000000000000000C" in out
assert "10 00 00 00 1F 00 00 00 15 00 00 00" in out
print("[PASS] Intel ACPICA verified TPM2 + MSFT0101 + SKRN0001 + TAD0 + 3 PCIe Root Bridges (PC00/PC01/PC02)!")
PY

echo ""
echo "================ [Stage 4B Part 2: UEFI Win11 Peripherals + Post-EBS SKRS Reset Mailbox] ================"
clang -target i386-pc-linux-gnu -m32 -c /inputs/harness/shim64_stage4.S -o /work/build/shim64_4.o
ld.lld -m elf_i386 -T /inputs/harness/shim64_stage4.lds /work/build/shim64_4.o -o /work/build/shim64_4.elf

clang --target=x86_64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mno-red-zone -O2 -Wall -Wextra -Werror \
  -c /inputs/harness/stage4_win11_oracle.c -o /work/build/stage4_oracle.obj
lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib \
  /out:/work/build/BOOTX64.EFI /work/build/stage4_oracle.obj

# Build 64 MiB GPT+FAT32 NVMe image with Stage 4B oracle
python3 - <<'PY'
import struct, subprocess, zlib
DISK, FAT = "/work/build/esp4_oracle.img", "/work/build/esp4_fat.img"
SECTOR, TOTAL, PSTART = 512, 131072, 2048
PSEC = TOTAL - 2048 - 34
with open(FAT, "wb") as f: f.truncate(PSEC * SECTOR)
subprocess.run(["mkfs.vfat", "-F", "32", "-s", "1", "-n", "SIDEKERNEL", FAT], check=True)
subprocess.run(["mmd", "-i", FAT, "::/EFI"], check=True)
subprocess.run(["mmd", "-i", FAT, "::/EFI/BOOT"], check=True)
subprocess.run(["mcopy", "-i", FAT, "/work/build/BOOTX64.EFI", "::/EFI/BOOT/BOOTX64.EFI"], check=True)
disk = bytearray(TOTAL * SECTOR)
disk[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, TOTAL - 1)
disk[510:512] = b"\x55\xAA"
esp_t = bytes([0x28,0x73,0x2A,0xC1,0x1F,0xF8,0xD2,0x11,0xBA,0x4B,0x00,0xA0,0xC9,0x3E,0xC9,0x3B])
pguid = bytes([0x53,0x4B,0x34,1,2,3,4,5,6,7,8,9,10,11,12,13])
dguid = bytes([0x53,0x4B,0x34,0xFF,17,34,51,68,85,102,119,136,153,170,187,204])
pe = bytearray(128 * 128)
pe[0:128] = esp_t + pguid + struct.pack("<QQQ", PSTART, PSTART + PSEC - 1, 0) + "SideKernelESP".encode("utf-16le").ljust(72, b"\x00")
ecrc = zlib.crc32(pe) & 0xFFFFFFFF
def hdr(my, alt, ent):
    h = bytearray(92)
    struct.pack_into("<8sIIIIQQQQ16sQIII", h, 0, b"EFI PART", 0x10000, 92, 0, 0, my, alt, 34, TOTAL - 34, dguid, ent, 128, 128, ecrc)
    struct.pack_into("<I", h, 16, zlib.crc32(h) & 0xFFFFFFFF)
    return h
disk[SECTOR:SECTOR+92] = hdr(1, TOTAL-1, 2)
disk[2*SECTOR:2*SECTOR+len(pe)] = pe
disk[PSTART*SECTOR:PSTART*SECTOR+PSEC*SECTOR] = open(FAT, "rb").read()
disk[(TOTAL-33)*SECTOR:(TOTAL-33)*SECTOR+len(pe)] = pe
disk[(TOTAL-1)*SECTOR:(TOTAL-1)*SECTOR+92] = hdr(TOTAL-1, 1, TOTAL-33)
open(DISK, "wb").write(disk)
PY

# Start unprivileged userspace swtpm TPM 2.0 emulator
rm -rf /work/swtpm /tmp/swtpm.sock && mkdir -p /work/swtpm
swtpm socket --tpm2 --tpmstate dir=/work/swtpm --ctrl type=unixio,path=/tmp/swtpm.sock --log level=0 &
SWTPM_PID=$!
trap 'kill ${SWTPM_PID} 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do [[ -S /tmp/swtpm.sock ]] && break; sleep 0.05; done

python3 - <<'PY'
import json, mmap, os, re, socket, struct, subprocess, sys, time

manifest = json.load(open("/inputs/staged/stage_manifest.json"))
RAM_PATH, RAM_SIZE = "/work/build/qemu-ram-4b.bin", 3 * 1024 * 1024 * 1024
with open(RAM_PATH, "wb") as f: f.truncate(RAM_SIZE)

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,accel=tcg,memory-backend=ram0",
    "-object", f"memory-backend-file,id=ram0,size=3G,mem-path={RAM_PATH},share=on",
    "-cpu", "max,x2apic=on,tsc-frequency=2100000000",
    "-smp", "3", "-m", "3G", "-nographic", "-nic", "none",
    "-vga", "none",
    "-serial", "file:/out/serial-4b-oracle.log",
    "-qmp", "unix:/tmp/qmp4.sock,server,nowait",
    "-no-reboot", "-d", "guest_errors,cpu_reset", "-D", "/out/qemu-4b-oracle.log",
    "-chardev", "socket,id=chrtpm,path=/tmp/swtpm.sock",
    "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
    "-device", "tpm-crb,tpmdev=tpm0",
    "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
    "-drive", "if=none,id=esp,format=raw,file=/work/build/esp4_oracle.img",
    "-device", "nvme,drive=esp,serial=SK4NVME,bus=rp0",
    "-device", "pcie-root-port,id=rp1,slot=2,chassis=2,bus=pcie.0,addr=0x3",
    "-device", "bochs-display,bus=rp1,vgamem=16777216",
    "-device", "pcie-root-port,id=rp2,slot=3,chassis=3,bus=pcie.0,addr=0x4",
    "-device", "qemu-xhci,id=xhci0,bus=rp2",
    "-device", "usb-kbd,bus=xhci0.0",
    "-kernel", "/work/build/shim64_4.elf",
]
for b in manifest["blobs"]:
    qemu_cmd += ["-device", f"loader,file=/inputs/staged/{b['file']},addr={hex(b['addr'])},force-raw=on"]

proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
ram_fd = os.open(RAM_PATH, os.O_RDWR)
mm = mmap.mmap(ram_fd, RAM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

res_off = manifest["oracle_result_phys"]
rst_off = manifest["reset_mailbox_phys"]
deadline = time.monotonic() + 12.0
oracle = None
last_stage = 0
while time.monotonic() < deadline:
    if proc.poll() is not None:
        _, err = proc.communicate()
        print(f"[Stage4B] QEMU exited early rc={proc.returncode}\n{err.decode(errors='replace')}")
        break
    raw = mm[res_off:res_off + 152]
    if raw[0:4] == b"SK4!":
        _, stg, all_p = struct.unpack_from("<III", raw, 4)
        done = struct.unpack_from("<I", raw, 120)[0]
        if stg != last_stage:
            print(f"[Stage4B] Win11 oracle reached stage {stg}")
            last_stage = stg
        if done in (1, 2):
            time.sleep(0.5)
            oracle = mm[res_off:res_off + 152]
            break
    time.sleep(0.05)

if oracle is None and proc.poll() is None:
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect("/tmp/qmp4.sock"); s.recv(4096)
        s.sendall(b'{"execute":"qmp_capabilities"}\n'); s.recv(4096)
        for cmd in ["info registers -a"]:
            s.sendall(json.dumps({"execute": "human-monitor-command", "arguments": {"command-line": cmd}}).encode() + b"\n")
            time.sleep(0.3); s.settimeout(1.0); resp = b""
            try:
                while True:
                    c = s.recv(65536)
                    if not c: break
                    resp += c
            except socket.timeout: pass
            for line in resp.decode(errors="replace").splitlines():
                if '"return"' in line:
                    txt = json.loads(line)["return"]
                    if cmd == "info pci":
                        print("=== QMP info pci ===")
                        for pl in txt.splitlines():
                            if any(k in pl for k in ("Bus ", "BAR", "Class", "bridge")):
                                print(" ", pl)
                    else:
                        print("=== QMP CPU RIPs ===")
                        def lkp(addr):
                            if not (0x1000 <= addr < RAM_SIZE - 0x100): return None
                            b = addr & ~0xFFF
                            for _ in range(128):
                                if b < 0x1000: break
                                if mm[b:b+2] == b"MZ":
                                    po = struct.unpack_from("<I", mm, b + 0x3C)[0]
                                    if po < 0x400 and mm[b+po:b+po+4] == b"PE\x00\x00":
                                        ns = re.findall(rb"[A-Za-z0-9_]+\.(?:dll|efi|pdb)", mm[b:min(RAM_SIZE, b+0x30000)])
                                        return f"{ns[0].decode(errors='replace') if ns else '?'} RVA={addr-b:#x}"
                                b -= 0x1000
                            return None
                        for blk in re.split(r"(?=CPU#\d+)", txt):
                            mc = re.search(r"CPU#(\d+)", blk)
                            mr = re.search(r"RIP=([0-9a-fA-F]{16})", blk)
                            if mc and mr:
                                cid = int(mc.group(1))
                                rip = int(mr.group(1), 16)
                                print(f"  CPU#{cid} RIP={rip:#x} -> {lkp(rip) or '?'}")
                                if cid == 1:
                                    m_cr2 = re.search(r"CR2=([0-9a-fA-F]{16})", blk)
                                    m_rsp = re.search(r"RSP=([0-9a-fA-F]{16})", blk)
                                    m_rbp = re.search(r"RBP=([0-9a-fA-F]{16})", blk)
                                    print(f"    CR2={m_cr2.group(1) if m_cr2 else '?'} RSP={m_rsp.group(1) if m_rsp else '?'} RBP={m_rbp.group(1) if m_rbp else '?'}")
                                    if m_rbp:
                                        rbp = int(m_rbp.group(1), 16)
                                        if 0x1000 <= rbp < RAM_SIZE - 0x80:
                                            for off in range(0, 0x48, 8):
                                                v = struct.unpack_from("<Q", mm, rbp + off)[0]
                                                t = lkp(v)
                                                print(f"    [RBP+{off:#04x}] = {v:#018x}" + (f" -> {t}" if t else ""))
                                    if m_rsp:
                                        rsp = int(m_rsp.group(1), 16)
                                        for off in range(0, 0x200, 8):
                                            if 0x1000 <= rsp + off < RAM_SIZE - 8:
                                                v = struct.unpack_from("<Q", mm, rsp + off)[0]
                                                t = lkp(v)
                                                if t: print(f"    [RSP+{off:#04x}] = {v:#018x} -> {t}")
        s.close()
    except Exception as e:
        print(f"[QMP err] {e}")

if proc.poll() is None:
    proc.terminate()
    try: proc.wait(timeout=3)
    except subprocess.TimeoutExpired: proc.kill(); proc.wait()

skrs = mm[rst_off:rst_off + 32]
sent = mm[res_off + 0x1000:res_off + 0x1010]
mm.close(); os.close(ram_fd)
try: os.unlink(RAM_PATH)
except OSError: pass

host_magic = sent[0:4]
host_undist, cpu1_entered = struct.unpack_from("<II", sent, 4)
qlog = open("/out/qemu-4b-oracle.log", errors="replace").read() if os.path.exists("/out/qemu-4b-oracle.log") else ""
triple_fault = "triple fault" in qlog.lower()

if oracle is None:
    print(f"[FAIL] Stage 4B oracle timeout (last_stage={last_stage})")
    print(qlog[-2000:])
    sys.exit(1)

_, stg, all_p = struct.unpack_from("<III", oracle, 4)
gop_st, gop_fb, gop_w, gop_h, gop_blt, gop_px, _ = struct.unpack_from("<QQIIQII", oracle, 16)
usb_st, tpm_found, tpm_ctrl, tpm_meth, tpm_intf, tpm_loc, rst_map = struct.unpack_from("<QQQIIII", oracle, 56)
ebs_st, sv_st, unmapped, done, _, fvec, frip, fcr2 = struct.unpack_from("<QQQIIQQQ", oracle, 96)

skrs_magic = skrs[0:4]
skrs_ver, skrs_flags, skrs_epoch, skrs_reason, skrs_req, skrs_pub, skrs_host = struct.unpack_from("<HHQIIII", skrs, 4)

print("=== Stage 4B Windows 11 Peripherals + SKRS Runtime Report ===")
print(f"  StageReached      : {stg}, AllPassed={all_p}, Done={done}, triple_fault={triple_fault}")
print(f"  GOP (bochs-disp)  : locate={gop_st:#x} fb={gop_fb:#x} {gop_w}x{gop_h} blt={gop_blt:#x} px={gop_px:#010x}")
print(f"  xHCI USB (Bus 3)  : UsbIo locate={usb_st:#x}")
print(f"  TPM 2.0 CRB       : acpi_TPM2={tpm_found} ctrl={tpm_ctrl:#x} method={tpm_meth} intf_id={tpm_intf:#x} loc_state={tpm_loc:#x}")
print(f"  Post-EBS Virt     : ebs={ebs_st:#x} setvirt={sv_st:#x} unmapped_4k_pages={unmapped} reset_in_mmap={rst_map}")
print(f"  Live SKRS v1 Mbox : magic={skrs_magic!r} ver={skrs_ver} epoch={skrs_epoch} reason={skrs_reason} req={skrs_req} pub={skrs_pub} host_state={skrs_host}")
print(f"  Host CPU 0        : magic={host_magic!r} undisturbed={host_undist} cpu1_entered={cpu1_entered}")
if done == 2:
    print(f"  [FAULT TRAPPED]   : vec={fvec} rip={frip:#x} cr2={fcr2:#x}")
    sys.exit(1)

ok = (
    all_p == 1 and done == 1 and not triple_fault
    and host_magic == b"HOST" and host_undist == 1 and cpu1_entered == 1
    and skrs_magic == b"SKRS" and skrs_ver == 1 and skrs_flags == 0
    and skrs_epoch == manifest["partition_epoch"]
    and skrs_reason == 3 and skrs_req == 1 and skrs_pub == 1 and skrs_host == 0
)
if not ok:
    print("[FAIL] Stage 4B Win11 peripherals / SKRS assertions failed!")
    sys.exit(1)
print("[PASS] Stage 4B Win11 Peripherals (GOP + xHCI + swtpm TPM2 CRB) + Post-EBS SKRS v1 Reset Mailbox SUCCEEDED!")
PY
