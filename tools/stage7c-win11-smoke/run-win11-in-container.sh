#!/usr/bin/env bash
# Stage 7C Container Worker: Offline Unmodified Windows 11 Boot Smoke Test
# Runs inside `sidekernel-stage4-qemu:trixie` (`--network=none --memory=6g --cpus=4`).
# Zero `/dev/kvm`, zero `/dev/tpm*`, zero host kernel access, zero ISO modification.
set -euo pipefail

MODE="${1:-}"
mkdir -p /work_shared/build /work_shared/out /tmp/swtpm7c

case "${MODE}" in
  prep)
    echo "================ [Stage 7C Prep: Shim (xAPIC + x2APIC) + 1 GiB GPT/FAT32 Windows 11 NVMe ESP Image] ================"
    clang -target i386-pc-linux-gnu -m32 -c /inputs/stage4/shim64_stage4.S -o /work_shared/build/shim64_7c.o
    ld.lld -m elf_i386 -T /inputs/stage4/shim64_stage4.lds /work_shared/build/shim64_7c.o -o /work_shared/build/shim64_7c.elf
    clang -target i386-pc-linux-gnu -m32 -DSTAGE4_X2APIC -c /inputs/stage4/shim64_stage4.S -o /work_shared/build/shim64_7c_x2apic.o
    ld.lld -m elf_i386 -T /inputs/stage4/shim64_stage4.lds /work_shared/build/shim64_7c_x2apic.o -o /work_shared/build/shim64_7c_x2apic.elf
    clang -target i386-pc-linux-gnu -m32 -DSTAGE4_X2APIC -DSTAGE4_X2APIC_STEPDOWN -c /inputs/stage4/shim64_stage4.S -o /work_shared/build/shim64_7c_x2apic_stepdown.o
    ld.lld -m elf_i386 -T /inputs/stage4/shim64_stage4.lds /work_shared/build/shim64_7c_x2apic_stepdown.o -o /work_shared/build/shim64_7c_x2apic_stepdown.elf

    # Generate offline PK + KEK RSA-2048 certs (db will hold Microsoft's REAL Production PCA 2011!)
    for pair in "pk:SideKernel Stage7C PK" "kek:SideKernel Stage7C KEK"; do
      name="${pair%%:*}"
      cn="${pair#*:}"
      openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "/work_shared/keys/${name}.key" -out "/work_shared/keys/${name}.pem" \
        -days 3650 -sha256 -subj "/CN=${cn}" >/dev/null 2>&1
      openssl x509 -in "/work_shared/keys/${name}.pem" -outform DER -out "/work_shared/keys/${name}.der"
    done

    # Build 1024 MiB GPT + FAT32 NVMe ESP containing unmodified Windows 11 efi/, boot/, bootmgr.efi, sources/boot.wim
    python3 - <<'PY'
import os, pathlib, struct, subprocess, zlib

DISK_PATH = "/work_shared/build/win11_nvme.img"
FAT_PATH = "/work_shared/build/win11_fat.img"
SRC_DIR = pathlib.Path("/work_shared/iso_boot")
SECTOR = 512
TOTAL_SECTORS = 2097152  # 1024 MiB
PSTART = 2048
PSEC = TOTAL_SECTORS - 2048 - 34

with open(FAT_PATH, "wb") as f:
    f.truncate(PSEC * SECTOR)
subprocess.run(["mkfs.vfat", "-F", "32", "-s", "8", "-n", "WIN11BOOT", FAT_PATH], check=True)

# Recursively copy extracted Windows 11 boot files into FAT32 image with mtools
for item in sorted(SRC_DIR.iterdir()):
    subprocess.run(["mcopy", "-s", "-i", FAT_PATH, str(item), "::/"], check=True)

# Verify \EFI\BOOT\BOOTX64.EFI, \EFI\MICROSOFT\BOOT\BCD, and \SOURCES\BOOT.WIM exist in FAT32
subprocess.run(["mdir", "-i", FAT_PATH, "::/efi/boot"], check=True)
subprocess.run(["mdir", "-i", FAT_PATH, "::/sources"], check=True)

# Assemble GPT disk image streaming FAT32 partition directly to avoid 1 GiB Python bytearray spike
esp_t = bytes([0x28,0x73,0x2A,0xC1,0x1F,0xF8,0xD2,0x11,0xBA,0x4B,0x00,0xA0,0xC9,0x3E,0xC9,0x3B])
pguid = bytes([0x53,0x4B,0x37,0x43,2,3,4,5,6,7,8,9,10,11,12,13])
dguid = bytes([0x53,0x4B,0x37,0xFF,17,34,51,68,85,102,119,136,153,170,187,204])
pe = bytearray(128 * 128)
pe[0:128] = (
    esp_t + pguid + struct.pack("<QQQ", PSTART, PSTART + PSEC - 1, 0)
    + "Win11ESP".encode("utf-16le").ljust(72, b"\x00")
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
    with open(FAT_PATH, "rb") as fin:
        while True:
            chunk = fin.read(4 * 1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
    out.seek((TOTAL_SECTORS - 33) * SECTOR); out.write(pe)
    out.seek((TOTAL_SECTORS - 1) * SECTOR); out.write(hdr(TOTAL_SECTORS - 1, 1, TOTAL_SECTORS - 33))

os.unlink(FAT_PATH)
print(f"[OK] Built 1024 MiB GPT+FAT32 Windows 11 NVMe ESP image at {DISK_PATH}")
PY
    ;;

  boot)
    DURATION_SECS="${2:-90}"
    SHIM_MODE="${3:-xapic}"
    if [[ "${SHIM_MODE}" == "x2apic" ]]; then
      SHIM_ELF="/work_shared/build/shim64_7c_x2apic.elf"
    elif [[ "${SHIM_MODE}" == "x2apic-stepdown" ]]; then
      SHIM_ELF="/work_shared/build/shim64_7c_x2apic_stepdown.elf"
    else
      SHIM_ELF="/work_shared/build/shim64_7c.elf"
    fi
    echo "================ [Stage 7C Boot (${SHIM_MODE}): Unmodified Windows 11 on SideKernelPayload.elf (QEMU Q35 TCG, ${DURATION_SECS}s)] ================"
    rm -rf /tmp/swtpm7c /tmp/swtpm7c.sock && mkdir -p /tmp/swtpm7c
    swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm7c --ctrl type=unixio,path=/tmp/swtpm7c.sock \
      --log file=/work_shared/out/swtpm-7c.log,level=1 &
    SWTPM_PID=$!
    trap 'kill ${SWTPM_PID} 2>/dev/null || true' EXIT
    for _ in $(seq 1 50); do [[ -S /tmp/swtpm7c.sock ]] && break; sleep 0.05; done

    DURATION_SECS="${DURATION_SECS}" SHIM_ELF="${SHIM_ELF}" python3 - <<'PY'
import json, mmap, os, re, socket, struct, subprocess, sys, time, zlib

manifest = json.load(open("/inputs/staged/stage_manifest.json"))
RAM_PATH = "/ram/qemu-ram-7c.bin"
RAM_SIZE = 4 * 1024 * 1024 * 1024
DURATION = int(os.environ.get("DURATION_SECS", "90"))
QLOG = "/work_shared/out/qemu-7c.log"
SLOG = "/work_shared/out/serial-7c.log"
open(SLOG, "wb").close()

def ppm_to_png(ppm_path: str, png_path: str):
    data = open(ppm_path, "rb").read()
    # Parse P6 header
    lines = []
    pos = 0
    while len(lines) < 3:
        nl = data.index(b"\n", pos)
        line = data[pos:nl].strip()
        pos = nl + 1
        if line and not line.startswith(b"#"):
            lines.append(line)
    assert lines[0] == b"P6", f"unexpected ppm magic {lines[0]!r}"
    w, h = map(int, lines[1].split())
    rgb = data[pos:]
    # Compute non-black pixel count to measure GOP drawing progress
    nonblack = 0
    for i in range(0, len(rgb), 3 * 16):
        if rgb[i] or rgb[i+1] or rgb[i+2]:
            nonblack += 1
    raw = bytearray()
    stride = w * 3
    for y in range(h):
        raw.append(0)
        raw.extend(rgb[y * stride:(y + 1) * stride])
    def chunk(tag, body):
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 3)) + chunk(b"IEND", b"")
    open(png_path, "wb").write(png)
    return w, h, nonblack

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,accel=tcg,memory-backend=ram0",
    "-object", f"memory-backend-file,id=ram0,size=4G,mem-path={RAM_PATH},share=on",
    # Bare-metal Intel CPUID: NO hypervisor bit (`-hypervisor`), GenuineIntel Family 6 + x2APIC + ARAT (matches real Intel Core i7-12700F)
    "-cpu", "max,vendor=GenuineIntel,family=6,model=142,stepping=9,-hypervisor,x2apic=on,arat=on,tsc-frequency=2100000000",
    "-smp", "3", "-m", "4G", "-nographic", "-nic", "none", "-vga", "none",
    "-serial", f"file:{SLOG}",
    "-qmp", "unix:/tmp/qmp7c.sock,server,nowait",
    "-no-reboot", "-d", "guest_errors,cpu_reset", "-D", QLOG,
    "-chardev", "socket,id=chrtpm,path=/tmp/swtpm7c.sock",
    "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
    "-device", "tpm-crb,tpmdev=tpm0",
    "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
    "-drive", "if=none,id=esp,format=raw,file=/work_shared/build/win11_nvme.img",
    "-device", "nvme,drive=esp,serial=SK7CWIN11,bus=rp0",
    "-device", "pcie-root-port,id=rp1,slot=2,chassis=2,bus=pcie.0,addr=0x3",
    "-device", "bochs-display,bus=rp1,vgamem=16777216",
    "-device", "pcie-root-port,id=rp2,slot=3,chassis=3,bus=pcie.0,addr=0x4",
    "-device", "qemu-xhci,id=xhci0,bus=rp2",
    "-device", "usb-kbd,bus=xhci0.0",
    "-kernel", os.environ["SHIM_ELF"],
]
for b in manifest["blobs"]:
    qemu_cmd += ["-device", f"loader,file=/inputs/staged/{b['file']},addr={hex(b['addr'])},force-raw=on"]

proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
ram_fd = os.open(RAM_PATH, os.O_RDWR)
mm = mmap.mmap(ram_fd, RAM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

# Wait for QMP socket
qmp = None
for _ in range(100):
    if os.path.exists("/tmp/qmp7c.sock"):
        try:
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.connect("/tmp/qmp7c.sock")
            qmp.settimeout(2.0)
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)
            break
        except OSError:
            qmp = None
    time.sleep(0.05)

def qmp_cmd(obj):
    if qmp is None:
        return ""
    try:
        qmp.sendall((json.dumps(obj) + "\n").encode())
        buf = b""
        t0 = time.monotonic()
        while time.monotonic() - t0 < 2.0:
            try:
                c = qmp.recv(65536)
                if not c:
                    break
                buf += c
                if b'"return"' in buf or b'"error"' in buf:
                    break
            except socket.timeout:
                break
        return buf.decode(errors="replace")
    except OSError:
        return ""

def lookup_pe_in_ram(addr):
    # Only scan identity-mapped physical RAM (low < 2G)
    if not (0x100000 <= addr < 0x7E000000):
        return None
    b = addr & ~0xFFF
    for _ in range(512):
        if b < 0x100000:
            break
        if mm[b:b+2] == b"MZ":
            po = struct.unpack_from("<I", mm, b + 0x3C)[0]
            if po < 0x400 and mm[b+po:b+po+4] == b"PE\x00\x00":
                ns = re.findall(rb"[A-Za-z0-9_.-]+\.(?:efi|exe|dll|sys|pdb)", mm[b:min(0x7E000000, b+0x40000)])
                return f"{ns[0].decode(errors='replace') if ns else 'PE'} +RVA {addr-b:#x}"
        b -= 0x1000
    return None

res_off = manifest["oracle_result_phys"]
rst_off = manifest["reset_mailbox_phys"]
nv_off = manifest["nvram_store_phys"]

start = time.monotonic()
snap_idx = 0
last_snap = -999.0
while time.monotonic() - start < DURATION:
    elapsed = time.monotonic() - start
    if proc.poll() is not None:
        _, err = proc.communicate()
        print(f"[7C t={elapsed:5.1f}s] QEMU exited rc={proc.returncode}\n{err.decode(errors='replace')}")
        break
    if elapsed - last_snap >= 10.0:
        last_snap = elapsed
        snap_idx += 1
        ppm = f"/tmp/screen_{snap_idx:02d}.ppm"
        png = f"/work_shared/out/screen_{snap_idx:02d}.png"
        qmp_cmd({"execute": "screendump", "arguments": {"filename": ppm}})
        nb = -1
        if os.path.exists(ppm):
            w, h, nb = ppm_to_png(ppm, png)
            os.unlink(ppm)
        resp = qmp_cmd({"execute": "human-monitor-command", "arguments": {"command-line": "info registers -a"}})
        cpus_summary = []
        for ln in resp.splitlines():
            if '"return"' in ln:
                txt = json.loads(ln)["return"]
                for blk in re.split(r"(?=CPU#\d+)", txt):
                    mc = re.search(r"CPU#(\d+)", blk)
                    mr = re.search(r"RIP=([0-9a-fA-F]{16})", blk)
                    m3 = re.search(r"CR3=([0-9a-fA-F]{16})", blk)
                    if mc and mr and m3:
                        cid = int(mc.group(1))
                        rip = int(mr.group(1), 16)
                        cr3 = int(m3.group(1), 16)
                        pe = lookup_pe_in_ram(rip) if cid > 0 else "HOST_PARK"
                        cpus_summary.append(f"CPU{cid}:RIP={rip:#x}(CR3={cr3:#x},{pe or 'virt'})")
        rst_raw = mm[rst_off:rst_off + 32]
        rreq = struct.unpack_from("<I", rst_raw, 20)[0] if rst_raw[0:4] == b"SKRS" else 0
        print(f"[7C t={elapsed:5.1f}s] screen_{snap_idx:02d}.png nonblack_samples={nb} SKRS_req={rreq} | " + " | ".join(cpus_summary))
    time.sleep(0.25)

# Final screenshot + snapshots
ppm = "/tmp/screen_final.ppm"
png = "/work_shared/out/screen_final.png"
qmp_cmd({"execute": "screendump", "arguments": {"filename": ppm}})
if os.path.exists(ppm):
    w, h, nb = ppm_to_png(ppm, png)
    os.unlink(ppm)
    print(f"[7C final] screen_final.png ({w}x{h}) nonblack_samples={nb}")

nvram_after = mm[nv_off:nv_off + 0x40000]
open("/work_shared/out/post_win11_nvram.bin", "wb").write(nvram_after)
sent = mm[res_off + 0x1000:res_off + 0x101C]
rst_raw = mm[rst_off:rst_off + 32]

if qmp is not None:
    try: qmp.close()
    except OSError: pass
if proc.poll() is None:
    proc.terminate()
    try: proc.wait(timeout=3)
    except subprocess.TimeoutExpired: proc.kill(); proc.wait()
mm.close(); os.close(ram_fd)

host_magic = sent[0:4]
host_undist, cpu1_entered, cpu2_ready, msr0, msr1, msr2 = struct.unpack_from("<IIIIII", sent, 4)
qlog = open(QLOG, errors="replace").read() if os.path.exists(QLOG) else ""
triple_fault = "triple fault" in qlog.lower()
cpu_resets = qlog.lower().count("cpu reset")
print(f"[7C Summary] Host CPU 0: magic={host_magic!r} undisturbed={host_undist} cpu1_entered={cpu1_entered} cpu2_x2_ready={cpu2_ready} MSR1B(cpu0={msr0:#x},cpu1={msr1:#x},cpu2={msr2:#x}) | cpu_resets={cpu_resets} triple_fault={triple_fault}")
PY
    ;;
esac
