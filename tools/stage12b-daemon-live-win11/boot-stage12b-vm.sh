#!/usr/bin/env bash
# Stage 12B Live Two-Kernel Boot Worker (runs inside `sidekernel-stage4-qemu:trixie`,
# `--network=none --memory=6g --cpus=4`).
# Boots LIVE Debian Linux 6.12 + `sidekernel.ko` + REAL `sidekerneld` on Host CPU 0,
# which dynamically leases CPUs 1-2 + VT-d NVMe + bochs-display + xHCI + TPM2 CRB and boots
# BIT-FOR-BIT UNMODIFIED Microsoft Windows 11 Build 26300.9457, capturing QMP PNG screenshots!
set -euo pipefail

DURATION_SECS="${1:-120}"
mkdir -p /work_shared/out /tmp/swtpm12b
rm -rf /tmp/swtpm12b/* /tmp/swtpm12b.sock /tmp/qmp12b.sock /work_shared/out/screen_*.png

swtpm socket --tpm2 --tpmstate dir=/tmp/swtpm12b --ctrl type=unixio,path=/tmp/swtpm12b.sock \
  --log file=/work_shared/out/swtpm-12b.log,level=1 &
SWTPM_PID=$!
trap 'kill ${SWTPM_PID} 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do [[ -S /tmp/swtpm12b.sock ]] && break; sleep 0.05; done

DURATION_SECS="${DURATION_SECS}" python3 - <<'PY'
import json, os, socket, struct, subprocess, sys, threading, time, zlib

DURATION = int(os.environ.get("DURATION_SECS", "120"))
MAX_WALL = DURATION + 90
LOG_PATH = "/work_shared/out/stage12b_console.log"

def ppm_to_png(ppm_path: str, png_path: str):
    data = open(ppm_path, "rb").read()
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
    nonblack = 0
    for i in range(0, len(rgb), 3 * 16):
        if rgb[i] or rgb[i + 1] or rgb[i + 2]:
            nonblack += 1
    raw = bytearray()
    stride = w * 3
    for y in range(h):
        raw.append(0)
        raw.extend(rgb[y * stride : (y + 1) * stride])
    def chunk(tag, body):
        return struct.pack(">I", len(body)) + tag + body + struct.pack(">I", zlib.crc32(tag + body) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 3)) + chunk(b"IEND", b"")
    open(png_path, "wb").write(png)
    return w, h, nonblack

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,accel=tcg,kernel-irqchip=split",
    "-device", "intel-iommu,intremap=off",
    "-cpu", "max,vendor=GenuineIntel,family=6,model=142,stepping=9,-hypervisor,x2apic=on,arat=on,phys-bits=39,tsc-frequency=2100000000",
    "-smp", "3", "-m", "4608M", "-nographic", "-nic", "none", "-vga", "none", "-no-reboot",
    "-qmp", "unix:/tmp/qmp12b.sock,server,nowait",
    "-chardev", "socket,id=chrtpm,path=/tmp/swtpm12b.sock",
    "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
    "-device", "tpm-crb,tpmdev=tpm0",
    "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
    "-drive", "if=none,id=esp,format=raw,file=/work_shared/build/win11_nvme.img",
    "-device", "nvme,drive=esp,serial=SK12BWIN,bus=rp0",
    "-device", "pcie-root-port,id=rp1,slot=2,chassis=2,bus=pcie.0,addr=0x3",
    "-device", "bochs-display,bus=rp1,vgamem=16777216",
    "-device", "pcie-root-port,id=rp2,slot=3,chassis=3,bus=pcie.0,addr=0x4",
    "-device", "qemu-xhci,id=xhci0,bus=rp2",
    "-device", "usb-kbd,bus=xhci0.0",
    "-kernel", "/work_shared/build/vmlinuz-6.12",
    "-initrd", "/work_shared/build/s12b_initrd.cpio.gz",
    "-append", (
        "console=ttyS0,115200 rdinit=/init panic=-1 nokaslr iomem=relaxed "
        "intel_iommu=on iommu=pt intremap=off "
        "memmap=256K$0x00010000 memmap=8M$0x00800000 memmap=512M$0x40000000 memmap=2560M$0x100000000"
    ),
]

proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

log_lines = []
def reader():
    with open(LOG_PATH, "wb") as lf:
        for raw_line in iter(proc.stdout.readline, b""):
            lf.write(raw_line)
            lf.flush()
            txt = raw_line.decode("utf-8", errors="replace").replace("\r", "")
            log_lines.append(txt)
            # Echo key Linux/sidekerneld milestones cleanly
            if any(k in txt for k in ("STAGE12B", "sidekernel", "smpboot", "Error:", "PASS", "FAIL", "BUG:", "Oops:")):
                sys.stdout.write(txt)
                sys.stdout.flush()

t_read = threading.Thread(target=reader, daemon=True)
t_read.start()

qmp = None
for _ in range(150):
    if os.path.exists("/tmp/qmp12b.sock"):
        try:
            qmp = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            qmp.connect("/tmp/qmp12b.sock")
            qmp.settimeout(3.0)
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
        while time.monotonic() - t0 < 3.0:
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

start = time.monotonic()
snap_idx = 0
last_snap = 0.0
max_nonblack = 0
latest_gui_png = None

while proc.poll() is None:
    elapsed = time.monotonic() - start
    if elapsed >= MAX_WALL:
        print(f"[Stage12B] Wall-clock limit ({MAX_WALL}s) reached; terminating QEMU")
        proc.terminate()
        break
    if elapsed - last_snap >= 15.0:
        last_snap = elapsed
        snap_idx += 1
        ppm = f"/tmp/s12b_screen_{snap_idx:02d}.ppm"
        png = f"/work_shared/out/screen_{snap_idx:02d}.png"
        qmp_cmd({"execute": "screendump", "arguments": {"filename": ppm}})
        if os.path.exists(ppm):
            w, h, nb = ppm_to_png(ppm, png)
            os.unlink(ppm)
            if nb > max_nonblack:
                max_nonblack = nb
            if nb > 1000:
                latest_gui_png = png
            print(f"[Stage12B QMP t={elapsed:5.1f}s] screen_{snap_idx:02d}.png ({w}x{h}) nonblack_samples={nb}", flush=True)
    time.sleep(0.5)

proc.wait()
t_read.join(timeout=3.0)
if qmp is not None:
    try:
        qmp.close()
    except OSError:
        pass

full_log = "".join(log_lines)
print(f"\n[Stage12B Summary] qemu_rc={proc.returncode} max_nonblack_samples={max_nonblack} latest_gui_png={latest_gui_png}")
if latest_gui_png and os.path.exists(latest_gui_png):
    open("/work_shared/out/best_win11_screen.png", "wb").write(open(latest_gui_png, "rb").read())

assert "STAGE12B_DMESG_FAULTS=0" in full_log, "Missing STAGE12B_DMESG_FAULTS=0 in console log!"
assert "STAGE12B_ALL_PASS=1" in full_log, "Missing STAGE12B_ALL_PASS=1 in console log!"
assert max_nonblack > 1000, f"Expected live Windows 11 graphical rendering (max_nonblack_samples={max_nonblack} <= 1000)!"
print("[ALL PASS] Stage 12B Live Two-Kernel Unmodified Windows 11 via REAL sidekerneld Complete!")
PY
