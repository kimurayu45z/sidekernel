#!/usr/bin/env bash
# Runs inside `sidekernel-stage2-qemu:trixie` with `--network=none --memory=4g --cpus=4`.
# Zero host kernel access, zero /dev/kvm, pure software QEMU TCG (`-accel tcg`).
#
# Expected mounts:
#   /inputs/staged   : Staged physical memory blobs + stage_manifest.json
#   /inputs/harness  : shim64.S, shim64.lds, boot_oracle.c
#   /out             : Output logs & verification report
set -euo pipefail

mkdir -p /work/build /out

# 1. Build 32->64-bit Multiboot1 handoff shim (`shim64.elf`)
clang -target i386-pc-linux-gnu -m32 -c /inputs/harness/shim64.S -o /work/build/shim64.o
ld.lld -m elf_i386 -T /inputs/harness/shim64.lds /work/build/shim64.o -o /work/build/shim64.elf

# 2. Build freestanding PE32+ x86_64 EFI oracle (`BOOTX64.EFI`)
clang --target=x86_64-unknown-windows -ffreestanding -fno-stack-protector -fshort-wchar \
  -mno-red-zone -O2 -Wall -Wextra -Werror \
  -c /inputs/harness/boot_oracle.c -o /work/build/boot_oracle.obj
lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib /out:/work/build/BOOTX64.EFI /work/build/boot_oracle.obj

# 3. Build 32 MiB GPT + FAT32 EFI System Partition NVMe image containing \EFI\BOOT\BOOTX64.EFI
python3 - <<'PY'
import os, struct, subprocess, zlib

DISK_PATH = "/work/build/esp_nvme.img"
FAT_PATH = "/work/build/esp_fat.img"
SECTOR = 512
TOTAL_SECTORS = 131072      # 64 MiB (>= 65525 clusters required by EDK II EnhancedFatDxe for FAT32)
PART_START = 2048           # 1 MiB aligned
PART_SECTORS = TOTAL_SECTORS - 2048 - 34  # leave backup GPT at end

# Create FAT32 partition image and copy BOOTX64.EFI
with open(FAT_PATH, "wb") as f:
    f.truncate(PART_SECTORS * SECTOR)
subprocess.run(["mkfs.vfat", "-F", "32", "-s", "1", "-n", "SIDEKERNEL", FAT_PATH], check=True)
subprocess.run(["mmd", "-i", FAT_PATH, "::/EFI"], check=True)
subprocess.run(["mmd", "-i", FAT_PATH, "::/EFI/BOOT"], check=True)
subprocess.run(["mcopy", "-i", FAT_PATH, "/work/build/BOOTX64.EFI", "::/EFI/BOOT/BOOTX64.EFI"], check=True)

# Assemble GPT disk (Protective MBR + Primary GPT + FAT32 ESP + Backup GPT)
disk = bytearray(TOTAL_SECTORS * SECTOR)

# Protective MBR at LBA 0
mbr_part = struct.pack("<B3sB3sII", 0x00, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, TOTAL_SECTORS - 1)
disk[446:462] = mbr_part
disk[510:512] = b"\x55\xAA"

# Single GPT Partition Entry: EFI System Partition (C12A7328-F81F-11D2-BA4B-00A0C93EC93B)
esp_type_guid = bytes([
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
])
part_guid = bytes([0x53, 0x4B, 0x32, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D])
disk_guid = bytes([0x53, 0x4B, 0x32, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC])

part_entries = bytearray(128 * 128)
name_utf16 = "SideKernelESP".encode("utf-16le")
entry = (
    esp_type_guid
    + part_guid
    + struct.pack("<QQQ", PART_START, PART_START + PART_SECTORS - 1, 0)
    + name_utf16.ljust(72, b"\x00")
)
part_entries[0:128] = entry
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
    crc = zlib.crc32(hdr) & 0xFFFFFFFF
    struct.pack_into("<I", hdr, 16, crc)
    return hdr

# Primary GPT header (LBA 1) & entries (LBA 2..33)
disk[SECTOR:SECTOR + 92] = make_gpt_hdr(1, TOTAL_SECTORS - 1, 2)
disk[2 * SECTOR:2 * SECTOR + len(part_entries)] = part_entries

# FAT32 ESP payload
with open(FAT_PATH, "rb") as f:
    fat_bytes = f.read()
disk[PART_START * SECTOR:PART_START * SECTOR + len(fat_bytes)] = fat_bytes

# Backup entries (LBA TOTAL-33..TOTAL-2) & backup header (LBA TOTAL-1)
disk[(TOTAL_SECTORS - 33) * SECTOR:(TOTAL_SECTORS - 33) * SECTOR + len(part_entries)] = part_entries
disk[(TOTAL_SECTORS - 1) * SECTOR:(TOTAL_SECTORS - 1) * SECTOR + 92] = make_gpt_hdr(
    TOTAL_SECTORS - 1, 1, TOTAL_SECTORS - 33
)

with open(DISK_PATH, "wb") as f:
    f.write(disk)
print(f"[OK] Built 64 MiB GPT+FAT32 NVMe image with \\EFI\\BOOT\\BOOTX64.EFI ({len(disk)} bytes)")
PY

# 4. Launch unprivileged QEMU TCG (`-accel tcg`) with shared RAM file, live SKCK v2 ClockAuthority responder,
#    and live SK_STAGE2_RESULT oracle watcher!
python3 - <<'PY'
import json, mmap, os, signal, socket, struct, subprocess, sys, threading, time

with open("/inputs/staged/stage_manifest.json", "r", encoding="utf-8") as f:
    manifest = json.load(f)

RAM_PATH = "/work/build/qemu-ram.bin"
RAM_SIZE = 3 * 1024 * 1024 * 1024
with open(RAM_PATH, "wb") as f:
    f.truncate(RAM_SIZE)

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,accel=tcg,memory-backend=ram0",
    "-object", f"memory-backend-file,id=ram0,size=3G,mem-path={RAM_PATH},share=on",
    "-cpu", "max,x2apic=on",
    "-smp", "3",
    "-m", "3G",
    "-nographic",
    "-nic", "none",
    "-serial", "file:/out/serial.log",
    "-qmp", "unix:/tmp/qmp.sock,server,nowait",
    "-no-reboot",
    "-d", "guest_errors,cpu_reset",
    "-D", "/out/qemu.log",
    "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
    "-drive", "if=none,id=esp,format=raw,file=/work/build/esp_nvme.img",
    "-device", "nvme,drive=esp,serial=SKSTAGE2,bus=rp0",
    "-kernel", "/work/build/shim64.elf",
]
for b in manifest["blobs"]:
    path = f"/inputs/staged/{b['file']}"
    qemu_cmd += ["-device", f"loader,file={path},addr={hex(b['addr'])},force-raw=on"]

print("[Stage2] Launching unprivileged QEMU TCG (-machine q35,accel=tcg -smp 3 -m 3G)...")
proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

ram_fd = os.open(RAM_PATH, os.O_RDWR)
mm = mmap.mmap(ram_fd, RAM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

snap_off = manifest["clock_uefi_snap_phys"]
mbox_off = manifest["clock_uefi_mbox_phys"]
res_off = manifest["oracle_result_phys"]
epoch = manifest["partition_epoch"]
stop_evt = threading.Event()
clock_acks = 0

def clock_responder():
    global clock_acks
    seq = 2
    last_ack = 0
    base_civil = 20818 * 86400 + 12 * 3600 + 34 * 60 + 56
    t0 = time.monotonic()
    while not stop_evt.is_set():
        mb = mm[mbox_off:mbox_off + 44]
        mb_epoch, req_id, op = struct.unpack_from("<QII", mb, 0)
        pub_id = struct.unpack_from("<I", mb, 40)[0]
        if mb_epoch == epoch and pub_id != 0 and pub_id == req_id and req_id > last_ack and op == 1:
            elapsed_us = int((time.monotonic() - t0) * 1_000_000)
            now_secs = base_civil + (elapsed_us // 1_000_000)
            now_ns = (elapsed_us % 1_000_000) * 1000
            # Odd seqlock -> write payload -> even seqlock
            seq += 1
            mm[snap_off + 16:snap_off + 20] = struct.pack("<I", seq)
            mm[snap_off + 24:snap_off + 32] = struct.pack("<Q", 1_000_000 + elapsed_us)
            mm[snap_off + 40:snap_off + 48] = struct.pack("<q", now_secs)
            mm[snap_off + 48:snap_off + 52] = struct.pack("<I", now_ns)
            mm[snap_off + 72:snap_off + 76] = struct.pack("<I", req_id)
            mm[snap_off + 76:snap_off + 80] = struct.pack("<i", 0)
            seq += 1
            mm[snap_off + 16:snap_off + 20] = struct.pack("<I", seq)
            last_ack = req_id
            clock_acks += 1
        time.sleep(0.002)

t_clk = threading.Thread(target=clock_responder, daemon=True)
t_clk.start()

deadline = time.monotonic() + 25.0
oracle = None
last_stage = 0
while time.monotonic() < deadline:
    if proc.poll() is not None:
        out_b, err_b = proc.communicate()
        print(f"[Stage2] QEMU exited early with code {proc.returncode}")
        print(f"[Stage2] QEMU stderr:\n{err_b.decode(errors='replace')}")
        break
    raw = mm[res_off:res_off + 112]
    magic = raw[0:4]
    if magic == b"SK2!":
        ver, stage, all_passed = struct.unpack_from("<III", raw, 4)
        done = struct.unpack_from("<I", raw, 104)[0]
        if stage != last_stage:
            print(f"[Stage2] BOOTX64.EFI oracle reached stage {stage}")
            last_stage = stage
        if done == 1:
            # Give PrivateResetSystemLib 0.5s to execute cli; hlt cleanly
            time.sleep(0.5)
            oracle = raw
            break
    time.sleep(0.05)

stop_evt.set()
t_clk.join(timeout=1.0)
if oracle is None and proc.poll() is None:
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect("/tmp/qmp.sock")
        s.recv(4096)
        s.sendall(b'{"execute":"qmp_capabilities"}\n')
        s.recv(4096)
        for cmd in ["info cpus", "info pci", "xp /16wx 0xd0000000", "xp /16wx 0xe0100000", "info registers -a"]:
            s.sendall(json.dumps({"execute": "human-monitor-command", "arguments": {"command-line": cmd}}).encode() + b"\n")
            time.sleep(0.1)
            resp = b""
            s.settimeout(0.5)
            try:
                while True:
                    chunk = s.recv(65536)
                    if not chunk: break
                    resp += chunk
            except socket.timeout:
                pass
            for line in resp.decode(errors="replace").splitlines():
                if '"return"' in line:
                    txt = json.loads(line)["return"]
                    print(f"=== QMP {cmd} ===")
                    print(txt)
                    if cmd == "info registers -a":
                        import re
                        def lookup_pe(addr):
                            if not (0x1000 <= addr < RAM_SIZE - 0x100):
                                return None
                            base = addr & ~0xFFF
                            for _ in range(256):
                                if base < 0x1000:
                                    break
                                if mm[base:base+2] == b"MZ":
                                    pe_off = struct.unpack_from("<I", mm, base + 0x3C)[0]
                                    if pe_off < 0x400 and mm[base+pe_off:base+pe_off+4] == b"PE\x00\x00":
                                        img_tail = mm[base:min(RAM_SIZE, base + 0x30000)]
                                        names = re.findall(rb"[A-Za-z0-9_]+\.(?:dll|efi|pdb)", img_tail)
                                        nm = names[0].decode(errors="replace") if names else "?"
                                        return (nm, base, addr - base)
                                base -= 0x1000
                            return None

                        blocks = re.split(r"(?=CPU#\d+)", txt)
                        for blk in blocks:
                            m_cpu = re.search(r"CPU#(\d+)", blk)
                            m_rip = re.search(r"RIP=([0-9a-fA-F]{16})", blk)
                            m_rsp = re.search(r"RSP=([0-9a-fA-F]{16})", blk)
                            m_rbp = re.search(r"RBP=([0-9a-fA-F]{16})", blk)
                            if not (m_cpu and m_rip):
                                continue
                            cid = int(m_cpu.group(1))
                            rip = int(m_rip.group(1), 16)
                            info = lookup_pe(rip)
                            if info:
                                print(f"  [CPU#{cid} RIP={rip:#x}] {info[0]} base={info[1]:#x} RVA={info[2]:#x}")
                            if m_rsp:
                                rsp = int(m_rsp.group(1), 16)
                                if 0x1000 <= rsp < RAM_SIZE - 0x200:
                                    print(f"  [CPU#{cid} STACK @ RSP={rsp:#x}]")
                                    for off in range(0, 0x100, 8):
                                        val = struct.unpack_from("<Q", mm, rsp + off)[0]
                                        lkp = lookup_pe(val)
                                        if lkp:
                                            print(f"    [RSP+{off:#04x}] = {val:#018x} -> {lkp[0]} RVA={lkp[2]:#x}")
                                        elif off < 0x40:
                                            print(f"    [RSP+{off:#04x}] = {val:#018x}")
                            if m_rbp:
                                rbp = int(m_rbp.group(1), 16)
                                for depth in range(4):
                                    if not (0x1000 <= rbp < RAM_SIZE - 0x200):
                                        break
                                    print(f"  [CPU#{cid} FRAME#{depth} @ RBP={rbp:#x}]")
                                    for off in range(0, 0x48, 8):
                                        val = struct.unpack_from("<Q", mm, rbp + off)[0]
                                        lkp = lookup_pe(val)
                                        tag = f" -> {lkp[0]} RVA={lkp[2]:#x}" if lkp else ""
                                        print(f"    [RBP+{off:#04x}] = {val:#018x}{tag}")
                                    fault_rsp = struct.unpack_from("<Q", mm, rbp + 0x30)[0]
                                    if 0x1000 <= fault_rsp < RAM_SIZE - 0x200:
                                        print(f"    [FAULTING STACK @ {fault_rsp:#x}]")
                                        for off in range(0, 0x100, 8):
                                            val = struct.unpack_from("<Q", mm, fault_rsp + off)[0]
                                            lkp = lookup_pe(val)
                                            if lkp:
                                                print(f"      [FRSP+{off:#04x}] = {val:#018x} -> {lkp[0]} RVA={lkp[2]:#x}")
                                    next_rbp = struct.unpack_from("<Q", mm, rbp)[0]
                                    if next_rbp <= rbp or next_rbp >= RAM_SIZE:
                                        break
                                    rbp = next_rbp
                            # Also inspect CpuMpData (R12) and DxeCore MEMORY_MAP entries below 1 MiB
                            m_r12 = re.search(r"R12=([0-9a-fA-F]{16})", blk)
                            if cid == 1 and m_r12:
                                r12 = int(m_r12.group(1), 16)
                                if 0x1000 <= r12 < RAM_SIZE - 0x500:
                                    wb, _, bb, bbs = struct.unpack_from("<QQQQ", mm, r12 + 0x88)
                                    print(f"  [CpuMpData @ {r12:#x}] WakeupBuffer={wb:#x} BackupBuffer={bb:#x} BackupBufferSize={bbs:#x}")
                                # Scan relocated HOB list in workspace [0x44040000..0x44044000)
                                print("  [Workspace HOBs @ 0x44040000]")
                                hoff = 0x44040000
                                for _ in range(60):
                                    ht, hl, _ = struct.unpack_from("<HHI", mm, hoff)
                                    if hl < 8 or hoff + hl > 0x44044000:
                                        break
                                    if ht == 1:
                                        ver, bm, mtop, mbot, fmtop, fmbot, eoh = struct.unpack_from("<IIQQQQQ", mm, hoff + 8)
                                        print(f"    PHIT mem=[{mbot:#x}..{mtop:#x}) free=[{fmbot:#x}..{fmtop:#x}) end={eoh:#x}")
                                    elif ht == 2:
                                        base, length, mtype = struct.unpack_from("<QQI", mm, hoff + 24)
                                        print(f"    MEM_ALLOC type={mtype} [{base:#x}..{base+length:#x})")
                                    elif ht == 3:
                                        rt, ra, b0, l0 = struct.unpack_from("<IIQQ", mm, hoff + 24)
                                        print(f"    RES_DESC type={rt} attr={ra:#x} [{b0:#x}..{b0+l0:#x})")
                                    elif ht == 6:
                                        sm, si = struct.unpack_from("<BB", mm, hoff + 8)
                                        print(f"    CPU_HOB mem_bits={sm} io_bits={si}")
                                    elif ht == 0xFFFF:
                                        print(f"    END_OF_HOB_LIST @ {hoff:#x}")
                                        break
                                    hoff += hl
                                print("  [Loaded PE images across ALL 3 GiB RAM]")
                                img_list = []
                                for lo, hi, phys_bias in [(0x7a000000, 0x7e000000, 0), (0x80000000, 0xc0000000, 0x80000000)]:
                                    for off in range(lo, hi, 0x1000):
                                        if mm[off:off+2] == b"MZ":
                                            pe_off = struct.unpack_from("<I", mm, off + 0x3C)[0]
                                            if pe_off < 0x400 and mm[off+pe_off:off+pe_off+4] == b"PE\x00\x00":
                                                tail = mm[off:min(hi, off + 0x40000)]
                                                names = re.findall(rb"[A-Za-z0-9_]+\.(?:dll|efi)", tail)
                                                nm = names[0].decode(errors="replace") if names else "?"
                                                img_list.append(f"{nm}@{off + phys_bias:#x}")
                                print("    " + ", ".join(img_list))
                                # Check PCI_IO_DEVICE ('pci '), NVME ('nvme'), FAT ('fat '), BootOption ('LoadOption' / 'Boot00')
                                for tag in [b"pci ", b"nvme", b"blk ", b"part", b"fat ", b"Boot0000", b"BOOTX64"]:
                                    cnt = 0
                                    p = 0x70000000
                                    hits = []
                                    while cnt < 5:
                                        i = mm.find(tag, p, 0xc0000000)
                                        if i < 0: break
                                        hits.append(hex(i if i < 0x80000000 else i + 0x80000000))
                                        cnt += 1
                                        p = i + 4
                                    print(f"    sig {tag!r}: {hits}")
                                print("  [DxeCore GCD 'gcdm' nodes]")
                                for s_lo, s_hi in [(0x44040000, 0x48040000), (0x7d000000, 0x7e000000)]:
                                    pos = s_lo
                                    while True:
                                        idx = mm.find(b"gcdm", pos, s_hi)
                                        if idx < 0:
                                            break
                                        if idx % 8 == 0 and idx + 72 <= s_hi:
                                            sig, fwd, bwd, ba, ea, cap, attr, gtype = struct.unpack_from("<QQQQQQQI", mm, idx)
                                            if sig == 0x6d646367 and gtype < 10 and ea >= ba:
                                                print(f"    gcdm@{idx:#x}: type={gtype} [{ba:#x}..{ea:#x}] cap={cap:#x}")
                                        pos = idx + 8
        s.close()
    except Exception as e:
        print(f"[QMP err] {e}")
if proc.poll() is None:
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()

sentinel_raw = mm[res_off + 0x1000:res_off + 0x1010]
host_magic = sentinel_raw[0:4]
host_undisturbed, cpu1_entered = struct.unpack_from("<II", sentinel_raw, 4)

mm.close()
os.close(ram_fd)

qemu_log = open("/out/qemu.log", "r", errors="replace").read() if os.path.exists("/out/qemu.log") else ""
print(f"[Stage2] Host CPU 0 sentinel={host_magic!r} undisturbed={host_undisturbed} cpu1_entered={cpu1_entered}")
print(f"[Stage2] Clock responder serviced {clock_acks} live SKCK v2 GetTime transaction(s)")
if oracle is None:
    print(f"[FAIL] Timeout waiting for BOOTX64.EFI oracle (last_stage={last_stage})")
    print("=== qemu.log (tail) ===")
    print(qemu_log[-3000:])
    sys.exit(1)

(
    ver, stage, all_passed,
    mp_loc, mp_cnt_st, mp_cpus, mp_en,
    gt_st, yr, mo, dy, hr, mn, sc, _pad0,
    sv_st, gv_st, var_val, _pad1,
    io_loc, io_rd, done
) = struct.unpack_from("<IIIQQQQQHBBBBBBQQIIQQI", oracle, 4)

print("=== Stage 2 BOOTX64.EFI Oracle Report ===")
print(f"  Version              : {ver}")
print(f"  StageReached         : {stage}")
print(f"  AllPassed            : {all_passed}")
print(f"  MP Services          : locate={mp_loc:#x} get_num={mp_cnt_st:#x} cpus={mp_cpus} enabled={mp_en}")
print(f"  GetTime (SKCK v2)    : status={gt_st:#x} date={yr:04d}-{mo:02d}-{dy:02d} {hr:02d}:{mn:02d}:{sc:02d} UTC")
print(f"  EMU NV Variable      : set={sv_st:#x} get={gv_st:#x} value={var_val:#010x}")
print(f"  MmioOnlyCpuIo2Dxe    : locate={io_loc:#x} Io.Read(0x21)={io_rd:#x}")
print(f"  Done                 : {done}")

triple_fault = "Triple fault" in qemu_log or "triple fault" in qemu_log.lower()
cpu_resets = qemu_log.count("CPU Reset")
print(f"  QEMU log             : cpu_resets={cpu_resets}, triple_fault={triple_fault}")

if all_passed != 1 or done != 1 or triple_fault or clock_acks < 1 or host_magic != b"HOST" or host_undisturbed != 1 or cpu1_entered != 1:
    print("=== qemu.log (tail) ===")
    print(qemu_log[-3000:])
    sys.exit(1)

print("[PASS] Stage 2 QEMU TCG Dynamic Boot Verification SUCCEEDED!")
PY
