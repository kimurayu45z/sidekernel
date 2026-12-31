#!/usr/bin/env bash
# Stage 5B: SMI-Free UEFI Secure Boot (`SecureBoot=1`, `SetupMode=0`, `DxeImageVerificationLib`)
# + CRB-Only TPM 2.0 Measured Boot (`Tcg2Dxe` + `DxeTpm2MeasureBootLib` + unprivileged `swtpm`)
# + Post-EBS Non-Identity `SetVirtualAddressMap` + Runtime `"SKRS"` v1 Shutdown.
#
# Runs inside `sidekernel-stage4-qemu:trixie` with `--network=none --memory=4g --cpus=4`.
# Zero `/dev/kvm`, zero `/dev/tpm*`, zero host kernel access.
set -euo pipefail

mkdir -p /work/build /work/keys /work/swtpm /out

echo "================ [Stage 5B: Build Oracle, Child Apps, & Offline Secure Boot Fixtures] ================"
clang -target i386-pc-linux-gnu -m32 -c /inputs/stage4/shim64_stage4.S -o /work/build/shim64_5.o
ld.lld -m elf_i386 -T /inputs/stage4/shim64_stage4.lds /work/build/shim64_5.o -o /work/build/shim64_5.elf

clang --target=x86_64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mno-red-zone -O2 -Wall -Wextra -Werror \
  -c /inputs/harness/stage5_secboot_tpm_oracle.c -o /work/build/stage5_oracle.obj
lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib \
  /out:/work/build/BOOTX64.EFI /work/build/stage5_oracle.obj

clang --target=x86_64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mno-red-zone -O2 -Wall -Wextra -Werror \
  -c /inputs/harness/stage5_payload_child.c -o /work/build/stage5_child.obj
lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib \
  /out:/work/build/UNSIGNED.EFI /work/build/stage5_child.obj

python3 /inputs/harness/sign_uefi_fixtures.py \
  /work/keys /work/build/UNSIGNED.EFI /work/build/SIGNED.EFI

# Build 64 MiB GPT+FAT32 NVMe image with BOOTX64.EFI, DB/KEK/PK.AUTH, UNSIGNED.EFI, SIGNED.EFI
python3 - <<'PY'
import struct, subprocess, zlib
DISK, FAT = "/work/build/esp5_secboot.img", "/work/build/esp5_fat.img"
SECTOR, TOTAL, PSTART = 512, 131072, 2048
PSEC = TOTAL - 2048 - 34
with open(FAT, "wb") as f: f.truncate(PSEC * SECTOR)
subprocess.run(["mkfs.vfat", "-F", "32", "-s", "1", "-n", "SIDEKERNEL", FAT], check=True)
subprocess.run(["mmd", "-i", FAT, "::/EFI"], check=True)
subprocess.run(["mmd", "-i", FAT, "::/EFI/BOOT"], check=True)
for src, dst in [
    ("/work/build/BOOTX64.EFI", "::/EFI/BOOT/BOOTX64.EFI"),
    ("/work/build/UNSIGNED.EFI", "::/EFI/BOOT/UNSIGNED.EFI"),
    ("/work/build/SIGNED.EFI", "::/EFI/BOOT/SIGNED.EFI"),
    ("/work/keys/DB.AUTH", "::/EFI/BOOT/DB.AUTH"),
    ("/work/keys/KEK.AUTH", "::/EFI/BOOT/KEK.AUTH"),
    ("/work/keys/PK.AUTH", "::/EFI/BOOT/PK.AUTH"),
]:
    subprocess.run(["mcopy", "-i", FAT, src, dst], check=True)

disk = bytearray(TOTAL * SECTOR)
disk[446:462] = struct.pack("<B3sB3sII", 0, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, TOTAL - 1)
disk[510:512] = b"\x55\xAA"
esp_t = bytes([0x28,0x73,0x2A,0xC1,0x1F,0xF8,0xD2,0x11,0xBA,0x4B,0x00,0xA0,0xC9,0x3E,0xC9,0x3B])
pguid = bytes([0x53,0x4B,0x35,1,2,3,4,5,6,7,8,9,10,11,12,13])
dguid = bytes([0x53,0x4B,0x35,0xFF,17,34,51,68,85,102,119,136,153,170,187,204])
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

echo "================ [Stage 5B: Boot SideKernelPayload.elf in QEMU Q35 TCG + swtpm] ================"
rm -rf /work/swtpm /tmp/swtpm5.sock && mkdir -p /work/swtpm
swtpm socket --tpm2 --tpmstate dir=/work/swtpm --ctrl type=unixio,path=/tmp/swtpm5.sock --log level=0 &
SWTPM_PID=$!
trap 'kill ${SWTPM_PID} 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do [[ -S /tmp/swtpm5.sock ]] && break; sleep 0.05; done

python3 - <<'PY'
import json, mmap, os, re, socket, struct, subprocess, sys, time

manifest = json.load(open("/inputs/staged/stage_manifest.json"))
RAM_PATH, RAM_SIZE = "/work/build/qemu-ram-5b.bin", 3 * 1024 * 1024 * 1024
with open(RAM_PATH, "wb") as f: f.truncate(RAM_SIZE)

qemu_cmd = [
    "qemu-system-x86_64",
    "-machine", "q35,accel=tcg,memory-backend=ram0",
    "-object", f"memory-backend-file,id=ram0,size=3G,mem-path={RAM_PATH},share=on",
    "-cpu", "max,x2apic=on,tsc-frequency=2100000000",
    "-smp", "3", "-m", "3G", "-nographic", "-nic", "none",
    "-vga", "none",
    "-serial", "file:/out/serial-5b-oracle.log",
    "-qmp", "unix:/tmp/qmp5.sock,server,nowait",
    "-no-reboot", "-d", "guest_errors,cpu_reset", "-D", "/out/qemu-5b-oracle.log",
    "-chardev", "socket,id=chrtpm,path=/tmp/swtpm5.sock",
    "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
    "-device", "tpm-crb,tpmdev=tpm0",
    "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
    "-drive", "if=none,id=esp,format=raw,file=/work/build/esp5_secboot.img",
    "-device", "nvme,drive=esp,serial=SK5NVME,bus=rp0",
    "-device", "pcie-root-port,id=rp1,slot=2,chassis=2,bus=pcie.0,addr=0x3",
    "-device", "bochs-display,bus=rp1,vgamem=16777216",
    "-device", "pcie-root-port,id=rp2,slot=3,chassis=3,bus=pcie.0,addr=0x4",
    "-device", "qemu-xhci,id=xhci0,bus=rp2",
    "-device", "usb-kbd,bus=xhci0.0",
    "-kernel", "/work/build/shim64_5.elf",
]
for b in manifest["blobs"]:
    qemu_cmd += ["-device", f"loader,file=/inputs/staged/{b['file']},addr={hex(b['addr'])},force-raw=on"]

proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
ram_fd = os.open(RAM_PATH, os.O_RDWR)
mm = mmap.mmap(ram_fd, RAM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

res_off = manifest["oracle_result_phys"]
rst_off = manifest["reset_mailbox_phys"]
deadline = time.monotonic() + 25.0
oracle = None
last_stage = 0
while time.monotonic() < deadline:
    if proc.poll() is not None:
        _, err = proc.communicate()
        print(f"[Stage5B] QEMU exited early rc={proc.returncode}\n{err.decode(errors='replace')}")
        break
    raw = mm[res_off:res_off + 200]
    if raw[0:4] == b"SK5!":
        _, stg, _ = struct.unpack_from("<III", raw, 4)
        done = struct.unpack_from("<I", raw, 168)[0]
        if stg != last_stage:
            print(f"[Stage5B] SecureBoot+TPM2 oracle reached stage {stg}")
            last_stage = stg
        if done in (1, 2):
            time.sleep(0.5)
            oracle = mm[res_off:res_off + 200]
            break
    time.sleep(0.05)

if oracle is None and proc.poll() is None:
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect("/tmp/qmp5.sock"); s.recv(4096)
        s.sendall(b'{"execute":"qmp_capabilities"}\n'); s.recv(4096)
        s.sendall(json.dumps({"execute": "human-monitor-command", "arguments": {"command-line": "info registers -a"}}).encode() + b"\n")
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
                print("=== QMP CPU RIPs ===")
                for blk in re.split(r"(?=CPU#\d+)", txt):
                    mc = re.search(r"CPU#(\d+)", blk)
                    mr = re.search(r"RIP=([0-9a-fA-F]{16})", blk)
                    if mc and mr:
                        print(f"  CPU#{mc.group(1)} RIP=0x{mr.group(1)}")
        s.close()
    except Exception as e:
        print(f"[QMP err] {e}")

if proc.poll() is None:
    proc.terminate()
    try: proc.wait(timeout=3)
    except subprocess.TimeoutExpired: proc.kill(); proc.wait()

sent = mm[res_off + 0x1000:res_off + 0x1010]
rst_raw = mm[rst_off:rst_off + 32]
mm.close(); os.close(ram_fd)
try: os.unlink(RAM_PATH)
except OSError: pass

host_magic = sent[0:4]
host_undist, cpu1_entered = struct.unpack_from("<II", sent, 4)
qlog = open("/out/qemu-5b-oracle.log", errors="replace").read() if os.path.exists("/out/qemu-5b-oracle.log") else ""
triple_fault = "triple fault" in qlog.lower()

if oracle is None:
    print("[FAIL] Stage 5B oracle did not complete within 25s")
    sys.exit(1)

(
    magic, ver, stage, all_p,
    tcg2_loc, tpm_pres, tpm_banks, tpm_mfg, pcr7_nz, tcg2_ext,
    init_sm, init_sb, db_st, kek_st, pk_st, enr_sm, enr_sb, tamper_pk,
    uns_load, m_after_uns, m_after_sig, sig_load, sig_start,
    pcr4_nz, virt_sb, virt_gv, ebs_st, svam_st, unmapped, done, _p0, fvec, frip, fcr2
) = struct.unpack_from("<4sIIIQIIIIQIIQQQIIQQIIQQIIQQQQIIQQQ", oracle, 0)

rmagic, rver, rflags, repoch, rreason, rreq, rpub, rhost = struct.unpack_from("<4sHHQIIII", rst_raw, 0)

print(f"  Tcg2Dxe      : locate={tcg2_loc:#x} present={tpm_pres} active_banks={tpm_banks:#x} mfg={tpm_mfg:#x} extend={tcg2_ext:#x} PCR7_nz={pcr7_nz} PCR4_nz={pcr4_nz}")
print(f"  SecureBoot   : init(SetupMode={init_sm},SB={init_sb}) enroll(db={db_st:#x},KEK={kek_st:#x},PK={pk_st:#x}) -> (SetupMode={enr_sm},SB={enr_sb}) tamperPK={tamper_pk:#x}")
print(f"  ImageVerify  : UNSIGNED.EFI load={uns_load:#x} marker={m_after_uns:#x} | SIGNED.EFI load={sig_load:#x} start={sig_start:#x} marker={m_after_sig:#x}")
print(f"  RuntimeVirt  : EBS={ebs_st:#x} SVAM={svam_st:#x} unmapped_4k={unmapped} virt_GetVar(SB)={virt_gv:#x} val={virt_sb} done={done} triple_fault={triple_fault} fault=({fvec},{frip:#x},{fcr2:#x})")
print(f"  SKRS Mailbox : magic={rmagic!r} ver={rver} epoch={repoch} reason={rreason} req={rreq} pub={rpub} host_state={rhost}")
print(f"  Host CPU 0   : magic={host_magic!r} undisturbed={host_undist} cpu1_entered={cpu1_entered}")

assert done == 1 and all_p == 1 and not triple_fault, f"Stage 5B oracle failed! done={done} all_passed={all_p} triple_fault={triple_fault}"
assert rmagic == b"SKRS" and rver == 1 and rflags == 0 and repoch == manifest["partition_epoch"] and rreason == 3 and rreq == 1 and rpub == 1 and rhost == 0
assert host_magic == b"HOST" and host_undist == 1 and cpu1_entered == 1
print("[PASS] Stage 5B: SMI-Free Secure Boot (SecureBoot=1, SetupMode=0, Unsigned Rejected / Signed Executed) + CRB Tcg2Dxe (PCR4 & PCR7 Extended) + Virtualized Runtime + SKRS v1 + Host CPU 0 Undisturbed!")
PY
