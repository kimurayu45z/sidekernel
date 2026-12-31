#!/usr/bin/env bash
# Stage 3A (Pre-enabled Hardware x2APIC Boot) + Stage 3B (ExitBootServices + Non-Identity
# SetVirtualAddressMap + Post-EBS Virtual Runtime Torture).
# Runs inside `sidekernel-stage2-qemu:trixie` or `sidekernel-stage3-qemu:trixie` with
# `--network=none --memory=4g --cpus=4`. Zero `/dev/kvm`, zero host kernel access.
#
# Expected mounts:
#   /inputs/staged   : Staged physical memory blobs + stage_manifest.json
#   /inputs/harness  : shim64_stage3.S, shim64_stage3.lds, stage3_runtime_oracle.c
#   /out             : Output logs
set -euo pipefail

mkdir -p /work/build /out

# 1. Build BOTH xAPIC and pre-enabled x2APIC Multiboot1 handoff shims
clang -target i386-pc-linux-gnu -m32 -c /inputs/harness/shim64_stage3.S -o /work/build/shim64_xapic.o
ld.lld -m elf_i386 -T /inputs/harness/shim64_stage3.lds /work/build/shim64_xapic.o -o /work/build/shim64_xapic.elf

clang -target i386-pc-linux-gnu -m32 -DSTAGE3_X2APIC=1 -c /inputs/harness/shim64_stage3.S -o /work/build/shim64_x2apic.o
ld.lld -m elf_i386 -T /inputs/harness/shim64_stage3.lds /work/build/shim64_x2apic.o -o /work/build/shim64_x2apic.elf

# 2. Build freestanding PE32+ x86_64 Stage 3 runtime torture oracle (`BOOTX64.EFI`)
clang --target=x86_64-unknown-windows -ffreestanding -fno-builtin -fno-stack-protector \
  -fshort-wchar -mno-red-zone -O2 -Wall -Wextra -Werror \
  -c /inputs/harness/stage3_runtime_oracle.c -o /work/build/stage3_oracle.obj
lld-link /subsystem:efi_application /entry:EfiMain /nodefaultlib \
  /out:/work/build/BOOTX64.EFI /work/build/stage3_oracle.obj

# 3. Build 64 MiB GPT + FAT32 NVMe image containing \EFI\BOOT\BOOTX64.EFI
python3 - <<'PY'
import struct, subprocess, zlib

DISK_PATH = "/work/build/esp_nvme.img"
FAT_PATH = "/work/build/esp_fat.img"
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

disk = bytearray(TOTAL_SECTORS * SECTOR)
disk[446:462] = struct.pack("<B3sB3sII", 0x00, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, TOTAL_SECTORS - 1)
disk[510:512] = b"\x55\xAA"

esp_type_guid = bytes([
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
])
part_guid = bytes([0x53, 0x4B, 0x33, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D])
disk_guid = bytes([0x53, 0x4B, 0x33, 0xFF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC])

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
print(f"[OK] Built 64 MiB Stage 3 NVMe ESP image ({len(disk)} bytes)")
PY

# 4. Run BOTH passes: xAPIC (Stage 3B) and pre-enabled x2APIC (Stage 3A + 3B)
python3 - <<'PY'
import datetime, json, mmap, os, struct, subprocess, sys, threading, time

with open("/inputs/staged/stage_manifest.json", "r", encoding="utf-8") as f:
    manifest = json.load(f)

RAM_SIZE = 3 * 1024 * 1024 * 1024

def run_pass(mode_name, shim_path, expect_x2apic):
    print(f"\n================ [Stage 3 Pass: {mode_name}] ================")
    ram_path = f"/work/build/qemu-ram-{mode_name}.bin"
    qlog_path = f"/out/qemu-{mode_name}.log"
    slog_path = f"/out/serial-{mode_name}.log"
    with open(ram_path, "wb") as f:
        f.truncate(RAM_SIZE)

    qemu_cmd = [
        "qemu-system-x86_64",
        "-machine", "q35,accel=tcg,memory-backend=ram0",
        "-object", f"memory-backend-file,id=ram0,size=3G,mem-path={ram_path},share=on",
        "-cpu", "max,x2apic=on",
        "-smp", "3",
        "-m", "3G",
        "-nographic",
        "-nic", "none",
        "-serial", f"file:{slog_path}",
        "-no-reboot",
        "-d", "guest_errors,cpu_reset",
        "-D", qlog_path,
        "-device", "pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2",
        "-drive", "if=none,id=esp,format=raw,file=/work/build/esp_nvme.img",
        "-device", "nvme,drive=esp,serial=SKSTAGE3,bus=rp0",
        "-kernel", shim_path,
    ]
    for b in manifest["blobs"]:
        path = f"/inputs/staged/{b['file']}"
        qemu_cmd += ["-device", f"loader,file={path},addr={hex(b['addr'])},force-raw=on"]

    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    ram_fd = os.open(ram_path, os.O_RDWR)
    mm = mmap.mmap(ram_fd, RAM_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)

    snap_off = manifest["clock_uefi_snap_phys"]
    mbox_off = manifest["clock_uefi_mbox_phys"]
    res_off = manifest["oracle_result_phys"]
    epoch = manifest["partition_epoch"]
    stop_evt = threading.Event()
    get_acks = 0
    set_acks = 0

    def clock_responder():
        nonlocal get_acks, set_acks
        seq = 2
        last_ack = 0
        # Mutable live wall clock base (updated by OP_SET_TIME = 2)
        base_civil = 20818 * 86400 + 12 * 3600 + 34 * 60 + 56
        base_tz = 0
        base_dst = 0
        t_anchor = time.monotonic()
        while not stop_evt.is_set():
            mb = mm[mbox_off:mbox_off + 44]
            mb_epoch, req_id, op = struct.unpack_from("<QII", mb, 0)
            pub_id = struct.unpack_from("<I", mb, 40)[0]
            if mb_epoch == epoch and pub_id != 0 and pub_id == req_id and req_id > last_ack and op in (1, 2):
                result = 0
                if op == 2:
                    # Parse canonical 16-byte EFI_TIME from mailbox offset 16
                    yr, mo, dy, hr, mn, sc, _p1, ns, tz, dst, _p2 = struct.unpack_from("<HBBBBBBIhBB", mb, 16)
                    try:
                        dt = datetime.datetime(yr, mo, dy, hr, mn, sc, tzinfo=datetime.timezone.utc)
                        base_civil = int(dt.timestamp())
                        base_tz = tz
                        base_dst = dst
                        t_anchor = time.monotonic()
                        set_acks += 1
                    except ValueError:
                        result = -22
                else:
                    get_acks += 1

                elapsed_us = int((time.monotonic() - t_anchor) * 1_000_000)
                now_secs = base_civil + (elapsed_us // 1_000_000)
                now_ns = (elapsed_us % 1_000_000) * 1000
                seq += 1
                mm[snap_off + 16:snap_off + 20] = struct.pack("<I", seq)
                mm[snap_off + 24:snap_off + 32] = struct.pack("<Q", 1_000_000 + elapsed_us)
                mm[snap_off + 40:snap_off + 48] = struct.pack("<q", now_secs)
                mm[snap_off + 48:snap_off + 52] = struct.pack("<I", now_ns)
                mm[snap_off + 52:snap_off + 55] = struct.pack("<hB", base_tz, base_dst)
                mm[snap_off + 72:snap_off + 76] = struct.pack("<I", req_id)
                mm[snap_off + 76:snap_off + 80] = struct.pack("<i", result)
                seq += 1
                mm[snap_off + 16:snap_off + 20] = struct.pack("<I", seq)
                last_ack = req_id
            time.sleep(0.002)

    t_clk = threading.Thread(target=clock_responder, daemon=True)
    t_clk.start()

    deadline = time.monotonic() + 30.0
    oracle = None
    last_stage = 0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _, err_b = proc.communicate()
            print(f"[{mode_name}] QEMU exited early rc={proc.returncode}\n{err_b.decode(errors='replace')}")
            break
        raw = mm[res_off:res_off + 272]
        if raw[0:4] == b"SK3!":
            ver, stage, all_passed = struct.unpack_from("<III", raw, 4)
            done = struct.unpack_from("<I", raw, 232)[0]
            if stage != last_stage:
                print(f"[{mode_name}] oracle reached stage {stage}")
                last_stage = stage
            if done in (1, 2):
                time.sleep(0.4)
                oracle = mm[res_off:res_off + 272]
                break
        time.sleep(0.05)

    stop_evt.set()
    t_clk.join(timeout=1.0)
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    sent = mm[res_off + 0x1000:res_off + 0x1020]
    host_magic = sent[0:4]
    host_undist, cpu1_entered, cpu2_ready, cpu0_apic, cpu1_apic, cpu2_apic = struct.unpack_from("<IIIIII", sent, 4)

    rst_off = manifest.get("reset_mailbox_phys")
    skrs_raw = mm[rst_off:rst_off + 32] if rst_off else b"\x00" * 32

    mm.close()
    os.close(ram_fd)
    try:
        os.unlink(ram_path)
    except OSError:
        pass

    qlog = open(qlog_path, "r", errors="replace").read() if os.path.exists(qlog_path) else ""
    triple_fault = "triple fault" in qlog.lower()

    print(f"[{mode_name}] Host sentinel: magic={host_magic!r} undisturbed={host_undist} cpu1_entered={cpu1_entered} cpu2_x2apic_ready={cpu2_ready}")
    print(f"[{mode_name}] Entry IA32_APIC_BASE lo: cpu0={cpu0_apic:#x} cpu1={cpu1_apic:#x} cpu2={cpu2_apic:#x}")
    print(f"[{mode_name}] Clock responder: GET={get_acks} SET={set_acks} triple_fault={triple_fault}")

    if oracle is None:
        print(f"[FAIL:{mode_name}] Timeout waiting for Stage 3 oracle (last_stage={last_stage})")
        print(qlog[-2500:])
        sys.exit(1)

    ver, stage, all_passed = struct.unpack_from("<III", oracle, 4)
    mp_cpus, mp_en, bsp_apic, ap_apic, ap_st = struct.unpack_from("<QQQQQ", oracle, 16)
    rsdp_addr, rsdp_sig = struct.unpack_from("<QQ", oracle, 56)
    pre_gt, pre_var, io_rd = struct.unpack_from("<QQQ", oracle, 72)
    mmap_flags, rt_cnt = struct.unpack_from("<II", oracle, 96)
    ebs_st, sv_st, unmapped_pages = struct.unpack_from("<QQQ", oracle, 104)
    pgt1, pst, pgt2 = struct.unpack_from("<QQQ", oracle, 128)
    pt1_yr, pt2_yr, pt2_mo, pt2_dy, pt2_hr, pt2_mn = struct.unpack_from("<HHBBBB", oracle, 152)
    pg_pre, pg_pre_val, pg_new_val, ps_new, pg_new = struct.unpack_from("<QIIQQ", oracle, 160)
    done, _, fvec, ferr, frip, fcr2 = struct.unpack_from("<IIQQQQ", oracle, 232)

    print(f"=== Stage 3 Oracle Report ({mode_name}) ===")
    print(f"  StageReached         : {stage}, AllPassed={all_passed}, Done={done}")
    print(f"  MP Services          : cpus={mp_cpus}/{mp_en}, StartupThisAP={ap_st:#x}")
    print(f"  UEFI IA32_APIC_BASE  : BSP(CPU1)={bsp_apic:#x} AP(CPU2)={ap_apic:#x}")
    print(f"  ACPI 2.0 RSDP        : addr={rsdp_addr:#x} sig={rsdp_sig:#018x}")
    print(f"  Pre-EBS              : GetTime={pre_gt:#x} Var={pre_var:#x} CpuIo2(0x21)={io_rd:#x}")
    print(f"  GetMemoryMap         : ok_flags={mmap_flags:#x} (want 0x7) runtime_descs={rt_cnt}")
    print(f"  ExitBootServices     : status={ebs_st:#x}")
    print(f"  SetVirtualAddressMap : status={sv_st:#x}, unmapped_runtime_4k_pages={unmapped_pages}")
    print(f"  Post-EBS Virt Time   : GetTime1={pgt1:#x} (yr={pt1_yr}) -> SetTime={pst:#x} -> GetTime2={pgt2:#x} ({pt2_yr:04d}-{pt2_mo:02d}-{pt2_dy:02d} {pt2_hr:02d}:{pt2_mn:02d})")
    print(f"  Post-EBS Virt Var    : PreVar={pg_pre:#x} ({pg_pre_val:#010x}) NewSet={ps_new:#x} NewGet={pg_new:#x} ({pg_new_val:#010x})")
    skrs_magic = skrs_raw[0:4]
    skrs_ver, skrs_flags, skrs_epoch, skrs_reason, skrs_req, skrs_pub, skrs_host = struct.unpack_from("<HHQIIII", skrs_raw, 4)
    print(f"  Post-EBS SKRS Mbox   : magic={skrs_magic!r} ver={skrs_ver} epoch={skrs_epoch} reason={skrs_reason} req={skrs_req} pub={skrs_pub} host_state={skrs_host}")
    if done == 2:
        print(f"  [CPU FAULT TRAPPED]  : vec={fvec} err={ferr:#x} rip={frip:#x} cr2={fcr2:#x}")
        sys.exit(1)

    ok = (
        all_passed == 1
        and done == 1
        and not triple_fault
        and host_magic == b"HOST"
        and host_undist == 1
        and cpu1_entered == 1
        and get_acks >= 3
        and set_acks >= 1
        and unmapped_pages >= 2
        and skrs_magic == b"SKRS"
        and skrs_ver == 1
        and skrs_flags == 0
        and skrs_epoch == epoch
        and skrs_reason == 3
        and skrs_req == 1
        and skrs_pub == 1
        and skrs_host == 0
    )
    if expect_x2apic:
        x2_ok = (
            cpu2_ready == 1
            and (cpu0_apic & 0xC00) == 0xC00
            and (cpu1_apic & 0xC00) == 0xC00
            and (cpu2_apic & 0xC00) == 0xC00
            and (bsp_apic & 0xC00) == 0xC00
            and (ap_apic & 0xC00) == 0xC00
        )
        print(f"  x2APIC End-to-End    : {'PASS' if x2_ok else 'FAIL'} (CPU0/1/2 entry + UEFI BSP/AP EXTD=1)")
        ok = ok and x2_ok

    if not ok:
        print(f"[FAIL:{mode_name}] Stage 3 assertions failed!")
        sys.exit(1)
    print(f"[PASS:{mode_name}] ALL Stage 3 assertions GREEN!")

run_pass("xapic", "/work/build/shim64_xapic.elf", expect_x2apic=False)
run_pass("x2apic", "/work/build/shim64_x2apic.elf", expect_x2apic=True)
print("\n[PASS] Stage 3A (x2APIC) + Stage 3B (Post-EBS Virtual Runtime Torture) SUCCEEDED!")
PY
