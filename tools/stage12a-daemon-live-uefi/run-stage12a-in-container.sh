#!/usr/bin/env bash
# Stage 12A Container Worker (runs inside `sidekernel-stage9-ko:trixie`, `--network=none`).
# Compiles ONLY `kernel/sidekernel.ko` and boots LIVE Debian Linux 6.12 on Host CPU 0 executing
# the REAL production static-musl `sidekerneld` daemon binary (ZERO custom C/Rust test harness)!
set -euo pipefail

KDIR="$(echo /lib/modules/*-amd64/build | awk '{print $1}')"
VMLINUZ="$(echo /boot/vmlinuz-*-amd64 | awk '{print $1}')"
if [[ ! -d "${KDIR}" || ! -f "${VMLINUZ}" ]]; then
  echo "ERROR: missing matching Linux headers (${KDIR}) or vmlinuz (${VMLINUZ})" >&2
  exit 1
fi

SLOT_ADDR="${STAGE12A_SLOT_ADDR:-0x40000000}"
case "${SLOT_ADDR}" in
  0x40000000)
    MEMMAP_FW="memmap=512M\$0x40000000"
    RAM_POOLS="0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x1e000000:0,3:0x5f000000:0x80000:2,4:0x5f100000:0x2000:4,5:0x5f102000:0x3000:5,6:0x5f140000:0x44000:5,7:0x5f190000:0x1000:6,8:0x5f200000:0x2000:0"
    ;;
  0x20000000)
    MEMMAP_FW="memmap=512M\$0x20000000"
    RAM_POOLS="0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x20000000:0x1e000000:0,3:0x3f000000:0x80000:2,4:0x3f100000:0x2000:4,5:0x3f102000:0x3000:5,6:0x3f140000:0x44000:5,7:0x3f190000:0x1000:6,8:0x3f200000:0x2000:0"
    ;;
  0x10000000)
    MEMMAP_FW="memmap=256M\$0x10000000"
    RAM_POOLS="0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x10000000:0x0f000000:0,3:0x1f000000:0x80000:2,4:0x1f100000:0x2000:4,5:0x1f102000:0x3000:5,6:0x1f140000:0x44000:5,7:0x1f190000:0x1000:6,8:0x1f200000:0x2000:0"
    ;;
  *)
    echo "ERROR: unsupported STAGE12A_SLOT_ADDR=${SLOT_ADDR} (expected 0x40000000, 0x20000000, or 0x10000000)" >&2
    exit 1
    ;;
esac

echo "================ [Stage 12A Build] KDIR=${KDIR}, VMLINUZ=${VMLINUZ}, SLOT=${SLOT_ADDR} ================"
rm -rf /tmp/s12a_ksrc /tmp/s12a_initrd
cp -a /inputs/kernel /tmp/s12a_ksrc
make -C "${KDIR}" M=/tmp/s12a_ksrc KCFLAGS="-Wall -Werror" modules

mkdir -p /tmp/s12a_initrd/{bin,dev,proc,sys,lib/modules,work/fw,work/state}
cp /bin/busybox /tmp/s12a_initrd/bin/busybox
for cmd in sh mount mkdir ls cat grep dmesg insmod rmmod poweroff sleep echo strings od; do
  ln -s busybox "/tmp/s12a_initrd/bin/${cmd}"
done
cp /tmp/s12a_ksrc/sidekernel.ko /tmp/s12a_initrd/lib/modules/sidekernel.ko
cp /work_shared/sidekerneld /tmp/s12a_initrd/bin/sidekerneld
chmod +x /tmp/s12a_initrd/bin/sidekerneld
cp /work_shared/fw/* /tmp/s12a_initrd/work/fw/
cp /work_shared/nvram_seed_256k.bin /tmp/s12a_initrd/work/nvram_seed_256k.bin

cat > /tmp/s12a_initrd/work/profile.toml <<'PROF'
id = "stage12a-daemon-uefi"
name = "Stage 12A Signed UEFI Guest"
detected_os = "Unknown"
autostart = false

[boot_source.ExistingDisk]
disk_path = "/dev/nvme0n1"
read_only_probe = true

[resources]
cpu_count = 2
memory_mib = 512
secure_boot = true
tpm2_enabled = false

[display]
mode = "Direct"
width = 1280
height = 720
refresh_rate_hz = 60
clipboard_sharing = false

[audio]
output_enabled = false
microphone_enabled = false
PROF

cat > /tmp/s12a_initrd/init <<INIT
#!/bin/sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "=== STAGE12A_VM_START (slot=${SLOT_ADDR}) ==="
uname -a
ls -la /work/fw

insmod /lib/modules/sidekernel.ko \
  ram_pools="${RAM_POOLS}" \
  dry_run=0
INIT
cat >> /tmp/s12a_initrd/init <<'INIT'

# 1. Verify opt-in safety gate: sidekerneld WITHOUT --allow-live-hardware MUST refuse cleanly!
if /bin/sidekerneld \
  --backend native \
  --firmware-dir /work/fw \
  --state-dir /work/state \
  --nvram-seed /work/nvram_seed_256k.bin \
  --pci 0000:01:00.0 \
  --run-profile /work/profile.toml; then
  echo "[FAIL] sidekerneld unexpectedly ran live hardware without --allow-live-hardware!"
  poweroff -f
  exit 1
fi
echo "[PASS] Stage12A 1/4: sidekerneld refused live hardware without --allow-live-hardware"

# 2. Launch REAL production sidekerneld with dynamic sysfs/ram_pools discovery!
/bin/sidekerneld \
  --backend native \
  --allow-live-hardware \
  --firmware-dir /work/fw \
  --state-dir /work/state \
  --nvram-seed /work/nvram_seed_256k.bin \
  --clock-unix-secs 1798720496 \
  --pci 0000:01:00.0 \
  --run-profile /work/profile.toml \
  --timeout-secs 35
echo "[PASS] Stage12A 2/4: sidekerneld dynamically discovered sysfs/ram_pools, ran live two-kernel UEFI guest, and reclaimed cleanly"

# 3. Verify CPUs 1-2 back online & atomically persisted NVRAM contains guest-written SK10_LIVE_OK!
ONLINE="$(cat /sys/devices/system/cpu/online)"
echo "[Stage12A] Host CPU online after sidekerneld exit: ${ONLINE}"
[ "${ONLINE}" = "0-2" ]
NVRAM_OUT="/work/state/profiles/stage12a-daemon-uefi/nvram_256k.bin"
[ -f "${NVRAM_OUT}" ]
strings "${NVRAM_OUT}" | grep -q "SK10_LIVE_OK"
echo "[PASS] Stage12A 3/4: Verified online=${ONLINE} and persisted ${NVRAM_OUT} contains SK10_LIVE_OK"

# 4. Unload kernel module cleanly and audit dmesg for zero faults.
rmmod sidekernel
echo "[PASS] Stage12A 4/4: rmmod sidekernel succeeded cleanly"

echo ""
echo "=== Kernel dmesg (sidekernel + DMAR + fault audit) ==="
dmesg | grep -iE "sidekernel|DMAR|IOMMU|smpboot|BUG:|WARNING: CPU:|Oops:|Call Trace" || true
if dmesg | grep -qE "BUG:|WARNING: CPU:|Oops:|Call Trace|general protection fault|kernel NULL pointer"; then
  echo "STAGE12A_DMESG_FAULTS=1"
  poweroff -f
  exit 1
fi
echo "STAGE12A_DMESG_FAULTS=0"
echo "STAGE12A_ALL_PASS=1"
poweroff -f
INIT
chmod +x /tmp/s12a_initrd/init

(cd /tmp/s12a_initrd && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > /tmp/s12a_initrd.cpio.gz)

echo "================ [Stage 12A Boot] Live Debian Linux 6.12 + sidekernel.ko + REAL sidekerneld ================"
LOG="/work_shared/stage12a_console.log"
rm -f "${LOG}"

timeout 120 qemu-system-x86_64 \
  -machine q35,accel=tcg,kernel-irqchip=split \
  -device intel-iommu,intremap=off \
  -device pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2 \
  -drive if=none,id=esp,format=raw,file=/work_shared/build/stage10_nvme.img \
  -device nvme,drive=esp,serial=SK12ANVM,bus=rp0 \
  -cpu max,vendor=GenuineIntel,family=6,model=142,stepping=9,-hypervisor,x2apic=on,arat=on \
  -smp 3 -m 2G -nographic -nic none -vga none -no-reboot \
  -kernel "${VMLINUZ}" \
  -initrd /tmp/s12a_initrd.cpio.gz \
  -append "console=ttyS0,115200 rdinit=/init panic=-1 nokaslr iomem=relaxed intel_iommu=on iommu=pt intremap=off memmap=256K\$0x00010000 memmap=8M\$0x00800000 ${MEMMAP_FW}" \
  | tee "${LOG}"

tr -d '\r' < "${LOG}" | grep -q "committed_nvram_vars=Some("
tr -d '\r' < "${LOG}" | grep -q "reset_reason=Some(Shutdown)"
tr -d '\r' < "${LOG}" | grep -q "^STAGE12A_DMESG_FAULTS=0$"
tr -d '\r' < "${LOG}" | grep -q "^STAGE12A_ALL_PASS=1$"
echo ""
echo "[ALL PASS] Stage 12A Production sidekerneld Live Two-Kernel Execution Complete!"
