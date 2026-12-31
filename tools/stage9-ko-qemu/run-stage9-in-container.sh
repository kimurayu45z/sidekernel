#!/usr/bin/env bash
# Stage 9 Container Worker: Compiles `sidekernel.ko` + `sk_ioctl_smoke`, builds a minimal
# BusyBox initramfs, and boots disposable Debian Linux `6.12.123+deb13-amd64` in QEMU Q35 TCG
# (`--network=none`, zero `/dev/kvm`, zero host kernel mutation).
set -euo pipefail

KDIR="$(echo /lib/modules/*-amd64/build | awk '{print $1}')"
VMLINUZ="$(echo /boot/vmlinuz-*-amd64 | awk '{print $1}')"
if [[ ! -d "${KDIR}" || ! -f "${VMLINUZ}" ]]; then
  echo "ERROR: missing matching Linux headers (${KDIR}) or vmlinuz (${VMLINUZ})" >&2
  exit 1
fi

echo "================ [Stage 9 Build] KDIR=${KDIR}, VMLINUZ=${VMLINUZ} ================"
rm -rf /tmp/s9_ksrc /tmp/s9_initrd
cp -a /inputs/kernel /tmp/s9_ksrc
make -C "${KDIR}" M=/tmp/s9_ksrc KCFLAGS="-Wall -Werror" modules

gcc -static -O2 -Wall -Wextra -Werror \
  -I/inputs/kernel/include/uapi \
  /inputs/stage9/sk_ioctl_smoke.c \
  -o /tmp/sk_ioctl_smoke

# Build minimal BusyBox initramfs containing sidekernel.ko, sk_ioctl_smoke, and Rust-generated KSTG
mkdir -p /tmp/s9_initrd/{bin,dev,proc,sys,lib/modules,work}
cp /bin/busybox /tmp/s9_initrd/bin/busybox
for cmd in sh mount mkdir ls cat grep dmesg insmod rmmod lsmod poweroff sleep echo head; do
  ln -s busybox "/tmp/s9_initrd/bin/${cmd}"
done
cp /tmp/s9_ksrc/sidekernel.ko /tmp/s9_initrd/lib/modules/sidekernel.ko
cp /tmp/sk_ioctl_smoke /tmp/s9_initrd/bin/sk_ioctl_smoke
cp /work_shared/stage9.kstg /tmp/s9_initrd/work/stage9.kstg

cat > /tmp/s9_initrd/init <<'INIT'
#!/bin/sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "=== STAGE9_VM_START ==="
uname -a
echo "=== /proc/iomem (reserved memmap slices) ==="
grep -E "00010000|00800000|40000000" /proc/iomem || true

echo ""
echo "=== [Phase 1/2] insmod sidekernel.ko dry_run=1 ==="
insmod /lib/modules/sidekernel.ko \
  ram_pools="0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x4000000:0" \
  dry_run=1
/bin/sk_ioctl_smoke dry_run /work/stage9.kstg
rmmod sidekernel
echo "[PASS] Phase 1: rmmod sidekernel (dry_run=1) succeeded cleanly"

echo ""
echo "=== [Phase 2/2] insmod sidekernel.ko dry_run=0 (LIVE memmap + iomem + remove_cpu + SIPI + add_cpu) ==="
insmod /lib/modules/sidekernel.ko \
  ram_pools="0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x4000000:0,3:0x10000000:0x100000:0" \
  dry_run=0
/bin/sk_ioctl_smoke live_mem_cpu /work/stage9.kstg
rmmod sidekernel
echo "[PASS] Phase 2: rmmod sidekernel (dry_run=0) succeeded cleanly"

echo ""
echo "=== Kernel dmesg (sidekernel entries & fault audit) ==="
dmesg | grep -iE "sidekernel|DMAR|IOMMU|BUG:|WARNING: CPU:|Oops:|Call Trace" || true
if dmesg | grep -qE "BUG:|WARNING: CPU:|Oops:|Call Trace|general protection fault|kernel NULL pointer"; then
  echo "STAGE9_DMESG_FAULTS=1"
  poweroff -f
  exit 1
fi
echo "STAGE9_DMESG_FAULTS=0"
echo "STAGE9_ALL_PASS=1"
poweroff -f
INIT
chmod +x /tmp/s9_initrd/init

(cd /tmp/s9_initrd && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > /tmp/s9_initrd.cpio.gz)

echo "================ [Stage 9 Boot] Disposable Debian Linux 6.12 QEMU Q35 TCG (-smp 3) ================"
LOG="/work_shared/stage9_console.log"
rm -f "${LOG}"

# Boot with Intel VT-d (`intel-iommu,intremap=off`), PCIe `edu` endpoint on Root Port `00:02.0` -> Bus 1,
# `x2apic=on`, and exact `memmap=` reservations matching Stage 8B!
timeout 90 qemu-system-x86_64 \
  -machine q35,accel=tcg,kernel-irqchip=split \
  -device intel-iommu,intremap=off \
  -device pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2 \
  -device edu,bus=rp0 \
  -cpu max,vendor=GenuineIntel,family=6,model=142,stepping=9,-hypervisor,x2apic=on,arat=on \
  -smp 3 -m 2G -nographic -nic none -vga none -no-reboot \
  -kernel "${VMLINUZ}" \
  -initrd /tmp/s9_initrd.cpio.gz \
  -append "console=ttyS0,115200 rdinit=/init panic=-1 nokaslr iomem=relaxed intel_iommu=on iommu=pt intremap=off memmap=256K\$0x00010000 memmap=8M\$0x00800000 memmap=64M\$0x40000000" \
  | tee "${LOG}"

tr -d '\r' < "${LOG}" | grep -q "^STAGE9_DMESG_FAULTS=0$"
tr -d '\r' < "${LOG}" | grep -q "^STAGE9_ALL_PASS=1$"
echo ""
echo "[ALL PASS] Stage 9 Disposable QEMU Linux 6.12 Live sidekernel.ko Verification Complete!"
