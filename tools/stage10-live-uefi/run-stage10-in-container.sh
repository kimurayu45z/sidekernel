#!/usr/bin/env bash
# Stage 10 Container Worker (runs inside `sidekernel-stage9-ko:trixie`, `--network=none`).
# Compiles `kernel/sidekernel.ko` + `sk_stage10_launcher`, builds initramfs carrying the
# Rust-bundled `SideKernelPayload.elf` KSTG v1 image, and boots LIVE Debian Linux 6.12 on
# Host CPU 0 to launch `SideKernelPayload.elf` -> Signed UEFI Guest on CPUs 1 & 2 + VT-d NVMe!
set -euo pipefail

KDIR="$(echo /lib/modules/*-amd64/build | awk '{print $1}')"
VMLINUZ="$(echo /boot/vmlinuz-*-amd64 | awk '{print $1}')"
if [[ ! -d "${KDIR}" || ! -f "${VMLINUZ}" ]]; then
  echo "ERROR: missing matching Linux headers (${KDIR}) or vmlinuz (${VMLINUZ})" >&2
  exit 1
fi

echo "================ [Stage 10 Build] KDIR=${KDIR}, VMLINUZ=${VMLINUZ} ================"
rm -rf /tmp/s10_ksrc /tmp/s10_initrd
cp -a /inputs/kernel /tmp/s10_ksrc
make -C "${KDIR}" M=/tmp/s10_ksrc KCFLAGS="-Wall -Werror" modules

gcc -static -O2 -Wall -Wextra -Werror \
  -I/inputs/kernel/include/uapi \
  /inputs/stage10/sk_stage10_launcher.c \
  -o /tmp/sk_stage10_launcher

mkdir -p /tmp/s10_initrd/{bin,dev,proc,sys,lib/modules,work}
cp /bin/busybox /tmp/s10_initrd/bin/busybox
for cmd in sh mount mkdir ls cat grep dmesg insmod rmmod poweroff sleep echo; do
  ln -s busybox "/tmp/s10_initrd/bin/${cmd}"
done
cp /tmp/s10_ksrc/sidekernel.ko /tmp/s10_initrd/lib/modules/sidekernel.ko
cp /tmp/sk_stage10_launcher /tmp/s10_initrd/bin/sk_stage10_launcher
cp /work_shared/stage10_uefi.kstg /tmp/s10_initrd/work/stage10_uefi.kstg

cat > /tmp/s10_initrd/init <<'INIT'
#!/bin/sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "=== STAGE10_VM_START ==="
uname -a

insmod /lib/modules/sidekernel.ko \
  ram_pools="0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x1e000000:0,3:0x5f000000:0x80000:2,4:0x5f100000:0x2000:4,5:0x5f102000:0x3000:5,6:0x5f140000:0x44000:5,7:0x5f190000:0x1000:6,8:0x5f200000:0x2000:0" \
  dry_run=0

/bin/sk_stage10_launcher /work/stage10_uefi.kstg

rmmod sidekernel
echo "[PASS] Stage10: rmmod sidekernel succeeded cleanly"

echo ""
echo "=== Kernel dmesg (sidekernel + DMAR + fault audit) ==="
dmesg | grep -iE "sidekernel|DMAR|IOMMU|smpboot|BUG:|WARNING: CPU:|Oops:|Call Trace" || true
if dmesg | grep -qE "BUG:|WARNING: CPU:|Oops:|Call Trace|general protection fault|kernel NULL pointer"; then
  echo "STAGE10_DMESG_FAULTS=1"
  poweroff -f
  exit 1
fi
echo "STAGE10_DMESG_FAULTS=0"
echo "STAGE10_ALL_PASS=1"
poweroff -f
INIT
chmod +x /tmp/s10_initrd/init

(cd /tmp/s10_initrd && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > /tmp/s10_initrd.cpio.gz)

echo "================ [Stage 10 Boot] Live Debian Linux 6.12 (CPU 0) + SideKernelPayload.elf (CPUs 1-2) ================"
LOG="/work_shared/stage10_console.log"
rm -f "${LOG}"

timeout 120 qemu-system-x86_64 \
  -machine q35,accel=tcg,kernel-irqchip=split \
  -device intel-iommu,intremap=off \
  -device pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2 \
  -drive if=none,id=esp,format=raw,file=/work_shared/build/stage10_nvme.img \
  -device nvme,drive=esp,serial=SK10NVME,bus=rp0 \
  -cpu max,vendor=GenuineIntel,family=6,model=142,stepping=9,-hypervisor,x2apic=on,arat=on \
  -smp 3 -m 2G -nographic -nic none -vga none -no-reboot \
  -kernel "${VMLINUZ}" \
  -initrd /tmp/s10_initrd.cpio.gz \
  -append "console=ttyS0,115200 rdinit=/init panic=-1 nokaslr iomem=relaxed intel_iommu=on iommu=pt intremap=off memmap=256K\$0x00010000 memmap=8M\$0x00800000 memmap=512M\$0x40000000" \
  | tee "${LOG}"

tr -d '\r' < "${LOG}" | grep -q "^STAGE10_DMESG_FAULTS=0$"
tr -d '\r' < "${LOG}" | grep -q "^STAGE10_ALL_PASS=1$"
echo ""
echo "[ALL PASS] Stage 10 Live Two-Kernel Execution (Debian Linux 6.12 + sidekernel.ko + SideKernelPayload.elf + VT-d NVMe + SecureBoot=1 + MP=2 + SKCK + SKRS + SKNV) Complete!"
