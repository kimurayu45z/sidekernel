#!/usr/bin/env bash
# Stage 11 Container Worker (runs inside `sidekernel-stage9-ko:trixie`, `--network=none`).
# Compiles ONLY `kernel/sidekernel.ko` (ZERO C launcher!) and boots LIVE Debian Linux 6.12 on
# Host CPU 0 executing the production static-musl Rust `stage11_rust_live_runner` binary!
set -euo pipefail

KDIR="$(echo /lib/modules/*-amd64/build | awk '{print $1}')"
VMLINUZ="$(echo /boot/vmlinuz-*-amd64 | awk '{print $1}')"
if [[ ! -d "${KDIR}" || ! -f "${VMLINUZ}" ]]; then
  echo "ERROR: missing matching Linux headers (${KDIR}) or vmlinuz (${VMLINUZ})" >&2
  exit 1
fi

echo "================ [Stage 11 Build] KDIR=${KDIR}, VMLINUZ=${VMLINUZ} ================"
rm -rf /tmp/s11_ksrc /tmp/s11_initrd
cp -a /inputs/kernel /tmp/s11_ksrc
make -C "${KDIR}" M=/tmp/s11_ksrc KCFLAGS="-Wall -Werror" modules

mkdir -p /tmp/s11_initrd/{bin,dev,proc,sys,lib/modules,work/fw,work/state}
cp /bin/busybox /tmp/s11_initrd/bin/busybox
for cmd in sh mount mkdir ls cat grep dmesg insmod rmmod poweroff sleep echo; do
  ln -s busybox "/tmp/s11_initrd/bin/${cmd}"
done
cp /tmp/s11_ksrc/sidekernel.ko /tmp/s11_initrd/lib/modules/sidekernel.ko
cp /work_shared/stage11_rust_live_runner /tmp/s11_initrd/bin/stage11_rust_live_runner
chmod +x /tmp/s11_initrd/bin/stage11_rust_live_runner
cp /work_shared/SideKernelPayload.elf /tmp/s11_initrd/work/fw/SideKernelPayload.elf
cp /work_shared/edk2.lock /tmp/s11_initrd/work/fw/edk2.lock
cp /work_shared/nvram_seed_256k.bin /tmp/s11_initrd/work/nvram_seed_256k.bin

cat > /tmp/s11_initrd/init <<'INIT'
#!/bin/sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "=== STAGE11_VM_START ==="
uname -a

insmod /lib/modules/sidekernel.ko \
  ram_pools="0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x1e000000:0,3:0x5f000000:0x80000:2,4:0x5f100000:0x2000:4,5:0x5f102000:0x3000:5,6:0x5f140000:0x44000:5,7:0x5f190000:0x1000:6,8:0x5f200000:0x2000:0" \
  dry_run=0

/bin/stage11_rust_live_runner /work/fw /work/state /work/nvram_seed_256k.bin

rmmod sidekernel
echo "[PASS] Stage11: rmmod sidekernel succeeded cleanly"

echo ""
echo "=== Kernel dmesg (sidekernel + DMAR + fault audit) ==="
dmesg | grep -iE "sidekernel|DMAR|IOMMU|smpboot|BUG:|WARNING: CPU:|Oops:|Call Trace" || true
if dmesg | grep -qE "BUG:|WARNING: CPU:|Oops:|Call Trace|general protection fault|kernel NULL pointer"; then
  echo "STAGE11_DMESG_FAULTS=1"
  poweroff -f
  exit 1
fi
echo "STAGE11_DMESG_FAULTS=0"
echo "STAGE11_ALL_PASS=1"
poweroff -f
INIT
chmod +x /tmp/s11_initrd/init

(cd /tmp/s11_initrd && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > /tmp/s11_initrd.cpio.gz)

echo "================ [Stage 11 Boot] Live Debian Linux 6.12 (CPU 0, Rust Runner) + SideKernelPayload.elf (CPUs 1-2) ================"
LOG="/work_shared/stage11_console.log"
rm -f "${LOG}"

timeout 120 qemu-system-x86_64 \
  -machine q35,accel=tcg,kernel-irqchip=split \
  -device intel-iommu,intremap=off \
  -device pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2 \
  -drive if=none,id=esp,format=raw,file=/work_shared/build/stage10_nvme.img \
  -device nvme,drive=esp,serial=SK11NVME,bus=rp0 \
  -cpu max,vendor=GenuineIntel,family=6,model=142,stepping=9,-hypervisor,x2apic=on,arat=on \
  -smp 3 -m 2G -nographic -nic none -vga none -no-reboot \
  -kernel "${VMLINUZ}" \
  -initrd /tmp/s11_initrd.cpio.gz \
  -append "console=ttyS0,115200 rdinit=/init panic=-1 nokaslr iomem=relaxed intel_iommu=on iommu=pt intremap=off memmap=256K\$0x00010000 memmap=8M\$0x00800000 memmap=512M\$0x40000000" \
  | tee "${LOG}"

tr -d '\r' < "${LOG}" | grep -q "^STAGE11_DMESG_FAULTS=0$"
tr -d '\r' < "${LOG}" | grep -q "^STAGE11_ALL_PASS=1$"
echo ""
echo "[ALL PASS] Stage 11 Production Rust Live Two-Kernel Execution (LinuxDeviceKernelSession + MappedDevMemSharedMemory + PartitionControlPlane + ProfileNvramStore) Complete!"
