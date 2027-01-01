#!/usr/bin/env bash
# Stage 12B Kernel + Initramfs Builder (runs inside `sidekernel-stage9-ko:trixie`, `--network=none`).
# Compiles `kernel/sidekernel.ko` against Debian Linux 6.12.123+deb13-amd64, exports `vmlinuz`,
# and packages an initramfs carrying the REAL static-musl `sidekerneld` + `SideKernelPayload.elf`.
set -euo pipefail

DURATION_SECS="${1:-120}"
KDIR="$(echo /lib/modules/*-amd64/build | awk '{print $1}')"
VMLINUZ="$(echo /boot/vmlinuz-*-amd64 | awk '{print $1}')"
if [[ ! -d "${KDIR}" || ! -f "${VMLINUZ}" ]]; then
  echo "ERROR: missing matching Linux headers (${KDIR}) or vmlinuz (${VMLINUZ})" >&2
  exit 1
fi

echo "================ [Stage 12B Build] KDIR=${KDIR}, VMLINUZ=${VMLINUZ}, DURATION=${DURATION_SECS}s ================"
rm -rf /tmp/s12b_ksrc /tmp/s12b_initrd
cp -a /inputs/kernel /tmp/s12b_ksrc
make -C "${KDIR}" M=/tmp/s12b_ksrc KCFLAGS="-Wall -Werror" modules

mkdir -p /tmp/s12b_initrd/{bin,dev,proc,sys,lib/modules,work/fw,work/state}
cp /bin/busybox /tmp/s12b_initrd/bin/busybox
for cmd in sh mount mkdir ls cat grep dmesg insmod rmmod poweroff sleep echo readlink basename; do
  ln -s busybox "/tmp/s12b_initrd/bin/${cmd}"
done
cp /tmp/s12b_ksrc/sidekernel.ko /tmp/s12b_initrd/lib/modules/sidekernel.ko
cp /work_shared/sidekerneld /tmp/s12b_initrd/bin/sidekerneld
chmod +x /tmp/s12b_initrd/bin/sidekerneld
cp /work_shared/SideKernelPayload.elf /tmp/s12b_initrd/work/fw/SideKernelPayload.elf
cp /work_shared/edk2.lock /tmp/s12b_initrd/work/fw/edk2.lock
cp /work_shared/nvram_win11_256k.bin /tmp/s12b_initrd/work/nvram_win11_256k.bin

cat > /tmp/s12b_initrd/work/win11_profile.toml <<'PROF'
id = "stage12b-live-win11"
name = "Windows 11 (Live Two-Kernel)"
detected_os = "Windows"
autostart = false

[boot_source.ExistingDisk]
disk_path = "/dev/nvme0n1"
read_only_probe = true

[resources]
cpu_count = 2
memory_mib = 3048
gpu_pci_address = "0000:02:00.0"
secure_boot = true
tpm2_enabled = true

[display]
mode = "Direct"
width = 1024
height = 768
refresh_rate_hz = 60
clipboard_sharing = false

[audio]
output_enabled = false
microphone_enabled = false
PROF

cat > /tmp/s12b_initrd/init <<INIT
#!/bin/sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "=== STAGE12B_VM_START ==="
uname -a

# 1. Unbind built-in host Linux drivers from partition-assigned TPM2 CRB & PCIe endpoints
#    so Host Linux 6.12 CPU 0 never contends with the second OS!
for drv in /sys/bus/acpi/drivers/tpm_crb /sys/bus/platform/drivers/tpm_crb; do
  if [ -d "\${drv}" ]; then
    for dev in "\${drv}"/MSFT0101:*; do
      if [ -e "\${dev}" ]; then
        b="\$(basename "\${dev}")"
        echo "[Stage12B] Unbinding host tpm_crb device \${b}"
        echo "\${b}" > "\${drv}/unbind" || true
      fi
    done
  fi
done

for bdf in 0000:01:00.0 0000:02:00.0 0000:03:00.0; do
  if [ -L "/sys/bus/pci/devices/\${bdf}/driver" ]; then
    drv="\$(basename "\$(readlink "/sys/bus/pci/devices/\${bdf}/driver")")"
    echo "[Stage12B] Unbinding host driver \${drv} from \${bdf}"
    echo "\${bdf}" > "/sys/bus/pci/devices/\${bdf}/driver/unbind" || true
  fi
  cls="\$(cat "/sys/bus/pci/devices/\${bdf}/class" 2>/dev/null || echo unknown)"
  grp="\$(basename "\$(readlink "/sys/bus/pci/devices/\${bdf}/iommu_group")" 2>/dev/null || echo none)"
  echo "[Stage12B PCI] \${bdf} class=\${cls} iommu_group=\${grp}"
done

# 2. Load sidekernel.ko (dry_run=0) with 3.0 GiB total Win11 UsableRam (8M < 16M + 480M < 4G + 2560M >= 4G)
insmod /lib/modules/sidekernel.ko \\
  ram_pools="0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x1e000000:0,3:0x100000000:0xa0000000:0,4:0x5f000000:0x80000:2,5:0x5f100000:0x2000:4,6:0x5f102000:0x3000:5,7:0x5f140000:0x44000:5,8:0x5f190000:0x1000:6" \\
  dry_run=0

# 3. Launch REAL production sidekerneld -> boots unmodified Windows 11 Build 26300.9457
#    concurrently on CPUs 1-2 + VT-d NVMe/bochs-display/xHCI + TPM2 CRB while Linux 6.12
#    runs live on Host CPU 0!
echo "=== STAGE12B_LAUNCHING_WIN11 ==="
/bin/sidekerneld \\
  --backend native \\
  --allow-live-hardware \\
  --firmware-dir /work/fw \\
  --state-dir /work/state \\
  --nvram-seed /work/nvram_win11_256k.bin \\
  --pci 0000:01:00.0 \\
  --pci 0000:02:00.0 \\
  --pci 0000:03:00.0 \\
  --run-profile /work/win11_profile.toml \\
  --timeout-secs ${DURATION_SECS} \\
  --stop-on-timeout-ok

echo "[PASS] Stage12B: sidekerneld cleanly stopped Windows 11 and reclaimed hardware!"

ONLINE="\$(cat /sys/devices/system/cpu/online)"
echo "[Stage12B] Host CPU online after Windows 11 reclamation: \${ONLINE}"
[ "\${ONLINE}" = "0-2" ]
[ -f "/work/state/profiles/stage12b-live-win11/nvram_256k.bin" ]
echo "[PASS] Stage12B: Verified Host CPUs online=\${ONLINE} and persisted Win11 nvram_256k.bin"

rmmod sidekernel
echo "[PASS] Stage12B: rmmod sidekernel succeeded cleanly"

echo ""
echo "=== Kernel dmesg (sidekernel + DMAR + fault audit) ==="
dmesg | grep -iE "sidekernel|DMAR|IOMMU|smpboot|BUG:|WARNING: CPU:|Oops:|Call Trace" || true
if dmesg | grep -qE "BUG:|WARNING: CPU:|Oops:|Call Trace|general protection fault|kernel NULL pointer"; then
  echo "STAGE12B_DMESG_FAULTS=1"
  poweroff -f
  exit 1
fi
echo "STAGE12B_DMESG_FAULTS=0"
echo "STAGE12B_ALL_PASS=1"
poweroff -f
INIT
chmod +x /tmp/s12b_initrd/init

cp "${VMLINUZ}" /work_shared/build/vmlinuz-6.12
(cd /tmp/s12b_initrd && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > /work_shared/build/s12b_initrd.cpio.gz)
ls -lh /work_shared/build/vmlinuz-6.12 /work_shared/build/s12b_initrd.cpio.gz
