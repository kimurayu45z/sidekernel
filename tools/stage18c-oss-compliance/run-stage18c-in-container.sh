#!/usr/bin/env bash
# Stage 18C Container Worker (runs inside `sidekernel-stage18c-audit:trixie`, `--network=none`).
# 1. Audits SideKernel's real emitted ACPI 6.4 tables via Intel ACPICA `iasl` (disassemble + recompile)
#    and SMBIOS 3.0 binary dump via `dmidecode`.
# 2. Compiles `sidekernel.ko` against Debian 6.12 headers (`-Wall -Werror`), packs a REAL SECOND
#    Debian Linux 6.12 UKI (`BOOTX64.EFI`) carrying `vmaware-static` + `dmidecode`, boots BOTH
#    kernels concurrently on one Q35 VT-d machine, runs `dmidecode` & OSS `VMAware` LIVE inside
#    the second OS, and shuts down cleanly via ACPI 6.4 `SystemMemory` `FADT.SLEEP_CONTROL_REG`
#    + `\_S5_` (`poweroff -f`, ZERO port `0xCF9` / legacy I/O!).
set -euo pipefail

KDIR="$(echo /lib/modules/*-amd64/build | awk '{print $1}')"
VMLINUZ="$(echo /boot/vmlinuz-*-amd64 | awk '{print $1}')"
EFI_STUB="/usr/lib/systemd/boot/efi/linuxx64.efi.stub"
if [[ ! -d "${KDIR}" || ! -f "${VMLINUZ}" || ! -f "${EFI_STUB}" ]]; then
  echo "ERROR: missing KDIR (${KDIR}), VMLINUZ (${VMLINUZ}), or EFI stub (${EFI_STUB})" >&2
  exit 1
fi

echo "================ [Part A] Official Intel ACPICA iasl & dmidecode Table Audit ================"
(
  cd /work_shared/tables
  iasl -d DSDT.dat >/dev/null
  iasl -tc -p /work_shared/tables/DSDT_check DSDT.dsl
  iasl -d FACP.dat WSMT.dat TPM2.dat APIC.dat MCFG.dat >/dev/null
  grep -q 'Name (_S5, Package (0x04)' DSDT.dsl
  grep -q 'C2 Latency : 0065' FACP.dsl
  grep -q 'C3 Latency : 03E9' FACP.dsl
  grep -q 'Reset Register Supported (V2) : 1' FACP.dsl
  grep -q 'Hardware Reduced (V5) : 1' FACP.dsl
  grep -q 'Space ID : 00 \[SystemMemory\]' FACP.dsl
  grep -q 'Protection Flags : 00000007' WSMT.dsl
  /usr/sbin/dmidecode --from-dump smbios3.dump | grep -q 'SMBIOS 3.0.0 present.'
  /usr/sbin/dmidecode --from-dump smbios3.dump | grep -q 'Core Count: 5'
  /usr/sbin/dmidecode --from-dump smbios3.dump | grep -q 'Thread Count: 10'
  echo "[PASS] Part A: Intel ACPICA iasl (0 errors/warnings) + FACP/WSMT/_S5 + dmidecode SMBIOS 3.0 verified"
)

echo ""
echo "================ [Part B] Build sidekernel.ko + Live Second-OS Linux 6.12 UKI (VMAware + dmidecode) ================"
rm -rf /tmp/s18c_ksrc /tmp/s18c_guest /tmp/s18c_host /tmp/s18c_nvme.img /tmp/s18c_uki.efi
cp -a /inputs/kernel /tmp/s18c_ksrc
make -C "${KDIR}" M=/tmp/s18c_ksrc KCFLAGS="-Wall -Werror" modules

# Build minimal Guest OS initramfs containing BusyBox, static VMAware, and dmidecode + its glibc libs.
mkdir -p /tmp/s18c_guest/{bin,sbin,usr/sbin,usr/local/bin,dev,proc,sys,lib,lib64,lib/x86_64-linux-gnu}
cp /bin/busybox /tmp/s18c_guest/bin/busybox
for cmd in sh mount mkdir ls cat grep dmesg poweroff reboot sleep echo sync tr wc head tail uname timeout; do
  ln -s busybox "/tmp/s18c_guest/bin/${cmd}"
done
cp /usr/local/bin/vmaware-static /tmp/s18c_guest/usr/local/bin/vmaware-static
cp /usr/sbin/dmidecode /tmp/s18c_guest/usr/sbin/dmidecode
for lib in $(ldd /usr/sbin/dmidecode | awk '/=> \//{print $3} /^\t\//{print $1}'); do
  if [[ -f "${lib}" ]]; then
    mkdir -p "/tmp/s18c_guest$(dirname "${lib}")"
    cp -L "${lib}" "/tmp/s18c_guest${lib}"
  fi
done

cat > /tmp/s18c_guest/init <<'GINIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
exec >/dev/kmsg 2>&1

echo ""
echo "================ [GUEST-OS] LIVE SECOND KERNEL RUNNING UNDER SIDEKERNEL ================"
echo "[GUEST-OS] uname: $(uname -a)"
echo "[GUEST-OS] online_cpus: $(cat /sys/devices/system/cpu/online)"
echo "[GUEST-OS] acpi_tables: $(ls /sys/firmware/acpi/tables 2>/dev/null | tr '\n' ' ')"
ACPI_ERRS="$(dmesg | grep -ciE 'ACPI Error|AE_NOT_FOUND|AE_AML' || true)"
echo "[GUEST-OS] acpica_error_count=${ACPI_ERRS}"
echo "[GUEST-OS] fadt_hw_reduced: $(dmesg | grep -i 'Hardware-reduced' | head -n 1 || true)"

echo ""
echo "=== [GUEST-OS] Live dmidecode (SideKernel EFI SMBIOS 3.0) ==="
/usr/sbin/dmidecode -t 0,1,2,4,17 2>&1 || true

echo ""
echo "=== [GUEST-OS] Live OSS VMAware Audit (All Techniques, --no-ansi --enums --disable-notes) ==="
timeout 30 /usr/local/bin/vmaware-static --all --no-ansi --enums --disable-notes </dev/null 2>&1 || true

echo ""
echo "=== [GUEST-OS] Triggering Clean ACPI S5 Poweroff (FADT.SLEEP_CONTROL_REG -> SKRS+0x44) ==="
echo "GUEST_OS_AUDIT_DONE=1"
sync
/bin/poweroff -f
sleep 10
GINIT
chmod +x /tmp/s18c_guest/init

(cd /tmp/s18c_guest && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > /tmp/s18c_guest_initrd.cpio.gz)

# Assemble single-file UEFI UKI (`BOOTX64.EFI`) so SideKernel's EDK II BdsDxe boots Linux 6.12 directly!
ukify build \
  --linux="${VMLINUZ}" \
  --initrd=/tmp/s18c_guest_initrd.cpio.gz \
  --cmdline="earlycon=uart,io,0x2f8,115200 keep_bootcon printk.devkmsg=on rdinit=/init acpi=force nokaslr loglevel=7" \
  --stub="${EFI_STUB}" \
  --output=/tmp/s18c_uki.efi
ls -lh /tmp/s18c_uki.efi

# Pack UKI into a 64 MiB FAT32 NVMe ESP image.
dd if=/dev/zero of=/tmp/s18c_nvme.img bs=1M count=64 status=none
mkfs.vfat -F 32 -n SK18CESP /tmp/s18c_nvme.img >/dev/null
mmd -i /tmp/s18c_nvme.img ::/EFI ::/EFI/BOOT
mcopy -i /tmp/s18c_nvme.img /tmp/s18c_uki.efi ::/EFI/BOOT/BOOTX64.EFI

# Build Host Linux 6.12 initramfs (CPU 0 running sidekernel.ko + REAL production sidekerneld).
mkdir -p /tmp/s18c_host/{bin,dev,proc,sys,lib/modules,work/fw,work/state}
cp /bin/busybox /tmp/s18c_host/bin/busybox
for cmd in sh mount mkdir ls cat grep dmesg insmod rmmod poweroff sleep echo; do
  ln -s busybox "/tmp/s18c_host/bin/${cmd}"
done
cp /tmp/s18c_ksrc/sidekernel.ko /tmp/s18c_host/lib/modules/sidekernel.ko
cp /work_shared/sidekerneld /tmp/s18c_host/bin/sidekerneld
chmod +x /tmp/s18c_host/bin/sidekerneld
cp /work_shared/fw/* /tmp/s18c_host/work/fw/

cat > /tmp/s18c_host/work/profile.toml <<'PROF'
id = "stage18c-live-linux-audit"
name = "Stage 18C Live Second-Kernel Linux 6.12 Audit"
detected_os = "Linux"
autostart = false

[boot_source.ExistingDisk]
disk_path = "/dev/nvme0n1"
read_only_probe = true

[resources]
cpu_count = 2
memory_mib = 512
secure_boot = false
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

RAM_POOLS="0:0x10000:0x40000:1,1:0x800000:0x800000:0,2:0x40000000:0x1e000000:0,3:0x5f000000:0x80000:2,4:0x5f100000:0x2000:4,5:0x5f102000:0x3000:5,6:0x5f140000:0x44000:5,7:0x5f190000:0x1000:6,8:0x5f200000:0x2000:0"

cat > /tmp/s18c_host/init <<INIT
#!/bin/sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev

echo "=== STAGE18C_HOST_START ==="
insmod /lib/modules/sidekernel.ko ram_pools="${RAM_POOLS}" dry_run=0

/bin/sidekerneld \
  --backend native \
  --allow-live-hardware \
  --firmware-dir /work/fw \
  --state-dir /work/state \
  --clock-unix-secs 1798720496 \
  --pci 0000:01:00.0 \
  --run-profile /work/profile.toml \
  --timeout-secs 60

ONLINE="\$(cat /sys/devices/system/cpu/online)"
echo "[Stage18C-Host] Host CPU online after guest S5 shutdown: \${ONLINE}"
[ "\${ONLINE}" = "0-2" ]
rmmod sidekernel
if dmesg | grep -qE "BUG:|WARNING: CPU:|Oops:|Call Trace|general protection fault|kernel NULL pointer"; then
  echo "STAGE18C_DMESG_FAULTS=1"
  poweroff -f
  exit 1
fi
echo "STAGE18C_DMESG_FAULTS=0"
echo "STAGE18C_ALL_PASS=1"
poweroff -f
INIT
chmod +x /tmp/s18c_host/init

(cd /tmp/s18c_host && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > /tmp/s18c_host_initrd.cpio.gz)

echo ""
echo "================ [Part C] Boot Live Two-Kernel VM (Host Linux 6.12 CPU 0 + Guest Linux 6.12 CPUs 1-2) ================"
HOST_LOG="/work_shared/stage18c_host.log"
GUEST_LOG="/work_shared/stage18c_guest.log"
rm -f "${HOST_LOG}" "${GUEST_LOG}"

timeout 120 qemu-system-x86_64 \
  -machine q35,accel=tcg,kernel-irqchip=split \
  -device intel-iommu,intremap=off \
  -device pcie-root-port,id=rp0,slot=1,chassis=1,bus=pcie.0,addr=0x2 \
  -drive if=none,id=esp,format=raw,file=/tmp/s18c_nvme.img \
  -device nvme,drive=esp,serial=SK18CNVM,bus=rp0 \
  -smbios type=0,vendor="American Megatrends Inc.",version=1720,date=08/12/2022 \
  -smbios type=1,manufacturer="ASUS",product="PRIME Z690-A",version="Rev 1.xx" \
  -smbios type=2,manufacturer="ASUSTeK COMPUTER INC.",product="PRIME Z690-A",version="Rev 1.xx" \
  -cpu max,vendor=GenuineIntel,family=6,model=142,stepping=9,-hypervisor,x2apic=on,arat=on \
  -smp 3 -m 2G -display none -monitor none -nic none -vga none -no-reboot \
  -serial stdio \
  -serial file:"${GUEST_LOG}" \
  -kernel "${VMLINUZ}" \
  -initrd /tmp/s18c_host_initrd.cpio.gz \
  -append "console=ttyS0,115200 rdinit=/init panic=-1 nokaslr iomem=relaxed intel_iommu=on iommu=pt intremap=off memmap=256K\$0x00010000 memmap=8M\$0x00800000 memmap=512M\$0x40000000" \
  | tee "${HOST_LOG}"

echo ""
echo "================ [Part D] Captured Live Second-OS (CPUs 1-2) Serial Output ================"
cat "${GUEST_LOG}"

tr -d '\r' < "${HOST_LOG}" | grep -q "reset_reason=Some(Shutdown)"
tr -d '\r' < "${HOST_LOG}" | grep -q "^STAGE18C_DMESG_FAULTS=0$"
tr -d '\r' < "${HOST_LOG}" | grep -q "^STAGE18C_ALL_PASS=1$"
tr -d '\r' < "${GUEST_LOG}" | grep -q "GUEST_OS_AUDIT_DONE=1"
tr -d '\r' < "${GUEST_LOG}" | grep -q "acpica_error_count=0"
tr -d '\r' < "${GUEST_LOG}" | grep -q "PRIME Z690-A"
tr -d '\r' < "${GUEST_LOG}" | grep -q "WSMT"
tr -d '\r' < "${GUEST_LOG}" | grep -qiE "Conclusion|VM brand|techniques"
echo ""
echo "[ALL PASS] Stage 18C Containerized ACPICA + dmidecode + Live 2-Kernel VMAware & ACPI S5 Proof Complete!"
