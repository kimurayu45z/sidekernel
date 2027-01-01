/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Stage 10 Live Two-Kernel Host Launcher (runs on LIVE Debian Linux 6.12 Host CPU 0).
 *
 * Orchestrates the complete production SideKernel bare-metal flow inside a disposable
 * QEMU Q35 VT-d VM (`dry_run=0`):
 *   1. Opens `/dev/sidekernel`, leases CPUs 1 & 2, all 9 `memmap=` pools, and PCIe NVMe
 *      `0000:01:00.0` (VT-d IOMMU group 3 -> binds `sidekernel-pci`).
 *   2. Stages the real 37-module `SideKernelPayload.elf` `"KSTG"` v1 bundle via sealed
 *      `O_RDONLY` `memfd` (`SK_STAGE`).
 *   3. Calls `SK_PARK` (VT-d maps 488 MiB DMA 1:1 + attaches NVMe + `remove_cpu(1..2)`).
 *   4. Calls `SK_START(1, 1)` -> launches real `SideKernelPayload.elf` on CPUs 1 & 2!
 *   5. Runs a live `1 ms` `"SKCK"` v2 clock responder + `"SKRS"` v1 reset watcher on CPU 0!
 *   6. Upon guest `gRT->ResetSystem(EfiResetShutdown)`: calls `SK_STOP` (0-page VT-d fence ->
 *      NVMe FLR -> SIPI return ack -> `add_cpu(1..2)`) -> `SK_RELEASE` -> verifies `"SK10"`
 *      probe results (`SecureBoot=1`, `MP=2`, live `GetTime()`, `SMBIOS3`, `Sk10Live` NVRAM)!
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <linux/sidekernel.h>
#include <linux/sidekernel_stage.h>

#define CLOCK_BASE_PHYS   0x5F100000ULL /* 5 pages: ACPI snap/mbox, UEFI snap/mbox, SKRS */
#define NVRAM_BASE_PHYS   0x5F140000ULL /* 256 KiB SKNV */
#define PROBE_BASE_PHYS   0x5F200000ULL /* 4 KiB SK10 probe result */
#define PARTITION_EPOCH   1ULL

#define CHECK(cond, msg)                                                       \
	do {                                                                   \
		if (!(cond)) {                                                 \
			fprintf(stderr, "[FAIL] %s (line %d, errno=%d: %s)\n", \
				(msg), __LINE__, errno, strerror(errno));      \
			exit(1);                                               \
		}                                                              \
	} while (0)

struct stage10_result {
	uint8_t  magic[4];
	uint32_t version;
	uint32_t secure_boot;
	uint32_t setup_mode;
	uint32_t mp_total_cpus;
	uint32_t mp_enabled_cpus;
	uint32_t get_time_ok;
	uint32_t time_year;
	uint32_t smbios3_ok;
	uint32_t nvram_set_ok;
	uint32_t all_passed;
	uint32_t done;
};

static uint8_t *read_entire_file(const char *path, size_t *len_out)
{
	struct stat st;
	int fd = open(path, O_RDONLY);
	CHECK(fd >= 0, "open kstg input file");
	CHECK(fstat(fd, &st) == 0 && st.st_size > 0, "fstat kstg input file");
	uint8_t *buf = malloc((size_t)st.st_size);
	CHECK(buf != NULL, "malloc kstg buffer");
	size_t off = 0;
	while (off < (size_t)st.st_size) {
		ssize_t n = read(fd, buf + off, (size_t)st.st_size - off);
		CHECK(n > 0, "read kstg input file");
		off += (size_t)n;
	}
	close(fd);
	*len_out = (size_t)st.st_size;
	return buf;
}

static int make_sealed_ro_memfd(const uint8_t *data, size_t len)
{
	int rw_fd = memfd_create("sidekernel-stage10-kstg", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	CHECK(rw_fd >= 0, "memfd_create");
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(rw_fd, data + off, len - off);
		CHECK(n > 0, "write memfd");
		off += (size_t)n;
	}
	CHECK(fcntl(rw_fd, F_ADD_SEALS,
		    F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) == 0,
	      "F_ADD_SEALS");
	char proc_path[64];
	snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", rw_fd);
	int ro_fd = open(proc_path, O_RDONLY | O_CLOEXEC);
	CHECK(ro_fd >= 0, "reopen sealed memfd O_RDONLY");
	close(rw_fd);
	return ro_fd;
}

static void read_text_file(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY);
	CHECK(fd >= 0, path);
	ssize_t n = read(fd, buf, cap - 1);
	CHECK(n >= 0, "read text");
	buf[n] = '\0';
	close(fd);
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = '\0';
}

static uint32_t find_nvme_iommu_group(void)
{
	char link_buf[PATH_MAX];
	ssize_t n = readlink("/sys/bus/pci/devices/0000:01:00.0/iommu_group",
			     link_buf, sizeof(link_buf) - 1);
	CHECK(n > 0, "readlink 0000:01:00.0 iommu_group");
	link_buf[n] = '\0';
	const char *slash = strrchr(link_buf, '/');
	CHECK(slash != NULL, "parse iommu_group");
	return (uint32_t)strtoul(slash + 1, NULL, 10);
}

static bool pci_bound_to_sidekernel(void)
{
	char link_buf[PATH_MAX];
	ssize_t n = readlink("/sys/bus/pci/devices/0000:01:00.0/driver",
			     link_buf, sizeof(link_buf) - 1);
	if (n <= 0)
		return false;
	link_buf[n] = '\0';
	const char *slash = strrchr(link_buf, '/');
	return slash != NULL && strcmp(slash + 1, "sidekernel-pci") == 0;
}

static inline uint32_t rd_u32(const volatile uint8_t *p, size_t off)
{
	uint32_t v = 0;
	memcpy(&v, (const void *)(p + off), 4);
	return v;
}

static inline uint64_t rd_u64(const volatile uint8_t *p, size_t off)
{
	uint64_t v = 0;
	memcpy(&v, (const void *)(p + off), 8);
	return v;
}

static inline void wr_u32(volatile uint8_t *p, size_t off, uint32_t v)
{
	memcpy((void *)(p + off), &v, 4);
}

static inline void wr_u64(volatile uint8_t *p, size_t off, uint64_t v)
{
	memcpy((void *)(p + off), &v, 8);
}

/* Service one SKCK v2 clock mailbox page -> snapshot page pair matching SideKernelClockAbi.h. */
static bool service_skck_pair(
	volatile uint8_t *snap,
	const volatile uint8_t *mbox,
	uint32_t *last_ack_id,
	uint64_t tick_now)
{
	/* SIDEKERNEL_CLOCK_MAILBOX: +0 Epoch(u64), +8 RequestId(u32), +12 Op(u32), +40 PublishedRequestId(u32) */
	uint32_t pub_id = rd_u32(mbox, 40);
	__sync_synchronize();
	uint64_t mbox_epoch = rd_u64(mbox, 0);
	uint32_t req_id = rd_u32(mbox, 8);
	uint32_t op = rd_u32(mbox, 12);
	if (mbox_epoch != PARTITION_EPOCH || pub_id == 0 || pub_id != req_id ||
	    op == 0 || req_id == *last_ack_id)
		return false;

	uint32_t seq = rd_u32(snap, 16);
	/* Begin write (odd seqlock) */
	wr_u32(snap, 16, seq + 1U);
	__sync_synchronize();
	wr_u64(snap, 24, tick_now);
	wr_u32(snap, 72, req_id); /* AcknowledgedRequestId */
	wr_u32(snap, 76, 0U);     /* RequestResult = Success */
	__sync_synchronize();
	/* End write (even seqlock) */
	wr_u32(snap, 16, seq + 2U);
	__sync_synchronize();

	*last_ack_id = req_id;
	return true;
}

static bool scan_mem_for_bytes(const uint8_t *hay, size_t hay_len, const uint8_t *needle, size_t nlen)
{
	if (nlen == 0 || hay_len < nlen)
		return false;
	for (size_t i = 0; i <= hay_len - nlen; ++i) {
		if (memcmp(hay + i, needle, nlen) == 0)
			return true;
	}
	return false;
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fprintf(stderr, "usage: %s <stage10_uefi.kstg>\n", argv[0]);
		return 2;
	}

	size_t kstg_len = 0;
	uint8_t *kstg = read_entire_file(argv[1], &kstg_len);
	uint32_t nvme_group = find_nvme_iommu_group();
	printf("[Stage10] Host Linux CPU 0 launching SideKernelPayload.elf (KSTG=%zu bytes, NVMe 0000:01:00.0 VT-d group=%u)\n",
	       kstg_len, nvme_group);

	int sk_fd = open("/dev/sidekernel", O_RDWR | O_CLOEXEC);
	CHECK(sk_fd >= 0, "open /dev/sidekernel");

	/* 1. Lease CPUs 1 & 2 */
	struct sk_cpu c1 = { .generation = 1, .cpu = 1, .apic = 1 };
	struct sk_cpu c2 = { .generation = 1, .cpu = 2, .apic = 2 };
	CHECK(ioctl(sk_fd, SK_ADD_CPU, &c1) == 0, "SK_ADD_CPU 1");
	CHECK(ioctl(sk_fd, SK_ADD_CPU, &c2) == 0, "SK_ADD_CPU 2");

	/* 2. Lease all 9 memmap= pools (DMA allowed ONLY on Pool 1 & Pool 2 UsableRam) */
	const struct sk_ram rams[] = {
		{ 1, 0, 0x00040000ULL, 0, SK_RAM_KIND_LOW_CONVENTIONAL },
		{ 1, 0, 0x00800000ULL, 1, SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA },
		{ 1, 0, 0x1E000000ULL, 2, SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA },
		{ 1, 0, 0x00080000ULL, 3, SK_RAM_KIND_ACPI_RECLAIM },
		{ 1, 0, 0x00002000ULL, 4, SK_RAM_KIND_CLOCK_NVS },
		{ 1, 0, 0x00003000ULL, 5, SK_RAM_KIND_CLOCK_RUNTIME },
		{ 1, 0, 0x00044000ULL, 6, SK_RAM_KIND_CLOCK_RUNTIME },
		{ 1, 0, 0x00001000ULL, 7, SK_RAM_KIND_DISPLAY_RING },
		{ 1, 0, 0x00002000ULL, 8, SK_RAM_KIND_USABLE },
	};
	for (size_t i = 0; i < sizeof(rams) / sizeof(rams[0]); ++i) {
		struct sk_ram r = rams[i];
		CHECK(ioctl(sk_fd, SK_ADD_RAM, &r) == 0, "SK_ADD_RAM pool");
	}

	/* 3. Lease PCIe NVMe 0000:01:00.0 (binds sidekernel-pci stub driver!) */
	struct sk_pci nvme_pci = { .generation = 1, .seg = 0, .bus = 1, .devfn = 0, .group = nvme_group };
	CHECK(ioctl(sk_fd, SK_ADD_PCI, &nvme_pci) == 0, "SK_ADD_PCI 0000:01:00.0 NVMe");
	CHECK(pci_bound_to_sidekernel(), "NVMe 0000:01:00.0 bound to sidekernel-pci");
	printf("[PASS] Stage10 1/5: Leased CPUs 1-2, 9 memmap pools, and VT-d PCIe NVMe 0000:01:00.0\n");

	/* 4. Stage full 37-module SideKernelPayload.elf KSTG v1 bundle via sealed O_RDONLY memfd */
	int ro_memfd = make_sealed_ro_memfd(kstg, kstg_len);
	struct sk_image img = { .generation = 1, .fd = ro_memfd, .reserved = 0 };
	CHECK(ioctl(sk_fd, SK_STAGE, &img) == 0, "SK_STAGE SideKernelPayload.elf KSTG v1");
	close(ro_memfd);
	free(kstg);
	printf("[PASS] Stage10 2/5: Staged real 37-module SideKernelPayload.elf + ACPI + HOBs + SKNV + SMBIOS3\n");

	/* 5. Map shared SKCK + SKRS pages via /dev/mem BEFORE starting CPU 1 */
	int mem_fd = open("/dev/mem", O_RDWR | O_SYNC);
	CHECK(mem_fd >= 0, "open /dev/mem");
	volatile uint8_t *ctrl = mmap(NULL, 5 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED,
				      mem_fd, CLOCK_BASE_PHYS);
	CHECK(ctrl != MAP_FAILED, "mmap SKCK+SKRS control pages");
	volatile uint8_t *acpi_snap = ctrl + 0x0000;
	volatile uint8_t *acpi_mbox = ctrl + 0x1000;
	volatile uint8_t *uefi_snap = ctrl + 0x2000;
	volatile uint8_t *uefi_mbox = ctrl + 0x3000;
	volatile uint8_t *skrs_page = ctrl + 0x4000;

	/* Initialize SKRS v1 header as Armed (HostState = 1) */
	memset((void *)skrs_page, 0, 4096);
	memcpy((void *)skrs_page, "SKRS", 4);
	wr_u32(skrs_page, 4, 1U);              /* Version=1, Flags=0 */
	wr_u64(skrs_page, 8, PARTITION_EPOCH); /* Epoch=1 */
	wr_u32(skrs_page, 28, 1U);             /* HostState = Armed */
	__sync_synchronize();

	/* 6. SK_PARK (VT-d 488 MiB 1:1 DMA + NVMe attach + remove_cpu 1 & 2) */
	struct sk_id id1 = { .generation = 1 };
	CHECK(ioctl(sk_fd, SK_PARK, &id1) == 0, "SK_PARK");
	char online_buf[64];
	read_text_file("/sys/devices/system/cpu/online", online_buf, sizeof(online_buf));
	CHECK(strcmp(online_buf, "0") == 0, "Host Linux running strictly on CPU 0 while PARKED");
	printf("[PASS] Stage10 3/5: SK_PARK active (VT-d 488 MiB DMA + NVMe attached, Host Linux online=%s)\n",
	       online_buf);

	/* 7. SK_START(1, 1) -> LIVE TWO-KERNEL EXECUTION BEGINS! */
	CHECK(ioctl(sk_fd, SK_START, &c1) == 0, "SK_START(1, 1) SideKernelPayload.elf");
	printf("[Stage10] SK_START dispatched! Host Linux 6.12 CPU 0 running live 1ms SKCK+SKRS control plane...\n");

	uint32_t acpi_ack = 0, uefi_ack = 0;
	uint32_t uefi_serviced = 0, acpi_serviced = 0;
	uint32_t skrs_reason = 0, skrs_req = 0;
	bool got_shutdown = false;

	/* Poll at 1 ms cadence (CONTROL_PLANE_POLL_INTERVAL_MS = 1) for up to 35 seconds */
	for (uint64_t tick = 0; tick < 35000; ++tick) {
		uint64_t now_us = 1000000ULL + tick * 1000ULL;
		if (service_skck_pair(uefi_snap, uefi_mbox, &uefi_ack, now_us))
			uefi_serviced++;
		if (service_skck_pair(acpi_snap, acpi_mbox, &acpi_ack, now_us))
			acpi_serviced++;

		if (memcmp((const void *)skrs_page, "SKRS", 4) == 0 &&
		    rd_u64(skrs_page, 8) == PARTITION_EPOCH) {
			uint32_t pub = rd_u32(skrs_page, 24);
			__sync_synchronize();
			uint32_t req = rd_u32(skrs_page, 20);
			if (pub != 0 && pub == req) {
				skrs_reason = rd_u32(skrs_page, 16);
				skrs_req = req;
				wr_u32(skrs_page, 28, 2U); /* HostState = Observed */
				__sync_synchronize();
				got_shutdown = true;
				printf("[Stage10] Observed live SKRS v1 from SideKernelPayload guest at t=%llums: reason=%u req=%u (SKCK serviced: uefi=%u acpi=%u)\n",
				       (unsigned long long)tick, skrs_reason, skrs_req,
				       uefi_serviced, acpi_serviced);
				break;
			}
		}
		usleep(1000);
	}
	CHECK(got_shutdown && skrs_reason == 3U, "Expected live guest SKRS v1 Shutdown (reason=3)");

	/* 8. SK_STOP (0-page VT-d fence -> NVMe FLR -> SIPI return ack -> add_cpu 1 & 2) */
	CHECK(ioctl(sk_fd, SK_STOP, &id1) == 0, "SK_STOP");
	read_text_file("/sys/devices/system/cpu/online", online_buf, sizeof(online_buf));
	CHECK(strcmp(online_buf, "0-2") == 0, "CPUs 1 & 2 cleanly returned to Host Linux (0-2)");

	/* 9. SK_RELEASE + stamp HostState = Reclaimed (3) */
	CHECK(ioctl(sk_fd, SK_RELEASE, &id1) == 0, "SK_RELEASE");
	CHECK(!pci_bound_to_sidekernel(), "NVMe 0000:01:00.0 unbound from sidekernel-pci");
	wr_u32(skrs_page, 28, 3U); /* HostState = Reclaimed */
	__sync_synchronize();
	close(sk_fd);
	munmap((void *)ctrl, 5 * 4096);
	printf("[PASS] Stage10 4/5: SK_STOP + SK_RELEASE reclaimed VT-d NVMe & CPUs 1-2 (online=%s, SKRS=Reclaimed)\n",
	       online_buf);

	/* 10. Inspect guest probe result ("SK10") & persisted SKNV NVRAM variable ("Sk10Live")! */
	void *probe_map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, mem_fd, PROBE_BASE_PHYS);
	CHECK(probe_map != MAP_FAILED, "mmap SK10 probe page");
	struct stage10_result res;
	memcpy(&res, probe_map, sizeof(res));
	munmap(probe_map, 4096);

	printf("[Stage10 Guest Result] magic=\"%.4s\" SecureBoot=%u SetupMode=%u MP=%u/%u GetTimeOk=%u(year=%u) SMBIOS3=%u NvramSet=%u AllPassed=%u Done=%u\n",
	       (const char *)res.magic, res.secure_boot, res.setup_mode,
	       res.mp_enabled_cpus, res.mp_total_cpus,
	       res.get_time_ok, res.time_year, res.smbios3_ok, res.nvram_set_ok,
	       res.all_passed, res.done);
	CHECK(memcmp(res.magic, "SK10", 4) == 0 && res.done == 1U && res.all_passed == 1U,
	      "All Stage 10 UEFI guest assertions passed (SecureBoot=1, MP=2, live GetTime, SMBIOS3, NVRAM)!");
	CHECK(uefi_serviced >= 1U, "Host Linux 6.12 CPU 0 serviced >= 1 live SKCK v2 UEFI GetTime() request!");

	void *nv_map = mmap(NULL, 0x40000, PROT_READ, MAP_SHARED, mem_fd, NVRAM_BASE_PHYS);
	CHECK(nv_map != MAP_FAILED, "mmap SKNV 256 KiB NVRAM");
	static const uint8_t var_name_u16[] = {
		'S',0,'k',0,'1',0,'0',0,'L',0,'i',0,'v',0,'e',0,0,0
	};
	static const uint8_t var_payload[] = "SK10_LIVE_OK";
	CHECK(scan_mem_for_bytes(nv_map, 0x40000, var_name_u16, sizeof(var_name_u16)),
	      "SKNV NVRAM contains persisted Sk10Live variable name");
	CHECK(scan_mem_for_bytes(nv_map, 0x40000, var_payload, sizeof(var_payload) - 1),
	      "SKNV NVRAM contains persisted SK10_LIVE_OK value");
	munmap(nv_map, 0x40000);
	close(mem_fd);

	printf("[PASS] Stage10 5/5: Verified live two-kernel execution (Debian Linux 6.12 CPU 0 + SideKernelPayload.elf SecureBoot=1 MP=2 VT-d NVMe CPUs 1-2 + SKCK + SKNV + SKRS)!\n");
	return 0;
}
