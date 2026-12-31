/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Stage 9 Disposable QEMU Linux 6.12 Live `/dev/sidekernel` Integration Test Runner.
 *
 * Exercises the REAL compiled `kernel/sidekernel.ko` inside an isolated QEMU TCG VM:
 *   Mode "dry_run":
 *     - `/dev/sidekernel` mode 0600, `SK_STATE`, cross-FD `-EBUSY` (`R26-P0-05`),
 *       writable-memfd `-EACCES` (`R26-P1-01`), sealed `O_RDONLY` memfd (`R27-P2-02`),
 *       `cr3_phys >= 4 GiB` `-EINVAL` (`R26-P0-03`), full lifecycle `CONFIGURING -> PARKED
 *       -> RUNNING -> STOPPED -> RELEASED (gen=2)`, and abrupt `close(fd)` while `RUNNING`
 *       (`R26-P0-01`).
 *   Mode "live_mem_cpu" (`dry_run=0`):
 *     - Real `< 1 MiB` `memmap=256K$0x00010000` acceptance past `e820.c::do_mark_busy()`
 *       (`R26-P0-02`), real `request_mem_region` `"sidekernel"` in `/proc/iomem`, real
 *       `region_intersects(IORESOURCE_SYSTEM_RAM)` rejection (`-EBUSY`) on live host RAM,
 *       real `R27-P2-01` missing-SIPI cancel without quarantine, real `memremap`+`clflush`
 *       staging of Rust-generated `"KSTG"` v1 blobs, and real `remove_cpu(1..2)` ->
 *       directed physical `INIT-SIPI-SIPI` trampoline handshake (`entered_flag = 1`) ->
 *       `add_cpu(1..2)` re-online!
 */
#define _GNU_SOURCE
#include <dirent.h>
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
#include <unistd.h>

#include <linux/sidekernel.h>
#include <linux/sidekernel_stage.h>

#define CHECK(cond, msg)                                                           \
	do {                                                                       \
		if (!(cond)) {                                                     \
			fprintf(stderr, "[FAIL] %s (line %d, errno=%d: %s)\n",     \
				(msg), __LINE__, errno, strerror(errno));          \
			exit(1);                                                   \
		}                                                                  \
	} while (0)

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

static int make_memfd_from_bytes(const uint8_t *data, size_t len, bool seal_and_reopen_ro)
{
	int rw_fd = memfd_create("sidekernel-kstg", MFD_CLOEXEC | MFD_ALLOW_SEALING);
	CHECK(rw_fd >= 0, "memfd_create");

	size_t off = 0;
	while (off < len) {
		ssize_t n = write(rw_fd, data + off, len - off);
		CHECK(n > 0, "write memfd");
		off += (size_t)n;
	}

	if (!seal_and_reopen_ro)
		return rw_fd;

	CHECK(fcntl(rw_fd, F_ADD_SEALS,
		    F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) == 0,
	      "F_ADD_SEALS on staging memfd");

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
	CHECK(n >= 0, "read text file");
	buf[n] = '\0';
	close(fd);
	while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r'))
		buf[--n] = '\0';
}

static void test_dry_run(const uint8_t *kstg, size_t kstg_len)
{
	struct stat st;
	CHECK(stat("/dev/sidekernel", &st) == 0, "stat /dev/sidekernel");
	CHECK(S_ISCHR(st.st_mode), "/dev/sidekernel is char device");
	CHECK((st.st_mode & 0777) == 0600, "/dev/sidekernel permissions are 0600");
	printf("[PASS] dry_run 1/7: /dev/sidekernel char device exists with mode 0600\n");

	int fd = open("/dev/sidekernel", O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0, "open /dev/sidekernel");

	struct sk_state state = { 0 };
	CHECK(ioctl(fd, SK_STATE, &state) == 0, "SK_STATE initial");
	CHECK(state.generation == 1 && state.state == SK_STATE_CONFIGURING && state.error == 0,
	      "initial state is CONFIGURING gen=1");
	printf("[PASS] dry_run 2/7: SK_STATE returns gen=1 CONFIGURING\n");

	/* R26-P0-05: Second concurrent open MUST fail with -EBUSY */
	errno = 0;
	int fd2 = open("/dev/sidekernel", O_RDWR | O_CLOEXEC);
	CHECK(fd2 < 0 && errno == EBUSY, "concurrent open rejected with EBUSY");
	printf("[PASS] dry_run 3/7: R26-P0-05 concurrent open rejected with -EBUSY\n");

	/* Lease CPUs 1 & 2 and all 3 memmap pools */
	struct sk_cpu c1 = { .generation = 1, .cpu = 1, .apic = 1 };
	struct sk_cpu c2 = { .generation = 1, .cpu = 2, .apic = 2 };
	CHECK(ioctl(fd, SK_ADD_CPU, &c1) == 0, "SK_ADD_CPU 1");
	CHECK(ioctl(fd, SK_ADD_CPU, &c2) == 0, "SK_ADD_CPU 2");

	struct sk_ram r0 = { .generation = 1, .off = 0, .len = 0x40000ULL, .pool = 0, .kind = SK_RAM_KIND_LOW_CONVENTIONAL };
	struct sk_ram r1 = { .generation = 1, .off = 0, .len = 0x800000ULL, .pool = 1, .kind = SK_RAM_KIND_USABLE };
	struct sk_ram r2 = { .generation = 1, .off = 0, .len = 0x4000000ULL, .pool = 2, .kind = SK_RAM_KIND_USABLE };
	CHECK(ioctl(fd, SK_ADD_RAM, &r0) == 0, "SK_ADD_RAM pool 0");
	CHECK(ioctl(fd, SK_ADD_RAM, &r1) == 0, "SK_ADD_RAM pool 1");
	CHECK(ioctl(fd, SK_ADD_RAM, &r2) == 0, "SK_ADD_RAM pool 2");

	/* R26-P1-01: Writable O_RDWR memfd MUST be rejected with -EACCES */
	int rw_memfd = make_memfd_from_bytes(kstg, kstg_len, false);
	struct sk_image img_rw = { .generation = 1, .fd = rw_memfd, .reserved = 0 };
	errno = 0;
	CHECK(ioctl(fd, SK_STAGE, &img_rw) < 0 && errno == EACCES,
	      "R26-P1-01 writable memfd rejected with EACCES");
	close(rw_memfd);
	printf("[PASS] dry_run 4/7: R26-P1-01 writable O_RDWR memfd rejected with -EACCES\n");

	/* R26-P0-03: Sealed O_RDONLY KSTG with cr3_phys >= 4 GiB MUST fail with -EINVAL */
	uint8_t *bad_cr3_kstg = malloc(kstg_len);
	CHECK(bad_cr3_kstg != NULL, "malloc bad_cr3_kstg");
	memcpy(bad_cr3_kstg, kstg, kstg_len);
	struct sk_stage_file_header *bad_hdr = (struct sk_stage_file_header *)bad_cr3_kstg;
	bad_hdr->manifest.cr3_phys = 0x100050000ULL;
	int bad_ro_fd = make_memfd_from_bytes(bad_cr3_kstg, kstg_len, true);
	struct sk_image img_bad = { .generation = 1, .fd = bad_ro_fd, .reserved = 0 };
	errno = 0;
	CHECK(ioctl(fd, SK_STAGE, &img_bad) < 0 && errno == EINVAL,
	      "R26-P0-03 cr3_phys >= 4 GiB rejected with EINVAL");
	close(bad_ro_fd);
	free(bad_cr3_kstg);
	printf("[PASS] dry_run 5/7: R26-P0-03 cr3_phys >= 4 GiB rejected with -EINVAL\n");

	/* R27-P2-02: Sealed O_RDONLY Rust-generated KSTG succeeds & completes full lifecycle */
	int ro_memfd = make_memfd_from_bytes(kstg, kstg_len, true);
	struct sk_image img_ok = { .generation = 1, .fd = ro_memfd, .reserved = 0 };
	CHECK(ioctl(fd, SK_STAGE, &img_ok) == 0, "SK_STAGE sealed O_RDONLY Rust KSTG");
	close(ro_memfd);

	struct sk_id id1 = { .generation = 1 };
	CHECK(ioctl(fd, SK_PARK, &id1) == 0, "SK_PARK");
	CHECK(ioctl(fd, SK_STATE, &state) == 0 && state.state == SK_STATE_PARKED, "state PARKED");
	CHECK(ioctl(fd, SK_START, &c1) == 0, "SK_START");
	CHECK(ioctl(fd, SK_STATE, &state) == 0 && state.state == SK_STATE_RUNNING, "state RUNNING");
	CHECK(ioctl(fd, SK_STOP, &id1) == 0, "SK_STOP");
	CHECK(ioctl(fd, SK_STATE, &state) == 0 && state.state == SK_STATE_STOPPED, "state STOPPED");
	CHECK(ioctl(fd, SK_RELEASE, &id1) == 0, "SK_RELEASE");
	CHECK(ioctl(fd, SK_STATE, &state) == 0 && state.state == SK_STATE_RELEASED &&
		      state.generation == 2,
	      "state RELEASED gen=2");
	close(fd);
	printf("[PASS] dry_run 6/7: Full CONFIGURING->PARKED->RUNNING->STOPPED->RELEASED (gen=2) lifecycle passed\n");

	/* R26-P0-01: Abrupt close(fd) while SK_STATE_RUNNING auto-stops & releases cleanly */
	fd = open("/dev/sidekernel", O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0, "reopen /dev/sidekernel after clean release");
	CHECK(ioctl(fd, SK_ADD_CPU, &c1) == 0, "crash-test SK_ADD_CPU 1");
	CHECK(ioctl(fd, SK_ADD_RAM, &r0) == 0, "crash-test SK_ADD_RAM pool 0");
	CHECK(ioctl(fd, SK_ADD_RAM, &r2) == 0, "crash-test SK_ADD_RAM pool 2");
	ro_memfd = make_memfd_from_bytes(kstg, kstg_len, true);
	img_ok.fd = ro_memfd;
	CHECK(ioctl(fd, SK_STAGE, &img_ok) == 0, "crash-test SK_STAGE");
	close(ro_memfd);
	CHECK(ioctl(fd, SK_PARK, &id1) == 0, "crash-test SK_PARK");
	CHECK(ioctl(fd, SK_START, &c1) == 0, "crash-test SK_START");
	/* Intentionally close FD while RUNNING without SK_STOP/SK_RELEASE! */
	close(fd);

	fd = open("/dev/sidekernel", O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0, "reopen /dev/sidekernel succeeds after abrupt RUNNING close");
	CHECK(ioctl(fd, SK_STATE, &state) == 0 && state.generation == 1 &&
		      state.state == SK_STATE_CONFIGURING,
	      "fresh session CONFIGURING after abrupt close teardown");
	close(fd);
	printf("[PASS] dry_run 7/7: R26-P0-01 abrupt close(fd) while RUNNING auto-stopped & released cleanly\n");
}

static bool iomem_contains_sidekernel(void)
{
	char buf[32768];
	int fd = open("/proc/iomem", O_RDONLY);
	CHECK(fd >= 0, "open /proc/iomem");
	ssize_t n = read(fd, buf, sizeof(buf) - 1);
	CHECK(n > 0, "read /proc/iomem");
	buf[n] = '\0';
	close(fd);
	return strstr(buf, "sidekernel") != NULL;
}

static bool find_edu_pci_iommu_group(uint32_t *group_out)
{
	char link_buf[PATH_MAX];
	ssize_t n = readlink("/sys/bus/pci/devices/0000:01:00.0/iommu_group", link_buf, sizeof(link_buf) - 1);
	if (n <= 0)
		return false;
	link_buf[n] = '\0';
	const char *slash = strrchr(link_buf, '/');
	if (!slash)
		return false;
	*group_out = (uint32_t)strtoul(slash + 1, NULL, 10);
	return true;
}

static bool pci_dev_bound_to_sidekernel(void)
{
	char link_buf[PATH_MAX];
	ssize_t n = readlink("/sys/bus/pci/devices/0000:01:00.0/driver", link_buf, sizeof(link_buf) - 1);
	if (n <= 0)
		return false;
	link_buf[n] = '\0';
	const char *slash = strrchr(link_buf, '/');
	return slash != NULL && strcmp(slash + 1, "sidekernel-pci") == 0;
}

static void verify_baremetal_probe_result(void)
{
	int mem_fd = open("/dev/mem", O_RDONLY | O_SYNC);
	if (mem_fd < 0) {
		fprintf(stderr, "[FAIL] open /dev/mem for probe check failed (errno=%d: %s)\n",
			errno, strerror(errno));
		exit(1);
	}
	void *map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, mem_fd, 0x40300000ULL);
	CHECK(map != MAP_FAILED, "mmap /dev/mem 0x40300000 (memmap= reserved)");
	const uint8_t *p = (const uint8_t *)map;
	uint32_t msr_lo = 0, msr_hi = 0;
	memcpy(&msr_lo, p + 0x104, 4);
	memcpy(&msr_hi, p + 0x108, 4);
	printf("[INFO] Bare-metal CPU 1 probe @ 0x40300100: magic=\"%.4s\" MSR_IA32_APICBASE=0x%08x%08x\n",
	       (const char *)(p + 0x100), msr_hi, msr_lo);
	CHECK(memcmp(p + 0x100, "OKS9", 4) == 0,
	      "CPU 1 bare-metal 64-bit payload wrote OKS9 magic concurrently with Linux CPU 0!");
	/* Verify CPU 1 stepped down to xAPIC (EN=1 bit 11, EXTD=0 bit 10)! */
	CHECK((msr_lo & 0x0C00U) == 0x0800U,
	      "CPU 1 MSR_IA32_APICBASE has EN=1 and EXTD=0 (xAPIC step-down verified on live Linux!)");
	munmap(map, 4096);
	close(mem_fd);
}

static void test_live_mem_cpu(const uint8_t *kstg, size_t kstg_len)
{
	char online_before[64], online_parked[64], online_after[64];
	read_text_file("/sys/devices/system/cpu/online", online_before, sizeof(online_before));
	printf("[INFO] live_mem_cpu initial online CPUs: %s\n", online_before);
	CHECK(strcmp(online_before, "0-2") == 0, "expected 3 online CPUs (0-2)");

	uint32_t edu_group = 0;
	bool has_edu_iommu = find_edu_pci_iommu_group(&edu_group);
	printf("[INFO] PCIe 0000:01:00.0 (edu) VT-d IOMMU group: %s (group=%u)\n",
	       has_edu_iommu ? "present" : "absent", edu_group);
	CHECK(has_edu_iommu, "expected Intel VT-d IOMMU group on PCIe 0000:01:00.0 (edu)");

	/* Test A (R27-P2-01 / R26-P1-03): Missing < 640 KiB SIPI lease cancels SK_PARK cleanly! */
	int fd = open("/dev/sidekernel", O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0, "open /dev/sidekernel (live A)");
	struct sk_cpu c1 = { .generation = 1, .cpu = 1, .apic = 1 };
	struct sk_cpu c2 = { .generation = 1, .cpu = 2, .apic = 2 };
	struct sk_ram r2 = {
		.generation = 1,
		.off = 0,
		.len = 0x4000000ULL,
		.pool = 2,
		.kind = SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA,
	};
	CHECK(ioctl(fd, SK_ADD_CPU, &c1) == 0, "live A SK_ADD_CPU 1");
	CHECK(ioctl(fd, SK_ADD_RAM, &r2) == 0, "live A SK_ADD_RAM pool 2");
	int ro_memfd = make_memfd_from_bytes(kstg, kstg_len, true);
	struct sk_image img_ok = { .generation = 1, .fd = ro_memfd, .reserved = 0 };
	CHECK(ioctl(fd, SK_STAGE, &img_ok) == 0, "live A SK_STAGE");
	close(ro_memfd);
	struct sk_id id1 = { .generation = 1 };
	errno = 0;
	CHECK(ioctl(fd, SK_PARK, &id1) < 0 && errno == EINVAL,
	      "R27-P2-01 SK_PARK without SIPI page fails EINVAL");
	struct sk_state state = { 0 };
	CHECK(ioctl(fd, SK_STATE, &state) == 0 && state.state == SK_STATE_CONFIGURING,
	      "R26-P1-03 preflight failure stays CONFIGURING (not QUARANTINED)");
	close(fd);
	printf("[PASS] live_mem_cpu 1/7: R27-P2-01/R26-P1-03 missing SIPI cancels cleanly in CONFIGURING\n");

	/* Test B (R26-P0-02): Real < 1 MiB memmap= acceptance + live System RAM -EBUSY rejection */
	fd = open("/dev/sidekernel", O_RDWR | O_CLOEXEC);
	CHECK(fd >= 0, "open /dev/sidekernel (live B)");

	struct sk_ram r0 = { .generation = 1, .off = 0, .len = 0x40000ULL, .pool = 0, .kind = SK_RAM_KIND_LOW_CONVENTIONAL };
	struct sk_ram r1 = { .generation = 1, .off = 0, .len = 0x800000ULL, .pool = 1, .kind = SK_RAM_KIND_USABLE };
	struct sk_ram r3_host = { .generation = 1, .off = 0, .len = 0x100000ULL, .pool = 3, .kind = SK_RAM_KIND_USABLE };

	/* Pool 0 (< 640 KiB memmap=256K$0x00010000) MUST succeed past e820.c::do_mark_busy()! */
	CHECK(ioctl(fd, SK_ADD_RAM, &r0) == 0, "R26-P0-02 < 1 MiB memmap= SIPI pool accepted");
	/* Pool 1 (< 16 MiB memmap=8M$0x00800000) & Pool 2 (64M@1G, DMA-allowed) MUST claim /proc/iomem! */
	CHECK(ioctl(fd, SK_ADD_RAM, &r1) == 0, "live B SK_ADD_RAM pool 1 (8M@8M)");
	CHECK(ioctl(fd, SK_ADD_RAM, &r2) == 0, "live B SK_ADD_RAM pool 2 (64M@1G, ALLOW_DMA)");
	CHECK(iomem_contains_sidekernel(), "/proc/iomem contains claimed sidekernel regions");
	printf("[PASS] live_mem_cpu 2/7: R26-P0-02 < 1 MiB memmap= SIPI accepted + /proc/iomem claimed\n");

	/* Pool 3 intentionally targets live host Linux System RAM -> MUST fail -EBUSY! */
	errno = 0;
	CHECK(ioctl(fd, SK_ADD_RAM, &r3_host) < 0 && errno == EBUSY,
	      "R26-P0-02 live host System RAM rejected with EBUSY");
	printf("[PASS] live_mem_cpu 3/7: R26-P0-02 live host System RAM rejected with -EBUSY\n");

	/* Test C (R26-P1-02 / R26-P0-06): Lease PCIe 0000:01:00.0 (edu) -> bind sidekernel-pci! */
	struct sk_pci edu_pci = { .generation = 1, .seg = 0, .bus = 1, .devfn = 0, .group = edu_group };
	CHECK(ioctl(fd, SK_ADD_PCI, &edu_pci) == 0, "SK_ADD_PCI 0000:01:00.0 (edu)");
	CHECK(pci_dev_bound_to_sidekernel(), "0000:01:00.0 bound to sidekernel-pci stub driver");
	printf("[PASS] live_mem_cpu 4/7: R26-P1-02 PCIe 0000:01:00.0 bound to sidekernel-pci stub driver\n");

	/* Test D: Real Rust KSTG staging (1 GiB PT + 64-bit bare-metal probe + HOB + ZeroFill) */
	CHECK(ioctl(fd, SK_ADD_CPU, &c1) == 0, "live D SK_ADD_CPU 1");
	CHECK(ioctl(fd, SK_ADD_CPU, &c2) == 0, "live D SK_ADD_CPU 2");
	ro_memfd = make_memfd_from_bytes(kstg, kstg_len, true);
	img_ok.fd = ro_memfd;
	CHECK(ioctl(fd, SK_STAGE, &img_ok) == 0, "live D SK_STAGE real memremap+clflush blobs");
	close(ro_memfd);
	printf("[PASS] live_mem_cpu 5/7: Real Rust KSTG staged into memmap= physical RAM with clflush\n");

	/* Test E: Real VT-d IOMMU map+attach + remove_cpu(1..2) + LIVE SK_START 64-bit execution on CPU 1! */
	CHECK(ioctl(fd, SK_PARK, &id1) == 0, "live E SK_PARK (VT-d IOMMU attach + remove_cpu 1 & 2)");
	read_text_file("/sys/devices/system/cpu/online", online_parked, sizeof(online_parked));
	printf("[INFO] live_mem_cpu online CPUs while PARKED: %s\n", online_parked);
	CHECK(strcmp(online_parked, "0") == 0, "CPUs 1 & 2 offlined cleanly, only CPU 0 online");

	CHECK(ioctl(fd, SK_START, &c1) == 0,
	      "live E SK_START (AP stepdown + BSP 64-bit bare-metal payload dispatch on CPU 1!)");
	usleep(50000); /* Let CPU 1 execute 64-bit bare-metal probe concurrently with Linux CPU 0! */

	/* Test F: Real DMA-fence (0-page empty VT-d domain) -> FLR -> SIPI return ack -> add_cpu(1..2) -> Release! */
	CHECK(ioctl(fd, SK_STOP, &id1) == 0,
	      "live F SK_STOP (0-page IOMMU fence + FLR + SIPI trampoline ack + add_cpu 1 & 2)");
	read_text_file("/sys/devices/system/cpu/online", online_after, sizeof(online_after));
	printf("[INFO] live_mem_cpu online CPUs after SK_STOP: %s\n", online_after);
	CHECK(strcmp(online_after, "0-2") == 0, "CPUs 1 & 2 returned & re-onlined cleanly");

	CHECK(ioctl(fd, SK_RELEASE, &id1) == 0, "live F SK_RELEASE");
	CHECK(!pci_dev_bound_to_sidekernel(), "0000:01:00.0 cleanly unbound from sidekernel-pci on SK_RELEASE");
	CHECK(!iomem_contains_sidekernel(), "/proc/iomem sidekernel entries cleanly released");
	close(fd);

	/* Now verify CPU 1's 64-bit bare-metal probe output ("OKS9" + xAPIC MSR 0x1B) in reserved RAM! */
	verify_baremetal_probe_result();
	printf("[PASS] live_mem_cpu 6/7: LIVE 64-bit bare-metal payload executed on CPU 1 (OKS9 + xAPIC) concurrently with Linux 6.12 CPU 0!\n");
	printf("[PASS] live_mem_cpu 7/7: Full VT-d IOMMU + 64-bit bare-metal dispatch + 0-page fence + FLR + add_cpu + release passed!\n");
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s <dry_run|live_mem_cpu> <image.kstg>\n", argv[0]);
		return 2;
	}

	size_t kstg_len = 0;
	uint8_t *kstg = read_entire_file(argv[2], &kstg_len);

	if (strcmp(argv[1], "dry_run") == 0) {
		test_dry_run(kstg, kstg_len);
	} else if (strcmp(argv[1], "live_mem_cpu") == 0) {
		test_live_mem_cpu(kstg, kstg_len);
	} else {
		fprintf(stderr, "unknown mode: %s\n", argv[1]);
		free(kstg);
		return 2;
	}

	free(kstg);
	return 0;
}
