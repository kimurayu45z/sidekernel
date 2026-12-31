/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Offline pure-C unit tests for sidekernel_state.c (runs under ASan + UBSan on host).
 * Zero kernel module loading, zero hardware I/O.
 */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "../sidekernel_state.h"

static struct sk_topology make_topology(void)
{
	struct sk_topology t;
	memset(&t, 0, sizeof(t));
	t.direct_physical_msi = true;

	t.pool_count = 4;
	t.pools[0].pool_id = 0;
	t.pools[0].range.base = 0x100000000ULL;
	t.pools[0].range.len = 0x400000000ULL;
	t.pools[0].range.kind = SK_RAM_KIND_USABLE;

	t.pools[1].pool_id = 1;
	t.pools[1].range.base = 0x00010000ULL;
	t.pools[1].range.len = 0x00040000ULL;
	t.pools[1].range.kind = SK_RAM_KIND_LOW_CONVENTIONAL;

	t.pools[2].pool_id = 2;
	t.pools[2].range.base = 0x7F000000ULL;
	t.pools[2].range.len = 0x00200000ULL;
	t.pools[2].range.kind = SK_RAM_KIND_ACPI_RECLAIM;

	/* Below-4 GiB UsableRam pool for bootstrap 4-level CR3 page tables (R26-P0-03). */
	t.pools[3].pool_id = 3;
	t.pools[3].range.base = 0x40000000ULL;
	t.pools[3].range.len = 0x01000000ULL;
	t.pools[3].range.kind = SK_RAM_KIND_USABLE;

	t.group_count = 2;
	t.groups[0].group_id = 18;
	t.groups[0].member_count = 2;
	t.groups[0].members[0] = (struct sk_pci_bdf){ 0, 3, 0 };
	t.groups[0].members[1] = (struct sk_pci_bdf){ 0, 3, 1 };
	t.groups[1].group_id = 19;
	t.groups[1].member_count = 1;
	t.groups[1].members[0] = (struct sk_pci_bdf){ 0, 8, 0 };
	return t;
}

static struct sk_staged_manifest make_manifest(void)
{
	struct sk_staged_manifest m;
	memset(&m, 0, sizeof(m));
	m.bsp_linux_cpu = 10;
	m.bsp_apic_id = 10;
	m.entry_phys = 0x100100000ULL;
	m.stack_top_phys = 0x100210000ULL;
	m.cr3_phys = 0x40050000ULL;
	m.hob_phys = 0x104000000ULL;
	m.range_count = 3;
	/* Spans across two adjacent 64 MiB slices to test coalesced union coverage + <4GiB CR3! */
	m.ranges[0] = (struct sk_phys_range){ 0x100050000ULL, 0x001C0000ULL, SK_RAM_KIND_USABLE };
	m.ranges[1] = (struct sk_phys_range){ 0x103FE0000ULL, 0x00060000ULL, SK_RAM_KIND_USABLE };
	m.ranges[2] = (struct sk_phys_range){ 0x40050000ULL, 0x00010000ULL, SK_RAM_KIND_USABLE };
	return m;
}

static int apply_ok(struct sk_session *s, const struct sk_request *req, const struct sk_topology *t)
{
	struct sk_effect_plan plan;
	struct sk_effect_result res;
	int rc = sk_prepare_transition(s, req, t, &plan);
	if (rc != 0)
		return rc;
	memset(&res, 0, sizeof(res));
	res.op = plan.op;
	res.status = 0;
	res.dma_fenced = true;
	return sk_complete_transition(s, &plan, &res);
}

static void configure_valid(struct sk_session *s, const struct sk_topology *t)
{
	struct sk_request req;
	memset(&req, 0, sizeof(req));

	req.kind = SK_REQ_ADD_CPU;
	req.u.cpu = (struct sk_cpu){ 1, 10, 10 };
	assert(apply_ok(s, &req, t) == 0);
	req.u.cpu = (struct sk_cpu){ 1, 11, 11 };
	assert(apply_ok(s, &req, t) == 0);

	/* Split high RAM into two adjacent slices: first DMA-allowed, second non-DMA. */
	req.kind = SK_REQ_ADD_RAM;
	req.u.ram = (struct sk_ram){ 1, 0, 0x04000000ULL, 0, SK_RAM_KIND_USABLE | SK_RAM_FLAG_ALLOW_DMA };
	assert(apply_ok(s, &req, t) == 0);
	req.u.ram = (struct sk_ram){ 1, 0x04000000ULL, 0x04000000ULL, 0, SK_RAM_KIND_USABLE };
	assert(apply_ok(s, &req, t) == 0);

	/* Low conventional RAM (no DMA) + ACPI reclaim (no DMA) + <4GiB CR3 usable slice. */
	req.u.ram = (struct sk_ram){ 1, 0, 0x00020000ULL, 1, SK_RAM_KIND_LOW_CONVENTIONAL };
	assert(apply_ok(s, &req, t) == 0);
	req.u.ram = (struct sk_ram){ 1, 0, 0x00100000ULL, 2, SK_RAM_KIND_ACPI_RECLAIM };
	assert(apply_ok(s, &req, t) == 0);
	req.u.ram = (struct sk_ram){ 1, 0, 0x00100000ULL, 3, SK_RAM_KIND_USABLE };
	assert(apply_ok(s, &req, t) == 0);

	req.kind = SK_REQ_ADD_PCI;
	req.u.pci = (struct sk_pci){ 1, 0, 3, 0, 18 };
	assert(apply_ok(s, &req, t) == 0);
	req.u.pci = (struct sk_pci){ 1, 0, 3, 1, 18 };
	assert(apply_ok(s, &req, t) == 0);

	req.kind = SK_REQ_STAGE;
	req.u.stage.image = (struct sk_image){ 1, 7, 0 };
	req.u.stage.manifest = make_manifest();
	assert(apply_ok(s, &req, t) == 0);
}

/* Exhaust all 6 states x 9 operations = 54 transition matrix cells. */
static void test_54_state_ioctl_matrix(void)
{
	struct sk_topology topo = make_topology();
	const uint32_t states[6] = {
		SK_STATE_CONFIGURING, SK_STATE_PARKED, SK_STATE_RUNNING,
		SK_STATE_STOPPED, SK_STATE_QUARANTINED, SK_STATE_RELEASED,
	};
	const enum sk_req_kind ops[9] = {
		SK_REQ_STATE, SK_REQ_ADD_CPU, SK_REQ_ADD_RAM,
		SK_REQ_ADD_PCI, SK_REQ_STAGE, SK_REQ_PARK,
		SK_REQ_START, SK_REQ_STOP, SK_REQ_RELEASE,
	};

	for (size_t si = 0; si < 6; si++) {
		for (size_t oi = 0; oi < 9; oi++) {
			struct sk_session s;
			assert(sk_session_init(&s) == 0);
			configure_valid(&s, &topo);

			if (states[si] == SK_STATE_PARKED) {
				struct sk_request p = { .kind = SK_REQ_PARK, .u.id = { 1 } };
				assert(apply_ok(&s, &p, &topo) == 0);
			} else if (states[si] == SK_STATE_RUNNING) {
				struct sk_request p = { .kind = SK_REQ_PARK, .u.id = { 1 } };
				struct sk_request st = { .kind = SK_REQ_START, .u.cpu = { 1, 10, 10 } };
				assert(apply_ok(&s, &p, &topo) == 0);
				assert(apply_ok(&s, &st, &topo) == 0);
			} else if (states[si] == SK_STATE_STOPPED) {
				struct sk_request p = { .kind = SK_REQ_PARK, .u.id = { 1 } };
				struct sk_request sp = { .kind = SK_REQ_STOP, .u.id = { 1 } };
				assert(apply_ok(&s, &p, &topo) == 0);
				assert(apply_ok(&s, &sp, &topo) == 0);
			} else if (states[si] == SK_STATE_QUARANTINED) {
				struct sk_request p = { .kind = SK_REQ_PARK, .u.id = { 1 } };
				struct sk_request st = { .kind = SK_REQ_START, .u.cpu = { 1, 10, 10 } };
				struct sk_request sp = { .kind = SK_REQ_STOP, .u.id = { 1 } };
				struct sk_effect_plan plan;
				struct sk_effect_result res = { 0 };
				assert(apply_ok(&s, &p, &topo) == 0);
				assert(apply_ok(&s, &st, &topo) == 0);
				assert(sk_prepare_transition(&s, &sp, &topo, &plan) == 0);
				res.op = plan.op;
				res.dma_fenced = true;
				res.timed_out_cpu_mask = 1ULL << 0;
				assert(sk_complete_transition(&s, &plan, &res) == -ETIMEDOUT);
			} else if (states[si] == SK_STATE_RELEASED) {
				struct sk_request rel = { .kind = SK_REQ_RELEASE, .u.id = { 1 } };
				assert(apply_ok(&s, &rel, &topo) == 0);
			}
			assert(s.state == states[si]);

			struct sk_request req;
			memset(&req, 0, sizeof(req));
			req.kind = ops[oi];
			uint64_t g = s.generation;
			switch (ops[oi]) {
			case SK_REQ_STATE: break;
			case SK_REQ_ADD_CPU: req.u.cpu = (struct sk_cpu){ g, 12, 12 }; break;
			case SK_REQ_ADD_RAM: req.u.ram = (struct sk_ram){ g, 0x10000000ULL, 0x10000ULL, 0, SK_RAM_KIND_USABLE }; break;
			case SK_REQ_ADD_PCI: req.u.pci = (struct sk_pci){ g, 0, 8, 0, 19 }; break;
			case SK_REQ_STAGE:
				req.u.stage.image = (struct sk_image){ g, 9, 0 };
				req.u.stage.manifest = make_manifest();
				break;
			case SK_REQ_PARK: req.u.id = (struct sk_id){ g }; break;
			case SK_REQ_START: req.u.cpu = (struct sk_cpu){ g, 10, 10 }; break;
			case SK_REQ_STOP: req.u.id = (struct sk_id){ g }; break;
			case SK_REQ_RELEASE: req.u.id = (struct sk_id){ g }; break;
			}

			int rc = sk_validate_request(&s, &req, &topo);
			bool expected_ok = false;
			if (ops[oi] == SK_REQ_STATE)
				expected_ok = true;
			else if (states[si] == SK_STATE_CONFIGURING &&
				 (ops[oi] == SK_REQ_ADD_CPU || ops[oi] == SK_REQ_ADD_RAM ||
				  ops[oi] == SK_REQ_ADD_PCI || ops[oi] == SK_REQ_STAGE ||
				  ops[oi] == SK_REQ_PARK || ops[oi] == SK_REQ_RELEASE))
				expected_ok = true;
			else if (states[si] == SK_STATE_PARKED &&
				 (ops[oi] == SK_REQ_START || ops[oi] == SK_REQ_STOP))
				expected_ok = true;
			else if (states[si] == SK_STATE_RUNNING && ops[oi] == SK_REQ_STOP)
				expected_ok = true;
			else if (states[si] == SK_STATE_STOPPED && ops[oi] == SK_REQ_RELEASE)
				expected_ok = true;

			if (expected_ok)
				assert(rc == 0);
			else
				assert(rc != 0);
		}
	}
}

static void test_faults_dma_and_invariants(void)
{
	struct sk_topology topo = make_topology();
	struct sk_session s;
	assert(sk_session_init(&s) == 0);

	/* Reject unaligned RAM, unknown flags, and ACPI DMA flag. */
	struct sk_request bad_ram = { .kind = SK_REQ_ADD_RAM, .u.ram = { 1, 0x100, 0x1000, 0, SK_RAM_KIND_USABLE } };
	assert(sk_validate_request(&s, &bad_ram, &topo) == -EINVAL);
	bad_ram.u.ram = (struct sk_ram){ 1, 0, 0x1000, 0, SK_RAM_KIND_USABLE | (1U << 17) };
	assert(sk_validate_request(&s, &bad_ram, &topo) == -EINVAL);
	bad_ram.u.ram = (struct sk_ram){ 1, 0, 0x1000, 2, SK_RAM_KIND_ACPI_RECLAIM | SK_RAM_FLAG_ALLOW_DMA };
	assert(sk_validate_request(&s, &bad_ram, &topo) == -EINVAL);

	/* Reject spoofed BDF not in authoritative group 18. */
	struct sk_request bad_pci = { .kind = SK_REQ_ADD_PCI, .u.pci = { 1, 0, 3, 2, 18 } };
	assert(sk_validate_request(&s, &bad_pci, &topo) == -EINVAL);

	/* Configure valid session with adjacent slices spanning manifest range[1]. */
	configure_valid(&s, &topo);

	/* Park succeeds -> exact 1 DMA mapping (only first 64 MiB slice had ALLOW_DMA). */
	struct sk_request park = { .kind = SK_REQ_PARK, .u.id = { 1 } };
	assert(apply_ok(&s, &park, &topo) == 0);
	assert(s.dma_active);
	assert(s.dma_active_count == 1);
	assert(s.dma_mappings[0].base == 0x100000000ULL);
	assert(s.dma_mappings[0].len == 0x04000000ULL);

	/* Start + FD close while Running marks orphaned and retains leases! */
	struct sk_request start = { .kind = SK_REQ_START, .u.cpu = { 1, 10, 10 } };
	assert(apply_ok(&s, &start, &topo) == 0);
	assert(!sk_session_mark_fd_close(&s));
	assert(s.orphaned);
	assert(s.state == SK_STATE_RUNNING);

	/* Stop with FLR failure fences DMA and quarantines! */
	struct sk_request stop = { .kind = SK_REQ_STOP, .u.id = { 1 } };
	struct sk_effect_plan plan;
	struct sk_effect_result res = { 0 };
	assert(sk_prepare_transition(&s, &stop, &topo, &plan) == 0);
	res.op = plan.op;
	res.dma_fenced = true;
	res.flr_failed = true;
	assert(sk_complete_transition(&s, &plan, &res) == -EIO);
	assert(s.state == SK_STATE_QUARANTINED);
	assert(!s.dma_active);
	assert(s.cpus[0].state == SK_CPU_PARKED_RETURN);
	assert(s.cpus[1].state == SK_CPU_PARKED_RETURN);

	/* P0-4: Single-use, generation-bound transition token tests! */
	assert(sk_session_init(&s) == 0);
	struct sk_request add_cpu = { .kind = SK_REQ_ADD_CPU, .u.cpu = { 1, 10, 10 } };
	struct sk_effect_plan p1, p2;
	struct sk_effect_result ok_res = { .op = SK_EFFECT_RECORD_CPU, .status = 0 };
	assert(sk_prepare_transition(&s, &add_cpu, &topo, &p1) == 0);
	/* Concurrent prepare while p1 is pending MUST fail with -EBUSY! */
	assert(sk_prepare_transition(&s, &add_cpu, &topo, &p2) == -EBUSY);
	assert(sk_complete_transition(&s, &p1, &ok_res) == 0);
	assert(s.cpu_count == 1);
	/* Duplicate completion of the SAME plan p1 MUST fail with -ESTALE and not add slot 2! */
	assert(sk_complete_transition(&s, &p1, &ok_res) == -ESTALE);
	assert(s.cpu_count == 1);

	/* Prepare ADD_CPU, cancel, RELEASE session, then try completing old plan -> MUST fail! */
	struct sk_request add_cpu2 = { .kind = SK_REQ_ADD_CPU, .u.cpu = { 1, 11, 11 } };
	assert(sk_prepare_transition(&s, &add_cpu2, &topo, &p2) == 0);
	assert(sk_cancel_transition(&s, s.session_id, p2.token) == 0);
	struct sk_request rel1 = { .kind = SK_REQ_RELEASE, .u.id = { 1 } };
	assert(apply_ok(&s, &rel1, &topo) == 0);
	assert(s.state == SK_STATE_RELEASED);
	assert(sk_complete_transition(&s, &p2, &ok_res) == -ESTALE);
	assert(s.state == SK_STATE_RELEASED);
	assert(s.cpu_count == 0);

	/* P0-2: Cross-session plan replay AND tampered receipt MUST be rejected! */
	struct sk_session sa, sb;
	assert(sk_session_init(&sa) == 0);
	assert(sk_session_init(&sb) == 0);
	assert(sa.session_id != sb.session_id);
	struct sk_effect_plan pa, pb;
	assert(sk_prepare_transition(&sa, &add_cpu, &topo, &pa) == 0);
	assert(sk_prepare_transition(&sb, &add_cpu, &topo, &pb) == 0);
	/* Completing sb with sa's receipt MUST fail with -ESTALE! */
	assert(sk_complete_transition(&sb, &pa, &ok_res) == -ESTALE);
	/* Tampering caller's receipt CPU field has NO effect: commit uses session->pending_plan! */
	pa.req.u.cpu.apic = 99;
	assert(sk_complete_transition(&sa, &pa, &ok_res) == 0);
	assert(sa.cpus[0].apic_id == 10);

	/* P0-1: Unfenced STOP with timeout mask OR flr_failed MUST preserve active DMA! */
	assert(sk_session_init(&s) == 0);
	configure_valid(&s, &topo);
	assert(apply_ok(&s, &park, &topo) == 0);
	assert(apply_ok(&s, &start, &topo) == 0);
	assert(sk_prepare_transition(&s, &stop, &topo, &plan) == 0);
	memset(&res, 0, sizeof(res));
	res.op = plan.op;
	res.status = -EIO;
	res.dma_fenced = false;
	res.timed_out_cpu_mask = 1ULL << 0;
	res.flr_failed = true;
	assert(sk_complete_transition(&s, &plan, &res) == -EIO);
	assert(s.state == SK_STATE_QUARANTINED);
	assert(s.dma_active); /* Active DMA MUST remain preserved when dma_fenced==false! */
	assert(s.cpus[0].state == SK_CPU_QUARANTINED);

	/* P0-1b: Fenced generic STOP failure without return confirmation quarantines every unconfirmed CPU! */
	assert(sk_session_init(&s) == 0);
	configure_valid(&s, &topo);
	assert(apply_ok(&s, &park, &topo) == 0);
	assert(apply_ok(&s, &start, &topo) == 0);
	assert(sk_prepare_transition(&s, &stop, &topo, &plan) == 0);
	memset(&res, 0, sizeof(res));
	res.op = plan.op;
	res.status = -EIO;
	res.dma_fenced = true;
	assert(sk_complete_transition(&s, &plan, &res) == -EIO);
	assert(s.state == SK_STATE_QUARANTINED);
	assert(!s.dma_active);
	assert(s.cpus[0].state == SK_CPU_QUARANTINED);
	assert(s.cpus[1].state == SK_CPU_QUARANTINED);

	/* Generation overflow on populated Stopped session must not mutate CPU slots. */
	assert(sk_session_init(&s) == 0);
	configure_valid(&s, &topo);
	assert(apply_ok(&s, &park, &topo) == 0);
	assert(apply_ok(&s, &stop, &topo) == 0);
	s.generation = UINT64_MAX;
	struct sk_request rel = { .kind = SK_REQ_RELEASE, .u.id = { UINT64_MAX } };
	assert(sk_validate_request(&s, &rel, &topo) == -EOVERFLOW);
	assert(s.cpus[0].state == SK_CPU_PARKED_RETURN);
	assert(s.cpus[1].state == SK_CPU_PARKED_RETURN);

	/* R8-P1-08: Direct raw PARK completion with negative status and an out-of-range
	 * timed_out_cpu_mask bit (bit 2 on a 2-CPU session) MUST quarantine and return error! */
	assert(sk_session_init(&s) == 0);
	configure_valid(&s, &topo);
	assert(s.cpu_count == 2);
	assert(sk_prepare_transition(&s, &park, &topo, &plan) == 0);
	assert(plan.op == SK_EFFECT_PARK_AND_MAP_DMA);
	memset(&res, 0, sizeof(res));
	res.op = plan.op;
	res.status = -EIO;
	res.timed_out_cpu_mask = (1ULL << 2); /* Out-of-range bit 2 on 2-CPU session! */
	assert(sk_complete_transition(&s, &plan, &res) == -EIO);
	assert(s.state == SK_STATE_QUARANTINED);
	assert(s.cpus[0].state == SK_CPU_QUARANTINED);
	assert(s.cpus[1].state == SK_CPU_QUARANTINED);

	/* R9-P2-10: Direct raw STOP completion with status=0, dma_fenced=true, and out-of-range
	 * timed_out_cpu_mask bit (bit 2 on a 2-CPU session) MUST quarantine and return -EINVAL! */
	assert(sk_session_init(&s) == 0);
	configure_valid(&s, &topo);
	assert(apply_ok(&s, &park, &topo) == 0);
	assert(apply_ok(&s, &start, &topo) == 0);
	assert(sk_prepare_transition(&s, &stop, &topo, &plan) == 0);
	assert(plan.op == SK_EFFECT_FENCE_STOP_AND_FLR);
	memset(&res, 0, sizeof(res));
	res.op = plan.op;
	res.status = 0;
	res.dma_fenced = true;
	res.timed_out_cpu_mask = (1ULL << 2);
	assert(sk_complete_transition(&s, &plan, &res) == -EINVAL);
	assert(s.state == SK_STATE_QUARANTINED);
	assert(s.cpus[0].state == SK_CPU_QUARANTINED);
	assert(s.cpus[1].state == SK_CPU_QUARANTINED);

	/* R9-P2-10b: Direct raw STOP completion with status=0, dma_fenced=true, has_explicit_return_mask=true,
	 * and out-of-range confirmed_returned_mask bit (bit 2 alongside valid bits 0..1) MUST quarantine! */
	assert(sk_session_init(&s) == 0);
	configure_valid(&s, &topo);
	assert(apply_ok(&s, &park, &topo) == 0);
	assert(apply_ok(&s, &start, &topo) == 0);
	assert(sk_prepare_transition(&s, &stop, &topo, &plan) == 0);
	memset(&res, 0, sizeof(res));
	res.op = plan.op;
	res.status = 0;
	res.dma_fenced = true;
	res.has_explicit_return_mask = true;
	res.confirmed_returned_mask = 0x3ULL | (1ULL << 2);
	assert(sk_complete_transition(&s, &plan, &res) == -EINVAL);
	assert(s.state == SK_STATE_QUARANTINED);
	assert(s.cpus[0].state == SK_CPU_QUARANTINED);
	assert(s.cpus[1].state == SK_CPU_QUARANTINED);
	/* R26-P0-03: Reject bootstrap CR3 >= 4 GiB to prevent 32-bit protected-mode truncation. */
	assert(sk_session_init(&s) == 0);
	{
		struct sk_topology high_topo = topo;
		high_topo.pools[high_topo.pool_count].pool_id = 9;
		high_topo.pools[high_topo.pool_count].range.base = 0x200000000ULL;
		high_topo.pools[high_topo.pool_count].range.len = 0x01000000ULL;
		high_topo.pools[high_topo.pool_count].range.kind = SK_RAM_KIND_USABLE;
		high_topo.pool_count++;

		struct sk_request bad_cr3 = { .kind = SK_REQ_STAGE };
		bad_cr3.u.stage.image.generation = 1;
		bad_cr3.u.stage.image.fd = 3;
		bad_cr3.u.stage.manifest.bsp_linux_cpu = 2;
		bad_cr3.u.stage.manifest.bsp_apic_id = 2;
		bad_cr3.u.stage.manifest.entry_phys = 0x200000000ULL;
		bad_cr3.u.stage.manifest.stack_top_phys = 0x200200000ULL;
		bad_cr3.u.stage.manifest.cr3_phys = 0x200100000ULL; /* >= 4 GiB -> MUST FAIL */
		bad_cr3.u.stage.manifest.hob_phys = 0x200300000ULL;
		bad_cr3.u.stage.manifest.range_count = 1;
		bad_cr3.u.stage.manifest.ranges[0].base = 0x200000000ULL;
		bad_cr3.u.stage.manifest.ranges[0].len = 0x01000000ULL;
		bad_cr3.u.stage.manifest.ranges[0].kind = SK_RAM_KIND_USABLE;
		assert(sk_validate_request(&s, &bad_cr3, &high_topo) == -EINVAL);
	}
}

int main(void)
{
	test_54_state_ioctl_matrix();
	test_faults_dma_and_invariants();
	printf("kernel pure-C state machine tests passed (54/54 matrix + faults + invariants)\n");
	return 0;
}
