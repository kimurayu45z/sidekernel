/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Offline stdin/stdout differential replay driver for sidekernel_state.c.
 * Reads one SKR1 binary trace from stdin, executes every step through
 * sk_prepare_transition() + sk_complete_transition(), and writes canonical
 * sorted SKS1 snapshots to stdout for byte-for-byte Rust/C comparison.
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../sidekernel_state.h"

static bool rd_exact(void *dst, size_t n)
{
	return n == 0 || fread(dst, 1, n, stdin) == n;
}
static bool rd_u8(uint8_t *v) { return rd_exact(v, 1); }
static bool rd_u16(uint16_t *v)
{
	uint8_t b[2];
	if (!rd_exact(b, 2)) return false;
	*v = (uint16_t)b[0] | ((uint16_t)b[1] << 8);
	return true;
}
static bool rd_u32(uint32_t *v)
{
	uint8_t b[4];
	if (!rd_exact(b, 4)) return false;
	*v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
	     ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
	return true;
}
static bool rd_i32(int32_t *v)
{
	uint32_t u;
	if (!rd_u32(&u)) return false;
	*v = (int32_t)u;
	return true;
}
static bool rd_u64(uint64_t *v)
{
	uint8_t b[8];
	if (!rd_exact(b, 8)) return false;
	*v = (uint64_t)b[0] | ((uint64_t)b[1] << 8) |
	     ((uint64_t)b[2] << 16) | ((uint64_t)b[3] << 24) |
	     ((uint64_t)b[4] << 32) | ((uint64_t)b[5] << 40) |
	     ((uint64_t)b[6] << 48) | ((uint64_t)b[7] << 56);
	return true;
}

static bool rd_k64(__u64 *v)
{
	uint64_t tmp = 0;
	if (!rd_u64(&tmp))
		return false;
	*v = (__u64)tmp;
	return true;
}

static void wr_u8(uint8_t v) { (void)fwrite(&v, 1, 1, stdout); }
static void wr_u16(uint16_t v)
{
	uint8_t b[2] = { (uint8_t)(v & 0xFFU), (uint8_t)((v >> 8) & 0xFFU) };
	(void)fwrite(b, 1, 2, stdout);
}
static void wr_u32(uint32_t v)
{
	uint8_t b[4] = {
		(uint8_t)(v & 0xFFU), (uint8_t)((v >> 8) & 0xFFU),
		(uint8_t)((v >> 16) & 0xFFU), (uint8_t)((v >> 24) & 0xFFU)
	};
	(void)fwrite(b, 1, 4, stdout);
}
static void wr_i32(int32_t v) { wr_u32((uint32_t)v); }
static void wr_u64(uint64_t v)
{
	uint8_t b[8];
	for (int i = 0; i < 8; i++)
		b[i] = (uint8_t)((v >> (i * 8)) & 0xFFU);
	(void)fwrite(b, 1, 8, stdout);
}

static void wr_range(const struct sk_phys_range *r)
{
	wr_u64(r->base);
	wr_u64(r->len);
	wr_u32(r->kind);
}

static int cmp_range(const void *a, const void *b)
{
	const struct sk_phys_range *ra = (const struct sk_phys_range *)a;
	const struct sk_phys_range *rb = (const struct sk_phys_range *)b;
	if (ra->kind != rb->kind) return (ra->kind < rb->kind) ? -1 : 1;
	if (ra->base != rb->base) return (ra->base < rb->base) ? -1 : 1;
	if (ra->len != rb->len) return (ra->len < rb->len) ? -1 : 1;
	return 0;
}

static int cmp_pci(const void *a, const void *b)
{
	const struct sk_leased_pci *pa = (const struct sk_leased_pci *)a;
	const struct sk_leased_pci *pb = (const struct sk_leased_pci *)b;
	if (pa->bdf.seg != pb->bdf.seg) return (pa->bdf.seg < pb->bdf.seg) ? -1 : 1;
	if (pa->bdf.bus != pb->bdf.bus) return (pa->bdf.bus < pb->bdf.bus) ? -1 : 1;
	if (pa->bdf.devfn != pb->bdf.devfn) return (pa->bdf.devfn < pb->bdf.devfn) ? -1 : 1;
	return 0;
}

struct cpu_entry {
	uint32_t linux_cpu;
	struct sk_slot slot;
};

static int cmp_cpu(const void *a, const void *b)
{
	const struct cpu_entry *ca = (const struct cpu_entry *)a;
	const struct cpu_entry *cb = (const struct cpu_entry *)b;
	if (ca->slot.apic_id != cb->slot.apic_id)
		return (ca->slot.apic_id < cb->slot.apic_id) ? -1 : 1;
	return 0;
}

static void write_snapshot(const struct sk_session *s, int32_t ret_errno)
{
	wr_i32(ret_errno);
	wr_u64(s->generation);
	wr_u32(s->state);
	wr_i32(s->last_error);
	wr_u8(s->orphaned ? 1U : 0U);
	wr_u8(s->dma_active ? 1U : 0U);

	/* CPUs sorted by APIC ID. */
	struct cpu_entry cpus[SK_MAX_CPUS];
	for (uint32_t i = 0; i < s->cpu_count; i++) {
		cpus[i].linux_cpu = s->cpu_linux_ids[i];
		cpus[i].slot = s->cpus[i];
	}
	qsort(cpus, s->cpu_count, sizeof(cpus[0]), cmp_cpu);
	wr_u32(s->cpu_count);
	for (uint32_t i = 0; i < s->cpu_count; i++) {
		wr_u32(cpus[i].linux_cpu);
		wr_u64(cpus[i].slot.generation);
		wr_u32(cpus[i].slot.apic_id);
		wr_u32(cpus[i].slot.state);
		wr_u64(cpus[i].slot.entry_phys);
		wr_u64(cpus[i].slot.stack_top_phys);
		wr_u64(cpus[i].slot.cr3_phys);
		wr_u64(cpus[i].slot.hob_phys);
		wr_u64(cpus[i].slot.acknowledged_gen);
		wr_u64(cpus[i].slot.reserved);
	}

	/* Leased RAM sorted by (kind, base, len). */
	struct sk_phys_range ram[SK_MAX_RAM_LEASES];
	memcpy(ram, s->leased_ram, s->ram_count * sizeof(ram[0]));
	qsort(ram, s->ram_count, sizeof(ram[0]), cmp_range);
	wr_u32(s->ram_count);
	for (uint32_t i = 0; i < s->ram_count; i++)
		wr_range(&ram[i]);

	/* DMA allowlist sorted. */
	struct sk_phys_range allow[SK_MAX_RAM_LEASES];
	memcpy(allow, s->dma_allowlist, s->dma_allow_count * sizeof(allow[0]));
	qsort(allow, s->dma_allow_count, sizeof(allow[0]), cmp_range);
	wr_u32(s->dma_allow_count);
	for (uint32_t i = 0; i < s->dma_allow_count; i++)
		wr_range(&allow[i]);

	/* Active DMA sorted. */
	struct sk_phys_range active[SK_MAX_RAM_LEASES];
	memcpy(active, s->dma_mappings, s->dma_active_count * sizeof(active[0]));
	qsort(active, s->dma_active_count, sizeof(active[0]), cmp_range);
	wr_u32(s->dma_active_count);
	for (uint32_t i = 0; i < s->dma_active_count; i++)
		wr_range(&active[i]);

	/* Leased PCI sorted by BDF. */
	struct sk_leased_pci pcis[SK_MAX_PCI_LEASES];
	memcpy(pcis, s->leased_pci, s->pci_count * sizeof(pcis[0]));
	qsort(pcis, s->pci_count, sizeof(pcis[0]), cmp_pci);
	wr_u32(s->pci_count);
	for (uint32_t i = 0; i < s->pci_count; i++) {
		wr_u16(pcis[i].bdf.seg);
		wr_u8(pcis[i].bdf.bus);
		wr_u8(pcis[i].bdf.devfn);
		wr_u32(pcis[i].group_id);
	}

	/* Staged image (0 or 1). */
	if (s->image_staged) {
		wr_u32(1);
		wr_u64(s->staged_generation);
		wr_u32(s->staged.bsp_linux_cpu);
		wr_u32(s->staged.bsp_apic_id);
		wr_u64(s->staged.entry_phys);
		wr_u64(s->staged.stack_top_phys);
		wr_u64(s->staged.cr3_phys);
		wr_u64(s->staged.hob_phys);
		wr_u32(s->staged.range_count);
		for (uint32_t i = 0; i < s->staged.range_count; i++)
			wr_range(&s->staged.ranges[i]);
	} else {
		wr_u32(0);
	}
}

struct fault_rec {
	uint8_t effect;
	int32_t status;
	uint32_t timeout_count;
	uint32_t timeout_apics[SK_MAX_CPUS];
	uint8_t flr_failed;
	uint8_t dma_fenced;
	uint8_t has_explicit_return_mask;
	uint32_t confirmed_count;
	uint32_t confirmed_apics[SK_MAX_CPUS];
};

static int run_one_req(
	struct sk_session *s,
	const struct sk_request *req,
	const struct sk_topology *topo,
	const struct fault_rec *faults,
	uint32_t fault_count)
{
	struct sk_effect_plan plan;
	int rc = sk_prepare_transition(s, req, topo, &plan);
	if (rc != 0)
		return rc;
	if (plan.op == SK_EFFECT_NONE)
		return 0;

	struct sk_effect_result res;
	memset(&res, 0, sizeof(res));
	res.op = plan.op;
	res.status = 0;
	res.dma_fenced = true;

	for (uint32_t f = 0; f < fault_count; f++) {
		if (faults[f].effect == (uint8_t)plan.op) {
			res.status = faults[f].status;
			res.flr_failed = faults[f].flr_failed != 0;
			res.dma_fenced = faults[f].dma_fenced != 0;
			res.has_explicit_return_mask = faults[f].has_explicit_return_mask != 0;
			for (uint32_t t = 0; t < faults[f].timeout_count; t++) {
				for (uint32_t ci = 0; ci < s->cpu_count; ci++) {
					if (s->cpus[ci].apic_id == faults[f].timeout_apics[t])
						res.timed_out_cpu_mask |= (1ULL << ci);
				}
			}
			for (uint32_t c = 0; c < faults[f].confirmed_count; c++) {
				for (uint32_t ci = 0; ci < s->cpu_count; ci++) {
					if (s->cpus[ci].apic_id == faults[f].confirmed_apics[c])
						res.confirmed_returned_mask |= (1ULL << ci);
				}
			}
			break;
		}
	}
	return sk_complete_transition(s, &plan, &res);
}

int main(void)
{
	uint8_t magic[4];
	if (!rd_exact(magic, 4) || memcmp(magic, "SKR3", 4) != 0)
		return 2;

	uint64_t initial_gen = 1;
	uint8_t direct_msi = 1;
	if (!rd_u64(&initial_gen) || !rd_u8(&direct_msi) || initial_gen == 0)
		return 2;

	struct sk_topology topo;
	memset(&topo, 0, sizeof(topo));
	topo.direct_physical_msi = direct_msi != 0;

	if (!rd_u32(&topo.host_cpu_count) || topo.host_cpu_count > SK_MAX_HOST_CPUS)
		return 2;
	for (uint32_t i = 0; i < topo.host_cpu_count; i++) {
		if (!rd_u32(&topo.host_cpus[i].linux_cpu) || !rd_u32(&topo.host_cpus[i].apic_id))
			return 2;
	}

	if (!rd_u32(&topo.pool_count) || topo.pool_count > SK_MAX_RAM_POOLS)
		return 2;
	for (uint32_t i = 0; i < topo.pool_count; i++) {
		if (!rd_u32(&topo.pools[i].pool_id) ||
		    !rd_u64(&topo.pools[i].range.base) ||
		    !rd_u64(&topo.pools[i].range.len) ||
		    !rd_u32(&topo.pools[i].range.kind))
			return 2;
	}

	if (!rd_u32(&topo.group_count) || topo.group_count > SK_MAX_PCI_GROUPS)
		return 2;
	for (uint32_t i = 0; i < topo.group_count; i++) {
		if (!rd_u32(&topo.groups[i].group_id) ||
		    !rd_u32(&topo.groups[i].member_count) ||
		    topo.groups[i].member_count > SK_MAX_GROUP_MEMBERS)
			return 2;
		for (uint32_t j = 0; j < topo.groups[i].member_count; j++) {
			if (!rd_u16(&topo.groups[i].members[j].seg) ||
			    !rd_u8(&topo.groups[i].members[j].bus) ||
			    !rd_u8(&topo.groups[i].members[j].devfn))
				return 2;
		}
	}

	struct sk_session sess;
	if (sk_session_init(&sess) != 0)
		return 3;
	sess.generation = initial_gen;

	uint32_t step_count = 0;
	if (!rd_u32(&step_count))
		return 2;

	/* Write SKS1 stream header. */
	(void)fwrite("SKS1", 1, 4, stdout);
	wr_u32(step_count);

	for (uint32_t si = 0; si < step_count; si++) {
		uint8_t op = 0;
		if (!rd_u8(&op))
			return 2;
		struct sk_request req;
		memset(&req, 0, sizeof(req));
		bool is_fd_close = false;

		switch (op) {
		case 0:
			req.kind = SK_REQ_STATE;
			break;
		case 1:
			req.kind = SK_REQ_ADD_CPU;
			if (!rd_k64(&req.u.cpu.generation) || !rd_u32(&req.u.cpu.cpu) || !rd_u32(&req.u.cpu.apic))
				return 2;
			break;
		case 2:
			req.kind = SK_REQ_ADD_RAM;
			if (!rd_k64(&req.u.ram.generation) || !rd_k64(&req.u.ram.off) ||
			    !rd_k64(&req.u.ram.len) || !rd_u32(&req.u.ram.pool) || !rd_u32(&req.u.ram.kind))
				return 2;
			break;
		case 3:
			req.kind = SK_REQ_ADD_PCI;
			if (!rd_k64(&req.u.pci.generation) || !rd_u16(&req.u.pci.seg) ||
			    !rd_u8(&req.u.pci.bus) || !rd_u8(&req.u.pci.devfn) || !rd_u32(&req.u.pci.group))
				return 2;
			break;
		case 4: {
			req.kind = SK_REQ_STAGE;
			if (!rd_k64(&req.u.stage.image.generation) ||
			    !rd_i32(&req.u.stage.image.fd) ||
			    !rd_u32(&req.u.stage.image.reserved) ||
			    !rd_u32(&req.u.stage.manifest.bsp_linux_cpu) ||
			    !rd_u32(&req.u.stage.manifest.bsp_apic_id) ||
			    !rd_u64(&req.u.stage.manifest.entry_phys) ||
			    !rd_u64(&req.u.stage.manifest.stack_top_phys) ||
			    !rd_u64(&req.u.stage.manifest.cr3_phys) ||
			    !rd_u64(&req.u.stage.manifest.hob_phys) ||
			    !rd_u32(&req.u.stage.manifest.range_count) ||
			    req.u.stage.manifest.range_count > SK_MAX_STAGED_RANGES)
				return 2;
			for (uint32_t r = 0; r < req.u.stage.manifest.range_count; r++) {
				if (!rd_u64(&req.u.stage.manifest.ranges[r].base) ||
				    !rd_u64(&req.u.stage.manifest.ranges[r].len) ||
				    !rd_u32(&req.u.stage.manifest.ranges[r].kind))
					return 2;
			}
			break;
		}
		case 5:
			req.kind = SK_REQ_PARK;
			if (!rd_k64(&req.u.id.generation))
				return 2;
			break;
		case 6:
			req.kind = SK_REQ_START;
			if (!rd_k64(&req.u.cpu.generation) || !rd_u32(&req.u.cpu.cpu) || !rd_u32(&req.u.cpu.apic))
				return 2;
			break;
		case 7:
			req.kind = SK_REQ_STOP;
			if (!rd_k64(&req.u.id.generation))
				return 2;
			break;
		case 8:
			req.kind = SK_REQ_RELEASE;
			if (!rd_k64(&req.u.id.generation))
				return 2;
			break;
		case 9:
			is_fd_close = true;
			break;
		default:
			return 2;
		}

		uint32_t fcount = 0;
		if (!rd_u32(&fcount) || fcount > 4)
			return 2;
		struct fault_rec faults[4];
		memset(faults, 0, sizeof(faults));
		for (uint32_t f = 0; f < fcount; f++) {
			if (!rd_u8(&faults[f].effect) ||
			    !rd_i32(&faults[f].status) ||
			    !rd_u32(&faults[f].timeout_count) ||
			    faults[f].timeout_count > SK_MAX_CPUS)
				return 2;
			/* R8-P2-07: Enforce identical supported fault effect vocabulary as Rust adapter. */
			if (faults[f].effect != (uint8_t)SK_EFFECT_ATTACH_PCI &&
			    faults[f].effect != (uint8_t)SK_EFFECT_PARK_AND_MAP_DMA &&
			    faults[f].effect != (uint8_t)SK_EFFECT_FENCE_STOP_AND_FLR &&
			    faults[f].effect != (uint8_t)SK_EFFECT_RELEASE_ALL)
				return 2;
			for (uint32_t t = 0; t < faults[f].timeout_count; t++) {
				if (!rd_u32(&faults[f].timeout_apics[t]))
					return 2;
			}
			if (!rd_u8(&faults[f].flr_failed) || faults[f].flr_failed > 1 ||
			    !rd_u8(&faults[f].dma_fenced) || faults[f].dma_fenced > 1 ||
			    !rd_u8(&faults[f].has_explicit_return_mask) || faults[f].has_explicit_return_mask > 1 ||
			    !rd_u32(&faults[f].confirmed_count) || faults[f].confirmed_count > SK_MAX_CPUS)
				return 2;
			for (uint32_t c = 0; c < faults[f].confirmed_count; c++) {
				if (!rd_u32(&faults[f].confirmed_apics[c]))
					return 2;
			}
		}

		int rc = 0;
		if (is_fd_close) {
			if (sk_session_mark_fd_close(&sess)) {
				if (sess.state == SK_STATE_PARKED) {
					struct sk_request stop_r = { .kind = SK_REQ_STOP, .u.id = { sess.generation } };
					int src = run_one_req(&sess, &stop_r, &topo, faults, fcount);
					if (src == 0) {
						struct sk_request rel_r = { .kind = SK_REQ_RELEASE, .u.id = { sess.generation } };
						(void)run_one_req(&sess, &rel_r, &topo, faults, fcount);
					}
				} else if (sess.state == SK_STATE_CONFIGURING || sess.state == SK_STATE_STOPPED) {
					struct sk_request rel_r = { .kind = SK_REQ_RELEASE, .u.id = { sess.generation } };
					(void)run_one_req(&sess, &rel_r, &topo, faults, fcount);
				}
			}
			rc = 0;
		} else {
			rc = run_one_req(&sess, &req, &topo, faults, fcount);
		}
		write_snapshot(&sess, rc);
	}

	/* Reject any trailing bytes in the SKR2 input stream (P2-3). */
	uint8_t trailing = 0;
	if (fread(&trailing, 1, 1, stdin) != 0)
		return 2;

	fflush(stdout);
	return 0;
}
