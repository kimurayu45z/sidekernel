/* SPDX-License-Identifier: GPL-2.0 */
#include "sidekernel_state.h"

#ifndef __KERNEL__
#include <errno.h>
#include <string.h>
#endif

static uint64_t g_next_session_id = 1ULL;

static bool range_end(const struct sk_phys_range *r, uint64_t *end_out)
{
	if (!r || r->len == 0)
		return false;
	if (r->base > UINT64_MAX - r->len)
		return false;
	*end_out = r->base + r->len;
	return true;
}

static bool range_is_page_aligned(const struct sk_phys_range *r)
{
	uint64_t end;
	if (!range_end(r, &end))
		return false;
	return (r->base & 0xFFFULL) == 0 && (r->len & 0xFFFULL) == 0;
}

static bool range_contains(const struct sk_phys_range *outer, const struct sk_phys_range *inner)
{
	uint64_t outer_end, inner_end;
	if (!range_end(outer, &outer_end) || !range_end(inner, &inner_end))
		return false;
	return inner->base >= outer->base && inner_end <= outer_end;
}

static bool range_overlaps(const struct sk_phys_range *a, const struct sk_phys_range *b)
{
	uint64_t a_end, b_end;
	if (!range_end(a, &a_end) || !range_end(b, &b_end))
		return true;
	return a->base < b_end && b->base < a_end;
}

static bool bdf_equal(struct sk_pci_bdf a, struct sk_pci_bdf b)
{
	return a.seg == b.seg && a.bus == b.bus && a.devfn == b.devfn;
}

static const struct sk_ram_pool_desc *find_pool(const struct sk_topology *topo, uint32_t pool_id)
{
	uint32_t i;
	for (i = 0; i < topo->pool_count; i++) {
		if (topo->pools[i].pool_id == pool_id)
			return &topo->pools[i];
	}
	return NULL;
}

static const struct sk_iommu_group_desc *find_group(const struct sk_topology *topo, uint32_t group_id)
{
	uint32_t i;
	for (i = 0; i < topo->group_count; i++) {
		if (topo->groups[i].group_id == group_id)
			return &topo->groups[i];
	}
	return NULL;
}

static bool group_has_member(const struct sk_iommu_group_desc *grp, struct sk_pci_bdf bdf)
{
	uint32_t i;
	for (i = 0; i < grp->member_count; i++) {
		if (bdf_equal(grp->members[i], bdf))
			return true;
	}
	return false;
}

static bool host_cpu_pair_valid(const struct sk_topology *topo, uint32_t linux_cpu, uint32_t apic)
{
	uint32_t i;
	if (topo->host_cpu_count == 0)
		return true;
	for (i = 0; i < topo->host_cpu_count; i++) {
		if (topo->host_cpus[i].linux_cpu == linux_cpu &&
		    topo->host_cpus[i].apic_id == apic)
			return true;
	}
	return false;
}

static int find_cpu_by_apic(const struct sk_session *s, uint32_t apic)
{
	uint32_t i;
	for (i = 0; i < s->cpu_count; i++) {
		if (s->cpus[i].apic_id == apic)
			return (int)i;
	}
	return -1;
}

static bool covered_by_usable_ranges(
	const struct sk_phys_range *ranges,
	uint32_t count,
	uint64_t base,
	uint64_t end)
{
	uint64_t starts[SK_MAX_RAM_LEASES];
	uint64_t ends[SK_MAX_RAM_LEASES];
	uint32_t n = 0;
	uint32_t i, j;

	if (end <= base || count > SK_MAX_RAM_LEASES)
		return false;

	for (i = 0; i < count; i++) {
		uint64_t r_end;
		if (ranges[i].kind != SK_RAM_KIND_USABLE)
			continue;
		if (!range_end(&ranges[i], &r_end))
			return false;
		starts[n] = ranges[i].base;
		ends[n] = r_end;
		n++;
	}
	if (n == 0)
		return false;

	for (i = 1; i < n; i++) {
		uint64_t ks = starts[i];
		uint64_t ke = ends[i];
		j = i;
		while (j > 0 && starts[j - 1] > ks) {
			starts[j] = starts[j - 1];
			ends[j] = ends[j - 1];
			j--;
		}
		starts[j] = ks;
		ends[j] = ke;
	}

	uint64_t cur_s = starts[0];
	uint64_t cur_e = ends[0];
	for (i = 1; i < n; i++) {
		if (starts[i] <= cur_e) {
			if (ends[i] > cur_e)
				cur_e = ends[i];
		} else {
			if (base >= cur_s && end <= cur_e)
				return true;
			cur_s = starts[i];
			cur_e = ends[i];
		}
	}
	return base >= cur_s && end <= cur_e;
}

static bool covered_by_leased_usable(const struct sk_session *s, uint64_t base, uint64_t end)
{
	return covered_by_usable_ranges(s->leased_ram, s->ram_count, base, end);
}

static int validate_topology(const struct sk_topology *topo)
{
	uint32_t i, j;
	if (!topo ||
	    topo->host_cpu_count > SK_MAX_HOST_CPUS ||
	    topo->pool_count > SK_MAX_RAM_POOLS ||
	    topo->group_count > SK_MAX_PCI_GROUPS)
		return -EINVAL;
	for (i = 0; i < topo->host_cpu_count; i++) {
		for (j = i + 1; j < topo->host_cpu_count; j++) {
			if (topo->host_cpus[i].linux_cpu == topo->host_cpus[j].linux_cpu ||
			    topo->host_cpus[i].apic_id == topo->host_cpus[j].apic_id)
				return -EINVAL;
		}
	}
	for (i = 0; i < topo->pool_count; i++) {
		const struct sk_phys_range *p = &topo->pools[i].range;
		uint64_t end;
		if (!range_is_page_aligned(p) || !range_end(p, &end))
			return -EINVAL;
		if (p->kind == SK_RAM_KIND_LOW_CONVENTIONAL &&
		    (p->base < 0x1000ULL || end > 0xA0000ULL))
			return -EINVAL;
		for (j = i + 1; j < topo->pool_count; j++) {
			if (topo->pools[i].pool_id == topo->pools[j].pool_id)
				return -EINVAL;
		}
	}
	for (i = 0; i < topo->group_count; i++) {
		if (topo->groups[i].member_count > SK_MAX_GROUP_MEMBERS)
			return -EINVAL;
		for (j = i + 1; j < topo->group_count; j++) {
			if (topo->groups[i].group_id == topo->groups[j].group_id)
				return -EINVAL;
		}
	}
	return 0;
}

int sk_session_init(struct sk_session *session)
{
	if (!session)
		return -EINVAL;
	memset(session, 0, sizeof(*session));
	session->session_id = g_next_session_id++;
	if (g_next_session_id == 0)
		g_next_session_id = 1ULL;
	session->generation = 1;
	session->state = SK_STATE_CONFIGURING;
	session->last_error = 0;
	session->next_token = 1;
	return 0;
}

struct sk_state sk_session_snapshot(const struct sk_session *session)
{
	struct sk_state snap;
	snap.generation = session ? session->generation : 0;
	snap.state = session ? session->state : SK_STATE_QUARANTINED;
	snap.error = session ? session->last_error : -EINVAL;
	return snap;
}

static int check_generation(const struct sk_session *s, uint64_t gen)
{
	return (gen == s->generation) ? 0 : -ESTALE;
}

static int validate_add_cpu(
	const struct sk_session *s,
	const struct sk_cpu *req,
	const struct sk_topology *topo)
{
	uint32_t i;
	int rc = check_generation(s, req->generation);
	if (rc != 0)
		return rc;
	if (s->state != SK_STATE_CONFIGURING)
		return -EBUSY;
	if (s->cpu_count >= SK_MAX_CPUS)
		return -ENOSPC;
	if (req->cpu == 0 || req->apic == UINT32_MAX)
		return -EINVAL;
	if (topo->direct_physical_msi && req->apic >= 0xFFU)
		return -EINVAL;
	if (!host_cpu_pair_valid(topo, req->cpu, req->apic))
		return -EINVAL;
	for (i = 0; i < s->cpu_count; i++) {
		if (s->cpus[i].apic_id == req->apic || s->cpu_linux_ids[i] == req->cpu)
			return -EEXIST;
	}
	return 0;
}

static int validate_add_ram(
	const struct sk_session *s,
	const struct sk_ram *req,
	const struct sk_topology *topo,
	struct sk_phys_range *slice_out,
	bool *allow_dma_out)
{
	uint32_t i;
	int rc = check_generation(s, req->generation);
	if (rc != 0)
		return rc;
	if (s->state != SK_STATE_CONFIGURING)
		return -EBUSY;
	if (s->ram_count >= SK_MAX_RAM_LEASES)
		return -ENOSPC;
	if (req->len == 0 || (req->off & 0xFFFULL) != 0 || (req->len & 0xFFFULL) != 0)
		return -EINVAL;

	uint32_t flags = req->kind & ~SK_RAM_KIND_MASK;
	if ((flags & ~SK_RAM_FLAGS_KNOWN) != 0)
		return -EINVAL;
	bool allow_dma = (flags & SK_RAM_FLAG_ALLOW_DMA) != 0;
	uint32_t kind_code = req->kind & SK_RAM_KIND_MASK;
	if (kind_code != SK_RAM_KIND_USABLE &&
	    kind_code != SK_RAM_KIND_LOW_CONVENTIONAL &&
	    kind_code != SK_RAM_KIND_ACPI_RECLAIM &&
	    kind_code != SK_RAM_KIND_CLOCK_NVS &&
	    kind_code != SK_RAM_KIND_CLOCK_RUNTIME &&
	    kind_code != SK_RAM_KIND_DISPLAY_RING)
		return -EINVAL;
	if (allow_dma &&
	    kind_code != SK_RAM_KIND_USABLE &&
	    kind_code != SK_RAM_KIND_LOW_CONVENTIONAL)
		return -EINVAL;

	const struct sk_ram_pool_desc *pool = find_pool(topo, req->pool);
	if (!pool || pool->range.kind != kind_code)
		return -EINVAL;
	if (pool->range.base > UINT64_MAX - req->off)
		return -EOVERFLOW;

	struct sk_phys_range slice;
	slice.base = pool->range.base + req->off;
	slice.len = req->len;
	slice.kind = kind_code;
	if (!range_is_page_aligned(&slice) || !range_contains(&pool->range, &slice))
		return -EINVAL;

	for (i = 0; i < s->ram_count; i++) {
		if (range_overlaps(&s->leased_ram[i], &slice))
			return -EEXIST;
	}

	if (slice_out)
		*slice_out = slice;
	if (allow_dma_out)
		*allow_dma_out = allow_dma;
	return 0;
}

static int validate_add_pci(
	const struct sk_session *s,
	const struct sk_pci *req,
	const struct sk_topology *topo)
{
	uint32_t i;
	int rc = check_generation(s, req->generation);
	if (rc != 0)
		return rc;
	if (s->state != SK_STATE_CONFIGURING)
		return -EBUSY;
	if (s->pci_count >= SK_MAX_PCI_LEASES)
		return -ENOSPC;

	const struct sk_iommu_group_desc *grp = find_group(topo, req->group);
	struct sk_pci_bdf bdf = { req->seg, req->bus, req->devfn };
	if (!grp || !group_has_member(grp, bdf))
		return -EINVAL;
	for (i = 0; i < s->pci_count; i++) {
		if (bdf_equal(s->leased_pci[i].bdf, bdf))
			return -EEXIST;
	}
	return 0;
}

static int validate_stage(
	const struct sk_session *s,
	const struct sk_image *img,
	const struct sk_staged_manifest *m)
{
	uint32_t i;
	int rc = check_generation(s, img->generation);
	if (rc != 0)
		return rc;
	if (img->reserved != 0 || img->fd < 0)
		return -EINVAL;
	if (s->state != SK_STATE_CONFIGURING)
		return -EBUSY;
	/* R26-P0-03: 32-bit protected-mode trampoline loads CR3 before enabling long mode,
	 * so bootstrap 4-level page tables MUST reside strictly below 4 GiB. */
	if (m->entry_phys == 0 || m->entry_phys > UINT64_MAX - 1ULL ||
	    m->stack_top_phys < 4096ULL || (m->stack_top_phys & 0xFULL) != 0 ||
	    m->cr3_phys == 0 || (m->cr3_phys & 0xFFFULL) != 0 || m->cr3_phys > 0xFFFFF000ULL ||
	    m->hob_phys == 0 || (m->hob_phys & 0x7ULL) != 0 || m->hob_phys > UINT64_MAX - 64ULL ||
	    m->range_count == 0 || m->range_count > SK_MAX_STAGED_RANGES)
		return -EINVAL;
	for (i = 0; i < m->range_count; i++) {
		uint64_t end;
		if (m->ranges[i].kind != SK_RAM_KIND_USABLE || !range_end(&m->ranges[i], &end))
			return -EINVAL;
	}
	/* P0-6: Every dispatch register MUST lie inside the declared staged allocations themselves. */
	if (!covered_by_usable_ranges(m->ranges, m->range_count, m->entry_phys, m->entry_phys + 1ULL) ||
	    !covered_by_usable_ranges(m->ranges, m->range_count, m->stack_top_phys - 4096ULL, m->stack_top_phys) ||
	    !covered_by_usable_ranges(m->ranges, m->range_count, m->cr3_phys, m->cr3_phys + 4096ULL) ||
	    !covered_by_usable_ranges(m->ranges, m->range_count, m->hob_phys, m->hob_phys + 64ULL))
		return -EINVAL;
	return 0;
}

static int validate_park(
	const struct sk_session *s,
	const struct sk_id *req,
	const struct sk_topology *topo)
{
	uint32_t i, j;
	int rc = check_generation(s, req->generation);
	if (rc != 0)
		return rc;
	if (s->state != SK_STATE_CONFIGURING)
		return -EBUSY;
	if (s->cpu_count == 0 || s->ram_count == 0 || !s->image_staged)
		return -EINVAL;
	if (s->staged_generation != s->generation)
		return -ESTALE;

	int bsp_idx = find_cpu_by_apic(s, s->staged.bsp_apic_id);
	if (bsp_idx < 0 || s->cpu_linux_ids[bsp_idx] != s->staged.bsp_linux_cpu)
		return -EINVAL;

	for (i = 0; i < s->staged.range_count; i++) {
		uint64_t end;
		if (!range_end(&s->staged.ranges[i], &end))
			return -EINVAL;
		if (!covered_by_leased_usable(s, s->staged.ranges[i].base, end))
			return -EFAULT;
	}
	if (!covered_by_leased_usable(s, s->staged.entry_phys, s->staged.entry_phys + 1ULL) ||
	    !covered_by_leased_usable(s, s->staged.stack_top_phys - 4096ULL, s->staged.stack_top_phys) ||
	    !covered_by_leased_usable(s, s->staged.cr3_phys, s->staged.cr3_phys + 4096ULL) ||
	    !covered_by_leased_usable(s, s->staged.hob_phys, s->staged.hob_phys + 64ULL))
		return -EFAULT;

	for (i = 0; i < s->pci_count; i++) {
		uint32_t gid = s->leased_pci[i].group_id;
		const struct sk_iommu_group_desc *grp = find_group(topo, gid);
		if (!grp)
			return -EINVAL;
		for (j = 0; j < grp->member_count; j++) {
			bool found = false;
			uint32_t k;
			for (k = 0; k < s->pci_count; k++) {
				if (s->leased_pci[k].group_id == gid &&
				    bdf_equal(s->leased_pci[k].bdf, grp->members[j])) {
					found = true;
					break;
				}
			}
			if (!found)
				return -EACCES;
		}
	}
	return 0;
}

static int validate_start(const struct sk_session *s, const struct sk_cpu *req)
{
	uint32_t i;
	int rc = check_generation(s, req->generation);
	if (rc != 0)
		return rc;
	if (s->state != SK_STATE_PARKED)
		return -EBUSY;
	if (!s->image_staged || s->staged_generation != s->generation)
		return -ESTALE;

	int bsp_idx = find_cpu_by_apic(s, req->apic);
	if (bsp_idx < 0 || s->cpu_linux_ids[bsp_idx] != req->cpu)
		return -EINVAL;
	if (req->cpu != s->staged.bsp_linux_cpu || req->apic != s->staged.bsp_apic_id)
		return -EINVAL;

	for (i = 0; i < s->cpu_count; i++) {
		if (s->cpus[i].state != SK_CPU_PARKED ||
		    s->cpus[i].acknowledged_gen != s->generation)
			return -EBUSY;
	}
	return 0;
}

static int validate_stop(const struct sk_session *s, const struct sk_id *req)
{
	int rc = check_generation(s, req->generation);
	if (rc != 0)
		return rc;
	if (s->state != SK_STATE_RUNNING && s->state != SK_STATE_PARKED)
		return -EBUSY;
	return 0;
}

static int validate_release(const struct sk_session *s, const struct sk_id *req, uint64_t *next_gen)
{
	uint32_t i;
	int rc = check_generation(s, req->generation);
	if (rc != 0)
		return rc;
	if (s->state != SK_STATE_CONFIGURING && s->state != SK_STATE_STOPPED)
		return -EBUSY;
	if (s->dma_active)
		return -EBUSY;
	if (s->generation == UINT64_MAX)
		return -EOVERFLOW;
	for (i = 0; i < s->cpu_count; i++) {
		uint32_t st = s->cpus[i].state;
		if (st == SK_CPU_PAYLOAD_RUNNING ||
		    st == SK_CPU_DISPATCH_PENDING ||
		    st == SK_CPU_QUARANTINED)
			return -EBUSY;
	}
	if (next_gen)
		*next_gen = s->generation + 1ULL;
	return 0;
}

int sk_validate_request(
	const struct sk_session *session,
	const struct sk_request *request,
	const struct sk_topology *topology)
{
	if (!session || !request || !topology)
		return -EINVAL;
	int trc = validate_topology(topology);
	if (trc != 0)
		return trc;

	switch (request->kind) {
	case SK_REQ_STATE:
		return 0;
	case SK_REQ_ADD_CPU:
		return validate_add_cpu(session, &request->u.cpu, topology);
	case SK_REQ_ADD_RAM:
		return validate_add_ram(session, &request->u.ram, topology, NULL, NULL);
	case SK_REQ_ADD_PCI:
		return validate_add_pci(session, &request->u.pci, topology);
	case SK_REQ_STAGE:
		return validate_stage(session, &request->u.stage.image, &request->u.stage.manifest);
	case SK_REQ_PARK:
		return validate_park(session, &request->u.id, topology);
	case SK_REQ_START:
		return validate_start(session, &request->u.cpu);
	case SK_REQ_STOP:
		return validate_stop(session, &request->u.id);
	case SK_REQ_RELEASE:
		return validate_release(session, &request->u.id, NULL);
	default:
		return -EINVAL;
	}
}

int sk_prepare_transition(
	struct sk_session *session,
	const struct sk_request *request,
	const struct sk_topology *topology,
	struct sk_effect_plan *effects)
{
	struct sk_effect_plan local_plan;
	int rc = -EINVAL;

	if (!session || !request || !topology || !effects)
		return -EINVAL;
	/* P2-4: Check pending BEFORE clearing caller's `effects` output buffer! */
	if (session->transition_pending)
		return -EBUSY;
	int trc = validate_topology(topology);
	if (trc != 0)
		return trc;

	memset(&local_plan, 0, sizeof(local_plan));
	local_plan.req = *request;

	switch (request->kind) {
	case SK_REQ_STATE:
		local_plan.op = SK_EFFECT_NONE;
		rc = 0;
		break;
	case SK_REQ_ADD_CPU:
		rc = validate_add_cpu(session, &request->u.cpu, topology);
		if (rc == 0)
			local_plan.op = SK_EFFECT_RECORD_CPU;
		break;
	case SK_REQ_ADD_RAM:
		rc = validate_add_ram(
			session,
			&request->u.ram,
			topology,
			&local_plan.ram_slice,
			&local_plan.ram_allow_dma);
		if (rc == 0)
			local_plan.op = SK_EFFECT_RECORD_RAM;
		break;
	case SK_REQ_ADD_PCI:
		rc = validate_add_pci(session, &request->u.pci, topology);
		if (rc == 0)
			local_plan.op = SK_EFFECT_ATTACH_PCI;
		break;
	case SK_REQ_STAGE:
		rc = validate_stage(session, &request->u.stage.image, &request->u.stage.manifest);
		if (rc == 0)
			local_plan.op = SK_EFFECT_STAGE_IMAGE;
		break;
	case SK_REQ_PARK:
		rc = validate_park(session, &request->u.id, topology);
		if (rc == 0)
			local_plan.op = SK_EFFECT_PARK_AND_MAP_DMA;
		break;
	case SK_REQ_START:
		rc = validate_start(session, &request->u.cpu);
		if (rc == 0)
			local_plan.op = SK_EFFECT_DISPATCH_BSP;
		break;
	case SK_REQ_STOP:
		rc = validate_stop(session, &request->u.id);
		if (rc == 0)
			local_plan.op = SK_EFFECT_FENCE_STOP_AND_FLR;
		break;
	case SK_REQ_RELEASE:
		rc = validate_release(session, &request->u.id, &local_plan.next_generation);
		if (rc == 0)
			local_plan.op = SK_EFFECT_RELEASE_ALL;
		break;
	default:
		rc = -EINVAL;
		break;
	}

	if (rc != 0)
		return rc;
	if (local_plan.op == SK_EFFECT_NONE) {
		*effects = local_plan;
		return 0;
	}

	if (session->next_token == UINT64_MAX)
		return -EOVERFLOW;
	uint64_t tok = session->next_token++;
	local_plan.session_id = session->session_id;
	local_plan.token = tok;
	local_plan.expected_generation = session->generation;
	local_plan.expected_state = session->state;

	/* P0-2: Store authoritative validated plan INSIDE the session! */
	session->pending_plan = local_plan;
	session->transition_pending = true;
	*effects = local_plan;
	return 0;
}

int sk_cancel_transition(struct sk_session *session, uint64_t session_id, uint64_t token)
{
	if (!session || !session->transition_pending ||
	    session->session_id != session_id ||
	    session->pending_plan.token != token)
		return -ESTALE;
	session->transition_pending = false;
	memset(&session->pending_plan, 0, sizeof(session->pending_plan));
	return 0;
}

int sk_complete_transition(
	struct sk_session *session,
	const struct sk_effect_plan *receipt,
	const struct sk_effect_result *result)
{
	uint32_t i;
	if (!session || !receipt || !result)
		return -EINVAL;
	if (receipt->op == SK_EFFECT_NONE && !session->transition_pending)
		return 0;

	/* P0-2: Authenticate receipt against session incarnation + internal pending plan,
	 * then commit STRICTLY from `session->pending_plan` (ignoring any tampered caller fields!). */
	if (!session->transition_pending ||
	    receipt->token == 0 ||
	    receipt->session_id != session->session_id ||
	    receipt->token != session->pending_plan.token ||
	    receipt->op != session->pending_plan.op ||
	    result->op != session->pending_plan.op ||
	    session->generation != session->pending_plan.expected_generation ||
	    session->state != session->pending_plan.expected_state)
		return -ESTALE;

	const struct sk_effect_plan plan = session->pending_plan;
	session->transition_pending = false;
	memset(&session->pending_plan, 0, sizeof(session->pending_plan));

	switch (plan.op) {
	case SK_EFFECT_NONE:
		return 0;

	case SK_EFFECT_RECORD_CPU: {
		if (result->status != 0)
			return result->status;
		uint32_t idx = session->cpu_count++;
		memset(&session->cpus[idx], 0, sizeof(session->cpus[idx]));
		session->cpus[idx].apic_id = plan.req.u.cpu.apic;
		session->cpus[idx].state = SK_CPU_HOST_ONLINE;
		session->cpu_linux_ids[idx] = plan.req.u.cpu.cpu;
		return 0;
	}

	case SK_EFFECT_RECORD_RAM:
		if (result->status != 0)
			return result->status;
		session->leased_ram[session->ram_count++] = plan.ram_slice;
		if (plan.ram_allow_dma)
			session->dma_allowlist[session->dma_allow_count++] = plan.ram_slice;
		return 0;

	case SK_EFFECT_ATTACH_PCI:
		if (result->status != 0)
			return result->status;
		session->leased_pci[session->pci_count].bdf.seg = plan.req.u.pci.seg;
		session->leased_pci[session->pci_count].bdf.bus = plan.req.u.pci.bus;
		session->leased_pci[session->pci_count].bdf.devfn = plan.req.u.pci.devfn;
		session->leased_pci[session->pci_count].group_id = plan.req.u.pci.group;
		session->pci_count++;
		return 0;

	case SK_EFFECT_STAGE_IMAGE:
		if (result->status != 0)
			return result->status;
		session->image_staged = true;
		session->staged_generation = session->generation;
		session->staged = plan.req.u.stage.manifest;
		return 0;

	case SK_EFFECT_PARK_AND_MAP_DMA: {
		/* R8-P1-08: Reject any out-of-range bit in timed_out_cpu_mask so malformed
		 * completions with negative status can NEVER be silently discarded to reach PARKED! */
		uint64_t valid_mask = (session->cpu_count >= 64U)
			? ~0ULL
			: ((1ULL << session->cpu_count) - 1ULL);
		if ((result->timed_out_cpu_mask & ~valid_mask) != 0ULL) {
			for (i = 0; i < session->cpu_count; i++)
				session->cpus[i].state = SK_CPU_QUARANTINED;
			session->state = SK_STATE_QUARANTINED;
			session->last_error = (result->status != 0) ? result->status : -EINVAL;
			return session->last_error;
		}
		if (result->status != 0 && result->timed_out_cpu_mask == 0) {
			for (i = 0; i < session->cpu_count; i++)
				session->cpus[i].state = SK_CPU_QUARANTINED;
			session->state = SK_STATE_QUARANTINED;
			session->last_error = result->status;
			return result->status;
		}
		bool any_timeout = false;
		for (i = 0; i < session->cpu_count; i++) {
			if ((result->timed_out_cpu_mask & (1ULL << i)) != 0) {
				session->cpus[i].state = SK_CPU_QUARANTINED;
				any_timeout = true;
			} else {
				session->cpus[i].generation = session->generation;
				session->cpus[i].acknowledged_gen = session->generation;
				session->cpus[i].state = SK_CPU_PARKED;
			}
		}
		if (any_timeout) {
			session->state = SK_STATE_QUARANTINED;
			session->last_error = (result->status != 0) ? result->status : -ETIMEDOUT;
			return session->last_error;
		}
		if (session->pci_count > 0 && session->dma_allow_count > 0) {
			memcpy(session->dma_mappings, session->dma_allowlist,
			       session->dma_allow_count * sizeof(struct sk_phys_range));
			session->dma_active_count = session->dma_allow_count;
			session->dma_active = true;
		} else {
			session->dma_active_count = 0;
			session->dma_active = false;
		}
		session->state = SK_STATE_PARKED;
		return 0;
	}

	case SK_EFFECT_DISPATCH_BSP: {
		if (result->status != 0) {
			session->state = SK_STATE_QUARANTINED;
			session->last_error = result->status;
			return result->status;
		}
		int bsp_idx = find_cpu_by_apic(session, plan.req.u.cpu.apic);
		if (bsp_idx < 0)
			return -EINVAL;
		struct sk_slot *slot = &session->cpus[bsp_idx];
		slot->generation = session->generation;
		slot->entry_phys = session->staged.entry_phys;
		slot->stack_top_phys = session->staged.stack_top_phys;
		slot->cr3_phys = session->staged.cr3_phys;
		slot->hob_phys = session->staged.hob_phys;
		slot->state = SK_CPU_PAYLOAD_RUNNING;
		session->state = SK_STATE_RUNNING;
		return 0;
	}

	case SK_EFFECT_FENCE_STOP_AND_FLR: {
		bool was_running = (session->state == SK_STATE_RUNNING);
		bool any_unconfirmed = false;

		/* P0-1: Preserve active DMA mappings until `dma_fenced == true` is explicitly confirmed! */
		if (result->dma_fenced) {
			session->dma_active = false;
			session->dma_active_count = 0;
		} else {
			/* DMA fencing was NOT confirmed: preserve active DMA AND quarantine every CPU! */
			for (i = 0; i < session->cpu_count; i++)
				session->cpus[i].state = SK_CPU_QUARANTINED;
			session->state = SK_STATE_QUARANTINED;
			session->last_error = (result->status != 0) ? result->status : -EIO;
			return session->last_error;
		}

		/* DMA IS fenced; evaluate CPU return confirmation independently! */
		{
			/* R9-P2-10: Always reject out-of-range bits in timed_out_cpu_mask OR
			 * confirmed_returned_mask so malformed completion masks NEVER silently reach STOPPED! */
			uint64_t valid_mask = (session->cpu_count >= 64U)
				? ~0ULL
				: ((1ULL << session->cpu_count) - 1ULL);
			if ((result->timed_out_cpu_mask & ~valid_mask) != 0ULL ||
			    (result->confirmed_returned_mask & ~valid_mask) != 0ULL) {
				for (i = 0; i < session->cpu_count; i++)
					session->cpus[i].state = SK_CPU_QUARANTINED;
				session->state = SK_STATE_QUARANTINED;
				session->last_error = (result->status != 0) ? result->status : -EINVAL;
				return session->last_error;
			}

			bool any_timeout_hit = false;
			bool any_leased_timeout = false;

			if (was_running) {
				for (i = 0; i < session->cpu_count; i++) {
					if ((result->timed_out_cpu_mask & (1ULL << i)) != 0)
						any_leased_timeout = true;
				}
			}

			for (i = 0; i < session->cpu_count; i++) {
				bool bit_timed_out = was_running && ((result->timed_out_cpu_mask & (1ULL << i)) != 0);
				bool confirmed;
				if (bit_timed_out)
					any_timeout_hit = true;
				if (result->has_explicit_return_mask) {
					confirmed = !bit_timed_out && ((result->confirmed_returned_mask & (1ULL << i)) != 0);
				} else if (result->status != 0 && !any_leased_timeout && !result->flr_failed) {
					/* Generic fenced failure without explicit return confirmation -> quarantine every unconfirmed CPU! */
					confirmed = false;
				} else {
					confirmed = !bit_timed_out;
				}
				if (confirmed) {
					session->cpus[i].state = SK_CPU_PARKED_RETURN;
				} else {
					session->cpus[i].state = SK_CPU_QUARANTINED;
					any_unconfirmed = true;
				}
			}

			if (any_unconfirmed) {
				session->state = SK_STATE_QUARANTINED;
				session->last_error = any_timeout_hit ? -ETIMEDOUT
					: ((result->status != 0) ? result->status : -EIO);
				return session->last_error;
			}
		}
		if (session->pci_count > 0 && result->flr_failed) {
			session->state = SK_STATE_QUARANTINED;
			session->last_error = -EIO;
			return -EIO;
		}
		if (result->status != 0) {
			session->state = SK_STATE_QUARANTINED;
			session->last_error = result->status;
			return result->status;
		}
		session->state = SK_STATE_STOPPED;
		return 0;
	}

	case SK_EFFECT_RELEASE_ALL:
		if (result->status != 0) {
			session->state = SK_STATE_QUARANTINED;
			session->last_error = result->status;
			return result->status;
		}
		for (i = 0; i < session->cpu_count; i++)
			session->cpus[i].state = SK_CPU_HOST_ONLINE;
		session->cpu_count = 0;
		session->ram_count = 0;
		session->dma_allow_count = 0;
		session->dma_active_count = 0;
		session->dma_active = false;
		session->pci_count = 0;
		session->image_staged = false;
		session->staged_generation = 0;
		session->generation = plan.next_generation;
		session->state = SK_STATE_RELEASED;
		return 0;
	}

	return -EINVAL;
}

bool sk_session_mark_fd_close(struct sk_session *session)
{
	if (!session)
		return false;
	if (session->state == SK_STATE_RUNNING || session->state == SK_STATE_QUARANTINED) {
		session->orphaned = true;
		return false;
	}
	if (session->state == SK_STATE_RELEASED)
		return false;
	return true;
}
