/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Pure C SideKernel partition lifecycle state machine (no kernel headers, no hardware I/O).
 *
 * Security invariants (Round 5 P0-1 & P0-2):
 * - Every session receives a unique nonzero incarnation `session_id`.
 * - `sk_prepare_transition` stores the COMPLETE validated pending effect plan INSIDE the
 *   session and returns a `(session_id, token)` receipt; `sk_complete_transition` ignores
 *   caller-supplied mutations and commits strictly from `session->pending_plan`!
 * - `SK_EFFECT_FENCE_STOP_AND_FLR` tracks DMA fencing, per-CPU return confirmation, and
 *   PCI FLR completion independently: DMA stays active until `dma_fenced == true`, and
 *   unconfirmed CPUs are quarantined rather than falsely marked `SK_CPU_PARKED_RETURN`.
 */
#ifndef _SIDEKERNEL_STATE_H
#define _SIDEKERNEL_STATE_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/types.h>
#ifndef UINT64_MAX
#define UINT64_MAX ((u64)~0ULL)
#endif
#ifndef UINT32_MAX
#define UINT32_MAX ((u32)~0U)
#endif
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif
#include <linux/sidekernel.h>
#include "sidekernel_slot.h"

#define SK_MAX_CPUS          64U
#define SK_MAX_HOST_CPUS     256U
#define SK_MAX_RAM_POOLS     16U
#define SK_MAX_RAM_LEASES    64U
#define SK_MAX_PCI_GROUPS    32U
#define SK_MAX_GROUP_MEMBERS 16U
#define SK_MAX_PCI_LEASES    64U
#define SK_MAX_STAGED_RANGES 32U

enum sk_req_kind {
	SK_REQ_STATE = 0,
	SK_REQ_ADD_CPU,
	SK_REQ_ADD_RAM,
	SK_REQ_ADD_PCI,
	SK_REQ_STAGE,
	SK_REQ_PARK,
	SK_REQ_START,
	SK_REQ_STOP,
	SK_REQ_RELEASE,
};

struct sk_phys_range {
	uint64_t base;
	uint64_t len;
	uint32_t kind; /* SK_RAM_KIND_* */
};

struct sk_pci_bdf {
	uint16_t seg;
	uint8_t bus;
	uint8_t devfn;
};

struct sk_host_cpu_desc {
	uint32_t linux_cpu;
	uint32_t apic_id;
};

struct sk_iommu_group_desc {
	uint32_t group_id;
	uint32_t member_count;
	struct sk_pci_bdf members[SK_MAX_GROUP_MEMBERS];
};

struct sk_ram_pool_desc {
	uint32_t pool_id;
	struct sk_phys_range range;
};

struct sk_topology {
	bool direct_physical_msi;
	uint32_t host_cpu_count;
	struct sk_host_cpu_desc host_cpus[SK_MAX_HOST_CPUS];
	uint32_t pool_count;
	struct sk_ram_pool_desc pools[SK_MAX_RAM_POOLS];
	uint32_t group_count;
	struct sk_iommu_group_desc groups[SK_MAX_PCI_GROUPS];
};

struct sk_staged_manifest {
	uint32_t bsp_linux_cpu;
	uint32_t bsp_apic_id;
	uint64_t entry_phys;
	uint64_t stack_top_phys;
	uint64_t cr3_phys;
	uint64_t hob_phys;
	uint32_t range_count;
	struct sk_phys_range ranges[SK_MAX_STAGED_RANGES];
};

struct sk_request {
	enum sk_req_kind kind;
	union {
		struct sk_id id;
		struct sk_cpu cpu;
		struct sk_ram ram;
		struct sk_pci pci;
		struct {
			struct sk_image image;
			struct sk_staged_manifest manifest;
		} stage;
	} u;
};

enum sk_effect_op {
	SK_EFFECT_NONE = 0,
	SK_EFFECT_RECORD_CPU,
	SK_EFFECT_RECORD_RAM,
	SK_EFFECT_ATTACH_PCI,
	SK_EFFECT_STAGE_IMAGE,
	SK_EFFECT_PARK_AND_MAP_DMA,
	SK_EFFECT_DISPATCH_BSP,
	SK_EFFECT_FENCE_STOP_AND_FLR,
	SK_EFFECT_RELEASE_ALL,
};

struct sk_effect_plan {
	enum sk_effect_op op;
	uint64_t session_id;
	uint64_t token;
	uint64_t expected_generation;
	uint32_t expected_state;
	struct sk_request req;
	struct sk_phys_range ram_slice;
	bool ram_allow_dma;
	uint64_t next_generation;
};

struct sk_effect_result {
	enum sk_effect_op op;
	int status; /* 0 on success, negative Linux errno on failure */
	/* Per-CPU bitmasks indexed by session->cpus[]. */
	uint64_t timed_out_cpu_mask;
	/* For STOP: bitmask of CPUs positively confirmed returned (0 means derive from !timeout if dma_fenced && status==0). */
	uint64_t confirmed_returned_mask;
	bool has_explicit_return_mask;
	bool flr_failed;
	/* For STOP: MUST be true before active DMA mappings are cleared! */
	bool dma_fenced;
};

struct sk_leased_pci {
	struct sk_pci_bdf bdf;
	uint32_t group_id;
};

struct sk_session {
	uint64_t session_id; /* Unique per-session incarnation (P0-2). */
	uint64_t generation;
	uint32_t state; /* enum sk_session_state */
	int32_t last_error;
	bool orphaned;

	/* Authoritative internal pending transition (P0-2: completion commits ONLY from here). */
	uint64_t next_token;
	bool transition_pending;
	struct sk_effect_plan pending_plan;

	uint32_t cpu_count;
	uint32_t cpu_linux_ids[SK_MAX_CPUS];
	struct sk_slot cpus[SK_MAX_CPUS];

	uint32_t ram_count;
	struct sk_phys_range leased_ram[SK_MAX_RAM_LEASES];

	uint32_t dma_allow_count;
	struct sk_phys_range dma_allowlist[SK_MAX_RAM_LEASES];

	uint32_t dma_active_count;
	struct sk_phys_range dma_mappings[SK_MAX_RAM_LEASES];
	bool dma_active;

	uint32_t pci_count;
	struct sk_leased_pci leased_pci[SK_MAX_PCI_LEASES];

	bool image_staged;
	uint64_t staged_generation;
	struct sk_staged_manifest staged;
};

int sk_session_init(struct sk_session *session);
struct sk_state sk_session_snapshot(const struct sk_session *session);

int sk_validate_request(
	const struct sk_session *session,
	const struct sk_request *request,
	const struct sk_topology *topology);

int sk_prepare_transition(
	struct sk_session *session,
	const struct sk_request *request,
	const struct sk_topology *topology,
	struct sk_effect_plan *effects);

int sk_cancel_transition(struct sk_session *session, uint64_t session_id, uint64_t token);

int sk_complete_transition(
	struct sk_session *session,
	const struct sk_effect_plan *receipt,
	const struct sk_effect_result *result);

bool sk_session_mark_fd_close(struct sk_session *session);

#endif /* _SIDEKERNEL_STATE_H */
