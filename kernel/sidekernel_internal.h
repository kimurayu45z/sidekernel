/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Internal kernel-only declarations for the SideKernel out-of-tree Linux module.
 *
 * Wraps the pure-C two-phase commit state machine (`sidekernel_state.c`) with
 * hardware-isolated memory, CPU, and PCI/IOMMU effect implementations.
 */
#ifndef _SIDEKERNEL_INTERNAL_H
#define _SIDEKERNEL_INTERNAL_H

#include <linux/fs.h>
#include <linux/iommu.h>
#include <linux/ioport.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/types.h>

#include <linux/sidekernel_stage.h>

#include "sidekernel_state.h"

/*
 * Parameter block written at offset `SK_TRAMP_PARAMS_OFF` inside the leased `< 0xA0000`
 * SIPI trampoline page so the woken partition CPU executes the requested APIC / boot mode.
 */
#define SK_TRAMP_PARAMS_OFF 0x0800U

#define SK_TRAMP_MODE_BSP_BOOT      0U
#define SK_TRAMP_MODE_AP_STEPDOWN   1U
#define SK_TRAMP_MODE_RETURN_X2APIC 2U
#define SK_TRAMP_MODE_RETURN_XAPIC  3U

struct sk_tramp_params {
	__u64 entry_phys;      /* +0x00 */
	__u64 hob_phys;        /* +0x08 */
	__u64 stack_top_phys;  /* +0x10 */
	__u64 cr3_phys;        /* +0x18 */
	__u64 generation;      /* +0x20 */
	__u32 apic_id;         /* +0x28 */
	__u32 entered_flag;    /* +0x2C */
	__u32 mode;            /* +0x30 */
	__u32 perf_msr_addr;   /* +0x34: 0=skip; 0x774=Intel HWP_REQ; 0xC00102B3=AMD CPPC_REQ */
	__u64 perf_msr_val;    /* +0x38: core-local autonomous value for WRMSR (total 0x40) */
} __packed;

struct sk_hw_mem_region {
	struct resource *res;
	phys_addr_t base;
	u64 len;
	u32 kind;
	bool claimed;
};

struct sk_hw_pci_dev {
	struct pci_dev *pdev;
	struct iommu_group *group;
	struct sk_pci_bdf bdf;
	u32 group_id;
	bool driver_bound;
	bool dma_owner_claimed;
	bool group_attached;
};

struct sk_hw_cpu_state {
	u32 linux_cpu;
	u32 apic_id;
	u64 saved_apic_base_msr;
	u32 perf_msr_addr;
	u64 saved_perf_msr_val;
	u64 guest_perf_msr_val;
	bool stepped_down_x2apic;
	bool offlined;
	bool quarantined;
};

struct sk_hw_session {
	struct mutex lock;
	struct sk_session sm;
	struct sk_topology topo;
	bool dry_run;

	struct sk_hw_mem_region mem_regions[SK_MAX_RAM_LEASES];
	u32 mem_region_count;

	struct sk_hw_cpu_state cpu_states[SK_MAX_CPUS];
	u32 cpu_state_count;

	struct sk_hw_pci_dev pci_devs[SK_MAX_PCI_LEASES];
	u32 pci_dev_count;
	struct iommu_domain *iommu_domain;
	struct sk_phys_range iommu_mapped_ranges[SK_MAX_RAM_LEASES];
	u32 iommu_mapped_count;

	/* Single-fget pinned staging state across Phase 1 -> Phase 2 under `lock` (R26-P1-01). */
	struct file *pending_stage_filp;
	struct sk_stage_file_header *pending_stage_hdr;

	/* Pre-allocated close-path teardown buffers so `release()` never fails -ENOMEM (R26-P0-01). */
	struct sk_request release_req;
	struct sk_effect_plan release_plan;
};

/* Global registered `memmap=` pools parsed at module load. */
extern struct sk_ram_pool_desc sk_global_pools[SK_MAX_RAM_POOLS];
extern u32 sk_global_pool_count;
extern bool sk_param_dry_run;
extern bool sk_param_direct_physical_msi;

/* sidekernel_mem.c */
int sk_mem_parse_pools_param(const char *param);
int sk_hw_mem_claim_slice(struct sk_hw_session *hw, const struct sk_phys_range *slice);
int sk_hw_mem_zero_and_flush(phys_addr_t base, u64 len);
int sk_hw_mem_begin_stage(
	struct sk_hw_session *hw,
	int fd,
	struct sk_staged_manifest *manifest_out);
int sk_hw_mem_write_staged_blobs(struct sk_hw_session *hw);
void sk_hw_mem_end_stage(struct sk_hw_session *hw);
void sk_hw_mem_release_all(struct sk_hw_session *hw);

/* sidekernel_cpu.c */
void sk_hw_topology_populate_cpus(struct sk_topology *topo);
int sk_hw_cpu_record(struct sk_hw_session *hw, u32 linux_cpu, u32 apic_id);
int sk_hw_cpu_preflight_all(struct sk_hw_session *hw);
int sk_hw_cpu_park_all(struct sk_hw_session *hw, struct sk_effect_result *res);
int sk_hw_cpu_dispatch_bsp(struct sk_hw_session *hw, u32 bsp_linux_cpu, u32 bsp_apic_id);
int sk_hw_cpu_stop_and_return(struct sk_hw_session *hw, struct sk_effect_result *res);
void sk_hw_cpu_release_all(struct sk_hw_session *hw);

/* sidekernel_pci.c */
int sk_pci_driver_register(void);
void sk_pci_driver_unregister(void);
void sk_hw_topology_populate_pci(struct sk_topology *topo);
int sk_hw_pci_record_and_check(struct sk_hw_session *hw, const struct sk_pci *req);
int sk_hw_pci_map_dma_and_attach(struct sk_hw_session *hw);
void sk_hw_pci_rollback_pre_start_iommu(struct sk_hw_session *hw);
int sk_hw_pci_fence_and_flr(struct sk_hw_session *hw, struct sk_effect_result *res);
void sk_hw_pci_release_all(struct sk_hw_session *hw);

/* sidekernel_trampoline.S */
extern const u8 sk_sipi_trampoline_start[];
extern const u8 sk_sipi_trampoline_end[];

#endif /* _SIDEKERNEL_INTERNAL_H */
