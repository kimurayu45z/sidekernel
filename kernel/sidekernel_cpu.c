/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SideKernel host CPU isolation, read-only VMXE preflight, post-offline SIPI
 * x2APIC -> xAPIC step-down (Stage 8A), directed physical INIT-SIPI-SIPI dispatch,
 * and unconditional halt-before-return / quarantine logic (R26-P0-04, R26-P1-03).
 */
#include <linux/cacheflush.h>
#include <linux/cpu.h>
#include <linux/cpumask.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/smp.h>

#include <asm/apicdef.h>
#include <asm/msr.h>
#include <asm/processor.h>
#include <asm/special_insns.h>

#include "sidekernel_internal.h"

#define SK_LAPIC_PHYS_BASE      0xFEE00000ULL
#define SK_LAPIC_ICR_LOW        0x300U
#define SK_LAPIC_ICR_HIGH       0x310U
#define SK_MSR_X2APIC_ICR       0x00000830U
#define SK_ICR_INIT_ASSERT      0x00004500U
#define SK_ICR_SIPI_BASE        0x00004600U
#define SK_TRAMP_ACK_TIMEOUT_US 200000U

struct sk_cpu_probe_arg {
	u64 apic_base;
	int status;
};

void sk_hw_topology_populate_cpus(struct sk_topology *topo)
{
	unsigned int cpu;
	u32 count = 0;

	topo->host_cpu_count = 0;
	for_each_possible_cpu(cpu) {
		if (count >= SK_MAX_HOST_CPUS)
			break;
		topo->host_cpus[count].linux_cpu = (u32)cpu;
		topo->host_cpus[count].apic_id = cpu_data(cpu).topo.apicid;
		count++;
	}
	topo->host_cpu_count = count;
}

int sk_hw_cpu_record(struct sk_hw_session *hw, u32 linux_cpu, u32 apic_id)
{
	struct sk_hw_cpu_state *st;

	if (linux_cpu == 0 || !cpu_possible(linux_cpu))
		return -EINVAL;
	if (hw->cpu_state_count >= SK_MAX_CPUS)
		return -ENOSPC;

	st = &hw->cpu_states[hw->cpu_state_count];
	memset(st, 0, sizeof(*st));
	st->linux_cpu = linux_cpu;
	st->apic_id = apic_id;
	hw->cpu_state_count++;
	return 0;
}

/* Read-only probe executed non-preemptibly on each target CPU via `smp_call_function_single`. */
static void sk_cpu_local_probe_fn(void *info)
{
	struct sk_cpu_probe_arg *arg = info;

	if (native_read_cr4() & X86_CR4_VMXE) {
		arg->status = -EBUSY;
		return;
	}
	rdmsrl(MSR_IA32_APICBASE, arg->apic_base);
	arg->status = 0;
}

static bool sk_find_low_sipi_page(const struct sk_session *s, phys_addr_t *phys_out)
{
	u32 i;

	for (i = 0; i < s->ram_count; i++) {
		if (s->leased_ram[i].kind == SK_RAM_KIND_LOW_CONVENTIONAL &&
		    s->leased_ram[i].base >= 0x1000ULL &&
		    s->leased_ram[i].base + PAGE_SIZE <= 0xA0000ULL) {
			*phys_out = (phys_addr_t)s->leased_ram[i].base;
			return true;
		}
	}
	return false;
}

/*
 * R26-P1-03 / R27-P2-01: Pure read-only preflight pass verifying `< 0xA0000` SIPI page
 * lease presence, `CR4.VMXE == 0`, and snapshotting `MSR_IA32_APICBASE` on every leased CPU
 * BEFORE mutating IOMMU or calling `remove_cpu()`.
 * Failure here cancels the transition cleanly without falsely quarantining online host CPUs.
 */
int sk_hw_cpu_preflight_all(struct sk_hw_session *hw)
{
	phys_addr_t sipi_phys = 0;
	u32 i;

	if (hw->dry_run)
		return 0;

	if (!sk_find_low_sipi_page(&hw->sm, &sipi_phys))
		return -EINVAL;

	for (i = 0; i < hw->cpu_state_count; i++) {
		struct sk_hw_cpu_state *st = &hw->cpu_states[i];
		struct sk_cpu_probe_arg arg = { 0 };
		int rc;

		if (st->linux_cpu == 0)
			return -EINVAL;

		rc = smp_call_function_single(st->linux_cpu, sk_cpu_local_probe_fn, &arg, 1);
		if (rc)
			return rc;
		if (arg.status)
			return arg.status;

		st->saved_apic_base_msr = arg.apic_base;
		st->stepped_down_x2apic = false;
	}

	return 0;
}

int sk_hw_cpu_park_all(struct sk_hw_session *hw, struct sk_effect_result *res)
{
	u32 i;

	res->op = SK_EFFECT_PARK_AND_MAP_DMA;
	res->status = 0;
	res->timed_out_cpu_mask = 0;

	if (hw->dry_run)
		return 0;

	for (i = 0; i < hw->cpu_state_count; i++) {
		struct sk_hw_cpu_state *st = &hw->cpu_states[i];
		int rc;

		/* Offline cleanly while CPU is still in its native Linux APIC mode. */
		rc = remove_cpu(st->linux_cpu);
		if (rc) {
			st->quarantined = true;
			res->timed_out_cpu_mask |= (1ULL << i);
			res->status = rc;
			return rc;
		}
		st->offlined = true;
	}

	return 0;
}

static int sk_send_directed_init_sipi(u32 target_apic_id, u8 sipi_vector)
{
	u64 host_apic_base = 0;

	rdmsrl(MSR_IA32_APICBASE, host_apic_base);

	if (host_apic_base & X2APIC_ENABLE) {
		u64 icr_init = ((u64)target_apic_id << 32) | SK_ICR_INIT_ASSERT;
		u64 icr_sipi = ((u64)target_apic_id << 32) | (SK_ICR_SIPI_BASE | (u32)sipi_vector);

		wrmsrl(SK_MSR_X2APIC_ICR, icr_init);
		udelay(10000);
		wrmsrl(SK_MSR_X2APIC_ICR, icr_sipi);
		udelay(200);
		wrmsrl(SK_MSR_X2APIC_ICR, icr_sipi);
		return 0;
	}

	{
		void __iomem *lapic = ioremap(SK_LAPIC_PHYS_BASE, PAGE_SIZE);
		if (!lapic)
			return -ENOMEM;

		writel(target_apic_id << 24, lapic + SK_LAPIC_ICR_HIGH);
		writel(SK_ICR_INIT_ASSERT, lapic + SK_LAPIC_ICR_LOW);
		udelay(10000);

		writel(target_apic_id << 24, lapic + SK_LAPIC_ICR_HIGH);
		writel(SK_ICR_SIPI_BASE | (u32)sipi_vector, lapic + SK_LAPIC_ICR_LOW);
		udelay(200);

		writel(target_apic_id << 24, lapic + SK_LAPIC_ICR_HIGH);
		writel(SK_ICR_SIPI_BASE | (u32)sipi_vector, lapic + SK_LAPIC_ICR_LOW);
		iounmap(lapic);
	}
	return 0;
}

static int sk_run_trampoline_on_cpu(
	phys_addr_t sipi_phys,
	const struct sk_tramp_params *params,
	u32 target_apic_id,
	bool wait_ack)
{
	size_t tramp_len = (size_t)(sk_sipi_trampoline_end - sk_sipi_trampoline_start);
	void *va;
	volatile u32 *flag_ptr;
	u8 vector = (u8)((sipi_phys >> 12) & 0xFFU);
	u32 waited_us = 0;
	int rc;

	if (tramp_len == 0 || tramp_len > SK_TRAMP_PARAMS_OFF)
		return -EINVAL;

	va = memremap(sipi_phys, PAGE_SIZE, MEMREMAP_WB);
	if (!va)
		return -ENOMEM;

	memset(va, 0, PAGE_SIZE);
	memcpy(va, sk_sipi_trampoline_start, tramp_len);
	memcpy((u8 *)va + SK_TRAMP_PARAMS_OFF, params, sizeof(*params));
	clflush_cache_range(va, PAGE_SIZE);
	mb();

	rc = sk_send_directed_init_sipi(target_apic_id, vector);
	if (rc == 0 && wait_ack) {
		flag_ptr = (volatile u32 *)((u8 *)va + SK_TRAMP_PARAMS_OFF +
					    offsetof(struct sk_tramp_params, entered_flag));
		while (READ_ONCE(*flag_ptr) == 0 && waited_us < SK_TRAMP_ACK_TIMEOUT_US) {
			udelay(50);
			waited_us += 50;
		}
		if (READ_ONCE(*flag_ptr) == 0)
			rc = -ETIMEDOUT;
	}

	memunmap(va);
	return rc;
}

int sk_hw_cpu_dispatch_bsp(struct sk_hw_session *hw, u32 bsp_linux_cpu, u32 bsp_apic_id)
{
	phys_addr_t sipi_phys = 0;
	struct sk_tramp_params params;
	u32 i;
	int rc;

	if (bsp_linux_cpu == 0)
		return -EINVAL;
	if (hw->dry_run)
		return 0;

	if (!sk_find_low_sipi_page(&hw->sm, &sipi_phys))
		return -EFAULT;

	/*
	 * Step 1: Step down EVERY offlined Partition AP from x2APIC -> xAPIC FIRST
	 * (Stage 8A invariant: hardware INIT does NOT clear IA32_APIC_BASE.EXTD).
	 */
	for (i = 0; i < hw->cpu_state_count; i++) {
		struct sk_hw_cpu_state *st = &hw->cpu_states[i];

		if (st->apic_id == bsp_apic_id)
			continue;
		if (!(st->saved_apic_base_msr & X2APIC_ENABLE))
			continue;

		memset(&params, 0, sizeof(params));
		params.generation = hw->sm.generation;
		params.apic_id = st->apic_id;
		params.mode = SK_TRAMP_MODE_AP_STEPDOWN;

		rc = sk_run_trampoline_on_cpu(sipi_phys, &params, st->apic_id, true);
		if (rc) {
			st->quarantined = true;
			return rc;
		}
		st->stepped_down_x2apic = true;
	}

	/* Step 2: Dispatch Partition BSP (also steps down x2APIC -> xAPIC inside trampoline). */
	memset(&params, 0, sizeof(params));
	params.entry_phys = hw->sm.staged.entry_phys;
	params.hob_phys = hw->sm.staged.hob_phys;
	params.stack_top_phys = hw->sm.staged.stack_top_phys;
	params.cr3_phys = hw->sm.staged.cr3_phys;
	params.generation = hw->sm.generation;
	params.apic_id = bsp_apic_id;
	params.mode = SK_TRAMP_MODE_BSP_BOOT;

	rc = sk_run_trampoline_on_cpu(sipi_phys, &params, bsp_apic_id, true);
	if (rc == 0) {
		for (i = 0; i < hw->cpu_state_count; i++) {
			if (hw->cpu_states[i].apic_id == bsp_apic_id &&
			    (hw->cpu_states[i].saved_apic_base_msr & X2APIC_ENABLE))
				hw->cpu_states[i].stepped_down_x2apic = true;
		}
	}
	return rc;
}

int sk_hw_cpu_stop_and_return(struct sk_hw_session *hw, struct sk_effect_result *res)
{
	phys_addr_t sipi_phys = 0;
	bool has_sipi = sk_find_low_sipi_page(&hw->sm, &sipi_phys);
	u32 i;
	u64 confirmed = 0;
	u64 timed_out = 0;

	res->has_explicit_return_mask = true;
	res->confirmed_returned_mask = 0;
	res->timed_out_cpu_mask = 0;

	if (hw->dry_run) {
		for (i = 0; i < hw->cpu_state_count; i++)
			confirmed |= (1ULL << i);
		res->confirmed_returned_mask = confirmed;
		return 0;
	}

	for (i = 0; i < hw->cpu_state_count; i++) {
		struct sk_hw_cpu_state *st = &hw->cpu_states[i];
		struct sk_tramp_params params;
		int rc;

		if (st->quarantined) {
			timed_out |= (1ULL << i);
			continue;
		}
		if (!st->offlined) {
			confirmed |= (1ULL << i);
			continue;
		}

		/*
		 * R26-P0-04: Unconditionally halt and acknowledge EVERY offlined partition CPU via
		 * directed INIT-SIPI-SIPI BEFORE calling `add_cpu()` on BOTH x2APIC and xAPIC hosts.
		 */
		if (!has_sipi) {
			st->quarantined = true;
			timed_out |= (1ULL << i);
			continue;
		}

		memset(&params, 0, sizeof(params));
		params.generation = hw->sm.generation;
		params.apic_id = st->apic_id;
		params.mode = (st->saved_apic_base_msr & X2APIC_ENABLE)
			? SK_TRAMP_MODE_RETURN_X2APIC
			: SK_TRAMP_MODE_RETURN_XAPIC;

		rc = sk_run_trampoline_on_cpu(sipi_phys, &params, st->apic_id, true);
		if (rc) {
			st->quarantined = true;
			timed_out |= (1ULL << i);
			continue;
		}
		st->stepped_down_x2apic = false;

		/* Re-online cleanly; if the core fails to respond, permanently quarantine it! */
		rc = add_cpu(st->linux_cpu);
		if (rc) {
			st->quarantined = true;
			timed_out |= (1ULL << i);
			continue;
		}
		st->offlined = false;
		confirmed |= (1ULL << i);
	}

	res->confirmed_returned_mask = confirmed;
	res->timed_out_cpu_mask = timed_out;
	if (timed_out != 0)
		return -ETIMEDOUT;
	return 0;
}

void sk_hw_cpu_release_all(struct sk_hw_session *hw)
{
	u32 i;

	if (!hw->dry_run) {
		for (i = 0; i < hw->cpu_state_count; i++) {
			struct sk_hw_cpu_state *st = &hw->cpu_states[i];
			if (st->offlined && !st->quarantined && !st->stepped_down_x2apic) {
				if (add_cpu(st->linux_cpu) == 0)
					st->offlined = false;
				else
					st->quarantined = true;
			}
		}
	}
	hw->cpu_state_count = 0;
}
