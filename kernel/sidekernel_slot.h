/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Kernel-private cache-line-aligned CPU park slot (64 bytes).
 * Matches crates/native-uapi/src/lifecycle.rs::ParkSlot byte-for-byte.
 */
#ifndef _SIDEKERNEL_SLOT_H
#define _SIDEKERNEL_SLOT_H

#include <linux/types.h>

enum sk_cpu_park_state {
	SK_CPU_HOST_ONLINE      = 0,
	SK_CPU_OFFLINING        = 1,
	SK_CPU_PARKED           = 2,
	SK_CPU_DISPATCH_PENDING = 3,
	SK_CPU_PAYLOAD_RUNNING  = 4,
	SK_CPU_PARKED_RETURN    = 5,
	SK_CPU_QUARANTINED      = 6,
};

struct sk_slot {
	__aligned_u64 generation;
	__u32 apic_id;
	__u32 state;
	__aligned_u64 entry_phys;
	__aligned_u64 stack_top_phys;
	__aligned_u64 cr3_phys;
	__aligned_u64 hob_phys;
	__aligned_u64 acknowledged_gen;
	__aligned_u64 reserved;
} __attribute__((aligned(64)));

#endif /* _SIDEKERNEL_SLOT_H */
