/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Compile-time C ABI parity test asserting all 29 field offsets, 7 sizes &
 * alignments, and all 9 Linux ioctl command encodings match
 * crates/native-uapi/src/abi.rs under both -m64 and -m32.
 */
#include <stddef.h>
#include <linux/sidekernel.h>
#include "../sidekernel_slot.h"

#define A(e) _Static_assert((e), #e)
#define O(t, f, n) A(offsetof(struct sk_##t, f) == (n))
#define L(t, n, a)                     \
	A(sizeof(struct sk_##t) == (n));   \
	A(_Alignof(struct sk_##t) == (a)); \
	O(t, generation, 0)

L(id, 8, 8);

L(cpu, 16, 8);
O(cpu, cpu, 8);
O(cpu, apic, 12);

L(ram, 32, 8);
O(ram, off, 8);
O(ram, len, 16);
O(ram, pool, 24);
O(ram, kind, 28);

L(pci, 16, 8);
O(pci, seg, 8);
O(pci, bus, 10);
O(pci, devfn, 11);
O(pci, group, 12);

L(image, 16, 8);
O(image, fd, 8);
O(image, reserved, 12);

L(state, 16, 8);
O(state, state, 8);
O(state, error, 12);

L(slot, 64, 64);
O(slot, apic_id, 8);
O(slot, state, 12);
O(slot, entry_phys, 16);
O(slot, stack_top_phys, 24);
O(slot, cr3_phys, 32);
O(slot, hob_phys, 40);
O(slot, acknowledged_gen, 48);
O(slot, reserved, 56);

A(SK_STATE   == 0x8010d900U);
A(SK_ADD_CPU == 0x4010d901U);
A(SK_ADD_RAM == 0x4020d902U);
A(SK_ADD_PCI == 0x4010d903U);
A(SK_STAGE   == 0x4010d904U);
A(SK_PARK    == 0x4008d905U);
A(SK_START   == 0x4010d906U);
A(SK_STOP    == 0x4008d907U);
A(SK_RELEASE == 0x4008d908U);

int main(void)
{
	return 0;
}
