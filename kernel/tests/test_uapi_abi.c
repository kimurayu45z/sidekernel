/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Compile-time C ABI parity test asserting all 29 field offsets, 7 sizes &
 * alignments, and all 9 Linux ioctl command encodings match
 * crates/native-uapi/src/abi.rs under both -m64 and -m32.
 */
#include <stddef.h>
#include <linux/sidekernel.h>
#include <linux/sidekernel_stage.h>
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

/* KSTG v1 staging file UAPI parity (-m64, -m32, and crates/native-uapi/src/stage_file.rs) */
A(sizeof(struct sk_stage_range_wire) == 24);
A(_Alignof(struct sk_stage_range_wire) == 8);
O(stage_range_wire, base, 0);
O(stage_range_wire, len, 8);
O(stage_range_wire, kind, 16);
O(stage_range_wire, reserved, 20);

A(sizeof(struct sk_stage_manifest_wire) == 816);
A(_Alignof(struct sk_stage_manifest_wire) == 8);
O(stage_manifest_wire, bsp_linux_cpu, 0);
O(stage_manifest_wire, bsp_apic_id, 4);
O(stage_manifest_wire, entry_phys, 8);
O(stage_manifest_wire, stack_top_phys, 16);
O(stage_manifest_wire, cr3_phys, 24);
O(stage_manifest_wire, hob_phys, 32);
O(stage_manifest_wire, range_count, 40);
O(stage_manifest_wire, reserved, 44);
O(stage_manifest_wire, ranges, 48);

A(sizeof(struct sk_stage_blob_desc) == 32);
A(_Alignof(struct sk_stage_blob_desc) == 8);
O(stage_blob_desc, phys_addr, 0);
O(stage_blob_desc, file_offset, 8);
O(stage_blob_desc, byte_len, 16);
O(stage_blob_desc, flags, 24);
O(stage_blob_desc, reserved, 28);

A(sizeof(struct sk_stage_file_header) == 1856);
A(_Alignof(struct sk_stage_file_header) == 8);
O(stage_file_header, magic, 0);
O(stage_file_header, version, 4);
O(stage_file_header, blob_count, 8);
O(stage_file_header, reserved, 12);
O(stage_file_header, manifest, 16);
O(stage_file_header, blobs, 832);

int main(void)
{
	return 0;
}
