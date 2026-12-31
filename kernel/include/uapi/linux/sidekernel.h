/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * SideKernel host kernel module UAPI contract.
 *
 * Verified for exact byte/alignment/offset parity between x86_64 (-m64),
 * i386 (-m32), and Rust crates/native-uapi/src/abi.rs.
 *
 * Uses __aligned_u64 explicitly so 32-bit x86 structs match 8-byte alignment.
 */
#ifndef _UAPI_LINUX_SIDEKERNEL_H
#define _UAPI_LINUX_SIDEKERNEL_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define SK_MAGIC 0xD9

#define SK_RAM_KIND_MASK             0xffffU
#define SK_RAM_KIND_USABLE           0U
#define SK_RAM_KIND_LOW_CONVENTIONAL 1U
#define SK_RAM_KIND_ACPI_RECLAIM     2U
#define SK_RAM_KIND_CLOCK_NVS        4U
#define SK_RAM_KIND_CLOCK_RUNTIME    5U
#define SK_RAM_KIND_DISPLAY_RING     6U
#define SK_RAM_FLAG_ALLOW_DMA        (1U << 16)
#define SK_RAM_FLAGS_KNOWN           SK_RAM_FLAG_ALLOW_DMA

enum sk_session_state {
	SK_STATE_CONFIGURING = 0,
	SK_STATE_PARKED      = 1,
	SK_STATE_RUNNING     = 2,
	SK_STATE_STOPPED     = 3,
	SK_STATE_QUARANTINED = 4,
	SK_STATE_RELEASED    = 5,
};

struct sk_id {
	__aligned_u64 generation;
};

struct sk_cpu {
	__aligned_u64 generation;
	__u32 cpu;
	__u32 apic;
};

struct sk_ram {
	__aligned_u64 generation;
	__aligned_u64 off;
	__aligned_u64 len;
	__u32 pool;
	__u32 kind;
};

struct sk_pci {
	__aligned_u64 generation;
	__u16 seg;
	__u8 bus;
	__u8 devfn;
	__u32 group;
};

struct sk_image {
	__aligned_u64 generation;
	__s32 fd;
	__u32 reserved;
};

struct sk_state {
	__aligned_u64 generation;
	__u32 state;
	__s32 error;
};

#define SK_STATE   _IOR(SK_MAGIC, 0, struct sk_state)
#define SK_ADD_CPU _IOW(SK_MAGIC, 1, struct sk_cpu)
#define SK_ADD_RAM _IOW(SK_MAGIC, 2, struct sk_ram)
#define SK_ADD_PCI _IOW(SK_MAGIC, 3, struct sk_pci)
#define SK_STAGE   _IOW(SK_MAGIC, 4, struct sk_image)
#define SK_PARK    _IOW(SK_MAGIC, 5, struct sk_id)
#define SK_START   _IOW(SK_MAGIC, 6, struct sk_cpu)
#define SK_STOP    _IOW(SK_MAGIC, 7, struct sk_id)
#define SK_RELEASE _IOW(SK_MAGIC, 8, struct sk_id)

#endif /* _UAPI_LINUX_SIDEKERNEL_H */
