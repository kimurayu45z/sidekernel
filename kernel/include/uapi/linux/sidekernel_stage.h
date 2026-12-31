/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * SideKernel `SK_STAGE` ("KSTG" v1) binary staging file UAPI wire format.
 *
 * Verified for exact byte/alignment/offset parity across x86_64 (-m64),
 * i386 (-m32), and Rust `crates/native-uapi/src/stage_file.rs`.
 * Every padding slot is an explicit `reserved` field validated `== 0`.
 */
#ifndef _UAPI_LINUX_SIDEKERNEL_STAGE_H
#define _UAPI_LINUX_SIDEKERNEL_STAGE_H

#include <linux/types.h>

#define SK_STAGE_FILE_MAGIC      0x4754534BU /* "KSTG" little-endian */
#define SK_STAGE_FILE_VERSION    1U
#define SK_STAGE_MAX_RANGES      32U
#define SK_MAX_STAGE_BLOBS       32U
#define SK_MAX_STAGE_BLOB_LEN    (256ULL * 1024ULL * 1024ULL)

#define SK_STAGE_BLOB_FLAG_ZERO_FILL (1U << 0)
#define SK_STAGE_BLOB_FLAGS_KNOWN    SK_STAGE_BLOB_FLAG_ZERO_FILL

struct sk_stage_range_wire {
	__aligned_u64 base;
	__aligned_u64 len;
	__u32 kind;
	__u32 reserved;
};

struct sk_stage_manifest_wire {
	__u32 bsp_linux_cpu;
	__u32 bsp_apic_id;
	__aligned_u64 entry_phys;
	__aligned_u64 stack_top_phys;
	__aligned_u64 cr3_phys;
	__aligned_u64 hob_phys;
	__u32 range_count;
	__u32 reserved;
	struct sk_stage_range_wire ranges[SK_STAGE_MAX_RANGES];
};

struct sk_stage_blob_desc {
	__aligned_u64 phys_addr;
	__aligned_u64 file_offset;
	__aligned_u64 byte_len;
	__u32 flags;
	__u32 reserved;
};

struct sk_stage_file_header {
	__u32 magic;
	__u32 version;
	__u32 blob_count;
	__u32 reserved;
	struct sk_stage_manifest_wire manifest;
	struct sk_stage_blob_desc blobs[SK_MAX_STAGE_BLOBS];
};

#endif /* _UAPI_LINUX_SIDEKERNEL_STAGE_H */
