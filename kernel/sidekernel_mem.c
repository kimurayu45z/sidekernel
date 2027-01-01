/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SideKernel host memory pool parser, `region_intersects` / `request_mem_region`
 * ownership guards (including `< 1 MiB` `do_mark_busy()` handling), single-fget
 * two-phase staging, and cache-coherent WB zero-fill helper.
 */
#include <linux/cacheflush.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "sidekernel_internal.h"

struct sk_ram_pool_desc sk_global_pools[SK_MAX_RAM_POOLS];
u32 sk_global_pool_count;

static bool sk_mem_kind_valid(u32 kind)
{
	switch (kind) {
	case SK_RAM_KIND_USABLE:
	case SK_RAM_KIND_LOW_CONVENTIONAL:
	case SK_RAM_KIND_ACPI_RECLAIM:
	case SK_RAM_KIND_CLOCK_NVS:
	case SK_RAM_KIND_CLOCK_RUNTIME:
	case SK_RAM_KIND_DISPLAY_RING:
		return true;
	default:
		return false;
	}
}

/*
 * Parses comma-separated `ram_pools` module parameter entries:
 *   `<pool_id>:<base_hex_or_dec>:<len_hex_or_dec>:<kind_u32>`
 * Rejects duplicate `pool_id` values and overlapping physical ranges (`R26-P2-01`).
 */
int sk_mem_parse_pools_param(const char *param)
{
	char *copy, *cursor, *entry;
	u32 count = 0;

	sk_global_pool_count = 0;
	if (!param || param[0] == '\0')
		return 0;

	copy = kstrdup(param, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;

	cursor = copy;
	while ((entry = strsep(&cursor, ",")) != NULL) {
		char *f_id, *f_base, *f_len, *f_kind;
		u32 pool_id, kind, j;
		u64 base, len, end;
		int rc;

		if (entry[0] == '\0')
			continue;
		if (count >= SK_MAX_RAM_POOLS) {
			kfree(copy);
			return -ENOSPC;
		}

		f_id = strsep(&entry, ":");
		f_base = strsep(&entry, ":");
		f_len = strsep(&entry, ":");
		f_kind = strsep(&entry, ":");
		if (!f_id || !f_base || !f_len || !f_kind || entry != NULL) {
			kfree(copy);
			return -EINVAL;
		}

		rc = kstrtou32(f_id, 0, &pool_id);
		if (rc)
			goto err_parse;
		rc = kstrtou64(f_base, 0, &base);
		if (rc)
			goto err_parse;
		rc = kstrtou64(f_len, 0, &len);
		if (rc)
			goto err_parse;
		rc = kstrtou32(f_kind, 0, &kind);
		if (rc)
			goto err_parse;

		if (!sk_mem_kind_valid(kind) || len == 0 ||
		    (base & (PAGE_SIZE - 1)) != 0 ||
		    (len & (PAGE_SIZE - 1)) != 0 ||
		    base > U64_MAX - len) {
			rc = -EINVAL;
			goto err_parse;
		}
		end = base + len;
		if (kind == SK_RAM_KIND_LOW_CONVENTIONAL &&
		    (base < 0x1000ULL || end > 0xA0000ULL)) {
			rc = -EINVAL;
			goto err_parse;
		}

		/* R26-P2-01: Reject duplicate pool IDs and overlapping physical address ranges. */
		for (j = 0; j < count; j++) {
			u64 prev_base = sk_global_pools[j].range.base;
			u64 prev_end = prev_base + sk_global_pools[j].range.len;

			if (sk_global_pools[j].pool_id == pool_id ||
			    (base < prev_end && prev_base < end)) {
				rc = -EEXIST;
				goto err_parse;
			}
		}

		sk_global_pools[count].pool_id = pool_id;
		sk_global_pools[count].range.base = base;
		sk_global_pools[count].range.len = len;
		sk_global_pools[count].range.kind = kind;
		count++;
		continue;

err_parse:
		kfree(copy);
		return rc;
	}

	sk_global_pool_count = count;
	kfree(copy);
	return 0;
}

/*
 * Explicitly zero-fills a physical range via temporary WB mapping and flushes every cache line
 * (`clflush_cache_range` + `mb`) before unmapping.
 *
 * Critical for `phantom_ioapic_phys` (Round 25 R25-P1-01/02) so stale host WB cache lines can
 * never alias against the guest OS HAL's Uncached MMIO mapping.
 */
int sk_hw_mem_zero_and_flush(phys_addr_t base, u64 len)
{
	void *va;

	if (len == 0 || (base & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0)
		return -EINVAL;

	va = memremap(base, len, MEMREMAP_WB);
	if (!va)
		return -ENOMEM;

	memset(va, 0, len);
	clflush_cache_range(va, len);
	mb();
	memunmap(va);
	return 0;
}

int sk_hw_mem_claim_slice(struct sk_hw_session *hw, const struct sk_phys_range *slice)
{
	struct sk_hw_mem_region *reg;

	if (hw->mem_region_count >= SK_MAX_RAM_LEASES)
		return -ENOSPC;

	reg = &hw->mem_regions[hw->mem_region_count];
	memset(reg, 0, sizeof(*reg));
	reg->base = (phys_addr_t)slice->base;
	reg->len = slice->len;
	reg->kind = slice->kind;

	if (!hw->dry_run) {
		/*
		 * R26-P0-02: Never allow ANY leased slice to overlap active host `System RAM`.
		 * Both `< 640 KiB` SIPI windows and `< 16 MiB` / high-RAM pools MUST be carved
		 * out at boot via `memmap=`.
		 */
		if (region_intersects(reg->base, reg->len, IORESOURCE_SYSTEM_RAM,
				      IORES_DESC_NONE) != REGION_DISJOINT)
			return -EBUSY;

		if (reg->base >= 0x100000ULL) {
			reg->res = request_mem_region(reg->base, reg->len, "sidekernel");
			if (!reg->res)
				return -EBUSY;
			reg->claimed = true;
		} else {
			/*
			 * Linux `arch/x86/kernel/e820.c::do_mark_busy()` marks EVERY E820 entry
			 * below 1 MiB `IORESOURCE_BUSY` (even `memmap=` `Reserved` entries), so
			 * `request_mem_region()` cannot succeed below 1 MiB. Verify that the range
			 * is strictly `< 0xA0000` `LOW_CONVENTIONAL` backed by a reserved iomem
			 * entry (disjoint from `System RAM` above) and rely on `/dev/sidekernel`'s
			 * global single-session exclusivity gate (`R26-P0-05`).
			 */
			if (slice->kind != SK_RAM_KIND_LOW_CONVENTIONAL ||
			    slice->base + slice->len > 0xA0000ULL)
				return -EINVAL;
			if (region_intersects(reg->base, reg->len, IORESOURCE_MEM,
					      IORES_DESC_NONE) != REGION_INTERSECTS)
				return -EBUSY;
		}

		/* Always zero-fill and cache-flush non-usable reserved pages (e.g. phantom IOAPIC). */
		if (slice->kind == SK_RAM_KIND_DISPLAY_RING && slice->len == PAGE_SIZE) {
			int zrc = sk_hw_mem_zero_and_flush(reg->base, reg->len);
			if (zrc) {
				if (reg->claimed && reg->res) {
					release_mem_region(reg->base, reg->len);
					reg->res = NULL;
					reg->claimed = false;
				}
				return zrc;
			}
		}
	}

	hw->mem_region_count++;
	return 0;
}

static bool sk_range_in_session_ram(const struct sk_session *s, u64 base, u64 len)
{
	u32 i;
	u64 end;

	if (len == 0 || base > U64_MAX - len)
		return false;
	end = base + len;

	for (i = 0; i < s->ram_count; i++) {
		u64 r_end = s->leased_ram[i].base + s->leased_ram[i].len;
		if (base >= s->leased_ram[i].base && end <= r_end)
			return true;
	}
	return false;
}

static int sk_read_validated_stage_header(
	const struct sk_session *s,
	struct file *filp,
	struct sk_stage_file_header *hdr)
{
	loff_t pos = 0;
	loff_t file_size;
	ssize_t nread;
	u32 i;

	/* R26-P1-01: Require read-only fd to prevent concurrent writes through this descriptor. */
	if (filp->f_mode & FMODE_WRITE)
		return -EACCES;

	file_size = i_size_read(file_inode(filp));
	if (file_size < (loff_t)sizeof(*hdr))
		return -EINVAL;

	nread = kernel_read(filp, hdr, sizeof(*hdr), &pos);
	if (nread != (ssize_t)sizeof(*hdr))
		return (nread < 0) ? (int)nread : -EINVAL;

	if (hdr->magic != SK_STAGE_FILE_MAGIC ||
	    hdr->version != SK_STAGE_FILE_VERSION ||
	    hdr->reserved != 0 ||
	    hdr->blob_count > SK_MAX_STAGE_BLOBS ||
	    hdr->manifest.reserved != 0 ||
	    hdr->manifest.range_count > SK_STAGE_MAX_RANGES)
		return -EINVAL;

	for (i = 0; i < hdr->manifest.range_count; i++) {
		if (hdr->manifest.ranges[i].reserved != 0)
			return -EINVAL;
	}

	for (i = 0; i < hdr->blob_count; i++) {
		const struct sk_stage_blob_desc *b = &hdr->blobs[i];

		if (b->reserved != 0 ||
		    (b->flags & ~SK_STAGE_BLOB_FLAGS_KNOWN) != 0 ||
		    b->byte_len == 0 ||
		    b->byte_len > SK_MAX_STAGE_BLOB_LEN ||
		    !sk_range_in_session_ram(s, b->phys_addr, b->byte_len))
			return -EFAULT;

		if (!(b->flags & SK_STAGE_BLOB_FLAG_ZERO_FILL)) {
			if (b->file_offset < sizeof(*hdr) ||
			    b->file_offset > U64_MAX - b->byte_len ||
			    b->file_offset + b->byte_len > (u64)file_size)
				return -EINVAL;
		} else if (b->file_offset != 0) {
			return -EINVAL;
		}
	}
	return 0;
}

static void sk_copy_stage_manifest_wire(
	struct sk_staged_manifest *dst,
	const struct sk_stage_manifest_wire *src)
{
	u32 i;

	memset(dst, 0, sizeof(*dst));
	dst->bsp_linux_cpu = src->bsp_linux_cpu;
	dst->bsp_apic_id = src->bsp_apic_id;
	dst->entry_phys = src->entry_phys;
	dst->stack_top_phys = src->stack_top_phys;
	dst->cr3_phys = src->cr3_phys;
	dst->hob_phys = src->hob_phys;
	dst->range_count = src->range_count;
	for (i = 0; i < src->range_count && i < SK_MAX_STAGED_RANGES; i++) {
		dst->ranges[i].base = src->ranges[i].base;
		dst->ranges[i].len = src->ranges[i].len;
		dst->ranges[i].kind = src->ranges[i].kind;
	}
}

/*
 * Phase 1 (read-only, single `fget`): resolves `fd` ONCE, validates header & blob bounds,
 * and pins `filp` + validated `hdr` inside `hw` under `hw->lock` until `sk_hw_mem_end_stage()`.
 */
int sk_hw_mem_begin_stage(
	struct sk_hw_session *hw,
	int fd,
	struct sk_staged_manifest *manifest_out)
{
	struct file *filp;
	struct sk_stage_file_header *hdr;
	int rc;

	if (!manifest_out || fd < 0 || hw->pending_stage_filp || hw->pending_stage_hdr)
		return -EINVAL;

	hdr = kzalloc(sizeof(*hdr), GFP_KERNEL);
	if (!hdr)
		return -ENOMEM;

	filp = fget(fd);
	if (!filp) {
		kfree(hdr);
		return -EBADF;
	}

	rc = sk_read_validated_stage_header(&hw->sm, filp, hdr);
	if (rc != 0) {
		fput(filp);
		kfree(hdr);
		return rc;
	}

	sk_copy_stage_manifest_wire(manifest_out, &hdr->manifest);
	hw->pending_stage_filp = filp;
	hw->pending_stage_hdr = hdr;
	return 0;
}

/*
 * Phase 2 (hardware effect): writes blobs strictly from the pinned `pending_stage_filp`
 * using the ALREADY-VALIDATED `pending_stage_hdr` (zero double-fget / header TOCTOU).
 */
int sk_hw_mem_write_staged_blobs(struct sk_hw_session *hw)
{
	const struct sk_stage_file_header *hdr = hw->pending_stage_hdr;
	struct file *filp = hw->pending_stage_filp;
	ssize_t nread;
	u32 i;
	int rc = 0;

	if (!hdr || !filp)
		return -EINVAL;
	if (hw->dry_run)
		return 0;

	for (i = 0; i < hdr->blob_count; i++) {
		const struct sk_stage_blob_desc *b = &hdr->blobs[i];

		if (b->flags & SK_STAGE_BLOB_FLAG_ZERO_FILL) {
			if ((b->phys_addr & (PAGE_SIZE - 1)) == 0 &&
			    (b->byte_len & (PAGE_SIZE - 1)) == 0) {
				rc = sk_hw_mem_zero_and_flush((phys_addr_t)b->phys_addr, b->byte_len);
			} else {
				void *va = memremap((phys_addr_t)b->phys_addr, b->byte_len, MEMREMAP_WB);
				if (!va)
					return -ENOMEM;
				memset(va, 0, b->byte_len);
				clflush_cache_range(va, b->byte_len);
				mb();
				memunmap(va);
			}
			if (rc)
				return rc;
		} else {
			void *va = memremap((phys_addr_t)b->phys_addr, b->byte_len, MEMREMAP_WB);
			loff_t bpos = (loff_t)b->file_offset;

			if (!va)
				return -ENOMEM;
			nread = kernel_read(filp, va, b->byte_len, &bpos);
			if (nread != (ssize_t)b->byte_len) {
				memunmap(va);
				return (nread < 0) ? (int)nread : -EIO;
			}
			clflush_cache_range(va, b->byte_len);
			mb();
			memunmap(va);
		}
	}

	return 0;
}

void sk_hw_mem_end_stage(struct sk_hw_session *hw)
{
	if (hw->pending_stage_filp) {
		fput(hw->pending_stage_filp);
		hw->pending_stage_filp = NULL;
	}
	if (hw->pending_stage_hdr) {
		kfree(hw->pending_stage_hdr);
		hw->pending_stage_hdr = NULL;
	}
}

void sk_hw_mem_release_all(struct sk_hw_session *hw)
{
	u32 i;

	for (i = 0; i < hw->mem_region_count; i++) {
		struct sk_hw_mem_region *reg = &hw->mem_regions[i];
		if (reg->claimed && reg->res) {
			release_mem_region(reg->base, reg->len);
			reg->res = NULL;
			reg->claimed = false;
		}
	}
	hw->mem_region_count = 0;
}
