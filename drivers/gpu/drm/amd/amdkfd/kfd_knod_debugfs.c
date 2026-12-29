// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * knod's debugfs, under dri/<N>/knod/: what the device's knod contexts hold,
 * the GDE engine's statistics, and the benches and probes that measure the
 * dispatch, the persistent shader's placement, host TX and SDMA.
 */
#include <linux/module.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/debugfs.h>
#include <linux/vmalloc.h>
#include <linux/seq_file.h>
#include <linux/dma-mapping.h>
#include <linux/iommu.h>
#include <linux/ioport.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <drm/drm_file.h>
#include "kfd_priv.h"
#include "../amdgpu/amdgpu_ttm.h"
#include "../amdgpu/amdgpu_sdma.h"
#include "../amdgpu/amdgpu_job.h"
#include "../amdgpu/amdgpu_res_cursor.h"
#include "../amdgpu/amdgpu_amdkfd.h"
#include "kfd_knod.h"
#include "knod_param.h"
#include "knod_persistent.h"
#include "kfd_knod_gde.h"

static int knod_mem_show(struct seq_file *s, void *unused)
{
	struct knod *knod = s->private;
	struct knod_mem *mem;

	spin_lock(&knod->active_lock);
	list_for_each_entry(mem, &knod->active_list, list)
		seq_printf(s, "0x%012llx-0x%012llx %10u flags 0x%08x %s %pS\n",
			   mem->gaddr, mem->gaddr + mem->size, mem->size,
			   mem->flags, mem->kaddr ? "kmap" : "    ",
			   mem->owner);
	spin_unlock(&knod->active_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(knod_mem);

static int knod_agp_ram_end(struct resource *r, void *arg)
{
	*(u64 *)arg = max_t(u64, *(u64 *)arg, r->end + 1);
	return 0;
}

/* Debug: the aperture, GART and VRAM, and whether DMA addresses are physical. */
int knod_agp_show(struct seq_file *s, struct amdgpu_device *adev)
{
	struct iommu_domain *dom = iommu_get_domain_for_dev(adev->dev);
	struct page *pg = alloc_page(GFP_KERNEL);
	dma_addr_t dma;
	u64 ram_end = 0;

	seq_printf(s, "agp   0x%llx-0x%llx size 0x%llx\n", adev->gmc.agp_start,
		   adev->gmc.agp_end, adev->gmc.agp_size);
	seq_printf(s, "gart  0x%llx-0x%llx\n", adev->gmc.gart_start,
		   adev->gmc.gart_end);
	seq_printf(s, "vram  0x%llx-0x%llx\n", adev->gmc.vram_start,
		   adev->gmc.vram_end);
	seq_printf(s, "iommu %s\n", !dom ? "none" :
		   dom->type == IOMMU_DOMAIN_IDENTITY ? "identity" :
		   dom->type == IOMMU_DOMAIN_DMA ? "dma" :
		   dom->type == IOMMU_DOMAIN_DMA_FQ ? "dma-fq" : "other");
	walk_iomem_res_desc(IORES_DESC_NONE,
			    IORESOURCE_SYSTEM_RAM | IORESOURCE_BUSY, 0, -1,
			    &ram_end, knod_agp_ram_end);
	seq_printf(s, "ram   end 0x%llx%s\n", ram_end,
		   ram_end <= adev->gmc.agp_size ? "" : " (past the aperture)");
	if (pg) {
		dma = dma_map_page(adev->dev, pg, 0, PAGE_SIZE, DMA_TO_DEVICE);
		if (!dma_mapping_error(adev->dev, dma)) {
			seq_printf(s, "page  phys 0x%llx dma 0x%llx (%s)\n",
				   (u64)page_to_phys(pg), (u64)dma,
				   dma == page_to_phys(pg) ? "same" : "differ");
			dma_unmap_page(adev->dev, dma, PAGE_SIZE,
				       DMA_TO_DEVICE);
		}
		__free_page(pg);
	}
	return 0;
}
EXPORT_SYMBOL_GPL(knod_agp_show);

/* Frames of up to 64 KB, a crypto request's most, each contiguous. */
#define KNOD_SDMA_BENCH_FRAMES	256
#define KNOD_SDMA_BENCH_ORDER	4
#define KNOD_SDMA_BENCH_STRIDE	(PAGE_SIZE << KNOD_SDMA_BENCH_ORDER)

static u8 knod_sdma_pattern(u32 frame, u32 byte)
{
	return (frame * 131 + byte) & 0xff;
}

/* @n frames of @bytes, host page i to VRAM page i, waited for. */
static int knod_sdma_bench_copy(struct amdgpu_device *adev,
				struct drm_sched_entity *ent, const u64 *src,
				u64 vram, u32 n, u32 bytes, bool to_host)
{
	struct knod_ksdma_batch b;
	struct dma_fence *fence;
	long left;
	u32 i;
	int err;

	err = knod_ksdma_begin(&b, adev, ent, n, 0);
	if (err)
		return err;
	for (i = 0; i < n; i++) {
		if (to_host)
			knod_ksdma_copy(&b, vram + (u64)i * KNOD_SDMA_BENCH_STRIDE, src[i],
					bytes);
		else
			knod_ksdma_copy(&b, src[i], vram + (u64)i * KNOD_SDMA_BENCH_STRIDE,
					bytes);
	}
	fence = knod_ksdma_submit(&b);
	left = dma_fence_wait_timeout(fence, false, msecs_to_jiffies(2000));
	dma_fence_put(fence);
	return left > 0 ? 0 : left ?: -ETIMEDOUT;
}

/* Frames of @bytes in VRAM page i that do not hold host page i's. */
static u32 knod_sdma_bench_check(void __iomem *cpu, u32 n, u32 bytes,
				 bool full)
{
	u32 i, j, bad = 0;
	u8 buf[16];

	for (i = 0; i < n; i++) {
		void __iomem *f = cpu + (size_t)i * KNOD_SDMA_BENCH_STRIDE;
		bool ok = true;

		if (full) {
			for (j = 0; j < bytes && ok; j++)
				ok = readb(f + j) == knod_sdma_pattern(i, j);
		} else {
			memcpy_fromio(buf, f, sizeof(buf));
			for (j = 0; j < sizeof(buf) && ok; j++)
				ok = buf[j] == knod_sdma_pattern(i, j);
			ok = ok && readb(f + bytes - 1) ==
				   knod_sdma_pattern(i, bytes - 1);
			if (bytes < KNOD_SDMA_BENCH_STRIDE)
				ok = ok && !readb(f + bytes);
		}
		bad += !ok;
	}
	return bad;
}

/*
 * Debug: host pages copied to VRAM by the kernel's SDMA through the
 * aperture, checked byte for byte first, then timed.
 */
int knod_agp_sdma_bench(struct seq_file *s, struct amdgpu_device *adev)
{
	static const u32 sizes[] = { 128, 1536, 3712, 16384, 65536 };
	enum dma_data_direction dir = DMA_TO_DEVICE;
	struct drm_sched_entity *ent = NULL;
	u32 n = KNOD_SDMA_BENCH_FRAMES, i, j, z, bad;
	struct amdgpu_bo *bo = NULL;
	struct page **pg;
	dma_addr_t *dma;
	void *cpu = NULL;
	u64 *src, vram, t, best;
	int err = 0, r;

	pg = kcalloc(n, sizeof(*pg), GFP_KERNEL);
	dma = kcalloc(n, sizeof(*dma), GFP_KERNEL);
	src = kcalloc(n, sizeof(*src), GFP_KERNEL);
	ent = kzalloc_obj(*ent, GFP_KERNEL);
	if (!pg || !dma || !src || !ent || !adev->mman.num_buffer_funcs_scheds) {
		err = -ENOMEM;
		goto out;
	}
	/* An entity of its own: host TX pushes to its own from its thread. */
	err = drm_sched_entity_init(ent, DRM_SCHED_PRIORITY_KERNEL,
				    adev->mman.buffer_funcs_scheds, 1, NULL);
	if (err) {
		kfree(ent);
		ent = NULL;
		goto out;
	}
	for (i = 0; i < n; i++) {
		u8 *v;

		pg[i] = alloc_pages(GFP_KERNEL, KNOD_SDMA_BENCH_ORDER);
		if (!pg[i]) {
			err = -ENOMEM;
			goto out;
		}
		v = page_address(pg[i]);
		for (j = 0; j < KNOD_SDMA_BENCH_STRIDE; j++)
			v[j] = knod_sdma_pattern(i, j);
		err = knod_agp_map(adev, pg[i], 0, KNOD_SDMA_BENCH_STRIDE, dir, &dma[i],
				   &src[i]);
		if (err) {
			seq_printf(s, "page %u not reachable: %d\n", i, err);
			goto out;
		}
	}
	err = amdgpu_bo_create_kernel(adev, (size_t)n * KNOD_SDMA_BENCH_STRIDE,
				      PAGE_SIZE,
				      AMDGPU_GEM_DOMAIN_VRAM, &bo, &vram, &cpu);
	if (err)
		goto out;

	/* First that it moves the bytes at all: eight whole pages. */
	memset_io((void __iomem *)cpu, 0, (size_t)n * KNOD_SDMA_BENCH_STRIDE);
	err = knod_sdma_bench_copy(adev, ent, src, vram, 8, KNOD_SDMA_BENCH_STRIDE,
				   false);
	if (err)
		goto out;
	bad = knod_sdma_bench_check((void __iomem *)cpu, 8, KNOD_SDMA_BENCH_STRIDE, true);
	seq_printf(s, "validate: %u of 8 64 KB frames match byte for byte (agp 0x%llx)\n",
		   8 - bad, adev->gmc.agp_start);
	if (bad)
		goto out;

	for (z = 0; z < ARRAY_SIZE(sizes); z++) {
		best = U64_MAX;
		for (r = 0; r < 3; r++) {
			memset_io((void __iomem *)cpu, 0, (size_t)n * KNOD_SDMA_BENCH_STRIDE);
			t = ktime_get_ns();
			err = knod_sdma_bench_copy(adev, ent, src, vram, n,
						   sizes[z], false);
			t = ktime_get_ns() - t;
			if (err)
				goto out;
			best = min(best, t);
		}
		bad = knod_sdma_bench_check((void __iomem *)cpu, n, sizes[z],
					    false);
		seq_printf(s, "%5u B x %u: %llu ns, %llu kpps, %llu Mbps, %u bad\n",
			   sizes[z], n, best, (u64)n * 1000000 / max(best, 1ULL),
			   (u64)n * sizes[z] * 8000 / max(best, 1ULL), bad);
	}

	/* The other way: VRAM to host pages through the aperture, the host
	 * pages mapped for the device to write and read once unmapped.
	 */
	for (i = 0; i < n; i++) {
		knod_agp_unmap(adev, dma[i], KNOD_SDMA_BENCH_STRIDE, dir);
		src[i] = 0;
	}
	dir = DMA_FROM_DEVICE;
	for (i = 0; i < n; i++) {
		memset(page_address(pg[i]), 0, KNOD_SDMA_BENCH_STRIDE);
		err = knod_agp_map(adev, pg[i], 0, KNOD_SDMA_BENCH_STRIDE, dir, &dma[i],
				   &src[i]);
		if (err)
			goto out;
	}
	for (i = 0; i < 8; i++)
		for (j = 0; j < KNOD_SDMA_BENCH_STRIDE; j++)
			writeb(~knod_sdma_pattern(i, j),
			       (void __iomem *)cpu + (size_t)i * KNOD_SDMA_BENCH_STRIDE + j);
	err = knod_sdma_bench_copy(adev, ent, src, vram, 8, KNOD_SDMA_BENCH_STRIDE, true);
	if (err)
		goto out;
	for (i = 0, bad = 0; i < 8; i++) {
		u8 *v;

		dma_sync_single_for_cpu(adev->dev, dma[i], KNOD_SDMA_BENCH_STRIDE, dir);
		v = page_address(pg[i]);
		for (j = 0; j < KNOD_SDMA_BENCH_STRIDE; j++)
			if (v[j] != (u8)~knod_sdma_pattern(i, j))
				break;
		bad += j < KNOD_SDMA_BENCH_STRIDE;
	}
	seq_printf(s, "to host: %u of 8 64 KB frames match byte for byte\n", 8 - bad);
	if (bad)
		goto out;
	for (z = 0; z < ARRAY_SIZE(sizes); z++) {
		best = U64_MAX;
		for (r = 0; r < 3; r++) {
			t = ktime_get_ns();
			err = knod_sdma_bench_copy(adev, ent, src, vram, n,
						   sizes[z], true);
			t = ktime_get_ns() - t;
			if (err)
				goto out;
			best = min(best, t);
		}
		seq_printf(s, "to host %5u B x %u: %llu ns, %llu kpps, %llu Mbps\n",
			   sizes[z], n, best, (u64)n * 1000000 / max(best, 1ULL),
			   (u64)n * sizes[z] * 8000 / max(best, 1ULL));
	}
out:
	if (bo)
		amdgpu_bo_free_kernel(&bo, &vram, &cpu);
	for (i = 0; pg && i < n && pg[i]; i++) {
		if (src && src[i])
			knod_agp_unmap(adev, dma[i], KNOD_SDMA_BENCH_STRIDE, dir);
		__free_pages(pg[i], KNOD_SDMA_BENCH_ORDER);
	}
	if (ent) {
		drm_sched_entity_destroy(ent);
		kfree(ent);
	}
	kfree(src);
	kfree(dma);
	kfree(pg);
	return err;
}
EXPORT_SYMBOL_GPL(knod_agp_sdma_bench);

/*
 * The descriptor every kernel the engine runs shares.  gfx10, gfx11 and gfx12
 * want the same one: every field that is per generation - the VGPR granule,
 * the reserved SGPR count, wave size, mem_ordered - has the same value on
 * all, but for DX10_CLAMP and IEEE_MODE, which gfx12 has not.
 */
/*
 * Debug: an empty kernel - s_endpgm alone - dispatched on AQL queue @q and
 * waited for on its completion signal, again and again: what a dispatch
 * costs before any work, by workgroups in the grid.  For a context whose
 * queue @q nothing else uses, a standalone one's.
 */
int knod_dispatch_bench(struct seq_file *s, struct knod *knod, int q)
{
	static const u32 grids[] = { 1, 64, 1024 };
	struct amdgpu_device *adev = knod->process->pdds[0]->dev->adev;
	struct knod_dispatch_params p = {};
	u64 t, best, sum, end, sig_gaddr;
	struct kernel_descriptor *kd;
	struct amd_signal *sig;
	struct knod_mem *code;
	int g, r, n = 200, err = 0;
	u32 *insn, i;

	if (q < 0 || q >= knod->queue_cnt)
		return -EINVAL;
	code = knod_alloc_mem(knod, PAGE_SIZE, KFD_IOC_ALLOC_MEM_FLAGS_VRAM |
			      KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
			      KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE);
	if (IS_ERR(code))
		return PTR_ERR(code);
	kd = code->kaddr;
	memset(kd, 0, sizeof(*kd));
	kd->kernel_code_entry_byte_offset = 256;
	kd->compute_pgm_rsrc1.float_denorm_mode_32 = 3;
	kd->compute_pgm_rsrc1.float_denorm_mode_16_64 = 3;
	knod_kd_clamp_ieee(kd, knod->isa_version);
	kd->compute_pgm_rsrc1.mem_ordered = 1;
	/* s_endpgm, and more of it where a prefetch might look. */
	insn = code->kaddr + 256;
	for (i = 0; i < 16; i++)
		insn[i] = knod->isa_version >= 11 ? 0xbfb00000 : 0xbf810000;
	/* The code, written through the BAR, out of the HDP before a wave
	 * fetches it.
	 */
	wmb();
	amdgpu_device_flush_hdp(adev, NULL);

	sig = knod->kaql[q].queue_signal->kaddr;
	sig_gaddr = knod->kaql[q].queue_signal->gaddr;
	p.workgroup_size_x = 64;
	p.grid_size_y = 1;
	p.kernel_object = code->gaddr;
	p.kernarg_address = code->gaddr;
	for (g = 0; g < ARRAY_SIZE(grids); g++) {
		p.grid_size_x = grids[g] * 64;
		best = U64_MAX;
		sum = 0;
		for (r = 0; r < n; r++) {
			WRITE_ONCE(sig->value, 1);
			/* The signal armed before the packet that ends it. */
			wmb();
			t = ktime_get_ns();
			knod_setup_header_signal(knod, &p, q, sig_gaddr);
			end = t + 100 * NSEC_PER_MSEC;
			while (READ_ONCE(sig->value) > 0 && ktime_get_ns() < end)
				cpu_relax();
			if (READ_ONCE(sig->value) > 0) {
				seq_printf(s, "grid %u: no completion in 100 ms\n",
					   grids[g]);
				err = -ETIMEDOUT;
				goto out;
			}
			t = ktime_get_ns() - t;
			best = min(best, t);
			sum += t;
		}
		seq_printf(s, "empty dispatch, %4u workgroups: best %llu ns, avg %llu ns (%d runs)\n",
			   grids[g], best, sum / n, n);
	}
out:
	knod_free_mem(knod, code);
	return err;
}
EXPORT_SYMBOL_GPL(knod_dispatch_bench);

/*
 * Debug: two persistent dispatches at once, one on AQL queue 0 and one on
 * queue 1 - whether both stay resident side by side, on which CUs, and
 * whether they stop when told.  Each workgroup's waves write their HW_ID1
 * and HW_ID2, count while a stop word is clear, and mark themselves done.
 * gfx11, wave64; a standalone context's two queues, nothing else on them.
 */
static const u32 knod_persist_probe_code[] = {
	/* s_load_b128 s[4:7], s[0:1] - out, base; exec = lane 0 */
	0xf4080100, 0xf8000000, 0xbf89fc07, 0xbefe0181,
	/* s8 = HW_ID1, s14 = HW_ID2, s[10:11] = out + 16 * (1 + id + base) */
	0xb888f817, 0xb88ef818, 0x80090602, 0x80098109,
	0x84098409, 0x800a0904, 0x820b8005, 0xbe8c0080,
	/* store HW_ID1, HW_ID2 */
	0x7e000280, 0x7e020208, 0xdc6a0000, 0x000a0100,
	0x7e02020e, 0xdc6a0004, 0x000a0100,
	/* loop: count, read out[0], sleep, again while zero */
	0x800c810c, 0x7e02020c, 0xdc6ae008, 0x000a0100,
	0xdc52e000, 0x02040000, 0xbf8903f7, 0x7e1a0502,
	0xbf830002, 0xbf06800d, 0xbfa2fff5,
	/* done = 1, s_endpgm */
	0x7e020281, 0xdc6ae00c, 0x000a0100, 0xbc7c0000,
	0xbfb00000,
};

struct knod_persist_probe_slot {
	u32 hw_id1;
	u32 hw_id2;
	u32 count;
	u32 done;
};

/* HW_ID1's SE, SA and WGP: two CUs, which HW_ID1 does not tell apart. */
static u32 knod_persist_probe_wgp(u32 id1)
{
	return (id1 >> 18 & 7) << 5 | (id1 >> 16 & 1) << 4 | (id1 >> 10 & 15);
}

int knod_persist_probe(struct seq_file *s, struct knod *knod,
		       const struct knod_persist_probe_cfg *c)
{
	u32 nwg[2] = { c->a_wgs, c->b_wgs }, lds[2] = { c->a_lds, c->b_lds };
	struct knod_persist_probe_slot __iomem *slot;
	struct knod_dispatch_params p = {};
	u32 *cnt0, cus = 0, both = 0, only[2] = {}, i, d, total;
	struct amd_signal *sig[2];
	struct knod_mem *code, *out;
	struct kernel_descriptor *kd;
	u64 *karg, end;
	int err = 0, first;
	u16 *per_cu;

	total = nwg[0] + nwg[1];
	if (knod->isa_version != 11 || knod->queue_cnt < 2)
		return -EOPNOTSUPP;
	if (!nwg[0] || !nwg[1] || total > 2048 ||
	    lds[0] > 65536 || lds[1] > 65536)
		return -EINVAL;
	per_cu = kcalloc(512 * 2, sizeof(*per_cu), GFP_KERNEL);
	cnt0 = kcalloc(total, sizeof(*cnt0), GFP_KERNEL);
	if (!per_cu || !cnt0) {
		kfree(per_cu);
		kfree(cnt0);
		return -ENOMEM;
	}
	code = knod_alloc_mem(knod, PAGE_SIZE, KFD_IOC_ALLOC_MEM_FLAGS_VRAM |
			      KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
			      KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE);
	if (IS_ERR(code)) {
		kfree(per_cu);
		kfree(cnt0);
		return PTR_ERR(code);
	}
	out = knod_alloc_mem(knod, PAGE_ALIGN(16 * (1 + total)),
			     KFD_IOC_ALLOC_MEM_FLAGS_VRAM |
			     KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
			     KFD_IOC_ALLOC_MEM_FLAGS_COHERENT);
	if (IS_ERR(out)) {
		err = PTR_ERR(out);
		goto out_code;
	}
	memset_io((void __iomem *)out->kaddr, 0, out->size);
	slot = (struct knod_persist_probe_slot __iomem *)out->kaddr + 1;

	kd = code->kaddr;
	memset_io((void __iomem *)kd, 0, PAGE_SIZE);
	kd->kernarg_size = 16;
	kd->kernel_code_entry_byte_offset = 256;
	kd->compute_pgm_rsrc1.float_denorm_mode_32 = 3;
	kd->compute_pgm_rsrc1.float_denorm_mode_16_64 = 3;
	kd->compute_pgm_rsrc1.enable_dx10_clamp = 1;
	kd->compute_pgm_rsrc1.enable_ieee_mode = 1;
	kd->compute_pgm_rsrc1.mem_ordered = 1;
	kd->compute_pgm_rsrc2.user_sgpr_count = 2;
	kd->compute_pgm_rsrc2.enable_sgpr_workgroup_id_x = 1;
	kd->code_properties.enable_sgpr_kernarg_segment_ptr = 1;
	memcpy_toio((u8 __iomem *)code->kaddr + 256, knod_persist_probe_code,
		    sizeof(knod_persist_probe_code));
	/* Each dispatch's arguments: the slots, and where its own start. */
	karg = (u64 *)((u8 *)code->kaddr + 2048);
	writeq(out->gaddr, &karg[0]);
	writeq(0, &karg[1]);
	writeq(out->gaddr, &karg[2]);
	writeq(nwg[0], &karg[3]);
	knod_hdp_flush(knod);

	first = c->b_first ? 1 : 0;
	p.workgroup_size_x = 256;
	p.grid_size_y = 1;
	p.kernel_object = code->gaddr;
	for (i = 0; i < 2; i++) {
		d = i ? !first : first;
		sig[d] = knod->kaql[d].queue_signal->kaddr;
		WRITE_ONCE(sig[d]->value, 1);
		/* The signal armed before the packet that ends it. */
		wmb();
		p.grid_size_x = nwg[d] * 256;
		p.group_segment_size = lds[d];
		p.kernarg_address = code->gaddr + 2048 + 16 * d;
		knod_setup_header_signal(knod, &p, d,
					 knod->kaql[d].queue_signal->gaddr);
		msleep(50);
	}

	msleep(20);
	for (i = 0; i < total; i++)
		cnt0[i] = readl(&slot[i].count);
	msleep(c->ms ? c->ms : 1000);

	seq_printf(s, "dispatch A on queue 0: %u workgroups, LDS %u; B on queue 1: %u, LDS %u; %s started first\n",
		   nwg[0], lds[0], nwg[1], lds[1], first ? "B" : "A");
	for (d = 0; d < 2; d++) {
		u32 lo = d ? nwg[0] : 0, hi = lo + nwg[d], started = 0, alive = 0;
		u32 q2 = 0;

		for (i = lo; i < hi; i++) {
			u32 id2 = readl(&slot[i].hw_id2), n = readl(&slot[i].count);

			if (!id2)
				continue;
			started++;
			q2 = id2;
			alive += n != cnt0[i];
			per_cu[d * 512 + knod_persist_probe_wgp(readl(&slot[i].hw_id1))]++;
		}
		seq_printf(s, "%c: %u of %u started, %u still counting; HW_ID2 me %u pipe %u queue %u\n",
			   'A' + d, started, nwg[d], alive, q2 >> 8 & 3,
			   q2 >> 4 & 3, q2 & 15);
	}
	for (i = 0; i < 512; i++) {
		if (!per_cu[i] && !per_cu[512 + i])
			continue;
		cus++;
		if (per_cu[i] && per_cu[512 + i])
			both++;
		else
			only[!per_cu[i]]++;
	}
	seq_printf(s, "WGPs used %u: A and B together on %u, A alone %u, B alone %u\n",
		   cus, both, only[0], only[1]);
	for (i = 0; i < 512; i++)
		if (per_cu[i] > 1 || per_cu[512 + i] > 1)
			seq_printf(s, "  se%u sa%u wgp%u: A %u B %u\n",
				   i >> 5, i >> 4 & 1, i & 15,
				   per_cu[i], per_cu[512 + i]);

	/* Stop: both dispatches end on their own completion signals. */
	writel(1, (u32 __iomem *)out->kaddr);
	knod_hdp_flush(knod);
	end = ktime_get_ns() + NSEC_PER_SEC;
	while ((READ_ONCE(sig[0]->value) > 0 || READ_ONCE(sig[1]->value) > 0) &&
	       ktime_get_ns() < end)
		usleep_range(100, 200);
	seq_printf(s, "stop: A %s, B %s\n",
		   READ_ONCE(sig[0]->value) > 0 ? "STILL RUNNING" : "ended",
		   READ_ONCE(sig[1]->value) > 0 ? "STILL RUNNING" : "ended");
	if (READ_ONCE(sig[0]->value) > 0 || READ_ONCE(sig[1]->value) > 0) {
		/* Its code and slots stay: freeing them under a live wave
		 * would fault.
		 */
		seq_puts(s, "dispatch still running: memory kept, reload the module after a GPU reset\n");
		kfree(per_cu);
		kfree(cnt0);
		return -ETIMEDOUT;
	}
	knod_free_mem(knod, out);
out_code:
	knod_free_mem(knod, code);
	kfree(per_cu);
	kfree(cnt0);
	return err;
}
EXPORT_SYMBOL_GPL(knod_persist_probe);

#define KNOD_GDE_RD32(e, f)	readl((void __iomem *)&(e)->f)
#define KNOD_GDE_RD64(e, f)	readq((void __iomem *)&(e)->f)

/* The completion the shader waits on next, as the NIC left it in accel
 * memory, and the owner or valid bit that would make it the shader's: one
 * the NIC never wrote, or wrote on a pass the shader is not on, is where a
 * queue that takes nothing stands.
 */
static void knod_gde_stats_next(struct seq_file *s, struct knod_gde *g,
				struct knod_persistent_gde *e, int q)
{
	const u8 *ring = g->knod->gde_rx[q]->kaddr;
	u32 ci = KNOD_GDE_RD32(e, ci), log = KNOD_GDE_RD32(e, cq_log);
	u32 mask = (1U << log) - 1, w0, w1, v0, v1, at;
	const u8 *c;

	if (!ring || log > 16)
		return;
	ring += KNOD_GDE_CQ_OFF;
	switch (g->fmt) {
	case NET_DMQ_FMT_MLX5_CX5:
	case NET_DMQ_FMT_MLX5_CQE_COMP:
		c = ring + (ci & mask) * 64;
		seq_printf(s, "q%-2d next cqe %u: op 0x%x owner %u (shader's: %u) wqe %u bytes %u\n",
			   q, ci & mask, READ_ONCE(c[63]) >> 4, READ_ONCE(c[63]) & 1,
			   (ci >> log) & 1,
			   be16_to_cpu(READ_ONCE(*(const __be16 *)(c + 60))),
			   be32_to_cpu(READ_ONCE(*(const __be32 *)(c + 44))));
		/* op_own/validity of the CQEs around it */
		seq_printf(s, "q%-2d cqes from %u:", q, (ci - 8) & mask);
		for (at = ci - 8; at != ci + 8; at++) {
			c = ring + (at & mask) * 64;
			seq_printf(s, " %02x/%02x", READ_ONCE(c[63]),
				   READ_ONCE(c[62]));
		}
		seq_putc(s, '\n');
		break;
	case NET_DMQ_FMT_BNXT_P5:
	case NET_DMQ_FMT_BNXT_P7:
		/* Two entries a completion, each with a valid bit set on the
		 * ring's even passes.
		 */
		at = 2 * ci;
		c = ring + (at & mask) * 16;
		w0 = le32_to_cpu(READ_ONCE(*(const __le32 *)c));
		w1 = le32_to_cpu(READ_ONCE(*(const __le32 *)(c + 4)));
		v0 = le32_to_cpu(READ_ONCE(*(const __le32 *)(c + 8))) & 1;
		v1 = le32_to_cpu(READ_ONCE(*(const __le32 *)(c + 24))) & 1;
		seq_printf(s, "q%-2d next cmp %u: type %u valid %u/%u (shader's: %u) len %u opaque %u\n",
			   q, at & mask, w0 & 0x3f, v0, v1, !((at >> log) & 1),
			   w0 >> 16, w1);
		break;
	}
}

/* An entry's regress_dbg: a queue's RQ bound gone back, or a pool
 * workgroup's KNOD_IPSEC_PROF timings.
 */
static void knod_gde_stats_dbg(struct seq_file *s,
			       struct knod_persistent_gde *e, int q)
{
	if (!KNOD_GDE_RD32(e, regress_dbg[0]))
		return;
	seq_printf(s, "q%-2d bound back: hits %u s2 %u by %d to %u sq %u/%u pass_cc %u cand %u\n",
		   q, KNOD_GDE_RD32(e, regress_dbg[0]),
		   KNOD_GDE_RD32(e, regress_dbg[1]),
		   (s32)KNOD_GDE_RD32(e, regress_dbg[2]),
		   KNOD_GDE_RD32(e, regress_dbg[3]),
		   KNOD_GDE_RD32(e, regress_dbg[4]),
		   KNOD_GDE_RD32(e, regress_dbg[5]),
		   KNOD_GDE_RD32(e, regress_dbg[6]),
		   KNOD_GDE_RD32(e, regress_dbg[7]));
}

/* Where a queue's rings are and how big, and where they stand. */
static void knod_gde_stats_queue(struct seq_file *s, struct knod_gde *g,
				 struct knod_persistent_gde *e, int q)
{
	const u8 *ring = g->knod->gde_rx[q]->kaddr;
	u32 fmt = g->fmt, ci = KNOD_GDE_RD32(e, ci);
	u32 rq_log = KNOD_GDE_RD32(e, rq_log), bounds, k;
	bool bnxt = knod_gde_fmt_bnxt(fmt);
	u64 key[KNOD_PERSIST_DB_KEYS];

	/* What the shader last gave back: the RQ producer is the oldest entry
	 * it holds plus the RQ's size, and the CQ consumer its ci - in
	 * entries, two a completion on bnxt.
	 */
	seq_printf(s, "q%-2d live %u rounds %llu packets %llu ci %u gen %u/%u rq_prod %u cq_cons %u pass %u/%u\n",
		   q, KNOD_GDE_RD32(e, live), KNOD_GDE_RD64(e, rounds),
		   KNOD_GDE_RD64(e, packets), ci, KNOD_GDE_RD32(e, posted_gen),
		   KNOD_GDE_RD32(e, gen),
		   KNOD_GDE_RD32(e, rq_bound) + (1U << rq_log),
		   bnxt ? 2 * ci : ci,
		   KNOD_GDE_RD32(e, pass_pc), knod_gde_pass_cc(g, q));
	/* Where each PASS packet waits: in staging for the worker, in an
	 * SDMA job, for the NIC's drain.
	 */
	if (g->pass_buf[q])
		seq_printf(s, "    pass staged %u copying %u to drain %u\n",
			   KNOD_GDE_RD32(e, pass_pc) - g->pass_seen[q],
			   g->pass_seen[q] - knod_gde_pass_cc(g, q),
			   READ_ONCE(g->knodev->wpriv[q].pass_pc) -
			   READ_ONCE(g->knodev->wpriv[q].pass_cc));
	/* mlx5 keeps the doorbell records in the ring buffer, as the NIC
	 * reads them: more RQ entries posted than CQ entries consumed plus
	 * the CQ's size is an overrun.
	 */
	if (ring && !bnxt)
		seq_printf(s, "q%-2d records rq %u cq %u sq %u tx_cq %u\n", q,
			   be32_to_cpu(READ_ONCE(*(const __be32 *)
				(ring + KNOD_GDE_DB_OFF + KNOD_GDE_RQ_DB))),
			   be32_to_cpu(READ_ONCE(*(const __be32 *)
				(ring + KNOD_GDE_DB_OFF + KNOD_GDE_CQ_DB))),
			   be32_to_cpu(READ_ONCE(*(const __be32 *)
				(ring + KNOD_GDE_DB_OFF + KNOD_GDE_SQ_DB + 4))),
			   be32_to_cpu(READ_ONCE(*(const __be32 *)
				(ring + KNOD_GDE_DB_OFF + KNOD_GDE_TX_CQ_DB))));
	seq_printf(s, "q%-2d rings rq %u of %u, cq %u, sq %u, tx cq %u, doorbell %pa at 0x%llx\n",
		   q, 1U << rq_log,
		   bnxt ? 1U << KNOD_GDE_RD32(e, rq_ring_log) : 1U << rq_log,
		   1U << KNOD_GDE_RD32(e, cq_log),
		   KNOD_GDE_RD32(e, sq_mask) + 1,
		   1U << KNOD_GDE_RD32(e, tx_cq_log), &g->db_phys[q],
		   g->db_gaddr[q]);
	/* bnxt: the rings' firmware ids, out of their doorbell keys - what
	 * the driver logged when it built them.
	 */
	if (bnxt) {
		for (k = 0; k < KNOD_PERSIST_DB_KEYS; k++)
			key[k] = KNOD_GDE_RD64(e, db_key[k]);
		seq_printf(s, "q%-2d ids rq %llu rx cq %llu sq %llu tx cq %llu\n",
			   q, key[KNOD_PERSIST_DB_RQ] >> 32 & 0xfffff,
			   key[KNOD_PERSIST_DB_RX_CQ] >> 32 & 0xfffff,
			   key[KNOD_PERSIST_DB_SQ] >> 32 & 0xfffff,
			   key[KNOD_PERSIST_DB_TX_CQ] >> 32 & 0xfffff);
	}
	seq_printf(s, "q%-2d tx sq %llx pc %u cc %u ci %u dead %u gen %u/%u%s\n",
		   q, KNOD_GDE_RD64(e, sq), KNOD_GDE_RD32(e, sq_pc),
		   KNOD_GDE_RD32(e, sq_cc), KNOD_GDE_RD32(e, tx_ci),
		   KNOD_GDE_RD32(e, tx_dead), KNOD_GDE_RD32(e, tx_posted_gen),
		   KNOD_GDE_RD32(e, tx_gen),
		   KNOD_GDE_RD32(e, tx_mpw) ? ", multi-packet WQEs" : "");
	/* What the shader spreads packets with, not the parameter: a frame
	 * that leaves less than one stride of the page spare gets one offset,
	 * which is no spreading at all.
	 */
	bounds = g->param ? readl((void __iomem *)
				  &((struct knod_bpf_param *)g->param->kaddr)->queues[q].rx_bounds) : 0;
	seq_printf(s, "q%-2d stagger %u x %u offsets, %u packets an RQ entry, frame %u headroom %u\n",
		   q, KNOD_GDE_RD32(e, stagger), KNOD_GDE_RD32(e, stagger_mask) + 1,
		   1U << KNOD_GDE_RD32(e, rq_bufs_log),
		   bounds >> 16, bounds & 0xffff);
	knod_gde_stats_next(s, g, e, q);
	knod_gde_stats_dbg(s, e, q);
	/* A completion for another RQ entry than its place says; on bnxt,
	 * or not a plain RX completion (type 17).  The kind is mlx5's op_own,
	 * bnxt's type.
	 */
	if (KNOD_GDE_RD32(e, sync_dbg[KNOD_PERSIST_SYNC_HITS]))
		seq_printf(s, "q%-2d cqe off entry: hits %u s2 says %u cqe says %u kind 0x%x\n",
			   q, KNOD_GDE_RD32(e, sync_dbg[KNOD_PERSIST_SYNC_HITS]),
			   KNOD_GDE_RD32(e, sync_dbg[KNOD_PERSIST_SYNC_ENTRIES]) & 0xffff,
			   KNOD_GDE_RD32(e, sync_dbg[KNOD_PERSIST_SYNC_ENTRIES]) >> 16,
			   KNOD_GDE_RD32(e, sync_dbg[KNOD_PERSIST_SYNC_KIND]));
}

/* stats: what every feature runs on, the engine, its totals and a line a
 * queue.
 */
static int knod_gde_stats_show(struct seq_file *s, void *unused)
{
	struct knod_gde *g = s->private;
	struct knod_persistent_mem *pm = knod_gde_mem(g);
	u64 pkts = 0, tx = 0, full = 0, rounds = 0, pass = 0, passed = 0;
	u64 pass_full = 0;
	int q;

	for (q = 0; q < g->nr_queues; q++) {
		pkts += readq((void __iomem *)&pm->control.gde[q].packets);
		rounds += readq((void __iomem *)&pm->control.gde[q].rounds);
		pass += readl((void __iomem *)&pm->control.gde[q].pass_pc);
		passed += knod_gde_pass_cc(g, q);
		pass_full += readq((void __iomem *)&pm->control.gde[q].pass_full);
		tx += readq((void __iomem *)&pm->control.gde[q].tx_packets);
		full += readq((void __iomem *)&pm->control.gde[q].tx_full);
	}
	seq_printf(s, "queues:              %d\n", g->nr_queues);
	seq_printf(s, "cus:                 %u of %u\n", g->knod->cus,
		   g->knod->cu_total);
	seq_printf(s, "nic format:          %s\n",
		   knod_gde_fmt_name(g->fmt));
	seq_printf(s, "workgroup_size:      %u\n", g->wg_size);
	seq_printf(s, "waves:               %u per queue\n", g->waves);
	seq_printf(s, "stagger:             %u (parameter; per queue below)\n",
		   knod_gde_stagger);
	seq_printf(s, "engine:              %s for %s, %u bytes, lds %u\n",
		   g->engine.code == g->core_engine.code ? "core" : "ordered",
		   knod_gde_fmt_name(g->fmt),
		   g->engine.size, g->engine.lds_bytes);
	seq_printf(s, "code:                %s, %u bytes, lds %u\n",
		   g->code_is_default ? "receive kernel" : "program",
		   g->code_size, g->lds_bytes);
	seq_printf(s, "claim:               %u bytes at %u\n", g->claim_size,
		   g->claim ? g->claim_off : 0);
	seq_printf(s, "kernel_fault:        %s\n",
		   READ_ONCE(g->kernel_fault) ? "yes" : "no");
	seq_printf(s, "shader_launches:     %llu\n", g->launches);
	seq_printf(s, "shader_stops:        %llu\n", g->stops);
	seq_printf(s, "stop_shutdown:       %llu\n",
		   g->stop_reasons[KNOD_GDE_STOP_SHUTDOWN]);
	seq_printf(s, "stop_program:        %llu\n",
		   g->stop_reasons[KNOD_GDE_STOP_PROGRAM]);
	seq_printf(s, "rx_packets:          %llu\n", pkts);
	seq_printf(s, "tx_packets:          %llu\n", tx);
	seq_printf(s, "tx_full:             %llu\n", full);
	seq_printf(s, "rounds:              %llu\n", rounds);
	seq_printf(s, "pass_packets:        %llu\n", pass);
	seq_printf(s, "pass_done:           %llu\n", passed);
	seq_printf(s, "pass_full:           %llu\n", pass_full);
	seq_printf(s, "sdma_engines:        PASS %d, host TX %d, of amdgpu's %u\n",
		   g->pass_nent, g->htx_nent,
		   knod_gde_adev(g)->mman.num_buffer_funcs_scheds);
	seq_printf(s, "pass_copies:         %llu for %llu packets\n",
		   READ_ONCE(g->pass_copies), READ_ONCE(g->pass_copied));
	seq_printf(s, "pause_requests:      %llu\n", g->pause_requests);
	seq_printf(s, "pause_acks:          %llu\n", g->pause_acks);
	seq_printf(s, "pause_program:       %llu\n",
		   g->pause_reasons[KNOD_GDE_PAUSE_PROGRAM]);
	seq_printf(s, "pause_host_map:      %llu\n",
		   g->pause_reasons[KNOD_GDE_PAUSE_HOST_MAP]);
	seq_printf(s, "pause_map_gc:        %llu\n",
		   g->pause_reasons[KNOD_GDE_PAUSE_MAP_GC]);
	seq_printf(s, "pause_ipsec_sa:      %llu\n",
		   g->pause_reasons[KNOD_GDE_PAUSE_IPSEC_SA]);
	for (q = 0; q < g->nr_queues; q++) {
		struct knod_persistent_gde __iomem *e = &pm->control.gde[q];

		seq_printf(s, "q%-2d rounds %llu packets %llu tx %llu tx_full %llu pass %u pass_full %llu stagger %u x %u\n",
			   q, KNOD_GDE_RD64(e, rounds), KNOD_GDE_RD64(e, packets),
			   KNOD_GDE_RD64(e, tx_packets), KNOD_GDE_RD64(e, tx_full),
			   KNOD_GDE_RD32(e, pass_pc), KNOD_GDE_RD64(e, pass_full),
			   KNOD_GDE_RD32(e, stagger),
			   KNOD_GDE_RD32(e, stagger_mask) + 1);
	}
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(knod_gde_stats);

/* gde: each queue's rings as they stand, for when one stops taking. */
static int knod_gde_dump_show(struct seq_file *s, void *unused)
{
	struct knod_gde *g = s->private;
	struct knod_persistent_mem *pm = knod_gde_mem(g);
	int q;

	for (q = 0; q < g->nr_queues; q++)
		knod_gde_stats_queue(s, g, &pm->control.gde[q], q);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(knod_gde_dump);

/* crypto/stats: the crypto pool, the queues' jobs for it, and host TX. */
static int knod_gde_crypto_show(struct seq_file *s, void *unused)
{
	struct knod_gde *g = s->private;
	struct knod_persistent_mem *pm = knod_gde_mem(g);
	u64 n;
	int q;

	seq_printf(s, "pool:                %u workgroups\n", g->pool);
	n = atomic64_read(&g->htx_wait_n);
	seq_printf(s, "htx_wait_avg_ns:     %llu (%llu frames)\n",
		   n ? atomic64_read(&g->htx_wait_ns) / n : 0, n);
	seq_printf(s, "htx_segs_x100:       %llu an skb\n",
		   n ? atomic64_read(&g->htx_segs) * 100 / n : 0);
	seq_printf(s, "htx_frames_x100:     %llu an skb\n",
		   n ? atomic64_read(&g->htx_frames) * 100 / n : 0);
	n = atomic64_read(&g->htx_sdma_n);
	seq_printf(s, "htx_sdma_avg_ns:     %llu (%llu jobs)\n",
		   n ? atomic64_read(&g->htx_sdma_ns) / n : 0, n);
	/* Each queue's round of jobs as it stands: generation, jobs, taken,
	 * done.  A round stuck short of done is a queue waiting on the pool.
	 */
	for (q = 0; q < g->nr_queues && g->claim; q++) {
		struct knod_persistent_gde_jobs __iomem *jt =
			(void __iomem *)g->jobs[q]->kaddr;
		u64 st = readq((void __iomem *)&jt->state);

		seq_printf(s, "q%-2d jobs gen %llu jobs %llu taken %llu done %u prof %u %u %u %u\n",
			   q, st >> 32, st >> 16 & 0xffff, st & 0xffff,
			   readl((void __iomem *)&jt->done),
			   readl((void __iomem *)&jt->prof[0]),
			   readl((void __iomem *)&jt->prof[1]),
			   readl((void __iomem *)&jt->prof[2]),
			   readl((void __iomem *)&jt->prof[3]));
	}
	/* Host TX: the producer and consumer as the host keeps them in GTT
	 * and as the engine reads them in the entry, and frames waiting.
	 */
	for (q = 0; q < g->nr_queues; q++) {
		struct knod_persistent_gde __iomem *e = &pm->control.gde[q];
		void *htx;

		if (!g->htx[q])
			continue;
		htx = g->htx[q]->kaddr + knod_gde_htx_ctl_off(g);
		seq_printf(s, "q%-2d htx gtt pc %u cc %u, entry pc %u cc %u, backlog %u\n",
			   q, READ_ONCE(*(u32 *)(htx + KNOD_PERSIST_HTX_PC)),
			   READ_ONCE(*(u32 *)(htx + KNOD_PERSIST_HTX_CC)),
			   KNOD_GDE_RD32(e, htx_pc), KNOD_GDE_RD32(e, htx_cc),
			   skb_queue_len(&g->htx_backlog[q]));
	}
	/* The pool's workgroups, numbered past the queues' entries. */
	for (q = KNOD_PERSIST_MAX_QUEUES;
	     q < KNOD_PERSIST_MAX_QUEUES + g->pool; q++)
		knod_gde_stats_dbg(s, &pm->control.gde[q], q);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(knod_gde_crypto);

/* Debug: a frame written here, whole, goes out on queue 0, as an skb would. */
static ssize_t knod_gde_tx_write(struct file *file, const char __user *buf,
				 size_t len, loff_t *ppos)
{
	struct knod_gde *g = file->private_data;
	struct sk_buff *skb;

	if (!len || len > PAGE_SIZE)
		return -EINVAL;
	skb = alloc_skb(len, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	if (copy_from_user(skb_put(skb, len), buf, len)) {
		kfree_skb(skb);
		return -EFAULT;
	}
	knod_gde_xmit_skb(g, 0, skb, NULL);
	return len;
}

/*
 * Debug: memcpy into queue 0's host TX slots against into plain kernel
 * memory, from a source warm in the cache and from one that is not.
 */
static u64 knod_gde_copy_ns(void *dst, size_t stride, const void *src,
			    size_t src_bytes, u32 n)
{
	u64 t = ktime_get_ns();
	u32 i;

	for (i = 0; i < n; i++)
		memcpy(dst + (size_t)(i % KNOD_GDE_HTX_SLOTS) * stride +
		       KNOD_PERSIST_HTX_HEAD,
		       src + ((size_t)i * PAGE_SIZE) % src_bytes, 3712);
	return ktime_get_ns() - t;
}

static int knod_gde_tx_bench_show(struct seq_file *s, void *unused)
{
	struct knod_gde *g = s->private;
	size_t cold = SZ_64M, warm = SZ_64K, bytes;
	void *src, *plain;
	u32 n = 16384, r;

	if (!g->htx[0])
		return -ENODEV;
	src = vmalloc(cold);
	plain = vmalloc(KNOD_GDE_HTX_RING_OFF);
	if (!src || !plain) {
		vfree(src);
		vfree(plain);
		return -ENOMEM;
	}
	memset(src, 0x5a, cold);
	memset(plain, 0, KNOD_GDE_HTX_RING_OFF);
	bytes = (size_t)n * 3712;
	for (r = 0; r < 2; r++) {
		size_t sb = r ? cold : warm;
		u64 a, b;

		a = knod_gde_copy_ns(g->htx[0]->kaddr, PAGE_SIZE, src, sb, n);
		b = knod_gde_copy_ns(plain, PAGE_SIZE, src, sb, n);
		seq_printf(s, "%s source: htx slots %llu MB/s, plain %llu MB/s\n",
			   r ? "cold" : "warm", bytes * 1000 / max(a, 1ULL),
			   bytes * 1000 / max(b, 1ULL));
	}
	vfree(plain);
	vfree(src);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(knod_gde_tx_bench);

/* Debug: the AGP aperture, and the kernel's SDMA through it. */
static int knod_gde_aperture_show(struct seq_file *s, void *unused)
{
	return knod_agp_show(s, knod_gde_adev(s->private));
}
DEFINE_SHOW_ATTRIBUTE(knod_gde_aperture);

static int knod_gde_sdma_bench_show(struct seq_file *s, void *unused)
{
	return knod_agp_sdma_bench(s, knod_gde_adev(s->private));
}
DEFINE_SHOW_ATTRIBUTE(knod_gde_sdma_bench);

/*
 * Debug: one frame through host TX on queue 0, best on an idle queue, and
 * when the host sees each step after queueing it: the SDMA job's fence, the
 * engine taking it (its consumer passes it), and a NIC completion after it.
 * It goes to our own MAC with the local experimental EtherType.
 */
static int knod_gde_tx_probe_show(struct seq_file *s, void *unused)
{
	struct knod_gde *g = s->private;
	struct net_device *dev = g->knodev->netdev;
	struct knod_persistent_gde __iomem *e;
	u64 t0, now, end, submit, fence, took = 0, done = 0;
	u32 k, sq0, *cc;
	struct sk_buff *skb;
	struct ethhdr *eh;

	if (!g->htx[0] || !READ_ONCE(g->htx_on[0]))
		return -ENETDOWN;
	skb = alloc_skb(64, GFP_KERNEL);
	if (!skb)
		return -ENOMEM;
	eh = skb_put_zero(skb, 64);
	ether_addr_copy(eh->h_dest, dev->dev_addr);
	ether_addr_copy(eh->h_source, dev->dev_addr);
	eh->h_proto = htons(ETH_P_802_EX1);
	skb->dev = dev;

	e = &((struct knod_persistent_mem __iomem *)knod_gde_mem(g))->control.gde[0];
	cc = g->htx[0]->kaddr + knod_gde_htx_ctl_off(g) + KNOD_PERSIST_HTX_CC;
	k = READ_ONCE(*(u32 *)(g->htx[0]->kaddr + knod_gde_htx_ctl_off(g) +
			       KNOD_PERSIST_HTX_PC));
	sq0 = KNOD_GDE_RD32(e, sq_cc);
	WRITE_ONCE(g->htx_probe_submit, 0);
	WRITE_ONCE(g->htx_probe_fence, 0);
	WRITE_ONCE(g->htx_probe, skb);
	t0 = ktime_get_ns();
	knod_gde_xmit_skb(g, 0, skb, NULL);
	end = t0 + 100 * NSEC_PER_MSEC;
	while ((now = ktime_get_ns()) < end) {
		if (!took && (s32)(READ_ONCE(*cc) - k) > 0)
			took = now;
		if (took && (s32)(KNOD_GDE_RD32(e, sq_cc) - sq0) > 0) {
			done = now;
			break;
		}
		udelay(1);
	}
	submit = READ_ONCE(g->htx_probe_submit);
	fence = READ_ONCE(g->htx_probe_fence);
	WRITE_ONCE(g->htx_probe, NULL);
	seq_printf(s, "probe q0: submit +%llu us, fence +%llu us, engine took +%llu us, NIC done +%llu us\n",
		   submit ? (submit - t0) / 1000 : 0,
		   fence ? (fence - t0) / 1000 : 0,
		   took ? (took - t0) / 1000 : 0,
		   done ? (done - t0) / 1000 : 0);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(knod_gde_tx_probe);

static const struct file_operations knod_gde_tx_fops = {
	.owner = THIS_MODULE,
	.open = simple_open,
	.write = knod_gde_tx_write,
};

/* dri/<N>/knod.<link>/, a knod's own: the knod link of the NIC it runs, or
 * "standalone".  Several NICs share a GPU, each with its directory.
 */
void knod_ctx_debugfs_init(struct knod *knod, struct drm_minor *minor,
			   struct knod_dev *knodev)
{
	char name[8 + IFNAMSIZ];
	struct dentry *dir;

	if (!minor || !minor->debugfs_root)
		return;
	snprintf(name, sizeof(name), "knod.%s",
		 knodev ? netdev_name(knod_dev_stack(knodev)) : "standalone");
	dir = debugfs_create_dir(name, minor->debugfs_root);
	if (IS_ERR(dir))
		return;
	knod->debug_dir = dir;
	debugfs_create_file("mem", 0444, dir, knod, &knod_mem_fops);
}

void knod_ctx_debugfs_exit(struct knod *knod)
{
	debugfs_remove_recursive(knod->debug_dir);
}

/* The engine's files: its statistics and the benches and probes. */
void knod_gde_debugfs_init(struct knod *knod, struct knod_gde *g)
{
	if (!knod->debug_dir)
		return;
	debugfs_create_file("stats", 0444, knod->debug_dir, g,
			    &knod_gde_stats_fops);
	debugfs_create_file("gde", 0444, knod->debug_dir, g,
			    &knod_gde_dump_fops);
	g->crypto_dir = debugfs_create_dir("crypto", knod->debug_dir);
	debugfs_create_file("stats", 0444, g->crypto_dir, g,
			    &knod_gde_crypto_fops);
	debugfs_create_file("gde_tx", 0200, knod->debug_dir, g,
			    &knod_gde_tx_fops);
	debugfs_create_file("gde_tx_bench", 0400, knod->debug_dir, g,
			    &knod_gde_tx_bench_fops);
	debugfs_create_file("gde_aperture", 0400, knod->debug_dir, g,
			    &knod_gde_aperture_fops);
	debugfs_create_file("gde_sdma_bench", 0400, knod->debug_dir, g,
			    &knod_gde_sdma_bench_fops);
	debugfs_create_file("gde_tx_probe", 0400, knod->debug_dir, g,
			    &knod_gde_tx_probe_fops);
}

void knod_gde_debugfs_exit(struct knod *knod, struct knod_gde *g)
{
	if (!knod->debug_dir)
		return;
	debugfs_remove_recursive(g->crypto_dir);
	debugfs_lookup_and_remove("stats", knod->debug_dir);
	debugfs_lookup_and_remove("gde", knod->debug_dir);
	debugfs_lookup_and_remove("gde_tx", knod->debug_dir);
	debugfs_lookup_and_remove("gde_tx_bench", knod->debug_dir);
	debugfs_lookup_and_remove("gde_aperture", knod->debug_dir);
	debugfs_lookup_and_remove("gde_sdma_bench", knod->debug_dir);
	debugfs_lookup_and_remove("gde_tx_probe", knod->debug_dir);
}
