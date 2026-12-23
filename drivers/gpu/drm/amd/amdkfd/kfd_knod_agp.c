// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Host memory as the kernel's SDMA reaches it: through the AGP aperture, at
 * its start plus a page's DMA address, with nothing mapped on the GPU's side.
 * The aperture is the kernel's, VMID 0: no shader reaches host memory this
 * way.  KNOD requires it, amdgpu loaded with agp=1.
 */
#include <linux/dma-mapping.h>
#include <linux/iommu.h>
#include <linux/ioport.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include "kfd_priv.h"
#include "../amdgpu/amdgpu_ttm.h"
#include "../amdgpu/amdgpu_sdma.h"
#include "../amdgpu/amdgpu_job.h"
#include "../amdgpu/amdgpu_res_cursor.h"
#include "../amdgpu/amdgpu_amdkfd.h"
#include "kfd_knod.h"

int knod_agp_check(struct amdgpu_device *adev)
{
	if (!adev->gmc.agp_size) {
		pr_err("knod: no AGP aperture: load amdgpu with agp=1\n");
		return -EOPNOTSUPP;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(knod_agp_check);

/* Where the kernel's SDMA reaches @len bytes at @dma, KNOD_AGP_NONE if not. */
u64 knod_agp_addr(struct amdgpu_device *adev, dma_addr_t dma, u32 len)
{
	if (dma >= adev->gmc.agp_size || len > adev->gmc.agp_size - dma)
		return KNOD_AGP_NONE;
	return adev->gmc.agp_start + dma;
}
EXPORT_SYMBOL_GPL(knod_agp_addr);

int knod_agp_map(struct amdgpu_device *adev, struct page *page, u32 off,
		 u32 len, enum dma_data_direction dir, dma_addr_t *dma,
		 u64 *addr)
{
	*dma = dma_map_page(adev->dev, page, off, len, dir);
	if (dma_mapping_error(adev->dev, *dma))
		return -ENOMEM;
	*addr = knod_agp_addr(adev, *dma, len);
	if (*addr == KNOD_AGP_NONE) {
		dma_unmap_page(adev->dev, *dma, len, dir);
		return -ERANGE;
	}
	return 0;
}
EXPORT_SYMBOL_GPL(knod_agp_map);

void knod_agp_unmap(struct amdgpu_device *adev, dma_addr_t dma, u32 len,
		    enum dma_data_direction dir)
{
	dma_unmap_page(adev->dev, dma, len, dir);
}
EXPORT_SYMBOL_GPL(knod_agp_unmap);

/*
 * @skb's bytes, in order, as pieces the kernel's SDMA reaches: its linear
 * part, then each frag.  No frag list.  Undone with knod_agp_unmap_skb().
 */
int knod_agp_map_skb(struct amdgpu_device *adev, struct sk_buff *skb,
		     struct knod_skb_map *m)
{
	u32 i, len = skb_headlen(skb);
	int err;

	m->n = 0;
	if (skb_has_frag_list(skb))
		return -EOPNOTSUPP;
	if (len) {
		err = knod_agp_map(adev, virt_to_page(skb->data),
				   offset_in_page(skb->data), len,
				   DMA_TO_DEVICE, &m->seg[0].dma,
				   &m->seg[0].addr);
		if (err)
			return err;
		m->seg[m->n++].len = len;
	}
	for (i = 0; i < skb_shinfo(skb)->nr_frags; i++) {
		const skb_frag_t *f = &skb_shinfo(skb)->frags[i];

		err = knod_agp_map(adev, skb_frag_page(f), skb_frag_off(f),
				   skb_frag_size(f), DMA_TO_DEVICE,
				   &m->seg[m->n].dma, &m->seg[m->n].addr);
		if (err) {
			knod_agp_unmap_skb(adev, m);
			return err;
		}
		m->seg[m->n++].len = skb_frag_size(f);
	}
	return 0;
}
EXPORT_SYMBOL_GPL(knod_agp_map_skb);

void knod_agp_unmap_skb(struct amdgpu_device *adev, struct knod_skb_map *m)
{
	while (m->n) {
		m->n--;
		knod_agp_unmap(adev, m->seg[m->n].dma, m->seg[m->n].len,
			       DMA_TO_DEVICE);
	}
}
EXPORT_SYMBOL_GPL(knod_agp_unmap_skb);

/* VMID 0's address of byte @off of a VRAM buffer, 0 if not in VRAM. */
u64 knod_vram_mc(struct amdgpu_device *adev, struct knod_mem *mem, u64 off)
{
	struct amdgpu_bo *bo = mem->mem->bo;
	struct amdgpu_res_cursor cur;

	if (bo->tbo.resource->mem_type != TTM_PL_VRAM ||
	    off >= amdgpu_bo_size(bo))
		return 0;
	amdgpu_res_first(bo->tbo.resource, off, 1, &cur);
	return adev->gmc.vram_start + cur.start;
}
EXPORT_SYMBOL_GPL(knod_vram_mc);

/*
 * VMID 0's address of each of @pages pages of a VRAM buffer, for the
 * kernel's SDMA to write into: the buffer need not be contiguous.
 */
int knod_vram_mc_table(struct amdgpu_device *adev, struct knod_mem *mem,
		       u64 *tbl, u32 pages)
{
	struct amdgpu_bo *bo = mem->mem->bo;
	struct amdgpu_res_cursor cur;
	u32 i = 0;

	if (bo->tbo.resource->mem_type != TTM_PL_VRAM ||
	    (u64)pages << PAGE_SHIFT > amdgpu_bo_size(bo))
		return -EINVAL;
	amdgpu_res_first(bo->tbo.resource, 0, (u64)pages << PAGE_SHIFT, &cur);
	while (i < pages && cur.remaining) {
		tbl[i++] = adev->gmc.vram_start + cur.start;
		amdgpu_res_next(&cur, min_t(u64, PAGE_SIZE, cur.size));
	}
	return i == pages ? 0 : -EINVAL;
}
EXPORT_SYMBOL_GPL(knod_vram_mc_table);

/*
 * One job on the kernel's SDMA, on @ent - one of the caller's own, which
 * only one thread pushes to: @copies copies and @writes dword writes, in
 * the order added, then submitted.  It may sleep: not from the TX path.
 */
int knod_ksdma_begin(struct knod_ksdma_batch *b, struct amdgpu_device *adev,
		     struct drm_sched_entity *ent, u32 copies, u32 writes)
{
	const struct amdgpu_buffer_funcs *f = adev->mman.buffer_funcs;

	if (!adev->mman.buffer_funcs_enabled)
		return -ENODEV;
	b->adev = adev;
	b->max_dw = ALIGN(copies * f->copy_num_dw + writes * 5, 8) + 8;
	return amdgpu_job_alloc_with_ib(adev, ent,
					AMDGPU_FENCE_OWNER_UNDEFINED,
					b->max_dw * 4, AMDGPU_IB_POOL_DELAYED,
					AMDGPU_KERNEL_JOB_ID_TTM_COPY_BUFFER,
					&b->job);
}
EXPORT_SYMBOL_GPL(knod_ksdma_begin);

void knod_ksdma_copy(struct knod_ksdma_batch *b, u64 src, u64 dst, u32 bytes)
{
	amdgpu_emit_copy_buffer(b->adev, &b->job->ibs[0], src, dst, bytes, 0);
}
EXPORT_SYMBOL_GPL(knod_ksdma_copy);

/* SDMA v5 and v6's CONSTANT_FILL, filling dwords: amdgpu's fills bytes. */
#define KNOD_SDMA_OP_CONST_FILL		11
#define KNOD_SDMA_FILL_DWORDS		(2u << 30)

/* @value to the dword at @dst, once everything added before it is done. */
void knod_ksdma_write32(struct knod_ksdma_batch *b, u64 dst, u32 value)
{
	struct amdgpu_ib *ib = &b->job->ibs[0];

	ib->ptr[ib->length_dw++] = KNOD_SDMA_OP_CONST_FILL |
				   KNOD_SDMA_FILL_DWORDS;
	ib->ptr[ib->length_dw++] = lower_32_bits(dst);
	ib->ptr[ib->length_dw++] = upper_32_bits(dst);
	ib->ptr[ib->length_dw++] = value;
	ib->ptr[ib->length_dw++] = 4 - 1;
}
EXPORT_SYMBOL_GPL(knod_ksdma_write32);

/*
 * An entity of the caller's own on each of the kernel's SDMA rings, up to
 * @max: how many, or an error.  Each takes jobs from one thread only.
 */
int knod_ksdma_entities_init(struct amdgpu_device *adev,
			     struct drm_sched_entity *ent, int max)
{
	int n = min_t(int, adev->mman.num_buffer_funcs_scheds, max), i, err;

	if (n <= 0)
		return -ENODEV;
	for (i = 0; i < n; i++) {
		err = drm_sched_entity_init(&ent[i], DRM_SCHED_PRIORITY_KERNEL,
					    &adev->mman.buffer_funcs_scheds[i],
					    1, NULL);
		if (err) {
			knod_ksdma_entities_fini(ent, i);
			return err;
		}
	}
	return n;
}
EXPORT_SYMBOL_GPL(knod_ksdma_entities_init);

void knod_ksdma_entities_fini(struct drm_sched_entity *ent, int n)
{
	while (n)
		drm_sched_entity_destroy(&ent[--n]);
}
EXPORT_SYMBOL_GPL(knod_ksdma_entities_fini);

struct dma_fence *knod_ksdma_submit(struct knod_ksdma_batch *b)
{
	struct amdgpu_ring *ring =
		to_amdgpu_ring(b->adev->mman.buffer_funcs_scheds[0]);

	amdgpu_ring_pad_ib(ring, &b->job->ibs[0]);
	WARN_ON(b->job->ibs[0].length_dw > b->max_dw);
	return amdgpu_job_submit(b->job);
}
EXPORT_SYMBOL_GPL(knod_ksdma_submit);

void knod_ksdma_abort(struct knod_ksdma_batch *b)
{
	amdgpu_job_free(b->job);
}
EXPORT_SYMBOL_GPL(knod_ksdma_abort);
