// SPDX-License-Identifier: GPL-2.0 OR MIT
/*
 * Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, including without limitation
 * the rights to use, copy, modify, merge, publish, distribute, sublicense,
 * and/or sell copies of the Software, and to permit persons to whom the
 * Software is furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
 * THE COPYRIGHT HOLDER(S) OR AUTHOR(S) BE LIABLE FOR ANY CLAIM, DAMAGES OR
 * OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
 * ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
 * OTHER DEALINGS IN THE SOFTWARE.
 *
 */

#include <linux/types.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/workqueue.h>
#include <linux/file.h>
#include <linux/dma-buf.h>
#include <crypto/algapi.h>
#include <crypto/internal/simd.h>
#include "kfd_priv.h"
#include "kfd_hsa.h"
#include "kfd_knod.h"
#include "kfd_topology.h"
#include "kfd_device_queue_manager.h"
#include "kfd_events.h"
#include "soc21_enum.h"
#include "gc/gc_11_0_0_sh_mask.h"
#include <linux/pid.h>
#include <linux/debugfs.h>
#include <linux/sched/signal.h>
#include <linux/sched/mm.h>
#include <linux/umh.h>
#include "../amdgpu/amdgpu_amdkfd.h"
#include "../amdgpu/amdgpu_gfx.h"
#include "../amdgpu/amdgpu_res_cursor.h"
#include "../amdgpu/amdgpu_ttm.h"
#include "../amdgpu/amdgpu_sdma.h"
#include "../amdgpu/./navi10_sdma_pkt_open.h"
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/pm_runtime.h>
#include <drm/ttm/ttm_tt.h>
#include <linux/seq_file.h>
#include "knod_bpf.h"
#include "knod_persistent.h"
#include <net/page_pool/helpers.h>
#include <linux/netdevice.h>
#include <linux/firmware.h>

struct umh_data {
	pid_t pid;
};

LIST_HEAD(ctx_list);

/*
 * AQL/SDMA queue pair count requested by the highest-demand accel
 * consumer.
 * Each accel module sets this via knod_request_queue_cnt() during its
 * module_init BEFORE the NOD attach happens, so knod_attach() creates
 * a context with enough kaql[]/sdma[] pairs for the worst-case
 * consumer.
 *
 * The value is a high-water mark across all accel types - whichever
 * consumer asks for the most queue pairs wins; a consumer that needs
 * fewer just leaves the extra pairs unused (a minor, harmless GPU
 * resource waste).
 *
 * Default is 1 when nothing has called the setter - mirrors the
 * historical single-queue behaviour.
 */
static int knod_requested_queue_cnt = 1;

/* One accel per GPU, by its render node's minor, which is also its id: any
 * number of NICs attach to it, each with a context of its own.
 */
#define KNOD_MAX_GPUS	256
static struct knod_accel *accels[KNOD_MAX_GPUS];
static struct knod_accel_ops accel_ops;

/*
 * Thin wrappers around the KFD core entry points.  knod drives KFD from
 * kernel context using kernel-internal types, so it calls these directly
 * instead of going through the kfd_ioctl_* handlers (which marshal user
 * data and stay static to KFD).
 */
static int knod_create_queue(struct kfd_process *p,
			     struct queue_properties *qp, u32 gpu_id,
			     u32 *queue_id, u64 *doorbell_offset)
{
	return kfd_create_queue(p, qp, gpu_id, queue_id, doorbell_offset);
}

static int knod_destroy_queue(struct kfd_process *p, u32 queue_id)
{
	int ret;

	mutex_lock(&p->mutex);
	ret = pqm_destroy_queue(&p->pqm, queue_id);
	mutex_unlock(&p->mutex);
	return ret;
}

static int knod_create_event(struct kfd_process *p, u32 event_type,
			     bool auto_reset, u32 node_id,
			     struct knod_event *event)
{
	u32 event_trigger_data;
	u64 event_page_offset = 0;

	return kfd_event_create(NULL, p, event_type, auto_reset, node_id,
				&event->id, &event_trigger_data,
				&event_page_offset, &event->slot);
}

static int knod_destroy_event(struct kfd_process *p, u32 event_id)
{
	return kfd_event_destroy(p, event_id);
}

static void knod_mem_track(struct knod *knod, struct knod_mem *mem,
			   void *owner)
{
	mem->owner = owner;
	spin_lock(&knod->active_lock);
	list_add_tail(&mem->list, &knod->active_list);
	spin_unlock(&knod->active_lock);
	pr_debug("knod: mem 0x%llx-0x%llx flags 0x%x %pS\n", mem->gaddr,
		 mem->gaddr + mem->size, mem->flags, owner);
}

/* COHERENT is uncached on gfx10 and gfx11 (MTYPE UC), which every buffer and
 * doorbell the host, the shader and the NIC share leans on; gfx12 caches it in
 * L2 (MTYPE NC) and takes UNCACHED to say UC.
 */
static int knod_uc_flags(struct kfd_node *kdev, int flags)
{
	if ((flags & KFD_IOC_ALLOC_MEM_FLAGS_COHERENT) &&
	    KFD_GC_VERSION(kdev) >= IP_VERSION(12, 0, 0))
		flags |= KFD_IOC_ALLOC_MEM_FLAGS_UNCACHED;
	return flags;
}

struct knod_mem *__knod_alloc_mem(struct knod *knod, size_t size,
				  int flags)
{
	struct kfd_process_device *pdd = knod->process->pdds[0];
	struct kfd_node *kdev = pdd->dev;
	struct knod_mem *mem;
	int err;

	mem = kzalloc_obj(struct knod_mem, GFP_KERNEL);
	if (!mem)
		return ERR_PTR(-ENOMEM);

	flags = knod_uc_flags(kdev, flags);
	size = ALIGN(size, PAGE_SIZE);
	mem->flags = flags;
	mem->size = size;
	mem->gaddr = gen_pool_alloc(knod->pool, size);
	if (!mem->gaddr) {
		kfree(mem);
		return ERR_PTR(-ENOMEM);
	}

	err = amdgpu_amdkfd_gpuvm_alloc_memory_of_gpu(kdev->adev, mem->gaddr,
						      size, pdd->drm_priv,
						      &mem->mem, NULL, flags,
						      false);
	if (err) {
		knod_err(" failed to alloc mem\n");
		gen_pool_free(knod->pool, mem->gaddr, mem->size);
		kfree(mem);
		return ERR_PTR(-ENOMEM);
	}

	err = amdgpu_amdkfd_gpuvm_sync_memory(kdev->adev, mem->mem, true);
	if (err) {
		pr_debug("Sync memory failed, wait interrupted by user signal\n");
		amdgpu_amdkfd_gpuvm_free_memory_of_gpu(kdev->adev, mem->mem,
						       pdd->drm_priv, NULL);
		gen_pool_free(knod->pool, mem->gaddr, mem->size);
		kfree(mem);
		return ERR_PTR(-ENOMEM);
	}

	knod_mem_track(knod, mem, __builtin_return_address(0));

	return mem;
}

/*
 * Put a peer device's MMIO - a NIC doorbell - in the GPU's address space, so
 * a shader can write it without going through the CPU.
 *
 * The KFD ioctl pins MMIO_REMAP to the GPU's own HDP register, but that is
 * the ioctl's restriction: underneath, the allocation builds an sg table
 * from whatever bus address it is handed and dma_map_resource()s it into the
 * GPU's domain.  In-kernel callers can name any peer's BAR.
 *
 * COHERENT is what makes it uncached on gfx10, which a doorbell has to be.
 */
struct knod_mem *knod_map_mmio(struct knod *knod, phys_addr_t bus_addr,
			       size_t size)
{
	struct kfd_process_device *pdd = knod->process->pdds[0];
	struct kfd_node *kdev = pdd->dev;
	u64 offset = bus_addr;
	struct knod_mem *mem;
	int flags;
	int err;

	if (!bus_addr || !PAGE_ALIGNED(bus_addr))
		return ERR_PTR(-EINVAL);

	flags = KFD_IOC_ALLOC_MEM_FLAGS_MMIO_REMAP |
		KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
		KFD_IOC_ALLOC_MEM_FLAGS_COHERENT |
		KFD_IOC_ALLOC_MEM_FLAGS_NO_SUBSTITUTE;

	mem = kzalloc_obj(struct knod_mem, GFP_KERNEL);
	if (!mem)
		return ERR_PTR(-ENOMEM);

	flags = knod_uc_flags(kdev, flags);
	size = ALIGN(size, PAGE_SIZE);
	mem->flags = flags;
	mem->size = size;
	mem->gaddr = gen_pool_alloc(knod->pool, size);
	if (!mem->gaddr) {
		kfree(mem);
		return ERR_PTR(-ENOMEM);
	}

	err = amdgpu_amdkfd_gpuvm_alloc_memory_of_gpu(kdev->adev, mem->gaddr,
						      size, pdd->drm_priv,
						      &mem->mem, &offset, flags,
						      false);
	if (err) {
		knod_err(" failed to alloc mmio mapping\n");
		goto err_free_va;
	}

	knod_mem_track(knod, mem, __builtin_return_address(0));

	if (__knod_map_mem(knod, mem)) {
		knod_err(" failed to map mmio to gpu\n");
		knod_free_mem(knod, mem);
		return ERR_PTR(-ENOMEM);
	}

	return mem;

err_free_va:
	gen_pool_free(knod->pool, mem->gaddr, mem->size);
	kfree(mem);

	return ERR_PTR(-ENOMEM);
}
EXPORT_SYMBOL(knod_map_mmio);

int __knod_export_dma_buf(struct knod *knod, struct knod_mem *mem)
{
	struct dma_buf *dmabuf;
	int err;

	err = amdgpu_amdkfd_gpuvm_export_dmabuf(mem->mem, &dmabuf);
	if (err) {
		pr_debug("export dmabuf failed\n");
		return -ENOMEM;
	}

	dma_buf_put(dmabuf);

	return 0;
}

struct knod_mem *knod_alloc_mem(struct knod *knod, size_t size, int flags)
{
	struct knod_mem *mem = __knod_alloc_mem(knod, size, flags);

	if (IS_ERR(mem))
		return mem;
	/* Pin the final CPU-visible placement before building GPU PTEs. */
	if (__knod_map_kaddr(knod, mem) || __knod_map_mem(knod, mem)) {
		knod_free_mem(knod, mem);
		return ERR_PTR(-ENOMEM);
	}
	mem->owner = __builtin_return_address(0);
	return mem;
}

EXPORT_SYMBOL(knod_alloc_mem);

int __knod_map_kaddr(struct knod *knod, struct knod_mem *mem)
{
	u32 domain;
	int err;

	if (mem->flags & KFD_IOC_ALLOC_MEM_FLAGS_GTT)
		domain = AMDGPU_GEM_DOMAIN_GTT;
	else if (mem->flags & KFD_IOC_ALLOC_MEM_FLAGS_VRAM)
		domain = AMDGPU_GEM_DOMAIN_VRAM;
	else
		return 0;

	err = amdgpu_amdkfd_gpuvm_map_bo_to_kernel(mem->mem, &mem->kaddr, NULL,
						   domain);
	if (err) {
		pr_debug("Map BO to kernel failed err %d\n", err);
		return -ENOMEM;
	}

	return 0;
}

int __knod_map_mem(struct knod *knod, struct knod_mem *mem)
{
	struct kfd_process_device *pdd = knod->process->pdds[0];
	struct kfd_node *kdev = pdd->dev;
	int err;

	err = amdgpu_amdkfd_gpuvm_map_memory_to_gpu(kdev->adev, mem->mem,
						    pdd->drm_priv);
	if (err) {
		knod_err(" failed to map gpu\n");
		return 1;
	}

	err = amdgpu_amdkfd_gpuvm_sync_memory(kdev->adev, mem->mem, true);
	if (err) {
		pr_debug("Sync memory failed, wait interrupted by user signal\n");
		return 1;
	}

	return 0;
}
EXPORT_SYMBOL(__knod_map_mem);

void knod_free_mem(struct knod *knod, struct knod_mem *mem)
{
	struct kfd_process_device *pdd = knod->process->pdds[0];
	struct amdgpu_device *adev = pdd->dev->adev;

	if (!mem)
		return;
	pr_debug("knod: free 0x%llx-0x%llx %pS\n", mem->gaddr,
		 mem->gaddr + mem->size, mem->owner);
	spin_lock(&knod->active_lock);
	list_del_init(&mem->list);
	spin_unlock(&knod->active_lock);
	if (mem->kaddr) {
		amdgpu_amdkfd_gpuvm_unmap_bo_from_kernel(mem->mem);
		mem->kaddr = NULL;
	}
	/*
	 * The page tables are updated behind the unmap, and the shader may be
	 * launched again the moment this returns: have them out and the TLB
	 * flushed before the pages, or the range, can be anyone else's.
	 */
	amdgpu_amdkfd_gpuvm_unmap_memory_from_gpu(adev, mem->mem,
						  pdd->drm_priv);
	amdgpu_amdkfd_gpuvm_sync_memory(adev, mem->mem, false);
	kfd_flush_tlb(pdd);
	amdgpu_amdkfd_gpuvm_free_memory_of_gpu(adev, mem->mem, pdd->drm_priv,
					       NULL);
	gen_pool_free(knod->pool, mem->gaddr, mem->size);
	kfree(mem);
}
EXPORT_SYMBOL(knod_free_mem);

void knod_sdma_copy(struct knod *knod, u64 dst_offset,
		    u64 src_offset, int idx, int size)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u32 ring_mask = (sdma->sdma->size / 4) - 1;
	u64 *wptr = (u64 *)sdma->queue->kaddr + 1;
	u32 *ptr = sdma->sdma->kaddr;

	ptr[sdma->idx++ & ring_mask] = SDMA_PKT_HEADER_OP(SDMA_OP_COPY) |
		SDMA_PKT_HEADER_SUB_OP(SDMA_SUBOP_COPY_LINEAR) |
		SDMA_PKT_COPY_LINEAR_HEADER_TMZ((0));
	ptr[sdma->idx++ & ring_mask] = size - 1;
	ptr[sdma->idx++ & ring_mask] = 0; /* src/dst endian swap */
	ptr[sdma->idx++ & ring_mask] = lower_32_bits(src_offset);
	ptr[sdma->idx++ & ring_mask] = upper_32_bits(src_offset);
	ptr[sdma->idx++ & ring_mask] = lower_32_bits(dst_offset);
	ptr[sdma->idx++ & ring_mask] = upper_32_bits(dst_offset);

	*wptr += 7 * 4;
}

void knod_sdma_fence(struct knod *knod, u64 fence_addr, u32 fence_val,
		     int idx)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u32 ring_mask = (sdma->sdma->size / 4) - 1;
	u64 *wptr = (u64 *)sdma->queue->kaddr + 1;
	u32 *ptr = sdma->sdma->kaddr;
	u32 hdr = SDMA_PKT_HEADER_OP(SDMA_OP_FENCE);

	if (knod->isa_version >= 10)
		hdr |= SDMA_PKT_FENCE_HEADER_MTYPE(3);

	ptr[sdma->idx++ & ring_mask] = hdr;
	ptr[sdma->idx++ & ring_mask] = lower_32_bits(fence_addr);
	ptr[sdma->idx++ & ring_mask] = upper_32_bits(fence_addr);
	ptr[sdma->idx++ & ring_mask] = fence_val;

	*wptr += 4 * 4;
}

void knod_sdma_trap(struct knod *knod, int idx)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u32 ring_mask = (sdma->sdma->size / 4) - 1;
	u64 *wptr = (u64 *)sdma->queue->kaddr + 1;
	u32 *ptr = sdma->sdma->kaddr;
	u32 ctx = knod->sdma_event[idx].id & 0x0fffffff;
	u64 slot_addr = knod->mailbox->gaddr +
		knod->sdma_event[idx].slot * 8;
	u32 hdr;

	/* Write 0 to the signal page slot so lookup_signaled_event
	 * sees it as non-UNSIGNALED (0xFFFFFFFFFFFFFFFF).
	 */
	hdr = SDMA_PKT_HEADER_OP(SDMA_OP_FENCE);
	if (knod->isa_version >= 10)
		hdr |= SDMA_PKT_FENCE_HEADER_MTYPE(3);

	ptr[sdma->idx++ & ring_mask] = hdr;
	ptr[sdma->idx++ & ring_mask] = lower_32_bits(slot_addr);
	ptr[sdma->idx++ & ring_mask] = upper_32_bits(slot_addr);
	ptr[sdma->idx++ & ring_mask] = 0;

	ptr[sdma->idx++ & ring_mask] = SDMA_PKT_HEADER_OP(SDMA_OP_TRAP);
	ptr[sdma->idx++ & ring_mask] = ctx;

	*wptr += 6 * 4;
}

void knod_sdma_doorbell(struct knod *knod, int idx)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u64 *wptr = (u64 *)sdma->queue->kaddr + 1;

	/* ensure the SDMA ring writes are visible before ringing doorbell */
	wmb();
	writeq(*wptr, sdma->doorbell);
}

static void knod_sdma_poll_u32(struct knod *knod, int idx, u64 addr,
			       u32 value)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u32 ring_mask = (sdma->sdma->size / 4) - 1;
	u64 *wptr = (u64 *)sdma->queue->kaddr + 1;
	u32 *ptr = sdma->sdma->kaddr;

	ptr[sdma->idx++ & ring_mask] = SDMA_PKT_HEADER_OP(SDMA_OP_POLL_REGMEM) |
		SDMA_PKT_POLL_REGMEM_HEADER_FUNC(3) |
		SDMA_PKT_POLL_REGMEM_HEADER_MEM_POLL(1);
	ptr[sdma->idx++ & ring_mask] = lower_32_bits(addr) & 0xfffffffc;
	ptr[sdma->idx++ & ring_mask] = upper_32_bits(addr);
	ptr[sdma->idx++ & ring_mask] = value;
	ptr[sdma->idx++ & ring_mask] = U32_MAX;
	ptr[sdma->idx++ & ring_mask] =
		SDMA_PKT_POLL_REGMEM_DW5_RETRY_COUNT(0xfff) |
		SDMA_PKT_POLL_REGMEM_DW5_INTERVAL(4);

	*wptr += 6 * 4;
}

int knod_sdma_notify_u64(struct knod *knod, int idx, u64 addr,
			 u32 stride, u64 value, int n, u32 *fence)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u32 capacity = sdma->sdma->size / 4;
	u32 completed, inflight, needed;
	u64 fence_addr;
	int i;

	if (n <= 0 || !fence)
		return -EINVAL;

	spin_lock_bh(&sdma->lock);
	completed = (u32)READ_ONCE(((struct amd_signal *)
				    sdma->queue_signal->kaddr)->value);
	inflight = (u32)sdma->idx - completed;
	/* Two six-dword polls per value, then a fence and event trap. */
	needed = n * 12 + 4 + 6;
	if ((s32)(inflight + needed) >= (s32)(capacity - 64)) {
		spin_unlock_bh(&sdma->lock);
		return -ENOSPC;
	}

	for (i = 0; i < n; i++, addr += stride) {
		/* Match both halves before raising the CPU event. */
		knod_sdma_poll_u32(knod, idx, addr + sizeof(u32),
				   upper_32_bits(value));
		knod_sdma_poll_u32(knod, idx, addr, lower_32_bits(value));
	}

	*fence = (u32)sdma->idx;
	fence_addr = sdma->queue_signal->gaddr +
		offsetof(struct amd_signal, value);
	knod_sdma_fence(knod, fence_addr, *fence, idx);
	knod_sdma_trap(knod, idx);
	knod_sdma_doorbell(knod, idx);
	spin_unlock_bh(&sdma->lock);
	return 0;
}
EXPORT_SYMBOL(knod_sdma_notify_u64);

int knod_sdma_wait_event(struct knod *knod, int idx, u32 timeout_ms,
			 bool *signaled)
{
	struct kfd_event_data event = {
		.event_id = knod->sdma_event[idx].id,
	};
	u32 result;
	int err;

	if (!signaled)
		return -EINVAL;

	err = kfd_wait_on_events_kernel(knod->process, 1, &event, true,
					&timeout_ms, &result);
	*signaled = !err && result == KFD_IOC_WAIT_RESULT_COMPLETE;
	return err;
}
EXPORT_SYMBOL(knod_sdma_wait_event);

u32 knod_sdma_submit(struct knod *knod, int idx,
		     const struct knod_sdma_copy_desc *copies, int n)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u32 capacity = sdma->sdma->size / 4;
	u32 completed, inflight, fence = 0;
	int i;

	/*
	 * knod_sdma_copy has no overflow guard (sdma->idx is the dword write
	 * cursor that just wraps), so drop the whole batch once the ring is
	 * near full.  @completed is the last fenced cursor (knod_sdma_kick
	 * writes sdma->idx into the signal), so @inflight is the unprocessed
	 * span; reserve room for these @n copies (7 dwords each) plus a fence.
	 * Signed compare so a stale signal ahead of the cursor (e.g. at
	 * startup) reads as "negative" inflight rather than a false full.
	 */
	spin_lock_bh(&sdma->lock);
	completed = (u32)READ_ONCE(((struct amd_signal *)
				    sdma->queue_signal->kaddr)->value);
	inflight = (u32)sdma->idx - completed;
	if ((s32)(inflight + n * 7) < (s32)(capacity - 64)) {
		for (i = 0; i < n; i++)
			knod_sdma_copy(knod, copies[i].dst, copies[i].src,
				       idx, copies[i].len);
		fence = (u32)sdma->idx;
	}
	spin_unlock_bh(&sdma->lock);
	return fence;
}
EXPORT_SYMBOL(knod_sdma_submit);

void knod_sdma_kick(struct knod *knod, int idx)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u64 fence_addr;

	fence_addr = sdma->queue_signal->gaddr +
		     offsetof(struct amd_signal, value);
	spin_lock_bh(&sdma->lock);
	knod_sdma_fence(knod, fence_addr, (u32)sdma->idx, idx);
	knod_sdma_doorbell(knod, idx);
	spin_unlock_bh(&sdma->lock);
}
EXPORT_SYMBOL(knod_sdma_kick);

/* GL2 over [@start, @end) of physical memory, or all of it if @end is 0. */
static void knod_sdma_emit_gl2_maintain(struct knod *knod, int idx,
					u64 start, u64 end, bool writeback)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u32 ring_mask = (sdma->sdma->size / 4) - 1;
	u64 *wptr = (u64 *)sdma->queue->kaddr + 1;
	u32 *ptr = sdma->sdma->kaddr;
	u32 gcr = SDMA_GCR_GL2_INV | SDMA_GCR_GL2_RANGE(2) |
		  SDMA_GCR_RANGE_IS_PA;
	u64 base = round_down(start, 128);
	u64 limit = end ? round_down(end - 1, 128) : 0;

	if (!end)
		gcr = SDMA_GCR_GL2_INV;
	if (writeback)
		gcr |= SDMA_GCR_GL2_WB;

	/*
	 * SDMA 5.x and 6.x share this five-dword GCR_REQ layout. RANGE_IS_PA
	 * makes the request independent of the HWS-owned process VMID.
	 */
	ptr[sdma->idx++ & ring_mask] = SDMA_PKT_HEADER_OP(SDMA_OP_GCR_REQ);
	ptr[sdma->idx++ & ring_mask] =
		SDMA_PKT_GCR_REQ_PAYLOAD1_BASE_VA_31_7(lower_32_bits(base) >> 7);
	ptr[sdma->idx++ & ring_mask] =
		SDMA_PKT_GCR_REQ_PAYLOAD2_BASE_VA_47_32(upper_32_bits(base)) |
		SDMA_PKT_GCR_REQ_PAYLOAD2_GCR_CONTROL_15_0(gcr);
	ptr[sdma->idx++ & ring_mask] =
		SDMA_PKT_GCR_REQ_PAYLOAD3_LIMIT_VA_31_7(lower_32_bits(limit) >> 7) |
		SDMA_PKT_GCR_REQ_PAYLOAD3_GCR_CONTROL_18_16(gcr >> 16);
	ptr[sdma->idx++ & ring_mask] =
		SDMA_PKT_GCR_REQ_PAYLOAD4_LIMIT_VA_47_32(upper_32_bits(limit)) |
		SDMA_PKT_GCR_REQ_PAYLOAD4_VMID(0);

	*wptr += 5 * 4;
}

u32 knod_sdma_gl2_maintain(struct knod *knod, int idx,
			   struct knod_mem *const *mems, int n,
			   bool writeback)
{
	struct amdgpu_device *adev = knod->process->pdds[0]->dev->adev;
	struct knod_sdma *sdma = &knod->sdma[idx];
	u32 capacity = sdma->sdma->size / 4;
	u32 completed, inflight, fence;
	struct amdgpu_res_cursor cursor;
	u64 addr;
	int i, nr_ranges = 0;

	if (knod->isa_version < 10 || knod->isa_version > 12 || n <= 0)
		return 0;

	/*
	 * knod_alloc_mem() kernel-maps and pins each BO, so its TTM resource
	 * cannot move while these physical ranges are counted and emitted.
	 * Walk every resource segment instead of assuming a BO is contiguous.
	 */
	for (i = 0; i < n; i++) {
		struct ttm_resource *res;

		if (!mems[i] || !mems[i]->mem || !mems[i]->mem->bo)
			continue;
		res = mems[i]->mem->bo->tbo.resource;
		if (!res || !mems[i]->mem->bo->tbo.pin_count)
			return 0;
		amdgpu_res_first(res, 0, mems[i]->size, &cursor);
		while (cursor.remaining) {
			addr = amdgpu_ttm_domain_start(adev, cursor.mem_type) +
			       cursor.start;
			if (WARN_ON_ONCE(addr >> 48 ||
					 addr + cursor.size < addr ||
					 (addr + cursor.size - 1) >> 48))
				return 0;
			nr_ranges++;
			amdgpu_res_next(&cursor, cursor.size);
		}
	}
	if (!nr_ranges)
		return 0;

	spin_lock_bh(&sdma->lock);
	completed = (u32)READ_ONCE(((struct amd_signal *)
				    sdma->queue_signal->kaddr)->value);
	inflight = (u32)sdma->idx - completed;
	/* Five dwords per GCR_REQ and four for its completion fence. */
	if ((s32)(inflight + nr_ranges * 5 + 4) >= (s32)(capacity - 64)) {
		spin_unlock_bh(&sdma->lock);
		return 0;
	}

	for (i = 0; i < n; i++) {
		struct ttm_resource *res;

		if (!mems[i])
			continue;
		res = mems[i]->mem->bo->tbo.resource;
		amdgpu_res_first(res, 0, mems[i]->size, &cursor);
		while (cursor.remaining) {
			addr = amdgpu_ttm_domain_start(adev, cursor.mem_type) +
			       cursor.start;
			knod_sdma_emit_gl2_maintain(knod, idx, addr,
						     addr + cursor.size,
						     writeback);
			amdgpu_res_next(&cursor, cursor.size);
		}
	}

	fence = (u32)sdma->idx;
	knod_sdma_fence(knod, sdma->queue_signal->gaddr +
			offsetof(struct amd_signal, value), fence, idx);
	knod_sdma_doorbell(knod, idx);
	spin_unlock_bh(&sdma->lock);
	return fence;
}
EXPORT_SYMBOL(knod_sdma_gl2_maintain);

/* The whole GL2, as amdgpu's own SDMA mem_sync does it. */
u32 knod_sdma_gl2_maintain_all(struct knod *knod, int idx, bool writeback)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u32 capacity = sdma->sdma->size / 4;
	u32 completed, fence;

	if (knod->isa_version < 10 || knod->isa_version > 12)
		return 0;

	spin_lock_bh(&sdma->lock);
	completed = (u32)READ_ONCE(((struct amd_signal *)
				    sdma->queue_signal->kaddr)->value);
	if ((s32)((u32)sdma->idx - completed + 5 + 4) >= (s32)(capacity - 64)) {
		spin_unlock_bh(&sdma->lock);
		return 0;
	}
	knod_sdma_emit_gl2_maintain(knod, idx, 0, 0, writeback);
	fence = (u32)sdma->idx;
	knod_sdma_fence(knod, sdma->queue_signal->gaddr +
			offsetof(struct amd_signal, value), fence, idx);
	knod_sdma_doorbell(knod, idx);
	spin_unlock_bh(&sdma->lock);
	return fence;
}
EXPORT_SYMBOL(knod_sdma_gl2_maintain_all);

int knod_sdma_wait(struct knod *knod, int idx, u32 fence, u32 timeout_us)
{
	struct knod_sdma *sdma = &knod->sdma[idx];
	u64 deadline = ktime_get_ns() + (u64)timeout_us * NSEC_PER_USEC;
	u32 completed;

	do {
		completed = (u32)READ_ONCE(((struct amd_signal *)
					    sdma->queue_signal->kaddr)->value);
		if ((s32)(completed - fence) >= 0)
			return 0;
		cpu_relax();
	} while (ktime_get_ns() < deadline);

	return -ETIMEDOUT;
}
EXPORT_SYMBOL(knod_sdma_wait);

int knod_gart_map(struct amdgpu_device *adev, u64 npages,
		  dma_addr_t *addr, u64 *gart_addr, u64 flags)
{
	struct amdgpu_ring *ring =
		to_amdgpu_ring(adev->mman.buffer_funcs_scheds[0]);
	struct amdgpu_job *job;
	unsigned int num_dw, num_bytes;
	struct dma_fence *fence;
	u64 src_addr, dst_addr;
	u64 pte_flags;
	void *cpu_addr;
	int r;

	/* use gart window 0 */
	*gart_addr = adev->gmc.gart_start;

	num_dw = ALIGN(adev->mman.buffer_funcs->copy_num_dw, 8);
	num_bytes = npages * 8;

	r = amdgpu_job_alloc_with_ib(adev, &adev->mman.default_entity.base,
				     AMDGPU_FENCE_OWNER_UNDEFINED,
				     num_dw * 4 + num_bytes,
				     AMDGPU_IB_POOL_DELAYED,
				     AMDGPU_KERNEL_JOB_ID_TTM_MAP_BUFFER,
				     &job);
	if (r)
		return r;

	src_addr = num_dw * 4;
	src_addr += job->ibs[0].gpu_addr;

	dst_addr = amdgpu_bo_gpu_offset(adev->gart.bo);
	amdgpu_emit_copy_buffer(adev, &job->ibs[0], src_addr,
				dst_addr, num_bytes, 0);

	amdgpu_ring_pad_ib(ring, &job->ibs[0]);
	WARN_ON(job->ibs[0].length_dw > num_dw);

	pte_flags = AMDGPU_PTE_VALID | AMDGPU_PTE_READABLE;
	pte_flags |= AMDGPU_PTE_SYSTEM | AMDGPU_PTE_SNOOPED;
	if (!(flags & KFD_IOCTL_SVM_FLAG_GPU_RO))
		pte_flags |= AMDGPU_PTE_WRITEABLE;
	pte_flags |= adev->gart.gart_pte_flags;

	cpu_addr = &job->ibs[0].ptr[num_dw];

	amdgpu_gart_map(adev, 0, npages, addr, pte_flags, cpu_addr);
	fence = amdgpu_job_submit(job);
	dma_fence_put(fence);

	return r;
}

static void knod_init_aql_queue(struct knod *knod, int qid, int idx)
{
	struct amd_queue *amd_queue =
		(struct amd_queue *)knod->kaql[idx].queue->kaddr;
	union knod_aql_rsrc1 rsrc1;
	u64 scratch;
	int i;

	for (i = 0; i < knod->nr_aql_ring; i++)
		knod_setup_invalidate(knod, i, idx);

	amd_queue->hsa_queue.type = HSA_QUEUE_TYPE_MULTI;
	amd_queue->hsa_queue.features = HSA_QUEUE_FEATURE_KERNEL_DISPATCH;
	amd_queue->hsa_queue.base_address = (void *)knod->kaql[idx].aql->gaddr;
	amd_queue->hsa_queue.doorbell_signal =
		knod->kaql[idx].queue_signal->gaddr;
	amd_queue->hsa_queue.size = knod->nr_aql_ring;
	amd_queue->hsa_queue.reserved1 = 0;
	amd_queue->hsa_queue.id = qid;

	amd_queue->write_dispatch_id = 0; /* id is index */
	amd_queue->group_segment_aperture_base_hi = 0;
	amd_queue->private_segment_aperture_base_hi = 0;
	amd_queue->max_cu_id = -1;
	amd_queue->max_wave_id = -1;
	amd_queue->max_legacy_doorbell_dispatch_id_plus_1 = 0;
	amd_queue->legacy_doorbell_lock = 0;
	amd_queue->read_dispatch_id = 0; /* id is index */
	amd_queue->read_dispatch_id_field_base_byte_offset = 0x80;
	/* The scratch ring a BPF stack too deep for LDS lives in.  gfx10
	 * builds FLAT_SCRATCH from the descriptor's base and the wave's
	 * offset; gfx11 is handed it.
	 */
	scratch = knod->kaql[idx].scratch->gaddr;
	amd_queue->scratch_resource_descriptor[0] = lower_32_bits(scratch);
	rsrc1.base_address_hi = upper_32_bits(scratch) & 0xffff;
	rsrc1.stride = 0;
	rsrc1.cache_swizzle = 0;
	rsrc1.swizzle_enable = 1;
	memcpy(&amd_queue->scratch_resource_descriptor[1], &rsrc1, sizeof(u32));
	amd_queue->scratch_resource_descriptor[2] =
		knod->kaql[idx].scratch->size;
	amd_queue->scratch_resource_descriptor[3] = 0x00ffffff;
	amd_queue->scratch_backing_memory_location = scratch;
	amd_queue->scratch_backing_memory_byte_size =
		knod->kaql[idx].scratch->size;
	amd_queue->scratch_wave64_lane_byte_size = KNOD_SCRATCH_BYTES_PER_LANE;
	amd_queue->compute_tmpring_size =
		(knod->scratch_waves & KNOD_TMPRING_WAVES_MASK) |
		((knod->scratch_wavesize & KNOD_TMPRING_WAVESIZE_MASK) <<
		 KNOD_TMPRING_WAVESIZE_SHIFT);

	amd_queue->queue_properties.is_ptr64 = 1;
	amd_queue->queue_properties.enable_trap_handler_debug_sgprs = 0;
}

static void knod_init_sdma_queue(struct knod *knod, int qid, int idx)
{
}

static void knod_init_queue(struct knod *knod, int qid, int idx, int type)
{
	if (type == KFD_IOC_QUEUE_TYPE_COMPUTE_AQL)
		knod_init_aql_queue(knod, qid, idx);
	else if (type == KFD_IOC_QUEUE_TYPE_SDMA)
		knod_init_sdma_queue(knod, qid, idx);
}

static void stop_umh(pid_t umh_pid)
{
	struct pid *p = find_get_pid(umh_pid);

	if (!p)
		return;

	kill_pid(p, SIGKILL, 1);
	put_pid(p);
}

static int umh_init(struct subprocess_info *info, struct cred *new)
{
	struct umh_data *d = info->data;

	d->pid = current->pid;

	return 0;
}

static int launch_and_get_pid(void)
{
	static const char * const argv[] = { "/bin/sleep", "2147483647", NULL };
	static const char * const envp[] = { "HOME=/", "PATH=/sbin:/bin", NULL };
	struct umh_data data = { .pid = -1 };
	struct subprocess_info *info;
	int ret;

	info = call_usermodehelper_setup(argv[0], (char **)argv,
					 (char **)envp, GFP_KERNEL,
					 umh_init, NULL, &data);
	if (!info) {
		pr_err("UMH setup failed\n");
		return 0;
	}

	ret = call_usermodehelper_exec(info, UMH_WAIT_EXEC);
	if (ret < 0) {
		pr_err("UMH exec failed: %d\n", ret);
		return 0;
	}

	return data.pid;
}

static int knod_set_isa(struct knod *knod)
{
	struct amdgpu_device *adev = knod->process->pdds[0]->dev->adev;
	enum amd_asic_type asic_type;

	asic_type = adev->asic_type;
	if (knod->isa_version < 10 || knod->isa_version > 12)
		knod->isa_version = 0;
	if (knod->isa_version == 0) {
		if (asic_type <= CHIP_VEGAM) {
			pr_err("Not supported chip");
			return -EOPNOTSUPP;
		} else if (asic_type == CHIP_NAVI10 ||
				asic_type == CHIP_NAVI12 ||
				asic_type == CHIP_NAVI14 ||
				asic_type == CHIP_CYAN_SKILLFISH) {
			pr_err("RDNA1 is not supported yet");
			return -EOPNOTSUPP;
		} else if (asic_type == CHIP_SIENNA_CICHLID ||
				asic_type == CHIP_NAVY_FLOUNDER ||
				asic_type == CHIP_DIMGREY_CAVEFISH ||
				asic_type == CHIP_BEIGE_GOBY ||
				asic_type == CHIP_YELLOW_CARP) {
			pr_debug("RDNA2 is detected");
			knod->isa_version = 10;
		} else if (asic_type == CHIP_ARCTURUS ||
				asic_type == CHIP_ALDEBARAN) {
			pr_err("CDNA is not supported yet");
			return -EOPNOTSUPP;
		} else if (asic_type == CHIP_IP_DISCOVERY) {
			/* Parts enumerated through IP discovery carry no
			 * distinguishing asic_type; the GC IP major version is
			 * the ISA generation.
			 */
			u32 gc = amdgpu_ip_version(adev, GC_HWIP, 0);

			switch (IP_VERSION_MAJ(gc)) {
			case 10:
				pr_debug("RDNA2 is detected");
				knod->isa_version = 10;
				break;
			case 11:
				pr_debug("RDNA3 is detected");
				knod->isa_version = 11;
				break;
			case 12:
				pr_debug("RDNA4 is detected");
				knod->isa_version = 12;
				break;
			default:
				pr_err("Unsupported GC IP version %u.%u.%u\n",
				       IP_VERSION_MAJ(gc), IP_VERSION_MIN(gc),
				       IP_VERSION_REV(gc));
				return -EOPNOTSUPP;
			}
		} else {
			pr_err("Not supported chip");
			return -EOPNOTSUPP;
		}
	}

	knod->igpu = false;
	if (asic_type == CHIP_RENOIR || asic_type == CHIP_RAVEN ||
	    asic_type == CHIP_CYAN_SKILLFISH || asic_type == CHIP_BEIGE_GOBY ||
	    asic_type == CHIP_YELLOW_CARP) {
		pr_debug("iGPU is detected");
		knod->igpu = true;
	}

	knod->gfx_target_version =
		knod->process->pdds[0]->dev->kfd->device_info.gfx_target_version;

	return 0;
}

static void knod_destroy_one_queue(struct knod *knod, int idx)
{
	/* Destroy queue and event BEFORE freeing BOs.
	 * Queue holds references to BO VAs; freeing BOs first causes
	 * NULL deref in kfd_queue_unref_bo_vas when UMH exits.
	 * Use the created flag (not queue_id value) since KFD IDR can
	 * assign queue_id=0 to the first queue.
	 */
	if (knod->aql_queue_created[idx]) {
		int ret;

		ret = knod_destroy_queue(knod->process,
					 knod->aql_queue_id[idx]);
		if (ret)
			pr_err("knod: destroy_queue failed: %d (queue_id=%u)\n",
			       ret, knod->aql_queue_id[idx]);
		knod->aql_queue_created[idx] = false;
		knod->aql_queue_id[idx] = 0;
	}
	if (knod->aql_event[idx].id) {
		knod_destroy_event(knod->process, knod->aql_event[idx].id);
		knod->aql_event[idx].id = 0;
	}

	knod_free_mem(knod, knod->kaql[idx].aql);
	knod_free_mem(knod, knod->kaql[idx].queue);
	knod_free_mem(knod, knod->kaql[idx].eop);
	knod_free_mem(knod, knod->kaql[idx].ctx);
	knod_free_mem(knod, knod->kaql[idx].queue_signal);
	knod_free_mem(knod, knod->kaql[idx].amd_queue);
	knod_free_mem(knod, knod->kaql[idx].scratch);
}

/* The scratch ring holds one slot per wave the device can keep resident, and
 * the command processor finds a wave's slot from COMPUTE_TMPRING_SIZE.  This
 * is what ROCr works out in AqlQueue::FillComputeTmpRingSize_Gfx11() and the
 * sizing above it; gfx11 counts the waves per engine rather than in total, and
 * measures both fields in 256-byte granules where earlier parts used 1 KB.
 */
static size_t knod_scratch_ring_size(struct knod *knod,
				     struct kfd_topology_device *topo_dev)
{
	u32 slots_per_cu = topo_dev->node_props.max_slots_scratch_cu;
	u32 simd_per_cu = topo_dev->node_props.simd_per_cu;
	u32 engines = topo_dev->node_props.array_count;
	u32 granule, per_lane, slots, waves, cus;
	size_t size;

	knod->scratch_wavesize = 0;
	knod->scratch_waves = 0;

	if (!slots_per_cu || !simd_per_cu || !engines)
		return 0;

	granule = knod->isa_version >= 11 ? 256 : 1024;
	cus = topo_dev->node_props.simd_count / simd_per_cu;
	per_lane = roundup(KNOD_SCRATCH_BYTES_PER_LANE,
			   granule / KNOD_WAVE_LANES);
	slots = roundup(cus, engines) * slots_per_cu;
	size = (size_t)per_lane * slots * KNOD_WAVE_LANES;

	knod->scratch_wavesize = DIV_ROUND_UP(KNOD_WAVE_LANES * per_lane,
					      granule);
	waves = size / ((size_t)knod->scratch_wavesize * granule);
	if (knod->isa_version >= 11)
		waves /= engines;
	knod->scratch_waves = min(waves, slots);

	/* A VRAM buy that is not a power of two has been seen to walk over the
	 * mapping of the buffer before it.
	 */
	return roundup_pow_of_two(size);
}

static int knod_alloc_one_queue(struct knod *knod, int idx,
				struct kfd_topology_device *topo_dev,
				struct kfd_process_device *pdd, void *ptr)
{
	int buf_flags = KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
			KFD_IOC_ALLOC_MEM_FLAGS_VRAM;
	int flags = KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE |
		    KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
		    KFD_IOC_ALLOC_MEM_FLAGS_COHERENT |
		    KFD_IOC_ALLOC_MEM_FLAGS_GTT;
	struct amd_signal *queue_signal;
	struct amd_queue *amd_queue;
	struct queue_properties qp;
	size_t scratch_size;
	u32 total_cwsr_size;
	int err;

	knod->kaql[idx].aql = knod_alloc_mem(knod,
		(NR_AQL_RING *
		 sizeof(struct hsa_kernel_dispatch_packet) * 2),
		KFD_IOC_ALLOC_MEM_FLAGS_GTT |
		KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
		KFD_IOC_ALLOC_MEM_FLAGS_COHERENT |
		KFD_IOC_ALLOC_MEM_FLAGS_UNCACHED |
		KFD_IOC_ALLOC_MEM_FLAGS_AQL_QUEUE_MEM |
		KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE);
	if (IS_ERR(knod->kaql[idx].aql)) {
		err = PTR_ERR(knod->kaql[idx].aql);
		knod->kaql[idx].aql = NULL;
		goto err_mem;
	}

	knod->kaql[idx].queue = knod_alloc_mem(knod, PAGE_SIZE, flags);
	if (IS_ERR(knod->kaql[idx].queue)) {
		err = PTR_ERR(knod->kaql[idx].queue);
		knod->kaql[idx].queue = NULL;
		goto err_mem;
	}

	knod->kaql[idx].eop = knod_alloc_mem(knod, PAGE_SIZE, flags);
	if (IS_ERR(knod->kaql[idx].eop)) {
		err = PTR_ERR(knod->kaql[idx].eop);
		knod->kaql[idx].eop = NULL;
		goto err_mem;
	}

	total_cwsr_size = (topo_dev->node_props.cwsr_size +
			   topo_dev->node_props.debug_memory_size)
			  * NUM_XCC(pdd->dev->xcc_mask);
	total_cwsr_size = ALIGN(total_cwsr_size, PAGE_SIZE);

	knod->kaql[idx].ctx = knod_alloc_mem(knod, total_cwsr_size, buf_flags);
	if (IS_ERR(knod->kaql[idx].ctx)) {
		err = PTR_ERR(knod->kaql[idx].ctx);
		knod->kaql[idx].ctx = NULL;
		goto err_mem;
	}

	knod->kaql[idx].queue_signal = knod_alloc_mem(knod,
		PAGE_SIZE << 5,
		KFD_IOC_ALLOC_MEM_FLAGS_GTT |
		KFD_IOC_ALLOC_MEM_FLAGS_COHERENT |
		KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE |
		KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE);
	if (IS_ERR(knod->kaql[idx].queue_signal)) {
		err = PTR_ERR(knod->kaql[idx].queue_signal);
		knod->kaql[idx].queue_signal = NULL;
		goto err_mem;
	}

	knod->kaql[idx].amd_queue = knod_alloc_mem(knod,
		PAGE_SIZE << 5,
		KFD_IOC_ALLOC_MEM_FLAGS_GTT |
		KFD_IOC_ALLOC_MEM_FLAGS_COHERENT);
	if (IS_ERR(knod->kaql[idx].amd_queue)) {
		err = PTR_ERR(knod->kaql[idx].amd_queue);
		knod->kaql[idx].amd_queue = NULL;
		goto err_mem;
	}

	scratch_size = knod_scratch_ring_size(knod, topo_dev);
	if (!scratch_size) {
		knod_err(" no scratch geometry from topology\n");
		err = -EINVAL;
		goto err_mem;
	}

	/* No COHERENT: that is MTYPE_UC, and a stack that cannot be cached is
	 * the whole reason not to put one here.
	 */
	knod->kaql[idx].scratch = knod_alloc_mem(knod, scratch_size,
		KFD_IOC_ALLOC_MEM_FLAGS_VRAM |
		KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE);
	if (IS_ERR(knod->kaql[idx].scratch)) {
		err = PTR_ERR(knod->kaql[idx].scratch);
		knod->kaql[idx].scratch = NULL;
		goto err_mem;
	}

	knod->kaql[idx].idx = 0;

	/*
	 * KNOD dispatchers poll queue_signal->value directly. Do not attach a
	 * KFD signal event to every AQL completion; at high packet rates the
	 * unused event notifications overflow the KFD interrupt/event path and
	 * add latency without contributing to completion detection.
	 */
	knod->aql_event[idx].id = 0;
	knod->aql_event[idx].slot = 0;
	knod->signal_eid = 0;

	/* Zero ALL queue-related GPU memory BEFORE creating the HW queue.
	 * kfd_ioctl_create_queue loads HQD immediately - if the memory
	 * contains stale data from a previous session (write/read pointers,
	 * AQL dispatch packets, doorbell values), the GPU starts processing
	 * garbage packets and goes to 100%.
	 */
	memset(knod->kaql[idx].queue->kaddr, 0, knod->kaql[idx].queue->size);
	/* AQL ring is allocated 2x with AQL_QUEUE_MEM flag; the second
	 * half is a GPU-side mirror for wrap-around.  kaddr only covers
	 * the first half.
	 */
	memset(knod->kaql[idx].aql->kaddr, 0, knod->kaql[idx].aql->size / 2);
	memset(knod->kaql[idx].eop->kaddr, 0, knod->kaql[idx].eop->size);
	memset(knod->kaql[idx].amd_queue->kaddr, 0,
	       knod->kaql[idx].amd_queue->size);
	knod_init_queue(knod, idx, idx, KFD_IOC_QUEUE_TYPE_COMPUTE_AQL);

	memset(&qp, 0, sizeof(qp));
	qp.type = KFD_QUEUE_TYPE_COMPUTE;
	qp.format = KFD_QUEUE_FORMAT_AQL;
	qp.queue_percent = 100;
	qp.priority = 15;
	qp.ctl_stack_size = topo_dev->node_props.ctl_stack_size;
	qp.ctx_save_restore_area_size = topo_dev->node_props.cwsr_size;
	qp.ctx_save_restore_area_address = (u64)knod->kaql[idx].ctx->gaddr;
	qp.queue_address = (u64)knod->kaql[idx].aql->gaddr;
	qp.queue_size = knod->kaql[idx].aql->size / 2;
	qp.write_ptr =
		(void __user *)((u64)knod->kaql[idx].queue->gaddr + 0x38);
	qp.read_ptr = (void __user *)((u64)knod->kaql[idx].queue->gaddr + 0x80);
	qp.eop_ring_buffer_address = (u64)knod->kaql[idx].eop->gaddr;
	qp.eop_ring_buffer_size = knod->kaql[idx].eop->size;

	err = knod_create_event(knod->process, KFD_IOC_EVENT_SIGNAL, true, 1,
				&knod->aql_event[idx]);
	if (err) {
		knod_err(" failed to create AQL event[%d] err=%d\n", idx, err);
		goto err_mem;
	}

	queue_signal = (struct amd_signal *)knod->kaql[idx].queue_signal->kaddr;
	queue_signal->kind = AMD_SIGNAL_KIND_USER;
	if (queue_signal->kind == AMD_SIGNAL_KIND_DOORBELL) {
		queue_signal->value = 0;
		queue_signal->event_id = 0;
		queue_signal->queue_ptr = (void *)knod->kaql[idx].queue->gaddr;
		queue_signal->hardware_doorbell_ptr = ptr;
		queue_signal->event_mailbox_ptr = 0;
	} else if (queue_signal->kind == AMD_SIGNAL_KIND_USER) {
		queue_signal->event_id = knod->aql_event[idx].id;
		queue_signal->queue_ptr = 0;
		queue_signal->event_mailbox_ptr = knod->mailbox->gaddr +
			knod->aql_event[idx].slot * 8;
		/* value is in union with hardware_doorbell_ptr - set last */
		queue_signal->value = 0xffffffffffffffff;
	}
	knod_dbg(" pre-create-queue signal=%lld kaddr=%p gaddr=0x%llx\n",
		 READ_ONCE(queue_signal->value), queue_signal,
		 knod->kaql[idx].queue_signal->gaddr);

	err = knod_create_queue(knod->process, &qp, pdd->user_gpu_id,
				&knod->aql_queue_id[idx],
				&knod->aql_doorbell_offset[idx]);
	if (err) {
		knod_err(" failed to create queue, err = %d\n", err);
		goto err_mem;
	}
	knod->aql_queue_created[idx] = true;

	knod_dbg(" post-create-queue signal=%lld queue_id=%d\n",
		 READ_ONCE(queue_signal->value), knod->aql_queue_id[idx]);

	/* Update queue id with the actual KFD-assigned value */
	amd_queue = (struct amd_queue *)knod->kaql[idx].queue->kaddr;
	amd_queue->hsa_queue.id = knod->aql_queue_id[idx];
	return 0;

err_mem:
	if (knod->aql_event[idx].id) {
		knod_destroy_event(knod->process, knod->aql_event[idx].id);
		knod->aql_event[idx].id = 0;
	}
	knod_free_mem(knod, knod->kaql[idx].aql);
	knod_free_mem(knod, knod->kaql[idx].queue);
	knod_free_mem(knod, knod->kaql[idx].eop);
	knod_free_mem(knod, knod->kaql[idx].ctx);
	knod_free_mem(knod, knod->kaql[idx].queue_signal);
	knod_free_mem(knod, knod->kaql[idx].amd_queue);
	knod_free_mem(knod, knod->kaql[idx].scratch);
	memset(&knod->kaql[idx], 0, sizeof(knod->kaql[idx]));
	return err;
}

/*
 * A dispatch before any feature has loaded a shader runs this instead of
 * faulting on uninitialised VRAM: end the wave, then padding, because the
 * instruction prefetcher reads past the end of one.
 *
 * Layout:
 *   [0..63]     kernel_descriptor  (kernel_code_entry_byte_offset = 256)
 *   [256..1023] the blob's default kernel
 */

/* Whether a missing file is fatal is the caller's to decide - the JIT still
 * has its own emission to fall back on, the core does not - so say nothing
 * louder than that it was not there.
 */
int knod_blob_load(struct knod *knod, struct knod_blob *blob, const char *what)
{
	const struct knod_blob_hdr *hdr;
	const struct knod_blob_entry *entries;
	const struct firmware *fw;
	char name[40];
	u32 entry_offset, n_entries;
	size_t need;
	u32 i;
	int err;

	snprintf(name, sizeof(name), "knod/knod-%s-gfx%d.bin", what,
		 knod->isa_version);
	err = firmware_request_nowarn(&fw, name, knod->dev->adev->dev);
	if (err) {
		pr_info("knod: no %s\n", name);
		return err;
	}

	err = -EINVAL;
	hdr = (const void *)fw->data;
	if (fw->size < sizeof(*hdr) ||
	    le32_to_cpu(hdr->magic) != KNOD_BLOB_MAGIC) {
		pr_warn("knod: %s is not a blob\n", name);
		goto out;
	}
	if (le32_to_cpu(hdr->abi_version) != KNOD_BLOB_ABI_VERSION) {
		pr_warn("knod: %s speaks abi %u, this kernel speaks %u\n",
			name, le32_to_cpu(hdr->abi_version),
			KNOD_BLOB_ABI_VERSION);
		goto out;
	}
	/* Both blobs hold code that reads the engine's control block. */
	if (le32_to_cpu(hdr->reserved) != KNOD_PERSIST_VERSION) {
		pr_warn("knod: %s speaks persistent layout %#x, this kernel %#x\n",
			name, le32_to_cpu(hdr->reserved), KNOD_PERSIST_VERSION);
		goto out;
	}

	if (le32_to_cpu(hdr->isa) != (u32)knod->isa_version) {
		pr_warn("knod: %s was built for gfx%u\n", name,
			le32_to_cpu(hdr->isa));
		goto out;
	}
	if (!strcmp(what, "bpf-persistent") &&
	    (le32_to_cpu(hdr->link_mode) != KNOD_BLOB_LINK_SPLICE ||
	     le32_to_cpu(hdr->wave_size) != 64)) {
		pr_warn("knod: %s must use SPLICE linkage and Wave64\n", name);
		goto out;
	}

	/* The entry table is reached through the header, so check it lands
	 * inside the file before trusting anything it says.
	 */
	entry_offset = le32_to_cpu(hdr->entry_offset);
	n_entries = le32_to_cpu(hdr->n_entries);
	if (entry_offset > fw->size ||
	    n_entries > (fw->size - entry_offset) /
			 sizeof(struct knod_blob_entry)) {
		pr_warn("knod: %s claims %u entries it does not hold\n",
			name, n_entries);
		goto out;
	}
	need = entry_offset + array_size(n_entries,
					 sizeof(struct knod_blob_entry));
	entries = (const void *)fw->data + entry_offset;
	for (i = 0; i < n_entries; i++) {
		u32 off = le32_to_cpu(entries[i].code_offset);
		u32 len = le32_to_cpu(entries[i].code_size);
		u32 patch = le32_to_cpu(entries[i].call_patch);
		u32 coff = le32_to_cpu(entries[i].callee_offset);
		u32 clen = le32_to_cpu(entries[i].callee_size);

		if (!len || len % sizeof(u32) || off < need ||
		    off > fw->size || len > fw->size - off) {
			pr_warn("knod: %s entry %u is outside its code area\n",
				name, i);
			goto out;
		}
		if ((patch && (patch % sizeof(u32) || patch < sizeof(u32) ||
			       patch > len - sizeof(u32))) ||
		    (clen && (!patch || clen % sizeof(u32) || coff < need ||
			      coff > fw->size || clen > fw->size - coff))) {
			pr_warn("knod: %s entry %u calls outside its code area\n",
				name, i);
			goto out;
		}
	}

	blob->hdr = kmemdup(fw->data, fw->size, GFP_KERNEL);
	if (!blob->hdr) {
		err = -ENOMEM;
		goto out;
	}
	blob->size = fw->size;
	blob->entries = (const void *)blob->hdr +
			le32_to_cpu(hdr->entry_offset);
	err = 0;

	pr_info("knod: %s: %u routines\n", name,
		le32_to_cpu(hdr->n_entries));
out:
	release_firmware(fw);
	return err;
}
EXPORT_SYMBOL(knod_blob_load);

void knod_blob_free(struct knod_blob *blob)
{
	kfree(blob->hdr);
	blob->hdr = NULL;
	blob->entries = NULL;
	blob->size = 0;
}
EXPORT_SYMBOL(knod_blob_free);

const u32 *knod_blob_find_call(const struct knod_blob *blob, u32 kind,
			       u32 key_chunks, u32 *size,
			       struct knod_blob_callee *callee)
{
	const struct knod_blob_entry *e;
	u32 i, off, len;

	if (!blob->hdr)
		return NULL;

	for (i = 0; i < le32_to_cpu(blob->hdr->n_entries); i++) {
		e = &blob->entries[i];
		if (le32_to_cpu(e->kind) != kind ||
		    le32_to_cpu(e->key_chunks) != key_chunks)
			continue;

		off = le32_to_cpu(e->code_offset);
		len = le32_to_cpu(e->code_size);
		if (len % 4 || off + len > blob->size || off + len < off) {
			pr_warn("knod: blob entry %u points outside itself\n",
				i);
			return NULL;
		}
		if (size)
			*size = len;
		if (callee) {
			callee->size = le32_to_cpu(e->callee_size);
			callee->patch = le32_to_cpu(e->call_patch);
			callee->code = callee->size ?
				(const void *)blob->hdr +
				le32_to_cpu(e->callee_offset) : NULL;
		}
		return (const void *)blob->hdr + off;
	}

	return NULL;
}
EXPORT_SYMBOL(knod_blob_find_call);

const u32 *knod_blob_find(const struct knod_blob *blob, u32 kind,
			  u32 key_chunks, u32 *size)
{
	return knod_blob_find_call(blob, kind, key_chunks, size, NULL);
}
EXPORT_SYMBOL(knod_blob_find);

/* The core blob: the GDE engine and the program that runs when none is
 * attached.
 */
static int knod_load_core_blob(struct knod *knod)
{
	int err;

	err = knod_blob_load(knod, &knod->core_blob, "core");
	if (err)
		pr_err("knod: no core blob, cannot bring up a queue\n");
	return err;
}

static struct knod_accel_xdp_ops *registered_xdp_ops;

/* What accel_ops.xdp_ops points at while no program can be offloaded. */
static struct knod_accel_xdp_ops default_xdp_ops = {
};

static int knod_alloc_ctx_init(struct knod *knod, int id, void **doorbell,
			       struct kfd_topology_device **out_topo_dev,
			       struct kfd_process_device **out_pdd)
{
	struct kfd_topology_device *topo_dev;
	struct kfd_process_device *pdd;
	struct file *drm_file;
	size_t mem_size;
	char path[64];
	int err;

	sprintf(path, "/dev/dri/renderD%d", id);

	drm_file = filp_open(path, O_RDWR, 0);
	if (IS_ERR(drm_file))
		return PTR_ERR(drm_file);

	knod->drm_file = drm_file;

	knod->process = kfd_create_process(knod->umh_task);
	if (IS_ERR(knod->process)) {
		err = PTR_ERR(knod->process);
		goto err_filp_close;
	}
	kref_get(&knod->process->ref);

	err = knod_set_isa(knod);
	if (err < 0)
		goto err_unref_process;

	pdd = knod->process->pdds[0];

	topo_dev = kfd_topology_device_by_id(pdd->dev->id);
	if (!topo_dev) {
		pr_err("knod: can't find topo_dev for dev id %u\n",
		       pdd->dev->id);
		err = -ENODEV;
		goto err_unref_process;
	}

	/* Acquire VM directly without installing an fd into any process's
	 * fdtable.  get_file() provides the ref that pdd->drm_file will own.
	 * kfd_process_destroy_pdds will fput it during process cleanup.
	 */
	get_file(drm_file);
	mutex_lock(&knod->process->mutex);
	err = kfd_process_device_init_vm(pdd, drm_file);
	mutex_unlock(&knod->process->mutex);
	if (err) {
		fput(drm_file);
		goto err_unref_process;
	}

	/* KNOD bypasses the userspace memory-policy ioctl. Configure byte
	 * addressing before the first queue publishes this process state.
	 * GFX10 and GFX11 share the alignment field layout.
	 */
	if (KFD_GC_VERSION(pdd->dev) >= IP_VERSION(10, 1, 1) &&
	    KFD_GC_VERSION(pdd->dev) < IP_VERSION(12, 0, 0))
		pdd->qpd.sh_mem_config =
			(pdd->qpd.sh_mem_config & ~SH_MEM_CONFIG__ALIGNMENT_MODE_MASK) |
			(SH_MEM_ALIGNMENT_MODE_UNALIGNED <<
			 SH_MEM_CONFIG__ALIGNMENT_MODE__SHIFT);

	*doorbell = kfd_kernel_doorbell_mmap(pdd->dev, knod->process);
	if (!*doorbell) {
		err = -ENOMEM;
		goto err_unref_process;
	}

	knod->pool = gen_pool_create(PAGE_SHIFT,
				     dev_to_node(pdd->dev->adev->dev));
	if (!knod->pool) {
		err = -ENOMEM;
		goto err_release_doorbell;
	}

	knod->dev = pdd->dev;
	knod->reserved_addr = pdd->gpuvm_base << 2;
	knod->limit_addr = pdd->gpuvm_limit;
	mem_size = knod->limit_addr - knod->reserved_addr;

	err = gen_pool_add(knod->pool, knod->reserved_addr, mem_size,
			   dev_to_node(pdd->dev->adev->dev));
	if (err)
		goto err_gen_pool_destroy;

	knod->kernel = knod_alloc_mem(knod, PAGE_SIZE << 10,
				      KFD_IOC_ALLOC_MEM_FLAGS_VRAM |
				      KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
				      KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE);
	if (IS_ERR(knod->kernel)) {
		err = PTR_ERR(knod->kernel);
		knod->kernel = NULL;
		goto err_gen_pool_destroy;
	}
	err = knod_load_core_blob(knod);
	if (err)
		goto err_free_kernel;

	knod->mailbox = knod_alloc_mem(knod, PAGE_SIZE << 5,
				       KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE |
				       KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
				       KFD_IOC_ALLOC_MEM_FLAGS_COHERENT |
				       KFD_IOC_ALLOC_MEM_FLAGS_VRAM);
	if (IS_ERR(knod->mailbox)) {
		err = PTR_ERR(knod->mailbox);
		knod->mailbox = NULL;
		goto err_free_kernel;
	}

	*out_topo_dev = topo_dev;
	*out_pdd = pdd;
	return 0;

err_free_kernel:
	knod_free_mem(knod, knod->kernel);
	knod->kernel = NULL;
err_gen_pool_destroy:
	gen_pool_destroy(knod->pool);
	knod->pool = NULL;
err_release_doorbell:
	iounmap(*doorbell);
	*doorbell = NULL;
err_unref_process:
	kfd_unref_process(knod->process);
err_filp_close:
	fput(knod->drm_file);
	return err;
}

/* Match the KFD queue accounting used for CWSR backing.  Keep this local to
 * KNOD so the persistent-shader admission check can use the generation's
 * VGPR file size without changing generic queue policy.
 */
static u32 knod_vgpr_size_per_cu(u32 gfxv)
{
	if (gfxv == 110000 || gfxv == 110001 || gfxv == 110501 ||
	    gfxv == 120000 || gfxv == 120001)
		return 0x60000;

	return 0x40000;
}

struct knod *knod_alloc_ctx(struct knod_dev *knodev, int queue_cnt, int id,
			    int channels)
{
	/* RX pages are also written by the peer NIC and read by SDMA for
	 * PASS. Keep every GPU client uncached across page reuse; shader
	 * L0 invalidation does not invalidate lines populated by SDMA.
	 */
	int buf_flags = KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
			KFD_IOC_ALLOC_MEM_FLAGS_COHERENT |
			KFD_IOC_ALLOC_MEM_FLAGS_VRAM;
	struct kfd_topology_device *topo_dev;
	struct kfd_process_device *pdd;
	struct process_queue_node *pqn;
	struct task_struct *task;
	unsigned int sdma_cnt;
	void *ptr = NULL;
	struct knod *knod;
	struct knod_mem *buf;
	struct pid *spid;
	struct queue *q;
	int err, size;
	pid_t pid;
	int idx;

	pid = launch_and_get_pid();
	if (!pid) {
		knod_err(" failed to create UMH\n");
		return ERR_PTR(-EINVAL);
	}

	spid = find_get_pid(pid);
	if (!spid) {
		knod_err(" failed to find pid\n");
		return ERR_PTR(-ESRCH);
	}

	task = get_pid_task(spid, PIDTYPE_PID);
	put_pid(spid);
	if (!task) {
		knod_err(" no task found\n");
		return ERR_PTR(-ESRCH);
	}

	knod = kzalloc(sizeof(struct knod), GFP_KERNEL);
	if (!knod) {
		put_task_struct(task);
		return ERR_PTR(-ENOMEM);
	}

	knod->queue_cnt = queue_cnt;
	knod->sdma_cnt = queue_cnt;
	knod->channels = channels;
	knod->umh_pid = pid;
	knod->umh_task = task;
	knod->umh_mm = get_task_mm(task);
	if (!knod->umh_mm) {
		err = -ESRCH;
		goto err_free_knod;
	}
	knod->nr_aql_ring = NR_AQL_RING;
	INIT_LIST_HEAD(&knod->list);
	INIT_LIST_HEAD(&knod->active_list);
	spin_lock_init(&knod->active_lock);

	err = knod_alloc_ctx_init(knod, id, &ptr, &topo_dev, &pdd);
	if (err)
		goto err_free_knod;

	sdma_cnt = topo_dev->node_props.num_sdma_engines *
		   topo_dev->node_props.num_sdma_queues_per_engine;
	if (!sdma_cnt)
		sdma_cnt = queue_cnt;
	knod->sdma_cnt = min_t(int, queue_cnt, sdma_cnt);
	if (!knod->sdma_cnt)
		knod->sdma_cnt = 1;

	if (topo_dev->node_props.simd_per_cu)
		knod->cu_count = topo_dev->node_props.simd_count /
				 topo_dev->node_props.simd_per_cu;
	if (!knod->cu_count)
		knod->cu_count = 1;
	knod->simd_per_cu = topo_dev->node_props.simd_per_cu;
	knod->max_waves_per_simd = topo_dev->node_props.max_waves_per_simd;
	knod->vgpr_size_per_cu =
		knod_vgpr_size_per_cu(knod->gfx_target_version);
	knod->lds_size = topo_dev->node_props.lds_size_in_kb * 1024;
	if (!knod->lds_size)
		knod->lds_size = 65536;
	pr_info("knod: AQL queues=%d SDMA queues=%d channels=%d CUs=%d\n",
		queue_cnt, knod->sdma_cnt, channels, knod->cu_count);

	knod->doorbell_base = ptr;

	knod->buf = kmalloc_array(channels, sizeof(struct knod_mem *),
				  GFP_KERNEL | __GFP_ZERO);
	if (!knod->buf) {
		err = -ENOMEM;
		goto err_free_mailbox;
	}
	knod->gde_rx = kmalloc_array(channels, sizeof(struct knod_mem *),
				     GFP_KERNEL | __GFP_ZERO);
	if (!knod->gde_rx) {
		kfree(knod->buf);
		err = -ENOMEM;
		goto err_free_mailbox;
	}

	if (knod->igpu)
		size = PAGE_SIZE << MAX_PAGE_ORDER;
	else
		size = PAGE_SIZE << 14;

	for (idx = 0; idx < channels; idx++) {
		buf = __knod_alloc_mem(knod, size, buf_flags);
		if (IS_ERR(buf)) {
			err = PTR_ERR(buf);
			goto err_free_bufs;
		}
		if (__knod_export_dma_buf(knod, buf)) {
			knod_free_mem(knod, buf);
			err = -ENOMEM;
			goto err_free_bufs;
		}
		if (__knod_map_kaddr(knod, buf)) {
			knod_free_mem(knod, buf);
			err = -ENOMEM;
			goto err_free_bufs;
		}
		if (__knod_map_mem(knod, buf)) {
			knod_free_mem(knod, buf);
			err = -ENOMEM;
			goto err_free_bufs;
		}
		knod->buf[idx] = buf;

		/* A power of two: odd-sized VRAM BOs have broken mappings
		 * before (khsa 7-page).
		 */
		buf = __knod_alloc_mem(knod, roundup_pow_of_two(KNOD_GDE_RING_BYTES),
				       KFD_IOC_ALLOC_MEM_FLAGS_VRAM |
				       KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
				       KFD_IOC_ALLOC_MEM_FLAGS_COHERENT);
		if (IS_ERR(buf)) {
			err = PTR_ERR(buf);
			goto err_free_bufs;
		}
		knod->gde_rx[idx] = buf;
		if (__knod_export_dma_buf(knod, buf) ||
		    __knod_map_kaddr(knod, buf) ||
		    __knod_map_mem(knod, buf)) {
			err = -ENOMEM;
			goto err_free_bufs;
		}
		/* The NIC reads the RQ's record the moment the RQ is ready,
		 * whether or not anyone has posted to it: a stale count would
		 * send it to descriptors nobody wrote.
		 */
		memset(buf->kaddr + KNOD_GDE_DB_OFF, 0, PAGE_SIZE);
	}

	/*
	 * The GPU->host staging buffers are the NOD framework's
	 * (knod_pass_attach), allocated via accel_ops->alloc_mem.
	 */

	memset(knod->mailbox->kaddr, 0, knod->mailbox->size);

	err = kfd_event_page_set(knod->process,
				 knod->mailbox->kaddr,
				 KFD_SIGNAL_EVENT_LIMIT * 8,
				 knod->mailbox->gaddr);
	if (err < 0)
		goto err_free_bufs;

	for (idx = 0; idx < queue_cnt; idx++) {
		err = knod_alloc_one_queue(knod, idx, topo_dev, pdd, ptr);
		if (err)
			goto err_free_queues;
	}

	/* Allocate only the SDMA queues the device can actually provide. BPF
	 * XDP_TX does not use SDMA for the verdict path, while PASS/d2h maps RX
	 * queues onto the available SDMA queues modulo sdma_cnt.
	 */
	for (idx = 0; idx < knod->sdma_cnt; idx++) {
		struct amd_signal *sdma_signal;
		struct queue_properties qp;
		long *sdma_lptr;
		int sdma_flags = KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE |
				 KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
				 KFD_IOC_ALLOC_MEM_FLAGS_COHERENT |
				 KFD_IOC_ALLOC_MEM_FLAGS_GTT;

		spin_lock_init(&knod->sdma[idx].lock);
		knod->sdma[idx].sdma = knod_alloc_mem(knod, PAGE_SIZE << 7,
			KFD_IOC_ALLOC_MEM_FLAGS_GTT |
			KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
			KFD_IOC_ALLOC_MEM_FLAGS_COHERENT |
			KFD_IOC_ALLOC_MEM_FLAGS_UNCACHED |
			KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE);
		if (IS_ERR(knod->sdma[idx].sdma)) {
			err = PTR_ERR(knod->sdma[idx].sdma);
			knod->sdma[idx].sdma = NULL;
			goto err_free_sdma;
		}
		knod->sdma[idx].queue = knod_alloc_mem(knod, PAGE_SIZE,
						       sdma_flags);
		if (IS_ERR(knod->sdma[idx].queue)) {
			err = PTR_ERR(knod->sdma[idx].queue);
			knod->sdma[idx].queue = NULL;
			goto err_free_sdma;
		}
		knod->sdma[idx].queue_signal = knod_alloc_mem(knod,
			PAGE_SIZE << 5,
			KFD_IOC_ALLOC_MEM_FLAGS_GTT |
			KFD_IOC_ALLOC_MEM_FLAGS_COHERENT |
			KFD_IOC_ALLOC_MEM_FLAGS_EXECUTABLE |
			KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE);
		if (IS_ERR(knod->sdma[idx].queue_signal)) {
			err = PTR_ERR(knod->sdma[idx].queue_signal);
			knod->sdma[idx].queue_signal = NULL;
			goto err_free_sdma;
		}
		knod->sdma[idx].idx = 0;

		err = knod_create_event(knod->process, KFD_IOC_EVENT_SIGNAL,
					true, 1, &knod->sdma_event[idx]);
		if (err) {
			knod_err(" failed to create SDMA event[%d] err=%d\n",
				 idx, err);
			goto err_free_sdma;
		}

		memset(&qp, 0, sizeof(qp));
		qp.type = KFD_QUEUE_TYPE_SDMA;
		qp.format = KFD_QUEUE_FORMAT_PM4;
		qp.queue_percent = 100;
		qp.priority = 15;
		qp.queue_address = (u64)knod->sdma[idx].sdma->gaddr;
		qp.queue_size = knod->sdma[idx].sdma->size;
		qp.write_ptr = (void __user *)
			((u64)knod->sdma[idx].queue->gaddr + 0x08);
		qp.read_ptr = (void __user *)
			((u64)knod->sdma[idx].queue->gaddr + 0x10);

		sdma_signal = (struct amd_signal *)
			knod->sdma[idx].queue_signal->kaddr;
		sdma_signal->kind = AMD_SIGNAL_KIND_USER;
		sdma_signal->event_id = knod->sdma_event[idx].id;
		sdma_signal->queue_ptr = 0;
		sdma_signal->event_mailbox_ptr = knod->mailbox->gaddr +
			(knod->sdma_event[idx].slot * 8);
		/* SDMA fence writes u32 to low 32 bits of value.
		 * Init to 0 (not -1 like AQL) so comparison works.
		 * value is in union with hardware_doorbell_ptr - set last.
		 */
		sdma_signal->value = 0;
		sdma_lptr = knod->mailbox->kaddr + (idx * 8);
		sdma_lptr[knod->sdma_event[idx].slot] = 0;

		err = knod_create_queue(knod->process, &qp, pdd->user_gpu_id,
					&knod->sdma_queue_id[idx],
					&knod->sdma_doorbell_offset[idx]);
		if (err) {
			knod_err(" failed to create SDMA queue[%d] err=%d\n",
				 idx, err);
			goto err_free_sdma;
		}
		knod->sdma_queue_created[idx] = true;

		knod_init_queue(knod, knod->sdma_queue_id[idx], idx,
				KFD_IOC_QUEUE_TYPE_SDMA);
		knod->sdma[idx].doorbell =
			(u64 *)((u8 *)ptr +
				(u32)knod->sdma_doorbell_offset[idx]);
		knod_dbg(" SDMA queue[%d] created: id=%d doorbell_offset=0x%x doorbell=%p\n",
			 idx, knod->sdma_queue_id[idx],
			 (u32)knod->sdma_doorbell_offset[idx],
			 knod->sdma[idx].doorbell);
	}

	list_for_each_entry(pqn, &knod->process->pqm.queues,
			    process_queue_list) {
		if (!pqn->q)
			continue;
		q = pqn->q;
		for (idx = 0; idx < queue_cnt; idx++) {
			if (q->properties.queue_id == idx) {
				knod->kaql[idx].doorbell =
					(u64 *)((u8 *)ptr +
					(u32)knod->aql_doorbell_offset[idx]);
				q->properties.doorbell_ptr =
					knod->kaql[idx].doorbell;
				knod_dbg(" doorbell: idx=%d qid=%d door_off=0x%x doorbell=%p\n",
					 idx, q->properties.queue_id,
					 (u32)knod->aql_doorbell_offset[idx],
					 knod->kaql[idx].doorbell);
			}
		}
	}

	list_add_tail(&knod->list, &ctx_list);

	knod_ctx_debugfs_init(knod, adev_to_drm(pdd->dev->adev)->render, knodev);

	return knod;

err_free_sdma:
	{
		int j;

		for (j = idx; j >= 0; j--) {
			if (knod->sdma_queue_created[j]) {
				knod_destroy_queue(knod->process,
						   knod->sdma_queue_id[j]);
				knod->sdma_queue_created[j] = false;
			}
			if (knod->sdma_event[j].id) {
				knod_destroy_event(knod->process,
						   knod->sdma_event[j].id);
				knod->sdma_event[j].id = 0;
			}
			knod_free_mem(knod, knod->sdma[j].sdma);
			knod_free_mem(knod, knod->sdma[j].queue);
			knod_free_mem(knod, knod->sdma[j].queue_signal);
		}
	}
	idx = queue_cnt;
err_free_queues:
	while (idx-- > 0)
		knod_destroy_one_queue(knod, idx);
err_free_bufs:
	for (idx = 0; idx < channels; idx++) {
		knod_free_mem(knod, knod->gde_rx[idx]);
		knod_free_mem(knod, knod->buf[idx]);
	}
	kfree(knod->gde_rx);
	kfree(knod->buf);
err_free_mailbox:
	knod_free_mem(knod, knod->mailbox);
	knod_free_mem(knod, knod->kernel);
	gen_pool_destroy(knod->pool);
	iounmap(ptr);
	kfd_unref_process(knod->process);
	fput(knod->drm_file);
err_free_knod:
	put_task_struct(knod->umh_task);
	stop_umh(knod->umh_pid);
	if (knod->umh_mm)
		mmput(knod->umh_mm);
	kfree(knod);
	return ERR_PTR(err);
}
EXPORT_SYMBOL(knod_alloc_ctx);

void knod_release_ctx(struct knod *knod)
{
	int idx;

	list_del(&knod->list);

	knod_ctx_debugfs_exit(knod);
	knod_blob_free(&knod->core_blob);

	/* Release SDMA queues - destroy queue/event BEFORE freeing BOs.
	 * Same ordering as knod_destroy_one_queue() for AQL: the queue
	 * holds references to BO VAs, so freeing BOs first causes the
	 * queue destroy to fail and leaves internal BOs in kfd_bo_list.
	 */
	for (idx = 0; idx < knod->sdma_cnt; idx++) {
		knod_destroy_queue(knod->process, knod->sdma_queue_id[idx]);
		knod_destroy_event(knod->process, knod->sdma_event[idx].id);
		knod_free_mem(knod, knod->sdma[idx].sdma);
		knod_free_mem(knod, knod->sdma[idx].queue);
		knod_free_mem(knod, knod->sdma[idx].queue_signal);
	}

	for (idx = 0; idx < knod->queue_cnt; idx++)
		knod_destroy_one_queue(knod, idx);

	for (idx = 0; idx < knod->channels; idx++) {
		knod_free_mem(knod, knod->gde_rx[idx]);
		knod_free_mem(knod, knod->buf[idx]);
	}
	kfree(knod->gde_rx);
	kfree(knod->buf);

	knod_free_mem(knod, knod->mailbox);
	knod_free_mem(knod, knod->kernel);
	gen_pool_destroy(knod->pool);
	iounmap(knod->doorbell_base);

	/* Tear down the KFD process.  It holds 3 refs:
	 *   ref 1: "open" ref from kfd_create_process (normally dropped
	 *           by kfd_release when /dev/kfd is closed - KNOD never
	 *           opens /dev/kfd so we must drop this ourselves)
	 *   ref 2: KNOD's explicit kref_get in knod_alloc_ctx
	 *   ref 3: mmu_notifier alloc_notifier ref (dropped by
	 *           free_notifier callback via SRCU after mmu_notifier_put)
	 *
	 * kfd_process_notifier_release_internal removes from hash,
	 * destroys queues, and calls mmu_notifier_put which schedules
	 * the SRCU callback to drop ref 3.  We drop refs 1 and 2 here.
	 * After SRCU fires, ref reaches 0 -> kfd_process_wq_release
	 * runs (sysfs removal, BO/PDD/doorbell/event cleanup, kfree).
	 *
	 * kfd_process_destroy_pdds fput's pdd->drm_file (the get_file
	 * ref from init_vm), bringing the DRM file ref from 2->1.
	 * The file/VM stays alive until we fput the filp_open ref below.
	 */
	kfd_process_notifier_release_internal(knod->process);
	kfd_unref_process(knod->process);
	kfd_unref_process(knod->process);
	/* The notifier released and put: the mm may go, and its exit finds
	 * nothing of ours to release again.
	 */
	mmput(knod->umh_mm);
	knod->umh_mm = NULL;
	mmu_notifier_synchronize();
	kfd_process_flush_wq();

	/* Drop the filp_open ref (file ref 1->0).  kfd_process_destroy_pdds
	 * already fput'd the get_file ref during wq_release above.
	 */
	fput(knod->drm_file);
	flush_delayed_fput();

	stop_umh(knod->umh_pid);
	put_task_struct(knod->umh_task);
	kfree(knod);
}
EXPORT_SYMBOL(knod_release_ctx);

/* ---- what the accel runs ---- */

/*
 * knod_bpf's state on an attached accel, while the module is loaded: the
 * offload device programs bind to on the knod link, whose installs go
 * into the engine.  Under rtnl.
 */
static void knod_bpf_off(struct knod *knod)
{
	struct knod_dev *knodev = knod->knodev;

	if (!knod->bpf_on)
		return;
	/*
	 * Unregister the offload dev first - this force-frees any user XDP
	 * progs/maps still bound, and the map-free ndo routes back through
	 * accel_ops.xdp_ops->xdp_install, so xdp_ops must still point at the
	 * BPF ops (and priv be alive) here.  Then wait out the readers of
	 * xdp_ops.
	 */
	if (registered_xdp_ops->xdp_offload_uninit)
		registered_xdp_ops->xdp_offload_uninit(knodev);
	WRITE_ONCE(accel_ops.xdp_ops, &default_xdp_ops);
	synchronize_net();
	if (registered_xdp_ops->deactivate)
		registered_xdp_ops->deactivate(knodev);
	knod->bpf_on = false;
}

static int knod_bpf_on(struct knod *knod)
{
	struct knod_dev *knodev = knod->knodev;
	int err;

	if (knod->bpf_on || !registered_xdp_ops)
		return 0;
	if (!knod->gde)
		return -ENODEV;
	if (registered_xdp_ops->activate) {
		err = registered_xdp_ops->activate(knodev);
		if (err)
			return err;
	}

	/*
	 * Publish xdp_ops, then register the offload dev so user XDP
	 * progs/maps can bind (their install/free route through
	 * accel_ops.xdp_ops->xdp_install).
	 */
	WRITE_ONCE(accel_ops.xdp_ops, registered_xdp_ops);
	if (registered_xdp_ops->xdp_offload_init) {
		err = registered_xdp_ops->xdp_offload_init(knodev);
		if (err) {
			WRITE_ONCE(accel_ops.xdp_ops, &default_xdp_ops);
			synchronize_net();
			if (registered_xdp_ops->deactivate)
				registered_xdp_ops->deactivate(knodev);
			return err;
		}
	}
	knod->bpf_on = true;
	return 0;
}

/*
 * The knod link's esp-hw-offload: IPsec's claim behind whatever program
 * runs, with the crypto pool for it, or out again with no SA left.  Under
 * rtnl.
 */
static int knod_accel_ipsec_set(struct knod_dev *knodev, bool on)
{
	struct knod *knod = READ_ONCE(knodev->priv);
	int err;

	if (!knod)
		return -ENODEV;
	if (on == !!knod->ipsec)
		return 0;
	if (!on) {
		if (knod_ipsec_busy(knod))
			return -EBUSY;
		knod_ipsec_deactivate(knod);
		WRITE_ONCE(knodev->ipsec_ops, NULL);
		return 0;
	}
	if (!IS_ENABLED(CONFIG_XFRM_OFFLOAD))
		return -EOPNOTSUPP;
	WRITE_ONCE(knodev->ipsec_ops, &knod_ipsec_accel_ops);
	err = knod_ipsec_activate(knod);
	if (err)
		WRITE_ONCE(knodev->ipsec_ops, NULL);
	return err;
}

/*
 * Who holds a GPU, by its render node's minor (renderD128 is 128): a
 * standalone user (knod_crypto) alone, or NIC attaches - never both, since
 * each would run its own shaders and queues on it.
 */
static DEFINE_MUTEX(knod_owner_lock);
static DECLARE_BITMAP(knod_standalone_held, KNOD_MAX_GPUS);
static unsigned int knod_attached_cnt[KNOD_MAX_GPUS];

static int knod_owner_take(int render_idx, bool standalone)
{
	int err = 0;

	if (render_idx < 0 || render_idx >= KNOD_MAX_GPUS)
		return -EINVAL;
	mutex_lock(&knod_owner_lock);
	if (test_bit(render_idx, knod_standalone_held) ||
	    (standalone && knod_attached_cnt[render_idx]))
		err = -EBUSY;
	else if (standalone)
		set_bit(render_idx, knod_standalone_held);
	else
		knod_attached_cnt[render_idx]++;
	mutex_unlock(&knod_owner_lock);
	return err;
}

static void knod_owner_drop(int render_idx, bool standalone)
{
	mutex_lock(&knod_owner_lock);
	if (standalone)
		clear_bit(render_idx, knod_standalone_held);
	else
		knod_attached_cnt[render_idx]--;
	mutex_unlock(&knod_owner_lock);
}

/*
 * The CUs of each GPU its NICs have taken, by the bit of KFD's CU mask: a
 * bit is a CU, spread over the shader engines by KFD as the bits go up, and
 * with WGPs two of them at once.  Under knod_owner_lock.
 */
#define KNOD_MAX_CUS	512
static unsigned long *knod_cus_held[KNOD_MAX_GPUS];
/* The GPU's CUs, and how many a bit of the mask takes at once: known once a
 * link has taken some.
 */
static u32 knod_cus_total[KNOD_MAX_GPUS], knod_cus_step[KNOD_MAX_GPUS];

/* How many of @total CUs, @held taken, @want comes to; for none, the rest,
 * or half of the rest for the first end of a pair.  Under knod_owner_lock.
 */
static int knod_cus_want(const unsigned long *held, u32 total, u32 step,
			 u32 want, bool half, u32 *n)
{
	u32 avail = total - bitmap_weight(held, total);

	if (!want)
		want = half ? rounddown(avail / 2, step) : avail;
	want = round_up(want, step);
	if (!want) {
		pr_err("knod: none of the GPU's %u CUs left, the other links have them\n",
		       total);
		return -ENOSPC;
	}
	if (want > avail) {
		pr_err("knod: %u CUs asked for, %u of the GPU's %u free\n",
		       want, avail, total);
		return -ENOSPC;
	}
	*n = want;
	return 0;
}

/*
 * Whether a link on GPU @render_idx can have its CUs, before any of it is
 * made: a context made and gone again at once leaves the GPU's other
 * contexts' dispatches unrun.  Unknown before a first link, which has the
 * GPU to itself.
 */
static int knod_cus_check(int render_idx, u32 want, bool half)
{
	int err = 0;
	u32 n;

	mutex_lock(&knod_owner_lock);
	if (knod_cus_held[render_idx] && knod_cus_total[render_idx])
		err = knod_cus_want(knod_cus_held[render_idx],
				    knod_cus_total[render_idx],
				    knod_cus_step[render_idx], want, half, &n);
	mutex_unlock(&knod_owner_lock);
	return err;
}

/* @want of the GPU's CUs for @knod, as knod_cus_want() counts them. */
static int knod_cus_take(struct knod *knod, u32 want, bool half)
{
	struct kfd_node *node = knod->process->pdds[0]->dev;
	u32 step = KFD_GC_VERSION(node) >= IP_VERSION(10, 0, 0) ? 2 : 1;
	u32 total, i, n = 0;
	unsigned long *held;
	int err = 0;

	total = min_t(u32, node->adev->gfx.cu_info.number /
			   node->kfd->num_nodes, KNOD_MAX_CUS);
	knod->cu_mask = bitmap_zalloc(total, GFP_KERNEL);
	if (!knod->cu_mask)
		return -ENOMEM;
	mutex_lock(&knod_owner_lock);
	held = knod_cus_held[knod->render_idx];
	if (!held) {
		held = bitmap_zalloc(KNOD_MAX_CUS, GFP_KERNEL);
		if (!held) {
			err = -ENOMEM;
			goto out;
		}
		knod_cus_held[knod->render_idx] = held;
	}
	knod_cus_total[knod->render_idx] = total;
	knod_cus_step[knod->render_idx] = step;
	err = knod_cus_want(held, total, step, want, half, &want);
	if (err)
		goto out;
	for (i = 0; i + step <= total && n < want; i += step) {
		if (test_bit(i, held) || test_bit(i + step - 1, held))
			continue;
		bitmap_set(knod->cu_mask, i, step);
		n += step;
	}
	bitmap_or(held, held, knod->cu_mask, total);
	knod->cus = n;
	knod->cu_total = total;
	/* What the engine and the crypto pool are sized for. */
	knod->cu_count = n;
out:
	mutex_unlock(&knod_owner_lock);
	if (err) {
		bitmap_free(knod->cu_mask);
		knod->cu_mask = NULL;
	}
	return err;
}

static void knod_cus_drop(struct knod *knod)
{
	if (!knod->cu_mask)
		return;
	mutex_lock(&knod_owner_lock);
	bitmap_andnot(knod_cus_held[knod->render_idx],
		      knod_cus_held[knod->render_idx], knod->cu_mask,
		      knod->cu_total);
	mutex_unlock(&knod_owner_lock);
	bitmap_free(knod->cu_mask);
	knod->cu_mask = NULL;
	knod->cus = 0;
}

/* Every queue of @knod's onto its CUs; with all of the GPU's, as they are. */
static int knod_cus_apply(struct knod *knod)
{
	struct kfd_process *p = knod->process;
	struct mqd_update_info minfo = {};
	int i, err = 0;

	if (knod->cus == knod->cu_total)
		return 0;
	minfo.cu_mask.count = knod->cu_total;
	minfo.cu_mask.ptr = kcalloc(BITS_TO_U32(knod->cu_total), sizeof(u32),
				    GFP_KERNEL);
	if (!minfo.cu_mask.ptr)
		return -ENOMEM;
	bitmap_to_arr32(minfo.cu_mask.ptr, knod->cu_mask, knod->cu_total);
	mutex_lock(&p->mutex);
	for (i = 0; i < knod->queue_cnt && !err; i++)
		if (knod->aql_queue_created[i])
			err = pqm_update_mqd(&p->pqm, knod->aql_queue_id[i],
					     &minfo);
	mutex_unlock(&p->mutex);
	kfree(minfo.cu_mask.ptr);
	return err;
}

/*
 * A knod context on the GPU of render node @render_idx (128 for
 * /dev/dri/renderD128) with no NIC: its process, @queue_cnt AQL
 * queues, memory and core blob, for a user of the GPU alone.  No NIC can be
 * attached to the GPU while it is held.
 */
struct knod *knod_standalone_get(int render_idx, int queue_cnt)
{
	struct amdgpu_device *adev;
	struct knod *knod;
	int err;

	err = knod_owner_take(render_idx, true);
	if (err)
		return ERR_PTR(err);
	knod = knod_alloc_ctx(NULL, clamp(queue_cnt, 1, KNOD_MAX_QUEUE_CNT),
			      render_idx, 0);
	if (IS_ERR(knod)) {
		err = PTR_ERR(knod);
		goto err_owner;
	}
	knod->render_idx = render_idx;
	adev = knod->process->pdds[0]->dev->adev;
	err = knod_agp_check(adev);
	if (err)
		goto err_ctx;
	err = pm_runtime_resume_and_get(adev_to_drm(adev)->dev);
	if (err)
		goto err_ctx;
	amdgpu_gfx_off_ctrl_immediate(adev, false);
	return knod;

err_ctx:
	knod_release_ctx(knod);
err_owner:
	knod_owner_drop(render_idx, true);
	return ERR_PTR(err);
}
EXPORT_SYMBOL_GPL(knod_standalone_get);

void knod_standalone_put(struct knod *knod)
{
	struct amdgpu_device *adev = knod->process->pdds[0]->dev->adev;
	int render_idx = knod->render_idx;

	knod_release_ctx(knod);
	amdgpu_gfx_off_ctrl(adev, true);
	pm_runtime_put_autosuspend(adev_to_drm(adev)->dev);
	knod_owner_drop(render_idx, true);
}
EXPORT_SYMBOL_GPL(knod_standalone_put);

static int knod_attach(struct knod_dev *knodev)
{
	struct knod_accel *accel = knodev->accel;
	int render_idx = accel->id;
	struct net_device *netdev = knodev->netdev;
	struct amdgpu_device *adev;
	struct knod *knod;
	int q_cnt, err;

	err = knod_owner_take(render_idx, false);
	if (err) {
		pr_err("knod: GPU %d is held by a standalone user\n",
		       render_idx);
		return err;
	}
	err = knod_cus_check(render_idx, knodev->cus, knodev->pair);
	if (err) {
		knod_owner_drop(render_idx, false);
		return err;
	}
	/* Two at least: the GDE dispatch's, and the crypto pool's. */
	q_cnt = clamp(READ_ONCE(knod_requested_queue_cnt), 2, KNOD_MAX_QUEUE_CNT);
	knod = knod_alloc_ctx(knodev, q_cnt, render_idx,
			      min(netdev->num_rx_queues, KNOD_SPSC_MAX));
	if (IS_ERR(knod)) {
		pr_err("knod: Failed to allocate context\n");
		knod_owner_drop(render_idx, false);
		return -EINVAL;
	}
	knod->render_idx = render_idx;

	/* The link's share of the GPU's CUs, or what the other links left. */
	err = knod_cus_take(knod, knodev->cus, knodev->pair);
	if (!err) {
		err = knod_cus_apply(knod);
		if (err) {
			pr_err("knod: queues not put on their CUs: %d\n", err);
			knod_cus_drop(knod);
		}
	}
	if (err) {
		knod_release_ctx(knod);
		knod_owner_drop(render_idx, false);
		return err;
	}
	knodev->cus = knod->cus;

	/* Awake while attached: a dma-buf attached to a suspended GPU gets no
	 * P2P, and its buffer is pinned in GTT.
	 */
	adev = knod->process->pdds[0]->dev->adev;
	err = knod_agp_check(adev);
	if (err) {
		knod_cus_drop(knod);
		knod_release_ctx(knod);
		knod_owner_drop(render_idx, false);
		return err;
	}
	err = pm_runtime_resume_and_get(adev_to_drm(adev)->dev);
	if (err) {
		pr_err("knod: GPU did not resume: %d\n", err);
		knod_cus_drop(knod);
		knod_release_ctx(knod);
		knod_owner_drop(render_idx, false);
		return err;
	}

	knodev->priv = knod;
	knod->accel = accel;
	knod->knodev = knodev;

	/* On RDNA2 the first AQL dispatch after boot hangs when SMU's GFXOFF
	 * exit races the doorbell: the completion signal is never decremented.
	 */
	amdgpu_gfx_off_ctrl_immediate(adev, false);

	/*
	 * The engine is activated once the rest of the attach is done
	 * (->attached), knod_bpf's state with it, and started by the NIC
	 * driver bringing the interface up (knod_dev_start -> ->dev_start).
	 */
	/*
	 * Permanent per-attach state of knod_bpf's, which outlives BPF going
	 * off and on with the engine.
	 */
	if (registered_xdp_ops && registered_xdp_ops->init)
		registered_xdp_ops->init(knodev);
	return 0;
}

/* The RX buffers are bound and mapped: the engine can take the rings. */
static void knod_accel_attached(struct knod_dev *knodev)
{
	struct knod *knod = knodev->priv;
	int err;

	err = knod_gde_activate(knod);
	if (err) {
		pr_warn("knod: %s: no engine to run the NIC's rings: %d\n",
			netdev_name(knodev->netdev), err);
		return;
	}
	err = knod_bpf_on(knod);
	if (err)
		pr_warn("knod: %s: no XDP offload: %d\n",
			netdev_name(knodev->netdev), err);
}

static void knod_pre_detach(struct knod_dev *knodev)
{
	struct knod *knod = knodev->priv;

	/*
	 * Detach requires the interface down, so the engine is already
	 * stopped; free IPsec's and knod_bpf's resources and the engine's,
	 * then tear down the permanent per-attach state.
	 */
	if (knod->ipsec) {
		knod_ipsec_deactivate(knod);
		WRITE_ONCE(knodev->ipsec_ops, NULL);
	}
	knod_bpf_off(knod);
	knod_gde_deactivate(knod);

	if (registered_xdp_ops && registered_xdp_ops->exit)
		registered_xdp_ops->exit(knodev);
}

static void knod_dev_start_worker(struct knod_dev *knodev)
{
	struct knod *knod = knodev->priv;

	/* Interface up: the engine onto the rings the NIC just built. */
	if (knod && knod->gde)
		knod_gde_run(knod, true);
}

static void knod_dev_stop_worker(struct knod_dev *knodev)
{
	struct knod *knod = knodev->priv;

	/* Interface down: the shader leaves the rings where they stand. */
	if (knod && knod->gde)
		knod_gde_run(knod, false);
}

static void knod_detach(struct knod_dev *knodev)
{
	struct knod *knod = knodev->priv;
	struct amdgpu_device *adev = knod->process->pdds[0]->dev->adev;
	int render_idx = knod->render_idx;

	knod_cus_drop(knod);
	knod_release_ctx(knod);
	WRITE_ONCE(knodev->priv, NULL);

	amdgpu_gfx_off_ctrl(adev, true);
	pm_runtime_put_autosuspend(adev_to_drm(adev)->dev);
	knod_owner_drop(render_idx, false);
}

/* The framework's GPU->host delivery pages: the host reads them. */
static void *knod_accel_alloc_mem(struct knod_dev *knodev, size_t size,
				  u64 *gaddr, void **priv)
{
	struct knod *knod = knodev->priv;
	struct knod_mem *mem;

	mem = knod_alloc_mem(knod, size, KFD_IOC_ALLOC_MEM_FLAGS_GTT |
				     KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
				     KFD_IOC_ALLOC_MEM_FLAGS_COHERENT);
	if (IS_ERR(mem))
		return NULL;

	*gaddr = mem->gaddr;
	*priv = mem;
	return mem->kaddr;
}

static void knod_accel_free_mem(struct knod_dev *knodev, void *priv)
{
	struct knod *knod = knodev->priv;
	struct knod_mem *mem = priv;

	knod_free_mem(knod, mem);
}

static int knod_accel_mp_map(struct knod_dev *knodev)
{
	struct knod *knod = knodev->priv;
	int i;

	if (!knod)
		return -ENODEV;

	for (i = 0; i < knod->channels; i++)
		if (__knod_map_mem(knod, knod->buf[i]))
			knod_err(" mp_map failed ch %d\n", i);

	return 0;
}

/* No NIC: a frame a pair's other end sent, into @knodev's engine. */
static bool knod_accel_pair_xmit(struct knod_dev *knodev, struct sk_buff *skb)
{
	struct knod *knod = READ_ONCE(knodev->priv);

	return knod && knod_gde_pair_xmit(knod, skb);
}

static struct knod_accel_ops accel_ops = {
	.attach = knod_attach,
	.pre_detach = knod_pre_detach,
	.detach = knod_detach,
	.dev_start = knod_dev_start_worker,
	.dev_stop = knod_dev_stop_worker,
	.alloc_mem = knod_accel_alloc_mem,
	.free_mem = knod_accel_free_mem,
	.mp_map = knod_accel_mp_map,
	.attached = knod_accel_attached,
	.xdp_ops = &default_xdp_ops,
	.ipsec_set = knod_accel_ipsec_set,
	.pair_xmit = knod_accel_pair_xmit,
};

/* Whether @knodev is a NIC on one of this driver's GPUs, its context made.
 * Its list is walked under knod_dev_lock().
 */
static bool knod_dev_ours(struct knod_dev *knodev)
{
	return knodev->accel_ops == &accel_ops && READ_ONCE(knodev->priv);
}

/* knod_bpf's state on or off on every attached NIC. */
static void knod_bpf_all(bool on)
{
	struct knod_dev *knodev;
	int err;

	for_each_xdev(knodev) {
		if (!knod_dev_ours(knodev))
			continue;
		if (!on) {
			knod_bpf_off(knodev->priv);
			continue;
		}
		err = knod_bpf_on(knodev->priv);
		if (err)
			pr_warn("knod: %s: no XDP offload: %d\n",
				netdev_name(knodev->netdev), err);
	}
}

void knod_accel_xdp_register(struct knod_accel_xdp_ops *xdp_ops)
{
	struct knod_dev *knodev;

	/*
	 * Module load sets up the permanent per-attach state on NICs
	 * already attached, and turns BPF on there as attach does.  Under
	 * rtnl, as attach is.
	 */
	ASSERT_RTNL();
	WRITE_ONCE(registered_xdp_ops, xdp_ops);
	for_each_xdev(knodev)
		if (knod_dev_ours(knodev) && xdp_ops->init)
			xdp_ops->init(knodev);
	knod_bpf_all(true);
}
EXPORT_SYMBOL(knod_accel_xdp_register);

void knod_accel_xdp_unregister(void)
{
	struct knod_dev *knodev;

	/* Leave BPF, then drop the permanent state.  Under rtnl. */
	ASSERT_RTNL();
	knod_bpf_all(false);
	for_each_xdev(knodev)
		if (knod_dev_ours(knodev) && registered_xdp_ops &&
		    registered_xdp_ops->exit)
			registered_xdp_ops->exit(knodev);
	WRITE_ONCE(registered_xdp_ops, NULL);
}
EXPORT_SYMBOL(knod_accel_xdp_unregister);

/*
 * Accel modules call this from their module_init before NOD attach to
 * request the minimum AQL/SDMA queue pair count their dispatcher
 * infrastructure needs. The value is a high-water mark: multiple
 * callers raise it but never lower it, so whichever module needs the
 * most queues wins.
 *
 * Must be called before knod_attach() runs - i.e. before any
 * `echo X,0 > /sys/kernel/debug/knod_dev/attach` - otherwise
 * the already-created knod context keeps its old queue_cnt and the
 * caller must unbind/rebind to pick up the new value.
 *
 * Clamped to [1, KNOD_MAX_QUEUE_CNT]. Values outside that range are ignored
 * (the internal cap can grow later without ABI break).
 */
void knod_request_queue_cnt(int n)
{
	int cur;

	if (n < 1 || n > KNOD_MAX_QUEUE_CNT)
		return;

	do {
		cur = READ_ONCE(knod_requested_queue_cnt);
		if (n <= cur)
			return;
	} while (cmpxchg(&knod_requested_queue_cnt, cur, n) != cur);
}
EXPORT_SYMBOL(knod_request_queue_cnt);

int knod_init(struct amdgpu_device *adev)
{
	int id = adev_to_drm(adev)->render->index;
	struct knod_accel *accel;

	if (id < 0 || id >= KNOD_MAX_GPUS || accels[id])
		return 0;
	accel = kzalloc_obj(struct knod_accel, GFP_KERNEL);
	if (!accel) {
		pr_err("knod: no accel for GPU %d\n", id);
		return 0;
	}
	INIT_LIST_HEAD(&accel->list);
	accel->type = KNOD_TYPE_GPU;
	accel->accel_ops = &accel_ops;
	accel->owner = THIS_MODULE;
	accel->id = id;
	snprintf(accel->name, sizeof(accel->name), "amdgpu-%d", id);
	knod_accel_register(accel);
	accels[id] = accel;
	return 0;
}

static void knod_accel_drop(int id)
{
	if (!accels[id])
		return;
	knod_accel_unregister(accels[id]);
	kfree(accels[id]);
	accels[id] = NULL;
}

void knod_fini(struct amdgpu_device *adev)
{
	int id = adev_to_drm(adev)->render->index;

	if (id >= 0 && id < KNOD_MAX_GPUS)
		knod_accel_drop(id);
}

void knod_exit(void)
{
	struct knod *knod, *tmp;
	int i;

	for (i = 0; i < KNOD_MAX_GPUS; i++)
		knod_accel_drop(i);

	list_for_each_entry_safe(knod, tmp, &ctx_list, list) {
		knod_release_ctx(knod);
	}
}
