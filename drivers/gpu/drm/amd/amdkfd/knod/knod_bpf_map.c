// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 */

/*
 * Offloaded maps: their GPU memory, the host's operations on them,
 * snapshots for reads, and the worker's maintenance.
 */

#include <linux/cpumask.h>
#include <linux/types.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/sched.h>
#include <linux/workqueue.h>
#include <linux/file.h>
#include <linux/jhash.h>
#include <drm/ttm/ttm_tt.h>
#include <net/page_pool/helpers.h>
#include "kfd_priv.h"
#include "kfd_hsa.h"
#include "knod_bpf.h"
#include "kfd_migrate.h"
#include "kfd_events.h"
#include "kfd_device_queue_manager.h"
#include <linux/firmware.h>
#include <net/knod.h>
#include <net/netdev_rx_queue.h>
#include "knod_bpf_internal.h"

static int knod_bpf_map_hash_init_elem(struct knod_bpf_map *knod_map,
				       struct knod_bpf_map_obj *knod_map_obj)
{
	unsigned int *queue = (unsigned int *)knod_map->queue_mem->kaddr;
	unsigned int *bucket = (unsigned int *)&knod_map_obj->bucket[0];
	void *elems = knod_map->hash_elems_mem->kaddr;
	struct knod_bpf_hash_elem_obj *e;
	int i, elem_size;

	elem_size = knod_bpf_hash_elem_size(knod_map_obj->key_size,
					    knod_map_obj->value_size,
					    knod_map_obj->meta.hmeta.n_instances);
	knod_map_obj->meta.hmeta.elem_size = elem_size;

	for (i = 0; i < knod_map_obj->meta.hmeta.n_buckets; i++)
		bucket[i] = knod_bpf_hash_end(i);

	for (i = 0; i < knod_map_obj->max_entries; i++) {
		e = elems + (i * elem_size);
		e->next = KNOD_BPF_HASH_NEXT_END;
		queue[i] = i;
	}
	knod_map_obj->meta.hmeta.cur = knod_map_obj->max_entries;

	return 0;
}

static inline unsigned char *
knod_bpf_hash_elem_kv(struct knod_bpf_hash_elem_obj *e)
{
	return (unsigned char *)e + offsetof(struct knod_bpf_hash_elem_obj, kv);
}

static inline void *
knod_bpf_array_value_ptr(struct knod_bpf_map_obj *knod_map_obj,
			 unsigned int idx)
{
	return (unsigned char *)knod_map_obj +
	       offsetof(struct knod_bpf_map_obj, bucket) +
	       (size_t)idx * knod_map_obj->value_size;
}

/* Restate the map for a prebuilt routine, which knows this layout and none of
 * the kernel's own.  Everything a routine can reach is an offset from here, so
 * a blob carries no relocations.
 */
static void knod_bpf_map_fill_desc(struct knod_bpf_map *knod_map)
{
	const struct knod_bpf_map_obj *obj = knod_map->knod_map_obj;
	struct knod_blob_map_desc *desc = knod_map->desc;
	u64 obj_gaddr = knod_map->mem->gaddr;

	memset(desc, 0, sizeof(*desc));
	desc->key_size = obj->key_size;
	desc->value_size = obj->value_size;
	desc->max_entries = obj->max_entries;
	desc->bucket_gaddr = obj_gaddr +
			     offsetof(struct knod_bpf_map_obj, bucket);
	/* Where the values are, whatever kind of map this is.  An array keeps
	 * them in the map object itself and a hash in a BO of its own, and a
	 * routine is told the base rather than the difference.
	 */
	desc->elems_gaddr = desc->bucket_gaddr;

	if (knod_bpf_map_type_hash(obj->map_type)) {
		desc->elem_size = obj->meta.hmeta.elem_size;
		desc->elems_gaddr = (u64)obj->meta.hmeta.elems;
		desc->queue_gaddr = (u64)obj->meta.hmeta.q;
		desc->gc_list_gaddr = (u64)obj->meta.hmeta.gc_list;
		desc->gc_count_gaddr = obj_gaddr +
			offsetof(struct knod_bpf_map_obj, meta.hmeta.gc_count);
		desc->free_cur_gaddr = obj_gaddr +
			offsetof(struct knod_bpf_map_obj, meta.hmeta.cur);
		desc->n_buckets = obj->meta.hmeta.n_buckets;
		/* The locks follow the bucket heads in the same array. */
		desc->lock_offset = obj->meta.hmeta.n_buckets *
				    sizeof(unsigned int);
		desc->hashrnd = obj->meta.hmeta.hashrnd;
		/* Non-zero only for PERCPU_HASH: the per-instance value slot
		 * stride the blob adds workgroup_id_y * this to reach.
		 */
		desc->per_instance_size = obj->meta.hmeta.per_instance_size;
		desc->n_instances = obj->meta.hmeta.n_instances;
		if (knod_bpf_map_type_lru(obj->map_type)) {
			desc->flags |= KNOD_BLOB_MAP_LRU;
			desc->clock_gaddr = obj_gaddr +
				offsetof(struct knod_bpf_map_obj,
					 meta.hmeta.clock);
		}
	} else {
		desc->per_instance_size = obj->meta.ameta.per_instance_size;
	}
}

/* Where a map's BOs sit in the GPU's address space, to place a fault. */
void knod_bpf_map_log(struct knod_bpf_map *knod_map, const char *what)
{
	struct knod_mem *m[] = { knod_map->mem, knod_map->hash_elems_mem,
				 knod_map->queue_mem, knod_map->gc_mem };
	int i;

	for (i = 0; i < ARRAY_SIZE(m); i++)
		if (m[i])
			pr_debug("knod_bpf: map %p %s bo%d 0x%llx-0x%llx\n",
				knod_map, what, i, m[i]->gaddr,
				m[i]->gaddr + m[i]->size);
}

static int __knod_bpf_map_alloc(struct knod_dev *knodev,
				struct bpf_offloaded_map *offmap)
{
	struct knod_bpf_priv *priv =
		(struct knod_bpf_priv *)knodev->accel->xdp.priv;
	struct knod_mem *mem, *queue_mem, *hash_elems_mem, *gc_mem;
	int order, size, queue_size, i, value_size, nents, err;
	int n_instances = 1;
	int flags = KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
		    KFD_IOC_ALLOC_MEM_FLAGS_PUBLIC |
		    KFD_IOC_ALLOC_MEM_FLAGS_VRAM;
	struct knod_bpf_map_obj *knod_map_obj;
	struct knod *knod = priv->knod;
	struct knod_bpf_map *knod_map;
	unsigned int gc_size, desc_off;
	unsigned int *q;

	bool is_hash = knod_bpf_map_type_hash(offmap->map.map_type);
	bool is_percpu = offmap->map.map_type == BPF_MAP_TYPE_PERCPU_ARRAY ||
			 knod_bpf_map_type_percpu_hash(offmap->map.map_type);

	if (is_hash) {
		/* An index has to stay clear of a chain end's flag. */
		if (offmap->map.max_entries > KNOD_BLOB_HASH_NULLS / 2)
			return -E2BIG;
		value_size = sizeof(unsigned int);
		nents = roundup_pow_of_two(offmap->map.max_entries);
	} else {
		value_size = offmap->map.value_size;
		nents = offmap->map.max_entries;
	}

	/* A percpu map keeps one value instance per GPU workgroup so each CU
	 * updates its own copy - no cross-CU atomic contention.  Instances map
	 * 1:1 to the per-cpu buffer (workgroup_id_y indexes into it), one per
	 * queue, handed back through the per-cpu slot of the same number, so
	 * there has to be a slot for every queue.  An ordinary NIC gives out no
	 * more queues than there are cpus; some do.  For PERCPU_ARRAY the value
	 * instances live in the map-obj tail; for PERCPU_HASH they are extra
	 * value slots inside each hash element (see knod_bpf_hash_elem_size).
	 */
	if (is_percpu) {
		if (priv->nr_works > num_possible_cpus()) {
			pr_warn("knod_bpf: %d rx queues but %u cpus; a percpu map keeps one instance per queue and has nowhere to report the rest\n",
				priv->nr_works, num_possible_cpus());
			return -EOPNOTSUPP;
		}
		n_instances = num_possible_cpus();
	}

	/* Hash types put their per-instance values in the elems BO, not the
	 * map-obj tail, so n_instances multiplies elem_size (below), not this
	 * bucket-head region.
	 */
	size = sizeof(struct knod_bpf_map_obj) +
	       value_size * nents * (is_hash ? 1 : n_instances);
	if (is_hash)
		size += sizeof(unsigned int) * nents;
	desc_off = round_up(size, __alignof__(struct knod_blob_map_desc));
	size = desc_off + sizeof(struct knod_blob_map_desc);
	order = get_order(size);

	mem = knod_alloc_mem(knod, PAGE_SIZE << order, flags);
	if (IS_ERR(mem))
		return -ENOMEM;

	memset(mem->kaddr, 0, size);
	knod_map = kzalloc_obj(struct knod_bpf_map, GFP_KERNEL);
	if (!knod_map) {
		knod_free_mem(knod, mem);
		return -ENOMEM;
	}

	knod_map->mem = mem;
	knod_map->queue_mem = NULL;
	knod_map->hash_elems_mem = NULL;
	knod_map->offmap = offmap;
	knod_map->priv = priv;
	if (offmap->dev_priv)
		WARN_ON_ONCE(1);
	offmap->dev_priv = knod_map;

	knod_map->desc = mem->kaddr + desc_off;
	knod_map->desc_gaddr = mem->gaddr + desc_off;

	knod_map_obj = (struct knod_bpf_map_obj *)mem->kaddr;
	knod_map_obj->key_size = offmap->map.key_size;
	if (knod_map_obj->key_size > MAX_MAP_KEY_SIZE) {
		pr_warn("request key size is %d, but max key size is %d\n",
			knod_map_obj->key_size, MAX_MAP_KEY_SIZE);
		return -ENOMEM;
	}
	knod_map_obj->value_size = offmap->map.value_size;
	knod_map_obj->max_entries = nents;
	knod_map_obj->id = offmap->map.id;
	knod_map_obj->map_type = offmap->map.map_type;
	if (is_hash) {
		knod_map_obj->meta.hmeta.n_buckets = nents;
		if (offmap->map.map_flags & BPF_F_ZERO_SEED)
			knod_map_obj->meta.hmeta.hashrnd = 0;
		else
			knod_map_obj->meta.hmeta.hashrnd = get_random_u32();
		knod_map_obj->meta.hmeta.n_instances = n_instances;
		knod_map_obj->meta.hmeta.per_instance_size = is_percpu ?
			knod_bpf_hash_value_stride(knod_map_obj->value_size) : 0;
	} else {
		knod_map_obj->meta.ameta.per_instance_size = value_size * nents;
		knod_map_obj->meta.ameta.n_instances = n_instances;
	}
	knod_map->knod_map_obj = knod_map_obj;
	/* map->flags = ? */
	knod_jit_dbg(" map_id = %d\n", knod_map_obj->id);

	if (is_hash) {
		queue_size = sizeof(unsigned int) * nents;
		queue_size = PAGE_SIZE << get_order(queue_size);
		queue_mem = knod_alloc_mem(knod, queue_size, flags);
		if (IS_ERR(queue_mem)) {
			knod_free_mem(knod, mem);
			kfree(knod_map);
			return -ENOMEM;
		}

		memset(queue_mem->kaddr, 0, queue_mem->size);
		q = queue_mem->kaddr;
		for (i = 0; i < knod_map_obj->meta.hmeta.n_buckets; i++)
			q[i] = i;
		knod_map->queue_mem = queue_mem;
		knod_map_obj->meta.hmeta.q = (struct _queue *)queue_mem->gaddr;

		queue_size = knod_bpf_hash_elem_size(knod_map_obj->key_size,
						     knod_map_obj->value_size,
						     n_instances) *
			     knod_map_obj->max_entries;
		queue_size = PAGE_SIZE << get_order(queue_size);

		hash_elems_mem = knod_alloc_mem(knod, queue_size, flags);
		if (IS_ERR(hash_elems_mem)) {
			knod_free_mem(knod, queue_mem);
			knod_free_mem(knod, mem);
			kfree(knod_map);
			return -ENOMEM;
		}

		memset(hash_elems_mem->kaddr, 0, queue_size);
		knod_map->hash_elems_mem = hash_elems_mem;
		knod_map_obj->meta.hmeta.elems = (void *)hash_elems_mem->gaddr;
		knod_bpf_map_hash_init_elem(knod_map, knod_map_obj);

		/* GC list for GPU-side delete: elem_ids pending unlink */
		gc_size = sizeof(unsigned int) * nents;
		gc_size = PAGE_SIZE << get_order(gc_size);
		gc_mem = knod_alloc_mem(knod, gc_size, flags);
		if (IS_ERR(gc_mem)) {
			knod_free_mem(knod, hash_elems_mem);
			knod_free_mem(knod, queue_mem);
			knod_free_mem(knod, mem);
			kfree(knod_map);
			return -ENOMEM;
		}
		memset(gc_mem->kaddr, 0, gc_size);
		knod_map->gc_mem = gc_mem;
		knod_map_obj->meta.hmeta.gc_count = 0;
		knod_map_obj->meta.hmeta.gc_list = (void *)gc_mem->gaddr;
	}

	knod_bpf_map_fill_desc(knod_map);
	knod_bpf_map_log(knod_map, "alloc");

	err = __knod_map_mem(knod, mem);
	if (err) {
		pr_err("knod_bpf: failed to GPU-map map BO\n");
		goto err_map;
	}
	if (is_hash) {
		err = __knod_map_mem(knod, queue_mem);
		if (err) {
			pr_err("knod_bpf: failed to GPU-map queue BO\n");
			goto err_map;
		}
		err = __knod_map_mem(knod, hash_elems_mem);
		if (err) {
			pr_err("knod_bpf: failed to GPU-map hash_elems BO\n");
			goto err_map;
		}
		err = __knod_map_mem(knod, knod_map->gc_mem);
		if (err) {
			pr_err("knod_bpf: failed to GPU-map gc BO\n");
			goto err_map;
		}
	}
	knod_bpf_gpu_mem_fence(priv);

	mutex_lock(&knodev->lock);
	list_add(&knod_map->list, &knodev->accel->xdp.bound_maps);
	mutex_unlock(&knodev->lock);
	return 0;

err_map:
	if (is_hash) {
		knod_free_mem(knod, knod_map->gc_mem);
		knod_free_mem(knod, hash_elems_mem);
		knod_free_mem(knod, queue_mem);
	}
	knod_free_mem(knod, mem);
	kfree(knod_map);
	return err;
}

void knod_bpf_map_setup(struct bpf_prog *prog)
{
	struct knod_prog *knod_prog = prog->aux->offload->dev_priv;
	struct knod_dev *knodev = knod_prog->knodev;
	struct knod_bpf_map *knod_map;
	struct knod_bpf_map_obj *map;
	struct knod_mem *mem;

	mutex_lock(&knodev->lock);
	list_for_each_entry(knod_map, &knodev->accel->xdp.bound_maps, list) {
		mem = knod_map->mem;
		map = mem->kaddr;
		map->id = knod_map->offmap->map.id;
		map->map_type = knod_map->offmap->map.map_type;
		knod_jit_dbg(" id = %d type = %d\n", knod_map->offmap->map.id,
			knod_map->offmap->map.map_type);
	}
	mutex_unlock(&knodev->lock);
}

static struct knod_bpf_hash_elem_obj *
knod_bpf_map_hash_pop(struct knod_bpf_map *knod_map,
		      struct knod_bpf_map_obj *knod_map_obj)
{
	void *elems = knod_map->hash_elems_mem->kaddr;
	unsigned int *queue = (unsigned int *)knod_map->queue_mem->kaddr;
	struct knod_bpf_hash_elem_obj *e;
	int elem_id;

	/* The count is what is free and the queue is a stack of that many, so
	 * the element to take is the one below the top.  Signed, because the
	 * shader decrements before it knows whether there was anything left.
	 */
	if ((int)knod_map_obj->meta.hmeta.cur <= 0)
		return NULL;

	knod_map_obj->meta.hmeta.cur--;
	elem_id = queue[knod_map_obj->meta.hmeta.cur];
	knod_jit_dbg(" elem_id = 0x%x\n", elem_id);
	e = elems + (elem_id * knod_map_obj->meta.hmeta.elem_size);
	e->next = KNOD_BPF_HASH_NEXT_END;

	return e;
}

/* Copy the value(s) between a hash element and a userspace buffer.  A plain
 * HASH has one value slot after the key; a PERCPU_HASH has n_instances slots,
 * each value_stride bytes, and userspace lays its per-cpu values out with the
 * same stride.
 */
static void knod_bpf_hash_read_value(const struct knod_bpf_map_obj *o,
				     const struct knod_bpf_hash_elem_obj *e,
				     void *value)
{
	unsigned int stride = knod_bpf_hash_value_stride(o->value_size);
	unsigned int voff = knod_bpf_hash_value_off(o->key_size);
	unsigned int n = o->meta.hmeta.n_instances ? : 1;
	unsigned int i;

	for (i = 0; i < n; i++)
		memcpy((char *)value + i * stride,
		       (const char *)e + voff + i * stride, o->value_size);
}

static void knod_bpf_hash_write_value(const struct knod_bpf_map_obj *o,
				      struct knod_bpf_hash_elem_obj *e,
				      const void *value)
{
	unsigned int stride = knod_bpf_hash_value_stride(o->value_size);
	unsigned int voff = knod_bpf_hash_value_off(o->key_size);
	unsigned int n = o->meta.hmeta.n_instances ? : 1;
	unsigned int i;

	for (i = 0; i < n; i++)
		unsafe_memcpy((char *)e + voff + i * stride,
			      (const char *)value + i * stride, o->value_size,
			      "knod hash elems are variable-sized GPU map records");
}

/* A shader insert into a PERCPU_HASH writes only this instance's value slot, so
 * an element handed back to the free list has to leave with every slot zeroed;
 * otherwise the next key it holds inherits the previous key's per-cpu values in
 * the slots this queue never touches, and the summed readback is wrong.  No-op
 * for a plain hash, whose insert overwrites the one value in full.
 */
static void knod_bpf_hash_free_value(const struct knod_bpf_map_obj *o,
				     struct knod_bpf_hash_elem_obj *e)
{
	unsigned int stride = knod_bpf_hash_value_stride(o->value_size);
	unsigned int voff = knod_bpf_hash_value_off(o->key_size);
	unsigned int n = o->meta.hmeta.n_instances ? : 1;

	if (!knod_bpf_map_type_percpu_hash(o->map_type))
		return;

	memset((char *)e + voff, 0, stride * n);
	wmb();
}

/* An LRU hash with nothing free gives up an element the way the program's
 * insert would (see the blob's evict()): by the clock, passing over once what
 * was used since the hand last came by.  Back on the free queue, for the
 * insert to take.  The queues are parked, so no lock.
 */
static void knod_bpf_map_hash_evict(struct knod_bpf_map *knod_map,
				    struct knod_bpf_map_obj *knod_map_obj)
{
	unsigned int elem_size = knod_map_obj->meta.hmeta.elem_size;
	unsigned int n = knod_map_obj->max_entries, id, at, i;
	unsigned int *bucket = (unsigned int *)&knod_map_obj->bucket[0];
	unsigned int *queue = knod_map->queue_mem->kaddr;
	void *elems = knod_map->hash_elems_mem->kaddr;
	struct knod_bpf_hash_elem_obj *e, *pe;
	unsigned int *link;

	for (i = 0; i < 2 * n; i++) {
		id = knod_map_obj->meta.hmeta.clock++ & (n - 1);
		e = elems + id * elem_size;
		if (!(e->lru & KNOD_BLOB_ELEM_LIVE))
			continue;
		if (e->lru & KNOD_BLOB_ELEM_REF) {
			e->lru &= ~KNOD_BLOB_ELEM_REF;
			continue;
		}
		link = &bucket[e->lru >> KNOD_BLOB_ELEM_BUCKET_SHIFT];
		for (at = *link & KNOD_BPF_HASH_NEXT_MASK;
		     !knod_bpf_hash_is_end(at) && at != id;
		     at = *link & KNOD_BPF_HASH_NEXT_MASK) {
			pe = elems + at * elem_size;
			link = &pe->next;
		}
		if (at != id)
			continue;
		*link = (*link & KNOD_BPF_HASH_NEXT_DELETED) |
			(e->next & KNOD_BPF_HASH_NEXT_MASK);
		e->next = KNOD_BPF_HASH_NEXT_END;
		e->lru = 0;
		knod_bpf_hash_free_value(knod_map_obj, e);
		queue[knod_map_obj->meta.hmeta.cur++] = id;
		return;
	}
}

static struct knod_bpf_hash_elem_obj *
knod_bpf_map_hash_alloc_elem(struct knod_bpf_map *knod_map,
			     struct knod_bpf_map_obj *knod_map_obj,
			     void *key, void *value, unsigned int hash)
{
	struct knod_bpf_hash_elem_obj *e;

	e = knod_bpf_map_hash_pop(knod_map, knod_map_obj);
	if (!e)
		return NULL;

	unsafe_memcpy(knod_bpf_hash_elem_kv(e), key, knod_map_obj->key_size,
		      "knod hash elems are variable-sized GPU map records");
	knod_bpf_hash_write_value(knod_map_obj, e, value);
	e->next = knod_bpf_hash_end(hash);
	e->lru = KNOD_BLOB_ELEM_LIVE | hash << KNOD_BLOB_ELEM_BUCKET_SHIFT;
	/* VRAM is ioremap_wc - drain new elem's next and kv stores before
	 * the caller publishes a pointer to this elem.
	 */
	wmb();
	return e;
}

/* Where a host read finds the map: the snapshot if one was taken, else the
 * map itself.
 */
static void knod_bpf_map_view(struct knod_bpf_map *knod_map,
			      struct knod_bpf_map_obj **obj, void **elems)
{
	if (knod_map->snap_ok) {
		*obj = knod_map->snap->kaddr;
		*elems = knod_map->snap_elems ? knod_map->snap_elems->kaddr :
						NULL;
	} else {
		*obj = knod_map->knod_map_obj;
		*elems = knod_map->hash_elems_mem ?
			 knod_map->hash_elems_mem->kaddr : NULL;
	}
}

static int knod_bpf_map_hash_lookup_elem(struct knod_bpf_map_obj *knod_map_obj,
					 void *elems, void *key, void *value)
{
	unsigned int hash, elem_id, elem_size;
	struct knod_bpf_hash_elem_obj *e;
	unsigned int *bucket;

	hash = jhash((const void *)key, knod_map_obj->key_size,
		     knod_map_obj->meta.hmeta.hashrnd);
	knod_jit_dbg(" hash = %x\n", hash);
	hash = hash & (knod_map_obj->meta.hmeta.n_buckets - 1);
	knod_jit_dbg(" hash = %x\n", hash);
	bucket = (unsigned int *)&knod_map_obj->bucket[0];

	elem_id = bucket[hash];
	if (knod_bpf_hash_is_end(elem_id))
		return -ENOENT;

	elem_size = knod_map_obj->meta.hmeta.elem_size;

	e = elems + (elem_id * elem_size);
	while (1) {
		if (!(e->next & KNOD_BPF_HASH_NEXT_DELETED) &&
		    !memcmp(&e->kv[0], (const unsigned char *)key,
			    knod_map_obj->key_size)) {
			knod_bpf_hash_read_value(knod_map_obj, e, value);
			return 0;
		}
		unsigned int real_next = e->next & KNOD_BPF_HASH_NEXT_MASK;

		if (knod_bpf_hash_is_end(real_next))
			return -ENOENT;
		e = elems + (real_next * elem_size);
	}

	return -ENOENT;
}

/* What an insert into a full map says, as the kernel's: an LRU one only gets
 * here when it found nothing to evict.
 */
static int knod_bpf_map_hash_full(const struct knod_bpf_map_obj *knod_map_obj)
{
	return knod_bpf_map_type_lru(knod_map_obj->map_type) ? -ENOMEM : -E2BIG;
}

/* Whether @key is in the chain at @hash, so an update would overwrite it. */
static bool knod_bpf_map_hash_has(struct knod_bpf_map *knod_map,
				  struct knod_bpf_map_obj *knod_map_obj,
				  void *key, unsigned int hash)
{
	unsigned int elem_size = knod_map_obj->meta.hmeta.elem_size;
	unsigned int *bucket = (unsigned int *)&knod_map_obj->bucket[0];
	void *elems = knod_map->hash_elems_mem->kaddr;
	struct knod_bpf_hash_elem_obj *e;
	unsigned int id;

	for (id = bucket[hash]; !knod_bpf_hash_is_end(id);
	     id = e->next & KNOD_BPF_HASH_NEXT_MASK) {
		e = elems + id * elem_size;
		if (!(e->next & KNOD_BPF_HASH_NEXT_DELETED) &&
		    !memcmp(&e->kv[0], key, knod_map_obj->key_size))
			return true;
	}
	return false;
}

static int knod_bpf_map_hash_update_elem(struct knod_bpf_map *knod_map,
					 struct knod_bpf_map_obj *knod_map_obj,
					 void *key, void *value, u64 flags)
{
	void *elems = knod_map->hash_elems_mem->kaddr;
	unsigned int hash, elem_id, elem_size;
	struct knod_bpf_hash_elem_obj *e, *ne;
	unsigned int *bucket;
	bool has;

	if (flags > BPF_EXIST)
		return -EINVAL;

	hash = jhash((const void *)key, knod_map_obj->key_size,
		     knod_map_obj->meta.hmeta.hashrnd);
	hash = hash & (knod_map_obj->meta.hmeta.n_buckets - 1);
	bucket = (unsigned int *)&knod_map_obj->bucket[0];

	has = knod_bpf_map_hash_has(knod_map, knod_map_obj, key, hash);
	if (has && flags == BPF_NOEXIST)
		return -EEXIST;
	if (!has && flags == BPF_EXIST)
		return -ENOENT;
	if (!has && knod_bpf_map_type_lru(knod_map_obj->map_type) &&
	    (int)knod_map_obj->meta.hmeta.cur <= 0)
		knod_bpf_map_hash_evict(knod_map, knod_map_obj);

	elem_size = knod_map_obj->meta.hmeta.elem_size;
	elem_id = bucket[hash];
	if (knod_bpf_hash_is_end(elem_id)) {
		ne = knod_bpf_map_hash_alloc_elem(knod_map, knod_map_obj, key,
						  value, hash);
		if (!ne)
			return knod_bpf_map_hash_full(knod_map_obj);
		bucket[hash] = ((void *)ne - (void *)elems) / elem_size;
		return 0;
	}

	e = elems + (elem_id * elem_size);
	while (1) {
		if (!(e->next & KNOD_BPF_HASH_NEXT_DELETED) &&
		    !memcmp(&e->kv[0], (const unsigned char *)key,
			    knod_map_obj->key_size)) {
			knod_bpf_hash_write_value(knod_map_obj, e, value);
			if (knod_bpf_map_type_lru(knod_map_obj->map_type))
				e->lru |= KNOD_BLOB_ELEM_REF;
			return 0;
		}
		unsigned int real_next = e->next & KNOD_BPF_HASH_NEXT_MASK;

		if (knod_bpf_hash_is_end(real_next)) {
			ne = knod_bpf_map_hash_alloc_elem(knod_map,
							  knod_map_obj,
							  key, value, hash);
			if (!ne)
				return knod_bpf_map_hash_full(knod_map_obj);
			e->next = (e->next & KNOD_BPF_HASH_NEXT_DELETED) |
				  (((void *)ne - (void *)elems) / elem_size);
			return 0;
		}
		e = elems + (real_next * elem_size);
	}

	return -ENOENT;
}

static int knod_bpf_map_hash_delete_elem(struct knod_bpf_map *knod_map,
					 struct knod_bpf_map_obj *knod_map_obj,
					 void *key)
{
	void *elems = knod_map->hash_elems_mem->kaddr;
	unsigned int *queue = knod_map->queue_mem->kaddr;
	unsigned int hash, elem_id, elem_size, cur;
	struct knod_bpf_hash_elem_obj *e, *pe;
	unsigned int *bucket;

	hash = jhash((const void *)key, knod_map_obj->key_size,
		     knod_map_obj->meta.hmeta.hashrnd);
	hash = hash & (knod_map_obj->meta.hmeta.n_buckets - 1);
	bucket = (unsigned int *)&knod_map_obj->bucket[0];

	elem_id = bucket[hash];
	if (knod_bpf_hash_is_end(elem_id))
		return -ENOENT;

	elem_size = knod_map_obj->meta.hmeta.elem_size;

	e = elems + (elem_id * elem_size);
	pe = e;
	while (1) {
		if (!(e->next & KNOD_BPF_HASH_NEXT_DELETED) &&
		    !memcmp(&e->kv[0], (const unsigned char *)key,
			    knod_map_obj->key_size)) {
			unsigned int e_next = e->next & KNOD_BPF_HASH_NEXT_MASK;
			unsigned int del_id = ((void *)e - elems) / elem_size;

			/* Unlink (GPU is paused - safe) */
			if (pe != e)
				pe->next = (pe->next &
					    KNOD_BPF_HASH_NEXT_DELETED) |
					   e_next;
			else
				bucket[hash] = e_next;

			e->next = KNOD_BPF_HASH_NEXT_END;
			e->lru = 0;
			knod_bpf_hash_free_value(knod_map_obj, e);

			/* Return elem to queue */
			cur = knod_map_obj->meta.hmeta.cur;
			queue[cur] = del_id;
			knod_map_obj->meta.hmeta.cur = cur + 1;
			return 0;
		}
		unsigned int real_next = e->next & KNOD_BPF_HASH_NEXT_MASK;

		if (knod_bpf_hash_is_end(real_next))
			return -ENOENT;
		pe = e;
		e = elems + (real_next * elem_size);
	}

	return -ENOENT;
}

static int knod_bpf_map_hash_get_first_key(struct bpf_offloaded_map *offmap,
					   void *nkey)
{
	struct knod_bpf_map *knod_map = (struct knod_bpf_map *)offmap->dev_priv;
	struct knod_bpf_map_obj *knod_map_obj;
	unsigned int *bucket, elem_size, i;
	struct knod_bpf_hash_elem_obj *e;
	void *elems;

	knod_bpf_map_view(knod_map, &knod_map_obj, &elems);
	bucket =  (unsigned int *)&knod_map_obj->bucket[0];

	elem_size = knod_map_obj->meta.hmeta.elem_size;

	for (i = 0; i < knod_map_obj->meta.hmeta.n_buckets; i++) {
		unsigned int eid;

		if (knod_bpf_hash_is_end(bucket[i]))
			continue;
		eid = bucket[i];
		while (!knod_bpf_hash_is_end(eid)) {
			e = elems + (eid * elem_size);
			if (!(e->next & KNOD_BPF_HASH_NEXT_DELETED)) {
				unsafe_memcpy(nkey, knod_bpf_hash_elem_kv(e),
					      knod_map_obj->key_size,
					      "knod hash elems are variable-sized GPU map records");
				return 0;
			}
			eid = e->next & KNOD_BPF_HASH_NEXT_MASK;
		}
	}

	return -ENOENT;
}

static int knod_bpf_map_hash_get_next_key(struct bpf_offloaded_map *offmap,
					  void *key, void *nkey)
{
	struct knod_bpf_map *knod_map = (struct knod_bpf_map *)offmap->dev_priv;
	struct knod_bpf_map_obj *knod_map_obj;
	unsigned int *bucket, elem_size, i;
	struct knod_bpf_hash_elem_obj *e;
	bool found = false;
	unsigned int hash;
	void *elems;

	knod_bpf_map_view(knod_map, &knod_map_obj, &elems);
	bucket =  (unsigned int *)&knod_map_obj->bucket[0];

	hash = jhash((const void *)key, knod_map_obj->key_size,
		     knod_map_obj->meta.hmeta.hashrnd);
	hash = hash & (knod_map_obj->meta.hmeta.n_buckets - 1);
	elem_size = knod_map_obj->meta.hmeta.elem_size;

	for (i = hash; i < knod_map_obj->meta.hmeta.n_buckets; i++) {
		unsigned int eid;

		if (knod_bpf_hash_is_end(bucket[i]))
			continue;

		eid = bucket[i];
		while (!knod_bpf_hash_is_end(eid)) {
			e = elems + (eid * elem_size);
			if (!(e->next & KNOD_BPF_HASH_NEXT_DELETED)) {
				if (found &&
				    memcmp(&e->kv[0],
					   (const unsigned char *)key,
					   knod_map_obj->key_size)) {
					unsafe_memcpy(nkey,
						      knod_bpf_hash_elem_kv(e),
						      knod_map_obj->key_size,
						      "knod hash elems are variable-sized GPU map records");
					return 0;
				}
				if (!memcmp(&e->kv[0],
					    (const unsigned char *)key,
					    knod_map_obj->key_size))
					found = true;
			}
			eid = e->next & KNOD_BPF_HASH_NEXT_MASK;
		}
		/* A key that is gone - evicted, or deleted - starts the walk
		 * over, as the kernel's htab_map_get_next_key() does.
		 */
		if (!found)
			return knod_bpf_map_hash_get_first_key(offmap, nkey);
	}

	return -ENOENT;
}

void knod_bpf_map_free(struct knod_dev *knodev,
		       struct bpf_offloaded_map *offmap)
{
	struct knod_bpf_map *knod_map = offmap->dev_priv;
	struct knod_bpf_priv *priv = knodev->accel->xdp.priv;

	if (!knod_map)
		return;
	/*
	 * Defer the BO free: a running program may still reference this map's
	 * VRAM.  Move it from bound_maps onto dead_maps under knodev->lock (the
	 * lock that guards the add); the worker reaps it from there with the
	 * queues parked.
	 */
	mutex_lock(&knodev->lock);
	list_del(&knod_map->list);
	list_add(&knod_map->list, &priv->dead_maps);
	WRITE_ONCE(priv->maps_gc_pending, true);
	mutex_unlock(&knodev->lock);
	offmap->dev_priv = NULL;
}

static int __knod_bpf_map_lookup_elem(struct bpf_offloaded_map *offmap,
				      void *key, void *value)
{
	unsigned int idx = *(unsigned int *)key;
	struct knod_bpf_map_obj *knod_map_obj;
	struct knod_bpf_map *knod_map;
	void *bucket, *elems;
	u32 stride;
	int i;

	knod_map = (struct knod_bpf_map *)offmap->dev_priv;
	if (!knod_map || !knod_map->mem || !knod_map->mem->kaddr ||
	    (knod_map->hash_elems_mem && !knod_map->hash_elems_mem->kaddr)) {
		pr_err("knod_bpf: lookup on freed/invalid map (dev_priv=%p)\n",
		       offmap->dev_priv);
		return -ENODEV;
	}
	knod_bpf_map_view(knod_map, &knod_map_obj, &elems);

	if (knod_map_obj->map_type == BPF_MAP_TYPE_ARRAY) {
		if (*(unsigned int *)key >= knod_map_obj->max_entries)
			return -ENOENT;
		bucket = knod_bpf_array_value_ptr(knod_map_obj, idx);

		unsafe_memcpy(value, bucket, knod_map_obj->value_size,
			      "knod array values live in a variable-sized GPU map tail");
	} else if (knod_map_obj->map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
		if (idx >= knod_map_obj->max_entries)
			return -ENOENT;
		stride = round_up(knod_map_obj->value_size, 8);
		bucket = &knod_map_obj->bucket[0];
		bucket += (idx * knod_map_obj->value_size);
		for (i = 0; i < knod_map_obj->meta.ameta.n_instances; i++)
			unsafe_memcpy(value + i * stride,
				      bucket + i *
				      knod_map_obj->meta.ameta
				      .per_instance_size,
				      knod_map_obj->value_size,
				      "knod percpu array values live in a variable-sized GPU map tail");
	} else if (knod_bpf_map_type_hash(knod_map_obj->map_type)) {
		return knod_bpf_map_hash_lookup_elem(knod_map_obj, elems, key,
						     value);
	}

	return 0;
}

static int knod_bpf_map_visibility(struct knod_bpf_map *knod_map,
				   bool writeback)
{
	struct knod_bpf_priv *priv = knod_map->priv;
	struct knod_mem *mems[] = {
		knod_map->mem,
		knod_map->queue_mem,
		knod_map->hash_elems_mem,
		knod_map->gc_mem,
	};
	u64 begin = ktime_get_ns();
	u32 fence;
	int err;

	/* Before the first persistent-shader launch, no GPU can have cached or
	 * dirtied this map.  Kondor populates and may tear down thousands of map
	 * elements in that state; issuing a GL2 request for every element is both
	 * unnecessary and can overwhelm the interrupt handler on some SDMA 5.x
	 * parts.  Once a launch has occurred, retain maintenance even while the
	 * shader is stopped because GL2 may still contain data from that lifetime.
	 */
	if (!READ_ONCE(priv->knod->gda->launches))
		return 0;

	fence = knod_sdma_gl2_maintain(priv->knod, 0, mems,
					 ARRAY_SIZE(mems), writeback);
	if (!fence) {
		err = -EBUSY;
		goto fail;
	}
	err = knod_sdma_wait(priv->knod, 0, fence, USEC_PER_SEC);
	if (err)
		goto fail;

	if (writeback) {
		priv->map_visibility_before++;
		priv->map_visibility_before_ns += ktime_get_ns() - begin;
	} else {
		priv->map_visibility_after++;
		priv->map_visibility_after_ns += ktime_get_ns() - begin;
	}
	return 0;

fail:
	priv->map_visibility_failures++;
	priv->map_visibility_fault = true;
	pr_err_ratelimited("knod_bpf: map GL2 %s failed: %d; submissions remain paused\n",
			   writeback ? "writeback/invalidate" : "invalidate", err);
	return err;
}

/* Host map state changes with the engine's queues parked; see
 * knod_gda_pause().
 */
static int knod_bpf_pause(struct knod_bpf_priv *priv)
{
	return knod_gda_pause(priv->knod, KNOD_GDA_PAUSE_HOST_MAP);
}

static void knod_bpf_resume(struct knod_bpf_priv *priv,
			    bool advance_generation)
{
	knod_bpf_gpu_mem_fence(priv);
	priv->map_visibility_fault = false;
	if (advance_generation)
		priv->host_map_generation++;
	knod_gda_resume(priv->knod);
}

static void knod_bpf_leave_paused(struct knod_bpf_priv *priv)
{
	knod_gda_leave_paused(priv->knod);
}

static int knod_bpf_map_mutation_begin(struct knod_bpf_map *knod_map)
{
	int err;

	err = knod_bpf_pause(knod_map->priv);
	if (err)
		return err;
	err = knod_bpf_map_visibility(knod_map, true);
	if (err)
		knod_bpf_leave_paused(knod_map->priv);
	return err;
}

static int knod_bpf_map_mutation_end(struct knod_bpf_map *knod_map,
				     bool mutated)
{
	struct knod_bpf_priv *priv = knod_map->priv;
	int err;

	if (mutated)
		WRITE_ONCE(knod_map->snap_ok, false);

	/* Make CPU writes reach the BO before stale GL2 lines are discarded. */
	knod_bpf_gpu_mem_fence(priv);
	err = knod_bpf_map_visibility(knod_map, false);
	if (err) {
		knod_bpf_leave_paused(priv);
		return err;
	}
	knod_bpf_resume(priv, mutated);
	return 0;
}

static int __knod_bpf_map_update_elem(struct bpf_offloaded_map *offmap,
				      void *key, void *value, u64 flags)
{
	struct knod_bpf_map *knod_map = (struct knod_bpf_map *)offmap->dev_priv;
	struct knod_bpf_map_obj *knod_map_obj;
	struct knod_bpf_priv *priv;
	unsigned int idx = *(unsigned int *)key;
	struct knod_dev *knodev;
	void *bucket;
	u32 stride;
	int i, ret;

	if (!knod_map || !knod_map->mem || !knod_map->mem->kaddr)
		return -ENODEV;
	knod_map_obj = knod_map->knod_map_obj;
	priv = knod_map->priv;
	knodev = priv->knodev;
	/* As the kernel's array: every element is always there. */
	if (knod_map_obj->map_type == BPF_MAP_TYPE_ARRAY ||
	    knod_map_obj->map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
		if (flags > BPF_EXIST)
			return -EINVAL;
		if (idx >= knod_map_obj->max_entries)
			return -E2BIG;
		if (flags == BPF_NOEXIST)
			return -EEXIST;
	}
	if (knod_map_obj->map_type == BPF_MAP_TYPE_ARRAY) {
		ret = knod_bpf_map_mutation_begin(knod_map);
		if (ret)
			return ret;

		bucket = knod_bpf_array_value_ptr(knod_map_obj, idx);
		unsafe_memcpy(bucket, value, knod_map_obj->value_size,
			      "knod array values live in a variable-sized GPU map tail");
		return knod_bpf_map_mutation_end(knod_map, true);
	} else if (knod_map_obj->map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
		ret = knod_bpf_map_mutation_begin(knod_map);
		if (ret)
			return ret;
		stride = round_up(knod_map_obj->value_size, 8);
		bucket = &knod_map_obj->bucket[0];
		bucket += (idx * knod_map_obj->value_size);
		for (i = 0; i < knod_map_obj->meta.ameta.n_instances; i++)
			unsafe_memcpy(bucket + i *
				      knod_map_obj->meta.ameta
				      .per_instance_size,
				      value + i * stride,
				      knod_map_obj->value_size,
				      "knod percpu array values live in a variable-sized GPU map tail");
		return knod_bpf_map_mutation_end(knod_map, true);
	} else if (knod_bpf_map_type_hash(knod_map_obj->map_type)) {
		ret = -ENOENT;

		mutex_lock(&knodev->lock);
		list_for_each_entry(knod_map, &knodev->accel->xdp.bound_maps,
				    list) {
			if (knod_map->knod_map_obj == knod_map_obj) {
				mutex_unlock(&knodev->lock);
				ret = knod_bpf_map_mutation_begin(knod_map);
				if (ret)
					return ret;
				ret = knod_bpf_map_hash_update_elem(knod_map,
								    knod_map_obj,
								    key, value,
								    flags);
				if (knod_bpf_map_mutation_end(knod_map, !ret))
					return -EIO;
				return ret;
			}
		}
		mutex_unlock(&knodev->lock);
	}

	return -ENOENT;
}

static int __knod_bpf_map_delete_elem(struct bpf_offloaded_map *offmap,
				      void *key)
{
	struct knod_bpf_map *knod_map = (struct knod_bpf_map *)offmap->dev_priv;
	struct knod_bpf_map_obj *knod_map_obj;
	int ret;

	if (!knod_map || !knod_map->mem || !knod_map->mem->kaddr)
		return -ENODEV;
	knod_map_obj = knod_map->knod_map_obj;
	/* An array's elements cannot be deleted, as the kernel's. */
	if (knod_map_obj->map_type == BPF_MAP_TYPE_ARRAY ||
	    knod_map_obj->map_type == BPF_MAP_TYPE_PERCPU_ARRAY)
		return -EINVAL;
	else if (knod_bpf_map_type_hash(knod_map_obj->map_type)) {
		ret = knod_bpf_map_mutation_begin(knod_map);
		if (ret)
			return ret;
		ret = knod_bpf_map_hash_delete_elem(knod_map, knod_map_obj,
						    key);
		if (knod_bpf_map_mutation_end(knod_map, !ret))
			return -EIO;
		return ret;
	}

	return -ENOENT;
}

/* Return the elements the program deleted to the free queue.  The program
 * unlinked each from its chain under the bucket's lock before listing it;
 * with the queues parked, nobody is still on one.
 */
static unsigned int knod_bpf_map_gc_process(struct knod_bpf_map *knod_map)
{
	struct knod_bpf_map_obj *knod_map_obj = knod_map->knod_map_obj;
	unsigned int *gc_list = knod_map->gc_mem->kaddr;
	unsigned int *queue = knod_map->queue_mem->kaddr;
	void *elems = knod_map->hash_elems_mem->kaddr;
	unsigned int elem_size = knod_map_obj->meta.hmeta.elem_size;
	struct knod_bpf_hash_elem_obj *e;
	unsigned int gc_count, cur, i;

	gc_count = READ_ONCE(knod_map_obj->meta.hmeta.gc_count);
	if (!gc_count)
		return 0;

	cur = knod_map_obj->meta.hmeta.cur;
	for (i = 0; i < gc_count; i++) {
		e = elems + gc_list[i] * elem_size;
		e->next = KNOD_BPF_HASH_NEXT_END;
		e->lru = 0;
		knod_bpf_hash_free_value(knod_map_obj, e);
		queue[cur++] = gc_list[i];
	}
	knod_map_obj->meta.hmeta.cur = cur;

	WRITE_ONCE(knod_map_obj->meta.hmeta.gc_count, 0);
	return gc_count;
}

static bool knod_bpf_maps_may_need_maintenance(struct knod_bpf_priv *priv)
{
	struct knod_dev *knodev = priv->knodev;
	struct knod_bpf_map *knod_map;
	bool pending = false;

	priv->map_gc_checks++;
	mutex_lock(&knodev->lock);
	if (!list_empty(&priv->dead_maps)) {
		pending = true;
		goto out;
	}
	if (!READ_ONCE(priv->gpu_map_gc_possible))
		goto out;

	list_for_each_entry(knod_map, &knodev->accel->xdp.bound_maps, list) {
		if (knod_bpf_map_type_hash(knod_map->knod_map_obj->map_type)) {
			pending = true;
			break;
		}
	}
out:
	mutex_unlock(&knodev->lock);
	return pending;
}

static int knod_bpf_maps_visibility(struct knod_bpf_priv *priv,
				    bool writeback)
{
	struct knod_dev *knodev = priv->knodev;
	struct knod_bpf_map *knod_map;
	int err = 0;

	/* map_free only moves BOs to dead_maps. The tick is their sole freer,
	 * so both lists remain stable while it holds the engine's op lock.
	 */
	mutex_lock(&knodev->lock);
	list_for_each_entry(knod_map, &knodev->accel->xdp.bound_maps, list) {
		err = knod_bpf_map_visibility(knod_map, writeback);
		if (err)
			goto out;
	}
	list_for_each_entry(knod_map, &priv->dead_maps, list) {
		err = knod_bpf_map_visibility(knod_map, writeback);
		if (err)
			goto out;
	}
out:
	mutex_unlock(&knodev->lock);
	return err;
}

static void knod_bpf_maps_tick(struct knod_bpf_priv *priv)
{
	struct knod_dev *knodev = priv->knodev;
	struct knod_bpf_map *knod_map, *tmp;
	LIST_HEAD(reap);

	mutex_lock(&knodev->lock);
	list_for_each_entry(knod_map, &knodev->accel->xdp.bound_maps, list) {
		if (knod_bpf_map_type_hash(knod_map->knod_map_obj->map_type))
			priv->map_gc_elements +=
				knod_bpf_map_gc_process(knod_map);
	}
	list_splice_init(&priv->dead_maps, &reap);
	/* A later map_free republishes its request under this same lock. */
	WRITE_ONCE(priv->maps_gc_pending, false);
	mutex_unlock(&knodev->lock);

	list_for_each_entry_safe(knod_map, tmp, &reap, list) {
		knod_bpf_map_log(knod_map, "free");
		if (knod_map->snap)
			knod_free_mem(priv->knod, knod_map->snap);
		if (knod_map->snap_elems)
			knod_free_mem(priv->knod, knod_map->snap_elems);
		if (knod_map->gc_mem)
			knod_free_mem(priv->knod, knod_map->gc_mem);
		if (knod_map->queue_mem)
			knod_free_mem(priv->knod, knod_map->queue_mem);
		if (knod_map->hash_elems_mem)
			knod_free_mem(priv->knod, knod_map->hash_elems_mem);
		if (knod_map->mem)
			knod_free_mem(priv->knod, knod_map->mem);
		kfree(knod_map);
		priv->map_gc_maps++;
	}
}

/* From the engine's worker, every loop: the maps' maintenance. */
void knod_bpf_tick(void *ctx)
{
	struct knod_bpf_priv *priv = ctx;
	struct knod *knod = priv->knod;
	u64 old_elements, old_maps;

	if (time_after_eq(jiffies, priv->maps_tick_at)) {
		priv->maps_tick_at = jiffies + KNOD_BPF_MAPS_TICK_INTERVAL;
		if (knod_bpf_maps_may_need_maintenance(priv))
			WRITE_ONCE(priv->maps_gc_pending, true);
	}

	/* Reclaim map elements with the queues parked, and exclude host map
	 * mutations while processing their free lists.
	 */
	if (!READ_ONCE(priv->maps_gc_pending) ||
	    time_before(jiffies, priv->maps_retry_at) ||
	    !knod_gda_op_trylock(knod))
		return;
	old_elements = priv->map_gc_elements;
	old_maps = priv->map_gc_maps;
	/* Park them, or leave the free lists for another time. */
	if (knod_gda_park(knod)) {
		knod_gda_op_unlock(knod);
		return;
	}
	pr_debug("knod_bpf: maps tick: %s, %s, %s, %s\n",
		knod->gda->code_is_default ? "receive kernel" : "program",
		knod->gda->running ? "running" : "stopped",
		knod->gda->park_value ? "parked" : "not parked",
		READ_ONCE(priv->gpu_map_gc_possible) ? "live gc" : "dead only");
	if (!knod_bpf_maps_visibility(priv, true)) {
		knod_bpf_maps_tick(priv);
		knod_bpf_gpu_mem_fence(priv);
		if (!knod_bpf_maps_visibility(priv, false)) {
			if (old_elements != priv->map_gc_elements ||
			    old_maps != priv->map_gc_maps)
				priv->host_map_generation++;
			priv->map_visibility_fault = false;
		} else {
			WRITE_ONCE(priv->maps_gc_pending, true);
			priv->maps_retry_at = jiffies + HZ / 10;
		}
	} else {
		/* Not every loop: a failure that holds would take the worker
		 * and the log with it.
		 */
		priv->maps_retry_at = jiffies + HZ / 10;
	}
	knod_gda_unpark(knod);
	knod_gda_op_unlock(knod);
}

#define KNOD_MAP_SNAP_GL2_ALL	BIT(0)	/* write back all of GL2 first */
#define KNOD_MAP_SNAP_PARK	BIT(1)	/* with the engine parked */

/* How long a walk can pause between keys and still be the same walk. */
#define KNOD_MAP_WALK_IDLE_NS	(10 * NSEC_PER_MSEC)

/* SDMA's linear copy moves at most this much at once. */
#define KNOD_MAP_SNAP_CHUNK	SZ_2M

static int knod_bpf_map_snap_alloc(struct knod_bpf_map *knod_map)
{
	int flags = KFD_IOC_ALLOC_MEM_FLAGS_GTT |
		    KFD_IOC_ALLOC_MEM_FLAGS_WRITABLE |
		    KFD_IOC_ALLOC_MEM_FLAGS_COHERENT;
	struct knod *knod = knod_map->priv->knod;
	struct knod_mem *mem;

	if (!knod_map->snap) {
		mem = knod_alloc_mem(knod, knod_map->mem->size, flags);
		if (IS_ERR_OR_NULL(mem))
			return -ENOMEM;
		knod_map->snap = mem;
	}
	if (knod_map->hash_elems_mem && !knod_map->snap_elems) {
		mem = knod_alloc_mem(knod, knod_map->hash_elems_mem->size,
				     flags);
		if (IS_ERR_OR_NULL(mem))
			return -ENOMEM;
		knod_map->snap_elems = mem;
	}
	return 0;
}

static u32 knod_bpf_map_snap_copy(struct knod *knod, struct knod_mem *dst,
				  struct knod_mem *src)
{
	struct knod_sdma_copy_desc c;
	u32 fence = 0;
	u64 off;

	for (off = 0; off < src->size; off += KNOD_MAP_SNAP_CHUNK) {
		c.dst = dst->gaddr + off;
		c.src = src->gaddr + off;
		c.len = min_t(u64, src->size - off, KNOD_MAP_SNAP_CHUNK);
		fence = knod_sdma_submit(knod, 0, &c, 1);
		if (!fence)
			return 0;
	}
	return fence;
}

/* Copy the map to host memory, past GL2, for host reads to see what the
 * engine wrote without stopping it, and to walk a table that holds still.
 * One taken since the read began serves it if @fresh, else one at most
 * map_snap_ms old.  Without one - nothing has run yet, or no room for it -
 * reads go to the map itself.  Under the priv's snap_lock.
 */
static int knod_bpf_map_snapshot(struct knod_bpf_map *knod_map, bool fresh)
{
	struct knod_mem *mems[] = { knod_map->mem, knod_map->hash_elems_mem };
	struct knod_bpf_priv *priv = knod_map->priv;
	u32 flags = READ_ONCE(priv->map_snap_flags);
	struct knod *knod = priv->knod;
	u64 now = ktime_get_ns(), age;
	u32 fence;
	int err;

	if (!READ_ONCE(knod->gda->launches)) {
		knod_map->snap_ok = false;
		return 0;
	}
	age = (u64)READ_ONCE(priv->map_snap_ms) * NSEC_PER_MSEC;
	if (knod_map->snap_ok && !fresh &&
	    (knod_map->snap_ns + age >= now ||
	     knod_map->walk_ns + KNOD_MAP_WALK_IDLE_NS >= now))
		return 0;

	knod_map->snap_ok = false;
	if (knod_bpf_map_snap_alloc(knod_map))
		return knod_bpf_map_visibility(knod_map, true);

	if (flags & KNOD_MAP_SNAP_PARK) {
		err = knod_bpf_map_mutation_begin(knod_map);
		if (err)
			return err;
	}
	now = ktime_get_ns();
	if (flags & KNOD_MAP_SNAP_GL2_ALL)
		fence = knod_sdma_gl2_maintain_all(knod, 0, true);
	else
		fence = knod_sdma_gl2_maintain(knod, 0, mems,
					       ARRAY_SIZE(mems), true);
	if (fence)
		fence = knod_bpf_map_snap_copy(knod, knod_map->snap,
					       knod_map->mem);
	if (fence && knod_map->hash_elems_mem)
		fence = knod_bpf_map_snap_copy(knod, knod_map->snap_elems,
					       knod_map->hash_elems_mem);
	if (fence) {
		knod_sdma_kick(knod, 0);
		err = knod_sdma_wait(knod, 0, fence, USEC_PER_SEC);
	} else {
		err = -EBUSY;
	}
	if (flags & KNOD_MAP_SNAP_PARK &&
	    knod_bpf_map_mutation_end(knod_map, false) && !err)
		err = -EIO;
	if (err)
		return err;

	knod_map->snap_ns = now;
	knod_map->snap_ok = true;
	return 0;
}

static int knod_bpf_map_get_next_key(struct bpf_offloaded_map *offmap,
				     void *key, void *next_key)
{
	unsigned int *nkey = (unsigned int *)next_key;
	unsigned int *_key = (unsigned int *)key;

	if (offmap->map.map_type == BPF_MAP_TYPE_ARRAY ||
	    offmap->map.map_type == BPF_MAP_TYPE_PERCPU_ARRAY) {
		if (key == NULL)
			*nkey = 0;
		else
			*nkey = (*_key) + 1;

		if (*nkey >= offmap->map.max_entries)
			return -ENOENT;
	} else if (knod_bpf_map_type_hash(offmap->map.map_type)) {
		struct knod_bpf_map *knod_map = offmap->dev_priv;
		int err;

		if (!knod_map)
			return -ENODEV;
		mutex_lock(&knod_map->priv->snap_lock);
		/* A walk from the start gets a snapshot of its own, which the
		 * rest of it reads, so the keys hold still while it goes.
		 */
		err = knod_bpf_map_snapshot(knod_map, !key);
		knod_map->walk_ns = ktime_get_ns();
		if (!err)
			err = key ? knod_bpf_map_hash_get_next_key(offmap, key,
								  nkey) :
				    knod_bpf_map_hash_get_first_key(offmap,
								    next_key);
		mutex_unlock(&knod_map->priv->snap_lock);
		return err;
	}

	return 0;
}

static int knod_bpf_map_lookup_elem(struct bpf_offloaded_map *offmap,
				       void *key, void *value)
{
	struct knod_bpf_map *knod_map = offmap->dev_priv;
	int err;

	if (!knod_map)
		return -ENODEV;
	mutex_lock(&knod_map->priv->snap_lock);
	err = knod_bpf_map_snapshot(knod_map, false);
	if (!err)
		err = __knod_bpf_map_lookup_elem(offmap, key, value);
	mutex_unlock(&knod_map->priv->snap_lock);
	return err;
}

static int knod_bpf_map_update_elem(struct bpf_offloaded_map *offmap,
				    void *key, void *value, u64 flags)
{
	return __knod_bpf_map_update_elem(offmap, key, value, flags);
}

static int knod_bpf_map_delete_elem(struct bpf_offloaded_map *offmap, void *key)
{
	return __knod_bpf_map_delete_elem(offmap, key);
}

static const struct bpf_map_dev_ops knod_bpf_map_ops = {
	.map_get_next_key       = knod_bpf_map_get_next_key,
	.map_lookup_elem        = knod_bpf_map_lookup_elem,
	.map_update_elem        = knod_bpf_map_update_elem,
	.map_delete_elem        = knod_bpf_map_delete_elem,
};

int knod_bpf_map_alloc(struct knod_dev *knodev,
		       struct bpf_offloaded_map *offmap)
{
	int err;

	if (offmap->map.map_type != BPF_MAP_TYPE_ARRAY &&
	    offmap->map.map_type != BPF_MAP_TYPE_PERCPU_ARRAY &&
	    !knod_bpf_map_type_hash(offmap->map.map_type)) {
		knod_jit_dbg(" unsupported map type: %d\n",
			offmap->map.map_type);
		return -EOPNOTSUPP;
	}

	err = __knod_bpf_map_alloc(knodev, offmap);
	if (err) {
		knod_jit_dbg(" err = %d\n", err);
		return err;
	}

	offmap->dev_ops = &knod_bpf_map_ops;
	return 0;
}
