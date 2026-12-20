// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 */

/*
 * The module: the offload device, a program's life from verifier to
 * engine, and installing it on the GPU.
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

/* Persistent-shader BPF requires the externally built, versioned wrapper blob. */
unsigned int knod_bpf_jit_engine = 1;
MODULE_PARM_DESC(jit_engine, "BPF JIT engine, forced to the blob (1)");
module_param_named(jit_engine, knod_bpf_jit_engine, int, 0444);

static LIST_HEAD(priv_list);

/* Put a program's code into the engine in whatever ran before it. */
/* The ordered engine for the NIC's format, which the core engine was
 * checked for and found by.
 */
static const struct knod_gda_engine *
knod_bpf_ordered_engine(struct knod_bpf_priv *priv)
{
	struct knod_gda *g = priv->knod->gda;
	struct knod_blob_callee callee;

	if (priv->ordered_engine.code)
		return &priv->ordered_engine;
	if (!g)
		return NULL;
	priv->ordered_engine.code =
		knod_blob_find_call(&priv->blob, KNOD_BLOB_GDA_ENGINE_ORDERED,
				    g->fmt, &priv->ordered_engine.size,
				    &callee);
	priv->ordered_engine.call = callee.patch;
	priv->ordered_engine.lds_bytes = KNOD_PERSIST_GDA_ORDER_LDS_BYTES;
	if (!priv->ordered_engine.code || !priv->ordered_engine.call) {
		pr_warn("knod_bpf: blob has no ordered engine for NIC format %u\n",
			g->fmt);
		priv->ordered_engine.code = NULL;
		return NULL;
	}
	return &priv->ordered_engine;
}

static int knod_bpf_install_kernel(struct knod_bpf_priv *priv,
				   const struct knod_prog *knod_prog,
				   const void *code, u32 size)
{
	const struct knod_gda_engine *ordered = NULL;
	int err;

	if (knod_prog->ordered) {
		ordered = knod_bpf_ordered_engine(priv);
		if (!ordered)
			return -EOPNOTSUPP;
	}

	err = knod_gda_install(priv->knod, code, size, knod_prog->lds_bytes,
			       knod_prog->uses_ktime, ordered);
	if (err)
		return err;
	priv->lds_bytes = knod_prog->lds_bytes;
	priv->prog_stack_scratch = knod_prog->stack_scratch;
	WRITE_ONCE(priv->gpu_map_gc_possible, knod_prog->uses_map_delete);
	return 0;
}

/* Instruction prefetch runs past s_endpgm by up to three cachelines. */
#define KNOD_SHADER_PAD_DWORDS		64

struct knod_insn_meta *knod_bpf_pad_shader(struct knod_bpf_priv *priv,
					   struct knod_insn_meta *meta,
					   struct list_head *insns)
{
	int j;

	if (priv->isa_version < 10)
		return meta;

	for (j = 0; j < KNOD_SHADER_PAD_DWORDS; j++) {
		if (meta->amdgpu_insns >= KNOD_META_INSNS) {
			meta = kzalloc_obj(*meta, GFP_KERNEL);
			if (!meta)
				return NULL;
			list_add_tail(&meta->l, insns);
		}
		knod_emit(priv, meta, s_code_end);
	}

	return meta;
}

/* Bytes a meta puts in the program. */
u32 knod_meta_bytes(const struct knod_insn_meta *meta)
{
	u32 n = 0;
	u32 i;

	for (i = 0; i < meta->amdgpu_insns; i++)
		n += meta->amdgpu_insn[i].size;

	return n;
}

/* Write one meta at @ptr and return where the next one starts. */
static u8 *knod_meta_write(const struct knod_insn_meta *meta, u8 *ptr,
			   bool trace)
{
	const u32 *dw;
	u32 size;
	u32 i;

	for (i = 0; i < meta->amdgpu_insns; i++) {
		size = meta->amdgpu_insn[i].size;
		dw = (const u32 *)&meta->amdgpu_insn[i];
		memcpy(ptr, dw, size);
		ptr += size;

		if (!trace)
			continue;
		if (size == 4)
			knod_jit_dbg(" 0x%.8X\t%.8X\n",
				     meta->amdgpu_insn_idx, dw[0]);
		else if (size == 8)
			knod_jit_dbg(" 0x%.8X\t%.8X %.8X\n",
				     meta->amdgpu_insn_idx, dw[0], dw[1]);
		else if (size == 12)
			knod_jit_dbg(" 0x%.8X\t%.8X %.8X %.8X\n",
				     meta->amdgpu_insn_idx, dw[0], dw[1], dw[2]);
		else
			WARN_ON_ONCE(1);
	}

	return ptr;
}

/* A routine's callee goes in once, after the program, however many places
 * call it.
 */
struct knod_bpf_placed {
	const u32 *code;
	u32 size;
	u32 at;
};

#define knod_for_each_meta(meta, i, lists)				\
	for (i = 0; i < ARRAY_SIZE(lists); i++)				\
		list_for_each_entry(meta, lists[i], l)

/* Give every distinct callee the program's routines call a place from @end,
 * and return where they all end.
 */
static int knod_bpf_place_callees(struct knod_prog *kp, size_t *end,
				  struct knod_bpf_placed **out, u32 *n_out)
{
	struct list_head *lists[] = { &kp->pre_insns, &kp->insns,
				      &kp->post_insns };
	struct knod_bpf_placed *placed;
	struct knod_insn_meta *meta;
	u32 i, j, c, n = 0, sites = 0;

	*out = NULL;
	*n_out = 0;
	knod_for_each_meta(meta, i, lists)
		for (c = 0; c < KNOD_META_CALLEES; c++)
			sites += !!meta->callee[c].size;
	if (!sites)
		return 0;

	placed = kcalloc(sites, sizeof(*placed), GFP_KERNEL);
	if (!placed)
		return -ENOMEM;

	knod_for_each_meta(meta, i, lists) {
		for (c = 0; c < KNOD_META_CALLEES; c++) {
			const struct knod_blob_callee *callee = &meta->callee[c];

			if (!callee->size)
				continue;
			for (j = 0; j < n; j++)
				if (placed[j].code == callee->code)
					break;
			if (j < n)
				continue;
			placed[n].code = callee->code;
			placed[n].size = callee->size;
			placed[n].at = *end;
			*end += callee->size;
			n++;
		}
	}

	*out = placed;
	*n_out = n;
	return 0;
}

/* Copy the callees to their places and point every call at its own; and
 * an ordered program's jump to where a parked lane resumes.
 */
static void knod_bpf_link_callees(struct knod_bpf_priv *priv,
				  struct knod_prog *kp, u8 *buf,
				  const struct knod_bpf_placed *placed, u32 n)
{
	u32 tail = knod_getpc_tail(priv->isa_version);
	struct list_head *lists[] = { &kp->pre_insns, &kp->insns,
				      &kp->post_insns };
	u32 i, j, c, k, pos = 0, site, from = 0, to = 0;
	struct knod_insn_meta *meta;

	for (j = 0; j < n; j++)
		memcpy(buf + placed[j].at, placed[j].code, placed[j].size);

	knod_for_each_meta(meta, i, lists) {
		for (c = 0; c < KNOD_META_CALLEES; c++) {
			const struct knod_blob_callee *callee = &meta->callee[c];

			if (!callee->size)
				continue;
			site = pos + callee->patch;
			for (j = 0; j < n; j++)
				if (placed[j].code == callee->code)
					break;
			/* s_getpc gives the address of the add whose literal
			 * this is, or of the wait before it, which is where
			 * the offset is measured from.
			 */
			*(u32 *)(buf + site) = placed[j].at - (site - 4 - tail);
		}
		if (meta == kp->resume_from) {
			from = pos;
			for (k = 0; k < kp->resume_insn; k++)
				from += meta->amdgpu_insn[k].size;
		}
		if (meta == kp->resume_at)
			to = pos;
		pos += knod_meta_bytes(meta);
	}

	/* A branch's offset is in dwords from the instruction after it. */
	if (kp->resume_from && kp->resume_at)
		*(u16 *)(buf + from) = (to - (from + 4)) / 4;
}

/* No program: the engine's receive kernel, which passes everything. */
static int knod_bpf_reload_pass(struct knod_dev *knodev)
{
	struct knod_bpf_priv *priv = knodev->accel->xdp.priv;
	int err;

	if (!priv)
		return -ENODEV;
	err = knod_gda_install_default(priv->knod);
	if (err)
		return err;
	priv->lds_bytes = 0;
	priv->prog_stack_scratch = false;
	WRITE_ONCE(priv->gpu_map_gc_possible, false);
	return 0;
}

static int knod_setup_bpf_prog(struct bpf_prog *prog)
{
	struct knod_prog *knod_prog = prog->aux->offload->dev_priv;
	struct knod_dev *knodev = knod_prog->knodev;
	struct knod_insn_meta *meta, *tmp;
	struct knod_bpf_placed *placed = NULL;
	size_t total_bytes = 0, prog_bytes;
	struct knod_bpf_priv *priv;
	u32 n_placed = 0;
	u8 *kernel_ptr;
	int err = 0;

	priv = (struct knod_bpf_priv *)knodev->accel->xdp.priv;

	if (prog) {
		list_for_each_entry(meta, &priv->knod_prog->pre_insns, l)
			total_bytes += knod_meta_bytes(meta);
		list_for_each_entry(meta, &priv->knod_prog->insns, l)
			total_bytes += knod_meta_bytes(meta);
		list_for_each_entry(meta, &priv->knod_prog->post_insns, l)
			total_bytes += knod_meta_bytes(meta);

		prog_bytes = total_bytes;
		err = knod_bpf_place_callees(priv->knod_prog, &total_bytes,
					     &placed, &n_placed);
		if (err)
			goto out;

		pr_debug("KNOD JIT: total binary size = %zu bytes (limit %u)\n",
			 total_bytes, KNOD_BPF_PROG_BUF_SIZE);
		if (WARN_ON(total_bytes > KNOD_BPF_PROG_BUF_SIZE)) {
			err = -E2BIG;
			goto out;
		}

		kernel_ptr = priv->prog_buf;
		memset(priv->prog_buf, 0, KNOD_BPF_PROG_BUF_SIZE);

		list_for_each_entry(meta, &priv->knod_prog->pre_insns, l)
			kernel_ptr = knod_meta_write(meta, kernel_ptr, true);

		list_for_each_entry(meta, &priv->knod_prog->insns, l)
			kernel_ptr = knod_meta_write(meta, kernel_ptr, true);

		list_for_each_entry(meta, &priv->knod_prog->post_insns, l)
			kernel_ptr = knod_meta_write(meta, kernel_ptr, true);
		WARN_ON(kernel_ptr - (u8 *)priv->prog_buf != prog_bytes);
		knod_bpf_link_callees(priv, priv->knod_prog, priv->prog_buf, placed,
				      n_placed);
		err = knod_bpf_install_kernel(priv, knod_prog, priv->prog_buf,
						      (u32)total_bytes);
		if (!err)
			WRITE_ONCE(priv->prog, prog);
	} else {
		err = knod_bpf_reload_pass(knodev);
		if (err)
			goto out;

		WRITE_ONCE(priv->prog, NULL);
		list_for_each_entry_safe(meta, tmp, &priv->knod_prog->pre_insns,
					 l) {
			list_del_init(&meta->l);
			kfree(meta);
		}

		list_for_each_entry_safe(meta, tmp, &priv->knod_prog->insns,
					 l) {
			list_del_init(&meta->l);
			kfree(meta);
		}

		list_for_each_entry_safe(meta, tmp,
					 &priv->knod_prog->post_insns, l) {
			list_del_init(&meta->l);
			kfree(meta);
		}

		/* bbs points into the metas just freed */
		kfree(priv->knod_prog->bbs);
		priv->knod_prog->bbs = NULL;
		priv->knod_prog->n_bbs = 0;
	}
out:
	kfree(placed);
	return err;
}

static const struct knod_gda_client knod_bpf_gda_client = {
	.tick = knod_bpf_tick,
};

static void knod_priv_exit(struct knod_bpf_priv *priv)
{
	struct knod_dev *knodev = priv->knodev;
	struct knod_bpf_map *knod_map, *tmp;
	LIST_HEAD(reap);

	/* No tick runs once this returns, nor any program of ours. */
	knod_gda_set_client(priv->knod, NULL, NULL);
	if (!priv->knod->gda->code_is_default)
		knod_bpf_reload_pass(knodev);

	/*
	 * Serialize under knodev->lock and splice both lists to a local one:
	 * whichever side splices first frees them, the other sees them empty.
	 * Free outside the lock since knod_free_mem() may sleep.
	 */
	mutex_lock(&knodev->lock);
	list_splice_init(&knodev->accel->xdp.bound_maps, &reap);
	list_splice_init(&priv->dead_maps, &reap);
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
	}

	kfree(priv->prog_buf);
	priv->prog_buf = NULL;
	priv->lds_bytes = 0;
	priv->prog = NULL;
}

static int knod_priv_init(struct knod_bpf_priv *priv)
{
	struct knod_gda *gda = priv->knod->gda;

	priv->prog = NULL;
	INIT_LIST_HEAD(&priv->dead_maps);
	priv->maps_tick_at = jiffies + KNOD_BPF_MAPS_TICK_INTERVAL;
	priv->maps_gc_pending = false;
	/* The engine's geometry is what a program is built for. */
	priv->nr_works = gda->nr_queues;
	priv->wg_size = gda->wg_size;
	priv->prog_buf = kzalloc(KNOD_BPF_PROG_BUF_SIZE, GFP_KERNEL);
	if (!priv->prog_buf)
		return -ENOMEM;
	knod_gda_set_client(priv->knod, &knod_bpf_gda_client, priv);
	return 0;
}

static struct knod_bpf_priv *__knod_accel_xdp_init(struct knod_accel *accel,
						   struct knod_dev *knodev)
{
	struct knod *knod = (struct knod *)knodev->accel->priv;
	struct knod_bpf_priv *priv;
	int err;

	priv = kzalloc_obj(struct knod_bpf_priv, GFP_KERNEL);
	if (!priv)
		return ERR_PTR(-ENOMEM);
	mutex_init(&priv->snap_lock);
	priv->map_snap_ms = 100;

	/* Every routine a program calls comes from the blob, so a missing or
	 * ABI-mismatched blob fails the attach rather than deferring to a
	 * program that then cannot be built.
	 */
	err = knod_blob_load(knod, &priv->blob, "bpf-persistent");
	if (err) {
		kfree(priv);
		return ERR_PTR(err);
	}
	/* The ordered engine is the NIC format's, found once the engine has
	 * the NIC's queues and the kernel has checked their format.
	 */
	priv->gate_code = knod_blob_find(&priv->blob, KNOD_BLOB_GDA_GATE, 0,
					 &priv->gate_size);
	if (!priv->gate_code) {
		pr_warn("knod_bpf: blob has no gate\n");
		knod_blob_free(&priv->blob);
		kfree(priv);
		return ERR_PTR(-EINVAL);
	}

	INIT_LIST_HEAD(&priv->list);
	err = -EOPNOTSUPP;
	if (knod->isa_version < 10 || knod->isa_version > 12) {
		pr_warn("knod_bpf: gfx%d has no persistent shader\n",
			knod->isa_version);
		goto err_blob;
	}

	INIT_LIST_HEAD(&accel->xdp.bound_maps);
	accel->flags |= KNOD_FLAGS_XDP;
	accel->xdp.priv = priv;
	list_add(&priv->list, &priv_list);

	priv->knod = knod;
	priv->accel = accel;
	priv->knodev = knodev;
	priv->dev = knod_dev_stack(knodev);

	priv->isa_version = knod->isa_version;

	/*
	 * Only permanent per-attach state is set up here; what programs need
	 * (knod_priv_init) is set up by ->activate() once the engine the core
	 * runs is up.
	 */

	return priv;

err_blob:
	knod_blob_free(&priv->blob);
	kfree(priv);
	return ERR_PTR(err);
}

/* BPF on: allocate the BPF GPU compute resources. */
static int knod_bpf_activate(struct knod_dev *knodev)
{
	struct knod_accel *accel = knodev->accel;
	struct knod_bpf_priv *priv = accel->xdp.priv;

	/* Init refused this accel at attach (blob); it said why.  And no
	 * engine to run a program in.
	 */
	if (!priv || !priv->knod->gda)
		return -ENODEV;

	/*
	 * Past gfx12 the emitters would warn and drop every instruction
	 * while the kernel descriptor went out unwritten, so the dispatch
	 * would run whatever was in that VRAM.  Refuse rather than hang.
	 */
	if (priv->isa_version < 10 || priv->isa_version > 12) {
		pr_warn("knod_bpf: persistent-shader XDP offload needs gfx10/11/12, this GPU is gfx%d\n",
			priv->isa_version);
		return -EOPNOTSUPP;
	}

	return knod_priv_init(priv);
}

/* BPF off: free the BPF GPU compute resources. */
static void knod_bpf_deactivate(struct knod_dev *knodev)
{
	struct knod_bpf_priv *priv = knodev->accel->xdp.priv;

	knod_priv_exit(priv);
}

static void __knod_accel_xdp_exit(struct knod_accel *accel,
				  struct knod_bpf_priv *priv)
{
	/* GPU compute buffers are freed by ->deactivate(); free the rest. */
	memset(&accel->xdp, 0, sizeof(struct knod_accel_xdp));
	accel->flags &= ~KNOD_FLAGS_XDP;
	list_del(&priv->list);
	knod_blob_free(&priv->blob);
	kfree(priv);
}

static int knod_bpf_offload(struct knod_dev *knodev,
			    struct bpf_prog *prog, bool oldprog)
{
	struct knod_bpf_priv *priv = knodev->accel->xdp.priv;
	int err = 0;

	WARN(!!knod_dev_offloaded(knodev) != oldprog,
	     "bad offload state, expected offload %sto be active",
	     oldprog ? "" : "not ");

	WRITE_ONCE(priv->prog, prog);
	knod_dev_offload(knodev, prog);

	/*
	 * Uninstalling the prog: reload the pass kernel now, while the prog's
	 * maps are still valid, so no program code is left running against maps
	 * about to be freed.
	 */
	if (!prog)
		err = knod_bpf_reload_pass(knodev);
	if (err)
		knod_gda_mark_fault(priv->knod);

	return err;
}

static int knod_bpf_xdp_offload_prog(struct knod_dev *knodev,
				     struct netdev_bpf *bpf)
{
	if (!knod_dev_active(knodev) && !bpf->prog)
		return 0;

	if (!knod_dev_active(knodev) && bpf->prog &&
	    knodev->accel->xdp.bpf_offloaded) {
		return -EBUSY;
	}

	return knod_bpf_offload(knodev, bpf->prog, knod_dev_active(knodev));
}

static int knod_bpf_xdp_set_prog(struct knod_dev *knodev,
				 struct netdev_bpf *bpf)
{
	int err;

	err = knod_bpf_xdp_offload_prog(knodev, bpf);
	if (err)
		return err;

	xdp_attachment_setup(&knodev->accel->xdp.xdp_hw, bpf);

	return 0;
}

static int knod_bpf_translate(struct bpf_prog *prog)
{
	struct knod_prog *knod_prog = prog->aux->offload->dev_priv;
	struct knod_dev *knodev = knod_prog->knodev;
	unsigned int dropped;
	int ret;

	knod_bpf_map_setup(prog);
	knod_bpf_place_frames(knod_prog);

	ret = knod_bpf_drop_dead_insns(knod_prog, &dropped);
	if (ret)
		return ret;
	if (dropped)
		pr_info("knod_bpf: verifier removed %u of %u instructions\n",
			dropped, knod_prog->n_insns);

	ret = knod_bpf_jit(knodev, knod_prog);
	if (ret < 0) {
		pr_err("knod: failed to JIT: %d\n", ret);
		return ret;
	}

	return knod_setup_bpf_prog(prog);
}

static void knod_bpf_destroy_prog(struct bpf_prog *prog)
{
	struct knod_prog *knod_prog = prog->aux->offload->dev_priv;
	struct knod_dev *knodev = knod_prog->knodev;
	struct knod_bpf_priv *priv = knodev->accel->xdp.priv;

	/*
	 * Normally the prog was already uninstalled (offload with a NULL prog
	 * flipped back to pass).  Guard the abnormal path where the prog is
	 * freed while still tracked: flip to pass first so the worker stops
	 * submitting this code. The compiled code lives in a kernel slot and
	 * is no longer read once we flip away; knod_prog is CPU-only IR the GPU
	 * never touches, so it is safe to free synchronously.
	 */
	if (priv && READ_ONCE(priv->prog) == prog) {
		WRITE_ONCE(priv->prog, NULL);
		if (knod_bpf_reload_pass(knodev))
			knod_gda_mark_fault(priv->knod);
	}
	knod_prog_free(knod_prog);
}

static const struct bpf_prog_offload_ops knod_bpf_dev_ops = {
	.insn_hook      = knod_bpf_verify_insn,
	.finalize       = knod_bpf_finalize,
	.replace_insn   = knod_bpf_replace_insn,
	.remove_insns   = knod_bpf_remove_insns,
	.prepare        = knod_bpf_verifier_prep,
	.translate      = knod_bpf_translate,
	.destroy        = knod_bpf_destroy_prog,
};

static int knod_bpf_xdp_install(struct knod_dev *knodev,
				struct netdev_bpf *bpf)
{
	int err = 0;

	ASSERT_RTNL();

	switch (bpf->command) {
	case XDP_SETUP_PROG_HW:
		err = knod_bpf_xdp_set_prog(knodev, bpf);
		break;
	case BPF_OFFLOAD_MAP_ALLOC:
		err = knod_bpf_map_alloc(knodev, bpf->offmap);
		break;
	case BPF_OFFLOAD_MAP_FREE:
		knod_bpf_map_free(knodev, bpf->offmap);
		break;
	default:
		knod_jit_dbg(" bpf->command = %d\n", bpf->command);
		err = -EINVAL;
		break;
	}

	return err;
}

/* Called when attached or module loading time */
/* attach: allocate the permanent per-attach priv struct. */
static int knod_accel_xdp_init(struct knod_dev *knodev)
{
	struct knod_accel *accel = knodev->accel;
	struct knod_bpf_priv *priv;

	priv = __knod_accel_xdp_init(accel, knodev);
	if (IS_ERR(priv))
		return PTR_ERR(priv);
	return 0;
}

/* detach: free the permanent priv struct. */
static void knod_accel_xdp_exit(struct knod_dev *knodev)
{
	struct knod_accel *accel = knodev->accel;
	struct knod_bpf_priv *priv = accel->xdp.priv;

	/* Nothing to drop when init failed at attach, or when the state has
	 * already been dropped once.
	 */
	if (!priv)
		return;
	__knod_accel_xdp_exit(accel, priv);
}

/*
 * BPF on, phase B: register the BPF offload device so user XDP
 * progs/maps can bind to it.  Called after ->activate() set up the GPU
 * buffers, while xdp_ops already points at the BPF ops.
 */
static int knod_bpf_offload_init(struct knod_dev *knodev)
{
	struct knod_accel *accel = knodev->accel;
	struct knod_bpf_priv *priv = accel->xdp.priv;
	struct bpf_offload_dev *bpf_dev;
	int err;

	bpf_dev = bpf_offload_dev_create(&knod_bpf_dev_ops, priv);
	err = PTR_ERR_OR_ZERO(bpf_dev);
	if (err)
		return err;
	err = bpf_offload_dev_netdev_register(bpf_dev, knod_dev_stack(knodev));
	if (err) {
		bpf_offload_dev_destroy(bpf_dev);
		return err;
	}
	knod_debugfs_init(priv);
	accel->xdp.bpf_dev = bpf_dev;
	return 0;
}

/*
 * BPF off, phase 1: unregister the BPF offload device.  This
 * force-frees any user XDP progs/maps still bound; the map-free ndo is
 * routed back through accel_ops.xdp_ops->xdp_install, so the caller keeps
 * xdp_ops pointed at the BPF ops until this returns.
 */
static void knod_bpf_offload_uninit(struct knod_dev *knodev)
{
	struct knod_accel *accel = knodev->accel;
	struct knod_bpf_priv *priv = accel->xdp.priv;

	knod_debugfs_cleanup(priv);
	bpf_offload_dev_netdev_unregister(accel->xdp.bpf_dev, priv->dev);
	bpf_offload_dev_destroy(accel->xdp.bpf_dev);
	accel->xdp.bpf_dev = NULL;
}

struct knod_accel_xdp_ops accel_xdp_ops = {
	/* attach/detach: permanent priv struct */
	.init = &knod_accel_xdp_init,
	.exit = &knod_accel_xdp_exit,
	/* BPF on: GPU compute buffers (A) + offload dev (B) */
	.activate = &knod_bpf_activate,
	.deactivate = &knod_bpf_deactivate,
	.xdp_offload_init = &knod_bpf_offload_init,
	.xdp_offload_uninit = &knod_bpf_offload_uninit,
	.xdp_install = &knod_bpf_xdp_install,
};

/* The persistent shader leaves these no room to vary, so a module line that
 * asks for something else gets the working value and a line in the log rather
 * than an attach that refuses.  Only the geometry, which depends on the GPU,
 * can still fail.
 */
static void knod_bpf_params_sanitize(void)
{
	if (knod_bpf_jit_engine != 1) {
		pr_warn("knod_bpf: jit_engine=%u ignored, the blob is the only engine\n",
			knod_bpf_jit_engine);
		knod_bpf_jit_engine = 1;
	}
}

static int __init knod_bpf_init_module(void)
{
	pr_info("knod-bpf module load\n");
	knod_bpf_params_sanitize();

	/* knod_accel_xdp_register() already calls xdp_ops->init() on every
	 * registered accel, so a second per-accel init loop here would just
	 * re-create the "bpf" debugfs dir ("already exists" warning) and leak
	 * a duplicate offload dev.  It turns BPF on there, under rtnl.
	 */
	rtnl_lock();
	knod_dev_lock();
	knod_accel_xdp_register(&accel_xdp_ops);
	knod_dev_unlock();
	rtnl_unlock();

	return 0;
}

late_initcall(knod_bpf_init_module);

static void __exit knod_bpf_cleanup_module(void)
{
	/* knod_accel_xdp_unregister() turns BPF off and runs xdp_ops->exit()
	 * on every attached accel; a per-accel loop here would run it twice.
	 */
	rtnl_lock();
	knod_dev_lock();
	knod_accel_xdp_unregister();
	knod_dev_unlock();
	rtnl_unlock();
	pr_info("knod-bpf module unload\n");
}

module_exit(knod_bpf_cleanup_module);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Taehee Yoo <ap420073@gmail.com>");
MODULE_DESCRIPTION("AMDGPU BPF offload backend");
MODULE_VERSION("persistent-shader");
