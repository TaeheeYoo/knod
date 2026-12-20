// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 */

/*
 * The JIT: a program's BPF instructions to GPU code.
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

/* The BPF stack lives in LDS, laid out slot-major and reached through a
 * two-register window, or in scratch when it is too deep for LDS.
 */

static void knod_lshlrev32(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta,
			   struct amdgcn_param32 dst,
			   struct amdgcn_param32 src0,
			   struct amdgcn_param32 src1);
static void knod_and32(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param32 dst,
		      struct amdgcn_param32 src0,
		      struct amdgcn_param32 src1);

/* The lane's byte offset into its slot-major LDS stack: (lane & (wg - 1)) * 4,
 * computed once into KNOD_AMDGPU_LDS_BASE_VREG for the window helpers to add to.
 */
void knod_bpf_emit_lds_base_init(struct knod_bpf_priv *priv,
				 struct knod_insn_meta *meta)
{
	struct amdgcn_param32 base, idx, k;

	knod_vset32(&base,
		    knod_bpf_lds_vreg(priv, KNOD_AMDGPU_LDS_BASE_VREG));
	knod_vset32(&idx, KNOD_BLOB_PRO_LOCAL_IDX_VREG);
	knod_iset32(&k, 2);
	knod_lshlrev32(priv, meta, base, k, idx);
}

/* r64[0..17] describe the scratch pairs; r64[19] describes CTX. */
struct amdgcn_param64 r64[20], sr64[6], p64[4], bpf_reg64[MAX_BPF_REG];
struct amdgcn_param32 r32[36];
/* Its address is a sentinel: a cache pointer equal to it means the stack, which
 * the load and store helpers route through the LDS window instead of reading.
 */
struct amdgcn_param32 stack[1];

/* Keep the memory accesses a map emitter just made out of the CU's own cache.
 *
 * A map that is not percpu is reached by every workgroup, and a workgroup is a
 * CU with a cache of its own that the next round's prologue invalidates.
 * One CU inserting into a hash table and another looking the same key up in the
 * same round will not find it: the reader answers from a line it read before
 * the write.
 *
 * RDNA holds another cache between the two, shared by the CUs of a shader
 * array, so both have to be stepped past - GLC for the one in the CU, DLC for
 * the one in the array.  GCN has only the first and no bit for the second.
 *
 * Only loads.  A store already reaches L2 whatever the bits say (RDNA2 8.1.10),
 * and DLC on one means bypass L2 instead of missing a cache above it - the
 * write goes to memory and the next reader, looking in L2, does not see it.
 * On an atomic, GLC changes whether it returns anything at all.
 *
 * A percpu map does not need any of this - its instance belongs to one queue,
 * so one workgroup, and the waits at the end of the round carry it from
 * there.  Leaving those in the cache is most of why they are quick.
 *
 * Letting the array cache answer instead of L2 - GLC without DLC, which the ISA
 * allows and calls coherent for stores - was tried and changed the rate by
 * nothing at all, so the weaker guarantee buys nothing and is not taken.
 */
static void knod_map_bypass_l0(struct knod_bpf_priv *priv,
			       struct knod_insn_meta *meta, u32 first)
{
	u32 i;

	for (i = first; i < meta->amdgpu_insns; i++) {
		struct amdgcn_insn *insn = &meta->amdgpu_insn[i];

		if (insn->type != AMDGCN_INSN_TYPE_FLAT)
			continue;
		if (priv->isa_version == 12) {
			struct amdgcn_gfx12_vflat *g = (void *)&insn->gfx11;

			if (g->op >= GFX11_GLOBAL_STORE_B8)
				continue;
			g->scope = GFX12_SCOPE_DEV;
		} else if (priv->isa_version == 11) {
			if (insn->gfx11.flat.op >= GFX11_GLOBAL_STORE_B8)
				continue;
			insn->gfx11.flat.glc = 1;
			insn->gfx11.flat.dlc = 1;
		} else if (priv->isa_version == 10) {
			if (insn->gfx10.flat.op >= GFX10_GLOBAL_STORE_BYTE)
				continue;
			insn->gfx10.flat.glc = 1;
			insn->gfx10.flat.dlc = 1;
		} else {
			WARN_ON_ONCE(1);
		}
	}
}

/* Apply the RDNA NC packet-store policy only to ranges the verifier proved
 * access packet memory. Loads and unrelated memory retain their existing
 * cache policy. GFX11 stores are device scope regardless of GLC, but keep the
 * explicit GLC/SLC/DLC policy paired with the generation-specific encoding.
 */
static void knod_packet_store_cache_policy(struct knod_bpf_priv *priv,
					   struct knod_insn_meta *meta,
					   u32 first)
{
	u32 i;

	if (priv->isa_version < 10 || priv->isa_version > 12 ||
	    knod_bpf_jit_engine != 1)
		return;
	for (i = first; i < meta->amdgpu_insns; i++) {
		struct amdgcn_insn *insn = &meta->amdgpu_insn[i];

		if (insn->type != AMDGCN_INSN_TYPE_FLAT)
			continue;
		if (priv->isa_version == 12) {
			struct amdgcn_gfx12_vflat *g = (void *)&insn->gfx11;

			if (g->seg == GFX11_FLAT_SEG_GLOBAL &&
			    g->op >= GFX11_GLOBAL_STORE_B8 &&
			    g->op <= GFX11_GLOBAL_STORE_B128) {
				g->scope = GFX12_SCOPE_DEV;
				g->th = 0;
			}
		} else if (priv->isa_version == 11) {
			if (insn->gfx11.flat.seg != GFX11_FLAT_SEG_GLOBAL)
				continue;
			switch (insn->gfx11.flat.op) {
			case GFX11_GLOBAL_STORE_B8:
			case GFX11_GLOBAL_STORE_B16:
			case GFX11_GLOBAL_STORE_B32:
			case GFX11_GLOBAL_STORE_B64:
			case GFX11_GLOBAL_STORE_B96:
			case GFX11_GLOBAL_STORE_B128:
				/* RDNA3's DLC is the MALL's, and 1 does
				 * not allocate there: every packet store
				 * would go to DRAM.  The MALL is by the
				 * memory, so the NIC sees what is in it.
				 */
				insn->gfx11.flat.glc = 1;
				insn->gfx11.flat.slc = 0;
				insn->gfx11.flat.dlc = 0;
				break;
			default:
				break;
			}
		} else {
			if (insn->gfx10.flat.seg != GFX10_FLAT_SEG_GLOBAL)
				continue;
			switch (insn->gfx10.flat.op) {
			case GFX10_GLOBAL_STORE_BYTE:
			case GFX10_GLOBAL_STORE_SHORT:
			case GFX10_GLOBAL_STORE_DWORD:
			case GFX10_GLOBAL_STORE_DWORDX2:
			case GFX10_GLOBAL_STORE_DWORDX3:
			case GFX10_GLOBAL_STORE_DWORDX4:
				insn->gfx10.flat.glc = 1;
				insn->gfx10.flat.slc = 0;
				insn->gfx10.flat.dlc = 1;
				break;
			default:
				break;
			}
		}
	}
}

static void knod_wait_vmcnt(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta)
{
	knod_emit(priv, meta, s_waitcnt_vmcnt);
}

static void knod_mov64_imm(struct knod_bpf_priv *priv,
			  struct knod_insn_meta *meta,
			  int d, u64 imm64)
{
	struct amdgcn_param32 param[2];

	knod_vset32(&param[0], d);
	knod_iset32(&param[1], imm64 & ~0U);
	knod_emit(priv, meta, v_mov_b32_e32, param[0], param[1]);
	knod_vset32(&param[0], d + 1);
	knod_iset32(&param[1], imm64 >> 32);
	knod_emit(priv, meta, v_mov_b32_e32, param[0], param[1]);
}

static void knod_mov32(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param32 dst,
		      struct amdgcn_param32 src)
{
	knod_emit(priv, meta, v_mov_b32_e32, dst, src);
}

void knod_mov64(struct knod_bpf_priv *priv,
	       struct knod_insn_meta *meta,
	       struct amdgcn_param64 dst,
	       struct amdgcn_param64 src)
{
	knod_mov32(priv, meta, dst.lo, src.lo);
	knod_mov32(priv, meta, dst.hi, src.hi);
}

static void knod_add64(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param64 dst,
		      struct amdgcn_param64 src0,
		      struct amdgcn_param64 src1)
{
	knod_emit(priv, meta, v_add_co_u32, dst.lo, src0.lo, src1.lo);
	knod_emit(priv, meta, v_add_co_ci_u32_e32, dst.hi, src0.hi,
		  src1.hi);
}

/* No carry out/in */
static void knod_add32(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param32 dst,
		      struct amdgcn_param32 src0,
		      struct amdgcn_param32 src1)
{
	knod_emit(priv, meta, v_add_u32, dst, src0, src1);
}

static void knod_xor32(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param32 dst,
		      struct amdgcn_param32 src0,
		      struct amdgcn_param32 src1)
{
	knod_emit(priv, meta, v_xor_b32_e32, dst, src0, src1);
}

static void knod_bfe32(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta,
			   struct amdgcn_param32 dst,
			   struct amdgcn_param32 src0,
			   struct amdgcn_param32 src1,
			   struct amdgcn_param32 src2)
{
	knod_emit(priv, meta, v_bfe_u32, dst, src0, src1, src2);
}

static void knod_bfi32(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta,
			   struct amdgcn_param32 dst,
			   struct amdgcn_param32 src0,
			   struct amdgcn_param32 src1,
			   struct amdgcn_param32 src2)
{
	knod_emit(priv, meta, v_bfi_b32, dst, src0, src1, src2);
}

static void knod_lshrrev32(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta,
			   struct amdgcn_param32 dst,
			   struct amdgcn_param32 src0,
			   struct amdgcn_param32 src1)
{
	knod_emit(priv, meta, v_lshrrev_b32, dst, src0, src1);
}

static void knod_lshrrev64(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta,
			   struct amdgcn_param64 dst,
			   struct amdgcn_param64 src0,
			   struct amdgcn_param64 src1)
{
	knod_emit(priv, meta, v_lshrrev_b64, dst, src0, src1);
}

static void knod_ashrrev32(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta,
			   struct amdgcn_param32 dst,
			   struct amdgcn_param32 src0,
			   struct amdgcn_param32 src1)
{
	knod_emit(priv, meta, v_ashrrev_i32, dst, src0, src1);
}

static void knod_ashrrev64(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta,
			   struct amdgcn_param64 dst,
			   struct amdgcn_param64 src0,
			   struct amdgcn_param64 src1)
{
	knod_emit(priv, meta, v_ashrrev_i64, dst, src0, src1);
}

static void knod_lshlrev32(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta,
			   struct amdgcn_param32 dst,
			   struct amdgcn_param32 src0,
			   struct amdgcn_param32 src1)
{
	knod_emit(priv, meta, v_lshlrev_b32, dst, src0, src1);
}

static void knod_lshlrev64(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta,
			   struct amdgcn_param64 dst,
			   struct amdgcn_param64 src0,
			   struct amdgcn_param64 src1)
{
	knod_emit(priv, meta, v_lshlrev_b64, dst, src0, src1);
}

/* No carry out/in */
static void knod_sub32(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param32 dst,
		      struct amdgcn_param32 src0,
		      struct amdgcn_param32 src1)
{
	knod_emit(priv, meta, v_sub_u32, dst, src0, src1);
}

static void knod_and32(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param32 dst,
		      struct amdgcn_param32 src0,
		      struct amdgcn_param32 src1)
{
	knod_emit(priv, meta, v_and_b32_e32, dst, src0, src1);
}

static void knod_and64(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param64 dst,
		      struct amdgcn_param64 src0,
		      struct amdgcn_param64 src1)
{
	knod_and32(priv, meta, dst.lo, src0.lo, src1.lo);
	knod_and32(priv, meta, dst.hi, src0.hi, src1.hi);
}

static void knod_or32(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param32 dst,
		      struct amdgcn_param32 src0,
		      struct amdgcn_param32 src1)
{
	knod_emit(priv, meta, v_or_b32_e32, dst, src0, src1);
}

static void knod_sub64(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param64 dst,
		      struct amdgcn_param64 src0,
		      struct amdgcn_param64 src1)
{
	knod_emit(priv, meta, v_sub_co_u32, dst.lo, src0.lo, src1.lo);
	knod_emit(priv, meta, v_sub_co_ci_u32_e32, dst.hi, src0.hi,
		  src1.hi);
}

static void knod_mul_lo32(struct knod_bpf_priv *priv,
			 struct knod_insn_meta *meta,
			 struct amdgcn_param32 dst,
			 struct amdgcn_param32 src1,
			 struct amdgcn_param32 src2)
{
	knod_emit(priv, meta, v_mul_lo_u32, dst, src1, src2);
}

static void knod_mul_hi32(struct knod_bpf_priv *priv,
			 struct knod_insn_meta *meta,
			 struct amdgcn_param32 dst,
			 struct amdgcn_param32 src1,
			 struct amdgcn_param32 src2)
{
	knod_emit(priv, meta, v_mul_hi_u32, dst, src1, src2);
}

static void knod_mul64(struct knod_bpf_priv *priv,
		      struct knod_insn_meta *meta,
		      struct amdgcn_param64 dst,
		      struct amdgcn_param64 src1,
		      struct amdgcn_param64 src2,
		      struct amdgcn_param64 tmp)
{
	/*
	 * v_mul_lo_u32 v1, v2, v1
	 * v_mul_hi_u32 v5, v2, v0
	 * v_mul_lo_u32 v3, v3, v0
	 * v_mul_lo_u32 v0, v2, v0
	 * v_add_u32_e32 v1, v5, v1
	 * v_add_u32_e32 v1, v1, v3
	 *
	 * v[0:1] = src1, dst
	 * v[2:3] = src2
	 * v5 = tmp
	 */

	/* v_mul_lo_u32 v1, v2, v1 */
	knod_mul_lo32(priv, meta, src2.hi, src1.lo, src2.hi);
	/* v_mul_hi_u32 v5, v2, v0 */
	knod_mul_hi32(priv, meta, tmp.lo, src1.lo, src2.lo);
	/* v_mul_lo_u32 v3, v3, v0 */
	knod_mul_lo32(priv, meta, src1.hi, src1.hi, src2.lo);
	/* v_mul_lo_u32 v0, v2, v0 */
	knod_mul_lo32(priv, meta, src1.lo, src1.lo, src2.lo);
	/* v_add_u32_e32 v1, v5, v1 */
	knod_add32(priv, meta, src2.lo, tmp.lo, src2.hi);
	/* v_add_u32_e32 v1, v1, v3 */
	knod_add32(priv, meta, src1.hi, src2.lo, src1.hi);
	knod_mov32(priv, meta, dst.lo, src1.lo);
	knod_mov32(priv, meta, dst.hi, src1.hi);
}

static u64 knod_bpf_map_gaddr(struct knod_bpf_priv *priv, int id)
{
	struct knod_dev *knodev = priv->knodev;
	struct knod_bpf_map *knod_map;
	struct knod_mem *mem;

	mutex_lock(&knodev->lock);
	list_for_each_entry(knod_map, &knodev->accel->xdp.bound_maps, list) {
		if (knod_map->offmap->map.id == id) {
			mem = knod_map->mem;
			mutex_unlock(&knodev->lock);
			return (u64)mem->gaddr;
		}
	}
	mutex_unlock(&knodev->lock);

	return 0;
}

static struct knod_bpf_map *knod_bpf_map_find(struct knod_bpf_priv *priv,
					      int id)
{
	struct knod_dev *knodev = priv->knodev;
	struct knod_bpf_map *knod_map;

	mutex_lock(&knodev->lock);
	list_for_each_entry(knod_map, &knodev->accel->xdp.bound_maps, list) {
		if (knod_map->offmap->map.id == id) {
			mutex_unlock(&knodev->lock);
			return knod_map;
		}
	}
	mutex_unlock(&knodev->lock);

	return NULL;
}

static u64 knod_bpf_get_map_gaddr(struct knod_bpf_priv *priv,
				  struct knod_insn_meta *meta1,
				  struct knod_insn_meta *meta2)
{
	struct bpf_map *map;

	map = (void *)(unsigned long)((u32)meta1->insn.imm |
			(u64)meta2->insn.imm << 32);

	return knod_bpf_map_gaddr(priv, map->id);
}

static int knod_bpf_get_map_id(struct knod_bpf_priv *priv,
			       struct knod_insn_meta *meta1,
			       struct knod_insn_meta *meta2)
{
	struct bpf_map *map;

	map = (void *)(unsigned long)((u32)meta1->insn.imm |
			(u64)meta2->insn.imm << 32);

	return map->id;
}

/* Call a blob routine whose arguments are in place, by the calling
 * convention knod_blob.h sets out; its results come back from v0.  The
 * routine itself goes in once, after the program, and
 * knod_bpf_link_callees() points the call at it.
 */
void knod_bpf_emit_call(struct knod_bpf_priv *priv,
			struct knod_insn_meta *meta,
			const u32 *code, u32 size)
{
	struct amdgcn_param32 p32[2];
	u32 guard, call, add, i, n, c;

	for (c = 0; c < KNOD_META_CALLEES && meta->callee[c].size; c++)
		;
	if (WARN_ON_ONCE(c == KNOD_META_CALLEES))
		return;

	/* The queue, which a percpu map's instance is, and which a call
	 * before this one may have taken.
	 */
	knod_sset32(&p32[0], KNOD_AMDGPU_WORKGROUP_ID_Y_SREG);
	knod_sset32(&p32[1], KNOD_BLOB_PRO_QUEUE_SREG);
	knod_emit(priv, meta, s_mov_b32, p32[0], p32[1]);

	/* Scalar instructions are not masked, so a routine entered with no live
	 * lane still runs - and one that elects a lane with mbcnt, or spins on
	 * a lock, does not come back out.  Branch over the call.
	 */
	guard = meta->amdgpu_insns;
	emit_s_cbranch_execz(priv->isa_version, &meta->amdgpu_insn[guard], 0);
	meta->amdgpu_insns++;
	call = meta->amdgpu_insns;

	/* s_getpc gives the address of the add after it; the add's literal
	 * becomes the distance from there to the routine.
	 */
	knod_emit(priv, meta, s_getpc_b64, KNOD_AMDGPU_TMP_SREG0_LO);
	knod_sset32(&p32[0], KNOD_AMDGPU_TMP_SREG0_LO);
	knod_iset32(&p32[1], 0x7fffffff);
	add = meta->amdgpu_insns;
	knod_emit(priv, meta, s_add_u32, p32[0], p32[0], p32[1]);
	knod_sset32(&p32[0], KNOD_AMDGPU_TMP_SREG0_HI);
	knod_iset32(&p32[1], 0);
	knod_emit(priv, meta, s_addc_u32, p32[0], p32[0], p32[1]);
	knod_emit(priv, meta, s_swappc_b64, 30, KNOD_AMDGPU_TMP_SREG0_LO);

	for (i = call, n = 0; i < meta->amdgpu_insns; i++)
		n += meta->amdgpu_insn[i].size;
	emit_s_cbranch_execz(priv->isa_version, &meta->amdgpu_insn[guard],
			     n / 4);

	meta->callee[c].code = code;
	meta->callee[c].size = size;
	for (i = 0, n = 0; i < add; i++)
		n += meta->amdgpu_insn[i].size;
	meta->callee[c].patch = n + 4;
}

/* v@to = v@from, a pair */
static void knod_bpf_mov_pair(struct knod_bpf_priv *priv,
			      struct knod_insn_meta *meta, int to, int from)
{
	struct amdgcn_param32 dst, src;

	knod_vset32(&dst, to);
	knod_vset32(&src, from);
	knod_mov32(priv, meta, dst, src);
	knod_vset32(&dst, to + 1);
	knod_vset32(&src, from + 1);
	knod_mov32(priv, meta, dst, src);
}

/*
 * bpf_xdp_adjust_head() and bpf_xdp_adjust_tail(), by the blob's routines:
 * r2 is the move, and the packet's start or end comes back with r0.  The
 * tailroom the stack needs past a frame's end is the kernel's to know, so it
 * goes as an argument.
 */
static bool knod_bpf_xdp_adjust(struct knod_bpf_priv *priv,
				struct knod_insn_meta *meta, bool head)
{
	u32 kind = head ? KNOD_BLOB_XDP_ADJUST_HEAD : KNOD_BLOB_XDP_ADJUST_TAIL;
	int moves = head ? KNOD_AMDGPU_DATA_VREG_LO :
			   KNOD_AMDGPU_DATA_END_VREG_LO;
	struct amdgcn_param32 dst, src;
	const u32 *code;
	u32 size;

	code = knod_blob_find(&priv->blob, kind, 0, &size);
	if (!code) {
		pr_warn_once("knod_bpf: blob has no %s\n",
			     knod_blob_kind_name(kind));
		return false;
	}

	knod_vset32(&dst, 0);
	knod_sset32(&src, KNOD_AMDGPU_PARAM_SREG_LO);
	knod_mov32(priv, meta, dst, src);
	knod_vset32(&dst, 1);
	knod_sset32(&src, KNOD_AMDGPU_PARAM_SREG_HI);
	knod_mov32(priv, meta, dst, src);
	knod_bpf_mov_pair(priv, meta, 2, KNOD_AMDGPU_PAGE_BASE_VREG_LO);
	knod_bpf_mov_pair(priv, meta, 4, KNOD_AMDGPU_DATA_VREG_LO);
	knod_bpf_mov_pair(priv, meta, 6, KNOD_AMDGPU_DATA_END_VREG_LO);
	knod_vset32(&dst, 8);
	knod_vset32(&src, KNOD_AMDGPU_OFF_VREG);
	knod_mov32(priv, meta, dst, src);
	knod_vset32(&dst, 9);
	knod_mov32(priv, meta, dst, bpf_reg64[BPF_REG_2].lo);
	knod_vset32(&dst, 10);
	knod_iset32(&src, SKB_DATA_ALIGN(sizeof(struct skb_shared_info)));
	knod_mov32(priv, meta, dst, src);

	knod_bpf_emit_call(priv, meta, code, size);

	knod_bpf_mov_pair(priv, meta, KNOD_BPF_VREG(BPF_REG_0), 0);
	knod_bpf_mov_pair(priv, meta, moves, 2);
	return true;
}

/* BPF_DIV and BPF_MOD, by the blob's routines - the GPU has no divide: the
 * dividend in v[0:1], the divisor - src, or the immediate sign-extended - in
 * v[2:3], the result back in v[0:1].
 */
static bool knod_bpf_divmod_call(struct knod_bpf_priv *priv,
				 struct knod_insn_meta *meta, bool mod)
{
	static const u32 kinds[2][2][2] = {	/* [signed][mod][64-bit] */
		{ { KNOD_BLOB_DIV32, KNOD_BLOB_DIV64 },
		  { KNOD_BLOB_MOD32, KNOD_BLOB_MOD64 } },
		{ { KNOD_BLOB_SDIV32, KNOD_BLOB_SDIV64 },
		  { KNOD_BLOB_SMOD32, KNOD_BLOB_SMOD64 } },
	};
	bool alu64 = BPF_CLASS(meta->insn.code) == BPF_ALU64;
	int d = meta->insn.dst_reg, s = meta->insn.src_reg;
	u32 kind = kinds[meta->insn.off == 1][mod][alu64];
	struct amdgcn_param32 dst, imm;
	const u32 *code;
	u32 size;

	code = knod_blob_find(&priv->blob, kind, 0, &size);
	if (!code) {
		pr_warn_once("knod_bpf: blob has no %s\n",
			     knod_blob_kind_name(kind));
		return false;
	}

	knod_bpf_mov_pair(priv, meta, 0, KNOD_BPF_VREG(d));
	if (BPF_SRC(meta->insn.code) == BPF_X) {
		knod_bpf_mov_pair(priv, meta, 2, KNOD_BPF_VREG(s));
	} else {
		knod_vset32(&dst, 2);
		knod_iset32(&imm, meta->insn.imm);
		knod_mov32(priv, meta, dst, imm);
		knod_vset32(&dst, 3);
		knod_iset32(&imm, meta->insn.imm < 0 ? -1 : 0);
		knod_mov32(priv, meta, dst, imm);
	}

	knod_bpf_emit_call(priv, meta, code, size);
	knod_bpf_mov_pair(priv, meta, KNOD_BPF_VREG(d), 0);
	return true;
}

/* @size bytes of @cache at @off, zero-extended into one 32-bit register.
 *
 * Three bytes have no load of their own.  Where they fit inside a dword the
 * bitfield extract takes them; where they straddle one, the dword load brings
 * the byte past the end along and it is masked off.  That byte matters: a key
 * is hashed a dword at a time and the host hashed only the key, so anything
 * carried in past its end lands the two on different buckets.
 */
/* Both accessors below reach exactly two consecutive dwords, cache[off / 4]
 * and the one after it, so a two-register window is all it takes to run them
 * unchanged against a stack that lives in scratch.  Returning the window
 * biased by the dword index is what lets the bodies keep indexing absolutely.
 */
/* Where a stack byte lives in LDS.  The stack is the top max_stack_off bytes of
 * the 512, laid out slot-major - every lane's dword N side by side - so the
 * offset is the slot's distance from the bottom of what is used, times the
 * workgroup.  The size check at finalisation keeps this under sixteen bits.
 */
static u16 knod_bpf_lds_off(struct knod_bpf_priv *priv,
			    struct knod_insn_meta *meta, int off)
{
	if (off < priv->lds_stack_base)
		pr_warn("knod_bpf: stack byte %d is below the tracked base %d (max_stack_off %d) at bpf insn %d code 0x%02x off %d\n",
			off, priv->lds_stack_base,
			priv->knod_prog ? priv->knod_prog->max_stack_off : -1,
			meta->bpf_insn_idx, meta->insn.code, meta->insn.off);
	return (off - priv->lds_stack_base) * priv->wg_size;
}

static struct amdgcn_param32 *knod_bpf_stack_win(struct knod_bpf_priv *priv,
						 struct knod_insn_meta *meta,
						 struct amdgcn_param32 *win,
						 int off, bool load)
{
	knod_vset32(&win[0],
		    knod_bpf_lds_vreg(priv, KNOD_AMDGPU_STACK_WIN_VREG0));
	knod_vset32(&win[1],
		    knod_bpf_lds_vreg(priv, KNOD_AMDGPU_STACK_WIN_VREG1));

	if (load && priv->stack_scratch) {
		int o = (off & ~3) - priv->lds_stack_base;

		knod_emit(priv, meta, scratch_load_dword, win[0], o);
		knod_emit(priv, meta, scratch_load_dword, win[1], o + 4);
		knod_wait_vmcnt(priv, meta);
	} else if (load) {
		struct amdgcn_param32 base;

		knod_vset32(&base,
			    knod_bpf_lds_vreg(priv,
					       KNOD_AMDGPU_LDS_BASE_VREG));
		knod_emit(priv, meta, ds_read_b32, win[0], base,
			  knod_bpf_lds_off(priv, meta, off & ~3));
		knod_emit(priv, meta, ds_read_b32, win[1], base,
			  knod_bpf_lds_off(priv, meta, (off & ~3) + 4));
		knod_emit(priv, meta, s_waitcnt_lgkmcnt);
	}

	return win - (off / 4);
}

static void knod_bpf_stack_win_flush(struct knod_bpf_priv *priv,
				     struct knod_insn_meta *meta,
				     struct amdgcn_param32 *win, int off)
{
	struct amdgcn_param32 base;

	if (priv->stack_scratch) {
		int o = (off & ~3) - priv->lds_stack_base;

		knod_emit(priv, meta, scratch_store_dword, win[0], o);
		knod_emit(priv, meta, scratch_store_dword, win[1], o + 4);
		return;
	}
	knod_vset32(&base,
		    knod_bpf_lds_vreg(priv, KNOD_AMDGPU_LDS_BASE_VREG));
	knod_emit(priv, meta, ds_write_b32, base, win[0],
		  knod_bpf_lds_off(priv, meta, off & ~3));
	knod_emit(priv, meta, ds_write_b32, base, win[1],
		  knod_bpf_lds_off(priv, meta, (off & ~3) + 4));
}

static void __knod_bpf_load_size32(struct knod_bpf_priv *priv,
				   struct knod_insn_meta *meta,
				   struct amdgcn_param32 dst,
				   struct amdgcn_param32 *cache,
				   int size, int off);

void knod_bpf_load_size32(struct knod_bpf_priv *priv,
			  struct knod_insn_meta *meta,
			  struct amdgcn_param32 dst,
			  struct amdgcn_param32 *cache,
			  int size, int off)
{
	struct amdgcn_param32 win[2];

	if (cache == stack)
		cache = knod_bpf_stack_win(priv, meta, win, off, true);

	__knod_bpf_load_size32(priv, meta, dst, cache, size, off);
}

static void __knod_bpf_load_size32(struct knod_bpf_priv *priv,
				 struct knod_insn_meta *meta,
				 struct amdgcn_param32 dst,
				 /* packet or stack */
				 struct amdgcn_param32 *cache,
				 int size, int off)
{
	struct amdgcn_param32 p32[2];

	if (size == 3 && (off % 4) <= 1) {
		knod_iset32(&p32[0], (off % 4) * 8);
		knod_iset32(&p32[1], 24);
		knod_bfe32(priv, meta, dst, cache[off / 4], p32[0], p32[1]);
		return;
	}

	switch (size) {
	case 3:
	case sizeof(unsigned int):
		if ((off % 4) == 0) {
			knod_mov32(priv, meta, dst, cache[off / 4]);
		} else if ((off % 4) == 1) {
			knod_iset32(&p32[0], 8);
			knod_lshrrev32(priv, meta, r32[0], p32[0],
					   cache[off / 4]);
			knod_iset32(&p32[0], 24);
			knod_lshlrev32(priv, meta, dst, p32[0],
					   cache[(off / 4) + 1]);
			knod_or32(priv, meta, dst, dst, r32[0]);
		} else if ((off % 4) == 2) {
			knod_iset32(&p32[0], 16);
			knod_lshrrev32(priv, meta, r32[0], p32[0],
					   cache[off / 4]);
			knod_lshlrev32(priv, meta, dst, p32[0],
					   cache[(off / 4) + 1]);
			knod_or32(priv, meta, dst, dst, r32[0]);
		} else {
			knod_iset32(&p32[0], 24);
			knod_lshrrev32(priv, meta, r32[0], p32[0],
					   cache[off / 4]);
			knod_iset32(&p32[0], 8);
			knod_lshlrev32(priv, meta, dst, p32[0],
					   cache[(off / 4) + 1]);
			knod_or32(priv, meta, dst, dst, r32[0]);
		}
		if (size == 3) {
			knod_iset32(&p32[0], 0xffffff);
			knod_and32(priv, meta, dst, dst, p32[0]);
		}
		break;
	case sizeof(unsigned short):
		if ((off % 4) == 3) {
			knod_iset32(&p32[0], 24);
			knod_iset32(&p32[1], 8);
			knod_bfe32(priv, meta, r64[0].lo, cache[off / 4],
				       p32[0], p32[1]);
			knod_iset32(&p32[0], 0);
			knod_bfe32(priv, meta, r64[0].hi,
				       cache[(off / 4) + 1], p32[0], p32[1]);
			/* dst = (r64[0].hi << 8) | r64[0].lo. */
			knod_emit(priv, meta, v_lshl_or_b32, dst,
				  r64[0].hi, p32[1], r64[0].lo);
		} else {
			if (!(off % 4))
				knod_iset32(&p32[0], 0);
			else if ((off % 4) == 1)
				knod_iset32(&p32[0], 8);
			else if ((off % 4) == 2)
				knod_iset32(&p32[0], 16);
			knod_iset32(&p32[1], 16);
			knod_bfe32(priv, meta, dst, cache[off / 4],
				       p32[0], p32[1]);
		}
		break;
	case sizeof(unsigned char):
		if ((off % 4) == 0)
			knod_iset32(&p32[0], 0);
		else if ((off % 4) == 1)
			knod_iset32(&p32[0], 8);
		else if ((off % 4) == 2)
			knod_iset32(&p32[0], 16);
		else
			knod_iset32(&p32[0], 24);
		knod_iset32(&p32[1], 8);
		knod_bfe32(priv, meta, dst, cache[off / 4], p32[0],
			       p32[1]);
		break;
	default:
		WARN_ON_ONCE(1);
		break;
	}
}

void knod_bpf_load_size(struct knod_bpf_priv *priv,
		       struct knod_insn_meta *meta,
		       struct amdgcn_param64 *dst,
		       /* packet or stack */
		       struct amdgcn_param32 *cache,
		       int size, int off)
{
	struct amdgcn_param32 p32;

	knod_jit_dbg(" %d: off = %d off_4 = %d size = %d\n", meta->bpf_insn_idx,
		off, off%4, size);

	if (size == sizeof(unsigned long)) {
		knod_bpf_load_size32(priv, meta, dst->lo, cache, 4, off);
		knod_bpf_load_size32(priv, meta, dst->hi, cache, 4, off + 4);
		return;
	}

	knod_bpf_load_size32(priv, meta, dst->lo, cache, size, off);
	knod_iset32(&p32, 0);
	knod_mov32(priv, meta, dst->hi, p32);
}

/* GFX10/11 queues enable unaligned accesses before code is submitted. */
static void knod_bpf_store_packet_imm(struct knod_bpf_priv *priv,
				  struct knod_insn_meta *meta,
				  struct amdgcn_param64 value,
				  struct amdgcn_param64 base, int off, int size)
{
	struct amdgcn_param64 data;

	knod_vset64(&data, KNOD_AMDGPU_TMP_VREG0_LO);
	knod_mov64(priv, meta, data, value);
	if (size == 2)
		knod_emit(priv, meta, global_store_short, data.lo, base.lo, off);
	else if (size == 4)
		knod_emit(priv, meta, global_store_dword, data.lo, base.lo, off);
	else
		knod_emit(priv, meta, global_store_dwordx2, data.lo, base.lo, off);
}

static void knod_bpf_ktime_get_ns(struct knod_bpf_priv *priv,
				 struct knod_insn_meta *meta)
{
	struct amdgcn_param32 p[2];

	knod_sset32(&p[0], KNOD_AMDGPU_TMP_SREG0_LO);
	knod_sset32(&p[1], KNOD_AMDGPU_PARAM_SREG_LO);
	knod_emit(priv, meta, s_load_dwordx2, p[0], p[1],
		  offsetof(struct knod_bpf_param, ktime_ns));

	knod_emit(priv, meta, s_waitcnt_lgkmcnt);

	knod_sset32(&p[0], KNOD_AMDGPU_TMP_SREG0_LO);
	knod_mov32(priv, meta, bpf_reg64[0].lo, p[0]);
	knod_sset32(&p[0], KNOD_AMDGPU_TMP_SREG0_HI);
	knod_mov32(priv, meta, bpf_reg64[0].hi, p[0]);
}

enum knod_blob_op {
	KNOD_BLOB_OP_LOOKUP,
	KNOD_BLOB_OP_UPDATE,
	KNOD_BLOB_OP_DELETE,
};

/* Helper arguments are pointers, not necessarily addresses in the BPF stack.
 * Keep stack and packet reads in their software caches; map values use the
 * runtime BPF address, including any offset already added by the program.
 * R5 is caller-clobbered and is not used by the map emitters.
 */
static void knod_bpf_load_arg32(struct knod_bpf_priv *priv,
				struct knod_insn_meta *meta,
				struct amdgcn_param32 dst,
				int arg, int off, int len)
{
	const struct knod_bpf_reg_state *state =
		arg == 2 ? &meta->kreg : &meta->vreg;
	const struct bpf_reg_state *reg = &state->reg;
	struct amdgcn_param32 tmp = bpf_reg64[5].lo, shift;
	const struct bpf_map *map = reg->map_ptr;
	u32 first = meta->amdgpu_insns;
	bool aligned = false;
	int i;

	if (base_type(reg->type) == PTR_TO_STACK) {
		knod_bpf_load_size32(priv, meta, dst, stack, len,
				     512 + state->stack_off + off);
		return;
	}

	/* GFX10 dword loads require an aligned effective address.  Array
	 * elements and HASH values need their layout included in that proof.
	 * For other addresses use byte loads, never read beyond the argument.
	 */
	if (base_type(reg->type) == PTR_TO_MAP_VALUE && map &&
	    tnum_is_const(reg->var_off)) {
		u64 bias = reg->var_off.value + off;

		if (knod_bpf_map_type_hash(map->map_type))
			aligned = !((knod_bpf_hash_value_off(map->key_size) +
				     bias) & 3);
		else if (map->map_type == BPF_MAP_TYPE_ARRAY ||
			 map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY)
			aligned = !(map->value_size & 3) && !(bias & 3);
	}
	if (aligned && len == 4) {
		knod_emit(priv, meta, global_load_dword, dst,
			  bpf_reg64[arg].lo, off);
		knod_wait_vmcnt(priv, meta);
	} else {
		knod_emit(priv, meta, global_load_ubyte, dst,
			  bpf_reg64[arg].lo, off);
		knod_wait_vmcnt(priv, meta);
		for (i = 1; i < len; i++) {
			knod_emit(priv, meta, global_load_ubyte, tmp,
				  bpf_reg64[arg].lo, off + i);
			knod_wait_vmcnt(priv, meta);
			knod_iset32(&shift, i * 8);
			knod_lshlrev32(priv, meta, tmp, shift, tmp);
			knod_or32(priv, meta, dst, dst, tmp);
		}
	}
	knod_map_bypass_l0(priv, meta, first);
}

static void knod_bpf_load_arg(struct knod_bpf_priv *priv,
			      struct knod_insn_meta *meta,
			      struct amdgcn_param64 *dst,
			      int arg, int off, int len)
{
	struct amdgcn_param32 zero;

	knod_bpf_load_arg32(priv, meta, dst->lo, arg, off, min(len, 4));
	if (len > 4)
		knod_bpf_load_arg32(priv, meta, dst->hi, arg, off + 4, len - 4);
	else {
		knod_iset32(&zero, 0);
		knod_mov32(priv, meta, dst->hi, zero);
	}
}

/* Gather exactly @len bytes into a call's arguments from v@vreg on. */
static void knod_bpf_stage_arg(struct knod_bpf_priv *priv,
			       struct knod_insn_meta *meta, int vreg,
			       int arg, int len)
{
	struct amdgcn_param64 pair;
	int off = 0, n;

	while (len > 0) {
		n = min(len, 8);
		knod_vset64(&pair, vreg);
		knod_bpf_load_arg(priv, meta, &pair, arg, off, n);
		vreg += 2;
		off += n;
		len -= n;
	}
}

/* Which routine does this, if the blob has one.  A value that is not a whole
 * number of dwords has no routine: an array packs its elements value_size
 * apart, so the tail would have to be cut out of a register chosen at run
 * time, which a prebuilt routine cannot do.
 */
static bool knod_bpf_map_blob_kind(const struct knod_bpf_map_obj *obj,
				   enum knod_blob_op op, u32 *kind, u32 *batches)
{
	static const u32 by_type_op[4][3] = {
		[0] = { KNOD_BLOB_LOOKUP_ARRAY, KNOD_BLOB_UPDATE_ARRAY,
			KNOD_BLOB_DELETE_ARRAY },
		[1] = { KNOD_BLOB_LOOKUP_PERCPU_ARRAY,
			KNOD_BLOB_UPDATE_PERCPU_ARRAY,
			KNOD_BLOB_DELETE_PERCPU_ARRAY },
		[2] = { KNOD_BLOB_LOOKUP_HASH, KNOD_BLOB_UPDATE_HASH,
			KNOD_BLOB_DELETE_HASH },
		/* Delete is element-level (values do not matter), so it reuses
		 * the plain-hash routine.  Update writes only this instance's
		 * value slot; the other slots stay zero because the host clears an
		 * element's value region before returning it to the free list.
		 */
		[3] = { KNOD_BLOB_LOOKUP_PERCPU_HASH,
			KNOD_BLOB_UPDATE_PERCPU_HASH,
			KNOD_BLOB_DELETE_HASH },
	};
	unsigned int row;

	switch (obj->map_type) {
	case BPF_MAP_TYPE_ARRAY:
		row = 0;
		*batches = 0;
		break;
	case BPF_MAP_TYPE_PERCPU_ARRAY:
		row = 1;
		*batches = 0;
		break;
	case BPF_MAP_TYPE_HASH:
	case BPF_MAP_TYPE_LRU_HASH:
		row = 2;
		*batches = DIV_ROUND_UP(obj->key_size, 4);
		break;
	case BPF_MAP_TYPE_PERCPU_HASH:
	case BPF_MAP_TYPE_LRU_PERCPU_HASH:
		row = 3;
		*batches = DIV_ROUND_UP(obj->key_size, 4);
		break;
	default:
		return false;
	}

	if (op != KNOD_BLOB_OP_LOOKUP &&
	    (obj->value_size % 4 ||
	     DIV_ROUND_UP(obj->value_size, 4) > KNOD_BLOB_VALUE_CHUNKS_MAX))
		return false;

	*kind = by_type_op[row][op];

	return true;
}

/*
 * A key the gate is given, in v2 on as a call gathers one, hashed into the
 * @k'th of them.  Multiplied after every dword, so the top bits take in all
 * of them; the top one off, so it is never KNOD_BLOB_KEY_NONE.
 */
void knod_bpf_emit_key_hash(struct knod_bpf_priv *priv,
			    struct knod_insn_meta *meta, int dwords,
			    int k)
{
	struct amdgcn_param32 h, mul, d, key, imm;
	int i;

	knod_vset32(&h, KNOD_AMDGPU_TMP_VREG0_LO);
	knod_vset32(&mul, KNOD_AMDGPU_TMP_VREG0_HI);
	knod_vset32(&key, KNOD_BPF_KEY_VREG(k));
	knod_iset32(&imm, 0x9e3779b1);
	knod_emit(priv, meta, v_mov_b32_e32, mul, imm);
	for (i = 0; i < dwords; i++) {
		knod_vset32(&d, 2 + i);
		if (i)
			knod_emit(priv, meta, v_xor_b32_e32, h, d, h);
		knod_emit(priv, meta, v_mul_lo_u32, h, i ? h : d, mul);
	}
	knod_iset32(&imm, 0x7fffffff);
	knod_emit(priv, meta, v_and_b32_e32, key, imm, h);
}

/* Call the prebuilt routine for this map, by the calling convention
 * knod_blob.h sets out: the descriptor in v[0:1], the key from v2 and an
 * update's value after it, the queue in s13, and the result back in v[0:1],
 * which goes to r0.  The routine itself goes in once, after the program, and
 * knod_bpf_link_callees() points the call at it.
 */
static bool knod_bpf_map_op_blob(struct knod_bpf_priv *priv,
				 struct knod_insn_meta *meta,
				 struct knod_bpf_map *knod_map,
				 enum knod_blob_op op)
{
	const struct knod_bpf_map_obj *obj = knod_map->knod_map_obj;
	struct amdgcn_param32 p32[2];
	u32 kind, batches, size;
	const u32 *code;

	if (!knod_bpf_map_blob_kind(obj, op, &kind, &batches))
		return false;

	code = knod_blob_find(&priv->blob, kind, batches, &size);
	if (!code) {
		pr_warn_once("knod_bpf: blob has no %s for a %u-dword key\n",
			     knod_blob_kind_name(kind), batches);
		return false;
	}

	knod_bpf_stage_arg(priv, meta, 2, 2, obj->key_size);
	if (meta->order_key)
		knod_bpf_emit_key_hash(priv, meta,
				       DIV_ROUND_UP(obj->key_size, 4),
				       meta->order_key - 1);
	if (op == KNOD_BLOB_OP_UPDATE) {
		knod_bpf_stage_arg(priv, meta,
				   2 + DIV_ROUND_UP(obj->key_size, 4), 3,
				   obj->value_size);
		knod_vset32(&p32[0], KNOD_BLOB_UPDATE_FLAGS_VREG(
				    DIV_ROUND_UP(obj->key_size, 4)));
		knod_emit(priv, meta, v_mov_b32_e32, p32[0],
			  bpf_reg64[BPF_REG_4].lo);
	}

	knod_vset32(&p32[0], 0);
	knod_iset32(&p32[1], knod_map->desc_gaddr & ~0U);
	knod_emit(priv, meta, v_mov_b32_e32, p32[0], p32[1]);
	knod_vset32(&p32[0], 1);
	knod_iset32(&p32[1], knod_map->desc_gaddr >> 32);
	knod_emit(priv, meta, v_mov_b32_e32, p32[0], p32[1]);

	knod_bpf_emit_call(priv, meta, code, size);
	knod_bpf_mov_pair(priv, meta, KNOD_BPF_VREG(BPF_REG_0), 0);

	return true;
}

/* True if a prebuilt routine took the operation and the emitter below it can
 * be skipped.
 */
static bool knod_bpf_map_op(struct knod_bpf_priv *priv,
			    struct knod_insn_meta *meta, int map_id,
			    enum knod_blob_op op)
{
	struct knod_bpf_map *knod_map = knod_bpf_map_find(priv, map_id);

	if (!knod_map) {
		WARN_ON_ONCE(1);
		return false;
	}

	return knod_bpf_map_op_blob(priv, meta, knod_map, op);
}

/* A percpu value has one instance per queue, and a queue is one workgroup, so
 * the queue id names the instance.  The same step a lookup takes, for the
 * helpers that reach a value without going through one.
 *
 * r64[1] holds the bucket base and r64[3] is free between the bounds check and
 * the address it is about to be used for.
 */
/* The store of a percpu read-modify-write, as one atomic.
 *
 * A percpu value has one instance per queue, and a queue is one workgroup, so
 * the 256 lanes of it all reach the same copy.  Read it, add, write it back and
 * they each read the same number and one of the results survives; the atomic is
 * what makes every lane's addition land.
 *
 * Counting the lanes and sending their total once is cheaper, but needs them
 * to be adding the same thing to the same place.  Where the key was a constant
 * every lane reaches the same element and that holds; where the program looked
 * one up per packet it does not, and a single atomic would put the whole wave's
 * worth on whichever element the lane that sent it had - which still sums to
 * the right total, and took a per-VIP breakdown to notice.
 */
static void knod_bpf_emit_percpu_add(struct knod_bpf_priv *priv,
				     struct knod_insn_meta *meta)
{
	struct amdgcn_param32 v_tmp, v_tmp_hi, v_zero, s_count, s_exec_lo,
			      s_exec_hi;
	const struct knod_insn_meta *alu = meta->percpu_rmw_add;
	bool is_dw = BPF_SIZE(meta->insn.code) == BPF_DW;
	bool fold = meta->percpu_rmw_uniform;
	int d = meta->insn.dst_reg;

	knod_vset32(&v_tmp, KNOD_AMDGPU_TMP_VREG0_LO);
	knod_vset32(&v_tmp_hi, KNOD_AMDGPU_TMP_VREG0_HI);
	knod_sset32(&s_count, KNOD_AMDGPU_TMP_SREG0_LO);
	knod_sset32(&s_exec_lo, AMDGCN_SREG_EXEC_LO);
	knod_sset32(&s_exec_hi, AMDGCN_SREG_EXEC_LO + 1);
	knod_iset32(&v_zero, 0);

	if (meta->percpu_rmw_swapped) {
		/* The add overwrote the register the amount was in, so take it
		 * back off: what is there now is the amount plus what the map
		 * held, and the map's value is still in the other register.
		 */
		knod_emit(priv, meta, v_sub_u32, v_tmp,
			  bpf_reg64[alu->insn.dst_reg].lo,
			  bpf_reg64[alu->insn.src_reg].lo);
	} else if (BPF_SRC(alu->insn.code) == BPF_K) {
		struct amdgcn_param32 v_imm;

		knod_iset32(&v_imm, alu->insn.imm);
		knod_emit(priv, meta, v_mov_b32_e32, v_tmp, v_imm);
	} else {
		knod_emit(priv, meta, v_mov_b32_e32, v_tmp,
			  bpf_reg64[alu->insn.src_reg].lo);
	}

	if (fold) {
		/* Every lane is adding v_tmp to the same place, so the wave's
		 * total is that times how many of them there are, and the
		 * first of them carries it.
		 */
		knod_emit(priv, meta, s_bcnt1_i32_b64,
			  KNOD_AMDGPU_TMP_SREG0_LO, AMDGCN_SREG_EXEC_LO);
		knod_emit(priv, meta, v_mul_lo_u32, v_tmp, s_count, v_tmp);
		knod_emit(priv, meta, v_mbcnt_lo_u32_b32, v_tmp_hi, s_exec_lo,
			  v_zero);
		knod_emit(priv, meta, v_mbcnt_hi_u32_b32, v_tmp_hi, s_exec_hi,
			  v_tmp_hi);
		knod_emit(priv, meta, v_cmp_eq_u32, v_zero, v_tmp_hi);
		/* The count is spent, so the pair it sat in holds the mask. */
		knod_emit(priv, meta, s_and_saveexec_b64,
			  KNOD_AMDGPU_TMP_SREG0_LO, AMDGCN_SREG_VCC_LO);
	}

	if (is_dw) {
		struct amdgcn_param32 v_31;

		/* The pair the x2 atomic adds is one number, low half first,
		 * so a 32-bit amount goes in the low one and its sign in the
		 * high one.
		 */
		knod_iset32(&v_31, 31);
		knod_emit(priv, meta, v_ashrrev_i32, v_tmp_hi, v_31, v_tmp);
		knod_emit(priv, meta, global_atomic_add_x2, v_tmp,
			  bpf_reg64[d].lo, v_tmp, meta->insn.off, 0);
	} else {
		knod_emit(priv, meta, global_atomic_add, v_tmp,
			  bpf_reg64[d].lo, v_tmp, meta->insn.off, 0);
	}

	if (fold)
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  KNOD_AMDGPU_TMP_SREG0_LO);
}

static void __knod_bpf_store_cache_size(struct knod_bpf_priv *priv,
					struct knod_insn_meta *meta,
					struct amdgcn_param64 *src,
					struct amdgcn_param32 *cache,
					int size, int off);

void knod_bpf_store_cache_size(struct knod_bpf_priv *priv,
			       struct knod_insn_meta *meta,
			       struct amdgcn_param64 *src,
			       struct amdgcn_param32 *cache,
			       int size, int off)
{
	struct amdgcn_param32 win[2];

	if (cache != stack) {
		__knod_bpf_store_cache_size(priv, meta, src, cache, size, off);
		return;
	}

	/* Read-modify-write even when the body writes only one of the pair:
	 * the sub-dword cases merge into what is already there.
	 */
	cache = knod_bpf_stack_win(priv, meta, win, off, true);
	__knod_bpf_store_cache_size(priv, meta, src, cache, size, off);
	knod_bpf_stack_win_flush(priv, meta, win, off);
}

static void __knod_bpf_store_cache_size(struct knod_bpf_priv *priv,
				     struct knod_insn_meta *meta,
				     struct amdgcn_param64 *src,
				     /* packet or stack */
				     struct amdgcn_param32 *cache,
				     int size, int off)
{
	struct amdgcn_param32 p32[2];

	knod_jit_dbg(" %d: off = %d off_4 = %d size = %d\n", meta->bpf_insn_idx,
		off, off%4, size);
	WARN_ON(knod_param_is_literal(src->lo) ||
		knod_param_is_literal(src->hi));
	switch (size) {
	case sizeof(unsigned long):
		if ((off % 4) == 0) {
			knod_mov32(priv, meta,
				       cache[off / 4],
				       src->lo);
			knod_mov32(priv, meta,
				       cache[(off / 4) + 1],
				       src->hi);
		} else if ((off % 4) == 1) {
			WARN_ON_ONCE(1);
		} else if ((off % 4) == 2) {
			WARN_ON_ONCE(1);
		} else {
			WARN_ON_ONCE(1);
		}
		break;
	case sizeof(unsigned int):
		if ((off % 4) == 0) {
			knod_mov32(priv, meta,
				       cache[off / 4],
				       src->lo);
		} else if ((off % 4) == 1) {
			knod_iset64(&p64[0], 8);
			knod_lshlrev64(priv, meta, r64[0], p64[0], *src);

			knod_iset32(&p32[0], 0xffffff00);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[off / 4],
				       r32[2], r64[0].lo, cache[off / 4]);
			knod_iset32(&p32[0], 0x000000ff);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[(off / 4) + 1], r32[2],
				       r64[0].hi, cache[(off / 4) + 1]);
		} else if ((off % 4) == 2) {
			knod_iset64(&p64[0], 16);
			knod_lshlrev64(priv, meta, r64[0], p64[0], *src);

			knod_iset32(&p32[0], 0xffff0000);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[off / 4], r32[2],
				       r64[0].lo, cache[off / 4]);
			knod_iset32(&p32[0], 0x0000ffff);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[(off / 4) + 1], r32[2],
				       r64[0].hi, cache[(off / 4) + 1]);
		} else {
			knod_iset64(&p64[0], 24);
			knod_lshlrev64(priv, meta, r64[0], p64[0], *src);

			knod_iset32(&p32[0], 0xffff0000);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[off / 4], r32[2],
				       r64[0].lo, cache[off / 4]);
			knod_iset32(&p32[0], 0x00ffffff);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[(off / 4) + 1], r32[2],
				       r64[0].hi, cache[(off / 4) + 1]);
		}
		break;
	case sizeof(unsigned short):
		if ((off % 4) == 0) {
			knod_iset32(&p32[0], 0x0000ffff);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[off / 4], r32[2],
				       src->lo, cache[off / 4]);
		} else if ((off % 4) == 1) {
			knod_iset32(&p32[0], 8);
			knod_lshlrev32(priv, meta, r32[0], p32[0],
					   src->lo);
			knod_iset32(&p32[0], 0x00ffff00);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[off / 4], r32[2],
				       r32[0], cache[off / 4]);
		} else if ((off % 4) == 2) {
			knod_iset32(&p32[0], 16);
			knod_lshlrev32(priv, meta, r32[0], p32[0],
					   src->lo);
			knod_iset32(&p32[0], 0xffff0000);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[off / 4], r32[2],
				       r32[0], cache[off / 4]);
		} else {
			knod_iset64(&p64[0], 24);
			knod_lshlrev64(priv, meta, r64[0], p64[0], *src);

			knod_iset32(&p32[0], 0xff000000);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[off / 4], r32[2],
				       r64[0].lo, cache[off / 4]);
			knod_iset32(&p32[0], 0x000000ff);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[(off / 4) + 1], r32[2],
				       r64[0].hi, cache[(off / 4) + 1]);
		}
		break;
	case sizeof(unsigned char):
		if ((off % 4) == 0) {
			knod_iset32(&p32[0], 0x000000ff);
			knod_mov32(priv, meta, r32[2], p32[0]);
			knod_bfi32(priv, meta, cache[off / 4], r32[2],
				       src->lo, cache[off / 4]);
			return;
		} else if ((off % 4) == 1) {
			knod_iset32(&p32[0], 8);
			knod_lshlrev32(priv, meta, r32[0], p32[0],
					   src->lo);

			knod_iset32(&p32[0], 0x0000ff00);
		} else if ((off % 4) == 2) {
			knod_iset32(&p32[0], 16);
			knod_lshlrev32(priv, meta, r32[0], p32[0],
					   src->lo);

			knod_iset32(&p32[0], 0x00ff0000);
		} else {
			knod_iset32(&p32[0], 24);
			knod_lshlrev32(priv, meta, r32[0], p32[0],
					   src->lo);
			knod_iset32(&p32[0], 0xff000000);
		}

		knod_mov32(priv, meta, r32[2], p32[0]);
		knod_bfi32(priv, meta, cache[off / 4], r32[2], r32[0],
			       cache[off / 4]);
		break;
	default:
		WARN_ON_ONCE(1);
	}
}

/*
 * knod_bpf_emit_branch_tail - Emit EXEC mask manipulation after v_cmp for
 * structurized per-lane branching. Replaces the old s_cbranch_vccnz/vccz.
 *
 * For FORWARD_SKIP:
 *   Save jumping lanes -> narrow EXEC -> s_cbranch_execz
 *   (skip if no active lanes)
 *
 * For DIRECT_EXIT:
 *   Compute exit lanes -> update done_mask -> remove from EXEC (no branch)
 *
 * Emits the required EXEC mask manipulation in-place.
 */
static void knod_bpf_emit_direct_exit_retval(struct knod_bpf_priv *priv,
					     struct knod_insn_meta *emit_meta,
					     struct knod_insn_meta *target)
{
	struct amdgcn_param64 dst, src;
	s64 imm;

	if (!target || knod_meta_is_exit(target))
		return;

	if (WARN_ON_ONCE(!knod_bpf_is_retval_move_to_r0(target)))
		return;

	knod_vset64(&dst, KNOD_BPF_VREG(BPF_REG_0));

	switch (target->insn.code) {
	case BPF_ALU | BPF_MOV | BPF_X:
	case BPF_ALU64 | BPF_MOV | BPF_X:
		knod_vset64(&src, KNOD_BPF_VREG(target->insn.src_reg));
		knod_mov64(priv, emit_meta, dst, src);
		break;
	case BPF_ALU | BPF_MOV | BPF_K:
		imm = (u32)target->insn.imm;
		knod_iset64(&src, imm);
		knod_mov64(priv, emit_meta, dst, src);
		break;
	case BPF_ALU64 | BPF_MOV | BPF_K:
		imm = (s64)(s32)target->insn.imm;
		knod_iset64(&src, imm);
		knod_mov64(priv, emit_meta, dst, src);
		break;
	default:
		WARN_ON_ONCE(1);
		break;
	}
}

static void knod_bpf_emit_branch_tail(struct knod_bpf_priv *priv,
				      struct knod_insn_meta *meta,
				      struct knod_prog *knod_prog,
				      short off)
{
	switch (meta->branch_type) {
	case KNOD_BR_FORWARD_SKIP:
		if (meta->jump_neg_op) {
			/* JNE: VCC=0 -> jump, VCC=1 -> fall-through.
			 * Save jump lanes (VCC=0): s[n] = exec & ~vcc
			 */
			knod_emit(priv, meta, s_andn2_b64,
				  meta->exec_save_sreg,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_VCC_LO);

			/* Keep fall-through (VCC=1): exec = exec & vcc */
			knod_emit(priv, meta, s_and_b64,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_VCC_LO);
		} else {
			/* Normal: VCC=1 -> jump, VCC=0 -> fall-through.
			 * Save jump lanes (VCC=1): s[n] = exec & vcc
			 */
			knod_emit(priv, meta, s_and_b64,
				  meta->exec_save_sreg,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_VCC_LO);

			/* Keep fall-through (VCC=0): exec = exec & ~vcc */
			knod_emit(priv, meta, s_andn2_b64,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_VCC_LO);
		}

		/*
		 * No GPU branch.  After the RPO reorder, branch scopes
		 * interleave, so the jumping lanes must flow through every
		 * following block under the EXEC mask and rejoin at their merge
		 * point.  An s_cbranch_execz skipping ahead to the merge would
		 * jump over other scopes' merge points and strand their saved
		 * lanes (EXEC never restored -> act=0).
		 */
		break;

	case KNOD_BR_DIRECT_EXIT:
		if (meta->jump_neg_op) {
			/* JNE: VCC=0 -> exit. exit_lanes = exec & ~vcc */
			knod_emit(priv, meta, s_andn2_b64,
				  KNOD_AMDGPU_TMP_SREG0_LO,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_VCC_LO);
		} else {
			/* Normal: VCC=1 -> exit. exit_lanes = exec & vcc */
			knod_emit(priv, meta, s_and_b64,
				  KNOD_AMDGPU_TMP_SREG0_LO,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_VCC_LO);
		}

		/* Keep the lanes that did not take the exit path. */
		knod_emit(priv, meta, s_andn2_b64,
			  KNOD_AMDGPU_TMP_SREG1_LO,
			  AMDGCN_SREG_EXEC_LO,
			  KNOD_AMDGPU_TMP_SREG0_LO);

		/* Replay a shared "r0 = action; exit" target under the
		 * exiting lanes before marking them done.  Otherwise a direct
		 * branch to the common exit can publish stale r0 scratch state.
		 */
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  KNOD_AMDGPU_TMP_SREG0_LO);
		knod_bpf_emit_direct_exit_retval(priv, meta, meta->merge_point);

		/* done_mask |= exit_lanes */
		knod_emit(priv, meta, s_or_b64,
			  knod_prog->done_mask_sreg,
			  knod_prog->done_mask_sreg,
			  AMDGCN_SREG_EXEC_LO);

		/* Continue with the non-exit lanes. */
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  KNOD_AMDGPU_TMP_SREG1_LO);

		/* No branch - fall through with reduced EXEC.
		 * No fixup needed.
		 */
		meta->jmp_dst = NULL;
		break;

	default:
		WARN_ON_ONCE(1);
		break;
	}
}

/* What every program ends with: a lane that did not return drops, what the
 * program wrote - maps above all - is out before the engine parks for the
 * host to read them, and back to the engine, which acts on the verdicts.
 */
static int knod_bpf_emit_epilogue(struct knod_bpf_priv *priv,
				  struct knod_prog *knod_prog)
{
	struct amdgcn_param32 drop;
	struct knod_insn_meta *meta;

	meta = kzalloc_obj(*meta, GFP_KERNEL);
	if (!meta)
		return -ENOMEM;
	list_add_tail(&meta->l, &knod_prog->post_insns);

	knod_emit(priv, meta, s_andn2_b64, AMDGCN_SREG_EXEC_LO,
		  knod_prog->initial_exec_sreg, knod_prog->done_mask_sreg);
	knod_iset32(&drop, XDP_DROP);
	knod_mov32(priv, meta, bpf_reg64[BPF_REG_0].lo, drop);
	knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
		  knod_prog->initial_exec_sreg);
	knod_emit(priv, meta, s_waitcnt_vmcnt_lgkmcnt);
	knod_emit(priv, meta, s_waitcnt_store);
	knod_emit(priv, meta, s_setpc_b64, KNOD_BLOB_PRO_RET_SREG);

	if (!knod_bpf_pad_shader(priv, meta, &knod_prog->post_insns))
		return -ENOMEM;

	return 0;
}

typedef void (*knod_alu32_fn)(struct knod_bpf_priv *priv,
			      struct knod_insn_meta *meta,
			      struct amdgcn_param32 dst,
			      struct amdgcn_param32 src0,
			      struct amdgcn_param32 src1);

/* The BPF ops that are one GPU instruction on 32 bits, each taking the
 * operand first and the register it changes second: VOP2 takes a literal
 * only in the first.  Subtraction takes them the other way round, so a
 * constant one is the add of its negation.
 */
static const knod_alu32_fn knod_alu32_ops[16] = {
	[BPF_ADD >> 4]	= knod_add32,
	[BPF_MUL >> 4]	= knod_mul_lo32,
	[BPF_AND >> 4]	= knod_and32,
	[BPF_OR >> 4]	= knod_or32,
	[BPF_XOR >> 4]	= knod_xor32,
	[BPF_LSH >> 4]	= knod_lshlrev32,
	[BPF_RSH >> 4]	= knod_lshrrev32,
	[BPF_ARSH >> 4]	= knod_ashrrev32,
};

/* BPF_ALU: the op on the low half, and the high half cleared. */
static void knod_bpf_alu32(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta)
{
	struct amdgcn_param64 dst = bpf_reg64[meta->insn.dst_reg];
	u8 op = BPF_OP(meta->insn.code);
	struct amdgcn_param32 src, zero;

	if (BPF_SRC(meta->insn.code) == BPF_X) {
		src = bpf_reg64[meta->insn.src_reg].lo;
		if (op == BPF_SUB)
			knod_sub32(priv, meta, dst.lo, dst.lo, src);
		else
			knod_alu32_ops[op >> 4](priv, meta, dst.lo, src,
						dst.lo);
	} else if (op == BPF_SUB) {
		knod_iset32(&src, (int)(0U - (u32)meta->insn.imm));
		knod_add32(priv, meta, dst.lo, src, dst.lo);
	} else {
		knod_iset32(&src, meta->insn.imm);
		knod_alu32_ops[op >> 4](priv, meta, dst.lo, src, dst.lo);
	}

	knod_iset32(&zero, 0);
	knod_mov32(priv, meta, dst.hi, zero);
}

/* BPF_ALU64's AND, OR and XOR: each half on its own.  An immediate widens
 * signed, so its high half is all ones or nothing, and the op is left out
 * there when that changes nothing.
 */
static void knod_bpf_bitwise64(struct knod_bpf_priv *priv,
			       struct knod_insn_meta *meta)
{
	knod_alu32_fn fn = knod_alu32_ops[BPF_OP(meta->insn.code) >> 4];
	struct amdgcn_param64 dst = bpf_reg64[meta->insn.dst_reg];
	struct amdgcn_param64 src = bpf_reg64[meta->insn.src_reg];
	struct amdgcn_param32 lo, hi;
	int high, identity;

	if (BPF_SRC(meta->insn.code) == BPF_X) {
		fn(priv, meta, dst.lo, src.lo, dst.lo);
		fn(priv, meta, dst.hi, src.hi, dst.hi);
		return;
	}

	knod_iset32(&lo, meta->insn.imm);
	fn(priv, meta, dst.lo, lo, dst.lo);

	high = meta->insn.imm < 0 ? -1 : 0;
	identity = BPF_OP(meta->insn.code) == BPF_AND ? -1 : 0;
	if (high != identity) {
		knod_iset32(&hi, high);
		fn(priv, meta, dst.hi, hi, dst.hi);
	}
}

/* rN = the low @bits of rN, sign-extended to 64. */
static void knod_bpf_sext(struct knod_bpf_priv *priv,
			  struct knod_insn_meta *meta, int r, int bits)
{
	struct amdgcn_param32 lo, hi, sh;

	knod_vset32(&lo, KNOD_BPF_VREG(r));
	knod_vset32(&hi, KNOD_BPF_VREG(r) + 1);
	if (bits < 32) {
		knod_iset32(&sh, 32 - bits);
		knod_lshlrev32(priv, meta, lo, sh, lo);
		knod_emit(priv, meta, v_ashrrev_i32, lo, sh, lo);
	}
	knod_iset32(&sh, 31);
	knod_emit(priv, meta, v_ashrrev_i32, hi, sh, lo);
}

/* What a BPF-to-BPF call keeps of its caller's r6-r9: to the stack above the
 * callee's frame at the call, back at its return.
 */
static void knod_bpf_emit_subprog_keep(struct knod_bpf_priv *priv,
				       struct knod_insn_meta *meta, bool keep)
{
	int r, k = 0, off;

	for (r = BPF_REG_6; r <= BPF_REG_9; r++) {
		if (!(meta->sub_saves & BIT(r)))
			continue;
		off = MAX_BPF_STACK + meta->sub_save_off + 8 * k++;
		if (keep)
			knod_bpf_store_cache_size(priv, meta, &bpf_reg64[r],
						  &stack[0], 8, off);
		else
			knod_bpf_load_size(priv, meta, &bpf_reg64[r],
					   &stack[0], 8, off);
	}
}

static int knod_bpf_jit_alu(struct knod_bpf_priv *priv,
			    struct knod_insn_meta *meta, u8 code)
{
	struct amdgcn_param32 param[3], p32[2];
	int s = meta->insn.src_reg;
	int d = meta->insn.dst_reg;
	int imm = meta->insn.imm;
	short off = meta->insn.off;

	switch (code) {
	/* ALU
	 * If a destination register contains a pointer of STACK,
	 * offset should not be minus.
	 */
	/* A nonzero off is BPF v4's movsx: the low off bits of src,
	 * sign-extended.
	 */
	case BPF_ALU | BPF_MOV | BPF_X:
		if (off && off != 8 && off != 16)
			return -EOPNOTSUPP;
		knod_mov32(priv, meta, bpf_reg64[d].lo, bpf_reg64[s].lo);
		if (off)
			knod_bpf_sext(priv, meta, d, off);
		knod_iset32(&p32[0], 0);
		knod_mov32(priv, meta, bpf_reg64[d].hi, p32[0]);
		break;
	case BPF_ALU64 | BPF_MOV | BPF_X:
		if (off && off != 8 && off != 16 && off != 32)
			return -EOPNOTSUPP;
		knod_mov64(priv, meta, bpf_reg64[d], bpf_reg64[s]);
		if (off)
			knod_bpf_sext(priv, meta, d, off);
		break;
	case BPF_ALU | BPF_MOV | BPF_K:
		knod_iset64(&p64[0], (u32)imm);
		knod_mov64(priv, meta, bpf_reg64[d], p64[0]);
		break;
	case BPF_ALU64 | BPF_MOV | BPF_K:
		knod_iset64(&p64[0], imm);
		knod_mov64(priv, meta, bpf_reg64[d], p64[0]);
		break;
	case BPF_ALU | BPF_ADD | BPF_X:
	case BPF_ALU | BPF_ADD | BPF_K:
	case BPF_ALU | BPF_SUB | BPF_X:
	case BPF_ALU | BPF_SUB | BPF_K:
	case BPF_ALU | BPF_MUL | BPF_X:
	case BPF_ALU | BPF_MUL | BPF_K:
	case BPF_ALU | BPF_AND | BPF_X:
	case BPF_ALU | BPF_AND | BPF_K:
	case BPF_ALU | BPF_OR | BPF_X:
	case BPF_ALU | BPF_OR | BPF_K:
	case BPF_ALU | BPF_XOR | BPF_X:
	case BPF_ALU | BPF_XOR | BPF_K:
	case BPF_ALU | BPF_LSH | BPF_X:
	case BPF_ALU | BPF_LSH | BPF_K:
	case BPF_ALU | BPF_RSH | BPF_X:
	case BPF_ALU | BPF_RSH | BPF_K:
	case BPF_ALU | BPF_ARSH | BPF_X:
	case BPF_ALU | BPF_ARSH | BPF_K:
		knod_bpf_alu32(priv, meta);
		break;
	case BPF_ALU64 | BPF_AND | BPF_X:
	case BPF_ALU64 | BPF_AND | BPF_K:
	case BPF_ALU64 | BPF_OR | BPF_X:
	case BPF_ALU64 | BPF_OR | BPF_K:
	case BPF_ALU64 | BPF_XOR | BPF_X:
	case BPF_ALU64 | BPF_XOR | BPF_K:
		knod_bpf_bitwise64(priv, meta);
		break;
	case BPF_ALU | BPF_MOD | BPF_X:
	case BPF_ALU64 | BPF_MOD | BPF_X:
	case BPF_ALU | BPF_MOD | BPF_K:
	case BPF_ALU64 | BPF_MOD | BPF_K:
		if (!knod_bpf_divmod_call(priv, meta, true))
			return -EOPNOTSUPP;
		break;
	case BPF_ALU | BPF_DIV | BPF_X:
	case BPF_ALU64 | BPF_DIV | BPF_X:
	case BPF_ALU | BPF_DIV | BPF_K:
	case BPF_ALU64 | BPF_DIV | BPF_K:
		if (!knod_bpf_divmod_call(priv, meta, false))
			return -EOPNOTSUPP;
		break;
	case BPF_ALU64 | BPF_ADD | BPF_X:
		knod_add64(priv, meta, bpf_reg64[d], bpf_reg64[d],
			   bpf_reg64[s]);
		break;
	case BPF_ALU64 | BPF_ADD | BPF_K:
		/* The immediate widens signed to the whole register,
		 * and goes through one first: the add that carries
		 * reads VCC without being told to, and a literal cannot
		 * share an instruction with that.
		 */
		knod_iset64(&p64[0], (u64)(s64)imm);
		knod_mov64(priv, meta, r64[0], p64[0]);
		knod_add64(priv, meta, bpf_reg64[d], bpf_reg64[d],
			   r64[0]);
		break;
	case BPF_ALU64 | BPF_SUB | BPF_X:
		knod_sub64(priv, meta, bpf_reg64[d], bpf_reg64[d],
			   bpf_reg64[s]);
		break;
	case BPF_ALU64 | BPF_SUB | BPF_K:
		knod_iset64(&p64[0], (u64)(s64)imm);
		knod_mov64(priv, meta, r64[0], p64[0]);
		knod_sub64(priv, meta, bpf_reg64[d], bpf_reg64[d],
			   r64[0]);
		break;
	case BPF_ALU64 | BPF_MUL | BPF_X:
		knod_mov64(priv, meta, r64[0], bpf_reg64[d]);
		knod_mov64(priv, meta, r64[1], bpf_reg64[s]);
		knod_mul64(priv, meta, bpf_reg64[d], r64[0], r64[1],
			   r64[2]);
		break;
	case BPF_ALU64 | BPF_MUL | BPF_K:
		knod_iset64(&p64[0], (u64)(s64)imm);
		knod_mov64(priv, meta, r64[0], bpf_reg64[d]);
		knod_mov64(priv, meta, r64[1], p64[0]);
		knod_mul64(priv, meta, bpf_reg64[d], r64[0], r64[1],
			   r64[2]);
		break;
	case BPF_ALU | BPF_NEG:
		knod_iset32(&p32[0], 0);
		knod_sub32(priv, meta, bpf_reg64[d].lo, p32[0],
			   bpf_reg64[d].lo);
		knod_mov32(priv, meta, bpf_reg64[d].hi, p32[0]);
		break;
	case BPF_ALU64 | BPF_NEG:
		knod_iset64(&p64[0], 0);
		knod_sub64(priv, meta, bpf_reg64[d], p64[0],
			   bpf_reg64[d]);
		break;
	case BPF_ALU64 | BPF_LSH | BPF_X:
		knod_lshlrev64(priv, meta, bpf_reg64[d], bpf_reg64[s],
			       bpf_reg64[d]);
		break;
	case BPF_ALU64 | BPF_LSH | BPF_K:
		knod_iset64(&p64[0], imm);
		knod_lshlrev64(priv, meta, bpf_reg64[d], p64[0],
			       bpf_reg64[d]);
		break;
	case BPF_ALU64 | BPF_RSH | BPF_X:
		knod_lshrrev64(priv, meta, bpf_reg64[d], bpf_reg64[s],
			       bpf_reg64[d]);
		break;
	case BPF_ALU64 | BPF_RSH | BPF_K:
		knod_iset64(&p64[0], imm);
		knod_lshrrev64(priv, meta, bpf_reg64[d], p64[0],
			       bpf_reg64[d]);
		break;
	case BPF_ALU64 | BPF_ARSH | BPF_X:
		knod_ashrrev64(priv, meta, bpf_reg64[d], bpf_reg64[s],
			       bpf_reg64[d]);
		break;
	case BPF_ALU64 | BPF_ARSH | BPF_K:
		knod_iset64(&p64[0], imm);
		knod_ashrrev64(priv, meta, bpf_reg64[d], p64[0],
			       bpf_reg64[d]);
		break;
	/* BPF v4's bswap: the same swap, whatever the host. */
	case BPF_ALU64 | BPF_END | BPF_TO_LE:
	case BPF_ALU | BPF_END | BPF_TO_BE: {
		struct amdgcn_param32 v_dst_lo, v_dst_hi, v_tmp, s_sel;

		knod_vset32(&v_dst_lo, KNOD_BPF_VREG(d));
		knod_vset32(&v_dst_hi, KNOD_BPF_VREG(d) + 1);
		knod_vset32(&v_tmp, KNOD_AMDGPU_TMP_VREG0_LO);
		knod_sset32(&s_sel, KNOD_AMDGPU_TMP_SREG0_LO);

		switch (imm) {
		case 16:
			/* bswap16+zext: {0,0,byte0,byte1} */
			knod_iset32(&param[0], 0x0C0C0001);
			knod_emit(priv, meta, s_mov_b32, s_sel,
				  param[0]);

			knod_emit(priv, meta, v_perm_b32, v_dst_lo,
				  v_dst_lo, v_dst_lo, s_sel);

			knod_iset32(&param[0], 0);
			knod_emit(priv, meta, v_mov_b32_e32, v_dst_hi,
				  param[0]);
			break;
		case 32:
			/* bswap32+zext */
			knod_iset32(&param[0], 0x00010203);
			knod_emit(priv, meta, s_mov_b32, s_sel,
				  param[0]);

			knod_emit(priv, meta, v_perm_b32, v_dst_lo,
				  v_dst_lo, v_dst_lo, s_sel);

			knod_iset32(&param[0], 0);
			knod_emit(priv, meta, v_mov_b32_e32, v_dst_hi,
				  param[0]);
			break;
		case 64: {
			struct amdgcn_param32 v_src_hi;

			knod_vset32(&v_src_hi, KNOD_BPF_VREG(d) + 1);

			/* bswap32 selector */
			knod_iset32(&param[0], 0x00010203);
			knod_emit(priv, meta, s_mov_b32, s_sel,
				  param[0]);

			/* tmp = bswap32(lo) */
			knod_emit(priv, meta, v_perm_b32, v_tmp,
				  v_dst_lo, v_dst_lo, s_sel);

			/* new_lo = bswap32(hi) */
			knod_emit(priv, meta, v_perm_b32, v_dst_lo,
				  v_src_hi, v_src_hi, s_sel);

			/* new_hi = tmp (bswap32(old_lo)) */
			knod_emit(priv, meta, v_mov_b32_e32, v_dst_hi,
				  v_tmp);
			break;
		}
		default:
			return -EOPNOTSUPP;
		}
		break;
	}
	case BPF_ALU | BPF_END | BPF_TO_LE: {
		struct amdgcn_param32 v_dst_lo, v_dst_hi;

		knod_vset32(&v_dst_lo, KNOD_BPF_VREG(d));
		knod_vset32(&v_dst_hi, KNOD_BPF_VREG(d) + 1);

		switch (imm) {
		case 16:
			knod_iset32(&param[0], 0xFFFF);
			knod_emit(priv, meta, v_and_b32_e32, v_dst_lo,
				  param[0], v_dst_lo);

			knod_iset32(&param[0], 0);
			knod_emit(priv, meta, v_mov_b32_e32, v_dst_hi,
				  param[0]);
			break;
		case 32:
			knod_iset32(&param[0], 0);
			knod_emit(priv, meta, v_mov_b32_e32, v_dst_hi,
				  param[0]);
			break;
		case 64:
			break;
		default:
			return -EOPNOTSUPP;
		}
		break;
	}
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

/* The second slot of a 64-bit immediate is consumed with it: *@skip. */
static int knod_bpf_jit_ld(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta, u8 code, int *map_id,
			   bool *skip)
{
	struct knod_insn_meta *meta2;
	u64 imm64;
	int imm2;
	int s = meta->insn.src_reg;
	int d = meta->insn.dst_reg;
	int imm = meta->insn.imm;

	switch (code) {
	case BPF_LD | BPF_IMM | BPF_DW:
		meta2 = list_next_entry(meta, l);
		if (WARN_ON_ONCE(!meta2))
			return -EINVAL;
		imm2 = meta2->insn.imm;
		*skip = true;
		imm64 = (u64)imm2 << 32 | (u32)imm;
		switch (s) {
		case 0x00:
			knod_mov64_imm(priv, meta, KNOD_BPF_VREG(d),
					   imm64);

			break;
		case 0x01:
			imm64 = knod_bpf_get_map_gaddr(priv,
						       meta,
						       meta2);
			*map_id = knod_bpf_get_map_id(priv,
						     meta,
						     meta2);
			knod_mov64_imm(priv, meta, KNOD_BPF_VREG(d),
					   imm64);
			break;
		default:
			return -EOPNOTSUPP;
		}
		break;
		/* Legacy BPF packet access, not needed */
	case BPF_LD | BPF_ABS | BPF_B:
	case BPF_LD | BPF_ABS | BPF_H:
	case BPF_LD | BPF_ABS | BPF_W:
	case BPF_LD | BPF_IND | BPF_B:
	case BPF_LD | BPF_IND | BPF_H:
	case BPF_LD | BPF_IND | BPF_W:
		return -EOPNOTSUPP;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static int knod_bpf_jit_ldx(struct knod_bpf_priv *priv,
			    struct knod_insn_meta *meta, u8 code)
{
	struct amdgcn_param32 p32[2];
	short stack_off;
	int s = meta->insn.src_reg;
	int d = meta->insn.dst_reg;
	short off = meta->insn.off;

	switch (code) {
	case BPF_LDX | BPF_MEM | BPF_B:
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->sreg.stack_off + off;
			knod_bpf_load_size(priv, meta,
					       &bpf_reg64[d],
					       &stack[0],
					       sizeof(unsigned char),
					       512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_load_ubyte,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_load_ubyte,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_load_ubyte,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_emit(priv, meta, global_load_ubyte,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else {
			return -EOPNOTSUPP;
		}
		knod_wait_vmcnt(priv, meta);
		knod_iset32(&p32[0], 0);
		knod_mov32(priv, meta, bpf_reg64[d].hi, p32[0]);
		break;
	case BPF_LDX | BPF_MEM | BPF_H:
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->sreg.stack_off + off;
			knod_bpf_load_size(priv, meta,
					       &bpf_reg64[d],
					       &stack[0],
					       sizeof(unsigned short),
					       512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_load_ushort,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_load_ushort,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_load_ushort,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else if (meta->ptr.type == SCALAR_VALUE) {
			knod_emit(priv, meta, global_load_ushort,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_emit(priv, meta,
				  global_load_ushort,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else {
			knod_jit_err(" type = %d\n", meta->ptr.type);
			return -EOPNOTSUPP;
		}
		knod_iset32(&p32[0], 0);
		knod_mov32(priv, meta, bpf_reg64[d].hi, p32[0]);
		knod_wait_vmcnt(priv, meta);
		break;
	case BPF_LDX | BPF_MEM | BPF_W:
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->sreg.stack_off + off;
			knod_bpf_load_size(priv, meta,
					       &bpf_reg64[d],
					       &stack[0],
					       sizeof(unsigned int),
					       512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			if (off == offsetof(struct xdp_md, data)) {
				knod_mov32(priv, meta,
					bpf_reg64[d].lo,
				    (struct amdgcn_param32){
				    .v = KNOD_AMDGPU_DATA_VREG_LO,
				    .type = AMDGCN_PARAM_TYPE_VGPR});
				knod_mov32(priv, meta,
					bpf_reg64[d].hi,
				    (struct amdgcn_param32){
				    .v = KNOD_AMDGPU_DATA_VREG_HI,
				    .type = AMDGCN_PARAM_TYPE_VGPR});
			} else if (off == offsetof(struct xdp_md,
						   data_end)) {
				knod_mov32(priv, meta,
					bpf_reg64[d].lo,
				    (struct amdgcn_param32){
				    .v = KNOD_AMDGPU_DATA_END_VREG_LO,
				    .type = AMDGCN_PARAM_TYPE_VGPR});
				knod_mov32(priv, meta,
					bpf_reg64[d].hi,
				    (struct amdgcn_param32){
				    .v = KNOD_AMDGPU_DATA_END_VREG_HI,
				    .type = AMDGCN_PARAM_TYPE_VGPR});
			} else {
				emit_global_load_dwordx2(
					priv->isa_version,
					&meta->amdgpu_insn[meta->amdgpu_insns],
					bpf_reg64[d].lo,
					bpf_reg64[s].lo,
					off * 2);
				meta->amdgpu_insns++;
			}
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_load_dword,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_load_dword,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_emit(priv, meta, global_load_dword,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else {
			return -EOPNOTSUPP;
		}
		if (meta->ptr.type != PTR_TO_CTX) {
			knod_iset32(&p32[0], 0);
			knod_mov32(priv, meta, bpf_reg64[d].hi,
				       p32[0]);
		}
		knod_wait_vmcnt(priv, meta);
		break;
	case BPF_LDX | BPF_MEM | BPF_DW:
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->sreg.stack_off + off;
			knod_bpf_load_size(priv, meta,
					       &bpf_reg64[d],
					       &stack[0],
					       sizeof(unsigned long),
					       512+stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			if (off == offsetof(struct xdp_md, data)) {
				knod_mov32(priv, meta,
					bpf_reg64[d].lo,
				    (struct amdgcn_param32){
				    .v = KNOD_AMDGPU_DATA_VREG_LO,
				    .type = AMDGCN_PARAM_TYPE_VGPR});
				knod_mov32(priv, meta,
					bpf_reg64[d].hi,
				    (struct amdgcn_param32){
				    .v = KNOD_AMDGPU_DATA_VREG_HI,
				    .type = AMDGCN_PARAM_TYPE_VGPR});
			} else if (off == offsetof(struct xdp_md,
						   data_end)) {
				knod_mov32(priv, meta,
					bpf_reg64[d].lo,
				    (struct amdgcn_param32){
				    .v = KNOD_AMDGPU_DATA_END_VREG_LO,
				    .type = AMDGCN_PARAM_TYPE_VGPR});
				knod_mov32(priv, meta,
					bpf_reg64[d].hi,
				    (struct amdgcn_param32){
				    .v = KNOD_AMDGPU_DATA_END_VREG_HI,
				    .type = AMDGCN_PARAM_TYPE_VGPR});
			} else {
				knod_emit(priv, meta,
					  global_load_dwordx2,
					  bpf_reg64[d].lo,
					  bpf_reg64[s].lo, off * 2);
			}
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_load_dwordx2,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_load_dwordx2,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_emit(priv, meta,
				  global_load_dwordx2,
				  bpf_reg64[d].lo,
				  bpf_reg64[s].lo, off);
		} else {
			return -EOPNOTSUPP;
		}
		knod_wait_vmcnt(priv, meta);
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static int knod_bpf_jit_stx(struct knod_bpf_priv *priv,
			    struct knod_insn_meta *meta, u8 code)
{
	short stack_off;
	int s = meta->insn.src_reg;
	int d = meta->insn.dst_reg;
	short off = meta->insn.off;

	switch (code) {
	case BPF_STX | BPF_MEM | BPF_B:
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->dreg.stack_off + off;
			knod_bpf_store_cache_size(priv, meta,
					&bpf_reg64[s],
					&stack[0],
					sizeof(u8),
					512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_store_byte,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_store_byte,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_store_byte,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_emit(priv, meta, global_store_byte,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else {
			return -EOPNOTSUPP;
		}
		break;
	case BPF_STX | BPF_MEM | BPF_H:
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->dreg.stack_off + off;
			knod_bpf_store_cache_size(priv, meta,
					&bpf_reg64[s],
					&stack[0],
					sizeof(u16),
					512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_store_short,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_store_short,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_store_short,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_emit(priv, meta,
				  global_store_short,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else {
			return -EOPNOTSUPP;
		}
		break;
	case BPF_STX | BPF_MEM | BPF_W:
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->dreg.stack_off + off;
			knod_bpf_store_cache_size(priv, meta,
					&bpf_reg64[s],
					&stack[0],
					sizeof(u32),
					512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_store_dword,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_store_dword,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_store_dword,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_emit(priv, meta,
				  global_store_dword,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else {
			return -EOPNOTSUPP;
		}
		break;
	case BPF_STX | BPF_MEM | BPF_DW:
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->dreg.stack_off + off;
			knod_bpf_store_cache_size(priv, meta,
					&bpf_reg64[s],
					&stack[0],
					sizeof(u64),
					512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_store_dwordx2,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_store_dwordx2,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_store_dwordx2,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_emit(priv, meta,
				  global_store_dwordx2,
				  bpf_reg64[s].lo,
				  bpf_reg64[d].lo, off);
		} else {
			return -EOPNOTSUPP;
		}
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static int knod_bpf_jit_atomic(struct knod_bpf_priv *priv,
			       struct knod_insn_meta *meta, u8 code)
{
	bool is_dw, fetch;
	int atomic_op;
	int s = meta->insn.src_reg;
	int d = meta->insn.dst_reg;
	int imm = meta->insn.imm;
	short off = meta->insn.off;

	switch (code) {
	case BPF_STX | BPF_ATOMIC | BPF_W:
	case BPF_STX | BPF_ATOMIC | BPF_DW:
		is_dw = BPF_SIZE(meta->insn.code) == BPF_DW;
		atomic_op = imm & ~BPF_FETCH;
		fetch = imm & BPF_FETCH;

		/*
		 * BPF atomic: *(dst_reg + off) op= src_reg
		 * If BPF_FETCH: src_reg = old value
		 * BPF_CMPXCHG: expect in r0, new in src_reg,
		 *   old value returned in r0.
		 *
		 * global_atomic_* with glc=1 returns old value in vdst.
		 * For non-FETCH ops use glc=0 (fire-and-forget).
		 *
		 * RDNA supports the 64-bit global atomic forms used here.
		 */
		/*
		 * For CMPXCHG/FETCH: drain pending loads so addr/data
		 * VGPRs are ready. For non-fetch ADD wave reduction,
		 * addr was already waited for at map_lookup, and data
		 * is from ALU - no waitcnt needed.
		 */
		if (imm == BPF_CMPXCHG || fetch)
			knod_wait_vmcnt(priv, meta);

		if (imm == BPF_CMPXCHG) {
			/* cmpswap: data = {expect(r0), new(src)}.
			 * AMD cmpswap data reg pair must be
			 * consecutive:
			 *   32-bit: {cmp, new} = 2 consecutive VGPRs
			 *   64-bit: {cmp_lo, cmp_hi, new_lo, new_hi}
			 * Copy r0 and src into TMP consecutive pair.
			 */
			struct amdgcn_param32 tmp0_lo, tmp0_hi,
					      tmp1_lo, tmp1_hi;

			knod_vset32(&tmp0_lo,
				KNOD_AMDGPU_TMP_VREG0_LO);
			knod_vset32(&tmp0_hi,
				KNOD_AMDGPU_TMP_VREG0_HI);
			knod_vset32(&tmp1_lo,
				KNOD_AMDGPU_TMP_VREG1_LO);
			knod_vset32(&tmp1_hi,
				KNOD_AMDGPU_TMP_VREG1_HI);

			if (!is_dw) {
				/* TMP0_LO = r0 (expect),
				 * TMP0_HI = src (new)
				 */
				knod_mov32(priv, meta,
					       tmp0_lo,
					       bpf_reg64[0].lo);
				knod_mov32(priv, meta,
					       tmp0_hi,
					       bpf_reg64[s].lo);

				emit_global_atomic_cmpswap(
					priv->isa_version,
					&meta->amdgpu_insn[meta->amdgpu_insns],
					tmp0_lo, bpf_reg64[d].lo,
					tmp0_lo, off, 1);
				meta->amdgpu_insns++;
				knod_wait_vmcnt(priv, meta);
				/* Return old value in r0 */
				knod_mov32(priv, meta,
					       bpf_reg64[0].lo,
					       tmp0_lo);
			} else {
				/* 64-bit:
				 * {r0_lo, r0_hi, src_lo, src_hi}
				 */
				knod_mov32(priv, meta,
					       tmp0_lo,
					       bpf_reg64[0].lo);
				knod_mov32(priv, meta,
					       tmp0_hi,
					       bpf_reg64[0].hi);
				knod_mov32(priv, meta,
					       tmp1_lo,
					       bpf_reg64[s].lo);
				knod_mov32(priv, meta,
					       tmp1_hi,
					       bpf_reg64[s].hi);

				emit_global_atomic_cmpswap_x2(
					priv->isa_version,
					&meta->amdgpu_insn[meta->amdgpu_insns],
					tmp0_lo, bpf_reg64[d].lo,
					tmp0_lo, off, 1);
				meta->amdgpu_insns++;
				knod_wait_vmcnt(priv, meta);
				knod_mov32(priv, meta,
					       bpf_reg64[0].lo,
					       tmp0_lo);
				knod_mov32(priv, meta,
					       bpf_reg64[0].hi,
					       tmp0_hi);
			}
		} else if (!fetch && atomic_op == BPF_ADD) {
			/* One atomic per lane.  Counting the lanes and
			 * sending their total once needs them to be
			 * adding the same thing to the same place, and
			 * neither is known here: the amount is always a
			 * register, and the address is whatever each
			 * lane worked out.  It used to be folded anyway
			 * and put the wave's total on one lane's
			 * element.
			 */
			struct amdgcn_param32 v_tmp, v_tmp_hi;

			knod_vset32(&v_tmp, KNOD_AMDGPU_TMP_VREG0_LO);
			knod_vset32(&v_tmp_hi,
				    KNOD_AMDGPU_TMP_VREG0_HI);

			if (is_dw) {
				/* The pair the x2 atomic adds is one
				 * number, low half first.
				 */
				knod_emit(priv, meta, v_mov_b32_e32,
					  v_tmp, bpf_reg64[s].lo);
				knod_emit(priv, meta, v_mov_b32_e32,
					  v_tmp_hi, bpf_reg64[s].hi);
				knod_emit(priv, meta,
					  global_atomic_add_x2, v_tmp,
					  bpf_reg64[d].lo, v_tmp, off,
					  0);
			} else {
				knod_emit(priv, meta, global_atomic_add,
					  v_tmp, bpf_reg64[d].lo,
					  bpf_reg64[s].lo, off, 0);
			}
		} else if (!is_dw) {
			/* A word: the word's own atomic, which neither
			 * touches the word after it nor wants the pair
			 * aligned to eight.
			 */
			struct amdgcn_param32 vdst, data_p, zero;

			if (fetch) {
				vdst = bpf_reg64[s].lo;
			} else {
				knod_vset32(&vdst,
					KNOD_AMDGPU_TMP_VREG0_LO);
			}
			data_p = bpf_reg64[s].lo;

			switch (atomic_op) {
			case BPF_ADD:
				knod_emit(priv, meta, global_atomic_add,
					  vdst, bpf_reg64[d].lo, data_p,
					  off, fetch);
				break;
			case BPF_AND:
				knod_emit(priv, meta, global_atomic_and,
					  vdst, bpf_reg64[d].lo, data_p,
					  off, fetch);
				break;
			case BPF_OR:
				knod_emit(priv, meta, global_atomic_or,
					  vdst, bpf_reg64[d].lo, data_p,
					  off, fetch);
				break;
			case BPF_XOR:
				knod_emit(priv, meta, global_atomic_xor,
					  vdst, bpf_reg64[d].lo, data_p,
					  off, fetch);
				break;
			default: /* BPF_XCHG */
				knod_emit(priv, meta, global_atomic_swap,
					  vdst, bpf_reg64[d].lo, data_p,
					  off, fetch);
				break;
			}
			knod_wait_vmcnt(priv, meta);
			/* The old word, zero extended as a 32-bit
			 * load's would be.
			 */
			if (fetch) {
				knod_iset32(&zero, 0);
				knod_mov32(priv, meta, bpf_reg64[s].hi,
					   zero);
			}
		} else {
			/* 64-bit: AND, OR, XOR, XCHG, or fetch ops */
			struct amdgcn_param32 vdst, data_p;

			if (fetch) {
				vdst = bpf_reg64[s].lo;
			} else {
				knod_vset32(&vdst,
					KNOD_AMDGPU_TMP_VREG0_LO);
			}
			data_p = bpf_reg64[s].lo;

			switch (atomic_op) {
			case BPF_ADD:
				emit_global_atomic_add_x2(
					priv->isa_version,
					&meta->amdgpu_insn[meta->amdgpu_insns],
					vdst, bpf_reg64[d].lo,
					data_p, off, fetch);
				break;
			case BPF_AND:
				emit_global_atomic_and_x2(
					priv->isa_version,
					&meta->amdgpu_insn[meta->amdgpu_insns],
					vdst, bpf_reg64[d].lo,
					data_p, off, fetch);
				break;
			case BPF_OR:
				emit_global_atomic_or_x2(
					priv->isa_version,
					&meta->amdgpu_insn[meta->amdgpu_insns],
					vdst, bpf_reg64[d].lo,
					data_p, off, fetch);
				break;
			case BPF_XOR:
				emit_global_atomic_xor_x2(
					priv->isa_version,
					&meta->amdgpu_insn[meta->amdgpu_insns],
					vdst, bpf_reg64[d].lo,
					data_p, off, fetch);
				break;
			default: /* BPF_XCHG */
				emit_global_atomic_swap_x2(
					priv->isa_version,
					&meta->amdgpu_insn[meta->amdgpu_insns],
					vdst, bpf_reg64[d].lo,
					data_p, off, fetch);
				break;
			}
			meta->amdgpu_insns++;
			/* Always wait for atomic completion */
			knod_wait_vmcnt(priv, meta);
		}
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static int knod_bpf_jit_st(struct knod_bpf_priv *priv,
			   struct knod_insn_meta *meta, u8 code)
{
	struct amdgcn_param32 p32[2];
	short stack_off;
	int d = meta->insn.dst_reg;
	int imm = meta->insn.imm;
	short off = meta->insn.off;

	switch (code) {
	case BPF_ST | BPF_MEM | BPF_B:
		knod_iset32(&p32[0], imm);
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->dreg.stack_off + off;
			knod_iset64(&p64[0], imm);
			knod_bpf_store_cache_size(priv, meta,
					&p64[0],
					&stack[0],
					sizeof(u8),
					512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_store_byte, p32[0],
				  bpf_reg64[d].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_store_byte, p32[0],
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_store_byte, p32[0],
				  bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_iset64(&p64[0], imm);
			knod_emit(priv, meta, global_store_byte,
				  p64[0].lo,
				  bpf_reg64[d].lo, off);
		} else {
			return -EOPNOTSUPP;
		}
		break;
	case BPF_ST | BPF_MEM | BPF_H:
		knod_iset32(&p32[0], imm);
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->dreg.stack_off + off;
			knod_iset64(&p64[0], imm);
			knod_bpf_store_cache_size(priv, meta,
					&p64[0],
					&stack[0],
					sizeof(u16),
					512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_store_short,
				  p32[0], bpf_reg64[d].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_store_short,
				  p32[0], bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_store_short,
				  p32[0], bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_iset64(&p64[0], imm);
			if (priv->isa_version >= 10 &&
			    priv->isa_version <= 12) {
				knod_bpf_store_packet_imm(priv, meta,
					p64[0], bpf_reg64[d], off, 2);
			} else {
				knod_emit(priv, meta,
					  global_store_short, p64[0].lo,
					  bpf_reg64[d].lo, off);
			}
		} else {
			return -EOPNOTSUPP;
		}
		break;
	case BPF_ST | BPF_MEM | BPF_W:
		knod_iset32(&p32[0], imm);
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->dreg.stack_off + off;
			knod_iset64(&p64[0], imm);
			knod_bpf_store_cache_size(priv, meta,
					&p64[0],
					&stack[0],
					sizeof(u32),
					512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_store_dword,
				  p32[0], bpf_reg64[d].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_store_dword,
				  p32[0], bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_store_dword,
				  p32[0], bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_iset64(&p64[0], imm);
			if (priv->isa_version >= 10 &&
			    priv->isa_version <= 12) {
				knod_bpf_store_packet_imm(priv, meta,
					p64[0], bpf_reg64[d], off, 4);
			} else {
				knod_emit(priv, meta,
					  global_store_dword, p64[0].lo,
					  bpf_reg64[d].lo, off);
			}
		} else {
			return -EOPNOTSUPP;
		}
		break;
	case BPF_ST | BPF_MEM | BPF_DW:
		knod_iset32(&p32[0], imm);
		if (meta->ptr.type == PTR_TO_STACK) {
			stack_off = meta->dreg.stack_off + off;
			knod_iset64(&p64[0], imm);
			knod_bpf_store_cache_size(priv, meta,
					&p64[0],
					&stack[0],
					sizeof(u64),
					512 + stack_off);
		} else if (meta->ptr.type == PTR_TO_CTX) {
			knod_emit(priv, meta, global_store_dwordx2,
				  p32[0], bpf_reg64[d].lo, off * 2);
		} else if (meta->ptr.type == PTR_TO_MAP_VALUE) {
			knod_emit(priv, meta, global_store_dwordx2,
				  p32[0], bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_MAP_KEY) {
			knod_emit(priv, meta, global_store_dwordx2,
				  p32[0], bpf_reg64[d].lo, off);
		} else if (meta->ptr.type == PTR_TO_PACKET) {
			knod_iset64(&p64[0], imm);
			if (priv->isa_version >= 10 &&
			    priv->isa_version <= 12) {
				knod_bpf_store_packet_imm(priv, meta,
					p64[0], bpf_reg64[d], off, 8);
			} else {
				knod_emit(priv, meta,
					  global_store_dwordx2,
					  p64[0].lo,
					  bpf_reg64[d].lo, off);
			}
			knod_iset32(&p32[0], imm);
		} else {
			return -EOPNOTSUPP;
		}
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static int knod_bpf_jit_ja(struct knod_bpf_priv *priv,
			   struct knod_prog *knod_prog,
			   struct knod_insn_meta *meta, u8 code)
{
	switch (code) {
	case BPF_JMP32 | BPF_JA | BPF_K:
		if (meta->branch_type == KNOD_BR_DIRECT_EXIT) {
			knod_bpf_emit_direct_exit_retval(priv, meta,
					meta->merge_point);

			/* Unconditional goto exit:
			 * all active lanes done
			 */
			knod_emit(priv, meta, s_or_b64,
				  knod_prog->done_mask_sreg,
				  knod_prog->done_mask_sreg,
				  AMDGCN_SREG_EXEC_LO);
			knod_emit(priv, meta, s_mov_b64,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_INTEGER_0);
		} else if (meta->branch_type == KNOD_BR_FORWARD_GOTO) {
			/* Structurized: save all active lanes, clear
			 * EXEC.  Lanes resume at merge_point (target).
			 */
			knod_emit(priv, meta, s_mov_b64,
				  meta->exec_save_sreg,
				  AMDGCN_SREG_EXEC_LO);
			knod_emit(priv, meta, s_mov_b64,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_INTEGER_0);
		} else {
			/* Reorder classifies every JA as FORWARD_GOTO
			 * or DIRECT_EXIT; reaching here is a bug.
			 */
			WARN_ON_ONCE(1);
			return -EINVAL;
		}
		break;
	case BPF_JMP | BPF_JA | BPF_K:
		if (meta->branch_type == KNOD_BR_DIRECT_EXIT) {
			knod_bpf_emit_direct_exit_retval(priv, meta,
					meta->merge_point);

			/* Unconditional goto exit:
			 * all active lanes done
			 */
			knod_emit(priv, meta, s_or_b64,
				  knod_prog->done_mask_sreg,
				  knod_prog->done_mask_sreg,
				  AMDGCN_SREG_EXEC_LO);
			knod_emit(priv, meta, s_mov_b64,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_INTEGER_0);
		} else if (meta->branch_type == KNOD_BR_FORWARD_GOTO) {
			/* Structurized: save all active lanes, clear
			 * EXEC.  Lanes resume at merge_point (target).
			 */
			knod_emit(priv, meta, s_mov_b64,
				  meta->exec_save_sreg,
				  AMDGCN_SREG_EXEC_LO);
			knod_emit(priv, meta, s_mov_b64,
				  AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_INTEGER_0);
		} else {
			/* Reorder classifies every JA as FORWARD_GOTO
			 * or DIRECT_EXIT; reaching here is a bug.
			 */
			WARN_ON_ONCE(1);
			return -EINVAL;
		}
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static int knod_bpf_jit_cond(struct knod_bpf_priv *priv,
			     struct knod_prog *knod_prog,
			     struct knod_insn_meta *meta, u8 code)
{
	struct amdgcn_param64 param64[2];
	struct amdgcn_param32 param[3];
	int s = meta->insn.src_reg;
	int d = meta->insn.dst_reg;
	int imm = meta->insn.imm;
	short off = meta->insn.off;

	switch (code) {
	case BPF_JMP32 | BPF_JEQ | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_eq_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JEQ | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_eq_u64, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JEQ | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_eq_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JEQ | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_eq_u64, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JGT | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_gt_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JGT | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_gt_u64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JGT | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_gt_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JGT | BPF_X:
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_gt_u64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JGE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_ge_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JGE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_ge_u64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JGE | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_ge_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JGE | BPF_X:
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_ge_u64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JLT | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_lt_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JLT | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_lt_u64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JLT | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_lt_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JLT | BPF_X:
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_lt_u64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JLE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_le_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JLE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_le_u64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JLE | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_le_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JLE | BPF_X:
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_le_u64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSGT | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_gt_i32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSGT | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_gt_i64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSGT | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_gt_i32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSGT | BPF_X:
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_gt_i64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSGE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_ge_i32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSGE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_ge_i64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSGE | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_ge_i32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSGE | BPF_X:
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_ge_i64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSLT | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_lt_i32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSLT | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_lt_i64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSLT | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_lt_i32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSLT | BPF_X:
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_lt_i64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSLE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_le_i32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSLE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_le_i64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSLE | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_le_i32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSLE | BPF_X:
		knod_vset64(&param64[0], KNOD_BPF_VREG(d));
		knod_vset64(&param64[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_le_i64, param64[0],
			  param64[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSET | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(d));
		knod_vset32(&param[2], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_and_b32_e32, param[0],
			  param[1], param[2]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_eq_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSET | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(d));
		knod_vset32(&param[2], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_and_b32_e32, param[0],
			  param[1], param[2]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d) + 1);
		knod_vset32(&param[1], KNOD_BPF_VREG(d) + 1);
		knod_vset32(&param[2], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_emit(priv, meta, v_and_b32_e32, param[0],
			  param[1], param[2]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_eq_u64, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JSET | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(d));
		knod_vset32(&param[2], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_and_b32_e32, param[0],
			  param[1], param[2]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JSET | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(d));
		knod_vset32(&param[2], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_and_b32_e32, param[0],
			  param[1], param[2]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d) + 1);
		knod_vset32(&param[1], KNOD_BPF_VREG(d) + 1);
		knod_vset32(&param[2], KNOD_BPF_VREG(s) + 1);
		knod_emit(priv, meta, v_and_b32_e32, param[0],
			  param[1], param[2]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JNE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_eq_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JNE | BPF_K:
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_iset32(&param[1], imm);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_AMDGPU_TMP_VREG0_HI);
		knod_iset32(&param[1], (s32)imm < 0 ? U32_MAX : 0);
		knod_emit(priv, meta, v_mov_b32_e32, param[0],
			  param[1]);
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_AMDGPU_TMP_VREG0_LO);
		knod_emit(priv, meta, v_cmp_eq_u64, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP32 | BPF_JNE | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_eq_u32, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	case BPF_JMP | BPF_JNE | BPF_X:
		knod_vset32(&param[0], KNOD_BPF_VREG(d));
		knod_vset32(&param[1], KNOD_BPF_VREG(s));
		knod_emit(priv, meta, v_cmp_eq_u64, param[0],
			  param[1]);
		knod_bpf_emit_branch_tail(priv, meta, knod_prog, off);
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

/* A map helper takes the map the last 64-bit immediate loaded: @map_id. */
static int knod_bpf_jit_call(struct knod_bpf_priv *priv,
			     struct knod_prog *knod_prog,
			     struct knod_insn_meta *meta, u8 code, int *map_id)
{
	int imm = meta->insn.imm;

	switch (code) {
	case BPF_JMP32 | BPF_CALL:
	case BPF_JMP | BPF_CALL:
		/* The callee is copied in after the call. */
		if (is_mbpf_pseudo_call(meta)) {
			knod_bpf_emit_subprog_keep(priv, meta, true);
			break;
		}
		/* kfuncs are not translated. */
		if (!is_mbpf_helper_call(meta))
			return -EOPNOTSUPP;
		switch (imm) {
		case BPF_FUNC_map_lookup_elem:
			if (*map_id == -1 ||
			    !knod_bpf_map_op(priv, meta, *map_id,
					     KNOD_BLOB_OP_LOOKUP))
				return -EOPNOTSUPP;
			*map_id = -1;
			break;
		case BPF_FUNC_map_update_elem:
			if (*map_id == -1 ||
			    !knod_bpf_map_op(priv, meta, *map_id,
					     KNOD_BLOB_OP_UPDATE))
				return -EOPNOTSUPP;
			*map_id = -1;
			break;
		case BPF_FUNC_map_delete_elem:
			if (*map_id == -1 ||
			    !knod_bpf_map_op(priv, meta, *map_id,
					     KNOD_BLOB_OP_DELETE))
				return -EOPNOTSUPP;
			knod_prog->uses_map_delete = true;
			*map_id = -1;
			break;
		case BPF_FUNC_ktime_get_ns:
			knod_prog->uses_ktime = true;
			knod_bpf_ktime_get_ns(priv, meta);
			break;
		case BPF_FUNC_xdp_adjust_head:
		case BPF_FUNC_xdp_adjust_tail:
			if (!knod_bpf_xdp_adjust(priv, meta,
					imm == BPF_FUNC_xdp_adjust_head))
				return -EOPNOTSUPP;
			break;
		default:
			return -EOPNOTSUPP;
		}
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static int knod_bpf_jit_exit(struct knod_bpf_priv *priv,
			     struct knod_prog *knod_prog,
			     struct knod_insn_meta *meta, u8 code)
{
	switch (code) {
	case BPF_JMP32 | BPF_EXIT:
	case BPF_JMP | BPF_EXIT:
		/* Structurized CFG: BPF_EXIT is NOT a terminator.
		 * Mark all active lanes as done and clear EXEC.
		 * Actual exit handling (retval store,
		 * PASS block, s_endpgm) is in the unified
		 * fallthrough EXIT at the end of the stream.
		 * This follows the LLVM StructurizeCFG model where
		 * all lanes must reach the single exit point.
		 */
		knod_emit(priv, meta, s_or_b64,
			  knod_prog->done_mask_sreg,
			  knod_prog->done_mask_sreg,
			  AMDGCN_SREG_EXEC_LO);

		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  AMDGCN_SREG_INTEGER_0);
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static int knod_bpf_jit_jmp(struct knod_bpf_priv *priv,
			    struct knod_prog *knod_prog,
			    struct knod_insn_meta *meta, u8 code, int *map_id)
{
	switch (BPF_OP(code)) {
	case BPF_JA:
		return knod_bpf_jit_ja(priv, knod_prog, meta, code);
	case BPF_CALL:
		return knod_bpf_jit_call(priv, knod_prog, meta, code, map_id);
	case BPF_EXIT:
		return knod_bpf_jit_exit(priv, knod_prog, meta, code);
	default:
		return knod_bpf_jit_cond(priv, knod_prog, meta, code);
	}
}


int knod_bpf_jit(struct knod_dev *knodev,
		 struct knod_prog *knod_prog)
{
	struct knod_bpf_priv *priv =
		(struct knod_bpf_priv *)knodev->accel->xdp.priv;
	struct knod_insn_meta *meta;
	bool skip = false;
	u32 insn_idx = 0;
	int map_id;
	int d, sext;
	u8 code;
	u8 sreg;
	int ret;

	/* Analyze CFG before instruction emission */
	ret = knod_bpf_analyze_cfg(knod_prog);

	if (ret)
		return ret;

	ret = knod_prog_prepare_insns(priv, knod_prog);
	if (ret)
		return ret;

	/* Fold the depth again from what will actually be emitted, on the same
	 * test the emitter makes, now that every pointer state is final.  The
	 * per-instruction folds above run inside the verifier hook, where a
	 * store's pointer may not have been seen yet.
	 */
	list_for_each_entry(meta, &knod_prog->insns, l) {
		int depth;

		if (meta->ptr.type != PTR_TO_STACK)
			continue;
		switch (BPF_CLASS(meta->insn.code)) {
		case BPF_LDX:
			depth = meta->sreg.stack_off + meta->insn.off;
			break;
		case BPF_STX:
		case BPF_ST:
			depth = meta->dreg.stack_off + meta->insn.off;
			break;
		default:
			continue;
		}
		if (knod_prog->max_stack_off > depth)
			knod_prog->max_stack_off = depth;
	}
	knod_prog->max_stack_off = -knod_prog->max_stack_off;
	knod_prog->max_stack_off = ALIGN(knod_prog->max_stack_off, 4);
	priv->lds_stack_base = 512 - knod_prog->max_stack_off;
	/* One slot past the top: the window moves two dwords at a time, so the
	 * highest slot's partner lands just beyond the stack, and it has to be
	 * a real, distinct place - not the wrap of a sixteen-bit offset back
	 * onto slot zero.
	 */
	knod_prog->lds_bytes = ALIGN((knod_prog->max_stack_off + 4) *
				     priv->wg_size, 1024);
	ret = knod_bpf_plan_minmax(knod_prog);
	if (ret)
		return ret;
	/* A stack the workgroup's LDS cannot hold goes to scratch, slower but
	 * of any depth.
	 */
	knod_prog->ordered = knod_bpf_needs_order(knod_prog);
	knod_prog->resume_from = NULL;
	knod_prog->resume_at = NULL;
	knod_prog->gate_at = NULL;
	knod_prog->gate_reach = NULL;
	knod_prog->order_why = NULL;
	knod_prog->gate_snap = 0;
	knod_prog->gate_snap_stack = 0;
	if (knod_prog->ordered) {
		knod_bpf_plan_order(knod_prog);
		/* Right, and as slow as a queue run a packet at a time. */
		if (!knod_prog->gate_at)
			pr_warn("knod_bpf: program ordered whole from its start, a queue's packets one after another: %s at bpf#%d\n",
				knod_prog->order_why ?: "?",
				knod_prog->order_why_at);
		else if (!knod_prog->order_nkeys)
			pr_warn("knod_bpf: program ordered whole, a queue's packets that may write one after another: %s at bpf#%d; keys on the stack, looked up before the first write, let it wait on them alone\n",
				knod_prog->order_whole_why ?: "?",
				knod_prog->order_whole_why_at);
	}
	knod_prog->stack_scratch = priv->knod->lds_size <
		knod_prog->lds_bytes + (knod_prog->ordered ?
					KNOD_PERSIST_GDA_ORDER_LDS_BYTES :
					KNOD_PERSIST_GDA_LDS_BYTES);
	priv->stack_scratch = knod_prog->stack_scratch;
	if (knod_prog->stack_scratch)
		knod_prog->lds_bytes = 0;

	/* Initialize all exec_save SGPRs to 0.
	 * Without this, merge points that restore from exec_save SGPRs
	 * of branches that were skipped (by an outer s_cbranch_execz)
	 * would OR garbage into EXEC, enabling invalid lanes.
	 * In the old code, BPF_EXIT used s_endpgm so execution never
	 * reached those merge points; now it does.
	 *
	 * The whole range, not the part this program uses, so that this is the
	 * same instructions for every program and can be built once.  It costs
	 * nothing: a wave declares all its registers whatever it does with
	 * them, so the ones past the end are not holding anyone back.
	 */
	meta = knod_prog_pre_last_meta(knod_prog);

	for (sreg = KNOD_AMDGPU_EXEC_SAVE_SREG_BASE;
	     sreg < KNOD_AMDGPU_EXEC_SAVE_SREG_MAX;
	     sreg += 2)
		knod_emit(priv, meta, s_mov_b64, sreg,
			  AMDGCN_SREG_INTEGER_0);
	if (knod_prog->ordered)
		knod_bpf_emit_order_entry(priv, knod_prog, meta);

	insn_idx = 0;
	list_for_each_entry(meta, &knod_prog->pre_insns, l)
		insn_idx += knod_meta_bytes(meta) / 4;

	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (skip) {
			skip = false;
			meta->amdgpu_insn_idx = AMDGPU_INSN_SKIP;
			continue;
		}
		d = meta->insn.dst_reg;

		meta->amdgpu_insn_idx = insn_idx;
		meta->amdgpu_insns = 0;
		/* Rewinding the cursor has to rewind the call with it, or a
		 * second translation of the same metas keeps a callee from the
		 * first.
		 */
		memset(meta->callee, 0, sizeof(meta->callee));

		/* Structurized CFG: restore EXEC at merge points */
		if (meta->is_merge_point) {
			struct knod_insn_meta *br;

			list_for_each_entry(br, &knod_prog->insns, l) {
				if ((br->branch_type == KNOD_BR_FORWARD_SKIP ||
				     br->branch_type == KNOD_BR_FORWARD_GOTO) &&
				    br->merge_point == meta) {
					knod_emit(priv, meta, s_or_b64,
						  AMDGCN_SREG_EXEC_LO,
						  AMDGCN_SREG_EXEC_LO,
						  br->exec_save_sreg);
				}
			}
			/* Remove done lanes from restored EXEC */
			knod_emit(priv, meta, s_andn2_b64, AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_EXEC_LO,
				  knod_prog->done_mask_sreg);
				}
		if (meta == knod_prog->resume_at && knod_prog->gate_at) {
			knod_bpf_emit_snap(priv, knod_prog, meta, true);
			knod_bpf_emit_order_reset(priv, knod_prog, meta);
		}
		if (meta == knod_prog->gate_at)
			knod_bpf_emit_gate(priv, knod_prog, meta);

		if (meta->percpu_rmw_add) {
			knod_bpf_emit_percpu_add(priv, meta);
			goto insn_emitted;
		}
		if (meta->minmax) {
			knod_bpf_emit_minmax(priv, meta);
			goto insn_emitted;
		}
		if (meta->flags & FLAG_INSN_SUBPROG_RET) {
			knod_bpf_emit_subprog_keep(priv, meta, false);
			goto insn_emitted;
		}

		/* BPF v4's sign-extending load is the load, then the sign. */
		code = meta->insn.code;
		sext = 0;
		if (BPF_CLASS(code) == BPF_LDX && BPF_MODE(code) == BPF_MEMSX) {
			sext = 8 * bpf_size_to_bytes(BPF_SIZE(code));
			code = BPF_LDX | BPF_MEM | BPF_SIZE(code);
		}

		switch (BPF_CLASS(code)) {
		case BPF_ALU:
		case BPF_ALU64:
			ret = knod_bpf_jit_alu(priv, meta, code);
			break;
		case BPF_LD:
			ret = knod_bpf_jit_ld(priv, meta, code, &map_id, &skip);
			break;
		case BPF_LDX:
			ret = knod_bpf_jit_ldx(priv, meta, code);
			break;
		case BPF_ST:
			ret = knod_bpf_jit_st(priv, meta, code);
			break;
		case BPF_STX:
			if (BPF_MODE(code) == BPF_ATOMIC)
				ret = knod_bpf_jit_atomic(priv, meta, code);
			else
				ret = knod_bpf_jit_stx(priv, meta, code);
			break;
		default:
			ret = knod_bpf_jit_jmp(priv, knod_prog, meta, code,
					       &map_id);
			break;
		}
		if (ret)
			return ret;

		if (sext)
			knod_bpf_sext(priv, meta, d, sext);
insn_emitted:
		/* What the gate counts as having read what the order is for. */
		if (meta == knod_prog->gate_reach) {
			struct amdgcn_param32 rank, bit;

			knod_vset32(&rank, KNOD_BLOB_PRO_RANK_VREG);
			knod_iset32(&bit, KNOD_BLOB_RANK_REACHED);
			knod_emit(priv, meta, v_or_b32_e32, rank, bit, rank);
		}
		if (meta->ptr.type == PTR_TO_PACKET)
			knod_packet_store_cache_policy(priv, meta, 0);
		WARN_ON(meta->amdgpu_insns >= KNOD_META_INSNS);
		insn_idx += knod_meta_bytes(meta) / 4;
	}

	return knod_bpf_emit_epilogue(priv, knod_prog);
}
