// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 */

/*
 * The verifier's offload hooks, and a program's instructions made
 * ready for the JIT.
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

/*
 * The copy of @insn_idx the verifier is in: it checks a function every time
 * a call reaches it, with the state that call brings, and the call sites on
 * its stack of frames say which call that is.  NULL for a function the
 * verifier checks on its own, a global one, which no call's copy follows.
 */
static struct knod_insn_meta *knod_bpf_insn_meta(struct knod_prog *knod_prog,
						 struct bpf_verifier_env *env,
						 int insn_idx)
{
	struct bpf_verifier_state *st = env->cur_state;
	const struct knod_subprog_inst *inst;
	int id = 0, f, c;

	for (f = 1; f <= st->curframe; f++) {
		for (c = 1; c < knod_prog->n_insts; c++)
			if (knod_prog->insts[c].parent == id &&
			    knod_prog->insts[c].call == st->frame[f]->callsite)
				break;
		if (c == knod_prog->n_insts)
			return NULL;
		id = c;
	}
	inst = &knod_prog->insts[id];
	if (insn_idx < inst->start || insn_idx >= inst->end)
		return NULL;
	return knod_prog->flat_meta[inst->flat[insn_idx - inst->start]];
}

/* A stack offset off @meta's own r10, as it reads until frames are placed. */
static int knod_bpf_vfp(const struct knod_insn_meta *meta)
{
	return -meta->frame * KNOD_STACK_VSTRIDE;
}

static int knod_bpf_check_stack_access(struct knod_prog *knod_prog,
				       struct knod_insn_meta *meta,
				       const struct bpf_reg_state *reg,
				       struct bpf_verifier_env *env)
{
	s32 old_off, new_off;

	if (!tnum_is_const(reg->var_off)) {
		knod_jit_dbg(" variable ptr stack access\n");
		return -EINVAL;
	}

	if (meta->ptr.type == NOT_INIT)
		return 0;

	old_off = meta->ptr.var_off.value;
	new_off = reg->var_off.value;

	meta->ptr_not_const |= old_off != new_off;

	if (!meta->ptr_not_const)
		return 0;

	if (old_off % 4 == new_off % 4)
		return 0;

	knod_jit_dbg(" stack access changed location was:%d is:%d\n",
		old_off, new_off);
	return -EINVAL;
}

static struct knod_insn_meta *
knod_bpf_lookup_prev_meta_by_dreg(struct knod_prog *knod_prog,
				  struct knod_insn_meta *meta,
				  int dreg_id)
{
	list_for_each_entry_continue_reverse(meta, &knod_prog->insns, l) {
		/* Back past a call that kept it: it is the caller's again. */
		if ((meta->flags & FLAG_INSN_SUBPROG_RET) &&
		    (meta->sub_saves & BIT(dreg_id))) {
			meta = meta->sub_call;
			continue;
		}
		if (!is_mbpf_alu(meta) &&
		    !is_mbpf_ldx(meta) &&
		    !is_mbpf_store(meta))
			continue;
		if (meta->insn.dst_reg == dreg_id)
			return meta;
	}

	return NULL;
}

static int knod_bpf_check_ptr(struct knod_prog *knod_prog,
			      struct knod_insn_meta *meta,
			      struct bpf_verifier_env *env, u8 reg_no)
{
	const struct bpf_reg_state *reg = cur_regs(env) + reg_no;
	int err;

	if (reg->type != PTR_TO_CTX &&
	    reg->type != PTR_TO_STACK &&
	    reg->type != PTR_TO_MAP_VALUE &&
	    reg->type != PTR_TO_PACKET) {
		knod_jit_dbg(" unsupported ptr type: %d\n", reg->type);
		return -EINVAL;
	}

	if (reg->type == PTR_TO_STACK) {
		err = knod_bpf_check_stack_access(knod_prog, meta, reg, env);
		if (err)
			return err;
	}

	if (meta->ptr.type != NOT_INIT && meta->ptr.type != reg->type) {
		knod_jit_dbg(" ptr type changed for instruction %d -> %d\n",
			meta->ptr.type,
			reg->type);
		return -EINVAL;
	}

	meta->ptr = *reg;

	return 0;
}

static int knod_bpf_update_ptr_off(struct knod_prog *knod_prog,
				   struct knod_insn_meta *meta,
				   struct bpf_verifier_env *env)
{
	struct knod_bpf_reg_state *sreg = &meta->sreg;
	struct knod_bpf_reg_state *dreg = &meta->dreg;
	struct knod_insn_meta *prev_meta;

	if (is_mbpf_ldx(meta) && meta->insn.src_reg == BPF_REG_FP) {
		sreg->stack_off = knod_bpf_vfp(meta);
	} else if (is_mbpf_store(meta) && meta->insn.dst_reg == BPF_REG_FP) {
		dreg->stack_off = knod_bpf_vfp(meta);
	} else if (is_mbpf_ldx(meta)) {
		if (sreg->reg.type == PTR_TO_PACKET ||
		    sreg->reg.type == PTR_TO_STACK) {
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.src_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			if (sreg->reg.type == PTR_TO_PACKET)
				sreg->packet_off = prev_meta->dreg.packet_off;
			else
				sreg->stack_off = prev_meta->dreg.stack_off;
		}
	} else if (is_mbpf_store(meta)) {
		if (dreg->reg.type == PTR_TO_PACKET ||
		    dreg->reg.type == PTR_TO_STACK) {
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			if (dreg->reg.type == PTR_TO_PACKET)
				dreg->packet_off = prev_meta->dreg.packet_off;
			else
				dreg->stack_off = prev_meta->dreg.stack_off;
		}
	}

	return 0;
}

/* A percpu value has one instance per queue, and a queue is one workgroup: 256
 * lanes reach what a CPU reaches alone.
 *
 * Assigning to it is still right - the memory system picks a winner, which is
 * what the last write on a CPU comes to as well.  Reading it, adding to it and
 * writing that back is not: all 256 read the same value and all but one result
 * is thrown away.  On a CPU that sequence needs no atomic, so it is exactly
 * what a program written for one will do.
 *
 * Where it is an add, the three instructions become one atomic: the load turns
 * into an atomic add that hands back what was there before, the add works on
 * that as it always did, and the store has nothing left to do.  The register
 * ends up holding the same value it would have on a CPU, so nothing downstream
 * has to know.
 *
 * Anything else that reads and writes back is turned away, rather than left to
 * run and report a number that is quietly too small.  So is an add whose
 * amount is not settled by the time the load happens, since that is where the
 * atomic now goes.  Only the shape a compiler emits for += and ++ is matched -
 * a longer chain between the load and the store will get through, which is
 * worth knowing when a count still looks low.
 */
/* Whether a stack slot holds something every lane agrees on.
 *
 * A store of a literal does; a store of a register does when the verifier has
 * proved the register could only be one value.  Anything else is treated as
 * differing per lane, which is never wrong here, only slower.
 */
static bool knod_bpf_stack_is_const(struct knod_prog *knod_prog,
				    struct knod_insn_meta *meta, int stack_off)
{
	struct knod_insn_meta *m = meta;

	list_for_each_entry_continue_reverse(m, &knod_prog->insns, l) {
		if (!is_mbpf_store(m) && mbpf_class(m) != BPF_ST)
			continue;
		if (m->dreg.stack_off + m->insn.off != stack_off)
			continue;
		if (mbpf_class(m) == BPF_ST)
			return true;
		return tnum_is_const(m->sreg.reg.var_off);
	}
	return false;
}

/* Whether every lane of a wave reaches the same element of a percpu map, which
 * is what lets the wave send one atomic between them.
 *
 * The instance is picked by the queue and a workgroup is one queue, so what is
 * left to differ is the key.  A key the program wrote as a constant is the same
 * in every lane; one it worked out from the packet is not.
 *
 * Only the plainest shape is taken: the value pointer is still in r0, and the
 * lookup that put it there was handed a constant.  Anything else falls back to
 * an atomic per lane.
 */
static bool knod_bpf_percpu_addr_uniform(struct knod_prog *knod_prog,
					 struct knod_insn_meta *meta)
{
	struct knod_insn_meta *m = meta;

	if (meta->insn.dst_reg != BPF_REG_0)
		return false;

	list_for_each_entry_continue_reverse(m, &knod_prog->insns, l) {
		if (is_mbpf_map_call(m))
			return knod_bpf_stack_is_const(knod_prog, m,
						       m->kreg.stack_off);
		/* Anything else that lands in r0 breaks the trail. */
		if (mbpf_class(m) == BPF_JMP && BPF_OP(m->insn.code) == BPF_CALL)
			return false;
		if ((is_mbpf_alu(m) || is_mbpf_load(m)) &&
		    m->insn.dst_reg == BPF_REG_0)
			return false;
	}
	return false;
}

/* Whether @load reads the same place @store writes. */
bool knod_bpf_same_place(const struct knod_insn_meta *load,
			 const struct knod_insn_meta *store)
{
	return load && is_mbpf_load(load) &&
	       load->insn.src_reg == store->insn.dst_reg &&
	       load->insn.off == store->insn.off;
}

static int knod_bpf_check_percpu_store(struct knod_prog *knod_prog,
				       struct knod_insn_meta *meta)
{
	struct knod_insn_meta *alu, *load;
	const char *why;

	alu = knod_bpf_lookup_prev_meta_by_dreg(knod_prog, meta,
						meta->insn.src_reg);
	if (!alu || !is_mbpf_alu(alu))
		return 0;

	/* An add takes its operands either way round, and a compiler will use
	 * both: what came out of the map can be what the add starts from, or
	 * what it adds on.  Only the first was looked for, so the second went
	 * out as a plain load and store and lost all but one lane of it.
	 */
	load = knod_bpf_lookup_prev_meta_by_dreg(knod_prog, alu,
						 alu->insn.dst_reg);
	if (!knod_bpf_same_place(load, meta)) {
		load = knod_bpf_lookup_prev_meta_by_dreg(knod_prog, alu,
							 alu->insn.src_reg);
		if (!knod_bpf_same_place(load, meta))
			return 0;
		meta->percpu_rmw_swapped = true;
	}

	if (BPF_OP(alu->insn.code) != BPF_ADD) {
		why = "only an add has an atomic form here; write it with __sync_fetch_and_add()";
		goto reject;
	}

	/* There is no atomic narrower than a dword. */
	if (BPF_SIZE(meta->insn.code) != BPF_W &&
	    BPF_SIZE(meta->insn.code) != BPF_DW) {
		why = "no atomic is narrower than a dword; widen the value to __u32";
		goto reject;
	}
	meta->percpu_rmw_add = alu;
	meta->percpu_rmw_uniform =
		knod_bpf_percpu_addr_uniform(knod_prog, meta);
	return 0;

reject:
	pr_warn("knod_bpf: percpu value at +%d is read and written back (bpf insn %d) where a workgroup's lanes would do it at once and lose all but one: %s\n",
		meta->insn.off, meta->bpf_insn_idx, why);
	return -EOPNOTSUPP;
}

static int knod_bpf_check_store(struct knod_prog *knod_prog,
				struct knod_insn_meta *meta,
				struct bpf_verifier_env *env)
{
	const struct bpf_reg_state *reg = cur_regs(env) + meta->insn.dst_reg;

	if (reg->type == PTR_TO_CTX) {
		if (knod_prog->type == BPF_PROG_TYPE_XDP) {
			/* XDP ctx accesses must be 4B in size */
			switch (meta->insn.off) {
			case offsetof(struct xdp_md, rx_queue_index):
				knod_jit_dbg(" queue selection not supported by FW\n");
				return -EOPNOTSUPP;
			}
		}
		knod_jit_dbg(" unsupported store to context field\n");
		return -EOPNOTSUPP;
	}

	if (reg->type == PTR_TO_MAP_VALUE && reg->map_ptr &&
	    (reg->map_ptr->map_type == BPF_MAP_TYPE_PERCPU_ARRAY ||
	     knod_bpf_map_type_percpu_hash(reg->map_ptr->map_type))) {
		int err = knod_bpf_check_percpu_store(knod_prog, meta);

		if (err)
			return err;
	}

	return knod_bpf_check_ptr(knod_prog, meta, env, meta->insn.dst_reg);
}

/* NOTE:
 * knod_bpf_lookup_prev_meta_by_dreg(), src_reg vs dst_reg ???????/
 */
static int knod_bpf_check_alu(struct knod_prog *knod_prog,
			      struct knod_insn_meta *meta,
			      struct bpf_verifier_env *env)
{
	const struct bpf_reg_state *sreg = cur_regs(env) + meta->insn.src_reg;
	const struct bpf_reg_state *dreg = cur_regs(env) + meta->insn.dst_reg;
	struct knod_bpf_reg_state *ksreg = &meta->sreg;
	struct knod_bpf_reg_state *kdreg = &meta->dreg;
	struct knod_insn_meta *prev_meta;
	int imm;

	/* A move copies a stack pointer whole, so its offset is wherever the
	 * source was last set - the frame pointer itself is offset zero.  Keyed
	 * on the source: the hook sees the state before the move, when the
	 * destination is not a pointer yet and the block below is skipped.
	 */
	if ((meta->insn.code == (BPF_ALU | BPF_MOV | BPF_X) ||
	     meta->insn.code == (BPF_ALU64 | BPF_MOV | BPF_X)) &&
	    sreg->type == PTR_TO_STACK) {
		if (meta->insn.src_reg == BPF_REG_FP) {
			kdreg->stack_off = knod_bpf_vfp(meta);
		} else {
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.src_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off;
		}
	}

	if (dreg->type == PTR_TO_STACK) {
		imm = meta->insn.imm;

		switch (meta->insn.code) {
		/* ALU
		 * If a destination register contains a pointer of STACK,
		 * offset should not be minus.
		 */
		case BPF_ALU | BPF_MOV | BPF_X:
		case BPF_ALU64 | BPF_MOV | BPF_X:
			break;
		case BPF_ALU | BPF_MOV | BPF_K:
		case BPF_ALU64 | BPF_MOV | BPF_K:
			kdreg->stack_off = ksreg->stack_off;
			break;
		case BPF_ALU | BPF_XOR | BPF_X:
		case BPF_ALU64 | BPF_XOR | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_XOR | BPF_K:
		case BPF_ALU64 | BPF_XOR | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off ^ imm;
			break;
		case BPF_ALU | BPF_MOD | BPF_X:
		case BPF_ALU64 | BPF_MOD | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_MOD | BPF_K:
		case BPF_ALU64 | BPF_MOD | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off % imm;
			break;
		case BPF_ALU | BPF_AND | BPF_X:
		case BPF_ALU64 | BPF_AND | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_AND | BPF_K:
		case BPF_ALU64 | BPF_AND | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off & imm;
			break;
		case BPF_ALU | BPF_OR | BPF_X:
		case BPF_ALU64 | BPF_OR | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_OR | BPF_K:
		case BPF_ALU64 | BPF_OR | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off | imm;
			break;
		case BPF_ALU | BPF_ADD | BPF_X:
		case BPF_ALU64 | BPF_ADD | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_ADD | BPF_K:
		case BPF_ALU64 | BPF_ADD | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off + imm;
			break;
		case BPF_ALU | BPF_SUB | BPF_X:
		case BPF_ALU64 | BPF_SUB | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_SUB | BPF_K:
		case BPF_ALU64 | BPF_SUB | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off - imm;
			break;
		case BPF_ALU | BPF_MUL | BPF_X:
		case BPF_ALU64 | BPF_MUL | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_MUL | BPF_K:
		case BPF_ALU64 | BPF_MUL | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off * imm;
			break;
		case BPF_ALU | BPF_DIV | BPF_X:
		case BPF_ALU64 | BPF_DIV | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_DIV | BPF_K:
		case BPF_ALU64 | BPF_DIV | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off / imm;
			break;
		case BPF_ALU | BPF_NEG:
		case BPF_ALU64 | BPF_NEG:
			break;
		case BPF_ALU | BPF_LSH | BPF_X:
		case BPF_ALU64 | BPF_LSH | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_LSH | BPF_K:
		case BPF_ALU64 | BPF_LSH | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off << imm;
			break;
		case BPF_ALU | BPF_RSH | BPF_X:
		case BPF_ALU64 | BPF_RSH | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_RSH | BPF_K:
		case BPF_ALU64 | BPF_RSH | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off >> imm;
			break;
		case BPF_ALU | BPF_ARSH | BPF_X:
		case BPF_ALU64 | BPF_ARSH | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_ARSH | BPF_K:
		case BPF_ALU64 | BPF_ARSH | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->stack_off = prev_meta->dreg.stack_off >> imm;
			break;
		}
		knod_jit_dbg(" %d: dreg->stack_off = %d\n", meta->bpf_insn_idx,
			kdreg->stack_off);
	}

	if (dreg->type == PTR_TO_PACKET) {
		imm = meta->insn.imm;

		switch (meta->insn.code) {
		/* ALU
		 * If a destination register contains a pointer of STACK,
		 * offset should not be minus.
		 */
		case BPF_ALU | BPF_MOV | BPF_X:
		case BPF_ALU64 | BPF_MOV | BPF_X:
			kdreg->packet_off = ksreg->packet_off;
			break;
		case BPF_ALU | BPF_MOV | BPF_K:
		case BPF_ALU64 | BPF_MOV | BPF_K:
			kdreg->packet_off = ksreg->packet_off;
			break;
		case BPF_ALU | BPF_XOR | BPF_X:
		case BPF_ALU64 | BPF_XOR | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_XOR | BPF_K:
		case BPF_ALU64 | BPF_XOR | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off ^ imm;
			break;
		case BPF_ALU | BPF_MOD | BPF_X:
		case BPF_ALU64 | BPF_MOD | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_MOD | BPF_K:
		case BPF_ALU64 | BPF_MOD | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off % imm;
			break;
		case BPF_ALU | BPF_AND | BPF_X:
		case BPF_ALU64 | BPF_AND | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_AND | BPF_K:
		case BPF_ALU64 | BPF_AND | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off & imm;
			break;
		case BPF_ALU | BPF_OR | BPF_X:
		case BPF_ALU64 | BPF_OR | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_OR | BPF_K:
		case BPF_ALU64 | BPF_OR | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off | imm;
			break;
		case BPF_ALU | BPF_ADD | BPF_X:
		case BPF_ALU64 | BPF_ADD | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_ADD | BPF_K:
		case BPF_ALU64 | BPF_ADD | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off + imm;
			break;
		case BPF_ALU | BPF_SUB | BPF_X:
		case BPF_ALU64 | BPF_SUB | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_SUB | BPF_K:
		case BPF_ALU64 | BPF_SUB | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off - imm;
			break;
		case BPF_ALU | BPF_MUL | BPF_X:
		case BPF_ALU64 | BPF_MUL | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_MUL | BPF_K:
		case BPF_ALU64 | BPF_MUL | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off * imm;
			break;
		case BPF_ALU | BPF_DIV | BPF_X:
		case BPF_ALU64 | BPF_DIV | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_DIV | BPF_K:
		case BPF_ALU64 | BPF_DIV | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off / imm;
			break;
		case BPF_ALU | BPF_NEG:
		case BPF_ALU64 | BPF_NEG:
			break;
		case BPF_ALU | BPF_LSH | BPF_X:
		case BPF_ALU64 | BPF_LSH | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_LSH | BPF_K:
		case BPF_ALU64 | BPF_LSH | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off << imm;
			break;
		case BPF_ALU | BPF_RSH | BPF_X:
		case BPF_ALU64 | BPF_RSH | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_RSH | BPF_K:
		case BPF_ALU64 | BPF_RSH | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off >> imm;
			break;
		case BPF_ALU | BPF_ARSH | BPF_X:
		case BPF_ALU64 | BPF_ARSH | BPF_X:
			knod_jit_dbg(" PTR_TO_STACK with BPF_X is not supported\n");
			return -EINVAL;
		case BPF_ALU | BPF_ARSH | BPF_K:
		case BPF_ALU64 | BPF_ARSH | BPF_K:
			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(
				knod_prog, meta, meta->insn.dst_reg);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid\n");
				return -EINVAL;
			}
			kdreg->packet_off = prev_meta->dreg.packet_off >> imm;
			break;
		}
		knod_jit_dbg(" %d: dreg->packet_off = %d\n", meta->bpf_insn_idx,
			kdreg->packet_off);
	}
	return 0;
}

int knod_bpf_verify_insn(struct bpf_verifier_env *env,
			 int insn_idx, int prev_insn)
{
	struct knod_prog *knod_prog = env->prog->aux->offload->dev_priv;
	const struct bpf_reg_state *sreg, *dreg, *kreg, *vreg;
	struct knod_insn_meta *meta = knod_prog->meta;
	struct knod_insn_meta *prev_meta;
	int err = 0;

	meta = knod_bpf_insn_meta(knod_prog, env, insn_idx);
	if (!meta) {
		pr_warn("knod_bpf: bpf#%d is in a function the verifier checks apart from its calls - a global one; not supported\n",
			insn_idx);
		return -EOPNOTSUPP;
	}
	meta->flags |= FLAG_INSN_SEEN;
	sreg = cur_regs(env) + meta->insn.src_reg;
	dreg = cur_regs(env) + meta->insn.dst_reg;
	knod_prog->meta = meta;
	meta->sreg.reg = *sreg;
	meta->dreg.reg = *dreg;

	knod_bpf_update_ptr_off(knod_prog, meta, env);

	if (meta->insn.src_reg >= MAX_BPF_REG ||
			meta->insn.dst_reg >= MAX_BPF_REG) {
		knod_jit_dbg(" program uses extended registers - jit hardening?\n");
		err = -EINVAL;
		goto out;
	}

	if (is_mbpf_ldx(meta)) {
		err = knod_bpf_check_ptr(knod_prog, meta, env,
					 meta->insn.src_reg);
		goto out;
	}
	/* Immediate packet stores need the same pointer provenance as STX. */
	if (BPF_CLASS(meta->insn.code) == BPF_ST &&
	    BPF_MODE(meta->insn.code) == BPF_MEM &&
	    cur_regs(env)[meta->insn.dst_reg].type == PTR_TO_PACKET) {
		err = knod_bpf_check_ptr(knod_prog, meta, env,
					 meta->insn.dst_reg);
		goto out;
	}
	if (is_mbpf_store(meta)) {
		err = knod_bpf_check_store(knod_prog, meta, env);
		goto out;
	}

	if (is_mbpf_map_call(meta)) {
		meta->call_map = cur_regs(env)[BPF_REG_1].map_ptr;
		kreg = cur_regs(env) + 2;
		meta->kreg.reg = *kreg;

		prev_meta = knod_bpf_lookup_prev_meta_by_dreg(knod_prog,
							      meta,
							      2);
		if (!prev_meta) {
			knod_jit_dbg(" Invalid\n");
			err = -EINVAL;
			goto out;
		}
		if (base_type(kreg->type) == PTR_TO_PACKET)
			meta->kreg.packet_off = prev_meta->dreg.packet_off;
		else if (base_type(kreg->type) == PTR_TO_STACK)
			meta->kreg.stack_off = prev_meta->dreg.stack_off;
		if (knod_prog->max_stack_off > meta->kreg.stack_off)
			knod_prog->max_stack_off = meta->kreg.stack_off;

		/* bpf_map_update_elem: track r3 (value pointer) */
		if (meta->insn.imm == BPF_FUNC_map_update_elem) {
			vreg = cur_regs(env) + 3;
			meta->vreg.reg = *vreg;

			prev_meta = knod_bpf_lookup_prev_meta_by_dreg(knod_prog,
								      meta,
								      3);
			if (!prev_meta) {
				knod_jit_dbg(" Invalid vreg\n");
				err = -EINVAL;
				goto out;
			}
			if (base_type(vreg->type) == PTR_TO_PACKET)
				meta->vreg.packet_off =
					prev_meta->dreg.packet_off;
			else if (base_type(vreg->type) == PTR_TO_STACK)
				meta->vreg.stack_off =
					prev_meta->dreg.stack_off;
			if (knod_prog->max_stack_off > meta->vreg.stack_off)
				knod_prog->max_stack_off = meta->vreg.stack_off;
		}
	}

	if (is_mbpf_alu(meta))
		err = knod_bpf_check_alu(knod_prog, meta, env);

	/* less stack offset is bigger */
	if (knod_prog->max_stack_off > meta->sreg.stack_off)
		knod_prog->max_stack_off = meta->sreg.stack_off;
	if (knod_prog->max_stack_off > meta->dreg.stack_off)
		knod_prog->max_stack_off = meta->dreg.stack_off;
	/* A load or store reaches insn.off past its register, so the register
	 * alone understates the depth by exactly that - which is why this was
	 * computed for years and read by nothing: it was never quite right.
	 */
	if (BPF_CLASS(meta->insn.code) == BPF_LDX &&
	    meta->ptr.type == PTR_TO_STACK &&
	    knod_prog->max_stack_off > meta->sreg.stack_off + meta->insn.off)
		knod_prog->max_stack_off = meta->sreg.stack_off + meta->insn.off;
	if ((BPF_CLASS(meta->insn.code) == BPF_STX ||
	     BPF_CLASS(meta->insn.code) == BPF_ST) &&
	    meta->ptr.type == PTR_TO_STACK &&
	    knod_prog->max_stack_off > meta->dreg.stack_off + meta->insn.off)
		knod_prog->max_stack_off = meta->dreg.stack_off + meta->insn.off;

out:
	if (err)
		pr_warn("knod_bpf: verifier rejected bpf insn %d (code 0x%02x off %d imm %d): %d\n",
			insn_idx, meta->insn.code, meta->insn.off,
			meta->insn.imm, err);
	return err;
}

/*
 * Place each copy's frame, now that the verifier has measured every
 * function's stack: below its caller's, past what the call keeps of the
 * caller's registers.  All of it within the one stack a program has.
 */
int knod_bpf_finalize(struct bpf_verifier_env *env)
{
	struct knod_prog *knod_prog = env->prog->aux->offload->dev_priv;
	struct knod_subprog_inst *inst, *up;
	int i, s;

	for (i = 0; i < knod_prog->n_insts; i++) {
		inst = &knod_prog->insts[i];
		inst->depth = 0;
		for (s = 0; s < env->subprog_cnt; s++)
			if (env->subprog_info[s].start == inst->start)
				inst->depth =
					round_up(env->subprog_info[s].stack_depth,
						 8);
		if (!inst->level) {
			inst->fp = 0;
			continue;
		}
		up = &knod_prog->insts[inst->parent];
		inst->fp = up->fp - up->depth - 8 * hweight16(inst->saves);
		if (inst->fp - inst->depth < -MAX_BPF_STACK) {
			pr_warn("knod_bpf: frames down to bpf#%d with the registers calls keep need %d bytes of stack, past %d\n",
				inst->start, inst->depth - inst->fp,
				MAX_BPF_STACK);
			return -E2BIG;
		}
	}
	return 0;
}

/* Where a stack offset from the verifier hook is, once frames are placed. */
static int knod_bpf_place_off(const struct knod_prog *knod_prog,
			      const struct knod_insn_meta *meta, int off)
{
	const struct knod_subprog_inst *inst = &knod_prog->insts[meta->inst];
	int level;

	if (off >= 0)
		return off;
	level = -off / KNOD_STACK_VSTRIDE;
	while (inst->level > level)
		inst = &knod_prog->insts[inst->parent];
	return inst->fp + off + level * KNOD_STACK_VSTRIDE;
}

static void knod_bpf_deepest(int *max, int off)
{
	if (*max > off)
		*max = off;
}

/*
 * Leave out what the verifier never went through in a copy's call context -
 * a branch that call never takes - and put every stack offset where its frame
 * is.  The verifier only removes what no call reaches.
 */
void knod_bpf_place_frames(struct knod_prog *knod_prog)
{
	const struct knod_subprog_inst *inst;
	struct knod_insn_meta *meta;
	int *m = &knod_prog->max_stack_off;

	*m = 0;
	list_for_each_entry(meta, &knod_prog->insns, l) {
		inst = &knod_prog->insts[meta->inst];
		if (meta->flags & FLAG_INSN_SUBPROG_RET) {
			if (!(meta->sub_call->flags & FLAG_INSN_SEEN))
				meta->flags |= FLAG_INSN_SKIP_VERIFIER_OPT;
			meta->sub_save_off = inst->fp;
			meta->sub_call->sub_save_off = inst->fp;
			if (meta->sub_saves)
				knod_bpf_deepest(m, inst->fp);
			continue;
		}
		/* The verifier never visits an ld_imm64's second half: it goes
		 * with the first.
		 */
		if (!meta->insn.code)
			meta->flags |= knod_meta_prev(meta)->flags &
				       FLAG_INSN_SKIP_VERIFIER_OPT;
		else if (inst->level && !(meta->flags & FLAG_INSN_SEEN))
			meta->flags |= FLAG_INSN_SKIP_VERIFIER_OPT;

		meta->sreg.stack_off = knod_bpf_place_off(knod_prog, meta,
							  meta->sreg.stack_off);
		meta->dreg.stack_off = knod_bpf_place_off(knod_prog, meta,
							  meta->dreg.stack_off);
		meta->kreg.stack_off = knod_bpf_place_off(knod_prog, meta,
							  meta->kreg.stack_off);
		meta->vreg.stack_off = knod_bpf_place_off(knod_prog, meta,
							  meta->vreg.stack_off);
		knod_bpf_deepest(m, meta->sreg.stack_off);
		knod_bpf_deepest(m, meta->dreg.stack_off);
		knod_bpf_deepest(m, meta->kreg.stack_off);
		knod_bpf_deepest(m, meta->vreg.stack_off);
		if (meta->ptr.type != PTR_TO_STACK)
			continue;
		if (BPF_CLASS(meta->insn.code) == BPF_LDX)
			knod_bpf_deepest(m, meta->sreg.stack_off +
					 meta->insn.off);
		else if (BPF_CLASS(meta->insn.code) == BPF_STX ||
			 BPF_CLASS(meta->insn.code) == BPF_ST)
			knod_bpf_deepest(m, meta->dreg.stack_off +
					 meta->insn.off);
	}
}

/*
 * The verifier rewrites and deletes instructions of its own once a program
 * checks out: a conditional jump whose other side it proved unreachable
 * becomes unconditional, and everything it never reached is removed.  Both
 * happen to prog->insnsi, which the meta list is only a copy of, so a driver
 * that does not follow along translates instructions that are no longer in
 * the program - and translates them without any verifier state, since the
 * verifier never walked them.
 *
 * Follow along in the meta list, which stays on the original numbering that
 * its jump offsets and bpf_insn_idx are expressed in.  Deleted instructions
 * are flagged rather than unlinked here; knod_bpf_drop_dead_insns() drops
 * them once the verifier is done rewriting.
 */
int knod_bpf_replace_insn(struct bpf_verifier_env *env, u32 off,
			  struct bpf_insn *insn)
{
	struct bpf_insn_aux_data *aux_data = env->insn_aux_data;
	struct knod_prog *knod_prog = env->prog->aux->offload->dev_priv;
	int orig = aux_data[off].orig_idx, t = orig + insn->off + 1;
	const struct knod_subprog_inst *inst;
	struct knod_insn_meta *meta;

	/* Every copy of it, each jumping within its own. */
	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (meta->orig_idx != orig ||
		    (meta->flags & FLAG_INSN_SUBPROG_RET))
			continue;
		inst = &knod_prog->insts[meta->inst];
		if (!is_mbpf_cond_jump(meta) ||
		    insn->code != (BPF_JMP | BPF_JA) ||
		    t < inst->start || t >= inst->end) {
			pr_warn("knod_bpf: bpf#%d unsupported replacement %02x -> %02x\n",
				orig, meta->insn.code, insn->code);
			return -EINVAL;
		}
		meta->insn = *insn;
		meta->insn.off = inst->flat[t - inst->start] -
				 meta->bpf_insn_idx - 1;
	}

	return 0;
}

/* Copy @id and everything it calls: when the call to it goes, so do they. */
static void knod_bpf_drop_inst(struct knod_prog *knod_prog, int id)
{
	struct knod_insn_meta *meta;
	int c;

	list_for_each_entry(meta, &knod_prog->insns, l)
		if (meta->inst == id)
			meta->flags |= FLAG_INSN_SKIP_VERIFIER_OPT;
	for (c = id + 1; c < knod_prog->n_insts; c++)
		if (knod_prog->insts[c].parent == id)
			knod_bpf_drop_inst(knod_prog, c);
}

int knod_bpf_remove_insns(struct bpf_verifier_env *env, u32 off,
			  u32 cnt)
{
	struct bpf_insn_aux_data *aux_data = env->insn_aux_data;
	struct knod_prog *knod_prog = env->prog->aux->offload->dev_priv;
	struct knod_insn_meta *meta;
	int orig;
	u32 i;

	/* The removed instructions as the verifier numbers them now, each in
	 * every copy of its function.
	 */
	for (i = 0; i < cnt; i++) {
		orig = aux_data[off + i].orig_idx;
		list_for_each_entry(meta, &knod_prog->insns, l) {
			if (meta->orig_idx != orig ||
			    (meta->flags & FLAG_INSN_SUBPROG_RET))
				continue;
			meta->flags |= FLAG_INSN_SKIP_VERIFIER_OPT;
			if (meta->sub_call)
				knod_bpf_drop_inst(knod_prog,
						   meta->sub_call->inst);
		}
	}

	return 0;
}

int knod_prog_prepare_insns(struct knod_bpf_priv *priv,
			    struct knod_prog *knod_prog)
{
	struct knod_insn_meta *meta;
	struct amdgcn_param64 fp;

	meta = kzalloc_obj(*meta, GFP_KERNEL);
	if (!meta)
		return -ENOMEM;

	meta->amdgpu_insn_idx = 0;

	/* The engine has left the packets where KNOD_BLOB_PRO_* says.  What is
	 * the program's: r10 at the top of the stack, and the lane's base in
	 * an LDS one.
	 */
	knod_iset64(&fp, KNOD_BLOB_BPF_STACK_SIZE);
	knod_mov64(priv, meta, bpf_reg64[BPF_REG_FP], fp);
	knod_bpf_emit_lds_base_init(priv, meta);
	list_add_tail(&meta->l, &knod_prog->pre_insns);
	return 0;
}

static bool knod_insn_is_pseudo_call(const struct bpf_insn *insn)
{
	return insn->code == (BPF_JMP | BPF_CALL) &&
	       insn->src_reg == BPF_PSEUDO_CALL;
}

static bool knod_insn_is_jump(const struct bpf_insn *insn)
{
	u8 class = BPF_CLASS(insn->code), op = BPF_OP(insn->code);

	return (class == BPF_JMP || class == BPF_JMP32) &&
	       op != BPF_CALL && op != BPF_EXIT;
}

static int knod_insn_jump_off(const struct bpf_insn *insn)
{
	return insn->code == (BPF_JMP32 | BPF_JA) ? insn->imm : insn->off;
}

static void knod_insn_set_jump_off(struct bpf_insn *insn, int off)
{
	if (insn->code == (BPF_JMP32 | BPF_JA))
		insn->imm = off;
	else
		insn->off = off;
}

/* Where the function that starts at @start ends: at the next function, the
 * target of some BPF-to-BPF call, or the end of the program.
 */
static int knod_prog_func_end(const struct bpf_insn *prog, unsigned int cnt,
			      int start)
{
	int end = cnt, i, t;

	for (i = 0; i < cnt; i++) {
		if (!knod_insn_is_pseudo_call(&prog[i]))
			continue;
		t = i + 1 + prog[i].imm;
		if (t > start && t < end)
			end = t;
	}
	return end;
}

/* r6-r9 an instruction writes. */
static u16 knod_insn_writes_saved(const struct bpf_insn *insn)
{
	u8 class = BPF_CLASS(insn->code), r = 0;

	if (class == BPF_ALU || class == BPF_ALU64 || class == BPF_LDX ||
	    class == BPF_LD)
		r = insn->dst_reg;
	else if (class == BPF_STX && BPF_MODE(insn->code) == BPF_ATOMIC &&
		 (insn->imm & BPF_FETCH))
		r = insn->src_reg;
	return r >= BPF_REG_6 && r <= BPF_REG_9 ? BIT(r) : 0;
}

/*
 * Lay out @start's function as copy @parent's call at @call reaches it, and
 * every function it calls in turn after the call that reaches it, so the
 * translated program has no calls: a function the verifier keeps apart is
 * copied in wherever it is called, the way a compiler inlines one.  The
 * copy's instructions are numbered in the order they are laid out.
 */
static int knod_prog_flatten_func(struct knod_prog *knod_prog,
				  const struct bpf_insn *prog,
				  unsigned int cnt, int parent, int call,
				  int start, u8 level)
{
	struct knod_subprog_inst *inst;
	struct knod_insn_meta *meta;
	int id, child, i, err;

	if (knod_prog->n_insts == KNOD_SUBPROG_INSTS ||
	    level >= MAX_CALL_FRAMES || start < 0 || start >= cnt) {
		pr_warn("knod_bpf: BPF-to-BPF calls reach more than %d functions or %d deep\n",
			KNOD_SUBPROG_INSTS, MAX_CALL_FRAMES);
		return -E2BIG;
	}
	id = knod_prog->n_insts++;
	inst = &knod_prog->insts[id];
	inst->start = start;
	inst->end = knod_prog_func_end(prog, cnt, start);
	inst->parent = parent;
	inst->call = call;
	inst->level = level;
	inst->flat = kvcalloc(inst->end - start, sizeof(*inst->flat),
			      GFP_KERNEL);
	if (!inst->flat)
		return -ENOMEM;

	for (i = start; i < inst->end; i++) {
		if (knod_prog->n_insns == SHRT_MAX) {
			pr_warn("knod_bpf: more than %d instructions with every called function copied in\n",
				SHRT_MAX);
			return -E2BIG;
		}
		meta = kzalloc_obj(*meta, GFP_KERNEL);
		if (!meta)
			return -ENOMEM;
		meta->insn = prog[i];
		meta->orig_idx = i;
		meta->inst = id;
		meta->frame = level;
		meta->bpf_insn_idx = knod_prog->n_insns++;
		inst->flat[i - start] = meta->bpf_insn_idx;
		list_add_tail(&meta->l, &knod_prog->insns);
		if (!knod_insn_is_pseudo_call(&prog[i]))
			continue;

		child = knod_prog->n_insts;
		err = knod_prog_flatten_func(knod_prog, prog, cnt, id, i,
					     i + 1 + prog[i].imm, level + 1);
		if (err)
			return err;

		/* Where the copy's exits go, and the caller's registers come
		 * back: a move of r0 to itself, for every pass that only knows
		 * BPF.
		 */
		meta = kzalloc_obj(*meta, GFP_KERNEL);
		if (!meta)
			return -ENOMEM;
		meta->insn = BPF_MOV64_REG(BPF_REG_0, BPF_REG_0);
		meta->flags = FLAG_INSN_SUBPROG_RET | FLAG_INSN_SEEN;
		meta->orig_idx = i;
		meta->inst = child;
		meta->frame = level;
		meta->bpf_insn_idx = knod_prog->n_insns++;
		knod_prog->insts[child].ret = meta->bpf_insn_idx;
		list_add_tail(&meta->l, &knod_prog->insns);
	}
	return 0;
}

static int knod_prog_flatten(struct knod_prog *knod_prog,
			     const struct bpf_insn *prog, unsigned int cnt)
{
	struct knod_subprog_inst *inst, *up;
	struct knod_insn_meta *meta;
	int err, t, off;
	u16 w;

	knod_prog->n_insns = 0;
	knod_prog->n_insts = 0;
	err = knod_prog_flatten_func(knod_prog, prog, cnt, -1, -1, 0, 0);
	if (err)
		return err;

	knod_prog->flat_meta = kvcalloc(knod_prog->n_insns,
					sizeof(*knod_prog->flat_meta),
					GFP_KERNEL);
	if (!knod_prog->flat_meta)
		return -ENOMEM;

	list_for_each_entry(meta, &knod_prog->insns, l) {
		knod_prog->flat_meta[meta->bpf_insn_idx] = meta;
		if (meta->flags & FLAG_INSN_SUBPROG_RET)
			continue;
		inst = &knod_prog->insts[meta->inst];

		/* What a call keeps is what anything it reaches may change. */
		w = knod_insn_writes_saved(&meta->insn);
		for (up = inst; w && up->level;
		     up = &knod_prog->insts[up->parent])
			up->saves |= w;

		/* A called function's exit is its caller's next instruction. */
		if (meta->insn.code == (BPF_JMP | BPF_EXIT) && inst->level) {
			off = inst->ret - meta->bpf_insn_idx - 1;
			meta->insn = BPF_JMP_A(off);
			if (!off)
				meta->flags |= FLAG_INSN_SKIP_NOOP;
			continue;
		}
		if (!knod_insn_is_jump(&meta->insn))
			continue;
		t = meta->orig_idx + knod_insn_jump_off(&meta->insn) + 1;
		if (t < inst->start || t >= inst->end) {
			pr_warn("knod_bpf: bpf#%d jumps out of its function\n",
				meta->orig_idx);
			return -EINVAL;
		}
		knod_insn_set_jump_off(&meta->insn,
				       inst->flat[t - inst->start] -
				       meta->bpf_insn_idx - 1);
	}

	/* Point a call and its return at each other, and leave out the ones
	 * with nothing to keep.
	 */
	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (!(meta->flags & FLAG_INSN_SUBPROG_RET))
			continue;
		inst = &knod_prog->insts[meta->inst];
		meta->sub_call = knod_prog->flat_meta[
			knod_prog->insts[inst->parent].flat[inst->call -
				knod_prog->insts[inst->parent].start]];
		meta->sub_call->sub_call = meta;
		meta->sub_saves = inst->saves;
		meta->sub_call->sub_saves = inst->saves;
		if (!inst->saves) {
			meta->flags |= FLAG_INSN_SKIP_NOOP;
			meta->sub_call->flags |= FLAG_INSN_SKIP_NOOP;
		}
	}
	return 0;
}

static int knod_prog_prepare(struct knod_bpf_priv *priv,
			     struct knod_prog *knod_prog,
			     const struct bpf_insn *prog,
			     unsigned int cnt)
{
	unsigned int i;

	/* An indirect jump (gotox) has no target to lay the blocks out by,
	 * and the unwind goto is taken on a way out of a function that is not
	 * followed.  may_goto is dropped in knod_bpf_drop_dead_insns().
	 */
	for (i = 0; i < cnt; i++) {
		if (prog[i].code == (BPF_JMP | BPF_JA | BPF_X)) {
			pr_warn("knod_bpf: bpf#%u: an indirect jump is not supported\n",
				i);
			return -EOPNOTSUPP;
		}
		if ((BPF_CLASS(prog[i].code) == BPF_JMP ||
		     BPF_CLASS(prog[i].code) == BPF_JMP32) &&
		    BPF_OP(prog[i].code) == BPF_JCOND &&
		    !is_mbpf_may_goto(&prog[i])) {
			pr_warn("knod_bpf: bpf#%u: conditional pseudo jump %u is not supported\n",
				i, prog[i].src_reg);
			return -EOPNOTSUPP;
		}
	}

	knod_vset64(&r64[0], KNOD_AMDGPU_TMP_VREG0_LO);
	knod_vset64(&r64[1], KNOD_AMDGPU_TMP_VREG1_LO);
	knod_vset64(&r64[2], KNOD_AMDGPU_TMP_VREG2_LO);
	knod_vset64(&r64[3], KNOD_AMDGPU_TMP_VREG3_LO);
	knod_vset64(&r64[4], KNOD_AMDGPU_TMP_VREG4_LO);
	knod_vset64(&r64[5], KNOD_AMDGPU_TMP_VREG5_LO);
	knod_vset64(&r64[6], KNOD_AMDGPU_TMP_VREG6_LO);
	knod_vset64(&r64[7], KNOD_AMDGPU_TMP_VREG7_LO);
	knod_vset64(&r64[8], KNOD_AMDGPU_TMP_VREG8_LO);
	knod_vset64(&r64[9], KNOD_AMDGPU_TMP_VREG9_LO);
	knod_vset64(&r64[10], KNOD_AMDGPU_TMP_VREG10_LO);
	knod_vset64(&r64[11], KNOD_AMDGPU_TMP_VREG11_LO);
	knod_vset64(&r64[12], KNOD_AMDGPU_TMP_VREG12_LO);
	knod_vset64(&r64[13], KNOD_AMDGPU_TMP_VREG13_LO);
	knod_vset64(&r64[14], KNOD_AMDGPU_TMP_VREG14_LO);
	knod_vset64(&r64[15], KNOD_AMDGPU_TMP_VREG15_LO);
	knod_vset64(&r64[16], KNOD_AMDGPU_TMP_VREG16_LO);
	knod_vset64(&r64[17], KNOD_AMDGPU_TMP_VREG17_LO);
	knod_vset64(&r64[19], KNOD_AMDGPU_CTX_VREG_LO);

	knod_sset64(&sr64[0], KNOD_AMDGPU_TMP_SREG0_LO);
	knod_sset64(&sr64[1], KNOD_AMDGPU_TMP_SREG1_LO);
	knod_sset64(&sr64[2], KNOD_AMDGPU_TMP_SREG2_LO);
	knod_sset64(&sr64[3], KNOD_AMDGPU_TMP_SREG3_LO);
	knod_sset64(&sr64[4], KNOD_AMDGPU_TMP_SREG4_LO);
	knod_sset64(&sr64[5], KNOD_AMDGPU_TMP_SREG5_LO);

	for (i = 0; i < MAX_BPF_REG; i++)
		knod_vset64(&bpf_reg64[i], KNOD_BPF_VREG(i));

	knod_vset32(&r32[0], KNOD_AMDGPU_TMP_VREG0_LO);
	for (i = 1; i < 36; i++)
		knod_vset32(&r32[i], r32[i - 1].v + 1);

	return knod_prog_flatten(knod_prog, prog, cnt);
}

void knod_prog_free(struct knod_prog *knod_prog)
{
	struct knod_insn_meta *meta, *tmp;
	int i;

	list_for_each_entry_safe(meta, tmp, &knod_prog->pre_insns, l) {
		list_del(&meta->l);
		kfree(meta);
	}
	list_for_each_entry_safe(meta, tmp, &knod_prog->insns, l) {
		list_del(&meta->l);
		kfree(meta);
	}
	list_for_each_entry_safe(meta, tmp, &knod_prog->post_insns, l) {
		list_del(&meta->l);
		kfree(meta);
	}
	for (i = 0; i < knod_prog->n_insts; i++)
		kvfree(knod_prog->insts[i].flat);
	kvfree(knod_prog->flat_meta);
	kfree(knod_prog);
}

int knod_bpf_verifier_prep(struct bpf_prog *prog)
{
	struct knod_prog *knod_prog;
	struct knod_bpf_priv *priv;
	int err;

	knod_prog = kzalloc_obj(struct knod_prog, GFP_KERNEL);
	if (!knod_prog)
		return -ENOMEM;

	INIT_LIST_HEAD(&knod_prog->insns);
	INIT_LIST_HEAD(&knod_prog->pre_insns);
	INIT_LIST_HEAD(&knod_prog->post_insns);
	prog->aux->offload->dev_priv = knod_prog;
	priv = bpf_offload_dev_priv(prog->aux->offload->offdev);
	knod_prog->knodev = priv->knodev;
	WRITE_ONCE(priv->knod_prog, knod_prog);
	knod_prog->knod = priv->knod;
	knod_prog->insn_idx = 0;

	knod_prog->done_mask_sreg = KNOD_AMDGPU_DONE_MASK_SREG;
	knod_prog->exec_save_base = KNOD_AMDGPU_EXEC_SAVE_SREG_BASE;
	knod_prog->initial_exec_sreg = KNOD_AMDGPU_INITIAL_EXEC_SREG;

	err = knod_prog_prepare(priv, knod_prog, prog->insnsi, prog->len);
	if (err)
		goto err_free;

	knod_prog->meta = knod_prog_first_meta(knod_prog);

	return 0;

err_free:
	knod_prog_free(knod_prog);

	return err;
}

struct knod_insn_meta *knod_bpf_lookup_meta(struct knod_prog *knod_prog,
					    short idx)
{
	struct knod_insn_meta *meta;

	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (meta->amdgpu_insn_idx == AMDGPU_INSN_SKIP)
			continue;
		if (meta->bpf_insn_idx == idx)
			return meta;
	}

	return NULL;
}
