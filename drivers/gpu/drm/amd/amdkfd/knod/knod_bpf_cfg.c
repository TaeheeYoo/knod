// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 */

/*
 * Control flow: liveness and reachability, basic blocks, the RPO
 * reorder and the branch classes the JIT lowers to EXEC masks.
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

/* Mark @size bytes of stack from @off, relative to r10; all of it for a
 * place not known.
 */
void knod_live_stack(u64 *set, int off, int size, bool unknown)
{
	int i;

	if (unknown || off < -MAX_BPF_STACK || off + size > 0) {
		*set = ~0ull;
		return;
	}
	for (i = (off + MAX_BPF_STACK) / 8;
	     i <= (off + size - 1 + MAX_BPF_STACK) / 8; i++)
		*set |= 1ull << i;
}

/* The last argument register a helper reads; r5 for one not known. */
static int knod_bpf_helper_args(const struct knod_insn_meta *meta)
{
	if (!is_mbpf_helper_call(meta))
		return BPF_REG_5;
	switch (meta->insn.imm) {
	case BPF_FUNC_ktime_get_ns:
		return BPF_REG_0;
	case BPF_FUNC_map_lookup_elem:
	case BPF_FUNC_map_delete_elem:
	case BPF_FUNC_xdp_adjust_head:
	case BPF_FUNC_xdp_adjust_tail:
		return BPF_REG_2;
	case BPF_FUNC_map_update_elem:
		return BPF_REG_4;
	default:
		return BPF_REG_5;
	}
}

/* What one instruction reads (@use), overwrites whole (@kill) and writes at
 * all (@write).  False when it writes a place it cannot name.
 */
bool knod_bpf_use_def(const struct knod_insn_meta *meta,
		      struct knod_live *use, struct knod_live *kill,
		      struct knod_live *write)
{
	const struct bpf_insn *insn = &meta->insn;
	u8 class = BPF_CLASS(insn->code), op = BPF_OP(insn->code);
	int size = bpf_size_to_bytes(BPF_SIZE(insn->code)), off;
	bool known = true;
	int i;

	memset(use, 0, sizeof(*use));
	memset(kill, 0, sizeof(*kill));
	memset(write, 0, sizeof(*write));
	/* The second half of an ld_imm64. */
	if (!insn->code)
		return true;
	if (meta->flags & FLAG_INSN_SUBPROG_RET) {
		knod_live_stack(&use->stack, meta->sub_save_off,
				8 * hweight16(meta->sub_saves), false);
		kill->regs = meta->sub_saves;
		write->regs = meta->sub_saves;
		return true;
	}

	switch (class) {
	case BPF_ALU:
	case BPF_ALU64:
		if (op != BPF_MOV)
			use->regs |= BIT(insn->dst_reg);
		if (BPF_SRC(insn->code) == BPF_X && op != BPF_NEG &&
		    op != BPF_END)
			use->regs |= BIT(insn->src_reg);
		kill->regs |= BIT(insn->dst_reg);
		break;
	case BPF_LD:
		kill->regs |= BIT(insn->dst_reg);
		break;
	case BPF_LDX:
		use->regs |= BIT(insn->src_reg);
		if (meta->ptr.type == PTR_TO_STACK)
			knod_live_stack(&use->stack,
					meta->sreg.stack_off + insn->off, size,
					meta->sreg.var_off);
		kill->regs |= BIT(insn->dst_reg);
		break;
	case BPF_ST:
	case BPF_STX:
		use->regs |= BIT(insn->dst_reg);
		if (class == BPF_STX)
			use->regs |= BIT(insn->src_reg);
		if (BPF_MODE(insn->code) == BPF_ATOMIC) {
			/* The fetching ones give back the old value. */
			kill->regs |= BIT(insn->src_reg) | BIT(BPF_REG_0);
			if (meta->ptr.type == PTR_TO_STACK || !meta->ptr.type)
				known = false;
			break;
		}
		if (meta->ptr.type != PTR_TO_STACK) {
			/* Not the stack, or not known to be. */
			if (!meta->ptr.type)
				known = false;
			break;
		}
		off = meta->dreg.stack_off + insn->off;
		if (meta->dreg.var_off) {
			known = false;
			break;
		}
		knod_live_stack(&write->stack, off, size, false);
		if (size == 8 && !(off & 7))
			knod_live_stack(&kill->stack, off, size, false);
		break;
	case BPF_JMP:
	case BPF_JMP32:
		if (op == BPF_EXIT) {
			use->regs |= BIT(BPF_REG_0);
		} else if (is_mbpf_pseudo_call(meta)) {
			use->regs |= meta->sub_saves;
			knod_live_stack(&write->stack, meta->sub_save_off,
					8 * hweight16(meta->sub_saves), false);
			knod_live_stack(&kill->stack, meta->sub_save_off,
					8 * hweight16(meta->sub_saves), false);
		} else if (op == BPF_CALL) {
			for (i = BPF_REG_1; i <= knod_bpf_helper_args(meta); i++)
				use->regs |= BIT(i);
			if (is_mbpf_map_call(meta) && meta->call_map) {
				if (meta->kreg.reg.type == PTR_TO_STACK)
					knod_live_stack(&use->stack,
							meta->kreg.stack_off,
							meta->call_map->key_size,
							meta->kreg.var_off);
				if (meta->insn.imm == BPF_FUNC_map_update_elem &&
				    meta->vreg.reg.type == PTR_TO_STACK)
					knod_live_stack(&use->stack,
							meta->vreg.stack_off,
							meta->call_map->value_size,
							meta->vreg.var_off);
			}
			for (i = BPF_REG_0; i <= BPF_REG_5; i++)
				kill->regs |= BIT(i);
		} else if (op != BPF_JA) {
			use->regs |= BIT(insn->dst_reg);
			if (BPF_SRC(insn->code) == BPF_X)
				use->regs |= BIT(insn->src_reg);
		}
		break;
	}
	write->regs |= kill->regs;
	return known;
}

/* The live instructions by BPF index: dropped ones keep their numbers. */
struct knod_insn_meta **knod_bpf_by_idx(struct knod_prog *knod_prog)
{
	struct knod_insn_meta **by_idx, *meta;
	int n = knod_prog->n_insns;

	by_idx = kvcalloc(n, sizeof(*by_idx), GFP_KERNEL);
	if (!by_idx)
		return NULL;
	list_for_each_entry(meta, &knod_prog->insns, l)
		if (meta->bpf_insn_idx >= 0 && meta->bpf_insn_idx < n)
			by_idx[meta->bpf_insn_idx] = meta;
	return by_idx;
}

/* Where BPF instruction @i can go next, live ones only. */
int knod_bpf_succ(struct knod_insn_meta **by_idx, int n, int i,
		  int succ[2])
{
	const struct knod_insn_meta *meta = by_idx[i];
	int ns = 0, s;

	switch (BPF_CLASS(meta->insn.code)) {
	case BPF_JMP:
	case BPF_JMP32:
		if (BPF_OP(meta->insn.code) == BPF_EXIT)
			break;
		if (BPF_OP(meta->insn.code) == BPF_JA) {
			succ[ns++] = i + 1 +
				(BPF_CLASS(meta->insn.code) == BPF_JMP32 ?
				 meta->insn.imm : meta->insn.off);
			break;
		}
		succ[ns++] = i + 1;
		if (BPF_OP(meta->insn.code) != BPF_CALL)
			succ[ns++] = i + 1 + meta->insn.off;
		break;
	default:
		if (!meta->insn.code)
			break;
		succ[ns++] = i + (meta->insn.code ==
				  (BPF_LD | BPF_IMM | BPF_DW) ? 2 : 1);
	}
	for (s = 0; s < ns; s++)
		while (succ[s] >= 0 && succ[s] < n && !by_idx[succ[s]])
			succ[s]++;
	return ns;
}

/* What is live before each instruction: read on some way from it before
 * being overwritten.  Indexed by BPF instruction; NULL out of memory.
 */
struct knod_live *knod_bpf_liveness(struct knod_prog *knod_prog,
				    struct knod_insn_meta **by_idx)
{
	int n = knod_prog->n_insns, i, s, succ[2], ns;
	struct knod_live *in, use, kill, write;
	struct knod_live out;
	bool changed;

	in = kvcalloc(n, sizeof(*in), GFP_KERNEL);
	if (!in)
		return NULL;

	do {
		changed = false;
		for (i = n - 1; i >= 0; i--) {
			if (!by_idx[i])
				continue;
			ns = knod_bpf_succ(by_idx, n, i, succ);
			out.regs = 0;
			out.stack = 0;
			for (s = 0; s < ns; s++) {
				if (succ[s] < 0 || succ[s] >= n)
					continue;
				out.regs |= in[succ[s]].regs;
				out.stack |= in[succ[s]].stack;
			}
			knod_bpf_use_def(by_idx[i], &use, &kill, &write);
			out.regs = use.regs | (out.regs & ~kill.regs);
			out.stack = use.stack | (out.stack & ~kill.stack);
			if (out.regs != in[i].regs || out.stack != in[i].stack) {
				in[i] = out;
				changed = true;
			}
		}
	} while (changed);

	return in;
}

/* Whether every way from the start to @to goes through @via. */
bool knod_bpf_dominates(struct knod_insn_meta **by_idx, int n,
			int via, int to, unsigned long *seen,
			int *stack)
{
	int sp = 0, i, s, ns, succ[2];

	if (via == to)
		return true;
	bitmap_zero(seen, n);
	for (i = 0; i < n && !by_idx[i]; i++)
		;
	if (i == n || i == via)
		return true;
	stack[sp++] = i;
	__set_bit(i, seen);
	while (sp) {
		i = stack[--sp];
		if (i == to)
			return false;
		ns = knod_bpf_succ(by_idx, n, i, succ);
		for (s = 0; s < ns; s++) {
			if (succ[s] < 0 || succ[s] >= n || succ[s] == via ||
			    test_bit(succ[s], seen))
				continue;
			__set_bit(succ[s], seen);
			stack[sp++] = succ[s];
		}
	}
	return true;
}

/* Whether a way leads from BPF insn @from to @to. */
bool knod_bpf_reaches(struct knod_insn_meta **by_idx, int n, int from,
		      int to, unsigned long *seen, int *stack)
{
	int sp = 0, i, s, ns, succ[2];

	bitmap_zero(seen, n);
	stack[sp++] = from;
	__set_bit(from, seen);
	while (sp) {
		i = stack[--sp];
		ns = knod_bpf_succ(by_idx, n, i, succ);
		for (s = 0; s < ns; s++) {
			if (succ[s] < 0 || succ[s] >= n)
				continue;
			if (succ[s] == to)
				return true;
			if (test_bit(succ[s], seen))
				continue;
			__set_bit(succ[s], seen);
			stack[sp++] = succ[s];
		}
	}
	return false;
}

bool knod_meta_is_exit(const struct knod_insn_meta *meta)
{
	u8 code = meta->insn.code;

	return code == (BPF_JMP | BPF_EXIT) || code == (BPF_JMP32 | BPF_EXIT);
}

static struct knod_insn_meta *
knod_bpf_next_meta(struct knod_prog *knod_prog, struct knod_insn_meta *meta)
{
	if (!meta || list_is_last(&meta->l, &knod_prog->insns))
		return NULL;

	return list_next_entry(meta, l);
}

bool knod_bpf_is_retval_move_to_r0(const struct knod_insn_meta *meta)
{
	u8 code;

	/* A movsx is not a plain move. */
	if (!meta || meta->insn.dst_reg != BPF_REG_0 || meta->insn.off)
		return false;

	code = meta->insn.code;
	return code == (BPF_ALU | BPF_MOV | BPF_X) ||
	       code == (BPF_ALU64 | BPF_MOV | BPF_X) ||
	       code == (BPF_ALU | BPF_MOV | BPF_K) ||
	       code == (BPF_ALU64 | BPF_MOV | BPF_K);
}

static bool knod_bpf_is_direct_exit_target(struct knod_prog *knod_prog,
					   struct knod_insn_meta *target)
{
	if (knod_meta_is_exit(target))
		return true;

	if (!knod_bpf_is_retval_move_to_r0(target))
		return false;

	return knod_meta_is_exit(knod_bpf_next_meta(knod_prog, target));
}

static bool knod_meta_is_ja(const struct knod_insn_meta *meta)
{
	u8 code = meta->insn.code;

	return code == (BPF_JMP | BPF_JA | BPF_K) ||
	       code == (BPF_JMP32 | BPF_JA | BPF_K);
}

/* A block ends after a terminator; the next instruction starts a new block. */
static bool knod_meta_is_terminator(const struct knod_insn_meta *meta)
{
	return is_mbpf_cond_jump(meta) || knod_meta_is_ja(meta) ||
	       knod_meta_is_exit(meta);
}

/* Target instruction index of a conditional jump or BPF_JA. */
static int knod_meta_jump_target_idx(const struct knod_insn_meta *meta)
{
	if (meta->insn.code == (BPF_JMP32 | BPF_JA | BPF_K))
		return meta->bpf_insn_idx + meta->insn.imm + 1;
	return meta->bpf_insn_idx + meta->insn.off + 1;
}

static struct knod_bb *knod_bb_of_leader(struct knod_bb *bbs, int n_bbs,
					 const struct knod_insn_meta *meta)
{
	int i;

	for (i = 0; i < n_bbs; i++)
		if (bbs[i].leader == meta)
			return &bbs[i];
	return NULL;
}

/* Resolve the block a conditional jump / BPF_JA at @jmp transfers to. */
static struct knod_bb *knod_bb_jump_target(struct knod_prog *knod_prog,
					   struct knod_bb *bbs, int n_bbs,
					   const struct knod_insn_meta *jmp)
{
	struct knod_insn_meta *tgt;

	tgt = knod_bpf_lookup_meta(knod_prog, knod_meta_jump_target_idx(jmp));
	return tgt ? knod_bb_of_leader(bbs, n_bbs, tgt) : NULL;
}

/*
 * Partition knod_prog->insns into basic blocks.  A leader is the first
 * instruction, any jump target, or the instruction after a terminator.
 * Returns the block count or a negative errno; @bbs holds >= n_insns blocks.
 */
static int knod_bpf_build_bbs(struct knod_prog *knod_prog, struct knod_bb *bbs)
{
	struct knod_insn_meta *meta, *tgt;
	struct knod_bb *cur = NULL;
	int n_bbs = 0;
	int tgt_idx;

	/* Pass A: mark every jump target as a leader. */
	list_for_each_entry(meta, &knod_prog->insns, l)
		meta->flags &= ~FLAG_INSN_IS_JUMP_DST;

	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (!is_mbpf_cond_jump(meta) && !knod_meta_is_ja(meta))
			continue;
		tgt_idx = knod_meta_jump_target_idx(meta);
		tgt = knod_bpf_lookup_meta(knod_prog, tgt_idx);
		if (!tgt) {
			pr_warn("knod_cfg: bpf#%d jump target %d unresolved\n",
				meta->bpf_insn_idx, tgt_idx);
			return -EINVAL;
		}
		tgt->flags |= FLAG_INSN_IS_JUMP_DST;
	}

	/* Pass B: cut the list into blocks. */
	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (!cur || (meta->flags & FLAG_INSN_IS_JUMP_DST)) {
			cur = &bbs[n_bbs++];
			cur->leader = meta;
			cur->n_succ = 0;
		}
		cur->last = meta;

		if (knod_meta_is_terminator(meta))
			/* next instruction starts a new block */
			cur = NULL;
	}

	return n_bbs;
}

/* Build successor edges for every block from its terminator. */
static int knod_bpf_build_edges(struct knod_prog *knod_prog,
				struct knod_bb *bbs, int n_bbs)
{
	struct knod_bb *bb, *fall, *tgt_bb;
	struct knod_insn_meta *last;
	int i;

	for (i = 0; i < n_bbs; i++) {
		bb = &bbs[i];
		last = bb->last;
		bb->n_succ = 0;

		if (knod_meta_is_exit(last))
			continue;			/* no successors */

		/* Successor in list order: block led by the next
		 * instruction.
		 */
		fall = NULL;
		if (!list_is_last(&last->l, &knod_prog->insns))
			fall = knod_bb_of_leader(bbs, n_bbs,
						 list_next_entry(last, l));

		if (is_mbpf_cond_jump(last)) {
			tgt_bb = knod_bb_jump_target(knod_prog, bbs, n_bbs,
						     last);
			if (!fall || !tgt_bb)
				return -EINVAL;
			bb->succ[bb->n_succ++] = fall;		/* not taken */
			bb->succ[bb->n_succ++] = tgt_bb;	/* taken */
		} else if (knod_meta_is_ja(last)) {
			tgt_bb = knod_bb_jump_target(knod_prog, bbs, n_bbs,
						     last);
			if (!tgt_bb)
				return -EINVAL;
			bb->succ[bb->n_succ++] = tgt_bb;
		} else {
			if (!fall)			/* fell off the end */
				return -EINVAL;
			bb->succ[bb->n_succ++] = fall;
		}
	}

	return 0;
}

/*
 * Iterative DFS from the entry block.  Computes a reverse-postorder rank for
 * every reachable block and flags back-edge targets as loop headers.  Returns
 * the number of back-edges in *n_back, or a negative errno.
 */
static int knod_bpf_compute_rpo(struct knod_bb *bbs, int n_bbs,
				struct knod_bb *entry, int *n_back)
{
	struct knod_bb **stack;
	int *cursor;
	int top = 0, post = 0, nb = 0, i;

	for (i = 0; i < n_bbs; i++) {
		bbs[i].dfs = 0;
		bbs[i].rpo = -1;
		bbs[i].loop_header = false;
	}

	stack = kcalloc(n_bbs, sizeof(*stack), GFP_KERNEL);
	cursor = kcalloc(n_bbs, sizeof(*cursor), GFP_KERNEL);
	if (!stack || !cursor) {
		kfree(stack);
		kfree(cursor);
		return -ENOMEM;
	}

	entry->dfs = 1;
	stack[top] = entry;
	cursor[top] = 0;
	top++;

	while (top > 0) {
		struct knod_bb *bb = stack[top - 1];

		if (cursor[top - 1] < bb->n_succ) {
			struct knod_bb *s = bb->succ[cursor[top - 1]++];

			if (s->dfs == 0) {		/* tree edge */
				s->dfs = 1;
				stack[top] = s;
				cursor[top] = 0;
				top++;
			} else if (s->dfs == 1) {	/* gray -> back-edge */
				s->loop_header = true;
				nb++;
			}
			/* s->dfs == 2 -> forward/cross edge, nothing to do */
		} else {
			/* finished: postorder */
			bb->dfs = 2;
			bb->rpo = post++;
			top--;
		}
	}

	/* postorder -> reverse-postorder rank */
	for (i = 0; i < n_bbs; i++)
		if (bbs[i].rpo >= 0)
			bbs[i].rpo = post - 1 - bbs[i].rpo;

	kfree(stack);
	kfree(cursor);
	*n_back = nb;
	return 0;
}

/*
 * Cooper-Harvey-Kennedy dominator intersect: walk the two fingers up the idom
 * chain (toward the entry, which has the lowest RPO) until they meet.
 */
static struct knod_bb *knod_dom_intersect(struct knod_bb *a, struct knod_bb *b)
{
	while (a != b) {
		while (a->rpo > b->rpo)
			a = a->idom;
		while (b->rpo > a->rpo)
			b = b->idom;
	}
	return a;
}

/*
 * Compute the immediate dominator of every reachable block (Cooper, Harvey,
 * Kennedy, "A Simple, Fast Dominance Algorithm").  Iterates over RPO to a
 * fixpoint; bb->idom is the block's immediate dominator, the entry dominating
 * itself.  Requires bb->rpo from knod_bpf_compute_rpo.
 */
static int knod_bpf_compute_dom(struct knod_bb *bbs, int n_bbs,
				struct knod_bb *entry)
{
	struct knod_bb **order;
	int i, k, n_order = 0;
	bool changed;

	order = kcalloc(n_bbs, sizeof(*order), GFP_KERNEL);
	if (!order)
		return -ENOMEM;

	for (i = 0; i < n_bbs; i++) {
		bbs[i].idom = NULL;
		if (bbs[i].rpo >= 0) {
			order[bbs[i].rpo] = &bbs[i];
			n_order++;
		}
	}
	entry->idom = entry;

	do {
		changed = false;

		/* process every reachable block but the entry, in RPO order */
		for (k = 1; k < n_order; k++) {
			struct knod_bb *n = order[k];
			struct knod_bb *new_idom = NULL;
			int b, s;

			/* intersect over already-processed predecessors */
			for (b = 0; b < n_bbs; b++) {
				for (s = 0; s < bbs[b].n_succ; s++) {
					if (bbs[b].succ[s] != n || !bbs[b].idom)
						continue;
					new_idom = new_idom ?
						knod_dom_intersect(&bbs[b],
								   new_idom) :
						&bbs[b];
				}
			}

			if (new_idom && n->idom != new_idom) {
				n->idom = new_idom;
				changed = true;
			}
		}
	} while (changed);

	kfree(order);
	return 0;
}

/* Does block @a dominate block @b?  Walk @b up the idom chain to the entry. */
static bool knod_dom_dominates(struct knod_bb *a, struct knod_bb *b)
{
	for (;;) {
		if (b == a)
			return true;
		if (b->idom == b)	/* reached the entry */
			return false;
		b = b->idom;
	}
}

/*
 * Mark the natural loop body of back-edge @latch->@hdr in bb->in_loop: the
 * header plus every block that reaches the latch without passing through the
 * header, found by walking predecessors back from the latch.  @stack is
 * caller-provided scratch of at least @n_bbs entries.
 */
static void knod_loop_mark_body(struct knod_bb *bbs, int n_bbs,
				struct knod_bb *latch, struct knod_bb *hdr,
				struct knod_bb **stack)
{
	int b, sp, k, top = 0;

	for (k = 0; k < n_bbs; k++)
		bbs[k].in_loop = false;

	hdr->in_loop = true;
	if (latch != hdr) {
		latch->in_loop = true;
		stack[top++] = latch;
	}

	while (top > 0) {
		struct knod_bb *d = stack[--top];

		for (b = 0; b < n_bbs; b++) {
			if (bbs[b].in_loop)
				continue;
			for (sp = 0; sp < bbs[b].n_succ; sp++) {
				if (bbs[b].succ[sp] != d)
					continue;
				bbs[b].in_loop = true;
				stack[top++] = &bbs[b];
				break;
			}
		}
	}
}

/*
 * Detect natural loops from the dominator tree and report their structure.
 *
 * A back-edge is an edge u->v whose target v dominates its source u - v is
 * the loop header, u the latch.  Its natural loop body is the header plus the
 * blocks that reach the latch without passing through the header; an exit edge
 * leaves a body block for a non-body block.
 *
 * Loops are still rejected by the reorder (-EOPNOTSUPP); this only reports what
 * was found (to dmesg, since a rejected program never attaches so /bpf/cfg is
 * unavailable) so the detection can be verified before emission is built.
 */
static int knod_bpf_detect_loops(struct knod_bb *bbs, int n_bbs)
{
	struct knod_bb **stack;
	int u, s, k, n_be = 0;

	stack = kcalloc(n_bbs, sizeof(*stack), GFP_KERNEL);
	if (!stack)
		return -ENOMEM;

	for (u = 0; u < n_bbs; u++) {
		for (s = 0; s < bbs[u].n_succ; s++) {
			struct knod_bb *hdr = bbs[u].succ[s];
			int body = 0, exits = 0, sp;

			if (!knod_dom_dominates(hdr, &bbs[u]))
				continue;	/* not a back-edge */
			n_be++;

			knod_loop_mark_body(bbs, n_bbs, &bbs[u], hdr, stack);

			for (k = 0; k < n_bbs; k++) {
				if (!bbs[k].in_loop)
					continue;
				body++;
				for (sp = 0; sp < bbs[k].n_succ; sp++)
					if (!bbs[k].succ[sp]->in_loop)
						exits++;
			}

			pr_info("knod_loop: back-edge bpf#%d -> bpf#%d (latch->header) body=%d exits=%d\n",
				bbs[u].leader->bpf_insn_idx,
				hdr->leader->bpf_insn_idx, body, exits);
		}
	}

	kfree(stack);

	if (n_be)
		pr_info("knod_loop: %d back-edge(s) - %s\n", n_be,
			n_be == 1 ? "single loop (simple-shape candidate)" :
				    "nested/multiple loops (complex)");
	return 0;
}

/*
 * Block that lanes fall into in list order when the terminator is not taken:
 * the not-taken successor of a conditional jump, or the sole successor of a
 * block that ended only because the next instruction was a leader.  BPF_JA and
 * EXIT have no such successor (control leaves explicitly).
 */
static struct knod_bb *knod_bb_fall_succ(struct knod_bb *bb)
{
	if (knod_meta_is_exit(bb->last) || knod_meta_is_ja(bb->last))
		return NULL;
	return bb->n_succ ? bb->succ[0] : NULL;
}

/*
 * Reorder the instruction list into reverse-postorder so every control-flow
 * edge points forward, and splice in a synthetic BPF_JA wherever a block's
 * not-taken successor no longer follows it in list order.  After this the
 * emitter's forward-only machinery (FORWARD_SKIP / FORWARD_GOTO) handles the
 * whole program - including the backward-in-byte-order, non-loop jumps that
 * the old jmp_off < 0 heuristic miscompiled.
 *
 * Loops (back-edges) are rejected with -EOPNOTSUPP until loop emission lands.
 */
static int knod_bpf_reorder_rpo(struct knod_prog *knod_prog,
				struct knod_bb *bbs, int n_bbs, int n_back)
{
	struct knod_insn_meta *m, *nx, *sj;
	struct knod_bb **order;
	int n_order = 0, r, i, k, idx = 0;
	LIST_HEAD(new_list);

	if (n_back) {
		pr_warn("knod_cfg: %d loop back-edge(s) - block reorder cannot lower loops yet (-EOPNOTSUPP)\n",
			n_back);
		return -EOPNOTSUPP;
	}

	order = kcalloc(n_bbs, sizeof(*order), GFP_KERNEL);
	if (!order)
		return -ENOMEM;

	/* Reachable blocks in RPO, then any unreachable ones so no instruction
	 * is dropped from the list.
	 */
	for (r = 0; r < n_bbs; r++)
		for (i = 0; i < n_bbs; i++)
			if (bbs[i].rpo == r) {
				order[n_order++] = &bbs[i];
				break;
			}
	for (i = 0; i < n_bbs; i++)
		if (bbs[i].rpo < 0)
			order[n_order++] = &bbs[i];

	for (k = 0; k < n_order; k++) {
		struct knod_bb *bb = order[k];
		struct knod_bb *next = (k + 1 < n_order) ? order[k + 1] : NULL;
		struct knod_bb *fall;

		m = bb->leader;
		while (true) {
			nx = (m == bb->last) ? NULL : knod_meta_next(m);
			list_move_tail(&m->l, &new_list);
			if (m == bb->last)
				break;
			m = nx;
		}

		fall = knod_bb_fall_succ(bb);
		if (!fall || (next && next->leader == fall->leader))
			continue;

		/* Not-taken successor no longer adjacent: route it
		 * explicitly.
		 */
		sj = kzalloc_obj(*sj, GFP_KERNEL);
		if (!sj) {
			list_splice(&new_list, &knod_prog->insns);
			kfree(order);
			return -ENOMEM;
		}
		sj->insn.code = BPF_JMP | BPF_JA | BPF_K;
		/* synthetic, never a jump target */
		sj->bpf_insn_idx = -1;
		/* consumed by classify_linear */
		sj->jmp_dst = fall->leader;
		INIT_LIST_HEAD(&sj->l);
		list_add_tail(&sj->l, &new_list);
	}

	list_splice(&new_list, &knod_prog->insns);

	list_for_each_entry(m, &knod_prog->insns, l)
		m->linear_idx = idx++;

	kfree(order);
	return 0;
}

/*
 * Classify branches by linear position after the RPO reorder.  Every edge is
 * now forward, so a conditional jump is FORWARD_SKIP (or DIRECT_EXIT when it
 * targets the exit), and every BPF_JA - real or synthetic - is FORWARD_GOTO
 * (or DIRECT_EXIT).
 */
static int knod_bpf_classify_linear(struct knod_prog *knod_prog)
{
	struct knod_insn_meta *meta, *target;
	int ti;

	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (is_mbpf_cond_jump(meta)) {
			meta->jump_neg_op = (mbpf_op(meta) == BPF_JNE);
			ti = knod_meta_jump_target_idx(meta);
			target = knod_bpf_lookup_meta(knod_prog, ti);
		} else if (knod_meta_is_ja(meta)) {
			/* synthetic JA carries its destination in jmp_dst;
			 * a real BPF_JA is resolved from its offset.
			 */
			if (meta->jmp_dst) {
				target = meta->jmp_dst;
			} else {
				ti = knod_meta_jump_target_idx(meta);
				target = knod_bpf_lookup_meta(knod_prog, ti);
			}
		} else {
			continue;
		}

		if (!target) {
			pr_err("knod_cfg: bpf#%d unresolved branch target\n",
			       meta->bpf_insn_idx);
			return -EINVAL;
		}

		if (target->linear_idx <= meta->linear_idx)
			pr_warn("knod_cfg: bpf#%d -> #%d still backward after reorder (linear %d -> %d)\n",
				meta->bpf_insn_idx, target->bpf_insn_idx,
				meta->linear_idx, target->linear_idx);

		if (knod_bpf_is_direct_exit_target(knod_prog, target)) {
			meta->branch_type = KNOD_BR_DIRECT_EXIT;
			meta->merge_point = target;
			continue;
		}

		meta->branch_type = is_mbpf_cond_jump(meta) ?
			KNOD_BR_FORWARD_SKIP : KNOD_BR_FORWARD_GOTO;
		meta->merge_point = target;
		target->is_merge_point = true;
	}

	return 0;
}

/*
 * Build the basic-block CFG, compute RPO, reorder the instruction list into
 * RPO and insert synthetic jumps.  Returns 0, or a negative errno (a loop
 * yields -EOPNOTSUPP).
 */
static int knod_bpf_build_cfg(struct knod_prog *knod_prog)
{
	struct knod_insn_meta *meta;
	int n_insns = 0, n_bbs, n_back = 0, ret;
	struct knod_bb *bbs;

	list_for_each_entry(meta, &knod_prog->insns, l)
		n_insns++;
	if (!n_insns)
		return 0;

	bbs = kcalloc(n_insns, sizeof(*bbs), GFP_KERNEL);
	if (!bbs)
		return -ENOMEM;

	n_bbs = knod_bpf_build_bbs(knod_prog, bbs);
	if (n_bbs < 0) {
		ret = n_bbs;
		goto out_free;
	}

	ret = knod_bpf_build_edges(knod_prog, bbs, n_bbs);
	if (ret)
		goto out_free;

	ret = knod_bpf_compute_rpo(bbs, n_bbs, &bbs[0], &n_back);
	if (ret)
		goto out_free;

	ret = knod_bpf_compute_dom(bbs, n_bbs, &bbs[0]);
	if (ret)
		goto out_free;

	if (n_back) {
		ret = knod_bpf_detect_loops(bbs, n_bbs);
		if (ret)
			goto out_free;
	}

	/* Hand the block array to the prog for the /bpf/cfg view (freed at
	 * teardown); kept even if the reorder below rejects a loop, so the
	 * rejection can be inspected.
	 */
	kfree(knod_prog->bbs);
	knod_prog->bbs = bbs;
	knod_prog->n_bbs = n_bbs;
	knod_prog->n_back = n_back;

	return knod_bpf_reorder_rpo(knod_prog, bbs, n_bbs, n_back);

out_free:
	kfree(bbs);
	return ret;
}

/*
 * Assign exec_save SGPR pairs to the forward branches, recycling a pair once
 * its merge point has been passed.  The peak concurrent live count is the
 * actual SGPR requirement - usually far less than the total branch count.
 */
static int knod_bpf_alloc_exec_sregs(struct knod_prog *knod_prog)
{
	struct {
		u8 sreg;
		struct knod_insn_meta *merge;
	} live[KNOD_AMDGPU_MAX_EXEC_SAVE_PAIRS];
	u8 free_stack[KNOD_AMDGPU_MAX_EXEC_SAVE_PAIRS];
	int max_pairs, n_live, peak, j;
	struct knod_insn_meta *meta;
	int free_top;

	max_pairs = (KNOD_AMDGPU_EXEC_SAVE_SREG_MAX -
		     knod_prog->exec_save_base + 1) / 2;

	for (free_top = 0; free_top < max_pairs; free_top++)
		free_stack[free_top] = knod_prog->exec_save_base +
			(max_pairs - 1 - free_top) * 2;

	n_live = 0;
	peak = 0;

	list_for_each_entry(meta, &knod_prog->insns, l) {
		/* Reclaim pairs from scopes that merge at this insn */
		for (j = n_live - 1; j >= 0; j--) {
			if (live[j].merge == meta) {
				free_stack[free_top++] = live[j].sreg;
				live[j] = live[--n_live];
			}
		}

		if (meta->branch_type != KNOD_BR_FORWARD_SKIP &&
		    meta->branch_type != KNOD_BR_FORWARD_GOTO)
			continue;

		if (free_top == 0) {
			pr_err("knod_cfg: exec_save exhausted, peak %d concurrent scopes (max %d)\n",
			       peak, max_pairs);
			return -ENOSPC;
		}

		meta->exec_save_sreg = free_stack[--free_top];
		live[n_live].sreg = meta->exec_save_sreg;
		live[n_live].merge = meta->merge_point;
		n_live++;

		if (n_live > peak)
			peak = n_live;
	}

	knod_prog->exec_save_pairs_used = peak;
	pr_debug("knod_cfg: done, peak %d concurrent scopes (total fwd jumps: %d+%d)\n",
		 peak, peak, n_live);
	return 0;
}

/*
 * knod_bpf_analyze_cfg - Lay the blocks out and classify the branches, for
 * thread frontiers.
 *
 * Runs before instruction emission.  After the reorder every jump goes
 * forward: a conditional one is FORWARD_SKIP and a JA FORWARD_GOTO, each
 * given an SGPR pair for its jumping lanes, or DIRECT_EXIT when it goes to
 * r0 = constant; exit.
 *
 * Saving only the jumping lanes handles crossing scopes: a merge point puts
 * back the pairs of the branches that go to it, and no others.
 *   branch: s_and_b64 s[n], exec, vcc; s_andn2_b64 exec, exec, vcc
 *   merge:  s_or_b64 exec, exec, s[n]
 *
 * For JNE (jump_neg_op): VCC=0 -> jump, so lanes are swapped.
 */
int knod_bpf_analyze_cfg(struct knod_prog *knod_prog)
{
	int ret;

	/* Build the basic-block CFG, reorder the instruction list into RPO so
	 * every branch is forward (inserting synthetic jumps where a not-taken
	 * successor would no longer be adjacent), then classify each branch by
	 * linear position.  A loop in the program is rejected (-EOPNOTSUPP).
	 */
	ret = knod_bpf_build_cfg(knod_prog);
	if (ret)
		return ret;
	ret = knod_bpf_classify_linear(knod_prog);
	if (ret)
		return ret;

	return knod_bpf_alloc_exec_sregs(knod_prog);
}

/* First instruction at or after @idx that is not on its way out. */
static struct knod_insn_meta *knod_bpf_live_meta_at(struct knod_prog *knod_prog,
						    short idx)
{
	struct knod_insn_meta *meta;

	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (meta->bpf_insn_idx < idx)
			continue;
		if (meta->flags & FLAG_INSN_SKIP_MASK)
			continue;
		return meta;
	}

	return NULL;
}

/*
 * Unreachable code is only ever reached by running off the end of a
 * terminator, so unlinking it leaves every surviving successor alone.  A jump
 * landing on it is a different matter: the verifier also drops live no-ops -
 * the JA +0 its own branch hard-wiring produces, among them - and renumbers
 * the jumps that targeted them.  The meta list keeps the original numbering,
 * so do that renumbering here, before anything is unlinked.  A jump that
 * landed on an instruction which does nothing means the one after it.
 */
int knod_bpf_drop_dead_insns(struct knod_prog *knod_prog,
			     unsigned int *dropped)
{
	struct knod_insn_meta *meta, *tmp, *tgt;
	int off;

	/* may_goto jumps once its loop budget runs out.  With no loop, each
	 * runs at most once a packet and the budget never does: it is a no-op.
	 */
	list_for_each_entry(meta, &knod_prog->insns, l)
		if (is_mbpf_may_goto(&meta->insn))
			meta->flags |= FLAG_INSN_SKIP_NOOP;

	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (meta->flags & FLAG_INSN_SKIP_MASK)
			continue;
		if (!is_mbpf_cond_jump(meta) && !knod_meta_is_ja(meta))
			continue;

		tgt = knod_bpf_live_meta_at(knod_prog,
					    knod_meta_jump_target_idx(meta));
		if (!tgt) {
			pr_warn("knod_bpf: bpf#%d jumps past the last live instruction\n",
				meta->bpf_insn_idx);
			return -EINVAL;
		}

		off = tgt->bpf_insn_idx - meta->bpf_insn_idx - 1;
		if (meta->insn.code == (BPF_JMP32 | BPF_JA | BPF_K))
			meta->insn.imm = off;
		else
			meta->insn.off = off;
	}

	*dropped = 0;
	list_for_each_entry_safe(meta, tmp, &knod_prog->insns, l) {
		if (!(meta->flags & FLAG_INSN_SKIP_MASK))
			continue;
		list_del(&meta->l);
		kfree(meta);
		(*dropped)++;
	}
	knod_prog->meta = knod_prog_first_meta(knod_prog);

	return 0;
}
