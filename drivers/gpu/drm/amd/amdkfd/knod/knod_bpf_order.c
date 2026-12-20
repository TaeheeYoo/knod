// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 */

/*
 * Ordered programs: where the gate goes and on what keys, and the
 * code that parks and resumes lanes there.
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

/* An atomic whose result does not depend on its order: an add, and, or or
 * xor, without BPF_FETCH to give back what was there.
 */
static bool knod_bpf_atomic_commutes(const struct knod_insn_meta *meta)
{
	switch (meta->insn.imm) {
	case BPF_ADD:
	case BPF_AND:
	case BPF_OR:
	case BPF_XOR:
		return true;
	default:
		return false;
	}
}

/*
 * Whether one packet's run can change what another's sees: a map element
 * inserted or deleted, or a map value written other than by the atomic add a
 * percpu counter is folded into, or an atomic whose order matters.  An add,
 * and, or or xor lands the same in any order; nothing else does, so a program
 * doing any of it runs behind the ordered engine, which gives it what a
 * queue's packets run one at a time would.
 */
bool knod_bpf_needs_order(const struct knod_prog *knod_prog)
{
	const struct knod_insn_meta *meta;
	u8 class, mode;

	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (is_mbpf_helper_call(meta) &&
		    (meta->insn.imm == BPF_FUNC_map_update_elem ||
		     meta->insn.imm == BPF_FUNC_map_delete_elem))
			return true;
		class = BPF_CLASS(meta->insn.code);
		mode = BPF_MODE(meta->insn.code);
		if (class == BPF_STX && mode == BPF_ATOMIC) {
			if (!knod_bpf_atomic_commutes(meta))
				return true;
			continue;
		}
		if ((class == BPF_ST || class == BPF_STX) &&
		    meta->ptr.type == PTR_TO_MAP_VALUE &&
		    !meta->percpu_rmw_add && !meta->minmax)
			return true;
	}
	return false;
}

/* The BPF insn @meta stands for: a jump the JIT added has none, and its
 * block's last that has.
 */
static int knod_bpf_real_idx(struct knod_prog *knod_prog,
			     struct knod_insn_meta *meta)
{
	while (meta->bpf_insn_idx < 0) {
		if (list_is_first(&meta->l, &knod_prog->insns))
			return -1;
		meta = list_prev_entry(meta, l);
	}
	return meta->bpf_insn_idx;
}

static bool knod_bpf_writes_map(const struct knod_insn_meta *meta,
				const struct bpf_map *map)
{
	u8 class = BPF_CLASS(meta->insn.code);

	if (is_mbpf_helper_call(meta))
		return (meta->insn.imm == BPF_FUNC_map_update_elem ||
			meta->insn.imm == BPF_FUNC_map_delete_elem) &&
		       (!map || meta->call_map == map);
	if (class != BPF_ST && class != BPF_STX)
		return false;
	if (BPF_MODE(meta->insn.code) == BPF_ATOMIC) {
		if (knod_bpf_atomic_commutes(meta))
			return false;
	} else if (meta->percpu_rmw_add || meta->minmax) {
		return false;
	}
	if (!meta->ptr.type)
		return true;
	return meta->ptr.type == PTR_TO_MAP_VALUE &&
	       (!map || meta->ptr.map_ptr == map);
}

/* Whether @meta writes, or reads, a map an ordered program orders. */
static bool knod_bpf_ordered_access(const struct knod_insn_meta *meta,
				    const struct bpf_map * const *maps, int n,
				    bool writes)
{
	u8 class = BPF_CLASS(meta->insn.code);
	const struct bpf_map *map = NULL;
	int i;

	if (writes) {
		for (i = 0; i < n; i++)
			if (knod_bpf_writes_map(meta, maps[i]))
				return true;
		return false;
	}

	if (is_mbpf_map_call(meta))
		map = meta->call_map;
	else if ((class == BPF_LDX || class == BPF_ST || class == BPF_STX) &&
		 meta->ptr.type == PTR_TO_MAP_VALUE)
		map = meta->ptr.map_ptr;
	else if ((class == BPF_ST || class == BPF_STX) && !meta->ptr.type)
		return true;
	if (!map)
		return false;
	for (i = 0; i < n; i++)
		if (maps[i] == map)
			return true;
	return false;
}

/* Whether anything outside the lane sees what @meta does. */
static bool knod_bpf_side_effect(const struct knod_insn_meta *meta)
{
	u8 class = BPF_CLASS(meta->insn.code);

	/* Its callee follows it; the call only keeps registers on the stack. */
	if (is_mbpf_pseudo_call(meta))
		return false;
	if (is_mbpf_helper_call(meta))
		return meta->insn.imm != BPF_FUNC_map_lookup_elem &&
		       meta->insn.imm != BPF_FUNC_ktime_get_ns;
	if (class == BPF_JMP || class == BPF_JMP32)
		return BPF_OP(meta->insn.code) == BPF_CALL;
	if (class != BPF_ST && class != BPF_STX)
		return false;
	return meta->ptr.type != PTR_TO_STACK ||
	       BPF_MODE(meta->insn.code) == BPF_ATOMIC;
}

/*
 * Where an ordered program parks the lanes that wait for earlier ones.  At its
 * start always works: every lane waits for every earlier one, the program run
 * a lane at a time.  Better is just before the first thing after the first
 * read of an ordered map, G, that anything outside the lane sees, P: until
 * there nothing a lane did is seen, so any lane can still be run again, from
 * R, and once every wave is at P the ones that may write are known: active at
 * P, or waiting to come back in before the last ordered access.  Then a lane
 * waits only for earlier ones that may write, and those that only read go on
 * together; with keys, only for those that share one.  It holds if R, at or
 * before G with nothing but plain work between, sees what it reads unchanged
 * when run again: nothing it needs is written before P.
 */
static void knod_order_why(struct knod_prog *knod_prog, const char *why,
			   const struct knod_insn_meta *at)
{
	knod_prog->order_why = why;
	knod_prog->order_why_at = at ? at->bpf_insn_idx : -1;
}

#define KNOD_ORDER_WHY(why, at)	knod_order_why(knod_prog, why, at)

static void knod_order_whole_why(struct knod_prog *knod_prog, const char *why,
				const struct knod_insn_meta *at)
{
	knod_prog->order_whole_why = why;
	knod_prog->order_whole_why_at = at ? at->bpf_insn_idx : -1;
}

/* A map call whose key is a place on the stack known here. */
static bool knod_bpf_key_on_stack(const struct knod_insn_meta *meta)
{
	return meta->call_map && meta->kreg.reg.type == PTR_TO_STACK &&
	       !meta->kreg.var_off;
}

/* Whether @m may write any of @size bytes of stack from @off: to the byte for
 * a plain store, which the liveness's eight-byte slots would take a key's
 * neighbour for.
 */
static bool knod_bpf_writes_key(const struct knod_insn_meta *m, int off,
				int size)
{
	struct knod_live use, kill, write;
	u8 class = BPF_CLASS(m->insn.code);
	int woff, wsize;
	u64 key = 0;

	if ((class == BPF_ST || class == BPF_STX) &&
	    BPF_MODE(m->insn.code) == BPF_MEM &&
	    m->ptr.type == PTR_TO_STACK && !m->dreg.var_off) {
		woff = m->dreg.stack_off + m->insn.off;
		wsize = bpf_size_to_bytes(BPF_SIZE(m->insn.code));
		return woff < off + size && off < woff + wsize;
	}
	if (!knod_bpf_use_def(m, &use, &kill, &write))
		return true;
	knod_live_stack(&key, off, size, false);
	return write.stack & key;
}

/*
 * The key of a place on the stack, @off and @size, an access after the gate
 * @p takes its key from: one the gate already fills in from there; or a
 * lookup's before the gate by the same place, unwritten since, which the gate
 * fills in only for a lane that did not make the lookup, every lane that did
 * having the same key in it; or a new one the gate fills in for every lane.
 * -1 with no room for it.
 */
static int knod_bpf_order_fill(struct knod_prog *knod_prog,
			       struct knod_insn_meta *const *sites, int nsites,
			       int *nkeys, int room, struct knod_insn_meta *p,
			       int off, int size)
{
	int f = knod_prog->order_nfills, i, key = -1;
	struct knod_insn_meta *m;

	for (i = 0; i < f; i++)
		if (knod_prog->order_fill_off[i] == off &&
		    knod_prog->order_fill_size[i] == size)
			return knod_prog->order_fill_key[i];
	if (f == KNOD_BLOB_GATE_KEYS)
		return -1;
	for (i = 0; i < nsites && key < 0; i++) {
		if (!knod_bpf_key_on_stack(sites[i]) ||
		    sites[i]->kreg.stack_off != off ||
		    sites[i]->call_map->key_size != size)
			continue;
		for (m = list_next_entry(sites[i], l); m != p;
		     m = list_next_entry(m, l))
			if (knod_bpf_writes_key(m, off, size))
				break;
		if (m == p) {
			key = i;
			knod_prog->order_fill_if_none |= BIT(f);
		}
	}
	if (key < 0) {
		if (*nkeys == room)
			return -1;
		key = (*nkeys)++;
	}
	knod_prog->order_fill_off[f] = off;
	knod_prog->order_fill_size[f] = size;
	knod_prog->order_fill_key[f] = key;
	knod_prog->order_nfills++;
	return key;
}

/*
 * Whether packets can wait on the keys they look up rather than on every
 * earlier packet.  A lane's keys at the gate, @p, are what it read the
 * ordered maps by since G, @g, and what it will touch them by after: every
 * lookup from G up to the gate, hashed from the key its call gathers; and
 * every place on the stack an access after the gate takes its key from,
 * which no byte of is written between the gate and it, hashed at the gate
 * from what is there then - in a lane held in an exec save too, whose stack
 * waits as it left it - and one key with a lookup's by the same place.  So a
 * lane's keys are all it can touch: packets that share none go on together,
 * and those that share one wait for each other.  Up to the blob's keys, as
 * many as fit beside what the resume point keeps.  Else no key: every packet
 * that takes part waits for every earlier one that may write, and one that
 * may write for every earlier one - a queue's packets one after another, as a
 * CPU runs them, only slower.
 */
static void knod_bpf_plan_order_keys(struct knod_prog *knod_prog,
				     const struct bpf_map *const *maps, int n,
				     struct knod_insn_meta *g,
				     struct knod_insn_meta *p,
				     struct knod_insn_meta *const *held)
{
	struct knod_insn_meta *sites[KNOD_BLOB_GATE_KEYS], *meta, *m;
	int nkeys = 0, nsites, room, i, k, off, size;
	u8 writes, at = 0, from[KNOD_GATE_SAVES] = {};

	knod_prog->order_nfills = 0;
	knod_prog->order_fill_if_none = 0;
	/* The keys share the keeping place with what the resume point keeps. */
	room = 2 * KNOD_GATE_SNAP_REGS -
	       2 * (hweight16(knod_prog->gate_snap) +
		    hweight64(knod_prog->gate_snap_stack));
	room = min(room, KNOD_BLOB_GATE_KEYS);

	for (meta = g; meta != p; meta = list_next_entry(meta, l)) {
		if (!is_mbpf_map_call(meta) ||
		    !knod_bpf_ordered_access(meta, maps, n, false))
			continue;
		if (nkeys == room) {
			knod_order_whole_why(knod_prog,
					    "too many keys for the gate", meta);
			return;
		}
		sites[nkeys++] = meta;
	}
	nsites = nkeys;

	/* The keys the accesses after the gate take. */
	meta = p;
	list_for_each_entry_from(meta, &knod_prog->insns, l) {
		if (!is_mbpf_map_call(meta) ||
		    !knod_bpf_ordered_access(meta, maps, n, false))
			continue;
		if (!knod_bpf_key_on_stack(meta)) {
			knod_order_whole_why(knod_prog,
					    "an access by a key not on the stack",
					    meta);
			return;
		}
		off = meta->kreg.stack_off;
		size = meta->call_map->key_size;
		for (m = p; m != meta; m = list_next_entry(m, l))
			if (knod_bpf_writes_key(m, off, size)) {
				knod_order_whole_why(knod_prog,
						    "an access by a key written after the gate",
						    meta);
				return;
			}
		if (knod_bpf_order_fill(knod_prog, sites, nsites, &nkeys,
					room, p, off, size) < 0) {
			knod_order_whole_why(knod_prog,
					    "too many keys for the gate", meta);
			return;
		}
	}

	/*
	 * Which keys each lane may yet write: a write after the gate, by a
	 * call, writes its place's key; through a value, any key this map was
	 * looked up by.  A lane at the gate may make any of them, one held in
	 * an exec save those from where it comes back in.
	 */
	meta = p;
	list_for_each_entry_from(meta, &knod_prog->insns, l) {
		if (!knod_bpf_ordered_access(meta, maps, n, true))
			continue;
		writes = 0;
		if (is_mbpf_map_call(meta)) {
			writes = BIT(knod_bpf_order_fill(knod_prog, sites,
							 nsites, &nkeys, room,
							 p, meta->kreg.stack_off,
							 meta->call_map->key_size));
		} else {
			for (i = 0; i < nsites; i++)
				if (sites[i]->call_map == meta->ptr.map_ptr)
					writes |= BIT(i);
			m = p;
			list_for_each_entry_from(m, &knod_prog->insns, l)
				if (is_mbpf_map_call(m) &&
				    m->call_map == meta->ptr.map_ptr &&
				    knod_bpf_key_on_stack(m))
					writes |= BIT(knod_bpf_order_fill(knod_prog,
							sites, nsites, &nkeys,
							room, p,
							m->kreg.stack_off,
							m->call_map->key_size));
		}
		at |= writes;
		for (k = 0; k < knod_prog->n_gate_saves; k++)
			if (meta->linear_idx >=
			    held[k]->merge_point->linear_idx)
				from[k] |= writes;
	}
	if (!nkeys) {
		knod_order_whole_why(knod_prog, "no key to order by", p);
		return;
	}

	knod_prog->gate_writes = at;
	for (k = 0; k < knod_prog->n_gate_saves; k++)
		knod_prog->gate_save_writes[k] = from[k];
	knod_prog->order_nsites = nsites;
	knod_prog->order_nkeys = nkeys;
	for (i = 0; i < nsites; i++)
		sites[i]->order_key = i + 1;
}

void knod_bpf_plan_order(struct knod_prog *knod_prog)
{
	const struct bpf_map *maps[16];
	struct knod_insn_meta *meta, *g = NULL, *p = NULL, *r;
	struct knod_insn_meta *held[KNOD_GATE_SAVES], **by_idx = NULL;
	int n = 0, i, last_access = -1, steps, ni = knod_prog->n_insns;
	struct knod_live *live = NULL, use, kill, write, w;
	struct knod_insn_meta *best = NULL;
	unsigned long *seen = NULL;
	int *stack = NULL;
	u16 snap, best_snap = 0;
	u64 snap_stack, best_stack = 0;
	bool ok, through;

	knod_prog->gate_at = NULL;
	knod_prog->gate_reach = NULL;
	knod_prog->resume_at = NULL;
	knod_prog->order_why_g = -1;
	knod_prog->order_why_p = -1;
	knod_prog->order_why_r = -1;
	knod_prog->order_why_regs = 0;
	knod_prog->order_why_stack = 0;
	knod_prog->order_nkeys = 0;
	knod_order_whole_why(knod_prog, NULL, NULL);

	/* The maps whose order matters: the ones written other than by an
	 * add.  One not known stops here.
	 */
	list_for_each_entry(meta, &knod_prog->insns, l) {
		const struct bpf_map *map = NULL;

		meta->order_key = 0;
		if (!knod_bpf_writes_map(meta, NULL))
			continue;
		map = is_mbpf_helper_call(meta) ? meta->call_map :
						 meta->ptr.map_ptr;
		if (!map) {
			KNOD_ORDER_WHY("a write to a place not known", meta);
			return;
		}
		for (i = 0; i < n; i++)
			if (maps[i] == map)
				break;
		if (i < n)
			continue;
		if (n == ARRAY_SIZE(maps)) {
			KNOD_ORDER_WHY("too many maps written", meta);
			return;
		}
		maps[n++] = map;
	}

	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (!g && knod_bpf_ordered_access(meta, maps, n, false))
			g = meta;
		if (g && knod_bpf_side_effect(meta)) {
			p = meta;
			break;
		}
	}
	if (!g || !p) {
		KNOD_ORDER_WHY(g ? "nothing seen after the first read" :
				   "no read of a written map", g);
		return;
	}

	/* A lane not active at P waits in the exec save of a branch it took
	 * before P and comes back in where that branch merges.  Where that is
	 * before the last access to an ordered map it may yet touch one, so it
	 * takes part, as about to write unless its keys say otherwise; the rest
	 * never get to one.
	 */
	knod_prog->order_why_g = g->bpf_insn_idx;
	knod_prog->order_why_p = p->bpf_insn_idx;
	knod_prog->n_gate_saves = 0;
	knod_prog->gate_early = 0;
	list_for_each_entry(meta, &knod_prog->insns, l)
		if (knod_bpf_ordered_access(meta, maps, n, false))
			last_access = max(last_access, meta->linear_idx);
	list_for_each_entry(meta, &knod_prog->insns, l) {
		if (meta->branch_type != KNOD_BR_FORWARD_SKIP &&
		    meta->branch_type != KNOD_BR_FORWARD_GOTO)
			continue;
		if (meta->linear_idx >= p->linear_idx ||
		    meta->merge_point->linear_idx <= p->linear_idx ||
		    meta->merge_point->linear_idx > last_access)
			continue;
		if (knod_prog->n_gate_saves == KNOD_GATE_SAVES) {
			KNOD_ORDER_WHY("too many branches open at the gate",
				       meta);
			return;
		}
		held[knod_prog->n_gate_saves] = meta;
		knod_prog->gate_saves[knod_prog->n_gate_saves++] =
			meta->exec_save_sreg;
	}

	/* R: back from G over plain work, until what it needs is not written
	 * before P.
	 */
	by_idx = knod_bpf_by_idx(knod_prog);
	live = by_idx ? knod_bpf_liveness(knod_prog, by_idx) : NULL;
	seen = bitmap_zalloc(ni, GFP_KERNEL);
	stack = kvmalloc_array(ni, sizeof(*stack), GFP_KERNEL);
	if (!live || !seen || !stack) {
		KNOD_ORDER_WHY("no memory", NULL);
		goto out;
	}

	/*
	 * A branch no access to an ordered map leads to: a lane in it has read
	 * nothing ordered on its way, so it can wait where it comes back in,
	 * and R need not come before it.
	 */
	for (i = 0; i < knod_prog->n_gate_saves; i++) {
		int b = knod_bpf_real_idx(knod_prog, held[i]);

		if (b < 0)
			continue;
		list_for_each_entry(meta, &knod_prog->insns, l)
			if (meta->bpf_insn_idx >= 0 &&
			    knod_bpf_ordered_access(meta, maps, n, false) &&
			    knod_bpf_reaches(by_idx, ni, meta->bpf_insn_idx, b,
					     seen, stack))
				break;
		if (list_entry_is_head(meta, &knod_prog->insns, l))
			knod_prog->gate_early |= BIT(i);
	}

	/*
	 * R: back from G over work nothing outside the lane sees.  Every lane
	 * that takes part has to have been through it - it comes before G, P
	 * and the branches holding the lanes that may write, on every way to
	 * them - and run again from it sees what it reads as it was: what it
	 * needs and is written before P, a register or two, is kept at R and
	 * put back when the lane resumes.  The nearest R that keeps least.
	 */
	for (r = g, steps = 0; steps < 256; steps++) {
		if (r->bpf_insn_idx >= 0 && r->insn.code) {
			w.regs = 0;
			w.stack = 0;
			for (meta = r; meta != p; meta = list_next_entry(meta, l)) {
				if (!knod_bpf_use_def(meta, &use, &kill,
						      &write)) {
					KNOD_ORDER_WHY("a write to a place not known",
						       meta);
					goto out;
				}
				w.regs |= write.regs;
				w.stack |= write.stack;
			}
			snap = w.regs & live[r->bpf_insn_idx].regs;
			snap_stack = w.stack & live[r->bpf_insn_idx].stack;
			through = knod_bpf_dominates(by_idx, ni,
						     r->bpf_insn_idx,
						     g->bpf_insn_idx, seen,
						     stack) &&
				  knod_bpf_dominates(by_idx, ni,
						     r->bpf_insn_idx,
						     p->bpf_insn_idx, seen,
						     stack);
			for (i = 0; through && i < knod_prog->n_gate_saves; i++)
				through = (knod_prog->gate_early & BIT(i)) ||
					  (knod_bpf_real_idx(knod_prog,
							     held[i]) >= 0 &&
					   knod_bpf_dominates(by_idx, ni,
							      r->bpf_insn_idx,
							      knod_bpf_real_idx(knod_prog,
										held[i]),
							      seen, stack));
			if (through && knod_prog->order_why_r < 0) {
				knod_prog->order_why_r = r->bpf_insn_idx;
				knod_prog->order_why_regs = snap;
				knod_prog->order_why_stack = snap_stack;
			}
			ok = through && hweight16(snap) + hweight64(snap_stack) <=
					KNOD_GATE_SNAP_REGS;
			if (ok && (!best ||
				   hweight16(snap) + hweight64(snap_stack) <
				   hweight16(best_snap) + hweight64(best_stack))) {
				best = r;
				best_snap = snap;
				best_stack = snap_stack;
				if (!snap && !snap_stack)
					break;
			}
		}
		if (list_is_first(&r->l, &knod_prog->insns))
			break;
		meta = list_prev_entry(r, l);
		if (knod_bpf_side_effect(meta) ||
		    knod_bpf_ordered_access(meta, maps, n, false))
			break;
		r = meta;
	}
	if (!best) {
		KNOD_ORDER_WHY("what a parked lane needs is changed before it parks",
			       r);
		goto out;
	}
	r = best;
	knod_prog->gate_snap = best_snap;
	knod_prog->gate_snap_stack = best_stack;

	knod_prog->gate_at = p;
	knod_prog->gate_reach = g;
	knod_prog->resume_at = r;
	knod_bpf_plan_order_keys(knod_prog, maps, n, g, p, held);
	pr_debug("knod_bpf: ordered at bpf#%d, reads at bpf#%d, resumes at bpf#%d\n",
		 p->bpf_insn_idx, g->bpf_insn_idx, r->bpf_insn_idx);
out:
	kvfree(stack);
	bitmap_free(seen);
	kvfree(live);
	kvfree(by_idx);
}

#define AMDGCN_SREG_INTEGER_NEG1	193
/* Where an ordered program keeps registers for a parked lane, past the
 * temporaries.
 */
#define KNOD_BPF_SNAP_VREG		(KNOD_AMDGPU_TMP_VREG_MAX + 1)
static_assert(KNOD_BPF_SNAP_VREG + 2 * KNOD_GATE_SNAP_REGS <=
	      KNOD_GDA_VGPR_COUNT);

/* Copy what @resume_at keeps: into the keeping place, or back. */
void knod_bpf_emit_snap(struct knod_bpf_priv *priv,
			struct knod_prog *knod_prog,
			struct knod_insn_meta *meta, bool keep)
{
	struct amdgcn_param32 reg, kept;
	struct amdgcn_param64 kept64;
	int r, k = 0, half, slot;

	for (r = 0; r < MAX_BPF_REG; r++) {
		if (!(knod_prog->gate_snap & BIT(r)))
			continue;
		for (half = 0; half < 2; half++) {
			knod_vset32(&reg, KNOD_BPF_VREG(r) + half);
			knod_vset32(&kept, KNOD_BPF_SNAP_VREG + 2 * k + half);
			if (keep)
				knod_emit(priv, meta, v_mov_b32_e32, kept, reg);
			else
				knod_emit(priv, meta, v_mov_b32_e32, reg, kept);
		}
		k++;
	}
	for (slot = 0; slot < MAX_BPF_STACK / 8; slot++) {
		if (!(knod_prog->gate_snap_stack & BIT_ULL(slot)))
			continue;
		knod_vset64(&kept64, KNOD_BPF_SNAP_VREG + 2 * k);
		if (keep)
			knod_bpf_load_size(priv, meta, &kept64, &stack[0], 8,
					   slot * 8);
		else
			knod_bpf_store_cache_size(priv, meta, &kept64,
						  &stack[0], 8, slot * 8);
		k++;
	}
}

/* The JIT's own rank flag, beside the blob's: active at the gate. */
#define KNOD_BPF_RANK_AT_GATE		0x80000
/* Where a parked lane resumes: 0 at the resume point, else 1 + the gate save
 * it waits in, at its merge.
 */
#define KNOD_BPF_RANK_RESUME_SHIFT	20
#define KNOD_BPF_RANK_RESUME_MASK	(0x1f << KNOD_BPF_RANK_RESUME_SHIFT)
static_assert(KNOD_GATE_SAVES < 0x1f);

/* Park the lanes in VCC: off EXEC, done as far as this pass goes, and marked
 * for the engine to run again.
 */
static void knod_bpf_emit_park(struct knod_bpf_priv *priv,
			       struct knod_prog *knod_prog,
			       struct knod_insn_meta *meta)
{
	struct amdgcn_param32 rank, bit;

	knod_vset32(&rank, KNOD_BLOB_PRO_RANK_VREG);
	knod_iset32(&bit, KNOD_BLOB_RANK_PARKED);
	knod_emit(priv, meta, s_or_b64, knod_prog->done_mask_sreg,
		  knod_prog->done_mask_sreg, AMDGCN_SREG_VCC_LO);
	knod_emit(priv, meta, s_andn2_b64, KNOD_AMDGPU_TMP_SREG0_LO,
		  AMDGCN_SREG_EXEC_LO, AMDGCN_SREG_VCC_LO);
	knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
		  AMDGCN_SREG_VCC_LO);
	knod_emit(priv, meta, v_or_b32_e32, rank, bit, rank);
	knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
		  KNOD_AMDGPU_TMP_SREG0_LO);
}

/*
 * knod_bpf_plan_order()'s P, in every pass: the lanes about to write
 * marked, every lane of the wave into the gate, and the ones it parks off
 * EXEC.  The rest of P's lanes go on.
 */
void knod_bpf_emit_gate(struct knod_bpf_priv *priv,
			struct knod_prog *knod_prog,
			struct knod_insn_meta *meta)
{
	struct amdgcn_param32 pass, zero, bit, rank, arg, v0;
	bool early = false;
	u32 i;

	knod_sset32(&pass, KNOD_BLOB_PRO_PASS_SREG);
	knod_iset32(&zero, 0);
	knod_vset32(&rank, KNOD_BLOB_PRO_RANK_VREG);
	knod_vset32(&v0, 0);

	/* A lane held from before G starts its pass here, where it is first
	 * seen: in it, no key looked up, and where it is to resume if parked.
	 */
	for (i = 0; i < knod_prog->n_gate_saves; i++) {
		if (!(knod_prog->gate_early & BIT(i)))
			continue;
		if (!early) {
			knod_emit(priv, meta, s_mov_b64,
				  KNOD_AMDGPU_TMP_SREG1_LO,
				  AMDGCN_SREG_EXEC_LO);
			early = true;
		}
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  knod_prog->gate_saves[i]);
		knod_bpf_emit_order_reset(priv, knod_prog, meta);
		knod_iset32(&bit, (i + 1) << KNOD_BPF_RANK_RESUME_SHIFT);
		knod_emit(priv, meta, v_or_b32_e32, rank, bit, rank);
	}
	if (early)
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  KNOD_AMDGPU_TMP_SREG1_LO);

	/* The keys from the stack, for the lanes at the gate and those held in
	 * an exec save, whose stacks wait as they left them: into a lookup's
	 * key only where the lane did not make the lookup.
	 */
	if (knod_prog->order_nfills) {
		struct amdgcn_param32 dw, key, none;
		int f, off, size, d;

		knod_vset32(&none, KNOD_AMDGPU_TMP_VREG1_LO);
		knod_emit(priv, meta, s_mov_b64, KNOD_AMDGPU_TMP_SREG1_LO,
			  AMDGCN_SREG_EXEC_LO);
		for (i = 0; i < knod_prog->n_gate_saves; i++)
			knod_emit(priv, meta, s_or_b64, AMDGCN_SREG_EXEC_LO,
				  AMDGCN_SREG_EXEC_LO,
				  knod_prog->gate_saves[i]);
		for (f = 0; f < knod_prog->order_nfills; f++) {
			off = knod_prog->order_fill_off[f];
			size = knod_prog->order_fill_size[f];
			if (knod_prog->order_fill_if_none & BIT(f)) {
				knod_emit(priv, meta, s_mov_b64,
					  KNOD_AMDGPU_TMP_SREG0_LO,
					  AMDGCN_SREG_EXEC_LO);
				knod_iset32(&arg, KNOD_BLOB_KEY_NONE);
				knod_emit(priv, meta, v_mov_b32_e32, none, arg);
				knod_vset32(&key, KNOD_BPF_KEY_VREG(
					    knod_prog->order_fill_key[f]));
				knod_emit(priv, meta, v_cmp_eq_u32, none, key);
				knod_emit(priv, meta, s_and_b64,
					  AMDGCN_SREG_EXEC_LO,
					  AMDGCN_SREG_EXEC_LO,
					  AMDGCN_SREG_VCC_LO);
			}
			for (d = 0; d < DIV_ROUND_UP(size, 4); d++) {
				knod_vset32(&dw, 2 + d);
				knod_bpf_load_size32(priv, meta, dw, stack,
						     min(size - 4 * d, 4),
						     512 + off + 4 * d);
			}
			knod_bpf_emit_key_hash(priv, meta,
					       DIV_ROUND_UP(size, 4),
					       knod_prog->order_fill_key[f]);
			if (knod_prog->order_fill_if_none & BIT(f))
				knod_emit(priv, meta, s_mov_b64,
					  AMDGCN_SREG_EXEC_LO,
					  KNOD_AMDGPU_TMP_SREG0_LO);
		}
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  KNOD_AMDGPU_TMP_SREG1_LO);
	}

	/* With keys, which of them each lane may yet write, past the keys:
	 * none for one done already, the gate's for one at it, and for one
	 * held in an exec save those from where it comes back in.
	 */
	if (knod_prog->order_nkeys) {
		struct amdgcn_param32 wm;

		knod_vset32(&wm, 5 + KNOD_BLOB_GATE_KEYS);
		knod_emit(priv, meta, s_mov_b64, KNOD_AMDGPU_TMP_SREG1_LO,
			  AMDGCN_SREG_EXEC_LO);
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  AMDGCN_SREG_INTEGER_NEG1);
		knod_emit(priv, meta, v_mov_b32_e32, wm, zero);
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  KNOD_AMDGPU_TMP_SREG1_LO);
		knod_iset32(&arg, knod_prog->gate_writes);
		knod_emit(priv, meta, v_mov_b32_e32, wm, arg);
		for (i = 0; i < knod_prog->n_gate_saves; i++) {
			knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
				  knod_prog->gate_saves[i]);
			knod_iset32(&arg, knod_prog->gate_save_writes[i]);
			knod_emit(priv, meta, v_mov_b32_e32, wm, arg);
		}
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  KNOD_AMDGPU_TMP_SREG1_LO);
	}

	/* The lanes at the gate, and, with the ones waiting to come back in
	 * before the last write, the ones about to write.
	 */
	knod_iset32(&bit, KNOD_BPF_RANK_AT_GATE | KNOD_BLOB_RANK_ACTIVE);
	knod_emit(priv, meta, v_or_b32_e32, rank, bit, rank);
	if (knod_prog->n_gate_saves) {
		knod_emit(priv, meta, s_mov_b64, KNOD_AMDGPU_TMP_SREG0_LO,
			  AMDGCN_SREG_EXEC_LO);
		for (i = 0; i < knod_prog->n_gate_saves; i++)
			knod_emit(priv, meta, s_or_b64,
				  KNOD_AMDGPU_TMP_SREG0_LO,
				  KNOD_AMDGPU_TMP_SREG0_LO,
				  knod_prog->gate_saves[i]);
		knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
			  KNOD_AMDGPU_TMP_SREG0_LO);
		knod_iset32(&bit, KNOD_BLOB_RANK_ACTIVE);
		knod_emit(priv, meta, v_or_b32_e32, rank, bit, rank);
	}
	knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
		  AMDGCN_SREG_INTEGER_NEG1);
	knod_iset32(&arg, knod_prog->lds_bytes);
	knod_emit(priv, meta, v_mov_b32_e32, v0, arg);
	knod_vset32(&v0, 1);
	knod_sset32(&arg, KNOD_BLOB_ENGINE_SREG + 3);
	knod_emit(priv, meta, v_mov_b32_e32, v0, arg);
	knod_vset32(&v0, 2);
	knod_emit(priv, meta, v_mov_b32_e32, v0, rank);
	knod_vset32(&v0, 3);
	knod_emit(priv, meta, v_mov_b32_e32, v0, pass);
	knod_vset32(&v0, 4);
	knod_iset32(&arg, knod_prog->order_nkeys);
	knod_emit(priv, meta, v_mov_b32_e32, v0, arg);
	for (i = 0; i < knod_prog->order_nkeys; i++) {
		knod_vset32(&v0, 5 + i);
		knod_vset32(&arg, KNOD_BPF_KEY_VREG(i));
		knod_emit(priv, meta, v_mov_b32_e32, v0, arg);
	}
	knod_bpf_emit_call(priv, meta, priv->gate_code, priv->gate_size);

	knod_vset32(&v0, 0);
	knod_emit(priv, meta, v_cmp_ne_u32, zero, v0);
	knod_emit(priv, meta, s_mov_b64, KNOD_AMDGPU_TMP_SREG1_LO,
		  AMDGCN_SREG_VCC_LO);
	knod_bpf_emit_park(priv, knod_prog, meta);
	/* EXEC: the lanes at the gate that it did not park.  Those it parked
	 * from an exec save are done, so their merge leaves them out.
	 */
	knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
		  AMDGCN_SREG_INTEGER_NEG1);
	knod_iset32(&bit, KNOD_BPF_RANK_AT_GATE);
	knod_emit(priv, meta, v_and_b32_e32, v0, bit, rank);
	knod_emit(priv, meta, v_cmp_ne_u32, zero, v0);
	/* Off again, every lane's: the gate is in every pass, and a lane done
	 * in this one is not at it in the next.
	 */
	knod_iset32(&bit, ~KNOD_BPF_RANK_AT_GATE);
	knod_emit(priv, meta, v_and_b32_e32, rank, bit, rank);
	knod_emit(priv, meta, s_andn2_b64, AMDGCN_SREG_EXEC_LO,
		  AMDGCN_SREG_VCC_LO, KNOD_AMDGPU_TMP_SREG1_LO);
}

/*
 * A pass's start for the lanes it runs, at the resume point, or before a gate
 * at the program's start: the pass the lane is in, nothing it found or was
 * held for in an earlier one, and none of its keys looked up yet.
 */
void knod_bpf_emit_order_reset(struct knod_bpf_priv *priv,
			       struct knod_prog *knod_prog,
			       struct knod_insn_meta *meta)
{
	struct amdgcn_param32 rank, imm, pass, key;
	int i;

	knod_vset32(&rank, KNOD_BLOB_PRO_RANK_VREG);
	knod_sset32(&pass, KNOD_BLOB_PRO_PASS_SREG);
	knod_iset32(&imm, ~(KNOD_BLOB_RANK_MASK | KNOD_BLOB_RANK_PARKED |
			    KNOD_BLOB_RANK_REACHED | KNOD_BLOB_RANK_ACTIVE |
			    KNOD_BPF_RANK_AT_GATE | KNOD_BPF_RANK_RESUME_MASK));
	knod_emit(priv, meta, v_and_b32_e32, rank, imm, rank);
	knod_emit(priv, meta, v_or_b32_e32, rank, pass, rank);
	knod_iset32(&imm, KNOD_BLOB_KEY_NONE);
	for (i = 0; i < knod_prog->order_nkeys; i++) {
		knod_vset32(&key, KNOD_BPF_KEY_VREG(i));
		knod_emit(priv, meta, v_mov_b32_e32, key, imm);
	}
}

/*
 * The end of an ordered program's prologue: in a pass after the first,
 * straight to where its parked lanes resume (knod_bpf_link_callees() points
 * the jump).  With no gate further in, the gate is here, in every pass.
 */
void knod_bpf_emit_order_entry(struct knod_bpf_priv *priv,
			       struct knod_prog *knod_prog,
			       struct knod_insn_meta *meta)
{
	struct amdgcn_param32 pass, zero;
	u32 skip, i, n;

	knod_sset32(&pass, KNOD_BLOB_PRO_PASS_SREG);
	knod_iset32(&zero, 0);
	if (knod_prog->gate_at) {
		knod_emit(priv, meta, s_cmp_lg_u32, pass, zero);
		skip = meta->amdgpu_insns;
		knod_emit(priv, meta, s_cbranch_scc0, 0);
		/* A lane held from before G goes back in the exec save it
		 * waited in, to come back in where that branch merges; the
		 * rest to the resume point.
		 */
		if (knod_prog->gate_early) {
			struct amdgcn_param32 rank, mask, want, got;

			knod_vset32(&rank, KNOD_BLOB_PRO_RANK_VREG);
			knod_vset32(&got, KNOD_AMDGPU_TMP_VREG0_LO);
			knod_vset32(&want, KNOD_AMDGPU_TMP_VREG0_HI);
			knod_iset32(&mask, KNOD_BPF_RANK_RESUME_MASK);
			knod_emit(priv, meta, v_and_b32_e32, got, mask, rank);
			knod_emit(priv, meta, s_mov_b64,
				  KNOD_AMDGPU_TMP_SREG0_LO,
				  AMDGCN_SREG_EXEC_LO);
			for (i = 0; i < knod_prog->n_gate_saves; i++) {
				if (!(knod_prog->gate_early & BIT(i)))
					continue;
				knod_iset32(&mask, (i + 1) <<
					    KNOD_BPF_RANK_RESUME_SHIFT);
				knod_emit(priv, meta, v_mov_b32_e32, want, mask);
				knod_emit(priv, meta, v_cmp_eq_u32, want, got);
				knod_emit(priv, meta, s_and_b64,
					  knod_prog->gate_saves[i],
					  AMDGCN_SREG_VCC_LO,
					  KNOD_AMDGPU_TMP_SREG0_LO);
				knod_emit(priv, meta, s_andn2_b64,
					  KNOD_AMDGPU_TMP_SREG0_LO,
					  KNOD_AMDGPU_TMP_SREG0_LO,
					  knod_prog->gate_saves[i]);
			}
			knod_emit(priv, meta, s_mov_b64, AMDGCN_SREG_EXEC_LO,
				  KNOD_AMDGPU_TMP_SREG0_LO);
		}
		/* The registers kept at the resume point back first. */
		knod_bpf_emit_snap(priv, knod_prog, meta, false);
		knod_prog->resume_from = meta;
		knod_prog->resume_insn = meta->amdgpu_insns;
		knod_emit(priv, meta, s_branch, 0);
		for (i = skip + 1, n = 0; i < meta->amdgpu_insns; i++)
			n += meta->amdgpu_insn[i].size;
		emit_s_cbranch_scc0(priv->isa_version,
				    &meta->amdgpu_insn[skip], n / 4);
		return;
	}
	/* Every lane about to write, so every one an earlier packet still
	 * waits ahead of parks and runs the whole program again in a later
	 * pass: the gate is here in every pass.
	 */
	knod_prog->resume_from = NULL;
	knod_prog->resume_at = NULL;
	knod_prog->n_gate_saves = 0;
	knod_bpf_emit_order_reset(priv, knod_prog, meta);
	knod_bpf_emit_gate(priv, knod_prog, meta);
}

/* What a store guarded by @j keeps its place at, @rx the value it stores:
 * @j jumps over the store, so the store happens where @j's test fails.
 */
static u8 knod_bpf_minmax_kind(const struct knod_insn_meta *j, int rx)
{
	bool x_first = j->insn.dst_reg == rx;

	switch (BPF_OP(j->insn.code)) {
	case BPF_JGT:
	case BPF_JGE:
		return x_first ? KNOD_MINMAX_UMIN : KNOD_MINMAX_UMAX;
	case BPF_JLT:
	case BPF_JLE:
		return x_first ? KNOD_MINMAX_UMAX : KNOD_MINMAX_UMIN;
	case BPF_JSGT:
	case BPF_JSGE:
		return x_first ? KNOD_MINMAX_SMIN : KNOD_MINMAX_SMAX;
	case BPF_JSLT:
	case BPF_JSLE:
		return x_first ? KNOD_MINMAX_SMAX : KNOD_MINMAX_SMIN;
	default:
		return KNOD_MINMAX_NONE;
	}
}

/* Whether @s's place in its map value is aligned to its size, as an atomic
 * has to be: an element's value starts where its map lays it out, and @s's
 * offset into it has to be known.
 */
static bool knod_bpf_value_aligned(const struct knod_insn_meta *s)
{
	const struct bpf_reg_state *reg = &s->dreg.reg;
	int size = bpf_size_to_bytes(BPF_SIZE(s->insn.code));
	const struct bpf_map *map = reg->map_ptr;
	u64 bias;

	if (!map || !tnum_is_const(reg->var_off))
		return false;
	bias = reg->var_off.value + s->insn.off;
	if (knod_bpf_map_type_hash(map->map_type))
		return !((knod_bpf_hash_value_off(map->key_size) + bias) &
			 (size - 1));
	if (map->map_type == BPF_MAP_TYPE_ARRAY ||
	    map->map_type == BPF_MAP_TYPE_PERCPU_ARRAY)
		return !(map->value_size & (size - 1)) && !(bias & (size - 1));
	return false;
}

/* Whether anything but @from's own fall through reaches BPF insn @to. */
static bool knod_bpf_jumped_to(struct knod_insn_meta **by_idx, int n, int to,
			       int from)
{
	int i, s, ns, succ[2];

	for (i = 0; i < n; i++) {
		if (!by_idx[i] || i == from)
			continue;
		ns = knod_bpf_succ(by_idx, n, i, succ);
		for (s = 0; s < ns; s++)
			if (succ[s] == to)
				return true;
	}
	return false;
}

/*
 * A map value kept at its least or most, `if (x > *p) *p = x;` as clang
 * writes it - the load, the jump over the store, the store - goes out as the
 * store's atomic max (min for <), the jump kept.  The value only moves one
 * way, so a lane that skips on a stale read skips rightly, and the atomic
 * lands the same in any order: the store needs no ordering, and on a percpu
 * value a queue's lanes no longer lose all but one of theirs.  Only where the
 * load's value goes nowhere else and nothing jumps into the three.
 */
int knod_bpf_plan_minmax(struct knod_prog *knod_prog)
{
	int n = knod_prog->n_insns, i, rx, rv, next;
	struct knod_insn_meta **by_idx, *s, *j, *l;
	struct knod_live *live = NULL;
	u8 kind;

	list_for_each_entry(s, &knod_prog->insns, l)
		s->minmax = KNOD_MINMAX_NONE;
	by_idx = knod_bpf_by_idx(knod_prog);
	if (!by_idx)
		return -ENOMEM;

	for (i = 2; i < n; i++) {
		s = by_idx[i];
		j = by_idx[i - 1];
		l = by_idx[i - 2];
		if (!s || !j || !l)
			continue;
		if (BPF_CLASS(s->insn.code) != BPF_STX ||
		    BPF_MODE(s->insn.code) != BPF_MEM ||
		    s->ptr.type != PTR_TO_MAP_VALUE || s->percpu_rmw_add ||
		    !knod_bpf_value_aligned(s))
			continue;
		/* A word compared as a word, a double word as one. */
		if (!((BPF_SIZE(s->insn.code) == BPF_W &&
		       BPF_CLASS(j->insn.code) == BPF_JMP32) ||
		      (BPF_SIZE(s->insn.code) == BPF_DW &&
		       BPF_CLASS(j->insn.code) == BPF_JMP)))
			continue;
		if (BPF_SRC(j->insn.code) != BPF_X || j->insn.off != 1)
			continue;
		if (BPF_CLASS(l->insn.code) != BPF_LDX ||
		    BPF_MODE(l->insn.code) != BPF_MEM ||
		    BPF_SIZE(l->insn.code) != BPF_SIZE(s->insn.code) ||
		    !knod_bpf_same_place(l, s))
			continue;
		rx = s->insn.src_reg;
		rv = l->insn.dst_reg;
		if (rv == rx || rv == s->insn.dst_reg ||
		    !((j->insn.dst_reg == rx && j->insn.src_reg == rv) ||
		      (j->insn.dst_reg == rv && j->insn.src_reg == rx)))
			continue;
		kind = knod_bpf_minmax_kind(j, rx);
		if (kind == KNOD_MINMAX_NONE)
			continue;
		if (knod_bpf_jumped_to(by_idx, n, i - 1, i - 2) ||
		    knod_bpf_jumped_to(by_idx, n, i, i - 1))
			continue;
		if (!live) {
			live = knod_bpf_liveness(knod_prog, by_idx);
			if (!live) {
				kvfree(by_idx);
				return -ENOMEM;
			}
		}
		for (next = i + 1; next < n && !by_idx[next]; next++)
			;
		if (next < n && (live[next].regs & BIT(rv)))
			continue;
		s->minmax = kind;
	}

	kvfree(live);
	kvfree(by_idx);
	return 0;
}

void knod_bpf_emit_minmax(struct knod_bpf_priv *priv,
			  struct knod_insn_meta *meta)
{
	struct amdgcn_param32 vdst, addr = bpf_reg64[meta->insn.dst_reg].lo,
			      data = bpf_reg64[meta->insn.src_reg].lo;
	bool dw = BPF_SIZE(meta->insn.code) == BPF_DW;
	short off = meta->insn.off;

	knod_vset32(&vdst, KNOD_AMDGPU_TMP_VREG0_LO);
	switch (meta->minmax) {
	case KNOD_MINMAX_UMIN:
		if (dw)
			knod_emit(priv, meta, global_atomic_umin_x2, vdst, addr,
				  data, off, 0);
		else
			knod_emit(priv, meta, global_atomic_umin, vdst, addr,
				  data, off, 0);
		break;
	case KNOD_MINMAX_UMAX:
		if (dw)
			knod_emit(priv, meta, global_atomic_umax_x2, vdst, addr,
				  data, off, 0);
		else
			knod_emit(priv, meta, global_atomic_umax, vdst, addr,
				  data, off, 0);
		break;
	case KNOD_MINMAX_SMIN:
		if (dw)
			knod_emit(priv, meta, global_atomic_smin_x2, vdst, addr,
				  data, off, 0);
		else
			knod_emit(priv, meta, global_atomic_smin, vdst, addr,
				  data, off, 0);
		break;
	case KNOD_MINMAX_SMAX:
		if (dw)
			knod_emit(priv, meta, global_atomic_smax_x2, vdst, addr,
				  data, off, 0);
		else
			knod_emit(priv, meta, global_atomic_smax, vdst, addr,
				  data, off, 0);
		break;
	}
}
