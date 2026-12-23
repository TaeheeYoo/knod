// SPDX-License-Identifier: GPL-2.0-or-later
/* Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 */

/*
 * debugfs views of a program's code, control flow and statistics.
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

static inline int bpf_debugfs_insn(struct knod_insn_meta *meta,
				   struct seq_file *m, int insn_idx)
{
	struct amdgcn_insn *insn = &meta->amdgpu_insn[insn_idx];

	debugfs_insn(insn, m);

	return insn->size;
}

/* Wide enough for the offset and the dwords of the longest instruction, so the
 * tags line up in a column of their own.
 */
#define KNOD_BPF_TAG_COLUMN		40

/* The dwords a meta holds, eight to a line.
 * @col carries the position within the line across metas so the run reads as
 * one block.  Returns how many bytes went out, which is what the offsets the
 * rest of the dump prints are counted in.
 */
static int bpf_debugfs_dwords(struct knod_insn_meta *meta, struct seq_file *m,
			      int *col)
{
	const u32 *dw;
	int n = 0, i, j;

	for (i = 0; i < (int)meta->amdgpu_insns; i++) {
		dw = (const u32 *)&meta->amdgpu_insn[i];
		for (j = 0; j < (int)(meta->amdgpu_insn[i].size / 4); j++) {
			seq_printf(m, "%08x%c", dw[j],
				   ++(*col) % 8 ? ' ' : '\n');
			*col %= 8;
			n++;
		}
	}

	return n * 4;
}

/*
 * Print one GPU instruction at @offset, then drop the trailing newline and
 * append @tag as a right-hand comment aligned to a fixed column (tabs expand
 * to 8) so the origin lines up.  Returns the instruction size in dwords.
 */
static int bpf_debugfs_insn_tagged(struct knod_insn_meta *meta,
				   struct seq_file *m, int j,
				   int offset, const char *tag)
{
	size_t col, p, line_start = m->count;
	int sz;

	seq_printf(m, "%d:\t", offset);
	sz = bpf_debugfs_insn(meta, m, j);
	if (seq_has_overflowed(m))
		return sz;

	if (m->count > line_start && m->buf[m->count - 1] == '\n')
		m->count--;
	col = 0;
	for (p = line_start; p < m->count; p++)
		col = m->buf[p] == '\t' ? (col + 8) & ~(size_t)7 : col + 1;
	while (col < KNOD_BPF_TAG_COLUMN) {
		seq_putc(m, ' ');
		col++;
	}
	seq_printf(m, " ; %s\n", tag);

	return sz;
}

/*
 * Print the instructions a second time, re-sorted into BPF source order so the
 * dump reads like the program.  The offsets are the real (reordered) GPU
 * offsets, so they appear out of sequence - that shows where the reorder
 * placed each block.  Synthetic jumps have no BPF source insn and are last.
 */
static void bpf_insn_show_bpf_order(struct knod_bpf_priv *priv,
				    struct seq_file *m)
{
	struct knod_insn_meta *meta;
	int idx, max_idx = -1, off2, i;
	bool synth_hdr = false;
	char tag[24];

	seq_puts(m, "===[INSTRUCTIONS (bpf order)]===\n");
	seq_puts(m, "# format annotated\n");

	list_for_each_entry(meta, &priv->knod_prog->insns, l)
		if (meta->bpf_insn_idx > max_idx)
			max_idx = meta->bpf_insn_idx;

	for (idx = 0; idx <= max_idx; idx++) {
		list_for_each_entry(meta, &priv->knod_prog->insns, l) {
			if (meta->bpf_insn_idx != idx || !meta->amdgpu_insns)
				continue;
			scnprintf(tag, sizeof(tag), "bpf#%d", idx);
			off2 = meta->amdgpu_insn_idx;
			for (i = 0; i < meta->amdgpu_insns; i++)
				off2 += bpf_debugfs_insn_tagged(meta, m,
								i, off2, tag);
		}
	}

	list_for_each_entry(meta, &priv->knod_prog->insns, l) {
		if (meta->bpf_insn_idx >= 0 || !meta->amdgpu_insns)
			continue;
		if (!synth_hdr) {
			seq_puts(m, "  [synthetic jumps]\n");
			synth_hdr = true;
		}
		scnprintf(tag, sizeof(tag), "synth JA->#%d",
			  meta->jmp_dst ? meta->jmp_dst->bpf_insn_idx : -1);
		off2 = meta->amdgpu_insn_idx;
		for (i = 0; i < meta->amdgpu_insns; i++)
			off2 += bpf_debugfs_insn_tagged(meta, m,
							i, off2, tag);
	}
}

static int bpf_insn_show(struct seq_file *m, void *v)
{
	struct knod_bpf_priv *priv = (struct knod_bpf_priv *)m->private;
	struct knod_insn_meta *meta;
	struct knod_prog *kp;
	int i, insn_idx = 0;
	bool have_prog;
	int col = 0;

	if (!priv)
		return 0;

	knod_seq_dump_header(m, priv->knod, "BPF kernel", "annotated", 0, 0, 64);
	/* Which of the two builds this is.  Otherwise the only way to tell a
	 * dump apart is to recognise a routine in it, and the pieces the two
	 * engines share are byte for byte the same.
	 */
	seq_printf(m, "# jit_engine %d\n", knod_bpf_jit_engine);

	/*
	 * Show the kernel the GPU actually executes: the XDP prog when one is
	 * attached, otherwise the retained pass-through kernel.
	 */
	have_prog = READ_ONCE(priv->prog);
	if (!have_prog) {
		seq_puts(m, "no XDP prog attached -- the engine's receive kernel runs\n");
		return 0;
	}
	kp = priv->knod_prog;
	if (!kp->ordered)
		seq_puts(m, "# ordered no\n");
	else if (!kp->gate_at)
		seq_printf(m, "# ordered from the start: %s at bpf#%d (read bpf#%d, gate bpf#%d, nearest resume bpf#%d keeping registers %#x stack %#llx)\n",
			   kp->order_why ?: "?", kp->order_why_at,
			   kp->order_why_g, kp->order_why_p,
			   kp->order_why_r, kp->order_why_regs,
			   kp->order_why_stack);
	else
		seq_printf(m, "# ordered at bpf#%d, reads at bpf#%d, resumes at bpf#%d, %u branches held (%u resume where they merge), keeping registers %#x stack %#llx\n",
			   kp->gate_at->bpf_insn_idx,
			   kp->gate_reach->bpf_insn_idx,
			   kp->resume_at->bpf_insn_idx, kp->n_gate_saves,
			   hweight16(kp->gate_early),
			   kp->gate_snap, kp->gate_snap_stack);
	if (kp->ordered && kp->gate_at && kp->order_nkeys)
		seq_printf(m, "# ordered by the keys: %u looked up from bpf#%d, %u read at the gate, %u of those into a lookup's\n",
			   kp->order_nsites, kp->gate_reach->bpf_insn_idx,
			   kp->order_nfills,
			   hweight8(kp->order_fill_if_none));
	else if (kp->ordered && kp->gate_at)
		seq_printf(m, "# ordered whole, by no key: %s at bpf#%d\n",
			   kp->order_whole_why ?: "?", kp->order_whole_why_at);

	/* The prologue goes out as dwords: no line of it belongs to a BPF
	 * instruction.
	 */
	seq_puts(m, "===[PROLOGUE]===\n");
	seq_puts(m, "# format block\n");
	seq_printf(m, "# base %d\n", insn_idx);
	list_for_each_entry(meta, &kp->pre_insns, l)
		insn_idx += bpf_debugfs_dwords(meta, m, &col);
	if (col)
		seq_putc(m, '\n');

	/* Emission (RPO) order - the actual GPU layout.  Each line is tagged
	 * with its origin BPF insn since the reorder makes this differ from the
	 * BPF byte order; synthetic jumps inserted by the reorder have none.
	 */
	seq_puts(m, "===[INSTRUCTIONS]===\n");
	seq_puts(m, "# format annotated\n");
	list_for_each_entry(meta, &kp->insns, l) {
		char tag[32];

		if (meta->bpf_insn_idx < 0)
			scnprintf(tag, sizeof(tag), "synth JA->#%d",
				  meta->jmp_dst ?
				  meta->jmp_dst->bpf_insn_idx : -1);
		else if (meta->frame)
			/* A called function's copy: its own number, and
			 * which call deep.
			 */
			scnprintf(tag, sizeof(tag), "bpf#%d=%d@%u",
				  meta->bpf_insn_idx, meta->orig_idx,
				  meta->frame);
		else
			scnprintf(tag, sizeof(tag), "bpf#%d",
				  meta->bpf_insn_idx);

		for (i = 0; i < (int)meta->amdgpu_insns; i++)
			insn_idx += bpf_debugfs_insn_tagged(meta, m, i,
							    insn_idx, tag);
	}

	/* Dwords, for the same reason as the prologue. */
	seq_puts(m, "===[EPILOG]===\n");
	seq_puts(m, "# format block\n");
	seq_printf(m, "# base %d\n", insn_idx);
	col = 0;
	list_for_each_entry(meta, &kp->post_insns, l)
		insn_idx += bpf_debugfs_dwords(meta, m, &col);
	if (col)
		seq_putc(m, '\n');

	if (have_prog)
		bpf_insn_show_bpf_order(priv, m);

	return 0;
}

static int bpf_insn_open(struct inode *inode, struct file *file)
{
	return single_open(file, bpf_insn_show, inode->i_private);
}

static const struct file_operations bpf_insn_fops = {
	.owner   = THIS_MODULE,
	.open    = bpf_insn_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static const char *knod_branch_type_str(enum knod_branch_type type)
{
	switch (type) {
	case KNOD_BR_NONE:		return "NONE";
	case KNOD_BR_DIRECT_EXIT:	return "DIRECT_EXIT";
	case KNOD_BR_FORWARD_SKIP:	return "FORWARD_SKIP";
	case KNOD_BR_FORWARD_GOTO:	return "FORWARD_GOTO";
	default:			return "UNKNOWN";
	}
}

static int bpf_cfg_show(struct seq_file *m, void *v)
{
	struct knod_bpf_priv *priv = (struct knod_bpf_priv *)m->private;
	struct knod_insn_meta *meta;

	if (!priv || !priv->knod_prog)
		return 0;

	seq_puts(m, "===[THREAD FRONTIERS]===\n");
	seq_printf(m, "exec_save_pairs_used: %u\n",
		   priv->knod_prog->exec_save_pairs_used);
	seq_printf(m, "done_mask: s[%d:%d]\n",
		   priv->knod_prog->done_mask_sreg,
		   priv->knod_prog->done_mask_sreg + 1);
	seq_printf(m, "initial_exec: s[%d:%d]\n",
		   priv->knod_prog->initial_exec_sreg,
		   priv->knod_prog->initial_exec_sreg + 1);
	seq_puts(m, "\n");

	seq_printf(m, "%-6s %-8s %-14s %-10s %-10s %-8s\n",
		   "bpf#", "opcode", "branch_type", "exec_save", "merge_pt",
		   "is_merge");

	list_for_each_entry(meta, &priv->knod_prog->insns, l) {
		bool is_jmp = is_mbpf_jmp(meta);

		if (!is_jmp && !meta->is_merge_point)
			continue;

		seq_printf(m, "%-6d 0x%02x     ",
			   meta->bpf_insn_idx, meta->insn.code);

		if (meta->branch_type != KNOD_BR_NONE) {
			seq_printf(m, "%-14s s[%d:%d]    ",
				   knod_branch_type_str(meta->branch_type),
				   meta->exec_save_sreg,
				   meta->exec_save_sreg + 1);
			if (meta->merge_point)
				seq_printf(m, "%-10d ",
					   meta->merge_point->bpf_insn_idx);
			else
				seq_printf(m, "%-10s ", "-");
		} else if (is_jmp) {
			seq_printf(m, "%-14s %-10s %-10s ",
				   knod_branch_type_str(KNOD_BR_NONE),
				   "-", "-");
		} else {
			seq_printf(m, "%-14s %-10s %-10s ",
				   "", "", "");
		}

		if (meta->is_merge_point) {
			struct knod_insn_meta *br;

			seq_puts(m, "YES      restore:");
			list_for_each_entry(br, &priv->knod_prog->insns, l) {
				if ((br->branch_type == KNOD_BR_FORWARD_SKIP ||
				     br->branch_type == KNOD_BR_FORWARD_GOTO) &&
				    br->merge_point == meta)
					seq_printf(m, " s[%d:%d](from bpf#%d)",
						   br->exec_save_sreg,
						   br->exec_save_sreg + 1,
						   br->bpf_insn_idx);
			}
			seq_puts(m, "\n");
		} else {
			seq_puts(m, "\n");
		}
	}

	/* Basic-block CFG from the reorder analysis (origin BPF order). */
	if (priv->knod_prog->bbs) {
		struct knod_bb *bbs = priv->knod_prog->bbs;
		int nb = priv->knod_prog->n_bbs;
		int k, s;

		seq_printf(m, "\n[BASIC BLOCKS]  %d blocks, %d back-edge(s) -> %s\n",
			   nb, priv->knod_prog->n_back,
			   priv->knod_prog->n_back ? "HAS LOOP" : "DAG");

		for (k = 0; k < nb; k++) {
			struct knod_bb *bb = &bbs[k];

			seq_printf(m, "BB%-3d bpf#%d..#%d  rpo=%d  idom=#%d  succ={",
				   k, bb->leader->bpf_insn_idx,
				   bb->last->bpf_insn_idx, bb->rpo,
				   bb->idom ?
				   bb->idom->leader->bpf_insn_idx : -1);
			for (s = 0; s < bb->n_succ; s++)
				seq_printf(m, "%s#%d", s ? "," : "",
					   bb->succ[s]->leader->bpf_insn_idx);
			seq_printf(m, "}%s\n",
				   bb->loop_header ? "  LOOP_HDR" : "");
		}
	}

	return 0;
}

DEFINE_SHOW_ATTRIBUTE(bpf_cfg);

static int knod_stats_show(struct seq_file *s, void *unused)
{
	struct knod_bpf_priv *priv = s->private;
	u32 gfx = priv->knod->gfx_target_version;

	/* What the numbers below were taken on.  A dump that does not say is a
	 * dump that gets compared against the wrong one later.
	 */
	seq_puts(s, "--- geometry ---\n");
	seq_printf(s, "channels:            %d\n", priv->nr_works);
	seq_printf(s, "workgroup_size:      %u\n", priv->wg_size);
	seq_printf(s, "lds_per_wg:          %u\n", priv->knod->lds_size);
	seq_printf(s, "stack_bytes:         %d per lane\n",
		   priv->knod_prog ? priv->knod_prog->max_stack_off : 0);
	seq_printf(s, "lds_alloc:           %u\n", priv->lds_bytes);
	seq_printf(s, "stack_mem:           %s\n",
		   priv->prog_stack_scratch ? "scratch (too deep for lds)" :
		   "lds");
	seq_printf(s, "mcpu:                gfx%u%u%u\n",
		   gfx / 10000, (gfx / 100) % 100, gfx % 100);

	/* The shader and the rings: the engine's own file, knod/gda. */
	seq_puts(s, "\n--- maps ---\n");
	seq_printf(s, "map_gc_checks:       %llu\n", priv->map_gc_checks);
	seq_printf(s, "map_gc_elements:     %llu\n", priv->map_gc_elements);
	seq_printf(s, "map_gc_maps:         %llu\n", priv->map_gc_maps);
	seq_printf(s, "host_map_generation: %llu\n",
		   priv->host_map_generation);
	seq_printf(s, "map_visibility_before: %llu\n",
		   priv->map_visibility_before);
	seq_printf(s, "map_visibility_after: %llu\n",
		   priv->map_visibility_after);
	seq_printf(s, "map_visibility_failures: %llu\n",
		   priv->map_visibility_failures);
	seq_printf(s, "map_visibility_fault: %s\n",
		   priv->map_visibility_fault ? "yes" : "no");
	seq_printf(s, "map_visibility_before_avg_ns: %llu\n",
		   priv->map_visibility_before ?
		   priv->map_visibility_before_ns /
		   priv->map_visibility_before : 0);
	seq_printf(s, "map_visibility_after_avg_ns: %llu\n",
		   priv->map_visibility_after ?
		   priv->map_visibility_after_ns /
		   priv->map_visibility_after : 0);

	return 0;
}

DEFINE_SHOW_ATTRIBUTE(knod_stats);

int knod_debugfs_init(struct knod_bpf_priv *priv)
{
	struct dentry *dir = priv->knod->debug_dir;
	struct dentry *bpf_dir;

	if (!dir)
		return -ENOENT;

	bpf_dir = debugfs_create_dir("bpf", dir);
	if (IS_ERR(bpf_dir))
		return PTR_ERR(bpf_dir);

	priv->debug_dir = bpf_dir;

	debugfs_create_file("insn", 0644,
			    bpf_dir, priv, &bpf_insn_fops);
	debugfs_create_file("cfg", 0444, bpf_dir, priv,
			    &bpf_cfg_fops);
	debugfs_create_file("stats", 0444, bpf_dir, priv,
			    &knod_stats_fops);
	debugfs_create_u32("map_snap_ms", 0644, bpf_dir, &priv->map_snap_ms);
	debugfs_create_x32("map_snap_flags", 0644, bpf_dir,
			   &priv->map_snap_flags);
	return 0;
}

void knod_debugfs_cleanup(struct knod_bpf_priv *priv)
{
	if (!priv->debug_dir)
		return;

	debugfs_remove_recursive(priv->debug_dir);
	priv->debug_dir = NULL;
}
