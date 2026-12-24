/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 */

/*
 * What the knod BPF offload's files share: the register map the JIT
 * and the blob agree on, the analysis's types, and each file's entry points
 * the others call.
 */
#ifndef __KNOD_BPF_INTERNAL_H__
#define __KNOD_BPF_INTERNAL_H__

#include "knod_bpf.h"

/* The engine and the helper routines walk these structures, built outside
 * the kernel with only the numbers knod_blob.h publishes to walk them with.
 * Nothing warns when a field moves, so say here what those numbers are
 * supposed to be.
 */
static_assert(offsetof(struct knod_bpf_param, page_shift) ==
	      KNOD_BLOB_PARAM_PAGE_SHIFT);
static_assert(offsetof(struct knod_bpf_param, ktime_ns) ==
	      KNOD_BLOB_PARAM_KTIME_NS);
static_assert(offsetof(struct knod_bpf_param, queues) ==
	      KNOD_BLOB_PARAM_QUEUES);
static_assert(offsetof(struct knod_bpf_param, sub) ==
	      KNOD_BLOB_PARAM_SUB);
static_assert(sizeof(struct knod_bpf_queue_desc) == KNOD_BLOB_QUEUE_SIZE);
static_assert(offsetof(struct knod_bpf_queue_desc, rx_bounds) ==
	      KNOD_BLOB_QUEUE_RX_BOUNDS);
static_assert(sizeof(struct knod_bpf_subparam_obj) ==
	      KNOD_BLOB_SUB_SIZE);

/*+--------+------------+---------+---------+-----------+-----------+-----------+
 *| v0-v63 | v64-v85    | v86-v96 | v97-v99 | v100-v103 | v104-v139 | v140-v155 |
 *+--------+------------+---------+---------+-----------+-----------+-----------+
 *| CALLS  | BPF r0-r10 |   PRO   |   LDS   | GDA, RANK |    TMP    |   SNAP    |
 *+--------+------------+---------+---------+-----------+-----------+-----------+
 * Below KNOD_BLOB_JIT_VREG (v64) is what a blob routine may destroy, so
 * nothing lives across a BPF instruction there: a call's arguments go there,
 * and the engine leaves the lane's index in v40 for the prologue.  From it up
 * is what lasts: the BPF registers, what the engine leaves the program (PRO:
 * the packet's offset, index, context, bounds, page and page index), the LDS
 * stack's window and base, the engine's state and an ordered program's ranks,
 * the JIT's temporaries, and what an ordered program keeps at its resume
 * point.
 */

/* BPF r0-r10, a pair each, lo then hi: rN is v[KNOD_BPF_VREG(N):+1]. */
#define KNOD_BPF_VREG_BASE		KNOD_BLOB_JIT_VREG
#define KNOD_BPF_VREG(r)		(KNOD_BPF_VREG_BASE + 2 * (r))
#define KNOD_BPF_VREG_END		KNOD_BPF_VREG(MAX_BPF_REG)

/* The JIT's temporaries, past the engine's state: no call reaches them. */
#define KNOD_AMDGPU_TMP_VREG_BASE	104
#define KNOD_AMDGPU_TMP_VREG0_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 0)
#define KNOD_AMDGPU_TMP_VREG0_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 1)
#define KNOD_AMDGPU_TMP_VREG1_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 2)
#define KNOD_AMDGPU_TMP_VREG1_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 3)
#define KNOD_AMDGPU_TMP_VREG2_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 4)
#define KNOD_AMDGPU_TMP_VREG2_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 5)
#define KNOD_AMDGPU_TMP_VREG3_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 6)
#define KNOD_AMDGPU_TMP_VREG3_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 7)
#define KNOD_AMDGPU_TMP_VREG4_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 8)
#define KNOD_AMDGPU_TMP_VREG4_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 9)
#define KNOD_AMDGPU_TMP_VREG5_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 10)
#define KNOD_AMDGPU_TMP_VREG5_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 11)
#define KNOD_AMDGPU_TMP_VREG6_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 12)
#define KNOD_AMDGPU_TMP_VREG6_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 13)
#define KNOD_AMDGPU_TMP_VREG7_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 14)
#define KNOD_AMDGPU_TMP_VREG7_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 15)
#define KNOD_AMDGPU_TMP_VREG8_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 16)
#define KNOD_AMDGPU_TMP_VREG8_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 17)
#define KNOD_AMDGPU_TMP_VREG9_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 18)
#define KNOD_AMDGPU_TMP_VREG9_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 19)
#define KNOD_AMDGPU_TMP_VREG10_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 20)
#define KNOD_AMDGPU_TMP_VREG10_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 21)
#define KNOD_AMDGPU_TMP_VREG11_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 22)
#define KNOD_AMDGPU_TMP_VREG11_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 23)
#define KNOD_AMDGPU_TMP_VREG12_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 24)
#define KNOD_AMDGPU_TMP_VREG12_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 25)
#define KNOD_AMDGPU_TMP_VREG13_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 26)
#define KNOD_AMDGPU_TMP_VREG13_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 27)
#define KNOD_AMDGPU_TMP_VREG14_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 28)
#define KNOD_AMDGPU_TMP_VREG14_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 29)
#define KNOD_AMDGPU_TMP_VREG15_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 30)
#define KNOD_AMDGPU_TMP_VREG15_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 31)
#define KNOD_AMDGPU_TMP_VREG16_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 32)
#define KNOD_AMDGPU_TMP_VREG16_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 33)
#define KNOD_AMDGPU_TMP_VREG17_LO	(KNOD_AMDGPU_TMP_VREG_BASE + 34)
#define KNOD_AMDGPU_TMP_VREG17_HI	(KNOD_AMDGPU_TMP_VREG_BASE + 35)
#define KNOD_AMDGPU_TMP_VREG_MAX	KNOD_AMDGPU_TMP_VREG17_HI
static_assert(KNOD_BPF_VREG(BPF_REG_FP) == KNOD_BLOB_BPF_VREG(BPF_REG_FP));
static_assert(KNOD_AMDGPU_TMP_VREG_BASE >=
	      KNOD_BLOB_PRO_GDA_VREG + KNOD_BLOB_PRO_GDA_VREGS);
/* What the engine leaves the program. */
#define KNOD_AMDGPU_OFF_VREG		KNOD_BLOB_PRO_OFF_VREG
#define KNOD_AMDGPU_CTX_VREG_LO		KNOD_BLOB_PRO_CTX_VREG
#define KNOD_AMDGPU_CTX_VREG_HI		(KNOD_BLOB_PRO_CTX_VREG + 1)
#define KNOD_AMDGPU_IDX_VREG		KNOD_BLOB_PRO_IDX_VREG
#define KNOD_AMDGPU_PAGE_IDX_VREG	KNOD_BLOB_PRO_PAGE_IDX_VREG
#define KNOD_AMDGPU_DATA_VREG_LO	KNOD_BLOB_PRO_DATA_VREG
#define KNOD_AMDGPU_DATA_VREG_HI	(KNOD_BLOB_PRO_DATA_VREG + 1)
#define KNOD_AMDGPU_DATA_END_VREG_LO	KNOD_BLOB_PRO_DATA_END_VREG
#define KNOD_AMDGPU_DATA_END_VREG_HI	(KNOD_BLOB_PRO_DATA_END_VREG + 1)
#define KNOD_AMDGPU_PAGE_BASE_VREG_LO	KNOD_BLOB_PRO_PAGE_BASE_VREG
#define KNOD_AMDGPU_PAGE_BASE_VREG_HI	(KNOD_BLOB_PRO_PAGE_BASE_VREG + 1)
static_assert(KNOD_BPF_VREG_END <= KNOD_BLOB_PRO_OFF_VREG);
/* The pair the load and store helpers work a stack slot through.  The
 * emitters name these three past the end of the file; knod_bpf_lds_vreg()
 * puts them where they live.
 */
#define KNOD_AMDGPU_STACK_WIN_VREG0	128
#define KNOD_AMDGPU_STACK_WIN_VREG1	129
/* The lane's byte offset into the LDS stack, lane * 4, computed once. */
#define KNOD_AMDGPU_LDS_BASE_VREG	130

/* Where the three LDS temporaries actually live: the first registers past
 * the engine's.
 */
#define KNOD_AMDGPU_RDNA_LDS_VREG0	97

/* What the wave declares, read off the register map rather than written down:
 * up to the end of the temporaries and the registers an ordered program keeps
 * for a parked lane, the top of the map, in Wave64's allocation unit of four.
 */
#define KNOD_BPF_VGPR_COUNT		ALIGN(KNOD_AMDGPU_TMP_VREG_MAX + 1 + \
					      2 * KNOD_GATE_SNAP_REGS, 4)
/* An ordered program's keys for the gate, down from the top of where it keeps
 * registers for a parked lane, which they share.
 */
#define KNOD_BPF_KEY_VREG(i)		(KNOD_AMDGPU_TMP_VREG_MAX + \
					 2 * KNOD_GATE_SNAP_REGS - (i))
static_assert(KNOD_BLOB_PRO_PAGE_IDX_VREG < KNOD_AMDGPU_RDNA_LDS_VREG0);
static_assert(KNOD_BLOB_PRO_PAGE_BASE_VREG + 1 < KNOD_AMDGPU_RDNA_LDS_VREG0);
/* A call's arguments: the descriptor, the key and the value. */
static_assert(2 + KNOD_BLOB_KEY_CHUNKS_MAX + KNOD_BLOB_VALUE_CHUNKS_MAX <=
	      KNOD_BLOB_JIT_VREG);
static_assert(KNOD_AMDGPU_RDNA_LDS_VREG0 + 2 < KNOD_BLOB_PRO_GDA_VREG);
static_assert(KNOD_BPF_VGPR_COUNT <= 256);
/* What the engine's descriptor declares for every kernel it runs. */
static_assert(KNOD_BPF_VGPR_COUNT == KNOD_GDA_VGPR_COUNT);

static inline unsigned int knod_bpf_lds_vreg(const struct knod_bpf_priv *priv,
					     unsigned int reg)
{
	return KNOD_AMDGPU_RDNA_LDS_VREG0 + reg -
		KNOD_AMDGPU_STACK_WIN_VREG0;
}

/* One VGPR holds four bytes of packet, so what the cache can hold is decided
 * by how many VGPRs sit between its base and the stack.
 */

#define KNOD_BPF_PROG_BUF_SIZE		32768

#define MAX_MAP_KEY_SIZE		56

/*
 * The SGPR map, one layout for every generation so a dump reads the same
 * whichever GPU produced it and a prebuilt routine needs no shim to name a
 * register.
 *
 *+-------+-------+-------+-------+-------+-----+-----+
 *| s0-s3 | s4-s5 | s6-s7 | s8-s9 |s10-s11| s12 | s13 |
 *+-------+-------+-------+-------+-------+-----+-----+
 *|  PSB  | DISP  | QUEUE | KARG  |DISP_ID| WGX | WGY |
 *+-------+-------+-------+-------+-------+-----+-----+
 * The hardware loads these from the dispatch packet before the wave starts,
 * so nothing may be assigned there.  WGY doubles as the queue id.
 *
 *+---------+---------+---------+---------+---------+---------+---------+
 *| s14-s25 | s30-s31 | s32-s33 | s34-s35 | s36-s37 | s38-s95 | s96-s97 |
 *+---------+---------+---------+---------+---------+---------+---------+
 *| TMP 0-5 | CALL RA |  STACK  |DONE MASK|  PARAM  |EXEC SAVE|INIT EXEC|
 *+---------+---------+---------+---------+---------+---------+---------+
 * then s98-s99, where the program returns to; s100-s103, the engine's; and
 * s104, an ordered program's pass.  Implicit: VCC = s[106:107], EXEC =
 * s[126:127].
 *
 * TMP holds nothing across a BPF instruction, so a call into a blob routine,
 * which may destroy everything below s34, loses nothing there; s13 is set to
 * the queue again before one.  From s34 up a routine keeps: DONE MASK and
 * INIT EXEC hold theirs across the whole program, and EXEC SAVE across
 * whichever BPF-level scope was given the pair.  s32 is the stack a call
 * gets, which the engine set.
 */
#define KNOD_AMDGPU_WORKGROUP_ID_Y_SREG	13 /* s13 workgroup_id_y = queue_id */
#define KNOD_AMDGPU_TMP_SREG0_LO	14
#define KNOD_AMDGPU_TMP_SREG0_HI	15
#define KNOD_AMDGPU_TMP_SREG1_LO	16
#define KNOD_AMDGPU_TMP_SREG1_HI	17
#define KNOD_AMDGPU_TMP_SREG2_LO	18
#define KNOD_AMDGPU_TMP_SREG2_HI	19
#define KNOD_AMDGPU_TMP_SREG3_LO	20
#define KNOD_AMDGPU_TMP_SREG3_HI	21
#define KNOD_AMDGPU_TMP_SREG4_LO	22
#define KNOD_AMDGPU_TMP_SREG4_HI	23
#define KNOD_AMDGPU_TMP_SREG5_LO	24
#define KNOD_AMDGPU_TMP_SREG5_HI	25
#define KNOD_AMDGPU_PARAM_SREG_LO	KNOD_BLOB_PRO_PARAM_SREG
#define KNOD_AMDGPU_PARAM_SREG_HI	(KNOD_BLOB_PRO_PARAM_SREG + 1)

/* Thread frontiers: the SGPRs the lanes out of EXEC are kept in.
 * done_mask tracks lanes that have reached BPF_EXIT.
 * exec_save pairs store EXEC at branch points for restore at merge points.
 *
 * GFX10 and GFX11 use the same indices so dumps and prebuilt routines share
 * one register contract.
 */
/* Common RDNA SGPR special register indices. */
#define AMDGCN_SREG_VCC_LO		106
#define AMDGCN_SREG_EXEC_LO		126
#define AMDGCN_SREG_INTEGER_0		128

#define KNOD_AMDGPU_DONE_MASK_SREG	KNOD_BLOB_DONE_MASK_SREG
#define KNOD_AMDGPU_EXEC_SAVE_SREG_BASE	(KNOD_AMDGPU_PARAM_SREG_HI + 1)
#define KNOD_AMDGPU_EXEC_SAVE_SREG_MAX	95
#define KNOD_AMDGPU_INITIAL_EXEC_SREG	KNOD_BLOB_INITIAL_EXEC_SREG
static_assert(KNOD_AMDGPU_DONE_MASK_SREG + 2 == KNOD_AMDGPU_PARAM_SREG_LO);
static_assert(KNOD_AMDGPU_EXEC_SAVE_SREG_MAX + 1 ==
	      KNOD_AMDGPU_INITIAL_EXEC_SREG);
static_assert(KNOD_AMDGPU_INITIAL_EXEC_SREG + 2 <= KNOD_BLOB_PRO_RET_SREG);
#define KNOD_AMDGPU_MAX_EXEC_SAVE_PAIRS					\
	((KNOD_AMDGPU_EXEC_SAVE_SREG_MAX -				\
	  KNOD_AMDGPU_EXEC_SAVE_SREG_BASE + 1) / 2)

static inline void knod_bpf_gpu_mem_fence(struct knod_bpf_priv *priv)
{
	if (!priv)
		return;

	/* drain the WC store buffer before the GPU reads the map */
	wmb();
}

#include "knod_persistent.h"

/*
 * Per-loop map maintenance, run from the engine's worker (outside any
 * rcu_read_lock_bh, since knod_free_mem() may sleep).  All bound_maps access
 * is serialized under knodev->lock -- the same lock map_alloc/map_free use:
 * GC live HASH maps, then reap maps that detach moved onto dead_maps.  The
 * caller holds the engine's op lock with the queues parked.
 */
#define KNOD_BPF_MAPS_TICK_INTERVAL (10 * HZ)

/* A set of registers and of the stack's 8-byte slots. */
struct knod_live {
	u16 regs;
	u64 stack;
};

/*
 * --- Branches: thread frontiers ---
 *
 * A wave's lanes share one PC, so a branch cannot send them different ways.
 * The JIT runs a program as thread frontiers do (Diamos et al., "SIMD
 * Re-Convergence At Thread Frontiers", MICRO 2011): the blocks are laid out
 * in an order where every edge goes forward, every lane passes every block
 * in that order under EXEC, a branch takes the lanes that jump out of EXEC,
 * and the block they jump to puts them back.  The CFG is not rewritten into
 * structured regions, as LLVM's StructurizeCFG would, and no stack of
 * reconvergence points is kept: the layout's order is the priority.  Where
 * EXEC is left empty, the code goes on to the next place a lane can come
 * back in - a merge point, or an ordered program's gate or resume point -
 * whether a lane waits for it or not; the paper goes to the first block one
 * does, which takes knowing at run time which pairs hold lanes.  A
 * *backward* jump has no such lowering
 * unless it is a loop (a real GPU branch and EXEC convergence, not yet
 * implemented).
 *
 * LLVM tail-sharing and block placement routinely emit jumps that are
 * backward in BPF byte order but are NOT loops - e.g. a UDP bounds check that
 * jumps back to a shared XDP_PASS tail.  Classifying those as exits by their
 * negative offset, as the JIT once did, silently miscompiles them: the
 * jumping lanes exit carrying whatever R0 happened to hold instead of
 * flowing to the real target.
 *
 * So the order is found from the control flow, not the byte order:
 *   1. partition the instruction stream into basic blocks,
 *   2. build the control-flow graph (successor edges),
 *   3. DFS for a reverse-postorder (RPO) and detect back-edges,
 *   4. no back-edges (a DAG)  -> reorder blocks into RPO so every edge points
 *      forward, then classify by linear position,
 *   5. a real loop is present -> bail (-EOPNOTSUPP) until loop emission lands.
 *
 * Loop emission (step 5) is not implemented yet, so programs containing a
 * loop are rejected with -EOPNOTSUPP.
 */
struct knod_bb {
	struct knod_insn_meta *leader;	/* first instruction of the block */
	struct knod_insn_meta *last;	/* last instruction of the block */
	/* successors: [0] not-taken, [1] taken */
	struct knod_bb *succ[2];
	int n_succ;
	/* reverse-postorder rank, -1 if unreachable */
	int rpo;
	/* DFS color: 0 white, 1 gray, 2 black */
	int dfs;
	bool loop_header;		/* target of a back-edge */
	/* scratch: member of the loop being walked */
	bool in_loop;
	/* immediate dominator (self for entry) */
	struct knod_bb *idom;
};

extern unsigned int knod_bpf_jit_engine;
extern struct amdgcn_param64 r64[20], sr64[6], p64[4], bpf_reg64[MAX_BPF_REG];
extern struct amdgcn_param32 r32[36];
extern struct amdgcn_param32 stack[1];

/* knod_bpf_main.c */
struct knod_insn_meta *knod_bpf_pad_shader(struct knod_bpf_priv *priv,
					   struct knod_insn_meta *meta,
					   struct list_head *insns);
u32 knod_meta_bytes(const struct knod_insn_meta *meta);

/* knod_bpf_map.c */
void knod_bpf_map_log(struct knod_bpf_map *knod_map, const char *what);
void knod_bpf_map_setup(struct bpf_prog *prog);
void knod_bpf_map_free(struct knod_dev *knodev,
		       struct bpf_offloaded_map *offmap);
void knod_bpf_tick(void *ctx);
int knod_bpf_map_alloc(struct knod_dev *knodev,
		       struct bpf_offloaded_map *offmap);

/* knod_bpf_verifier.c */
bool knod_bpf_same_place(const struct knod_insn_meta *load,
			 const struct knod_insn_meta *store);
int knod_bpf_verify_insn(struct bpf_verifier_env *env,
			 int insn_idx, int prev_insn);
int knod_bpf_finalize(struct bpf_verifier_env *env);
void knod_bpf_place_frames(struct knod_prog *knod_prog);
int knod_bpf_replace_insn(struct bpf_verifier_env *env, u32 off,
			  struct bpf_insn *insn);
int knod_bpf_remove_insns(struct bpf_verifier_env *env, u32 off,
			  u32 cnt);
int knod_prog_prepare_insns(struct knod_bpf_priv *priv,
			    struct knod_prog *knod_prog);
void knod_prog_free(struct knod_prog *knod_prog);
int knod_bpf_verifier_prep(struct bpf_prog *prog);
struct knod_insn_meta *knod_bpf_lookup_meta(struct knod_prog *knod_prog,
					    short idx);

/* knod_bpf_cfg.c */
void knod_live_stack(u64 *set, int off, int size, bool unknown);
bool knod_bpf_use_def(const struct knod_insn_meta *meta,
		      struct knod_live *use, struct knod_live *kill,
		      struct knod_live *write);
struct knod_insn_meta **knod_bpf_by_idx(struct knod_prog *knod_prog);
int knod_bpf_succ(struct knod_insn_meta **by_idx, int n, int i,
		  int succ[2]);
struct knod_live *knod_bpf_liveness(struct knod_prog *knod_prog,
				    struct knod_insn_meta **by_idx);
bool knod_bpf_dominates(struct knod_insn_meta **by_idx, int n,
			int via, int to, unsigned long *seen,
			int *stack);
bool knod_bpf_reaches(struct knod_insn_meta **by_idx, int n, int from,
		      int to, unsigned long *seen, int *stack);
bool knod_meta_is_exit(const struct knod_insn_meta *meta);
bool knod_bpf_is_retval_move_to_r0(const struct knod_insn_meta *meta);
int knod_bpf_analyze_cfg(struct knod_prog *knod_prog);
int knod_bpf_drop_dead_insns(struct knod_prog *knod_prog,
			     unsigned int *dropped);

/* knod_bpf_order.c */
bool knod_bpf_needs_order(const struct knod_prog *knod_prog);
void knod_bpf_plan_order(struct knod_prog *knod_prog);
void knod_bpf_emit_snap(struct knod_bpf_priv *priv,
			struct knod_prog *knod_prog,
			struct knod_insn_meta *meta, bool keep);
void knod_bpf_emit_gate(struct knod_bpf_priv *priv,
			struct knod_prog *knod_prog,
			struct knod_insn_meta *meta);
void knod_bpf_emit_order_reset(struct knod_bpf_priv *priv,
			       struct knod_prog *knod_prog,
			       struct knod_insn_meta *meta);
void knod_bpf_emit_order_entry(struct knod_bpf_priv *priv,
			       struct knod_prog *knod_prog,
			       struct knod_insn_meta *meta);
int knod_bpf_plan_minmax(struct knod_prog *knod_prog);
void knod_bpf_emit_minmax(struct knod_bpf_priv *priv,
			  struct knod_insn_meta *meta);

/* knod_bpf_jit.c */
void knod_bpf_emit_lds_base_init(struct knod_bpf_priv *priv,
				 struct knod_insn_meta *meta);
void knod_mov64(struct knod_bpf_priv *priv,
	       struct knod_insn_meta *meta,
	       struct amdgcn_param64 dst,
	       struct amdgcn_param64 src);
void knod_bpf_emit_call(struct knod_bpf_priv *priv,
			struct knod_insn_meta *meta,
			const u32 *code, u32 size);
void knod_bpf_load_size32(struct knod_bpf_priv *priv,
			  struct knod_insn_meta *meta,
			  struct amdgcn_param32 dst,
			  struct amdgcn_param32 *cache,
			  int size, int off);
void knod_bpf_load_size(struct knod_bpf_priv *priv,
		       struct knod_insn_meta *meta,
		       struct amdgcn_param64 *dst,
		       struct amdgcn_param32 *cache,
		       int size, int off);
void knod_bpf_emit_key_hash(struct knod_bpf_priv *priv,
			    struct knod_insn_meta *meta, int dwords,
			    int k);
void knod_bpf_store_cache_size(struct knod_bpf_priv *priv,
			       struct knod_insn_meta *meta,
			       struct amdgcn_param64 *src,
			       struct amdgcn_param32 *cache,
			       int size, int off);
int knod_bpf_jit(struct knod_dev *knodev,
		 struct knod_prog *knod_prog);

/* knod_bpf_debugfs.c */
int knod_debugfs_init(struct knod_bpf_priv *priv);
void knod_debugfs_cleanup(struct knod_bpf_priv *priv);

#endif /* __KNOD_BPF_INTERNAL_H__ */
