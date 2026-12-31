/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Copyright (c) 2021 Taehee Yoo <ap420073@gmail.com>
 * Copyright (c) 2021 Hoyeon Lee <hoyeon.rhee@gmail.com>
 */

#ifndef KFD_KNOD_H_
#define KFD_KNOD_H_
#include <drm/gpu_scheduler.h>
#include <linux/kfd_ioctl.h>
#include <uapi/linux/knod_blob.h>
#include <net/knod.h>
#include <net/devmem_queue.h>
#include <linux/genalloc.h>
#include "kfd_hsa.h"
#include <linux/completion.h>
#include <linux/seq_file.h>

/*
 * knod_dbg() is a pr_debug(), so it is off by default and toggled with
 * dynamic debug; knod_err() always fires.
 */
#define knod_dbg(fmt, ...)						\
	pr_debug("knod %s:%d" fmt, __func__, __LINE__, ##__VA_ARGS__)
#define knod_err(fmt, ...)						\
	pr_err("knod %s:%d" fmt, __func__, __LINE__, ##__VA_ARGS__)

struct page_pool;

struct knod_mem {
	struct list_head list;
	struct kgd_mem *mem;
	void *kaddr;
	u32 flags;
	u32 size;
	u32 order;
	u64 gaddr;
	void *owner;
};

union knod_aql_rsrc1 {
	struct {
#if defined(__LITTLE_ENDIAN)
		unsigned int base_address_hi : 16;
		unsigned int stride : 14;
		unsigned int cache_swizzle : 1;
		unsigned int swizzle_enable : 1;
#elif defined(__LITTLE_ENDIAN)
		unsigned int swizzle_enable : 1;
		unsigned int cache_swizzle : 1;
		unsigned int stride : 14;
		unsigned int base_address_hi : 16;
#endif
	};
};

struct knod_aql {
	struct knod_mem *aql;
	struct knod_mem *ctx;
	struct knod_mem *queue;
	struct knod_mem *scratch;
	struct knod_mem *eop;
	struct knod_mem *queue_signal;
	struct knod_mem *tba;
	struct knod_mem *tma;
	struct knod_mem *amd_queue;
	u64 *doorbell;
	int idx;
};

struct knod_sdma {
	struct knod_mem *sdma;
	struct knod_mem *queue;
	struct knod_mem *queue_signal;
	u64 *doorbell;
	int idx;
	/* The ring and idx: PASS copies from the engine's worker, cache
	 * maintenance from whoever changes a map.
	 */
	spinlock_t lock;
};

/* KFD event handle as knod tracks it: signal event id + its slot index. */
struct knod_event {
	u32 id;
	u32 slot;
};

/* Internal AQL/SDMA queue pairs per attached knod context. BPF can keep these
 * queues in flight independently while the public accel-id ABI remains stable.
 */
#define KNOD_MAX_QUEUE_CNT  32

#define NR_AQL_RING 16384

/* Every knod shader is wave64; the wave32 paths are dead. */
#define KNOD_WAVE_LANES			64

/* What a lane gets of the private segment: a BPF stack too deep for LDS, the
 * slot past its top the stack window reaches, and the stack a blob routine
 * gives code it calls.
 */
#define KNOD_SCRATCH_BYTES_PER_LANE	(KNOD_BLOB_CALL_STACK_OFF + \
					 KNOD_BLOB_CALL_STACK_BYTES)
static_assert(KNOD_BLOB_BPF_STACK_SIZE + 4 <= KNOD_BLOB_CALL_STACK_OFF);

/* COMPUTE_TMPRING_SIZE, same layout gfx9 through gfx11 (gc_11_0_0_sh_mask.h) */
#define KNOD_TMPRING_WAVES_MASK		0xfff
#define KNOD_TMPRING_WAVESIZE_MASK	0x7fff
#define KNOD_TMPRING_WAVESIZE_SHIFT	12
/* Machine code built for this GPU somewhere other than here.  One file per
 * thing that wants some - the core's own kernel, the BPF JIT's routines - so
 * that a file arriving late or not at all is that consumer's problem and no
 * one else's.  Same container either way, so one reader serves them all.
 */
struct knod;

struct knod_blob {
	const struct knod_blob_hdr *hdr;
	const struct knod_blob_entry *entries;
	size_t size;
};

int knod_blob_load(struct knod *knod, struct knod_blob *blob, const char *what);
void knod_blob_free(struct knod_blob *blob);
const u32 *knod_blob_find(const struct knod_blob *blob, u32 kind,
			  u32 key_chunks, u32 *size);

/* What a routine calls, and where in the routine the call's offset goes. */
struct knod_blob_callee {
	const u32 *code;
	u32 size;
	u32 patch;
};

const u32 *knod_blob_find_call(const struct knod_blob *blob, u32 kind,
			       u32 key_chunks, u32 *size,
			       struct knod_blob_callee *callee);

/* For messages about a routine that is missing, where the number on its own
 * says nothing about which one.
 */
/* Bytes between the address s_getpc_b64 returns and the add whose literal
 * is measured from it: on gfx12 the s_wait_alu that waits for its write.
 */
static inline u32 knod_getpc_tail(int isa_version)
{
	return isa_version >= 12 ? 4 : 0;
}

static inline const char *knod_blob_kind_name(u32 kind)
{
	static const char * const names[KNOD_BLOB_KIND_MAX] = {
		[KNOD_BLOB_LOOKUP_ARRAY]	 = "array lookup",
		[KNOD_BLOB_UPDATE_ARRAY]	 = "array update",
		[KNOD_BLOB_DELETE_ARRAY]	 = "array delete",
		[KNOD_BLOB_LOOKUP_PERCPU_ARRAY]	 = "percpu array lookup",
		[KNOD_BLOB_UPDATE_PERCPU_ARRAY]	 = "percpu array update",
		[KNOD_BLOB_DELETE_PERCPU_ARRAY]	 = "percpu array delete",
		[KNOD_BLOB_LOOKUP_HASH]		 = "hash lookup",
		[KNOD_BLOB_UPDATE_HASH]		 = "hash update",
		[KNOD_BLOB_DELETE_HASH]		 = "hash delete",
		[KNOD_BLOB_LOOKUP_PERCPU_HASH]	 = "percpu hash lookup",
		[KNOD_BLOB_UPDATE_PERCPU_HASH]	 = "percpu hash update",
		[KNOD_BLOB_DELETE_PERCPU_HASH]	 = "percpu hash delete",
		[KNOD_BLOB_GDE_RX_KERNEL]	 = "receive program",
		[KNOD_BLOB_GDE_ENGINE]		 = "engine",
		[KNOD_BLOB_GDE_ENGINE_ORDERED]	 = "ordered engine",
		[KNOD_BLOB_GDE_GATE]		 = "order gate",
		[KNOD_BLOB_XDP_ADJUST_HEAD]	 = "xdp_adjust_head",
		[KNOD_BLOB_XDP_ADJUST_TAIL]	 = "xdp_adjust_tail",
		[KNOD_BLOB_DIV32]		 = "div32",
		[KNOD_BLOB_DIV64]		 = "div64",
		[KNOD_BLOB_MOD32]		 = "mod32",
		[KNOD_BLOB_MOD64]		 = "mod64",
		[KNOD_BLOB_SDIV32]		 = "sdiv32",
		[KNOD_BLOB_SDIV64]		 = "sdiv64",
		[KNOD_BLOB_SMOD32]		 = "smod32",
		[KNOD_BLOB_SMOD64]		 = "smod64",
	};

	if (kind >= KNOD_BLOB_KIND_MAX || !names[kind])
		return "routine";

	return names[kind];
}

struct knod {
	struct list_head list;
	struct list_head active_list;
	spinlock_t active_lock;

	struct gen_pool *pool;

	struct hsa_kernel_dispatch_packet *dp;
	pid_t umh_pid;
	struct task_struct *umh_task;
	/* The helper's mm, held: its KFD process's notifier is ours to
	 * release, not its exit's, should the helper be killed first.
	 */
	struct mm_struct *umh_mm;
	u32 nr_aql_ring;
	/* AQLs */
	int queue_cnt;
	int sdma_cnt;
	int cu_count;
	u32 simd_per_cu;
	u32 max_waves_per_simd;
	u32 vgpr_size_per_cu;
	/* LDS a workgroup can have, in bytes, as the topology reports it. */
	u32 lds_size;
	int igpu;
	int render_idx;		/* the GPU's, which knod_owner_*() count by */
	/* The GPU's CUs a NIC's knod runs on, of cu_total, by the bit KFD's
	 * CU mask gives each: all of them, or the link's share (cus).
	 */
	u32 cus;
	u32 cu_total;
	unsigned long *cu_mask;
	int isa_version;
	/* maj * 10000 + min * 100 + step, which is how LLVM spells a target:
	 * 100300 is gfx1030.  Only the debugfs dumps use it, so that what they
	 * print can be fed straight to a disassembler.
	 */
	u32 gfx_target_version;
	/* COMPUTE_TMPRING_SIZE's fields, from the scratch ring's geometry. */
	u32 scratch_waves;
	u32 scratch_wavesize;
	/* NAPIs */
	int channels;
	struct kfd_process *process;
	struct mm_struct *mm;
	struct kfd_node *dev;
	struct file *drm_file;
	void __iomem *doorbell_base;
	u64 reserved_addr;
	u64 limit_addr;
	struct mutex lock;
	struct hsa_event *event;
	struct knod_mem *kernel;	/* the GDE shader's code */
	struct knod_mem *mailbox;
	/* packet data path buf */
	struct knod_mem **buf;
	/* GDE: per-channel ring buffers the NIC builds its queues in and the
	 * shader runs (KNOD_GDE_* layout).  Uncached, so the NIC's CQEs are
	 * what the shader reads, and the shader's WQEs and doorbell records
	 * are in memory, not in the GPU's L2, when the NIC reads them.
	 */
	struct knod_mem **gde_rx;

	u32 signal_eid;
	u32 completion_eid;
	struct knod_aql kaql[NR_CPUS];
	struct knod_sdma sdma[NR_CPUS];
	struct knod_event aql_event[NR_CPUS];
	struct knod_event sdma_event[NR_CPUS];
	u32 aql_queue_id[NR_CPUS];
	u32 sdma_queue_id[NR_CPUS];
	u64 aql_doorbell_offset[NR_CPUS];
	u64 sdma_doorbell_offset[NR_CPUS];
	bool aql_queue_created[NR_CPUS];
	bool sdma_queue_created[NR_CPUS];
	struct kfd_event_data *event_data;
	struct knod_accel *accel;
	/* The NIC this context runs, none for a standalone user's. */
	struct knod_dev *knodev;
	struct dentry *debug_dir;
	/* The GDE engine running the NIC's rings for this accel: with no
	 * program it passes every packet.  NULL until activated.
	 */
	struct knod_gde *gde;
	struct knod_ipsec *ipsec;	/* while esp-hw-offload is on */
	bool bpf_on;		/* knod_bpf's state up, programs offloadable */
	/* The core blob, kept for the engine's receive kernel. */
	struct knod_blob core_blob;
};

/*
 * The GDE engine: a persistent shader, one workgroup per queue, that runs the
 * NIC's receive rings, its XDP SQ and the hand-off of packets to the host,
 * with whatever code is installed between the rings' prologue and epilogue -
 * the receive kernel, which passes everything, or a BPF program.  The core
 * runs it for every feature; the BPF feature installs its programs into it and
 * parks it to change maps.
 */

/* Every kernel the engine runs declares this many VGPRs: the blob's register
 * map, the engine's state at the top of it, and past that the BPF JIT's
 * temporaries, which the JIT checks end here.
 */
#define KNOD_GDE_VGPR_COUNT	156
static_assert(KNOD_BLOB_PRO_GDE_VREG + KNOD_BLOB_PRO_GDE_VREGS <=
	      KNOD_GDE_VGPR_COUNT);

enum knod_gde_stop_reason {
	KNOD_GDE_STOP_SHUTDOWN,
	KNOD_GDE_STOP_PROGRAM,
	KNOD_GDE_STOP_REASON_MAX,
};

enum knod_gde_pause_reason {
	KNOD_GDE_PAUSE_PROGRAM,
	KNOD_GDE_PAUSE_HOST_MAP,
	KNOD_GDE_PAUSE_MAP_GC,
	KNOD_GDE_PAUSE_IPSEC_SA,
	KNOD_GDE_PAUSE_REASON_MAX,
};

/* What runs a queue's rings and calls the program after it. */
struct knod_gde_engine {
	const void *code;
	u32 size;
	u32 call;		/* where its offset to the program goes */
	u32 lds_bytes;		/* what its waves meet in, past the stack */
};

/* What a feature running code in the engine wants from its worker. */
struct knod_gde_client {
	/* Every loop of the worker, with nothing held: map GC and the like. */
	void (*tick)(void *ctx);
};

#define KNOD_HTX_SDMA_RINGS	8
#define KNOD_HTX_WHOLE_SLOTS	32

struct knod_gde {
	struct knod *knod;
	struct knod_dev *knodev;
	struct list_head hdp_link;
	bool hdp_restore_read_cache;
	bool hdp_cache_disabled;
	int nr_queues;
	u32 wg_size;			/* lanes in a queue's workgroup */
	u32 waves;			/* of them, the waves that take packets */
	/* A packet's RX buffer, 1 << slot_shift bytes of pages: the MTU's
	 * frame fits in one.  PASS staging and host TX slots are as big, as
	 * many of them as fit what a page each took.
	 */
	u32 slot_shift;
	/* A PASS staging slot, 1 << pass_shift bytes: the frame and an skb's
	 * room around it, so that slots one after another copy out as one
	 * run into the page of packets the stack takes them in.
	 */
	u32 pass_shift;
	u32 pass_slots;
	u32 htx_slots;

	struct knod_mem *control;	/* struct knod_persistent_mem */
	struct knod_mem *param;		/* struct knod_bpf_param */
	struct knod_mem *pass_rings;	/* in host memory, which reads them */
	struct knod_mem *rx_dma[KNOD_SPSC_MAX];
	/* Each queue's host TX buffer: its ring and counts. */
	struct knod_mem *htx[KNOD_SPSC_MAX];
	/* IPsec's GSO packets whole, a 64 KB slot each, for the engine to
	 * take each segment out of: taken in order, each free again once the
	 * shader is past its last segment's ring entry, htx_whole_end's.
	 */
	struct knod_mem *htx_whole[KNOD_SPSC_MAX];
	u64 htx_whole_mc[KNOD_SPSC_MAX];		/* ...for VMID 0 */
	u32 htx_whole_pc[KNOD_SPSC_MAX];
	u32 htx_whole_end[KNOD_SPSC_MAX][KNOD_HTX_WHOLE_SLOTS];
	/* The crypto pool: a dispatch of its own on AQL queue 1 while a
	 * feature's claim is in - its workgroups, its kernel object, the code
	 * that goes in it - and each queue's job table it takes from.
	 */
	u32 pool;
	bool pool_running;
	struct knod_mem *pool_kernel;
	const void *pool_code;
	u32 pool_code_size;
	struct knod_mem *jobs[KNOD_SPSC_MAX];
	/* Each RX buffer page's address for the kernel's SDMA (VMID 0). */
	u64 *buf_mc[KNOD_SPSC_MAX];
	/* ...and each queue entry's htx_pc, for SDMA to move it. */
	u64 htx_pc_mc[KNOD_SPSC_MAX];
	u32 htx_pool[KNOD_SPSC_MAX];		/* the entry's, as last written */
	u32 htx_pool_mask[KNOD_SPSC_MAX];
	/* KNOD_PERSIST_FMT_HOST: where in its page a frame goes, the offset the
	 * engine works out for a slot, as the entries have it.
	 */
	u32 host_headroom, host_stagger, host_stagger_mask;
	struct dentry *crypto_dir;	/* debugfs crypto/: IPsec's stats */
	/* Debug: host TX latency, ns summed over frames: waiting for the
	 * worker, and the SDMA job; and a probe frame's moments.
	 */
	atomic64_t htx_wait_ns, htx_wait_n, htx_sdma_ns, htx_sdma_n;
	atomic64_t htx_segs, htx_frames;
	struct sk_buff *htx_probe;
	u64 htx_probe_submit, htx_probe_fence;
	bool htx_on[KNOD_SPSC_MAX];	/* the entry's htx, as last written */
	/* Frames waiting for the host TX worker, each queue's. */
	struct sk_buff_head htx_backlog[KNOD_SPSC_MAX];
	struct task_struct *htx_task;
	/* The kernel SDMA rings host TX jobs go to, an entity of our own on
	 * each: queue q's on q % htx_nent, in order.
	 */
	struct drm_sched_entity htx_ent[KNOD_HTX_SDMA_RINGS];
	struct dma_fence *htx_last[KNOD_HTX_SDMA_RINGS];	/* waited for at exit */
	atomic_t htx_inflight[KNOD_HTX_SDMA_RINGS];	/* jobs not done */
	struct llist_head htx_done;	/* jobs done, for the worker to free */
	int htx_nent;
	struct knod_mem *db_mem[KNOD_SPSC_MAX];
	u64 db_gaddr[KNOD_SPSC_MAX];
	phys_addr_t db_phys[KNOD_SPSC_MAX];

	/* The NIC's queues, handed over: their format, and what each queue
	 * was last built as.
	 */
	struct net_devmem_queue_binding *binding;
	u32 fmt;			/* NET_DMQ_FMT_* */
	/* All set up: binding the queues restarts them, and the interface
	 * coming up with them, before the rest is.
	 */
	bool ready;
	/* The interface is up: the engine runs whenever the queues are, and
	 * restarts on its own once a rebuild has them all up again.
	 */
	bool want;
	struct work_struct restart;
	struct knod_gde_queue {
		struct net_dmq_info info;
		bool up;
	} q[KNOD_SPSC_MAX];
	u32 pass_seen[KNOD_SPSC_MAX];	/* each PASS ring's count, taken */
	/*
	 * XDP_PASS, copied straight into the stack's pages: the shader puts
	 * each packet in a VRAM staging slot, and the worker has the kernel's
	 * SDMA copy it from there to a page of the queue's page_pool, through
	 * the AGP aperture, the page then the NIC NAPI's to build an skb on.
	 */
	struct knod_mem *pass_stage[KNOD_SPSC_MAX];	/* VRAM, contiguous */
	u64 pass_stage_mc[KNOD_SPSC_MAX];		/* ...for VMID 0 */
	struct page_pool *pass_pool[KNOD_SPSC_MAX];
	struct knod_pass_buf *pass_buf[KNOD_SPSC_MAX];
	u32 pass_res[KNOD_SPSC_MAX];	/* each pass_buf's entries filled */
	/* A vknod end's: the other end's GSO packets, a 64 KB slot each past
	 * the staging's slots, in the order their entries come; and how many
	 * the worker took.
	 */
	u64 super_stage_mc[KNOD_SPSC_MAX];
	u32 super_seen[KNOD_SPSC_MAX];
	u64 pass_copied, pass_copies;	/* debug: packets, and SDMA copies */
	/* The SDMA entities PASS jobs go to: queue q's on q % pass_nent, so
	 * a queue's complete in order.
	 */
	struct drm_sched_entity pass_ent[KNOD_HTX_SDMA_RINGS];
	int pass_nent;
	atomic_t pass_jobs;			/* out, waited for at exit */
	atomic_t pass_qjobs[KNOD_SPSC_MAX];	/* ...each queue's */

	/* The engine at the slot's entry - the core's, or the one the
	 * program came with - and the core's.
	 */
	struct knod_gde_engine engine;
	struct knod_gde_engine core_engine;
	/* The feature whose claim the engine calls on what passes, behind
	 * the program in the slot, its offset there; NULL, none.
	 */
	const void *claim;
	u32 claim_size;
	u32 claim_off;
	/* IPsec's tables, while it is on. */
	u64 ipsec_sa;
	u64 ipsec_ttab;
	u32 ipsec_sa_mask;
	/* The program in the slot, and what it asks of the dispatch. */
	const void *code;
	u32 code_size;
	u32 lds_bytes;
	bool code_is_default;
	bool needs_clock;
	atomic_t worker_events;
	unsigned int worker_seen_events;
	unsigned long pass_poll_at;
	bool pass_wait_armed;
	bool kernel_fault;		/* the slot's code is not what should run */

	bool running;
	u64 launches, stops;
	u64 stop_reasons[KNOD_GDE_STOP_REASON_MAX];
	u32 park_value, park_seq;

	struct task_struct *worker;
	struct mutex client_lock;	/* held across a tick */
	const struct knod_gde_client *client;
	void *client_ctx;

	/* Code and map changes: one at a time, with the queues parked. */
	struct mutex op_lock;
	wait_queue_head_t op_wq;

	/* The worker sleeps here until a shader appends PASS entries. */
	wait_queue_head_t pass_wq;
	bool pass_irq;
	bool pause_requested;
	u64 pause_request, pause_ack;
	u64 pause_requests, pause_acks;
	u64 pause_reasons[KNOD_GDE_PAUSE_REASON_MAX];
};

int knod_gde_install(struct knod *knod, const void *code, u32 size,
		     u32 lds_bytes, bool needs_clock,
		     const struct knod_gde_engine *engine);
int knod_gde_install_default(struct knod *knod);
int knod_gde_set_claim(struct knod *knod, const void *claim, u32 size);
void knod_gde_mark_fault(struct knod *knod);
int knod_gde_pause(struct knod *knod, enum knod_gde_pause_reason reason);
int knod_ipsec_activate(struct knod *knod);
void knod_ipsec_deactivate(struct knod *knod);
bool knod_ipsec_busy(struct knod *knod);
extern struct knod_accel_ipsec_ops knod_ipsec_accel_ops;
void knod_gde_resume(struct knod *knod);
void knod_gde_leave_paused(struct knod *knod);
bool knod_gde_op_trylock(struct knod *knod);
void knod_gde_op_unlock(struct knod *knod);
int knod_gde_park(struct knod *knod);
void knod_gde_unpark(struct knod *knod);
void knod_gde_set_client(struct knod *knod,
			 const struct knod_gde_client *client, void *ctx);

/* The core's side: attach and interface up/down. */
int knod_gde_activate(struct knod *knod);
void knod_gde_deactivate(struct knod *knod);
/*
 * What the engine is to do with a host frame: its ring entry's flags and
 * second word, and for a GSO one (KNOD_PERSIST_HTX_GSO), its headers' length
 * and ICV's - every segment has the headers, then up to the MSS of payload.
 */
struct knod_htx_desc {
	u64 meta, x, gso;
	u16 hdr;
	u8 icv;
	u8 whole;	/* a GSO packet's slot of htx_whole, or KNOD_HTX_NONE */
};
#define KNOD_HTX_NONE	0xff
void knod_gde_xmit_skb(struct knod_gde *g, u32 q, struct sk_buff *skb,
		       const struct knod_htx_desc *d);
bool knod_gde_pair_xmit(struct knod *knod, struct sk_buff *skb);

/* Host memory through the AGP aperture, by the kernel's SDMA (kfd_knod_agp.c). */
#define KNOD_AGP_NONE	U64_MAX
struct amdgpu_job;
struct knod_ksdma_batch {
	struct amdgpu_device *adev;
	struct amdgpu_job *job;
	u32 max_dw;
};
int knod_agp_check(struct amdgpu_device *adev);
u64 knod_agp_addr(struct amdgpu_device *adev, dma_addr_t dma, u32 len);
int knod_agp_map(struct amdgpu_device *adev, struct page *page, u32 off,
		 u32 len, enum dma_data_direction dir, dma_addr_t *dma,
		 u64 *addr);
void knod_agp_unmap(struct amdgpu_device *adev, dma_addr_t dma, u32 len,
		    enum dma_data_direction dir);
/* An skb's pieces as the kernel's SDMA reaches them. */
struct knod_skb_map {
	u32 n;
	struct {
		dma_addr_t dma;
		u64 addr;
		u32 len;
	} seg[MAX_SKB_FRAGS + 1];
};
int knod_agp_map_skb(struct amdgpu_device *adev, struct sk_buff *skb,
		     struct knod_skb_map *m);
void knod_agp_unmap_skb(struct amdgpu_device *adev, struct knod_skb_map *m);
u64 knod_vram_mc(struct amdgpu_device *adev, struct knod_mem *mem, u64 off);
int knod_vram_mc_table(struct amdgpu_device *adev, struct knod_mem *mem,
		       u64 *tbl, u32 pages);
int knod_ksdma_begin(struct knod_ksdma_batch *b, struct amdgpu_device *adev,
		     struct drm_sched_entity *ent, u32 copies, u32 writes);
void knod_ksdma_copy(struct knod_ksdma_batch *b, u64 src, u64 dst, u32 bytes);
void knod_ksdma_write32(struct knod_ksdma_batch *b, u64 dst, u32 value);
struct dma_fence *knod_ksdma_submit(struct knod_ksdma_batch *b);
int knod_ksdma_entities_init(struct amdgpu_device *adev,
			     struct drm_sched_entity *ent, int max);
void knod_ksdma_entities_fini(struct drm_sched_entity *ent, int n);
void knod_ksdma_abort(struct knod_ksdma_batch *b);
int knod_agp_show(struct seq_file *s, struct amdgpu_device *adev);
int knod_agp_sdma_bench(struct seq_file *s, struct amdgpu_device *adev);
void knod_gde_start(struct knod *knod);
void knod_gde_stop(struct knod *knod);
void knod_gde_run(struct knod *knod, bool on);

struct knod_dispatch_params {
	u16 workgroup_size_x;
	u32 grid_size_x;
	u32 grid_size_y;
	u32 private_segment_size;
	u32 group_segment_size;
	u64 kernel_object;
	u64 kernarg_address;
};

/* The header a shader dump opens with.  knod-disasm reads the target and the
 * layout from it, so a dump can be disassembled without being told either.
 *
 * "block" is nothing but dwords, so offsets are counted from the start.
 * "annotated" carries one instruction per line among text that says where each
 * came from, which is worth keeping - it is about the BPF program, not the ISA.
 */
static inline void knod_seq_dump_header(struct seq_file *s, struct knod *knod,
					const char *what, const char *format,
					u64 entry, int dwords, int wave)
{
	u32 v = knod->gfx_target_version;

	seq_printf(s, "# knod %s\n", what);
	seq_printf(s, "# mcpu gfx%u%u%u\n", v / 10000, (v / 100) % 100, v % 100);
	seq_printf(s, "# wave %d\n", wave);
	seq_printf(s, "# format %s\n", format);
	if (entry)
		seq_printf(s, "# entry 0x%llx\n", entry);
	if (dwords)
		seq_printf(s, "# dwords %d\n", dwords);
}

static inline void
knod_setup_invalidate(struct knod *knod, int idx, int q_idx)
{
	struct hsa_kernel_dispatch_packet *dp = knod->kaql[q_idx].aql->kaddr;

	dp += idx;
	dp->header = HSA_PACKET_TYPE_INVALID << HSA_PACKET_HEADER_TYPE;
}

static inline void
knod_setup_dispatch(struct knod *knod, int idx,
		    const struct knod_dispatch_params *p, int q_idx,
		    u64 completion_signal)
{
	struct hsa_kernel_dispatch_packet *dp = knod->kaql[q_idx].aql->kaddr;

	dp += idx;
	dp->setup = 2;
	dp->workgroup_size_x = p->workgroup_size_x;
	dp->workgroup_size_y = 1;
	dp->workgroup_size_z = 1;
	dp->grid_size_x = p->grid_size_x;
	dp->grid_size_y = p->grid_size_y;
	dp->grid_size_z = 1;
	dp->private_segment_size = p->private_segment_size;
	dp->group_segment_size = p->group_segment_size;
	dp->kernel_object = p->kernel_object;
	dp->kernarg_address = (void *)p->kernarg_address;
	dp->completion_signal = completion_signal;
	/* publish the packet body before the valid header (WRITE_ONCE below) */
	wmb();
	WRITE_ONCE(dp->header,
		   (HSA_PACKET_TYPE_KERNEL_DISPATCH <<
		    HSA_PACKET_HEADER_TYPE) |
		   (HSA_FENCE_SCOPE_SYSTEM <<
		    HSA_PACKET_HEADER_ACQUIRE_FENCE_SCOPE) |
		   (HSA_FENCE_SCOPE_SYSTEM <<
		    HSA_PACKET_HEADER_RELEASE_FENCE_SCOPE));
}

static inline void
knod_setup_header_signal(struct knod *knod,
			 const struct knod_dispatch_params *p, int q_idx,
			 u64 completion_signal)
{
	struct amd_queue *amd_queue = (struct amd_queue *)knod->kaql[q_idx].amd_queue->kaddr;
	int curr_idx = knod->kaql[q_idx].idx;
	int next_idx = curr_idx + 1;
	u64 *ptr = knod->kaql[q_idx].doorbell;

	knod_setup_invalidate(knod, next_idx % knod->nr_aql_ring, q_idx);
	knod_setup_dispatch(knod, curr_idx % knod->nr_aql_ring, p, q_idx,
			    completion_signal);
	WRITE_ONCE(amd_queue->write_dispatch_id, curr_idx);
	writeq(curr_idx, ptr);
	knod->kaql[q_idx].idx = next_idx;
}

struct knod *knod_alloc_ctx(struct knod_dev *knodev, int queue_cnt, int id,
			    int channels);
void knod_release_ctx(struct knod *knod);
struct knod *knod_standalone_get(int render_idx, int queue_cnt);
void knod_standalone_put(struct knod *knod);
int knod_dispatch_bench(struct seq_file *s, struct knod *knod, int q);
struct knod_persist_probe_cfg {
	u32 a_wgs, a_lds, b_wgs, b_lds, b_first, ms;
};
int knod_persist_probe(struct seq_file *s, struct knod *knod,
		       const struct knod_persist_probe_cfg *c);
/* kfd_knod_debugfs.c */
void knod_ctx_debugfs_init(struct knod *knod, struct drm_minor *minor,
			   struct knod_dev *knodev);
void knod_ctx_debugfs_exit(struct knod *knod);
void knod_gde_debugfs_init(struct knod *knod, struct knod_gde *g);
void knod_gde_debugfs_exit(struct knod *knod, struct knod_gde *g);
int knod_kernel_install(struct knod *knod, const void *code, u32 size);
void knod_hdp_flush(struct knod *knod);
void knod_accel_xdp_register(struct knod_accel_xdp_ops *xdp_ops);
void knod_accel_xdp_unregister(void);
void knod_request_queue_cnt(int n);
/* The NIC's largest XDP SQ: 2^13 WQE basic blocks of 64 bytes. */
/*
 * The layout of a queue's ring buffer, which the engine reads at these places
 * and the NIC is told to build its rings in (see knod_gde_bind()): the
 * doorbell records first, then the RQ, its CQ, the XDP SQ's CQ, the engine's
 * own books, and the XDP SQ.  Sized for the largest rings the NIC builds.
 */
#define KNOD_GDE_DB_OFF		0
#define KNOD_GDE_RQ_DB		0	/* RQ doorbell record: producer count */
#define KNOD_GDE_CQ_DB		64	/* CQ doorbell record: consumer index */
#define KNOD_GDE_SQ_DB		128	/* XDP SQ doorbell record */
#define KNOD_GDE_TX_CQ_DB	192	/* its CQ's doorbell record */
#define KNOD_GDE_RQ_OFF		4096
#define KNOD_GDE_RQ_BYTES	(8192 * 64)
#define KNOD_GDE_CQ_OFF		(KNOD_GDE_RQ_OFF + KNOD_GDE_RQ_BYTES)
#define KNOD_GDE_CQ_BYTES	(8192 * 64)
#define KNOD_GDE_TX_CQ_OFF	(KNOD_GDE_CQ_OFF + KNOD_GDE_CQ_BYTES)
#define KNOD_GDE_TX_CQ_BYTES	(8192 * 64)
/* Not the NIC's: which RQ position each round's first XDP_TX came in on. */
#define KNOD_GDE_RQPOS_OFF	(KNOD_GDE_TX_CQ_OFF + KNOD_GDE_TX_CQ_BYTES)
#define KNOD_GDE_RQPOS_BYTES	(8192 * 4)
#define KNOD_GDE_BYTES		(KNOD_GDE_RQPOS_OFF + KNOD_GDE_RQPOS_BYTES)
#define KNOD_GDE_SQ_OFF		KNOD_GDE_BYTES
#define KNOD_GDE_SQ_BYTES	(64 << 13)
#define KNOD_GDE_RING_BYTES	(KNOD_GDE_SQ_OFF + KNOD_GDE_SQ_BYTES)


struct knod_mem *knod_alloc_mem(struct knod *knod, size_t size, int flags);
struct knod_mem *knod_map_mmio(struct knod *knod, phys_addr_t bus_addr,
			       size_t size);
struct knod_mem *__knod_alloc_mem(struct knod *knod, size_t size, int flags);
int __knod_map_mem(struct knod *knod, struct knod_mem *mem);
int __knod_export_dma_buf(struct knod *knod, struct knod_mem *mem);
int __knod_map_kaddr(struct knod *knod, struct knod_mem *mem);
void knod_free_mem(struct knod *pknod, struct knod_mem *mem);
void knod_sdma_copy(struct knod *knod, u64 dst_gart_addr, u64 src_gart_addr,
		    int idx, int size);
void knod_sdma_fence(struct knod *knod, u64 fence_addr, u32 fence_val,
		     int idx);
void knod_sdma_trap(struct knod *knod, int idx);
void knod_sdma_doorbell(struct knod *knod, int idx);
int knod_sdma_notify_u64(struct knod *knod, int idx, u64 addr,
			 u32 stride, u64 value, int n, u32 *fence);
int knod_sdma_wait_event(struct knod *knod, int idx, u32 timeout_ms,
			 bool *signaled);

/* One linear GPU->host SDMA copy (GPU VM addresses). */
struct knod_sdma_copy_desc {
	u64 dst;
	u64 src;
	u32 len;
};

/*
 * Emit @n copies on sdma[@idx] as one batch with ring backpressure.
 * Returns the post-batch ring position to fence/await, or 0 if the ring
 * is too full (caller drops the whole batch).  Pair with knod_sdma_kick().
 */
u32 knod_sdma_submit(struct knod *knod, int idx,
		     const struct knod_sdma_copy_desc *copies, int n);
void knod_sdma_kick(struct knod *knod, int idx);
u32 knod_sdma_gl2_maintain_all(struct knod *knod, int idx, bool writeback);
u32 knod_sdma_gl2_maintain(struct knod *knod, int idx,
			   struct knod_mem *const *mems, int n,
			   bool writeback);
int knod_sdma_wait(struct knod *knod, int idx, u32 fence, u32 timeout_us);

int knod_gart_map(struct amdgpu_device *adev, u64 npages,
		  dma_addr_t *addr, u64 *gart_addr, u64 flags);

#endif /* KFD_KNOD_H_ */
