/* SPDX-License-Identifier: GPL-2.0 OR MIT */
/*
 * What the GDA engine's file and knod's debugfs share: the engine's
 * persistent memory, the PASS and host TX layouts, and the accessors to them.
 */
#ifndef __KFD_KNOD_GDA_H__
#define __KFD_KNOD_GDA_H__

#include "kfd_priv.h"
#include "kfd_knod.h"
#include "knod_persistent.h"

struct knod_persistent_mem {
	struct knod_persistent_control control;
	struct amd_signal terminal;
	struct amd_signal pool_terminal;	/* the crypto pool's dispatch */
};

static_assert(sizeof(struct knod_persistent_mem) <= KNOD_PERSIST_BYTES);

/* bnxt's: no doorbell records, every ring at one doorbell. */
static inline bool knod_gda_fmt_bnxt(u32 fmt)
{
	return fmt == NET_DMQ_FMT_BNXT_P5 || fmt == NET_DMQ_FMT_BNXT_P7;
}

/*
 * XDP_PASS: a queue's VRAM staging slots, a page each and a PASS ring entry
 * each - 32 MB of VRAM, fewer slots as big as an RX buffer if that is more
 * than a page - and the entries the worker takes in one SDMA job.  A packet
 * goes in its host page after NET_SKB_PAD of headroom.
 */
#define KNOD_GDA_PASS_SLOTS		8192
#define KNOD_GDA_PASS_RING_BYTES	(KNOD_GDA_PASS_SLOTS * 8)
#define KNOD_GDA_PASS_BATCH		256
#define KNOD_GDA_PASS_HEAD		NET_SKB_PAD
static_assert(KNOD_GDA_PASS_SLOTS <= KNOD_PERSIST_GDA_PASS_ENTRIES);

/* Host TX: slots a queue's buffer has, a page each - fewer and bigger
 * with bigger RX buffers - then its ring and counters.
 */
#define KNOD_GDA_HTX_SLOTS		2048
#define KNOD_GDA_HTX_RING_OFF		((size_t)KNOD_GDA_HTX_SLOTS << PAGE_SHIFT)
#define KNOD_GDA_HTX_CTL_OFF		(KNOD_GDA_HTX_RING_OFF + \
					 KNOD_GDA_HTX_SLOTS * \
					 KNOD_PERSIST_HTX_ENTRY)
#define KNOD_GDA_HTX_BYTES		(KNOD_GDA_HTX_CTL_OFF + 2 * SMP_CACHE_BYTES)

/* The largest RX buffer, as the NIC's. */
#define KNOD_GDA_SLOT_MAX		SZ_16K
static_assert(KNOD_PERSIST_HTX_CC + 4 <= 2 * SMP_CACHE_BYTES);

static inline struct amdgpu_device *knod_gda_adev(struct knod_gda *g)
{
	return g->knod->process->pdds[0]->dev->adev;
}

static inline struct knod_persistent_mem *knod_gda_mem(struct knod_gda *g)
{
	return g->control->kaddr;
}

/* Queue @q's PASS ring in pass_rings, and after it, on a cache line of
 * their own, the count of entries the shader appended and at
 * KNOD_PERSIST_PASS_CC the count the host is done with.
 */
#define KNOD_GDA_PASS_STRIDE	(KNOD_GDA_PASS_RING_BYTES + SMP_CACHE_BYTES)

static inline size_t knod_gda_pass_ring_off(u32 q)
{
	return (size_t)q * KNOD_GDA_PASS_STRIDE;
}

static inline u32 knod_gda_pass_pc(struct knod_gda *g, u32 q)
{
	return READ_ONCE(*(u32 *)(g->pass_rings->kaddr +
				  knod_gda_pass_ring_off(q) +
				  g->pass_slots * 8));
}

/* Where queue @q's count of PASS entries the host is done with is. */
static inline u32 *knod_gda_pass_cc_ptr(struct knod_gda *g, u32 q)
{
	return g->pass_rings->kaddr + knod_gda_pass_ring_off(q) +
	       g->pass_slots * 8 + KNOD_PERSIST_PASS_CC;
}

static inline u32 knod_gda_pass_cc(struct knod_gda *g, u32 q)
{
	if (!g->pass_rings)
		return 0;
	return READ_ONCE(*knod_gda_pass_cc_ptr(g, q));
}

/* Queue @q's delivery entries to the NIC's drain. */
static inline void knod_gda_pass_publish(struct knod_gda *g, u32 q)
{
	/* Their counts set when they were made, before the entries. */
	smp_store_release(&g->knodev->wpriv[q].pass_buf, g->pass_buf[q]);
}

/* Where the host TX counts are, past the ring's entries. */
static inline size_t knod_gda_htx_ctl_off(struct knod_gda *g)
{
	return KNOD_GDA_HTX_RING_OFF +
	       (size_t)g->htx_slots * KNOD_PERSIST_HTX_ENTRY;
}

extern unsigned int knod_gda_stagger;
void knod_kd_clamp_ieee(struct kernel_descriptor *kd, int isa_version);
const char *knod_gda_fmt_name(u32 fmt);

#endif /* __KFD_KNOD_GDA_H__ */
