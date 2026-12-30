/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KNOD_PERSISTENT_H
#define _KNOD_PERSISTENT_H
/* One workgroup per RX queue; no X dimension multiplier.
 *
 * The control block, and each queue's entry in it, which the host fills and
 * the engine in knod-blob's csrc/gde.c runs from.
 */
#define KNOD_PERSIST_VERSION 0x4b500029
#define KNOD_PERSIST_MAX_QUEUES 32
/* The crypto pool: a dispatch's workgroups that take the queues' rounds'
 * sealing and opening, up to so many, each with the control entry
 * gde[KNOD_PERSIST_MAX_QUEUES + i].
 */
#define KNOD_PERSIST_GDE_POOL_MAX 64
/* A round's crypto jobs a queue's table holds: four waves' packets. */
#define KNOD_PERSIST_GDE_JOBS 256
/* What a shader that appends PASS entries the host waits on interrupts with;
 * the low 23 bits are all an interrupt carries on every generation.
 */
#define KNOD_PERSIST_PASS_IRQ 0x4b4e44
/* LDS the waves of a queue meet in, past the program's stack, and how many
 * waves take packets at most.
 */
#define KNOD_PERSIST_GDE_LDS_BYTES 128
/* ...and what KNOD_BLOB_GDE_ENGINE_ORDERED's need: the gate's tables of the
 * earliest packet on each key, two passes' worth.
 */
#define KNOD_PERSIST_GDE_ORDER_LDS_BYTES 4864
/* ...and what the crypto pool's workgroups need: the AES T-tables, past the
 * waves' meeting place, in KNOD_PERSIST_GDE_IPSEC_TTAB_COPIES copies a word
 * apart, a lane reading its own so that lanes meet in an LDS bank less; then
 * for each of up to four waves the frame it is on, read in one go and
 * shifted so its ESP payload starts on a word.  KNOD_PERSIST_GDE_IPSEC_TTAB_BYTES is
 * the tables the kernel gives the engine, T0 to T3.
 */
#define KNOD_PERSIST_GDE_IPSEC_TTAB_BYTES 4096
#define KNOD_PERSIST_GDE_IPSEC_TTAB_COPIES 4
#define KNOD_PERSIST_GDE_IPSEC_TTAB_LDS_BYTES \
	(KNOD_PERSIST_GDE_IPSEC_TTAB_BYTES * KNOD_PERSIST_GDE_IPSEC_TTAB_COPIES)
#define KNOD_PERSIST_GDE_IPSEC_FRAME_BYTES 10112	/* a 9978-byte MTU's */
/* Powers of H an AES-GCM SA's table has: GHASH over a packet of so many
 * blocks less two, a 9978-byte MTU's.
 */
#define KNOD_PERSIST_IPSEC_HPOW 640
#define KNOD_PERSIST_GDE_IPSEC_LDS_BYTES \
	(KNOD_PERSIST_GDE_LDS_BYTES + KNOD_PERSIST_GDE_IPSEC_TTAB_LDS_BYTES + \
	 4 * KNOD_PERSIST_GDE_IPSEC_FRAME_BYTES)
#define KNOD_PERSIST_GDE_WAVES_MAX 4
#define KNOD_PERSIST_GDE_PASS_ENTRIES 32768
/* regress_dbg[]: an RQ bound older than the one before it. */
#define KNOD_PERSIST_REGRESS_HITS	0
#define KNOD_PERSIST_REGRESS_S2		1
#define KNOD_PERSIST_REGRESS_DELTA	2	/* the bound minus the one before */
#define KNOD_PERSIST_REGRESS_BOUND	3
#define KNOD_PERSIST_REGRESS_SQ_PC	4
#define KNOD_PERSIST_REGRESS_SQ_CC	5
#define KNOD_PERSIST_REGRESS_PASS_CC	6
#define KNOD_PERSIST_REGRESS_CAND	7	/* the PASS candidate */
/* sync_dbg[]: an RX completion for another RQ entry than s2 says, or - bnxt -
 * not a plain RX one.
 */
#define KNOD_PERSIST_SYNC_HITS		0
#define KNOD_PERSIST_SYNC_ENTRIES	1	/* s2's low, the CQE's high */
#define KNOD_PERSIST_SYNC_KIND		2	/* mlx5 op_own, bnxt's type */
#define KNOD_PERSIST_BYTES 32768
/* The NIC formats a queue's rings can be in: a vendor's, of a generation of
 * its hardware, as each generation can change them.  An engine is built for
 * each, and the kernel runs the one of the NIC's.  Zero is none.
 */
#define KNOD_PERSIST_FMT_NONE 0
#define KNOD_PERSIST_FMT_MLX5_CX5 1	/* ConnectX-5 on, cyclic RQ: csrc/mlx5.h */
#define KNOD_PERSIST_FMT_BNXT_P5 2	/* BCM5750x (Thor): csrc/bnxt.h */
#define KNOD_PERSIST_FMT_BNXT_P7 3	/* BCM5760x (Thor2): csrc/bnxt.h */
#define KNOD_PERSIST_FMT_MLX5_CQE_COMP 4	/* RX CQ compressed */
/* No NIC: a knod pair, the host's frames on its TX ring what is received. */
#define KNOD_PERSIST_FMT_HOST 5
/* db_key[]: what bnxt rings each of a queue's rings with, its index ORed in. */
#define KNOD_PERSIST_DB_RQ 0
#define KNOD_PERSIST_DB_RX_CQ 1
#define KNOD_PERSIST_DB_SQ 2
#define KNOD_PERSIST_DB_TX_CQ 3
#define KNOD_PERSIST_DB_KEYS 4
/* The ring buffer's layout, as net/knod.h lays it out for the NIC (the kernel
 * checks the two agree): doorbell records, then the RQ, then its CQ, then the
 * XDP SQ's CQ.
 */
#define KNOD_PERSIST_RING_RQ_DB 0
#define KNOD_PERSIST_RING_CQ_DB 64
/* The SQ's record is two counters and the NIC reads the send one, the second. */
#define KNOD_PERSIST_RING_SQ_DB (128 + 4)
#define KNOD_PERSIST_RING_TX_CQ_DB 192
#define KNOD_PERSIST_RING_RQ_OFF 4096
#define KNOD_PERSIST_RING_CQ_OFF (4096 + 8192 * 64)
#define KNOD_PERSIST_RING_TX_CQ_OFF (KNOD_PERSIST_RING_CQ_OFF + 8192 * 64)
/* u32 per SQ entry: the RQ position its packet came in on.  Nothing past it
 * goes back to the RQ until it is sent.
 */
#define KNOD_PERSIST_RING_RQPOS_OFF (KNOD_PERSIST_RING_TX_CQ_OFF + 8192 * 64)
/* A PASS ring entry: {off | len << 16} << 32 | KNOD_PERSIST_PASS_*, then a
 * word of what the packet is, KNOD_PERSIST_GSO_*.  Past the ring's last: the
 * u32 count of entries appended, which the shader writes, and this far on
 * the u32 the host has finished with.
 */
#define KNOD_PERSIST_PASS_ENTRY 16
#define KNOD_PERSIST_PASS_CC 32
/* ...and the u32 count of big frames' staging slots it has finished with. */
#define KNOD_PERSIST_PASS_SUPER_CC 36
/* Where in its PASS staging slot a packet's line starts. */
#define KNOD_PERSIST_PASS_HEAD 64
/* A big frame's staging slots, past the others: 64 KB each, so many. */
#define KNOD_PERSIST_SUPER_SHIFT 16
#define KNOD_PERSIST_SUPER_SLOTS 64
/* Past a host TX ring of n entries, at KNOD_PERSIST_HTX_ENTRY * n: the
 * host's producer and, a cache line on, the shader's consumer.  The ring is
 * past n pages.  An entry is four words: the frame's length and what it is;
 * for KNOD_PERSIST_HTX_CSUM or KNOD_PERSIST_HTX_GSO, where its headers are
 * and which segment it is; then the skb's GSO, KNOD_PERSIST_GSO_*; and for
 * a GSO segment, where the packet is whole, KNOD_PERSIST_HTX_FROM.
 */
#define KNOD_PERSIST_HTX_ENTRY 32
#define KNOD_PERSIST_HTX_PC 0
#define KNOD_PERSIST_HTX_CC 64
#define KNOD_PERSIST_HTX_LEN(e) ((e) & 0xffff)
/* Where in its slot a frame starts: the shader reads a little before it. */
#define KNOD_PERSIST_HTX_HEAD	64
/* ...and ESP of SA KNOD_PERSIST_HTX_SA() to seal on the way, its header
 * KNOD_PERSIST_HTX_ESP_OFF() bytes into the frame, the trailer and room
 * for the ICV already there.
 */
#define KNOD_PERSIST_HTX_ESP		(1ull << 16)
/* ...and already in its pool page, put there by the kernel's SDMA: nothing in
 * its slot to copy.
 */
#define KNOD_PERSIST_HTX_INPLACE	(1ull << 17)
/* ...and its inner TCP or UDP checksum the shader's to fill in, as a NIC
 * does a CHECKSUM_PARTIAL packet's: over the segment from
 * KNOD_PERSIST_HTX_L4() to the ESP trailer, and the pseudo-header of the
 * inner IPv4 header in tunnel mode (next header 4), the outer's in transport.
 */
#define KNOD_PERSIST_HTX_CSUM		(1ull << 18)
/* ...and segment KNOD_PERSIST_HTX_SEG() of a GSO packet, which the kernel
 * copied its headers and its KNOD_PERSIST_HTX_MSS() bytes of payload for
 * and nothing more: the shader sets the IP lengths, IDs and checksums, the
 * ESP sequence and IV, the TCP sequence and flags, as the stack would for
 * each, and writes the ESP trailer, KNOD_PERSIST_HTX_PAD() bytes of padding
 * and next header KNOD_PERSIST_HTX_NEXT().  The length is with the trailer
 * and the ICV.
 */
#define KNOD_PERSIST_HTX_GSO		(1ull << 19)
/* A GSO segment's fourth word: the packet whole, its GPU address in the
 * low 48 bits and its headers' length in the high 16 - the segment those
 * and its share of what follows, taken out of it by the engine instead of
 * the kernel copying them to its slot.  Zero for none.
 */
#define KNOD_PERSIST_HTX_FROM_SHIFT	48
#define KNOD_PERSIST_HTX_FROM_HDR(w)	((w) >> 48)
#define KNOD_PERSIST_HTX_FROM_ADDR(w)	((w) & ((1ull << 48) - 1))
#define KNOD_PERSIST_HTX_LAST		(1ull << 20)	/* the packet's last */
/* KNOD_PERSIST_FMT_HOST: a frame whose checksums the host vouches for.  Its
 * second word, the flow's hash.
 */
#define KNOD_PERSIST_HTX_HOST_CSUM	(1ull << 21)
/* An entry's GSO word, host TX's third and PASS's second: what the stack's
 * skb says of its segments, zero for a packet of one.
 */
#define KNOD_PERSIST_GSO_SIZE(w)	((w) & 0xffff)		/* gso_size */
#define KNOD_PERSIST_GSO_SEGS_SHIFT	16
#define KNOD_PERSIST_GSO_SEGS(w)	(((w) >> 16) & 0xffff)	/* gso_segs */
#define KNOD_PERSIST_GSO_TYPE_SHIFT	32
#define KNOD_PERSIST_GSO_TYPE(w)	(((w) >> 32) & 0xff)	/* _V4 or _V6 */
#define KNOD_PERSIST_GSO_V4		1			/* TCP over IPv4 */
#define KNOD_PERSIST_GSO_V6		2			/* TCP over IPv6 */
#define KNOD_PERSIST_GSO_HDR_SHIFT	40
#define KNOD_PERSIST_GSO_HDR(w)		(((w) >> 40) & 0xff)	/* to the payload */
#define KNOD_PERSIST_GSO_CSUM_SHIFT	48
#define KNOD_PERSIST_GSO_CSUM(w)	(((w) >> 48) & 0xff)	/* csum_start */
#define KNOD_PERSIST_GSO_CSUM_OFF_SHIFT	56
#define KNOD_PERSIST_GSO_CSUM_OFF(w)	(((w) >> 56) & 0xff)	/* csum_offset */
/* The second word. */
#define KNOD_PERSIST_HTX_L4(x)		((x) & 0xff)
#define KNOD_PERSIST_HTX_NEXT_SHIFT	8
#define KNOD_PERSIST_HTX_NEXT(x)	(((x) >> 8) & 0xff)
#define KNOD_PERSIST_HTX_SEG_SHIFT	16
#define KNOD_PERSIST_HTX_SEG(x)		(((x) >> 16) & 0xff)
#define KNOD_PERSIST_HTX_PAD_SHIFT	24
#define KNOD_PERSIST_HTX_PAD(x)		(((x) >> 24) & 3)
#define KNOD_PERSIST_HTX_MSS_SHIFT	32
#define KNOD_PERSIST_HTX_MSS(x)		(((x) >> 32) & 0xffff)
#define KNOD_PERSIST_HTX_SA_SHIFT	24
#define KNOD_PERSIST_HTX_SA(e)		(((e) >> 24) & 0xff)
#define KNOD_PERSIST_HTX_ESP_OFF_SHIFT	32
#define KNOD_PERSIST_HTX_ESP_OFF(e)	(((e) >> 32) & 0xffff)
/* A PASS entry's low half: what the NIC found of its checksums. */
#define KNOD_PERSIST_PASS_CSUM_OK	(1 << 0)	/* IP and L4 good */
#define KNOD_PERSIST_PASS_CSUM_INNER	(1 << 1)	/* the inner ones too */
/* The crypto pool's: an ESP packet it decrypted for SA
 * KNOD_PERSIST_PASS_IPSEC_SA(), and whether its ICV failed.
 */
#define KNOD_PERSIST_PASS_IPSEC		(1 << 2)
#define KNOD_PERSIST_PASS_IPSEC_FAIL	(1 << 3)
/* ...and the decrypted packet's inner TCP or UDP checksum found good. */
#define KNOD_PERSIST_PASS_IPSEC_CSUM	(1 << 4)
#define KNOD_PERSIST_PASS_IPSEC_SA_SHIFT 8
#define KNOD_PERSIST_PASS_IPSEC_SA(e)	(((e) >> 8) & 0xff)
/* KNOD_PERSIST_FMT_HOST: an XDP_TX, which with no NIC to send on comes to the
 * host as a PASS does, for it to put through the pair's other end.
 */
#define KNOD_PERSIST_PASS_TX		(1 << 16)
/* ...and a frame bigger than a staging slot, in the next big frame's slot
 * instead, which the host takes them in order from.
 */
#define KNOD_PERSIST_PASS_SUPER		(1 << 17)
/* The IPsec table's entries, a power of two of them, the most a slot holds. */
#define KNOD_PERSIST_IPSEC_SA_MAX	256
/* Where an SA is in the table: the SPI's four bytes read as a little-endian
 * word, hashed to a first slot, and the next ones after it up to the probe
 * count, wrapping at the table's mask.
 */
#define KNOD_PERSIST_IPSEC_SA_HASH(spi)	((__u32)((spi) * 0x9e3779b1u) >> 24)
#define KNOD_PERSIST_IPSEC_SA_PROBE	8
/* knod_persistent_control.gde_claim's offset. */
#define KNOD_PERSIST_CTL_CLAIM_OFF	72
#ifndef __ASSEMBLY__
#include <linux/types.h>
/* What the shader needs to run a queue's rings, one entry per queue, and what
 * it reports back and carries over in the same entry.
 */
struct knod_persistent_gde {
	__u64 ring;
	__u64 rx_dma;
	__u64 packets;
	__u64 rounds;		/* rounds that took packets */
	__u32 rq_log;
	__u32 rq_log_stride;
	__u32 cq_log;
	__u32 frag;
	__u32 headroom;
	__u32 mkey_be;
	__u32 live;		/* zero: the rings are not the accel's, waves end */
	/* Which build of the rings this is; the NIC moves it every time it
	 * builds them.  The ring state below outlives a shader, and only rings
	 * of the same generation can pick it up.
	 */
	__u32 gen;
	/* bnxt: the RQ has more entries than rq_log's, which are all that are
	 * ever posted; entry i holds page i & ((1 << rq_log) - 1).
	 */
	__u32 rq_ring_log;
	/* mlx5: an RQ entry takes 1 << rq_bufs_log packets, page i entry
	 * i >> rq_bufs_log's; rq_log counts pages.
	 */
	__u32 rq_bufs_log;
	__u64 db_key[KNOD_PERSIST_DB_KEYS];
	__u64 rx_base;		/* the RX buffer, page 0 */
	__u32 ci;		/* CQ consumer index, carried over */
	__u32 posted_gen;	/* the generation the RQ was posted for */
	__u32 pause_ack;	/* the pause value this queue parked for */
	/* A crypto pool workgroup's: it is resident, and parks are its to
	 * ack.  Zero until it starts; the host waits only on one that has.
	 */
	__u32 started;
	/* The queue's XDP SQ and its CQ, when those are the accel's too; sq
	 * zero when they are not, and XDP_TX then drops.
	 */
	__u64 sq;
	__u32 sqn;
	__u32 sq_mask;		/* WQE basic blocks - 1 */
	__u32 tx_mkey_be;	/* already big endian */
	__u32 tx_cq_log;
	__u32 tx_gen;		/* as gen, for the SQ */
	__u32 tx_mpw;		/* mlx5: XDP_TX in multi-packet WQEs */
	__u64 tx_packets;
	__u64 tx_full;		/* XDP_TX dropped for want of SQ room */
	/* The shader's: where the SQ and its CQ got to, and for which build. */
	__u32 sq_pc;
	__u32 sq_cc;
	__u32 tx_ci;
	__u32 tx_posted_gen;
	/* RX page i's data starts stagger * (i & stagger_mask) past the
	 * headroom, spreading packets over the memory channels.
	 */
	__u32 stagger;
	__u32 stagger_mask;
	/* XDP_PASS: the shader copies a packet to its slot in pass_stage -
	 * entry i's at i << pass_shift, KNOD_PERSIST_PASS_HEAD + (its RX offset
	 * & 15) into it, so that the slots of entries one after another are
	 * too - and
	 * appends {off | len << 16} << 32 | KNOD_PERSIST_PASS_CSUM_* to the
	 * queue's PASS ring, off where in its slot it is, counting them in
	 * pass_pc there and here.  Its RX page goes back to the RQ in the same
	 * round.  The host counts the ones it is done with past the ring; one
	 * that finds no slot free is dropped and counted in pass_full.
	 */
	__u64 pass_ring;
	__u64 pass_stage;
	__u32 pass_mask;
	__u32 pass_shift;
	__u32 pass_pc;
	/* ...but a frame too big for a slot, a vknod end's GSO packet, goes
	 * to the next of the KNOD_PERSIST_SUPER_SLOTS past the slots, counted
	 * here.
	 */
	__u32 super_pc;
	__u64 pass_full;
	__u32 regress_dbg[8];	/* KNOD_PERSIST_REGRESS_* */
	__u32 sync_dbg[3];	/* KNOD_PERSIST_SYNC_* */
	/* The shader's, for the host to read: the oldest RQ entry it holds -
	 * the RQ producer is that plus the RQ's size - and whether the SQ went
	 * to error.
	 */
	__u32 rq_bound;
	__u32 tx_dead;
	/* Host TX: frames the host hands the queue to send, in one host
	 * buffer: htx_mask + 1 slots a page each, then a ring of as many
	 * entries, each its slot's length in the low 16 bits, then the
	 * host's own count at KNOD_PERSIST_HTX_PC and the shader's consumer
	 * at _CC, which the host reads there.  The shader reads both here:
	 * htx_pc, which the host writes, and htx_cc, its own copy.  Frame i
	 * goes from slot i & htx_mask to the RX buffer's page
	 * htx_pool + (i & htx_pool_mask), past every page the RQ posts,
	 * and is sent from there on the queue's SQ.  As many pool pages as
	 * SQ entries or more: one is not taken again before its WQE is done.
	 * htx zero for none.
	 */
	__u64 htx;
	__u32 htx_mask;
	__u32 htx_pool;
	__u32 htx_pool_mask;
	__u32 htx_pc;
	__u32 htx_cc;
	/* With a crypto pool: the queue's job table, a struct
	 * knod_persistent_gde_jobs in VRAM, zero-filled to start.
	 */
	__u64 jobs;
};

/*
 * A round's crypto jobs, which the queue's waves and the pool's take one at
 * a time: its PASS packets, then its host frames.  The queue writes the jobs and done = 0, then state = its next
 * generation << 32 | jobs << 16, taken 0; a wave takes job taken by moving
 * taken on with a compare-and-swap of the whole word, so one that read last
 * round's word takes nothing of this one's.  A job done, its result and
 * meta written, done goes up; the round ends when done reaches jobs.
 */
/* What a job is: a PASS packet to open - or copy as it is, if it turns out
 * no ESP of an SA - or a host frame to seal.  Zero is no job: what a claim
 * returns for a packet it leaves.
 */
#define KNOD_PERSIST_GDE_JOB_OPEN	1
#define KNOD_PERSIST_GDE_JOB_SEAL	2
struct knod_persistent_gde_job {
	/* A PASS packet's: the 16 bytes it starts in, and where they go,
	 * decrypted.  A host frame's: where it is in its pool page, and its
	 * ring entry's second word.
	 */
	__u64 src;
	__u64 dst;
	/* A PASS packet's: off | len << 16, off past src, and the bytes from
	 * src to dst, a multiple of 16.  A host frame's: its ring entry's
	 * first word.
	 */
	__u32 offlen;
	__u32 copy;
	/* The result: KNOD_PERSIST_PASS_IPSEC* bits, or whether the frame
	 * may go.
	 */
	__u32 meta;
	__u32 kind;		/* KNOD_PERSIST_GDE_JOB_* */
};

/* What a KNOD_IPSEC_PROF engine times of a queue's rounds of jobs, in the
 * GPU's 100 MHz ticks, by wave 0: putting the jobs out, taking them along
 * with the pool, then waiting for the pool's last; and the rounds.
 */
#define KNOD_PERSIST_JOBS_PROF_PUT	0
#define KNOD_PERSIST_JOBS_PROF_TAKE	1
#define KNOD_PERSIST_JOBS_PROF_WAIT	2
#define KNOD_PERSIST_JOBS_PROF_ROUNDS	3
/* ...and a crypto pool workgroup's waves, in its entry's regress_dbg past
 * what gde_prof() keeps: looking for jobs, running them, and reading the
 * host's words between them; and the times round.
 */
#define KNOD_PERSIST_POOL_PROF_LOOK	4
#define KNOD_PERSIST_POOL_PROF_RUN	5
#define KNOD_PERSIST_POOL_PROF_MEET	6
#define KNOD_PERSIST_POOL_PROF_LOOPS	7

struct knod_persistent_gde_jobs {
	__u64 state;
	__u8 pad0[56];
	__u32 done;
	__u32 prof[4];		/* KNOD_PERSIST_JOBS_PROF_* */
	__u8 pad1[44];
	struct knod_persistent_gde_job job[KNOD_PERSIST_GDE_JOBS];
};

/* An inbound ESP SA, rfc4106(gcm(aes)), at the slot its SPI hashes to or
 * one probed past it.  The host fills it with active clear and sets active
 * last; the engine skips an inactive one.
 */
struct knod_persistent_ipsec_sa {
	__u32 spi;		/* the packet's four bytes, read little-endian */
	__u32 active;
	__u32 salt;		/* the key's last four bytes, as they come */
	__u32 rounds;		/* 10, 12 or 14; 0 for ChaCha20-Poly1305 */
	__u64 rk;		/* round keys, struct crypto_aes_ctx's key_enc;
				 * ChaCha20's key, eight words as they come
				 */
	__u64 hpow;		/* H^1 .. H^KNOD_PERSIST_IPSEC_HPOW, big endian */
};

struct knod_persistent_control {
	__u32 version;
	__u32 stop;
	/* Nonzero asks every queue to park at its next round boundary and ack
	 * with the same value in its pause_ack.
	 */
	__u32 pause;
	/* Nonzero: the host sleeps until PASS entries come.  The shader that
	 * next appends some clears it and interrupts with KNOD_PERSIST_PASS_IRQ.
	 */
	__u32 pass_wake;
	/* The parameter block a program runs against, fixed for the shader's
	 * lifetime.
	 */
	__u64 gde_param;
	/* Where past the program's stack the waves of a queue meet in LDS,
	 * KNOD_PERSIST_GDE_LDS_BYTES of it, and how many of them take packets.
	 */
	__u32 gde_lds;
	__u32 gde_waves;
	/* The crypto pool's: the SA table, ipsec_sa_mask + 1 entries
	 * looked up by SPI, and the AES T-tables it copies to LDS.
	 */
	__u64 ipsec_sa;
	__u64 ipsec_ttab;
	__u32 ipsec_sa_mask;
	/* The queues, workgroups 0 to gde_queues - 1 of the GDE dispatch,
	 * and the crypto pool's gde_pool workgroups, a dispatch of their
	 * own on the context's second AQL queue: entries past
	 * KNOD_PERSIST_MAX_QUEUES.  The pool has its own stop and pause, as
	 * the GDE dispatch stops and starts with the pool running on.
	 */
	__u32 gde_queues;
	__u32 gde_pool;
	__u32 pool_stop;
	__u32 pool_pause;
	__u8 reserved[4];
	/* Where the shader calls a feature's claim on the packets a program
	 * passes, KNOD_BLOB_GDE_CLAIM_*; zero, none.  At
	 * KNOD_PERSIST_CTL_CLAIM_OFF, for the engine to read.
	 */
	__u64 gde_claim;
	/* Where each queue's NIC TX doorbell is in the GPU's address space.
	 * Written once when a shader lifetime starts, zero when the NIC
	 * publishes none.
	 */
	__u64 tx_db[KNOD_PERSIST_MAX_QUEUES];
	struct knod_persistent_gde gde[KNOD_PERSIST_MAX_QUEUES +
				       KNOD_PERSIST_GDE_POOL_MAX];
};
#endif
#endif
