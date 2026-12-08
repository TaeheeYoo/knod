/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * RDNA4 (gfx12).  Its SALU, VALU and LDS encodings are RDNA3's, but for one
 * VOP3 opcode; scalar memory moves its opcode and cache bits; vector memory
 * is a 96-bit encoding of its own with RDNA3's opcodes; there is no
 * s_waitcnt, a counter each instead.  So an instruction is encoded as gfx11
 * and made gfx12 here, which can make it longer.
 *
 * gfx12 also does not hold an instruction reading an SGPR, VCC or EXEC
 * until the SALU or VALU instruction writing it is done: an instruction that
 * writes one gets an s_wait_alu after it, in its own slot.  After s_getpc_b64
 * that puts knod_getpc_tail() bytes between the address it returns and the
 * add after it, the blob's as much as the JIT's.
 */

#ifndef KNOD_GFX12_INSN_H
#define KNOD_GFX12_INSN_H

/* s_wait_alu depctr_sa_sdst(0) depctr_va_sdst(0) depctr_va_vcc(0) */
#define GFX12_S_WAIT_ALU_SGPR		0xbf88f19c
#define GFX12_S_WAIT_LOADCNT		0xbfc00000
#define GFX12_S_WAIT_STORECNT		0xbfc10000
#define GFX12_S_WAIT_DSCNT		0xbfc60000
#define GFX12_S_WAIT_KMCNT		0xbfc70000

#define GFX12_V_LSHLREV_B64		0x11f

#define GFX12_SCOPE_DEV			2
#define GFX12_TH_NT			1
#define GFX12_TH_ATOMIC_RETURN		1

/* Scalar memory (RDNA4 ISA 15.3) */
struct amdgcn_gfx12_smem {
	u64 sbase:6;
	u64 sdata:7;
	u64 op:6;
	u64 dummy1:2;
	u64 scope:2;
	u64 th:2;
	u64 dummy2:1;
	u64 encoding:6;
	u64 offset:24;
	u64 dummy3:1;
	u64 soffset:7;
};

/* Vector memory: FLAT, GLOBAL and SCRATCH (RDNA4 ISA 15.18) */
struct amdgcn_gfx12_vflat {
	u32 saddr:7;
	u32 dummy1:7;
	u32 op:8;
	u32 dummy2:2;
	u32 seg:2;
	u32 encoding:6;
	u32 vdst:8;
	u32 dummy3:10;
	u32 scope:2;
	u32 th:3;
	u32 vsrc:8;
	u32 dummy4:1;
	u32 vaddr:8;
	u32 offset:24;
};

#define GFX12_VFLAT_ENCODING		0x3b

static inline void gfx12_flat(union amdgcn_gfx11_insn *insn)
{
	struct amdgcn_gfx11_flat f = insn->flat;
	struct amdgcn_gfx12_vflat *g = (void *)insn;
	bool atomic = f.op >= GFX11_GLOBAL_ATOMIC_SWAP_B32;

	WARN_ON_ONCE(f.sve);
	memset(g, 0, sizeof(*g));
	g->saddr = f.saddr;
	g->op = f.op;
	g->seg = f.seg;
	g->encoding = GFX12_VFLAT_ENCODING;
	g->vdst = f.vdst;
	g->vsrc = f.data;
	g->vaddr = f.addr;
	/* Thirteen bits signed to twenty-four. */
	g->offset = (u32)sign_extend32(f.offset, 12);
	/* RDNA3's GLC past L0 is a device-scope access; on an atomic it is
	 * whether it returns.  SLC is the non-temporal hint.  DLC was RDNA3's
	 * MALL, which RDNA4 runs by itself.
	 */
	if (atomic) {
		g->th = f.glc ? GFX12_TH_ATOMIC_RETURN : 0;
	} else {
		g->scope = f.glc ? GFX12_SCOPE_DEV : 0;
		g->th = f.slc ? GFX12_TH_NT : 0;
	}
}

static inline void gfx12_smem(union amdgcn_gfx11_insn *insn)
{
	struct amdgcn_gfx11_smem s = insn->smem;
	struct amdgcn_gfx12_smem *g = (void *)insn;

	memset(g, 0, sizeof(*g));
	g->sbase = s.sbase;
	g->sdata = s.sdata;
	g->op = s.op;
	g->scope = s.glc ? GFX12_SCOPE_DEV : 0;
	g->encoding = GFX11_SMEM_ENCODING;
	g->offset = (u32)sign_extend32(s.offset, 20);
	g->soffset = s.soffset;
}

/* s_waitcnt's counters, each its own wait: loads (VM), and LDS and scalar
 * memory (LGKM).  A field all ones is no wait.
 */
static inline u32 gfx12_waitcnt(u32 *dw, u32 simm16)
{
	u32 vm = simm16 >> 10 & 0x3f, lgkm = simm16 >> 4 & 0x3f, n = 0;

	if (vm != 0x3f)
		dw[n++] = GFX12_S_WAIT_LOADCNT | vm;
	if (lgkm != 0x3f) {
		dw[n++] = GFX12_S_WAIT_DSCNT | lgkm;
		dw[n++] = GFX12_S_WAIT_KMCNT | lgkm;
	}
	return n * 4;
}

/* Whether a gfx11-encoded instruction writes an SGPR, VCC or EXEC. */
static inline bool gfx12_writes_sgpr(const union amdgcn_gfx11_insn *insn,
				     enum amdgcn_insn_type type)
{
	switch (type) {
	case AMDGCN_INSN_TYPE_SOP1:
		return insn->sop1.op != GFX11_S_SETPC_B64 &&
		       insn->sop1.op != GFX11_S_SWAPPC_B64;
	case AMDGCN_INSN_TYPE_SOP2:
	case AMDGCN_INSN_TYPE_VOPC:
	case AMDGCN_INSN_TYPE_VOP3B:
		return true;
	case AMDGCN_INSN_TYPE_VOP2:
		return insn->vop2.op == GFX11_V_ADD_CO_CI_U32 ||
		       insn->vop2.op == GFX11_V_SUB_CO_CI_U32 ||
		       insn->vop2.op == GFX11_V_SUBREV_CO_CI_U32;
	default:
		return false;
	}
}

/* @insn, encoded for gfx11 in @size bytes, made gfx12: its size now. */
static inline u32 gfx12_from_gfx11(union amdgcn_gfx11_insn *insn, u32 size,
				   enum amdgcn_insn_type type)
{
	u32 *dw = (u32 *)insn;

	switch (type) {
	case AMDGCN_INSN_TYPE_FLAT:
		gfx12_flat(insn);
		return 12;
	case AMDGCN_INSN_TYPE_SMEM:
		gfx12_smem(insn);
		return 8;
	case AMDGCN_INSN_TYPE_SOPP:
		if (insn->sopp.op == GFX11_S_WAITCNT)
			return gfx12_waitcnt(dw, insn->sopp.simm16);
		WARN_ON_ONCE(insn->sopp.op == GFX11_S_BARRIER);
		return size;
	case AMDGCN_INSN_TYPE_SOPK:
		if (insn->sopk.op == GFX11_S_WAITCNT_VSCNT) {
			dw[0] = GFX12_S_WAIT_STORECNT | insn->sopk.simm16;
			return 4;
		}
		break;
	case AMDGCN_INSN_TYPE_VOP3A:
		if (insn->vop3.op == GFX11_V_LSHLREV_B64)
			insn->vop3.op = GFX12_V_LSHLREV_B64;
		break;
	default:
		break;
	}

	if (gfx12_writes_sgpr(insn, type)) {
		dw[size / 4] = GFX12_S_WAIT_ALU_SGPR;
		size += 4;
	}
	return size;
}

#endif
