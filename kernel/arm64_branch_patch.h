// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

#ifndef __H_ARM64_BRANCH_PATCH
#define __H_ARM64_BRANCH_PATCH

#include <linux/version.h>
#include <linux/uaccess.h>
#include <asm/insn.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
#include <asm/text-patching.h>
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 14, 0)
#include <asm/patching.h>
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(4, 2, 0) || defined(MODULE)
__weak s32 aarch64_get_branch_offset(u32 insn)
{
	// 26-bit signed relative jump offset
	// FC, D, E, F, so 3
	s32 imm26 = insn & 0x03FFFFFF;

	// in case of backward jumps
	if (imm26 & 0x02000000)
		imm26 |= 0xFC000000;

	// 4-byte word count to byte delta
	return imm26 * 4;
}
#endif

/**
 * arm64_branch_patch(): hunt and patch all b or bl insn found within target
 *
 * @target_callsite: callsite on where to start scanning for (ptr / fn_ptr)
 * @target_width: how far to scan for (bytes / ptrdiff)
 * @symbol_addr: symbol being called to look for at the site (fn_ptr)
 * @hook_addr: symbol to redirect "b symbol_addr" to (fn_ptr)
 * @type: branch type to look for. 1: b, 2: bl, 3: b or bl
 *
 * CONTEXT:
 * - do NOT call inside atomic context! (aarch64_insn_patch_text calls stop_machine)
 * - safe to run early or within kernel threads.
 *
 * NOTES:
 * - both symbol_addr and hook_addr must be inside +/-128MB ptrdiff to callsite! else ret -ERANGE
 * - if target bl not found within target_width, ret -ENOENT
 * - returns 0 on success.
 * - preserves instruction type (e.g., 'BL' becomes a 'BL' to the hook, and 'B' becomes a 'B' to the hook).
 * 
 */
#define BRANCH_TYPE_B		1
#define BRANCH_TYPE_BL		2
#define BRANCH_TYPE_B_OR_BL	3

#define FGP_AARCH64_NOP		0xd503201fU
#define FGP_AARCH64_BTI_C	0xd503245fU
#define FGP_AARCH64_BTI_MASK	0xffffff3fU
#define FGP_AARCH64_BTI_VAL	0xd503241fU
#define FGP_AARCH64_BR_X16	0xd61f0200U
#define FGP_AARCH64_RET_X16	0xd65f0200U

#define FGP_INLINE_PROLOGUE_INSNS 6U
#define FGP_INLINE_PROLOGUE_BYTES (FGP_INLINE_PROLOGUE_INSNS * sizeof(uint32_t))

/* Emit 4-instruction 64-bit immediate materialization into general register rd (0..30). */
static inline void fgp_arm64_emit_mov64(uint32_t *out, uint32_t rd, uint64_t val)
{
	rd &= 0x1fU;
	out[0] = 0xd2800000U | (((uint32_t)((val >>  0) & 0xffffU)) << 5) | rd; /* movz Xd, #imm0 */
	out[1] = 0xf2a00000U | (((uint32_t)((val >> 16) & 0xffffU)) << 5) | rd; /* movk Xd, #imm16, lsl #16 */
	out[2] = 0xf2c00000U | (((uint32_t)((val >> 32) & 0xffffU)) << 5) | rd; /* movk Xd, #imm32, lsl #32 */
	out[3] = 0xf2e00000U | (((uint32_t)((val >> 48) & 0xffffU)) << 5) | rd; /* movk Xd, #imm48, lsl #48 */
}

/*
 * Decode PC-relative branch target for any A64 direct/conditional branch.
 * Returns true and stores destination in *target_out if `insn` is a PC-relative branch.
 */
static inline bool fgp_arm64_decode_branch_target(uintptr_t pc, uint32_t insn, uintptr_t *target_out)
{
	int64_t off;

	if ((insn & 0x7c000000U) == 0x14000000U) {
		/* B / BL: signed imm26 << 2 */
		int32_t imm26 = (int32_t)(insn & 0x03ffffffU);
		if (imm26 & 0x02000000)
			imm26 |= (int32_t)0xfc000000U;
		off = (int64_t)imm26 << 2;
		*target_out = (uintptr_t)((int64_t)pc + off);
		return true;
	}
	if ((insn & 0xff000010U) == 0x54000000U || (insn & 0x7e000000U) == 0x34000000U) {
		/* B.cond / CBZ / CBNZ: signed imm19 << 2 */
		int32_t imm19 = (int32_t)((insn >> 5) & 0x7ffffU);
		if (imm19 & 0x00040000)
			imm19 |= (int32_t)0xfff80000U;
		off = (int64_t)imm19 << 2;
		*target_out = (uintptr_t)((int64_t)pc + off);
		return true;
	}
	if ((insn & 0x7e000000U) == 0x36000000U) {
		/* TBZ / TBNZ: signed imm14 << 2 */
		int32_t imm14 = (int32_t)((insn >> 5) & 0x3fffU);
		if (imm14 & 0x00002000)
			imm14 |= (int32_t)0xffffc000U;
		off = (int64_t)imm14 << 2;
		*target_out = (uintptr_t)((int64_t)pc + off);
		return true;
	}
	return false;
}

/*
 * Validate and relocate one stolen A64 prologue instruction from `orig_pc` into `out`.
 * - Position-independent instructions (HINT/BTI/PACIASP, MRS, ALU, stack/reg loads & stores)
 *   are copied verbatim (1 instruction).
 * - ADR / ADRP are relocated to 4-instruction movz/movk sequences (rejecting Rd == x16).
 * - All PC-relative branches, literal loads, exception/system-write instructions are rejected
 *   so Tier-2 inline hook cleanly declines rather than risking mis-relocation.
 * Returns number of emitted instructions (1 or 4), or -EOPNOTSUPP on unsafe instruction.
 */
static inline int fgp_arm64_relocate_prologue_insn(uintptr_t orig_pc, uint32_t insn,
						   uint32_t *out, unsigned int cap)
{
	/* Unallocated / UDF (op0 = 0000) */
	if ((insn & 0x1e000000U) == 0x00000000U)
		return -EOPNOTSUPP;

	/* Branches, Exception Generating and System instructions: op0 = 101x */
	if ((insn & 0x1c000000U) == 0x14000000U) {
		/* Allow HINT family (NOP, BTI, PACIASP, PACIBSP, etc.) and MRS (e.g. sp_el0/tpidr_el1) */
		if ((insn & 0xfffff01fU) == 0xd503201fU ||
		    ((insn & 0xfff00000U) == 0xd5300000U && (insn & 0x1fU) != 16U)) {
			if (cap < 1U)
				return -ENOSPC;
			out[0] = insn;
			return 1;
		}
		return -EOPNOTSUPP;
	}

	/* PC-relative literal loads (LDR literal / LDRSW literal / PRFM literal / FP literal) */
	if ((insn & 0x3b000000U) == 0x18000000U)
		return -EOPNOTSUPP;

	/* Reserve x16 for trampoline jump-back: decline any non-HINT instruction writing Rd=x16 or LDP/LDXP Rt2=x16 */
	if ((insn & 0x1fU) == 16U)
		return -EOPNOTSUPP;
	if (((insn & 0x3e400000U) == 0x28400000U || (insn & 0x3f600000U) == 0x08600000U) &&
	    ((insn >> 10) & 0x1fU) == 16U)
		return -EOPNOTSUPP;

	/* ADR / ADRP: relocate to position-independent 4-insn movz/movk */
	if ((insn & 0x1f000000U) == 0x10000000U) {
		uint32_t rd = insn & 0x1fU;
		uint32_t immlo = (insn >> 29) & 0x3U;
		uint32_t immhi = (insn >> 5) & 0x7ffffU;
		int64_t imm21 = (int64_t)((immhi << 2) | immlo);
		uint64_t target;

		if (imm21 & (1LL << 20))
			imm21 |= ~((1LL << 21) - 1LL);

		if (rd == 31U) {
			/* ADR/ADRP XZR is an architectural NOP */
			if (cap < 1U)
				return -ENOSPC;
			out[0] = FGP_AARCH64_NOP;
			return 1;
		}

		if (insn & 0x80000000U)
			target = ((uint64_t)orig_pc & ~0xfffULL) + (uint64_t)(imm21 << 12); /* ADRP */
		else
			target = (uint64_t)orig_pc + (uint64_t)imm21; /* ADR */

		if (cap < 4U)
			return -ENOSPC;
		fgp_arm64_emit_mov64(out, rd, target);
		return 4;
	}

	/* All remaining A64 instructions (ALU imm/reg, stack/base-reg loads & stores) are PC-independent */
	if (cap < 1U)
		return -ENOSPC;
	out[0] = insn;
	return 1;
}

/*
 * Under CONFIG_CFI_CLANG=y (Linux 5.10/5.15 jump-table CFI), taking the address
 * of a function in C yields its 4-byte (`b target`) or 8-byte BTI (`bti c; b target`)
 * `.cfi_jt` jump-table stub instead of the real function body. Unwrap it so branch
 * patching scans and targets real code on both CFI and non-CFI/kCFI kernels.
 */
static noinline uintptr_t fgp_unwrap_cfi_jt(uintptr_t addr)
{
	uint32_t insn = 0;

	if (!addr)
		return 0;

	if (copy_from_kernel_nofault(&insn, (void *)addr, sizeof(insn)))
		return addr;

	if (aarch64_insn_is_b(insn))
		return addr + aarch64_get_branch_offset(insn);

	if ((insn & FGP_AARCH64_BTI_MASK) == FGP_AARCH64_BTI_VAL) {
		uint32_t insn2 = 0;
		if (!copy_from_kernel_nofault(&insn2, (void *)(addr + sizeof(uint32_t)), sizeof(insn2)) &&
		    aarch64_insn_is_b(insn2))
			return (addr + sizeof(uint32_t)) + aarch64_get_branch_offset(insn2);
	}

	return addr;
}

/*
 * Collect up to `max_out` unique external `b` or `bl` branch targets inside a
 * small syscall wrapper (e.g. ThinLTO + PAC/SCS outlined `__arm64_sys_*` ->
 * `__do_sys_*.llvm.*`), skipping cold-path failures when callers probe them.
 */
static noinline unsigned int fgp_collect_ext_branches(uintptr_t start_addr, ptrdiff_t width,
						      uintptr_t exclude_addr,
						      uintptr_t *out, unsigned int max_out)
{
	uintptr_t end_addr = start_addr + width;
	uintptr_t curr = start_addr;
	unsigned int count = 0;

	while (curr < end_addr && count < max_out) {
		uint32_t insn = 0;
		if (!copy_from_kernel_nofault(&insn, (void *)curr, sizeof(insn)) &&
		    (aarch64_insn_is_b(insn) || aarch64_insn_is_bl(insn))) {
			uintptr_t dst = curr + aarch64_get_branch_offset(insn);
			if ((dst < start_addr || dst >= end_addr) && dst != exclude_addr) {
				uintptr_t unwrapped = fgp_unwrap_cfi_jt(dst);
				bool dup = false;
				unsigned int i;
				for (i = 0; i < count; i++) {
					if (out[i] == unwrapped) {
						dup = true;
						break;
					}
				}
				if (!dup && unwrapped != exclude_addr)
					out[count++] = unwrapped;
			}
		}
		curr += sizeof(uint32_t);
	}

	return count;
}

nodiscard static noinline int arm64_branch_patch(uintptr_t target_callsite, ptrdiff_t target_width, uintptr_t symbol_addr, uintptr_t hook_addr, uint8_t type)
{
	if (!target_callsite || !symbol_addr) {
		pr_info("%s: no callsite or symbol addr specified!\n", __func__);
		return -EINVAL;
	}

	might_sleep();

	constexpr ptrdiff_t bl_max_delta = (1L << 25) * sizeof(uint32_t); // 26 bits signed * insn size
	uintptr_t start_addr = (uintptr_t)target_callsite;
	uintptr_t end_addr = start_addr + target_width;

	ptrdiff_t hook_to_start = (ptrdiff_t)hook_addr - (ptrdiff_t)start_addr;
	ptrdiff_t hook_to_end = (ptrdiff_t)hook_addr - (ptrdiff_t)end_addr;
	if (__builtin_labs(hook_to_start) >= bl_max_delta || __builtin_labs(hook_to_end) >= bl_max_delta) {
		pr_info("%s: scan window start: 0x%lx end: 0x%lx out of range to hook: 0x%lx!\n", __func__, start_addr, end_addr, hook_addr);
		return -ERANGE;
	}
//	pr_info("%s: scan window start: 0x%lx end: 0x%lx in range to hook: 0x%lx deltas: %ld / %ld \n", __func__, start_addr, end_addr, hook_addr, hook_to_start, hook_to_end);

	uintptr_t curr_addr = start_addr;
	uint32_t raw_instruction; // arm64 wordsize
	unsigned int patched = 0;

start_scan:
	if (curr_addr >= end_addr)
		goto bail;

	if (!!copy_from_kernel_nofault(&raw_instruction, (void *)curr_addr, sizeof(uint32_t)))
		goto step_up;

	// aarch64_insn_is_##abbr, arch/arm64/include/asm/insn.h
	switch (type) {
	case BRANCH_TYPE_BL:
		if (!aarch64_insn_is_bl(raw_instruction))
			goto step_up;
		break;
	case BRANCH_TYPE_B:
		if (!aarch64_insn_is_b(raw_instruction))
			goto step_up;
		break;
	case BRANCH_TYPE_B_OR_BL:
		if (!aarch64_insn_is_bl(raw_instruction) && !aarch64_insn_is_b(raw_instruction))
			goto step_up;
		break;
	default:
		return -EINVAL;
	}

	// signed
	long offset = aarch64_get_branch_offset(raw_instruction);
	uintptr_t calculated_destination = curr_addr + offset;

	if (calculated_destination != symbol_addr)
		goto step_up;

	pr_info("%s: found call site at 0x%lx w/ .inst 0x%x \n", __func__, curr_addr, raw_instruction);

	ptrdiff_t delta = hook_addr - curr_addr;
	if (__builtin_labs(delta) >= bl_max_delta) {
		__builtin_unreachable(); // see range check above
		pr_info("%s: callsite 0x%lx to hook 0x%lx out of range! (delta: %ld bytes)\n",  __func__, curr_addr, hook_addr, delta);
		return -ERANGE;
	}

	pr_info("%s: callsite 0x%lx to hook 0x%lx inside range! (delta: %ld bytes)\n",  __func__, curr_addr, hook_addr, delta);

	uint32_t insn;
	if (aarch64_insn_is_bl(raw_instruction))
		insn = aarch64_insn_gen_branch_imm(curr_addr, hook_addr, AARCH64_INSN_BRANCH_LINK);
	else
		insn = aarch64_insn_gen_branch_imm(curr_addr, hook_addr, AARCH64_INSN_BRANCH_NOLINK);

	if (insn == AARCH64_BREAK_FAULT) {
		pr_info("%s: failed to encode branch from 0x%lx to 0x%lx\n", __func__, curr_addr, hook_addr);
		return -EINVAL;
	}

	void *arr_addr[] = { (void*)curr_addr };
	uint32_t arr_insn[] = { insn };

	int res = aarch64_insn_patch_text(arr_addr, arr_insn, 1);
	pr_info("%s: patched callsite: 0x%lx ret: %d\n", __func__, curr_addr, res);
	if (res)
		return res;
	patched++;

step_up:
	curr_addr = curr_addr + sizeof(uint32_t);
	goto start_scan;

bail:
	if (!patched) {
		pr_info("%s: callsite instruction not found!\n", __func__);
		return -ENOENT;
	}

	if (patched > 1)
		pr_info("%s: patch count: %d\n", __func__, patched);
	return 0;
}

#define arm64_b_patch(tgt, width, symaddr, hookaddr)		arm64_branch_patch(tgt, width, symaddr, hookaddr, BRANCH_TYPE_B)
#define arm64_bl_patch(tgt, width, symaddr, hookaddr)		arm64_branch_patch(tgt, width, symaddr, hookaddr, BRANCH_TYPE_BL)
#define arm64_b_or_bl_patch(tgt, width, symaddr, hookaddr)	arm64_branch_patch(tgt, width, symaddr, hookaddr, BRANCH_TYPE_B_OR_BL)

#endif // __H_ARM64_BRANCH_PATCH
