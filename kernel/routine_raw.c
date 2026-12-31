// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wpragmas"

#if defined(__GNUC__) && !defined(__clang__)
#define KEEP_SYMBOL_NO_TAIL __attribute__((used)) noinline __attribute__((optimize("no-optimize-sibling-calls")))
#else
#define KEEP_SYMBOL_NO_TAIL __attribute__((used)) noinline __attribute__((disable_tail_calls))
#endif

#ifdef MODULE /* trampoline patched to real find_user() at init */
#define FGP_ORIG_STUB_MAX_INSNS 5U
__asm__ (
	"\n .text"
	"\n .p2align 2"
	"\n .global gp_orig_find_user"
	"\n gp_orig_find_user:"
	"\n hint #34"	/* bti c (NOP on pre-v8.5, valid landing pad on v8.5+ BTI) */
	"\n nop"	/* +4:  b find_user (Tier 1) or movz x16 (long-range) */
	"\n nop"	/* +8:  movk x16, lsl #16 */
	"\n nop"	/* +12: movk x16, lsl #32 */
	"\n nop"	/* +16: movk x16, lsl #48 */
	"\n nop"	/* +20: br x16 */
	"\n brk #1"
);
extern struct user_struct *gp_orig_find_user(kuid_t uid);
#else /* ! MODULE */
extern struct user_struct *find_user(kuid_t uid);
#define gp_orig_find_user find_user
#endif /* ! MODULE */

KEEP_SYMBOL_NO_TAIL struct user_struct *gphook_find_user(kuid_t uid)
{
	/*
	 * Swap uid to INVALID_UID before calling real find_user().
	 * This eliminates any timing side-channel between running and
	 * non-running hidden UIDs and avoids refcounting real user_structs.
	 */
	uid = fgp_filter_uid(uid);
	asm volatile("" : "+r"(uid.val));

	struct user_struct *ret = gp_orig_find_user(uid);
	asm volatile("" : "+r"(ret));
	return ret;
}

#pragma GCC diagnostic pop
#undef KEEP_SYMBOL_NO_TAIL

#define estimate_sz (512 * 4)

struct fgp_syscall_group {
	const char *const names[3];
};

static const struct fgp_syscall_group priority_syscall_groups[] = {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0)
	{ { "__arm64_sys_getpriority", "__do_sys_getpriority", "__se_sys_getpriority" } },
	{ { "__arm64_sys_setpriority", "__do_sys_setpriority", "__se_sys_setpriority" } },
	{ { "__arm64_sys_ioprio_set",  "__do_sys_ioprio_set",  "__se_sys_ioprio_set"  } },
	{ { "__arm64_sys_ioprio_get",  "__do_sys_ioprio_get",  "__se_sys_ioprio_get"  } },
#else
	{ { "sys_getpriority", NULL, NULL } },
	{ { "sys_setpriority", NULL, NULL } },
	{ { "sys_ioprio_set",  NULL, NULL } },
	{ { "sys_ioprio_get",  NULL, NULL } },
#endif
};

/*
 * On mainline/GKI ARM64 kernels, 32-bit compat entries for getpriority/setpriority/
 * ioprio_set/ioprio_get dispatch directly to __arm64_sys_*. Probe optional compat
 * wrapper symbols as well in case a custom/vendor kernel emits separate wrappers.
 */
static const char *const compat_priority_syscalls[] = {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0)
	"__arm64_compat_sys_getpriority",
	"__arm64_compat_sys_setpriority",
	"__arm64_compat_sys_ioprio_set",
	"__arm64_compat_sys_ioprio_get",
#else
	"compat_sys_getpriority",
	"compat_sys_setpriority",
	"compat_sys_ioprio_set",
	"compat_sys_ioprio_get",
#endif
};

#define MAX_PATCHED_CALLSITES (ARRAY_SIZE(priority_syscall_groups) + ARRAY_SIZE(compat_priority_syscalls))
static uintptr_t patched_callsites[MAX_PATCHED_CALLSITES];
static size_t patched_callsite_sizes[MAX_PATCHED_CALLSITES];
static uintptr_t patched_orig_targets[MAX_PATCHED_CALLSITES];
static unsigned int patched_callsite_count = 0;
static uintptr_t fgp_raw_hook_addr = 0;

#ifdef MODULE
static uintptr_t gp_orig_stub_site = 0;
static unsigned int gp_orig_stub_insns = 0;

/* Tier-2 core .text linker alignment veneer state (for > +/-128MB module placement) */
static uintptr_t fgp_veneer_addr = 0;
static uint32_t fgp_veneer_orig_word = 0;

static int fgp_patch_orig_trampoline_insns(const uint32_t *insns, unsigned int count)
{
	uintptr_t stub_entry = fgp_unwrap_cfi_jt((uintptr_t)&gp_orig_find_user);
	uintptr_t site = stub_entry + sizeof(uint32_t); /* right after hint #34 */
	void *addrs[FGP_ORIG_STUB_MAX_INSNS];
	uint32_t local_insns[FGP_ORIG_STUB_MAX_INSNS];
	unsigned int i;
	int ret;

	if (!count || count > FGP_ORIG_STUB_MAX_INSNS)
		return -EINVAL;

	for (i = 0; i < count; i++) {
		uint32_t cur = 0;
		uintptr_t addr = site + i * sizeof(uint32_t);
		if (copy_from_kernel_nofault(&cur, (void *)addr, sizeof(cur)) || cur != FGP_AARCH64_NOP) {
			pr_info("%s: unexpected trampoline insn 0x%x at 0x%lx (slot %u)\n",
				__func__, cur, addr, i);
			return -EFAULT;
		}
		addrs[i] = (void *)addr;
		local_insns[i] = insns[i];
	}

	ret = aarch64_insn_patch_text(addrs, local_insns, (int)count);
	if (ret)
		return ret;

	gp_orig_stub_site = site;
	gp_orig_stub_insns = count;
	return 0;
}

static int fgp_patch_orig_trampoline(uintptr_t target_addr)
{
	constexpr ptrdiff_t bl_max_delta = (1L << 25) * sizeof(uint32_t);
	uintptr_t stub_entry = fgp_unwrap_cfi_jt((uintptr_t)&gp_orig_find_user);
	uintptr_t site = stub_entry + sizeof(uint32_t);
	ptrdiff_t delta = (ptrdiff_t)target_addr - (ptrdiff_t)site;

	if (__builtin_labs(delta) < bl_max_delta) {
		uint32_t insn = aarch64_insn_gen_branch_imm(site, target_addr, AARCH64_INSN_BRANCH_NOLINK);
		if (insn == AARCH64_BREAK_FAULT)
			return -EINVAL;
		return fgp_patch_orig_trampoline_insns(&insn, 1U);
	}

	/* Long-range trampoline via x16 (BTI c compatible with BR x16) */
	uint32_t insns[5];
	fgp_arm64_emit_mov64(insns, 16U, (uint64_t)target_addr);
	insns[4] = FGP_AARCH64_BR_X16;
	return fgp_patch_orig_trampoline_insns(insns, 5U);
}

static void fgp_unpatch_orig_trampoline(void)
{
	void *addrs[FGP_ORIG_STUB_MAX_INSNS];
	uint32_t insns[FGP_ORIG_STUB_MAX_INSNS];
	unsigned int i;

	if (!gp_orig_stub_site || !gp_orig_stub_insns || gp_orig_stub_insns > FGP_ORIG_STUB_MAX_INSNS)
		return;

	for (i = 0; i < gp_orig_stub_insns; i++) {
		addrs[i] = (void *)(gp_orig_stub_site + i * sizeof(uint32_t));
		insns[i] = FGP_AARCH64_NOP;
	}

	aarch64_insn_patch_text(addrs, insns, (int)gp_orig_stub_insns);
	gp_orig_stub_site = 0;
	gp_orig_stub_insns = 0;
}

#define FGP_VENEER_MAX_GAP_BYTES	(2UL << 20) /* Support up to 2MB SEGMENT_ALIGN kernels */
#define FGP_VENEER_MAX_SCAN_BYTES	65536U      /* Cap backward scan per region to 64KB */

struct fgp_addr_range {
	uintptr_t start;
	uintptr_t end;
};

struct fgp_veneer_ctx {
	uintptr_t stext;
	uintptr_t etext;
	uintptr_t anchor;
	struct fgp_addr_range excl[5];
	unsigned int excl_cnt;
};

static void fgp_veneer_add_excl(struct fgp_veneer_ctx *ctx, uintptr_t start, uintptr_t end)
{
	if (!start || start >= ctx->etext || ctx->excl_cnt >= ARRAY_SIZE(ctx->excl))
		return;
	if (!end) {
		/* Conservative fallback when *_start exists without *_end */
		end = (ctx->etext - start < 65536U) ? ctx->etext : (start + 65536U);
	}
	if (end <= start)
		return;
	ctx->excl[ctx->excl_cnt].start = start;
	ctx->excl[ctx->excl_cnt].end = end;
	ctx->excl_cnt++;
}

static bool fgp_veneer_overlaps_excl(const struct fgp_veneer_ctx *ctx,
				     uintptr_t start, uintptr_t end)
{
	unsigned int i;
	for (i = 0; i < ctx->excl_cnt; i++) {
		if (start < ctx->excl[i].end && end > ctx->excl[i].start)
			return true;
	}
	return false;
}

static bool fgp_is_empty_symbol_gap(uintptr_t gap_start, uintptr_t gap_end)
{
	unsigned long sz = 0, off = 0;

	if (!gap_start || !gap_end || gap_end <= gap_start ||
	    (gap_end - gap_start) > FGP_VENEER_MAX_GAP_BYTES)
		return false;
	if (!kallsyms_lookup_size_offset(gap_start, &sz, &off))
		return false;
	return off == 0 && gap_start + sz == gap_end;
}

/*
 * Single-pass backward scan inside [gap_start, gap_end) (capped to the final 64KB)
 * on 32-byte aligned boundaries requiring every word in [slot - lead_guard, slot + 32)
 * to match `want_fill` exactly (0x00000000 UDF#0 preferred, NOP as fallback).
 */
static bool fgp_veneer_scan_range_fill(const struct fgp_veneer_ctx *ctx,
				       uintptr_t gap_start, uintptr_t gap_end,
				       size_t lead_guard, bool require_sym_end_at_etext,
				       uint32_t want_fill, uintptr_t *slot_out)
{
	constexpr ptrdiff_t bl_max_delta = (1L << 25) * sizeof(uint32_t);
	uintptr_t scan_floor = gap_start;
	uintptr_t slot;

	if (!gap_start || !gap_end || gap_end <= gap_start)
		return false;
	if (gap_start < ctx->stext || gap_end > ctx->etext)
		return false;
	if ((gap_end - gap_start) < lead_guard + FGP_VENEER_SLOT_STRIDE)
		return false;
	if ((gap_end - gap_start) > FGP_VENEER_MAX_SCAN_BYTES)
		scan_floor = gap_end - FGP_VENEER_MAX_SCAN_BYTES;

	slot = (gap_end - FGP_VENEER_SLOT_STRIDE) & ~(uintptr_t)(FGP_VENEER_SLOT_STRIDE - 1U);
	while (slot >= scan_floor + lead_guard) {
		uintptr_t win_start = slot - lead_guard;
		uintptr_t win_end = slot + FGP_VENEER_SLOT_STRIDE;
		uintptr_t p;
		bool ok = true;

		if (fgp_veneer_overlaps_excl(ctx, win_start, win_end))
			goto next_slot;

		if (ctx->anchor && __builtin_labs((ptrdiff_t)slot - (ptrdiff_t)ctx->anchor) >= bl_max_delta)
			goto next_slot;

		if (require_sym_end_at_etext) {
			unsigned long sym_sz = 0, sym_off = 0;
			if (!kallsyms_lookup_size_offset(slot, &sym_sz, &sym_off) ||
			    sym_off < lead_guard ||
			    (slot - sym_off) + sym_sz != ctx->etext)
				goto next_slot;
		}

		for (p = win_start; p < win_end; p += sizeof(uint32_t)) {
			uint32_t w = 0;
			if (copy_from_kernel_nofault(&w, (void *)p, sizeof(w)) || w != want_fill) {
				ok = false;
				break;
			}
		}

		if (ok) {
			*slot_out = slot;
			return true;
		}

next_slot:
		if (slot < FGP_VENEER_SLOT_STRIDE)
			break;
		slot -= FGP_VENEER_SLOT_STRIDE;
	}

	return false;
}

/*
 * Two-pass linker alignment scanner: strictly prefer pure 0x00000000 (UDF #0,
 * impossible as live executable code) and only fall back to NOP fill if absent.
 */
static bool fgp_veneer_scan_range(const struct fgp_veneer_ctx *ctx,
				  uintptr_t gap_start, uintptr_t gap_end,
				  size_t lead_guard, bool require_sym_end_at_etext,
				  uintptr_t *slot_out, uint32_t *fill_out)
{
	if (fgp_veneer_scan_range_fill(ctx, gap_start, gap_end, lead_guard,
				       require_sym_end_at_etext, 0U, slot_out)) {
		*fill_out = 0U;
		return true;
	}
	if (fgp_veneer_scan_range_fill(ctx, gap_start, gap_end, lead_guard,
				       require_sym_end_at_etext, FGP_AARCH64_NOP, slot_out)) {
		*fill_out = FGP_AARCH64_NOP;
		return true;
	}
	return false;
}

/*
 * Locate and populate a 24-byte pure-instruction veneer in verified dead linker
 * alignment padding inside [_stext, _etext), using ONLY aarch64_insn_patch_text
 * (zero extra unexported allocator symbols, zero /proc/vmallocinfo RX pages,
 * 100% BTI-c + XOM compatible, and keeps all syscall hooks single-4B atomic BLs).
 */
static int fgp_veneer_install(uintptr_t anchor_addr, uintptr_t hook_addr, uintptr_t *veneer_out)
{
	struct fgp_veneer_ctx ctx = { 0 };
	uintptr_t hyp_idmap_start = kallsyms_lookup_name("__hyp_idmap_text_start");
	uintptr_t hyp_start = kallsyms_lookup_name("__hyp_text_start");
	uintptr_t hyp_end = kallsyms_lookup_name("__hyp_text_end");
	uintptr_t kprobes_end = kallsyms_lookup_name("__kprobes_text_end");
	uintptr_t idmap_start = kallsyms_lookup_name("__idmap_text_start");
	uintptr_t idmap_end = kallsyms_lookup_name("__idmap_text_end");
	uintptr_t tramp_start = kallsyms_lookup_name("__entry_tramp_text_start");
	uintptr_t tramp_end = kallsyms_lookup_name("__entry_tramp_text_end");
	uintptr_t hib_start = kallsyms_lookup_name("__hibernate_exit_text_start");
	uintptr_t hib_end = kallsyms_lookup_name("__hibernate_exit_text_end");
	uintptr_t slot = 0;
	uint32_t orig_fill = 0;
	bool found = false;
	const char *region = NULL;
	void *addrs[FGP_VENEER_INSNS];
	uint32_t insns[FGP_VENEER_INSNS];
	unsigned int i;
	int ret;

	ctx.stext = kallsyms_lookup_name("_stext");
	ctx.etext = kallsyms_lookup_name("_etext");
	ctx.anchor = anchor_addr;

	if (!ctx.stext || !ctx.etext || ctx.etext <= ctx.stext || (ctx.etext & 0xfffU) != 0U) {
		pr_info("%s: invalid kernel text bounds [_stext=0x%lx, _etext=0x%lx)\n",
			__func__, ctx.stext, ctx.etext);
		return -ENOENT;
	}

	fgp_veneer_add_excl(&ctx, hyp_idmap_start, hyp_end);
	fgp_veneer_add_excl(&ctx, hyp_start, hyp_end);
	fgp_veneer_add_excl(&ctx, idmap_start, idmap_end);
	fgp_veneer_add_excl(&ctx, tramp_start, tramp_end);
	fgp_veneer_add_excl(&ctx, hib_start, hib_end);

	/* Gap 1 (6.1~6.18 primary): [__hyp_text_end, _etext) pure SEGMENT_ALIGN tail */
	if (!found && fgp_is_empty_symbol_gap(hyp_end, ctx.etext)) {
		found = fgp_veneer_scan_range(&ctx, hyp_end, ctx.etext, 32U, false, &slot, &orig_fill);
		if (found)
			region = "hyp_end.._etext";
	}

	/* Gap 2 (5.10~6.18 KVM pre-hyp ALIGN(PAGE_SIZE)): [__kprobes_text_end, hyp_begin) */
	if (!found) {
		uintptr_t hyp_begin = hyp_idmap_start ? hyp_idmap_start : hyp_start;
		if (fgp_is_empty_symbol_gap(kprobes_end, hyp_begin)) {
			found = fgp_veneer_scan_range(&ctx, kprobes_end, hyp_begin, 32U, false, &slot, &orig_fill);
			if (found)
				region = "kprobes_end..hyp_start";
		}
	}

	/* Gap 3 (non-KVM kernels): [__kprobes_text_end, _etext) */
	if (!found && !hyp_end && fgp_is_empty_symbol_gap(kprobes_end, ctx.etext)) {
		found = fgp_veneer_scan_range(&ctx, kprobes_end, ctx.etext, 32U, false, &slot, &orig_fill);
		if (found)
			region = "kprobes_end.._etext";
	}

	/* Gap 4 (5.10/5.15 .got-aware _etext tail): require >= 128B contiguous uniform tail */
	if (!found) {
		uintptr_t floor = (ctx.etext > FGP_VENEER_MAX_SCAN_BYTES &&
				   ctx.etext - FGP_VENEER_MAX_SCAN_BYTES > ctx.stext)
			? (ctx.etext - FGP_VENEER_MAX_SCAN_BYTES) : ctx.stext;
		for (i = 0; i < ctx.excl_cnt; i++) {
			if (ctx.excl[i].end > floor && ctx.excl[i].end < ctx.etext)
				floor = ctx.excl[i].end;
		}
		if (hyp_end && hyp_end < ctx.etext && hyp_end > floor)
			floor = hyp_end;

		found = fgp_veneer_scan_range(&ctx, floor, ctx.etext, 96U, true, &slot, &orig_fill);
		if (found)
			region = "etext_tail";
	}

	if (!found) {
		pr_info("%s: no verified linker alignment padding slot found in [_stext, _etext)\n", __func__);
		return -ENOSPC;
	}

	fgp_arm64_build_veneer(insns, (uint64_t)hook_addr);
	for (i = 0; i < FGP_VENEER_INSNS; i++)
		addrs[i] = (void *)(slot + i * sizeof(uint32_t));

	ret = aarch64_insn_patch_text(addrs, insns, (int)FGP_VENEER_INSNS);
	if (ret) {
		pr_info("%s: patch veneer at 0x%lx failed: %d\n", __func__, slot, ret);
		return ret;
	}

	fgp_veneer_addr = slot;
	fgp_veneer_orig_word = orig_fill;
	*veneer_out = slot;
	pr_info("%s: installed 24B veneer at 0x%lx (%s, fill=0x%08x -> hook=0x%lx)\n",
		__func__, slot, region, orig_fill, hook_addr);
	return 0;
}

static void fgp_unpatch_veneer(void)
{
	void *addrs[FGP_VENEER_INSNS];
	uint32_t insns[FGP_VENEER_INSNS];
	unsigned int i;

	if (!fgp_veneer_addr)
		return;

	for (i = 0; i < FGP_VENEER_INSNS; i++) {
		addrs[i] = (void *)(fgp_veneer_addr + i * sizeof(uint32_t));
		insns[i] = fgp_veneer_orig_word;
	}

	aarch64_insn_patch_text(addrs, insns, (int)FGP_VENEER_INSNS);
	fgp_veneer_addr = 0;
	fgp_veneer_orig_word = 0;
}
#endif

static bool fgp_callsite_already_patched(uintptr_t callsite)
{
	unsigned int i;
	for (i = 0; i < patched_callsite_count; i++) {
		if (patched_callsites[i] == callsite)
			return true;
	}
	return false;
}

static int fgp_try_patch_target(uintptr_t callsite, size_t sz,
				uintptr_t sym_primary, uintptr_t sym_alt,
				uintptr_t hook_addr)
{
	int ret;

	if (fgp_callsite_already_patched(callsite))
		return 0;

	ret = arm64_b_or_bl_patch(callsite, sz, sym_primary, hook_addr);
	if (!ret) {
		patched_callsites[patched_callsite_count] = callsite;
		patched_callsite_sizes[patched_callsite_count] = sz;
		patched_orig_targets[patched_callsite_count] = sym_primary;
		patched_callsite_count++;
		return 0;
	}

	if (ret == -ENOENT && sym_alt && sym_alt != sym_primary) {
		ret = arm64_b_or_bl_patch(callsite, sz, sym_alt, hook_addr);
		if (!ret) {
			patched_callsites[patched_callsite_count] = callsite;
			patched_callsite_sizes[patched_callsite_count] = sz;
			patched_orig_targets[patched_callsite_count] = sym_alt;
			patched_callsite_count++;
			return 0;
		}
	}

	return ret;
}

static int fgp_patch_syscall_group(const struct fgp_syscall_group *grp,
				   uintptr_t sym_primary, uintptr_t sym_alt,
				   uintptr_t hook_addr)
{
	int last_err = -ENOENT;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(grp->names); i++) {
		const char *name = grp->names[i];
		if (!name)
			continue;

		uintptr_t callsite = fgp_unwrap_cfi_jt(kallsyms_lookup_name(name));
		if (!callsite)
			continue;

		size_t sz = get_ksym_size(callsite, estimate_sz);
		int ret = fgp_try_patch_target(callsite, sz, sym_primary, sym_alt, hook_addr);
		if (!ret)
			return 0;
		if (ret != -ENOENT)
			return ret;

		/*
		 * If the syscall entry is a thin wrapper (<= 256B) that calls/tail-calls
		 * an LTO-outlined body (e.g. __do_sys_*.llvm.* under ThinLTO + PAC/SCS),
		 * probe every external b/bl target (skipping cold paths like __stack_chk_fail).
		 */
		if (sz <= 256) {
			uintptr_t cands[8];
			unsigned int n = fgp_collect_ext_branches(callsite, sz, sym_primary,
								  cands, ARRAY_SIZE(cands));
			unsigned int j;
			for (j = 0; j < n; j++) {
				size_t osz = get_ksym_size(cands[j], 0);
				if (!osz)
					continue;
				ret = fgp_try_patch_target(cands[j], osz, sym_primary, sym_alt, hook_addr);
				if (!ret)
					return 0;
				if (ret != -ENOENT)
					return ret;
			}
		}

		last_err = ret;
	}

	return last_err;
}

static void getpriority_hook_rollback(void)
{
	uintptr_t hook_addr = fgp_raw_hook_addr;

	while (patched_callsite_count > 0) {
		unsigned int i = --patched_callsite_count;
		int r = arm64_b_or_bl_patch(patched_callsites[i],
					    patched_callsite_sizes[i],
					    hook_addr,
					    patched_orig_targets[i]);
		if (r)
			pr_info("%s: rollback callsite[%u] failed: %d\n", __func__, i, r);
		patched_callsites[i] = 0;
		patched_callsite_sizes[i] = 0;
		patched_orig_targets[i] = 0;
	}
}

static int fgp_patch_all_syscalls(uintptr_t symbol_addr, uintptr_t symbol_cfi_jt,
				  uintptr_t branch_target)
{
	int ret;

	fgp_raw_hook_addr = branch_target;
	patched_callsite_count = 0;

	for (unsigned int i = 0; i < ARRAY_SIZE(priority_syscall_groups); i++) {
		ret = fgp_patch_syscall_group(&priority_syscall_groups[i],
					      symbol_addr, symbol_cfi_jt, branch_target);
		if (ret) {
			pr_info("%s: patch %s failed: %d\n", __func__,
				priority_syscall_groups[i].names[0], ret);
			return ret;
		}
	}

	for (unsigned int i = 0; i < ARRAY_SIZE(compat_priority_syscalls); i++) {
		uintptr_t callsite = fgp_unwrap_cfi_jt(kallsyms_lookup_name(compat_priority_syscalls[i]));
		if (!callsite)
			continue;

		size_t sz = get_ksym_size(callsite, estimate_sz);
		ret = fgp_try_patch_target(callsite, sz, symbol_addr, symbol_cfi_jt, branch_target);
		if (ret == -ENOENT)
			continue;
		if (ret) {
			pr_info("%s: patch compat %s failed: %d\n", __func__,
				compat_priority_syscalls[i], ret);
			return ret;
		}
	}

	return 0;
}

static __init int getpriority_hook_init(void)
{
#ifdef MODULE
	if (!aarch64_insn_patch_text_fn || !aarch64_insn_gen_branch_imm_fn)
		return -ENOENT;
#endif
	uintptr_t symbol_raw = kallsyms_lookup_name("find_user");
	uintptr_t symbol_addr = fgp_unwrap_cfi_jt(symbol_raw);
	uintptr_t symbol_cfi_jt = kallsyms_lookup_name("find_user.cfi_jt");
	if (!symbol_addr)
		return -ENOENT;

	/* Unwrap .cfi_jt so BL/BR lands directly on gphook_find_user body */
	uintptr_t hook_addr = fgp_unwrap_cfi_jt((uintptr_t)&gphook_find_user);
	int ret = 0;

#ifdef MODULE
	ret = fgp_patch_orig_trampoline(symbol_addr);
	if (ret) {
		pr_info("%s: patch gp_orig_find_user trampoline failed: %d\n", __func__, ret);
		return ret;
	}

	if (!force_veneer) {
		ret = fgp_patch_all_syscalls(symbol_addr, symbol_cfi_jt, hook_addr);
		if (!ret) {
			WRITE_ONCE(fgp_backend_type, FGP_BACKEND_RAW);
			pr_info("%s: ok! raw-direct patched %u callsites (hook=0x%lx find_user=0x%lx)\n",
				__func__, patched_callsite_count, hook_addr, symbol_addr);
			return 0;
		}
		getpriority_hook_rollback();
		if (ret != -ERANGE) {
			fgp_unpatch_orig_trampoline();
			return ret;
		}
		pr_info("%s: direct BL out of +/-128MB range, switching to Tier-2 core .text veneer\n",
			__func__);
	} else {
		pr_info("%s: force_veneer=1, using Tier-2 core .text veneer\n", __func__);
	}

	/*
	 * Tier-2 (> +/-128MB): install 24B pure-instruction veneer inside verified
	 * dead linker alignment padding in [_stext, _etext), then patch every syscall
	 * callsite with a single atomic 4-byte BL to the veneer.
	 */
	uintptr_t veneer_addr = 0;
	ret = fgp_veneer_install(symbol_addr, hook_addr, &veneer_addr);
	if (ret) {
		fgp_unpatch_orig_trampoline();
		return ret;
	}

	ret = fgp_patch_all_syscalls(symbol_addr, symbol_cfi_jt, veneer_addr);
	if (ret) {
		getpriority_hook_rollback();
		fgp_synchronize_rcu_tasks();
		fgp_unpatch_veneer();
		fgp_unpatch_orig_trampoline();
		return ret;
	}

	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_RAW_VENEER);
	pr_info("%s: ok! raw-veneer patched %u callsites (veneer=0x%lx -> hook=0x%lx find_user=0x%lx)\n",
		__func__, patched_callsite_count, veneer_addr, hook_addr, symbol_addr);
	return 0;
#else
	ret = fgp_patch_all_syscalls(symbol_addr, symbol_cfi_jt, hook_addr);
	if (ret) {
		getpriority_hook_rollback();
		return ret;
	}
	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_RAW);
	pr_info("%s: ok! patched %u callsites (hook=0x%lx find_user=0x%lx)\n",
		__func__, patched_callsite_count, hook_addr, symbol_addr);
	return 0;
#endif
}

static int getpriority_hook_exit(void)
{
	if (!patched_callsite_count)
		return 0;

	getpriority_hook_rollback();
	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_NONE);
	return 0;
}
