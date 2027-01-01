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

#ifdef MODULE /* trampolines patched to real kernel targets at init */
#define FGP_ORIG_STUB_MAX_INSNS 5U

#define FGP_DEFINE_ORIG_STUB(name) \
	__asm__ ( \
		"\n .text" \
		"\n .p2align 2" \
		"\n .global " #name \
		"\n " #name ":" \
		"\n hint #34"	/* bti c (NOP on pre-v8.5, valid landing pad on v8.5+ BTI) */ \
		"\n nop"	/* +4:  b target (Tier 1) or movz x16 (long-range) */ \
		"\n nop"	/* +8:  movk x16, lsl #16 */ \
		"\n nop"	/* +12: movk x16, lsl #32 */ \
		"\n nop"	/* +16: movk x16, lsl #48 */ \
		"\n nop"	/* +20: br x16 */ \
		"\n brk #1" \
	)

FGP_DEFINE_ORIG_STUB(gp_orig_find_user);
FGP_DEFINE_ORIG_STUB(gp_orig_sec_sock_sendmsg);
FGP_DEFINE_ORIG_STUB(gp_orig_sock_sendmsg);

extern struct user_struct *gp_orig_find_user(kuid_t uid);
extern int gp_orig_sec_sock_sendmsg(struct socket *sock, struct msghdr *msg, int size);
extern int gp_orig_sock_sendmsg(struct socket *sock, struct msghdr *msg);

/*
 * Per-CPU inflight counter for sleepable socket-sniffer hooks.
 * Summed across all possible CPUs after callsite rollback + first
 * synchronize_rcu_tasks() to guarantee zero sleeping threads remain in .ko .text.
 */
static DEFINE_PER_CPU(long, fgp_inflight_cnt);

static __always_inline void fgp_inflight_enter(void)
{
	this_cpu_inc(fgp_inflight_cnt);
	barrier();
}

static __always_inline void fgp_inflight_exit(void)
{
	barrier();
	this_cpu_dec(fgp_inflight_cnt);
}

static long fgp_inflight_sum(void)
{
	long sum = 0;
	int cpu;

	smp_mb();
	for_each_possible_cpu(cpu)
		sum += READ_ONCE(*per_cpu_ptr(&fgp_inflight_cnt, cpu));
	return sum;
}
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

#ifdef MODULE
KEEP_SYMBOL_NO_TAIL int gphook_sec_sock_sendmsg(struct socket *sock, struct msghdr *msg, int size)
{
	int ret;

	fgp_inflight_enter();
	fgp_sniff_zygote_sendmsg(sock, msg);
	ret = gp_orig_sec_sock_sendmsg(sock, msg, size);
	fgp_inflight_exit();
	asm volatile("" : "+r"(ret));
	return ret;
}

KEEP_SYMBOL_NO_TAIL int gphook_sock_sendmsg(struct socket *sock, struct msghdr *msg)
{
	int ret;

	fgp_inflight_enter();
	fgp_sniff_zygote_sendmsg(sock, msg);
	ret = gp_orig_sock_sendmsg(sock, msg);
	fgp_inflight_exit();
	asm volatile("" : "+r"(ret));
	return ret;
}
#endif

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
enum fgp_orig_stub_id {
	FGP_STUB_FIND_USER = 0,
	FGP_STUB_SOCK_SNIFF = 1,
	FGP_STUB_COUNT = 2,
};

struct fgp_orig_stub_rec {
	uintptr_t site;
	unsigned int insns;
};

static struct fgp_orig_stub_rec fgp_orig_stubs[FGP_STUB_COUNT];

/* Multi-slot Tier-2 core .text linker alignment veneer pool (for > +/-128MB) */
#define FGP_MAX_VENEER_SLOTS 2U

struct fgp_veneer_rec {
	uintptr_t addr;
	uint32_t orig_word;
};

static struct fgp_veneer_rec fgp_veneer_slots[FGP_MAX_VENEER_SLOTS];
static unsigned int fgp_veneer_slot_cnt = 0;

/* Patched socket-sniffer callsites (security_socket_sendmsg or sock_sendmsg fallback) */
#define FGP_MAX_SOCK_SITES 64U

struct fgp_sock_site {
	uintptr_t pc;
	uint32_t orig_insn;
	bool is_bl;
};

static struct fgp_sock_site fgp_sock_sites[FGP_MAX_SOCK_SITES];
static unsigned int fgp_sock_site_cnt = 0;

static int fgp_patch_orig_stub_insns(enum fgp_orig_stub_id id, uintptr_t stub_sym,
				     const uint32_t *insns, unsigned int count)
{
	uintptr_t stub_entry = fgp_unwrap_cfi_jt(stub_sym);
	uintptr_t site = stub_entry + sizeof(uint32_t); /* right after hint #34 */
	void *addrs[FGP_ORIG_STUB_MAX_INSNS];
	uint32_t local_insns[FGP_ORIG_STUB_MAX_INSNS];
	unsigned int i;
	int ret;

	if (!count || count > FGP_ORIG_STUB_MAX_INSNS || id >= FGP_STUB_COUNT)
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

	fgp_orig_stubs[id].site = site;
	fgp_orig_stubs[id].insns = count;
	return 0;
}

static int fgp_patch_orig_stub(enum fgp_orig_stub_id id, uintptr_t stub_sym, uintptr_t target_addr)
{
	constexpr ptrdiff_t bl_max_delta = (1L << 25) * sizeof(uint32_t);
	uintptr_t stub_entry = fgp_unwrap_cfi_jt(stub_sym);
	uintptr_t site = stub_entry + sizeof(uint32_t);
	ptrdiff_t delta = (ptrdiff_t)target_addr - (ptrdiff_t)site;

	if (__builtin_labs(delta) < bl_max_delta) {
		uint32_t insn = aarch64_insn_gen_branch_imm(site, target_addr, AARCH64_INSN_BRANCH_NOLINK);
		if (insn == AARCH64_BREAK_FAULT)
			return -EINVAL;
		return fgp_patch_orig_stub_insns(id, stub_sym, &insn, 1U);
	}

	/* Long-range trampoline via x16 (BTI c compatible with BR x16) */
	if (IS_ENABLED(CONFIG_ARM64_BTI_KERNEL)) {
		uint32_t first_insn = 0;
		if (copy_from_kernel_nofault(&first_insn, (void *)target_addr, sizeof(first_insn)) ||
		    !fgp_arm64_is_bti_c_target(first_insn)) {
			pr_warn("%s: refusing long-range BR x16 to non-BTI-c target 0x%lx (insn=0x%08x)\n",
				__func__, target_addr, first_insn);
			return -EOPNOTSUPP;
		}
	}

	uint32_t insns[5];
	fgp_arm64_emit_mov64(insns, 16U, (uint64_t)target_addr);
	insns[4] = FGP_AARCH64_BR_X16;
	return fgp_patch_orig_stub_insns(id, stub_sym, insns, 5U);
}

static void fgp_unpatch_orig_stub_one(enum fgp_orig_stub_id id)
{
	void *addrs[FGP_ORIG_STUB_MAX_INSNS];
	uint32_t insns[FGP_ORIG_STUB_MAX_INSNS];
	unsigned int i, cnt;

	if (id >= FGP_STUB_COUNT)
		return;
	cnt = fgp_orig_stubs[id].insns;
	if (!fgp_orig_stubs[id].site || !cnt || cnt > FGP_ORIG_STUB_MAX_INSNS)
		return;

	for (i = 0; i < cnt; i++) {
		addrs[i] = (void *)(fgp_orig_stubs[id].site + i * sizeof(uint32_t));
		insns[i] = FGP_AARCH64_NOP;
	}

	aarch64_insn_patch_text(addrs, insns, (int)cnt);
	fgp_orig_stubs[id].site = 0;
	fgp_orig_stubs[id].insns = 0;
}

static void fgp_unpatch_orig_trampoline(void)
{
	fgp_unpatch_orig_stub_one(FGP_STUB_SOCK_SNIFF);
	fgp_unpatch_orig_stub_one(FGP_STUB_FIND_USER);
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

static bool fgp_veneer_slot_used(uintptr_t start, uintptr_t end)
{
	unsigned int i;
	for (i = 0; i < fgp_veneer_slot_cnt; i++) {
		uintptr_t s = fgp_veneer_slots[i].addr;
		uintptr_t e = s + FGP_VENEER_SLOT_STRIDE;
		if (start < e && end > s)
			return true;
	}
	return false;
}

static int fgp_init_veneer_ctx(struct fgp_veneer_ctx *ctx, uintptr_t anchor_addr)
{
	uintptr_t hyp_idmap_start = kallsyms_lookup_name("__hyp_idmap_text_start");
	uintptr_t hyp_start = kallsyms_lookup_name("__hyp_text_start");
	uintptr_t hyp_end = kallsyms_lookup_name("__hyp_text_end");
	uintptr_t idmap_start = kallsyms_lookup_name("__idmap_text_start");
	uintptr_t idmap_end = kallsyms_lookup_name("__idmap_text_end");
	uintptr_t tramp_start = kallsyms_lookup_name("__entry_tramp_text_start");
	uintptr_t tramp_end = kallsyms_lookup_name("__entry_tramp_text_end");
	uintptr_t hib_start = kallsyms_lookup_name("__hibernate_exit_text_start");
	uintptr_t hib_end = kallsyms_lookup_name("__hibernate_exit_text_end");

	memset(ctx, 0, sizeof(*ctx));
	ctx->stext = kallsyms_lookup_name("_stext");
	ctx->etext = kallsyms_lookup_name("_etext");
	ctx->anchor = anchor_addr;

	if (!ctx->stext || !ctx->etext || ctx->etext <= ctx->stext || (ctx->etext & 0xfffU) != 0U)
		return -ENOENT;

	fgp_veneer_add_excl(ctx, hyp_idmap_start, hyp_end);
	fgp_veneer_add_excl(ctx, hyp_start, hyp_end);
	fgp_veneer_add_excl(ctx, idmap_start, idmap_end);
	fgp_veneer_add_excl(ctx, tramp_start, tramp_end);
	fgp_veneer_add_excl(ctx, hib_start, hib_end);
	return 0;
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

		if (fgp_veneer_slot_used(slot, win_end) ||
		    fgp_veneer_overlaps_excl(ctx, win_start, win_end))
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
 * Allocate and populate one 24-byte pure-instruction veneer in verified dead
 * linker alignment padding inside [_stext, _etext), using ONLY aarch64_insn_patch_text.
 */
static int fgp_veneer_install(uintptr_t anchor_addr, uintptr_t hook_addr, uintptr_t *veneer_out)
{
	struct fgp_veneer_ctx ctx;
	uintptr_t hyp_idmap_start = kallsyms_lookup_name("__hyp_idmap_text_start");
	uintptr_t hyp_start = kallsyms_lookup_name("__hyp_text_start");
	uintptr_t hyp_end = kallsyms_lookup_name("__hyp_text_end");
	uintptr_t kprobes_end = kallsyms_lookup_name("__kprobes_text_end");
	uintptr_t slot = 0;
	uint32_t orig_fill = 0;
	bool found = false;
	const char *region = NULL;
	void *addrs[FGP_VENEER_INSNS];
	uint32_t insns[FGP_VENEER_INSNS];
	unsigned int i;
	int ret;

	if (fgp_veneer_slot_cnt >= FGP_MAX_VENEER_SLOTS)
		return -ENOSPC;

	if (IS_ENABLED(CONFIG_ARM64_BTI_KERNEL)) {
		uint32_t first_insn = 0;
		if (copy_from_kernel_nofault(&first_insn, (void *)hook_addr, sizeof(first_insn)) ||
		    !fgp_arm64_is_bti_c_target(first_insn)) {
			pr_warn("%s: refusing veneer BR x16 to non-BTI-c hook 0x%lx (insn=0x%08x)\n",
				__func__, hook_addr, first_insn);
			return -EOPNOTSUPP;
		}
	}

	if (fgp_init_veneer_ctx(&ctx, anchor_addr) != 0) {
		pr_info("%s: invalid kernel text bounds\n", __func__);
		return -ENOENT;
	}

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

	fgp_veneer_slots[fgp_veneer_slot_cnt].addr = slot;
	fgp_veneer_slots[fgp_veneer_slot_cnt].orig_word = orig_fill;
	fgp_veneer_slot_cnt++;
	*veneer_out = slot;
	pr_info("%s: installed 24B veneer[%u] at 0x%lx (%s, fill=0x%08x -> hook=0x%lx)\n",
		__func__, fgp_veneer_slot_cnt - 1U, slot, region, orig_fill, hook_addr);
	return 0;
}

static void fgp_unpatch_veneer(void)
{
	unsigned int s, i;

	for (s = 0; s < fgp_veneer_slot_cnt; s++) {
		uintptr_t addr = fgp_veneer_slots[s].addr;
		uint32_t orig_word = fgp_veneer_slots[s].orig_word;
		void *addrs[FGP_VENEER_INSNS];
		uint32_t insns[FGP_VENEER_INSNS];

		if (!addr)
			continue;
		for (i = 0; i < FGP_VENEER_INSNS; i++) {
			addrs[i] = (void *)(addr + i * sizeof(uint32_t));
			insns[i] = orig_word;
		}
		aarch64_insn_patch_text(addrs, insns, (int)FGP_VENEER_INSNS);
		fgp_veneer_slots[s].addr = 0;
		fgp_veneer_slots[s].orig_word = 0;
	}
	fgp_veneer_slot_cnt = 0;
}

/*
 * Optional pure-kernel Zygote socket sniffer hook installation:
 * Scans core [_stext, _etext) in one pass for direct B/BL callsites to
 * security_socket_sendmsg() (cross-TU in security/security.c, immune to
 * net/socket.c ThinLTO inlining and never blocks on full socket buffers).
 * Falls back to sock_sendmsg() only if security_socket_sendmsg has 0 sites.
 */
static bool fgp_sock_caller_allowed(const char *sym, bool is_sec_hook)
{
	if (!sym || !sym[0])
		return false;
	if (is_sec_hook) {
		if (strstarts(sym, "security_socket_sendmsg"))
			return false;
		return strstr(sym, "send") != NULL || strstr(sym, "sock_write") != NULL;
	}
	if (strstarts(sym, "sock_sendmsg"))
		return false;
	return strstr(sym, "send") != NULL || strstr(sym, "sock_write") != NULL;
}

static void fgp_sock_hook_rollback(void)
{
	void **addrs;
	uint32_t *insns;
	unsigned int i;

	if (fgp_sock_site_cnt == 0U)
		return;

	addrs = kmalloc_array(fgp_sock_site_cnt, sizeof(*addrs), GFP_KERNEL);
	insns = kmalloc_array(fgp_sock_site_cnt, sizeof(*insns), GFP_KERNEL);
	if (addrs && insns) {
		for (i = 0; i < fgp_sock_site_cnt; i++) {
			addrs[i] = (void *)fgp_sock_sites[i].pc;
			insns[i] = fgp_sock_sites[i].orig_insn;
		}
		if (aarch64_insn_patch_text(addrs, insns, (int)fgp_sock_site_cnt))
			pr_warn("%s: batch rollback failed\n", __func__);
	} else {
		for (i = 0; i < fgp_sock_site_cnt; i++) {
			void *a[1] = { (void *)fgp_sock_sites[i].pc };
			uint32_t w[1] = { fgp_sock_sites[i].orig_insn };
			aarch64_insn_patch_text(a, w, 1);
		}
	}
	kfree(addrs);
	kfree(insns);
	fgp_sock_site_cnt = 0U;
}

static void fgp_sock_sniffer_init(void)
{
	constexpr ptrdiff_t bl_max_delta = (1L << 25) * sizeof(uint32_t);
	struct fgp_veneer_ctx tctx;
	uintptr_t sec_sym = fgp_unwrap_cfi_jt(kallsyms_lookup_name("security_socket_sendmsg"));
	uintptr_t sec_cfi = kallsyms_lookup_name("security_socket_sendmsg.cfi_jt");
	uintptr_t send_sym = fgp_unwrap_cfi_jt(kallsyms_lookup_name("sock_sendmsg"));
	uintptr_t send_cfi = kallsyms_lookup_name("sock_sendmsg.cfi_jt");
	struct fgp_sock_site *sec_sites = NULL;
	struct fgp_sock_site *send_sites = NULL;
	unsigned int sec_cnt = 0, send_cnt = 0;
	uintptr_t pc;
	bool use_sec;
	uintptr_t chosen_sym, chosen_stub, chosen_hook, branch_target;
	struct fgp_sock_site *chosen_sites;
	unsigned int chosen_cnt, i;
	bool need_veneer = force_veneer;
	bool installed_veneer = false;
	void **addrs;
	uint32_t *insns;
	int ret;

	if (!sec_sym && !send_sym)
		return;
	if (fgp_init_veneer_ctx(&tctx, sec_sym ? sec_sym : send_sym) != 0)
		return;

	sec_sites = kmalloc_array(FGP_MAX_SOCK_SITES, sizeof(*sec_sites), GFP_KERNEL);
	send_sites = kmalloc_array(FGP_MAX_SOCK_SITES, sizeof(*send_sites), GFP_KERNEL);
	if (!sec_sites || !send_sites)
		goto out_free;

	for (pc = tctx.stext; pc < tctx.etext; pc += sizeof(uint32_t)) {
		uint32_t insn = 0;
		uintptr_t dst;
		bool is_bl;

		if ((pc & 0xffffU) == 0U)
			cond_resched();

		if (fgp_veneer_overlaps_excl(&tctx, pc, pc + sizeof(uint32_t))) {
			unsigned int e;
			for (e = 0; e < tctx.excl_cnt; e++) {
				if (pc >= tctx.excl[e].start && pc < tctx.excl[e].end) {
					uintptr_t next_pc = (tctx.excl[e].end + 3U) & ~(uintptr_t)3U;
					if (next_pc > pc)
						pc = next_pc - sizeof(uint32_t);
					break;
				}
			}
			continue;
		}

		if (copy_from_kernel_nofault(&insn, (void *)pc, sizeof(insn)))
			continue;
		if ((insn & 0x7c000000U) != 0x14000000U)
			continue;

		dst = pc + aarch64_get_branch_offset(insn);
		is_bl = (insn & 0x80000000U) != 0U;

		if (sec_sym && (dst == sec_sym || (sec_cfi && dst == sec_cfi))) {
			char sym[KSYM_SYMBOL_LEN];
			if (sec_cnt < FGP_MAX_SOCK_SITES &&
			    sprint_symbol(sym, pc) > 0 &&
			    fgp_sock_caller_allowed(sym, true)) {
				sec_sites[sec_cnt].pc = pc;
				sec_sites[sec_cnt].orig_insn = insn;
				sec_sites[sec_cnt].is_bl = is_bl;
				sec_cnt++;
			}
		} else if (send_sym && (dst == send_sym || (send_cfi && dst == send_cfi))) {
			char sym[KSYM_SYMBOL_LEN];
			if (send_cnt < FGP_MAX_SOCK_SITES &&
			    sprint_symbol(sym, pc) > 0 &&
			    fgp_sock_caller_allowed(sym, false)) {
				send_sites[send_cnt].pc = pc;
				send_sites[send_cnt].orig_insn = insn;
				send_sites[send_cnt].is_bl = is_bl;
				send_cnt++;
			}
		}
	}

	if (sec_cnt > 0U) {
		use_sec = true;
		chosen_sym = sec_sym;
		chosen_stub = (uintptr_t)&gp_orig_sec_sock_sendmsg;
		chosen_hook = fgp_unwrap_cfi_jt((uintptr_t)&gphook_sec_sock_sendmsg);
		chosen_sites = sec_sites;
		chosen_cnt = sec_cnt;
	} else if (send_cnt > 0U) {
		use_sec = false;
		chosen_sym = send_sym;
		chosen_stub = (uintptr_t)&gp_orig_sock_sendmsg;
		chosen_hook = fgp_unwrap_cfi_jt((uintptr_t)&gphook_sock_sendmsg);
		chosen_sites = send_sites;
		chosen_cnt = send_cnt;
	} else {
		pr_info("%s: no security_socket_sendmsg/sock_sendmsg callsites found; kernel iso sniffer disabled\n",
			__func__);
		goto out_free;
	}

	ret = fgp_patch_orig_stub(FGP_STUB_SOCK_SNIFF, chosen_stub, chosen_sym);
	if (ret) {
		pr_info("%s: patch orig sock stub failed: %d\n", __func__, ret);
		goto out_free;
	}

	for (i = 0; i < chosen_cnt; i++) {
		if (__builtin_labs((ptrdiff_t)chosen_hook - (ptrdiff_t)chosen_sites[i].pc) >= bl_max_delta) {
			need_veneer = true;
			break;
		}
	}

	branch_target = chosen_hook;
	if (need_veneer) {
		uintptr_t v_addr = 0;
		ret = fgp_veneer_install(chosen_sym, chosen_hook, &v_addr);
		if (ret) {
			pr_info("%s: veneer for iso sniffer failed (%d); continuing without kernel sniffer\n",
				__func__, ret);
			fgp_unpatch_orig_stub_one(FGP_STUB_SOCK_SNIFF);
			goto out_free;
		}
		branch_target = v_addr;
		installed_veneer = true;
	}

	addrs = kmalloc_array(chosen_cnt, sizeof(*addrs), GFP_KERNEL);
	insns = kmalloc_array(chosen_cnt, sizeof(*insns), GFP_KERNEL);
	if (!addrs || !insns) {
		kfree(addrs);
		kfree(insns);
		if (installed_veneer && fgp_veneer_slot_cnt > 0U) {
			unsigned int idx = --fgp_veneer_slot_cnt;
			void *va[FGP_VENEER_INSNS];
			uint32_t vw[FGP_VENEER_INSNS];
			for (i = 0; i < FGP_VENEER_INSNS; i++) {
				va[i] = (void *)(fgp_veneer_slots[idx].addr + i * sizeof(uint32_t));
				vw[i] = fgp_veneer_slots[idx].orig_word;
			}
			aarch64_insn_patch_text(va, vw, (int)FGP_VENEER_INSNS);
			fgp_veneer_slots[idx].addr = 0;
			fgp_veneer_slots[idx].orig_word = 0;
		}
		fgp_unpatch_orig_stub_one(FGP_STUB_SOCK_SNIFF);
		goto out_free;
	}

	for (i = 0; i < chosen_cnt; i++) {
		uint32_t enc;
		if (__builtin_labs((ptrdiff_t)branch_target - (ptrdiff_t)chosen_sites[i].pc) >= bl_max_delta) {
			ret = -ERANGE;
			goto out_patch_fail;
		}
		enc = aarch64_insn_gen_branch_imm(chosen_sites[i].pc, branch_target,
						  chosen_sites[i].is_bl ?
						  AARCH64_INSN_BRANCH_LINK :
						  AARCH64_INSN_BRANCH_NOLINK);
		if (enc == AARCH64_BREAK_FAULT) {
			ret = -EINVAL;
			goto out_patch_fail;
		}
		addrs[i] = (void *)chosen_sites[i].pc;
		insns[i] = enc;
	}

	ret = aarch64_insn_patch_text(addrs, insns, (int)chosen_cnt);
	if (ret) {
out_patch_fail:
		pr_info("%s: patch %u iso sniffer sites failed: %d\n", __func__, chosen_cnt, ret);
		kfree(addrs);
		kfree(insns);
		if (installed_veneer && fgp_veneer_slot_cnt > 0U) {
			unsigned int idx = --fgp_veneer_slot_cnt;
			void *va[FGP_VENEER_INSNS];
			uint32_t vw[FGP_VENEER_INSNS];
			for (i = 0; i < FGP_VENEER_INSNS; i++) {
				va[i] = (void *)(fgp_veneer_slots[idx].addr + i * sizeof(uint32_t));
				vw[i] = fgp_veneer_slots[idx].orig_word;
			}
			aarch64_insn_patch_text(va, vw, (int)FGP_VENEER_INSNS);
			fgp_veneer_slots[idx].addr = 0;
			fgp_veneer_slots[idx].orig_word = 0;
		}
		fgp_unpatch_orig_stub_one(FGP_STUB_SOCK_SNIFF);
		goto out_free;
	}

	memcpy(fgp_sock_sites, chosen_sites, chosen_cnt * sizeof(*chosen_sites));
	fgp_sock_site_cnt = chosen_cnt;
	kfree(addrs);
	kfree(insns);
	pr_info("%s: kernel iso sniffer armed via %s (%u sites, %s)\n",
		__func__, use_sec ? "security_socket_sendmsg" : "sock_sendmsg",
		chosen_cnt, need_veneer ? "veneer" : "direct");

out_free:
	kfree(sec_sites);
	kfree(send_sites);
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
	ret = fgp_patch_orig_stub(FGP_STUB_FIND_USER, (uintptr_t)&gp_orig_find_user, symbol_addr);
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
			fgp_sock_sniffer_init();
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
	fgp_sock_sniffer_init();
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
#ifdef MODULE
	fgp_sock_hook_rollback();
#endif
	if (!patched_callsite_count)
		return 0;

	getpriority_hook_rollback();
	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_NONE);
	return 0;
}
