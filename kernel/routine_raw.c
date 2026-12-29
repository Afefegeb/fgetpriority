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

#ifdef MODULE /* trampoline patched to real find_user() or relocated prologue at init */
#define FGP_ORIG_STUB_MAX_INSNS 30U
__asm__ (
	"\n .text"
	"\n .p2align 2"
	"\n .global gp_orig_find_user"
	"\n gp_orig_find_user:"
	"\n hint #34"	/* bti c (NOP on pre-v8.5, valid landing pad on v8.5+ BTI) */
	"\n .rept 30"	/* +4..+120: Tier 1 (1 or 5 insns) or Tier 2 relocated prologue + ret x16 (<=29 insns) */
	"\n nop"
	"\n .endr"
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

#ifdef MODULE
KEEP_SYMBOL_NO_TAIL struct user_struct *gphook_find_user_inline(kuid_t uid)
{
	/*
	 * Tier-2 (> +/-128MB) prologue inline detour on find_user().
	 * Scope strictly to priority syscalls (native ARM64 + compat ARM32)
	 * so unrelated kernel callers pass through with ~3ns overhead.
	 */
	if (fgp_is_priority_syscall()) {
		uid = fgp_filter_uid(uid);
		asm volatile("" : "+r"(uid.val));
	}

	struct user_struct *ret = gp_orig_find_user(uid);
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
static uintptr_t gp_orig_stub_site = 0;
static unsigned int gp_orig_stub_insns = 0;

/* Tier-2 find_user prologue inline detour state */
static bool fgp_inline_active = false;
static uintptr_t fgp_inline_target = 0;
static uint32_t fgp_inline_orig_insns[FGP_INLINE_PROLOGUE_INSNS];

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

/*
 * Tier-2 (> +/-128MB) inline prologue detour on find_user():
 *   - Requires zero extra RX page allocations and zero set_memory_x calls.
 *   - Validates find_user body has no internal branches jumping into [+0, +24).
 *   - Relocates the 6 stolen prologue instructions (including PACIASP/SCS/ADRP)
 *     into gp_orig_find_user followed by `movz/movk x16; ret x16` to find_user+24
 *     (`ret x16` clears PSTATE.BTYPE so ARMv8.5 BTI never faults mid-function).
 *   - Atomically patches find_user+0..+20 via stop_machine with BTI-c + br x16.
 */
static int fgp_inline_hook_init(uintptr_t find_user_addr)
{
	size_t sym_sz = get_ksym_size(find_user_addr, 0);
	uint32_t orig[FGP_INLINE_PROLOGUE_INSNS];
	uint32_t tramp[FGP_ORIG_STUB_MAX_INSNS];
	unsigned int tramp_cnt = 0;
	uintptr_t resume_addr = find_user_addr + FGP_INLINE_PROLOGUE_BYTES;
	uintptr_t hook_addr = fgp_unwrap_cfi_jt((uintptr_t)&gphook_find_user_inline);
	void *detour_addrs[FGP_INLINE_PROLOGUE_INSNS];
	uint32_t detour_insns[FGP_INLINE_PROLOGUE_INSNS];
	unsigned int i;
	size_t off;
	int ret;

	if (sym_sz < FGP_INLINE_PROLOGUE_BYTES || sym_sz > 4096) {
		pr_info("%s: find_user size %zu unsuitable for inline detour\n", __func__, sym_sz);
		return -EINVAL;
	}

	/* Ensure no branch in find_user body jumps back into the overwritten prologue */
	for (off = FGP_INLINE_PROLOGUE_BYTES; off + sizeof(uint32_t) <= sym_sz; off += sizeof(uint32_t)) {
		uint32_t insn = 0;
		uintptr_t pc = find_user_addr + off;
		uintptr_t dst = 0;

		if (copy_from_kernel_nofault(&insn, (void *)pc, sizeof(insn)))
			return -EFAULT;
		if (fgp_arm64_decode_branch_target(pc, insn, &dst) &&
		    dst >= find_user_addr && dst < resume_addr) {
			pr_info("%s: internal branch at +0x%zx targets prologue 0x%lx; declining inline\n",
				__func__, off, dst);
			return -EOPNOTSUPP;
		}
	}

	/* Validate and relocate the 6 stolen prologue instructions */
	for (i = 0; i < FGP_INLINE_PROLOGUE_INSNS; i++) {
		uintptr_t pc = find_user_addr + i * sizeof(uint32_t);
		int n;

		if (copy_from_kernel_nofault(&orig[i], (void *)pc, sizeof(orig[i])))
			return -EFAULT;

		n = fgp_arm64_relocate_prologue_insn(pc, orig[i],
						     &tramp[tramp_cnt],
						     FGP_ORIG_STUB_MAX_INSNS - 5U - tramp_cnt);
		if (n < 0) {
			pr_info("%s: prologue insn[%u]=0x%08x at 0x%lx not relocatable (%d); declining inline\n",
				__func__, i, orig[i], pc, n);
			return n;
		}
		tramp_cnt += (unsigned int)n;
	}

	/* Append BTI-safe absolute jump back to find_user + 24 via ret x16 */
	fgp_arm64_emit_mov64(&tramp[tramp_cnt], 16U, (uint64_t)resume_addr);
	tramp[tramp_cnt + 4U] = FGP_AARCH64_RET_X16;
	tramp_cnt += 5U;

	ret = fgp_patch_orig_trampoline_insns(tramp, tramp_cnt);
	if (ret)
		return ret;

	/* Build atomic 6-instruction detour: bti c; movz/movk x16, hook_addr; br x16 */
	detour_insns[0] = FGP_AARCH64_BTI_C;
	fgp_arm64_emit_mov64(&detour_insns[1], 16U, (uint64_t)hook_addr);
	detour_insns[5] = FGP_AARCH64_BR_X16;
	for (i = 0; i < FGP_INLINE_PROLOGUE_INSNS; i++)
		detour_addrs[i] = (void *)(find_user_addr + i * sizeof(uint32_t));

	ret = aarch64_insn_patch_text(detour_addrs, detour_insns, (int)FGP_INLINE_PROLOGUE_INSNS);
	if (ret) {
		fgp_unpatch_orig_trampoline();
		return ret;
	}

	for (i = 0; i < FGP_INLINE_PROLOGUE_INSNS; i++)
		fgp_inline_orig_insns[i] = orig[i];
	fgp_inline_target = find_user_addr;
	fgp_inline_active = true;

	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_RAW);
	pr_info("%s: ok! raw-inline find_user=0x%lx (sz=%zu, tramp=%u insns, hook=0x%lx)\n",
		__func__, find_user_addr, sym_sz, tramp_cnt, hook_addr);
	return 0;
}

static int fgp_inline_hook_exit(void)
{
	void *addrs[FGP_INLINE_PROLOGUE_INSNS];
	unsigned int i;
	int ret;

	if (!fgp_inline_active || !fgp_inline_target)
		return 0;

	for (i = 0; i < FGP_INLINE_PROLOGUE_INSNS; i++)
		addrs[i] = (void *)(fgp_inline_target + i * sizeof(uint32_t));

	ret = aarch64_insn_patch_text(addrs, fgp_inline_orig_insns, (int)FGP_INLINE_PROLOGUE_INSNS);
	if (ret) {
		pr_info("%s: restore find_user prologue failed: %d\n", __func__, ret);
		return ret;
	}

	fgp_inline_active = false;
	fgp_inline_target = 0;
	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_NONE);
	return 0;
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

static __init int getpriority_hook_init(void)
{
#ifdef MODULE
	if (!aarch64_insn_patch_text_fn)
		return -ENOENT;
#endif
	uintptr_t symbol_raw = kallsyms_lookup_name("find_user");
	uintptr_t symbol_addr = fgp_unwrap_cfi_jt(symbol_raw);
	uintptr_t symbol_cfi_jt = kallsyms_lookup_name("find_user.cfi_jt");
	if (!symbol_addr)
		return -ENOENT;

#ifdef MODULE
	if (force_inline || !aarch64_insn_gen_branch_imm_fn) {
		pr_info("%s: using Tier-2 find_user prologue inline detour (force_inline=%d)\n",
			__func__, (int)force_inline);
		return fgp_inline_hook_init(symbol_addr);
	}
#endif

	/* Unwrap .cfi_jt so BL lands directly on gphook_find_user body */
	uintptr_t hook_addr = fgp_unwrap_cfi_jt((uintptr_t)&gphook_find_user);
	fgp_raw_hook_addr = hook_addr;
	int ret = 0;

#ifdef MODULE
	ret = fgp_patch_orig_trampoline(symbol_addr);
	if (ret) {
		pr_info("%s: patch gp_orig_find_user trampoline failed: %d\n", __func__, ret);
		return ret;
	}
#endif

	patched_callsite_count = 0;
	for (unsigned int i = 0; i < ARRAY_SIZE(priority_syscall_groups); i++) {
		ret = fgp_patch_syscall_group(&priority_syscall_groups[i],
					      symbol_addr, symbol_cfi_jt, hook_addr);
		if (ret) {
			pr_info("%s: patch %s failed: %d\n", __func__,
				priority_syscall_groups[i].names[0], ret);
			getpriority_hook_rollback();
#ifdef MODULE
			fgp_unpatch_orig_trampoline();
			if (ret == -ERANGE || ret == -ENOENT) {
				pr_info("%s: trying Tier-2 find_user prologue inline detour\n", __func__);
				return fgp_inline_hook_init(symbol_addr);
			}
#endif
			return ret;
		}
	}

	for (unsigned int i = 0; i < ARRAY_SIZE(compat_priority_syscalls); i++) {
		uintptr_t callsite = fgp_unwrap_cfi_jt(kallsyms_lookup_name(compat_priority_syscalls[i]));
		if (!callsite)
			continue;

		size_t sz = get_ksym_size(callsite, estimate_sz);
		ret = fgp_try_patch_target(callsite, sz, symbol_addr, symbol_cfi_jt, hook_addr);
		if (ret == -ENOENT)
			continue;
		if (ret) {
			pr_info("%s: patch compat %s failed: %d\n", __func__,
				compat_priority_syscalls[i], ret);
			getpriority_hook_rollback();
#ifdef MODULE
			fgp_unpatch_orig_trampoline();
			if (ret == -ERANGE) {
				pr_info("%s: trying Tier-2 find_user prologue inline detour\n", __func__);
				return fgp_inline_hook_init(symbol_addr);
			}
#endif
			return ret;
		}
	}

	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_RAW);
	pr_info("%s: ok! patched %u callsites (hook=0x%lx find_user=0x%lx)\n",
		__func__, patched_callsite_count, hook_addr, symbol_addr);
	return 0;
}

static int getpriority_hook_exit(void)
{
#ifdef MODULE
	if (fgp_inline_active)
		return fgp_inline_hook_exit();
#endif
	if (!patched_callsite_count)
		return 0;

	getpriority_hook_rollback();
	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_NONE);
	return 0;
}
