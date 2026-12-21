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
__asm__ (
	"\n .text"
	"\n .p2align 2"
	"\n .global gp_orig_find_user"
	"\n gp_orig_find_user:"
	"\n hint #34"	/* bti c (NOP on pre-v8.5, valid landing pad on v8.5+ BTI) */
	"\n nop"	/* +4: patched to 'b find_user' (or movz x16 if out of +/-128MB) */
	"\n nop"	/* +8: movk x16, lsl #16 */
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

static int fgp_patch_orig_trampoline(uintptr_t target_addr)
{
	constexpr ptrdiff_t bl_max_delta = (1L << 25) * sizeof(uint32_t);
	uintptr_t stub_entry = fgp_unwrap_cfi_jt((uintptr_t)&gp_orig_find_user);
	uintptr_t site = stub_entry + sizeof(uint32_t); /* right after hint #34 */
	uint32_t cur = 0;
	ptrdiff_t delta = (ptrdiff_t)target_addr - (ptrdiff_t)site;
	int ret;

	if (copy_from_kernel_nofault(&cur, (void *)site, sizeof(cur)) || cur != FGP_AARCH64_NOP) {
		pr_info("%s: unexpected trampoline insn 0x%x at 0x%lx\n", __func__, cur, site);
		return -EFAULT;
	}

	if (__builtin_labs(delta) < bl_max_delta) {
		uint32_t insn = aarch64_insn_gen_branch_imm(site, target_addr, AARCH64_INSN_BRANCH_NOLINK);
		void *addrs[1] = { (void *)site };
		uint32_t insns[1] = { insn };

		if (insn == AARCH64_BREAK_FAULT)
			return -EINVAL;

		ret = aarch64_insn_patch_text(addrs, insns, 1);
		if (ret)
			return ret;

		gp_orig_stub_site = site;
		gp_orig_stub_insns = 1;
		return 0;
	}

	/* Long-range trampoline via x16 (BTI c compatible with BR x16) */
	void *addrs[5] = {
		(void *)(site + 0 * sizeof(uint32_t)),
		(void *)(site + 1 * sizeof(uint32_t)),
		(void *)(site + 2 * sizeof(uint32_t)),
		(void *)(site + 3 * sizeof(uint32_t)),
		(void *)(site + 4 * sizeof(uint32_t)),
	};
	uint32_t insns[5] = {
		0xd2800010U | (((uint32_t)((target_addr >>  0) & 0xffffU)) << 5), /* movz x16, #imm0 */
		0xf2a00010U | (((uint32_t)((target_addr >> 16) & 0xffffU)) << 5), /* movk x16, #imm16, lsl #16 */
		0xf2c00010U | (((uint32_t)((target_addr >> 32) & 0xffffU)) << 5), /* movk x16, #imm32, lsl #32 */
		0xf2e00010U | (((uint32_t)((target_addr >> 48) & 0xffffU)) << 5), /* movk x16, #imm48, lsl #48 */
		0xd61f0200U,                                                      /* br x16 */
	};

	ret = aarch64_insn_patch_text(addrs, insns, 5);
	if (ret)
		return ret;

	gp_orig_stub_site = site;
	gp_orig_stub_insns = 5;
	return 0;
}

static void fgp_unpatch_orig_trampoline(void)
{
	void *addrs[5];
	uint32_t insns[5];
	unsigned int i;

	if (!gp_orig_stub_site || !gp_orig_stub_insns)
		return;

	for (i = 0; i < gp_orig_stub_insns; i++) {
		addrs[i] = (void *)(gp_orig_stub_site + i * sizeof(uint32_t));
		insns[i] = FGP_AARCH64_NOP;
	}

	aarch64_insn_patch_text(addrs, insns, (int)gp_orig_stub_insns);
	gp_orig_stub_site = 0;
	gp_orig_stub_insns = 0;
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
		 * If the syscall entry is a thin wrapper (<= 128B) that calls/tail-calls
		 * an LTO-outlined body (e.g. __do_sys_*.llvm.* under ThinLTO + PAC/SCS),
		 * probe every external b/bl target (skipping cold paths like __stack_chk_fail).
		 */
		if (sz <= 128) {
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
	if (!aarch64_insn_gen_branch_imm_fn || !aarch64_insn_patch_text_fn)
		return -ENOENT;
#endif
	uintptr_t symbol_raw = kallsyms_lookup_name("find_user");
	uintptr_t symbol_addr = fgp_unwrap_cfi_jt(symbol_raw);
	uintptr_t symbol_cfi_jt = kallsyms_lookup_name("find_user.cfi_jt");
	if (!symbol_addr)
		return -ENOENT;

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
	if (!patched_callsite_count)
		return 0;

	getpriority_hook_rollback();
	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_NONE);
	return 0;
}
