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

#ifdef MODULE /* stub patched to real find_user() at init */
__asm__ (
	"\n .text"
	"\n .p2align 2"
	"\n .global gp_orig_find_user"
	"\n gp_orig_find_user:"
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

#define estimate_sz (256 * 4)

static const char *const priority_syscalls[] = {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0)
	"__arm64_sys_getpriority",
	"__arm64_sys_setpriority",
	"__arm64_sys_ioprio_set",
	"__arm64_sys_ioprio_get",
#else
	"sys_getpriority",
	"sys_setpriority",
	"sys_ioprio_set",
	"sys_ioprio_get",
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

#define MAX_PATCHED_CALLSITES (ARRAY_SIZE(priority_syscalls) + ARRAY_SIZE(compat_priority_syscalls))
static uintptr_t patched_callsites[MAX_PATCHED_CALLSITES];
static size_t patched_callsite_sizes[MAX_PATCHED_CALLSITES];
static unsigned int patched_callsite_count = 0;

static void getpriority_hook_rollback(uintptr_t find_user_addr)
{
	uintptr_t hook_addr = (uintptr_t)&gphook_find_user;

	while (patched_callsite_count > 0) {
		unsigned int i = --patched_callsite_count;
		int r = arm64_b_or_bl_patch(patched_callsites[i],
					    patched_callsite_sizes[i],
					    hook_addr,
					    find_user_addr);
		if (r)
			pr_info("%s: rollback callsite[%u] failed: %d\n", __func__, i, r);
		patched_callsites[i] = 0;
		patched_callsite_sizes[i] = 0;
	}
}

static __init int getpriority_hook_init(void)
{
	uintptr_t symbol_addr = kallsyms_lookup_name("find_user");
	if (!symbol_addr)
		return -ENOENT;

	uintptr_t hook_addr = (uintptr_t)&gphook_find_user;
	int ret = 0;

#ifdef MODULE
	ret = arm64_b_or_bl_patch(hook_addr,
				  get_ksym_size(hook_addr, estimate_sz),
				  (uintptr_t)&gp_orig_find_user,
				  symbol_addr);
	if (ret) {
		pr_info("%s: patch gp_orig_find_user failed: %d\n", __func__, ret);
		return ret;
	}
#endif

	patched_callsite_count = 0;
	for (unsigned int i = 0; i < ARRAY_SIZE(priority_syscalls); i++) {
		uintptr_t callsite = kallsyms_lookup_name(priority_syscalls[i]);
		if (!callsite) {
			pr_info("%s: syscall %s not found\n", __func__, priority_syscalls[i]);
			getpriority_hook_rollback(symbol_addr);
			return -ENOENT;
		}

		size_t sz = get_ksym_size(callsite, estimate_sz);
		ret = arm64_b_or_bl_patch(callsite, sz, symbol_addr, hook_addr);
		if (ret) {
			pr_info("%s: patch %s failed: %d\n", __func__, priority_syscalls[i], ret);
			getpriority_hook_rollback(symbol_addr);
			return ret;
		}

		patched_callsites[patched_callsite_count] = callsite;
		patched_callsite_sizes[patched_callsite_count] = sz;
		patched_callsite_count++;
	}

	for (unsigned int i = 0; i < ARRAY_SIZE(compat_priority_syscalls); i++) {
		uintptr_t callsite = kallsyms_lookup_name(compat_priority_syscalls[i]);
		if (!callsite)
			continue;

		size_t sz = get_ksym_size(callsite, estimate_sz);
		ret = arm64_b_or_bl_patch(callsite, sz, symbol_addr, hook_addr);
		if (ret == -ENOENT)
			continue;
		if (ret) {
			pr_info("%s: patch compat %s failed: %d\n", __func__, compat_priority_syscalls[i], ret);
			getpriority_hook_rollback(symbol_addr);
			return ret;
		}

		patched_callsites[patched_callsite_count] = callsite;
		patched_callsite_sizes[patched_callsite_count] = sz;
		patched_callsite_count++;
	}

	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_RAW);
	pr_info("%s: ok! patched %u callsites\n", __func__, patched_callsite_count);
	return 0;
}

static int getpriority_hook_exit(void)
{
	if (!patched_callsite_count)
		return 0;

	uintptr_t symbol_addr = kallsyms_lookup_name("find_user");
	if (!symbol_addr)
		return -ENOENT;

	getpriority_hook_rollback(symbol_addr);
	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_NONE);
	return 0;
}
