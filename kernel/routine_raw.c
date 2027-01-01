// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

#ifdef MODULE

KSH_DEFINE_ORIG_STUB(gp_orig_find_user);
extern struct user_struct *gp_orig_find_user(kuid_t uid);

static void *fgp_find_user_handle = NULL;

KSH_HOOK_NO_TAIL struct user_struct *gphook_find_user(kuid_t uid)
{
	/*
	 * Swap uid to INVALID_UID before calling real find_user().
	 * Eliminates timing side-channels between running and non-running
	 * hidden UIDs and avoids refcounting real user_structs.
	 */
	uid = fgp_filter_uid(uid);
	asm volatile("" : "+r"(uid.val));

	struct user_struct *ret = gp_orig_find_user(uid);
	asm volatile("" : "+r"(ret));
	return ret;
}

static noinline bool fgp_find_user_caller_filter(const char *sym, void *ctx)
{
	static const char *const prefixes[] = {
		"__arm64_sys_getpriority",
		"__do_sys_getpriority",
		"__se_sys_getpriority",
		"__arm64_compat_sys_getpriority",
		"sys_getpriority",
		"compat_sys_getpriority",
		"__arm64_sys_setpriority",
		"__do_sys_setpriority",
		"__se_sys_setpriority",
		"__arm64_compat_sys_setpriority",
		"sys_setpriority",
		"compat_sys_setpriority",
		"__arm64_sys_ioprio_set",
		"__do_sys_ioprio_set",
		"__se_sys_ioprio_set",
		"__arm64_compat_sys_ioprio_set",
		"sys_ioprio_set",
		"compat_sys_ioprio_set",
		"__arm64_sys_ioprio_get",
		"__do_sys_ioprio_get",
		"__se_sys_ioprio_get",
		"__arm64_compat_sys_ioprio_get",
		"sys_ioprio_get",
		"compat_sys_ioprio_get",
	};
	unsigned int i;

	(void)ctx;
	if (!sym || !sym[0])
		return false;

	for (i = 0; i < ARRAY_SIZE(prefixes); i++) {
		if (strstarts(sym, prefixes[i]))
			return true;
	}
	return false;
}

static __init int getpriority_hook_init(void)
{
	struct ksh_raw_hook_desc desc;
	unsigned int patched_cnt = 0;
	int ret;

	if (!fgp_ksh_api)
		return -ENODEV;

	memset(&desc, 0, sizeof(desc));
	desc.name = "fget:find_user";
	desc.sym_names[0] = "find_user";
	desc.orig_stub_addr = (uintptr_t)&gp_orig_find_user;
	desc.hook_fn_addr = (uintptr_t)&gphook_find_user;
	desc.caller_filter = fgp_find_user_caller_filter;
	desc.allow_b_and_bl = true;
	desc.patched_cnt_out = &patched_cnt;

	ret = ksh_api_raw_attach_hook(fgp_ksh_api, &desc, &fgp_find_user_handle);
	if (ret) {
		pr_info("%s: KShunt raw_attach_hook(find_user) failed: %d\n", __func__, ret);
		return ret;
	}

	if (patched_cnt < 4U) {
		pr_warn("%s: expected >=4 priority syscall callsites, got %u; detaching for kprobe fallback\n",
			__func__, patched_cnt);
		ksh_api_raw_detach_hook(fgp_ksh_api, fgp_find_user_handle, NULL);
		fgp_find_user_handle = NULL;
		return -ENOENT;
	}

	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_RAW);
	pr_info("%s: ok! KShunt raw-patched %u find_user callsites\n", __func__, patched_cnt);
	return 0;
}

static int getpriority_hook_exit(void)
{
	if (!fgp_find_user_handle)
		return 0;

	/* gphook_find_user is non-sleeping; KShunt runs rollback + dual synchronize_rcu_tasks */
	ksh_api_raw_detach_hook(fgp_ksh_api, fgp_find_user_handle, NULL);
	fgp_find_user_handle = NULL;
	WRITE_ONCE(fgp_backend_type, FGP_BACKEND_NONE);
	return 0;
}

#else /* !MODULE (built-in kernel build without KShunt LKM): degrade cleanly to kprobe */

static __init int getpriority_hook_init(void)
{
	return -EOPNOTSUPP;
}

static int getpriority_hook_exit(void)
{
	return 0;
}

#endif /* MODULE */
