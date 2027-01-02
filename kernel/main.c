// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */
#include "kernel.h"

#if !defined(__aarch64__)
static_assert(1 == 0, "ARM64 only!");
#endif

#ifdef pr_fmt
#undef pr_fmt
#define pr_fmt(fmt) "fgetpriority: " fmt
#endif

#include "../core/include/kshunt_abi.h"

#ifdef MODULE /* LKM runtime binding to KShunt Hub + standalone Kprobe fallback */

static const struct ksh_hub_api *fgp_ksh_api = NULL;
static bool fgp_ksh_iso_acquired = false;

static uintptr_t kallsyms_lookup_name_fn = 0x0;
module_param(kallsyms_lookup_name_fn, ulong, 0000);
MODULE_PARM_DESC(kallsyms_lookup_name_fn, "kallsyms_lookup_name symaddr");

static bool force_kprobe = false;
module_param(force_kprobe, bool, 0444);
MODULE_PARM_DESC(force_kprobe, "Skip KShunt raw branch patching and use kprobe backend directly");

static bool enable_cgroup = true;
module_param(enable_cgroup, bool, 0444);
MODULE_PARM_DESC(enable_cgroup, "Allow KShunt shared VFS cgroup uid_<n> hooks (default: true; follows hide_cgroup flag dynamically; set 0 to force-disable)");

static bool enable_data = true;
module_param(enable_data, bool, 0444);
MODULE_PARM_DESC(enable_data, "Allow KShunt shared VFS /data parent metadata & internal package hiding (default: true; follows hide_data flag dynamically; set 0 to force-disable)");

static __nocfi unsigned long __fgp_kallsyms_lookup(const char *name)
{
	if (fgp_ksh_api)
		return ksh_api_kallsyms_lookup(fgp_ksh_api, name);
	if (!kallsyms_lookup_name_fn)
		return 0;
	return ((unsigned long (*)(const char *))kallsyms_lookup_name_fn)(name);
}
#define kallsyms_lookup_name __fgp_kallsyms_lookup

static int fgp_bootstrap_runtime(void)
{
	unsigned long lookup_addr = ksh_client_bootstrap_kallsyms(kallsyms_lookup_name_fn);

	if (lookup_addr) {
		*(volatile uintptr_t *)&kallsyms_lookup_name_fn = lookup_addr;
		smp_mb();
		fgp_ksh_api = ksh_client_bind((unsigned long (*)(const char *))lookup_addr,
					      1U, offsetof(struct ksh_hub_api, vfs_register_ex));
	}

	if (fgp_ksh_api) {
		pr_info("bound to KShunt Hub (abi=%u build=%u)\n",
			fgp_ksh_api->abi_ver, fgp_ksh_api->build_ver);
		if (ksh_api_iso_acquire(fgp_ksh_api) == 0) {
			fgp_ksh_iso_acquired = true;
		} else {
			pr_warn("KShunt iso_acquire failed; continuing with local iso table\n");
		}
		return 0;
	}

	if (!kallsyms_lookup_name_fn) {
		pr_err("failed to resolve kallsyms_lookup_name and KShunt Hub not found\n");
		return -ENOENT;
	}

	pr_info("KShunt Hub not loaded; will degrade to standalone kprobe backend\n");
	return 0;
}

static struct kobject *mod_kobj_parent_backup = nullptr;

#endif /* MODULE */

/* Override kprobe reg/unreg via kallsyms for KMI portability */
static __nocfi int __register_kprobe(struct kprobe *p)
{
	typeof(__register_kprobe) *fn = (typeof(__register_kprobe) *)kallsyms_lookup_name("register_kprobe");
	if (!fn)
		return -ENOENT;
	return fn(p);
}
#define register_kprobe __register_kprobe

static __nocfi void __unregister_kprobe(struct kprobe *p)
{
	typeof(__unregister_kprobe) *fn = (typeof(__unregister_kprobe) *)kallsyms_lookup_name("unregister_kprobe");
	if (!fn)
		return;
	fn(p);
}
#define unregister_kprobe __unregister_kprobe

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
__weak long copy_from_kernel_nofault(void *dst, const void *src, size_t size)
{
	long ret;
	mm_segment_t old_fs = get_fs();

	set_fs(KERNEL_DS);
	pagefault_disable();
	ret = __copy_from_user_inatomic(dst, (__force const void __user *)src, size);
	pagefault_enable();
	set_fs(old_fs);

	return ret ? -EFAULT : 0;
}
#endif

#include "arch.h"
#include "routine.h"
#include "cgroup_hide.c"
#include "data_hide.c"
#include "routine_kp.c"
#include "routine_raw.c"

static int __init fgetpriority_init(void)
{
	int ret;

	pr_info("init: Hello World!\n");

#ifdef MODULE
	ret = fgp_bootstrap_runtime();
	if (ret)
		return ret;
#endif

	ret = fgp_state_init();
	if (ret) {
#ifdef MODULE
		if (fgp_ksh_iso_acquired) {
			ksh_api_iso_release(fgp_ksh_api);
			fgp_ksh_iso_acquired = false;
		}
		if (fgp_ksh_api) {
			ksh_client_unbind(fgp_ksh_api);
			fgp_ksh_api = NULL;
		}
#endif
		return ret;
	}

	ret =
#ifdef MODULE
		(force_kprobe || !fgp_ksh_api) ? -EOPNOTSUPP :
#endif
		getpriority_hook_init();
	pr_info("init: raw hook ret: %d\n", ret);
	if (!ret)
		goto hooks_ready;

	pr_info("init: raw branch patching skipped/failed (%d), falling back to kprobes!\n", ret);
	ret = getpriority_kp_init();
	if (!ret)
		goto hooks_ready;

	pr_info("init: kp fallback failed! ret: %d\n", ret);
	fgp_ksh_pkg_sync_cancel();
#ifdef MODULE
	if (fgp_ksh_iso_acquired) {
		ksh_api_iso_release(fgp_ksh_api);
		fgp_ksh_iso_acquired = false;
	}
	if (fgp_ksh_api) {
		ksh_client_unbind(fgp_ksh_api);
		fgp_ksh_api = NULL;
	}
#endif
	fgp_state_cleanup();
	return ret;

hooks_ready:
	/* Sync unified cgroup + /data VFS hooks with active flags via KShunt shared chain */
#ifdef MODULE
	fgp_vfs_hide_init();
#endif

#ifdef MODULE
	mod_kobj_parent_backup = THIS_MODULE->mkobj.kobj.parent;
	kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
	pr_info("init: ok!\n");
	return 0;
}

static void __exit fgetpriority_exit(void)
{
#ifdef MODULE
	int ret = kobject_add(&THIS_MODULE->mkobj.kobj, mod_kobj_parent_backup, "%s", THIS_MODULE->name);
	if (ret)
		pr_warn("kobject_add ret: %d\n", ret);
	else
		pr_info("kobject_add ret: %d\n", ret);

	/* 1. Mark VFS exiting and unregister KShunt shared VFS node (4-stage per-CPU drain inside Hub) */
	fgp_vfs_hide_exit();

	/* 2. Detach KShunt exclusive find_user raw hook (rollback + sync_rcu_tasks inside Hub) */
	(void)getpriority_hook_exit();

	/* 3. Unregister kprobe fallback if active */
	getpriority_kp_exit();

	/* 4. Wait for any in-flight fgp_handle_ctl() / readers before cancelling workqueues */
	synchronize_rcu();
	fgp_vfs_sync_cancel();
	fgp_ksh_pkg_sync_cancel();

	/* 5. Release KShunt ISO service & module reference */
	if (fgp_ksh_iso_acquired) {
		ksh_api_iso_release(fgp_ksh_api);
		fgp_ksh_iso_acquired = false;
	}
	if (fgp_ksh_api) {
		ksh_client_unbind(fgp_ksh_api);
		fgp_ksh_api = NULL;
	}

	/* 6. Drain call_rcu callbacks & free dynamic state tables */
	rcu_barrier();
	fgp_state_cleanup();
	pr_info("exit: ignore rmmod dmesg splat. #notabug\n");
	pr_info("exit: Goodbye!\n");
	return;
#else /* !MODULE */
	__builtin_trap();
	__builtin_unreachable();
#endif /* !MODULE */
}

module_init(fgetpriority_init);
module_exit(fgetpriority_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("xx");
MODULE_DESCRIPTION("fgetpriority");

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
