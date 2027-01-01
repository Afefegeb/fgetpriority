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

#ifdef MODULE /* overrides for LKM */

static uintptr_t aarch64_insn_patch_text_fn = 0x0;
static __nocfi int __aarch64_insn_patch_text(void *addrs[], u32 insns[], int cnt)
{
	assume(!!aarch64_insn_patch_text_fn);
	return ((typeof(__aarch64_insn_patch_text) *)aarch64_insn_patch_text_fn)(addrs, insns, cnt);
}
#define aarch64_insn_patch_text __aarch64_insn_patch_text

static uintptr_t aarch64_insn_gen_branch_imm_fn = 0x0;
static __nocfi u32 __aarch64_insn_gen_branch_imm(unsigned long pc, unsigned long addr, enum aarch64_insn_branch_type type)
{
	assume(!!aarch64_insn_gen_branch_imm_fn);
	return ((typeof(__aarch64_insn_gen_branch_imm) *)aarch64_insn_gen_branch_imm_fn)(pc, addr, type);
}
#define aarch64_insn_gen_branch_imm __aarch64_insn_gen_branch_imm

static uintptr_t kallsyms_lookup_name_fn = 0x0;
static __nocfi unsigned long __kallsyms_lookup_name(const char *name)
{
	assume(!!kallsyms_lookup_name_fn);
	return ((typeof (__kallsyms_lookup_name) *)kallsyms_lookup_name_fn)(name);
}
#define kallsyms_lookup_name __kallsyms_lookup_name

/**
 * user suppliable kallsyms_lookup_name address
 *
 * kind of needed on KP users. kernel addresses are shifted hugely.
 * I'm not scanning shit that huge.
 */
module_param(kallsyms_lookup_name_fn, ulong, 0000);
MODULE_PARM_DESC(kallsyms_lookup_name_fn, "kallsyms_lookup_name symaddr");

/**
 *  kallsyms_lookup_size_offset from sprint_symbol actually
 */
static int compat_kallsyms_lookup_size_offset(unsigned long addr, unsigned long *symbolsize, unsigned long *offset)
{
	char buf[KSYM_SYMBOL_LEN];
	unsigned long u_sz;
	unsigned long u_off;

	if (!addr || !symbolsize || !offset)
		return 0;

	if (!(sprint_symbol(buf, addr) > 0))
		return 0;		
	
//	pr_info("symbol is: %s \n", buf);

	char *c_sz = strchr(buf, '/');
	if (!c_sz)
		return 0;

	// Strip trailing " [module_name]" emitted by sprint_symbol for module symbols.
	char *c_sp = strchr(c_sz + 1, ' ');
	if (c_sp)
		c_sp[0] = 0;

	if (kstrtoul(c_sz + 1, 0, &u_sz))
		return 0;

	// null '/', strtok called back.
	c_sz[0] = 0;

	char *c_off = strchr(buf, '+');
	if (!c_off)
		return 0;	

	if (kstrtoul(c_off + 1, 0, &u_off))
		return 0;		

//	pr_info("symbol_size: %zu \n", u_sz);
//	pr_info("symbol_offset: %zu \n", u_off);

	*symbolsize = u_sz;
	*offset = u_off;

	return 1;
}
#define kallsyms_lookup_size_offset compat_kallsyms_lookup_size_offset

static int bootstrap_kallsyms_lookup_name(uintptr_t ptr)
{
	extern long copy_from_kernel_nofault(void *dst, const void *src, size_t size);

	constexpr int max_iter = 400000;
	constexpr char sym[] = "kallsyms_lookup_name+";
	uintptr_t anchor = ptr;

	char buf[KSYM_SYMBOL_LEN];
	uint32_t ibuf;
	int iter = 0;

	uintptr_t curr = ptr;
	bool up = true;

	// record
	uintptr_t r_high = 0x0;
	uintptr_t r_low = 0x0;

	/**
	 * radiating scan, expect some cache trashing.
	 * however for this one it is worth it.
	 */
start_r:
	if (iter >= max_iter) {
		pr_info("%s: bootsrap fail! iter: %d range: 0x%lx ~ 0x%lx\n", __func__, iter, r_high, r_low);
		return -ERANGE;
	}

	if (!!copy_from_kernel_nofault(&ibuf, (void *)curr, sizeof(uint32_t)))
		goto inc;

	if (sprint_symbol(buf, curr) < sizeof(sym))
		goto inc;

	if (strstarts(buf, sym))
		goto found_candidate;

inc: // assumes that kallsyms_lookup_name is atleast 32 insns
	if (up) {
		iter++;
		r_high = curr;
		curr = anchor + sizeof(uint32_t) * 16 * iter;
		up = false;
	} else {
		r_low = curr;
		curr = anchor - sizeof(uint32_t) * 16 * iter;
		up = true;
	}

	goto start_r;

found_candidate:;
	char *sl = strchr(buf, '/');
	if (!sl)
		goto inc;
	
	sl[0] = 0;

	char *pl = strchr(buf, '+');
	if (!pl)
		goto inc;

	pr_info("candidate found: %s @ 0x%lx\n", buf, curr);

	unsigned long offset;
	if (kstrtoul(pl + 1, 0, &offset))
		goto inc;

	uintptr_t test_p = curr - offset;
	if (!(sprint_symbol(buf, test_p) > 0))
		goto inc;

	if (!strstr(buf, "+0x0"))
		goto inc;

	curr = curr - offset;
	pr_info("%s: %s found at 0x%lx iter: %d range: 0x%lx ~ 0x%lx\n", __func__, buf, curr, iter, r_high, r_low);
	*(volatile uintptr_t *)&kallsyms_lookup_name_fn = curr;
	smp_mb();
	return 0;
}

static noinline uintptr_t fgp_unwrap_cfi_jt(uintptr_t addr);

static uintptr_t synchronize_rcu_tasks_fn = 0x0;
static __nocfi void fgp_synchronize_rcu_tasks(void)
{
	if (synchronize_rcu_tasks_fn) {
		((void (*)(void))synchronize_rcu_tasks_fn)();
		synchronize_rcu();
	} else {
		/* Fallback when CONFIG_TASKS_RCU is absent on stripped kernels */
		synchronize_rcu();
		msleep(20);
	}
}

static uintptr_t fgp_find_vma_fn = 0x0;
static __nocfi struct vm_area_struct *fgp_find_vma(struct mm_struct *mm, unsigned long addr)
{
	if (!fgp_find_vma_fn)
		return NULL;
	return ((struct vm_area_struct *(*)(struct mm_struct *, unsigned long))fgp_find_vma_fn)(mm, addr);
}

static uintptr_t fgp_get_cmdline_fn = 0x0;
static __nocfi int fgp_get_cmdline(struct task_struct *task, char *buffer, int buflen)
{
	if (!fgp_get_cmdline_fn)
		return 0;
	return ((int (*)(struct task_struct *, char *, int))fgp_get_cmdline_fn)(task, buffer, buflen);
}

static int bootstrap_module(void)
{
	/**
	 * holy fucking shit. KP shifts the kernel so much that
	 * it is unplausible to scan at this point. reee
	 *
	 * this serves as a fallback for now.
	 * will out figure shit later. (261105)
	 */
	if (!kallsyms_lookup_name_fn)
		goto bootstrap;

	char buf[KSYM_SYMBOL_LEN];

	if (sprint_symbol(buf, kallsyms_lookup_name_fn) <= 0)
		goto bootstrap;

	if (!strstarts(buf, "kallsyms_lookup_name+0x0/") &&
	    strcmp(buf, "kallsyms_lookup_name+0x0") != 0)
		goto bootstrap;

	pr_info("kallsyms_lookup_name: 0x%lx (via module_param)\n", kallsyms_lookup_name_fn);
	goto resolve;

bootstrap:;
	constexpr char sym[] = "sprint_symbol";
	uintptr_t addr = fgp_unwrap_cfi_jt((uintptr_t)&sprint_symbol);
	pr_info("%s: %s @ 0x%lx \n", __func__, sym, addr);
	int err = bootstrap_kallsyms_lookup_name(addr);
	if (err)
		return err;
resolve:
	/* Optional for kprobe fallback: leave NULL so getpriority_hook_init() degrades gracefully */
	aarch64_insn_gen_branch_imm_fn = (uintptr_t)kallsyms_lookup_name("aarch64_insn_gen_branch_imm");
	aarch64_insn_patch_text_fn = (uintptr_t)kallsyms_lookup_name("aarch64_insn_patch_text");
	synchronize_rcu_tasks_fn = (uintptr_t)kallsyms_lookup_name("synchronize_rcu_tasks");
	fgp_find_vma_fn = (uintptr_t)kallsyms_lookup_name("find_vma");
	fgp_get_cmdline_fn = (uintptr_t)kallsyms_lookup_name("get_cmdline");

	smp_mb();

	return 0;
}

static bool force_kprobe = false;
module_param(force_kprobe, bool, 0444);
MODULE_PARM_DESC(force_kprobe, "Skip raw branch patching and use kprobe backend directly");

static bool force_veneer = false;
module_param(force_veneer, bool, 0444);
MODULE_PARM_DESC(force_veneer, "Skip direct BL patching and force Tier-2 core .text alignment veneer");

static struct kobject *mod_kobj_parent_backup = nullptr;

#else /* !MODULE */
#define fgp_find_vma find_vma
#define fgp_get_cmdline get_cmdline
#endif // MODULE

// override kprobe reg and unreg
static __nocfi int __register_kprobe(struct kprobe *p)
{
	typeof(__register_kprobe) *fn = kallsyms_lookup_name("register_kprobe");
	if (!fn)
		return -ENOENT;
	return fn(p);
}
#define register_kprobe __register_kprobe

static __nocfi void __unregister_kprobe(struct kprobe *p)
{
	typeof(__unregister_kprobe) *fn = kallsyms_lookup_name("unregister_kprobe");
	if (!fn)
		return;
	fn(p);
}
#define unregister_kprobe __unregister_kprobe

static size_t get_ksym_size(uintptr_t symbol_addr, size_t retfail)
{
	unsigned long offset = 0;
	unsigned long symbolsize = 0;

	// means lookup failed, just return retfail
	if (!kallsyms_lookup_size_offset(symbol_addr, &symbolsize, &offset))
		return retfail;		

	if (!symbolsize && !offset)
		return retfail;

	return symbolsize;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0) // probe_kernel_read
__weak long copy_from_kernel_nofault(void *dst, const void *src, size_t size)
{
	// https://elixir.bootlin.com/linux/v5.2.21/source/mm/maccess.c#L27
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
#include "arm64_branch_patch.h"
#include "routine.h"
#include "iso_kernel.h"
#include "routine_kp.c"
#include "routine_raw.c"

static int __init fgetpriority_init(void)
{
	pr_info("init: Hello World!\n");

#ifdef MODULE
	int err = bootstrap_module();
	if (err)
		return err;
#endif
	int st_err = fgp_state_init();
	if (st_err)
		return st_err;

	int ret =
#ifdef MODULE
		force_kprobe ? -EOPNOTSUPP :
#endif
		getpriority_hook_init();
	pr_info("init: ret: %d\n", ret);
	if (!ret)
		goto done;

	pr_info("init: raw branch patching skipped/failed (%d), falling back to kprobes!\n", ret);
	ret = getpriority_kp_init();
	if (!ret)
		goto done;

	pr_info("init: kp fallback failed! ret: %d\n", ret);
	fgp_iso_vma_scan_cancel();
	fgp_state_cleanup();
	return ret;

done:;
#ifdef MODULE
	mod_kobj_parent_backup = THIS_MODULE->mkobj.kobj.parent;
	kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
	pr_info("init: ok!\n");
	return ret;
}

static void __exit fgetpriority_exit(void)
{
#ifdef MODULE
	int ret = kobject_add(&THIS_MODULE->mkobj.kobj, mod_kobj_parent_backup, "%s", THIS_MODULE->name);
	if (ret)
		pr_warn("kobject_add ret: %d\n", ret);
	else
		pr_info("kobject_add ret: %d\n", ret);

	int r = getpriority_hook_exit();
	if (r)
		pr_info("%s: ret: %d \n", __func__, r);
	else {
		unsigned int wait_ms = 0;
		long inflight;

		/*
		 * 4-stage safe unload (covers both non-sleeping find_user and
		 * sleepable security_socket_sendmsg / copy_from_iter hooks):
		 *  1. Callsites restored above (no new entrants).
		 *  2. First synchronize_rcu_tasks() drains veneers & prologues.
		 *  3. Wait for per-CPU inflight sum == 0.
		 *  4. Second synchronize_rcu_tasks() drains epilogues before unpatching.
		 */
		fgp_synchronize_rcu_tasks();
		while ((inflight = fgp_inflight_sum()) != 0) {
			if (wait_ms == 1000U)
				pr_info("%s: waiting for %ld in-flight hook(s) before unload\n",
					__func__, inflight);
			msleep(10);
			wait_ms += 10U;
		}
		fgp_synchronize_rcu_tasks();
		fgp_unpatch_veneer();
		fgp_unpatch_orig_trampoline();
	}

	getpriority_kp_exit();
	synchronize_rcu();
	fgp_iso_vma_scan_cancel();
	rcu_barrier();
	fgp_state_cleanup();
	pr_info("exit: ignore rmmod dmesg splat. #notabug\n");
	pr_info("exit: Goodbye!\n");
	return;

#else /* ! MODULE */
	__builtin_trap();
	__builtin_unreachable();
#endif /* ! MODULE */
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
