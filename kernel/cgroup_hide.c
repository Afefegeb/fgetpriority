// SPDX-License-Identifier: GPL-2.0-only
/*
 * cgroup_hide.c - Pure-dentry /sys/fs/cgroup/uid_<n> hiding via KShunt VFS chain.
 *
 * Rules strictly observed (KShunt Architecture Spec v1.0):
 *   - Superblock magic fast path (CGROUP2_SUPER_MAGIC / CGROUP_SUPER_MAGIC):
 *     non-cgroupfs VFS traffic exits in ~1 ns without touching dentry names.
 *   - Pure dentry->d_parent upward walk to d_sb->s_root (max depth 16) under
 *     rcu_read_lock(); ZERO d_path() / string path parsing.
 *   - Reuses fgetpriority's branchless UID policy (including KShunt isolated
 *     host attribution & SDK sandbox mapping) for 100% consistency between
 *     getpriority()/ioprio_get() and cgroupfs visibility.
 *   - NEVER calls path_put() or fput() inside VFS post callbacks; returning
 *     KSH_ACT_BLOCK delegates single ownership release to KShunt Hub (T7).
 */

#pragma once

#ifndef CGROUP_SUPER_MAGIC
#define CGROUP_SUPER_MAGIC  0x27e0ebUL
#endif

#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270UL
#endif

/* Pure C parser for cgroupfs "uid_<digits>" directory names (host-testable). */
static inline bool fgp_parse_cgroup_uid_name(const char *name, size_t len, u32 *uid_out)
{
	u64 acc = 0;
	size_t i;

	if (!name || len < 5U || len > 14U)
		return false;
	if (name[0] != 'u' || name[1] != 'i' || name[2] != 'd' || name[3] != '_')
		return false;

	for (i = 4U; i < len; i++) {
		char c = name[i];
		if (c < '0' || c > '9')
			return false;
		acc = acc * 10ULL + (u64)(c - '0');
		if (acc > 0xFFFFFFFFULL)
			return false;
	}
	*uid_out = (u32)acc;
	return true;
}

#if defined(__KERNEL__) && defined(MODULE)

static void *fgp_cgroup_vfs_handle = NULL;

static __always_inline bool fgp_is_cgroup_sb(const struct super_block *sb)
{
	return sb && (sb->s_magic == CGROUP2_SUPER_MAGIC || sb->s_magic == CGROUP_SUPER_MAGIC);
}

static __always_inline bool fgp_cgroup_caller_fast_skip(void)
{
	u32 c_app = current_uid().val % AID_USER_OFFSET;

	if (likely(c_app < MIN_APP_PROCESS_UID))
		return true;
	return !fgp_cgroup_feature_enabled();
}

/*
 * Walk up from `dentry` to `d_sb->s_root` (max depth 16) under rcu_read_lock()
 * looking for any `uid_<digits>` ancestor directory inside cgroupfs/cgroup2.
 */
static bool fgp_cgroup_dentry_extract_uid(struct dentry *dentry, u32 *uid_out)
{
	struct dentry *cur = dentry;
	struct dentry *root;
	unsigned int depth;

	if (!dentry || !dentry->d_sb || !fgp_is_cgroup_sb(dentry->d_sb))
		return false;

	root = dentry->d_sb->s_root;
	rcu_read_lock();
	for (depth = 0; depth < 16U && cur && cur != root; depth++) {
		const char *name = (const char *)READ_ONCE(cur->d_name.name);
		size_t len = READ_ONCE(cur->d_name.len);
		struct dentry *parent;

		if (fgp_parse_cgroup_uid_name(name, len, uid_out)) {
			rcu_read_unlock();
			return true;
		}
		parent = READ_ONCE(cur->d_parent);
		if (!parent || parent == cur)
			break;
		cur = parent;
	}
	rcu_read_unlock();
	return false;
}

static bool fgp_cg_dir_begin(struct ksh_dir_iter_ctx *ctx)
{
	if (!ctx || !ctx->file || !ctx->file->f_path.dentry)
		return false;
	if (!fgp_is_cgroup_sb(ctx->file->f_path.dentry->d_sb))
		return false;
	if (fgp_cgroup_caller_fast_skip())
		return false;
	return fgp_caller_is_filtered();
}

static bool fgp_cg_dirent_hide(const struct ksh_dirent_ctx *ctx)
{
	u32 uid = 0;

	if (!ctx || !ctx->name || ctx->namlen < 5)
		return false;
	if (!fgp_parse_cgroup_uid_name(ctx->name, (size_t)ctx->namlen, &uid))
		return false;
	if (getpriority_should_swap(KUIDT_INIT(uid))) {
		fgp_cgroup_record_hit();
		return true;
	}
	return false;
}

static int fgp_cg_lookup_post(struct ksh_lookup_ctx *ctx)
{
	u32 uid = 0;

	if (!ctx || ctx->orig_ret != 0 || !ctx->path || !ctx->path->dentry)
		return KSH_ACT_CONTINUE;
	if (!fgp_is_cgroup_sb(ctx->path->dentry->d_sb))
		return KSH_ACT_CONTINUE;
	if (fgp_cgroup_caller_fast_skip())
		return KSH_ACT_CONTINUE;
	if (!fgp_cgroup_dentry_extract_uid(ctx->path->dentry, &uid))
		return KSH_ACT_CONTINUE;
	if (getpriority_should_swap(KUIDT_INIT(uid))) {
		fgp_cgroup_record_hit();
		ctx->override_err = -ENOENT;
		return KSH_ACT_BLOCK;
	}
	return KSH_ACT_CONTINUE;
}

static int fgp_cg_filp_open_post(struct ksh_filp_open_ctx *ctx)
{
	u32 uid = 0;

	if (!ctx || IS_ERR_OR_NULL(ctx->filp) || !ctx->filp->f_path.dentry)
		return KSH_ACT_CONTINUE;
	if (!fgp_is_cgroup_sb(ctx->filp->f_path.dentry->d_sb))
		return KSH_ACT_CONTINUE;
	if (fgp_cgroup_caller_fast_skip())
		return KSH_ACT_CONTINUE;
	if (!fgp_cgroup_dentry_extract_uid(ctx->filp->f_path.dentry, &uid))
		return KSH_ACT_CONTINUE;
	if (getpriority_should_swap(KUIDT_INIT(uid))) {
		fgp_cgroup_record_hit();
		ctx->override_err = -ENOENT;
		return KSH_ACT_BLOCK;
	}
	return KSH_ACT_CONTINUE;
}

static int fgp_cg_path_openat_post(struct ksh_path_openat_ctx *ctx)
{
	u32 uid = 0;

	if (!ctx || IS_ERR_OR_NULL(ctx->filp) || !ctx->filp->f_path.dentry)
		return KSH_ACT_CONTINUE;
	if (!fgp_is_cgroup_sb(ctx->filp->f_path.dentry->d_sb))
		return KSH_ACT_CONTINUE;
	if (fgp_cgroup_caller_fast_skip())
		return KSH_ACT_CONTINUE;
	if (!fgp_cgroup_dentry_extract_uid(ctx->filp->f_path.dentry, &uid))
		return KSH_ACT_CONTINUE;
	if (getpriority_should_swap(KUIDT_INIT(uid))) {
		fgp_cgroup_record_hit();
		ctx->override_err = -ENOENT;
		return KSH_ACT_BLOCK;
	}
	return KSH_ACT_CONTINUE;
}

static const struct ksh_vfs_ops fgp_cgroup_vfs_ops = {
	.name             = "fget_cgroup",
	.priority         = 20,
	.dir_begin        = fgp_cg_dir_begin,
	.dirent_hide      = fgp_cg_dirent_hide,
	.lookup_post      = fgp_cg_lookup_post,
	.filp_open_post   = fgp_cg_filp_open_post,
	.path_openat_post = fgp_cg_path_openat_post,
};

static __init int fgp_cgroup_hide_init(void)
{
	int ret;

	if (!fgp_ksh_api)
		return -ENODEV;

	ret = ksh_api_vfs_register(fgp_ksh_api, &fgp_cgroup_vfs_ops, &fgp_cgroup_vfs_handle);
	if (ret) {
		pr_warn("%s: KShunt vfs_register failed: %d\n", __func__, ret);
		return ret;
	}

	WRITE_ONCE(fgp_cgroup_vfs_active, true);
	pr_info("%s: cgroup uid_<n> VFS hiding armed via KShunt (priority=20)\n", __func__);
	return 0;
}

static void fgp_cgroup_hide_exit(void)
{
	if (!fgp_cgroup_vfs_handle)
		return;

	WRITE_ONCE(fgp_cgroup_vfs_active, false);
	ksh_api_vfs_unregister(fgp_ksh_api, fgp_cgroup_vfs_handle);
	fgp_cgroup_vfs_handle = NULL;
}

#else /* !__KERNEL__ || !MODULE */

static inline int fgp_cgroup_hide_init(void) { return -ENODEV; }
static inline void fgp_cgroup_hide_exit(void) {}

#endif /* __KERNEL__ && MODULE */
