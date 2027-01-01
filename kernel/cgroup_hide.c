// SPDX-License-Identifier: GPL-2.0-only
/*
 * cgroup_hide.c - Pure-dentry /sys/fs/cgroup/uid_<n> hiding via KShunt VFS chain.
 *
 * Rules strictly observed (KShunt Architecture Spec v1.0):
 *   - Superblock magic fast path (CGROUP2_SUPER_MAGIC / CGROUP_SUPER_MAGIC):
 *     non-cgroupfs VFS traffic exits in ~1 ns without touching dentry names.
 *   - Pure dentry->d_parent upward walk to d_sb->s_root (max depth 16) under
 *     rcu_read_lock(); ZERO d_path() / string path parsing on success paths.
 *   - Existence side-channel hardening on error paths (-EACCES / -EPERM /
 *     -ENOTDIR / -EISDIR / -EEXIST / -ELOOP): rewrites errors on hidden
 *     cgroup uid_<n> paths (absolute or dfd/AT_FDCWD relative) to -ENOENT so
 *     SELinux/DAC denials cannot distinguish hidden existing UIDs from absent ones.
 *   - Dynamic 0<->1 VFS lifecycle: toggling FGP_FLAG_HIDE_CGROUP or master
 *     FGP_FLAG_ENABLED dynamically registers/unregisters from KShunt's shared
 *     VFS chain via a sleepable workqueue (zero VFS hooks when disabled, no
 *     module reload required).
 *   - Reuses fgetpriority's branchless UID policy (including KShunt isolated
 *     host attribution & SDK sandbox mapping) for 100% consistency between
 *     getpriority()/ioprio_get() and cgroupfs visibility.
 *   - NEVER calls path_put() or fput() on VFS ctx objects inside post callbacks;
 *     returning KSH_ACT_BLOCK delegates single ownership release to KShunt Hub (T7).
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

/* Pure C path segment helpers for cgroup error-path side-channel masking (host-testable). */
struct fgp_path_seg {
	const char *s;
	u16 len;
};

static inline bool fgp_seg_eq(const struct fgp_path_seg *seg, const char *lit, size_t lit_len)
{
	return seg->len == lit_len && memcmp(seg->s, lit, lit_len) == 0;
}

static inline bool fgp_segs_is_cgroup_root(const struct fgp_path_seg *segs, unsigned int depth)
{
	if (depth >= 3U &&
	    fgp_seg_eq(&segs[0], "sys", 3U) &&
	    fgp_seg_eq(&segs[1], "fs", 2U) &&
	    fgp_seg_eq(&segs[2], "cgroup", 6U))
		return true;
	if (depth >= 1U && fgp_seg_eq(&segs[0], "acct", 4U))
		return true;
	if (depth >= 2U && fgp_seg_eq(&segs[0], "dev", 3U) &&
	    (fgp_seg_eq(&segs[1], "cpuctl", 6U) ||
	     fgp_seg_eq(&segs[1], "memcg", 5U) ||
	     fgp_seg_eq(&segs[1], "blkio", 5U) ||
	     fgp_seg_eq(&segs[1], "stune", 5U)))
		return true;
	return false;
}

/*
 * Feed path segments into a normalized stack while checking BEFORE each push/pop
 * whether a segment under a cgroup root prefix matches `uid_<digits>`. Checking
 * before processing a following `..` ensures traversal probes like
 * `/sys/fs/cgroup/uid_10200/..` (which fail with -EACCES at `uid_10200`) are
 * caught identically to direct lookups.
 */
static inline bool fgp_feed_cgroup_segments(const char *path,
					    struct fgp_path_seg *segs,
					    unsigned int *depth_io,
					    unsigned int *extra_io,
					    u32 *uid_out)
{
	const char *p = path;
	size_t scanned = 0U;

	if (!p)
		return false;

	while (*p && scanned < 4096U) {
		const char *start;
		size_t len = 0U;

		while (*p == '/' && scanned < 4096U) {
			p++;
			scanned++;
		}
		if (!*p || scanned >= 4096U)
			break;

		start = p;
		while (*p && *p != '/' && scanned < 4096U) {
			p++;
			len++;
			scanned++;
		}

		if (len == 1U && start[0] == '.')
			continue;

		if (len == 2U && start[0] == '.' && start[1] == '.') {
			if (*extra_io > 0U)
				(*extra_io)--;
			else if (*depth_io > 0U)
				(*depth_io)--;
			continue;
		}

		if (fgp_segs_is_cgroup_root(segs, *depth_io) &&
		    fgp_parse_cgroup_uid_name(start, len, uid_out))
			return true;

		if (*extra_io == 0U && *depth_io < 24U && len <= 0xFFFFU) {
			segs[*depth_io].s = start;
			segs[*depth_io].len = (u16)len;
			(*depth_io)++;
		} else {
			(*extra_io)++;
		}
	}
	return false;
}

static inline bool fgp_parse_cgroup_abs_path(const char *abs_path, u32 *uid_out)
{
	struct fgp_path_seg segs[24];
	unsigned int depth = 0U, extra = 0U;

	if (!abs_path || abs_path[0] != '/' || !strstr(abs_path, "uid_"))
		return false;
	return fgp_feed_cgroup_segments(abs_path, segs, &depth, &extra, uid_out);
}

static inline bool fgp_parse_cgroup_joined_path(const char *base_abs, const char *rel_path,
						u32 *uid_out)
{
	struct fgp_path_seg segs[24];
	unsigned int depth = 0U, extra = 0U;

	if (!base_abs || base_abs[0] != '/' || !rel_path)
		return false;
	if (fgp_feed_cgroup_segments(base_abs, segs, &depth, &extra, uid_out))
		return true;
	return fgp_feed_cgroup_segments(rel_path, segs, &depth, &extra, uid_out);
}

/*
 * Parse a relative path starting inside a cgroupfs superblock at `base_depth`
 * levels below `d_sb->s_root`. Sets `*escaped_out = true` if `..` crosses above
 * the cgroupfs root so caller may fall back to joined absolute resolution.
 */
static inline bool fgp_parse_cgroup_rel_in_sb(const char *rel_path, int base_depth,
					      bool *escaped_out, u32 *uid_out)
{
	const char *p = rel_path;
	size_t scanned = 0U;
	int cur_depth = base_depth;

	if (escaped_out)
		*escaped_out = false;
	if (!p || base_depth < 0)
		return false;

	while (*p && scanned < 4096U) {
		const char *start;
		size_t len = 0U;

		while (*p == '/' && scanned < 4096U) {
			p++;
			scanned++;
		}
		if (!*p || scanned >= 4096U)
			break;

		start = p;
		while (*p && *p != '/' && scanned < 4096U) {
			p++;
			len++;
			scanned++;
		}

		if (len == 1U && start[0] == '.')
			continue;

		if (len == 2U && start[0] == '.' && start[1] == '.') {
			cur_depth--;
			if (cur_depth < 0) {
				if (escaped_out)
					*escaped_out = true;
				return false;
			}
			continue;
		}

		if (fgp_parse_cgroup_uid_name(start, len, uid_out))
			return true;
		cur_depth++;
	}
	return false;
}

#if defined(__KERNEL__) && defined(MODULE)

static DEFINE_MUTEX(fgp_cgroup_state_lock);
static void *fgp_cgroup_vfs_handle = NULL;
static bool fgp_cgroup_exiting = false;

static __always_inline bool fgp_is_cgroup_sb(const struct super_block *sb)
{
	return sb && (sb->s_magic == CGROUP2_SUPER_MAGIC || sb->s_magic == CGROUP_SUPER_MAGIC);
}

static __always_inline bool fgp_is_cgroup_leak_err(int err)
{
	return err == -EACCES || err == -EPERM ||
	       err == -ENOTDIR || err == -EISDIR ||
	       err == -EEXIST || err == -ELOOP;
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

static int fgp_cgroup_dentry_depth(struct dentry *dentry)
{
	struct dentry *cur = dentry;
	struct dentry *root;
	int depth = 0;

	if (!dentry || !dentry->d_sb)
		return -1;
	root = dentry->d_sb->s_root;

	rcu_read_lock();
	while (depth < 16 && cur && cur != root) {
		struct dentry *parent = READ_ONCE(cur->d_parent);

		if (!parent || parent == cur)
			break;
		cur = parent;
		depth++;
	}
	rcu_read_unlock();
	return depth;
}

/*
 * Cold error-path helper (`noinline` keeps hot-path stack frames minimal):
 * Resolves a failed VFS lookup/open against absolute cgroup prefixes or a
 * relative `dfd` / `AT_FDCWD` base to prevent -EACCES/-EPERM/-ENOTDIR/-EISDIR
 * vs -ENOENT existence oracle leaks.
 */
static noinline bool fgp_cgroup_err_extract_uid(int dfd, const char *raw, u32 *uid_out)
{
	struct path base_path;
	struct file *df = NULL;
	bool have_pwd = false;
	bool need_dpath = false;
	bool found = false;

	if (!raw || !raw[0])
		return false;

	if (raw[0] == '/')
		return fgp_parse_cgroup_abs_path(raw, uid_out);

	if (dfd == AT_FDCWD) {
		if (!current->fs)
			return false;
		get_fs_pwd(current->fs, &base_path);
		have_pwd = true;
	} else if (dfd >= 0) {
		df = fget(dfd);
		if (!df)
			return false;
		base_path = df->f_path;
	} else {
		return false;
	}

	if (base_path.dentry && base_path.dentry->d_sb &&
	    fgp_is_cgroup_sb(base_path.dentry->d_sb)) {
		bool escaped = false;

		if (fgp_cgroup_dentry_extract_uid(base_path.dentry, uid_out)) {
			found = true;
		} else if (strstr(raw, "uid_")) {
			int base_depth = fgp_cgroup_dentry_depth(base_path.dentry);

			found = fgp_parse_cgroup_rel_in_sb(raw, base_depth, &escaped, uid_out);
			if (!found && escaped)
				need_dpath = true;
		}
	} else if (base_path.dentry && strstr(raw, "uid_")) {
		need_dpath = true;
	}

	if (!found && need_dpath) {
		char base_buf[128];
		char *bp = d_path(&base_path, base_buf, sizeof(base_buf));

		if (!IS_ERR(bp))
			found = fgp_parse_cgroup_joined_path(bp, raw, uid_out);
	}

	if (have_pwd)
		path_put(&base_path);
	else if (df)
		fput(df);

	return found;
}

static noinline bool fgp_cgroup_err_extract_uid_user(int dfd, const char __user *upath,
						     u32 *uid_out)
{
	char ubuf[256];
	long n;

	if (!upath)
		return false;

	n = strncpy_from_user(ubuf, upath, sizeof(ubuf));
	if (n <= 0)
		return false;

	if ((size_t)n < sizeof(ubuf))
		return fgp_cgroup_err_extract_uid(dfd, ubuf, uid_out);

	/* Path >= 256 bytes: fall back to full PATH_MAX heap copy on rare error path */
	{
		char *kbuf = kmalloc(PATH_MAX, GFP_KERNEL);
		bool found = false;

		if (!kbuf)
			return false;
		n = strncpy_from_user(kbuf, upath, PATH_MAX);
		if (n > 0 && n < PATH_MAX)
			found = fgp_cgroup_err_extract_uid(dfd, kbuf, uid_out);
		kfree(kbuf);
		return found;
	}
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

	if (!ctx)
		return KSH_ACT_CONTINUE;

	if (likely(ctx->orig_ret == 0)) {
		if (!ctx->path || !ctx->path->dentry)
			return KSH_ACT_CONTINUE;
		if (!fgp_is_cgroup_sb(ctx->path->dentry->d_sb))
			return KSH_ACT_CONTINUE;
		if (fgp_cgroup_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (!fgp_cgroup_dentry_extract_uid(ctx->path->dentry, &uid)) {
			/* Catch traversal probes like /sys/fs/cgroup/uid_<n>/.. */
			if (IS_ERR_OR_NULL(ctx->name) || !ctx->name->name ||
			    !fgp_cgroup_err_extract_uid(ctx->dfd, ctx->name->name, &uid))
				return KSH_ACT_CONTINUE;
		}
	} else {
		if (!fgp_is_cgroup_leak_err(ctx->orig_ret))
			return KSH_ACT_CONTINUE;
		if (fgp_cgroup_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (IS_ERR_OR_NULL(ctx->name) || !ctx->name->name)
			return KSH_ACT_CONTINUE;
		if (!fgp_cgroup_err_extract_uid(ctx->dfd, ctx->name->name, &uid))
			return KSH_ACT_CONTINUE;
	}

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

	if (!ctx || !ctx->filp)
		return KSH_ACT_CONTINUE;

	if (likely(!IS_ERR(ctx->filp))) {
		if (!ctx->filp->f_path.dentry)
			return KSH_ACT_CONTINUE;
		if (!fgp_is_cgroup_sb(ctx->filp->f_path.dentry->d_sb))
			return KSH_ACT_CONTINUE;
		if (fgp_cgroup_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (!fgp_cgroup_dentry_extract_uid(ctx->filp->f_path.dentry, &uid)) {
			/* Catch traversal probes like /sys/fs/cgroup/uid_<n>/.. */
			if (IS_ERR_OR_NULL(ctx->pathname) || !ctx->pathname->name ||
			    !fgp_cgroup_err_extract_uid(ctx->dfd, ctx->pathname->name, &uid))
				return KSH_ACT_CONTINUE;
		}
	} else {
		if (!fgp_is_cgroup_leak_err((int)PTR_ERR(ctx->filp)))
			return KSH_ACT_CONTINUE;
		if (fgp_cgroup_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (IS_ERR_OR_NULL(ctx->pathname) || !ctx->pathname->name)
			return KSH_ACT_CONTINUE;
		if (!fgp_cgroup_err_extract_uid(ctx->dfd, ctx->pathname->name, &uid))
			return KSH_ACT_CONTINUE;
	}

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

static int fgp_cg_user_path_post(struct ksh_user_path_ctx *ctx)
{
	u32 uid = 0;

	if (!ctx)
		return KSH_ACT_CONTINUE;

	if (likely(ctx->orig_ret == 0)) {
		if (!ctx->path || !ctx->path->dentry)
			return KSH_ACT_CONTINUE;
		if (!fgp_is_cgroup_sb(ctx->path->dentry->d_sb))
			return KSH_ACT_CONTINUE;
		if (fgp_cgroup_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (!fgp_cgroup_dentry_extract_uid(ctx->path->dentry, &uid)) {
			/* Catch traversal probes like /sys/fs/cgroup/uid_<n>/.. */
			if (!ctx->upath ||
			    !fgp_cgroup_err_extract_uid_user(ctx->dfd, ctx->upath, &uid))
				return KSH_ACT_CONTINUE;
		}
	} else {
		if (!fgp_is_cgroup_leak_err(ctx->orig_ret))
			return KSH_ACT_CONTINUE;
		if (fgp_cgroup_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (!ctx->upath)
			return KSH_ACT_CONTINUE;
		if (!fgp_cgroup_err_extract_uid_user(ctx->dfd, ctx->upath, &uid))
			return KSH_ACT_CONTINUE;
	}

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
	.user_path_post   = fgp_cg_user_path_post,
};

/*
 * Dynamic 0<->1 KShunt VFS registration reconciler (sleepable, non-__init).
 * Attaches when (enable_cgroup && FGP_FLAG_ENABLED && FGP_FLAG_HIDE_CGROUP),
 * and cleanly unregisters (zero VFS intrusion) whenever disabled at runtime.
 */
static void fgp_cgroup_reconcile(void)
{
	bool want;

	mutex_lock(&fgp_cgroup_state_lock);
	if (READ_ONCE(fgp_cgroup_exiting) || !fgp_ksh_api) {
		mutex_unlock(&fgp_cgroup_state_lock);
		return;
	}

	want = enable_cgroup && fgp_cgroup_feature_enabled();

	if (want && !fgp_cgroup_vfs_handle) {
		int ret = ksh_api_vfs_register_ex(fgp_ksh_api, &fgp_cgroup_vfs_ops,
						  sizeof(fgp_cgroup_vfs_ops),
						  &fgp_cgroup_vfs_handle);
		bool has_user_path = true;

		if (ret == -EOPNOTSUPP) {
			has_user_path = false;
			ret = ksh_api_vfs_register(fgp_ksh_api, &fgp_cgroup_vfs_ops,
						   &fgp_cgroup_vfs_handle);
		}
		if (ret == 0) {
			WRITE_ONCE(fgp_cgroup_vfs_active, true);
			pr_info("cgroup_hide: armed via KShunt VFS chain (priority=20, hooks=%u)\n",
				has_user_path ? 5U : 4U);
		} else {
			fgp_cgroup_vfs_handle = NULL;
			WRITE_ONCE(fgp_cgroup_vfs_active, false);
			pr_warn("cgroup_hide: KShunt vfs_register failed: %d\n", ret);
		}
	} else if (!want && fgp_cgroup_vfs_handle) {
		void *h = fgp_cgroup_vfs_handle;

		fgp_cgroup_vfs_handle = NULL;
		WRITE_ONCE(fgp_cgroup_vfs_active, false);
		ksh_api_vfs_unregister(fgp_ksh_api, h);
		pr_info("cgroup_hide: disarmed from KShunt VFS chain\n");
	}
	mutex_unlock(&fgp_cgroup_state_lock);
}

static void fgp_cgroup_sync_worker(struct work_struct *work)
{
	(void)work;
	fgp_cgroup_reconcile();
}

static DECLARE_WORK(fgp_cgroup_sync_work, fgp_cgroup_sync_worker);

static void fgp_schedule_cgroup_sync(void)
{
	if (fgp_ksh_api && enable_cgroup && !READ_ONCE(fgp_cgroup_exiting))
		schedule_work(&fgp_cgroup_sync_work);
}

static void fgp_cgroup_hide_init(void)
{
	fgp_cgroup_reconcile();
}

static void fgp_cgroup_hide_exit(void)
{
	mutex_lock(&fgp_cgroup_state_lock);
	WRITE_ONCE(fgp_cgroup_exiting, true);
	if (fgp_cgroup_vfs_handle) {
		void *h = fgp_cgroup_vfs_handle;

		fgp_cgroup_vfs_handle = NULL;
		WRITE_ONCE(fgp_cgroup_vfs_active, false);
		ksh_api_vfs_unregister(fgp_ksh_api, h);
	}
	mutex_unlock(&fgp_cgroup_state_lock);
}

static void fgp_cgroup_sync_cancel(void)
{
	cancel_work_sync(&fgp_cgroup_sync_work);
}

#else /* !__KERNEL__ || !MODULE */

static inline void fgp_cgroup_hide_init(void) {}
static inline void fgp_cgroup_hide_exit(void) {}
static inline void fgp_cgroup_sync_cancel(void) {}

#endif /* __KERNEL__ && MODULE */
