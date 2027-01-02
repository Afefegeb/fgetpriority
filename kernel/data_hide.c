// SPDX-License-Identifier: GPL-2.0-only
/*
 * data_hide.c - Non-invasive /data parent directory metadata alignment &
 *               internal package directory native existence hiding via KShunt
 *               shared VFS chain (unified single-slot node with cgroup_hide).
 *
 * Design guarantees:
 *   - ZERO modification to any inode->i_op / i_fop / sb->s_op; ZERO held
 *     igrab() / dget() references (100% safe hot rmmod & SuSFS-conflict-free).
 *   - Fast /data partition locking via one-shot kern_path("/data") -> s_dev +
 *     immediate path_put(), eliminating false positives on /system/app etc.
 *   - Reuses fgetpriority's double-buffered policy table & sorted RCU pkg_map
 *     (fnv1a_64(pkg) -> {appid, flags}) with zero duplicate rule storage.
 *   - Exact per-package counting (preserving sharedUserId multi-package counts)
 *     and block-aligned st_size / 512B-sector st_blocks scaling without underflow.
 *   - Closes -EACCES / -EPERM / -ENOTDIR / -EISDIR / -EEXIST / -ELOOP vs
 *     -ENOENT existence oracles and /data/.../<pkg>/.. traversal probes.
 *   - Shares ONE KShunt VFS chain slot (priority=20) with cgroup_hide.c and
 *     dynamically attaches/detaches 0<->1 via sleepable workqueue (including
 *     graceful ABI v3 -> v2 -> v1 fallback).
 *   - NEVER calls path_put() / fput() on VFS ctx objects (T7).
 */

#pragma once

#ifndef FUSE_SUPER_MAGIC
#define FUSE_SUPER_MAGIC    0x65735546UL
#endif

#ifndef PROC_SUPER_MAGIC
#define PROC_SUPER_MAGIC    0x9fa0UL
#endif

#ifndef SYSFS_MAGIC
#define SYSFS_MAGIC         0x62656572UL
#endif

#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC         0x01021994UL
#endif

#ifndef __KERNEL__
static inline u64 fgp_div64_u64(u64 dividend, u64 divisor)
{
	return divisor ? (dividend / divisor) : 0ULL;
}
#else
#define fgp_div64_u64 div64_u64
#endif

enum fgp_data_dir_kind {
	FGP_DATA_DIR_NONE = 0,
	FGP_DATA_DIR_APP,          /* /data/app (FGP_PKG_F_DATA_APP; global across users) */
	FGP_DATA_DIR_USER_DATA,    /* /data/data, /data/user/<n>, /data/user_de/<n> (1:1 with packages.list) */
	FGP_DATA_DIR_PROFILES,     /* /data/misc/profiles/{cur/<n>,ref,ref/<n>} (pkg hide & .. only, no stat nlink scale) */
};

/* Pure C helper: parse decimal Android userId (0..2000) */
static inline bool fgp_parse_user_digits(const char *s, size_t len, u32 *user_out)
{
	u32 acc = 0U;
	size_t i;

	if (!s || len == 0U || len > 5U)
		return false;
	for (i = 0U; i < len; i++) {
		char c = s[i];
		if (c < '0' || c > '9')
			return false;
		acc = acc * 10U + (u32)(c - '0');
	}
	if (acc > 2000U)
		return false;
	*user_out = acc;
	return true;
}

/* Pure C helper: check if a segment looks like an Android package name */
static inline bool fgp_is_pkg_token(const char *s, size_t len)
{
	bool has_dot = false;
	size_t i;

	if (!s || len < 3U || len > 192U)
		return false;
	for (i = 0U; i < len; i++) {
		char c = s[i];
		if (c == '.') {
			has_dot = true;
		} else if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			     (c >= '0' && c <= '9') || c == '_')) {
			return false;
		}
	}
	return has_dot;
}

/*
 * Pure C helper: extract `<pkg>` from `/data/app` child entry `<pkg>-<rand>==`
 * or legacy `<pkg>-1`. Android package names never contain '-'.
 */
static inline bool fgp_extract_data_app_pkg(const char *s, size_t len,
					    const char **pkg_out, size_t *pkg_len_out)
{
	size_t i;

	if (!s || len < 5U)
		return false;
	if (s[0] == '~' && s[1] == '~')
		return false;

	for (i = 0U; i < len; i++) {
		if (s[i] == '-') {
			if (i < 3U || i > 192U)
				return false;
			if (!fgp_is_pkg_token(s, i))
				return false;
			*pkg_out = s;
			*pkg_len_out = i;
			return true;
		}
	}
	return false;
}

/*
 * Pure C classifier for `/data` parent directories from top-down relative
 * segments (starting at the `/data` mount root OR at `/` with leading `"data"`).
 */
static inline enum fgp_data_dir_kind fgp_classify_data_parent_segs(
	const struct fgp_path_seg *segs, unsigned int depth, u32 *dir_user_out)
{
	u32 u = 0U;

	if (dir_user_out)
		*dir_user_out = 0U;
	if (!segs || depth == 0U)
		return FGP_DATA_DIR_NONE;

	/* Normalize away leading "data" when /data is not an independent mount root */
	if (depth >= 2U && fgp_seg_eq(&segs[0], "data", 4U)) {
		segs++;
		depth--;
	}

	if (depth == 1U) {
		if (fgp_seg_eq(&segs[0], "app", 3U)) {
			if (dir_user_out)
				*dir_user_out = FGP_DIR_USER_SHARED;
			return FGP_DATA_DIR_APP;
		}
		if (fgp_seg_eq(&segs[0], "data", 4U))
			return FGP_DATA_DIR_USER_DATA;
		return FGP_DATA_DIR_NONE;
	}

	if (depth == 2U) {
		if ((fgp_seg_eq(&segs[0], "user", 4U) || fgp_seg_eq(&segs[0], "user_de", 7U)) &&
		    fgp_parse_user_digits(segs[1].s, segs[1].len, &u)) {
			if (dir_user_out)
				*dir_user_out = u;
			return FGP_DATA_DIR_USER_DATA;
		}
		return FGP_DATA_DIR_NONE;
	}

	if (depth == 3U) {
		if (fgp_seg_eq(&segs[0], "misc", 4U) &&
		    fgp_seg_eq(&segs[1], "profiles", 8U) &&
		    fgp_seg_eq(&segs[2], "ref", 3U)) {
			if (dir_user_out)
				*dir_user_out = FGP_DIR_USER_SHARED;
			return FGP_DATA_DIR_PROFILES;
		}
		return FGP_DATA_DIR_NONE;
	}

	if (depth == 4U) {
		if (fgp_seg_eq(&segs[0], "misc", 4U) &&
		    fgp_seg_eq(&segs[1], "profiles", 8U) &&
		    (fgp_seg_eq(&segs[2], "cur", 3U) || fgp_seg_eq(&segs[2], "ref", 3U)) &&
		    fgp_parse_user_digits(segs[3].s, segs[3].len, &u)) {
			if (dir_user_out)
				*dir_user_out = u;
			return FGP_DATA_DIR_PROFILES;
		}
	}

	return FGP_DATA_DIR_NONE;
}

/*
 * Pure C matcher: given logical prefix `segs[0..depth-1]` (normalized relative
 * to `/data` mount root OR `/` with leading `"data"`) and incoming segment
 * `(seg, len)`, check whether `(seg, len)` is an internal package directory
 * under `/data/app`, `/data/data`, `/data/user/<n>`, `/data/user_de/<n>`, or
 * `/data/misc/profiles/{cur/<n>,ref,ref/<n>}`.
 *
 * When `require_data_root` is true (absolute paths starting at `/`), the first
 * segment MUST be `"data"`. When false (dentry tree inside `fgp_data_dev`),
 * both `<s_root>/user/0/<pkg>` and `<s_root>/data/user/0/<pkg>` are accepted.
 */
static inline bool fgp_match_data_pkg_step(const struct fgp_path_seg *segs,
					   unsigned int depth,
					   bool require_data_root,
					   const char *seg, size_t len,
					   const char **pkg_out,
					   size_t *pkg_len_out,
					   u32 *dir_user_out)
{
	u32 u = 0U;

	if (!segs || depth == 0U || !seg || len < 3U)
		return false;

	if (require_data_root) {
		if (!fgp_seg_eq(&segs[0], "data", 4U))
			return false;
		segs++;
		depth--;
		if (depth == 0U)
			return false;
	} else if (depth >= 2U && fgp_seg_eq(&segs[0], "data", 4U)) {
		segs++;
		depth--;
	}

	/* /data/data/<pkg> */
	if (depth == 1U && fgp_seg_eq(&segs[0], "data", 4U)) {
		if (fgp_is_pkg_token(seg, len)) {
			*pkg_out = seg;
			*pkg_len_out = len;
			*dir_user_out = 0U;
			return true;
		}
		return false;
	}

	/* /data/app/<pkg>-<rand> (Android 10 legacy one-level; shared across all users) */
	if (depth == 1U && fgp_seg_eq(&segs[0], "app", 3U)) {
		if (fgp_extract_data_app_pkg(seg, len, pkg_out, pkg_len_out)) {
			*dir_user_out = FGP_DIR_USER_SHARED;
			return true;
		}
		return false;
	}

	/* /data/app/~~<rand>/<pkg>-<rand> (Android 11+ two-level; shared across all users) */
	if (depth == 2U && fgp_seg_eq(&segs[0], "app", 3U) &&
	    segs[1].len >= 3U && segs[1].s[0] == '~' && segs[1].s[1] == '~') {
		if (fgp_extract_data_app_pkg(seg, len, pkg_out, pkg_len_out)) {
			*dir_user_out = FGP_DIR_USER_SHARED;
			return true;
		}
		return false;
	}

	/* /data/user/<n>/<pkg> or /data/user_de/<n>/<pkg> */
	if (depth == 2U &&
	    (fgp_seg_eq(&segs[0], "user", 4U) || fgp_seg_eq(&segs[0], "user_de", 7U)) &&
	    fgp_parse_user_digits(segs[1].s, segs[1].len, &u)) {
		if (fgp_is_pkg_token(seg, len)) {
			*pkg_out = seg;
			*pkg_len_out = len;
			*dir_user_out = u;
			return true;
		}
		return false;
	}

	/* /data/misc/profiles/ref/<pkg> (shared across users) */
	if (depth == 3U &&
	    fgp_seg_eq(&segs[0], "misc", 4U) &&
	    fgp_seg_eq(&segs[1], "profiles", 8U) &&
	    fgp_seg_eq(&segs[2], "ref", 3U)) {
		if (fgp_is_pkg_token(seg, len)) {
			*pkg_out = seg;
			*pkg_len_out = len;
			*dir_user_out = FGP_DIR_USER_SHARED;
			return true;
		}
		return false;
	}

	/* /data/misc/profiles/cur/<n>/<pkg> or /data/misc/profiles/ref/<n>/<pkg> */
	if (depth == 4U &&
	    fgp_seg_eq(&segs[0], "misc", 4U) &&
	    fgp_seg_eq(&segs[1], "profiles", 8U) &&
	    (fgp_seg_eq(&segs[2], "cur", 3U) || fgp_seg_eq(&segs[2], "ref", 3U)) &&
	    fgp_parse_user_digits(segs[3].s, segs[3].len, &u)) {
		if (fgp_is_pkg_token(seg, len)) {
			*pkg_out = seg;
			*pkg_len_out = len;
			*dir_user_out = u;
			return true;
		}
	}

	return false;
}

/*
 * Feed path segments into a normalized stack while checking BEFORE each push/pop
 * whether a segment under `/data` matches a package directory (catches
 * `/data/data/com.hidden/..` traversal probes identically to direct probes).
 */
static inline bool fgp_feed_data_segments(const char *path,
					  struct fgp_path_seg *segs,
					  unsigned int *depth_io,
					  unsigned int *extra_io,
					  bool require_data_root,
					  u64 *pkg_hash_out,
					  u32 *dir_user_out)
{
	const char *p = path;
	size_t scanned = 0U;

	if (!p)
		return false;

	while (*p && scanned < 4096U) {
		const char *start;
		size_t len = 0U;
		const char *pkg = NULL;
		size_t pkg_len = 0U;
		u32 duser = 0U;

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

		if (*extra_io == 0U &&
		    fgp_match_data_pkg_step(segs, *depth_io, require_data_root,
					    start, len, &pkg, &pkg_len, &duser)) {
			*pkg_hash_out = fgp_fnv1a_64(pkg, pkg_len);
			*dir_user_out = duser;
			return true;
		}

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

static inline bool fgp_parse_data_abs_path(const char *abs_path,
					   u64 *pkg_hash_out, u32 *dir_user_out)
{
	struct fgp_path_seg segs[24];
	unsigned int depth = 0U, extra = 0U;

	if (!abs_path || abs_path[0] != '/')
		return false;
	return fgp_feed_data_segments(abs_path, segs, &depth, &extra, true,
				      pkg_hash_out, dir_user_out);
}

static inline bool fgp_parse_data_joined_path(const char *base_abs, const char *rel_path,
					      u64 *pkg_hash_out, u32 *dir_user_out)
{
	struct fgp_path_seg segs[24];
	unsigned int depth = 0U, extra = 0U;

	if (!base_abs || base_abs[0] != '/' || !rel_path)
		return false;
	if (fgp_feed_data_segments(base_abs, segs, &depth, &extra, true,
				   pkg_hash_out, dir_user_out))
		return true;
	return fgp_feed_data_segments(rel_path, segs, &depth, &extra, true,
				      pkg_hash_out, dir_user_out);
}

/*
 * Pure C host-testable stat metadata scaling for /data parent directories:
 *   - Safe nlink decrement (never drops below 2).
 *   - Proportional st_size scaling rounded up to `blksz` (min 1 block) for
 *     block-aligned directories, or proportional inline size (floored at
 *     min(orig_size, 64)) for non-block-aligned inline directories.
 *   - Proportional 512B-sector st_blocks scaling rounded up to `blksz / 512`
 *     (min 1 filesystem block in sectors when orig_blocks > 0).
 */
static inline bool fgp_data_scale_stat_fields(u32 *nlink_io, s64 *size_io,
					      u64 *blocks_io, u32 blksize,
					      u32 hidden)
{
	u32 nlink, entries, visible;
	u64 blksz, orig_size, new_size;

	if (!nlink_io || !size_io || !blocks_io || hidden == 0U)
		return false;

	nlink = *nlink_io;
	if (nlink <= 2U)
		return false;

	entries = nlink - 2U;
	if (hidden > entries)
		hidden = entries;
	visible = entries - hidden;
	*nlink_io = nlink - hidden;

	blksz = (u64)blksize;
	if (blksz < 512ULL || blksz > 65536ULL || (blksz & (blksz - 1ULL)) != 0ULL)
		blksz = 4096ULL;

	if (*size_io > 0) {
		orig_size = (u64)(*size_io);
		if (orig_size >= blksz && (orig_size % blksz) == 0ULL) {
			u64 scaled = fgp_div64_u64(orig_size * (u64)(visible + 2U),
						   (u64)(entries + 2U));
			new_size = fgp_div64_u64(scaled + blksz - 1ULL, blksz) * blksz;
			if (new_size < blksz)
				new_size = blksz;
			if (new_size > orig_size)
				new_size = orig_size;
		} else {
			u64 floor_sz = (orig_size < 64ULL) ? orig_size : 64ULL;

			new_size = fgp_div64_u64(orig_size * (u64)(visible + 2U),
						 (u64)(entries + 2U));
			if (new_size < floor_sz)
				new_size = floor_sz;
			if (new_size > orig_size)
				new_size = orig_size;
		}
		*size_io = (s64)new_size;

		if (*blocks_io > 0ULL) {
			u64 orig_blocks = *blocks_io;
			u64 blksz_sec = blksz >> 9;
			u64 new_blocks;

			if (orig_size >= blksz && (orig_size % blksz) == 0ULL) {
				u64 scaled_b = fgp_div64_u64(orig_blocks * new_size + orig_size - 1ULL,
							     orig_size);
				u64 floor_b = (orig_blocks < blksz_sec) ? orig_blocks : blksz_sec;

				new_blocks = fgp_div64_u64(scaled_b + blksz_sec - 1ULL, blksz_sec) * blksz_sec;
				if (new_blocks < floor_b)
					new_blocks = floor_b;
				if (new_blocks > orig_blocks)
					new_blocks = orig_blocks;
			} else {
				new_blocks = fgp_div64_u64(orig_blocks * new_size + orig_size - 1ULL,
							   orig_size);
				if (new_blocks < 1ULL)
					new_blocks = 1ULL;
				if (new_blocks > orig_blocks)
					new_blocks = orig_blocks;
			}
			*blocks_io = new_blocks;
		}
	}

	return true;
}

#if defined(__KERNEL__) && defined(MODULE)

static dev_t fgp_data_dev = 0;

static void fgp_data_resolve_dev(void)
{
	struct path p;
	int err;

	if (READ_ONCE(fgp_data_dev_valid))
		return;
	err = kern_path("/data", LOOKUP_FOLLOW, &p);
	if (err == 0) {
		if (p.dentry && p.dentry->d_sb) {
			WRITE_ONCE(fgp_data_dev, p.dentry->d_sb->s_dev);
			smp_wmb();
			WRITE_ONCE(fgp_data_dev_valid, true);
		}
		path_put(&p);
	} else {
		pr_warn("data_hide: kern_path(/data) failed (%d); will retry on next pkg_map sync\n", err);
	}
}

static __always_inline bool fgp_is_data_sb(const struct super_block *sb)
{
	unsigned long magic;

	if (unlikely(!sb))
		return false;
	magic = sb->s_magic;
	if (magic == PROC_SUPER_MAGIC || magic == SYSFS_MAGIC ||
	    magic == CGROUP2_SUPER_MAGIC || magic == CGROUP_SUPER_MAGIC ||
	    magic == TMPFS_MAGIC || magic == FUSE_SUPER_MAGIC)
		return false;
	if (unlikely(!READ_ONCE(fgp_data_dev_valid)))
		return false;
	return sb->s_dev == READ_ONCE(fgp_data_dev);
}

static __always_inline bool fgp_data_caller_fast_skip(void)
{
	u32 c_app = current_uid().val % AID_USER_OFFSET;

	if (likely(c_app < MIN_APP_PROCESS_UID))
		return true;
	return !fgp_data_feature_enabled();
}

/*
 * Fast upward walk (max 5 steps) to check whether `dentry` itself is one of the
 * tracked `/data` parent directories whose stat metadata needs alignment.
 * Zero d_path(), zero heap alloc.
 */
static enum fgp_data_dir_kind fgp_data_classify_parent_dentry(struct dentry *dentry,
							      u32 *dir_user_out)
{
	struct dentry *chain[6];
	struct fgp_path_seg segs[6];
	struct dentry *cur = dentry;
	struct dentry *root;
	unsigned int depth = 0U, i;

	if (dir_user_out)
		*dir_user_out = 0U;
	if (!dentry || !dentry->d_sb || !fgp_is_data_sb(dentry->d_sb))
		return FGP_DATA_DIR_NONE;

	root = dentry->d_sb->s_root;
	rcu_read_lock();
	while (cur && cur != root) {
		struct dentry *parent;

		if (depth >= 6U) {
			rcu_read_unlock();
			return FGP_DATA_DIR_NONE;
		}
		chain[depth++] = cur;
		parent = READ_ONCE(cur->d_parent);
		if (!parent || parent == cur) {
			rcu_read_unlock();
			return FGP_DATA_DIR_NONE;
		}
		cur = parent;
	}
	if (depth == 0U) {
		rcu_read_unlock();
		return FGP_DATA_DIR_NONE;
	}

	for (i = 0U; i < depth; i++) {
		struct dentry *d = chain[depth - 1U - i];
		size_t l = READ_ONCE(d->d_name.len);

		segs[i].s = (const char *)READ_ONCE(d->d_name.name);
		segs[i].len = (l <= 0xFFFFU) ? (u16)l : 0xFFFFU;
	}
	{
		enum fgp_data_dir_kind kind =
			fgp_classify_data_parent_segs(segs, depth, dir_user_out);
		rcu_read_unlock();
		return kind;
	}
}

/*
 * Walk up from arbitrary `dentry` inside `fgp_data_dev` to `d_sb->s_root`
 * using a 6-slot ring buffer so even deep files (e.g. /data/user/0/<pkg>/a/b/c)
 * yield the exact top 6 segments closest to `s_root`, hashing `<pkg>` inside
 * `rcu_read_lock()` with zero allocation.
 */
static bool fgp_data_dentry_extract_pkg(struct dentry *dentry,
					u64 *pkg_hash_out, u32 *dir_user_out)
{
	struct dentry *ring[6];
	struct fgp_path_seg top[6];
	struct dentry *cur = dentry;
	struct dentry *root;
	unsigned int total = 0U, n_top, i;

	if (!dentry || !dentry->d_sb || !fgp_is_data_sb(dentry->d_sb))
		return false;

	root = dentry->d_sb->s_root;
	rcu_read_lock();
	while (cur && cur != root) {
		struct dentry *parent;

		if (total >= 32U) {
			rcu_read_unlock();
			return false;
		}
		ring[total % 6U] = cur;
		total++;
		parent = READ_ONCE(cur->d_parent);
		if (!parent || parent == cur) {
			rcu_read_unlock();
			return false;
		}
		cur = parent;
	}
	if (total < 2U) {
		rcu_read_unlock();
		return false;
	}

	n_top = (total < 6U) ? total : 6U;
	for (i = 0U; i < n_top; i++) {
		struct dentry *d = ring[(total - 1U - i) % 6U];
		size_t l = READ_ONCE(d->d_name.len);

		top[i].s = (const char *)READ_ONCE(d->d_name.name);
		top[i].len = (l <= 0xFFFFU) ? (u16)l : 0xFFFFU;
	}

	/* Check each prefix depth 1..n_top-1 for a matching package segment */
	for (i = 1U; i < n_top; i++) {
		const char *pkg = NULL;
		size_t pkg_len = 0U;
		u32 duser = 0U;

		if (fgp_match_data_pkg_step(top, i, false,
					    top[i].s, top[i].len,
					    &pkg, &pkg_len, &duser)) {
			*pkg_hash_out = fgp_fnv1a_64(pkg, pkg_len);
			*dir_user_out = duser;
			rcu_read_unlock();
			return true;
		}
	}
	rcu_read_unlock();
	return false;
}

static __always_inline bool fgp_data_should_hide_pkg(u64 pkg_hash, u32 dir_user_id)
{
	u32 appid;

	if (pkg_hash == 0ULL)
		return false;
	if (dir_user_id == FGP_DIR_USER_SHARED)
		dir_user_id = uid_to_userid(current_uid().val);
	if (dir_user_id > MAX_ANDROID_USER_ID)
		return false;
	appid = fgp_pkg_map_lookup_appid(pkg_hash);
	if (!is_regular_appid(appid))
		return false;
	return getpriority_should_swap(KUIDT_INIT(dir_user_id * AID_USER_OFFSET + appid));
}

/*
 * Cold error/traversal path helper (`noinline` keeps hot-path frames tiny):
 * Extracts `<pkg>` hash + `dir_user_id` from absolute or dfd/AT_FDCWD relative
 * `/data/...` paths (including `/data/data/<pkg>/..`).
 */
static noinline bool fgp_data_err_extract_pkg(int dfd, const char *raw,
					      u64 *pkg_hash_out, u32 *dir_user_out)
{
	struct path base_path;
	struct file *df = NULL;
	bool have_pwd = false;
	bool found = false;

	if (!raw || !raw[0])
		return false;

	if (raw[0] == '/')
		return fgp_parse_data_abs_path(raw, pkg_hash_out, dir_user_out);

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

	if (base_path.dentry) {
		if (fgp_is_data_sb(base_path.dentry->d_sb) &&
		    fgp_data_dentry_extract_pkg(base_path.dentry, pkg_hash_out, dir_user_out)) {
			found = true;
		} else {
			char base_buf[192];
			char *bp = d_path(&base_path, base_buf, sizeof(base_buf));

			if (!IS_ERR(bp)) {
				found = fgp_parse_data_joined_path(bp, raw, pkg_hash_out, dir_user_out);
			} else if (PTR_ERR(bp) == -ENAMETOOLONG &&
				   (strstr(raw, "data") || strstr(raw, ".."))) {
				char *kbuf = kmalloc(PATH_MAX, GFP_KERNEL);

				if (kbuf) {
					bp = d_path(&base_path, kbuf, PATH_MAX);
					if (!IS_ERR(bp))
						found = fgp_parse_data_joined_path(bp, raw, pkg_hash_out, dir_user_out);
					kfree(kbuf);
				}
			}
		}
	}

	if (have_pwd)
		path_put(&base_path);
	else if (df)
		fput(df);

	return found;
}

static noinline bool fgp_data_err_extract_pkg_user(int dfd, const char __user *upath,
						   u64 *pkg_hash_out, u32 *dir_user_out)
{
	char ubuf[256];
	long n;

	if (!upath)
		return false;

	n = ksh_strncpy_from_user_nofault(ubuf, upath, (long)sizeof(ubuf));
	if (n <= 0)
		return false;

	if ((size_t)n < sizeof(ubuf))
		return fgp_data_err_extract_pkg(dfd, ubuf, pkg_hash_out, dir_user_out);

	{
		char *kbuf = kmalloc(PATH_MAX, GFP_KERNEL);
		bool found = false;

		if (!kbuf)
			return false;
		n = ksh_strncpy_from_user_nofault(kbuf, upath, (long)PATH_MAX);
		if (n > 0 && n < PATH_MAX)
			found = fgp_data_err_extract_pkg(dfd, kbuf, pkg_hash_out, dir_user_out);
		kfree(kbuf);
		return found;
	}
}

/* ---------- 1. vfs_getattr: /data parent directory metadata alignment ---------- */

static int fgp_data_getattr_post(struct ksh_getattr_ctx *ctx)
{
	enum fgp_data_dir_kind kind;
	u32 dir_user = 0U;
	u32 hidden;
	u16 req_flag;
	u32 nlink;
	s64 sz;
	u64 blks;

	if (!ctx || ctx->orig_ret != 0 || !ctx->stat || !ctx->path || !ctx->path->dentry)
		return KSH_ACT_CONTINUE;
	if (!S_ISDIR(ctx->stat->mode) || ctx->stat->nlink <= 2U)
		return KSH_ACT_CONTINUE;
	if (!fgp_is_data_sb(ctx->path->dentry->d_sb))
		return KSH_ACT_CONTINUE;
	if (fgp_data_caller_fast_skip())
		return KSH_ACT_CONTINUE;

	kind = fgp_data_classify_parent_dentry(ctx->path->dentry, &dir_user);
	/* Only scale st_nlink/st_size/st_blocks on dirs matching /data/app or packages.list 1:1 */
	if (kind != FGP_DATA_DIR_APP && kind != FGP_DATA_DIR_USER_DATA)
		return KSH_ACT_CONTINUE;

	req_flag = (kind == FGP_DATA_DIR_APP) ? FGP_PKG_F_DATA_APP : FGP_PKG_F_USER_DATA;
	hidden = fgp_data_count_hidden_pkgs(req_flag, dir_user);
	if (hidden == 0U)
		return KSH_ACT_CONTINUE;

	nlink = ctx->stat->nlink;
	sz = (s64)ctx->stat->size;
	blks = ctx->stat->blocks;
	if (fgp_data_scale_stat_fields(&nlink, &sz, &blks, ctx->stat->blksize, hidden)) {
		ctx->stat->nlink = nlink;
		ctx->stat->size = (loff_t)sz;
		ctx->stat->blocks = blks;
		fgp_data_record_hit();
	}
	return KSH_ACT_CONTINUE;
}

/* ---------- 2. lookup / open / user_path / readdir for /data/<pkg> ---------- */

static int fgp_data_lookup_post(struct ksh_lookup_ctx *ctx)
{
	u64 pkg_hash = 0ULL;
	u32 dir_user = 0U;

	if (!ctx)
		return KSH_ACT_CONTINUE;

	if (likely(ctx->orig_ret == 0)) {
		if (!ctx->path || !ctx->path->dentry)
			return KSH_ACT_CONTINUE;
		if (!fgp_is_data_sb(ctx->path->dentry->d_sb))
			return KSH_ACT_CONTINUE;
		if (fgp_data_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (!fgp_data_dentry_extract_pkg(ctx->path->dentry, &pkg_hash, &dir_user)) {
			/* Catch traversal probes like /data/data/com.hidden/.. landing on parent dir */
			if (fgp_data_classify_parent_dentry(ctx->path->dentry, NULL) == FGP_DATA_DIR_NONE ||
			    IS_ERR_OR_NULL(ctx->name) || !ctx->name->name ||
			    !fgp_data_err_extract_pkg(ctx->dfd, ctx->name->name, &pkg_hash, &dir_user))
				return KSH_ACT_CONTINUE;
		}
	} else {
		if (!fgp_is_cgroup_leak_err(ctx->orig_ret))
			return KSH_ACT_CONTINUE;
		if (fgp_data_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (IS_ERR_OR_NULL(ctx->name) || !ctx->name->name)
			return KSH_ACT_CONTINUE;
		if (!fgp_data_err_extract_pkg(ctx->dfd, ctx->name->name, &pkg_hash, &dir_user))
			return KSH_ACT_CONTINUE;
	}

	if (fgp_data_should_hide_pkg(pkg_hash, dir_user)) {
		fgp_data_record_hit();
		ctx->override_err = -ENOENT;
		return KSH_ACT_BLOCK;
	}
	return KSH_ACT_CONTINUE;
}

static int fgp_data_filp_open_post(struct ksh_filp_open_ctx *ctx)
{
	u64 pkg_hash = 0ULL;
	u32 dir_user = 0U;

	if (!ctx || !ctx->filp)
		return KSH_ACT_CONTINUE;

	if (likely(!IS_ERR(ctx->filp))) {
		if (!ctx->filp->f_path.dentry)
			return KSH_ACT_CONTINUE;
		if (!fgp_is_data_sb(ctx->filp->f_path.dentry->d_sb))
			return KSH_ACT_CONTINUE;
		if (fgp_data_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (!fgp_data_dentry_extract_pkg(ctx->filp->f_path.dentry, &pkg_hash, &dir_user)) {
			if (fgp_data_classify_parent_dentry(ctx->filp->f_path.dentry, NULL) == FGP_DATA_DIR_NONE ||
			    IS_ERR_OR_NULL(ctx->pathname) || !ctx->pathname->name ||
			    !fgp_data_err_extract_pkg(ctx->dfd, ctx->pathname->name, &pkg_hash, &dir_user))
				return KSH_ACT_CONTINUE;
		}
	} else {
		if (!fgp_is_cgroup_leak_err((int)PTR_ERR(ctx->filp)))
			return KSH_ACT_CONTINUE;
		if (fgp_data_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (IS_ERR_OR_NULL(ctx->pathname) || !ctx->pathname->name)
			return KSH_ACT_CONTINUE;
		if (!fgp_data_err_extract_pkg(ctx->dfd, ctx->pathname->name, &pkg_hash, &dir_user))
			return KSH_ACT_CONTINUE;
	}

	if (fgp_data_should_hide_pkg(pkg_hash, dir_user)) {
		fgp_data_record_hit();
		ctx->override_err = -ENOENT;
		return KSH_ACT_BLOCK;
	}
	return KSH_ACT_CONTINUE;
}

static int fgp_data_path_openat_post(struct ksh_path_openat_ctx *ctx)
{
	u64 pkg_hash = 0ULL;
	u32 dir_user = 0U;

	if (!ctx || IS_ERR_OR_NULL(ctx->filp) || !ctx->filp->f_path.dentry)
		return KSH_ACT_CONTINUE;
	if (!fgp_is_data_sb(ctx->filp->f_path.dentry->d_sb))
		return KSH_ACT_CONTINUE;
	if (fgp_data_caller_fast_skip())
		return KSH_ACT_CONTINUE;
	if (!fgp_data_dentry_extract_pkg(ctx->filp->f_path.dentry, &pkg_hash, &dir_user))
		return KSH_ACT_CONTINUE;
	if (fgp_data_should_hide_pkg(pkg_hash, dir_user)) {
		fgp_data_record_hit();
		ctx->override_err = -ENOENT;
		return KSH_ACT_BLOCK;
	}
	return KSH_ACT_CONTINUE;
}

static int fgp_data_user_path_post(struct ksh_user_path_ctx *ctx)
{
	u64 pkg_hash = 0ULL;
	u32 dir_user = 0U;

	if (!ctx)
		return KSH_ACT_CONTINUE;

	if (likely(ctx->orig_ret == 0)) {
		if (!ctx->path || !ctx->path->dentry)
			return KSH_ACT_CONTINUE;
		if (!fgp_is_data_sb(ctx->path->dentry->d_sb))
			return KSH_ACT_CONTINUE;
		if (fgp_data_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (!fgp_data_dentry_extract_pkg(ctx->path->dentry, &pkg_hash, &dir_user)) {
			/* Catch traversal probes like /data/data/com.hidden/.. landing on parent dir */
			if (fgp_data_classify_parent_dentry(ctx->path->dentry, NULL) == FGP_DATA_DIR_NONE ||
			    !ctx->upath ||
			    !fgp_data_err_extract_pkg_user(ctx->dfd, ctx->upath, &pkg_hash, &dir_user))
				return KSH_ACT_CONTINUE;
		}
	} else {
		if (!fgp_is_cgroup_leak_err(ctx->orig_ret))
			return KSH_ACT_CONTINUE;
		if (fgp_data_caller_fast_skip())
			return KSH_ACT_CONTINUE;
		if (!ctx->upath)
			return KSH_ACT_CONTINUE;
		if (!fgp_data_err_extract_pkg_user(ctx->dfd, ctx->upath, &pkg_hash, &dir_user))
			return KSH_ACT_CONTINUE;
	}

	if (fgp_data_should_hide_pkg(pkg_hash, dir_user)) {
		fgp_data_record_hit();
		ctx->override_err = -ENOENT;
		return KSH_ACT_BLOCK;
	}
	return KSH_ACT_CONTINUE;
}

/* ---------- 3. Unified Single-Slot KShunt VFS Dispatch (cgroup + /data) ---------- */

/*
 * Encode dir_begin context in `ctx->priv` (zero heap allocation):
 *   bits [1:0]: 1 = cgroupfs, 2 = /data/app, 3 = /data/user/<n> or /data/misc/profiles/...
 *   bits [31:2]: dir_user_id (0..2000)
 */
#define FGP_DIR_TAG_CGROUP    1UL
#define FGP_DIR_TAG_DATA_APP  2UL
#define FGP_DIR_TAG_DATA_USER 3UL

static bool fgp_vfs_dir_begin(struct ksh_dir_iter_ctx *ctx)
{
	struct dentry *dentry;
	enum fgp_data_dir_kind kind;
	u32 dir_user = 0U;

	if (!ctx || !ctx->file || !ctx->file->f_path.dentry)
		return false;
	dentry = ctx->file->f_path.dentry;

	if (READ_ONCE(fgp_cgroup_vfs_active) && fgp_cg_dir_begin(ctx)) {
		ctx->priv = (void *)FGP_DIR_TAG_CGROUP;
		return true;
	}

	if (READ_ONCE(fgp_data_vfs_active) && fgp_is_data_sb(dentry->d_sb) &&
	    !fgp_data_caller_fast_skip() && fgp_caller_is_filtered()) {
		kind = fgp_data_classify_parent_dentry(dentry, &dir_user);
		if (kind == FGP_DATA_DIR_APP) {
			ctx->priv = (void *)FGP_DIR_TAG_DATA_APP;
			return true;
		}
		if (kind == FGP_DATA_DIR_USER_DATA || kind == FGP_DATA_DIR_PROFILES) {
			u32 tag_user = (dir_user == FGP_DIR_USER_SHARED) ? 0x3FFFU : (dir_user & 0x3FFFU);
			ctx->priv = (void *)(FGP_DIR_TAG_DATA_USER | ((uintptr_t)tag_user << 2));
			return true;
		}
	}

	return false;
}

static bool fgp_vfs_dirent_hide(const struct ksh_dirent_ctx *ctx)
{
	uintptr_t tag;

	if (!ctx || !ctx->name || ctx->namlen <= 0)
		return false;

	tag = (uintptr_t)ctx->priv;
	if ((tag & 3UL) == FGP_DIR_TAG_CGROUP)
		return fgp_cg_dirent_hide(ctx);

	if ((tag & 3UL) == FGP_DIR_TAG_DATA_APP) {
		/* Filters legacy Android 10 one-level <pkg>-<rand> entries; Android 11+ top-level ~~<rand>== is skipped */
		const char *pkg = NULL;
		size_t pkg_len = 0U;

		if (fgp_extract_data_app_pkg(ctx->name, (size_t)ctx->namlen, &pkg, &pkg_len) &&
		    fgp_data_should_hide_pkg(fgp_fnv1a_64(pkg, pkg_len), FGP_DIR_USER_SHARED)) {
			fgp_data_record_hit();
			return true;
		}
		return false;
	}

	if ((tag & 3UL) == FGP_DIR_TAG_DATA_USER) {
		u32 raw_user = (u32)(tag >> 2);
		u32 dir_user = (raw_user == 0x3FFFU) ? FGP_DIR_USER_SHARED : raw_user;

		if (fgp_is_pkg_token(ctx->name, (size_t)ctx->namlen) &&
		    fgp_data_should_hide_pkg(fgp_fnv1a_64(ctx->name, (size_t)ctx->namlen), dir_user)) {
			fgp_data_record_hit();
			return true;
		}
	}
	return false;
}

static int fgp_vfs_lookup_post(struct ksh_lookup_ctx *ctx)
{
	if (READ_ONCE(fgp_cgroup_vfs_active) &&
	    fgp_cg_lookup_post(ctx) == KSH_ACT_BLOCK)
		return KSH_ACT_BLOCK;
	if (READ_ONCE(fgp_data_vfs_active))
		return fgp_data_lookup_post(ctx);
	return KSH_ACT_CONTINUE;
}

static int fgp_vfs_filp_open_post(struct ksh_filp_open_ctx *ctx)
{
	if (READ_ONCE(fgp_cgroup_vfs_active) &&
	    fgp_cg_filp_open_post(ctx) == KSH_ACT_BLOCK)
		return KSH_ACT_BLOCK;
	if (READ_ONCE(fgp_data_vfs_active))
		return fgp_data_filp_open_post(ctx);
	return KSH_ACT_CONTINUE;
}

static int fgp_vfs_path_openat_post(struct ksh_path_openat_ctx *ctx)
{
	if (READ_ONCE(fgp_cgroup_vfs_active) &&
	    fgp_cg_path_openat_post(ctx) == KSH_ACT_BLOCK)
		return KSH_ACT_BLOCK;
	if (READ_ONCE(fgp_data_vfs_active))
		return fgp_data_path_openat_post(ctx);
	return KSH_ACT_CONTINUE;
}

static int fgp_vfs_user_path_post(struct ksh_user_path_ctx *ctx)
{
	if (READ_ONCE(fgp_cgroup_vfs_active) &&
	    fgp_cg_user_path_post(ctx) == KSH_ACT_BLOCK)
		return KSH_ACT_BLOCK;
	if (READ_ONCE(fgp_data_vfs_active))
		return fgp_data_user_path_post(ctx);
	return KSH_ACT_CONTINUE;
}

/*
 * Shared KShunt v2.0 (ABI v4) dynamic chain post-only callback for
 * `do_sys_openat2` and `do_sys_open` (coexists with FuseVeil at priority=10).
 * Closes -EACCES / -EPERM / ... vs -ENOENT open() error oracles even on
 * ThinLTO kernels where do_filp_open() is inlined into do_sys_openat2().
 * Strictly post-only (pre == NULL -> f->priv == NULL), zero blocking-open hang.
 */
static void fgp_chain_sys_open_post(struct ksh_fargs *f)
{
	long ret;
	int dfd;
	const char __user *upath;

	if (!f)
		return;
	ret = (long)f->ret;
	if (likely(ret >= 0))
		return;
	if (!fgp_is_cgroup_leak_err((int)ret))
		return;

	dfd = (int)f->args[0];
	upath = (const char __user *)f->args[1];
	if (!upath)
		return;

	if (READ_ONCE(fgp_cgroup_vfs_active) && !fgp_cgroup_caller_fast_skip()) {
		u32 uid = 0U;

		if (fgp_cgroup_err_extract_uid_user(dfd, upath, &uid) &&
		    getpriority_should_swap(KUIDT_INIT(uid))) {
			fgp_cgroup_record_hit();
			f->ret = (u64)(long)(-ENOENT);
			f->stop_chain = 1;
			return;
		}
	}

	if (READ_ONCE(fgp_data_vfs_active) && !fgp_data_caller_fast_skip()) {
		u64 pkg_hash = 0ULL;
		u32 dir_user = 0U;

		if (fgp_data_err_extract_pkg_user(dfd, upath, &pkg_hash, &dir_user) &&
		    fgp_data_should_hide_pkg(pkg_hash, dir_user)) {
			fgp_data_record_hit();
			f->ret = (u64)(long)(-ENOENT);
			f->stop_chain = 1;
			return;
		}
	}
}

static DEFINE_MUTEX(fgp_vfs_state_lock);
static void *fgp_vfs_handle = NULL;
static void *fgp_chain_openat2_handle = NULL;
static void *fgp_chain_open_handle = NULL;
static bool fgp_vfs_exiting = false;
static bool fgp_vfs_armed_data = false;

static void fgp_vfs_detach_open_chains_locked(void)
{
	if (fgp_chain_openat2_handle) {
		ksh_api_chain_unregister(fgp_ksh_api, fgp_chain_openat2_handle);
		fgp_chain_openat2_handle = NULL;
	}
	if (fgp_chain_open_handle) {
		ksh_api_chain_unregister(fgp_ksh_api, fgp_chain_open_handle);
		fgp_chain_open_handle = NULL;
	}
}

static void fgp_vfs_attach_open_chains_locked(void)
{
	unsigned int newly_armed = 0U;

	if (!fgp_ksh_api || fgp_ksh_api->abi_ver < 4U)
		return;

	if (!fgp_chain_openat2_handle) {
		struct ksh_chain_ops cops = {
			.plugin_name = "fgetpriority",
			.sym_names   = { "do_sys_openat2", NULL },
			.priority    = 20,
			.flags       = 0U,
			.pre         = NULL,
			.post        = fgp_chain_sys_open_post,
			.cleanup     = NULL,
		};
		int ret = ksh_api_chain_register(fgp_ksh_api, &cops, sizeof(cops),
						 &fgp_chain_openat2_handle);
		if (ret == 0)
			newly_armed++;
		else if (ret != -ENOENT && ret != -EOPNOTSUPP)
			pr_warn("vfs_hide: chain_register(do_sys_openat2) failed: %d\n", ret);
	}

	if (!fgp_chain_open_handle) {
		struct ksh_chain_ops cops = {
			.plugin_name = "fgetpriority",
			.sym_names   = { "do_sys_open", NULL },
			.priority    = 20,
			.flags       = 0U,
			.pre         = NULL,
			.post        = fgp_chain_sys_open_post,
			.cleanup     = NULL,
		};
		int ret = ksh_api_chain_register(fgp_ksh_api, &cops, sizeof(cops),
						 &fgp_chain_open_handle);
		if (ret == 0)
			newly_armed++;
		else if (ret != -ENOENT && ret != -EOPNOTSUPP)
			pr_warn("vfs_hide: chain_register(do_sys_open) failed: %d\n", ret);
	}

	if (newly_armed > 0U)
		pr_info("vfs_hide: armed %u shared do_sys_open* error-oracle chain(s) via KShunt v2 (priority=20)\n",
			newly_armed);
}

static int fgp_vfs_register_best_abi(const struct ksh_vfs_ops *ops,
				     bool want_getattr,
				     void **handle_out,
				     unsigned int *hooks_out)
{
	int ret;
	u32 abi = fgp_ksh_api->abi_ver;

	if (want_getattr) {
		if (abi >= 3U) {
			ret = ksh_api_vfs_register_ex(fgp_ksh_api, ops, sizeof(*ops), handle_out);
			if (ret == 0) {
				*hooks_out = 6U;
				return 0;
			}
			if (ret != -EOPNOTSUPP)
				return ret;
		}
		pr_warn("vfs_hide: KShunt hub ABI %u < 3 (no vfs_getattr); degrading to <=5 hooks (parent stat alignment skipped)\n",
			abi);
	}

	if (abi >= 2U) {
		ret = ksh_api_vfs_register_ex(fgp_ksh_api, ops, KSH_VFS_OPS_V2_SIZE, handle_out);
		if (ret == 0) {
			*hooks_out = 5U;
			return 0;
		}
		if (ret != -EOPNOTSUPP)
			return ret;
	}

	pr_warn("vfs_hide: KShunt hub ABI %u < 2 (no user_path_at); degrading to 4 hooks\n", abi);
	ret = ksh_api_vfs_register(fgp_ksh_api, ops, handle_out);
	if (ret == 0)
		*hooks_out = 4U;
	return ret;
}

/*
 * Unified dynamic 0<->1 KShunt VFS registration reconciler (sleepable, non-__init).
 * Occupies at most ONE slot in KShunt's 4-slot shared VFS chain for both
 * cgroup_hide and data_hide, and completely detaches (zero VFS hooks) when
 * both features are disabled or master protection is paused.
 */
static void fgp_vfs_reconcile(void)
{
	bool want_cg, want_data, want_any;

	mutex_lock(&fgp_vfs_state_lock);
	if (READ_ONCE(fgp_vfs_exiting) || !fgp_ksh_api) {
		mutex_unlock(&fgp_vfs_state_lock);
		return;
	}

	want_cg = enable_cgroup && fgp_cgroup_feature_enabled();
	want_data = enable_data && fgp_data_feature_enabled();
	want_any = want_cg || want_data;

	if (want_data)
		fgp_data_resolve_dev();

	/* Re-register if getattr subscription changed (0<->1 lazy detach of vfs:getattr) */
	if (fgp_vfs_handle && (!want_any || want_data != fgp_vfs_armed_data)) {
		void *h = fgp_vfs_handle;

		fgp_vfs_handle = NULL;
		fgp_vfs_armed_data = false;
		WRITE_ONCE(fgp_cgroup_vfs_active, false);
		WRITE_ONCE(fgp_data_vfs_active, false);
		ksh_api_vfs_unregister(fgp_ksh_api, h);
		if (!want_any) {
			fgp_vfs_detach_open_chains_locked();
			pr_info("vfs_hide: disarmed from KShunt VFS chain\n");
		}
	} else if (!want_any) {
		fgp_vfs_detach_open_chains_locked();
	}

	if (want_any && !fgp_vfs_handle) {
		struct ksh_vfs_ops ops = {
			.name             = "fgetpriority",
			.priority         = 20,
			.dir_begin        = fgp_vfs_dir_begin,
			.dirent_hide      = fgp_vfs_dirent_hide,
			.lookup_post      = fgp_vfs_lookup_post,
			.filp_open_post   = fgp_vfs_filp_open_post,
			.path_openat_post = fgp_vfs_path_openat_post,
			.user_path_post   = fgp_vfs_user_path_post,
			.getattr_post     = want_data ? fgp_data_getattr_post : NULL,
		};
		unsigned int hooks = 0U;
		int ret = fgp_vfs_register_best_abi(&ops, want_data, &fgp_vfs_handle, &hooks);

		if (ret == 0) {
			fgp_vfs_armed_data = want_data;
			WRITE_ONCE(fgp_cgroup_vfs_active, want_cg);
			WRITE_ONCE(fgp_data_vfs_active, want_data);
			fgp_vfs_attach_open_chains_locked();
			pr_info("vfs_hide: armed via KShunt VFS chain (priority=20, hooks=%u, cgroup=%u, data=%u, data_dev=%u)\n",
				hooks, want_cg ? 1U : 0U, want_data ? 1U : 0U,
				READ_ONCE(fgp_data_dev_valid) ? 1U : 0U);
		} else {
			fgp_vfs_handle = NULL;
			fgp_vfs_armed_data = false;
			WRITE_ONCE(fgp_cgroup_vfs_active, false);
			WRITE_ONCE(fgp_data_vfs_active, false);
			pr_warn("vfs_hide: KShunt vfs_register failed: %d\n", ret);
		}
	} else if (want_any && fgp_vfs_handle) {
		WRITE_ONCE(fgp_cgroup_vfs_active, want_cg);
		WRITE_ONCE(fgp_data_vfs_active, want_data);
		fgp_vfs_attach_open_chains_locked();
	}

	mutex_unlock(&fgp_vfs_state_lock);
}

static void fgp_vfs_sync_worker(struct work_struct *work)
{
	(void)work;
	fgp_vfs_reconcile();
}

static DECLARE_WORK(fgp_vfs_sync_work, fgp_vfs_sync_worker);

static void fgp_schedule_vfs_sync(void)
{
	if (fgp_ksh_api && (enable_cgroup || enable_data) && !READ_ONCE(fgp_vfs_exiting))
		schedule_work(&fgp_vfs_sync_work);
}

static void fgp_vfs_hide_init(void)
{
	fgp_vfs_reconcile();
}

static void fgp_vfs_hide_exit(void)
{
	mutex_lock(&fgp_vfs_state_lock);
	WRITE_ONCE(fgp_vfs_exiting, true);
	fgp_vfs_detach_open_chains_locked();
	if (fgp_vfs_handle) {
		void *h = fgp_vfs_handle;

		fgp_vfs_handle = NULL;
		fgp_vfs_armed_data = false;
		WRITE_ONCE(fgp_cgroup_vfs_active, false);
		WRITE_ONCE(fgp_data_vfs_active, false);
		ksh_api_vfs_unregister(fgp_ksh_api, h);
	}
	mutex_unlock(&fgp_vfs_state_lock);
}

static void fgp_vfs_sync_cancel(void)
{
	cancel_work_sync(&fgp_vfs_sync_work);
}

#else /* !__KERNEL__ || !MODULE */

static inline void fgp_vfs_hide_init(void) {}
static inline void fgp_vfs_hide_exit(void) {}
static inline void fgp_vfs_sync_cancel(void) {}

#endif /* __KERNEL__ && MODULE */
