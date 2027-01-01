// SPDX-License-Identifier: GPL-2.0-only
/*
 * Pure-kernel isolatedProcess (90000..99999) host attribution:
 *   1. Passive Zygote AF_UNIX socket sniffer on security_socket_sendmsg()
 *      (with sock_sendmsg() fallback), gated to root-registered system_server
 *      TGID + !in_task()/in_atomic() guard + sk_peer_lock-protected peer_uid +
 *      per-sock stateful 4-slot StreamParser (handles multi-write & mid-line
 *      splits up to 8192B/write, zero kmalloc for non-Zygote sockets).
 *   2. Sleepable workqueue catch-up scan triggered on ss_tgid registration and
 *      pkg_map commit (VMA d_parent walk covering /data/app + preinstalled
 *      /(priv-)?app + /data/user(_de) paths, plus get_cmdline() fallback for
 *      preinstalled system/product APKs with non-pkg directory names).
 *
 * Works seamlessly alongside the optional Zygisk system_server bridge.
 */

#pragma once

/* ===================== Pure C Zygote Stream Parser ===================== */

static inline bool fgp_is_ascii_digit(char c)
{
	return c >= '0' && c <= '9';
}

/*
 * Fast 24-byte stack prefix filter rejecting non-Zygote system_server Unix
 * packets (lmkd, installd, vold, InputChannel) with zero heap allocation.
 * Android ZygoteProcess commands start with "<1..3 digits>\n--" (or "--").
 */
static inline bool fgp_zygote_prefix_match(const char *buf, size_t len)
{
	size_t i = 0;

	if (!buf || len < 4U)
		return false;

	if (buf[0] == '-' && buf[1] == '-')
		return true;

	while (i < len && i < 3U && fgp_is_ascii_digit(buf[i]))
		i++;
	if (i == 0U || i + 3U > len)
		return false;
	return buf[i] == '\n' && buf[i + 1U] == '-' && buf[i + 2U] == '-';
}

static inline bool fgp_parse_u32_slice(const char *s, size_t len, u32 *out)
{
	u64 acc = 0;
	size_t i;

	if (!s || len == 0U || len > 10U)
		return false;
	for (i = 0; i < len; i++) {
		if (!fgp_is_ascii_digit(s[i]))
			return false;
		acc = acc * 10ULL + (u64)(s[i] - '0');
		if (acc > 0xFFFFFFFFULL)
			return false;
	}
	*out = (u32)acc;
	return true;
}

/*
 * Match a standalone short "<argc>\n" split packet (2..5 bytes, argc in 3..512)
 * when an unusual ROM flushes the argument count header in its own write() call.
 */
static inline bool fgp_zygote_argc_only_match(const char *buf, size_t len)
{
	u32 argc = 0;
	size_t digits = 0;

	if (!buf || len < 2U || len > 5U)
		return false;
	while (digits < len && digits < 3U && fgp_is_ascii_digit(buf[digits]))
		digits++;
	if (digits == 0U)
		return false;
	if (!((digits + 1U == len && buf[digits] == '\n') ||
	      (digits + 2U == len && buf[digits] == '\r' && buf[digits + 1U] == '\n')))
		return false;
	return fgp_parse_u32_slice(buf, digits, &argc) && argc >= 3U && argc <= 512U;
}

static inline bool fgp_slice_starts_with(const char *s, size_t len,
					 const char *prefix, size_t plen)
{
	return len >= plen && memcmp(s, prefix, plen) == 0;
}

static inline bool fgp_is_valid_pkg_name(const char *s, size_t len)
{
	bool has_dot = false;
	size_t i;

	if (!s || len < 3U || len > 192U)
		return false;
	for (i = 0; i < len; i++) {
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
 * Identify generic WebView provider packages so WebView sandboxed renderers
 * are never mis-attributed to the WebView provider appId instead of their
 * real host app (or fail-safe pass-through).
 * When `skip_chrome` is true (webview_zygote peer or VMA/cmdline catch-up),
 * com.android.chrome is also treated as a generic WebView provider; Chrome's
 * own isolated renderers spawned from zygote64 (skip_chrome == false) still
 * attribute cleanly to com.android.chrome.
 */
static inline bool fgp_is_webview_provider_pkg(const char *s, size_t len, bool skip_chrome)
{
	static const char p1[] = "com.google.android.webview";
	static const char p2[] = "com.android.webview";
	static const char p3[] = "com.android.chrome";
	static const char p4[] = "com.google.android.trichromelibrary";

	if ((len == sizeof(p1) - 1U && memcmp(s, p1, sizeof(p1) - 1U) == 0) ||
	    (len == sizeof(p2) - 1U && memcmp(s, p2, sizeof(p2) - 1U) == 0) ||
	    (len >= sizeof(p4) - 1U && memcmp(s, p4, sizeof(p4) - 1U) == 0))
		return true;
	if (skip_chrome && len == sizeof(p3) - 1U && memcmp(s, p3, sizeof(p3) - 1U) == 0)
		return true;
	return false;
}

static inline bool fgp_is_generic_webview_pkg(const char *s, size_t len)
{
	return fgp_is_webview_provider_pkg(s, len, true);
}

#define FGP_ZSTREAM_LINE_CAP 256U
#define FGP_ZSTREAM_MAX_EMIT 4U
#define FGP_ZSTREAM_SLOTS    4U
#define FGP_ZSNIFF_MAX_COPY  8192U

struct fgp_zemit {
	u32 iso_user;
	u32 iso_app;
	u32 host_app;
};

struct fgp_zstream_slot {
	const void *key; /* opaque struct sock * identity (never dereferenced) */
	u64 last_seq;
	unsigned long last_jiffies;
	u32 remaining;
	u32 iso_user;
	u32 iso_app;
	u32 pkg_host;
	u32 dir_host;
	u32 nice_host;
	bool has_iso_uid;
	bool is_webview_zygote;
	u16 line_len;
	bool line_overflow;
	char line_buf[FGP_ZSTREAM_LINE_CAP];
};

static inline void fgp_zstream_reset_frame(struct fgp_zstream_slot *st)
{
	st->remaining = 0U;
	st->iso_user = 0U;
	st->iso_app = 0U;
	st->pkg_host = 0U;
	st->dir_host = 0U;
	st->nice_host = 0U;
	st->has_iso_uid = false;
}

static inline void fgp_zstream_reset_all(struct fgp_zstream_slot *st)
{
	fgp_zstream_reset_frame(st);
	st->line_len = 0U;
	st->line_overflow = false;
}

static inline void fgp_zstream_try_emit(struct fgp_zstream_slot *st,
					struct fgp_zemit *emits,
					unsigned int *emit_cnt)
{
	u32 host;

	if (!st->has_iso_uid)
		return;

	host = st->pkg_host ? st->pkg_host : (st->dir_host ? st->dir_host : st->nice_host);
	if (is_regular_appid(host) && *emit_cnt < FGP_ZSTREAM_MAX_EMIT) {
		emits[*emit_cnt].iso_user = st->iso_user;
		emits[*emit_cnt].iso_app = st->iso_app;
		emits[*emit_cnt].host_app = host;
		(*emit_cnt)++;
	}
}

static inline void fgp_zstream_parse_arg_line(struct fgp_zstream_slot *st,
					      const char *line, size_t l)
{
	if (l < 9U)
		return;

	if (fgp_slice_starts_with(line, l, "--setuid=", 9U)) {
		u32 uid = 0;
		if (fgp_parse_u32_slice(line + 9U, l - 9U, &uid)) {
			u32 u = uid_to_userid(uid);
			u32 a = uid - u * AID_USER_OFFSET;
			if (u <= MAX_ANDROID_USER_ID && is_isolated_appid(a)) {
				st->iso_user = u;
				st->iso_app = a;
				st->has_iso_uid = true;
			}
		}
	} else if (fgp_slice_starts_with(line, l, "--package-name=", 15U)) {
		const char *v = line + 15U;
		size_t vl = l - 15U;
		if (fgp_is_valid_pkg_name(v, vl) &&
		    !fgp_is_webview_provider_pkg(v, vl, st->is_webview_zygote)) {
			u32 h = fgp_pkg_lookup_name(v, vl);
			if (is_regular_appid(h))
				st->pkg_host = h;
		}
	} else if (fgp_slice_starts_with(line, l, "--app-data-dir=", 15U)) {
		const char *v = line + 15U;
		size_t vl = l - 15U;
		size_t slash;

		while (vl > 0U && v[vl - 1U] == '/')
			vl--;
		slash = vl;
		while (slash > 0U && v[slash - 1U] != '/')
			slash--;
		if (slash < vl &&
		    fgp_is_valid_pkg_name(v + slash, vl - slash) &&
		    !fgp_is_webview_provider_pkg(v + slash, vl - slash, st->is_webview_zygote)) {
			u32 h = fgp_pkg_lookup_name(v + slash, vl - slash);
			if (is_regular_appid(h))
				st->dir_host = h;
		}
	} else if (fgp_slice_starts_with(line, l, "--nice-name=", 12U)) {
		const char *v = line + 12U;
		size_t vl = l - 12U;
		size_t colon = 0;

		while (colon < vl && v[colon] != ':')
			colon++;
		if (fgp_is_valid_pkg_name(v, colon) &&
		    !fgp_is_webview_provider_pkg(v, colon, st->is_webview_zygote)) {
			u32 h = fgp_pkg_lookup_name(v, colon);
			if (is_regular_appid(h))
				st->nice_host = h;
		}
	}
}

static inline void fgp_zstream_commit_line(struct fgp_zstream_slot *st,
					   const char *line, size_t l, bool overflow,
					   struct fgp_zemit *emits, unsigned int *emit_cnt)
{
	if (l > 0U && !overflow && line[l - 1U] == '\r')
		l--;

	if (st->remaining == 0U) {
		u32 argc = 0;
		if (!overflow && l > 0U && l <= 3U && fgp_parse_u32_slice(line, l, &argc) &&
		    argc >= 1U && argc <= 512U) {
			fgp_zstream_reset_frame(st);
			st->remaining = argc;
		}
		return;
	}

	if (!overflow)
		fgp_zstream_parse_arg_line(st, line, l);

	st->remaining--;
	if (st->remaining == 0U) {
		fgp_zstream_try_emit(st, emits, emit_cnt);
		fgp_zstream_reset_frame(st);
	}
}

/*
 * Feed an arbitrary chunk (single write, multi-write split, or mid-line split)
 * into a stateful Zygote stream slot. Oversized lines (e.g. >256B
 * --pkg-data-info-list= or --setgroups=) are cleanly skipped to '\n' while
 * still preserving exact `remaining` argument count synchronization.
 */
static inline unsigned int fgp_zstream_feed_slot(struct fgp_zstream_slot *st,
						 const char *buf, size_t len,
						 bool truncated,
						 struct fgp_zemit *emits)
{
	unsigned int emit_cnt = 0U;
	size_t i;

	if (!st || !buf || len == 0U)
		return 0U;

	for (i = 0; i < len; i++) {
		char c = buf[i];
		if (c == '\n' || c == '\0') {
			fgp_zstream_commit_line(st, st->line_buf, st->line_len,
						st->line_overflow, emits, &emit_cnt);
			st->line_len = 0U;
			st->line_overflow = false;
		} else if (!st->line_overflow) {
			if (st->line_len < FGP_ZSTREAM_LINE_CAP) {
				st->line_buf[st->line_len++] = c;
			} else {
				st->line_overflow = true;
			}
		}
	}

	/*
	 * If a single write exceeded FGP_ZSNIFF_MAX_COPY (8192B), trailing bytes
	 * were not copied: emit anything already resolved and resync the slot.
	 */
	if (truncated) {
		if (st->line_len > 0U && !st->line_overflow && st->remaining > 0U)
			fgp_zstream_parse_arg_line(st, st->line_buf, st->line_len);
		fgp_zstream_try_emit(st, emits, &emit_cnt);
		fgp_zstream_reset_all(st);
	}

	return emit_cnt;
}

/*
 * Single-buffer convenience parser (handles both counted "<argc>\n--..." frames
 * and raw "--..." line lists, skipping generic WebView provider packages).
 */
static inline bool fgp_parse_zygote_payload(const char *buf, size_t len,
					    u32 *iso_user_out, u32 *iso_app_out,
					    u32 *host_app_out)
{
	struct fgp_zstream_slot st;
	struct fgp_zemit emits[FGP_ZSTREAM_MAX_EMIT];
	unsigned int n;

	if (!buf || len < 16U)
		return false;

	memset(&st, 0, sizeof(st));
	/* Single-shot parser skips generic WebView providers (allows Chrome browser's own renderer) */
	st.is_webview_zygote = false;
	if (buf[0] == '-' && buf[1] == '-') {
		/* Countless raw line list: treat as a single frame flushed at end */
		st.remaining = 512U;
		n = fgp_zstream_feed_slot(&st, buf, len, true, emits);
	} else {
		n = fgp_zstream_feed_slot(&st, buf, len, false, emits);
		if (n == 0U && st.has_iso_uid) {
			/* Tolerance for frames whose trailing newline/args weren't complete */
			if (st.line_len > 0U && !st.line_overflow && st.remaining > 0U)
				fgp_zstream_parse_arg_line(&st, st.line_buf, st.line_len);
			fgp_zstream_try_emit(&st, emits, &n);
		}
	}

	if (n == 0U)
		return false;

	*iso_user_out = emits[0].iso_user;
	*iso_app_out = emits[0].iso_app;
	*host_app_out = emits[0].host_app;
	return true;
}

#ifdef __KERNEL__

/* ===================== Kernel Socket Sniffer & VMA Catch-Up ===================== */

#ifdef MODULE
static __always_inline bool fgp_iter_is_user_backed(const struct iov_iter *i)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
	return user_backed_iter(i);
#else
	return iter_is_iovec(i);
#endif
}
#endif

static __always_inline void fgp_mmap_read_lock(struct mm_struct *mm)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
	mmap_read_lock(mm);
#else
	down_read(&mm->mmap_lock);
#endif
}

static __always_inline void fgp_mmap_read_unlock(struct mm_struct *mm)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
	mmap_read_unlock(mm);
#else
	up_read(&mm->mmap_lock);
#endif
}

static inline bool fgp_qstr_eq(const unsigned char *s, size_t len,
			       const char *lit, size_t lit_len)
{
	return s && len == lit_len && memcmp(s, lit, lit_len) == 0;
}

/*
 * Walk up to 8 pinned d_parent links of a VMA's vm_file dentry (zero d_path()
 * allocation) matching Android APK/lib/data paths:
 *   - Android 11-16: .../data/app/~~<rand>/<pkg>-<hash>/...
 *   - Android 10:    .../data/app/<pkg>-<hash>/...
 *   - Preinstalled:  .../(app|priv-app)/<pkg>/... (when folder name is a pkg)
 *   - App data dirs: .../(user|user_de)/<uid>/<pkg>/... or .../data/<pkg>/...
 * Returns host appId (10000..19999) or 0 (skipping generic WebView providers).
 */
static u32 fgp_extract_host_from_dentry(struct dentry *dentry)
{
	struct dentry *chain[9];
	unsigned int depth = 0;
	unsigned int i;
	struct dentry *cur = dentry;
	u32 found = 0;

	if (!dentry)
		return 0;

	rcu_read_lock();
	while (cur && depth < ARRAY_SIZE(chain)) {
		chain[depth++] = cur;
		struct dentry *parent = READ_ONCE(cur->d_parent);
		if (!parent || parent == cur)
			break;
		cur = parent;
	}

	for (i = 0; i + 2U < depth; i++) {
		const char *name = (const char *)READ_ONCE(chain[i]->d_name.name);
		size_t nlen = READ_ONCE(chain[i]->d_name.len);
		const unsigned char *qp_name = READ_ONCE(chain[i + 1U]->d_name.name);
		size_t qp_len = READ_ONCE(chain[i + 1U]->d_name.len);
		const unsigned char *qg_name = READ_ONCE(chain[i + 2U]->d_name.name);
		size_t qg_len = READ_ONCE(chain[i + 2U]->d_name.len);
		size_t pkg_len = 0;

		if (!name || !qp_name || !qg_name || nlen < 3U || nlen > 220U)
			continue;

		/* 1. Android 11+: .../app/~~<rand>/<pkg>-<hash>/... */
		if (qp_len >= 3U && qp_name[0] == '~' && qp_name[1] == '~' &&
		    fgp_qstr_eq(qg_name, qg_len, "app", 3U)) {
			size_t dash = 0;
			while (dash < nlen && name[dash] != '-')
				dash++;
			if (dash < nlen)
				pkg_len = dash;
		} else if (fgp_qstr_eq(qp_name, qp_len, "app", 3U) &&
			   fgp_qstr_eq(qg_name, qg_len, "data", 4U)) {
			/* 2. Android 10 legacy: /data/app/<pkg>-<hash>/... */
			size_t dash = 0;
			while (dash < nlen && name[dash] != '-')
				dash++;
			pkg_len = (dash < nlen) ? dash : nlen;
		} else if (fgp_qstr_eq(qp_name, qp_len, "priv-app", 8U) ||
			   fgp_qstr_eq(qp_name, qp_len, "app", 3U) ||
			   fgp_qstr_eq(qp_name, qp_len, "data", 4U) ||
			   fgp_qstr_eq(qg_name, qg_len, "user", 4U) ||
			   fgp_qstr_eq(qg_name, qg_len, "user_de", 7U)) {
			/* 3. Preinstalled /(priv-)?app/<pkg>/ or /data/user(_de)/<uid>/<pkg>/ */
			pkg_len = nlen;
		}

		if (pkg_len < 3U || !fgp_is_valid_pkg_name(name, pkg_len))
			continue;
		if (fgp_is_generic_webview_pkg(name, pkg_len))
			continue;

		found = fgp_pkg_lookup_name(name, pkg_len);
		if (is_regular_appid(found))
			break;
		found = 0;
	}
	rcu_read_unlock();
	return found;
}

/*
 * Fallback host lookup from /proc/<pid>/cmdline (<pkg>:<proc>) for preinstalled
 * /system/priv-app/<FolderName>/... isolated processes whose APK path does not
 * contain the dotted package name. Must be called in sleepable context with no
 * mm->mmap_lock held.
 */
static u32 fgp_extract_host_from_cmdline(struct task_struct *t)
{
	char cmdbuf[196];
	int n;
	size_t len = 0;

	n = fgp_get_cmdline(t, cmdbuf, (int)(sizeof(cmdbuf) - 1U));
	if (n <= 0)
		return 0U;
	cmdbuf[n] = '\0';

	while (len < (size_t)n && cmdbuf[len] != '\0' && cmdbuf[len] != ':')
		len++;

	if (!fgp_is_valid_pkg_name(cmdbuf, len))
		return 0U;
	if (fgp_is_generic_webview_pkg(cmdbuf, len))
		return 0U;

	return fgp_pkg_lookup_name(cmdbuf, len);
}

#define FGP_VMA_SCAN_MAX_TASKS 64U

struct fgp_vma_cand {
	struct task_struct *task;
	u32 iso_user;
	u32 iso_app;
};

static void fgp_iso_vma_scan_worker(struct work_struct *work)
{
	struct fgp_vma_cand *cands;
	struct task_struct *p;
	unsigned int cnt = 0, i;
	bool has_pkgs = false;

	(void)work;

	if (!fgp_pkg_tables || !fgp_iso_host)
		return;

	rcu_read_lock();
	has_pkgs = (READ_ONCE(fgp_pkg_tables[smp_load_acquire(&fgp_pkg_active_idx) & 1U].count) > 0U);
	rcu_read_unlock();
	if (!has_pkgs)
		return;

	cands = kmalloc_array(FGP_VMA_SCAN_MAX_TASKS, sizeof(*cands), GFP_KERNEL);
	if (!cands)
		return;

	/* Phase 1: collect unmapped isolated processes under rcu_read_lock (never sleep here) */
	rcu_read_lock();
	for_each_process(p) {
		const struct cred *cred;
		u32 uid, iso_user, iso_app;

		if (cnt >= FGP_VMA_SCAN_MAX_TASKS)
			break;
		if (p->flags & (PF_KTHREAD | PF_EXITING))
			continue;

		cred = __task_cred(p);
		if (!cred)
			continue;
		uid = from_kuid_munged(&init_user_ns, cred->uid);
		iso_user = uid_to_userid(uid);
		iso_app = uid - iso_user * AID_USER_OFFSET;

		if (iso_user > MAX_ANDROID_USER_ID || !is_isolated_appid(iso_app))
			continue;
		if (fgp_iso_table_get(iso_user, iso_app) != 0U)
			continue;

		get_task_struct(p);
		cands[cnt].task = p;
		cands[cnt].iso_user = iso_user;
		cands[cnt].iso_app = iso_app;
		cnt++;
	}
	rcu_read_unlock();

	/* Phase 2: sleepable VMA + cmdline catch-up scan (KMI-universal Linux 5.10 - 6.18) */
	for (i = 0; i < cnt; i++) {
		struct task_struct *t = cands[i].task;
		struct mm_struct *mm;
		u32 host_app = 0;

		if (fgp_iso_table_get(cands[i].iso_user, cands[i].iso_app) == 0U) {
			mm = get_task_mm(t);
			if (mm) {
				unsigned long addr = 0;
				struct vm_area_struct *vma;

				fgp_mmap_read_lock(mm);
				while ((vma = fgp_find_vma(mm, addr)) != NULL) {
					if (vma->vm_file && vma->vm_file->f_path.dentry) {
						u32 h = fgp_extract_host_from_dentry(
								vma->vm_file->f_path.dentry);
						if (is_regular_appid(h)) {
							host_app = h;
							break;
						}
					}
					if (vma->vm_end <= addr)
						break;
					addr = vma->vm_end;
				}
				fgp_mmap_read_unlock(mm);
				mmput(mm);
			}
			if (!is_regular_appid(host_app))
				host_app = fgp_extract_host_from_cmdline(t);
			if (is_regular_appid(host_app) &&
			    fgp_iso_table_get(cands[i].iso_user, cands[i].iso_app) == 0U)
				fgp_iso_table_set(cands[i].iso_user, cands[i].iso_app, host_app);
		}
		put_task_struct(t);
	}

	kfree(cands);
}

static DECLARE_WORK(fgp_iso_scan_work, fgp_iso_vma_scan_worker);

static inline void fgp_schedule_iso_vma_scan(void)
{
	schedule_work(&fgp_iso_scan_work);
}

static inline void fgp_iso_vma_scan_cancel(void)
{
	cancel_work_sync(&fgp_iso_scan_work);
}

#ifdef MODULE

static DEFINE_SPINLOCK(fgp_zstream_lock);
static struct fgp_zstream_slot fgp_zstreams[FGP_ZSTREAM_SLOTS];
static u64 fgp_zstream_seq = 0ULL;

static bool fgp_zstream_has_active_locked(const struct sock *sk, unsigned long now)
{
	unsigned int i;

	for (i = 0; i < FGP_ZSTREAM_SLOTS; i++) {
		if (fgp_zstreams[i].key == sk && fgp_zstreams[i].remaining > 0U) {
			if (time_after(now, fgp_zstreams[i].last_jiffies + 5UL * HZ)) {
				fgp_zstream_reset_all(&fgp_zstreams[i]);
				fgp_zstreams[i].key = NULL;
				return false;
			}
			return true;
		}
	}
	return false;
}

static struct fgp_zstream_slot *fgp_zstream_get_or_alloc_locked(const struct sock *sk,
								unsigned long now,
								bool is_webview_zygote)
{
	struct fgp_zstream_slot *empty = NULL;
	struct fgp_zstream_slot *lru_idle = NULL;
	struct fgp_zstream_slot *lru_any = NULL;
	unsigned int i;

	for (i = 0; i < FGP_ZSTREAM_SLOTS; i++) {
		struct fgp_zstream_slot *s = &fgp_zstreams[i];
		if (s->key == sk) {
			if (s->remaining > 0U && time_after(now, s->last_jiffies + 5UL * HZ))
				fgp_zstream_reset_all(s);
			s->last_seq = ++fgp_zstream_seq;
			s->last_jiffies = now;
			s->is_webview_zygote = is_webview_zygote;
			return s;
		}
		if (!s->key) {
			if (!empty)
				empty = s;
		} else {
			if (s->remaining == 0U &&
			    (!lru_idle || s->last_seq < lru_idle->last_seq))
				lru_idle = s;
			if (!lru_any || s->last_seq < lru_any->last_seq)
				lru_any = s;
		}
	}

	{
		struct fgp_zstream_slot *victim = empty ? empty : (lru_idle ? lru_idle : lru_any);
		fgp_zstream_reset_all(victim);
		victim->key = sk;
		victim->last_seq = ++fgp_zstream_seq;
		victim->last_jiffies = now;
		victim->is_webview_zygote = is_webview_zygote;
		return victim;
	}
}

/*
 * Non-destructive passive sniffer on security_socket_sendmsg() / sock_sendmsg().
 * Strictly gated to system_server TGID + task context + AF_UNIX + Zygote peer UID.
 * Uses a 4-slot stateful per-sock StreamParser to handle multi-write & mid-line
 * splits while keeping zero heap allocations for all non-Zygote Unix packets.
 */
static noinline void fgp_sniff_zygote_sendmsg(struct socket *sock, struct msghdr *msg)
{
	u32 ss_tgid = READ_ONCE(fgp_ss_tgid);
	struct sock *sk;
	u32 peer_uid = (u32)-1;
	u32 peer_app;
	size_t left, to_copy, got;
	struct iov_iter iter_copy;
	char *kbuf;
	bool active_stream;
	unsigned long now;
	struct fgp_zemit emits[FGP_ZSTREAM_MAX_EMIT];
	unsigned int emit_cnt = 0U, i;

	/* Fast path (~1ns): skip 99.9% of processes on the device */
	if (likely(ss_tgid == 0U || (u32)task_tgid_nr(current) != ss_tgid))
		return;

	/* Never enter sleepable copy_from_iter()/kmalloc(GFP_KERNEL) from IRQ/softirq/atomic context */
	if (unlikely(!in_task() || in_atomic()))
		return;

	if (unlikely(!sock || !sock->sk || !msg))
		return;

	sk = sock->sk;
	if (likely(sk->sk_family != AF_UNIX))
		return;

	if (!fgp_iter_is_user_backed(&msg->msg_iter))
		return;

	left = msg_data_left(msg);
	if (left == 0U)
		return;

	/* Safely snapshot sk_peer_cred under sk_peer_lock; release BEFORE any sleepable copy */
	spin_lock(&sk->sk_peer_lock);
	if (sk->sk_peer_cred)
		peer_uid = from_kuid_munged(&init_user_ns, sk->sk_peer_cred->uid);
	spin_unlock(&sk->sk_peer_lock);

	peer_app = peer_uid % AID_USER_OFFSET;
	if (peer_uid != 0U && peer_uid != 1053U &&
	    !is_regular_appid(peer_app) && !is_isolated_appid(peer_app))
		return;

	now = jiffies;
	spin_lock(&fgp_zstream_lock);
	active_stream = fgp_zstream_has_active_locked(sk, now);
	spin_unlock(&fgp_zstream_lock);

	/*
	 * For non-continuation packets, apply the zero-alloc 24B stack prefix check
	 * so lmkd/installd/vold/InputChannel traffic never allocates heap memory.
	 * Also handle standalone short "<argc>\n" (2..5B) split headers zero-alloc.
	 */
	if (!active_stream) {
		char head[24];
		size_t hlen;

		if (left >= 2U && left <= 5U) {
			iter_copy = msg->msg_iter;
			hlen = copy_from_iter(head, left, &iter_copy);
			if (fgp_zygote_argc_only_match(head, hlen)) {
				struct fgp_zstream_slot *slot;
				spin_lock(&fgp_zstream_lock);
				slot = fgp_zstream_get_or_alloc_locked(sk, now, peer_uid == 1053U);
				(void)fgp_zstream_feed_slot(slot, head, hlen, false, emits);
				spin_unlock(&fgp_zstream_lock);
			}
			return;
		}
		if (left < 32U)
			return;
		iter_copy = msg->msg_iter;
		hlen = copy_from_iter(head, sizeof(head), &iter_copy);
		if (!fgp_zygote_prefix_match(head, hlen))
			return;
	}

	/* Copy up to 8192 bytes from a fresh shallow iov_iter copy (leaves msg->msg_iter untouched) */
	to_copy = (left > FGP_ZSNIFF_MAX_COPY) ? FGP_ZSNIFF_MAX_COPY : left;
	kbuf = kmalloc(to_copy + 1U, GFP_KERNEL);
	if (!kbuf)
		return;

	iter_copy = msg->msg_iter;
	got = copy_from_iter(kbuf, to_copy, &iter_copy);
	kbuf[got] = '\0';

	if (got > 0U) {
		struct fgp_zstream_slot *slot;
		bool is_wv = (peer_uid == 1053U);

		spin_lock(&fgp_zstream_lock);
		slot = fgp_zstream_get_or_alloc_locked(sk, jiffies, is_wv);
		emit_cnt = fgp_zstream_feed_slot(slot, kbuf, got, left > FGP_ZSNIFF_MAX_COPY, emits);
		spin_unlock(&fgp_zstream_lock);
	}

	kfree(kbuf);

	/* Write resolved isolated -> host mappings strictly outside fgp_zstream_lock */
	for (i = 0; i < emit_cnt; i++)
		fgp_iso_table_set(emits[i].iso_user, emits[i].iso_app, emits[i].host_app);
}
#endif /* MODULE */

#endif /* __KERNEL__ */
