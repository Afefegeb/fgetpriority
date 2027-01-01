// SPDX-License-Identifier: GPL-2.0-only
/*
 * Pure-kernel isolatedProcess (90000..99999) host attribution:
 *   1. Passive Zygote AF_UNIX socket sniffer on security_socket_sendmsg()
 *      (with sock_sendmsg() fallback), gated to root-registered system_server
 *      TGID + sk_peer_lock-protected peer_uid + 24B prefix fast filter +
 *      4096B non-destructive iov_iter shallow-copy parse.
 *   2. Sleepable workqueue find_vma() catch-up scan triggered on ss_tgid
 *      registration and pkg_map commit (zero Zygisk / zero soft-reboot needed
 *      for already-running isolated services, safe across Linux 5.10 - 6.18).
 *
 * Works seamlessly alongside the optional Zygisk system_server bridge.
 */

#pragma once

/* ===================== Pure C Zygote Argument Parser ===================== */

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

static inline bool fgp_is_generic_webview_pkg(const char *s, size_t len)
{
	static const char p1[] = "com.google.android.webview";
	static const char p2[] = "com.android.webview";
	static const char p3[] = "com.android.chrome";
	static const char p4[] = "com.google.android.trichromelibrary";

	return (len == sizeof(p1) - 1U && memcmp(s, p1, sizeof(p1) - 1U) == 0) ||
	       (len == sizeof(p2) - 1U && memcmp(s, p2, sizeof(p2) - 1U) == 0) ||
	       (len == sizeof(p3) - 1U && memcmp(s, p3, sizeof(p3) - 1U) == 0) ||
	       (len >= sizeof(p4) - 1U && memcmp(s, p4, sizeof(p4) - 1U) == 0);
}

/*
 * Parse a Zygote spawn argument buffer (up to 4096B) for isolated UID + host package:
 *   - Supports multi-user / dual-app isolated UIDs (5..8 digits, e.g. 99038, 1099001, 99999001).
 *   - Resolves package priority: --package-name= > --app-data-dir= > --nice-name= (before ':').
 */
static inline bool fgp_parse_zygote_payload(const char *buf, size_t len,
					    u32 *iso_user_out, u32 *iso_app_out,
					    u32 *host_app_out)
{
	const char *pkg_ptr = NULL;
	size_t pkg_len = 0;
	const char *dir_ptr = NULL;
	size_t dir_len = 0;
	const char *nice_ptr = NULL;
	size_t nice_len = 0;
	bool has_iso_uid = false;
	u32 iso_user = 0, iso_app = 0;
	size_t pos = 0;

	if (!buf || len < 16U)
		return false;

	while (pos < len) {
		size_t start = pos;
		size_t l;

		while (pos < len && buf[pos] != '\n' && buf[pos] != '\0')
			pos++;
		l = pos - start;
		if (pos < len)
			pos++;
		if (l > 0U && buf[start + l - 1U] == '\r')
			l--;
		if (l < 9U)
			continue;

		const char *line = buf + start;
		if (fgp_slice_starts_with(line, l, "--setuid=", 9U)) {
			u32 uid = 0;
			if (fgp_parse_u32_slice(line + 9U, l - 9U, &uid)) {
				u32 u = uid_to_userid(uid);
				u32 a = uid - u * AID_USER_OFFSET;
				if (u <= MAX_ANDROID_USER_ID && is_isolated_appid(a)) {
					iso_user = u;
					iso_app = a;
					has_iso_uid = true;
				}
			}
		} else if (fgp_slice_starts_with(line, l, "--package-name=", 15U)) {
			const char *v = line + 15U;
			size_t vl = l - 15U;
			if (fgp_is_valid_pkg_name(v, vl)) {
				pkg_ptr = v;
				pkg_len = vl;
			}
		} else if (fgp_slice_starts_with(line, l, "--app-data-dir=", 15U)) {
			const char *v = line + 15U;
			size_t vl = l - 15U;
			while (vl > 0U && v[vl - 1U] == '/')
				vl--;
			size_t slash = vl;
			while (slash > 0U && v[slash - 1U] != '/')
				slash--;
			if (slash < vl && fgp_is_valid_pkg_name(v + slash, vl - slash)) {
				dir_ptr = v + slash;
				dir_len = vl - slash;
			}
		} else if (fgp_slice_starts_with(line, l, "--nice-name=", 12U)) {
			const char *v = line + 12U;
			size_t vl = l - 12U;
			size_t colon = 0;
			while (colon < vl && v[colon] != ':')
				colon++;
			if (fgp_is_valid_pkg_name(v, colon)) {
				nice_ptr = v;
				nice_len = colon;
			}
		}
	}

	if (!has_iso_uid)
		return false;

	u32 host = 0;
	if (pkg_ptr)
		host = fgp_pkg_lookup_name(pkg_ptr, pkg_len);
	if (!host && dir_ptr)
		host = fgp_pkg_lookup_name(dir_ptr, dir_len);
	if (!host && nice_ptr)
		host = fgp_pkg_lookup_name(nice_ptr, nice_len);

	if (!is_regular_appid(host))
		return false;

	*iso_user_out = iso_user;
	*iso_app_out = iso_app;
	*host_app_out = host;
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

/*
 * Walk up to 6 pinned d_parent links of a VMA's vm_file dentry (zero d_path()
 * allocation) matching Android APK/lib paths:
 *   - Android 11-16: .../data/app/~~<rand>/<pkg>-<hash>/...
 *   - Android 10:    .../data/app/<pkg>-<hash>/...
 * Returns host appId (10000..19999) or 0.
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
		bool matched_parent = false;

		if (!name || !qp_name || !qg_name || nlen < 5U || nlen > 220U)
			continue;

		/* Android 11+: parent starts with "~~" and grandparent is "app" */
		if (qp_len >= 3U && qp_name[0] == '~' && qp_name[1] == '~' &&
		    qg_len == 3U && memcmp(qg_name, "app", 3U) == 0) {
			matched_parent = true;
		} else if (qp_len == 3U && memcmp(qp_name, "app", 3U) == 0 &&
			   qg_len == 4U && memcmp(qg_name, "data", 4U) == 0) {
			/* Android 10 legacy: /data/app/<pkg>-<hash>/... */
			matched_parent = true;
		}

		if (!matched_parent)
			continue;

		/* Extract <pkg> before '-' delimiter */
		size_t dash = 0;
		while (dash < nlen && name[dash] != '-')
			dash++;
		if (dash == nlen || !fgp_is_valid_pkg_name(name, dash))
			continue;
		if (fgp_is_generic_webview_pkg(name, dash))
			continue;

		found = fgp_pkg_lookup_name(name, dash);
		if (is_regular_appid(found))
			break;
		found = 0;
	}
	rcu_read_unlock();
	return found;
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

	/* Phase 2: sleepable VMA scan using KMI-universal find_vma() (Linux 5.10 - 6.18) */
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
/*
 * Non-destructive passive sniffer on security_socket_sendmsg() / sock_sendmsg().
 * Strictly gated to system_server TGID + AF_UNIX + Zygote peer UID + 24B prefix.
 */
static noinline void fgp_sniff_zygote_sendmsg(struct socket *sock, struct msghdr *msg)
{
	u32 ss_tgid = READ_ONCE(fgp_ss_tgid);
	struct sock *sk;
	u32 peer_uid = (u32)-1;
	u32 peer_app;
	size_t left, to_copy, hlen, got;
	char head[24];
	struct iov_iter iter_copy;
	char *kbuf;
	u32 iso_user = 0, iso_app = 0, host_app = 0;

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
	if (left < 32U)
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

	/* 24-byte stack prefix check: skips lmkd/installd/vold/InputChannel with zero kmalloc */
	iter_copy = msg->msg_iter;
	hlen = copy_from_iter(head, sizeof(head), &iter_copy);
	if (!fgp_zygote_prefix_match(head, hlen))
		return;

	/* Copy up to 4096 bytes from a fresh shallow iov_iter copy (leaves msg->msg_iter untouched) */
	to_copy = (left > 4096U) ? 4096U : left;
	kbuf = kmalloc(to_copy + 1U, GFP_KERNEL);
	if (!kbuf)
		return;

	iter_copy = msg->msg_iter;
	got = copy_from_iter(kbuf, to_copy, &iter_copy);
	kbuf[got] = '\0';

	if (fgp_parse_zygote_payload(kbuf, got, &iso_user, &iso_app, &host_app))
		fgp_iso_table_set(iso_user, iso_app, host_app);

	kfree(kbuf);
}
#endif /* MODULE */

#endif /* __KERNEL__ */
