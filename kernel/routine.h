// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

#pragma once

/*
 * Android UID layout:
 *     uid = userId * AID_USER_OFFSET + appId
 *
 *   0 .. 9999      : system / root / radio / shell / native daemons
 *   10000 .. 19999 : regular applications (preinstalled system apps & user apps)
 *   20000 .. 29999 : SDK sandbox processes (Android 13+)
 *   90000 .. 98999 : AppZygote isolated processes
 *   99000 .. 99999 : standalone isolated processes
 *
 * Design notes:
 *   - Only regular app targets (appId in [10000, 19999]) may be hidden.
 *     System (<10000), SDK sandbox (20000..29999), and isolated (90000..99999)
 *     targets remain visible so canary probes pass.
 *   - Filter-isolated and hide-cross-user default OFF to keep stealth safe out
 *     of the box; filter-sandbox defaults ON because SDK Sandbox (20000..29999)
 *     maps 1:1 to its host app (c_app - 10000) with host-self always allowed.
 *   - Isolated callers (90000..99999) support lock-free per-UID host attribution
 *     via fgp_iso_host[] (fed by the system_server bridge) plus AppZygote
 *     parent inheritance, gated behind FGP_FLAG_FILTER_ISOLATED (default ON;
 *     unmapped isolated callers fail safe to pass-through).
 *   - Configuration state is double-buffered (fgp_states[2]) and published via
 *     a single smp_store_release() index flip on TX_COMMIT so concurrent callers
 *     never observe torn bitmaps or temporary hide-all windows during apply.
 *   - Control replies are returned via saved user pt_regs->regs[2] (x2) with
 *     explicit profile slot in regs[3] (x3), avoiding any dependence on
 *     kernel/sys.c matching uid vs user->uid and keeping status purely read-only.
 */
#define MIN_APP_PROCESS_UID      10000U
#define MAX_APP_PROCESS_UID      19999U
#define APPID_COUNT              (MAX_APP_PROCESS_UID - MIN_APP_PROCESS_UID + 1U)

#define MIN_SDK_SANDBOX_UID      20000U
#define MAX_SDK_SANDBOX_UID      29999U

#define MIN_ISOLATED_PROCESS_UID    90000U
#define MIN_STANDALONE_ISOLATED_UID 99000U
#define MAX_ISOLATED_PROCESS_UID    99999U
#define ISO_APPID_COUNT             (MAX_ISOLATED_PROCESS_UID - MIN_ISOLATED_PROCESS_UID + 1U)

#define AID_USER_OFFSET          100000U
#define MAX_ANDROID_USER_ID      2000U

#define FGP_MAX_PROFILES         APPID_COUNT
#define FGP_CALLER_EFF_PASS      0xFFFFU
#define FGP_WORD_BITS            64U
#define FGP_MAX_TARGET_WORDS     (((APPID_COUNT + 1U) + FGP_WORD_BITS - 1U) / FGP_WORD_BITS)
#define FGP_DEFAULT_TARGET_WORDS 16U

/* Hook backend identifier (bits [1:0] = legacy kind; bits [6:5] in FGP_STAT_PACKED carry high bits [3:2]) */
#define FGP_BACKEND_NONE         0U
#define FGP_BACKEND_RAW          1U
#define FGP_BACKEND_KPROBE       2U
#define FGP_BACKEND_KPM          3U
#define FGP_BACKEND_RAW_VENEER   5U /* Low 2 bits = 1 (backward-compat "raw" for old fgpctl), bit 2 = veneer */

/* Target policy modes */
#define FGP_MODE_BLACKLIST       0U /* Hide only appIds in hidden bitmap */
#define FGP_MODE_ALLOWLIST       1U /* Hide all appIds except allow bitmap (hidden overrides) */
#define FGP_MODE_ALL             2U /* Strict: hide all regular appIds except self */

/* Caller scope modes */
#define FGP_CALLER_ALL           0U /* Filter all untrusted callers except caller_exempt_appids */
#define FGP_CALLER_SCOPED        1U /* Filter only callers bound to a profile or in caller_scope_appids */

/* Feature flags */
#define FGP_FLAG_ENABLED         (1U << 0)
#define FGP_FLAG_FILTER_ISOLATED (1U << 1)
#define FGP_FLAG_FILTER_SANDBOX  (1U << 2)
#define FGP_FLAG_HIDE_CROSS_USER (1U << 3)
#define FGP_FLAG_REQUIRE_SECCOMP (1U << 4)
#define FGP_FLAG_HIDE_CGROUP     (1U << 5)
#define FGP_FLAG_HIDE_DATA       (1U << 6)
#define FGP_FLAG_MASK            0x7FU

/*
 * Safe stealth defaults: filter-isolated (fail-safe pass-through when unmapped),
 * filter-sandbox (deterministic host = c_app - 10000), hide-cgroup
 * (/sys/fs/cgroup/uid_<n>), and hide-data (/data parent metadata & internal
 * package existence via KShunt VFS chain) are ON by default;
 * hide-cross-user remains opt-in.
 */
#define FGP_DEFAULT_FLAGS (FGP_FLAG_ENABLED | FGP_FLAG_FILTER_ISOLATED | FGP_FLAG_FILTER_SANDBOX | FGP_FLAG_REQUIRE_SECCOMP | FGP_FLAG_HIDE_CGROUP | FGP_FLAG_HIDE_DATA)

/*
 * Stealth root-only in-band control protocol via native ARM64 sys_getpriority:
 *   x0 = PRIO_USER (2)
 *   x1 = FGP_CTL_MAGIC (0xF6900000) | (op << 16) | arg
 *   x2 (in)  = FGP_CTL_IN_MAGIC (0x5A5A0000)
 *   x2 (out) = FGP_CTL_ACK_MAGIC | result32 (on success), or FGP_CTL_NACK_MAGIC
 *   x3 (in)  = explicit profile slot (0 = global, 1..10000 = per-caller profile),
 *              or packed ((req_words << 16) | req_slots) for FGP_OP_TX_BEGIN
 */
#define FGP_CTL_MAGIC            0xF6900000U
#define FGP_CTL_MAGIC_MASK       0xFFF00000U
#define FGP_CTL_IN_MAGIC         0x000000005A5A0000ULL
#define FGP_CTL_ACK_MAGIC        0xA5A5000000000000ULL
#define FGP_CTL_NACK_MAGIC       0xDEAD000000000000ULL
#define FGP_CTL_RES_MASK         0xFFFFFFFF00000000ULL
#define FGP_PROTO_VERSION        4U

#define FGP_OP_PING              0x0U
#define FGP_OP_GET_STATUS        0x1U /* Pure read-only on active buffer */
#define FGP_OP_TX_BEGIN          0x2U /* arg=0: zero shadow; arg=1: clone active -> shadow */
#define FGP_OP_TX_COMMIT         0x3U /* Atomic flip active <- shadow */
#define FGP_OP_SET_MODE          0x4U /* Set mode on shadow[slot] */
#define FGP_OP_SET_CALLER_MODE   0x5U /* 0..1: caller_mode; 10000..19999: bind to slot; 0xFFFF: clear binds */
#define FGP_OP_SET_FLAGS         0x6U /* Set flags on shadow */
#define FGP_OP_HIDE_ADD          0x7U /* Add appId to shadow[slot].hidden */
#define FGP_OP_HIDE_DEL          0x8U
#define FGP_OP_HIDE_CLEAR        0x9U
#define FGP_OP_ALLOW_ADD         0xAU /* Add appId to shadow[slot].allow */
#define FGP_OP_ALLOW_DEL         0xBU
#define FGP_OP_ALLOW_CLEAR       0xCU
#define FGP_OP_SCOPE_CTL         0xDU /* [15:14]=subop (0=clear,1=add,2=del,3=test), [13:0]=idx */
#define FGP_OP_EXEMPT_CTL        0xEU /* [15:14]=subop (0=clear,1=add,2=del,3=test), [13:0]=idx */
#define FGP_OP_RESET_COMMIT      0xFU /* Atomic reset to safe pass-through default */

#define FGP_TX_BEGIN_ZERO        0U
#define FGP_TX_BEGIN_CLONE       1U
#define FGP_TX_PENDING           1U /* Returned in ACK res when async resize is in progress */
#define FGP_BIND_CLEAR_ALL       0xFFFFU
#define FGP_SS_TGID_ARG          0xFFFEU
#define FGP_PKG_MAP_BEGIN_ARG    0xFFFDU
#define FGP_PKG_MAP_COMMIT_ARG   0xFFFCU
/*
 * Isolated host attribution via FGP_OP_SET_CALLER_MODE (outside TX):
 *   arg = FGP_ISO_HOST_ARG_BASE + (iso_appid - 90000)  [0x8000..0xA70F]
 *   x3  = ((u64)iso_user_id << 16) | host_appid (10000..19999 or 0 to clear)
 *
 * Package-name FNV-1a-64 -> host appId map for pure-kernel isolated attribution
 * and /data directory hiding / metadata counting:
 *   arg = FGP_PKG_MAP_BEGIN_ARG                            [0xFFFD] reset staging table
 *   arg = FGP_PKG_MAP_ARG_BASE + (appid - 10000)           [0xC000..0xE70F] flags = USER_DATA
 *   arg = FGP_PKG_MAP_DATAAPP_ARG_BASE + (appid - 10000)   [0x5000..0x770F] flags = USER_DATA | DATA_APP
 *   arg = FGP_PKG_MAP_COMMIT_ARG                           [0xFFFC] sort, dedup & RCU-publish
 */
#define FGP_PKG_MAP_DATAAPP_ARG_BASE 0x5000U
#define FGP_ISO_HOST_ARG_BASE        0x8000U
#define FGP_PKG_MAP_ARG_BASE         0xC000U
#define FGP_PKG_MAP_MAX              2048U
#define FGP_ISO_NON0_MAX             128U

#define FGP_PKG_F_DATA_APP           (1U << 0)
#define FGP_PKG_F_USER_DATA          (1U << 1)
#define FGP_DIR_USER_SHARED          0xFFFFFFFFU

/* FGP_OP_GET_STATUS queries (pure read-only on active state + explicit x3 slot) */
#define FGP_STAT_PACKED          0x0000U /* Packed status word in low 32 bits of x2 */
#define FGP_STAT_ISO_COUNT       0x0001U /* Count of mapped isolated entries */
#define FGP_STAT_ISO_QUERY       0x0002U /* Query host_appid for x3=full iso_uid */
#define FGP_STAT_PROFILE_COUNT   0x0003U /* Exact count of active bound profiles (0..10000) */
#define FGP_STAT_PKG_COUNT       0x0004U /* Count of entries in active kernel pkg_map */
#define FGP_STAT_CGROUP_HITS     0x0005U /* Total cgroup uid_<n> hide hits */
#define FGP_STAT_CGROUP_ACTIVE   0x0006U /* 1 if KShunt cgroup VFS chain is active, else 0 */
#define FGP_STAT_DATA_HITS       0x0007U /* Total /data parent stat + pkg dir hide hits */
#define FGP_STAT_DATA_ACTIVE     0x0008U /* 1 if KShunt /data VFS chain is active, else 0 */
#define FGP_STAT_HIDE_BASE       0x4000U /* + (appId - 10000) */
#define FGP_STAT_ALLOW_BASE      0x8000U /* + (appId - 10000) */
#define FGP_STAT_SCOPE_BASE      0xC000U /* + (appId - 10000) */

#define FGP_SUBOP_CLEAR          0U
#define FGP_SUBOP_ADD            1U
#define FGP_SUBOP_DEL            2U
#define FGP_SUBOP_TEST           3U

/* ARM32 compat syscall numbers for kprobe scoping */
#define FGP_COMPAT_NR_GETPRIORITY 96
#define FGP_COMPAT_NR_SETPRIORITY 97
#define FGP_COMPAT_NR_IOPRIO_SET  314
#define FGP_COMPAT_NR_IOPRIO_GET  315

#ifdef TIF_SECCOMP
#define is_seccomp_enabled() test_thread_flag(TIF_SECCOMP)
#else
#define is_seccomp_enabled() (!!current->seccomp.mode)
#endif

/*
 * Interleave 64-bit hidden & allow masks for each 64-target block.
 * Because sizeof(struct fgp_bm_word) == 16 and allocations are >=16B aligned
 * (64 % 16 == 0), every {hidden, allow} pair is mathematically guaranteed to
 * lie strictly inside a single 64-byte cache line for any stride_words.
 */
struct fgp_bm_word {
	u64 hidden;
	u64 allow;
} __aligned(16);

/* Static zero fallback so boot-time & RESET_COMMIT require zero heap memory */
static struct fgp_bm_word fgp_zero_word[1] __aligned(64);
static u8 fgp_zero_mode[1];

struct fgp_state {
	u32 caller_mode;
	u32 flags;
	u32 active_profiles;
	u32 num_slots;        /* Highest valid slot index (0..FGP_MAX_PROFILES) */
	u32 stride_words;     /* 64-bit word count per slot (0 = static zero fallback) */
	u32 next_target;      /* Next compact target index to assign (1..stride_words*64) */
	u32 words_cap;        /* Allocated fgp_bm_word count in words[] (0 = static fallback) */
	u32 slots_cap;        /* Allocated byte count in slot_mode[] (0 = static fallback) */
	struct fgp_bm_word *words; /* Contiguous (num_slots + 1) * stride_words, or fgp_zero_word */
	u8 *slot_mode;             /* Contiguous (num_slots + 1) bytes, or fgp_zero_mode */
	struct rcu_head rcu_head;
	bool rcu_safe;        /* True once RCU grace period elapsed after buffer was retired */
	/* Dense target remapping: (appId - 10000) -> compact index (0 = unmapped) */
	u16 target_map[APPID_COUNT];
	DECLARE_BITMAP(caller_scope_appids, APPID_COUNT);
	DECLARE_BITMAP(caller_exempt_appids, APPID_COUNT);
	u16 caller_profile[APPID_COUNT];
	/*
	 * Precomputed single-u16 effective caller table rebuilt on TX_COMMIT:
	 *   FGP_CALLER_EFF_PASS (0xFFFF) = exempt or out-of-scope (pass-through)
	 *   0                            = filtered via global slot 0
	 *   1..num_slots                 = filtered via bound per-caller profile slot
	 */
	u16 caller_eff[APPID_COUNT];
};

static u32 fgp_backend_type = FGP_BACKEND_NONE;

/*
 * Double-buffered configuration state and isolated-host map.
 * Allocated via kvzalloc() in fgp_state_init() so fgetpriority.ko keeps its
 * module_alloc() footprint ~20 KB instead of ~170 KB, dramatically improving
 * placement inside ARM64's 128 MB module_direct_base window.
 * Starts in safe pass-through (BLACKLIST with static zero fallback, caller_eff[]=0)
 * so there is never a boot-time hide-all window before service.sh commits.
 */
static struct fgp_state *fgp_states = NULL;

static void fgp_rcu_mark_safe(struct rcu_head *head)
{
	struct fgp_state *st = container_of(head, struct fgp_state, rcu_head);

	WRITE_ONCE(st->rcu_safe, true);
}

static inline void fgp_retire_old_active(struct fgp_state *old_act)
{
	if (READ_ONCE(old_act->rcu_safe)) {
		WRITE_ONCE(old_act->rcu_safe, false);
		call_rcu(&old_act->rcu_head, fgp_rcu_mark_safe);
	}
}
static u32 fgp_active_idx = 0U;
static u32 fgp_ss_tgid = 0U;
static DEFINE_SPINLOCK(fgp_ctl_lock);
static unsigned long *fgp_seen_slots = NULL;

/*
 * Lock-free runtime mapping from isolated caller -> host appId (10000..19999
 * or 0 = unmapped). Kept outside fgp_states[2] so WebUI/HMA config reloads
 * never wipe live isolated process ownership.
 *   - User 0: O(1) table indexed by (iso_appid - 90000) [20 KB, kvzalloc'd].
 *   - Non-zero users (work profile / dual apps): 128-entry atomic 64-bit table
 *     packing ((u64)iso_uid << 16) | host_app so multi-user UIDs never collide.
 */
static u16 *fgp_iso_host = NULL;
static u64 fgp_iso_non0[FGP_ISO_NON0_MAX];
static u32 fgp_iso_non0_next = 0U;
static u32 fgp_iso_mapped_cnt = 0U;

/*
 * Double-buffered RCU-published package-name FNV-1a-64 -> appId map for
 * pure-kernel isolatedProcess attribution (Zygote socket sniffer + VMA catch-up).
 * Allocated via kvzalloc() in fgp_state_init() to keep .ko static size tiny.
 */
struct fgp_pkg_entry {
	u64 hash;
	u16 appid;
	u16 flags;
	u32 pad;
};

struct fgp_pkg_table {
	u32 count;
	bool rcu_safe;
	struct rcu_head rcu_head;
	struct fgp_pkg_entry entries[FGP_PKG_MAP_MAX];
};

static struct fgp_pkg_table *fgp_pkg_tables = NULL;
static u32 fgp_pkg_active_idx = 0U;

static void fgp_pkg_rcu_mark_safe(struct rcu_head *head)
{
	struct fgp_pkg_table *tbl = container_of(head, struct fgp_pkg_table, rcu_head);

	WRITE_ONCE(tbl->rcu_safe, true);
}

static inline void fgp_retire_old_pkg_table(struct fgp_pkg_table *old_tbl)
{
	if (READ_ONCE(old_tbl->rcu_safe)) {
		WRITE_ONCE(old_tbl->rcu_safe, false);
		call_rcu(&old_tbl->rcu_head, fgp_pkg_rcu_mark_safe);
	}
}

static __always_inline u64 fgp_fnv1a_64(const char *s, size_t len)
{
	u64 h = 14695981039346656037ULL;
	size_t i;

	for (i = 0; i < len; i++) {
		h ^= (u8)s[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static inline void fgp_pkg_sort_table(struct fgp_pkg_table *tbl)
{
	/* In-place non-recursive shellsort (Knuth gaps) — safe in atomic context & host tests */
	u32 n = tbl->count;
	u32 gap = 1U;

	while (gap < n / 3U)
		gap = gap * 3U + 1U;
	while (gap >= 1U) {
		u32 i;
		for (i = gap; i < n; i++) {
			struct fgp_pkg_entry key = tbl->entries[i];
			u32 j = i;
			while (j >= gap && tbl->entries[j - gap].hash > key.hash) {
				tbl->entries[j] = tbl->entries[j - gap];
				j -= gap;
			}
			tbl->entries[j] = key;
		}
		gap /= 3U;
	}

	/*
	 * Deduplicate identical package-name hashes (merging flags) while preserving
	 * distinct packages that share a sharedUserId (same appid, different hash).
	 */
	if (n > 1U) {
		u32 out = 0U, i;
		for (i = 1U; i < n; i++) {
			if (tbl->entries[i].hash == tbl->entries[out].hash) {
				tbl->entries[out].flags |= tbl->entries[i].flags;
			} else {
				out++;
				if (out != i)
					tbl->entries[out] = tbl->entries[i];
			}
		}
		tbl->count = out + 1U;
	}
}

static inline u32 fgp_pkg_map_lookup_appid(u64 hash)
{
	u32 found = 0U;

	if (!fgp_pkg_tables || hash == 0ULL)
		return 0U;

	rcu_read_lock();
	const struct fgp_pkg_table *tbl = &fgp_pkg_tables[smp_load_acquire(&fgp_pkg_active_idx) & 1U];
	u32 lo = 0U;
	u32 hi = READ_ONCE(tbl->count);

	while (lo < hi) {
		u32 mid = lo + ((hi - lo) >> 1);
		u64 mh = tbl->entries[mid].hash;
		if (mh < hash)
			lo = mid + 1U;
		else if (mh > hash)
			hi = mid;
		else {
			found = (u32)tbl->entries[mid].appid;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static inline u32 fgp_pkg_lookup_hash(u64 hash)
{
	return fgp_pkg_map_lookup_appid(hash);
}

static inline u32 fgp_pkg_lookup_name(const char *name, size_t len)
{
	if (!name || len == 0U || len > 192U)
		return 0U;
	return fgp_pkg_lookup_hash(fgp_fnv1a_64(name, len));
}

/* Cgroup & /data VFS hiding runtime state & hit counters */
static bool fgp_cgroup_vfs_active = false;
static bool fgp_data_vfs_active = false;
static bool fgp_data_dev_valid = false;
#if defined(__KERNEL__) && defined(MODULE)
static void fgp_schedule_vfs_sync(void);
static void fgp_data_resolve_dev(void);
#else
static inline void fgp_schedule_vfs_sync(void) {}
static inline void fgp_data_resolve_dev(void) {}
#endif
#ifdef __KERNEL__
static atomic64_t fgp_cgroup_hide_hits = ATOMIC64_INIT(0);
static atomic64_t fgp_data_hide_hits = ATOMIC64_INIT(0);

static __always_inline void fgp_cgroup_record_hit(void)
{
	atomic64_inc(&fgp_cgroup_hide_hits);
}

static inline u64 fgp_cgroup_get_hits(void)
{
	return (u64)atomic64_read(&fgp_cgroup_hide_hits);
}

static __always_inline void fgp_data_record_hit(void)
{
	atomic64_inc(&fgp_data_hide_hits);
}

static inline u64 fgp_data_get_hits(void)
{
	return (u64)atomic64_read(&fgp_data_hide_hits);
}
#else
static u64 fgp_cgroup_hide_hits = 0ULL;
static u64 fgp_data_hide_hits = 0ULL;

static inline void fgp_cgroup_record_hit(void)
{
	fgp_cgroup_hide_hits++;
}

static inline u64 fgp_cgroup_get_hits(void)
{
	return fgp_cgroup_hide_hits;
}

static inline void fgp_data_record_hit(void)
{
	fgp_data_hide_hits++;
}

static inline u64 fgp_data_get_hits(void)
{
	return fgp_data_hide_hits;
}
#endif

static __always_inline bool fgp_cgroup_feature_enabled(void)
{
	const struct fgp_state *st;
	u32 flags;

	if (unlikely(!fgp_states))
		return false;
	rcu_read_lock();
	st = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
	flags = READ_ONCE(st->flags);
	rcu_read_unlock();
	return (flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP)) ==
	       (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP);
}

static __always_inline bool fgp_data_feature_enabled(void)
{
	const struct fgp_state *st;
	u32 flags;

	if (unlikely(!fgp_states))
		return false;
	rcu_read_lock();
	st = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
	flags = READ_ONCE(st->flags);
	rcu_read_unlock();
	return (flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA)) ==
	       (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA);
}

/*
 * KShunt Hub ISO bridge helpers:
 *   - iso_set_ss_tgid() & iso_query_host_appid() are lockless and atomic-safe.
 *   - iso_set_pkg_map() sleeps (mutex + synchronize_rcu inside KShunt), so
 *     fgp_handle_ctl() NEVER calls it directly; it schedules fgp_pkg_push_work.
 */
#if defined(__KERNEL__) && defined(MODULE)
static __always_inline u32 fgp_ksh_iso_query(u32 iso_user, u32 iso_app)
{
	s32 h;

	if (!fgp_ksh_api)
		return 0U;
	h = ksh_api_iso_query_host_appid(fgp_ksh_api,
					 iso_user * AID_USER_OFFSET + iso_app,
					 NULL);
	return (h > 0) ? (u32)h : 0U;
}

static inline void fgp_ksh_iso_set_ss_tgid(u32 tgid)
{
	if (fgp_ksh_api)
		(void)ksh_api_iso_set_ss_tgid(fgp_ksh_api, tgid);
}

static inline u32 fgp_ksh_iso_mapped_count(void)
{
	u32 ksh_cnt = 0U;
	u32 local_cnt = READ_ONCE(fgp_iso_mapped_cnt);

	if (fgp_ksh_api)
		ksh_api_iso_get_stats(fgp_ksh_api, NULL, NULL, &ksh_cnt);
	return (ksh_cnt > local_cnt) ? ksh_cnt : local_cnt;
}

static void fgp_pkg_push_worker(struct work_struct *work)
{
	struct ksh_iso_pkg_entry *buf;
	u32 cnt = 0U, i;

	(void)work;
	if (!READ_ONCE(fgp_data_dev_valid))
		fgp_data_resolve_dev();
	if (!fgp_ksh_api || !fgp_pkg_tables)
		return;

	buf = kmalloc_array(FGP_PKG_MAP_MAX, sizeof(*buf), GFP_KERNEL);
	if (!buf)
		return;

	rcu_read_lock();
	{
		const struct fgp_pkg_table *tbl =
			&fgp_pkg_tables[smp_load_acquire(&fgp_pkg_active_idx) & 1U];
		cnt = READ_ONCE(tbl->count);
		if (cnt > FGP_PKG_MAP_MAX)
			cnt = FGP_PKG_MAP_MAX;
		for (i = 0U; i < cnt; i++) {
			buf[i].pkg_hash = tbl->entries[i].hash;
			buf[i].app_id = (u32)tbl->entries[i].appid;
			buf[i].flags = (u32)tbl->entries[i].flags;
		}
	}
	rcu_read_unlock();

	(void)ksh_api_iso_set_pkg_map(fgp_ksh_api, buf, cnt);
	kfree(buf);
}

static DECLARE_WORK(fgp_pkg_push_work, fgp_pkg_push_worker);

static inline void fgp_schedule_ksh_pkg_push(void)
{
	if (fgp_ksh_api)
		schedule_work(&fgp_pkg_push_work);
}

static inline void fgp_ksh_pkg_sync_cancel(void)
{
	cancel_work_sync(&fgp_pkg_push_work);
}
#else /* !__KERNEL__ || !MODULE */
static inline u32 fgp_ksh_iso_query(u32 iso_user, u32 iso_app)
{
	(void)iso_user;
	(void)iso_app;
	return 0U;
}
static inline void fgp_ksh_iso_set_ss_tgid(u32 tgid) { (void)tgid; }
static inline u32 fgp_ksh_iso_mapped_count(void) { return READ_ONCE(fgp_iso_mapped_cnt); }
static inline void fgp_schedule_ksh_pkg_push(void) {}
static inline void fgp_ksh_pkg_sync_cancel(void) {}
#endif /* __KERNEL__ && MODULE */

/* Async shadow buffer resize state (runs in sleepable workqueue context) */
static bool fgp_alloc_busy = false;
static u32 fgp_alloc_buf_idx = 0U;
static u32 fgp_alloc_need_words = 0U;
static u32 fgp_alloc_need_slots = 0U;
static int fgp_alloc_last_err = 0;

static void fgp_alloc_worker(struct work_struct *work)
{
	u32 buf_idx, need_words, need_slots;
	u32 cur_words_cap, cur_slots_cap;
	struct fgp_bm_word *new_words = NULL, *old_words = NULL;
	u8 *new_modes = NULL, *old_modes = NULL;
	int err = 0;

	(void)work;

	spin_lock(&fgp_ctl_lock);
	if (!fgp_alloc_busy) {
		spin_unlock(&fgp_ctl_lock);
		return;
	}
	buf_idx = fgp_alloc_buf_idx & 1U;
	need_words = fgp_alloc_need_words;
	need_slots = fgp_alloc_need_slots;
	cur_words_cap = fgp_states[buf_idx].words_cap;
	cur_slots_cap = fgp_states[buf_idx].slots_cap;
	spin_unlock(&fgp_ctl_lock);

	if (need_words > cur_words_cap) {
		new_words = kvzalloc((size_t)need_words * sizeof(struct fgp_bm_word), GFP_KERNEL);
		if (!new_words)
			err = -ENOMEM;
	}
	if (!err && need_slots > cur_slots_cap) {
		new_modes = kvzalloc((size_t)need_slots, GFP_KERNEL);
		if (!new_modes)
			err = -ENOMEM;
	}

	if (!err && (new_words || new_modes))
		synchronize_rcu();

	spin_lock(&fgp_ctl_lock);
	if (!err && buf_idx != (fgp_active_idx & 1U)) {
		struct fgp_state *st = &fgp_states[buf_idx];
		if (new_words) {
			if (st->words_cap > 0U)
				old_words = st->words;
			st->words = new_words;
			st->words_cap = need_words;
			new_words = NULL;
		}
		if (new_modes) {
			if (st->slots_cap > 0U)
				old_modes = st->slot_mode;
			st->slot_mode = new_modes;
			st->slots_cap = need_slots;
			new_modes = NULL;
		}
		fgp_alloc_last_err = 0;
	} else {
		fgp_alloc_last_err = err ? err : -EBUSY;
	}
	fgp_alloc_busy = false;
	spin_unlock(&fgp_ctl_lock);

	kvfree(old_words);
	kvfree(old_modes);
	kvfree(new_words);
	kvfree(new_modes);
}

static DECLARE_WORK(fgp_alloc_work, fgp_alloc_worker);

static inline void fgp_state_cleanup(void)
{
	u32 i;

	cancel_work_sync(&fgp_alloc_work);
	if (fgp_states) {
		for (i = 0U; i < 2U; i++) {
			if (fgp_states[i].words_cap > 0U) {
				kvfree(fgp_states[i].words);
				fgp_states[i].words = fgp_zero_word;
				fgp_states[i].words_cap = 0U;
			}
			if (fgp_states[i].slots_cap > 0U) {
				kvfree(fgp_states[i].slot_mode);
				fgp_states[i].slot_mode = fgp_zero_mode;
				fgp_states[i].slots_cap = 0U;
			}
			fgp_states[i].num_slots = 0U;
			fgp_states[i].stride_words = 0U;
		}
		kvfree(fgp_states);
		fgp_states = NULL;
	}
	if (fgp_iso_host) {
		kvfree(fgp_iso_host);
		fgp_iso_host = NULL;
	}
	if (fgp_seen_slots) {
		kvfree(fgp_seen_slots);
		fgp_seen_slots = NULL;
	}
	if (fgp_pkg_tables) {
		kvfree(fgp_pkg_tables);
		fgp_pkg_tables = NULL;
	}
}

static inline int fgp_state_init(void)
{
	u32 i;

	fgp_states = kvzalloc(2U * sizeof(struct fgp_state), GFP_KERNEL);
	fgp_iso_host = kvzalloc(ISO_APPID_COUNT * sizeof(u16), GFP_KERNEL);
	fgp_seen_slots = kvzalloc(BITS_TO_LONGS(FGP_MAX_PROFILES + 1U) * sizeof(unsigned long), GFP_KERNEL);
	fgp_pkg_tables = kvzalloc(2U * sizeof(struct fgp_pkg_table), GFP_KERNEL);
	if (!fgp_states || !fgp_iso_host || !fgp_seen_slots || !fgp_pkg_tables) {
		fgp_state_cleanup();
		return -ENOMEM;
	}

	for (i = 0U; i < 2U; i++) {
		fgp_states[i].caller_mode = FGP_CALLER_ALL;
		fgp_states[i].flags = FGP_DEFAULT_FLAGS;
		fgp_states[i].words = fgp_zero_word;
		fgp_states[i].slot_mode = fgp_zero_mode;
		fgp_states[i].rcu_safe = true;
		fgp_pkg_tables[i].count = 0U;
		fgp_pkg_tables[i].rcu_safe = true;
	}
	fgp_active_idx = 0U;
	fgp_pkg_active_idx = 0U;
	fgp_ss_tgid = 0U;
	fgp_iso_non0_next = 0U;
	fgp_iso_mapped_cnt = 0U;
	memset(fgp_iso_non0, 0, sizeof(fgp_iso_non0));
	return 0;
}

static __always_inline u32 fgp_iso_table_get(u32 iso_user, u32 iso_app)
{
	if (likely(iso_user == 0U))
		return (u32)READ_ONCE(fgp_iso_host[iso_app - MIN_ISOLATED_PROCESS_UID]);

	u32 full_uid = iso_user * AID_USER_OFFSET + iso_app;
	u32 i;

	for (i = 0U; i < FGP_ISO_NON0_MAX; i++) {
		u64 ent = READ_ONCE(fgp_iso_non0[i]);
		if ((u32)(ent >> 16) == full_uid)
			return (u32)(ent & 0xFFFFU);
	}
	return 0U;
}

static void fgp_iso_table_set(u32 iso_user, u32 iso_app, u32 host_app)
{
	spin_lock(&fgp_ctl_lock);
	if (likely(iso_user == 0U)) {
		u32 idx = iso_app - MIN_ISOLATED_PROCESS_UID;
		u16 prev = fgp_iso_host[idx];
		WRITE_ONCE(fgp_iso_host[idx], (u16)host_app);
		if (prev == 0U && host_app != 0U)
			WRITE_ONCE(fgp_iso_mapped_cnt, fgp_iso_mapped_cnt + 1U);
		else if (prev != 0U && host_app == 0U && fgp_iso_mapped_cnt > 0U)
			WRITE_ONCE(fgp_iso_mapped_cnt, fgp_iso_mapped_cnt - 1U);
		spin_unlock(&fgp_ctl_lock);
		return;
	}

	u32 full_uid = iso_user * AID_USER_OFFSET + iso_app;
	u64 packed = host_app ? (((u64)full_uid << 16) | (u64)host_app) : 0ULL;
	u32 i, empty = FGP_ISO_NON0_MAX;

	for (i = 0U; i < FGP_ISO_NON0_MAX; i++) {
		u64 ent = fgp_iso_non0[i];
		if ((u32)(ent >> 16) == full_uid && (ent & 0xFFFFU) != 0U) {
			WRITE_ONCE(fgp_iso_non0[i], packed);
			if (host_app == 0U && fgp_iso_mapped_cnt > 0U)
				WRITE_ONCE(fgp_iso_mapped_cnt, fgp_iso_mapped_cnt - 1U);
			spin_unlock(&fgp_ctl_lock);
			return;
		}
		if (ent == 0ULL && empty == FGP_ISO_NON0_MAX)
			empty = i;
	}
	if (host_app != 0U) {
		u32 slot = (empty < FGP_ISO_NON0_MAX) ? empty : (fgp_iso_non0_next++ % FGP_ISO_NON0_MAX);
		u64 old = fgp_iso_non0[slot];
		WRITE_ONCE(fgp_iso_non0[slot], packed);
		if ((old & 0xFFFFU) == 0U)
			WRITE_ONCE(fgp_iso_mapped_cnt, fgp_iso_mapped_cnt + 1U);
	}
	spin_unlock(&fgp_ctl_lock);
}

static __always_inline u32 uid_to_appid(u32 uid)
{
	return uid % AID_USER_OFFSET;
}

static __always_inline u32 uid_to_userid(u32 uid)
{
	return uid / AID_USER_OFFSET;
}

static __always_inline bool is_valid_android_uid(kuid_t kuid)
{
	return uid_valid(kuid) && uid_to_userid(kuid.val) <= MAX_ANDROID_USER_ID;
}

static __always_inline bool is_regular_appid(u32 appid)
{
	return (u32)(appid - MIN_APP_PROCESS_UID) <= (MAX_APP_PROCESS_UID - MIN_APP_PROCESS_UID);
}

static __always_inline bool is_sandbox_appid(u32 appid)
{
	return (u32)(appid - MIN_SDK_SANDBOX_UID) <= (MAX_SDK_SANDBOX_UID - MIN_SDK_SANDBOX_UID);
}

static __always_inline bool is_isolated_appid(u32 appid)
{
	return (u32)(appid - MIN_ISOLATED_PROCESS_UID) <= (MAX_ISOLATED_PROCESS_UID - MIN_ISOLATED_PROCESS_UID);
}

static __always_inline bool fgp_is_native_getpriority(void)
{
	if (unlikely(current->flags & PF_KTHREAD))
		return false;
#ifdef CONFIG_COMPAT
	if (unlikely(is_compat_task()))
		return false;
#endif
	return syscall_get_nr(current, task_pt_regs(current)) == __NR_getpriority;
}

static __always_inline bool fgp_is_priority_syscall(void)
{
	if (unlikely(current->flags & PF_KTHREAD))
		return false;

	int nr = syscall_get_nr(current, task_pt_regs(current));
#ifdef CONFIG_COMPAT
	if (unlikely(is_compat_task())) {
		return nr == FGP_COMPAT_NR_GETPRIORITY ||
		       nr == FGP_COMPAT_NR_SETPRIORITY ||
		       nr == FGP_COMPAT_NR_IOPRIO_SET ||
		       nr == FGP_COMPAT_NR_IOPRIO_GET;
	}
#endif
	return nr == __NR_getpriority ||
	       nr == __NR_setpriority ||
	       nr == __NR_ioprio_set ||
	       nr == __NR_ioprio_get;
}

static __always_inline u32 fgp_bm_word_idx(u32 compact_idx)
{
	return compact_idx >> 6;
}

static __always_inline u64 fgp_bm_bit_mask(u32 compact_idx)
{
	return 1ULL << (compact_idx & 63U);
}

static inline u32 fgp_target_get_or_alloc(struct fgp_state *st, u32 idx)
{
	u32 c_t = (u32)st->target_map[idx];
	u32 max_targets;

	if (c_t != 0U)
		return c_t;
	max_targets = st->stride_words * FGP_WORD_BITS;
	if (st->next_target >= max_targets)
		return 0U;
	c_t = st->next_target++;
	st->target_map[idx] = (u16)c_t;
	return c_t;
}

static inline bool fgp_slot_set_hidden(struct fgp_state *st, u32 slot, u32 idx)
{
	u32 c_t = fgp_target_get_or_alloc(st, idx);
	if (c_t == 0U)
		return false;
	st->words[slot * st->stride_words + fgp_bm_word_idx(c_t)].hidden |= fgp_bm_bit_mask(c_t);
	return true;
}

static inline void fgp_slot_clear_hidden(struct fgp_state *st, u32 slot, u32 idx)
{
	u32 c_t = (u32)st->target_map[idx];
	if (c_t == 0U || st->stride_words == 0U)
		return;
	st->words[slot * st->stride_words + fgp_bm_word_idx(c_t)].hidden &= ~fgp_bm_bit_mask(c_t);
}

static inline bool fgp_slot_test_hidden(const struct fgp_state *st, u32 slot, u32 idx)
{
	u32 c_t = (u32)st->target_map[idx];
	if (c_t == 0U || st->stride_words == 0U)
		return false;
	return !!(st->words[slot * st->stride_words + fgp_bm_word_idx(c_t)].hidden & fgp_bm_bit_mask(c_t));
}

static inline void fgp_slot_zero_hidden(struct fgp_state *st, u32 slot)
{
	u32 i;
	struct fgp_bm_word *base = &st->words[slot * st->stride_words];
	for (i = 0; i < st->stride_words; i++)
		base[i].hidden = 0ULL;
}

static inline bool fgp_slot_set_allow(struct fgp_state *st, u32 slot, u32 idx)
{
	u32 c_t = fgp_target_get_or_alloc(st, idx);
	if (c_t == 0U)
		return false;
	st->words[slot * st->stride_words + fgp_bm_word_idx(c_t)].allow |= fgp_bm_bit_mask(c_t);
	return true;
}

static inline void fgp_slot_clear_allow(struct fgp_state *st, u32 slot, u32 idx)
{
	u32 c_t = (u32)st->target_map[idx];
	if (c_t == 0U || st->stride_words == 0U)
		return;
	st->words[slot * st->stride_words + fgp_bm_word_idx(c_t)].allow &= ~fgp_bm_bit_mask(c_t);
}

static inline bool fgp_slot_test_allow(const struct fgp_state *st, u32 slot, u32 idx)
{
	u32 c_t = (u32)st->target_map[idx];
	if (c_t == 0U || st->stride_words == 0U)
		return false;
	return !!(st->words[slot * st->stride_words + fgp_bm_word_idx(c_t)].allow & fgp_bm_bit_mask(c_t));
}

static inline void fgp_slot_zero_allow(struct fgp_state *st, u32 slot)
{
	u32 i;
	struct fgp_bm_word *base = &st->words[slot * st->stride_words];
	for (i = 0; i < st->stride_words; i++)
		base[i].allow = 0ULL;
}

static void fgp_rebuild_caller_eff(struct fgp_state *st)
{
	u32 i;
	u32 max_s = st->num_slots;
	u32 active_cnt = 0U;
	bool scoped = (st->caller_mode == FGP_CALLER_SCOPED);

	if (max_s > 0U)
		bitmap_zero(fgp_seen_slots, max_s + 1U);

	for (i = 0; i < APPID_COUNT; i++) {
		u16 prof = st->caller_profile[i];
		if (prof > 0U && prof <= max_s) {
			if (!test_bit(prof, fgp_seen_slots)) {
				__set_bit(prof, fgp_seen_slots);
				active_cnt++;
			}
		}

		if (test_bit(i, st->caller_exempt_appids)) {
			st->caller_eff[i] = FGP_CALLER_EFF_PASS;
		} else {
			if (prof > 0U && prof <= max_s)
				st->caller_eff[i] = prof;
			else if (scoped && !test_bit(i, st->caller_scope_appids))
				st->caller_eff[i] = FGP_CALLER_EFF_PASS;
			else
				st->caller_eff[i] = 0U;
		}
	}
	st->active_profiles = active_cnt;
}

static void fgp_reset_state_metadata(struct fgp_state *st, u32 num_slots, u32 stride_words)
{
	st->caller_mode = FGP_CALLER_ALL;
	st->flags = FGP_DEFAULT_FLAGS;
	st->active_profiles = 0U;
	st->num_slots = num_slots;
	st->stride_words = stride_words;
	st->next_target = 1U;
	memset(st->target_map, 0, sizeof(st->target_map));
	bitmap_zero(st->caller_scope_appids, APPID_COUNT);
	bitmap_zero(st->caller_exempt_appids, APPID_COUNT);
	memset(st->caller_profile, 0, sizeof(st->caller_profile));
	memset(st->caller_eff, 0, sizeof(st->caller_eff));

	if (stride_words > 0U) {
		u32 total_words = (num_slots + 1U) * stride_words;
		memset(st->words, 0, (size_t)total_words * sizeof(struct fgp_bm_word));
		memset(st->slot_mode, 0, (size_t)(num_slots + 1U));
	} else if (st->words_cap > 0U) {
		st->words[0].hidden = 0ULL;
		st->words[0].allow = 0ULL;
		st->slot_mode[0] = FGP_MODE_BLACKLIST;
	}
}

static bool fgp_schedule_resize_locked(u32 shd_idx, u32 need_slots, u32 need_words)
{
	if (fgp_alloc_busy)
		return true;
	fgp_alloc_busy = true;
	fgp_alloc_buf_idx = shd_idx;
	fgp_alloc_need_slots = need_slots;
	fgp_alloc_need_words = need_words;
	fgp_alloc_last_err = 0;
	if (!schedule_work(&fgp_alloc_work)) {
		fgp_alloc_busy = false;
		fgp_alloc_last_err = -EAGAIN;
		return false;
	}
	return true;
}

static noinline kuid_t fgp_handle_ctl(u32 cmd, struct pt_regs *uregs)
{
	u32 op = (cmd >> 16) & 0xFU;
	u32 arg = cmd & 0xFFFFU;
	u64 x3 = uregs->regs[3];
	u32 slot = (u32)x3;
	u32 res = 0U;
	bool ok = false;

	/* Lock-free root-only registration of authorized system_server tgid (+ KShunt forwarding) */
	if (op == FGP_OP_SET_CALLER_MODE && arg == FGP_SS_TGID_ARG) {
		u32 new_tgid = (u32)x3;
		WRITE_ONCE(fgp_ss_tgid, new_tgid);
		if (new_tgid > 0U)
			fgp_ksh_iso_set_ss_tgid(new_tgid);
		uregs->regs[2] = FGP_CTL_ACK_MAGIC;
		return INVALID_UID;
	}

	/* Root-only package FNV-1a-64 -> appId table staging & RCU publish */
	if (op == FGP_OP_SET_CALLER_MODE &&
	    (arg == FGP_PKG_MAP_BEGIN_ARG || arg == FGP_PKG_MAP_COMMIT_ARG ||
	     (arg >= FGP_PKG_MAP_ARG_BASE && arg < FGP_PKG_MAP_ARG_BASE + APPID_COUNT) ||
	     (arg >= FGP_PKG_MAP_DATAAPP_ARG_BASE && arg < FGP_PKG_MAP_DATAAPP_ARG_BASE + APPID_COUNT))) {
		spin_lock(&fgp_ctl_lock);
		if (fgp_pkg_tables) {
			u32 pact = fgp_pkg_active_idx & 1U;
			u32 pshd = pact ^ 1U;
			struct fgp_pkg_table *shd_tbl = &fgp_pkg_tables[pshd];
			struct fgp_pkg_table *act_tbl = &fgp_pkg_tables[pact];

			if (arg == FGP_PKG_MAP_BEGIN_ARG) {
				if (!READ_ONCE(shd_tbl->rcu_safe)) {
					res = FGP_TX_PENDING;
					ok = true;
				} else {
					shd_tbl->count = 0U;
					ok = true;
				}
			} else if (arg == FGP_PKG_MAP_COMMIT_ARG) {
				if (READ_ONCE(shd_tbl->rcu_safe)) {
					fgp_pkg_sort_table(shd_tbl);
					smp_store_release(&fgp_pkg_active_idx, pshd);
					fgp_retire_old_pkg_table(act_tbl);
					res = shd_tbl->count;
					ok = true;
				}
			} else {
				u16 pflags = FGP_PKG_F_USER_DATA;
				u32 appid;

				if (arg >= FGP_PKG_MAP_ARG_BASE) {
					appid = MIN_APP_PROCESS_UID + (arg - FGP_PKG_MAP_ARG_BASE);
				} else {
					appid = MIN_APP_PROCESS_UID + (arg - FGP_PKG_MAP_DATAAPP_ARG_BASE);
					pflags |= FGP_PKG_F_DATA_APP;
				}
				if (READ_ONCE(shd_tbl->rcu_safe) && x3 != 0ULL &&
				    shd_tbl->count < FGP_PKG_MAP_MAX) {
					shd_tbl->entries[shd_tbl->count].hash = x3;
					shd_tbl->entries[shd_tbl->count].appid = (u16)appid;
					shd_tbl->entries[shd_tbl->count].flags = pflags;
					shd_tbl->entries[shd_tbl->count].pad = 0U;
					shd_tbl->count++;
					ok = true;
				} else if (READ_ONCE(shd_tbl->rcu_safe) && shd_tbl->count >= FGP_PKG_MAP_MAX) {
					/* Gracefully ignore overflow beyond FGP_PKG_MAP_MAX without aborting sync */
					ok = true;
				}
			}
		}
		spin_unlock(&fgp_ctl_lock);
		if (ok && arg == FGP_PKG_MAP_COMMIT_ARG)
			fgp_schedule_ksh_pkg_push();
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	/* Isolated host mapping write: x3 = ((u64)iso_user << 16) | host_appid */
	if (op == FGP_OP_SET_CALLER_MODE &&
	    arg >= FGP_ISO_HOST_ARG_BASE &&
	    arg < FGP_ISO_HOST_ARG_BASE + ISO_APPID_COUNT) {
		u32 iso_app = MIN_ISOLATED_PROCESS_UID + (arg - FGP_ISO_HOST_ARG_BASE);
		u32 host_app = (u32)(x3 & 0xFFFFU);
		u32 iso_user = (u32)(x3 >> 16);

		if (iso_user <= MAX_ANDROID_USER_ID && (host_app == 0U || is_regular_appid(host_app))) {
			fgp_iso_table_set(iso_user, iso_app, host_app);
			ok = true;
		}
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	/* Lock-free isolated host query (x3 = full iso_uid) */
	if (op == FGP_OP_GET_STATUS && arg == FGP_STAT_ISO_QUERY) {
		u32 iso_uid = (u32)x3;
		u32 iso_user = uid_to_userid(iso_uid);
		u32 iso_app = iso_uid - iso_user * AID_USER_OFFSET;

		if (iso_user <= MAX_ANDROID_USER_ID && is_isolated_appid(iso_app)) {
			res = fgp_ksh_iso_query(iso_user, iso_app);
			if (!res)
				res = fgp_iso_table_get(iso_user, iso_app);
			ok = true;
		}
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	if (op != FGP_OP_TX_BEGIN && slot > FGP_MAX_PROFILES) {
		uregs->regs[2] = FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	/* Pure read-only operations: lock-free RCU read of active buffer, never touch shadow */
	if (op == FGP_OP_PING) {
		ok = (arg == 0U || arg == FGP_PROTO_VERSION);
		res = FGP_PROTO_VERSION;
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	if (op == FGP_OP_GET_STATUS) {
		rcu_read_lock();
		const struct fgp_state *act = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];

		if (arg == FGP_STAT_PACKED) {
			if (slot <= act->num_slots) {
				u32 cur_mode = (u32)act->slot_mode[slot];
				u32 pcnt = (act->active_profiles > 255U) ? 255U : act->active_profiles;

				u32 btype = READ_ONCE(fgp_backend_type);

				res = (btype & 0x3U) |
				      ((cur_mode & 0x3U) << 2) |
				      ((act->caller_mode & 0x1U) << 4) |
				      (((btype >> 2) & 0x3U) << 5) |
				      ((act->flags & FGP_FLAG_MASK) << 8) |
				      ((pcnt & 0xFFU) << 16);
				ok = true;
			}
		} else if (arg == FGP_STAT_ISO_COUNT) {
			res = fgp_ksh_iso_mapped_count();
			ok = true;
		} else if (arg == FGP_STAT_PROFILE_COUNT) {
			res = act->active_profiles;
			ok = true;
		} else if (arg == FGP_STAT_PKG_COUNT) {
			res = fgp_pkg_tables
				? READ_ONCE(fgp_pkg_tables[smp_load_acquire(&fgp_pkg_active_idx) & 1U].count)
				: 0U;
			ok = true;
		} else if (arg == FGP_STAT_CGROUP_HITS) {
			u64 hits = fgp_cgroup_get_hits();
			res = (hits > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (u32)hits;
			ok = true;
		} else if (arg == FGP_STAT_CGROUP_ACTIVE) {
			res = READ_ONCE(fgp_cgroup_vfs_active) ? 1U : 0U;
			ok = true;
		} else if (arg == FGP_STAT_DATA_HITS) {
			u64 hits = fgp_data_get_hits();
			res = (hits > 0xFFFFFFFFULL) ? 0xFFFFFFFFU : (u32)hits;
			ok = true;
		} else if (arg == FGP_STAT_DATA_ACTIVE) {
			res = (READ_ONCE(fgp_data_vfs_active) && READ_ONCE(fgp_data_dev_valid)) ? 1U : 0U;
			ok = true;
		} else if (arg >= FGP_STAT_HIDE_BASE && arg < FGP_STAT_HIDE_BASE + APPID_COUNT) {
			if (slot <= act->num_slots) {
				res = fgp_slot_test_hidden(act, slot, arg - FGP_STAT_HIDE_BASE) ? 1U : 0U;
				ok = true;
			}
		} else if (arg >= FGP_STAT_ALLOW_BASE && arg < FGP_STAT_ALLOW_BASE + APPID_COUNT) {
			if (slot <= act->num_slots) {
				res = fgp_slot_test_allow(act, slot, arg - FGP_STAT_ALLOW_BASE) ? 1U : 0U;
				ok = true;
			}
		} else if (arg >= FGP_STAT_SCOPE_BASE && arg < FGP_STAT_SCOPE_BASE + APPID_COUNT) {
			u32 idx = arg - FGP_STAT_SCOPE_BASE;
			res = (test_bit(idx, act->caller_scope_appids) || act->caller_profile[idx] != 0U) ? 1U : 0U;
			ok = true;
		}
		rcu_read_unlock();
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	/* Pure read-only TEST subop on SCOPE / EXEMPT */
	if ((op == FGP_OP_SCOPE_CTL || op == FGP_OP_EXEMPT_CTL) &&
	    (((arg >> 14) & 0x3U) == FGP_SUBOP_TEST)) {
		u32 idx = arg & 0x3FFFU;
		if (idx < APPID_COUNT) {
			rcu_read_lock();
			const struct fgp_state *act = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
			if (op == FGP_OP_SCOPE_CTL)
				res = (test_bit(idx, act->caller_scope_appids) || act->caller_profile[idx] != 0U) ? 1U : 0U;
			else
				res = test_bit(idx, act->caller_exempt_appids) ? 1U : 0U;
			rcu_read_unlock();
			ok = true;
		}
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	/* Mutating operations: serialized under spinlock (syscall context only, no IRQ disable) */
	spin_lock(&fgp_ctl_lock);

	if (fgp_alloc_busy) {
		if (op == FGP_OP_TX_BEGIN || op == FGP_OP_RESET_COMMIT) {
			res = FGP_TX_PENDING;
			ok = true;
		}
		spin_unlock(&fgp_ctl_lock);
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	u32 act_idx = fgp_active_idx & 1U;
	u32 shd_idx = act_idx ^ 1U;
	struct fgp_state *act = &fgp_states[act_idx];
	struct fgp_state *shd = &fgp_states[shd_idx];

	switch (op) {
	case FGP_OP_TX_BEGIN: {
		u32 req_slots = (u32)(x3 & 0xFFFFU);
		u32 req_words = (u32)((x3 >> 16) & 0xFFFFU);

		if (fgp_alloc_last_err) {
			fgp_alloc_last_err = 0;
			break;
		}
		if (req_slots > FGP_MAX_PROFILES || req_words > FGP_MAX_TARGET_WORDS)
			break;

		/*
		 * Wait for the RCU grace period of the retired shadow buffer before
		 * mutating its dimensions or bitmaps, preventing any concurrent reader
		 * from observing a mismatched (num_slots, stride_words) pair.
		 */
		if (!READ_ONCE(shd->rcu_safe)) {
			res = FGP_TX_PENDING;
			ok = true;
			break;
		}

		if (arg == FGP_TX_BEGIN_ZERO) {
			u32 w = req_words ? req_words : FGP_DEFAULT_TARGET_WORDS;
			u32 need_slots = req_slots + 1U;
			u32 need_words = need_slots * w;

			if (shd->slots_cap < need_slots || shd->words_cap < need_words) {
				if (fgp_schedule_resize_locked(shd_idx, need_slots, need_words)) {
					res = FGP_TX_PENDING;
					ok = true;
				}
			} else {
				fgp_reset_state_metadata(shd, req_slots, w);
				ok = true;
			}
		} else if (arg == FGP_TX_BEGIN_CLONE) {
			u32 clone_slots = (req_slots > act->num_slots) ? req_slots : act->num_slots;
			u32 base_words = act->stride_words ? act->stride_words : FGP_DEFAULT_TARGET_WORDS;
			if (act->stride_words > 0U &&
			    act->next_target >= base_words * FGP_WORD_BITS &&
			    base_words < FGP_MAX_TARGET_WORDS)
				base_words++;
			u32 clone_words = (req_words > base_words) ? req_words : base_words;
			u32 need_slots = clone_slots + 1U;
			u32 need_words = need_slots * clone_words;

			if (shd->slots_cap < need_slots || shd->words_cap < need_words) {
				if (fgp_schedule_resize_locked(shd_idx, need_slots, need_words)) {
					res = FGP_TX_PENDING;
					ok = true;
				}
			} else {
				u32 s;
				shd->caller_mode = act->caller_mode;
				shd->flags = act->flags;
				shd->active_profiles = act->active_profiles;
				shd->num_slots = clone_slots;
				shd->stride_words = clone_words;
				shd->next_target = (act->next_target > 0U) ? act->next_target : 1U;
				memcpy(shd->target_map, act->target_map, sizeof(shd->target_map));
				memcpy(shd->caller_scope_appids, act->caller_scope_appids, sizeof(shd->caller_scope_appids));
				memcpy(shd->caller_exempt_appids, act->caller_exempt_appids, sizeof(shd->caller_exempt_appids));
				memcpy(shd->caller_profile, act->caller_profile, sizeof(shd->caller_profile));
				memcpy(shd->caller_eff, act->caller_eff, sizeof(shd->caller_eff));

				memset(shd->words, 0, (size_t)need_words * sizeof(struct fgp_bm_word));
				memset(shd->slot_mode, 0, (size_t)need_slots);
				for (s = 0U; s <= act->num_slots; s++) {
					shd->slot_mode[s] = act->slot_mode[s];
					if (act->stride_words > 0U) {
						memcpy(&shd->words[s * clone_words],
						       &act->words[s * act->stride_words],
						       (size_t)act->stride_words * sizeof(struct fgp_bm_word));
					}
				}
				ok = true;
			}
		}
		break;
	}

	case FGP_OP_TX_COMMIT: {
		bool old_cg = (act->flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP)) ==
			      (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP);
		bool new_cg = (shd->flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP)) ==
			      (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP);
		bool old_dt = (act->flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA)) ==
			      (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA);
		bool new_dt = (shd->flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA)) ==
			      (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA);

		fgp_rebuild_caller_eff(shd);
		smp_store_release(&fgp_active_idx, shd_idx);
		fgp_retire_old_active(act);
		if (old_cg != new_cg || new_cg != READ_ONCE(fgp_cgroup_vfs_active) ||
		    old_dt != new_dt || new_dt != READ_ONCE(fgp_data_vfs_active))
			fgp_schedule_vfs_sync();
		ok = true;
		break;
	}

	case FGP_OP_RESET_COMMIT: {
		bool old_cg, new_cg, old_dt, new_dt;

		if (!READ_ONCE(shd->rcu_safe)) {
			res = FGP_TX_PENDING;
			ok = true;
			break;
		}
		old_cg = (act->flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP)) ==
			 (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP);
		old_dt = (act->flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA)) ==
			 (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA);
		fgp_reset_state_metadata(shd, 0U, 0U);
		new_cg = (shd->flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP)) ==
			 (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_CGROUP);
		new_dt = (shd->flags & (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA)) ==
			 (FGP_FLAG_ENABLED | FGP_FLAG_HIDE_DATA);
		smp_store_release(&fgp_active_idx, shd_idx);
		fgp_retire_old_active(act);
		if (old_cg != new_cg || new_cg != READ_ONCE(fgp_cgroup_vfs_active) ||
		    old_dt != new_dt || new_dt != READ_ONCE(fgp_data_vfs_active))
			fgp_schedule_vfs_sync();
		ok = true;
		break;
	}

	case FGP_OP_SET_MODE:
		if (slot <= shd->num_slots && arg <= FGP_MODE_ALL) {
			shd->slot_mode[slot] = (u8)arg;
			ok = true;
		}
		break;

	case FGP_OP_SET_CALLER_MODE:
		if (arg <= FGP_CALLER_SCOPED) {
			shd->caller_mode = arg;
			ok = true;
		} else if (arg == FGP_BIND_CLEAR_ALL) {
			memset(shd->caller_profile, 0, sizeof(shd->caller_profile));
			shd->active_profiles = 0U;
			ok = true;
		} else if (is_regular_appid(arg) && slot <= shd->num_slots) {
			shd->caller_profile[arg - MIN_APP_PROCESS_UID] = (u16)slot;
			ok = true;
		}
		break;

	case FGP_OP_SET_FLAGS:
		shd->flags = arg & FGP_FLAG_MASK;
		ok = true;
		break;

	case FGP_OP_HIDE_ADD:
		if (slot <= shd->num_slots && shd->stride_words > 0U && is_regular_appid(arg))
			ok = fgp_slot_set_hidden(shd, slot, arg - MIN_APP_PROCESS_UID);
		break;

	case FGP_OP_HIDE_DEL:
		if (slot <= shd->num_slots && is_regular_appid(arg)) {
			fgp_slot_clear_hidden(shd, slot, arg - MIN_APP_PROCESS_UID);
			ok = true;
		}
		break;

	case FGP_OP_HIDE_CLEAR:
		if (slot <= shd->num_slots) {
			fgp_slot_zero_hidden(shd, slot);
			ok = true;
		}
		break;

	case FGP_OP_ALLOW_ADD:
		if (slot <= shd->num_slots && shd->stride_words > 0U && is_regular_appid(arg))
			ok = fgp_slot_set_allow(shd, slot, arg - MIN_APP_PROCESS_UID);
		break;

	case FGP_OP_ALLOW_DEL:
		if (slot <= shd->num_slots && is_regular_appid(arg)) {
			fgp_slot_clear_allow(shd, slot, arg - MIN_APP_PROCESS_UID);
			ok = true;
		}
		break;

	case FGP_OP_ALLOW_CLEAR:
		if (slot <= shd->num_slots) {
			fgp_slot_zero_allow(shd, slot);
			ok = true;
		}
		break;

	case FGP_OP_SCOPE_CTL:
	case FGP_OP_EXEMPT_CTL: {
		u32 subop = (arg >> 14) & 0x3U;
		u32 idx = arg & 0x3FFFU;
		unsigned long *bm = (op == FGP_OP_SCOPE_CTL)
			? shd->caller_scope_appids
			: shd->caller_exempt_appids;

		if (subop == FGP_SUBOP_CLEAR) {
			bitmap_zero(bm, APPID_COUNT);
			ok = true;
		} else if (idx < APPID_COUNT) {
			if (subop == FGP_SUBOP_ADD) {
				__set_bit(idx, bm);
				ok = true;
			} else if (subop == FGP_SUBOP_DEL) {
				__clear_bit(idx, bm);
				ok = true;
			}
		}
		break;
	}

	default:
		break;
	}

	spin_unlock(&fgp_ctl_lock);

	uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
	return INVALID_UID;
}

/*
 * Caller-only lookup of isolated process host appId (10000..19999 or 0).
 * Never depends on target `who`, so it introduces no target timing channel.
 */
static __always_inline u32 fgp_lookup_iso_host(u32 c_uid, u32 c_app)
{
#ifdef __KERNEL__
	/*
	 * For AppZygote range (90000..98999), check live real_parent FIRST so a
	 * reused worker UID cannot be shadowed by a stale table entry. Handles
	 * both isolated AppZygote UIDs and regular-UID parents in the same user.
	 */
	if (c_app < MIN_STANDALONE_ISOLATED_UID) {
		u32 ph = 0U;
		rcu_read_lock();
		struct task_struct *parent = rcu_dereference(current->real_parent);

		if (parent) {
			u32 pval = __task_cred(parent)->uid.val;
			u32 p_uid = uid_to_userid(pval);
			u32 p_app = pval - p_uid * AID_USER_OFFSET;

			if (p_uid == c_uid) {
				if (is_regular_appid(p_app))
					ph = p_app;
				else if (is_isolated_appid(p_app)) {
					ph = fgp_ksh_iso_query(p_uid, p_app);
					if (!ph)
						ph = fgp_iso_table_get(p_uid, p_app);
				}
			}
		}
		rcu_read_unlock();
		if (ph)
			return ph;
	}
#endif
	{
		u32 kh = fgp_ksh_iso_query(c_uid, c_app);
		if (kh)
			return kh;
	}
	return fgp_iso_table_get(c_uid, c_app);
}

/*
 * Fast caller-only eligibility check (used by cgroup_hide dir_begin to skip
 * unscoped / exempt / non-app callers before iterating directory entries).
 */
static __always_inline bool fgp_caller_is_filtered(void)
{
	kuid_t cuid = current_uid();
	u32 cval = cuid.val;
	u32 c_uid = uid_to_userid(cval);
	u32 c_app = cval - c_uid * AID_USER_OFFSET;
	u32 flags, host_app, eff;
	bool active = false;

	if (!uid_valid(cuid) || c_uid > MAX_ANDROID_USER_ID || c_app < MIN_APP_PROCESS_UID)
		return false;

	rcu_read_lock();
	{
		const struct fgp_state *st = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
		flags = st->flags;
		if (!(flags & FGP_FLAG_ENABLED) ||
		    ((flags & FGP_FLAG_REQUIRE_SECCOMP) && !is_seccomp_enabled())) {
			rcu_read_unlock();
			return false;
		}
		if (is_regular_appid(c_app)) {
			host_app = c_app;
		} else if (is_sandbox_appid(c_app) && (flags & FGP_FLAG_FILTER_SANDBOX)) {
			host_app = c_app - (MIN_SDK_SANDBOX_UID - MIN_APP_PROCESS_UID);
		} else if (is_isolated_appid(c_app) && (flags & FGP_FLAG_FILTER_ISOLATED)) {
			host_app = fgp_lookup_iso_host(c_uid, c_app);
			if (!is_regular_appid(host_app)) {
				rcu_read_unlock();
				return false;
			}
		} else {
			rcu_read_unlock();
			return false;
		}
		eff = (u32)st->caller_eff[host_app - MIN_APP_PROCESS_UID];
		active = (eff != FGP_CALLER_EFF_PASS);
	}
	rcu_read_unlock();
	return active;
}

/*
 * Branchless, constant-memory-access UID policy check.
 *
 * Eliminates target-dependent early returns (e.g. 9999 vs 19998 vs 20000
 * boundary steps and hidden vs allow bitmap early-exit differentials) by:
 *   1. Always executing the same caller_eff[clamped c_idx] 1-byte lookup.
 *   2. Always loading a single interleaved {hidden, allow} pair from the same
 *      cache line in slots[slot].words[clamped t_idx].
 *   3. Combining all predicates with bitwise/CSEL operations.
 */
static __always_inline bool getpriority_should_swap(kuid_t who)
{
	rcu_read_lock();
	const struct fgp_state *st = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
	u32 flags = st->flags;

	/* Process-global / caller-invariant gates (not dependent on target who) */
	if (unlikely(!(flags & FGP_FLAG_ENABLED))) {
		rcu_read_unlock();
		return false;
	}

	if ((flags & FGP_FLAG_REQUIRE_SECCOMP) && unlikely(!is_seccomp_enabled())) {
		rcu_read_unlock();
		return false;
	}

	kuid_t cuid = current_uid();
	u32 cval = cuid.val;
	u32 wval = who.val;

	u32 c_uid = uid_to_userid(cval);
	u32 c_app = cval - c_uid * AID_USER_OFFSET;
	u32 w_uid = uid_to_userid(wval);
	u32 w_app = wval - w_uid * AID_USER_OFFSET;

	u32 c_reg = (u32)is_regular_appid(c_app);
	u32 c_sbx = (u32)is_sandbox_appid(c_app);
	u32 c_iso = (u32)is_isolated_appid(c_app);
	u32 c_sbx_en = c_sbx & (u32)!!(flags & FGP_FLAG_FILTER_SANDBOX);
	u32 c_iso_en = c_iso & (u32)!!(flags & FGP_FLAG_FILTER_ISOLATED);

	u32 iso_host = 0U;
	if (unlikely(c_iso_en))
		iso_host = fgp_lookup_iso_host(c_uid, c_app);
	u32 iso_has_host = (u32)is_regular_appid(iso_host);

	/*
	 * Fail-safe: unmapped isolated callers pass through rather than falling
	 * back to global slot 0, avoiding unscoped differentials and host-self
	 * canaries whenever the system_server bridge is absent or disabled.
	 */
	u32 c_mapped = c_reg | c_sbx_en | (c_iso_en & iso_has_host);

	/*
	 * Resolve caller's host appId:
	 *   - Regular app (10000..19999): host_app = c_app
	 *   - SDK Sandbox (20000..29999): host_app = c_app - 10000 (AOSP 1:1 offset)
	 *   - Mapped isolated (90000..99999): host_app = iso_host (10000..19999)
	 * Querying host_app in the same user is treated as self (never hidden).
	 */
	u32 host_app = c_app - ((MIN_SDK_SANDBOX_UID - MIN_APP_PROCESS_UID) & (0U - c_sbx));
	host_app = (host_app & (0U - (iso_has_host ^ 1U))) | (iso_host & (0U - iso_has_host));

	/*
	 * Map target UID to its host appId:
	 *   - Regular app (10000..19999): target_host_app = w_app
	 *   - SDK Sandbox (20000..29999, when filter_sandbox is ON): target_host_app = w_app - 10000
	 * Prevents hidden-host / live-sandbox contradictions while keeping host <-> own sandbox visible.
	 */
	u32 w_reg = (u32)is_regular_appid(w_app);
	u32 w_sbx = (u32)is_sandbox_appid(w_app) & (u32)!!(flags & FGP_FLAG_FILTER_SANDBOX);
	u32 w_mapped = w_reg | w_sbx;
	u32 target_host_app = w_app - ((MIN_SDK_SANDBOX_UID - MIN_APP_PROCESS_UID) & (0U - w_sbx));
	u32 is_self = (u32)(c_uid == w_uid) & (u32)(host_app == target_host_app);

	u32 valid = (u32)uid_valid(cuid) & (u32)uid_valid(who) &
		    (u32)(c_uid <= MAX_ANDROID_USER_ID) &
		    (u32)(w_uid <= MAX_ANDROID_USER_ID) &
		    (is_self ^ 1U) & w_mapped;
	/* Prevent compiler from short-circuiting lookups into b.hi when valid == 0 */
	asm volatile("" : "+r"(valid));

	/* Single-u16 caller lookup (arithmetic mask avoids any branch/OOB) */
	u32 c_idx = (host_app - MIN_APP_PROCESS_UID) & (0U - c_mapped);
	u32 eff = (u32)st->caller_eff[c_idx];

	u32 c_mapped_active = c_mapped & (u32)(eff != FGP_CALLER_EFF_PASS);
	u32 caller_active = c_mapped_active;

	/* Uniform slot selection: 0 = global, 1..num_slots = bound per-caller profile */
	u32 num_slots = READ_ONCE(st->num_slots);
	u32 stride = READ_ONCE(st->stride_words);
	u32 w_cap = READ_ONCE(st->words_cap);
	u32 s_cap = READ_ONCE(st->slots_cap);
	u32 slot = eff & (0U - (c_mapped_active & (u32)(eff <= num_slots)));

	/* Compact 2D target lookup: O(1) branchless + defense-in-depth bounds clamp */
	u32 t_idx = (target_host_app - MIN_APP_PROCESS_UID) & (0U - w_mapped);
	u32 c_t = (u32)st->target_map[t_idx];
	u32 w_idx = slot * stride + fgp_bm_word_idx(c_t);
	w_idx &= (0U - (u32)(w_idx < w_cap));
	const struct fgp_bm_word *w = &st->words[w_idx];
	u64 mask = fgp_bm_bit_mask(c_t);

	u32 in_hidden = (u32)!!(w->hidden & mask);
	u32 in_allow  = (u32)!!(w->allow & mask);
	u32 m_idx = slot & (0U - (u32)(slot < s_cap));
	u32 mode = (u32)st->slot_mode[m_idx];

	rcu_read_unlock();

	u32 cross_hide = (u32)!!(flags & FGP_FLAG_HIDE_CROSS_USER) &
			 (u32)(c_uid != w_uid) &
			 (u32)(host_app != target_host_app);

	u32 hide_by_mode = (u32)(mode == FGP_MODE_ALL) |
			   ((u32)(mode == FGP_MODE_ALLOWLIST) & (in_allow ^ 1U));
	u32 allow_prot   = (u32)(mode != FGP_MODE_ALL) & in_allow;
	u32 should_hide  = in_hidden | ((allow_prot ^ 1U) & (cross_hide | hide_by_mode));

	return (valid & caller_active & should_hide) != 0U;
}

/*
 * Fast per-package hidden count for /data parent directory stat alignment.
 * Counts pkg_map entries matching `req_pkg_flag` (NOT deduplicated by appId)
 * so two packages sharing a sharedUserId each contribute 1 directory entry.
 */
static inline u32 fgp_data_count_hidden_pkgs(u16 req_pkg_flag, u32 dir_user_id)
{
	u32 hidden = 0U;
	kuid_t cuid;
	u32 cval, c_uid, c_app;
	u32 host_app = 0U;

	if (unlikely(!fgp_states || !fgp_pkg_tables))
		return 0U;

	cuid = current_uid();
	cval = cuid.val;
	if (!uid_valid(cuid))
		return 0U;
	c_uid = uid_to_userid(cval);
	if (c_uid > MAX_ANDROID_USER_ID)
		return 0U;
	/* Shared global dirs (e.g. /data/app) never apply hide_cross_user */
	if (dir_user_id == FGP_DIR_USER_SHARED || req_pkg_flag == FGP_PKG_F_DATA_APP)
		dir_user_id = c_uid;
	if (dir_user_id > MAX_ANDROID_USER_ID)
		return 0U;
	c_app = cval - c_uid * AID_USER_OFFSET;

	rcu_read_lock();
	{
		const struct fgp_state *st = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
		const struct fgp_pkg_table *tbl = &fgp_pkg_tables[smp_load_acquire(&fgp_pkg_active_idx) & 1U];
		u32 flags = READ_ONCE(st->flags);
		u32 eff, num_slots, stride, w_cap, s_cap, slot, mode;
		u32 cnt, i;
		bool hide_cross;

		if (!(flags & FGP_FLAG_ENABLED) || !(flags & FGP_FLAG_HIDE_DATA)) {
			rcu_read_unlock();
			return 0U;
		}
		if ((flags & FGP_FLAG_REQUIRE_SECCOMP) && !is_seccomp_enabled()) {
			rcu_read_unlock();
			return 0U;
		}

		if (is_regular_appid(c_app)) {
			host_app = c_app;
		} else if (is_sandbox_appid(c_app) && (flags & FGP_FLAG_FILTER_SANDBOX)) {
			host_app = c_app - (MIN_SDK_SANDBOX_UID - MIN_APP_PROCESS_UID);
		} else if (is_isolated_appid(c_app) && (flags & FGP_FLAG_FILTER_ISOLATED)) {
			host_app = fgp_lookup_iso_host(c_uid, c_app);
			if (!is_regular_appid(host_app)) {
				rcu_read_unlock();
				return 0U;
			}
		} else {
			rcu_read_unlock();
			return 0U;
		}

		eff = (u32)st->caller_eff[host_app - MIN_APP_PROCESS_UID];
		if (eff == FGP_CALLER_EFF_PASS) {
			rcu_read_unlock();
			return 0U;
		}

		num_slots = READ_ONCE(st->num_slots);
		stride = READ_ONCE(st->stride_words);
		w_cap = READ_ONCE(st->words_cap);
		s_cap = READ_ONCE(st->slots_cap);
		slot = (eff <= num_slots) ? eff : 0U;
		mode = (slot < s_cap) ? (u32)st->slot_mode[slot] : FGP_MODE_BLACKLIST;
		hide_cross = !!(flags & FGP_FLAG_HIDE_CROSS_USER) && (c_uid != dir_user_id);

		cnt = READ_ONCE(tbl->count);
		if (cnt > FGP_PKG_MAP_MAX)
			cnt = FGP_PKG_MAP_MAX;

		for (i = 0U; i < cnt; i++) {
			u32 t_app;
			u32 c_t, w_idx;
			u64 mask;
			u32 in_hidden = 0U, in_allow = 0U;
			u32 cross_hide, hide_by_mode, allow_prot;

			if ((tbl->entries[i].flags & req_pkg_flag) == 0U)
				continue;
			t_app = (u32)tbl->entries[i].appid;
			if (!is_regular_appid(t_app))
				continue;
			if (c_uid == dir_user_id && t_app == host_app)
				continue;

			c_t = (u32)st->target_map[t_app - MIN_APP_PROCESS_UID];
			w_idx = slot * stride + fgp_bm_word_idx(c_t);
			if (w_idx < w_cap) {
				const struct fgp_bm_word *w = &st->words[w_idx];
				mask = fgp_bm_bit_mask(c_t);
				in_hidden = (u32)!!(w->hidden & mask);
				in_allow = (u32)!!(w->allow & mask);
			}

			cross_hide = (u32)(hide_cross && t_app != host_app);
			hide_by_mode = (u32)(mode == FGP_MODE_ALL) |
				       ((u32)(mode == FGP_MODE_ALLOWLIST) & (in_allow ^ 1U));
			allow_prot = (u32)(mode != FGP_MODE_ALL) & in_allow;
			if ((in_hidden | ((allow_prot ^ 1U) & (cross_hide | hide_by_mode))) != 0U)
				hidden++;
		}
	}
	rcu_read_unlock();
	return hidden;
}

static __always_inline bool fgp_is_system_server_iso_ctl(u32 raw_cmd)
{
	u32 ss_tgid = READ_ONCE(fgp_ss_tgid);
	u32 op, arg;

	if (likely(ss_tgid == 0U || (u32)task_tgid_nr(current) != ss_tgid))
		return false;
	op = (raw_cmd >> 16) & 0xFU;
	arg = raw_cmd & 0xFFFFU;
	return (op == FGP_OP_SET_CALLER_MODE &&
		arg >= FGP_ISO_HOST_ARG_BASE &&
		arg < FGP_ISO_HOST_ARG_BASE + ISO_APPID_COUNT) ||
	       (op == FGP_OP_GET_STATUS && arg == FGP_STAT_ISO_COUNT);
}

static __always_inline kuid_t fgp_filter_uid(kuid_t uid)
{
	kuid_t cuid = current_uid();

	if (unlikely(uid_eq(cuid, GLOBAL_ROOT_UID))) {
		if (unlikely((uid.val & FGP_CTL_MAGIC_MASK) == FGP_CTL_MAGIC &&
			     fgp_is_native_getpriority())) {
			struct pt_regs *uregs = task_pt_regs(current);
			if (likely(uregs->regs[2] == FGP_CTL_IN_MAGIC))
				return fgp_handle_ctl(uid.val, uregs);
		}
		return uid;
	}

	if (unlikely(cuid.val == 1000U)) {
		if (unlikely((uid.val & FGP_CTL_MAGIC_MASK) == FGP_CTL_MAGIC &&
			     fgp_is_system_server_iso_ctl(uid.val) &&
			     fgp_is_native_getpriority())) {
			struct pt_regs *uregs = task_pt_regs(current);
			if (likely(uregs->regs[2] == FGP_CTL_IN_MAGIC))
				return fgp_handle_ctl(uid.val, uregs);
		}
	}

	u32 swap = (u32)getpriority_should_swap(uid);
	asm volatile("" : "+r"(swap));
	uid.val |= (0U - swap);
	return uid;
}
