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
 *     via fgp_iso_host[] (fed by optional system_server bridge) plus AppZygote
 *     parent inheritance, gated behind FGP_FLAG_FILTER_ISOLATED (default OFF).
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

#define FGP_MAX_PROFILES         32U
#define FGP_CALLER_EFF_PASS      0xFFU
#define FGP_BM_WORDS             BITS_TO_LONGS(APPID_COUNT)

/* Hook backend identifier */
#define FGP_BACKEND_NONE         0U
#define FGP_BACKEND_RAW          1U
#define FGP_BACKEND_KPROBE       2U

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
#define FGP_FLAG_MASK            0x1FU

/*
 * Safe stealth defaults: filter-sandbox is ON (deterministic host = c_app - 10000
 * with host-self exemption); filter-isolated and hide-cross-user remain opt-in.
 */
#define FGP_DEFAULT_FLAGS (FGP_FLAG_ENABLED | FGP_FLAG_FILTER_SANDBOX | FGP_FLAG_REQUIRE_SECCOMP)

/*
 * Stealth root-only in-band control protocol via native ARM64 sys_getpriority:
 *   x0 = PRIO_USER (2)
 *   x1 = FGP_CTL_MAGIC (0xF6900000) | (op << 16) | arg
 *   x2 (in)  = FGP_CTL_IN_MAGIC (0x5A5A0000)
 *   x2 (out) = FGP_CTL_ACK_MAGIC | result32 (on success), or FGP_CTL_NACK_MAGIC
 *   x3 (in)  = explicit profile slot (0 = global, 1..32 = per-caller profile)
 */
#define FGP_CTL_MAGIC            0xF6900000U
#define FGP_CTL_MAGIC_MASK       0xFFF00000U
#define FGP_CTL_IN_MAGIC         0x000000005A5A0000ULL
#define FGP_CTL_ACK_MAGIC        0xA5A5000000000000ULL
#define FGP_CTL_NACK_MAGIC       0xDEAD000000000000ULL
#define FGP_CTL_RES_MASK         0xFFFFFFFF00000000ULL
#define FGP_PROTO_VERSION        3U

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
#define FGP_BIND_CLEAR_ALL       0xFFFFU
/*
 * Isolated host attribution via FGP_OP_SET_CALLER_MODE (outside TX):
 *   arg = FGP_ISO_HOST_ARG_BASE + (iso_appid - 90000)  [0x8000..0xA70F]
 *   x3  = ((u64)iso_user_id << 16) | host_appid (10000..19999 or 0 to clear)
 */
#define FGP_ISO_HOST_ARG_BASE    0x8000U
#define FGP_ISO_NON0_MAX         128U

/* FGP_OP_GET_STATUS queries (pure read-only on active state + explicit x3 slot) */
#define FGP_STAT_PACKED          0x0000U /* Packed status word in low 32 bits of x2 */
#define FGP_STAT_ISO_COUNT       0x0001U /* Count of mapped isolated entries */
#define FGP_STAT_ISO_QUERY       0x0002U /* Query host_appid for x3=full iso_uid */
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
 * Interleave hidden & allow words for each 64-appId block and place words[]
 * at offset 0 of a 64-byte-aligned fgp_profile so every 16-byte {hidden, allow}
 * pair is strictly contained within a single 64-byte cache line.
 */
struct fgp_bm_word {
	unsigned long hidden;
	unsigned long allow;
} __aligned(16);

struct fgp_profile {
	struct fgp_bm_word words[FGP_BM_WORDS];
	u8 mode;
} __aligned(64);

struct fgp_state {
	u32 caller_mode;
	u32 flags;
	u32 profile_active_mask;
	u32 pad;
	/* slot 0 = global policy, slots 1..FGP_MAX_PROFILES = per-caller profiles */
	struct fgp_profile slots[FGP_MAX_PROFILES + 1U];
	DECLARE_BITMAP(caller_scope_appids, APPID_COUNT);
	DECLARE_BITMAP(caller_exempt_appids, APPID_COUNT);
	u8 caller_profile[APPID_COUNT];
	/*
	 * Precomputed single-byte effective caller table rebuilt on TX_COMMIT:
	 *   FGP_CALLER_EFF_PASS (0xFF) = exempt or out-of-scope (pass-through)
	 *   0                          = filtered via global slot 0
	 *   1..FGP_MAX_PROFILES        = filtered via bound per-caller profile slot
	 * Reduces caller policy lookup from 3 scattered tables to 1 single byte load.
	 */
	u8 caller_eff[APPID_COUNT];
};

static u32 fgp_backend_type = FGP_BACKEND_NONE;

/*
 * Double-buffered configuration state.
 * Starts in safe pass-through (BLACKLIST with empty hidden set, caller_eff[]=0)
 * so there is never a boot-time hide-all window before service.sh commits.
 */
static struct fgp_state fgp_states[2] = {
	[0] = {
		.caller_mode = FGP_CALLER_ALL,
		.flags = FGP_DEFAULT_FLAGS,
	},
};
static u32 fgp_active_idx = 0U;
static DEFINE_SPINLOCK(fgp_ctl_lock);

/*
 * Lock-free runtime mapping from isolated caller -> host appId (10000..19999
 * or 0 = unmapped). Kept outside fgp_states[2] so WebUI/HMA config reloads
 * never wipe live isolated process ownership.
 *   - User 0: O(1) table indexed by (iso_appid - 90000) [20 KB].
 *   - Non-zero users (work profile / dual apps): 32-entry atomic 64-bit table
 *     packing ((u64)iso_uid << 16) | host_app so multi-user UIDs never collide.
 */
static u16 fgp_iso_host[ISO_APPID_COUNT];
static u64 fgp_iso_non0[FGP_ISO_NON0_MAX];
static u32 fgp_iso_non0_next = 0U;
static u32 fgp_iso_mapped_cnt = 0U;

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

static u32 fgp_popcount32(u32 v)
{
	u32 c = 0;
	while (v) {
		v &= v - 1U;
		c++;
	}
	return c;
}

static __always_inline u32 fgp_bm_word_idx(u32 idx)
{
	return idx / BITS_PER_LONG;
}

static __always_inline unsigned long fgp_bm_bit_mask(u32 idx)
{
	return 1UL << (idx % BITS_PER_LONG);
}

static inline void fgp_slot_set_hidden(struct fgp_profile *p, u32 idx)
{
	p->words[fgp_bm_word_idx(idx)].hidden |= fgp_bm_bit_mask(idx);
}

static inline void fgp_slot_clear_hidden(struct fgp_profile *p, u32 idx)
{
	p->words[fgp_bm_word_idx(idx)].hidden &= ~fgp_bm_bit_mask(idx);
}

static inline bool fgp_slot_test_hidden(const struct fgp_profile *p, u32 idx)
{
	return !!(p->words[fgp_bm_word_idx(idx)].hidden & fgp_bm_bit_mask(idx));
}

static inline void fgp_slot_zero_hidden(struct fgp_profile *p)
{
	u32 i;
	for (i = 0; i < FGP_BM_WORDS; i++)
		p->words[i].hidden = 0UL;
}

static inline void fgp_slot_set_allow(struct fgp_profile *p, u32 idx)
{
	p->words[fgp_bm_word_idx(idx)].allow |= fgp_bm_bit_mask(idx);
}

static inline void fgp_slot_clear_allow(struct fgp_profile *p, u32 idx)
{
	p->words[fgp_bm_word_idx(idx)].allow &= ~fgp_bm_bit_mask(idx);
}

static inline bool fgp_slot_test_allow(const struct fgp_profile *p, u32 idx)
{
	return !!(p->words[fgp_bm_word_idx(idx)].allow & fgp_bm_bit_mask(idx));
}

static inline void fgp_slot_zero_allow(struct fgp_profile *p)
{
	u32 i;
	for (i = 0; i < FGP_BM_WORDS; i++)
		p->words[i].allow = 0UL;
}

static void fgp_rebuild_caller_eff(struct fgp_state *st)
{
	u32 i;
	u32 active_mask = 0U;
	bool scoped = (st->caller_mode == FGP_CALLER_SCOPED);

	for (i = 0; i < APPID_COUNT; i++) {
		u8 prof = st->caller_profile[i];
		if (prof > 0U && prof <= FGP_MAX_PROFILES)
			active_mask |= (1U << (prof - 1U));

		if (test_bit(i, st->caller_exempt_appids)) {
			st->caller_eff[i] = FGP_CALLER_EFF_PASS;
		} else {
			if (prof > 0U && prof <= FGP_MAX_PROFILES)
				st->caller_eff[i] = prof;
			else if (scoped && !test_bit(i, st->caller_scope_appids))
				st->caller_eff[i] = FGP_CALLER_EFF_PASS;
			else
				st->caller_eff[i] = 0U;
		}
	}
	st->profile_active_mask = active_mask;
}

static void fgp_init_state_defaults(struct fgp_state *st)
{
	memset(st, 0, sizeof(*st));
	st->slots[0].mode = FGP_MODE_BLACKLIST;
	st->caller_mode = FGP_CALLER_ALL;
	st->flags = FGP_DEFAULT_FLAGS;
}

static noinline kuid_t fgp_handle_ctl(u32 cmd, struct pt_regs *uregs)
{
	u32 op = (cmd >> 16) & 0xFU;
	u32 arg = cmd & 0xFFFFU;
	u32 slot = (u32)uregs->regs[3];
	u32 res = 0U;
	bool ok = false;

	/* Isolated host mapping write: x3 = ((u64)iso_user << 16) | host_appid */
	if (op == FGP_OP_SET_CALLER_MODE &&
	    arg >= FGP_ISO_HOST_ARG_BASE &&
	    arg < FGP_ISO_HOST_ARG_BASE + ISO_APPID_COUNT) {
		u32 iso_app = MIN_ISOLATED_PROCESS_UID + (arg - FGP_ISO_HOST_ARG_BASE);
		u64 x3 = uregs->regs[3];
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
		u32 iso_uid = (u32)uregs->regs[3];
		u32 iso_user = uid_to_userid(iso_uid);
		u32 iso_app = iso_uid - iso_user * AID_USER_OFFSET;

		if (iso_user <= MAX_ANDROID_USER_ID && is_isolated_appid(iso_app)) {
			res = fgp_iso_table_get(iso_user, iso_app);
			ok = true;
		}
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	if (slot > FGP_MAX_PROFILES) {
		uregs->regs[2] = FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	/* Pure read-only operations: lock-free read of active buffer, never touch shadow */
	if (op == FGP_OP_PING) {
		ok = (arg == 0U || arg == FGP_PROTO_VERSION);
		res = FGP_PROTO_VERSION;
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	if (op == FGP_OP_GET_STATUS) {
		const struct fgp_state *act = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];

		if (arg == FGP_STAT_PACKED) {
			u32 cur_mode = (u32)act->slots[slot].mode;
			u32 pcnt = fgp_popcount32(act->profile_active_mask);

			res = (READ_ONCE(fgp_backend_type) & 0x3U) |
			      ((cur_mode & 0x3U) << 2) |
			      ((act->caller_mode & 0x1U) << 4) |
			      ((act->flags & FGP_FLAG_MASK) << 8) |
			      ((pcnt & 0x3FU) << 16);
			ok = true;
		} else if (arg == FGP_STAT_ISO_COUNT) {
			res = READ_ONCE(fgp_iso_mapped_cnt);
			ok = true;
		} else if (arg >= FGP_STAT_HIDE_BASE && arg < FGP_STAT_HIDE_BASE + APPID_COUNT) {
			res = fgp_slot_test_hidden(&act->slots[slot], arg - FGP_STAT_HIDE_BASE) ? 1U : 0U;
			ok = true;
		} else if (arg >= FGP_STAT_ALLOW_BASE && arg < FGP_STAT_ALLOW_BASE + APPID_COUNT) {
			res = fgp_slot_test_allow(&act->slots[slot], arg - FGP_STAT_ALLOW_BASE) ? 1U : 0U;
			ok = true;
		} else if (arg >= FGP_STAT_SCOPE_BASE && arg < FGP_STAT_SCOPE_BASE + APPID_COUNT) {
			u32 idx = arg - FGP_STAT_SCOPE_BASE;
			res = (test_bit(idx, act->caller_scope_appids) || act->caller_profile[idx] != 0U) ? 1U : 0U;
			ok = true;
		}
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	/* Pure read-only TEST subop on SCOPE / EXEMPT */
	if ((op == FGP_OP_SCOPE_CTL || op == FGP_OP_EXEMPT_CTL) &&
	    (((arg >> 14) & 0x3U) == FGP_SUBOP_TEST)) {
		u32 idx = arg & 0x3FFFU;
		if (idx < APPID_COUNT) {
			const struct fgp_state *act = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
			if (op == FGP_OP_SCOPE_CTL)
				res = (test_bit(idx, act->caller_scope_appids) || act->caller_profile[idx] != 0U) ? 1U : 0U;
			else
				res = test_bit(idx, act->caller_exempt_appids) ? 1U : 0U;
			ok = true;
		}
		uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
		return INVALID_UID;
	}

	/* Mutating operations: serialized under spinlock (syscall context only, no IRQ disable) */
	spin_lock(&fgp_ctl_lock);

	u32 act_idx = fgp_active_idx & 1U;
	u32 shd_idx = act_idx ^ 1U;
	struct fgp_state *shd = &fgp_states[shd_idx];

	switch (op) {
	case FGP_OP_TX_BEGIN:
		if (arg == FGP_TX_BEGIN_ZERO) {
			fgp_init_state_defaults(shd);
			ok = true;
		} else if (arg == FGP_TX_BEGIN_CLONE) {
			memcpy(shd, &fgp_states[act_idx], sizeof(*shd));
			ok = true;
		}
		break;

	case FGP_OP_TX_COMMIT:
		fgp_rebuild_caller_eff(shd);
		smp_store_release(&fgp_active_idx, shd_idx);
		ok = true;
		break;

	case FGP_OP_RESET_COMMIT:
		fgp_init_state_defaults(shd);
		smp_store_release(&fgp_active_idx, shd_idx);
		ok = true;
		break;

	case FGP_OP_SET_MODE:
		if (arg <= FGP_MODE_ALL) {
			shd->slots[slot].mode = (u8)arg;
			ok = true;
		}
		break;

	case FGP_OP_SET_CALLER_MODE:
		if (arg <= FGP_CALLER_SCOPED) {
			shd->caller_mode = arg;
			ok = true;
		} else if (arg == FGP_BIND_CLEAR_ALL) {
			memset(shd->caller_profile, 0, sizeof(shd->caller_profile));
			shd->profile_active_mask = 0U;
			ok = true;
		} else if (is_regular_appid(arg)) {
			shd->caller_profile[arg - MIN_APP_PROCESS_UID] = (u8)slot;
			if (slot > 0U)
				shd->profile_active_mask |= (1U << (slot - 1U));
			ok = true;
		}
		break;

	case FGP_OP_SET_FLAGS:
		shd->flags = arg & FGP_FLAG_MASK;
		ok = true;
		break;

	case FGP_OP_HIDE_ADD:
		if (is_regular_appid(arg)) {
			fgp_slot_set_hidden(&shd->slots[slot], arg - MIN_APP_PROCESS_UID);
			ok = true;
		}
		break;

	case FGP_OP_HIDE_DEL:
		if (is_regular_appid(arg)) {
			fgp_slot_clear_hidden(&shd->slots[slot], arg - MIN_APP_PROCESS_UID);
			ok = true;
		}
		break;

	case FGP_OP_HIDE_CLEAR:
		fgp_slot_zero_hidden(&shd->slots[slot]);
		ok = true;
		break;

	case FGP_OP_ALLOW_ADD:
		if (is_regular_appid(arg)) {
			fgp_slot_set_allow(&shd->slots[slot], arg - MIN_APP_PROCESS_UID);
			ok = true;
		}
		break;

	case FGP_OP_ALLOW_DEL:
		if (is_regular_appid(arg)) {
			fgp_slot_clear_allow(&shd->slots[slot], arg - MIN_APP_PROCESS_UID);
			ok = true;
		}
		break;

	case FGP_OP_ALLOW_CLEAR:
		fgp_slot_zero_allow(&shd->slots[slot]);
		ok = true;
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
				else if (is_isolated_appid(p_app))
					ph = fgp_iso_table_get(p_uid, p_app);
			}
		}
		rcu_read_unlock();
		if (ph)
			return ph;
	}
#endif
	return fgp_iso_table_get(c_uid, c_app);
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
	const struct fgp_state *st = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
	u32 flags = st->flags;

	/* Process-global / caller-invariant gates (not dependent on target who) */
	if (unlikely(!(flags & FGP_FLAG_ENABLED)))
		return false;

	if ((flags & FGP_FLAG_REQUIRE_SECCOMP) && unlikely(!is_seccomp_enabled()))
		return false;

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
	u32 is_self = (u32)(c_uid == w_uid) & (u32)(host_app == w_app);

	u32 w_reg = (u32)is_regular_appid(w_app);
	u32 valid = (u32)uid_valid(cuid) & (u32)uid_valid(who) &
		    (u32)(c_uid <= MAX_ANDROID_USER_ID) &
		    (u32)(w_uid <= MAX_ANDROID_USER_ID) &
		    (is_self ^ 1U) & w_reg;
	/* Prevent compiler from short-circuiting lookups into b.hi when valid == 0 */
	asm volatile("" : "+r"(valid));

	/* Single-byte caller lookup (arithmetic mask avoids any branch/OOB) */
	u32 c_idx = (host_app - MIN_APP_PROCESS_UID) & (0U - c_mapped);
	u8 eff = st->caller_eff[c_idx];

	u32 c_mapped_active = c_mapped & (u32)(eff != FGP_CALLER_EFF_PASS);
	u32 caller_active = c_mapped_active;

	/* Uniform slot selection: 0 = global, 1..32 = bound per-caller profile */
	u32 slot = (u32)eff & (0U - (c_mapped_active & (u32)(eff <= FGP_MAX_PROFILES)));
	const struct fgp_profile *p = &st->slots[slot];

	/* Single cache-line target lookup for both hidden and allow bits */
	u32 t_idx = (w_app - MIN_APP_PROCESS_UID) & (0U - w_reg);
	const struct fgp_bm_word *w = &p->words[fgp_bm_word_idx(t_idx)];
	unsigned long mask = fgp_bm_bit_mask(t_idx);

	u32 in_hidden = (u32)!!(w->hidden & mask);
	u32 in_allow  = (u32)!!(w->allow & mask);
	u32 mode = (u32)p->mode;

	u32 cross_hide = (u32)!!(flags & FGP_FLAG_HIDE_CROSS_USER) &
			 (u32)(c_uid != w_uid) &
			 (u32)(host_app != w_app);

	u32 hide_by_mode = (u32)(mode == FGP_MODE_ALL) |
			   ((u32)(mode == FGP_MODE_ALLOWLIST) & (in_allow ^ 1U));
	u32 allow_prot   = (u32)(mode != FGP_MODE_ALL) & in_allow;
	u32 should_hide  = in_hidden | ((allow_prot ^ 1U) & (cross_hide | hide_by_mode));

	return (valid & caller_active & should_hide) != 0U;
}

static __always_inline kuid_t fgp_filter_uid(kuid_t uid)
{
	if (unlikely(uid_eq(current_uid(), GLOBAL_ROOT_UID))) {
		if (unlikely((uid.val & FGP_CTL_MAGIC_MASK) == FGP_CTL_MAGIC &&
			     fgp_is_native_getpriority())) {
			struct pt_regs *uregs = task_pt_regs(current);
			if (likely(uregs->regs[2] == FGP_CTL_IN_MAGIC))
				return fgp_handle_ctl(uid.val, uregs);
		}
		return uid;
	}

	u32 swap = (u32)getpriority_should_swap(uid);
	asm volatile("" : "+r"(swap));
	uid.val |= (0U - swap);
	return uid;
}
