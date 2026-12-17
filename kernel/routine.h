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
 *   - Filter-isolated, filter-sandbox, and hide-cross-user default OFF to avoid
 *     isolated->host and cross-user self-twin canary detections out of the box.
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

#define MIN_ISOLATED_PROCESS_UID 90000U
#define MAX_ISOLATED_PROCESS_UID 99999U

#define AID_USER_OFFSET          100000U
#define MAX_ANDROID_USER_ID      2000U

#define FGP_MAX_PROFILES         32U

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
 * Safe stealth defaults: isolated/sandbox/cross-user filtering are opt-in so
 * isolated->host and cross-user canaries are never tripped unexpectedly.
 */
#define FGP_DEFAULT_FLAGS (FGP_FLAG_ENABLED | FGP_FLAG_REQUIRE_SECCOMP)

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

/* FGP_OP_GET_STATUS queries (pure read-only on active state + explicit x3 slot) */
#define FGP_STAT_PACKED          0x0000U /* Packed status word in low 32 bits of x2 */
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

struct fgp_profile {
	u8 mode;
	u8 pad[3];
	DECLARE_BITMAP(hidden, APPID_COUNT);
	DECLARE_BITMAP(allow, APPID_COUNT);
};

struct fgp_state {
	u32 mode;
	u32 caller_mode;
	u32 flags;
	u32 profile_active_mask;
	DECLARE_BITMAP(hidden_appids, APPID_COUNT);
	DECLARE_BITMAP(allow_appids, APPID_COUNT);
	DECLARE_BITMAP(caller_scope_appids, APPID_COUNT);
	DECLARE_BITMAP(caller_exempt_appids, APPID_COUNT);
	struct fgp_profile profiles[FGP_MAX_PROFILES];
	u8 caller_profile[APPID_COUNT];
};

static u32 fgp_backend_type = FGP_BACKEND_NONE;

/*
 * Double-buffered configuration state.
 * Starts in safe pass-through (BLACKLIST with empty hidden set) so there is
 * never a boot-time hide-all window before service.sh atomically commits.
 */
static struct fgp_state fgp_states[2] = {
	[0] = {
		.mode = FGP_MODE_BLACKLIST,
		.caller_mode = FGP_CALLER_ALL,
		.flags = FGP_DEFAULT_FLAGS,
	},
};
static u32 fgp_active_idx = 0U;
static DEFINE_SPINLOCK(fgp_ctl_lock);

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
	return appid >= MIN_APP_PROCESS_UID && appid <= MAX_APP_PROCESS_UID;
}

static __always_inline bool is_sandbox_appid(u32 appid)
{
	return appid >= MIN_SDK_SANDBOX_UID && appid <= MAX_SDK_SANDBOX_UID;
}

static __always_inline bool is_isolated_appid(u32 appid)
{
	return appid >= MIN_ISOLATED_PROCESS_UID && appid <= MAX_ISOLATED_PROCESS_UID;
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

static void fgp_init_state_defaults(struct fgp_state *st)
{
	memset(st, 0, sizeof(*st));
	st->mode = FGP_MODE_BLACKLIST;
	st->caller_mode = FGP_CALLER_ALL;
	st->flags = FGP_DEFAULT_FLAGS;
}

static unsigned long *fgp_state_hidden(struct fgp_state *st, u32 slot)
{
	if (slot > 0U && slot <= FGP_MAX_PROFILES)
		return st->profiles[slot - 1U].hidden;
	return st->hidden_appids;
}

static unsigned long *fgp_state_allow(struct fgp_state *st, u32 slot)
{
	if (slot > 0U && slot <= FGP_MAX_PROFILES)
		return st->profiles[slot - 1U].allow;
	return st->allow_appids;
}

static noinline kuid_t fgp_handle_ctl(u32 cmd, struct pt_regs *uregs)
{
	u32 op = (cmd >> 16) & 0xFU;
	u32 arg = cmd & 0xFFFFU;
	u32 slot = (u32)uregs->regs[3];
	u32 res = 0U;
	bool ok = false;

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
			u32 cur_mode = (slot > 0U) ? (u32)act->profiles[slot - 1U].mode : act->mode;
			u32 pcnt = fgp_popcount32(act->profile_active_mask);

			res = (READ_ONCE(fgp_backend_type) & 0x3U) |
			      ((cur_mode & 0x3U) << 2) |
			      ((act->caller_mode & 0x1U) << 4) |
			      ((act->flags & FGP_FLAG_MASK) << 8) |
			      ((pcnt & 0x3FU) << 16);
			ok = true;
		} else if (arg >= FGP_STAT_HIDE_BASE && arg < FGP_STAT_HIDE_BASE + APPID_COUNT) {
			const unsigned long *bm = (slot > 0U)
				? act->profiles[slot - 1U].hidden
				: act->hidden_appids;
			res = test_bit(arg - FGP_STAT_HIDE_BASE, bm) ? 1U : 0U;
			ok = true;
		} else if (arg >= FGP_STAT_ALLOW_BASE && arg < FGP_STAT_ALLOW_BASE + APPID_COUNT) {
			const unsigned long *bm = (slot > 0U)
				? act->profiles[slot - 1U].allow
				: act->allow_appids;
			res = test_bit(arg - FGP_STAT_ALLOW_BASE, bm) ? 1U : 0U;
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

	/* Mutating operations: serialized under spinlock, operate ONLY on shadow buffer */
	unsigned long irqflags;
	spin_lock_irqsave(&fgp_ctl_lock, irqflags);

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
			if (slot > 0U)
				shd->profiles[slot - 1U].mode = (u8)arg;
			else
				shd->mode = arg;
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
			__set_bit(arg - MIN_APP_PROCESS_UID, fgp_state_hidden(shd, slot));
			ok = true;
		}
		break;

	case FGP_OP_HIDE_DEL:
		if (is_regular_appid(arg)) {
			__clear_bit(arg - MIN_APP_PROCESS_UID, fgp_state_hidden(shd, slot));
			ok = true;
		}
		break;

	case FGP_OP_HIDE_CLEAR:
		bitmap_zero(fgp_state_hidden(shd, slot), APPID_COUNT);
		ok = true;
		break;

	case FGP_OP_ALLOW_ADD:
		if (is_regular_appid(arg)) {
			__set_bit(arg - MIN_APP_PROCESS_UID, fgp_state_allow(shd, slot));
			ok = true;
		}
		break;

	case FGP_OP_ALLOW_DEL:
		if (is_regular_appid(arg)) {
			__clear_bit(arg - MIN_APP_PROCESS_UID, fgp_state_allow(shd, slot));
			ok = true;
		}
		break;

	case FGP_OP_ALLOW_CLEAR:
		bitmap_zero(fgp_state_allow(shd, slot), APPID_COUNT);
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

	spin_unlock_irqrestore(&fgp_ctl_lock, irqflags);

	uregs->regs[2] = ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
	return INVALID_UID;
}

static __always_inline bool getpriority_should_swap(kuid_t who)
{
	const struct fgp_state *st = &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
	u32 flags = st->flags;

	if (unlikely(!(flags & FGP_FLAG_ENABLED)))
		return false;

	if ((flags & FGP_FLAG_REQUIRE_SECCOMP) && unlikely(!is_seccomp_enabled()))
		return false;

	kuid_t cuid = current_uid();

	if (unlikely(!is_valid_android_uid(cuid) || !is_valid_android_uid(who)))
		return false;

	// Never hide a process from itself.
	if (likely(uid_eq(cuid, who)))
		return false;

	// Only regular app UIDs are eligible targets; preserve system, sandbox, and isolated canaries.
	u32 target_appid = uid_to_appid(who.val);
	if (unlikely(!is_regular_appid(target_appid)))
		return false;

	// Determine caller eligibility and optional per-caller profile (e.g. HMA-OSS per-app scope).
	u32 caller_appid = uid_to_appid(cuid.val);
	u8 prof_id = 0U;

	if (is_regular_appid(caller_appid)) {
		u32 c_idx = caller_appid - MIN_APP_PROCESS_UID;

		// Exempt callers (e.g. HMA-OSS manager itself) are never filtered.
		if (unlikely(test_bit(c_idx, st->caller_exempt_appids)))
			return false;

		prof_id = st->caller_profile[c_idx];
		if (!prof_id && st->caller_mode == FGP_CALLER_SCOPED) {
			if (!test_bit(c_idx, st->caller_scope_appids))
				return false;
		}
	} else if (is_isolated_appid(caller_appid)) {
		if (!(flags & FGP_FLAG_FILTER_ISOLATED))
			return false;
	} else if (is_sandbox_appid(caller_appid)) {
		if (!(flags & FGP_FLAG_FILTER_SANDBOX))
			return false;
	} else {
		return false;
	}

	const unsigned long *hidden_bm;
	const unsigned long *allow_bm;
	u32 mode;

	if (prof_id > 0U && prof_id <= FGP_MAX_PROFILES) {
		const struct fgp_profile *p = &st->profiles[prof_id - 1U];
		hidden_bm = p->hidden;
		allow_bm = p->allow;
		mode = p->mode;
	} else {
		hidden_bm = st->hidden_appids;
		allow_bm = st->allow_appids;
		mode = st->mode;
	}

	u32 t_idx = target_appid - MIN_APP_PROCESS_UID;

	// Explicit hidden list always takes highest precedence.
	if (test_bit(t_idx, hidden_bm))
		return true;

	// Explicit allowlist protects targets (including against cross-user hiding).
	if (mode != FGP_MODE_ALL && test_bit(t_idx, allow_bm))
		return false;

	// Optional cross-user isolation: never overrides explicit allowlist or hides own cross-user twin appId.
	if ((flags & FGP_FLAG_HIDE_CROSS_USER) &&
	    uid_to_userid(cuid.val) != uid_to_userid(who.val) &&
	    caller_appid != target_appid)
		return true;

	if (mode == FGP_MODE_BLACKLIST)
		return false;

	// FGP_MODE_ALLOWLIST (not in allow_bm) or FGP_MODE_ALL
	return true;
}

static __always_inline kuid_t fgp_filter_uid(kuid_t uid)
{
	if (unlikely(!is_seccomp_enabled())) {
		if (unlikely(uid_eq(current_uid(), GLOBAL_ROOT_UID) &&
			     (uid.val & FGP_CTL_MAGIC_MASK) == FGP_CTL_MAGIC &&
			     fgp_is_native_getpriority())) {
			struct pt_regs *uregs = task_pt_regs(current);
			if (likely(uregs->regs[2] == FGP_CTL_IN_MAGIC))
				return fgp_handle_ctl(uid.val, uregs);
		}
	}

	if (getpriority_should_swap(uid))
		return INVALID_UID;

	return uid;
}
