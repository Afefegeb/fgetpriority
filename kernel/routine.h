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
 *   10000 .. 19999 : regular applications (both preinstalled system apps and user apps)
 *   20000 .. 29999 : SDK sandbox processes (Android 13+)
 *   90000 .. 98999 : AppZygote isolated processes
 *   99000 .. 99999 : standalone isolated processes
 *
 * Target filtering rules:
 *   - Only regular app targets (appId in [10000, 19999]) may be hidden.
 *     System UIDs (<10000), SDK sandboxes (20000..29999) and isolated
 *     processes (90000..99999) are never hidden as targets because apps can
 *     use them (e.g. root/system_server or their own isolated service) as
 *     canaries to detect priority-syscall interception.
 *   - Supports both global rules and up to 32 deduplicated per-caller profiles
 *     (O(1) lock-free lookup) so per-app visibility rules (such as HMA-OSS
 *     blacklist/whitelist scopes and presets) match PackageManager 1-to-1
 *     with zero cross-layer contradiction.
 */
#define MIN_APP_PROCESS_UID      10000U
#define MAX_APP_PROCESS_UID      19999U
#define APPID_COUNT              (MAX_APP_PROCESS_UID - MIN_APP_PROCESS_UID + 1U)

#define MIN_SDK_SANDBOX_UID      20000U
#define MAX_SDK_SANDBOX_UID      29999U

#define MIN_ISOLATED_PROCESS_UID 90000U
#define MAX_ISOLATED_PROCESS_UID 99999U

#define AID_USER_OFFSET          100000U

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

#define FGP_DEFAULT_FLAGS ( \
	FGP_FLAG_ENABLED | \
	FGP_FLAG_FILTER_ISOLATED | \
	FGP_FLAG_FILTER_SANDBOX | \
	FGP_FLAG_HIDE_CROSS_USER | \
	FGP_FLAG_REQUIRE_SECCOMP \
)

/*
 * Stealth root-only in-band control protocol via sys_getpriority(PRIO_USER, cmd).
 * Avoids exposing any /proc, /sys, or /dev node that apps could probe.
 *
 *   [31:20] FGP_CTL_MAGIC (0xF69)
 *   [19:16] opcode (0x0..0xF)
 *   [15:0]  arg
 */
#define FGP_CTL_MAGIC            0xF6900000U
#define FGP_CTL_MAGIC_MASK       0xFFF00000U
#define FGP_PROTO_VERSION        2U

#define FGP_OP_PING              0x0U
#define FGP_OP_GET_STATUS        0x1U
#define FGP_OP_RESET             0x2U
#define FGP_OP_SET_MODE          0x3U /* 0..2 = set mode of active profile; 0x0100|slot = select profile (0..32) */
#define FGP_OP_SET_CALLER_MODE   0x4U /* 0..1 = caller_mode; 10000..19999 = bind caller to active profile; 0xFFFF = clear bindings */
#define FGP_OP_SET_FLAGS         0x5U
#define FGP_OP_HIDE_ADD          0x6U
#define FGP_OP_HIDE_DEL          0x7U
#define FGP_OP_HIDE_CLEAR        0x8U
#define FGP_OP_ALLOW_ADD         0x9U
#define FGP_OP_ALLOW_DEL         0xAU
#define FGP_OP_ALLOW_CLEAR       0xBU
#define FGP_OP_SCOPE_ADD         0xCU
#define FGP_OP_SCOPE_DEL         0xDU
#define FGP_OP_SCOPE_CLEAR       0xEU
#define FGP_OP_EXEMPT_CTL        0xFU

#define FGP_MODE_SELECT_PROFILE  0x0100U
#define FGP_BIND_CLEAR_ALL       0xFFFFU

/* FGP_OP_GET_STATUS queries */
#define FGP_STAT_BACKEND_RAW     0x0001U
#define FGP_STAT_BACKEND_KPROBE  0x0002U
#define FGP_STAT_FLAG_BASE       0x0010U /* + bit (0..15) */
#define FGP_STAT_MODE_BASE       0x0020U /* + mode (0..2) for active profile */
#define FGP_STAT_CMODE_BASE      0x0030U /* + caller_mode (0..1) */
#define FGP_STAT_PROF_BASE       0x0040U /* + slot index (0..31) -> profile slot active */
#define FGP_STAT_HIDE_BASE       0x4000U /* + (appId - 10000) on active profile */
#define FGP_STAT_ALLOW_BASE      0x8000U /* + (appId - 10000) on active profile */
#define FGP_STAT_SCOPE_BASE      0xC000U /* + (appId - 10000) */

/* FGP_OP_EXEMPT_CTL sub-operations in bits [15:14], index (appId - 10000) in [13:0] */
#define FGP_EXEMPT_SUBOP_CLEAR   0U
#define FGP_EXEMPT_SUBOP_ADD     1U
#define FGP_EXEMPT_SUBOP_DEL     2U
#define FGP_EXEMPT_SUBOP_TEST    3U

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

static u32 fgp_backend_type = FGP_BACKEND_NONE;
static u32 fgp_mode = FGP_MODE_ALLOWLIST;
static u32 fgp_caller_mode = FGP_CALLER_ALL;
static u32 fgp_flags = FGP_DEFAULT_FLAGS;
static u32 fgp_ctl_active_profile = 0U;
static u32 fgp_profile_active_mask = 0U;

static DECLARE_BITMAP(fgp_hidden_appids, APPID_COUNT);
static DECLARE_BITMAP(fgp_allow_appids, APPID_COUNT);
static DECLARE_BITMAP(fgp_caller_scope_appids, APPID_COUNT);
static DECLARE_BITMAP(fgp_caller_exempt_appids, APPID_COUNT);

static struct fgp_profile fgp_profiles[FGP_MAX_PROFILES];
static u8 fgp_caller_profile[APPID_COUNT];

static __always_inline bool is_valid_android_uid(kuid_t kuid)
{
	return uid_valid(kuid) && kuid.val < 0x80000000U;
}

static __always_inline u32 uid_to_appid(u32 uid)
{
	return uid % AID_USER_OFFSET;
}

static __always_inline u32 uid_to_userid(u32 uid)
{
	return uid / AID_USER_OFFSET;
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

static unsigned long *fgp_active_hidden_bitmap(u32 slot)
{
	if (slot > 0U && slot <= FGP_MAX_PROFILES)
		return fgp_profiles[slot - 1U].hidden;
	return fgp_hidden_appids;
}

static unsigned long *fgp_active_allow_bitmap(u32 slot)
{
	if (slot > 0U && slot <= FGP_MAX_PROFILES)
		return fgp_profiles[slot - 1U].allow;
	return fgp_allow_appids;
}

static noinline kuid_t fgp_handle_ctl(u32 cmd)
{
	if (!fgp_is_native_getpriority())
		return INVALID_UID;

	u32 op = (cmd >> 16) & 0xFU;
	u32 arg = cmd & 0xFFFFU;
	u32 slot = READ_ONCE(fgp_ctl_active_profile);
	bool ok = false;

	switch (op) {
	case FGP_OP_PING:
		ok = (arg == 0U || arg == 1U || arg == FGP_PROTO_VERSION);
		break;

	case FGP_OP_GET_STATUS:
		if (arg == FGP_STAT_BACKEND_RAW) {
			ok = (READ_ONCE(fgp_backend_type) == FGP_BACKEND_RAW);
		} else if (arg == FGP_STAT_BACKEND_KPROBE) {
			ok = (READ_ONCE(fgp_backend_type) == FGP_BACKEND_KPROBE);
		} else if (arg >= FGP_STAT_FLAG_BASE && arg < FGP_STAT_FLAG_BASE + 16U) {
			ok = !!(READ_ONCE(fgp_flags) & (1U << (arg - FGP_STAT_FLAG_BASE)));
		} else if (arg >= FGP_STAT_MODE_BASE && arg < FGP_STAT_MODE_BASE + 16U) {
			u32 cur_mode = (slot > 0U && slot <= FGP_MAX_PROFILES)
				? (u32)READ_ONCE(fgp_profiles[slot - 1U].mode)
				: READ_ONCE(fgp_mode);
			ok = (cur_mode == (arg - FGP_STAT_MODE_BASE));
		} else if (arg >= FGP_STAT_CMODE_BASE && arg < FGP_STAT_CMODE_BASE + 16U) {
			ok = (READ_ONCE(fgp_caller_mode) == (arg - FGP_STAT_CMODE_BASE));
		} else if (arg >= FGP_STAT_PROF_BASE && arg < FGP_STAT_PROF_BASE + FGP_MAX_PROFILES) {
			ok = !!(READ_ONCE(fgp_profile_active_mask) & (1U << (arg - FGP_STAT_PROF_BASE)));
		} else if (arg >= FGP_STAT_HIDE_BASE && arg < FGP_STAT_HIDE_BASE + APPID_COUNT) {
			ok = test_bit(arg - FGP_STAT_HIDE_BASE, fgp_active_hidden_bitmap(slot));
		} else if (arg >= FGP_STAT_ALLOW_BASE && arg < FGP_STAT_ALLOW_BASE + APPID_COUNT) {
			ok = test_bit(arg - FGP_STAT_ALLOW_BASE, fgp_active_allow_bitmap(slot));
		} else if (arg >= FGP_STAT_SCOPE_BASE && arg < FGP_STAT_SCOPE_BASE + APPID_COUNT) {
			u32 idx = arg - FGP_STAT_SCOPE_BASE;
			ok = test_bit(idx, fgp_caller_scope_appids) || (READ_ONCE(fgp_caller_profile[idx]) != 0U);
		}
		break;

	case FGP_OP_RESET:
		bitmap_zero(fgp_hidden_appids, APPID_COUNT);
		bitmap_zero(fgp_allow_appids, APPID_COUNT);
		bitmap_zero(fgp_caller_scope_appids, APPID_COUNT);
		bitmap_zero(fgp_caller_exempt_appids, APPID_COUNT);
		memset(fgp_caller_profile, 0, sizeof(fgp_caller_profile));
		for (u32 i = 0; i < FGP_MAX_PROFILES; i++) {
			WRITE_ONCE(fgp_profiles[i].mode, (u8)FGP_MODE_BLACKLIST);
			bitmap_zero(fgp_profiles[i].hidden, APPID_COUNT);
			bitmap_zero(fgp_profiles[i].allow, APPID_COUNT);
		}
		WRITE_ONCE(fgp_ctl_active_profile, 0U);
		WRITE_ONCE(fgp_profile_active_mask, 0U);
		WRITE_ONCE(fgp_mode, FGP_MODE_ALLOWLIST);
		WRITE_ONCE(fgp_caller_mode, FGP_CALLER_ALL);
		WRITE_ONCE(fgp_flags, FGP_DEFAULT_FLAGS);
		smp_wmb();
		ok = true;
		break;

	case FGP_OP_SET_MODE:
		if ((arg & 0xFF00U) == FGP_MODE_SELECT_PROFILE) {
			u32 next_slot = arg & 0xFFU;
			if (next_slot <= FGP_MAX_PROFILES) {
				WRITE_ONCE(fgp_ctl_active_profile, next_slot);
				ok = true;
			}
		} else if (arg <= FGP_MODE_ALL) {
			if (slot > 0U && slot <= FGP_MAX_PROFILES)
				WRITE_ONCE(fgp_profiles[slot - 1U].mode, (u8)arg);
			else
				WRITE_ONCE(fgp_mode, arg);
			ok = true;
		}
		break;

	case FGP_OP_SET_CALLER_MODE:
		if (arg <= FGP_CALLER_SCOPED) {
			WRITE_ONCE(fgp_caller_mode, arg);
			ok = true;
		} else if (arg == FGP_BIND_CLEAR_ALL) {
			memset(fgp_caller_profile, 0, sizeof(fgp_caller_profile));
			WRITE_ONCE(fgp_profile_active_mask, 0U);
			smp_wmb();
			ok = true;
		} else if (is_regular_appid(arg) && slot <= FGP_MAX_PROFILES) {
			WRITE_ONCE(fgp_caller_profile[arg - MIN_APP_PROCESS_UID], (u8)slot);
			if (slot > 0U)
				WRITE_ONCE(fgp_profile_active_mask,
					   READ_ONCE(fgp_profile_active_mask) | (1U << (slot - 1U)));
			ok = true;
		}
		break;

	case FGP_OP_SET_FLAGS:
		WRITE_ONCE(fgp_flags, arg & FGP_FLAG_MASK);
		ok = true;
		break;

	case FGP_OP_HIDE_ADD:
		if (is_regular_appid(arg)) {
			set_bit(arg - MIN_APP_PROCESS_UID, fgp_active_hidden_bitmap(slot));
			ok = true;
		}
		break;

	case FGP_OP_HIDE_DEL:
		if (is_regular_appid(arg)) {
			clear_bit(arg - MIN_APP_PROCESS_UID, fgp_active_hidden_bitmap(slot));
			ok = true;
		}
		break;

	case FGP_OP_HIDE_CLEAR:
		bitmap_zero(fgp_active_hidden_bitmap(slot), APPID_COUNT);
		ok = true;
		break;

	case FGP_OP_ALLOW_ADD:
		if (is_regular_appid(arg)) {
			set_bit(arg - MIN_APP_PROCESS_UID, fgp_active_allow_bitmap(slot));
			ok = true;
		}
		break;

	case FGP_OP_ALLOW_DEL:
		if (is_regular_appid(arg)) {
			clear_bit(arg - MIN_APP_PROCESS_UID, fgp_active_allow_bitmap(slot));
			ok = true;
		}
		break;

	case FGP_OP_ALLOW_CLEAR:
		bitmap_zero(fgp_active_allow_bitmap(slot), APPID_COUNT);
		ok = true;
		break;

	case FGP_OP_SCOPE_ADD:
		if (is_regular_appid(arg)) {
			set_bit(arg - MIN_APP_PROCESS_UID, fgp_caller_scope_appids);
			ok = true;
		}
		break;

	case FGP_OP_SCOPE_DEL:
		if (is_regular_appid(arg)) {
			clear_bit(arg - MIN_APP_PROCESS_UID, fgp_caller_scope_appids);
			ok = true;
		}
		break;

	case FGP_OP_SCOPE_CLEAR:
		bitmap_zero(fgp_caller_scope_appids, APPID_COUNT);
		ok = true;
		break;

	case FGP_OP_EXEMPT_CTL: {
		u32 subop = (arg >> 14) & 0x3U;
		u32 idx = arg & 0x3FFFU;

		if (subop == FGP_EXEMPT_SUBOP_CLEAR) {
			bitmap_zero(fgp_caller_exempt_appids, APPID_COUNT);
			ok = true;
		} else if (idx < APPID_COUNT) {
			if (subop == FGP_EXEMPT_SUBOP_ADD) {
				set_bit(idx, fgp_caller_exempt_appids);
				ok = true;
			} else if (subop == FGP_EXEMPT_SUBOP_DEL) {
				clear_bit(idx, fgp_caller_exempt_appids);
				ok = true;
			} else if (subop == FGP_EXEMPT_SUBOP_TEST) {
				ok = test_bit(idx, fgp_caller_exempt_appids);
			}
		}
		break;
	}

	default:
		break;
	}

	return ok ? GLOBAL_ROOT_UID : INVALID_UID;
}

static __always_inline bool getpriority_should_swap(kuid_t who)
{
	u32 flags = READ_ONCE(fgp_flags);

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
		if (unlikely(test_bit(c_idx, fgp_caller_exempt_appids)))
			return false;

		prof_id = READ_ONCE(fgp_caller_profile[c_idx]);
		if (!prof_id) {
			if (READ_ONCE(fgp_caller_mode) == FGP_CALLER_SCOPED) {
				if (!test_bit(c_idx, fgp_caller_scope_appids))
					return false;
			}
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

	// Optionally hide targets belonging to a different Android user profile.
	if ((flags & FGP_FLAG_HIDE_CROSS_USER) &&
	    uid_to_userid(cuid.val) != uid_to_userid(who.val))
		return true;

	u32 t_idx = target_appid - MIN_APP_PROCESS_UID;

	// Per-caller profile match (exact parity with HMA-OSS per-app blacklist/whitelist rules).
	if (prof_id > 0U && prof_id <= FGP_MAX_PROFILES) {
		const struct fgp_profile *p = &fgp_profiles[prof_id - 1U];

		if (test_bit(t_idx, p->hidden))
			return true;

		u8 pmode = READ_ONCE(p->mode);
		if (pmode == FGP_MODE_BLACKLIST)
			return false;
		if (pmode == FGP_MODE_ALLOWLIST)
			return !test_bit(t_idx, p->allow);
		return true;
	}

	// Global policy (used by global mode and isolated/sandbox callers).
	if (test_bit(t_idx, fgp_hidden_appids))
		return true;

	u32 mode = READ_ONCE(fgp_mode);
	if (mode == FGP_MODE_BLACKLIST)
		return false;
	if (mode == FGP_MODE_ALLOWLIST)
		return !test_bit(t_idx, fgp_allow_appids);

	// FGP_MODE_ALL (strict)
	return true;
}

static __always_inline kuid_t fgp_filter_uid(kuid_t uid)
{
	if (unlikely((uid.val & FGP_CTL_MAGIC_MASK) == FGP_CTL_MAGIC) &&
	    unlikely(uid_eq(current_uid(), GLOBAL_ROOT_UID)) &&
	    unlikely(!is_seccomp_enabled())) {
		return fgp_handle_ctl(uid.val);
	}

	if (getpriority_should_swap(uid))
		return INVALID_UID;

	return uid;
}
