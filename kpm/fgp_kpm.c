// SPDX-License-Identifier: GPL-2.0-only
/*
 * fgetpriority KPM (KernelPatch Module) for non-GKI & KP-enabled ARM64 kernels.
 *
 * Implements the exact same branchless double-buffered UID policy engine and
 * stealth in-band sys_getpriority x2/x3 control protocol (v4) as fgetpriority.ko,
 * allowing 100% reuse of fgpctl, fgp_sync (HMA-OSS auto-sync), WebUI, and the
 * Zygisk system_server isolatedProcess bridge without touching the GKI LKM.
 *
 * Stealth & ABI invariants:
 *   - Hooks only the 4 priority syscalls (+ 32-bit compat when distinct) via
 *     KernelPatch's hook_syscalln/hook_compat_syscalln (sys_call_table FP hook
 *     on < 6.8, inline hook on >= 6.8; zero Kprobe BRK timing side-channel).
 *   - On hidden targets, rewrites arg1 (who) to FGP_PHANTOM_UID (0x7FFFFFFE,
 *     positive valid kuid_t guaranteed absent) so the real kernel executes the
 *     exact same find_user() -> -ESRCH path, then restores user x1 in the after
 *     hook so ARM64 syscall ABI register preservation is never violated.
 *   - Uses only classic KP 0.10+ exported symbols and dynamically resolves
 *     vmalloc/vfree/RCU via kallsyms_lookup_name() with zero libc/builtin calls.
 */

#ifndef FGP_KPM_HOST_TEST

#include <compiler.h>
#include <kpmodule.h>
#include <ktypes.h>
#include <hook.h>
#include <syscall.h>
#include <kputils.h>
#include <kallsyms.h>
#include <barrier.h>
#include <asm/current.h>
#include <asm/ptrace.h>
#include <asm/thread_info.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/printk.h>
#include <uapi/asm-generic/errno.h>

#ifdef pr_fmt
#undef pr_fmt
#endif
#define pr_fmt(fmt) "fgetpriority-kpm: " fmt

#ifndef FGP_KPM_VERSION
#define FGP_KPM_VERSION "0.1.8"
#endif

KPM_NAME("fgetpriority");
KPM_VERSION(FGP_KPM_VERSION);
KPM_LICENSE("GPL v2");
KPM_AUTHOR("fgetpriority");
KPM_DESCRIPTION("Per-caller UID visibility filter for getpriority/setpriority/ioprio (HMA-OSS helper)");

extern struct pt_regs *_task_pt_reg(struct task_struct *task);
extern int has_config_compat;
extern uintptr_t *compat_sys_call_table;

#ifndef READ_ONCE
#define READ_ONCE(x) (*(const volatile typeof(x) *)&(x))
#endif
#ifndef WRITE_ONCE
#define WRITE_ONCE(x, val) do { *(volatile typeof(x) *)&(x) = (val); } while (0)
#endif

#define FGP_ARCH_YIELD() __asm__ __volatile__("yield" ::: "memory")
#define FGP_BARRIER_REG(v) __asm__ __volatile__("" : "+r"(v))

#endif /* !FGP_KPM_HOST_TEST */

/* =========================================================================
 * Protocol & Policy Constants (100% parity with kernel/routine.h v4)
 * ========================================================================= */

#define MIN_APP_PROCESS_UID         10000U
#define MAX_APP_PROCESS_UID         19999U
#define APPID_COUNT                 (MAX_APP_PROCESS_UID - MIN_APP_PROCESS_UID + 1U)

#define MIN_SDK_SANDBOX_UID         20000U
#define MAX_SDK_SANDBOX_UID         29999U

#define MIN_ISOLATED_PROCESS_UID    90000U
#define MAX_ISOLATED_PROCESS_UID    99999U
#define ISO_APPID_COUNT             (MAX_ISOLATED_PROCESS_UID - MIN_ISOLATED_PROCESS_UID + 1U)

#define AID_USER_OFFSET             100000U
#define MAX_ANDROID_USER_ID         2000U

#define FGP_MAX_PROFILES            APPID_COUNT
#define FGP_CALLER_EFF_PASS         0xFFFFU
#define FGP_WORD_BITS               64U
#define FGP_MAX_TARGET_WORDS        (((APPID_COUNT + 1U) + FGP_WORD_BITS - 1U) / FGP_WORD_BITS)
#define FGP_DEFAULT_TARGET_WORDS    16U

/* Positive valid kuid_t guaranteed absent on Android (avoids who < 0 -> -EINVAL) */
#define FGP_PHANTOM_UID             0x7FFFFFFEU

/* Hook backend identifier (2-bit field in FGP_STAT_PACKED) */
#define FGP_BACKEND_NONE            0U
#define FGP_BACKEND_RAW             1U
#define FGP_BACKEND_KPROBE          2U
#define FGP_BACKEND_KPM             3U

/* Target policy modes */
#define FGP_MODE_BLACKLIST          0U
#define FGP_MODE_ALLOWLIST          1U
#define FGP_MODE_ALL                2U

/* Caller scope modes */
#define FGP_CALLER_ALL              0U
#define FGP_CALLER_SCOPED           1U

/* Feature flags */
#define FGP_FLAG_ENABLED            (1U << 0)
#define FGP_FLAG_FILTER_ISOLATED    (1U << 1)
#define FGP_FLAG_FILTER_SANDBOX     (1U << 2)
#define FGP_FLAG_HIDE_CROSS_USER    (1U << 3)
#define FGP_FLAG_REQUIRE_SECCOMP    (1U << 4)
#define FGP_FLAG_MASK               0x1FU

#define FGP_DEFAULT_FLAGS \
	(FGP_FLAG_ENABLED | FGP_FLAG_FILTER_ISOLATED | FGP_FLAG_FILTER_SANDBOX | FGP_FLAG_REQUIRE_SECCOMP)

/* Stealth in-band control protocol (v4) */
#define FGP_CTL_MAGIC               0xF6900000U
#define FGP_CTL_MAGIC_MASK          0xFFF00000U
#define FGP_CTL_IN_MAGIC            0x000000005A5A0000ULL
#define FGP_CTL_ACK_MAGIC           0xA5A5000000000000ULL
#define FGP_CTL_NACK_MAGIC          0xDEAD000000000000ULL
#define FGP_PROTO_VERSION           4U

#define FGP_OP_PING                 0x0U
#define FGP_OP_GET_STATUS           0x1U
#define FGP_OP_TX_BEGIN             0x2U
#define FGP_OP_TX_COMMIT            0x3U
#define FGP_OP_SET_MODE             0x4U
#define FGP_OP_SET_CALLER_MODE      0x5U
#define FGP_OP_SET_FLAGS            0x6U
#define FGP_OP_HIDE_ADD             0x7U
#define FGP_OP_HIDE_DEL             0x8U
#define FGP_OP_HIDE_CLEAR           0x9U
#define FGP_OP_ALLOW_ADD            0xAU
#define FGP_OP_ALLOW_DEL            0xBU
#define FGP_OP_ALLOW_CLEAR          0xCU
#define FGP_OP_SCOPE_CTL            0xDU
#define FGP_OP_EXEMPT_CTL           0xEU
#define FGP_OP_RESET_COMMIT         0xFU

#define FGP_TX_BEGIN_ZERO           0U
#define FGP_TX_BEGIN_CLONE          1U
#define FGP_TX_PENDING              1U
#define FGP_BIND_CLEAR_ALL          0xFFFFU
#define FGP_SS_TGID_ARG             0xFFFEU
#define FGP_ISO_HOST_ARG_BASE       0x8000U
#define FGP_ISO_NON0_MAX            128U

#define FGP_STAT_PACKED             0x0000U
#define FGP_STAT_ISO_COUNT          0x0001U
#define FGP_STAT_ISO_QUERY          0x0002U
#define FGP_STAT_PROFILE_COUNT      0x0003U
#define FGP_STAT_HIDE_BASE          0x4000U
#define FGP_STAT_ALLOW_BASE         0x8000U
#define FGP_STAT_SCOPE_BASE         0xC000U

#define FGP_SUBOP_CLEAR             0U
#define FGP_SUBOP_ADD               1U
#define FGP_SUBOP_DEL               2U
#define FGP_SUBOP_TEST              3U

/* Syscall numbers & constants */
#define FGP_PRIO_USER               2
#define FGP_IOPRIO_WHO_USER         3

#define FGP_NR_IOPRIO_SET           30
#define FGP_NR_IOPRIO_GET           31
#define FGP_NR_SETPRIORITY          140
#define FGP_NR_GETPRIORITY          141

#define FGP_COMPAT_NR_GETPRIORITY   96
#define FGP_COMPAT_NR_SETPRIORITY   97
#define FGP_COMPAT_NR_IOPRIO_SET    314
#define FGP_COMPAT_NR_IOPRIO_GET    315

#define FGP_APPID_BITMAP_LONGS      ((APPID_COUNT + 63U) / 64U)
#define FGP_SEEN_BITMAP_LONGS       ((FGP_MAX_PROFILES + 1U + 63U) / 64U)

/* =========================================================================
 * Self-contained freestanding memory / bitmap / spinlock helpers
 * (Zero compiler-synthesized memset/memcpy or KP-version-fragile imports)
 * ========================================================================= */

static void fgp_memset(void *dst, u8 val, size_t n)
{
	volatile u8 *p = (volatile u8 *)dst;
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = val;
}

static void fgp_memcpy(void *dst, const void *src, size_t n)
{
	volatile u8 *d = (volatile u8 *)dst;
	const u8 *s = (const u8 *)src;
	size_t i;

	for (i = 0; i < n; i++)
		d[i] = s[i];
}

static void fgp_zero_u64(u64 *arr, size_t count)
{
	volatile u64 *p = (volatile u64 *)arr;
	size_t i;

	for (i = 0; i < count; i++)
		p[i] = 0ULL;
}

static inline void fgp_bm_set(u64 *bm, u32 bit)
{
	bm[bit >> 6] |= (1ULL << (bit & 63U));
}

static inline void fgp_bm_clear(u64 *bm, u32 bit)
{
	bm[bit >> 6] &= ~(1ULL << (bit & 63U));
}

static inline bool fgp_bm_test(const u64 *bm, u32 bit)
{
	return (bm[bit >> 6] & (1ULL << (bit & 63U))) != 0ULL;
}

/* =========================================================================
 * Dynamically resolved kernel functions (resolved at init via kallsyms)
 * ========================================================================= */

typedef void *(*fgp_vmalloc_fn)(unsigned long size);
typedef void (*fgp_vfree_fn)(const void *addr);
typedef void (*fgp_void_fn)(void);
typedef int (*fgp_cond_resched_fn)(void);
typedef void (*fgp_msleep_fn)(unsigned int msecs);
typedef pid_t (*fgp_task_pid_nr_ns_fn)(struct task_struct *task, int type, void *ns);

static fgp_vmalloc_fn k_vmalloc = NULL;
static fgp_vfree_fn k_vfree = NULL;
static fgp_void_fn k_rcu_read_lock = NULL;
static fgp_void_fn k_rcu_read_unlock = NULL;
static fgp_void_fn k_synchronize_rcu = NULL;
static fgp_cond_resched_fn k_cond_resched = NULL;
#ifndef FGP_KPM_HOST_TEST
static fgp_msleep_fn k_msleep = NULL;
static fgp_task_pid_nr_ns_fn k_task_pid_nr_ns = NULL;
#endif
static bool k_use_kernel_rcu = false;

static volatile u32 fgp_ctl_lock_word = 0U;
static volatile u32 fgp_iso_lock_word = 0U;

static inline void fgp_sleepable_relax(u32 *spins)
{
	if (++(*spins) < 64U) {
		FGP_ARCH_YIELD();
	} else {
		*spins = 0U;
		if (k_cond_resched)
			(void)k_cond_resched();
		else
			FGP_ARCH_YIELD();
	}
}

static inline void fgp_lock_word(volatile u32 *word)
{
	u32 spins = 0U;

	while (__atomic_exchange_n(word, 1U, __ATOMIC_ACQUIRE) != 0U) {
		while (__atomic_load_n(word, __ATOMIC_RELAXED) != 0U)
			fgp_sleepable_relax(&spins);
	}
}

static inline void fgp_unlock_word(volatile u32 *word)
{
	__atomic_store_n(word, 0U, __ATOMIC_RELEASE);
}

static inline void fgp_lock_ctl(void) { fgp_lock_word(&fgp_ctl_lock_word); }
static inline void fgp_unlock_ctl(void) { fgp_unlock_word(&fgp_ctl_lock_word); }
static inline void fgp_lock_iso(void) { fgp_lock_word(&fgp_iso_lock_word); }
static inline void fgp_unlock_iso(void) { fgp_unlock_word(&fgp_iso_lock_word); }

/* =========================================================================
 * Double-buffered 2D-compacted UID policy state
 * ========================================================================= */

struct fgp_bm_word {
	u64 hidden;
	u64 allow;
} __aligned(16);

static struct fgp_bm_word fgp_zero_word[1] __aligned(64);
static u8 fgp_zero_mode[1];

struct fgp_state {
	u32 caller_mode;
	u32 flags;
	u32 active_profiles;
	u32 num_slots;
	u32 stride_words;
	u32 next_target;
	u32 words_cap;
	u32 slots_cap;
	struct fgp_bm_word *words;
	u8 *slot_mode;
	u32 readers;          /* Fallback reader refcount when !k_use_kernel_rcu */
	bool rcu_safe;
	u16 target_map[APPID_COUNT];
	u64 caller_scope_appids[FGP_APPID_BITMAP_LONGS];
	u64 caller_exempt_appids[FGP_APPID_BITMAP_LONGS];
	u16 caller_profile[APPID_COUNT];
	u16 caller_eff[APPID_COUNT];
};

/*
 * Allocated via vmalloc() at init so fgetpriority.kpm consumes only ~16 KB of
 * KernelPatch's fixed-size kp_rox_mem pool instead of ~160 KB in .data/.bss.
 */
static struct fgp_state *fgp_states = NULL;

static u32 fgp_active_idx = 0U;
static u32 fgp_ss_tgid = 0U;
#ifndef FGP_KPM_HOST_TEST
static u32 fgp_inflight = 0U;
#endif
static bool fgp_resize_busy = false;
static u64 *fgp_seen_slots = NULL;

/* Isolated process host attribution table (survives config reloads) */
static u16 *fgp_iso_host = NULL;
static u64 fgp_iso_non0[FGP_ISO_NON0_MAX];
static u32 fgp_iso_non0_next = 0U;
static u32 fgp_iso_mapped_cnt = 0U;

#ifndef FGP_KPM_HOST_TEST
/* Track installed hooks for exact symmetric teardown */
static bool fgp_native_hooked[4];
static bool fgp_compat_hooked[4];
#endif

static int fgp_alloc_core_tables(void)
{
	size_t st_sz = 2U * sizeof(struct fgp_state);
	size_t iso_sz = ISO_APPID_COUNT * sizeof(u16);
	size_t seen_sz = FGP_SEEN_BITMAP_LONGS * sizeof(u64);
	u32 i;

	fgp_states = (struct fgp_state *)k_vmalloc(st_sz);
	fgp_iso_host = (u16 *)k_vmalloc(iso_sz);
	fgp_seen_slots = (u64 *)k_vmalloc(seen_sz);
	if (!fgp_states || !fgp_iso_host || !fgp_seen_slots) {
		if (fgp_states) {
			k_vfree(fgp_states);
			fgp_states = NULL;
		}
		if (fgp_iso_host) {
			k_vfree(fgp_iso_host);
			fgp_iso_host = NULL;
		}
		if (fgp_seen_slots) {
			k_vfree(fgp_seen_slots);
			fgp_seen_slots = NULL;
		}
		return -ENOMEM;
	}

	fgp_memset(fgp_states, 0, st_sz);
	fgp_memset(fgp_iso_host, 0, iso_sz);
	fgp_memset(fgp_seen_slots, 0, seen_sz);

	for (i = 0U; i < 2U; i++) {
		fgp_states[i].caller_mode = FGP_CALLER_ALL;
		fgp_states[i].flags = FGP_DEFAULT_FLAGS;
		fgp_states[i].words = fgp_zero_word;
		fgp_states[i].slot_mode = fgp_zero_mode;
		fgp_states[i].rcu_safe = true;
	}
	fgp_active_idx = 0U;
	fgp_ss_tgid = 0U;
	fgp_iso_non0_next = 0U;
	fgp_iso_mapped_cnt = 0U;
	fgp_zero_u64(fgp_iso_non0, FGP_ISO_NON0_MAX);
	return 0;
}

static void fgp_free_core_tables(void)
{
	u32 i;

	if (fgp_states) {
		for (i = 0U; i < 2U; i++) {
			u32 spins = 0U;
			while (__atomic_load_n(&fgp_states[i].readers, __ATOMIC_ACQUIRE) != 0U)
				fgp_sleepable_relax(&spins);
			if (fgp_states[i].words_cap > 0U) {
				k_vfree(fgp_states[i].words);
				fgp_states[i].words = fgp_zero_word;
				fgp_states[i].words_cap = 0U;
			}
			if (fgp_states[i].slots_cap > 0U) {
				k_vfree(fgp_states[i].slot_mode);
				fgp_states[i].slot_mode = fgp_zero_mode;
				fgp_states[i].slots_cap = 0U;
			}
		}
		k_vfree(fgp_states);
		fgp_states = NULL;
	}
	if (fgp_iso_host) {
		k_vfree(fgp_iso_host);
		fgp_iso_host = NULL;
	}
	if (fgp_seen_slots) {
		k_vfree(fgp_seen_slots);
		fgp_seen_slots = NULL;
	}
}

/* =========================================================================
 * Reader synchronization helpers (PREEMPT_RCU fast path + refcount fallback)
 * ========================================================================= */

static __always_inline const struct fgp_state *fgp_reader_enter(void)
{
	if (likely(k_use_kernel_rcu)) {
		k_rcu_read_lock();
		return &fgp_states[smp_load_acquire(&fgp_active_idx) & 1U];
	}

	/*
	 * Refcount fallback for !CONFIG_PREEMPT_RCU kernels: acquire the active
	 * index, bump readers, and re-check index so a concurrent flip cannot
	 * drain readers before our increment is visible.
	 */
	for (;;) {
		u32 idx = smp_load_acquire(&fgp_active_idx) & 1U;
		struct fgp_state *st = &fgp_states[idx];

		__atomic_fetch_add(&st->readers, 1U, __ATOMIC_ACQ_REL);
		if (likely((smp_load_acquire(&fgp_active_idx) & 1U) == idx))
			return st;
		__atomic_fetch_sub(&st->readers, 1U, __ATOMIC_RELEASE);
	}
}

static __always_inline void fgp_reader_exit(const struct fgp_state *st)
{
	if (likely(k_use_kernel_rcu)) {
		k_rcu_read_unlock();
	} else {
		__atomic_fetch_sub(&((struct fgp_state *)st)->readers, 1U, __ATOMIC_RELEASE);
	}
}

/* Must be called OUTSIDE fgp_ctl_lock in sleepable syscall/exit context */
static void fgp_wait_grace_period(struct fgp_state *retired)
{
	if (k_use_kernel_rcu && k_synchronize_rcu) {
		k_synchronize_rcu();
	} else {
		u32 spins = 0U;
		while (__atomic_load_n(&retired->readers, __ATOMIC_ACQUIRE) != 0U)
			fgp_sleepable_relax(&spins);
	}
}

/* =========================================================================
 * UID & Bitmap Helpers
 * ========================================================================= */

static __always_inline u32 uid_to_userid(u32 uid)
{
	return uid / AID_USER_OFFSET;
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

static __always_inline u32 fgp_bm_word_idx(u32 compact_idx)
{
	return compact_idx >> 6;
}

static __always_inline u64 fgp_bm_bit_mask(u32 compact_idx)
{
	return 1ULL << (compact_idx & 63U);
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
	fgp_lock_iso();
	if (likely(iso_user == 0U)) {
		u32 idx = iso_app - MIN_ISOLATED_PROCESS_UID;
		u16 prev = fgp_iso_host[idx];
		WRITE_ONCE(fgp_iso_host[idx], (u16)host_app);
		if (prev == 0U && host_app != 0U)
			WRITE_ONCE(fgp_iso_mapped_cnt, fgp_iso_mapped_cnt + 1U);
		else if (prev != 0U && host_app == 0U && fgp_iso_mapped_cnt > 0U)
			WRITE_ONCE(fgp_iso_mapped_cnt, fgp_iso_mapped_cnt - 1U);
		fgp_unlock_iso();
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
			fgp_unlock_iso();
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
	fgp_unlock_iso();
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

	if (max_s > 0U) {
		size_t longs = ((size_t)max_s + 1U + 63U) / 64U;
		fgp_zero_u64(fgp_seen_slots, longs);
	}

	for (i = 0; i < APPID_COUNT; i++) {
		u16 prof = st->caller_profile[i];
		if (prof > 0U && prof <= max_s) {
			if (!fgp_bm_test(fgp_seen_slots, prof)) {
				fgp_bm_set(fgp_seen_slots, prof);
				active_cnt++;
			}
		}

		if (fgp_bm_test(st->caller_exempt_appids, i)) {
			st->caller_eff[i] = FGP_CALLER_EFF_PASS;
		} else if (prof > 0U && prof <= max_s) {
			st->caller_eff[i] = prof;
		} else if (scoped && !fgp_bm_test(st->caller_scope_appids, i)) {
			st->caller_eff[i] = FGP_CALLER_EFF_PASS;
		} else {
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
	fgp_memset(st->target_map, 0, sizeof(st->target_map));
	fgp_zero_u64(st->caller_scope_appids, FGP_APPID_BITMAP_LONGS);
	fgp_zero_u64(st->caller_exempt_appids, FGP_APPID_BITMAP_LONGS);
	fgp_memset(st->caller_profile, 0, sizeof(st->caller_profile));
	fgp_memset(st->caller_eff, 0, sizeof(st->caller_eff));

	if (stride_words > 0U) {
		u32 total_words = (num_slots + 1U) * stride_words;
		fgp_memset(st->words, 0, (size_t)total_words * sizeof(struct fgp_bm_word));
		fgp_memset(st->slot_mode, 0, (size_t)(num_slots + 1U));
	} else if (st->words_cap > 0U) {
		st->words[0].hidden = 0ULL;
		st->words[0].allow = 0ULL;
		st->slot_mode[0] = FGP_MODE_BLACKLIST;
	}
}

/* =========================================================================
 * Task attribute accessors (cross-version safe via KP dynamic offsets)
 * ========================================================================= */

#ifndef FGP_KPM_HOST_TEST

static __always_inline bool fgp_current_seccomp_enabled(void)
{
	struct task_struct *task = current;

	if (likely(task_struct_offset.seccomp_offset >= 0)) {
		int mode = *(const volatile int *)((uintptr_t)task + (uintptr_t)task_struct_offset.seccomp_offset);
		return mode != 0;
	}

	/* Fallback for exotic kernels where KP could not probe seccomp_offset */
	struct thread_info *ti = current_thread_info();
	if (likely(ti != NULL))
		return (READ_ONCE(ti->flags) & _TIF_SECCOMP) != 0UL;

	return true;
}

static __always_inline u32 fgp_current_tgid(void)
{
	struct task_struct *task = current;

	if (likely(task_struct_offset.tgid_offset >= 0)) {
		pid_t tgid = *(const volatile pid_t *)((uintptr_t)task + (uintptr_t)task_struct_offset.tgid_offset);
		return (tgid > 0) ? (u32)tgid : 0U;
	}
	if (k_task_pid_nr_ns) {
		pid_t tgid = k_task_pid_nr_ns(task, PIDTYPE_TGID, NULL);
		return (tgid > 0) ? (u32)tgid : 0U;
	}
	return 0U;
}

static __always_inline u32 fgp_current_uid(void)
{
	return (u32)current_uid();
}

#endif /* !FGP_KPM_HOST_TEST */

/* =========================================================================
 * Synchronous shadow preparation (runs in sleepable syscall context!)
 * ========================================================================= */

static int fgp_prepare_shadow_sync(u32 shd_idx, u32 need_slots, u32 need_words)
{
	struct fgp_state *shd = &fgp_states[shd_idx];
	struct fgp_bm_word *new_words = NULL, *old_words = NULL;
	u8 *new_modes = NULL, *old_modes = NULL;
	u32 cur_words_cap, cur_slots_cap;
	bool need_gp;

	/* Caller already holds fgp_ctl_lock and verified !fgp_resize_busy */
	cur_words_cap = shd->words_cap;
	cur_slots_cap = shd->slots_cap;
	need_gp = !READ_ONCE(shd->rcu_safe);

	if (!need_gp && need_words <= cur_words_cap && need_slots <= cur_slots_cap)
		return 0;

	fgp_resize_busy = true;
	fgp_unlock_ctl();

	/* Sleepable region outside spinlock: grace period + vmalloc */
	if (need_gp)
		fgp_wait_grace_period(shd);

	if (need_words > cur_words_cap) {
		size_t bytes = (size_t)need_words * sizeof(struct fgp_bm_word);
		new_words = (struct fgp_bm_word *)k_vmalloc(bytes);
		if (!new_words)
			goto err_alloc;
		fgp_memset(new_words, 0, bytes);
	}
	if (need_slots > cur_slots_cap) {
		new_modes = (u8 *)k_vmalloc((size_t)need_slots);
		if (!new_modes)
			goto err_alloc;
		fgp_memset(new_modes, 0, (size_t)need_slots);
	}

	fgp_lock_ctl();
	/* Ensure buffer is still the inactive shadow before installing */
	if (shd_idx == (fgp_active_idx & 1U)) {
		fgp_resize_busy = false;
		fgp_unlock_ctl();
		if (new_words)
			k_vfree(new_words);
		if (new_modes)
			k_vfree(new_modes);
		fgp_lock_ctl();
		return -EBUSY;
	}

	if (new_words) {
		if (shd->words_cap > 0U)
			old_words = shd->words;
		shd->words = new_words;
		shd->words_cap = need_words;
	}
	if (new_modes) {
		if (shd->slots_cap > 0U)
			old_modes = shd->slot_mode;
		shd->slot_mode = new_modes;
		shd->slots_cap = need_slots;
	}
	WRITE_ONCE(shd->rcu_safe, true);

	if (old_words || old_modes) {
		fgp_unlock_ctl();
		if (old_words)
			k_vfree(old_words);
		if (old_modes)
			k_vfree(old_modes);
		fgp_lock_ctl();
	}
	fgp_resize_busy = false;
	return 0;

err_alloc:
	if (new_words)
		k_vfree(new_words);
	if (new_modes)
		k_vfree(new_modes);
	fgp_lock_ctl();
	if (need_gp)
		WRITE_ONCE(shd->rcu_safe, true);
	fgp_resize_busy = false;
	return -ENOMEM;
}

static void fgp_copy_state_contents(struct fgp_state *shd, const struct fgp_state *act,
				    u32 clone_slots, u32 clone_words)
{
	u32 need_slots = clone_slots + 1U;
	u32 need_words = need_slots * clone_words;
	u32 s;

	shd->caller_mode = act->caller_mode;
	shd->flags = act->flags;
	shd->active_profiles = act->active_profiles;
	shd->num_slots = clone_slots;
	shd->stride_words = clone_words;
	shd->next_target = (act->next_target > 0U) ? act->next_target : 1U;
	fgp_memcpy(shd->target_map, act->target_map, sizeof(shd->target_map));
	fgp_memcpy(shd->caller_scope_appids, act->caller_scope_appids, sizeof(shd->caller_scope_appids));
	fgp_memcpy(shd->caller_exempt_appids, act->caller_exempt_appids, sizeof(shd->caller_exempt_appids));
	fgp_memcpy(shd->caller_profile, act->caller_profile, sizeof(shd->caller_profile));
	fgp_memcpy(shd->caller_eff, act->caller_eff, sizeof(shd->caller_eff));

	if (clone_words > 0U) {
		fgp_memset(shd->words, 0, (size_t)need_words * sizeof(struct fgp_bm_word));
		fgp_memset(shd->slot_mode, 0, (size_t)need_slots);
		for (s = 0U; s <= act->num_slots && s <= clone_slots; s++) {
			shd->slot_mode[s] = act->slot_mode[s];
			if (act->stride_words > 0U) {
				u32 copy_w = (act->stride_words <= clone_words) ? act->stride_words : clone_words;
				fgp_memcpy(&shd->words[s * clone_words],
					   &act->words[s * act->stride_words],
					   (size_t)copy_w * sizeof(struct fgp_bm_word));
			}
		}
	} else if (shd->words_cap > 0U) {
		shd->words[0].hidden = 0ULL;
		shd->words[0].allow = 0ULL;
		shd->slot_mode[0] = act->slot_mode[0];
	}
}

/* =========================================================================
 * Stealth In-Band Control Protocol Handler (exact v4 semantics)
 * ========================================================================= */

static __noinline u64 fgp_handle_ctl(u32 cmd, u64 x3)
{
	u32 op = (cmd >> 16) & 0xFU;
	u32 arg = cmd & 0xFFFFU;
	u32 slot = (u32)x3;
	u32 res = 0U;
	bool ok = false;

	/* Lock-free root-only registration of authorized system_server tgid */
	if (op == FGP_OP_SET_CALLER_MODE && arg == FGP_SS_TGID_ARG) {
		WRITE_ONCE(fgp_ss_tgid, (u32)x3);
		return FGP_CTL_ACK_MAGIC;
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
		return ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
	}

	/* Lock-free isolated host query (x3 = full iso_uid) */
	if (op == FGP_OP_GET_STATUS && arg == FGP_STAT_ISO_QUERY) {
		u32 iso_uid = (u32)x3;
		u32 iso_user = uid_to_userid(iso_uid);
		u32 iso_app = iso_uid - iso_user * AID_USER_OFFSET;

		if (iso_user <= MAX_ANDROID_USER_ID && is_isolated_appid(iso_app)) {
			res = fgp_iso_table_get(iso_user, iso_app);
			ok = true;
		}
		return ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
	}

	if (op != FGP_OP_TX_BEGIN && slot > FGP_MAX_PROFILES)
		return FGP_CTL_NACK_MAGIC;

	/* Pure read-only operations */
	if (op == FGP_OP_PING) {
		ok = (arg == 0U || arg == FGP_PROTO_VERSION);
		res = FGP_PROTO_VERSION;
		return ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
	}

	if (op == FGP_OP_GET_STATUS) {
		const struct fgp_state *act = fgp_reader_enter();

		if (arg == FGP_STAT_PACKED) {
			if (slot <= act->num_slots) {
				u32 cur_mode = (u32)act->slot_mode[slot];
				u32 pcnt = (act->active_profiles > 255U) ? 255U : act->active_profiles;

				res = (FGP_BACKEND_KPM & 0x3U) |
				      ((cur_mode & 0x3U) << 2) |
				      ((act->caller_mode & 0x1U) << 4) |
				      ((act->flags & FGP_FLAG_MASK) << 8) |
				      ((pcnt & 0xFFU) << 16);
				ok = true;
			}
		} else if (arg == FGP_STAT_ISO_COUNT) {
			res = READ_ONCE(fgp_iso_mapped_cnt);
			ok = true;
		} else if (arg == FGP_STAT_PROFILE_COUNT) {
			res = act->active_profiles;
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
			res = (fgp_bm_test(act->caller_scope_appids, idx) || act->caller_profile[idx] != 0U) ? 1U : 0U;
			ok = true;
		}
		fgp_reader_exit(act);
		return ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
	}

	if ((op == FGP_OP_SCOPE_CTL || op == FGP_OP_EXEMPT_CTL) &&
	    (((arg >> 14) & 0x3U) == FGP_SUBOP_TEST)) {
		u32 idx = arg & 0x3FFFU;
		if (idx < APPID_COUNT) {
			const struct fgp_state *act = fgp_reader_enter();
			if (op == FGP_OP_SCOPE_CTL)
				res = (fgp_bm_test(act->caller_scope_appids, idx) || act->caller_profile[idx] != 0U) ? 1U : 0U;
			else
				res = fgp_bm_test(act->caller_exempt_appids, idx) ? 1U : 0U;
			fgp_reader_exit(act);
			ok = true;
		}
		return ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
	}

	/* Mutating operations serialized under private spinlock */
	fgp_lock_ctl();

	if (fgp_resize_busy) {
		if (op == FGP_OP_TX_BEGIN || op == FGP_OP_RESET_COMMIT) {
			res = FGP_TX_PENDING;
			ok = true;
		}
		fgp_unlock_ctl();
		return ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
	}

	u32 act_idx = fgp_active_idx & 1U;
	u32 shd_idx = act_idx ^ 1U;
	struct fgp_state *act = &fgp_states[act_idx];
	struct fgp_state *shd = &fgp_states[shd_idx];

	switch (op) {
	case FGP_OP_TX_BEGIN: {
		u32 req_slots = (u32)(x3 & 0xFFFFU);
		u32 req_words = (u32)((x3 >> 16) & 0xFFFFU);

		if (req_slots > FGP_MAX_PROFILES || req_words > FGP_MAX_TARGET_WORDS)
			break;

		if (arg == FGP_TX_BEGIN_ZERO) {
			u32 w = req_words ? req_words : FGP_DEFAULT_TARGET_WORDS;
			u32 need_slots = req_slots + 1U;
			u32 need_words = need_slots * w;

			if (fgp_prepare_shadow_sync(shd_idx, need_slots, need_words) == 0) {
				shd = &fgp_states[shd_idx];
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

			if (fgp_prepare_shadow_sync(shd_idx, need_slots, need_words) == 0) {
				/* Re-fetch active in case anything changed while unlocked */
				act = &fgp_states[fgp_active_idx & 1U];
				shd = &fgp_states[shd_idx];
				if (shd_idx == (fgp_active_idx & 1U) ||
				    shd->slots_cap < need_slots || shd->words_cap < need_words)
					break;

				fgp_copy_state_contents(shd, act, clone_slots, clone_words);
				ok = true;
			}
		}
		break;
	}

	case FGP_OP_TX_COMMIT:
		fgp_rebuild_caller_eff(shd);
		WRITE_ONCE(act->rcu_safe, false);
		smp_store_release(&fgp_active_idx, shd_idx);
		ok = true;
		break;

	case FGP_OP_RESET_COMMIT:
		if (fgp_prepare_shadow_sync(shd_idx, 0U, 0U) == 0) {
			act = &fgp_states[fgp_active_idx & 1U];
			shd = &fgp_states[shd_idx];
			if (shd_idx != (fgp_active_idx & 1U)) {
				fgp_reset_state_metadata(shd, 0U, 0U);
				WRITE_ONCE(act->rcu_safe, false);
				smp_store_release(&fgp_active_idx, shd_idx);
				ok = true;
			}
		}
		break;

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
			fgp_memset(shd->caller_profile, 0, sizeof(shd->caller_profile));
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
		u64 *bm = (op == FGP_OP_SCOPE_CTL)
			? shd->caller_scope_appids
			: shd->caller_exempt_appids;

		if (subop == FGP_SUBOP_CLEAR) {
			fgp_zero_u64(bm, FGP_APPID_BITMAP_LONGS);
			ok = true;
		} else if (idx < APPID_COUNT) {
			if (subop == FGP_SUBOP_ADD) {
				fgp_bm_set(bm, idx);
				ok = true;
			} else if (subop == FGP_SUBOP_DEL) {
				fgp_bm_clear(bm, idx);
				ok = true;
			}
		}
		break;
	}

	default:
		break;
	}

	fgp_unlock_ctl();
	return ok ? (FGP_CTL_ACK_MAGIC | (u64)res) : FGP_CTL_NACK_MAGIC;
}

/* =========================================================================
 * Branchless O(1) UID Visibility Policy Hot Path
 * ========================================================================= */

static __always_inline bool fgp_should_swap(u32 cval, u32 wval)
{
	const struct fgp_state *st = fgp_reader_enter();
	u32 flags = st->flags;

	/* Caller-invariant gates (independent of target wval) */
	if (unlikely(!(flags & FGP_FLAG_ENABLED))) {
		fgp_reader_exit(st);
		return false;
	}

	if ((flags & FGP_FLAG_REQUIRE_SECCOMP) && unlikely(!fgp_current_seccomp_enabled())) {
		fgp_reader_exit(st);
		return false;
	}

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
		iso_host = fgp_iso_table_get(c_uid, c_app);
	u32 iso_has_host = (u32)is_regular_appid(iso_host);

	/* Fail-safe pass-through for unmapped isolated processes */
	u32 c_mapped = c_reg | c_sbx_en | (c_iso_en & iso_has_host);

	u32 host_app = c_app - ((MIN_SDK_SANDBOX_UID - MIN_APP_PROCESS_UID) & (0U - c_sbx));
	host_app = (host_app & (0U - (iso_has_host ^ 1U))) | (iso_host & (0U - iso_has_host));

	u32 w_reg = (u32)is_regular_appid(w_app);
	u32 w_sbx = (u32)is_sandbox_appid(w_app) & (u32)!!(flags & FGP_FLAG_FILTER_SANDBOX);
	u32 w_mapped = w_reg | w_sbx;
	u32 target_host_app = w_app - ((MIN_SDK_SANDBOX_UID - MIN_APP_PROCESS_UID) & (0U - w_sbx));
	u32 is_self = (u32)(c_uid == w_uid) & (u32)(host_app == target_host_app);

	/* Note: wval == 0 or wval == 0xFFFFFFFF has w_mapped == 0 -> valid == 0 without branching */
	u32 valid = (u32)(cval != 0xFFFFFFFFU) & (u32)(wval != 0xFFFFFFFFU) &
		    (u32)(c_uid <= MAX_ANDROID_USER_ID) &
		    (u32)(w_uid <= MAX_ANDROID_USER_ID) &
		    (is_self ^ 1U) & w_mapped;
	FGP_BARRIER_REG(valid);

	u32 c_idx = (host_app - MIN_APP_PROCESS_UID) & (0U - c_mapped);
	u32 eff = (u32)st->caller_eff[c_idx];
	u32 caller_active = c_mapped & (u32)(eff != FGP_CALLER_EFF_PASS);

	u32 num_slots = READ_ONCE(st->num_slots);
	u32 stride = READ_ONCE(st->stride_words);
	u32 w_cap = READ_ONCE(st->words_cap);
	u32 s_cap = READ_ONCE(st->slots_cap);
	u32 slot = eff & (0U - (caller_active & (u32)(eff <= num_slots)));

	u32 t_idx = (target_host_app - MIN_APP_PROCESS_UID) & (0U - w_mapped);
	u32 c_t = (u32)st->target_map[t_idx];
	u32 w_idx = slot * stride + fgp_bm_word_idx(c_t);
	w_idx &= (0U - (u32)(w_idx < w_cap));
	const struct fgp_bm_word *w = &st->words[w_idx];
	u64 mask = fgp_bm_bit_mask(c_t);

	u32 in_hidden = (u32)!!(w->hidden & mask);
	u32 in_allow = (u32)!!(w->allow & mask);
	u32 m_idx = slot & (0U - (u32)(slot < s_cap));
	u32 mode = (u32)st->slot_mode[m_idx];

	fgp_reader_exit(st);

	u32 cross_hide = (u32)!!(flags & FGP_FLAG_HIDE_CROSS_USER) &
			 (u32)(c_uid != w_uid) &
			 (u32)(host_app != target_host_app);

	u32 hide_by_mode = (u32)(mode == FGP_MODE_ALL) |
			   ((u32)(mode == FGP_MODE_ALLOWLIST) & (in_allow ^ 1U));
	u32 allow_prot = (u32)(mode != FGP_MODE_ALL) & in_allow;
	u32 should_hide = in_hidden | ((allow_prot ^ 1U) & (cross_hide | hide_by_mode));

	return (valid & caller_active & should_hide) != 0U;
}

static __always_inline bool fgp_is_system_server_iso_ctl(u32 raw_cmd)
{
	u32 ss_tgid = READ_ONCE(fgp_ss_tgid);
	u32 op, arg;

	if (likely(ss_tgid == 0U || fgp_current_tgid() != ss_tgid))
		return false;
	op = (raw_cmd >> 16) & 0xFU;
	arg = raw_cmd & 0xFFFFU;
	return (op == FGP_OP_SET_CALLER_MODE &&
		arg >= FGP_ISO_HOST_ARG_BASE &&
		arg < FGP_ISO_HOST_ARG_BASE + ISO_APPID_COUNT) ||
	       (op == FGP_OP_GET_STATUS && arg == FGP_STAT_ISO_COUNT);
}

/* =========================================================================
 * KernelPatch Syscall Hook Callbacks + KPM Lifecycle
 * ========================================================================= */

#ifndef FGP_KPM_HOST_TEST

static __always_inline struct pt_regs *fgp_get_ctl_pt_regs(hook_fargs4_t *args, u32 expected_who)
{
	if (likely(has_syscall_wrapper)) {
		struct pt_regs *uregs = (struct pt_regs *)args->arg0;
		if (likely(uregs != NULL && uregs->regs[2] == FGP_CTL_IN_MAGIC))
			return uregs;
		return NULL;
	}

	/*
	 * Pre-4.17 ARM64 kernels without syscall wrapper: locate saved user pt_regs
	 * on top of kernel stack via KP's _task_pt_reg(), and triple-verify
	 * (x0 == PRIO_USER, x1 == expected_who, x2 == FGP_CTL_IN_MAGIC) so a
	 * vendor-modified pt_regs size can never cause a blind write.
	 */
	struct pt_regs *uregs = _task_pt_reg(current);
	if (likely(uregs != NULL &&
		   (u32)uregs->regs[0] == (u32)FGP_PRIO_USER &&
		   (u32)uregs->regs[1] == expected_who &&
		   uregs->regs[2] == FGP_CTL_IN_MAGIC))
		return uregs;
	return NULL;
}

static __always_inline void fgp_filter_syscall_before(hook_fargs4_t *args, int expected_which, bool allow_ctl)
{
	__atomic_fetch_add(&fgp_inflight, 1U, __ATOMIC_ACQUIRE);

	args->local.data1 = 0ULL;

	int which = (int)(u32)syscall_argn(args, 0);
	if (which != expected_which)
		goto out;

	u64 orig_arg1 = syscall_argn(args, 1);
	u32 raw_who = (u32)orig_arg1;
	u32 cuid = fgp_current_uid();

	if (unlikely(cuid == 0U)) {
		if (allow_ctl && unlikely((raw_who & FGP_CTL_MAGIC_MASK) == FGP_CTL_MAGIC)) {
			struct pt_regs *uregs = fgp_get_ctl_pt_regs(args, raw_who);
			if (likely(uregs != NULL)) {
				uregs->regs[2] = fgp_handle_ctl(raw_who, uregs->regs[3]);
				args->ret = (u64)(long)(-ESRCH);
				args->skip_origin = 1;
			}
		}
		goto out;
	}

	if (allow_ctl && unlikely(cuid == 1000U)) {
		if (unlikely((raw_who & FGP_CTL_MAGIC_MASK) == FGP_CTL_MAGIC &&
			     fgp_is_system_server_iso_ctl(raw_who))) {
			struct pt_regs *uregs = fgp_get_ctl_pt_regs(args, raw_who);
			if (likely(uregs != NULL)) {
				uregs->regs[2] = fgp_handle_ctl(raw_who, uregs->regs[3]);
				args->ret = (u64)(long)(-ESRCH);
				args->skip_origin = 1;
				goto out;
			}
		}
	}

	if (fgp_should_swap(cuid, raw_who)) {
		args->local.data0 = orig_arg1;
		args->local.data1 = 1ULL;
		set_syscall_argn(args, 1, (u64)FGP_PHANTOM_UID);
	}

out:
	__atomic_fetch_sub(&fgp_inflight, 1U, __ATOMIC_RELEASE);
}

static void fgp_restore_arg1_after(hook_fargs4_t *args, void *udata)
{
	(void)udata;
	__atomic_fetch_add(&fgp_inflight, 1U, __ATOMIC_ACQUIRE);
	if (unlikely(args->local.data1 != 0ULL))
		set_syscall_argn(args, 1, args->local.data0);
	__atomic_fetch_sub(&fgp_inflight, 1U, __ATOMIC_RELEASE);
}

static void before_getpriority(hook_fargs4_t *args, void *udata)
{
	(void)udata;
	fgp_filter_syscall_before(args, FGP_PRIO_USER, true);
}

static void before_setpriority(hook_fargs4_t *args, void *udata)
{
	(void)udata;
	fgp_filter_syscall_before(args, FGP_PRIO_USER, false);
}

static void before_ioprio(hook_fargs4_t *args, void *udata)
{
	(void)udata;
	fgp_filter_syscall_before(args, FGP_IOPRIO_WHO_USER, false);
}

static void before_compat_prio(hook_fargs4_t *args, void *udata)
{
	(void)udata;
	fgp_filter_syscall_before(args, FGP_PRIO_USER, false);
}

static void before_compat_ioprio(hook_fargs4_t *args, void *udata)
{
	(void)udata;
	fgp_filter_syscall_before(args, FGP_IOPRIO_WHO_USER, false);
}

/* =========================================================================
 * Lightweight KPM_CTL0 text helpers (zero libc/snprintf dependency)
 * ========================================================================= */

static bool fgp_streq(const char *a, const char *b)
{
	if (!a || !b)
		return false;
	while (*a && *b && *a == *b) {
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static int fgp_buf_puts(char *buf, int pos, int cap, const char *s)
{
	while (*s && pos + 1 < cap)
		buf[pos++] = *s++;
	buf[pos] = '\0';
	return pos;
}

static int fgp_buf_putu32(char *buf, int pos, int cap, u32 val)
{
	char tmp[12];
	int n = 0;

	if (val == 0U)
		return fgp_buf_puts(buf, pos, cap, "0");
	while (val > 0U && n < (int)sizeof(tmp)) {
		tmp[n++] = (char)('0' + (val % 10U));
		val /= 10U;
	}
	while (n > 0 && pos + 1 < cap)
		buf[pos++] = tmp[--n];
	buf[pos] = '\0';
	return pos;
}

static void fgp_ctl0_set_enabled(bool enable)
{
	fgp_lock_ctl();
	if (fgp_resize_busy) {
		fgp_unlock_ctl();
		return;
	}

	u32 act_idx = fgp_active_idx & 1U;
	u32 shd_idx = act_idx ^ 1U;
	struct fgp_state *act = &fgp_states[act_idx];
	u32 clone_slots = act->num_slots;
	u32 clone_words = act->stride_words;
	u32 need_slots = clone_words ? (clone_slots + 1U) : 0U;
	u32 need_words = clone_words ? (need_slots * clone_words) : 0U;

	if (fgp_prepare_shadow_sync(shd_idx, need_slots, need_words) == 0) {
		act = &fgp_states[fgp_active_idx & 1U];
		struct fgp_state *shd = &fgp_states[shd_idx];
		if (shd_idx != (fgp_active_idx & 1U) &&
		    shd->slots_cap >= need_slots && shd->words_cap >= need_words) {
			fgp_copy_state_contents(shd, act, clone_slots, clone_words);
			if (enable)
				shd->flags |= FGP_FLAG_ENABLED;
			else
				shd->flags &= ~FGP_FLAG_ENABLED;
			WRITE_ONCE(act->rcu_safe, false);
			smp_store_release(&fgp_active_idx, shd_idx);
		}
	}
	fgp_unlock_ctl();
}

static long fgp_kpm_ctl0(const char *ctl_args, char *__user out_msg, int outlen)
{
	char msg[256];
	int pos = 0;

	if (ctl_args && ctl_args[0] != '\0') {
		if (fgp_streq(ctl_args, "enable"))
			fgp_ctl0_set_enabled(true);
		else if (fgp_streq(ctl_args, "disable"))
			fgp_ctl0_set_enabled(false);
		else if (fgp_streq(ctl_args, "reset"))
			fgp_handle_ctl(FGP_CTL_MAGIC | (FGP_OP_RESET_COMMIT << 16), 0ULL);
	}

	const struct fgp_state *act = fgp_reader_enter();
	u32 flags = act->flags;
	u32 mode = act->slot_mode[0];
	u32 cmode = act->caller_mode;
	u32 profs = act->active_profiles;
	fgp_reader_exit(act);

	u32 iso_cnt = READ_ONCE(fgp_iso_mapped_cnt);
	u32 nh = (u32)fgp_native_hooked[0] + (u32)fgp_native_hooked[1] +
		 (u32)fgp_native_hooked[2] + (u32)fgp_native_hooked[3];
	u32 ch = (u32)fgp_compat_hooked[0] + (u32)fgp_compat_hooked[1] +
		 (u32)fgp_compat_hooked[2] + (u32)fgp_compat_hooked[3];

	pos = fgp_buf_puts(msg, pos, sizeof(msg), "fgetpriority KPM: enabled=");
	pos = fgp_buf_putu32(msg, pos, sizeof(msg), (flags & FGP_FLAG_ENABLED) ? 1U : 0U);
	pos = fgp_buf_puts(msg, pos, sizeof(msg), " mode=");
	pos = fgp_buf_puts(msg, pos, sizeof(msg),
			   mode == FGP_MODE_ALL ? "all" : (mode == FGP_MODE_ALLOWLIST ? "allowlist" : "blacklist"));
	pos = fgp_buf_puts(msg, pos, sizeof(msg), " caller=");
	pos = fgp_buf_puts(msg, pos, sizeof(msg), cmode == FGP_CALLER_SCOPED ? "scoped" : "all");
	pos = fgp_buf_puts(msg, pos, sizeof(msg), " flags=");
	pos = fgp_buf_putu32(msg, pos, sizeof(msg), flags);
	pos = fgp_buf_puts(msg, pos, sizeof(msg), " profiles=");
	pos = fgp_buf_putu32(msg, pos, sizeof(msg), profs);
	pos = fgp_buf_puts(msg, pos, sizeof(msg), " iso_mapped=");
	pos = fgp_buf_putu32(msg, pos, sizeof(msg), iso_cnt);
	pos = fgp_buf_puts(msg, pos, sizeof(msg), " hooks=");
	pos = fgp_buf_putu32(msg, pos, sizeof(msg), nh);
	pos = fgp_buf_puts(msg, pos, sizeof(msg), "+");
	pos = fgp_buf_putu32(msg, pos, sizeof(msg), ch);
	pos = fgp_buf_puts(msg, pos, sizeof(msg),
			   "\nWebUI/HMA sync: install fgetpriority module ZIP in APM/Module tab");

	if (out_msg && outlen > 1) {
		int to_copy = pos + 1;
		if (to_copy > outlen)
			to_copy = outlen;
		msg[to_copy - 1] = '\0';
		(void)compat_copy_to_user(out_msg, msg, to_copy);
	}
	return 0;
}

/* =========================================================================
 * KPM Init & Symmetric Exit
 * ========================================================================= */

struct fgp_hook_spec {
	int native_nr;
	int compat_nr;
	int narg;
	void *native_before;
	void *compat_before;
};

static const struct fgp_hook_spec fgp_specs[4] = {
	{ FGP_NR_GETPRIORITY, FGP_COMPAT_NR_GETPRIORITY, 2, before_getpriority, before_compat_prio },
	{ FGP_NR_SETPRIORITY, FGP_COMPAT_NR_SETPRIORITY, 3, before_setpriority, before_compat_prio },
	{ FGP_NR_IOPRIO_GET,  FGP_COMPAT_NR_IOPRIO_GET,  2, before_ioprio,      before_compat_ioprio },
	{ FGP_NR_IOPRIO_SET,  FGP_COMPAT_NR_IOPRIO_SET,  3, before_ioprio,      before_compat_ioprio },
};

static void fgp_unhook_all(void)
{
	int i;

	for (i = 0; i < 4; i++) {
		if (fgp_compat_hooked[i]) {
			unhook_compat_syscalln(fgp_specs[i].compat_nr,
					       fgp_specs[i].compat_before,
					       fgp_restore_arg1_after);
			fgp_compat_hooked[i] = false;
		}
		if (fgp_native_hooked[i]) {
			unhook_syscalln(fgp_specs[i].native_nr,
					fgp_specs[i].native_before,
					fgp_restore_arg1_after);
			fgp_native_hooked[i] = false;
		}
	}
}

static long fgp_kpm_init(const char *args, const char *event, void *__user reserved)
{
	int i;
	(void)args;
	(void)event;
	(void)reserved;

	if (task_struct_offset.cred_offset < 0 || cred_offset.uid_offset < 0) {
		pr_err("missing cred/uid offsets (cred=%d uid=%d)\n",
		       (int)task_struct_offset.cred_offset, (int)cred_offset.uid_offset);
		return -EINVAL;
	}

	k_vmalloc = (fgp_vmalloc_fn)kallsyms_lookup_name("vmalloc");
	if (!k_vmalloc)
		k_vmalloc = (fgp_vmalloc_fn)kallsyms_lookup_name("vmalloc_noprof");
	k_vfree = (fgp_vfree_fn)kallsyms_lookup_name("vfree");
	if (!k_vmalloc || !k_vfree) {
		pr_err("failed to resolve vmalloc/vfree\n");
		return -ENOENT;
	}

	k_cond_resched = (fgp_cond_resched_fn)kallsyms_lookup_name("__cond_resched");
	if (!k_cond_resched)
		k_cond_resched = (fgp_cond_resched_fn)kallsyms_lookup_name("_cond_resched");
	k_msleep = (fgp_msleep_fn)kallsyms_lookup_name("msleep");

	if (fgp_alloc_core_tables() != 0) {
		pr_err("failed to allocate state tables\n");
		return -ENOMEM;
	}

	k_rcu_read_lock = (fgp_void_fn)kallsyms_lookup_name("__rcu_read_lock");
	k_rcu_read_unlock = (fgp_void_fn)kallsyms_lookup_name("__rcu_read_unlock");
	k_synchronize_rcu = (fgp_void_fn)kallsyms_lookup_name("synchronize_rcu");
	if (!k_synchronize_rcu)
		k_synchronize_rcu = (fgp_void_fn)kallsyms_lookup_name("synchronize_sched");
	k_use_kernel_rcu = (k_rcu_read_lock != NULL && k_rcu_read_unlock != NULL && k_synchronize_rcu != NULL);

	if (task_struct_offset.tgid_offset < 0)
		k_task_pid_nr_ns = (fgp_task_pid_nr_ns_fn)kallsyms_lookup_name("__task_pid_nr_ns");

	for (i = 0; i < 4; i++) {
		hook_err_t err = hook_syscalln(fgp_specs[i].native_nr,
					       fgp_specs[i].narg,
					       fgp_specs[i].native_before,
					       fgp_restore_arg1_after,
					       NULL);
		if (err != HOOK_NO_ERR) {
			pr_err("hook native syscall %d failed: %d\n", fgp_specs[i].native_nr, (int)err);
			fgp_unhook_all();
			fgp_free_core_tables();
			return -EFAULT;
		}
		fgp_native_hooked[i] = true;
	}

	if (has_config_compat) {
		for (i = 0; i < 4; i++) {
			/*
			 * On 6.8+ kernels without compat_sys_call_table, compat entries
			 * may inline-resolve to the same __arm64_sys_* address as native;
			 * skip to avoid double-hooking.
			 */
			if (!compat_sys_call_table) {
				uintptr_t c_addr = syscalln_addr(fgp_specs[i].compat_nr, 1);
				uintptr_t n_addr = syscalln_addr(fgp_specs[i].native_nr, 0);
				if (!c_addr || c_addr == n_addr)
					continue;
			}
			hook_err_t err = hook_compat_syscalln(fgp_specs[i].compat_nr,
							      fgp_specs[i].narg,
							      fgp_specs[i].compat_before,
							      fgp_restore_arg1_after,
							      NULL);
			if (err == HOOK_NO_ERR)
				fgp_compat_hooked[i] = true;
			else
				pr_warn("hook compat syscall %d failed: %d (continuing)\n",
					fgp_specs[i].compat_nr, (int)err);
		}
	}

	pr_info("loaded (wrapper=%d compat=%d rcu=%d seccomp_off=%d tgid_off=%d)\n",
		has_syscall_wrapper, has_config_compat, (int)k_use_kernel_rcu,
		(int)task_struct_offset.seccomp_offset, (int)task_struct_offset.tgid_offset);
	return 0;
}

static long fgp_kpm_exit(void *__user reserved)
{
	u32 spins = 0U;
	(void)reserved;

	fgp_unhook_all();

	/*
	 * KP's hook transit re-checks states[i] == READY before invoking afters[i],
	 * so threads inside the origin syscall will skip fgp_restore_arg1_after once
	 * unhooked. Wait for RCU grace period, in-flight callbacks, any active resize,
	 * and a short sleep to cover the narrow states[i]->blr window in KP transit.
	 */
	if (k_synchronize_rcu)
		k_synchronize_rcu();
	while (__atomic_load_n(&fgp_inflight, __ATOMIC_ACQUIRE) != 0U)
		fgp_sleepable_relax(&spins);
	while (READ_ONCE(fgp_resize_busy))
		fgp_sleepable_relax(&spins);
	if (k_msleep)
		k_msleep(50U);

	fgp_free_core_tables();

	pr_info("unloaded\n");
	return 0;
}

KPM_INIT(fgp_kpm_init);
KPM_CTL0(fgp_kpm_ctl0);
KPM_EXIT(fgp_kpm_exit);

#endif /* !FGP_KPM_HOST_TEST */
