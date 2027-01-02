// SPDX-License-Identifier: GPL-2.0-only
/*
 * fgpctl - Freestanding ARM64 control utility for fgetpriority kernel module.
 *
 * Communicates with fgetpriority.ko over the stealth root-only getpriority
 * control protocol (reply via x2, explicit profile slot via x3, atomic
 * double-buffered shadow transactions) so no /proc, /sys, or /dev node is
 * exposed and no temporary hide-all window occurs during apply.
 *
 * Build (no libc/NDK required):
 *   clang --target=aarch64-linux-gnu -fuse-ld=lld -ffreestanding -nostdlib -static -Os \
 *     -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
 *     -fno-unwind-tables -Wl,--build-id=none -o fgpctl tools/fgpctl.c
 */

#ifdef FGPCTL_HOST_TEST
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#else
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long uint64_t;
typedef long int64_t;
typedef unsigned long size_t;
#ifndef NULL
#define NULL ((void *)0)
#endif
#endif

#define MIN_APP_PROCESS_UID      10000U
#define MAX_APP_PROCESS_UID      19999U
#define APPID_COUNT              (MAX_APP_PROCESS_UID - MIN_APP_PROCESS_UID + 1U)

#define MIN_ISOLATED_PROCESS_UID 90000U
#define MAX_ISOLATED_PROCESS_UID 99999U
#define ISO_APPID_COUNT          (MAX_ISOLATED_PROCESS_UID - MIN_ISOLATED_PROCESS_UID + 1U)

#define FGP_MODE_BLACKLIST       0U
#define FGP_MODE_ALLOWLIST       1U
#define FGP_MODE_ALL             2U

#define FGP_CALLER_ALL           0U
#define FGP_CALLER_SCOPED        1U

#define FGP_FLAG_ENABLED         (1U << 0)
#define FGP_FLAG_FILTER_ISOLATED (1U << 1)
#define FGP_FLAG_FILTER_SANDBOX  (1U << 2)
#define FGP_FLAG_HIDE_CROSS_USER (1U << 3)
#define FGP_FLAG_REQUIRE_SECCOMP (1U << 4)
#define FGP_FLAG_HIDE_CGROUP     (1U << 5)
#define FGP_FLAG_HIDE_DATA       (1U << 6)

#define FGP_CTL_MAGIC            0xF6900000U
#define FGP_CTL_IN_MAGIC         0x000000005A5A0000ULL
#define FGP_CTL_ACK_MAGIC        0xA5A5000000000000ULL
#define FGP_CTL_NACK_MAGIC       0xDEAD000000000000ULL
#define FGP_CTL_RES_MASK         0xFFFFFFFF00000000ULL
#define FGP_PROTO_VERSION        4U
#define FGP_MAX_PROFILES         APPID_COUNT
#define FGP_WORD_BITS            64U
#define FGP_MAX_TARGET_WORDS     (((APPID_COUNT + 1U) + FGP_WORD_BITS - 1U) / FGP_WORD_BITS)

#define FGP_OP_PING              0x0U
#define FGP_OP_GET_STATUS        0x1U
#define FGP_OP_TX_BEGIN          0x2U
#define FGP_OP_TX_COMMIT         0x3U
#define FGP_OP_SET_MODE          0x4U
#define FGP_OP_SET_CALLER_MODE   0x5U
#define FGP_OP_SET_FLAGS         0x6U
#define FGP_OP_HIDE_ADD          0x7U
#define FGP_OP_HIDE_DEL          0x8U
#define FGP_OP_HIDE_CLEAR        0x9U
#define FGP_OP_ALLOW_ADD         0xAU
#define FGP_OP_ALLOW_DEL         0xBU
#define FGP_OP_ALLOW_CLEAR       0xCU
#define FGP_OP_SCOPE_CTL         0xDU
#define FGP_OP_EXEMPT_CTL        0xEU
#define FGP_OP_RESET_COMMIT      0xFU

#define FGP_TX_BEGIN_ZERO        0U
#define FGP_TX_BEGIN_CLONE       1U
#define FGP_TX_PENDING           1U
#define FGP_BIND_CLEAR_ALL       0xFFFFU
#define FGP_SS_TGID_ARG          0xFFFEU
#define FGP_PKG_MAP_BEGIN_ARG    0xFFFDU
#define FGP_PKG_MAP_COMMIT_ARG   0xFFFCU
#define FGP_PKG_MAP_DATAAPP_ARG_BASE 0x5000U
#define FGP_ISO_HOST_ARG_BASE        0x8000U
#define FGP_PKG_MAP_ARG_BASE         0xC000U

#define FGP_STAT_PACKED          0x0000U
#define FGP_STAT_ISO_COUNT       0x0001U
#define FGP_STAT_ISO_QUERY       0x0002U
#define FGP_STAT_PROFILE_COUNT   0x0003U
#define FGP_STAT_PKG_COUNT       0x0004U
#define FGP_STAT_CGROUP_HITS     0x0005U
#define FGP_STAT_CGROUP_ACTIVE   0x0006U
#define FGP_STAT_DATA_HITS       0x0007U
#define FGP_STAT_DATA_ACTIVE     0x0008U
#define FGP_STAT_HIDE_BASE       0x4000U
#define FGP_STAT_ALLOW_BASE      0x8000U
#define FGP_STAT_SCOPE_BASE      0xC000U

#define FGP_SUBOP_CLEAR          0U
#define FGP_SUBOP_ADD            1U
#define FGP_SUBOP_DEL            2U
#define FGP_SUBOP_TEST           3U

#define PRIO_USER                2
#define IOPRIO_WHO_USER          3

#ifndef FGPCTL_HOST_TEST

#define SYS_ioprio_get           31
#define SYS_openat               56
#define SYS_close                57
#define SYS_getdents64           61
#define SYS_read                 63
#define SYS_write                64
#define SYS_exit_group           94
#define SYS_nanosleep            101
#define SYS_getpriority          141

#define AT_FDCWD                 (-100)
#define O_RDONLY                 0

static inline long sys_call1(long nr, long a0)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory");
	return x0;
}

static inline long sys_call2(long nr, long a0, long a1)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory");
	return x0;
}

static inline long sys_call3(long nr, long a0, long a1, long a2)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2) : "memory");
	return x0;
}

static inline long sys_call4(long nr, long a0, long a1, long a2, long a3)
{
	register long x8 __asm__("x8") = nr;
	register long x0 __asm__("x0") = a0;
	register long x1 __asm__("x1") = a1;
	register long x2 __asm__("x2") = a2;
	register long x3 __asm__("x3") = a3;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
	return x0;
}

static uint64_t raw_ctl_call(uint32_t cmd, uint64_t x3_val)
{
	register long x8 __asm__("x8") = SYS_getpriority;
	register long x0 __asm__("x0") = PRIO_USER;
	register long x1 __asm__("x1") = (long)(uint64_t)cmd;
	register uint64_t x2 __asm__("x2") = FGP_CTL_IN_MAGIC;
	register uint64_t x3 __asm__("x3") = x3_val;

	__asm__ volatile("svc #0"
			 : "+r"(x0), "+r"(x2)
			 : "r"(x8), "r"(x1), "r"(x3)
			 : "memory");
	return x2;
}

static long raw_getpriority(int which, uint32_t who)
{
	return sys_call2(SYS_getpriority, (long)which, (long)(uint64_t)who);
}

static long raw_ioprio_get(int which, uint32_t who)
{
	return sys_call2(SYS_ioprio_get, (long)which, (long)(uint64_t)who);
}

static long raw_open_ro(const char *path)
{
	return sys_call4(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0);
}

static long raw_openat_ro(int dirfd, const char *path)
{
	return sys_call4(SYS_openat, dirfd, (long)path, O_RDONLY, 0);
}

static long raw_getdents64(int fd, void *buf, size_t len)
{
	return sys_call3(SYS_getdents64, fd, (long)buf, (long)len);
}

static long raw_read(int fd, void *buf, size_t len)
{
	return sys_call3(SYS_read, fd, (long)buf, (long)len);
}

static long raw_write(int fd, const void *buf, size_t len)
{
	return sys_call3(SYS_write, fd, (long)buf, (long)len);
}

static long raw_close(int fd)
{
	return sys_call1(SYS_close, fd);
}

static void raw_sleep_ms(uint32_t ms)
{
	struct {
		long tv_sec;
		long tv_nsec;
	} ts;
	ts.tv_sec = (long)(ms / 1000U);
	ts.tv_nsec = (long)((ms % 1000U) * 1000000U);
	sys_call2(SYS_nanosleep, (long)&ts, 0);
}

static void __attribute__((noreturn)) raw_exit(int code)
{
	sys_call1(SYS_exit_group, code);
	for (;;)
		;
}

void *memset(void *dst, int c, size_t n)
{
	uint8_t *p = (uint8_t *)dst;
	while (n--)
		*p++ = (uint8_t)c;
	return dst;
}

void *memcpy(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	while (n--)
		*d++ = *s++;
	return dst;
}

#else /* FGPCTL_HOST_TEST */

extern uint64_t raw_ctl_call(uint32_t cmd, uint64_t x3_val);
extern long raw_getpriority(int which, uint32_t who);
extern long raw_ioprio_get(int which, uint32_t who);
extern long raw_open_ro(const char *path);
extern long raw_read(int fd, void *buf, size_t len);
extern long raw_write(int fd, const void *buf, size_t len);
extern long raw_close(int fd);
extern void raw_sleep_ms(uint32_t ms);

#endif /* FGPCTL_HOST_TEST */

static size_t c_strlen(const char *s)
{
	size_t n = 0;
	while (s[n])
		n++;
	return n;
}

static int c_strcmp(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return (unsigned char)*a - (unsigned char)*b;
}

static void write_all(int fd, const char *s, size_t len)
{
	size_t off = 0;
	while (off < len) {
		long n = raw_write(fd, s + off, len - off);
		if (n <= 0)
			break;
		off += (size_t)n;
	}
}

static void out_str(const char *s)
{
	write_all(1, s, c_strlen(s));
}

static void err_str(const char *s)
{
	write_all(2, s, c_strlen(s));
}

static void out_i64(long v)
{
	char buf[32];
	size_t i = 0;
	uint64_t u;

	if (v < 0) {
		out_str("-");
		u = (uint64_t)(-(v + 1)) + 1ULL;
	} else {
		u = (uint64_t)v;
	}

	if (u == 0) {
		buf[i++] = '0';
	} else {
		char tmp[32];
		size_t t = 0;
		while (u > 0) {
			tmp[t++] = (char)('0' + (u % 10U));
			u /= 10U;
		}
		while (t > 0)
			buf[i++] = tmp[--t];
	}
	write_all(1, buf, i);
}

static int parse_u32(const char *s, uint32_t *out)
{
	if (!s || !*s)
		return -1;
	uint64_t v = 0;
	while (*s) {
		if (*s < '0' || *s > '9')
			return -1;
		v = v * 10ULL + (uint64_t)(*s - '0');
		if (v > 0xFFFFFFFFULL)
			return -1;
		s++;
	}
	*out = (uint32_t)v;
	return 0;
}

static uint32_t make_ctl_cmd(uint32_t op, uint32_t arg)
{
	return FGP_CTL_MAGIC | ((op & 0xFU) << 16) | (arg & 0xFFFFU);
}

static int send_ctl_val(uint32_t op, uint32_t arg, uint64_t x3, uint32_t *val_out)
{
	uint64_t reply = raw_ctl_call(make_ctl_cmd(op, arg), x3);
	if ((reply & FGP_CTL_RES_MASK) != FGP_CTL_ACK_MAGIC)
		return 0;
	if (val_out)
		*val_out = (uint32_t)(reply & 0xFFFFFFFFULL);
	return 1;
}

static int send_ctl(uint32_t op, uint32_t arg, uint64_t x3)
{
	return send_ctl_val(op, arg, x3, NULL);
}

static int send_ctl_retry_pending(uint32_t op, uint32_t arg, uint64_t x3)
{
	for (uint32_t tries = 0; tries < 165U; tries++) {
		uint32_t res = 0;
		if (!send_ctl_val(op, arg, x3, &res))
			return 0;
		if (res == 0U)
			return 1;
		if (res != FGP_TX_PENDING)
			return 0;
		uint32_t delay_ms = (tries < 25U) ? 2U : ((tries < 65U) ? 5U : 10U);
		raw_sleep_ms(delay_ms);
	}
	return 0;
}

static int begin_tx(uint32_t kind, uint32_t req_slots, uint32_t req_words)
{
	uint32_t x3 = ((req_words & 0xFFFFU) << 16) | (req_slots & 0xFFFFU);
	return send_ctl_retry_pending(FGP_OP_TX_BEGIN, kind, x3);
}

static int parse_mode(const char *s, uint32_t *out)
{
	if (c_strcmp(s, "blacklist") == 0 || c_strcmp(s, "0") == 0) {
		*out = FGP_MODE_BLACKLIST;
		return 0;
	}
	if (c_strcmp(s, "allowlist") == 0 || c_strcmp(s, "1") == 0) {
		*out = FGP_MODE_ALLOWLIST;
		return 0;
	}
	if (c_strcmp(s, "all") == 0 || c_strcmp(s, "strict") == 0 || c_strcmp(s, "2") == 0) {
		*out = FGP_MODE_ALL;
		return 0;
	}
	return -1;
}

static int parse_caller_mode(const char *s, uint32_t *out)
{
	if (c_strcmp(s, "all") == 0 || c_strcmp(s, "0") == 0) {
		*out = FGP_CALLER_ALL;
		return 0;
	}
	if (c_strcmp(s, "scoped") == 0 || c_strcmp(s, "1") == 0) {
		*out = FGP_CALLER_SCOPED;
		return 0;
	}
	return -1;
}

static int normalize_appid(uint32_t uid, uint32_t *appid_out)
{
	uint32_t appid = uid % 100000U;
	if (appid < MIN_APP_PROCESS_UID || appid > MAX_APP_PROCESS_UID)
		return -1;
	*appid_out = appid;
	return 0;
}

static int list_op_exec(const char *list_name, const char *action, const char *arg, uint32_t slot, int atomic_wrap)
{
	uint32_t appid = 0;
	int is_test = (c_strcmp(action, "test") == 0);

	if (c_strcmp(list_name, "scope") == 0 || c_strcmp(list_name, "exempt") == 0) {
		uint32_t op = (c_strcmp(list_name, "scope") == 0) ? FGP_OP_SCOPE_CTL : FGP_OP_EXEMPT_CTL;
		uint32_t subop = 0;
		uint32_t idx = 0;

		if (c_strcmp(action, "clear") == 0) {
			subop = FGP_SUBOP_CLEAR;
		} else {
			if (!arg || parse_u32(arg, &appid) != 0 || normalize_appid(appid, &appid) != 0)
				return 2;
			idx = appid - MIN_APP_PROCESS_UID;
			if (c_strcmp(action, "add") == 0)
				subop = FGP_SUBOP_ADD;
			else if (c_strcmp(action, "del") == 0)
				subop = FGP_SUBOP_DEL;
			else if (is_test)
				subop = FGP_SUBOP_TEST;
			else
				return 2;
		}

		if (is_test) {
			uint32_t hit = 0;
			if (!send_ctl_val(op, (subop << 14) | idx, slot, &hit))
				return 1;
			out_str(hit ? "1\n" : "0\n");
			return 0;
		}

		if (atomic_wrap && !begin_tx(FGP_TX_BEGIN_CLONE, slot, 0))
			return 1;
		if (!send_ctl(op, (subop << 14) | idx, slot))
			return 1;
		if (atomic_wrap && !send_ctl(FGP_OP_TX_COMMIT, 0, 0))
			return 1;
		return 0;
	}

	uint32_t op_add = 0, op_del = 0, op_clear = 0, stat_base = 0;
	if (c_strcmp(list_name, "hide") == 0) {
		op_add = FGP_OP_HIDE_ADD;
		op_del = FGP_OP_HIDE_DEL;
		op_clear = FGP_OP_HIDE_CLEAR;
		stat_base = FGP_STAT_HIDE_BASE;
	} else if (c_strcmp(list_name, "allow") == 0) {
		op_add = FGP_OP_ALLOW_ADD;
		op_del = FGP_OP_ALLOW_DEL;
		op_clear = FGP_OP_ALLOW_CLEAR;
		stat_base = FGP_STAT_ALLOW_BASE;
	} else {
		return 2;
	}

	if (is_test) {
		if (!arg || parse_u32(arg, &appid) != 0 || normalize_appid(appid, &appid) != 0)
			return 2;
		uint32_t hit = 0;
		if (!send_ctl_val(FGP_OP_GET_STATUS, stat_base + (appid - MIN_APP_PROCESS_UID), slot, &hit))
			return 1;
		out_str(hit ? "1\n" : "0\n");
		return 0;
	}

	if (atomic_wrap && !begin_tx(FGP_TX_BEGIN_CLONE, slot, 0))
		return 1;

	int ok = 0;
	if (c_strcmp(action, "clear") == 0) {
		ok = send_ctl(op_clear, 0, slot);
	} else {
		if (!arg || parse_u32(arg, &appid) != 0 || normalize_appid(appid, &appid) != 0)
			return 2;
		if (c_strcmp(action, "add") == 0)
			ok = send_ctl(op_add, appid, slot);
		else if (c_strcmp(action, "del") == 0)
			ok = send_ctl(op_del, appid, slot);
		else
			return 2;
	}

	if (!ok)
		return 1;
	if (atomic_wrap && !send_ctl(FGP_OP_TX_COMMIT, 0, 0))
		return 1;
	return 0;
}

static void prescan_line(char *line, uint32_t *max_slot, uint64_t *seen_targets, uint32_t *distinct_targets)
{
	while (*line == ' ' || *line == '\t' || *line == '\r')
		line++;
	if (*line == '\0' || *line == '#')
		return;

	char *key = line;
	char *val = NULL;
	char *p = line;
	while (*p) {
		if (*p == ' ' || *p == '\t' || *p == '=') {
			*p = '\0';
			p++;
			while (*p == ' ' || *p == '\t' || *p == '=')
				p++;
			val = p;
			break;
		}
		p++;
	}
	if (!val || !*val)
		return;
	size_t n = c_strlen(val);
	while (n > 0 && (val[n - 1] == ' ' || val[n - 1] == '\t' || val[n - 1] == '\r'))
		val[--n] = '\0';
	if (!*val)
		return;

	uint32_t num = 0;
	if (c_strcmp(key, "profile") == 0) {
		if (parse_u32(val, &num) == 0 && num <= FGP_MAX_PROFILES && num > *max_slot)
			*max_slot = num;
	} else if (c_strcmp(key, "hide") == 0 || c_strcmp(key, "allow") == 0) {
		if (parse_u32(val, &num) == 0 && normalize_appid(num, &num) == 0) {
			uint32_t idx = num - MIN_APP_PROCESS_UID;
			uint64_t bit = 1ULL << (idx & 63U);
			if ((seen_targets[idx >> 6] & bit) == 0ULL) {
				seen_targets[idx >> 6] |= bit;
				(*distinct_targets)++;
			}
		}
	}
}

static int prescan_apply_file(const char *path, uint32_t *max_slot_out, uint32_t *req_words_out)
{
	long fd = raw_open_ro(path);
	if (fd < 0)
		return -1;

	uint64_t seen_targets[FGP_MAX_TARGET_WORDS];
	memset(seen_targets, 0, sizeof(seen_targets));
	uint32_t max_slot = 0;
	uint32_t distinct_targets = 0;

	char rbuf[4096];
	char lbuf[256];
	size_t llen = 0;
	int rc = 0;

	for (;;) {
		long n = raw_read((int)fd, rbuf, sizeof(rbuf));
		if (n < 0) {
			rc = -1;
			break;
		}
		if (n == 0) {
			if (llen > 0) {
				lbuf[llen] = '\0';
				prescan_line(lbuf, &max_slot, seen_targets, &distinct_targets);
			}
			break;
		}
		for (long i = 0; i < n; i++) {
			char c = rbuf[i];
			if (c == '\n') {
				lbuf[llen] = '\0';
				prescan_line(lbuf, &max_slot, seen_targets, &distinct_targets);
				llen = 0;
			} else if (llen + 1 < sizeof(lbuf)) {
				lbuf[llen++] = c;
			}
		}
	}

	raw_close((int)fd);
	if (rc != 0)
		return -1;

	uint32_t words = (distinct_targets + 1U + 63U) / 64U;
	if (words < 1U)
		words = 1U;
	if (words > FGP_MAX_TARGET_WORDS)
		words = FGP_MAX_TARGET_WORDS;

	*max_slot_out = max_slot;
	*req_words_out = words;
	return 0;
}

static int apply_line(char *line, uint32_t *cur_slot, uint32_t req_slots, uint32_t req_words)
{
	while (*line == ' ' || *line == '\t' || *line == '\r')
		line++;
	if (*line == '\0' || *line == '#')
		return 0;

	char *key = line;
	char *val = NULL;
	char *p = line;
	while (*p) {
		if (*p == ' ' || *p == '\t' || *p == '=') {
			*p = '\0';
			p++;
			while (*p == ' ' || *p == '\t' || *p == '=')
				p++;
			val = p;
			break;
		}
		p++;
	}
	if (val) {
		size_t n = c_strlen(val);
		while (n > 0 && (val[n - 1] == ' ' || val[n - 1] == '\t' || val[n - 1] == '\r'))
			val[--n] = '\0';
	}

	/* reset inside apply just resets the shadow buffer cleanly */
	if (c_strcmp(key, "reset") == 0) {
		*cur_slot = 0;
		return begin_tx(FGP_TX_BEGIN_ZERO, req_slots, req_words) ? 0 : 1;
	}
	if (c_strcmp(key, "hide_clear") == 0)
		return send_ctl(FGP_OP_HIDE_CLEAR, 0, *cur_slot) ? 0 : 1;
	if (c_strcmp(key, "allow_clear") == 0)
		return send_ctl(FGP_OP_ALLOW_CLEAR, 0, *cur_slot) ? 0 : 1;
	if (c_strcmp(key, "scope_clear") == 0)
		return send_ctl(FGP_OP_SCOPE_CTL, FGP_SUBOP_CLEAR << 14, 0) ? 0 : 1;
	if (c_strcmp(key, "exempt_clear") == 0)
		return send_ctl(FGP_OP_EXEMPT_CTL, FGP_SUBOP_CLEAR << 14, 0) ? 0 : 1;
	if (c_strcmp(key, "bind_clear") == 0)
		return send_ctl(FGP_OP_SET_CALLER_MODE, FGP_BIND_CLEAR_ALL, 0) ? 0 : 1;

	if (!val || !*val)
		return 0;

	uint32_t num = 0;
	if (c_strcmp(key, "profile") == 0) {
		if (parse_u32(val, &num) != 0 || num > FGP_MAX_PROFILES)
			return 2;
		*cur_slot = num;
		return 0;
	}
	if (c_strcmp(key, "bind") == 0) {
		if (parse_u32(val, &num) != 0 || normalize_appid(num, &num) != 0)
			return 2;
		return send_ctl(FGP_OP_SET_CALLER_MODE, num, *cur_slot) ? 0 : 1;
	}
	if (c_strcmp(key, "mode") == 0) {
		if (parse_mode(val, &num) != 0)
			return 2;
		return send_ctl(FGP_OP_SET_MODE, num, *cur_slot) ? 0 : 1;
	}
	if (c_strcmp(key, "caller_mode") == 0) {
		if (parse_caller_mode(val, &num) != 0)
			return 2;
		return send_ctl(FGP_OP_SET_CALLER_MODE, num, 0) ? 0 : 1;
	}
	if (c_strcmp(key, "flags") == 0) {
		if (parse_u32(val, &num) != 0)
			return 2;
		return send_ctl(FGP_OP_SET_FLAGS, num, 0) ? 0 : 1;
	}
	if (c_strcmp(key, "hide") == 0)
		return list_op_exec("hide", "add", val, *cur_slot, 0);
	if (c_strcmp(key, "allow") == 0)
		return list_op_exec("allow", "add", val, *cur_slot, 0);
	if (c_strcmp(key, "scope") == 0)
		return list_op_exec("scope", "add", val, 0, 0);
	if (c_strcmp(key, "exempt") == 0)
		return list_op_exec("exempt", "add", val, 0, 0);

	return 0;
}

static int cmd_apply(const char *path)
{
	if (!send_ctl(FGP_OP_PING, FGP_PROTO_VERSION, 0)) {
		err_str("fgetpriority module offline\n");
		return 1;
	}

	uint32_t req_slots = 0;
	uint32_t req_words = 1U;
	if (prescan_apply_file(path, &req_slots, &req_words) != 0) {
		err_str("failed to open config file\n");
		return 1;
	}

	long fd = raw_open_ro(path);
	if (fd < 0) {
		err_str("failed to open config file\n");
		return 1;
	}

	if (!begin_tx(FGP_TX_BEGIN_ZERO, req_slots, req_words)) {
		raw_close((int)fd);
		err_str("failed to begin shadow transaction\n");
		return 1;
	}

	char rbuf[4096];
	char lbuf[256];
	size_t llen = 0;
	uint32_t cur_slot = 0;
	int rc = 0;

	for (;;) {
		long n = raw_read((int)fd, rbuf, sizeof(rbuf));
		if (n < 0) {
			rc = 1;
			break;
		}
		if (n == 0) {
			if (llen > 0) {
				lbuf[llen] = '\0';
				if (apply_line(lbuf, &cur_slot, req_slots, req_words) != 0)
					rc = 1;
			}
			break;
		}
		for (long i = 0; i < n; i++) {
			char c = rbuf[i];
			if (c == '\n') {
				lbuf[llen] = '\0';
				if (apply_line(lbuf, &cur_slot, req_slots, req_words) != 0) {
					rc = 1;
					break;
				}
				llen = 0;
			} else if (llen + 1 < sizeof(lbuf)) {
				lbuf[llen++] = c;
			}
		}
		if (rc != 0)
			break;
	}

	raw_close((int)fd);

	/* Atomic single-point publish ONLY if the entire shadow state built cleanly */
	if (rc == 0) {
		if (!send_ctl(FGP_OP_TX_COMMIT, 0, 0)) {
			err_str("failed to commit shadow transaction\n");
			return 1;
		}
	}
	return rc;
}

static int cmd_status(void)
{
	uint32_t packed = 0;
	if (!send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_PACKED, 0, &packed)) {
		out_str("{\"active\":false,\"backend\":\"none\"}\n");
		return 0;
	}

	uint32_t iso_mapped = 0;
	send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_ISO_COUNT, 0, &iso_mapped);
	uint32_t pkg_map = 0;
	send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_PKG_COUNT, 0, &pkg_map);
	uint32_t cgroup_hits = 0;
	send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_CGROUP_HITS, 0, &cgroup_hits);
	uint32_t cgroup_active = 0;
	send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_CGROUP_ACTIVE, 0, &cgroup_active);
	uint32_t data_hits = 0;
	send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_DATA_HITS, 0, &data_hits);
	uint32_t data_active = 0;
	send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_DATA_ACTIVE, 0, &data_active);

	uint32_t btype = (packed & 0x3U) | (((packed >> 5) & 0x3U) << 2);
	uint32_t mode = (packed >> 2) & 0x3U;
	uint32_t cmode = (packed >> 4) & 0x1U;
	uint32_t flags = (packed >> 8) & 0x7FU;
	uint32_t active_profiles = (packed >> 16) & 0xFFU;
	send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_PROFILE_COUNT, 0, &active_profiles);

	const char *backend = "unknown";
	if (btype == 1U)
		backend = "raw";
	else if (btype == 5U)
		backend = "raw-veneer";
	else if (btype == 2U)
		backend = "kprobe";
	else if (btype == 3U)
		backend = "kpm";

	out_str("{\"active\":true,\"proto\":");
	out_i64(FGP_PROTO_VERSION);
	out_str(",\"backend\":\"");
	out_str(backend);
	out_str("\",\"mode\":");
	out_i64(mode);
	out_str(",\"caller_mode\":");
	out_i64(cmode);
	out_str(",\"flags\":");
	out_i64(flags);
	out_str(",\"profiles\":");
	out_i64(active_profiles);
	out_str(",\"iso_mapped\":");
	out_i64(iso_mapped);
	out_str(",\"pkg_map\":");
	out_i64(pkg_map);
	out_str(",\"enabled\":");
	out_str((flags & FGP_FLAG_ENABLED) ? "true" : "false");
	out_str(",\"filter_isolated\":");
	out_str((flags & FGP_FLAG_FILTER_ISOLATED) ? "true" : "false");
	out_str(",\"filter_sandbox\":");
	out_str((flags & FGP_FLAG_FILTER_SANDBOX) ? "true" : "false");
	out_str(",\"hide_cross_user\":");
	out_str((flags & FGP_FLAG_HIDE_CROSS_USER) ? "true" : "false");
	out_str(",\"require_seccomp\":");
	out_str((flags & FGP_FLAG_REQUIRE_SECCOMP) ? "true" : "false");
	out_str(",\"hide_cgroup\":");
	out_str((flags & FGP_FLAG_HIDE_CGROUP) ? "true" : "false");
	out_str(",\"cgroup_active\":");
	out_str(cgroup_active ? "true" : "false");
	out_str(",\"cgroup_hits\":");
	out_i64(cgroup_hits);
	out_str(",\"hide_data\":");
	out_str((flags & FGP_FLAG_HIDE_DATA) ? "true" : "false");
	out_str(",\"data_active\":");
	out_str(data_active ? "true" : "false");
	out_str(",\"data_hits\":");
	out_i64(data_hits);
	out_str("}\n");
	return 0;
}

static int cmd_probe(const char *uid_str)
{
	uint32_t uid = 0;
	if (parse_u32(uid_str, &uid) != 0)
		return 2;

	long gp = raw_getpriority(PRIO_USER, uid);
	long io = raw_ioprio_get(IOPRIO_WHO_USER, uid);

	out_str("{\"uid\":");
	out_i64(uid);
	out_str(",\"getpriority\":");
	out_i64(gp);
	out_str(",\"ioprio_get\":");
	out_i64(io);
	out_str("}\n");
	return 0;
}

static int parse_iso_uid(uint32_t raw, uint32_t *user_out, uint32_t *app_out)
{
	uint32_t user = raw / 100000U;
	uint32_t app = raw - user * 100000U;
	if (user > 2000U || app < MIN_ISOLATED_PROCESS_UID || app > MAX_ISOLATED_PROCESS_UID)
		return -1;
	*user_out = user;
	*app_out = app;
	return 0;
}

static uint64_t ctl_fnv1a_64(const char *s, size_t len)
{
	uint64_t h = 14695981039346656037ULL;
	for (size_t i = 0; i < len; i++) {
		h ^= (uint8_t)s[i];
		h *= 1099511628211ULL;
	}
	return h;
}

#define CTL_DATA_APP_MAX 2048U
static uint64_t g_data_app_hashes[CTL_DATA_APP_MAX];
static uint32_t g_data_app_cnt = 0U;

struct ctl_dirent64 {
	uint64_t d_ino;
	int64_t  d_off;
	uint16_t d_reclen;
	uint8_t  d_type;
	char     d_name[];
};

static void ctl_data_app_record_entry(const char *name)
{
	if (!name || name[0] == '.' || (name[0] == '~' && name[1] == '~'))
		return;
	size_t i = 0;
	int has_dot = 0;
	while (name[i] && name[i] != '-') {
		char c = name[i];
		if (c == '.')
			has_dot = 1;
		else if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			   (c >= '0' && c <= '9') || c == '_'))
			return;
		i++;
	}
	if (name[i] != '-' || !has_dot || i < 3U || i > 192U)
		return;
	if (g_data_app_cnt < CTL_DATA_APP_MAX)
		g_data_app_hashes[g_data_app_cnt++] = ctl_fnv1a_64(name, i);
}

static void ctl_data_app_sort(void)
{
	uint32_t n = g_data_app_cnt;
	uint32_t gap = 1U;
	while (gap < n / 3U)
		gap = gap * 3U + 1U;
	while (gap >= 1U) {
		for (uint32_t i = gap; i < n; i++) {
			uint64_t key = g_data_app_hashes[i];
			uint32_t j = i;
			while (j >= gap && g_data_app_hashes[j - gap] > key) {
				g_data_app_hashes[j] = g_data_app_hashes[j - gap];
				j -= gap;
			}
			g_data_app_hashes[j] = key;
		}
		gap /= 3U;
	}
}

static int ctl_data_app_contains(uint64_t hash)
{
	uint32_t lo = 0U, hi = g_data_app_cnt;
	while (lo < hi) {
		uint32_t mid = lo + ((hi - lo) >> 1);
		uint64_t mh = g_data_app_hashes[mid];
		if (mh < hash)
			lo = mid + 1U;
		else if (mh > hash)
			hi = mid;
		else
			return 1;
	}
	return 0;
}

static void ctl_scan_data_app_dir(void)
{
	g_data_app_cnt = 0U;
#ifndef FGPCTL_HOST_TEST
	long root_fd = raw_open_ro("/data/app");
	if (root_fd < 0)
		return;

	char buf[4096];
	char subbuf[2048];
	for (;;) {
		long n = raw_getdents64((int)root_fd, buf, sizeof(buf));
		if (n <= 0)
			break;
		long off = 0;
		while (off < n) {
			const struct ctl_dirent64 *de = (const struct ctl_dirent64 *)(buf + off);
			if (de->d_reclen == 0)
				break;
			off += de->d_reclen;
			const char *dname = de->d_name;
			if (dname[0] == '.' && (dname[1] == '\0' || (dname[1] == '.' && dname[2] == '\0')))
				continue;
			if (dname[0] == '~' && dname[1] == '~') {
				/* Android 11+ two-level: /data/app/~~<rand>/<pkg>-<rand> */
				long sub_fd = raw_openat_ro((int)root_fd, dname);
				if (sub_fd >= 0) {
					for (;;) {
						long sn = raw_getdents64((int)sub_fd, subbuf, sizeof(subbuf));
						if (sn <= 0)
							break;
						long soff = 0;
						while (soff < sn) {
							const struct ctl_dirent64 *sde =
								(const struct ctl_dirent64 *)(subbuf + soff);
							if (sde->d_reclen == 0)
								break;
							soff += sde->d_reclen;
							ctl_data_app_record_entry(sde->d_name);
						}
					}
					raw_close((int)sub_fd);
				}
			} else {
				/* Legacy one-level: /data/app/<pkg>-<rand> */
				ctl_data_app_record_entry(dname);
			}
		}
	}
	raw_close((int)root_fd);
	ctl_data_app_sort();
#endif
}

static int sync_pkgs_line(char *line)
{
	char *p = line;
	while (*p == ' ' || *p == '\t')
		p++;
	if (*p == '\0' || *p == '#')
		return 0;

	char *pkg = p;
	while (*p && *p != ' ' && *p != '\t' && *p != '\r')
		p++;
	size_t pkg_len = (size_t)(p - pkg);
	if (pkg_len < 3U || pkg_len > 192U)
		return 0;

	while (*p == ' ' || *p == '\t')
		p++;
	char *uid_s = p;
	while (*p && *p != ' ' && *p != '\t' && *p != '\r')
		p++;
	*p = '\0';

	uint32_t raw_uid = 0, appid = 0;
	if (parse_u32(uid_s, &raw_uid) != 0 || normalize_appid(raw_uid, &appid) != 0)
		return 0;

	uint64_t h = ctl_fnv1a_64(pkg, pkg_len);
	uint32_t base = ctl_data_app_contains(h) ? FGP_PKG_MAP_DATAAPP_ARG_BASE : FGP_PKG_MAP_ARG_BASE;
	uint32_t arg = base + (appid - MIN_APP_PROCESS_UID);
	return send_ctl(FGP_OP_SET_CALLER_MODE, arg, h) ? 0 : 1;
}

static int cmd_iso_sync_pkgs(const char *path)
{
	ctl_scan_data_app_dir();

	long fd = raw_open_ro(path);
	if (fd < 0)
		return 1;

	if (!send_ctl_retry_pending(FGP_OP_SET_CALLER_MODE, FGP_PKG_MAP_BEGIN_ARG, 0ULL)) {
		raw_close((int)fd);
		return 1;
	}

	char rbuf[4096];
	char lbuf[512];
	size_t llen = 0;
	int rc = 0;

	for (;;) {
		long n = raw_read((int)fd, rbuf, sizeof(rbuf));
		if (n < 0) {
			rc = 1;
			break;
		}
		if (n == 0) {
			if (llen > 0) {
				lbuf[llen] = '\0';
				if (sync_pkgs_line(lbuf) != 0)
					rc = 1;
			}
			break;
		}
		for (long i = 0; i < n; i++) {
			char c = rbuf[i];
			if (c == '\n') {
				lbuf[llen] = '\0';
				if (sync_pkgs_line(lbuf) != 0) {
					rc = 1;
					break;
				}
				llen = 0;
			} else if (llen + 1 < sizeof(lbuf)) {
				lbuf[llen++] = c;
			}
		}
		if (rc != 0)
			break;
	}

	raw_close((int)fd);
	if (rc == 0) {
		if (!send_ctl(FGP_OP_SET_CALLER_MODE, FGP_PKG_MAP_COMMIT_ARG, 0ULL))
			return 1;
	}
	return rc;
}

static int cmd_iso(int argc, char **argv)
{
	if (argc < 3)
		return 2;
	if (c_strcmp(argv[2], "pkg-count") == 0) {
		uint32_t cnt = 0;
		if (!send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_PKG_COUNT, 0ULL, &cnt))
			return 1;
		out_i64(cnt);
		out_str("\n");
		return 0;
	}
	if (argc < 4)
		return 2;
	if (c_strcmp(argv[2], "ss-pid") == 0) {
		uint32_t pid = 0;
		if (parse_u32(argv[3], &pid) != 0)
			return 2;
		return send_ctl(FGP_OP_SET_CALLER_MODE, FGP_SS_TGID_ARG, pid) ? 0 : 1;
	}
	if (c_strcmp(argv[2], "sync-pkgs") == 0)
		return cmd_iso_sync_pkgs(argv[3]);
	uint32_t raw_iso = 0, iso_user = 0, iso_app = 0;
	if (parse_u32(argv[3], &raw_iso) != 0 || parse_iso_uid(raw_iso, &iso_user, &iso_app) != 0)
		return 2;

	if (c_strcmp(argv[2], "get") == 0) {
		uint32_t host = 0;
		if (!send_ctl_val(FGP_OP_GET_STATUS, FGP_STAT_ISO_QUERY, raw_iso, &host))
			return 1;
		out_i64(host);
		out_str("\n");
		return 0;
	}
	if (c_strcmp(argv[2], "clear") == 0) {
		uint32_t arg = FGP_ISO_HOST_ARG_BASE + (iso_app - MIN_ISOLATED_PROCESS_UID);
		uint32_t x3 = (iso_user << 16);
		return send_ctl(FGP_OP_SET_CALLER_MODE, arg, x3) ? 0 : 1;
	}
	if (c_strcmp(argv[2], "set") == 0 && argc >= 5) {
		uint32_t host_app = 0;
		if (parse_u32(argv[4], &host_app) != 0 || normalize_appid(host_app, &host_app) != 0)
			return 2;
		uint32_t arg = FGP_ISO_HOST_ARG_BASE + (iso_app - MIN_ISOLATED_PROCESS_UID);
		uint32_t x3 = (iso_user << 16) | host_app;
		return send_ctl(FGP_OP_SET_CALLER_MODE, arg, x3) ? 0 : 1;
	}
	return 2;
}

int fgpctl_main(int argc, char **argv)
{
	if (argc < 2) {
		err_str("usage: fgpctl <ping|status|reset|mode|caller-mode|flags|hide|allow|scope|exempt|bind|iso|apply|probe>\n");
		return 2;
	}

	const char *cmd = argv[1];

	if (c_strcmp(cmd, "ping") == 0) {
		uint32_t ver = 0;
		int ok = send_ctl_val(FGP_OP_PING, FGP_PROTO_VERSION, 0, &ver);
		out_str(ok ? "ok\n" : "offline\n");
		return ok ? 0 : 1;
	}
	if (c_strcmp(cmd, "status") == 0)
		return cmd_status();
	if (c_strcmp(cmd, "reset") == 0)
		return send_ctl_retry_pending(FGP_OP_RESET_COMMIT, 0, 0) ? 0 : 1;
	if (c_strcmp(cmd, "mode") == 0 && argc >= 3) {
		uint32_t m = 0;
		if (parse_mode(argv[2], &m) != 0)
			return 2;
		if (!begin_tx(FGP_TX_BEGIN_CLONE, 0, 0))
			return 1;
		if (!send_ctl(FGP_OP_SET_MODE, m, 0))
			return 1;
		return send_ctl(FGP_OP_TX_COMMIT, 0, 0) ? 0 : 1;
	}
	if (c_strcmp(cmd, "caller-mode") == 0 && argc >= 3) {
		uint32_t cm = 0;
		if (parse_caller_mode(argv[2], &cm) != 0)
			return 2;
		if (!begin_tx(FGP_TX_BEGIN_CLONE, 0, 0))
			return 1;
		if (!send_ctl(FGP_OP_SET_CALLER_MODE, cm, 0))
			return 1;
		return send_ctl(FGP_OP_TX_COMMIT, 0, 0) ? 0 : 1;
	}
	if (c_strcmp(cmd, "flags") == 0 && argc >= 3) {
		uint32_t fl = 0;
		if (parse_u32(argv[2], &fl) != 0)
			return 2;
		if (!begin_tx(FGP_TX_BEGIN_CLONE, 0, 0))
			return 1;
		if (!send_ctl(FGP_OP_SET_FLAGS, fl, 0))
			return 1;
		return send_ctl(FGP_OP_TX_COMMIT, 0, 0) ? 0 : 1;
	}
	if (c_strcmp(cmd, "bind") == 0 && argc >= 3) {
		if (c_strcmp(argv[2], "clear") == 0) {
			if (!begin_tx(FGP_TX_BEGIN_CLONE, 0, 0))
				return 1;
			if (!send_ctl(FGP_OP_SET_CALLER_MODE, FGP_BIND_CLEAR_ALL, 0))
				return 1;
			return send_ctl(FGP_OP_TX_COMMIT, 0, 0) ? 0 : 1;
		}
		uint32_t appid = 0, slot = 0;
		if (argc < 4 || parse_u32(argv[2], &appid) != 0 || normalize_appid(appid, &appid) != 0 ||
		    parse_u32(argv[3], &slot) != 0 || slot > FGP_MAX_PROFILES)
			return 2;
		if (!begin_tx(FGP_TX_BEGIN_CLONE, slot, 0))
			return 1;
		if (!send_ctl(FGP_OP_SET_CALLER_MODE, appid, slot))
			return 1;
		return send_ctl(FGP_OP_TX_COMMIT, 0, 0) ? 0 : 1;
	}
	if ((c_strcmp(cmd, "hide") == 0 || c_strcmp(cmd, "allow") == 0 ||
	     c_strcmp(cmd, "scope") == 0 || c_strcmp(cmd, "exempt") == 0) && argc >= 3) {
		return list_op_exec(cmd, argv[2], argc >= 4 ? argv[3] : NULL, 0, 1);
	}
	if (c_strcmp(cmd, "iso") == 0)
		return cmd_iso(argc, argv);
	if (c_strcmp(cmd, "apply") == 0 && argc >= 3)
		return cmd_apply(argv[2]);
	if (c_strcmp(cmd, "probe") == 0 && argc >= 3)
		return cmd_probe(argv[2]);

	err_str("unknown or incomplete command\n");
	return 2;
}

#ifndef FGPCTL_HOST_TEST
void _c_start(long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)(sp + 1);
	raw_exit(fgpctl_main(argc, argv));
}

__asm__(
	".text\n"
	".global _start\n"
	".type _start, %function\n"
	"_start:\n"
	"mov x0, sp\n"
	"b _c_start\n"
);
#endif
