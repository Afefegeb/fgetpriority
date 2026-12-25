// SPDX-License-Identifier: GPL-2.0-only
/*
 * fgp_zygisk.cpp - Minimal system_server Zygote-socket bridge for fgetpriority.
 *
 * Architecture:
 *   - Regular app processes: preAppSpecialize() immediately requests
 *     DLCLOSE_MODULE_LIBRARY with zero hooks, zero threads, zero PT_TLS,
 *     zero Seccomp.
 *   - system_server only:
 *       * preServerSpecialize() opens one persistent root companion socket.
 *       * postServerSpecialize() creates a pthread_key (no PT_TLS segment) and
 *         installs read-only PLT hooks on libandroid_runtime.so (and close on
 *         libjavacore.so) to passively inspect Zygote/USAP launch arguments.
 *       * Whenever --setuid=9xxxx (isolatedProcess or app_zygote) is observed,
 *         system_server synchronously notifies the root companion BEFORE
 *         forwarding the final chunk to zygote64 (0 TOCTOU race), rolling back
 *         parser state on EINTR / partial writes so the stream never desyncs.
 *       * Root companion resolves the unforgeable host appId in priority order:
 *         stat(app_data_dir) -> --package-name= -> data_dir basename -> nice_name,
 *         pushes a single lock-free control op to fgetpriority.ko, and keeps a
 *         64-entry replay cache to survive early-boot races or WebUI ko reloads.
 *
 * Works even under strict Zygisk "Enforce DenyList" (0 injection into target
 * apps) because system_server is never on the DenyList.
 *
 * Optional kill-switch: create /data/adb/fgetpriority/disable_zygisk to disable
 * system_server hooking on next boot.
 */

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef FGP_ZYGISK_HOST_TEST
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>
#include "zygisk.hpp"
#endif

namespace fgp_iso {

static constexpr uint32_t kMinAppUid          = 10000U;
static constexpr uint32_t kMaxAppUid          = 19999U;
static constexpr uint32_t kMinIsoUid          = 90000U;
static constexpr uint32_t kMaxIsoUid          = 99999U;
static constexpr uint32_t kUserOffset         = 100000U;

static constexpr uint32_t kFgpCtlMagic        = 0xF6900000U;
static constexpr uint32_t kFgpOpGetStatus     = 0x1U;
static constexpr uint32_t kFgpOpSetCallerMode = 0x5U;
static constexpr uint32_t kFgpStatIsoCount    = 0x0001U;
static constexpr uint32_t kFgpIsoHostArgBase  = 0x8000U;
static constexpr uint64_t kFgpCtlInMagic      = 0x000000005A5A0000ULL;
static constexpr uint64_t kFgpCtlAckMagic     = 0xA5A5000000000000ULL;
static constexpr uint64_t kFgpCtlResMask      = 0xFFFFFFFF00000000ULL;

static constexpr uint32_t kReportFlagChildZygote = 1U << 0;

struct IsoReport {
    uint32_t seq;
    uint32_t iso_uid;
    uint32_t flags;
    char package_name[192];
    char app_data_dir[256];
    char nice_name[256];
};

static inline bool is_regular_appid(uint32_t app) {
    return app >= kMinAppUid && app <= kMaxAppUid;
}

static inline bool is_isolated_appid(uint32_t app) {
    return app >= kMinIsoUid && app <= kMaxIsoUid;
}

static inline bool ascii_contains_ci(const char *hay, const char *needle) {
    if (!hay || !needle || !needle[0]) return false;
    for (size_t i = 0; hay[i] != '\0'; i++) {
        size_t j = 0;
        while (needle[j] != '\0' && hay[i + j] != '\0') {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + ('a' - 'A'));
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + ('a' - 'A'));
            if (a != b) break;
            j++;
        }
        if (needle[j] == '\0') return true;
    }
    return false;
}

static inline bool is_zygote_sock_name(const char *path, size_t len) {
    if (!path || len == 0) return false;
    /* Handle Linux abstract socket leading NUL byte */
    if (path[0] == '\0') {
        path++;
        len--;
    }
    char buf[128];
    size_t n = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
    size_t i = 0;
    for (; i < n && path[i] != '\0'; i++) buf[i] = path[i];
    buf[i] = '\0';
    /* Match /dev/socket/zygote*, /dev/socket/usap*, @...WebViewZygoteInit/..., @...AppZygoteInit/... */
    return ascii_contains_ci(buf, "zygote") || ascii_contains_ci(buf, "usap");
}

static bool parse_nonneg_int(const char *s, size_t len, int32_t *out) {
    if (!s || len == 0 || len > 10) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        v = v * 10ULL + static_cast<uint64_t>(s[i] - '0');
        if (v > 0x7FFFFFFFULL) return false;
    }
    *out = static_cast<int32_t>(v);
    return true;
}

static void copy_bounded(char *dst, size_t cap, const char *src, size_t len) {
    if (cap == 0) return;
    size_t n = len < cap - 1 ? len : cap - 1;
    if (n > 0) std::memcpy(dst, src, n);
    dst[n] = '\0';
}

/*
 * Extract candidate package name from nice_name (e.g. "com.foo.bar:isolated" ->
 * "com.foo.bar"; for child zygote "com.foo.bar_zygote" -> "com.foo.bar").
 */
static bool extract_pkg_from_nice_name(const char *nice_name, bool is_child_zygote,
                                       char *out, size_t cap) {
    if (!nice_name || nice_name[0] == '\0' || cap == 0) return false;
    const char *colon = std::strchr(nice_name, ':');
    size_t len = colon ? static_cast<size_t>(colon - nice_name) : std::strlen(nice_name);
    if (is_child_zygote && len > 7 && std::memcmp(nice_name + len - 7, "_zygote", 7) == 0) {
        len -= 7;
    }
    if (len == 0 || len >= cap) return false;
    std::memcpy(out, nice_name, len);
    out[len] = '\0';
    return true;
}

/* Extract package basename from "/data/user/0/com.foo.bar" or "/data/data/com.foo.bar". */
static bool extract_pkg_from_data_dir(const char *dir, char *out, size_t cap) {
    if (!dir || dir[0] != '/' || cap == 0) return false;
    size_t len = std::strlen(dir);
    while (len > 1 && dir[len - 1] == '/') len--;
    size_t pos = len;
    while (pos > 0 && dir[pos - 1] != '/') pos--;
    size_t plen = len - pos;
    if (plen == 0 || plen >= cap) return false;
    std::memcpy(out, dir + pos, plen);
    out[plen] = '\0';
    return true;
}

/*
 * Bounded, allocation-free incremental parser for AOSP ZygoteProcess wire
 * protocol: "<argc>\n<arg0>\n...<arg_{argc-1}>\n".
 */
struct StreamParser {
    int32_t remaining = 0;
    int32_t uid = -1;
    uint32_t flags = 0;
    char package_name[192] = {};
    char app_data_dir[256] = {};
    char nice_name[256] = {};
    char line[512] = {};
    size_t line_len = 0;
    bool line_overflow = false;

    void reset_msg() {
        remaining = 0;
        uid = -1;
        flags = 0;
        package_name[0] = '\0';
        app_data_dir[0] = '\0';
        nice_name[0] = '\0';
    }

    void reset_all() {
        reset_msg();
        line_len = 0;
        line_overflow = false;
    }

    template <typename EmitFn>
    void handle_line(const char *s, size_t len, EmitFn &&emit) {
        while (len > 0 && s[len - 1] == '\r') len--;
        if (remaining <= 0) {
            int32_t argc = 0;
            if (parse_nonneg_int(s, len, &argc) && argc >= 1 && argc <= 512) {
                reset_msg();
                remaining = argc;
            }
            return;
        }

        static constexpr size_t kSetuidLen      = sizeof("--setuid=") - 1;
        static constexpr size_t kPkgNameLen     = sizeof("--package-name=") - 1;
        static constexpr size_t kAppDataDirLen  = sizeof("--app-data-dir=") - 1;
        static constexpr size_t kNiceNameLen    = sizeof("--nice-name=") - 1;
        static constexpr size_t kChildZygoteLen = sizeof("--start-child-zygote") - 1;

        if (len > kSetuidLen && std::memcmp(s, "--setuid=", kSetuidLen) == 0) {
            int32_t v = -1;
            if (parse_nonneg_int(s + kSetuidLen, len - kSetuidLen, &v)) uid = v;
        } else if (len > kPkgNameLen && std::memcmp(s, "--package-name=", kPkgNameLen) == 0) {
            copy_bounded(package_name, sizeof(package_name), s + kPkgNameLen, len - kPkgNameLen);
        } else if (len > kAppDataDirLen && std::memcmp(s, "--app-data-dir=", kAppDataDirLen) == 0) {
            copy_bounded(app_data_dir, sizeof(app_data_dir), s + kAppDataDirLen, len - kAppDataDirLen);
        } else if (len > kNiceNameLen && std::memcmp(s, "--nice-name=", kNiceNameLen) == 0) {
            copy_bounded(nice_name, sizeof(nice_name), s + kNiceNameLen, len - kNiceNameLen);
        } else if (len == kChildZygoteLen && std::memcmp(s, "--start-child-zygote", kChildZygoteLen) == 0) {
            flags |= kReportFlagChildZygote;
        }

        remaining--;
        if (remaining == 0) {
            emit_if_isolated(emit);
            reset_msg();
        }
    }

    template <typename EmitFn>
    void emit_if_isolated(EmitFn &&emit) {
        if (uid >= 0) {
            uint32_t app = static_cast<uint32_t>(uid) % kUserOffset;
            if (is_isolated_appid(app)) {
                IsoReport rep{};
                rep.iso_uid = static_cast<uint32_t>(uid);
                rep.flags = flags;
                std::memcpy(rep.package_name, package_name, sizeof(rep.package_name));
                std::memcpy(rep.app_data_dir, app_data_dir, sizeof(rep.app_data_dir));
                std::memcpy(rep.nice_name, nice_name, sizeof(rep.nice_name));
                emit(rep);
            }
        }
    }

    template <typename EmitFn>
    void feed(const char *data, size_t len, EmitFn &&emit) {
        if (!data || len == 0) return;
        for (size_t i = 0; i < len; i++) {
            char c = data[i];
            if (c == '\n') {
                if (!line_overflow) {
                    line[line_len] = '\0';
                    handle_line(line, line_len, emit);
                } else {
                    /* Oversized argument line still consumes 1 arg slot safely */
                    if (remaining > 0) {
                        remaining--;
                        if (remaining == 0) {
                            emit_if_isolated(emit);
                            reset_msg();
                        }
                    }
                }
                line_len = 0;
                line_overflow = false;
            } else if (!line_overflow) {
                if (line_len + 1 < sizeof(line)) {
                    line[line_len++] = c;
                } else {
                    line_overflow = true;
                }
            }
        }
    }
};

} // namespace fgp_iso

#ifndef FGP_ZYGISK_HOST_TEST

namespace {

using namespace fgp_iso;

static constexpr const char *kDisableFlagPath  = "/data/adb/fgetpriority/disable_zygisk";
static constexpr const char *kPackagesListPath = "/data/system/packages.list";
static constexpr int kFdCacheSize              = 8192;
static constexpr int kMaxTrackedZygoteFds      = 64;
static constexpr int kCompanionTimeoutMs       = 250;
static constexpr uint32_t kMaxConsecutiveTimeouts = 8;
static constexpr size_t kReplayCacheMax        = 64;

enum FdClass : uint8_t {
    kFdUnknown = 0,
    kFdIgnore  = 1,
    kFdZygote  = 2,
};

enum class IoResult : uint8_t {
    kOk = 0,
    kTimeout = 1,
    kBroken = 2,
};

struct TrackedSlot {
    bool active;
    int fd;
    uint64_t last_used;
    StreamParser parser;
};

static int g_comp_fd = -1;
static uint32_t g_report_seq = 0;
static uint32_t g_unacked = 0;
static uint64_t g_use_seq = 0;
static pthread_mutex_t g_ipc_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_fd_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_fd_class[kFdCacheSize];
static TrackedSlot g_slots[kMaxTrackedZygoteFds];

/* Lazy pthread_key created ONLY in system_server (zero PT_TLS segment in ELF!) */
static pthread_key_t g_in_hook_key;
static bool g_in_hook_key_ready = false;

static int (*g_orig_connect)(int, const struct sockaddr *, socklen_t) = nullptr;
static int (*g_orig_socket_local_client_connect)(int, const char *, int, int) = nullptr;
static int (*g_orig_javacore_connect)(int, const struct sockaddr *, socklen_t) = nullptr;
static int (*g_orig_close)(int) = nullptr;
static int (*g_orig_javacore_close)(int) = nullptr;
static int (*g_orig_runtime_fdsan_close)(int, uint64_t) = nullptr;
static int (*g_orig_javacore_fdsan_close)(int, uint64_t) = nullptr;
using SendFdVecFn = ssize_t (*)(int, const void *, size_t, const void *);
static SendFdVecFn g_orig_send_fd_vec_bfd = nullptr;
static SendFdVecFn g_orig_send_fd_vec_int = nullptr;
static ssize_t (*g_orig_sendmsg)(int, const struct msghdr *, int) = nullptr;
static ssize_t (*g_orig_send)(int, const void *, size_t, int) = nullptr;
static ssize_t (*g_orig_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t) = nullptr;
static ssize_t (*g_orig_write)(int, const void *, size_t) = nullptr;
static ssize_t (*g_orig_writev)(int, const struct iovec *, int) = nullptr;

static inline bool fast_ignore_fd(int fd) {
    return fd < 0 ||
           __atomic_load_n(&g_comp_fd, __ATOMIC_ACQUIRE) < 0 ||
           (fd < kFdCacheSize &&
            __atomic_load_n(&g_fd_class[fd], __ATOMIC_ACQUIRE) == kFdIgnore);
}

struct ReentryGuard {
    bool entered = false;

    ReentryGuard() {
        if (!g_in_hook_key_ready) return;
        if (pthread_getspecific(g_in_hook_key) != nullptr) return;
        pthread_setspecific(g_in_hook_key, reinterpret_cast<void *>(1));
        entered = true;
    }

    ~ReentryGuard() {
        if (entered) pthread_setspecific(g_in_hook_key, nullptr);
    }
};

static IoResult write_all_timeout(int fd, const void *buf, size_t len, int timeout_ms) {
    const auto *p = static_cast<const uint8_t *>(buf);
    size_t off = 0;
    while (off < len) {
        pollfd pfd{fd, POLLOUT, 0};
        int r = poll(&pfd, 1, timeout_ms);
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) return IoResult::kTimeout;
        if (r < 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return IoResult::kBroken;
        ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return IoResult::kBroken;
        off += static_cast<size_t>(n);
    }
    return IoResult::kOk;
}

static IoResult read_all_timeout(int fd, void *buf, size_t len, int timeout_ms) {
    auto *p = static_cast<uint8_t *>(buf);
    size_t off = 0;
    while (off < len) {
        pollfd pfd{fd, POLLIN, 0};
        int r = poll(&pfd, 1, timeout_ms);
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) return IoResult::kTimeout;
        if (r < 0) return IoResult::kBroken;
        ssize_t n = recv(fd, p + off, len - off, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return IoResult::kBroken;
        off += static_cast<size_t>(n);
    }
    return IoResult::kOk;
}

static void report_to_companion(IsoReport rep) {
    pthread_mutex_lock(&g_ipc_mu);
    int cfd = __atomic_load_n(&g_comp_fd, __ATOMIC_ACQUIRE);
    if (cfd >= 0) {
        rep.seq = ++g_report_seq;
        IoResult wr = write_all_timeout(cfd, &rep, sizeof(rep), kCompanionTimeoutMs);
        if (wr != IoResult::kOk) {
            /* Partial/failed write desynchronizes stream; close cleanly */
            close(cfd);
            __atomic_store_n(&g_comp_fd, -1, __ATOMIC_RELEASE);
            g_unacked = 0;
            pthread_mutex_unlock(&g_ipc_mu);
            return;
        }

        /* Drain any late ACKs from earlier transient timeouts until we see rep.seq */
        for (;;) {
            uint32_t ack_seq = 0;
            IoResult rd = read_all_timeout(cfd, &ack_seq, sizeof(ack_seq), kCompanionTimeoutMs);
            if (rd == IoResult::kOk) {
                g_unacked = 0;
                if (ack_seq == rep.seq) break;
                if (ack_seq > rep.seq) {
                    close(cfd);
                    __atomic_store_n(&g_comp_fd, -1, __ATOMIC_RELEASE);
                    break;
                }
                continue;
            }
            if (rd == IoResult::kBroken || ++g_unacked >= kMaxConsecutiveTimeouts) {
                close(cfd);
                __atomic_store_n(&g_comp_fd, -1, __ATOMIC_RELEASE);
                g_unacked = 0;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_ipc_mu);
}

static TrackedSlot *find_or_alloc_slot_locked(int fd) {
    TrackedSlot *empty = nullptr;
    TrackedSlot *lru_idle = nullptr;
    TrackedSlot *lru_any = nullptr;

    for (int i = 0; i < kMaxTrackedZygoteFds; i++) {
        if (g_slots[i].active && g_slots[i].fd == fd) {
            g_slots[i].last_used = ++g_use_seq;
            return &g_slots[i];
        }
        if (!g_slots[i].active) {
            if (!empty) empty = &g_slots[i];
        } else {
            if (g_slots[i].parser.remaining == 0 &&
                (!lru_idle || g_slots[i].last_used < lru_idle->last_used)) {
                lru_idle = &g_slots[i];
            }
            if (!lru_any || g_slots[i].last_used < lru_any->last_used) {
                lru_any = &g_slots[i];
            }
        }
    }

    TrackedSlot *victim = empty ? empty : (lru_idle ? lru_idle : lru_any);
    victim->active = true;
    victim->fd = fd;
    victim->last_used = ++g_use_seq;
    victim->parser.reset_all();
    return victim;
}

static TrackedSlot *find_slot_locked(int fd) {
    for (int i = 0; i < kMaxTrackedZygoteFds; i++) {
        if (g_slots[i].active && g_slots[i].fd == fd) {
            return &g_slots[i];
        }
    }
    return nullptr;
}

static void drop_fd_locked(int fd) {
    if (fd >= 0 && fd < kFdCacheSize)
        __atomic_store_n(&g_fd_class[fd], kFdUnknown, __ATOMIC_RELEASE);
    for (int i = 0; i < kMaxTrackedZygoteFds; i++) {
        if (g_slots[i].active && g_slots[i].fd == fd) {
            g_slots[i].active = false;
            g_slots[i].fd = 0;
            g_slots[i].parser.reset_all();
        }
    }
}

static bool probe_is_zygote_fd(int fd) {
    struct sockaddr_un sun{};
    socklen_t slen = sizeof(sun);
    if (getpeername(fd, reinterpret_cast<struct sockaddr *>(&sun), &slen) != 0)
        return false;
    if (sun.sun_family != AF_UNIX || slen <= offsetof(struct sockaddr_un, sun_path))
        return false;
    size_t plen = static_cast<size_t>(slen - offsetof(struct sockaddr_un, sun_path));
    return is_zygote_sock_name(sun.sun_path, plen);
}

/*
 * Fast-path lock-free filter + transactional StreamParser snapshot:
 *   - Non-zygote fds (99.99% of calls) exit on a single atomic byte load.
 *   - Zygote fds snapshot StreamParser before the write syscall and deliver
 *     completed IsoReports synchronously before zygote64 can fork (0 race).
 *   - If the write returns EINTR/error or a partial byte count, finish() rolls
 *     back to the snapshot (replaying only the actually-sent prefix) so retries
 *     never double-feed or corrupt `remaining`.
 */
struct WriteSession {
    bool tracked = false;
    size_t total_len = 0;
    StreamParser saved_parser;

    void begin(int fd, const struct iovec *iov, size_t iovcnt) {
        if (fd < 0 || !iov || iovcnt == 0) return;
        if (__atomic_load_n(&g_comp_fd, __ATOMIC_ACQUIRE) < 0) return;

        /* Lock-free fast path for cached non-zygote fds */
        if (fd < kFdCacheSize) {
            uint8_t cls = __atomic_load_n(&g_fd_class[fd], __ATOMIC_ACQUIRE);
            if (cls == kFdIgnore) return;
        }

        size_t total = 0;
        for (size_t i = 0; i < iovcnt; i++) {
            if (iov[i].iov_base && iov[i].iov_len > 0) total += iov[i].iov_len;
        }
        if (total == 0) return;

        IsoReport pending[4];
        size_t pending_cnt = 0;

        pthread_mutex_lock(&g_fd_mu);
        uint8_t cls = (fd < kFdCacheSize)
            ? __atomic_load_n(&g_fd_class[fd], __ATOMIC_RELAXED)
            : kFdUnknown;
        if (cls == kFdUnknown) {
            bool is_z = probe_is_zygote_fd(fd);
            cls = is_z ? kFdZygote : kFdIgnore;
            if (fd < kFdCacheSize)
                __atomic_store_n(&g_fd_class[fd], cls, __ATOMIC_RELEASE);
        }
        if (cls == kFdZygote) {
            TrackedSlot *slot = find_or_alloc_slot_locked(fd);
            saved_parser = slot->parser;
            tracked = true;
            total_len = total;
            for (size_t i = 0; i < iovcnt; i++) {
                if (!iov[i].iov_base || iov[i].iov_len == 0) continue;
                slot->parser.feed(static_cast<const char *>(iov[i].iov_base), iov[i].iov_len,
                                  [&](const IsoReport &rep) {
                                      if (pending_cnt < 4) pending[pending_cnt++] = rep;
                                  });
            }
        }
        pthread_mutex_unlock(&g_fd_mu);

        for (size_t i = 0; i < pending_cnt; i++) {
            report_to_companion(pending[i]);
        }
    }

    void finish(int fd, const struct iovec *iov, size_t iovcnt, ssize_t rc) {
        if (!tracked) return;
        if (rc >= 0 && static_cast<size_t>(rc) == total_len) return;

        /* EINTR, error, or partial write: roll back and replay only the sent prefix */
        pthread_mutex_lock(&g_fd_mu);
        TrackedSlot *slot = find_slot_locked(fd);
        if (slot) {
            slot->parser = saved_parser;
            if (rc > 0) {
                size_t left = static_cast<size_t>(rc);
                for (size_t i = 0; i < iovcnt && left > 0; i++) {
                    if (!iov[i].iov_base || iov[i].iov_len == 0) continue;
                    size_t take = iov[i].iov_len < left ? iov[i].iov_len : left;
                    slot->parser.feed(static_cast<const char *>(iov[i].iov_base), take,
                                      [](const IsoReport &) {});
                    left -= take;
                }
            }
        }
        pthread_mutex_unlock(&g_fd_mu);
    }
};

static void on_fd_connected(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    if (fd < 0 || !addr) return;
    ReentryGuard guard;
    if (!guard.entered) return;

    bool is_z = false;
    if (addr->sa_family == AF_UNIX && addrlen > offsetof(struct sockaddr_un, sun_path)) {
        const auto *sun = reinterpret_cast<const struct sockaddr_un *>(addr);
        size_t plen = static_cast<size_t>(addrlen - offsetof(struct sockaddr_un, sun_path));
        is_z = is_zygote_sock_name(sun->sun_path, plen);
    }

    pthread_mutex_lock(&g_fd_mu);
    drop_fd_locked(fd);
    if (fd < kFdCacheSize)
        __atomic_store_n(&g_fd_class[fd], is_z ? kFdZygote : kFdIgnore, __ATOMIC_RELEASE);
    if (is_z) (void)find_or_alloc_slot_locked(fd);
    pthread_mutex_unlock(&g_fd_mu);
}

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    int rc = g_orig_connect(fd, addr, addrlen);
    int saved_errno = errno;
    if (rc == 0 || saved_errno == EINPROGRESS) {
        on_fd_connected(fd, addr, addrlen);
    }
    errno = saved_errno;
    return rc;
}

static void on_fd_connected_name(int fd, const char *name) {
    if (fd < 0 || !name) return;
    ReentryGuard guard;
    if (!guard.entered) return;

    bool is_z = is_zygote_sock_name(name, std::strlen(name));
    pthread_mutex_lock(&g_fd_mu);
    drop_fd_locked(fd);
    if (fd < kFdCacheSize)
        __atomic_store_n(&g_fd_class[fd], is_z ? kFdZygote : kFdIgnore, __ATOMIC_RELEASE);
    if (is_z) (void)find_or_alloc_slot_locked(fd);
    pthread_mutex_unlock(&g_fd_mu);
}

static int hook_socket_local_client_connect(int fd, const char *name,
                                            int namespaceId, int type) {
    int rc = g_orig_socket_local_client_connect(fd, name, namespaceId, type);
    int saved_errno = errno;
    if (rc >= 0 || saved_errno == EINPROGRESS) {
        on_fd_connected_name(fd, name);
    }
    errno = saved_errno;
    return rc;
}

static int hook_javacore_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    int rc = g_orig_javacore_connect(fd, addr, addrlen);
    int saved_errno = errno;
    if (rc == 0 || saved_errno == EINPROGRESS) {
        on_fd_connected(fd, addr, addrlen);
    }
    errno = saved_errno;
    return rc;
}

static void on_fd_closing(int fd) {
    if (fd < 0 || __atomic_load_n(&g_comp_fd, __ATOMIC_ACQUIRE) < 0) return;
    if (fd < kFdCacheSize &&
        __atomic_load_n(&g_fd_class[fd], __ATOMIC_ACQUIRE) == kFdUnknown) {
        return;
    }
    pthread_mutex_lock(&g_fd_mu);
    drop_fd_locked(fd);
    pthread_mutex_unlock(&g_fd_mu);
}

static int hook_close(int fd) {
    {
        ReentryGuard guard;
        if (guard.entered) on_fd_closing(fd);
    }
    return g_orig_close(fd);
}

static int hook_javacore_close(int fd) {
    {
        ReentryGuard guard;
        if (guard.entered) on_fd_closing(fd);
    }
    return g_orig_javacore_close(fd);
}

static int hook_runtime_fdsan_close(int fd, uint64_t tag) {
    {
        ReentryGuard guard;
        if (guard.entered) on_fd_closing(fd);
    }
    return g_orig_runtime_fdsan_close(fd, tag);
}

static int hook_javacore_fdsan_close(int fd, uint64_t tag) {
    {
        ReentryGuard guard;
        if (guard.entered) on_fd_closing(fd);
    }
    return g_orig_javacore_fdsan_close(fd, tag);
}

static ssize_t dispatch_sendmsg(int fd, const struct msghdr *msg, int flags,
                                ssize_t (*orig_fn)(int, const struct msghdr *, int)) {
    if (fast_ignore_fd(fd) || !msg || !msg->msg_iov || msg->msg_iovlen <= 0) {
        return orig_fn(fd, msg, flags);
    }
    ssize_t rc = -1;
    int saved_errno = 0;
    {
        ReentryGuard guard;
        WriteSession sess;
        if (guard.entered) {
            sess.begin(fd, msg->msg_iov, static_cast<size_t>(msg->msg_iovlen));
        }
        rc = orig_fn(fd, msg, flags);
        saved_errno = errno;
        if (guard.entered) {
            sess.finish(fd, msg->msg_iov, static_cast<size_t>(msg->msg_iovlen), rc);
        }
    }
    errno = saved_errno;
    return rc;
}

static ssize_t dispatch_send_fd_vec(int fd, const void *data, size_t len,
                                    const void *fds_vec, SendFdVecFn orig_fn) {
    if (fast_ignore_fd(fd) || !data || len == 0) {
        return orig_fn(fd, data, len, fds_vec);
    }
    ssize_t rc = -1;
    int saved_errno = 0;
    {
        ReentryGuard guard;
        struct iovec iov{const_cast<void *>(data), len};
        WriteSession sess;
        if (guard.entered) sess.begin(fd, &iov, 1);
        rc = orig_fn(fd, data, len, fds_vec);
        saved_errno = errno;
        if (guard.entered) sess.finish(fd, &iov, 1, rc);
    }
    errno = saved_errno;
    return rc;
}

static ssize_t hook_send_fd_vec_bfd(int fd, const void *data, size_t len, const void *fds_vec) {
    return dispatch_send_fd_vec(fd, data, len, fds_vec, g_orig_send_fd_vec_bfd);
}

static ssize_t hook_send_fd_vec_int(int fd, const void *data, size_t len, const void *fds_vec) {
    return dispatch_send_fd_vec(fd, data, len, fds_vec, g_orig_send_fd_vec_int);
}

static ssize_t hook_sendmsg(int fd, const struct msghdr *msg, int flags) {
    return dispatch_sendmsg(fd, msg, flags, g_orig_sendmsg);
}

static ssize_t hook_send(int fd, const void *buf, size_t len, int flags) {
    if (fast_ignore_fd(fd) || !buf || len == 0) {
        return g_orig_send(fd, buf, len, flags);
    }
    ssize_t rc = -1;
    int saved_errno = 0;
    {
        ReentryGuard guard;
        struct iovec iov{const_cast<void *>(buf), len};
        WriteSession sess;
        if (guard.entered) sess.begin(fd, &iov, 1);
        rc = g_orig_send(fd, buf, len, flags);
        saved_errno = errno;
        if (guard.entered) sess.finish(fd, &iov, 1, rc);
    }
    errno = saved_errno;
    return rc;
}

static ssize_t hook_sendto(int fd, const void *buf, size_t len, int flags,
                           const struct sockaddr *dest, socklen_t addrlen) {
    if (fast_ignore_fd(fd) || !buf || len == 0) {
        return g_orig_sendto(fd, buf, len, flags, dest, addrlen);
    }
    ssize_t rc = -1;
    int saved_errno = 0;
    {
        ReentryGuard guard;
        struct iovec iov{const_cast<void *>(buf), len};
        WriteSession sess;
        if (guard.entered) sess.begin(fd, &iov, 1);
        rc = g_orig_sendto(fd, buf, len, flags, dest, addrlen);
        saved_errno = errno;
        if (guard.entered) sess.finish(fd, &iov, 1, rc);
    }
    errno = saved_errno;
    return rc;
}

static ssize_t dispatch_write(int fd, const void *buf, size_t len,
                              ssize_t (*orig_fn)(int, const void *, size_t)) {
    if (fast_ignore_fd(fd) || !buf || len == 0) {
        return orig_fn(fd, buf, len);
    }
    ssize_t rc = -1;
    int saved_errno = 0;
    {
        ReentryGuard guard;
        struct iovec iov{const_cast<void *>(buf), len};
        WriteSession sess;
        if (guard.entered) sess.begin(fd, &iov, 1);
        rc = orig_fn(fd, buf, len);
        saved_errno = errno;
        if (guard.entered) sess.finish(fd, &iov, 1, rc);
    }
    errno = saved_errno;
    return rc;
}

static ssize_t hook_write(int fd, const void *buf, size_t len) {
    return dispatch_write(fd, buf, len, g_orig_write);
}

static ssize_t dispatch_writev(int fd, const struct iovec *iov, int iovcnt,
                               ssize_t (*orig_fn)(int, const struct iovec *, int)) {
    if (fast_ignore_fd(fd) || !iov || iovcnt <= 0) {
        return orig_fn(fd, iov, iovcnt);
    }
    ssize_t rc = -1;
    int saved_errno = 0;
    {
        ReentryGuard guard;
        WriteSession sess;
        if (guard.entered) {
            sess.begin(fd, iov, static_cast<size_t>(iovcnt));
        }
        rc = orig_fn(fd, iov, iovcnt);
        saved_errno = errno;
        if (guard.entered) {
            sess.finish(fd, iov, static_cast<size_t>(iovcnt), rc);
        }
    }
    errno = saved_errno;
    return rc;
}

static ssize_t hook_writev(int fd, const struct iovec *iov, int iovcnt) {
    return dispatch_writev(fd, iov, iovcnt, g_orig_writev);
}

static bool find_lib_dev_ino(const char *suffix, dev_t *out_dev, ino_t *out_ino) {
    FILE *fp = std::fopen("/proc/self/maps", "re");
    if (!fp) return false;
    size_t slen = std::strlen(suffix);
    char line[512];
    bool found = false;
    dev_t match_dev = 0;
    ino_t match_ino = 0;
    int zero_off_count = 0;
    while (std::fgets(line, sizeof(line), fp)) {
        size_t llen = std::strlen(line);
        while (llen > 0 && (line[llen - 1] == '\n' || line[llen - 1] == '\r'))
            line[--llen] = '\0';
        unsigned long off = 0, maj = 0, min = 0;
        unsigned long long ino = 0;
        char perms[8] = {};
        if (std::sscanf(line, "%*x-%*x %7s %lx %lx:%lx %llu", perms, &off, &maj, &min, &ino) != 5 ||
            ino == 0) {
            continue;
        }
        bool is_priv_hdr = (off == 0 && perms[3] == 'p');
        dev_t cur_dev = makedev(static_cast<unsigned int>(maj), static_cast<unsigned int>(min));
        ino_t cur_ino = static_cast<ino_t>(ino);
        if (!found && llen >= slen && std::memcmp(line + llen - slen, suffix, slen) == 0) {
            match_dev = cur_dev;
            match_ino = cur_ino;
            found = true;
            if (is_priv_hdr) zero_off_count = 1;
        } else if (found && cur_dev == match_dev && cur_ino == match_ino && is_priv_hdr) {
            zero_off_count++;
        }
    }
    std::fclose(fp);
    /* Reject libraries mapped more than once across linker namespaces (avoids AmbiguousImage) */
    if (!found || zero_off_count > 1) return false;
    *out_dev = match_dev;
    *out_ino = match_ino;
    return true;
}

static bool send_hello_and_fd(int comp_fd, char tag, int fd_to_send, int timeout_ms) {
    pollfd pfd{comp_fd, POLLOUT, 0};
    for (;;) {
        int r = poll(&pfd, 1, timeout_ms);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return false;
        break;
    }

    struct iovec iov{&tag, 1};
    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    struct msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    std::memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));

    for (;;) {
        ssize_t n = sendmsg(comp_fd, &msg, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        return n == 1;
    }
}

static bool recv_hello_and_fd(int comp_fd, char *tag_out, int *fd_out, int timeout_ms) {
    *tag_out = 0;
    *fd_out = -1;
    pollfd pfd{comp_fd, POLLIN, 0};
    for (;;) {
        int r = poll(&pfd, 1, timeout_ms);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return false;
        break;
    }

    char tag = 0;
    struct iovec iov{&tag, 1};
    alignas(struct cmsghdr) char cbuf[CMSG_SPACE(sizeof(int)) + 64] = {};
    struct msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);

    ssize_t n = -1;
    for (;;) {
        n = recvmsg(comp_fd, &msg, MSG_CMSG_CLOEXEC);
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (n != 1) return false;

    int received_fd = -1;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != nullptr;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS &&
            cmsg->cmsg_len >= CMSG_LEN(sizeof(int))) {
            std::memcpy(&received_fd, CMSG_DATA(cmsg), sizeof(int));
            break;
        }
    }
    if (received_fd < 0) return false;
    *tag_out = tag;
    *fd_out = received_fd;
    return true;
}

class FgpZygiskModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *) override {
        api_ = api;
    }

    /* Regular apps: zero hooks, zero PT_TLS, zero memory residue, immediate unload. */
    void preAppSpecialize(zygisk::AppSpecializeArgs *) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {
        int comp_fd = api_->connectCompanion();
        if (comp_fd < 0) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        /*
         * Create a private socketpair in zygote context (u:r:zygote:s0) and hand
         * sv[0] to a detached root worker via SCM_RIGHTS, then IMMEDIATELY close
         * comp_fd so Zygisk-Next/Magisk/YukiZygisk never treat it as a leaked
         * companion FD or revoke it on return from preServerSpecialize().
         */
        int sv[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0) {
            close(comp_fd);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        char reply = 0;
        bool ok = send_hello_and_fd(comp_fd, 'H', sv[0], 300) &&
                  read_all_timeout(comp_fd, &reply, 1, 300) == IoResult::kOk &&
                  reply == 'E';
        close(sv[0]);
        close(comp_fd);

        if (!ok) {
            close(sv[1]);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        (void)api_->exemptFd(sv[1]);
        __atomic_store_n(&g_comp_fd, sv[1], __ATOMIC_RELEASE);
        server_armed_ = true;
    }

    void postServerSpecialize(const zygisk::ServerSpecializeArgs *) override {
        int cfd = __atomic_load_n(&g_comp_fd, __ATOMIC_ACQUIRE);
        if (!server_armed_ || cfd < 0) return;

        /*
         * Self-verify that sv[1] survived specialization and is writable under
         * u:r:system_server:s0 SELinux policy BEFORE installing any PLT hooks.
         */
        IsoReport ping{};
        uint32_t pong = 0xFFFFFFFFU;
        if (write_all_timeout(cfd, &ping, sizeof(ping), 500) != IoResult::kOk ||
            read_all_timeout(cfd, &pong, sizeof(pong), 500) != IoResult::kOk ||
            pong != 0U) {
            int old = __atomic_exchange_n(&g_comp_fd, -1, __ATOMIC_ACQ_REL);
            if (old >= 0) close(old);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        dev_t dev = 0;
        ino_t ino = 0;
        if (!find_lib_dev_ino("/libandroid_runtime.so", &dev, &ino)) {
            int old = __atomic_exchange_n(&g_comp_fd, -1, __ATOMIC_ACQ_REL);
            if (old >= 0) close(old);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        if (pthread_key_create(&g_in_hook_key, nullptr) == 0) {
            g_in_hook_key_ready = true;
        }

        /*
         * Android 10-16 LocalSocketImpl JNI lives in libandroid_runtime.so (always
         * uniquely mapped — unlike /system/lib64/libbase.so which is mapped twice
         * across linker namespaces on Android 15 and triggers AmbiguousImage).
         * Hook its direct PLT calls to socket_local_client_connect() and
         * android::base::SendFileDescriptorVector() (both borrowed_fd and int ABIs;
         * borrowed_fd is a single-int struct, AAPCS64-identical to int in w0).
         */
        api_->pltHookRegister(dev, ino, "socket_local_client_connect",
                              reinterpret_cast<void *>(hook_socket_local_client_connect),
                              reinterpret_cast<void **>(&g_orig_socket_local_client_connect));
        api_->pltHookRegister(
            dev, ino,
            "_ZN7android4base24SendFileDescriptorVectorENS0_11borrowed_fdEPKvmRKNSt3__16vectorIiNS4_9allocatorIiEEEE",
            reinterpret_cast<void *>(hook_send_fd_vec_bfd),
            reinterpret_cast<void **>(&g_orig_send_fd_vec_bfd));
        api_->pltHookRegister(
            dev, ino,
            "_ZN7android4base24SendFileDescriptorVectorEiPKvmRKNSt3__16vectorIiNS3_9allocatorIiEEEE",
            reinterpret_cast<void *>(hook_send_fd_vec_int),
            reinterpret_cast<void **>(&g_orig_send_fd_vec_int));

        api_->pltHookRegister(dev, ino, "connect", reinterpret_cast<void *>(hook_connect),
                              reinterpret_cast<void **>(&g_orig_connect));
        api_->pltHookRegister(dev, ino, "close", reinterpret_cast<void *>(hook_close),
                              reinterpret_cast<void **>(&g_orig_close));
        api_->pltHookRegister(dev, ino, "android_fdsan_close_with_tag",
                              reinterpret_cast<void *>(hook_runtime_fdsan_close),
                              reinterpret_cast<void **>(&g_orig_runtime_fdsan_close));
        api_->pltHookRegister(dev, ino, "sendmsg", reinterpret_cast<void *>(hook_sendmsg),
                              reinterpret_cast<void **>(&g_orig_sendmsg));
        api_->pltHookRegister(dev, ino, "send", reinterpret_cast<void *>(hook_send),
                              reinterpret_cast<void **>(&g_orig_send));
        api_->pltHookRegister(dev, ino, "sendto", reinterpret_cast<void *>(hook_sendto),
                              reinterpret_cast<void **>(&g_orig_sendto));
        api_->pltHookRegister(dev, ino, "write", reinterpret_cast<void *>(hook_write),
                              reinterpret_cast<void **>(&g_orig_write));
        api_->pltHookRegister(dev, ino, "writev", reinterpret_cast<void *>(hook_writev),
                              reinterpret_cast<void **>(&g_orig_writev));

        /* Also hook connect / close / android_fdsan_close_with_tag in libjavacore.so
         * for Os.connect() / Os.close(), ensuring reused FDs always refresh g_fd_class. */
        dev_t jdev = 0;
        ino_t jino = 0;
        if (find_lib_dev_ino("/libjavacore.so", &jdev, &jino) &&
            (jdev != dev || jino != ino)) {
            api_->pltHookRegister(jdev, jino, "connect", reinterpret_cast<void *>(hook_javacore_connect),
                                  reinterpret_cast<void **>(&g_orig_javacore_connect));
            api_->pltHookRegister(jdev, jino, "close", reinterpret_cast<void *>(hook_javacore_close),
                                  reinterpret_cast<void **>(&g_orig_javacore_close));
            api_->pltHookRegister(jdev, jino, "android_fdsan_close_with_tag",
                                  reinterpret_cast<void *>(hook_javacore_fdsan_close),
                                  reinterpret_cast<void **>(&g_orig_javacore_fdsan_close));
        }

        /*
         * IMPORTANT: Never call DLCLOSE_MODULE_LIBRARY after pltHookCommit(),
         * even if pltHookCommit() returns false! Partial-commit implementations
         * may leave earlier GOT entries live while failing a later one — dlclosing
         * would unmap live hook code and crash system_server with SEGV_MAPERR.
         */
        (void)api_->pltHookCommit();
        bool has_write_hook = (g_orig_send_fd_vec_bfd != nullptr) ||
                              (g_orig_send_fd_vec_int != nullptr) ||
                              (g_orig_sendmsg != nullptr) ||
                              (g_orig_write != nullptr) ||
                              (g_orig_writev != nullptr) ||
                              (g_orig_send != nullptr) ||
                              (g_orig_sendto != nullptr);
        if (!has_write_hook) {
            int cfd = __atomic_exchange_n(&g_comp_fd, -1, __ATOMIC_ACQ_REL);
            if (cfd >= 0) close(cfd);
        }
    }

private:
    zygisk::Api *api_ = nullptr;
    bool server_armed_ = false;
};

/* ---------------- Root companion (runs inside zygiskd as UID 0) ---------------- */

struct PkgEntry {
    char pkg[192];
    uint32_t appid;
};

struct ReplayEntry {
    uint32_t iso_uid;
    uint32_t host_app;
};

static pthread_mutex_t g_pkg_mu = PTHREAD_MUTEX_INITIALIZER;
static PkgEntry *g_pkg_table = nullptr;
static size_t g_pkg_count = 0;
static size_t g_pkg_cap = 0;
static time_t g_pkg_mtime = 0;
static long g_pkg_mtime_nsec = 0;
static ino_t g_pkg_ino = 0;
static off_t g_pkg_size = 0;

static pthread_mutex_t g_replay_mu = PTHREAD_MUTEX_INITIALIZER;
static ReplayEntry g_replay[kReplayCacheMax];
static size_t g_replay_next = 0;

static void reload_packages_list_locked() {
    struct stat st{};
    if (stat(kPackagesListPath, &st) != 0) return;
    if (g_pkg_table &&
        st.st_ino == g_pkg_ino &&
        st.st_mtim.tv_sec == g_pkg_mtime &&
        st.st_mtim.tv_nsec == g_pkg_mtime_nsec &&
        st.st_size == g_pkg_size) {
        return;
    }

    FILE *fp = std::fopen(kPackagesListPath, "re");
    if (!fp) return;

    g_pkg_count = 0;
    char line[512];
    while (std::fgets(line, sizeof(line), fp)) {
        char pkg[192];
        unsigned int uid = 0;
        if (std::sscanf(line, "%191s %u", pkg, &uid) != 2) continue;
        uint32_t app = uid % kUserOffset;
        if (!is_regular_appid(app)) continue;
        if (g_pkg_count == g_pkg_cap) {
            size_t new_cap = g_pkg_cap ? g_pkg_cap * 2 : 512;
            auto *nt = static_cast<PkgEntry *>(std::realloc(g_pkg_table, new_cap * sizeof(PkgEntry)));
            if (!nt) break;
            g_pkg_table = nt;
            g_pkg_cap = new_cap;
        }
        std::memcpy(g_pkg_table[g_pkg_count].pkg, pkg, sizeof(pkg));
        g_pkg_table[g_pkg_count].appid = app;
        g_pkg_count++;
    }
    std::fclose(fp);
    g_pkg_ino = st.st_ino;
    g_pkg_mtime = st.st_mtim.tv_sec;
    g_pkg_mtime_nsec = st.st_mtim.tv_nsec;
    g_pkg_size = st.st_size;
}

static uint32_t lookup_pkg_appid(const char *pkg) {
    if (!pkg || pkg[0] == '\0') return 0;
    uint32_t found = 0;
    pthread_mutex_lock(&g_pkg_mu);
    reload_packages_list_locked();
    for (size_t i = 0; i < g_pkg_count; i++) {
        if (std::strcmp(g_pkg_table[i].pkg, pkg) == 0) {
            found = g_pkg_table[i].appid;
            break;
        }
    }
    pthread_mutex_unlock(&g_pkg_mu);
    return found;
}

static uint32_t resolve_host_appid(const IsoReport &rep) {
    /* 1. Unforgeable stat(app_data_dir).st_uid */
    if (rep.app_data_dir[0] == '/') {
        struct stat st{};
        if (stat(rep.app_data_dir, &st) == 0) {
            uint32_t app = static_cast<uint32_t>(st.st_uid) % kUserOffset;
            if (is_regular_appid(app)) return app;
        }
    }

    /* 2. Unforgeable AMS --package-name= (Android 11+, immune to android:process spoofing) */
    if (rep.package_name[0] != '\0') {
        uint32_t app = lookup_pkg_appid(rep.package_name);
        /* If AMS provided an authoritative package name that isn't a regular app (e.g. system
           UID < 10000), return 0 directly instead of falling back to spoofable nice_name. */
        return is_regular_appid(app) ? app : 0;
    }

    /* 3. Basename of app_data_dir (if stat failed before CE unlock) */
    if (rep.app_data_dir[0] == '/') {
        char pkg[192];
        if (extract_pkg_from_data_dir(rep.app_data_dir, pkg, sizeof(pkg))) {
            uint32_t app = lookup_pkg_appid(pkg);
            if (is_regular_appid(app)) return app;
        }
    }

    /* 4. Last-resort fallback to nice_name prefix (handling _zygote suffix for app_zygote) */
    char pkg[192];
    bool is_cz = (rep.flags & kReportFlagChildZygote) != 0;
    if (extract_pkg_from_nice_name(rep.nice_name, is_cz, pkg, sizeof(pkg))) {
        uint32_t app = lookup_pkg_appid(pkg);
        if (is_regular_appid(app)) return app;
    }
    return 0;
}

static bool raw_fgp_ctl(uint32_t cmd, uint64_t x3_val, uint32_t *res_out) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = __NR_getpriority;
    register long x0 __asm__("x0") = 2L; /* PRIO_USER */
    register long x1 __asm__("x1") = static_cast<long>(static_cast<uint64_t>(cmd));
    register uint64_t x2 __asm__("x2") = kFgpCtlInMagic;
    register uint64_t x3 __asm__("x3") = x3_val;
    __asm__ volatile("svc #0"
                     : "+r"(x0), "+r"(x2)
                     : "r"(x8), "r"(x1), "r"(x3)
                     : "memory");
    if ((x2 & kFgpCtlResMask) != kFgpCtlAckMagic) return false;
    if (res_out) *res_out = static_cast<uint32_t>(x2 & 0xFFFFFFFFULL);
    return true;
#else
    (void)cmd;
    (void)x3_val;
    (void)res_out;
    return false;
#endif
}

static bool push_iso_host_to_kernel(uint32_t iso_uid, uint32_t host_appid) {
    uint32_t iso_user = iso_uid / kUserOffset;
    uint32_t iso_appid = iso_uid - iso_user * kUserOffset;
    if (iso_user > 2000U || !is_isolated_appid(iso_appid)) return false;
    if (host_appid != 0 && !is_regular_appid(host_appid)) return false;

    uint32_t arg = kFgpIsoHostArgBase + (iso_appid - kMinIsoUid);
    uint32_t cmd = kFgpCtlMagic | (kFgpOpSetCallerMode << 16) | (arg & 0xFFFFU);
    uint64_t x3_val = (static_cast<uint64_t>(iso_user) << 16) | static_cast<uint64_t>(host_appid);
    return raw_fgp_ctl(cmd, x3_val, nullptr);
}

static bool query_kernel_iso_count(uint32_t *out) {
    uint32_t cmd = kFgpCtlMagic | (kFgpOpGetStatus << 16) | kFgpStatIsoCount;
    return raw_fgp_ctl(cmd, 0, out);
}

static void record_replay_entry(uint32_t iso_uid, uint32_t host_app) {
    pthread_mutex_lock(&g_replay_mu);
    size_t empty = kReplayCacheMax;
    for (size_t i = 0; i < kReplayCacheMax; i++) {
        if (g_replay[i].iso_uid == iso_uid && g_replay[i].host_app != 0) {
            g_replay[i].host_app = host_app;
            if (host_app == 0) g_replay[i].iso_uid = 0;
            pthread_mutex_unlock(&g_replay_mu);
            return;
        }
        if (g_replay[i].host_app == 0 && empty == kReplayCacheMax) empty = i;
    }
    if (host_app != 0) {
        size_t slot = (empty < kReplayCacheMax) ? empty : (g_replay_next++ % kReplayCacheMax);
        g_replay[slot].iso_uid = iso_uid;
        g_replay[slot].host_app = host_app;
    }
    pthread_mutex_unlock(&g_replay_mu);
}

static bool has_replay_entries() {
    pthread_mutex_lock(&g_replay_mu);
    bool any = false;
    for (size_t i = 0; i < kReplayCacheMax; i++) {
        if (g_replay[i].host_app != 0) {
            any = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_replay_mu);
    return any;
}

static void replay_cached_entries_if_needed() {
    uint32_t kcnt = 0;
    if (!query_kernel_iso_count(&kcnt) || kcnt > 0) return;
    ReplayEntry snap[kReplayCacheMax];
    pthread_mutex_lock(&g_replay_mu);
    std::memcpy(snap, g_replay, sizeof(snap));
    pthread_mutex_unlock(&g_replay_mu);
    for (size_t i = 0; i < kReplayCacheMax; i++) {
        if (snap[i].host_app != 0) {
            (void)push_iso_host_to_kernel(snap[i].iso_uid, snap[i].host_app);
        }
    }
}

static void *fgp_bridge_worker(void *arg) {
    int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
    bool prewarmed = false;

    /* Serve system_server IsoReport messages until system_server exits (EOF) */
    for (;;) {
        pollfd pfd{fd, POLLIN, 0};
        /* When active mappings are cached, poll every 5s so hot-reloading fgetpriority.ko
           restores live isolated mappings promptly without waiting for a new launch. */
        int r = poll(&pfd, 1, has_replay_entries() ? 5000 : -1);
        if (r < 0 && errno == EINTR) continue;
        if (r == 0) {
            replay_cached_entries_if_needed();
            continue;
        }
        if (r < 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) break;

        IsoReport rep{};
        if (read_all_timeout(fd, &rep, sizeof(rep), 500) != IoResult::kOk) break;
        rep.package_name[sizeof(rep.package_name) - 1] = '\0';
        rep.app_data_dir[sizeof(rep.app_data_dir) - 1] = '\0';
        rep.nice_name[sizeof(rep.nice_name) - 1] = '\0';

        uint32_t iso_app = rep.iso_uid % kUserOffset;
        if (rep.iso_uid != 0 && is_isolated_appid(iso_app)) {
            uint32_t host_app = resolve_host_appid(rep);
            /* If ko was reloaded (WebUI) or loaded late, replay live cached mappings */
            replay_cached_entries_if_needed();
            record_replay_entry(rep.iso_uid, host_app);
            /* Always write (including 0) to clear any stale UID reuse entry */
            (void)push_iso_host_to_kernel(rep.iso_uid, host_app);
        }

        uint32_t ack_seq = rep.seq;
        if (write_all_timeout(fd, &ack_seq, sizeof(ack_seq), 500) != IoResult::kOk) break;

        /* Pre-warm packages.list right after replying to the boot health-check ping */
        if (!prewarmed) {
            prewarmed = true;
            pthread_mutex_lock(&g_pkg_mu);
            reload_packages_list_locked();
            pthread_mutex_unlock(&g_pkg_mu);
        }
    }

    close(fd);
    return nullptr;
}

static void fgp_companion_handler(int comp_fd) {
    char hello = 0;
    int worker_fd = -1;
    if (!recv_hello_and_fd(comp_fd, &hello, &worker_fd, 500) || hello != 'H') {
        if (worker_fd >= 0) close(worker_fd);
        return;
    }

    if (access(kDisableFlagPath, F_OK) == 0) {
        close(worker_fd);
        char dis = 'D';
        (void)write_all_timeout(comp_fd, &dis, 1, 200);
        return;
    }

    pthread_t tid{};
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&tid, &attr, fgp_bridge_worker,
                            reinterpret_cast<void *>(static_cast<intptr_t>(worker_fd)));
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        close(worker_fd);
        char dis = 'D';
        (void)write_all_timeout(comp_fd, &dis, 1, 200);
        return;
    }

    char en = 'E';
    (void)write_all_timeout(comp_fd, &en, 1, 200);
    /* Return promptly so Zygisk closes comp_fd cleanly without FD-leak warnings */
}

} // namespace

REGISTER_ZYGISK_MODULE(FgpZygiskModule)
REGISTER_ZYGISK_COMPANION(fgp_companion_handler)

#endif // FGP_ZYGISK_HOST_TEST
