// SPDX-License-Identifier: GPL-2.0-only
/*
 * fgp_zygisk.cpp - Minimal system_server Zygote-socket bridge for fgetpriority.
 *
 * Architecture:
 *   - Regular app processes: preAppSpecialize() immediately requests
 *     DLCLOSE_MODULE_LIBRARY with zero hooks, zero threads, zero Seccomp.
 *   - system_server only:
 *       * preServerSpecialize() opens one persistent root companion socket.
 *       * postServerSpecialize() installs read-only PLT hooks on
 *         libandroid_runtime.so (connect / close / sendmsg / send / sendto / write)
 *         to passively inspect Zygote/USAP launch arguments sent by ZygoteProcess.
 *       * Whenever --setuid=9xxxx (isolatedProcess or app_zygote) is observed,
 *         system_server synchronously notifies the root companion BEFORE
 *         forwarding the final chunk to zygote64, guaranteeing 0 TOCTOU race.
 *       * Root companion resolves the unforgeable host appId (stat(app_data_dir)
 *         first, /data/system/packages.list cache fallback) and pushes a single
 *         lock-free FGP_OP_SET_CALLER_MODE (0x8000 + iso_idx) syscall to the
 *         fgetpriority kernel module.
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
static constexpr uint32_t kFgpOpSetCallerMode = 0x5U;
static constexpr uint32_t kFgpIsoHostArgBase  = 0x8000U;
static constexpr uint64_t kFgpCtlInMagic      = 0x000000005A5A0000ULL;
static constexpr uint64_t kFgpCtlAckMagic     = 0xA5A5000000000000ULL;
static constexpr uint64_t kFgpCtlResMask      = 0xFFFFFFFF00000000ULL;

static constexpr uint32_t kReportFlagChildZygote = 1U << 0;

struct IsoReport {
    uint32_t seq;
    uint32_t iso_uid;
    uint32_t flags;
    char app_data_dir[256];
    char nice_name[256];
};

static inline bool is_regular_appid(uint32_t app) {
    return app >= kMinAppUid && app <= kMaxAppUid;
}

static inline bool is_isolated_appid(uint32_t app) {
    return app >= kMinIsoUid && app <= kMaxIsoUid;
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
    return std::strstr(buf, "zygote") != nullptr || std::strstr(buf, "usap") != nullptr;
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
    char app_data_dir[256] = {};
    char nice_name[256] = {};
    char line[512] = {};
    size_t line_len = 0;
    bool line_overflow = false;

    void reset_msg() {
        remaining = 0;
        uid = -1;
        flags = 0;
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
        static constexpr size_t kAppDataDirLen  = sizeof("--app-data-dir=") - 1;
        static constexpr size_t kNiceNameLen    = sizeof("--nice-name=") - 1;
        static constexpr size_t kChildZygoteLen = sizeof("--start-child-zygote") - 1;

        if (len > kSetuidLen && std::memcmp(s, "--setuid=", kSetuidLen) == 0) {
            int32_t v = -1;
            if (parse_nonneg_int(s + kSetuidLen, len - kSetuidLen, &v)) uid = v;
        } else if (len > kAppDataDirLen && std::memcmp(s, "--app-data-dir=", kAppDataDirLen) == 0) {
            copy_bounded(app_data_dir, sizeof(app_data_dir), s + kAppDataDirLen, len - kAppDataDirLen);
        } else if (len > kNiceNameLen && std::memcmp(s, "--nice-name=", kNiceNameLen) == 0) {
            copy_bounded(nice_name, sizeof(nice_name), s + kNiceNameLen, len - kNiceNameLen);
        } else if (len == kChildZygoteLen && std::memcmp(s, "--start-child-zygote", kChildZygoteLen) == 0) {
            flags |= kReportFlagChildZygote;
        }

        remaining--;
        if (remaining == 0) {
            if (uid >= 0) {
                uint32_t app = static_cast<uint32_t>(uid) % kUserOffset;
                if (is_isolated_appid(app)) {
                    IsoReport rep{};
                    rep.iso_uid = static_cast<uint32_t>(uid);
                    rep.flags = flags;
                    std::memcpy(rep.app_data_dir, app_data_dir, sizeof(rep.app_data_dir));
                    std::memcpy(rep.nice_name, nice_name, sizeof(rep.nice_name));
                    emit(rep);
                }
            }
            reset_msg();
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
                        if (remaining == 0) reset_msg();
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

static constexpr const char *kDisableFlagPath = "/data/adb/fgetpriority/disable_zygisk";
static constexpr const char *kPackagesListPath = "/data/system/packages.list";
static constexpr int kFdCacheSize = 1024;
static constexpr int kMaxTrackedZygoteFds = 64;
static constexpr int kCompanionTimeoutMs = 250;
static constexpr uint32_t kMaxConsecutiveTimeouts = 8;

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
static thread_local bool g_in_hook = false;

static int (*g_orig_connect)(int, const struct sockaddr *, socklen_t) = nullptr;
static int (*g_orig_close)(int) = nullptr;
static ssize_t (*g_orig_sendmsg)(int, const struct msghdr *, int) = nullptr;
static ssize_t (*g_orig_send)(int, const void *, size_t, int) = nullptr;
static ssize_t (*g_orig_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t) = nullptr;
static ssize_t (*g_orig_write)(int, const void *, size_t) = nullptr;
static ssize_t (*g_orig_writev)(int, const struct iovec *, int) = nullptr;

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
                    /* Out-of-order stream corruption; close cleanly */
                    close(cfd);
                    __atomic_store_n(&g_comp_fd, -1, __ATOMIC_RELEASE);
                    break;
                }
                continue; /* Stale ACK from an earlier timed-out report; keep draining */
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

static void drop_fd_locked(int fd) {
    if (fd >= 0 && fd < kFdCacheSize) g_fd_class[fd] = kFdUnknown;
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

static void inspect_bytes(int fd, const void *buf, size_t len) {
    if (fd < 0 || !buf || len == 0 || __atomic_load_n(&g_comp_fd, __ATOMIC_ACQUIRE) < 0) return;

    IsoReport pending[4];
    size_t pending_cnt = 0;

    pthread_mutex_lock(&g_fd_mu);
    uint8_t cls = (fd < kFdCacheSize) ? g_fd_class[fd] : kFdUnknown;
    if (cls == kFdUnknown) {
        bool is_z = probe_is_zygote_fd(fd);
        cls = is_z ? kFdZygote : kFdIgnore;
        if (fd < kFdCacheSize) g_fd_class[fd] = cls;
    }
    if (cls == kFdZygote) {
        TrackedSlot *slot = find_or_alloc_slot_locked(fd);
        slot->parser.feed(static_cast<const char *>(buf), len, [&](const IsoReport &rep) {
            if (pending_cnt < 4) pending[pending_cnt++] = rep;
        });
    }
    pthread_mutex_unlock(&g_fd_mu);

    /* Deliver outside g_fd_mu so other threads in system_server are never blocked */
    for (size_t i = 0; i < pending_cnt; i++) {
        report_to_companion(pending[i]);
    }
}

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    int rc = g_orig_connect(fd, addr, addrlen);
    if (!g_in_hook && fd >= 0) {
        g_in_hook = true;
        if (addr && addr->sa_family == AF_UNIX &&
            addrlen > offsetof(struct sockaddr_un, sun_path)) {
            const auto *sun = reinterpret_cast<const struct sockaddr_un *>(addr);
            size_t plen = static_cast<size_t>(addrlen - offsetof(struct sockaddr_un, sun_path));
            bool is_z = is_zygote_sock_name(sun->sun_path, plen);
            pthread_mutex_lock(&g_fd_mu);
            drop_fd_locked(fd);
            if (fd < kFdCacheSize) g_fd_class[fd] = is_z ? kFdZygote : kFdIgnore;
            if (is_z) (void)find_or_alloc_slot_locked(fd);
            pthread_mutex_unlock(&g_fd_mu);
        }
        g_in_hook = false;
    }
    return rc;
}

static int hook_close(int fd) {
    if (!g_in_hook && fd >= 0) {
        g_in_hook = true;
        pthread_mutex_lock(&g_fd_mu);
        drop_fd_locked(fd);
        pthread_mutex_unlock(&g_fd_mu);
        g_in_hook = false;
    }
    return g_orig_close(fd);
}

static ssize_t hook_sendmsg(int fd, const struct msghdr *msg, int flags) {
    if (!g_in_hook && msg && msg->msg_iov && msg->msg_iovlen > 0) {
        g_in_hook = true;
        for (size_t i = 0; i < static_cast<size_t>(msg->msg_iovlen); i++) {
            inspect_bytes(fd, msg->msg_iov[i].iov_base, msg->msg_iov[i].iov_len);
        }
        g_in_hook = false;
    }
    return g_orig_sendmsg(fd, msg, flags);
}

static ssize_t hook_send(int fd, const void *buf, size_t len, int flags) {
    if (!g_in_hook) {
        g_in_hook = true;
        inspect_bytes(fd, buf, len);
        g_in_hook = false;
    }
    return g_orig_send(fd, buf, len, flags);
}

static ssize_t hook_sendto(int fd, const void *buf, size_t len, int flags,
                           const struct sockaddr *dest, socklen_t addrlen) {
    if (!g_in_hook) {
        g_in_hook = true;
        inspect_bytes(fd, buf, len);
        g_in_hook = false;
    }
    return g_orig_sendto(fd, buf, len, flags, dest, addrlen);
}

static ssize_t hook_write(int fd, const void *buf, size_t len) {
    if (!g_in_hook) {
        g_in_hook = true;
        inspect_bytes(fd, buf, len);
        g_in_hook = false;
    }
    return g_orig_write(fd, buf, len);
}

static ssize_t hook_writev(int fd, const struct iovec *iov, int iovcnt) {
    if (!g_in_hook && iov && iovcnt > 0) {
        g_in_hook = true;
        for (int i = 0; i < iovcnt; i++) {
            inspect_bytes(fd, iov[i].iov_base, iov[i].iov_len);
        }
        g_in_hook = false;
    }
    return g_orig_writev(fd, iov, iovcnt);
}

static bool find_runtime_dev_ino(dev_t *out_dev, ino_t *out_ino) {
    FILE *fp = std::fopen("/proc/self/maps", "re");
    if (!fp) return false;
    char line[512];
    bool found = false;
    while (std::fgets(line, sizeof(line), fp)) {
        if (!std::strstr(line, "/libandroid_runtime.so")) continue;
        unsigned long maj = 0, min = 0;
        unsigned long long ino = 0;
        char perms[8] = {};
        if (std::sscanf(line, "%*x-%*x %7s %*x %lx:%lx %llu", perms, &maj, &min, &ino) == 4) {
            if (ino != 0) {
                *out_dev = makedev(static_cast<unsigned int>(maj), static_cast<unsigned int>(min));
                *out_ino = static_cast<ino_t>(ino);
                found = true;
                break;
            }
        }
    }
    std::fclose(fp);
    return found;
}

class FgpZygiskModule : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *) override {
        api_ = api;
    }

    /* Regular apps: zero hooks, zero memory residue, immediate unload. */
    void preAppSpecialize(zygisk::AppSpecializeArgs *) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {
        int fd = api_->connectCompanion();
        if (fd < 0) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        int flags = fcntl(fd, F_GETFD);
        if (flags >= 0) fcntl(fd, F_SETFD, flags | FD_CLOEXEC);

        char hello = 'H';
        char reply = 0;
        if (write_all_timeout(fd, &hello, 1, 200) != IoResult::kOk ||
            read_all_timeout(fd, &reply, 1, 200) != IoResult::kOk ||
            reply != 'E') {
            close(fd);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        __atomic_store_n(&g_comp_fd, fd, __ATOMIC_RELEASE);
        server_armed_ = true;
    }

    void postServerSpecialize(const zygisk::ServerSpecializeArgs *) override {
        if (!server_armed_ || __atomic_load_n(&g_comp_fd, __ATOMIC_ACQUIRE) < 0) return;

        dev_t dev = 0;
        ino_t ino = 0;
        if (!find_runtime_dev_ino(&dev, &ino)) {
            int cfd = __atomic_exchange_n(&g_comp_fd, -1, __ATOMIC_ACQ_REL);
            if (cfd >= 0) close(cfd);
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        api_->pltHookRegister(dev, ino, "connect", reinterpret_cast<void *>(hook_connect),
                              reinterpret_cast<void **>(&g_orig_connect));
        api_->pltHookRegister(dev, ino, "close", reinterpret_cast<void *>(hook_close),
                              reinterpret_cast<void **>(&g_orig_close));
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
        if (!api_->pltHookCommit() || (!g_orig_sendmsg && !g_orig_write && !g_orig_writev && !g_orig_send)) {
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

static pthread_mutex_t g_pkg_mu = PTHREAD_MUTEX_INITIALIZER;
static PkgEntry *g_pkg_table = nullptr;
static size_t g_pkg_count = 0;
static size_t g_pkg_cap = 0;
static time_t g_pkg_mtime = 0;
static off_t g_pkg_size = 0;

static void reload_packages_list_locked() {
    struct stat st{};
    if (stat(kPackagesListPath, &st) != 0) return;
    if (g_pkg_table && st.st_mtime == g_pkg_mtime && st.st_size == g_pkg_size) return;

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
    g_pkg_mtime = st.st_mtime;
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
    /* 1. Prefer stat(app_data_dir).st_uid (unforgeable even if android:process is spoofed) */
    if (rep.app_data_dir[0] == '/') {
        struct stat st{};
        if (stat(rep.app_data_dir, &st) == 0) {
            uint32_t app = static_cast<uint32_t>(st.st_uid) % kUserOffset;
            if (is_regular_appid(app)) return app;
        }
        char pkg[192];
        if (extract_pkg_from_data_dir(rep.app_data_dir, pkg, sizeof(pkg))) {
            uint32_t app = lookup_pkg_appid(pkg);
            if (is_regular_appid(app)) return app;
        }
    }

    /* 2. Fallback to nice_name prefix (handling _zygote suffix for app_zygote) */
    char pkg[192];
    bool is_cz = (rep.flags & kReportFlagChildZygote) != 0;
    if (extract_pkg_from_nice_name(rep.nice_name, is_cz, pkg, sizeof(pkg))) {
        uint32_t app = lookup_pkg_appid(pkg);
        if (is_regular_appid(app)) return app;
    }
    return 0;
}

static bool push_iso_host_to_kernel(uint32_t iso_uid, uint32_t host_appid) {
    uint32_t iso_user = iso_uid / kUserOffset;
    uint32_t iso_appid = iso_uid - iso_user * kUserOffset;
    if (iso_user > 2000U || !is_isolated_appid(iso_appid)) return false;
    if (host_appid != 0 && !is_regular_appid(host_appid)) return false;

    uint32_t arg = kFgpIsoHostArgBase + (iso_appid - kMinIsoUid);
    uint32_t cmd = kFgpCtlMagic | (kFgpOpSetCallerMode << 16) | (arg & 0xFFFFU);
    uint64_t x3_val = (static_cast<uint64_t>(iso_user) << 16) | static_cast<uint64_t>(host_appid);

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
    return (x2 & kFgpCtlResMask) == kFgpCtlAckMagic;
#else
    (void)cmd;
    (void)x3_val;
    return false;
#endif
}

static void fgp_companion_handler(int fd) {
    char hello = 0;
    if (read_all_timeout(fd, &hello, 1, 500) != IoResult::kOk || hello != 'H') return;

    if (access(kDisableFlagPath, F_OK) == 0) {
        char dis = 'D';
        (void)write_all_timeout(fd, &dis, 1, 200);
        return;
    }

    char en = 'E';
    if (write_all_timeout(fd, &en, 1, 200) != IoResult::kOk) return;

    /* Pre-warm packages.list cache during boot before the first isolated launch */
    pthread_mutex_lock(&g_pkg_mu);
    reload_packages_list_locked();
    pthread_mutex_unlock(&g_pkg_mu);

    /* Serve system_server IsoReport messages until system_server exits (EOF) */
    for (;;) {
        pollfd pfd{fd, POLLIN, 0};
        int r = poll(&pfd, 1, -1);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) break;

        IsoReport rep{};
        if (read_all_timeout(fd, &rep, sizeof(rep), 500) != IoResult::kOk) break;
        rep.app_data_dir[sizeof(rep.app_data_dir) - 1] = '\0';
        rep.nice_name[sizeof(rep.nice_name) - 1] = '\0';

        uint32_t iso_app = rep.iso_uid % kUserOffset;
        if (is_isolated_appid(iso_app)) {
            uint32_t host_app = resolve_host_appid(rep);
            /* Always write (including 0) to clear any stale UID reuse entry */
            (void)push_iso_host_to_kernel(rep.iso_uid, host_app);
        }

        uint32_t ack_seq = rep.seq;
        if (write_all_timeout(fd, &ack_seq, sizeof(ack_seq), 500) != IoResult::kOk) break;
    }
}

} // namespace

REGISTER_ZYGISK_MODULE(FgpZygiskModule)
REGISTER_ZYGISK_COMPANION(fgp_companion_handler)

#endif // FGP_ZYGISK_HOST_TEST
