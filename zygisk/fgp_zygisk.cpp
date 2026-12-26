// SPDX-License-Identifier: GPL-2.0-only
/*
 * fgp_zygisk.cpp - Minimal system_server Zygote-socket bridge for fgetpriority.
 *
 * Architecture:
 *   - Regular app processes: preAppSpecialize() immediately requests
 *     DLCLOSE_MODULE_LIBRARY with zero hooks, zero threads, zero PT_TLS,
 *     zero Seccomp.
 *   - system_server only:
 *       * preServerSpecialize() runs a 1-shot root companion check for the
 *         disable_zygisk flag and closes the companion socket immediately
 *         (zero persistent FDs, zero FD-leak/SELinux lifetime issues).
 *       * postServerSpecialize() creates a pthread_key (no PT_TLS segment) and
 *         installs read-only PLT hooks on libandroid_runtime.so (and connect/close
 *         on libjavacore.so) to passively inspect Zygote/USAP launch arguments.
 *       * Whenever --setuid=9xxxx (isolatedProcess or app_zygote) is observed,
 *         system_server resolves the unforgeable host appId directly from its
 *         own /data/system/packages.list (--package-name= -> data_dir -> nice_name),
 *         pushes a single lock-free control op directly to fgetpriority.ko
 *         BEFORE forwarding the final chunk to zygote64 (0 TOCTOU race), and
 *         keeps a 64-entry replay cache to survive WebUI .ko hot-reloads.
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
static constexpr uint32_t kFgpSsTgidArg       = 0xFFFEU;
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

struct PkgEntry {
    char pkg[192];
    uint32_t appid;
};

struct ReplayEntry {
    uint32_t iso_uid;
    uint32_t host_app;
};

static uint8_t g_bridge_active = 0;
static uint32_t g_report_seq = 0;
static uint64_t g_use_seq = 0;
static pthread_mutex_t g_ctl_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_fd_mu = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_fd_class[kFdCacheSize];
static TrackedSlot g_slots[kMaxTrackedZygoteFds];

static PkgEntry *g_pkg_table = nullptr;
static size_t g_pkg_count = 0;
static size_t g_pkg_cap = 0;
static time_t g_pkg_mtime = 0;
static long g_pkg_mtime_nsec = 0;
static ino_t g_pkg_ino = 0;
static off_t g_pkg_size = 0;

static ReplayEntry g_replay[kReplayCacheMax];
static size_t g_replay_next = 0;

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
           __atomic_load_n(&g_bridge_active, __ATOMIC_ACQUIRE) == 0 ||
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

    PkgEntry *tmp = nullptr;
    size_t tmp_count = 0;
    size_t tmp_cap = 0;
    char line[512];
    while (std::fgets(line, sizeof(line), fp)) {
        char pkg[192];
        unsigned int uid = 0;
        if (std::sscanf(line, "%191s %u", pkg, &uid) != 2) continue;
        uint32_t app = uid % kUserOffset;
        if (!is_regular_appid(app)) continue;
        if (tmp_count == tmp_cap) {
            size_t new_cap = tmp_cap ? tmp_cap * 2 : (g_pkg_cap ? g_pkg_cap : 512);
            auto *nt = static_cast<PkgEntry *>(std::realloc(tmp, new_cap * sizeof(PkgEntry)));
            if (!nt) break;
            tmp = nt;
            tmp_cap = new_cap;
        }
        std::memcpy(tmp[tmp_count].pkg, pkg, sizeof(pkg));
        tmp[tmp_count].appid = app;
        tmp_count++;
    }
    std::fclose(fp);

    /* Preserve previous valid cache if packages.list was observed mid-truncate */
    if (tmp_count == 0) {
        std::free(tmp);
        return;
    }

    std::free(g_pkg_table);
    g_pkg_table = tmp;
    g_pkg_count = tmp_count;
    g_pkg_cap = tmp_cap;
    g_pkg_ino = st.st_ino;
    g_pkg_mtime = st.st_mtim.tv_sec;
    g_pkg_mtime_nsec = st.st_mtim.tv_nsec;
    g_pkg_size = st.st_size;
}

static uint32_t lookup_pkg_appid_locked(const char *pkg) {
    if (!pkg || pkg[0] == '\0') return 0;
    reload_packages_list_locked();
    for (size_t i = 0; i < g_pkg_count; i++) {
        if (std::strcmp(g_pkg_table[i].pkg, pkg) == 0) {
            return g_pkg_table[i].appid;
        }
    }
    return 0;
}

static uint32_t resolve_host_appid_locked(const IsoReport &rep) {
    /*
     * 1. Unforgeable AMS --package-name= (Android 11+, authoritative true host
     *    even for WebView isolated processes whose app_data_dir/nice_name belong
     *    to com.google.android.webview). If AMS passed a non-regular package
     *    (e.g. system UID < 10000), return 0 directly without nice_name fallback.
     */
    if (rep.package_name[0] != '\0') {
        uint32_t app = lookup_pkg_appid_locked(rep.package_name);
        return is_regular_appid(app) ? app : 0;
    }

    /* 2. Legacy Android 10 fallback: app_data_dir basename in packages.list */
    if (rep.app_data_dir[0] == '/') {
        char pkg[192];
        if (extract_pkg_from_data_dir(rep.app_data_dir, pkg, sizeof(pkg))) {
            uint32_t app = lookup_pkg_appid_locked(pkg);
            if (is_regular_appid(app)) return app;
        }
    }

    /* 3. Last-resort fallback: nice_name prefix (handling _zygote suffix for app_zygote) */
    char pkg[192];
    bool is_cz = (rep.flags & kReportFlagChildZygote) != 0;
    if (extract_pkg_from_nice_name(rep.nice_name, is_cz, pkg, sizeof(pkg))) {
        uint32_t app = lookup_pkg_appid_locked(pkg);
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

static bool push_ss_tgid_to_kernel(uint32_t tgid) {
    uint32_t cmd = kFgpCtlMagic | (kFgpOpSetCallerMode << 16) | kFgpSsTgidArg;
    return raw_fgp_ctl(cmd, static_cast<uint64_t>(tgid), nullptr);
}

static bool query_kernel_iso_count(uint32_t *out) {
    uint32_t cmd = kFgpCtlMagic | (kFgpOpGetStatus << 16) | kFgpStatIsoCount;
    return raw_fgp_ctl(cmd, 0, out);
}

static void record_replay_entry_locked(uint32_t iso_uid, uint32_t host_app) {
    size_t empty = kReplayCacheMax;
    for (size_t i = 0; i < kReplayCacheMax; i++) {
        if (g_replay[i].iso_uid == iso_uid && g_replay[i].host_app != 0) {
            g_replay[i].host_app = host_app;
            if (host_app == 0) g_replay[i].iso_uid = 0;
            return;
        }
        if (g_replay[i].host_app == 0 && empty == kReplayCacheMax) empty = i;
    }
    if (host_app == 0) return;
    size_t slot = (empty < kReplayCacheMax) ? empty : (g_replay_next++ % kReplayCacheMax);
    g_replay[slot].iso_uid = iso_uid;
    g_replay[slot].host_app = host_app;
}

static void replay_cached_entries_if_needed_locked() {
    uint32_t kcnt = 0;
    if (!query_kernel_iso_count(&kcnt) || kcnt > 0) return;
    for (size_t i = 0; i < kReplayCacheMax; i++) {
        if (g_replay[i].host_app != 0) {
            (void)push_iso_host_to_kernel(g_replay[i].iso_uid, g_replay[i].host_app);
        }
    }
}

/*
 * Direct in-process resolution + lock-free kernel push inside system_server:
 *   - Reads /data/system/packages.list directly (owned by uid=1000 system_server)
 *   - Pushes iso_uid -> host_appid directly to fgetpriority.ko via native syscall
 *     (fgetpriority.ko narrowly delegates ONLY FGP_ISO_HOST writes + iso count
 *     to uid=1000 comm="system_server", zero companion socket/FD lifetime bugs).
 */
static void report_isolated_launch(IsoReport rep) {
    rep.package_name[sizeof(rep.package_name) - 1] = '\0';
    rep.app_data_dir[sizeof(rep.app_data_dir) - 1] = '\0';
    rep.nice_name[sizeof(rep.nice_name) - 1] = '\0';

    uint32_t iso_app = rep.iso_uid % kUserOffset;
    if (!is_isolated_appid(iso_app)) return;

    pthread_mutex_lock(&g_ctl_mu);
    ++g_report_seq;
    uint32_t host_app = resolve_host_appid_locked(rep);
    replay_cached_entries_if_needed_locked();
    record_replay_entry_locked(rep.iso_uid, host_app);
    (void)push_iso_host_to_kernel(rep.iso_uid, host_app);
    pthread_mutex_unlock(&g_ctl_mu);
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
        if (__atomic_load_n(&g_bridge_active, __ATOMIC_ACQUIRE) == 0) return;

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
            report_isolated_launch(pending[i]);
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
    if (fd < 0 || !addr || __atomic_load_n(&g_bridge_active, __ATOMIC_ACQUIRE) == 0) return;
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
    if (fd < 0 || !name || __atomic_load_n(&g_bridge_active, __ATOMIC_ACQUIRE) == 0) return;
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
    if (fd < 0 || __atomic_load_n(&g_bridge_active, __ATOMIC_ACQUIRE) == 0) return;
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
        /*
         * Standard short-lived 1-shot RPC to check root-only disable_zygisk flag
         * and let the root companion register system_server's exact TGID into
         * fgetpriority.ko (preventing spoofing by other UID 1000 OEM services).
         */
        int comp_fd = api_->connectCompanion();
        if (comp_fd < 0) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        uint8_t req[5];
        req[0] = 'H';
        uint32_t pid = static_cast<uint32_t>(getpid());
        std::memcpy(req + 1, &pid, sizeof(pid));
        char reply = 0;
        bool enabled = (write_all_timeout(comp_fd, req, sizeof(req), 200) == IoResult::kOk &&
                        read_all_timeout(comp_fd, &reply, 1, 200) == IoResult::kOk &&
                        reply == 'E');
        close(comp_fd);

        if (!enabled) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        server_armed_ = true;
    }

    void postServerSpecialize(const zygisk::ServerSpecializeArgs *) override {
        if (!server_armed_) return;

        dev_t dev = 0;
        ino_t ino = 0;
        if (!find_lib_dev_ino("/libandroid_runtime.so", &dev, &ino)) {
            api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        if (pthread_key_create(&g_in_hook_key, nullptr) == 0) {
            g_in_hook_key_ready = true;
        }

        /*
         * Commit each PLT hook individually so transactional per-image hookers
         * (such as YukiZygisk's YukiPLT) never roll back an entire library when
         * an optional/legacy symbol is absent (SymbolNotFound).
         * Register standard Android 12-16 symbols first, and only probe legacy
         * Android 10-11 symbols if SendFileDescriptorVector(borrowed_fd) wasn't found.
         */
        auto try_plt_hook = [&](dev_t d, ino_t i, const char *sym, void *fn, void **orig) {
            api_->pltHookRegister(d, i, sym, fn, orig);
            (void)api_->pltHookCommit();
        };

        try_plt_hook(dev, ino, "socket_local_client_connect",
                     reinterpret_cast<void *>(hook_socket_local_client_connect),
                     reinterpret_cast<void **>(&g_orig_socket_local_client_connect));
        try_plt_hook(
            dev, ino,
            "_ZN7android4base24SendFileDescriptorVectorENS0_11borrowed_fdEPKvmRKNSt3__16vectorIiNS4_9allocatorIiEEEE",
            reinterpret_cast<void *>(hook_send_fd_vec_bfd),
            reinterpret_cast<void **>(&g_orig_send_fd_vec_bfd));
        try_plt_hook(dev, ino, "sendto", reinterpret_cast<void *>(hook_sendto),
                     reinterpret_cast<void **>(&g_orig_sendto));
        try_plt_hook(dev, ino, "connect", reinterpret_cast<void *>(hook_connect),
                     reinterpret_cast<void **>(&g_orig_connect));
        try_plt_hook(dev, ino, "close", reinterpret_cast<void *>(hook_close),
                     reinterpret_cast<void **>(&g_orig_close));
        try_plt_hook(dev, ino, "android_fdsan_close_with_tag",
                     reinterpret_cast<void *>(hook_runtime_fdsan_close),
                     reinterpret_cast<void **>(&g_orig_runtime_fdsan_close));
        try_plt_hook(dev, ino, "write", reinterpret_cast<void *>(hook_write),
                     reinterpret_cast<void **>(&g_orig_write));
        try_plt_hook(dev, ino, "writev", reinterpret_cast<void *>(hook_writev),
                     reinterpret_cast<void **>(&g_orig_writev));

        /* Legacy Android 10-11 write paths: only probe if borrowed_fd overload wasn't found */
        if (g_orig_send_fd_vec_bfd == nullptr) {
            try_plt_hook(
                dev, ino,
                "_ZN7android4base24SendFileDescriptorVectorEiPKvmRKNSt3__16vectorIiNS3_9allocatorIiEEEE",
                reinterpret_cast<void *>(hook_send_fd_vec_int),
                reinterpret_cast<void **>(&g_orig_send_fd_vec_int));
            if (g_orig_send_fd_vec_int == nullptr) {
                try_plt_hook(dev, ino, "sendmsg", reinterpret_cast<void *>(hook_sendmsg),
                             reinterpret_cast<void **>(&g_orig_sendmsg));
                try_plt_hook(dev, ino, "send", reinterpret_cast<void *>(hook_send),
                             reinterpret_cast<void **>(&g_orig_send));
            }
        }

        /* Also hook connect / close / android_fdsan_close_with_tag in libjavacore.so
         * for Os.connect() / Os.close(), ensuring reused FDs always refresh g_fd_class. */
        dev_t jdev = 0;
        ino_t jino = 0;
        if (find_lib_dev_ino("/libjavacore.so", &jdev, &jino) &&
            (jdev != dev || jino != ino)) {
            try_plt_hook(jdev, jino, "connect", reinterpret_cast<void *>(hook_javacore_connect),
                         reinterpret_cast<void **>(&g_orig_javacore_connect));
            try_plt_hook(jdev, jino, "close", reinterpret_cast<void *>(hook_javacore_close),
                         reinterpret_cast<void **>(&g_orig_javacore_close));
            try_plt_hook(jdev, jino, "android_fdsan_close_with_tag",
                         reinterpret_cast<void *>(hook_javacore_fdsan_close),
                         reinterpret_cast<void **>(&g_orig_javacore_fdsan_close));
        }

        /*
         * IMPORTANT: Never call DLCLOSE_MODULE_LIBRARY after pltHookCommit(),
         * even if a commit returns false! Earlier GOT entries may already be live —
         * dlclosing would unmap live hook code and crash system_server with SEGV_MAPERR.
         */
        bool has_write_hook = (g_orig_send_fd_vec_bfd != nullptr) ||
                              (g_orig_send_fd_vec_int != nullptr) ||
                              (g_orig_sendmsg != nullptr) ||
                              (g_orig_write != nullptr) ||
                              (g_orig_writev != nullptr) ||
                              (g_orig_send != nullptr) ||
                              (g_orig_sendto != nullptr);
        if (has_write_hook) {
            __atomic_store_n(&g_bridge_active, 1, __ATOMIC_RELEASE);
        }
    }

private:
    zygisk::Api *api_ = nullptr;
    bool server_armed_ = false;
};

/* ---------------- Root companion (short-lived 1-shot flag check + TGID registration) ---------------- */

static bool is_app_process_pid(uint32_t pid) {
    if (pid <= 1) return false;
    char path[64];
    char exe[128];
    std::snprintf(path, sizeof(path), "/proc/%u/exe", pid);
    ssize_t n = readlink(path, exe, sizeof(exe) - 1);
    if (n <= 0) return false;
    exe[n] = '\0';
    return std::strstr(exe, "/app_process") != nullptr;
}

static void fgp_companion_handler(int comp_fd) {
    uint8_t req[5] = {};
    if (read_all_timeout(comp_fd, req, sizeof(req), 300) != IoResult::kOk || req[0] != 'H') return;
    if (access(kDisableFlagPath, F_OK) == 0) {
        char dis = 'D';
        (void)write_all_timeout(comp_fd, &dis, 1, 200);
        return;
    }

    uint32_t reported_pid = 0;
    std::memcpy(&reported_pid, req + 1, sizeof(reported_pid));

    /* Prefer kernel-endorsed SO_PEERCRED; fall back to validated reported_pid if
       Zygisk proxies companion connections through a daemon-created socketpair. */
    uint32_t ss_pid = 0;
    struct ucred cred{};
    socklen_t clen = sizeof(cred);
    if (getsockopt(comp_fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0 &&
        cred.pid > 1 && is_app_process_pid(static_cast<uint32_t>(cred.pid))) {
        ss_pid = static_cast<uint32_t>(cred.pid);
    } else if (is_app_process_pid(reported_pid)) {
        ss_pid = reported_pid;
    }
    if (ss_pid > 1) {
        (void)push_ss_tgid_to_kernel(ss_pid);
    }

    char en = 'E';
    (void)write_all_timeout(comp_fd, &en, 1, 200);
}

} // namespace

REGISTER_ZYGISK_MODULE(FgpZygiskModule)
REGISTER_ZYGISK_COMPANION(fgp_companion_handler)

#endif // FGP_ZYGISK_HOST_TEST
