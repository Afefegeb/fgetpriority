// SPDX-License-Identifier: GPL-2.0-only
/*
 * fgp_sync - Native HMA-OSS policy compiler & event-driven inotify watcher
 *            for fgetpriority.
 *
 * Modes:
 *   fgp_sync sync [--early] [--force] [--trigger NAME]
 *   fgp_sync watch
 *   fgp_sync status
 *   fgp_sync compile-test <hma_config.json> [preset_cache.json] [apps.tsv]
 *
 * Design guarantees:
 *   - 1-to-1 parity with module/webroot/hma_presets.js (all 7 HMA-OSS built-in
 *     presets + live preset_cache_v2.json + riskyPackageCache + whitelist/
 *     blacklist precedence + caller deduplication into unlimited dynamic slots).
 *   - Preserves all user manual settings in config.conf (feature switches,
 *     manual hide_pkg/hide_uid overlays such as OS privacy-space apps, manual
 *     allow/scope/exempt lists).
 *   - Zero polling in watch mode: blocks in poll() on inotify fd (0% CPU idle),
 *     2-second debounce coalescing burst updates (packages.list + preset_cache),
 *     FNV-1a semantic hash dedup, single-instance flock + clean SIGTERM exit.
 *   - Zero dependency on Zygisk (works on cold boot and temporary-root installs).
 */

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

#ifdef __linux__
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

static constexpr const char *kSyncSh      = "/data/adb/modules/fgetpriority/scripts/sync.sh";
static constexpr const char *kFgpctlBin   = "/data/adb/modules/fgetpriority/bin/fgpctl";
static constexpr const char *kConfDir     = "/data/adb/fgetpriority";
static constexpr const char *kConfFile    = "/data/adb/fgetpriority/config.conf";
static constexpr const char *kRuntimeFile = "/data/adb/fgetpriority/runtime.conf";
static constexpr const char *kApplyLock   = "/data/adb/fgetpriority/.apply.lock";
static constexpr const char *kHashFile    = "/data/adb/fgetpriority/.hma_sync.hash";
static constexpr const char *kStateFile   = "/data/adb/fgetpriority/hma_sync_state.json";
static constexpr const char *kWatchLock   = "/data/adb/fgetpriority/.watch.lock";
static constexpr const char *kWatchPid    = "/data/adb/fgetpriority/.watch.pid";
static constexpr const char *kPkgList     = "/data/system/packages.list";

static constexpr const char *kHmaPkgName  = "org.frknkrc44.hma_oss";
static constexpr int kMaxKernelProfiles   = 10000;
static constexpr int kDebounceMs          = 2000;
static constexpr int kHealthPollMs        = 15000;

/* ===================== Minimal RFC 8259 JSON Parser ===================== */

struct JsonVal {
    enum Type { kNull, kBool, kNumber, kString, kArray, kObject };
    Type type = kNull;
    bool bval = false;
    double nval = 0.0;
    std::string sval;
    std::vector<JsonVal> arr;
    std::map<std::string, JsonVal> obj;

    const JsonVal *get(const std::string &k) const {
        if (type != kObject) return nullptr;
        auto it = obj.find(k);
        return (it != obj.end()) ? &it->second : nullptr;
    }
};

struct JsonParser {
    const char *s;
    size_t len;
    size_t pos;

    JsonParser(const char *str, size_t n) : s(str), len(n), pos(0) {}

    void skip_ws() {
        while (pos < len) {
            unsigned char c = static_cast<unsigned char>(s[pos]);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') pos++;
            else break;
        }
    }

    static int hex_val(char c) {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    }

    static void append_utf8(std::string &out, uint32_t cp) {
        if (cp <= 0x7FU) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFU) {
            out.push_back(static_cast<char>(0xC0U | (cp >> 6)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        } else if (cp <= 0xFFFFU) {
            out.push_back(static_cast<char>(0xE0U | (cp >> 12)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        } else if (cp <= 0x10FFFFU) {
            out.push_back(static_cast<char>(0xF0U | (cp >> 18)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
            out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
        }
    }

    bool parse_hex4(uint32_t &out) {
        if (pos + 4 > len) return false;
        uint32_t v = 0;
        for (int i = 0; i < 4; i++) {
            int d = hex_val(s[pos++]);
            if (d < 0) return false;
            v = (v << 4) | static_cast<uint32_t>(d);
        }
        out = v;
        return true;
    }

    bool parse_string(std::string &out) {
        if (pos >= len || s[pos] != '"') return false;
        pos++;
        out.clear();
        while (pos < len) {
            char c = s[pos++];
            if (c == '"') return true;
            if (c == '\\') {
                if (pos >= len) return false;
                char e = s[pos++];
                switch (e) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800U && cp <= 0xDBFFU) {
                            if (pos + 2 <= len && s[pos] == '\\' && s[pos + 1] == 'u') {
                                pos += 2;
                                uint32_t lo = 0;
                                if (!parse_hex4(lo)) return false;
                                if (lo >= 0xDC00U && lo <= 0xDFFFU) {
                                    cp = 0x10000U + (((cp - 0xD800U) << 10) | (lo - 0xDC00U));
                                }
                            }
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool parse_value(JsonVal &out, int depth = 0) {
        if (depth > 64) return false;
        skip_ws();
        if (pos >= len) return false;
        char c = s[pos];
        if (c == '"') {
            out.type = JsonVal::kString;
            return parse_string(out.sval);
        }
        if (c == '{') {
            pos++;
            out.type = JsonVal::kObject;
            out.obj.clear();
            skip_ws();
            if (pos < len && s[pos] == '}') {
                pos++;
                return true;
            }
            while (pos < len) {
                skip_ws();
                std::string k;
                if (!parse_string(k)) return false;
                skip_ws();
                if (pos >= len || s[pos] != ':') return false;
                pos++;
                JsonVal v;
                if (!parse_value(v, depth + 1)) return false;
                out.obj[std::move(k)] = std::move(v);
                skip_ws();
                if (pos < len && s[pos] == ',') {
                    pos++;
                    continue;
                }
                if (pos < len && s[pos] == '}') {
                    pos++;
                    return true;
                }
                return false;
            }
            return false;
        }
        if (c == '[') {
            pos++;
            out.type = JsonVal::kArray;
            out.arr.clear();
            skip_ws();
            if (pos < len && s[pos] == ']') {
                pos++;
                return true;
            }
            while (pos < len) {
                JsonVal elem;
                if (!parse_value(elem, depth + 1)) return false;
                out.arr.push_back(std::move(elem));
                skip_ws();
                if (pos < len && s[pos] == ',') {
                    pos++;
                    continue;
                }
                if (pos < len && s[pos] == ']') {
                    pos++;
                    return true;
                }
                return false;
            }
            return false;
        }
        if (c == 't' && pos + 4 <= len && std::memcmp(s + pos, "true", 4) == 0) {
            pos += 4;
            out.type = JsonVal::kBool;
            out.bval = true;
            return true;
        }
        if (c == 'f' && pos + 5 <= len && std::memcmp(s + pos, "false", 5) == 0) {
            pos += 5;
            out.type = JsonVal::kBool;
            out.bval = false;
            return true;
        }
        if (c == 'n' && pos + 4 <= len && std::memcmp(s + pos, "null", 4) == 0) {
            pos += 4;
            out.type = JsonVal::kNull;
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            size_t start = pos;
            if (s[pos] == '-') pos++;
            if (pos >= len || s[pos] < '0' || s[pos] > '9') return false;
            while (pos < len && s[pos] >= '0' && s[pos] <= '9') pos++;
            if (pos < len && s[pos] == '.') {
                pos++;
                if (pos >= len || s[pos] < '0' || s[pos] > '9') return false;
                while (pos < len && s[pos] >= '0' && s[pos] <= '9') pos++;
            }
            if (pos < len && (s[pos] == 'e' || s[pos] == 'E')) {
                pos++;
                if (pos < len && (s[pos] == '+' || s[pos] == '-')) pos++;
                if (pos >= len || s[pos] < '0' || s[pos] > '9') return false;
                while (pos < len && s[pos] >= '0' && s[pos] <= '9') pos++;
            }
            std::string num(s + start, pos - start);
            out.type = JsonVal::kNumber;
            out.nval = std::strtod(num.c_str(), nullptr);
            return true;
        }
        return false;
    }
};

static bool parse_json(const std::string &text, JsonVal &out) {
    const char *p = text.data();
    size_t n = text.size();
    /* Skip UTF-8 BOM if present */
    if (n >= 3 && static_cast<unsigned char>(p[0]) == 0xEF &&
        static_cast<unsigned char>(p[1]) == 0xBB &&
        static_cast<unsigned char>(p[2]) == 0xBF) {
        p += 3;
        n -= 3;
    }
    JsonParser parser(p, n);
    if (!parser.parse_value(out)) return false;
    parser.skip_ws();
    return parser.pos == n;
}

/* ===================== HMA-OSS Built-in Preset Tables ===================== */

static bool str_starts_with(const std::string &s, const char *prefix) {
    size_t plen = std::strlen(prefix);
    return s.size() >= plen && std::memcmp(s.data(), prefix, plen) == 0;
}

static bool str_ends_with(const std::string &s, const char *suffix) {
    size_t slen = std::strlen(suffix);
    return s.size() >= slen && std::memcmp(s.data() + s.size() - slen, suffix, slen) == 0;
}

static bool starts_with_any(const std::string &s, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (str_starts_with(s, list[i])) return true;
    }
    return false;
}

static bool ends_with_any(const std::string &s, const char *const *list, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (str_ends_with(s, list[i])) return true;
    }
    return false;
}

static const std::set<std::string> &risky_packages() {
    static const std::set<std::string> s = {
        "com.google.android.gms",
        "com.google.android.gsf",
        "com.android.vending"
    };
    return s;
}

static const std::set<std::string> &packages_should_not_hide() {
    static const std::set<std::string> s = {
        "android",
        "android.media",
        "android.uid.system",
        "android.uid.shell",
        "android.uid.systemui",
        "com.android.permissioncontroller",
        "com.android.providers.downloads",
        "com.android.providers.downloads.ui",
        "com.android.providers.media",
        "com.android.providers.media.module",
        "com.android.providers.settings",
        "com.google.android.providers.media.module",
        "com.google.android.permissioncontroller",
        "com.miui.securitycenter"
    };
    return s;
}

static const std::vector<std::string> &preset_names() {
    static const std::vector<std::string> v = {
        "root_apps",
        "xposed",
        "sus_apps",
        "detector_apps",
        "shizuku_dhizuku",
        "accessibility_apps",
        "custom_rom"
    };
    return v;
}

static const std::set<std::string> &exact_custom_rom() {
    static const std::set<std::string> s = {
        "io.chaldeaprjkt.gamespace",
        "powersaver.pro"
    };
    return s;
}

static const std::set<std::string> &exact_detector_apps() {
    static const std::set<std::string> s = {
        "com.reveny.nativecheck",
        "icu.nullptr.nativetest",
        "io.github.rabehx.securify",
        "com.zhenxi.hunter",
        "io.github.vvb2060.mahoshojo",
        "io.github.huskydg.memorydetector",
        "org.akanework.checker",
        "icu.nullptr.applistdetector",
        "com.byxiaorun.detector",
        "com.kimchangyoun.rootbeerFresh.sample",
        "com.androidfung.drminfo",
        "com.kikyps.crackme",
        "org.matrix.demo",
        "com.rem01gaming.disclosure",
        "luna.safe.luna",
        "com.AndroLua",
        "com.detect.mt",
        "io.liankong.riskdetector",
        "com.suisho.rc",
        "com.ahmed.security_tester",
        "id.my.pjm.qbcd_okr_dvii",
        "wu.Zygisk.Detector",
        "com.atominvention.rootchecker",
        "com.joeykrim.rootcheck",
        "com.longz.detector",
        "com.anycheck.app",
        "by.sheerboy.femboydetector",
        "com.juanma0511.rootdetector",
        "com.lingqing.detector",
        "com.android.nativetest",
        "com.youhu.laifu",
        "wu.Rookie.Detector",
        "com.fkjc.zcro",
        "wu.keyChain.test",
        "at.persie0.root_detection_app",
        "at.austriao.fake_gps_detector_app",
        "io.ngankbakaa.lineage.detector",
        "com.dexprotector.detector.envchecks",
        "krypton.tbsafetychecker",
        "gr.nikolasspyr.integritycheck",
        "com.henrikherzig.playintegritychecker",
        "com.thend.integritychecker",
        "com.flinkapps.safteynet",
        "com.bryancandi.knoxcheck"
    };
    return s;
}

static const std::set<std::string> &exact_root_apps() {
    static const std::set<std::string> s = {
        "me.weishu.kernelsu",
        "com.rifsxd.ksunext",
        "com.sukisu.ultra",
        "me.bmax.apatch",
        "com.topjohnwu.magisk",
        "io.github.a13e300.ksuwebui",
        "com.fox2code.mmm",
        "id.kuato.diskhealth",
        "com.sunilpaulmathew.debloater",
        "com.garyodernichts.downgrader",
        "eu.roggstar.getmitokens",
        "io.github.domi04151309.powerapp",
        "eu.roggstar.luigithehunter.batterycalibrate",
        "at.or.at.plugoffairplane",
        "tk.giesecke.phoenix",
        "com.corphish.nightlight.generic",
        "com.zinaro.cachecleanerwidget",
        "de.buttercookie.simbadroid",
        "simple.reboot.com",
        "ru.evgeniy.dpitunnel",
        "ca.mudar.fairphone.peaceofmind",
        "com.gitlab.giwiniswut.rwremount",
        "com.machiav3lli.backup",
        "com.bartixxx.opflashcontrol",
        "org.nuntius35.wrongpinshutdown",
        "ru.nsu.bobrofon.easysshfs",
        "x1125io.initdlight",
        "com.byyoung.setting",
        "web1n.stopapp",
        "org.adaway",
        "com.mrsep.ttlchanger",
        "mattecarra.accapp",
        "io.github.saeeddev94.pixelnr",
        "com.js.nowakelock",
        "me.twrp.twrpapp",
        "com.slash.batterychargelimit",
        "com.valhalla.thor",
        "me.itejo443.bindhosts",
        "com.softwarebakery.drivedroid",
        "com.tester.wpswpatester",
        "com.paget96.lsandroid",
        "ua.polodarb.gmsflags",
        "ua.polodarb.gmsflags.reborn",
        "com.tortel.syslog",
        "com.jhc.detach",
        "com.rk.taskmanager",
        "be.mygod.vpnhotspot",
        "com.emanuelef.remote_capture",
        "com.mayank.rucky",
        "org.csploit.android",
        "whid.usb.injector",
        "de.tu_darmstadt.seemoo.nexmon",
        "remote.hid.keyboard.client",
        "de.srlabs.snoopsnitch",
        "com.hijacker",
        "su.sniff.cepter",
        "me.jsonet.jshook",
        "com.simo.fhook",
        "com.omarea.vtools",
        "james.dsp",
        "flar2.exkernelmanager",
        "com.franco.kernel",
        "com.lybxlpsv.kernelmanager",
        "com.html6405.boefflakernelconfig",
        "ccc71.st.cpu",
        "com.umang96.radon",
        "com.rve.rvkernelmanager",
        "id.xms.xtrakernelmanager"
    };
    return s;
}

static const std::set<std::string> &exact_xposed() {
    static const std::set<std::string> s = {
        kHmaPkgName,
        "icu.nullptr.hidemyapplist",
        "com.tsng.hidemyapplist"
    };
    return s;
}

static const std::set<std::string> &exact_sus_apps() {
    static const std::set<std::string> s = {
        "com.reveny.vbmetafix.service",
        "berserker.android.apps.sshdroid",
        "com.iamaner.oneclickfreeze",
        "com.shamanland.privatescreenshots",
        "org.connectbot",
        "com.devolutions.remotedesktopmanager",
        "com.anydesk.anydeskandroid",
        "com.carriez.flutter_hbb",
        "com.happymod.apk",
        "com.pd.pdhelper",
        "cm.aptoide.pt",
        "com.speedsoftware.rootexplorer",
        "me.zhanghai.android.files",
        "com.lonelycatgames.Xplore",
        "org.fossify.filemanager",
        "com.amaze.filemanager",
        "com.ceco.gravitybox.unlocker"
    };
    return s;
}

static const std::set<std::string> &exact_shizuku() {
    static const std::set<std::string> s = {
        "com.rosan.dhizuku"
    };
    return s;
}

static bool matches_detector_rule(const std::string &pkg) {
    if (exact_detector_apps().count(pkg)) return true;
    if (str_starts_with(pkg, "me.garfieldhan.")) return true;
    if (pkg.find("chunqiu") != std::string::npos || pkg.find("chuqniu") != std::string::npos) return true;
    if (str_ends_with(pkg, ".duckdetector") || str_ends_with(pkg, ".keyattestation")) return true;
    return false;
}

static bool matches_custom_rom_rule(const std::string &pkg) {
    static const char *const kPrefixes[] = {
        "lineageos.", "org.lineageos.", "com.caf.", "org.calyxos.", "co.aospa.",
        "org.omnirom.", "org.protonaosp.", "org.evolution.", "org.evolutionx.",
        "com.android.system.switch.", "com.accents.", "com.alpha.",
        "com.android.systemui.", "com.android.theme.", "com.bootleggers.",
        "com.custom.overlay.", "com.gnonymous.gvisualmod.", "com.libremobileos.",
        "com.nikgapps.", "com.potato.", "eu.xiaomi."
    };
    static const char *const kSuffixes[] = {
        ".evolution", ".evolutionx", ".overlay.fog"
    };
    if (exact_custom_rom().count(pkg)) return true;
    if (starts_with_any(pkg, kPrefixes, sizeof(kPrefixes) / sizeof(kPrefixes[0]))) return true;
    if (ends_with_any(pkg, kSuffixes, sizeof(kSuffixes) / sizeof(kSuffixes[0]))) return true;
    return false;
}

static bool matches_root_rule(const std::string &pkg, const std::set<std::string> &detector_set) {
    static const char *const kPrefixes[] = {
        "dev.ukanth.ufirewall", "xzr.", "moe.xzr.", "org.lsposed",
        "com.drdisagree.iconify", "com.dergoogler.mmrl",
        "com.xayah.databackup", "com.smartpack.", "org.fdroid.fdroid.privileged"
    };
    static const char *const kSuffixes[] = {
        ".viper4android", ".viperfx", ".magisk", ".apatch"
    };
    if (detector_set.count(pkg)) return false;
    if (exact_root_apps().count(pkg)) return true;
    if (starts_with_any(pkg, kPrefixes, sizeof(kPrefixes) / sizeof(kPrefixes[0]))) return true;
    if (ends_with_any(pkg, kSuffixes, sizeof(kSuffixes) / sizeof(kSuffixes[0]))) return true;
    if (pkg.find(".busybox") != std::string::npos || pkg.find(".apatch.") != std::string::npos) return true;
    return false;
}

static bool matches_sus_rule(const std::string &pkg) {
    static const char *const kPrefixes[] = {
        "com.offsec.", "com.termux", "com.realvnc.", "nextapp.fx",
        "com.ghisler.", "ru.zdevs.", "com.mixplorer", "bin.mt.",
        "com.x0.strai.", "com.microsoft.rdc.", "com.teamviewer."
    };
    if (exact_sus_apps().count(pkg)) return true;
    if (starts_with_any(pkg, kPrefixes, sizeof(kPrefixes) / sizeof(kPrefixes[0]))) return true;
    return false;
}

static bool matches_shizuku_rule(const std::string &pkg) {
    if (exact_shizuku().count(pkg)) return true;
    if (str_starts_with(pkg, "moe.shizuku.")) return true;
    return false;
}

/* ===================== HMA-OSS Policy Compiler ===================== */

struct CompiledProfile {
    int slot = 0;
    std::string mode = "blacklist";
    bool prof_sys = false;
    std::set<std::string> hide_pkg;
    std::set<std::string> allow_pkg;
    std::vector<std::string> callers;
};

struct HmaCompileResult {
    std::vector<CompiledProfile> profiles;
    std::map<std::string, int> bindings;
    std::set<std::string> exempt_pkg;
    int total_scopes = 0;
    int blacklist_scopes = 0;
    int whitelist_scopes = 0;
    int skipped_uninstalled = 0;
    bool has_live_cache = false;
};

static std::string sanitize_pkg(const std::string &pkg) {
    std::string out;
    out.reserve(pkg.size());
    for (char c : pkg) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
            out.push_back(c);
        }
    }
    return out;
}

static bool compile_hma_config(const JsonVal &hma_json,
                               const JsonVal *preset_cache,
                               const std::set<std::string> &installed_set,
                               HmaCompileResult &out) {
    if (hma_json.type != JsonVal::kObject) return false;
    out = HmaCompileResult{};

    const auto &no_hide = packages_should_not_hide();
    const auto &risky_callers = risky_packages();
    auto filter_installed = [&](const std::string &p) -> bool {
        return installed_set.empty() || installed_set.count(p) > 0;
    };

    /* 1. Resolve presets (live preset_cache_v2.json + built-in name rules) */
    std::map<std::string, std::set<std::string>> resolved;
    for (const auto &name : preset_names()) {
        resolved[name] = {};
    }
    std::set<std::string> risky_pkg_cache;

    if (preset_cache && preset_cache->type == JsonVal::kObject) {
        const JsonVal *cm = preset_cache->get("cache");
        if (cm && cm->type == JsonVal::kObject) {
            out.has_live_cache = !cm->obj.empty();
            for (const auto &kv : cm->obj) {
                if (kv.second.type != JsonVal::kArray) continue;
                auto &dst = resolved[kv.first];
                for (const auto &item : kv.second.arr) {
                    if (item.type != JsonVal::kString || item.sval.empty()) continue;
                    if (no_hide.count(item.sval)) continue;
                    if (filter_installed(item.sval)) dst.insert(item.sval);
                }
            }
        }
        const JsonVal *rc = preset_cache->get("riskyPackageCache");
        if (rc && rc->type == JsonVal::kArray) {
            for (const auto &item : rc->arr) {
                if (item.type == JsonVal::kString && !item.sval.empty())
                    risky_pkg_cache.insert(item.sval);
            }
        }
    }

    for (const auto &pkg : installed_set) {
        if (no_hide.count(pkg)) continue;
        if (matches_detector_rule(pkg)) resolved["detector_apps"].insert(pkg);
    }
    const auto &det_set = resolved["detector_apps"];
    for (const auto &pkg : installed_set) {
        if (no_hide.count(pkg)) continue;
        if (matches_custom_rom_rule(pkg)) resolved["custom_rom"].insert(pkg);
        if (matches_root_rule(pkg, det_set)) resolved["root_apps"].insert(pkg);
        if (exact_xposed().count(pkg)) resolved["xposed"].insert(pkg);
        if (matches_sus_rule(pkg)) resolved["sus_apps"].insert(pkg);
        if (matches_shizuku_rule(pkg)) resolved["shizuku_dhizuku"].insert(pkg);
    }

    /* 2. Extract global ignoredPackagesForPresets, templates, scope */
    std::set<std::string> ignored_for_presets;
    if (const JsonVal *ig = hma_json.get("ignoredPackagesForPresets")) {
        if (ig->type == JsonVal::kArray) {
            for (const auto &item : ig->arr) {
                if (item.type == JsonVal::kString && !item.sval.empty())
                    ignored_for_presets.insert(item.sval);
            }
        }
    }

    const JsonVal *templates_obj = hma_json.get("templates");
    const JsonVal *scope_obj = hma_json.get("scope");

    struct CallerEntry {
        std::string caller;
        std::string mode;
        bool prof_sys;
        std::set<std::string> hidden;
        std::set<std::string> allow;
    };
    std::vector<CallerEntry> per_caller;

    if (scope_obj && scope_obj->type == JsonVal::kObject) {
        for (const auto &kv : scope_obj->obj) {
            const std::string &caller = kv.first;
            const JsonVal &app_cfg = kv.second;
            if (caller.empty() || caller == kHmaPkgName || no_hide.count(caller)) continue;
            if (!installed_set.empty() && !installed_set.count(caller)) {
                out.skipped_uninstalled++;
                continue;
            }
            if (app_cfg.type != JsonVal::kObject) continue;

            bool use_whitelist = false;
            if (const JsonVal *v = app_cfg.get("useWhitelist")) {
                if (v->type == JsonVal::kBool) use_whitelist = v->bval;
            }
            bool exclude_system = true;
            if (const JsonVal *v = app_cfg.get("excludeSystemApps")) {
                if (v->type == JsonVal::kBool) exclude_system = v->bval;
            }

            std::set<std::string> extra_app;
            if (const JsonVal *v = app_cfg.get("extraAppList")) {
                if (v->type == JsonVal::kArray) {
                    for (const auto &it : v->arr) {
                        if (it.type == JsonVal::kString && !it.sval.empty())
                            extra_app.insert(it.sval);
                    }
                }
            }
            std::set<std::string> extra_opp;
            if (const JsonVal *v = app_cfg.get("extraOppositeAppList")) {
                if (v->type == JsonVal::kArray) {
                    for (const auto &it : v->arr) {
                        if (it.type == JsonVal::kString && !it.sval.empty())
                            extra_opp.insert(it.sval);
                    }
                }
            }

            bool is_risky_caller = (risky_callers.count(caller) > 0);

            std::set<std::string> tpl_apps;
            if (const JsonVal *at = app_cfg.get("applyTemplates")) {
                if (at->type == JsonVal::kArray && templates_obj && templates_obj->type == JsonVal::kObject) {
                    for (const auto &tn : at->arr) {
                        if (tn.type != JsonVal::kString) continue;
                        const JsonVal *tpl = templates_obj->get(tn.sval);
                        if (!tpl || tpl->type != JsonVal::kObject) continue;
                        const JsonVal *al = tpl->get("appList");
                        if (!al || al->type != JsonVal::kArray) continue;
                        for (const auto &p : al->arr) {
                            if (p.type == JsonVal::kString && !p.sval.empty() &&
                                !no_hide.count(p.sval) && filter_installed(p.sval)) {
                                tpl_apps.insert(p.sval);
                            }
                        }
                    }
                }
            }

            std::set<std::string> preset_apps;
            if (const JsonVal *ap = app_cfg.get("applyPresets")) {
                if (ap->type == JsonVal::kArray) {
                    for (const auto &pn : ap->arr) {
                        if (pn.type != JsonVal::kString) continue;
                        auto it = resolved.find(pn.sval);
                        if (it == resolved.end()) continue;
                        for (const auto &p : it->second) {
                            if (ignored_for_presets.count(p) || no_hide.count(p)) continue;
                            if (filter_installed(p)) preset_apps.insert(p);
                        }
                    }
                }
            }

            CallerEntry ce;
            ce.caller = caller;
            if (!use_whitelist) {
                out.blacklist_scopes++;
                ce.mode = "blacklist";
                ce.prof_sys = false;
                for (const auto &p : extra_app) {
                    if (!no_hide.count(p) && filter_installed(p)) ce.hidden.insert(p);
                }
                for (const auto &p : tpl_apps) {
                    if (extra_app.count(p) || extra_opp.count(p)) continue;
                    if (is_risky_caller && risky_pkg_cache.count(p)) continue;
                    ce.hidden.insert(p);
                }
                for (const auto &p : preset_apps) {
                    if (extra_app.count(p) || extra_opp.count(p)) continue;
                    if (is_risky_caller && risky_pkg_cache.count(p)) continue;
                    ce.hidden.insert(p);
                }
                for (const auto &p : extra_opp) {
                    if (!extra_app.count(p)) ce.hidden.erase(p);
                }
            } else {
                out.whitelist_scopes++;
                ce.mode = "allowlist";
                ce.prof_sys = exclude_system;
                for (const auto &p : no_hide) {
                    if (filter_installed(p)) ce.allow.insert(p);
                }
                for (const auto &p : extra_app) {
                    if (filter_installed(p)) ce.allow.insert(p);
                }
                for (const auto &p : extra_opp) {
                    if (!extra_app.count(p) && !no_hide.count(p) && filter_installed(p))
                        ce.hidden.insert(p);
                }
                for (const auto &p : tpl_apps) {
                    if (extra_opp.count(p)) continue;
                    ce.allow.insert(p);
                }
                for (const auto &p : preset_apps) {
                    if (extra_app.count(p) || tpl_apps.count(p)) continue;
                    if (is_risky_caller && risky_pkg_cache.count(p)) continue;
                    ce.hidden.insert(p);
                }
            }
            per_caller.push_back(std::move(ce));
        }
    }

    out.total_scopes = static_cast<int>(per_caller.size());

    /* 3. Deduplicate identical (mode, prof_sys, hidden, allow) into dynamic slots 1..N */
    struct Group {
        std::string sig;
        std::string mode;
        bool prof_sys = false;
        std::set<std::string> hidden;
        std::set<std::string> allow;
        std::vector<std::string> callers;
    };
    std::map<std::string, size_t> sig_idx;
    std::vector<Group> groups;

    for (auto &ce : per_caller) {
        std::string sig;
        sig.reserve(64 + ce.hidden.size() * 24 + ce.allow.size() * 24);
        sig += ce.mode;
        sig += ce.prof_sys ? "|1|H:" : "|0|H:";
        bool first = true;
        for (const auto &h : ce.hidden) {
            if (!first) sig.push_back(',');
            first = false;
            sig += h;
        }
        sig += "|A:";
        first = true;
        for (const auto &a : ce.allow) {
            if (!first) sig.push_back(',');
            first = false;
            sig += a;
        }
        auto it = sig_idx.find(sig);
        if (it == sig_idx.end()) {
            Group g;
            g.sig = sig;
            g.mode = ce.mode;
            g.prof_sys = ce.prof_sys;
            g.hidden = std::move(ce.hidden);
            g.allow = std::move(ce.allow);
            g.callers.push_back(ce.caller);
            sig_idx[sig] = groups.size();
            groups.push_back(std::move(g));
        } else {
            groups[it->second].callers.push_back(ce.caller);
        }
    }

    std::stable_sort(groups.begin(), groups.end(), [](const Group &a, const Group &b) {
        if (a.callers.size() != b.callers.size()) return a.callers.size() > b.callers.size();
        return a.sig < b.sig;
    });

    if (static_cast<int>(groups.size()) > kMaxKernelProfiles) {
        Group merged;
        merged.mode = "blacklist";
        merged.prof_sys = false;
        for (size_t i = static_cast<size_t>(kMaxKernelProfiles - 1); i < groups.size(); i++) {
            for (const auto &c : groups[i].callers) merged.callers.push_back(c);
            for (const auto &h : groups[i].hidden) merged.hidden.insert(h);
        }
        groups.resize(static_cast<size_t>(kMaxKernelProfiles - 1));
        groups.push_back(std::move(merged));
    }

    for (size_t i = 0; i < groups.size(); i++) {
        CompiledProfile cp;
        cp.slot = static_cast<int>(i + 1);
        cp.mode = groups[i].mode;
        cp.prof_sys = groups[i].prof_sys;
        cp.hide_pkg = std::move(groups[i].hidden);
        cp.allow_pkg = std::move(groups[i].allow);
        cp.callers = std::move(groups[i].callers);
        for (const auto &c : cp.callers) {
            out.bindings[c] = cp.slot;
        }
        out.profiles.push_back(std::move(cp));
    }

    static const char *const kHmaManagers[] = {
        kHmaPkgName,
        "com.tsng.hidemyapplist",
        "icu.nullptr.hidemyapplist"
    };
    for (const char *m : kHmaManagers) {
        if (filter_installed(m)) out.exempt_pkg.insert(m);
    }
    for (const auto &p : no_hide) {
        if (filter_installed(p)) out.exempt_pkg.insert(p);
    }
    return true;
}

/* ===================== config.conf Parser & Merger ===================== */

struct FgpConfig {
    bool enabled = true;
    std::string mode = "blacklist";
    std::string caller_mode = "all";
    bool filter_isolated = true;
    bool filter_sandbox = true;
    bool hide_cross_user = false;
    bool require_seccomp = true;
    bool hide_cgroup = true;
    bool hide_data = true;
    bool auto_allow_system = true;
    bool hma_auto_sync = false;

    std::set<std::string> hide_pkg;
    std::set<std::string> allow_pkg;
    std::set<std::string> scope_pkg;
    std::set<std::string> exempt_pkg;
    std::set<int> hide_uid;
    std::set<int> allow_uid;
    std::set<int> scope_uid;
    std::set<int> exempt_uid;

    std::map<int, CompiledProfile> profiles;
    std::map<std::string, int> bind_pkg;
    std::map<int, int> bind_uid;
};

static std::string trim_str(const std::string &s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
    return s.substr(a, b - a);
}

static bool parse_int_strict(const std::string &s, int &out) {
    if (s.empty()) return false;
    long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10L + (c - '0');
        if (v > 2000000000L) return false;
    }
    out = static_cast<int>(v);
    return true;
}

static void parse_config_text(const std::string &text, FgpConfig &cfg) {
    cfg = FgpConfig{};
    size_t pos = 0;
    while (pos < text.size()) {
        size_t nl = text.find('\n', pos);
        if (nl == std::string::npos) nl = text.size();
        std::string line = trim_str(text.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty() || line[0] == '#') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos || eq == 0) continue;
        std::string k = trim_str(line.substr(0, eq));
        std::string v = trim_str(line.substr(eq + 1));

        if (k == "enabled") cfg.enabled = (v == "1");
        else if (k == "mode" && (v == "blacklist" || v == "allowlist" || v == "all")) cfg.mode = v;
        else if (k == "caller_mode" && (v == "all" || v == "scoped")) cfg.caller_mode = v;
        else if (k == "filter_isolated") cfg.filter_isolated = (v == "1");
        else if (k == "filter_sandbox") cfg.filter_sandbox = (v == "1");
        else if (k == "hide_cross_user") cfg.hide_cross_user = (v == "1");
        else if (k == "require_seccomp") cfg.require_seccomp = (v == "1");
        else if (k == "hide_cgroup") cfg.hide_cgroup = (v == "1");
        else if (k == "hide_data") cfg.hide_data = (v == "1");
        else if (k == "auto_allow_system") cfg.auto_allow_system = (v == "1");
        else if (k == "hma_auto_sync") cfg.hma_auto_sync = (v == "1");
        else if (k == "hide_pkg" && !v.empty()) cfg.hide_pkg.insert(v);
        else if (k == "allow_pkg" && !v.empty()) cfg.allow_pkg.insert(v);
        else if (k == "scope_pkg" && !v.empty()) cfg.scope_pkg.insert(v);
        else if (k == "exempt_pkg" && !v.empty()) cfg.exempt_pkg.insert(v);
        else if (k == "hide_uid" || k == "allow_uid" || k == "scope_uid" || k == "exempt_uid") {
            int raw_u = 0;
            if (parse_int_strict(v, raw_u)) {
                int u = raw_u % 100000;
                if (u >= 10000 && u <= 19999) {
                    if (k == "hide_uid") cfg.hide_uid.insert(u);
                    else if (k == "allow_uid") cfg.allow_uid.insert(u);
                    else if (k == "scope_uid") cfg.scope_uid.insert(u);
                    else cfg.exempt_uid.insert(u);
                }
            }
        } else if (k == "prof_mode" || k == "prof_sys" || k == "prof_hide_pkg" || k == "prof_allow_pkg") {
            size_t col = v.find(':');
            if (col == std::string::npos || col == 0) continue;
            int slot = 0;
            if (!parse_int_strict(v.substr(0, col), slot) || slot < 1 || slot > kMaxKernelProfiles) continue;
            std::string rest = v.substr(col + 1);
            auto &p = cfg.profiles[slot];
            p.slot = slot;
            if (k == "prof_mode" && (rest == "blacklist" || rest == "allowlist" || rest == "all")) p.mode = rest;
            else if (k == "prof_sys") p.prof_sys = (rest == "1");
            else if (k == "prof_hide_pkg" && !rest.empty()) p.hide_pkg.insert(rest);
            else if (k == "prof_allow_pkg" && !rest.empty()) p.allow_pkg.insert(rest);
        } else if (k == "bind_pkg") {
            size_t col = v.find(':');
            if (col == std::string::npos || col == 0) continue;
            std::string pkg = v.substr(0, col);
            int slot = 0;
            if (!pkg.empty() && parse_int_strict(v.substr(col + 1), slot) && slot >= 1 && slot <= kMaxKernelProfiles) {
                cfg.profiles[slot].slot = slot;
                cfg.bind_pkg[pkg] = slot;
            }
        } else if (k == "bind_uid") {
            size_t col = v.find(':');
            if (col == std::string::npos || col == 0) continue;
            int u = 0, slot = 0;
            if (parse_int_strict(v.substr(0, col), u) && u >= 10000 && u <= 19999 &&
                parse_int_strict(v.substr(col + 1), slot) && slot >= 1 && slot <= kMaxKernelProfiles) {
                cfg.profiles[slot].slot = slot;
                cfg.bind_uid[u] = slot;
            }
        }
    }
}

static std::string serialize_config(const FgpConfig &cfg) {
    std::string out;
    out.reserve(8192);
    out += "# fgetpriority persistent configuration\n";
    out += std::string("enabled=") + (cfg.enabled ? "1\n" : "0\n");
    out += "mode=" + cfg.mode + "\n";
    out += "caller_mode=" + cfg.caller_mode + "\n";
    out += std::string("filter_isolated=") + (cfg.filter_isolated ? "1\n" : "0\n");
    out += std::string("filter_sandbox=") + (cfg.filter_sandbox ? "1\n" : "0\n");
    out += std::string("hide_cross_user=") + (cfg.hide_cross_user ? "1\n" : "0\n");
    out += std::string("require_seccomp=") + (cfg.require_seccomp ? "1\n" : "0\n");
    out += std::string("hide_cgroup=") + (cfg.hide_cgroup ? "1\n" : "0\n");
    out += std::string("hide_data=") + (cfg.hide_data ? "1\n" : "0\n");
    out += std::string("auto_allow_system=") + (cfg.auto_allow_system ? "1\n" : "0\n");
    out += std::string("hma_auto_sync=") + (cfg.hma_auto_sync ? "1\n" : "0\n");

    auto emit_pkg_set = [&](const char *key, const std::set<std::string> &s) {
        for (const auto &p : s) {
            std::string sp = sanitize_pkg(p);
            if (!sp.empty()) {
                out += key;
                out.push_back('=');
                out += sp;
                out.push_back('\n');
            }
        }
    };
    auto emit_uid_set = [&](const char *key, const std::set<int> &s) {
        for (int u : s) {
            out += key;
            out.push_back('=');
            out += std::to_string(u);
            out.push_back('\n');
        }
    };

    emit_pkg_set("hide_pkg", cfg.hide_pkg);
    emit_pkg_set("allow_pkg", cfg.allow_pkg);
    emit_pkg_set("scope_pkg", cfg.scope_pkg);
    emit_pkg_set("exempt_pkg", cfg.exempt_pkg);
    emit_uid_set("hide_uid", cfg.hide_uid);
    emit_uid_set("allow_uid", cfg.allow_uid);
    emit_uid_set("scope_uid", cfg.scope_uid);
    emit_uid_set("exempt_uid", cfg.exempt_uid);

    for (const auto &kv : cfg.profiles) {
        const auto &prof = kv.second;
        if (prof.slot < 1 || prof.slot > kMaxKernelProfiles) continue;
        std::string sstr = std::to_string(prof.slot);
        out += "prof_mode=" + sstr + ":" + prof.mode + "\n";
        out += "prof_sys=" + sstr + ":" + (prof.prof_sys ? "1\n" : "0\n");
        for (const auto &p : prof.hide_pkg) {
            std::string sp = sanitize_pkg(p);
            if (!sp.empty()) out += "prof_hide_pkg=" + sstr + ":" + sp + "\n";
        }
        for (const auto &p : prof.allow_pkg) {
            std::string sp = sanitize_pkg(p);
            if (!sp.empty()) out += "prof_allow_pkg=" + sstr + ":" + sp + "\n";
        }
    }
    for (const auto &kv : cfg.bind_pkg) {
        std::string sp = sanitize_pkg(kv.first);
        if (!sp.empty() && kv.second >= 1 && kv.second <= kMaxKernelProfiles) {
            out += "bind_pkg=" + sp + ":" + std::to_string(kv.second) + "\n";
        }
    }
    for (const auto &kv : cfg.bind_uid) {
        if (kv.first >= 10000 && kv.first <= 19999 && kv.second >= 1 && kv.second <= kMaxKernelProfiles) {
            out += "bind_uid=" + std::to_string(kv.first) + ":" + std::to_string(kv.second) + "\n";
        }
    }
    return out;
}

static void merge_hma_into_config(FgpConfig &cfg, const HmaCompileResult &hma) {
    /* Preserve ALL user flags and manual hide/allow/scope/exempt entries! */
    cfg.mode = "blacklist";
    cfg.auto_allow_system = false;
    if (!hma.profiles.empty() || !cfg.scope_pkg.empty() || !cfg.scope_uid.empty()) {
        cfg.caller_mode = "scoped";
    } else {
        cfg.caller_mode = "all";
    }

    for (const auto &e : hma.exempt_pkg) {
        cfg.exempt_pkg.insert(e);
    }

    cfg.profiles.clear();
    cfg.bind_pkg.clear();
    cfg.bind_uid.clear();
    for (const auto &p : hma.profiles) {
        cfg.profiles[p.slot] = p;
    }
    cfg.bind_pkg = hma.bindings;
}

/* ===================== File & Hash Helpers ===================== */

#ifdef __linux__

static uint64_t fnv1a_update(uint64_t h, const void *data, size_t len) {
    const unsigned char *p = static_cast<const unsigned char *>(data);
    for (size_t i = 0; i < len; i++) {
        h ^= static_cast<uint64_t>(p[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

static std::string json_escape(const std::string &s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c >= 0x20) out.push_back(static_cast<char>(c));
                break;
        }
    }
    return out;
}

#endif /* __linux__ */

static bool read_file_all(const std::string &path, std::string &out) {
    FILE *fp = std::fopen(path.c_str(), "rb");
    if (!fp) return false;
    out.clear();
    char buf[8192];
    for (;;) {
        size_t n = std::fread(buf, 1, sizeof(buf), fp);
        if (n > 0) out.append(buf, n);
        if (n < sizeof(buf)) {
            bool ok = !std::ferror(fp);
            std::fclose(fp);
            return ok;
        }
    }
}

/* Parse /data/system/packages.list or TSV (pkg<TAB>appid<TAB>is_sys) */
static void load_installed_packages_file(const std::string &path,
                                         std::set<std::string> &pkgs,
                                         std::map<std::string, int> *pkg2uid) {
    std::string data;
    if (!read_file_all(path, data)) return;
    size_t pos = 0;
    while (pos < data.size()) {
        size_t nl = data.find('\n', pos);
        if (nl == std::string::npos) nl = data.size();
        size_t start = pos;
        pos = nl + 1;
        while (start < nl && (data[start] == ' ' || data[start] == '\t')) start++;
        if (start >= nl || data[start] == '#') continue;
        size_t sp1 = start;
        while (sp1 < nl && data[sp1] != ' ' && data[sp1] != '\t' && data[sp1] != '\r') sp1++;
        std::string pkg = data.substr(start, sp1 - start);
        size_t sp2 = sp1;
        while (sp2 < nl && (data[sp2] == ' ' || data[sp2] == '\t')) sp2++;
        size_t sp3 = sp2;
        while (sp3 < nl && data[sp3] != ' ' && data[sp3] != '\t' && data[sp3] != '\r') sp3++;
        int uid = 0;
        if (sp3 > sp2 && parse_int_strict(data.substr(sp2, sp3 - sp2), uid)) {
            int appid = uid % 100000;
            if (appid >= 10000 && appid <= 19999 && !pkg.empty()) {
                pkgs.insert(pkg);
                if (pkg2uid) (*pkg2uid)[pkg] = appid;
            }
        }
    }
}

#ifdef __linux__

static volatile sig_atomic_t g_stop = 0;
static void on_term_signal(int) {
    g_stop = 1;
}

static uint64_t monotonic_ms() {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000ULL +
           static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
}

static bool write_file_atomic(const std::string &path, const std::string &content, mode_t mode) {
    std::string tmp = path + ".tmp." + std::to_string(static_cast<long>(getpid()));
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return false;
    const char *p = content.data();
    size_t rem = content.size();
    while (rem > 0) {
        ssize_t n = write(fd, p, rem);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp.c_str());
            return false;
        }
        p += n;
        rem -= static_cast<size_t>(n);
    }
    fchmod(fd, mode);
    close(fd);
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        return false;
    }
    return true;
}

static std::string find_hma_dir() {
    static const char *const kParents[] = { "/data/misc", "/data/system" };
    for (const char *parent : kParents) {
        DIR *d = opendir(parent);
        if (!d) continue;
        std::vector<std::string> dirs;
        while (struct dirent *ent = readdir(d)) {
            if (std::strncmp(ent->d_name, "hide_my_applist", 15) != 0) continue;
            std::string full = std::string(parent) + "/" + ent->d_name;
            struct stat st;
            if (stat(full.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
                dirs.push_back(std::move(full));
            }
        }
        closedir(d);
        if (dirs.empty()) continue;
        /* Match shell glob lexicographical order deterministically */
        std::sort(dirs.begin(), dirs.end());
        for (const auto &full : dirs) {
            std::string cfgp = full + "/config.json";
            if (access(cfgp.c_str(), R_OK) == 0) return full;
        }
        return dirs.front();
    }
    return "";
}

static bool acquire_apply_lock() {
    mkdir(kConfDir, 0700);
    for (int i = 0; i < 50; i++) {
        if (mkdir(kApplyLock, 0700) == 0) return true;
        if (errno != EEXIST) return false;
        struct timespec ts = { 0, 200000000L }; /* 200ms */
        nanosleep(&ts, nullptr);
    }
    rmdir(kApplyLock);
    return mkdir(kApplyLock, 0700) == 0;
}

static void release_apply_lock() {
    rmdir(kApplyLock);
}

static int run_sync_sh_apply(bool early) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, 0);
            dup2(devnull, 1);
            dup2(devnull, 2);
            if (devnull > 2) close(devnull);
        }
        const char *arg_mode = early ? "--early" : "apply";
        char *argv[] = {
            const_cast<char *>("/system/bin/sh"),
            const_cast<char *>(kSyncSh),
            const_cast<char *>(arg_mode),
            nullptr
        };
        execv("/system/bin/sh", argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

static void write_sync_state(bool ok, const std::string &trigger, const std::string &hma_dir,
                             const HmaCompileResult *hma, const std::string &err) {
    long long ts = static_cast<long long>(std::time(nullptr));
    std::string j = "{";
    j += std::string("\"ok\":") + (ok ? "true" : "false");
    j += ",\"ts\":" + std::to_string(ts);
    j += ",\"trigger\":\"" + json_escape(trigger) + "\"";
    j += ",\"scopes\":" + std::to_string(hma ? hma->total_scopes : 0);
    j += ",\"slots\":" + std::to_string(hma ? static_cast<int>(hma->profiles.size()) : 0);
    j += std::string(",\"hasCache\":") + ((hma && hma->has_live_cache) ? "true" : "false");
    j += ",\"hmaDir\":\"" + json_escape(hma_dir) + "\"";
    j += ",\"error\":\"" + json_escape(err) + "\"";
    j += "}\n";
    write_file_atomic(kStateFile, j, 0600);
}

static bool read_conf_auto_sync_flag(bool &out_enabled) {
    std::string text;
    if (!read_file_all(kConfFile, text)) return false;
    FgpConfig cfg;
    parse_config_text(text, cfg);
    out_enabled = cfg.hma_auto_sync;
    return true;
}

static pid_t g_last_ss_pid = 0;

static bool is_pid_system_server(pid_t pid) {
    if (pid <= 0) return false;
    char cpath[64];
    std::snprintf(cpath, sizeof(cpath), "/proc/%ld/cmdline", static_cast<long>(pid));
    int fd = open(cpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    char cbuf[32];
    ssize_t n = read(fd, cbuf, sizeof(cbuf) - 1);
    close(fd);
    if (n < 13 || std::memcmp(cbuf, "system_server", 13) != 0 ||
        (n > 13 && cbuf[13] != '\0')) {
        return false;
    }
    struct stat st;
    char pdir[64];
    std::snprintf(pdir, sizeof(pdir), "/proc/%ld", static_cast<long>(pid));
    return stat(pdir, &st) == 0 && st.st_uid == 1000U;
}

static pid_t find_system_server_pid() {
    DIR *dir = opendir("/proc");
    if (!dir) return 0;
    pid_t found = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != nullptr) {
        if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
        bool all_digits = true;
        size_t dlen = 0;
        for (const char *p = de->d_name; *p; p++, dlen++) {
            if (*p < '0' || *p > '9' || dlen >= 10) { all_digits = false; break; }
        }
        if (!all_digits) continue;
        pid_t cand = static_cast<pid_t>(std::atoi(de->d_name));
        if (is_pid_system_server(cand)) {
            found = cand;
            break;
        }
    }
    closedir(dir);
    return found;
}

static bool query_kernel_pkg_count(uint32_t &out) {
#if defined(__aarch64__)
    constexpr long kSysGetpriority = 141;
    constexpr long kPrioUser = 2;
    constexpr uint32_t kCmdPkgCount = 0xF6900000U | (0x1U << 16) | 0x0004U;
    constexpr uint64_t kInMagic = 0x000000005A5A0000ULL;
    constexpr uint64_t kAckMagic = 0xA5A5000000000000ULL;
    constexpr uint64_t kResMask = 0xFFFFFFFF00000000ULL;

    register long x8 __asm__("x8") = kSysGetpriority;
    register long x0 __asm__("x0") = kPrioUser;
    register long x1 __asm__("x1") = static_cast<long>(static_cast<uint64_t>(kCmdPkgCount));
    register uint64_t x2 __asm__("x2") = kInMagic;
    register uint64_t x3 __asm__("x3") = 0ULL;
    __asm__ volatile("svc #0"
                     : "+r"(x0), "+r"(x2)
                     : "r"(x8), "r"(x1), "r"(x3)
                     : "memory");
    if ((x2 & kResMask) != kAckMagic) return false;
    out = static_cast<uint32_t>(x2 & 0xFFFFFFFFULL);
    return true;
#else
    out = 1U;
    return false;
#endif
}

static bool run_fgpctl_iso(const char *subcmd, const char *arg) {
    if (access(kFgpctlBin, X_OK) != 0) return false;
    pid_t child = fork();
    if (child == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, 1);
            dup2(devnull, 2);
            close(devnull);
        }
        execl(kFgpctlBin, "fgpctl", "iso", subcmd, arg, static_cast<char *>(nullptr));
        _exit(127);
    }
    if (child < 0) return false;
    int st = 0;
    while (waitpid(child, &st, 0) < 0 && errno == EINTR) {}
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static void ensure_kernel_iso_ready(bool force_ss_push) {
    uint32_t pkg_cnt = 1U;
    bool kernel_online = query_kernel_pkg_count(pkg_cnt);
    bool need_ss_push = force_ss_push;

    if (kernel_online && pkg_cnt == 0U && access(kPkgList, R_OK) == 0) {
        if (run_fgpctl_iso("sync-pkgs", kPkgList)) {
            /* A freshly loaded .ko with empty pkg_map also needs ss_tgid re-registered */
            need_ss_push = true;
        }
    }

    pid_t pid = g_last_ss_pid;
    if (pid <= 0 || !is_pid_system_server(pid)) {
        pid = find_system_server_pid();
    }
    if (pid <= 0) return;

    if (need_ss_push || pid != g_last_ss_pid) {
        char pbuf[24];
        std::snprintf(pbuf, sizeof(pbuf), "%ld", static_cast<long>(pid));
        if (run_fgpctl_iso("ss-pid", pbuf)) {
            g_last_ss_pid = pid;
        }
    }
}

static int do_sync_once(const std::string &trigger, bool early, bool force) {
    mkdir(kConfDir, 0700);
    chmod(kConfDir, 0700);

    FgpConfig cfg;
    std::string existing_conf;
    bool had_conf = read_file_all(kConfFile, existing_conf);
    if (had_conf) {
        parse_config_text(existing_conf, cfg);
    } else {
        cfg.enabled = true;
        cfg.filter_sandbox = true;
        cfg.require_seccomp = true;
        cfg.hide_cgroup = true;
        cfg.hide_data = true;
    }

    if (!force && had_conf && !cfg.hma_auto_sync) {
        if ((trigger == "data_app" || trigger == "packages") && access(kPkgList, R_OK) == 0) {
            (void)run_fgpctl_iso("sync-pkgs", kPkgList);
        }
        return 0;
    }

    std::string hma_dir = find_hma_dir();
    if (hma_dir.empty()) {
        write_sync_state(false, trigger, "", nullptr, "HMA-OSS directory not found");
        return force ? 1 : 0;
    }

    std::string hma_text;
    if (!read_file_all(hma_dir + "/config.json", hma_text)) {
        write_sync_state(false, trigger, hma_dir, nullptr, "config.json unreadable");
        return force ? 1 : 0;
    }

    JsonVal hma_json;
    if (!parse_json(hma_text, hma_json)) {
        write_sync_state(false, trigger, hma_dir, nullptr, "invalid config.json");
        return 1;
    }

    JsonVal cache_json;
    bool has_cache_json = false;
    std::string cache_text;
    if (read_file_all(hma_dir + "/preset_cache_v2.json", cache_text) ||
        read_file_all(hma_dir + "/preset_cache.json", cache_text)) {
        has_cache_json = parse_json(cache_text, cache_json);
    }

    std::set<std::string> installed_pkgs;
    std::map<std::string, int> pkg2uid;
    load_installed_packages_file(kPkgList, installed_pkgs, &pkg2uid);

    HmaCompileResult compiled;
    if (!compile_hma_config(hma_json, has_cache_json ? &cache_json : nullptr, installed_pkgs, compiled)) {
        write_sync_state(false, trigger, hma_dir, nullptr, "failed to compile HMA-OSS config");
        return 1;
    }

    /* Fresh install with local HMA-OSS or explicit forced local sync enables auto-sync */
    if (!had_conf || force) {
        cfg.hma_auto_sync = true;
    }
    merge_hma_into_config(cfg, compiled);
    std::string new_conf = serialize_config(cfg);

    /* Semantic fingerprint = hash(serialized config.conf + pkg->appId map) */
    uint64_t h = 14695981039346656037ULL;
    h = fnv1a_update(h, new_conf.data(), new_conf.size());
    h = fnv1a_update(h, "\x00", 1);
    for (const auto &kv : pkg2uid) {
        h = fnv1a_update(h, kv.first.data(), kv.first.size());
        h = fnv1a_update(h, ":", 1);
        int u = kv.second;
        h = fnv1a_update(h, &u, sizeof(u));
    }
    char hex_hash[32];
    std::snprintf(hex_hash, sizeof(hex_hash), "%016llx\n", static_cast<unsigned long long>(h));
    std::string hash_str(hex_hash);

    std::string prev_hash;
    bool has_runtime = (access(kRuntimeFile, R_OK) == 0);
    if (!force && has_runtime && read_file_all(kHashFile, prev_hash) && prev_hash == hash_str &&
        existing_conf == new_conf) {
        if ((trigger == "data_app" || trigger == "packages") && access(kPkgList, R_OK) == 0) {
            (void)run_fgpctl_iso("sync-pkgs", kPkgList);
        }
        ensure_kernel_iso_ready(false);
        return 0;
    }

    if (!acquire_apply_lock()) {
        write_sync_state(false, trigger, hma_dir, &compiled, "apply lock timeout");
        return 1;
    }
    /* Re-read config.conf under lock to avoid lost updates if WebUI saved concurrently */
    std::string latest_conf;
    bool latest_exists = read_file_all(kConfFile, latest_conf);
    if (latest_exists && latest_conf != existing_conf) {
        FgpConfig fresh_cfg;
        parse_config_text(latest_conf, fresh_cfg);
        if (!force && !fresh_cfg.hma_auto_sync) {
            release_apply_lock();
            return 0;
        }
        if (force) fresh_cfg.hma_auto_sync = true;
        merge_hma_into_config(fresh_cfg, compiled);
        new_conf = serialize_config(fresh_cfg);
        uint64_t h2 = 14695981039346656037ULL;
        h2 = fnv1a_update(h2, new_conf.data(), new_conf.size());
        h2 = fnv1a_update(h2, "\x00", 1);
        for (const auto &kv : pkg2uid) {
            h2 = fnv1a_update(h2, kv.first.data(), kv.first.size());
            h2 = fnv1a_update(h2, ":", 1);
            int u = kv.second;
            h2 = fnv1a_update(h2, &u, sizeof(u));
        }
        std::snprintf(hex_hash, sizeof(hex_hash), "%016llx\n", static_cast<unsigned long long>(h2));
        hash_str = hex_hash;
    }
    bool wrote_ok = write_file_atomic(kConfFile, new_conf, 0600);
    release_apply_lock();
    if (!wrote_ok) {
        write_sync_state(false, trigger, hma_dir, &compiled, "failed to write config.conf");
        return 1;
    }

    int rc = run_sync_sh_apply(early);
    if (rc == 0) {
        write_file_atomic(kHashFile, hash_str, 0600);
        write_sync_state(true, trigger, hma_dir, &compiled, "");
        return 0;
    }

    write_sync_state(false, trigger, hma_dir, &compiled,
                     "sync.sh apply failed (code " + std::to_string(rc) + ")");
    return 1;
}

static bool is_watcher_running(long &pid_out) {
    pid_out = 0;
    int fd = open(kWatchLock, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    bool locked = (flock(fd, LOCK_SH | LOCK_NB) != 0 && (errno == EWOULDBLOCK || errno == EAGAIN));
    if (!locked) {
        flock(fd, LOCK_UN);
        close(fd);
        return false;
    }
    close(fd);
    std::string ptxt;
    if (read_file_all(kWatchPid, ptxt)) {
        pid_out = std::strtol(ptxt.c_str(), nullptr, 10);
    }
    return true;
}

static int cmd_status() {
    long pid = 0;
    bool running = is_watcher_running(pid);
    bool auto_sync = false;
    read_conf_auto_sync_flag(auto_sync);

    std::string state_txt;
    if (!read_file_all(kStateFile, state_txt) || trim_str(state_txt).empty()) {
        state_txt = "null";
    } else {
        state_txt = trim_str(state_txt);
    }
    std::printf("{\"running\":%s,\"pid\":%ld,\"auto_sync\":%s,\"state\":%s}\n",
                running ? "true" : "false",
                pid,
                auto_sync ? "true" : "false",
                state_txt.c_str());
    return 0;
}

static int cmd_watch() {
    mkdir(kConfDir, 0700);
    chmod(kConfDir, 0700);

    bool auto_sync = false;
    if (!read_conf_auto_sync_flag(auto_sync) || !auto_sync) {
        return 0;
    }

    int lock_fd = open(kWatchLock, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lock_fd < 0) return 1;
    if (flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        close(lock_fd);
        return 0; /* Another watcher instance is already active */
    }

    write_file_atomic(kWatchPid, std::to_string(static_cast<long>(getpid())) + "\n", 0600);

    struct sigaction sa;
    std::memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_signal;
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    int inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd < 0) {
        unlink(kWatchPid);
        close(lock_fd);
        return 1;
    }

    std::string hma_dir;
    int wd_hma  = -1;
    int wd_misc     = inotify_add_watch(inotify_fd, "/data/misc", IN_CREATE | IN_MOVED_TO);
    int wd_sys      = inotify_add_watch(inotify_fd, "/data/system", IN_CREATE | IN_MOVED_TO);
    int wd_data_app = inotify_add_watch(inotify_fd, "/data/app", IN_CREATE | IN_DELETE | IN_MOVED_TO | IN_MOVED_FROM);
    int wd_conf     = inotify_add_watch(inotify_fd, kConfDir, IN_CLOSE_WRITE | IN_MOVED_TO);

    auto refresh_hma_watch = [&]() {
        std::string cur = find_hma_dir();
        if (cur == hma_dir && wd_hma >= 0) return;
        if (wd_hma >= 0) {
            inotify_rm_watch(inotify_fd, wd_hma);
            wd_hma = -1;
        }
        hma_dir = cur;
        if (!hma_dir.empty()) {
            wd_hma = inotify_add_watch(inotify_fd, hma_dir.c_str(),
                                       IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE |
                                       IN_DELETE_SELF | IN_MOVE_SELF);
        }
    };

    refresh_hma_watch();
    ensure_kernel_iso_ready(true);
    /* Catch up any changes that occurred while offline / during boot */
    (void)do_sync_once("startup", false, false);

    bool pending_sync = false;
    std::string pending_trigger;
    uint64_t deadline_ms = 0;
    uint64_t next_health_ms = monotonic_ms() + kHealthPollMs;

    alignas(struct inotify_event) char ev_buf[8192];

    while (!g_stop) {
        uint64_t now = monotonic_ms();
        uint64_t next_wake = next_health_ms;
        if (pending_sync && deadline_ms < next_wake) {
            next_wake = deadline_ms;
        }
        int timeout_ms = (now >= next_wake) ? 0 : static_cast<int>(next_wake - now);

        struct pollfd pfd;
        pfd.fd = inotify_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, timeout_ms);
        if (g_stop) break;
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (pr > 0 && (pfd.revents & POLLIN)) {
            for (;;) {
                ssize_t n = read(inotify_fd, ev_buf, sizeof(ev_buf));
                if (n <= 0) break;

                size_t off = 0;
                while (off < static_cast<size_t>(n)) {
                    const auto *ev = reinterpret_cast<const struct inotify_event *>(ev_buf + off);
                    off += sizeof(struct inotify_event) + ev->len;

                    if (ev->mask & IN_Q_OVERFLOW) {
                        pending_sync = true;
                        pending_trigger = "overflow";
                        deadline_ms = monotonic_ms() + kDebounceMs;
                        continue;
                    }

                    const char *name = (ev->len > 0) ? ev->name : "";

                    if (wd_hma >= 0 && ev->wd == wd_hma) {
                        if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED)) {
                            wd_hma = -1;
                            hma_dir.clear();
                            refresh_hma_watch();
                        } else if (std::strcmp(name, "config.json") == 0) {
                            pending_sync = true;
                            pending_trigger = "hma_config";
                            deadline_ms = monotonic_ms() + kDebounceMs;
                        } else if (std::strcmp(name, "preset_cache_v2.json") == 0 ||
                                   std::strcmp(name, "preset_cache.json") == 0) {
                            pending_sync = true;
                            if (pending_trigger != "hma_config") pending_trigger = "preset_cache";
                            deadline_ms = monotonic_ms() + kDebounceMs;
                        }
                    } else if (ev->wd == wd_misc) {
                        if (std::strncmp(name, "hide_my_applist", 15) == 0) {
                            refresh_hma_watch();
                            pending_sync = true;
                            pending_trigger = "hma_dir";
                            deadline_ms = monotonic_ms() + kDebounceMs;
                        }
                    } else if (ev->wd == wd_sys) {
                        if (std::strcmp(name, "packages.list") == 0) {
                            pending_sync = true;
                            if (pending_trigger.empty()) pending_trigger = "packages";
                            deadline_ms = monotonic_ms() + kDebounceMs;
                        } else if (std::strncmp(name, "hide_my_applist", 15) == 0) {
                            refresh_hma_watch();
                            pending_sync = true;
                            pending_trigger = "hma_dir";
                            deadline_ms = monotonic_ms() + kDebounceMs;
                        }
                    } else if (wd_data_app >= 0 && ev->wd == wd_data_app) {
                        pending_sync = true;
                        if (pending_trigger.empty()) pending_trigger = "data_app";
                        deadline_ms = monotonic_ms() + kDebounceMs;
                    } else if (ev->wd == wd_conf) {
                        if (std::strcmp(name, "config.conf") == 0) {
                            bool enabled_now = false;
                            if (read_conf_auto_sync_flag(enabled_now) && !enabled_now) {
                                g_stop = 1;
                                break;
                            }
                        }
                    }
                }
                if (g_stop) break;
            }
        }

        if (pending_sync && !g_stop && monotonic_ms() >= deadline_ms) {
            pending_sync = false;
            std::string trig = pending_trigger.empty() ? "event" : pending_trigger;
            pending_trigger.clear();

            bool enabled_now = false;
            if (!read_conf_auto_sync_flag(enabled_now) || !enabled_now) {
                break;
            }
            refresh_hma_watch();
            (void)do_sync_once(trig, false, false);
        }

        if (!g_stop && monotonic_ms() >= next_health_ms) {
            next_health_ms = monotonic_ms() + kHealthPollMs;
            ensure_kernel_iso_ready(false);
        }
    }

    (void)wd_misc;
    (void)wd_sys;
    (void)wd_data_app;
    (void)wd_conf;
    close(inotify_fd);
    unlink(kWatchPid);
    flock(lock_fd, LOCK_UN);
    close(lock_fd);
    return 0;
}

#endif /* __linux__ */

static int cmd_compile_test(int argc, char **argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: fgp_sync compile-test <hma_config.json> [preset_cache.json] [apps.tsv] [base_config.conf]\n");
        return 2;
    }
    std::string hma_text;
    if (!read_file_all(argv[2], hma_text)) {
        std::fprintf(stderr, "failed to read %s\n", argv[2]);
        return 1;
    }
    JsonVal hma_json;
    if (!parse_json(hma_text, hma_json)) {
        std::fprintf(stderr, "failed to parse %s\n", argv[2]);
        return 1;
    }

    JsonVal cache_json;
    bool has_cache = false;
    if (argc >= 4 && argv[3][0] != '\0' && std::strcmp(argv[3], "-") != 0) {
        std::string ctxt;
        if (read_file_all(argv[3], ctxt)) {
            has_cache = parse_json(ctxt, cache_json);
        }
    }

    std::set<std::string> installed;
    if (argc >= 5 && argv[4][0] != '\0' && std::strcmp(argv[4], "-") != 0) {
        load_installed_packages_file(argv[4], installed, nullptr);
    }

    HmaCompileResult res;
    if (!compile_hma_config(hma_json, has_cache ? &cache_json : nullptr, installed, res)) {
        std::fprintf(stderr, "compile failed\n");
        return 1;
    }

    FgpConfig cfg;
    if (argc >= 6 && argv[5][0] != '\0' && std::strcmp(argv[5], "-") != 0) {
        std::string btxt;
        if (read_file_all(argv[5], btxt)) {
            parse_config_text(btxt, cfg);
        }
    }
    cfg.hma_auto_sync = true;
    merge_hma_into_config(cfg, res);
    std::printf("# scopes=%d slots=%zu has_cache=%d\n",
                res.total_scopes, res.profiles.size(), res.has_live_cache ? 1 : 0);
    std::string out = serialize_config(cfg);
    std::fwrite(out.data(), 1, out.size(), stdout);
    return 0;
}

} /* namespace */

int main(int argc, char **argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: fgp_sync <sync|watch|status|compile-test>\n");
        return 2;
    }
    const char *cmd = argv[1];
    if (std::strcmp(cmd, "compile-test") == 0) {
        return cmd_compile_test(argc, argv);
    }
#ifdef __linux__
    if (std::strcmp(cmd, "sync") == 0) {
        bool early = false;
        bool force = false;
        std::string trigger = "manual";
        for (int i = 2; i < argc; i++) {
            if (std::strcmp(argv[i], "--early") == 0) early = true;
            else if (std::strcmp(argv[i], "--force") == 0) force = true;
            else if (std::strcmp(argv[i], "--trigger") == 0 && i + 1 < argc) trigger = argv[++i];
        }
        return do_sync_once(trigger, early, force);
    }
    if (std::strcmp(cmd, "watch") == 0) {
        return cmd_watch();
    }
    if (std::strcmp(cmd, "status") == 0) {
        return cmd_status();
    }
#endif
    std::fprintf(stderr, "unknown command: %s\n", cmd);
    return 2;
}
