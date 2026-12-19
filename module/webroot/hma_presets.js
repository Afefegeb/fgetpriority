/*
 * HMA-OSS (https://github.com/frknkrc44/HMA-OSS) Preset Resolver & Policy Compiler
 *
 * Mirrors HMAService.shouldHideInt() and all 7 built-in AppPresets 1-to-1 so that
 * fgetpriority and HMA-OSS present identical app visibility across PackageManager
 * and priority syscalls (zero cross-layer contradiction).
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.FgpHma = factory();
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const HMA_PACKAGE_NAME = "org.frknkrc44.hma_oss";
  const MAX_KERNEL_PROFILES = 32;

  const RISKY_PACKAGES = new Set([
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.android.vending"
  ]);

  // Exact copy of HMA-OSS Constants.packagesShouldNotHide
  const PACKAGES_SHOULD_NOT_HIDE = new Set([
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
  ]);

  const PRESET_NAMES = [
    "root_apps",
    "xposed",
    "sus_apps",
    "detector_apps",
    "shizuku_dhizuku",
    "accessibility_apps",
    "custom_rom"
  ];

  // Exact package sets from HMA-OSS common/app_presets/*.kt
  const EXACT = {
    custom_rom: new Set([
      "io.chaldeaprjkt.gamespace",
      "powersaver.pro"
    ]),
    detector_apps: new Set([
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
    ]),
    root_apps: new Set([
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
    ]),
    xposed: new Set([
      HMA_PACKAGE_NAME,
      "icu.nullptr.hidemyapplist",
      "com.tsng.hidemyapplist"
    ]),
    sus_apps: new Set([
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
    ]),
    shizuku_dhizuku: new Set([
      "com.rosan.dhizuku"
    ]),
    accessibility_apps: new Set()
  };

  function startsWithAny(str, list) {
    for (let i = 0; i < list.length; i++) {
      if (str.startsWith(list[i])) return true;
    }
    return false;
  }

  function endsWithAny(str, list) {
    for (let i = 0; i < list.length; i++) {
      if (str.endsWith(list[i])) return true;
    }
    return false;
  }

  function matchesDetectorRule(pkg) {
    if (EXACT.detector_apps.has(pkg)) return true;
    if (pkg.startsWith("me.garfieldhan.")) return true;
    if (pkg.includes("chunqiu") || pkg.includes("chuqniu")) return true;
    if (pkg.endsWith(".duckdetector") || pkg.endsWith(".keyattestation")) return true;
    return false;
  }

  function matchesCustomRomRule(pkg) {
    if (EXACT.custom_rom.has(pkg)) return true;
    if (startsWithAny(pkg, [
      "lineageos.", "org.lineageos.", "com.caf.", "org.calyxos.", "co.aospa.",
      "org.omnirom.", "org.protonaosp.", "org.evolution.", "org.evolutionx.",
      "com.android.system.switch.", "com.accents.", "com.alpha.",
      "com.android.systemui.", "com.android.theme.", "com.bootleggers.",
      "com.custom.overlay.", "com.gnonymous.gvisualmod.", "com.libremobileos.",
      "com.nikgapps.", "com.potato.", "eu.xiaomi."
    ])) return true;
    if (endsWithAny(pkg, [".evolution", ".evolutionx", ".overlay.fog"])) return true;
    return false;
  }

  function matchesRootRule(pkg, detectorSet) {
    if (detectorSet.has(pkg)) return false;
    if (EXACT.root_apps.has(pkg)) return true;
    if (startsWithAny(pkg, [
      "dev.ukanth.ufirewall", "xzr.", "moe.xzr.", "org.lsposed",
      "com.drdisagree.iconify", "com.dergoogler.mmrl",
      "com.xayah.databackup", "com.smartpack.", "org.fdroid.fdroid.privileged"
    ])) return true;
    if (endsWithAny(pkg, [".viper4android", ".viperfx", ".magisk", ".apatch"])) return true;
    if (pkg.includes(".busybox") || pkg.includes(".apatch.")) return true;
    return false;
  }

  function matchesSusRule(pkg) {
    if (EXACT.sus_apps.has(pkg)) return true;
    if (startsWithAny(pkg, [
      "com.offsec.", "com.termux", "com.realvnc.", "nextapp.fx",
      "com.ghisler.", "ru.zdevs.", "com.mixplorer", "bin.mt.",
      "com.x0.strai.", "com.microsoft.rdc.", "com.teamviewer."
    ])) return true;
    return false;
  }

  function matchesShizukuRule(pkg) {
    if (EXACT.shizuku_dhizuku.has(pkg)) return true;
    if (pkg.startsWith("moe.shizuku.")) return true;
    return false;
  }

  /**
   * Resolve all 7 HMA-OSS presets by merging:
   *  1) Exact package sets & name rules from HMA-OSS AppPresets
   *  2) Live APK-scanned cache from /data/misc/hide_my_applist_star/preset_cache_v2.json
   */
  function resolveHmaPresets(installedApps, presetCacheObj) {
    const installedMap = new Map();
    for (const app of installedApps || []) {
      installedMap.set(app.pkg, app);
    }

    const cacheMap = (presetCacheObj && presetCacheObj.cache && typeof presetCacheObj.cache === "object")
      ? presetCacheObj.cache
      : {};
    const riskyPackageCache = new Set(
      Array.isArray(presetCacheObj && presetCacheObj.riskyPackageCache)
        ? presetCacheObj.riskyPackageCache
        : []
    );

    const resolved = {};
    for (const name of PRESET_NAMES) {
      resolved[name] = new Set();
    }

    // 1. Seed from HMA-OSS live preset_cache_v2.json (APK-scanned packages)
    for (const name of Object.keys(cacheMap)) {
      if (!resolved[name]) resolved[name] = new Set();
      const arr = cacheMap[name];
      if (!Array.isArray(arr)) continue;
      for (const pkg of arr) {
        if (typeof pkg !== "string" || !pkg) continue;
        if (PACKAGES_SHOULD_NOT_HIDE.has(pkg)) continue;
        if (installedMap.size === 0 || installedMap.has(pkg)) {
          resolved[name].add(pkg);
        }
      }
    }

    // 2. Apply detector_apps first (RootAppsPreset & AccessibilityAppsPreset skip detector_apps)
    for (const pkg of installedMap.keys()) {
      if (PACKAGES_SHOULD_NOT_HIDE.has(pkg)) continue;
      if (matchesDetectorRule(pkg)) resolved.detector_apps.add(pkg);
    }

    // 3. Apply remaining name-based & exact rules (BasePreset.exactPackageNames are NOT in preset_cache_v2.json).
    // IMPORTANT: Never delete packages already present in HMA-OSS's live preset_cache_v2.json
    // (e.g. updated/OEM preloaded system apps in accessibility_apps like com.heytap.quicksearchbox),
    // because HMA-OSS AppPresets.importCache() treats preset_cache_v2.json as authoritative.
    for (const [pkg] of installedMap.entries()) {
      if (PACKAGES_SHOULD_NOT_HIDE.has(pkg)) continue;
      if (matchesCustomRomRule(pkg)) resolved.custom_rom.add(pkg);
      if (matchesRootRule(pkg, resolved.detector_apps)) resolved.root_apps.add(pkg);
      if (EXACT.xposed.has(pkg)) resolved.xposed.add(pkg);
      if (matchesSusRule(pkg)) resolved.sus_apps.add(pkg);
      if (matchesShizukuRule(pkg)) resolved.shizuku_dhizuku.add(pkg);
    }

    return {
      resolved,
      riskyPackageCache,
      hasLiveCache: Object.keys(cacheMap).length > 0
    };
  }

  /**
   * Compile an HMA-OSS exported/live config.json into deduplicated kernel per-caller profiles
   * matching HMAService.shouldHideInt() with 1-to-1 parity.
   */
  function compileHmaConfig(hmaJson, presetCacheObj, installedApps) {
    if (!hmaJson || typeof hmaJson !== "object") {
      throw new Error("Invalid HMA-OSS JSON object");
    }

    const scopeObj = hmaJson.scope && typeof hmaJson.scope === "object" ? hmaJson.scope : {};
    const templatesObj = hmaJson.templates && typeof hmaJson.templates === "object" ? hmaJson.templates : {};
    const ignoredForPresets = new Set(
      Array.isArray(hmaJson.ignoredPackagesForPresets) ? hmaJson.ignoredPackagesForPresets : []
    );

    const installedSet = new Set((installedApps || []).map((a) => a.pkg));
    const { resolved, riskyPackageCache, hasLiveCache } = resolveHmaPresets(installedApps, presetCacheObj);

    const presetCounts = {};
    for (const name of PRESET_NAMES) {
      presetCounts[name] = resolved[name].size;
    }

    // Per-caller effective policy entries before deduplication
    const perCaller = []; // { caller, mode, profSys, hidden: Set, allow: Set }
    const warnings = [];
    let skippedUninstalled = 0;
    let whitelistCount = 0;
    let blacklistCount = 0;

    const filterInstalled = (pkg) => installedSet.size === 0 || installedSet.has(pkg);

    for (const caller of Object.keys(scopeObj)) {
      if (!caller || caller === HMA_PACKAGE_NAME || PACKAGES_SHOULD_NOT_HIDE.has(caller)) {
        continue;
      }
      if (installedSet.size > 0 && !installedSet.has(caller)) {
        skippedUninstalled++;
        continue;
      }

      const appCfg = scopeObj[caller];
      if (!appCfg || typeof appCfg !== "object") continue;

      const useWhitelist = !!appCfg.useWhitelist;
      const excludeSystemApps = appCfg.excludeSystemApps !== false; // HMA-OSS default is true
      const applyTemplates = Array.isArray(appCfg.applyTemplates) ? appCfg.applyTemplates : [];
      const applyPresets = Array.isArray(appCfg.applyPresets) ? appCfg.applyPresets : [];
      const extraAppList = new Set(Array.isArray(appCfg.extraAppList) ? appCfg.extraAppList : []);
      const extraOppositeAppList = new Set(Array.isArray(appCfg.extraOppositeAppList) ? appCfg.extraOppositeAppList : []);
      const isRiskyCaller = RISKY_PACKAGES.has(caller);

      // Resolve templates applied to this caller
      const tplApps = new Set();
      for (const tplName of applyTemplates) {
        const tpl = templatesObj[tplName];
        if (!tpl || !Array.isArray(tpl.appList)) continue;
        for (const p of tpl.appList) {
          if (typeof p === "string" && p && !PACKAGES_SHOULD_NOT_HIDE.has(p) && filterInstalled(p)) {
            tplApps.add(p);
          }
        }
      }

      // Resolve presets applied to this caller
      const presetApps = new Set();
      for (const presetName of applyPresets) {
        const pset = resolved[presetName];
        if (!pset) continue;
        for (const p of pset) {
          if (ignoredForPresets.has(p) || PACKAGES_SHOULD_NOT_HIDE.has(p)) continue;
          if (filterInstalled(p)) presetApps.add(p);
        }
      }

      const hidden = new Set();
      const allow = new Set();
      let mode = "blacklist";
      let profSys = false;

      if (!useWhitelist) {
        blacklistCount++;
        mode = "blacklist";
        profSys = false;

        // 1. extraAppList -> hide
        for (const p of extraAppList) {
          if (!PACKAGES_SHOULD_NOT_HIDE.has(p) && filterInstalled(p)) hidden.add(p);
        }
        // 3. templates -> hide (unless in extraOppositeAppList or GMS risky ignored)
        for (const p of tplApps) {
          if (extraAppList.has(p) || extraOppositeAppList.has(p)) continue;
          if (isRiskyCaller && riskyPackageCache.has(p)) continue;
          hidden.add(p);
        }
        // 4. presets -> hide (unless in extraOppositeAppList or GMS risky ignored)
        for (const p of presetApps) {
          if (extraAppList.has(p) || extraOppositeAppList.has(p)) continue;
          if (isRiskyCaller && riskyPackageCache.has(p)) continue;
          hidden.add(p);
        }
        // Ensure extraOppositeAppList stays unhidden (priority 2 beats 3 & 4, loses to 1)
        for (const p of extraOppositeAppList) {
          if (!extraAppList.has(p)) hidden.delete(p);
        }

        // Note: do NOT delete `caller` from `hidden` before deduplication — the kernel
        // enforces `uid_eq(cuid, who) -> false` unconditionally, so keeping `caller`
        // allows all apps sharing the same preset/template config to merge into 1 slot.
      } else {
        whitelistCount++;
        mode = "allowlist";
        profSys = excludeSystemApps;

        if (!excludeSystemApps) {
          warnings.push(`${caller}: whitelist mode with excludeSystemApps=false may hide system canaries`);
        }

        // Always keep PACKAGES_SHOULD_NOT_HIDE visible (if installed as 10xxx)
        for (const p of PACKAGES_SHOULD_NOT_HIDE) {
          if (filterInstalled(p)) allow.add(p);
        }
        // 1. extraAppList -> visible (highest priority)
        for (const p of extraAppList) {
          if (filterInstalled(p)) allow.add(p);
        }
        // 2. extraOppositeAppList (not in extraAppList) -> hidden
        for (const p of extraOppositeAppList) {
          if (!extraAppList.has(p) && !PACKAGES_SHOULD_NOT_HIDE.has(p) && filterInstalled(p)) {
            hidden.add(p);
          }
        }
        // 3. templates -> visible (unless in extraOppositeAppList)
        for (const p of tplApps) {
          if (extraOppositeAppList.has(p)) continue;
          allow.add(p);
        }
        // 4. presets -> STILL HIDDEN in whitelist mode (unless in extraAppList, tplApps, or GMS risky ignored)
        for (const p of presetApps) {
          if (extraAppList.has(p) || tplApps.has(p)) continue;
          if (isRiskyCaller && riskyPackageCache.has(p)) continue;
          hidden.add(p);
        }
      }

      perCaller.push({ caller, mode, profSys, hidden, allow });
    }

    // Build globalIsolatedHide as the strict semantic INTERSECTION of hidden targets across
    // ALL scopes (excluding scope callers themselves). For whitelist-mode scopes, a package is
    // effectively hidden unless it is explicitly allowed (or is a system app with profSys=true),
    // preventing a single whitelist scope with an empty `hidden` set from zeroing out the intersection.
    const sysPkgSet = new Set((installedApps || []).filter((a) => a.isSystem).map((a) => a.pkg));
    const entryHidesPkg = (entry, p) => {
      if (entry.hidden.has(p)) return true;
      if (entry.mode === "allowlist") {
        if (entry.allow.has(p)) return false;
        if (entry.profSys && sysPkgSet.has(p)) return false;
        return true;
      }
      return false;
    };

    const globalIsolatedHide = new Set();
    if (perCaller.length > 0) {
      const firstBlacklist = perCaller.find((e) => e.mode !== "allowlist");
      const common = new Set();
      if (firstBlacklist) {
        for (const p of firstBlacklist.hidden) common.add(p);
      } else {
        for (const p of perCaller[0].hidden) common.add(p);
        for (const p of installedSet) {
          if (entryHidesPkg(perCaller[0], p)) common.add(p);
        }
      }
      for (let i = 0; i < perCaller.length && common.size > 0; i++) {
        const cur = perCaller[i];
        for (const p of Array.from(common)) {
          if (!entryHidesPkg(cur, p)) common.delete(p);
        }
      }
      for (const p of common) {
        if (!Object.prototype.hasOwnProperty.call(scopeObj, p)) {
          globalIsolatedHide.add(p);
        }
      }
    }

    // Deduplicate identical (mode, profSys, hidden, allow) into profile slots 1..MAX_KERNEL_PROFILES
    const sigMap = new Map(); // sig -> { mode, profSys, hidden, allow, callers: [] }
    for (const entry of perCaller) {
      const hSorted = Array.from(entry.hidden).sort();
      const aSorted = Array.from(entry.allow).sort();
      const sig = `${entry.mode}|${entry.profSys ? 1 : 0}|H:${hSorted.join(",")}|A:${aSorted.join(",")}`;
      if (!sigMap.has(sig)) {
        sigMap.set(sig, {
          mode: entry.mode,
          profSys: entry.profSys,
          hidden: new Set(hSorted),
          allow: new Set(aSorted),
          callers: []
        });
      }
      sigMap.get(sig).callers.push(entry.caller);
    }

    // Sort groups by number of callers descending so the most common profiles always get exact slots
    const groups = Array.from(sigMap.values()).sort((a, b) => b.callers.length - a.callers.length);

    if (groups.length > MAX_KERNEL_PROFILES) {
      warnings.push(`Distinct HMA-OSS profiles (${groups.length}) exceed ${MAX_KERNEL_PROFILES} slots; tail groups merged into slot ${MAX_KERNEL_PROFILES}`);
      const merged = {
        mode: "blacklist",
        profSys: false,
        hidden: new Set(globalIsolatedHide),
        allow: new Set(),
        callers: []
      };
      for (let i = MAX_KERNEL_PROFILES - 1; i < groups.length; i++) {
        for (const c of groups[i].callers) merged.callers.push(c);
        for (const h of groups[i].hidden) merged.hidden.add(h);
      }
      groups.splice(MAX_KERNEL_PROFILES - 1, groups.length - (MAX_KERNEL_PROFILES - 1), merged);
    }

    const profiles = []; // [{ slot: 1..32, mode, profSys, hide_pkg: Set, allow_pkg: Set }]
    const bindings = new Map(); // callerPkg -> slot

    groups.forEach((g, idx) => {
      const slot = idx + 1;
      profiles.push({
        slot,
        mode: g.mode,
        profSys: g.profSys,
        hide_pkg: new Set(g.hidden),
        allow_pkg: new Set(g.allow),
        hide_uid: new Set(),
        allow_uid: new Set()
      });
      for (const c of g.callers) {
        bindings.set(c, slot);
      }
    });

    // Exempt HMA-OSS manager & packagesShouldNotHide as callers (exact HMAService.kt lines 961-962)
    const exemptPkg = new Set();
    if (filterInstalled(HMA_PACKAGE_NAME)) exemptPkg.add(HMA_PACKAGE_NAME);
    for (const p of PACKAGES_SHOULD_NOT_HIDE) {
      if (filterInstalled(p)) exemptPkg.add(p);
    }

    if (!hasLiveCache) {
      warnings.push("HMA-OSS preset_cache_v2.json not found; APK-scanned presets (Xposed modules, Accessibility, repackaged root apps) used built-in name rules only.");
    }

    return {
      // Ready-to-apply fgetpriority config overlay
      configPatch: {
        enabled: true,
        mode: "blacklist",
        caller_mode: "scoped", // Apps outside HMA-OSS scope remain untouched!
        filter_isolated: false, // Default OFF: isolated UIDs cannot map to host profiles reliably
        filter_sandbox: false,  // Default OFF: avoid sandbox->host canary discrepancies
        hide_cross_user: false, // Default OFF: avoid cross-user canary discrepancies
        require_seccomp: true,
        auto_allow_system: false,
        hide_pkg: globalIsolatedHide,
        allow_pkg: new Set(),
        scope_pkg: new Set(),
        exempt_pkg: exemptPkg,
        profiles,
        bindings
      },
      summary: {
        totalScopes: perCaller.length,
        blacklistScopes: blacklistCount,
        whitelistScopes: whitelistCount,
        skippedUninstalled,
        profileSlotsUsed: profiles.length,
        maxProfileSlots: MAX_KERNEL_PROFILES,
        globalIsolatedHideCount: globalIsolatedHide.size,
        hasLiveCache,
        presetCounts,
        warnings
      }
    };
  }

  return {
    HMA_PACKAGE_NAME,
    MAX_KERNEL_PROFILES,
    PACKAGES_SHOULD_NOT_HIDE,
    RISKY_PACKAGES,
    PRESET_NAMES,
    resolveHmaPresets,
    compileHmaConfig
  };
});
