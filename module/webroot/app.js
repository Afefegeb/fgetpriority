(() => {
  "use strict";

  const MODDIR = "/data/adb/modules/fgetpriority";
  const SYNC_SH = `${MODDIR}/scripts/sync.sh`;
  const FGPCTL = `${MODDIR}/bin/fgpctl`;
  const CONF_FILE = "/data/adb/fgetpriority/config.conf";
  const PAGE_SIZE = 100;

  const I18N = {
    zh: {
      subtitle: "UID 优先级防探测控制面板",
      tab_overview: "概览与策略",
      tab_apps: "应用与 UID",
      tab_diag: "诊断测试",
      demo_banner: "当前处于浏览器预览模式（未检测到 KernelSU WebUI 接口），显示模拟数据。",
      status_checking: "正在检测内核状态...",
      status_online: "内核保护运行中",
      status_paused: "内核已加载（保护已暂停）",
      status_offline: "内核模块未加载",
      backend_raw: "Raw 分支热补丁",
      backend_raw_veneer: "Raw 跳板热补丁",
      backend_kprobe: "Kprobe 回退模式",
      backend_kpm: "KernelPatch (KPM)",
      backend_none: "离线",
      kprobe_warn_title: "Kprobe 回退模式：存在耗时侧信道风险",
      kprobe_warn_body: "当前内核模块未启用 Raw 分支热补丁，已自动回退到 Kprobe 模式。\n\nKprobe 每次截获 find_user() 都会触发 BRK 异常陷入，普通无权限应用只需对比 getpriority(PRIO_USER, 0) 与 getpriority(PRIO_USER, 10001) 的调用耗时，即可观测到明显延迟跳变（约 5–15 倍）从而感知模块存在。\n\n常见原因：其他内核模块过多导致加载地址超出 ARM64 BL ±128MB 范围、符号/包装形态未匹配，或传入了 force_kprobe=1。建议结合 dmesg 排查并尽量运行于「Raw 分支热补丁」模式。",
      btn_got_it: "知道了",
      stat_hide: "要隐藏",
      stat_allow: "白名单",
      stat_scope: "受控应用",
      stat_exempt: "免过滤",
      btn_sync: "同步并立即应用",
      btn_reload_ko: "重载内核模块",
      sec_target_mode: "全局隐藏模式（未走 HMA 独立规则时生效）",
      mode_blacklist_title: "黑名单模式（精准隐藏）",
      badge_recommended: "推荐",
      mode_blacklist_desc: "只隐藏「要隐藏的应用」里勾选的 App，其余全部正常可见。最直观、最隐蔽，不会误伤正常应用。",
      mode_allowlist_title: "白名单模式",
      badge_allowlist: "仅放行指定",
      mode_allowlist_desc: "隐藏所有第三方应用，仅放行系统应用（可选）与「白名单放行」里勾选的 App。",
      mode_all_title: "全部隐藏",
      badge_legacy: "严格",
      mode_all_desc: "无需勾选名单，直接隐藏除自身外的全部普通应用。易被全量扫描识别，仅作旧模式兼容。",
      sec_uid_rules: "UID 防检测与隔离策略",
      opt_cgroup_title: "隐藏 cgroup UID 目录 (/sys/fs/cgroup/uid_*)",
      opt_cgroup_desc: "默认开启（GKI）：通过 KShunt 共享 VFS 链按当前 UID 策略隐藏 /sys/fs/cgroup/uid_<n> 目录及其子项，可与 FuseVeil 无冲突共存",
      opt_data_title: "隐藏 /data 包目录与父目录元数据对齐",
      opt_data_desc: "默认开启（GKI）：无侵入对齐 /data/app、/data/user/<n>、/data/user_de/<n>、/data/misc/profiles/* 的 st_nlink/st_size/st_blocks，并将隐藏包目录的 Native 探测（-EACCES）统一洗为 -ENOENT",
      opt_isolated_title: "过滤隔离进程调用者 (90000–99999)",
      opt_isolated_desc: "默认开启：GKI 下由纯内核被动监听 Zygote 通道并自动补扫已运行进程（零 Zygisk、无需软重启）；非 GKI/KPM 保留 Zygisk 桥兜底，未映射时安全直通",
      opt_sandbox_title: "过滤 SDK 沙盒调用者 (20000–29999)",
      opt_sandbox_desc: "默认开启：按宿主 AppID (UID - 10000) 精准继承宿主策略槽并始终放行宿主自身",
      opt_cross_user_title: "隐藏跨用户进程 (多用户 / 双开 / 工作资料 · 可选)",
      opt_cross_user_desc: "默认关闭；开启后隐藏跨 userId 目标（仍尊重白名单放行与同包名孪生进程）",
      opt_seccomp_title: "仅过滤启用 Seccomp 的进程",
      opt_seccomp_desc: "所有 Zygote 孵化的应用进程均启用 Seccomp，可避免误伤系统原生守护进程",
      opt_auto_sys_title: "白名单自动放行系统应用",
      opt_auto_sys_desc: "仅在白名单模式下生效：自动放行预装系统应用，避免系统金丝雀检测",
      sec_caller_mode: "调用者作用域",
      caller_all_title: "全部普通应用（排除免过滤列表）",
      caller_all_desc: "对所有普通应用生效，免过滤列表中的应用不受限制。",
      caller_scoped_title: "仅指定受控应用",
      caller_scoped_desc: "仅对 HMA-OSS 导入或「受控应用」中勾选的 App 生效，其余应用完全直通。",
      list_hide: "要隐藏的应用",
      list_hide_override: "强制隐藏（例外）",
      list_allow: "白名单放行",
      list_scope: "受控应用",
      list_exempt: "免过滤应用",
      hint_hide: "勾选你不想被别人查到的 App（例如 Root 管理器、框架、或系统隐私空间里的应用）。此处勾选的 App/UID 会自动叠加到所有 HMA-OSS 策略槽中生效。",
      hint_hide_override: "白名单模式下的例外项：即使在系统应用或白名单里，勾选这里也会强制隐藏，并同步叠加到所有 HMA-OSS 策略槽。",
      hint_allow: "白名单模式下生效：勾选的 App 会保持可见，其余未勾选的第三方应用全部隐藏。",
      hint_scope: "谁查 UID 会被拦截：只有勾选在这里（或带 HMA 槽位标记）的 App 会受到规则限制，其他 App 完全放行。",
      hint_exempt: "谁查 UID 永远不被拦截：此处勾选的应用（如 HMA-OSS 管理器）始终直通原版系统调用。",
      hma_apps_notice: "当前已启用 HMA-OSS 独立策略（{apps} 个应用走各自的 {profiles} 组内核规则）；在下方「要隐藏的应用」里手动添加的包或 UID 会自动叠加到全部 HMA 策略槽。",
      search_placeholder: "搜索包名或 UID (如 10248)...",
      filter_all: "全部",
      filter_user: "第三方",
      filter_system: "系统",
      filter_selected: "已勾选",
      btn_preset: "一键勾选常见敏感应用",
      btn_clear_list: "清空当前列表",
      manual_uid_placeholder: "手动添加 AppID (10000–19999)",
      btn_add: "添加",
      btn_load_more: "加载更多",
      sec_simulator: "UID 规则模拟器",
      sim_desc: "输入任意调用者 UID 与目标 UID，验证当前规则对常规应用、隔离进程 (90000+)、SDK 沙盒 (20000+) 及多用户 UID 的判定结果。",
      sim_caller: "调用者 UID",
      sim_target: "目标 UID",
      sim_p1: "App → 系统应用",
      sim_p2: "隔离进程 → 敏感应用",
      sim_p3: "App → 隔离金丝雀",
      sim_p4: "主用户 → 工作资料",
      sec_probe: "内核实时探针",
      probe_desc: "以 root 身份查询内核位图状态并探测指定 UID 当前是否存在活跃进程（root 调用本身不会被过滤）。",
      btn_probe: "执行探测",
      sec_config: "配置文件与维护",
      btn_view_cfg: "查看当前配置",
      btn_reset_default: "恢复默认配置",
      unsaved_hint: "有未应用的配置更改",
      btn_discard: "放弃",
      btn_save_apply: "保存并生效",
      tag_system: "系统",
      tag_user: "第三方",
      empty_apps: "没有匹配的应用",
      toast_applied: "配置已保存并应用到内核",
      toast_apply_err: "保存或应用失败：",
      toast_reloaded: "内核模块已重载并同步配置",
      toast_kpm_synced: "KPM 驱动运行中，已重新同步配置",
      toast_preset_ok: "已勾选检测到的敏感应用：",
      toast_preset_none: "未检测到预设敏感应用",
      toast_invalid_uid: "请输入 10000 到 19999 之间的有效 AppID",
      toast_reset_ok: "已恢复默认配置并应用",
      sim_hidden: "隐藏（返回 -ESRCH）",
      sim_visible: "放行（返回真实优先级）",
      sec_hma: "HMA-OSS 配置导入",
      hma_title: "自动对齐 HMA-OSS 规则与预设",
      hma_checking: "正在检测本机 HMA-OSS 配置...",
      hma_note: "导入 HMA-OSS 配置后，会自动解析预设与本机缓存，为每个作用域应用生成独立隐藏规则，保持两边可见应用一致。",
      btn_hma_live: "一键读取本机 HMA-OSS",
      btn_hma_file: "导入导出 JSON 文件",
      btn_hma_paste: "粘贴 JSON 导入",
      btn_hma_clear: "清除 HMA 独立策略",
      hma_paste_placeholder: "粘贴 HMA-OSS 导出的 config.json 内容...",
      btn_hma_parse: "解析并导入配置",
      hma_found_full: "已检测到本机 HMA-OSS 配置与预设缓存",
      hma_found_partial: "已检测到 HMA-OSS 目录（将结合内置预设自动解析）",
      hma_not_found: "未检测到本机 HMA-OSS 目录，可直接导入导出的 JSON（会自动解析预设）",
      hma_import_ok: "HMA-OSS 配置已导入并生效",
      hma_import_err: "HMA-OSS 导入失败：",
      hma_cleared: "已清除所有 HMA-OSS 独立策略槽",
      opt_hma_auto_title: "自动同步 HMA-OSS 与应用变更",
      hma_watch_off: "已关闭：修改 HMA-OSS 或安装新应用后需手动同步",
      hma_watch_on: "后台事件监听运行中（0 轮询），保留手动隐藏项",
      hma_watch_idle: "已启用自动同步（保存后立即启动监听）"
    },
    en: {
      subtitle: "UID Priority Anti-Probe Control",
      tab_overview: "Overview",
      tab_apps: "Apps & UIDs",
      tab_diag: "Diagnostics",
      demo_banner: "Browser preview mode (KernelSU WebUI bridge unavailable). Showing mock data.",
      status_checking: "Checking kernel status...",
      status_online: "Kernel Protection Active",
      status_paused: "Module Loaded (Paused)",
      status_offline: "Kernel Module Offline",
      backend_raw: "Raw Branch Patch",
      backend_raw_veneer: "Raw Veneer Patch",
      backend_kprobe: "Kprobe Fallback",
      backend_kpm: "KernelPatch (KPM)",
      backend_none: "Offline",
      kprobe_warn_title: "Kprobe Fallback: Timing Side-Channel Risk",
      kprobe_warn_body: "Raw branch patching is unavailable, so the module fell back to Kprobe.\n\nEach find_user() call hits a BRK exception trap under Kprobe. An unprivileged app can compare getpriority(PRIO_USER, 0) against getpriority(PRIO_USER, 10001) and observe a 5–15x latency spike, revealing the hook.\n\nCommon causes: module load address exceeding ARM64 BL ±128MB range (too many LKMs), unmatched kernel symbol/wrapper layout, or force_kprobe=1. Check dmesg and prefer running in Raw Branch Patch mode.",
      btn_got_it: "Got it",
      stat_hide: "Hidden",
      stat_allow: "Allowed",
      stat_scope: "Scoped",
      stat_exempt: "Exempt",
      btn_sync: "Sync & Apply Now",
      btn_reload_ko: "Reload Module",
      sec_target_mode: "Global Hiding Mode (Fallback When No HMA Profile)",
      mode_blacklist_title: "Blacklist Mode (Targeted)",
      badge_recommended: "Recommended",
      mode_blacklist_desc: "Hides only apps selected in 'Apps to Hide'; everything else stays visible. Most intuitive and stealthy.",
      mode_allowlist_title: "Whitelist Mode",
      badge_allowlist: "Allow Only Listed",
      mode_allowlist_desc: "Hides all third-party apps except system apps (optional) and apps in 'Allowed Apps'.",
      mode_all_title: "Hide All Apps",
      badge_legacy: "Strict",
      mode_all_desc: "Hides all regular apps except self with no list needed. Detectable by full-range scans.",
      sec_uid_rules: "UID Anti-Detection & Isolation",
      opt_cgroup_title: "Hide cgroup UID Directories (/sys/fs/cgroup/uid_*)",
      opt_cgroup_desc: "On by default (GKI): hides /sys/fs/cgroup/uid_<n> entries and subpaths using the active UID policy via KShunt's shared VFS chain, coexisting conflict-free with FuseVeil.",
      opt_data_title: "Hide /data Package Dirs & Align Parent Metadata",
      opt_data_desc: "On by default (GKI): non-invasively aligns st_nlink/st_size/st_blocks on /data/app, /data/user/<n>, /data/user_de/<n>, and /data/misc/profiles/* while masking hidden package probes (-EACCES -> -ENOENT).",
      opt_isolated_title: "Filter Isolated Callers (90000-99999)",
      opt_isolated_desc: "On by default: pure-kernel Zygote sniffer + catch-up scan on GKI (zero Zygisk, no soft reboot needed); legacy Zygisk bridge kept for non-GKI/KPM. Host-self allowed; unmapped fails safe.",
      opt_sandbox_title: "Filter SDK Sandbox Callers (20000-29999)",
      opt_sandbox_desc: "On by default: maps sandbox callers (UID - 10000) to their host app's exact profile and always allows the host itself.",
      opt_cross_user_title: "Hide Cross-User Targets (Work / Dual Apps · Opt-in)",
      opt_cross_user_desc: "Off by default; when enabled, hides cross-user targets while still respecting allowlists and same-appId twins.",
      opt_seccomp_title: "Require Seccomp on Callers",
      opt_seccomp_desc: "Limits filtering to Zygote-spawned sandboxed apps and avoids native daemons.",
      opt_auto_sys_title: "Auto-Allow System Apps (Whitelist)",
      opt_auto_sys_desc: "Applies only in Whitelist mode: keeps preinstalled system apps visible.",
      sec_caller_mode: "Caller Scope Mode",
      caller_all_title: "All Regular Apps (Except Exempt)",
      caller_all_desc: "Applies to all regular apps except those in 'Exempt Callers'.",
      caller_scoped_title: "Controlled Apps Only",
      caller_scoped_desc: "Only filters apps imported from HMA-OSS or checked in 'Controlled Apps'; all others pass through.",
      list_hide: "Apps to Hide",
      list_hide_override: "Force Hide (Override)",
      list_allow: "Allowed Apps",
      list_scope: "Controlled Apps",
      list_exempt: "Exempt Callers",
      hint_hide: "Select apps/UIDs to hide from UID probes (e.g. root managers, frameworks, or OS privacy-space apps). Entries here automatically overlay onto all HMA-OSS policy slots.",
      hint_hide_override: "Whitelist override: checked apps stay hidden even if system/allowlisted, and automatically overlay onto all HMA-OSS policy slots.",
      hint_allow: "Whitelist mode: checked apps remain visible; all other third-party apps are hidden.",
      hint_scope: "Who gets filtered: only apps checked here (or tagged with an HMA slot) are restricted.",
      hint_exempt: "Who is never filtered: checked callers (e.g. HMA-OSS manager) always see real priorities.",
      hma_apps_notice: "HMA-OSS per-app rules active ({apps} apps across {profiles} kernel slots). Entries added in 'Apps to Hide' below automatically overlay onto all HMA slots.",
      search_placeholder: "Search package or UID (e.g. 10248)...",
      filter_all: "All",
      filter_user: "User",
      filter_system: "System",
      filter_selected: "Selected",
      btn_preset: "Select Sensitive Apps",
      btn_clear_list: "Clear Current List",
      manual_uid_placeholder: "Add raw AppID (10000-19999)",
      btn_add: "Add",
      btn_load_more: "Load More",
      sec_simulator: "UID Rule Simulator",
      sim_desc: "Test any Caller UID and Target UID against the active rule engine (regular, isolated 90000+, SDK sandbox 20000+, multi-user).",
      sim_caller: "Caller UID",
      sim_target: "Target UID",
      sim_p1: "App -> System App",
      sim_p2: "Isolated -> Hidden App",
      sim_p3: "App -> Isolated Canary",
      sim_p4: "User 0 -> Work Profile",
      sec_probe: "Live Kernel Probe",
      probe_desc: "Query kernel bitmap membership and live process presence as root (root itself is never filtered).",
      btn_probe: "Run Probe",
      sec_config: "Configuration & Maintenance",
      btn_view_cfg: "View Config",
      btn_reset_default: "Reset Defaults",
      unsaved_hint: "Unsaved configuration changes",
      btn_discard: "Discard",
      btn_save_apply: "Save & Apply",
      tag_system: "System",
      tag_user: "User",
      empty_apps: "No matching apps",
      toast_applied: "Saved and applied to kernel",
      toast_apply_err: "Apply failed: ",
      toast_reloaded: "Kernel module reloaded and synced",
      toast_kpm_synced: "KPM driver active; configuration resynced",
      toast_preset_ok: "Selected detected sensitive apps: ",
      toast_preset_none: "No preset sensitive apps detected",
      toast_invalid_uid: "Enter a valid AppID between 10000 and 19999",
      toast_reset_ok: "Defaults restored and applied",
      sim_hidden: "HIDDEN (-ESRCH)",
      sim_visible: "VISIBLE (Real Priority)",
      sec_hma: "HMA-OSS Config Import",
      hma_title: "Sync HMA-OSS Rules & Presets",
      hma_checking: "Checking local HMA-OSS config...",
      hma_note: "Automatically resolves HMA-OSS presets and local cache to build per-app kernel rules matching PackageManager visibility.",
      btn_hma_live: "Read Local HMA-OSS",
      btn_hma_file: "Import Exported JSON",
      btn_hma_paste: "Paste JSON",
      btn_hma_clear: "Clear HMA Profiles",
      hma_paste_placeholder: "Paste exported HMA-OSS config.json here...",
      btn_hma_parse: "Parse & Import",
      hma_found_full: "Detected local HMA-OSS config and preset cache",
      hma_found_partial: "Detected HMA-OSS directory (will auto-resolve presets)",
      hma_not_found: "Local HMA-OSS directory not found; import an exported JSON file (presets auto-resolved)",
      hma_import_ok: "HMA-OSS rules imported and applied to kernel",
      hma_import_err: "HMA-OSS import failed: ",
      hma_cleared: "Cleared all per-caller HMA-OSS profiles",
      opt_hma_auto_title: "Auto-Sync HMA-OSS & App Changes",
      hma_watch_off: "Off: manually re-import after editing HMA-OSS or installing apps",
      hma_watch_on: "Event watcher active (0 polling); manual hides preserved",
      hma_watch_idle: "Auto-sync enabled (watcher starts on save)"
    }
  };

  let lang = (navigator.language || "zh").toLowerCase().startsWith("zh") ? "zh" : "en";
  let isDemo = false;
  let dirty = false;
  let currentListType = "hide";
  let currentFilter = "all";
  let renderedLimit = PAGE_SIZE;

  let apps = []; // [{ pkg, uid, isSystem }]
  let statusData = null;
  let hmaEnv = { found: false, dir: "", hasConfig: false, hasPresetCache: false };
  let hmaWatchState = { running: false, pid: 0, auto_sync: false, state: null };
  let lastHmaSummary = null;

  const defaultConfig = () => ({
    enabled: true,
    mode: "blacklist",
    caller_mode: "all",
    filter_isolated: true,
    filter_sandbox: true,
    hide_cross_user: false,
    require_seccomp: true,
    hide_cgroup: true,
    hide_data: true,
    auto_allow_system: true,
    hma_auto_sync: false,
    hide_pkg: new Set(),
    allow_pkg: new Set(),
    scope_pkg: new Set(),
    exempt_pkg: new Set(),
    hide_uid: new Set(),
    allow_uid: new Set(),
    scope_uid: new Set(),
    exempt_uid: new Set(),
    profiles: [], // [{ slot, mode, profSys, hide_pkg: Set, allow_pkg: Set, hide_uid: Set, allow_uid: Set }]
    bindings: new Map(), // callerPkg -> slot
    bind_uid: new Map() // callerUid -> slot
  });

  let config = defaultConfig();
  let savedConfigSnapshot = null;

  const $ = (id) => document.getElementById(id);

  function t(key) {
    return (I18N[lang] && I18N[lang][key]) || I18N.zh[key] || key;
  }

  function applyI18n() {
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = t(el.getAttribute("data-i18n"));
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      el.setAttribute("placeholder", t(el.getAttribute("data-i18n-placeholder")));
    });
    $("langBtn").textContent = lang === "zh" ? "EN" : "中";
    syncModeVisibility();
    updateListHint();
    renderStatus();
    renderHmaPanel();
    renderSimulator();
  }

  let toastTimer = null;
  function showToast(msg) {
    if (window.ksu && typeof window.ksu.toast === "function") {
      try {
        window.ksu.toast(msg);
      } catch (_) {}
    }
    const el = $("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2400);
  }

  // Standard KernelSU WebUI exec wrapper
  let cbSeq = 0;
  function ksuExec(cmd) {
    if (!window.ksu || typeof window.ksu.exec !== "function") {
      return Promise.reject(new Error("NO_KSU"));
    }
    return new Promise((resolve) => {
      const cbName = `__fgp_cb_${Date.now()}_${++cbSeq}`;
      window[cbName] = (errno, stdout, stderr) => {
        try {
          delete window[cbName];
        } catch (_) {
          window[cbName] = undefined;
        }
        resolve({
          errno: Number(errno) || 0,
          stdout: String(stdout || ""),
          stderr: String(stderr || "")
        });
      };
      try {
        window.ksu.exec(cmd, "{}", cbName);
      } catch (e) {
        delete window[cbName];
        resolve({ errno: 1, stdout: "", stderr: String(e) });
      }
    });
  }

  function cloneConfig(src) {
    return {
      enabled: src.enabled,
      mode: src.mode,
      caller_mode: src.caller_mode,
      filter_isolated: src.filter_isolated,
      filter_sandbox: src.filter_sandbox,
      hide_cross_user: src.hide_cross_user,
      require_seccomp: src.require_seccomp,
      hide_cgroup: src.hide_cgroup,
      hide_data: src.hide_data,
      auto_allow_system: src.auto_allow_system,
      hma_auto_sync: !!src.hma_auto_sync,
      hide_pkg: new Set(src.hide_pkg),
      allow_pkg: new Set(src.allow_pkg),
      scope_pkg: new Set(src.scope_pkg),
      exempt_pkg: new Set(src.exempt_pkg),
      hide_uid: new Set(src.hide_uid),
      allow_uid: new Set(src.allow_uid),
      scope_uid: new Set(src.scope_uid),
      exempt_uid: new Set(src.exempt_uid),
      profiles: (src.profiles || []).map((p) => ({
        slot: p.slot,
        mode: p.mode,
        profSys: !!p.profSys,
        hide_pkg: new Set(p.hide_pkg),
        allow_pkg: new Set(p.allow_pkg),
        hide_uid: new Set(p.hide_uid),
        allow_uid: new Set(p.allow_uid)
      })),
      bindings: new Map(src.bindings || []),
      bind_uid: new Map(src.bind_uid || [])
    };
  }

  function ensureProfileSlot(map, slot) {
    if (!map.has(slot)) {
      map.set(slot, {
        slot,
        mode: "blacklist",
        profSys: false,
        hide_pkg: new Set(),
        allow_pkg: new Set(),
        hide_uid: new Set(),
        allow_uid: new Set()
      });
    }
    return map.get(slot);
  }

  function parseConfigText(text) {
    const cfg = defaultConfig();
    const profMap = new Map();
    const lines = String(text || "").split(/\r?\n/);
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const eq = line.indexOf("=");
      if (eq <= 0) continue;
      const k = line.slice(0, eq).trim();
      const v = line.slice(eq + 1).trim();
      if (k === "enabled") cfg.enabled = v === "1";
      else if (k === "mode" && (v === "blacklist" || v === "allowlist" || v === "all")) cfg.mode = v;
      else if (k === "caller_mode" && (v === "all" || v === "scoped")) cfg.caller_mode = v;
      else if (k === "filter_isolated") cfg.filter_isolated = v === "1";
      else if (k === "filter_sandbox") cfg.filter_sandbox = v === "1";
      else if (k === "hide_cross_user") cfg.hide_cross_user = v === "1";
      else if (k === "require_seccomp") cfg.require_seccomp = v === "1";
      else if (k === "hide_cgroup") cfg.hide_cgroup = v === "1";
      else if (k === "hide_data") cfg.hide_data = v === "1";
      else if (k === "auto_allow_system") cfg.auto_allow_system = v === "1";
      else if (k === "hma_auto_sync") cfg.hma_auto_sync = v === "1";
      else if (k === "hide_pkg" && v) cfg.hide_pkg.add(v);
      else if (k === "allow_pkg" && v) cfg.allow_pkg.add(v);
      else if (k === "scope_pkg" && v) cfg.scope_pkg.add(v);
      else if (k === "exempt_pkg" && v) cfg.exempt_pkg.add(v);
      else if (k === "hide_uid" || k === "allow_uid" || k === "scope_uid" || k === "exempt_uid") {
        const n = parseInt(v, 10);
        if (Number.isFinite(n) && n >= 10000 && n <= 19999) cfg[k].add(n);
      } else if (k === "prof_mode" || k === "prof_sys" || k === "prof_hide_pkg" || k === "prof_allow_pkg" || k === "prof_hide_uid" || k === "prof_allow_uid") {
        const col = v.indexOf(":");
        if (col <= 0) continue;
        const slot = parseInt(v.slice(0, col), 10);
        const rest = v.slice(col + 1);
        if (!Number.isFinite(slot) || slot < 1 || slot > 10000) continue;
        const p = ensureProfileSlot(profMap, slot);
        if (k === "prof_mode" && (rest === "blacklist" || rest === "allowlist" || rest === "all")) p.mode = rest;
        else if (k === "prof_sys") p.profSys = rest === "1";
        else if (k === "prof_hide_pkg" && rest) p.hide_pkg.add(rest);
        else if (k === "prof_allow_pkg" && rest) p.allow_pkg.add(rest);
        else if (k === "prof_hide_uid") {
          const u = parseInt(rest, 10);
          if (Number.isFinite(u) && u >= 10000 && u <= 19999) p.hide_uid.add(u);
        } else if (k === "prof_allow_uid") {
          const u = parseInt(rest, 10);
          if (Number.isFinite(u) && u >= 10000 && u <= 19999) p.allow_uid.add(u);
        }
      } else if (k === "bind_pkg") {
        const col = v.indexOf(":");
        if (col <= 0) continue;
        const pkg = v.slice(0, col);
        const slot = parseInt(v.slice(col + 1), 10);
        if (pkg && Number.isFinite(slot) && slot >= 1 && slot <= 10000) {
          ensureProfileSlot(profMap, slot);
          cfg.bindings.set(pkg, slot);
        }
      } else if (k === "bind_uid") {
        const col = v.indexOf(":");
        if (col <= 0) continue;
        const u = parseInt(v.slice(0, col), 10);
        const slot = parseInt(v.slice(col + 1), 10);
        if (Number.isFinite(u) && u >= 10000 && u <= 19999 && Number.isFinite(slot) && slot >= 1 && slot <= 10000) {
          ensureProfileSlot(profMap, slot);
          cfg.bind_uid.set(u, slot);
        }
      }
    }
    cfg.profiles = Array.from(profMap.values()).sort((a, b) => a.slot - b.slot);
    return cfg;
  }

  function sanitizePkg(pkg) {
    return String(pkg).replace(/[^a-zA-Z0-9._-]/g, "");
  }

  function serializeConfig(cfg) {
    const out = [
      "# fgetpriority persistent configuration",
      `enabled=${cfg.enabled ? 1 : 0}`,
      `mode=${cfg.mode}`,
      `caller_mode=${cfg.caller_mode}`,
      `filter_isolated=${cfg.filter_isolated ? 1 : 0}`,
      `filter_sandbox=${cfg.filter_sandbox ? 1 : 0}`,
      `hide_cross_user=${cfg.hide_cross_user ? 1 : 0}`,
      `require_seccomp=${cfg.require_seccomp ? 1 : 0}`,
      `hide_cgroup=${cfg.hide_cgroup ? 1 : 0}`,
      `hide_data=${cfg.hide_data ? 1 : 0}`,
      `auto_allow_system=${cfg.auto_allow_system ? 1 : 0}`,
      `hma_auto_sync=${cfg.hma_auto_sync ? 1 : 0}`
    ];
    for (const p of Array.from(cfg.hide_pkg).sort()) {
      const s = sanitizePkg(p);
      if (s) out.push(`hide_pkg=${s}`);
    }
    for (const p of Array.from(cfg.allow_pkg).sort()) {
      const s = sanitizePkg(p);
      if (s) out.push(`allow_pkg=${s}`);
    }
    for (const p of Array.from(cfg.scope_pkg).sort()) {
      const s = sanitizePkg(p);
      if (s) out.push(`scope_pkg=${s}`);
    }
    for (const p of Array.from(cfg.exempt_pkg).sort()) {
      const s = sanitizePkg(p);
      if (s) out.push(`exempt_pkg=${s}`);
    }
    for (const u of Array.from(cfg.hide_uid).sort((a, b) => a - b)) out.push(`hide_uid=${u}`);
    for (const u of Array.from(cfg.allow_uid).sort((a, b) => a - b)) out.push(`allow_uid=${u}`);
    for (const u of Array.from(cfg.scope_uid).sort((a, b) => a - b)) out.push(`scope_uid=${u}`);
    for (const u of Array.from(cfg.exempt_uid).sort((a, b) => a - b)) out.push(`exempt_uid=${u}`);

    for (const prof of (cfg.profiles || [])) {
      if (prof.slot < 1 || prof.slot > 10000) continue;
      out.push(`prof_mode=${prof.slot}:${prof.mode}`);
      out.push(`prof_sys=${prof.slot}:${prof.profSys ? 1 : 0}`);
      for (const p of Array.from(prof.hide_pkg || []).sort()) {
        const s = sanitizePkg(p);
        if (s) out.push(`prof_hide_pkg=${prof.slot}:${s}`);
      }
      for (const p of Array.from(prof.allow_pkg || []).sort()) {
        const s = sanitizePkg(p);
        if (s) out.push(`prof_allow_pkg=${prof.slot}:${s}`);
      }
      for (const u of Array.from(prof.hide_uid || []).sort((a, b) => a - b)) {
        out.push(`prof_hide_uid=${prof.slot}:${u}`);
      }
      for (const u of Array.from(prof.allow_uid || []).sort((a, b) => a - b)) {
        out.push(`prof_allow_uid=${prof.slot}:${u}`);
      }
    }
    for (const [pkg, slot] of Array.from(cfg.bindings || []).sort((a, b) => a[0].localeCompare(b[0]))) {
      const s = sanitizePkg(pkg);
      if (s && slot >= 1 && slot <= 10000) out.push(`bind_pkg=${s}:${slot}`);
    }
    for (const [u, slot] of Array.from(cfg.bind_uid || []).sort((a, b) => a[0] - b[0])) {
      if (u >= 10000 && u <= 19999 && slot >= 1 && slot <= 10000) out.push(`bind_uid=${u}:${slot}`);
    }
    return out.join("\n") + "\n";
  }

  function setDirty(flag) {
    dirty = flag;
    $("saveBar").classList.toggle("hidden", !dirty);
  }

  function renderStatus() {
    const dot = $("statusDot");
    const title = $("statusTitle");
    const meta = $("statusMeta");

    const k = statusData && statusData.kernel ? statusData.kernel : { active: false, backend: "none" };
    const counts = statusData && statusData.counts ? statusData.counts : { hide: 0, allow: 0, scope: 0, exempt: 0 };

    dot.classList.remove("online", "paused", "offline");
    if (k.active && k.enabled !== false) {
      dot.classList.add("online");
      title.textContent = t("status_online");
    } else if (k.active) {
      dot.classList.add("paused");
      title.textContent = t("status_paused");
    } else {
      dot.classList.add("offline");
      title.textContent = t("status_offline");
    }

    const backendLabel = k.backend === "raw"
      ? t("backend_raw")
      : k.backend === "raw-veneer"
        ? t("backend_raw_veneer")
        : k.backend === "kprobe"
          ? t("backend_kprobe")
          : k.backend === "kpm"
            ? t("backend_kpm")
            : t("backend_none");

    const modeNames = {
      0: t("mode_blacklist_title"),
      1: t("mode_allowlist_title"),
      2: t("mode_all_title")
    };
    const modeLabel = k.active ? (modeNames[k.mode] || String(k.mode)) : "--";
    const profCount = k.profiles || counts.profiles || 0;
    const isoMapped = Number(k.iso_mapped || 0);
    const parts = [backendLabel, modeLabel];
    if (profCount > 0) parts.push(`${profCount} HMA Profiles`);
    if (isoMapped > 0 || k.filter_isolated) {
      parts.push(lang === "zh" ? `隔离映射 ${isoMapped}` : `ISO ${isoMapped}`);
    }
    if (k.cgroup_active) {
      const cgHits = Number(k.cgroup_hits || 0);
      parts.push(lang === "zh" ? `cgroup 拦截 ${cgHits}` : `cgroup ${cgHits}`);
    }
    if (k.data_active) {
      const dataHits = Number(k.data_hits || 0);
      parts.push(lang === "zh" ? `/data 拦截 ${dataHits}` : `/data ${dataHits}`);
    }
    meta.textContent = parts.join(" · ");
    const kprobeWarnBtn = $("kprobeWarnBtn");
    if (kprobeWarnBtn) {
      const showKprobeWarn = !!(k.active && k.backend === "kprobe");
      kprobeWarnBtn.classList.toggle("hidden", !showKprobeWarn);
      kprobeWarnBtn.title = t("kprobe_warn_title");
      kprobeWarnBtn.setAttribute("aria-label", t("kprobe_warn_title"));
    }

    $("statHide").textContent = String(counts.hide ?? 0);
    $("statAllow").textContent = String(counts.allow ?? 0);
    $("statScope").textContent = String((counts.scope ?? 0) + (counts.bound ?? 0));
    $("statExempt").textContent = String(counts.exempt ?? 0);
  }

  function formatSyncTime(ts) {
    if (!ts || !Number.isFinite(ts)) return "";
    const d = new Date(ts * 1000);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  }

  function formatTriggerLabel(tr) {
    const zhMap = {
      hma_config: "HMA 配置变更",
      preset_cache: "预设缓存更新",
      packages: "应用安装/卸载",
      data_app: "/data/app 变更",
      hma_dir: "HMA 目录重建",
      boot: "开机同步",
      startup: "启动校准",
      manual: "手动触发",
      overflow: "批量变更"
    };
    const enMap = {
      hma_config: "HMA config",
      preset_cache: "preset cache",
      packages: "app change",
      data_app: "/data/app change",
      hma_dir: "HMA dir",
      boot: "boot",
      startup: "startup",
      manual: "manual",
      overflow: "burst"
    };
    const m = lang === "zh" ? zhMap : enMap;
    return m[tr] || tr || "";
  }

  function renderHmaPanel() {
    const meta = $("hmaEnvMeta");
    const badge = $("hmaProfileBadge");
    const clearBtn = $("btnHmaClearProfiles");
    const watchMeta = $("hmaWatchMeta");

    if (hmaEnv.found && hmaEnv.hasConfig && hmaEnv.hasPresetCache) {
      meta.textContent = t("hma_found_full");
    } else if (hmaEnv.found) {
      meta.textContent = t("hma_found_partial");
    } else {
      meta.textContent = t("hma_not_found");
    }

    if (watchMeta) {
      const ws = hmaWatchState || {};
      const st = ws.state;
      if (!config.hma_auto_sync) {
        watchMeta.textContent = t("hma_watch_off");
      } else if (ws.running) {
        if (st && st.ts) {
          const tsStr = formatSyncTime(st.ts);
          const trigStr = formatTriggerLabel(st.trigger);
          if (st.ok === false && st.error) {
            watchMeta.textContent = lang === "zh"
              ? `监听运行中 · 最近同步失败（${tsStr}）：${st.error}`
              : `Watcher active · Last sync failed (${tsStr}): ${st.error}`;
          } else {
            watchMeta.textContent = lang === "zh"
              ? `监听运行中 · 上次同步 ${tsStr}${trigStr ? `（${trigStr}）` : ""}`
              : `Watcher active · Last sync ${tsStr}${trigStr ? ` (${trigStr})` : ""}`;
          }
        } else {
          watchMeta.textContent = t("hma_watch_on");
        }
      } else {
        watchMeta.textContent = t("hma_watch_idle");
      }
    }

    const pCount = (config.profiles || []).length;
    const bCount = (config.bindings ? config.bindings.size : 0) + (config.bind_uid ? config.bind_uid.size : 0);
    badge.className = `badge ${pCount > 0 ? "badge-green" : "badge-gray"}`;
    badge.textContent = pCount > 0
      ? (lang === "zh" ? `${pCount} 槽位 · ${bCount} 应用` : `${pCount} Slots · ${bCount} Apps`)
      : (lang === "zh" ? "未导入" : "None");
    clearBtn.classList.toggle("hidden", pCount === 0 && bCount === 0);

    const box = $("hmaSummaryBox");
    if (!lastHmaSummary) {
      box.classList.add("hidden");
      return;
    }
    box.classList.remove("hidden");
    const s = lastHmaSummary;
    const warnsHtml = (s.warnings || [])
      .map((w) => `<div class="hma-warn">! ${w.replace(/</g, "&lt;")}</div>`)
      .join("");
    box.innerHTML = `
      <div class="hma-summary-title">${lang === "zh" ? "HMA-OSS 配置已同步" : "HMA-OSS Rules Synced"}</div>
      <div>${lang === "zh"
        ? `已解析 ${s.totalScopes} 个作用域应用（合并为 ${s.profileSlotsUsed} 个独立内核策略槽），预设缓存：${s.hasLiveCache ? "已融合本机缓存" : "使用内置预设"}`
        : `Resolved ${s.totalScopes} scoped apps (${s.profileSlotsUsed} dynamic kernel slots); preset cache: ${s.hasLiveCache ? "live cache merged" : "built-in presets"}`
      }</div>
      ${warnsHtml}
    `;
  }

  function syncModeVisibility() {
    const rowAutoSys = $("rowAutoAllowSystem");
    if (rowAutoSys) {
      rowAutoSys.classList.toggle("hidden", config.mode !== "allowlist");
    }

    const visibleLists = {
      hide: config.mode !== "all",
      allow: config.mode === "allowlist",
      scope: config.caller_mode === "scoped",
      exempt: true
    };

    const pills = Array.from(document.querySelectorAll("#listTypeBar .pill"));
    let firstVisible = null;
    for (const btn of pills) {
      const lt = btn.getAttribute("data-list");
      const show = !!visibleLists[lt];
      btn.classList.toggle("hidden", !show);
      if (show && !firstVisible) firstVisible = lt;
      if (lt === "hide") {
        btn.textContent = config.mode === "allowlist" ? t("list_hide_override") : t("list_hide");
      }
    }

    if (!visibleLists[currentListType] && firstVisible) {
      currentListType = firstVisible;
      renderedLimit = PAGE_SIZE;
    }
    for (const btn of pills) {
      btn.classList.toggle("active", btn.getAttribute("data-list") === currentListType);
    }

    const notice = $("hmaAppsNotice");
    if (notice) {
      const pCount = (config.profiles || []).length;
      const bCount = (config.bindings ? config.bindings.size : 0) + (config.bind_uid ? config.bind_uid.size : 0);
      if (pCount > 0) {
        notice.textContent = t("hma_apps_notice")
          .replace("{apps}", String(bCount))
          .replace("{profiles}", String(pCount));
        notice.classList.remove("hidden");
      } else {
        notice.classList.add("hidden");
      }
    }

    updateListHint();
  }

  function renderControlsFromConfig() {
    $("optEnabled").checked = config.enabled;
    $("optFilterIsolated").checked = config.filter_isolated;
    $("optFilterSandbox").checked = config.filter_sandbox;
    $("optHideCrossUser").checked = config.hide_cross_user;
    $("optRequireSeccomp").checked = config.require_seccomp;
    if ($("optHideCgroup")) $("optHideCgroup").checked = config.hide_cgroup;
    if ($("optHideData")) $("optHideData").checked = config.hide_data;
    $("optAutoAllowSystem").checked = config.auto_allow_system;
    if ($("optHmaAutoSync")) $("optHmaAutoSync").checked = !!config.hma_auto_sync;

    document.querySelectorAll('input[name="targetMode"]').forEach((r) => {
      r.checked = r.value === config.mode;
    });
    document.querySelectorAll('input[name="callerMode"]').forEach((r) => {
      r.checked = r.value === config.caller_mode;
    });

    syncModeVisibility();
    renderManualUidTags();
    renderAppList();
    renderHmaPanel();
    renderSimulator();
  }

  function updateListHint() {
    const key = (currentListType === "hide" && config.mode === "allowlist")
      ? "hint_hide_override"
      : `hint_${currentListType}`;
    $("listHint").textContent = t(key);
    $("btnPresetSensitive").classList.toggle("hidden", currentListType !== "hide");
  }

  function getPkgSet(type) {
    return config[`${type}_pkg`];
  }

  function getUidSet(type) {
    return config[`${type}_uid`];
  }

  function renderManualUidTags() {
    const container = $("manualUidTags");
    const uids = Array.from(getUidSet(currentListType)).sort((a, b) => a - b);
    container.innerHTML = "";
    for (const u of uids) {
      const tag = document.createElement("span");
      tag.className = "uid-tag";
      tag.textContent = `UID ${u}`;
      const del = document.createElement("button");
      del.type = "button";
      del.textContent = "×";
      del.addEventListener("click", () => {
        getUidSet(currentListType).delete(u);
        setDirty(true);
        renderManualUidTags();
        renderSimulator();
      });
      tag.appendChild(del);
      container.appendChild(tag);
    }
  }

  function getFilteredApps() {
    const q = ($("appSearch").value || "").trim().toLowerCase();
    const selSet = getPkgSet(currentListType);
    return apps.filter((a) => {
      if (currentFilter === "user" && a.isSystem) return false;
      if (currentFilter === "system" && !a.isSystem) return false;
      if (currentFilter === "selected" && !selSet.has(a.pkg)) return false;
      if (q && !a.pkg.toLowerCase().includes(q) && !String(a.uid).includes(q)) return false;
      return true;
    });
  }

  function renderAppList() {
    const listEl = $("appList");
    const loadMoreBtn = $("btnLoadMore");
    const filtered = getFilteredApps();
    const selSet = getPkgSet(currentListType);

    // Sort selected first, then user apps before system apps, then alphabetical
    filtered.sort((a, b) => {
      const as = selSet.has(a.pkg) ? 0 : 1;
      const bs = selSet.has(b.pkg) ? 0 : 1;
      if (as !== bs) return as - bs;
      if (a.isSystem !== b.isSystem) return a.isSystem ? 1 : -1;
      return a.pkg.localeCompare(b.pkg);
    });

    $("appCountLabel").textContent = `${selSet.size} / ${filtered.length}`;
    listEl.innerHTML = "";

    if (filtered.length === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = t("empty_apps");
      listEl.appendChild(empty);
      loadMoreBtn.classList.add("hidden");
      return;
    }

    const hmaHiddenSlots = new Map();
    const hmaAllowSlots = new Map();
    for (const p of (config.profiles || [])) {
      for (const pkg of (p.hide_pkg || [])) {
        if (!hmaHiddenSlots.has(pkg)) hmaHiddenSlots.set(pkg, []);
        hmaHiddenSlots.get(pkg).push(p.slot);
      }
      if (p.mode === "allowlist") {
        for (const pkg of (p.allow_pkg || [])) {
          if (!hmaAllowSlots.has(pkg)) hmaAllowSlots.set(pkg, []);
          hmaAllowSlots.get(pkg).push(p.slot);
        }
      }
    }

    const slice = filtered.slice(0, renderedLimit);
    const frag = document.createDocumentFragment();
    for (const app of slice) {
      const row = document.createElement("div");
      row.className = "app-row";

      const meta = document.createElement("div");
      meta.className = "app-meta";

      const pkgEl = document.createElement("div");
      pkgEl.className = "app-pkg";
      pkgEl.textContent = app.pkg;

      const sub = document.createElement("div");
      sub.className = "app-sub";

      const uidChip = document.createElement("span");
      uidChip.className = "uid-chip";
      uidChip.textContent = `UID ${app.uid}`;

      const badge = document.createElement("span");
      badge.className = `badge ${app.isSystem ? "badge-gray" : "badge-blue"}`;
      badge.textContent = app.isSystem ? t("tag_system") : t("tag_user");

      sub.appendChild(uidChip);
      sub.appendChild(badge);
      if (currentListType === "hide") {
        const slots = hmaHiddenSlots.get(app.pkg);
        if (slots && slots.length > 0) {
          const hmaTag = document.createElement("span");
          hmaTag.className = "badge badge-green";
          hmaTag.textContent = slots.length === 1
            ? (lang === "zh" ? `HMA 隐藏 #${slots[0]}` : `HMA Hide #${slots[0]}`)
            : (lang === "zh" ? `HMA 隐藏 · ${slots.length}槽` : `HMA Hide · ${slots.length} slots`);
          sub.appendChild(hmaTag);
        }
      } else if (currentListType === "allow") {
        const slots = hmaAllowSlots.get(app.pkg);
        if (slots && slots.length > 0) {
          const hmaTag = document.createElement("span");
          hmaTag.className = "badge badge-green";
          hmaTag.textContent = slots.length === 1
            ? (lang === "zh" ? `HMA 放行 #${slots[0]}` : `HMA Allow #${slots[0]}`)
            : (lang === "zh" ? `HMA 放行 · ${slots.length}槽` : `HMA Allow · ${slots.length} slots`);
          sub.appendChild(hmaTag);
        }
      } else if (config.bindings && config.bindings.has(app.pkg)) {
        const hmaTag = document.createElement("span");
        hmaTag.className = "badge badge-green";
        hmaTag.textContent = lang === "zh"
          ? `HMA 受控 #${config.bindings.get(app.pkg)}`
          : `HMA Scoped #${config.bindings.get(app.pkg)}`;
        sub.appendChild(hmaTag);
      }
      meta.appendChild(pkgEl);
      meta.appendChild(sub);

      const sw = document.createElement("label");
      sw.className = "switch";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = selSet.has(app.pkg);
      cb.addEventListener("change", () => {
        if (cb.checked) selSet.add(app.pkg);
        else selSet.delete(app.pkg);
        setDirty(true);
        $("appCountLabel").textContent = `${selSet.size} / ${filtered.length}`;
        renderSimulator();
      });
      const slider = document.createElement("span");
      slider.className = "slider";
      sw.appendChild(cb);
      sw.appendChild(slider);

      row.appendChild(meta);
      row.appendChild(sw);
      frag.appendChild(row);
    }

    listEl.appendChild(frag);
    loadMoreBtn.classList.toggle("hidden", filtered.length <= renderedLimit);
  }

  // Exact mirror of kernel/routine.h getpriority_should_swap()
  function simulateDecision(callerUid, targetUid) {
    if (!config.enabled) return { hidden: false, reason: "Master switch is disabled" };
    if (!Number.isFinite(callerUid) || !Number.isFinite(targetUid) || callerUid < 0 || targetUid < 0 || Math.floor(callerUid / 100000) > 2000 || Math.floor(targetUid / 100000) > 2000) {
      return { hidden: false, reason: "Invalid UID / userId range (> 2000)" };
    }
    const tApp = targetUid % 100000;
    const cApp = callerUid % 100000;
    const tUser = Math.floor(targetUid / 100000);
    const cUser = Math.floor(callerUid / 100000);
    const isSandbox = cApp >= 20000 && cApp <= 29999;
    const hostApp = isSandbox ? (cApp - 10000) : cApp;
    const isTargetSandbox = tApp >= 20000 && tApp <= 29999 && !!config.filter_sandbox;
    const targetHostApp = isTargetSandbox ? (tApp - 10000) : tApp;

    if (cUser === tUser && hostApp === targetHostApp) {
      return {
        hidden: false,
        reason: (isSandbox || isTargetSandbox)
          ? `Host app ${hostApp} and its own SDK Sandbox are always visible to each other`
          : "Caller == Target (self is never hidden)",
      };
    }

    if (!((tApp >= 10000 && tApp <= 19999) || isTargetSandbox)) {
      return { hidden: false, reason: `Target appId ${tApp} is outside filtered app range (system / isolated canary preserved)` };
    }

    // Build effective resolved appId sets & per-caller profile map
    const pkgToUid = new Map(apps.map((a) => [a.pkg, a.uid]));
    const sysUids = new Set(apps.filter((a) => a.isSystem).map((a) => a.uid));
    const hiddenSet = new Set(config.hide_uid);
    const allowSet = new Set(config.allow_uid);
    const scopeSet = new Set(config.scope_uid);
    const exemptSet = new Set(config.exempt_uid);

    if (config.auto_allow_system) {
      for (const u of sysUids) allowSet.add(u);
    }
    for (const p of config.hide_pkg) if (pkgToUid.has(p)) hiddenSet.add(pkgToUid.get(p));
    for (const p of config.allow_pkg) if (pkgToUid.has(p)) allowSet.add(pkgToUid.get(p));
    for (const p of config.scope_pkg) if (pkgToUid.has(p)) scopeSet.add(pkgToUid.get(p));
    for (const p of config.exempt_pkg) if (pkgToUid.has(p)) exemptSet.add(pkgToUid.get(p));

    const callerSlotMap = new Map(config.bind_uid || []);
    for (const [pkg, slot] of (config.bindings || [])) {
      if (pkgToUid.has(pkg)) callerSlotMap.set(pkgToUid.get(pkg), slot);
    }

    let profId = 0;
    if ((cApp >= 10000 && cApp <= 19999) || isSandbox) {
      if (isSandbox && !config.filter_sandbox) {
        return { hidden: false, reason: `SDK Sandbox caller ${cApp} is not filtered (flag off)` };
      }
      if (exemptSet.has(hostApp)) {
        return { hidden: false, reason: `${isSandbox ? `SDK Sandbox host appId ${hostApp}` : `Caller appId ${cApp}`} is in caller exempt list` };
      }
      profId = callerSlotMap.get(hostApp) || 0;
      if (!profId && config.caller_mode === "scoped" && !scopeSet.has(hostApp)) {
        return { hidden: false, reason: `${isSandbox ? `SDK Sandbox host appId ${hostApp}` : `Caller appId ${cApp}`} is not in HMA-OSS / caller scope (pass-through)` };
      }
    } else if (cApp >= 90000 && cApp <= 99999) {
      if (!config.filter_isolated) return { hidden: false, reason: `Isolated caller ${cApp} is not filtered (flag off)` };
      return { hidden: false, reason: `Unmapped isolated caller ${cApp} fails safe to pass-through (mapped isolated callers inherit their host app's exact profile at runtime)` };
    } else {
      return { hidden: false, reason: `Privileged/system caller appId ${cApp} is never filtered` };
    }

    let effMode = config.mode;
    let effHide = hiddenSet;
    let effAllow = allowSet;
    let scopeLabel = "Global";

    if (profId > 0) {
      const prof = (config.profiles || []).find((p) => p.slot === profId);
      if (prof) {
        const pHide = new Set(prof.hide_uid || []);
        const pAllow = new Set(prof.allow_uid || []);
        for (const u of hiddenSet) pHide.add(u);
        if (prof.profSys) for (const u of sysUids) pAllow.add(u);
        for (const p of (prof.hide_pkg || [])) if (pkgToUid.has(p)) pHide.add(pkgToUid.get(p));
        for (const p of (prof.allow_pkg || [])) if (pkgToUid.has(p)) pAllow.add(pkgToUid.get(p));
        effMode = prof.mode;
        effHide = pHide;
        effAllow = pAllow;
        scopeLabel = `HMA-OSS Profile #${profId}`;
      }
    }

    const targetTag = isTargetSandbox ? `SDK Sandbox ${tApp} (host ${targetHostApp})` : `target appId ${tApp}`;

    if (effHide.has(targetHostApp)) {
      return { hidden: true, reason: `${scopeLabel} (${effMode}): ${targetTag} matched Hidden list` };
    }

    if (effMode !== "all" && effAllow.has(targetHostApp)) {
      return { hidden: false, reason: `${scopeLabel} (${effMode}): ${targetTag} is in Allowlist` };
    }

    if (config.hide_cross_user && cUser !== tUser && hostApp !== targetHostApp) {
      return { hidden: true, reason: `Cross-user probe blocked (caller user ${cUser} != target user ${tUser})` };
    }

    if (effMode === "blacklist") {
      return { hidden: false, reason: `${scopeLabel} (blacklist): ${targetTag} is not in Hidden list` };
    }
    if (effMode === "allowlist") {
      return { hidden: true, reason: `${scopeLabel} (allowlist): ${targetTag} is not in Allowlist` };
    }

    return { hidden: true, reason: `${scopeLabel} (strict): ${targetTag} is hidden` };
  }

  function renderSimulator() {
    const c = parseInt($("simCaller").value, 10);
    const tg = parseInt($("simTarget").value, 10);
    const res = simulateDecision(c, tg);
    const box = $("simResult");
    box.classList.remove("is-hidden", "is-visible");
    box.classList.add(res.hidden ? "is-hidden" : "is-visible");
    box.innerHTML = "";
    const v = document.createElement("div");
    v.className = "sim-verdict";
    v.textContent = res.hidden ? t("sim_hidden") : t("sim_visible");
    const r = document.createElement("div");
    r.className = "sim-reason";
    r.textContent = res.reason;
    box.appendChild(v);
    box.appendChild(r);
  }

  function loadMockData() {
    isDemo = true;
    $("demoBanner").classList.remove("hidden");
    apps = [
      { pkg: "com.android.systemui", uid: 10120, isSystem: true },
      { pkg: "com.google.android.gms", uid: 10142, isSystem: true },
      { pkg: "com.android.launcher3", uid: 10155, isSystem: true },
      { pkg: "com.android.providers.media.module", uid: 10164, isSystem: true },
      { pkg: "com.google.android.webview", uid: 10178, isSystem: true },
      { pkg: "me.weishu.kernelsu", uid: 10300, isSystem: false },
      { pkg: "org.lsposed.manager", uid: 10312, isSystem: false },
      { pkg: "org.frknkrc44.hma_oss", uid: 10318, isSystem: false },
      { pkg: "com.example.detector", uid: 10250, isSystem: false },
      { pkg: "com.termux", uid: 10330, isSystem: false }
    ];
    hmaEnv = { found: true, dir: "/data/misc/hide_my_applist_demo", hasConfig: true, hasPresetCache: true };
    config = defaultConfig();
    config.hide_pkg.add("me.weishu.kernelsu");
    config.hide_pkg.add("org.lsposed.manager");
    savedConfigSnapshot = cloneConfig(config);
    statusData = {
      kernel: {
        active: true,
        proto: 3,
        backend: "raw",
        mode: 1,
        caller_mode: 0,
        flags: 119,
        profiles: 0,
        enabled: true,
        filter_isolated: true,
        filter_sandbox: true,
        hide_cross_user: false,
        require_seccomp: true,
        hide_cgroup: true,
        cgroup_active: true,
        cgroup_hits: 0,
        hide_data: true,
        data_active: true,
        data_hits: 0
      },
      counts: { hide: 2, allow: 5, scope: 0, exempt: 0 }
    };
    setDirty(false);
    renderStatus();
    renderControlsFromConfig();
  }

  async function refreshAll() {
    const btn = $("refreshBtn");
    btn.classList.add("spinning");
    try {
      const [stRes, cfgRes, appsRes, hmaRes, watchRes] = await Promise.all([
        ksuExec(`sh "${SYNC_SH}" status`),
        ksuExec(`sh "${SYNC_SH}" read-config`),
        ksuExec(`sh "${SYNC_SH}" list-apps`),
        ksuExec(`sh "${SYNC_SH}" find-hma`),
        ksuExec(`sh "${SYNC_SH}" hma-status`)
      ]);

      isDemo = false;
      $("demoBanner").classList.add("hidden");

      try {
        statusData = JSON.parse(stRes.stdout.trim());
      } catch (_) {
        statusData = { kernel: { active: false, backend: "none" }, counts: { hide: 0, allow: 0, scope: 0, exempt: 0, bound: 0, profiles: 0 } };
      }

      try {
        hmaEnv = JSON.parse(hmaRes.stdout.trim());
      } catch (_) {
        hmaEnv = { found: false, dir: "", hasConfig: false, hasPresetCache: false };
      }

      try {
        hmaWatchState = JSON.parse(watchRes.stdout.trim());
      } catch (_) {
        hmaWatchState = { running: false, pid: 0, auto_sync: false, state: null };
      }

      config = parseConfigText(cfgRes.stdout);
      savedConfigSnapshot = cloneConfig(config);

      apps = appsRes.stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => {
          const [pkg, uidStr, sysStr] = line.split("\t");
          return {
            pkg: pkg || "",
            uid: parseInt(uidStr, 10) || 0,
            isSystem: sysStr === "1"
          };
        })
        .filter((a) => a.pkg && a.uid >= 10000 && a.uid <= 19999);

      setDirty(false);
      renderStatus();
      renderControlsFromConfig();
    } catch (e) {
      if (e && e.message === "NO_KSU") {
        loadMockData();
      } else {
        showToast(String(e));
      }
    } finally {
      btn.classList.remove("spinning");
    }
  }

  async function saveAndApply() {
    const text = serializeConfig(config);
    if (isDemo) {
      savedConfigSnapshot = cloneConfig(config);
      statusData.kernel.enabled = config.enabled;
      statusData.kernel.mode = config.mode === "blacklist" ? 0 : config.mode === "allowlist" ? 1 : 2;
      statusData.counts.hide = config.hide_pkg.size + config.hide_uid.size;
      statusData.counts.allow = config.allow_pkg.size + config.allow_uid.size + (config.auto_allow_system ? apps.filter((a) => a.isSystem).length : 0);
      statusData.counts.scope = config.scope_pkg.size + config.scope_uid.size;
      statusData.counts.bound = config.bindings.size + config.bind_uid.size;
      statusData.counts.profiles = config.profiles.length;
      statusData.kernel.profiles = config.profiles.length;
      statusData.counts.exempt = config.exempt_pkg.size + config.exempt_uid.size;
      setDirty(false);
      renderStatus();
      renderHmaPanel();
      showToast(t("toast_applied"));
      return;
    }

    const newlyEnabledAuto = !!config.hma_auto_sync && (!savedConfigSnapshot || !savedConfigSnapshot.hma_auto_sync);
    const postCmd = newlyEnabledAuto
      ? `if sh "${SYNC_SH}" hma-sync --force >/dev/null 2>&1 || sh "${SYNC_SH}" apply; then sh "${SYNC_SH}" watch-ensure; else exit 1; fi`
      : `sh "${SYNC_SH}" apply && sh "${SYNC_SH}" watch-ensure`;
    const tmpConf = `${CONF_FILE}.webui.$$`;
    const cmd = `mkdir -p /data/adb/fgetpriority && cat <<'__FGP_CONF_EOF__' > "${tmpConf}"\n${text}__FGP_CONF_EOF__\nchmod 0600 "${tmpConf}" && mv -f "${tmpConf}" "${CONF_FILE}" && (${postCmd})`;
    const res = await ksuExec(cmd);
    if (res.errno === 0) {
      savedConfigSnapshot = cloneConfig(config);
      setDirty(false);
      showToast(t("toast_applied"));
      if (newlyEnabledAuto) {
        await refreshAll();
      } else {
        const [stRes, watchRes] = await Promise.all([
          ksuExec(`sh "${SYNC_SH}" status`),
          ksuExec(`sh "${SYNC_SH}" hma-status`)
        ]);
        try {
          statusData = JSON.parse(stRes.stdout.trim());
          renderStatus();
        } catch (_) {}
        try {
          hmaWatchState = JSON.parse(watchRes.stdout.trim());
          renderHmaPanel();
        } catch (_) {}
      }
    } else {
      showToast(t("toast_apply_err") + (res.stderr || res.stdout || `code ${res.errno}`));
    }
  }

  function bindEvents() {
    // Language toggle
    $("langBtn").addEventListener("click", () => {
      lang = lang === "zh" ? "en" : "zh";
      applyI18n();
      renderAppList();
    });

    // Refresh
    $("refreshBtn").addEventListener("click", refreshAll);

    // Tabs
    document.querySelectorAll(".tab-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.getAttribute("data-tab");
        document.querySelectorAll(".tab-item").forEach((b) => {
          const active = b === btn;
          b.classList.toggle("active", active);
          b.setAttribute("aria-selected", active ? "true" : "false");
        });
        document.querySelectorAll(".tab-panel").forEach((p) => {
          p.classList.toggle("active", p.id === `tab-${target}`);
        });
      });
    });

    // Overview toggles & radios
    const bindToggle = (id, key) => {
      $(id).addEventListener("change", (e) => {
        config[key] = !!e.target.checked;
        setDirty(true);
        renderSimulator();
      });
    };
    bindToggle("optEnabled", "enabled");
    bindToggle("optFilterIsolated", "filter_isolated");
    bindToggle("optFilterSandbox", "filter_sandbox");
    bindToggle("optHideCrossUser", "hide_cross_user");
    bindToggle("optRequireSeccomp", "require_seccomp");
    if ($("optHideCgroup")) bindToggle("optHideCgroup", "hide_cgroup");
    if ($("optHideData")) bindToggle("optHideData", "hide_data");
    bindToggle("optAutoAllowSystem", "auto_allow_system");
    if ($("optHmaAutoSync")) {
      $("optHmaAutoSync").addEventListener("change", (e) => {
        config.hma_auto_sync = !!e.target.checked;
        setDirty(true);
        renderHmaPanel();
      });
    }

    document.querySelectorAll('input[name="targetMode"]').forEach((r) => {
      r.addEventListener("change", () => {
        if (r.checked) {
          config.mode = r.value;
          setDirty(true);
          syncModeVisibility();
          renderManualUidTags();
          renderAppList();
          renderSimulator();
        }
      });
    });

    document.querySelectorAll('input[name="callerMode"]').forEach((r) => {
      r.addEventListener("change", () => {
        if (r.checked) {
          config.caller_mode = r.value;
          setDirty(true);
          syncModeVisibility();
          renderManualUidTags();
          renderAppList();
          renderSimulator();
        }
      });
    });

    $("btnSyncNow").addEventListener("click", saveAndApply);
    if ($("kprobeWarnBtn") && $("kprobeModal")) {
      const closeKprobeModal = () => $("kprobeModal").classList.add("hidden");
      $("kprobeWarnBtn").addEventListener("click", () => {
        $("kprobeModal").classList.remove("hidden");
      });
      $("btnKprobeModalClose").addEventListener("click", closeKprobeModal);
      $("kprobeModal").addEventListener("click", (e) => {
        if (e.target === $("kprobeModal")) closeKprobeModal();
      });
    }
    $("btnReloadKo").addEventListener("click", async () => {
      if (isDemo) {
        showToast(t("toast_reloaded"));
        return;
      }
      const res = await ksuExec(`sh "${SYNC_SH}" reload-ko`);
      if (res.errno === 0) {
        await refreshAll();
        const isKpm = statusData && statusData.kernel && statusData.kernel.backend === "kpm";
        showToast(t(isKpm ? "toast_kpm_synced" : "toast_reloaded"));
      } else {
        showToast(t("toast_apply_err") + (res.stderr || `code ${res.errno}`));
      }
    });

    // HMA-OSS import helper
    async function importHmaJsonString(jsonText) {
      try {
        const hmaJson = JSON.parse(jsonText);
        let presetCache = null;
        if (!isDemo) {
          const cacheRes = await ksuExec(`sh "${SYNC_SH}" read-hma-cache`);
          if (cacheRes.errno === 0 && cacheRes.stdout.trim()) {
            try {
              presetCache = JSON.parse(cacheRes.stdout.trim());
            } catch (_) {}
          }
        } else {
          presetCache = {
            cache: {
              root_apps: ["me.weishu.kernelsu"],
              xposed: ["org.lsposed.manager", "org.frknkrc44.hma_oss"],
              sus_apps: ["com.termux"]
            },
            riskyPackageCache: []
          };
        }

        const compiled = window.FgpHma.compileHmaConfig(hmaJson, presetCache, apps);
        const patch = compiled.configPatch;
        config.mode = patch.mode;
        config.caller_mode = (patch.profiles && patch.profiles.length > 0) || config.scope_pkg.size > 0 || config.scope_uid.size > 0
          ? "scoped"
          : "all";
        config.auto_allow_system = patch.auto_allow_system;
        /* Preserve user flags & manual hide_pkg/hide_uid/allow_pkg/scope_pkg; union HMA exemptions */
        for (const ep of (patch.exempt_pkg || [])) config.exempt_pkg.add(ep);
        config.profiles = patch.profiles;
        config.bindings = patch.bindings;
        config.bind_uid = new Map();

        lastHmaSummary = compiled.summary;
        setDirty(true);
        renderControlsFromConfig();
        await saveAndApply();
        showToast(t("hma_import_ok"));
      } catch (err) {
        showToast(t("hma_import_err") + (err && err.message ? err.message : String(err)));
      }
    }

    $("btnHmaImportLive").addEventListener("click", async () => {
      if (isDemo) {
        config.hma_auto_sync = true;
        hmaWatchState = {
          running: true,
          pid: 1337,
          auto_sync: true,
          state: { ok: true, ts: Math.floor(Date.now() / 1000), trigger: "manual", scopes: 1, slots: 1, hasCache: true, error: "" }
        };
        const demoHma = {
          configVersion: 95,
          ignoredPackagesForPresets: [],
          templates: {},
          scope: {
            "com.example.detector": {
              useWhitelist: false,
              excludeSystemApps: true,
              applyTemplates: [],
              applyPresets: ["root_apps", "xposed", "sus_apps", "detector_apps"],
              extraAppList: [],
              extraOppositeAppList: []
            }
          }
        };
        await importHmaJsonString(JSON.stringify(demoHma));
        return;
      }

      /* Persist any pending manual edits atomically first, then run native fgp_sync (also enables hma_auto_sync=1) */
      if (dirty) {
        const text = serializeConfig(config);
        const tmpConf = `${CONF_FILE}.webui.$$`;
        await ksuExec(`mkdir -p /data/adb/fgetpriority && cat <<'__FGP_CONF_EOF__' > "${tmpConf}"\n${text}__FGP_CONF_EOF__\nchmod 0600 "${tmpConf}" && mv -f "${tmpConf}" "${CONF_FILE}"`);
      }

      const nativeRes = await ksuExec(`sh "${SYNC_SH}" hma-sync --force`);
      if (nativeRes.errno === 0) {
        await refreshAll();
        if (hmaWatchState && hmaWatchState.state) {
          const st = hmaWatchState.state;
          lastHmaSummary = {
            totalScopes: st.scopes || 0,
            profileSlotsUsed: st.slots || (config.profiles ? config.profiles.length : 0),
            hasLiveCache: !!st.hasCache,
            warnings: st.error ? [st.error] : []
          };
          renderHmaPanel();
        }
        showToast(t("hma_import_ok"));
        return;
      }

      /* Fallback to JS compiler if native fgp_sync binary is absent */
      if (nativeRes.errno === 127) {
        config.hma_auto_sync = true;
        const res = await ksuExec(`sh "${SYNC_SH}" read-hma-config`);
        if (res.errno !== 0 || !res.stdout.trim()) {
          showToast(t("hma_import_err") + (res.stderr || "config.json not found"));
          return;
        }
        await importHmaJsonString(res.stdout);
        return;
      }

      showToast(t("hma_import_err") + (nativeRes.stderr || nativeRes.stdout || `code ${nativeRes.errno}`));
    });

    $("btnHmaImportFile").addEventListener("click", () => {
      $("hmaFileInput").value = "";
      $("hmaFileInput").click();
    });

    $("hmaFileInput").addEventListener("change", (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => importHmaJsonString(String(reader.result || ""));
      reader.onerror = () => showToast(t("hma_import_err") + "File read failed");
      reader.readAsText(file);
    });

    $("btnHmaTogglePaste").addEventListener("click", () => {
      $("hmaPasteBox").classList.toggle("hidden");
    });

    $("btnHmaParsePaste").addEventListener("click", () => {
      const txt = ($("hmaPasteInput").value || "").trim();
      if (!txt) {
        showToast(t("hma_import_err") + "Empty JSON");
        return;
      }
      importHmaJsonString(txt);
    });

    $("btnHmaClearProfiles").addEventListener("click", async () => {
      config.profiles = [];
      config.bindings = new Map();
      config.bind_uid = new Map();
      lastHmaSummary = null;
      setDirty(true);
      renderControlsFromConfig();
      await saveAndApply();
      showToast(t("hma_cleared"));
    });

    // Save bar
    $("btnSaveApply").addEventListener("click", saveAndApply);
    $("btnDiscard").addEventListener("click", () => {
      if (savedConfigSnapshot) {
        config = cloneConfig(savedConfigSnapshot);
        setDirty(false);
        renderControlsFromConfig();
      }
    });

    // List type pills
    document.querySelectorAll("#listTypeBar .pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        currentListType = btn.getAttribute("data-list");
        renderedLimit = PAGE_SIZE;
        document.querySelectorAll("#listTypeBar .pill").forEach((b) => b.classList.toggle("active", b === btn));
        updateListHint();
        renderManualUidTags();
        renderAppList();
      });
    });

    // App filter chips
    document.querySelectorAll("#appFilterBar .chip").forEach((btn) => {
      btn.addEventListener("click", () => {
        currentFilter = btn.getAttribute("data-filter");
        renderedLimit = PAGE_SIZE;
        document.querySelectorAll("#appFilterBar .chip").forEach((b) => b.classList.toggle("active", b === btn));
        renderAppList();
      });
    });

    // Search
    $("appSearch").addEventListener("input", () => {
      renderedLimit = PAGE_SIZE;
      renderAppList();
    });

    $("btnLoadMore").addEventListener("click", () => {
      renderedLimit += PAGE_SIZE;
      renderAppList();
    });

    // Preset sensitive apps
    $("btnPresetSensitive").addEventListener("click", async () => {
      let found = [];
      if (isDemo) {
        found = ["me.weishu.kernelsu", "org.lsposed.manager", "com.tsng.hidemyapplist", "com.termux"];
      } else {
        const res = await ksuExec(`sh "${SYNC_SH}" preset-sensitive`);
        found = res.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      }
      if (found.length === 0) {
        showToast(t("toast_preset_none"));
        return;
      }
      for (const p of found) config.hide_pkg.add(p);
      setDirty(true);
      renderAppList();
      renderSimulator();
      showToast(t("toast_preset_ok") + found.length);
    });

    // Clear current list
    $("btnClearList").addEventListener("click", () => {
      getPkgSet(currentListType).clear();
      getUidSet(currentListType).clear();
      setDirty(true);
      renderManualUidTags();
      renderAppList();
      renderSimulator();
    });

    // Manual AppID add
    $("btnAddManualUid").addEventListener("click", () => {
      const val = parseInt($("manualUidInput").value, 10);
      if (!Number.isFinite(val) || val < 10000 || val > 19999) {
        showToast(t("toast_invalid_uid"));
        return;
      }
      getUidSet(currentListType).add(val);
      $("manualUidInput").value = "";
      setDirty(true);
      renderManualUidTags();
      renderSimulator();
    });

    // Simulator
    $("simCaller").addEventListener("input", renderSimulator);
    $("simTarget").addEventListener("input", renderSimulator);
    document.querySelectorAll("[data-sim]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const [c, tg] = btn.getAttribute("data-sim").split(",");
        $("simCaller").value = c;
        $("simTarget").value = tg;
        renderSimulator();
      });
    });

    // Live Kernel Probe
    $("btnProbeUid").addEventListener("click", async () => {
      const uid = parseInt($("probeUidInput").value, 10);
      if (!Number.isFinite(uid) || uid < 0) {
        showToast("Invalid UID");
        return;
      }
      const out = $("probeOutput");
      if (isDemo) {
        out.textContent = JSON.stringify({
          uid,
          getpriority: uid === 1000 ? 20 : -3,
          ioprio_get: uid === 1000 ? 0 : -3,
          kernel_bitmap: { hide: uid === 10300, allow: uid === 10120, scope: false, exempt: false }
        }, null, 2);
        return;
      }

      const appId = uid % 100000;
      const inRange = appId >= 10000 && appId <= 19999;
      const probeRes = await ksuExec(`"${FGPCTL}" probe ${uid}`);
      let info = {};
      try {
        info = JSON.parse(probeRes.stdout.trim());
      } catch (_) {
        info = { raw: probeRes.stdout || probeRes.stderr };
      }

      if (inRange) {
        const [h, a, s, e] = await Promise.all([
          ksuExec(`"${FGPCTL}" hide test ${appId}`),
          ksuExec(`"${FGPCTL}" allow test ${appId}`),
          ksuExec(`"${FGPCTL}" scope test ${appId}`),
          ksuExec(`"${FGPCTL}" exempt test ${appId}`)
        ]);
        info.kernel_bitmap = {
          appid: appId,
          hide: h.stdout.trim() === "1",
          allow: a.stdout.trim() === "1",
          scope: s.stdout.trim() === "1",
          exempt: e.stdout.trim() === "1"
        };
      }
      out.textContent = JSON.stringify(info, null, 2);
    });

    // Config preview & reset
    $("btnViewConfig").addEventListener("click", () => {
      const box = $("configPreview");
      box.classList.toggle("hidden");
      if (!box.classList.contains("hidden")) {
        box.textContent = serializeConfig(config);
      }
    });

    $("btnResetDefault").addEventListener("click", async () => {
      config = defaultConfig();
      setDirty(true);
      renderControlsFromConfig();
      await saveAndApply();
      showToast(t("toast_reset_ok"));
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    applyI18n();
    refreshAll();
  });
})();
