## v0.1.8 (versionCode 13)

### 中文说明
- **YukiZygisk 完整兼容修复（ZN + YukiZygisk 双端实机验证通过）**：
  - 将 `system_server` PLT Hook 改为逐符号独立 `pltHookCommit()`，并仅在未命中 Android 12–16 的 `SendFileDescriptorVector(borrowed_fd)` 时才探测 Android 10–11 遗留符号，避免 YukiZygisk `YukiPLT` 因缺失可选符号而整库回滚 `libandroid_runtime.so`
- **默认开启 `isolatedProcess` 隔离进程防护并移除「实验性」标签**：
  - 内核默认标志（`FGP_DEFAULT_FLAGS`）、`fgp_sync`、`sync.sh` 与 WebUI 默认配置全部统一为 `filter_isolated=1`（未映射隔离进程仍安全直通；首次安装或更新后需重启或软重启以激活 `system_server` 桥接）
- **WebUI Kprobe 回退侧信道提示**：
  - 当内核后端回退至 `kprobe` 模式时，主状态栏标题右侧显示一枚可点击的琥珀色小警示图标，点击弹窗说明 Kprobe BRK 陷入带来的耗时侧信道风险与排查建议；`raw` 模式下完全隐藏，保持主界面简洁
- **内核热路径侧信道细节收紧**：
  - 将 `fgp_filter_uid()` 中的 `cuid.val == 1000U` 判断提到魔数检查最外层，普通 App 即使传入 `0xF690xxxx` 魔数也零额外分支

### English
- **Full YukiZygisk compatibility fix (verified live on both Zygisk-Next and YukiZygisk)**:
  - Commit each `system_server` PLT hook individually and probe legacy Android 10–11 symbols only when `SendFileDescriptorVector(borrowed_fd)` is absent, preventing YukiZygisk's per-image `SymbolNotFound` rollback on `libandroid_runtime.so`
- **Enable `isolatedProcess` filtering by default & remove Experimental label**:
  - Align default `filter_isolated=1` across kernel `FGP_DEFAULT_FLAGS`, `fgp_sync`, `sync.sh`, WebUI, and READMEs (unmapped callers still fail safe to pass-through; fresh installs/updates require a reboot or soft reboot to activate the `system_server` bridge)
- **WebUI clickable Kprobe side-channel warning icon**:
  - Show a compact clickable amber warning icon next to the status title only when the kernel falls back to `kprobe`, opening a bilingual modal explaining the BRK timing side-channel risk and troubleshooting steps (hidden in `raw` mode)
- **Kernel hot-path side-channel tightening**:
  - Hoist `cuid.val == 1000U` outside the `FGP_CTL_MAGIC` bitmask check in `fgp_filter_uid()` so regular apps incur zero extra branch even when probing `0xF690xxxx`

## v0.1.7 (versionCode 12)

### 中文说明
- **`isolatedProcess`（`90000..99999`）全链路端到端打通与重构**：
  - 修复 Android 11–16 下 `LocalSocketImpl` 实际走 `socket_local_client_connect` + `android::base::SendFileDescriptorVector` 且 `WebViewZygoteInit` / `AppZygoteInit` 含大写 `Zygote` 导致的漏捕获问题；改为直接在唯一映射的 `libandroid_runtime.so` 上挂钩，彻底规避 `/system/lib64/libbase.so` 跨 linker namespace 双重映射引发的 `AmbiguousImage` 与安全模式崩溃
  - 移除易受 Zygisk 实现差异影响的长连接 companion socket：`system_server` 直接在进程内读取 `/data/system/packages.list` 并单次无锁 `svc #0` 写入内核（耗时 < 2 µs，支持 WebView / AppZygote / 独立隔离进程，优先解析 AMS 不可伪造的 `--package-name=` 修复 WebView 宿主归属错配）
  - 内核仅对 root 经 `SO_PEERCRED` / `fgpctl iso ss-pid` 登记的精确 `system_server` TGID 窄幅放行隔离映射写入与计数查询，彻底封死其他 `UID 1000` 系统组件伪造，同时保持所有策略/开关/重置命令严格仅限 `UID 0`
  - 严禁在 `pltHookCommit()` 之后调用 `DLCLOSE_MODULE_LIBRARY`，并补充 `connect` 钩子快速短路、私有映射去重校验与 `packages.list` 临时缓冲原子重载（防截断空读）
- **SDK Sandbox 目标隐藏 & 内核并发安全加固**：
  - 同步隐藏被隐藏应用的 SDK Sandbox 目标 UID（`20000..29999`），同时保留宿主与自身沙盒互查豁免及 WebUI 模拟器一致行为
  - 非扩容复用影子缓冲区新增 `call_rcu()` + `rcu_safe` + `rcu_barrier()` 宽限期保护与热路径无分支越界夹紧，防止连续更新改变 `(num_slots, stride_words)` 比例触发内核越界 Panic
  - 补充 `libjavacore.so` `connect` 挂钩覆盖 FD 复用路径，并修复 Issue #1 审核中的若干边界项（CFI 跳板解包、ThinLTO 扫描阈值、watcher 事件收敛、安装/脚本细节等）

### English
- **End-to-end `isolatedProcess` (`90000..99999`) bridge overhaul (verified live on Android 15)**:
  - Hook `socket_local_client_connect` and `android::base::SendFileDescriptorVector` (both `borrowed_fd` and `int` ABIs) directly in uniquely mapped `libandroid_runtime.so` with case-insensitive Zygote/USAP socket matching, eliminating `/system/lib64/libbase.so` multi-namespace `AmbiguousImage` errors and Safe Mode crashes on Zygisk-Next / YukiZygisk
  - Replace fragile persistent companion sockets with direct in-process `packages.list` resolution + lock-free `svc #0` push from `system_server` (< 2 µs latency), prioritizing authoritative AMS `--package-name=` for accurate WebView / AppZygote host attribution
  - Lock kernel `UID 1000` iso-map delegation strictly to the root-registered `system_server` TGID (`SO_PEERCRED` in 1-shot companion handshake + `fgpctl iso ss-pid` on reload/apply), blocking spoofing from other `UID 1000` OEM system apps
  - Never call `DLCLOSE_MODULE_LIBRARY` after `pltHookCommit()`, guard `find_lib_dev_ino()` against non-private `lsplt` mappings, short-circuit `connect` hooks when inactive, and reload `packages.list` via a temporary buffer to survive mid-truncate reads
- **SDK Sandbox target hiding & kernel RCU concurrency hardening**:
  - Hide SDK Sandbox target UIDs (`20000..29999`) of hidden host apps (with host↔own-sandbox self-exemption and WebUI simulator parity)
  - Guard non-resize shadow buffer reuse with `call_rcu()` / `rcu_safe` / `rcu_barrier()` plus branchless hot-path bounds clamping to prevent OOB panics on `(num_slots, stride_words)` shape changes
  - Hook `libjavacore.so` `connect` for FD reuse and integrate audited edge-case fixes from Issue #1 (CFI unwrap, ThinLTO scan threshold, watcher `IN_CLOSE_WRITE` noise reduction, and script hardening)

## v0.1.6 (versionCode 11)

- **Unlimited dynamic per-caller policy slots (replaces fixed 32-slot limit)**:
  - Compact 2D kernel bitmap (`target_map[10000]` + dynamic `words[slot * stride_words + (c_t >> 6)]`) with `u16 caller_eff[]`/`caller_profile[]` supporting up to 10,000 independent profiles while cutting typical memory usage nearly in half (~126 KB vs 215 KB for 13 HMA slots)
  - Sleepable `workqueue` async `kvzalloc` resizing + `synchronize_rcu()` safe reclamation, `schedule_work()` failure guard, stepped backoff in `fgpctl` `begin_tx()` (proto v4 + `FGP_STAT_PROFILE_COUNT`), and `O(N)` linear profile export in `sync.sh`
- **Native HMA-OSS auto-sync (`bin/fgp_sync`)**:
  - Standalone ARM64 C++17 HMA-OSS compiler & zero-polling `inotify` watcher (no Zygisk dependency; works on both cold boot and temporary-root hot-installs) with 1:1 parity against `hma_presets.js`
  - Watches local HMA-OSS `config.json` / `preset_cache_v2.json` and `/data/system/packages.list` (catching app install/uninstall/reinstall UID changes) with 2-second debounce, FNV-1a semantic dedup, `flock` single-instance lock, and clean watcher shutdown on uninstall
  - Preserves user manual switches and global `hide_pkg`/`hide_uid` overlays with lock-guarded re-read and atomic WebUI config writes
  - WebUI toggle + live auto-sync status row (automatically enabled on fresh install when local HMA-OSS is present or after tapping "Read Local HMA-OSS")

## v0.1.5 (versionCode 10)

- **SDK Sandbox (`20000..29999`) exact host attribution (enabled by default)**: maps sandbox callers directly to their host app (`host_app = appId - 10000`), inheriting the exact HMA profile slot / exemption and always allowing host self-queries
- **Experimental `isolatedProcess` (`90000..99999`) host attribution (opt-in · default off)**:
  - Multi-user-safe lock-free kernel host table (`fgp_iso_host[]` + 128-slot non-zero user table) with live `app_zygote` parent inheritance and fail-safe pass-through for unmapped callers
  - Minimal `system_server`-only Zygisk bridge (`zygisk/arm64-v8a.so`, zero `PT_TLS`, immediate `DLCLOSE` in regular apps, works even under strict Zygisk `Enforce DenyList`) parsing `--package-name=` / `--app-data-dir=` with partial-write rollback, errno preservation, lock-free fast path, and automatic replay on `.ko` hot-reload
  - Early `post-fs-data.sh` loading with one-shot version handoff marker so temporary-root hot-installs still reload the new `.ko` cleanly
- **Kernel & compatibility hardening**:
  - O(1) `iso_mapped` counter, recompute `profile_active_mask` on `TX_COMMIT`, syscall-context `spin_lock` without disabling local IRQs
  - Probe all external `b`/`bl` targets inside ThinLTO + PAC/SCS syscall wrappers, keep `kprobe` fallback working when `aarch64_insn_*` is absent, and add `force_kprobe=1` module param escape hatch
- **WebUI & HMA-OSS fixes**:
  - Context-aware HMA badges (`HMA 隐藏` / `HMA 放行` / `HMA 受控`) so controlled callers no longer appear as hidden targets in "Apps to Hide"
  - Preserve `filter_isolated` and keep `filter_sandbox=true` on HMA import; display `iso_mapped` in kernel status bar; merge `/data/system/packages.list` in `sync.sh` for multi-user / Private Space app visibility
- **CI**: switch to explicit release triggers (`v*` tags or `workflow_dispatch` `publish_release`) with automatic per-release commit changelog generation

## v0.1.4 (versionCode 9)

- Automatically overlay global hidden apps/UIDs (`hide_pkg` / `hide_uid`) onto all HMA-OSS per-caller policy slots (slots 1..32), making it easy to supplement apps hidden by OS privacy space / built-in app hiding
- Fix `hma_presets.js` semantic intersection for whitelist-mode scopes so a whitelist scope no longer zeroes out the global isolated hide set
- Kernel hot-path hardening: 64-byte cache-line alignment for `fgp_profile` interleaved `{hidden, allow}` words and arithmetic branchless UID checks
- Update `README.md` and add `README_zh-CN.md` with OS privacy space usage notes

## v0.1.3 (versionCode 8)

- Simplify WebUI UX: concise HMA-OSS import card (no verbose preset ID list), blacklist mode as clear default, context-aware list tabs that hide irrelevant allowlist/scope controls, and inline `HMA #slot` badges in the app list
- Add `.gitattributes` to exclude WebUI assets from GitHub Linguist language statistics

## v0.1.2 (versionCode 7)

- Fix raw branch patching on `CONFIG_CFI_CLANG=y` + `CONFIG_ARM64_BTI_KERNEL=y` kernels (unwrap `.cfi_jt` jump-table stubs and patch `gp_orig_find_user` trampoline directly with ±128MB direct `b` or long-range `x16` fallback), avoiding unnecessary fallback to `kprobe`
- Improve raw callsite discovery for non-inlined/LTO-outlined priority syscalls (`__arm64_sys_*` / `__do_sys_*` / `__se_sys_*` + thin tail-call wrappers) and verify `aarch64_insn_patch_text` return status
- Harden `getpriority_should_swap()` against boundary/bitmap timing side-channels: precomputed 1-byte `caller_eff[]` table rebuilt on `TX_COMMIT`, interleaved `{hidden, allow}` single-cache-line bitmap words, and branchless clamped lookups across all target UIDs

## v0.1.1 (versionCode 6)

- Atomic double-buffered shadow state with single-point `TX_COMMIT` publishing (no temporary hide-all window during apply)
- Register-backed (`x2`/`x3`) root control protocol (`fgpctl` proto v3), independent of `kernel/sys.c` UID matching and pure read-only `status`
- Per-caller deduplicated 32-slot UID policy engine with 1-to-1 HMA-OSS preset & `preset_cache_v2.json` integration
- Safe anti-canary defaults (`filter_isolated`, `filter_sandbox`, `hide_cross_user` opt-in)
- Race-free `sync.sh` and light-theme offline KernelSU WebUI
- Added official KernelSU `updateJson` update check support
