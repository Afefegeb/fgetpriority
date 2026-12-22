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
