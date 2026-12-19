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
