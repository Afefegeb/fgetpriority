## v0.1.1 (versionCode 6)

- Atomic double-buffered shadow state with single-point `TX_COMMIT` publishing (no temporary hide-all window during apply)
- Register-backed (`x2`/`x3`) root control protocol (`fgpctl` proto v3), independent of `kernel/sys.c` UID matching and pure read-only `status`
- Per-caller deduplicated 32-slot UID policy engine with 1-to-1 HMA-OSS preset & `preset_cache_v2.json` integration
- Safe anti-canary defaults (`filter_isolated`, `filter_sandbox`, `hide_cross_user` opt-in)
- Race-free `sync.sh` and light-theme offline KernelSU WebUI
- Added official KernelSU `updateJson` update check support
