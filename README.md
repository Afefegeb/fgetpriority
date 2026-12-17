## fgetpriority

A small ARM64 LKM + KernelSU module for hiding `getpriority` / `setpriority` / `ioprio_get` / `ioprio_set` UID probes without exposing detectable UID anomalies.

## Key Improvements

- **Anti-detection UID Policy Engine**:
  - **Smart System Allowlist (default)**: automatically keeps preinstalled system apps (`SystemUI`, `Launcher`, `GMS`, `WebView`, etc.) visible so full `10000..19999` scans never return 0 running apps and system-app canaries pass, while third-party apps remain hidden.
  - **Targeted Blacklist Mode**: hides only selected sensitive apps for maximum stealth (passes all canaries including isolated-to-host probes).
  - **Strict All Mode**: legacy full `[10000, 19999]` hiding.
- **Safe Anti-Canary Defaults & Optional Isolation**:
  - Isolated (`90000..99999`), SDK sandbox (`20000..29999`), and cross-user (`userId !=`) filtering are opt-in (off by default) to avoid isolated-to-host and cross-user self-twin canary detections, while preserving them as visible targets.
  - Double-buffered shadow state with atomic `TX_BEGIN` / `TX_COMMIT` publishing eliminates temporary hide-all or torn-bitmap windows during `apply`.
- **Timing-neutral & Scoped Hooks**:
  - Raw branch patch swaps `uid` to `INVALID_UID` before `find_user()` (eliminates `find_user + free_uid` timing differences and adds full rollback on partial patch failure).
  - Kprobe fallback is scoped strictly to priority syscalls (native ARM64 and compat ARM32).
- **HMA-OSS Joint Anti-Leak Integration**:
  - Supports up to 32 deduplicated per-caller kernel profiles (`O(1)` lock-free) so `getpriority`/`setpriority`/`ioprio_*` match [HMA-OSS](https://github.com/frknkrc44/HMA-OSS) per-app blacklist/whitelist rules 1-to-1 with zero PackageManager vs `getpriority` mismatch.
  - Built-in HMA-OSS config importer in WebUI supporting one-tap local import (`/data/misc/hide_my_applist_*/config.json`), exported JSON upload/paste, and full resolution of all 7 HMA-OSS presets (`root_apps`, `xposed`, `sus_apps`, `detector_apps`, `shizuku_dhizuku`, `accessibility_apps`, `custom_rom`) merged with live `preset_cache_v2.json`.
- **Stealth In-Band Control & Light-Theme WebUI**:
  - Live runtime configuration via root-only `getpriority` magic protocol (`fgpctl`) with zero `/proc`, `/sys`, or `/dev` nodes.
  - Built-in KernelSU WebUI (`module/webroot/`) with a clean light theme, searchable app/UID manager, and live rule simulator.

## How to use?

Install the KernelSU module ZIP and reboot (or hot-install). It works out of the box with Smart System Allowlist mode, and can be customized anytime from the KernelSU WebUI.

## Credits

- [backslashxx](https://github.com/backslashxx) - Initial project owner
- [KodateMitsuru](https://github.com/KodateMitsuru) - LKM installation script and other indirect contributions
- [Afefegeb](https://github.com/Afefegeb) - Per-caller UID policy engine, HMA-OSS preset integration, atomic control protocol & light WebUI
