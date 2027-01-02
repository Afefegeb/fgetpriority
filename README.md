# fgetpriority

English | [简体中文](README_zh-CN.md)

A lightweight ARM64 Linux kernel module (LKM) and KernelSU module for per-caller UID visibility filtering on `getpriority`, `setpriority`, `ioprio_get`, `ioprio_set`, `/sys/fs/cgroup/uid_<n>`, and `/data` parent metadata & internal package directories, built on top of the shared **[KShunt](https://github.com/Afefegeb/KShunt)** kernel hook hub.

## Key Features

- **Per-Caller UID Policy Engine**:
  - **Blacklist Mode (Default / Recommended)**: hides only explicitly selected applications while keeping all other UIDs untouched.
  - **Whitelist Mode**: hides third-party applications except preinstalled system apps (optional) and explicitly allowed applications.
  - **Hide All Mode**: legacy full `[10000, 19999]` hiding for non-self targets.
  - Supports dynamic unlimited per-caller policy slots (`O(1)` lock-free 2D-compacted bitmap lookup) so every caller can use independent blacklist or whitelist rules with minimal memory overhead.
- **Consistency & Safe Defaults**:
  - **SDK Sandbox Exact Host Attribution (`20000..29999`, enabled by default)**: maps SDK sandbox callers directly to their host app (`host_app = appId - 10000`), inheriting the host's exact profile slot / exemption while always allowing queries to the host itself.
  - **Isolated Process Host Attribution (`90000..99999`, enabled by default, zero-Zygisk on GKI)**: powered by the bundled **[KShunt](https://github.com/Afefegeb/KShunt)** kernel hub—combines a multi-user-safe lock-free host table (`app_zygote` live-parent inheritance + fail-safe pass-through), a passive Zygote `AF_UNIX` socket sniffer (`security_socket_sendmsg` / `sock_sendmsg`, 4-slot stateful `StreamParser`, 4-stage `inflight` safe unload), and a sleepable VMA + `cmdline` catch-up scan—requiring **zero Zygisk** and **no soft reboot** on GKI (legacy `zygisk/` bridge is disabled by default on GKI so it never appears in Zygisk's loaded module list; non-GKI/KPM installs keep it active automatically).
  - **cgroup UID Directory Hiding (`/sys/fs/cgroup/uid_*`, enabled by default on GKI)**: hides `/sys/fs/cgroup/uid_<n>` directories and subpaths via KShunt's shared 6-hook VFS chain (`iterate_dir`, `filename_lookup`, `do_filp_open`, `path_openat`, `user_path_at`, `vfs_getattr`) with superblock-magic fast path (`~1 ns` exit for non-cgroupfs), pure `d_parent` walk, `-EACCES`/`-ENOENT` existence-oracle closure, and dynamic 0↔1 hook lifecycle (zero VFS intrusion when disabled), enforcing the exact same per-caller UID policy while coexisting conflict-free with `FuseVeil`.
  - **`/data` Parent Metadata Alignment & Package Existence Hiding (enabled by default on GKI)**: shares `fgetpriority`'s single KShunt VFS chain slot (`priority=20`, zero `inode->i_op` mutation, zero held `igrab()`/`dget()`, 100% hot-`rmmod` & SuSFS-safe) to align `st_nlink` / `st_size` / `st_blocks` on `/data/app`, `/data/user/<n>` (`/data/data`), and `/data/user_de/<n>` (preserving exact `sharedUserId` per-package counts without cross-user over-counting) and mask native probes (`-EACCES`/`-EPERM`/`..` traversal -> `-ENOENT`) on hidden internal package directories (including `/data/misc/profiles/*`), reusing the exact same HMA-synced policy table and `pkg_map`.
  - Cross-user (`userId !=`) filtering remains opt-in (off by default), and non-app targets stay visible.
  - Double-buffered shadow state with atomic `TX_BEGIN` / `TX_COMMIT` publishing avoids intermediate states during configuration updates.
- **KShunt Shared Hook Architecture & Low-Overhead Hooks**:
  - **Bundled [KShunt](https://github.com/Afefegeb/KShunt) Hub (`kshunt.ko`)**: shipped inside the single module ZIP (no separate hub module to install). `kshunt_boot.sh` automatically selects the highest-version `kshunt.ko` across installed modules with global `flock` serialization and `.boot_guard` anti-bootloop protection; `fgetpriority.ko` binds at runtime via `kallsyms` (zero `CONFIG_MODVERSIONS` linkage, full `__nocfi` kCFI safety).
  - **Raw Branch Patching + Shared 64-Slot Veneer & BTI Return Relay (Primary)**: replaces `bl find_user` inside the four priority syscalls with a single atomic 4-byte branch, automatically routing `> ±128MB` targets through KShunt's shared 32B pure-instruction veneer + BTI-safe return relay inside core `[_stext, _etext)` dead alignment padding with 4-stage safe hot-unloading.
  - **Kprobe Fallback**: automatically falls back to a standalone syscall-scoped `find_user` kprobe (covering both native ARM64 and compat ARM32 syscalls) if `kshunt.ko` is absent or raw patching is unavailable (WebUI displays a clickable warning icon when running in Kprobe mode).
- **HMA-OSS Config Synchronization & Auto-Sync**:
  - Native `fgp_sync` compiler + zero-polling `inotify` watcher automatically keeps kernel profiles synced whenever local [HMA-OSS](https://github.com/frknkrc44/HMA-OSS) rules (`config.json` / `preset_cache_v2.json`) or installed app UIDs (`/data/system/packages.list`) change, while preserving user manual flags and global hidden overlays (toggleable in WebUI).
  - Built-in WebUI also supports offline JSON import/paste and live auto-sync status.
  - Entries manually added to the global **Apps to Hide** list (`hide_pkg` / `hide_uid`) automatically overlay onto all HMA-OSS policy slots.
- **Clean Control Channel & WebUI**:
  - Runtime configuration is applied via a root-only register-backed `fgpctl` utility without creating `/proc`, `/sys`, or `/dev` control nodes.
  - Offline light-theme KernelSU WebUI (`module/webroot/`) with app/UID management, rule simulator, and official KernelSU `updateJson` update checks.

## Kernel Support

| Kernel Type | Architecture | Support Level | Notes |
| --- | --- | --- | --- |
| **GKI (`android12-5.10` ~ `android17-6.18`)** | ARM64 | Official (Prebuilt `.ko` in Releases) | Covers `android12-5.10`, `android13-5.10`, `android13-5.15`, `android14-5.15`, `android14-6.1`, `android15-6.6`, `android16-6.12`, `android17-6.18` |
| **Custom / Self-Built non-GKI** | ARM64 | Supported (DIY) | Build as LKM (`kernel/README.md` / `kernel/build_ddk.sh`) or built-in into your kernel source |
| **non-GKI with KernelPatch (APatch / SukiSU-Ultra)** | ARM64 | Experimental (CI Artifact only) | Standalone `.kpm` driver (not in Releases); see [kpm/README.md](kpm/README.md) |

## Usage

1. Download the module ZIP from [Releases](https://github.com/Afefegeb/fgetpriority/releases) and install in KernelSU / Magisk / APatch (reboot, or hot-install directly on temporary root—GKI pure-kernel `isolatedProcess` attribution activates immediately without Zygisk or soft reboot).
2. Open the module WebUI.
3. If you use **HMA-OSS**, tap **Read Local HMA-OSS** (or import your exported JSON) to automatically generate per-caller kernel profiles; otherwise select applications directly in **Apps & UIDs** and save.
4. For **non-GKI KernelPatch (`.kpm`)** users, refer to [kpm/README.md](kpm/README.md).

> **Note on OS Privacy Space / Built-in App Hiding**:
> Applications hidden solely by the operating system's built-in privacy space or system app-hide feature are not recorded in HMA-OSS's `config.json`. If a running app hidden by the system still appears in UID priority queries after importing HMA-OSS, either add it to your HMA-OSS template and re-import, or simply add that app/UID in the WebUI **Apps & UIDs -> Apps to Hide** list—global hidden entries automatically overlay onto all HMA-OSS policy slots.

## Ecosystem & Companion Projects

- **[KShunt](https://github.com/Afefegeb/KShunt)** — Shared ARM64 GKI 2.0 kernel hook hub (`core/` submodule, bundled automatically inside the release ZIP) providing the unified 64-slot BTI-safe veneer pool, dynamic-scaling 6-hook RCU VFS chain + generic dynamic symbol hook chains, pure-kernel `isolatedProcess` attribution service, and serialized highest-version boot loader.
- **[FuseVeil](https://github.com/Afefegeb/FuseVeil)** — Companion kernel-level VFS/FUSE shared-storage visibility module for Android 12+ GKI (`5.10 – 6.18`), providing per-UID hiding for custom `/sdcard` paths (e.g. `MT2`, nested paths like `Download/private`), external `XXXX-XXXX` volumes, Unicode 12.1 `Default_Ignorable_Code_Point` (`Android/data` & `Android/obb`) spoofing defense, and mutation semantics consistency.
  - Both `fgetpriority` and `FuseVeil` run identically whether installed standalone or side-by-side: they share one `kshunt.ko` instance at runtime with zero VFS hook conflicts, zero double-patching, and independent hot-reload / `rmmod` support alongside **HMA-OSS**.

## Credits

- [backslashxx](https://github.com/backslashxx) - Initial project owner
- [KodateMitsuru](https://github.com/KodateMitsuru) - LKM installation script and other indirect contributions
- [frknkrc44/HMA-OSS](https://github.com/frknkrc44/HMA-OSS) - HMA-OSS preset and configuration reference
