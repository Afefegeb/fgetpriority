## v0.3.1 (versionCode 17)

### 中文说明
> **升级提示**：本次将内置共享内核底座升级至 **[KShunt](https://github.com/Afefegeb/KShunt) `v2.0.0`**（`ABI v4 / build 200`）。由于软重启不会替换内存中的内核模块，更新后请执行**完整重启（硬重启）**以激活全部修复。

- **修复 ThinLTO 内核下 `/data` 父目录 `st_nlink`/`st_size`/`st_blocks` 对齐被内联绕过的问题**：
  - 升级内置底座至 **`KShunt v2.0.0`**，在 `KSH_VFS_GETATTR` 内自动探测并启用 `vfs_statx + security_inode_getattr` 兜底（覆盖 Clang ThinLTO 将 `vfs_getattr` 内联进 `vfs_statx` 的 GKI 内核，如 `android13-5.15`），让 `stat("/data/app")`、`/data/user/<n>`、`/data/user_de/<n>`（以及搭配 `FuseVeil` 时的 `/storage/emulated/0`）元数据缩减真正生效。
- **修复 ThinLTO 内核下 `open()` 打开隐藏包内文件仍漏出 `-EACCES` 的问题**：
  - 接入 `KShunt v2.0.0` 通用动态符号链 `ksh_api_chain_register()`（`priority = 20`），与 `FuseVeil`（`priority = 10`）零冲突共享 `do_sys_openat2` / `do_sys_open`，即使 `do_filp_open` 被内联进 `do_sys_openat2`，仍将隐藏 `cgroup` / `/data` 包路径的 `-EACCES`/`-EPERM` 等存在性错误统一洗为 `-ENOENT`。
- **底层隐蔽性与稳定性加固**：
  - 错误路径读取用户态路径全部切换为 `ksh_strncpy_from_user_nofault()`，绝不触发懒分配匿名探针页缺页（保住 `mincore() == 0`）；
  - 依托 `KShunt v2.0.0` 64 槽 Veneer 池、动态扩容链与 Split Pre/Post `inflight` 延迟回收机制，彻底消除高通 `port-bridge` / FIFO 等阻塞型 `open()` 导致的热卸载卡死风险。
- **修复 WebUI `/data` 开关描述文字在窄屏下超出卡片边框的问题**。

### English
> **Upgrade Note**: This release upgrades the bundled shared kernel hub to **[KShunt](https://github.com/Afefegeb/KShunt) `v2.0.0`** (`ABI v4 / build 200`). Because a soft reboot does not unload kernel modules in RAM, please perform a **full reboot (hard reboot)** after updating.

- **Fix ThinLTO bypass on `/data` parent directory `st_nlink`/`st_size`/`st_blocks` alignment**:
  - Upgrades bundled hub to **`KShunt v2.0.0`**, whose `KSH_VFS_GETATTR` automatically falls back to `vfs_statx + security_inode_getattr` when Clang ThinLTO inlines `vfs_getattr` into `vfs_statx` (e.g. `android13-5.15`), restoring metadata alignment on `/data/app`, `/data/user/<n>`, `/data/user_de/<n>` (and `FuseVeil`'s `/storage/emulated/0`).
- **Fix `-EACCES` leak on `open()` of hidden package subpaths on ThinLTO kernels**:
  - Registers a post-only error-oracle handler on `do_sys_openat2` / `do_sys_open` via `KShunt v2.0.0`'s generic `ksh_api_chain_register()` (`priority = 20`, coexisting conflict-free with `FuseVeil` at `priority = 10`), masking `-EACCES`/`-EPERM` errors to `-ENOENT` even when `do_filp_open` is inlined.
- **Stealth & stability hardening**:
  - Switches all error-path user-pointer reads to `ksh_strncpy_from_user_nofault()` so lazy-allocated detector probe pages are never faulted into RAM (`mincore() == 0`);
  - Gains `KShunt v2.0.0`'s 64-slot veneer pool, dynamically scaled chains, and split pre/post `inflight` deferred reclaim to prevent hot-`rmmod` hangs on long-blocking `open()` calls.
- **Fix WebUI `/data` toggle description text overflowing card bounds on narrow screens**.

## v0.3.0 (versionCode 16)

### 中文说明
> **升级提示**：本次更新引入并升级了共享内核底座（`KShunt v1.3.0`）。由于**软重启不会卸载已加载到内存中的内核模块**，更新后请执行**完整重启（硬重启）**以激活全部新特性（临时 Root 用户若此前加载过旧版底座，也可先依次 `rmmod fgetpriority fuseveil kshunt` 再重新加载）。

- **新增 `/sys/fs/cgroup/uid_<n>` 目录隐藏（GKI 默认开启）**：
  - 直接复用现有按调用者 UID 策略表（含 HMA-OSS 独立槽位、隔离进程与 SDK 沙盒宿主归属），覆盖 `ls` / `stat` / `access` / `open` / `openat`；
  - 封堵 `-EACCES`/`-EPERM`/`-ENOTDIR`/`-EISDIR`/`-EEXIST`/`-ELOOP` vs `-ENOENT` 存在性侧信道与 `/sys/fs/cgroup/uid_<n>/..` 穿越探测，非 cgroupfs 约 `1 ns` 放行。
- **新增无侵入 `/data` 父目录元数据对齐与内部包目录 Native 隐藏（GKI 默认开启）**：
  - **父目录元数据对齐（`st_nlink` / `st_size` / `st_blocks`）**：精确覆盖 `/data/app`（全机共享、多用户/工作资料下不误触发跨用户扣减）、`/data/user/<n>`（`/data/data`）与 `/data/user_de/<n>`；内置 `fgpctl` 扫描 `/data/app` 与 `fgp_sync` 实时监听，按包名精确计数（`sharedUserId` 双包不漏扣）并按文件系统块大小与 512B 扇区无下溢等比缩放；
  - **内部包目录 Native 存在性隐藏**：覆盖 `/data/app`、`/data/data/<pkg>`、`/data/user/<n>/<pkg>`、`/data/user_de/<n>/<pkg>` 与 `/data/misc/profiles/{cur/<n>,ref}`，将隐藏包目录访问与 `-EACCES`/`-EPERM`/`..` 穿越探测统一洗为 `-ENOENT`（`profiles/*` 不做易失真的 `st_nlink` 扣减）；
  - **零侵入安全保证**：绝不修改任何内核 `inode->i_op` / `sb->s_op`、不长期持有 `igrab()`/`dget()`，100% 保持热 `rmmod` 且与 SuSFS 零冲突。
- **WebUI / CLI 独立开关与动态 `0↔1` VFS 生命周期**：
  - WebUI 新增独立的「隐藏 cgroup UID 目录」与「隐藏 `/data` 包目录与父目录元数据对齐」开关（保留模块参数 `enable_cgroup` / `enable_data`），关闭时自动摘除内核 VFS 链实现零 VFS 开销，重新开启免重载即时生效；
  - `fgpctl status` 与 WebUI 状态栏新增 `cgroup` / `/data` 激活状态与实时拦截计数显示。
- **底层换座：接入共享内核钩子底座 [KShunt](https://github.com/Afefegeb/KShunt) `v1.3.0`（单包内置、零额外安装）**：
  - 将 `fgetpriority` 历代沉淀的 ARM64 原子分支热补丁、32 槽 BTI 安全 Veneer 池（`> ±128MB` 突破）、6 钩子共享 VFS 链与纯内核 `isolatedProcess` 归属抽离为独立开源底座 **[KShunt](https://github.com/Afefegeb/KShunt)**（已通过 8 路 GKI 5.10–6.18 真实内核 QEMU 验证，全链路 `noinline __nocfi` 加固 Linux 6.1+ kCFI）；
  - **单包内置免折腾**：`kshunt.ko` 已随本模块打包，无需额外刷入第三方底座；多模块并存时开机通过 `flock` 串行加载并自动优选最高版本 `kshunt.ko`（含 `.boot_guard` 防循环重启熔断），支持与姊妹项目 **[FuseVeil](https://github.com/Afefegeb/FuseVeil)**（`/sdcard` 与外置卷存储隐身）共享单份底座、零 VFS 钩子冲突、任意顺序 0 ms 热重载，并可与 **HMA-OSS** 无缝组合使用。

### English
> **Upgrade Note**: This release upgrades the kernel hook foundation to **[KShunt](https://github.com/Afefegeb/KShunt) `v1.3.0`**. Because a **soft reboot does not unload kernel modules already in RAM**, please perform a **full reboot (hard reboot)** after updating to activate all new features (temporary-root users upgrading over an older in-RAM hub may alternatively `rmmod fgetpriority fuseveil kshunt` before reloading).

- **New: `/sys/fs/cgroup/uid_<n>` Directory Hiding (Enabled by Default on GKI)**:
  - Reuses the active per-caller UID policy (HMA-OSS slots, isolated & SDK sandbox host attribution) across `ls`, `stat`, `access`, `open`, and `openat` with a ~1 ns superblock-magic fast path;
  - Closes `-EACCES`/`-EPERM`/`-ENOTDIR`/`-EISDIR`/`-EEXIST`/`-ELOOP` vs `-ENOENT` existence oracles as well as `/sys/fs/cgroup/uid_<n>/..` traversal and relative-path probes.
- **New: Non-Invasive `/data` Parent Metadata Alignment & Internal Package Hiding (Enabled by Default on GKI)**:
  - **Parent directory metadata alignment (`st_nlink` / `st_size` / `st_blocks`)**: Covers `/data/app` (user-shared, multi-user/work-profile safe), `/data/user/<n>` (`/data/data`), and `/data/user_de/<n>` with freestanding `fgpctl` `/data/app` scanning, live `/data/app` `inotify` refresh in `fgp_sync`, exact per-package counting (`sharedUserId` dual-package accurate), and underflow-safe block/512B-sector proportional scaling;
  - **Internal package existence hiding**: Masks native probes (`-EACCES`/`-EPERM`/`..` traversal -> `-ENOENT`) across `/data/app`, `/data/data/<pkg>`, `/data/user/<n>/<pkg>`, `/data/user_de/<n>/<pkg>`, and `/data/misc/profiles/{cur/<n>,ref}` (without over-decrementing `st_nlink` on `profiles/*`);
  - **Zero-intrusion guarantee**: Never mutates `inode->i_op` / `sb->s_op`, never holds `igrab()`/`dget()`, remains 100% hot-`rmmod` and SuSFS-safe.
- **WebUI / CLI Toggles & Dynamic `0↔1` VFS Lifecycle**:
  - Adds independent `hide_cgroup` and `hide_data` toggles in WebUI (plus `enable_cgroup` / `enable_data` load-time params) with live 0↔1 VFS attach/detach (zero VFS overhead when disabled, no module reload required), plus live `cgroup` & `/data` active/hit counters in `fgpctl status` and the WebUI status bar.
- **Foundation Upgrade: Powered by Shared Kernel Hook Hub [KShunt](https://github.com/Afefegeb/KShunt) `v1.3.0` (Bundled Single-ZIP, Zero Extra Installs)**:
  - Extracts `fgetpriority`'s ARM64 atomic branch patching, 32-slot BTI-safe veneer pool (`> ±128MB` support), 6-hook shared VFS chain, and pure-kernel `isolatedProcess` attribution into the open-source **[KShunt](https://github.com/Afefegeb/KShunt)** hub (verified across 8 GKI `5.10–6.18` QEMU kernels with `noinline __nocfi` hardening for Linux 6.1+ kCFI);
  - **Bundled with zero extra setup**: `kshunt.ko` ships inside the release ZIP (`kshunt_boot.sh` serializes loading via `flock`, auto-selects the highest version across installed modules, and guards against bootloops with `.boot_guard`). Runs conflict-free with our companion module **[FuseVeil](https://github.com/Afefegeb/FuseVeil)** (`/sdcard` & external storage hiding) sharing a single `kshunt.ko` instance with independent 0 ms hot-reloads alongside **HMA-OSS**.

## v0.2.0 (versionCode 15)

### 中文说明
- **GKI 纯内核 `isolatedProcess`（`90000..99999`）零 Zygisk 归属引擎，默认关闭并隐藏 Zygisk 桥**：
  - **纯内核 Zygote `AF_UNIX` 被动嗅探**：在 `[_stext, _etext)` 上采用单条 4 字节原子 `B/BL` 补丁 + 多槽位 Tier-2 `raw-veneer` 池（与 `FuseVeil` 共存避让），首选跨编译单元、不受 ThinLTO 内联影响且不在写缓冲阻塞的 `security_socket_sendmsg()`（0 callsites 时自动回退 `sock_sendmsg()`），零用户态注入、热加载免软重启
  - **4 槽有状态内核 `StreamParser` & 极速门控**：按 `struct sock *` 维护 4 槽拼接流，支持 `8192B` 单次非破坏性 `iov_iter` 浅拷贝、多包/行中任意拆包及独立 `<argc>\n` 短头拆包；入口严格门控 `fgp_ss_tgid`（~1ns 直返）、`!in_task() || in_atomic()` 防中断/原子上下文、`sk_peer_lock` 锁外拷贝及 24B 栈前缀零分配快筛；支持 5–8 位多用户/双开隔离 UID（如 `1099012`、`99999005`），按 `--package-name=` > `--app-data-dir=` > `--nice-name=` 归属，并自动过滤通用 WebView Provider 防止误标（同时保留 Chrome 浏览器自身渲染进程归属）
  - **跨 5.10–6.18 KMI 存量进程异步补扫**：在 `workqueue` 睡眠上下文中通过动态解析的 `find_vma()` + `d_parent`（覆盖 Android 10–16 `/data/app`、预装 `/(priv-)?app/<pkg>` 及 `/data/user*`）叠加 `get_cmdline()` 兜底（覆盖非包名目录的预装系统应用），在登记 `ss-pid` 与提交包映射表时自动补全已存活隔离进程
  - **4 阶段 per-CPU `inflight` 安全热卸载 + ARMv8.5 BTI-c 目标校验**：热 `rmmod` 严格按 `rollback → synchronize_rcu_tasks → wait inflight==0 → synchronize_rcu_tasks → unpatch` 排空睡眠钩子，并在 `CONFIG_ARM64_BTI_KERNEL=y` 上发射长距 `BR x16` 前校验目标首指令为合法 `bti c`/`bti jc`/`paciasp`/`pacibsp` 着陆点
  - **包映射表与 `system_server` PID 自动自愈**：内核新增只读 `FGP_STAT_PKG_COUNT`（`fgpctl status` 输出 `pkg_map`，新增 `fgpctl iso pkg-count` / `sync-pkgs`）；`fgp_sync` 接入 15 秒极低开销心跳（ARM64 内联 `svc #0` 零 `fork()` 巡检），自动自愈 `system_server` 软重启换 PID 与手动热重载 `.ko` 后的空表状态
  - **GKI 默认彻底停用 Zygisk 桥**：安装脚本 `customize.sh` 在匹配到 GKI `.ko` 时默认将 `zygisk/` 移至 `zygisk.disabled/`，不再被 Zygisk 加载、也不会出现在 Zygisk 已加载模块列表中（如需在 Kprobe 回退等特殊场景启用旧桥，创建 `/data/adb/fgetpriority/enable_zygisk` 后重刷即可；非 GKI/KPM 安装保持自动启用 Zygisk 桥兜底）
- **姊妹项目推荐 — [FuseVeil](https://github.com/Afefegeb/FuseVeil)**：
  - 如果你还需要**隐藏外部存储（`/sdcard/Android/data`、`obb`、`media` 及自定义目录如 `MT2` 等）路径、对抗零宽字符/路径遍历探测**，欢迎搭配我们的全新独立内核级姊妹项目 **[FuseVeil](https://github.com/Afefegeb/FuseVeil)**（同源内核分支热补丁与跳板架构，可与 `fgetpriority` 无缝共存，专注于文件系统/存储层路径隐藏，互补 `fgetpriority` 的 UID 优先级隐藏）。

### English
- **Pure-kernel zero-Zygisk `isolatedProcess` (`90000..99999`) attribution on GKI (Zygisk bridge disabled & unlisted by default)**:
  - **Pure-kernel passive Zygote `AF_UNIX` sniffer**: uses single 4-byte atomic `B/BL` patching + multi-slot Tier-2 `raw-veneer` pool (coexists cleanly with `FuseVeil`) targeting cross-TU `security_socket_sendmsg()` (immune to ThinLTO inlining & non-blocking on full socket buffers, with `sock_sendmsg()` fallback)—zero userspace injection and no soft reboot required
  - **Stateful 4-slot kernel `StreamParser` & strict fast gates**: tracks active Zygote `struct sock *` streams up to `8192B`/write via non-destructive `iov_iter` shallow copies, handling arbitrary multi-write, mid-line, and standalone `<argc>\n` header splits; gated by `fgp_ss_tgid` (~1ns fast return), `!in_task() || in_atomic()`, `sk_peer_lock` snapshot before sleepable copies, and zero-alloc 24B prefix filtering; supports 5–8 digit multi-user/dual-app isolated UIDs (`--package-name=` > `--app-data-dir=` > `--nice-name=`) and skips generic WebView provider packages while preserving Chrome browser's own renderers
  - **KMI-universal (5.10–6.18) sleepable catch-up scan**: async `workqueue` scans already-running isolated processes via `kallsyms`-resolved `find_vma()` + `d_parent` walk (`/data/app`, preinstalled `/(priv-)?app/<pkg>`, `/data/user*`) with `get_cmdline()` fallback for preinstalled system apps, triggered automatically on `ss-pid` registration and `pkg_map` commits
  - **4-stage per-CPU `inflight` safe hot-unload & ARMv8.5 BTI-c landing-pad validation**: drains sleepable socket-sniffer hooks cleanly on hot `rmmod`, and verifies `bti c` / `bti jc` / `paciasp` / `pacibsp` landing pads before emitting long-range `BR x16` on `CONFIG_ARM64_BTI_KERNEL=y`
  - **Self-healing `pkg_map` & `system_server` PID watchdog**: adds `FGP_STAT_PKG_COUNT` (`fgpctl status` `pkg_map` field, `fgpctl iso pkg-count` / `sync-pkgs`) and a 15-second zero-fork ARM64 `svc #0` heartbeat in `fgp_sync` that self-heals both `system_server` soft-restarts and manual `.ko` reloads
  - **Zygisk bridge disabled by default on GKI**: `customize.sh` moves `zygisk/` to `zygisk.disabled/` on GKI installs so Zygisk never loads or lists `fgetpriority` (opt in via `/data/adb/fgetpriority/enable_zygisk` if ever needed for Kprobe fallback; non-GKI/KPM installs keep the Zygisk bridge active automatically)
- **Companion Project — [FuseVeil](https://github.com/Afefegeb/FuseVeil)**:
  - Need **kernel-level shared-storage path hiding** (such as `/sdcard/Android/data`, `obb`, `media`, or custom directories like `MT2`, with anti-zero-width-character and traversal-probe defense)? Check out our new standalone companion project **[FuseVeil](https://github.com/Afefegeb/FuseVeil)**—built on the same raw branch-patching & veneer architecture, coexisting cleanly with `fgetpriority` to cover the storage/filesystem layer alongside `fgetpriority`'s UID priority hiding.

## v0.1.9 (versionCode 14)

### 中文说明
- **突破 ARM64 `±128 MB` 直跳限制：`.ko` 瘦身 + Tier-2 核心 `.text` 链接对齐跳板 (`raw-veneer`)**：
  - 将 `fgp_states[2]`、`fgp_iso_host`、`fgp_seen_slots` 改为 `kvzalloc()` 动态分配，大幅压缩 `.ko` 静态加载体积（~40 KB），优先留在 `module_direct_base` ±128 MB 窗口内走 Tier-1 直接 `BL`
  - 当因其他内核模块过多导致 `.ko` 掉出 ±128 MB 时，自动切入 **Tier-2 (`raw-veneer`)**：在 `[_stext, _etext)` 经多层符号与禁区校验的死区对齐填充（支持 64 KB / 2 MB `SEGMENT_ALIGN`，优先纯 `0x00000000` `UDF #0`，严格排除 pKVM hyp / idmap / hibernate_exit / KPTI tramp 及缺失尾符号的保守区段）写入 24 字节纯指令跳板（`bti c; movz/movk×3 x16; br x16`，BTI + XOM 双兼容、零新增未导出分配符号、零 `/proc/vmallocinfo` 孤儿 RX 页），全部 4 个优先级系统调用点仍保持**单条 4 字节原子 `BL`**（零 `PREEMPT=y` 抢占窗口、零 ftrace 冲突、零 `find_user` 全局污染，实机压测隐藏目标与不存在 UID 耗时几乎一致 `193 ns` vs `191 ns`，彻底避免回退 Kprobe 带来的 10–15 倍延迟侧信道）
  - 热卸载接入 `synchronize_rcu_tasks()`（缺失时降级 `synchronize_rcu()` + `msleep(20)`），同时加固 Tier-1 与 Tier-2 热重载/卸载安全性并 100% 归零复原跳板
  - 新增向后兼容的 `FGP_BACKEND_RAW_VENEER` 状态识别：`fgpctl status` 返回 `"backend":"raw-veneer"`，WebUI 独立显示「Raw 跳板热补丁」（无 Kprobe 侧信道警告），支持模块参数 `force_veneer=1` 强制验证
- **实验性非 GKI KernelPatch (`.kpm`) 后端支持**：
  - 新增独立 `kpm/` 驱动与独立 CI 构建（Actions 产物提供，不混入 GKI Release，详见 `kpm/README.md`），兼容 Linux 4.9 ~ 6.18 + APatch/FolkPatch，完善用户态 `fgpctl`、`service.sh`、`customize.sh` 与 WebUI 对接（4.9 实机验证通过）

### English
- **Overcome ARM64 `±128 MB` branch limit: `.ko` footprint shrink + Tier-2 core `.text` alignment veneer (`raw-veneer`)**:
  - Dynamically allocate `fgp_states[2]`, `fgp_iso_host`, and `fgp_seen_slots` via `kvzalloc()`, shrinking `.ko` static footprint (~40 KB) so more devices stay inside `module_direct_base` for Tier-1 direct `BL`
  - When excessive vendor LKMs push `fgetpriority.ko` beyond `±128 MB`, automatically activate **Tier-2 (`raw-veneer`)**: write a 24-byte pure-instruction veneer (`bti c; movz/movk×3 x16; br x16` — BTI + XOM compatible, zero extra unexported allocator symbols, zero `/proc/vmallocinfo` orphan RX pages) into verified dead linker alignment padding inside `[_stext, _etext)` (supports 64 KB / 2 MB `SEGMENT_ALIGN`, strictly prefers `0x00000000` `UDF #0`, excludes pKVM hyp / idmap / hibernate_exit / KPTI tramp with conservative fallback when end symbols are absent), while keeping every syscall hook a **single atomic 4-byte `BL`** (zero `PREEMPT=y` preemption window, zero ftrace conflict, zero global `find_user` overhead; live benchmarked at `193 ns` hidden vs `191 ns` absent — eliminating Kprobe's 10–15x BRK timing side-channel)
  - Use `synchronize_rcu_tasks()` (with `synchronize_rcu()` + `msleep(20)` fallback) on unload to harden both Tier-1 and Tier-2 hot `rmmod` and cleanly zero-restore the veneer
  - Add backward-compatible `FGP_BACKEND_RAW_VENEER` status reporting (`"backend":"raw-veneer"` in `fgpctl status`, "Raw Veneer Patch" badge in WebUI without Kprobe warning) and `force_veneer=1` module parameter for live testing
- **Experimental non-GKI KernelPatch (`.kpm`) backend support**:
  - Add standalone `kpm/` driver with isolated CI artifacts (see `kpm/README.md`, not bundled into GKI releases) supporting Linux 4.9–6.18 + APatch/FolkPatch, with full `fgpctl`, `service.sh`, `customize.sh`, and WebUI integration (verified live on Linux 4.9)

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
