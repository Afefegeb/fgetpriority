# fgetpriority KPM (KernelPatch Module)

Experimental / best-effort ARM64 **KernelPatch Module (`.kpm`)** backend for **non-GKI** (or custom KernelPatch-enabled) kernels running **APatch** or **SukiSU-Ultra**.

> **Status**: Not bundled in official GitHub Releases (official Releases target GKI `.ko` kernels). Prebuilt `.kpm` artifacts are available from GitHub Actions for self-service download and testing.

---

## 中文说明

### 定位与特性
- 面向无法直接加载 GKI 预编译 `.ko` 的 **non-GKI ARM64 内核**（如 4.14 / 4.19 / 5.4 或厂商魔改内核，需已刷入 KernelPatch / APatch / SukiSU-Ultra）。
- 与主线 GKI `.ko` **完全物理隔离**，基于 KernelPatch `hook_syscalln` / `hook_compat_syscalln` 仅挂钩 4 个优先级系统调用（含 32-bit compat），支持同一套 `x2`/`x3` 隐蔽带内协议（v4）、无上限动态压缩位图、SDK Sandbox 归属、多用户 `isolatedProcess` 宿主映射及 ARM64 `x1` 寄存器无损还原。
- **不随正式 Release 发布**，作为社区实验性驱动提供于 GitHub Actions。

### 获取方式
1. **GitHub Actions 下载**：打开仓库 **Actions -> `Build KPM (non-GKI)`**，进入最近一次成功运行，在页面底部 Artifacts 下载 `fgetpriority.kpm`。
2. **本地自行编译**：
   ```bash
   git clone --depth 1 https://github.com/bmax121/KernelPatch.git /tmp/KernelPatch
   make -C kpm KP_DIR=/tmp/KernelPatch TARGET_COMPILE=aarch64-linux-gnu-
   # 产物位于 kpm/fgetpriority.kpm
   ```

### 使用方法（KPM 驱动 + 模块 ZIP 双层配合）
因为 KP 的 KPM 页面仅提供内核驱动加载与文本控制弹窗，完整 WebUI、HMA-OSS 自动同步与 Zygisk 隔离进程桥由标准模块 ZIP 提供：

1. **加载内核驱动（KPM 页）**：在 APatch / SukiSU-Ultra 的 **KPM 页面**将 `fgetpriority.kpm` **嵌入启动镜像（推荐，早于 `zygote64` 生效且重启持久化）**或动态加载。
2. **安装用户态模块（APM / 模块页）**：照常在 **APM / 模块页面**刷入正式版的 `fgetpriority_*.zip`（检测到 `backend=kpm` 后会自动跳过 `.ko` 加载，直接接管配置下发、HMA-OSS 自动同步与 `isolatedProcess` 桥接）。
3. **打开 WebUI**：在 **APM / 模块页面**打开 `fgetpriority` 的 WebUI，状态栏将显示绿色 `KernelPatch (KPM)`。

### KPM 控制弹窗（`KPM_CTL0`）快捷指令
在 KP 管理器 KPM 页点击「控制」可输入以下文本指令：
- `status`（或留空）：查看驱动状态（`enabled` / `mode` / `caller` / `flags` / `profiles` / `iso_mapped` / `hooks`）
- `enable` / `disable`：快速启停过滤
- `reset`：原子重置为默认直通状态

### 注意事项
- **4.19 / 5.4 / 5.10+ 内核（`>= 4.17`）**：原生使用 `pt_regs` syscall wrapper，兼容性最好。
- **4.9 / 4.14 等 `< 4.17` 老内核**：通过 KernelPatch `_task_pt_reg()` 定位栈顶 `pt_regs` 并执行三重魔数自检；若遇到极端魔改栈布局导致自检拒绝，则带内控制会安全失败而非写坏栈。
- **AppZygote（`90000..98999`）归属**：因 KernelPatch 不导出 `task_struct.real_parent` 偏移，KPM 侧依赖模块自带的 Zygisk `system_server` 桥进行登记（未映射时自动安全直通）。
- 避免将 `.kpm` 长期留在 `/sdcard/` 等公共存储目录，嵌入/加载完成后建议删除下载副本。

---

## English Guide

### Getting `fgetpriority.kpm`
1. **GitHub Actions**: Open **Actions -> `Build KPM (non-GKI)`** and download the `fgetpriority.kpm` artifact from the latest successful run.
2. **Build from source**:
   ```bash
   git clone --depth 1 https://github.com/bmax121/KernelPatch.git /tmp/KernelPatch
   make -C kpm KP_DIR=/tmp/KernelPatch TARGET_COMPILE=aarch64-linux-gnu-
   ```

### Installation (KPM + Module ZIP)
1. **KPM tab (APatch / SukiSU-Ultra)**: **Embed** (recommended so it loads before `zygote64` and persists across reboots) or load `fgetpriority.kpm`.
2. **APM / Module tab**: Install the standard `fgetpriority_*.zip` from Releases to get the WebUI, `fgpctl`, HMA-OSS auto-sync watcher, and `isolatedProcess` Zygisk bridge (`service.sh` automatically detects `backend=kpm` and skips `.ko` loading).
3. Open the WebUI from the **APM / Module** tab (status shows `KernelPatch (KPM)`). The KPM tab's **Control** dialog also accepts `status`, `enable`, `disable`, and `reset`.
