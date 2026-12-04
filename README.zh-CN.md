<div align="center">

<img src="assets/icon-2048.png" width="80" alt="CCMonitor Icon" />

# CCMonitor

**面向 Claude Code CLI 开发者的原生防漏哨兵与 IP 纯净度审计面板（支持 macOS & Windows 10/11）**

菜单栏 / 系统托盘常驻 · 三路分流同屏对照 · 原生 STUN/DNS 防漏探测 · 进程级断网急停 · 中英双语 · 零云端追踪

<p>
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![macOS](https://img.shields.io/badge/macOS-14%20%7C%2015%20%7C%2026%20Liquid%20Glass-0ea5e9.svg)](#download)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-2563eb.svg)](#download)
[![Privacy](https://img.shields.io/badge/Telemetry-Zero%20Tracking-22c55e.svg)](#privacy)
[![Release](https://img.shields.io/badge/Releases-Download%20Installers-f59e0b.svg)](../../releases/latest)

[**📦 立即下载安装包**](#download) · [**✨ 软件特点**](#features) · [**🛡️ 黄金分流架构**](#architecture) · [**📖 使用说明**](#usage) · [**🤝 合作联系**](#contact)

<br />

<img src="assets/panel-preview.png" width="940" alt="CCMonitor 主面板截图" />

</div>

---

## 🎯 为什么做 CCMonitor？

在日常重度使用终端 `Claude Code CLI` 时，绝大多数账号异常并非源于使用行为本身，而是**你以为代理开着，但某条链路悄悄裸连或发生了环境画像冲突**：

- 代理客户端静默升级或休眠唤醒后，**TUN 虚拟网卡掉线**，终端 `claude` 进程瞬间以真实公网 IP 发出握手包；
- 订阅分流规则漏配，浏览器走的是海外节点，但 `api.anthropic.com`、Turnstile 验证或 **UDP STUN 端口暴露了真实国内 IP**；
- `~/.claude/settings.json` 或终端 Shell 里遗留了旧的 `ANTHROPIC_BASE_URL` / `ANTHROPIC_API_KEY` / `HTTPS_PROXY`，覆盖了系统隧道；
- 机器同时装了 `npm` 全局包与官方 `native` 二进制导致版本打架，或者系统时区、浏览器 OAuth 语言与出口 IP 跨洲冲突。

网页版 IP 检测站无法读取你本机的 **TUN 网卡状态、Clash 路由表、本地 CLI 凭证与环境变量覆盖**，更无法在隧道掉线的那一秒提醒你。因此我们构建了 **CCMonitor** 这款跨平台原生常驻客户端。

---

<a id="download"></a>

## 📦 下载与安装

前往 [**GitHub Releases 最新版本页面**](../../releases/latest) 下载对应系统的安装包，开箱即用：

| 操作系统 | 安装包文件 | 适用架构与版本 | 安装方式 |
|---|---|---|---|
| **macOS 推荐安装版** | `CCMonitor-v*-macOS-Universal.dmg` | Apple Silicon (`M1–M4`) & Intel 通用<br>支持 **macOS 14 / 15 / 26+** | 双击打开 `.dmg`，将 `CCMonitor.app` 拖入 `Applications` 即可 |
| **macOS 便携归档版** | `CCMonitor-v*-macOS-Universal.zip` | 同上（macOS 26 自动启用原生 **Apple Liquid Glass** 液态玻璃） | 解压后将 `CCMonitor.app` 拖入应用程序目录运行 |
| **Windows 推荐安装版** | `CCMonitor-v*-Windows-x64-Setup.exe` | Windows 10 / 11（64 位，原生 .NET 8 WPF，内置运行库免额外安装） | 运行安装向导（支持桌面快捷方式与开机托盘自启） |
| **Windows 绿色便携版** | `CCMonitor-v*-Windows-x64-Portable.zip` | Windows 10 / 11（64 位，免安装单文件，内置运行库开箱即用） | 解压后直接运行 `CCMonitor.exe` |

> [!TIP]
> **首次打开系统安全提示说明（开源自构建版本）**
> - **macOS（Gatekeeper）**：开源版本采用本地签名，首次打开若提示「无法验证开发者」，在终端执行一行命令即可放行：
>   ```bash
>   xattr -cr /Applications/CCMonitor.app
>   ```
> - **Windows（SmartScreen）**：开源版本未购买商业代码签名证书，首次运行若弹出「Windows 已保护你的电脑」，点击 **更多信息** → **仍要运行** 即可。

---

<a id="features"></a>

## ✨ 软件特点

### 1. 三路真实分流出口同屏对照
拒绝「只测一个 IP」的盲人摸象，并发实测并排展示：
- **中国出口 IPv4**：检验国内业务是否正常走直连白名单，不白白消耗昂贵的代理流量；
- **Cloudflare 出口 IP**：检验常规海外网页流量出口；
- **Claude AI 实际握手出口 IP（主基准卡）**：直接向 `claude.ai` / `anthropic.com` 边缘节点握手取回真实命中的出口 IP、国家地区与运营商。

### 2. 全维度 IP 纯净度评分与安全画像
- **0–100 Trust Score 信任评分**：直观量化当前出口纯净度（`极度纯净` / `纯净` / `良好` / `中性` / `可疑`），若落入受限国家/地区（`CN` / `HK` / `MO` / `RU` 等）强制归零并拉响红色高危横幅；
- **住宅 vs 机房属性识别**：自动解析 `ASN`、运营商名称，区分 **家庭住宅宽带 (`ISP`)** 与 **数据中心机房 (`Hosting`)**；
- **五维黑名单扫描**：逐项检测 `VPN`、`代理 (Proxy)`、`Tor 节点`、`机器人 (Crawler)` 与 `历史滥用记录`；
- **主备多源容灾**：主情报源超时或受限时，自动并发回退多路公共 GeoIP 源并完成启发式估算，绝不白屏卡死。

### 3. 手写底层协议的 DNS + WebRTC/UDP 防泄露引擎
- **原生 UDP Socket RFC 5389 STUN 探针**：不依赖任何浏览器内核，直接构造 20 字节二进制 STUN Binding Request 并发探测**国内骨干节点（小米 / B站）+ 全球节点（Google / Cloudflare）**。一旦国内 STUN 秒回真实宽带 IP，立即判定 UDP 泄露；
- **双层 DNS 泄露审计**：第一层校验本机 `api.anthropic.com` 与 `claude.ai` 是否被 Fake-IP (`198.18.*`) 隧道接管；第二层通过加密 EDNS 权威探测检验外部可见的递归解析器是否落回国内。

### 4. 专为 Claude Code CLI 打造的本机深度体检
- **CLI 二进制与冲突检测**：定位 `claude` 可执行路径、版本号、安装方式（官方 `native` / `Homebrew` / `npm`），揪出多渠道重复安装导致的旧版抢占问题；
- **凭证与活跃进程感知**：非侵入读取 `~/.claude.json` 与系统钥匙串凭证有效态，实时显示当前运行中的终端 `claude` 进程数量与 `userID` / `machineID` 摘要；
- **环境变量覆盖脱敏审计**：扫描 `~/.claude/settings.json`（`env` 字段）与进程环境中的 `ANTHROPIC_BASE_URL`、`ANTHROPIC_API_KEY`、`ANTHROPIC_AUTH_TOKEN`、`HTTPS_PROXY` 等 11 项关键变量——**所有密钥/Token 严禁明文上屏，仅提示存在性与长度**；
- **双口径语言与夏令时时区核验**：区分 **「默认浏览器 `Accept-Language`（网页 OAuth 登录口径）」** 与 **「系统 UI 语言 / Locale」**，并按当前夏令时动态比对本机与出口时区偏移。

### 5. 三层无感实时哨兵（Menu Bar / System Tray Sentinel）

<p align="center">
  <img src="assets/menubar-preview.png" width="420" alt="Menu Bar Sentinel Preview" />
</p>

- **系统事件即时触发**：监听网卡切换、Wi-Fi 断连、TUN 虚拟网卡变动、系统休眠唤醒与时区修改，毫秒级响应防抖重测；
- **15 秒零外网流量本机心跳**：纯本地检测代理内核存活、TUN 在线状态与 Clash 选中节点摘要变化——切节点自动触发刷新，平时 0 外网请求；
- **5 分钟 150 字节极轻量出口复核**：仅在检测到出口 IP 漂移或落入受限区域时才升级全量检测；
- **不抢焦点的即时告警**：当 TUN 掉线或节点漂移到受限区时，立即播放警示音并弹出原生系统横幅通知（自动对通知中的 IP 打码脱敏，且绝不打断你正在终端输入的焦点）。

### 6. 实时内核审计、CLI 进程级断网急停 & 一键环境修复
- **Clash Verge / Mihomo 实时内核审计**：macOS 经 Unix Socket、Windows 经哈希命名管道（`\\.\pipe\verge-mihomo-*`）直连运行态内核，核验六项金标规则真实生效，拒绝只看静态配置造成的“假绿灯”；
- **一键切断 / 恢复 CLI 联网**：向 Clash 顶层注入进程级 `REJECT` 规则（macOS 覆盖 `claude`，Windows 同时覆盖原生 `claude.exe` 与 npm 渠道 `node.exe` 的 Anthropic 流量；自动开启 `find-process-mode: strict` 并秒断活跃连接，异常自动回滚快照）。瞬间冻结终端 `claude` 一切收发包，**完全不影响浏览器查阅文档或其他软件联网**；
- **5 项透明一键修复**：将每一步修改的文件、执行的系统命令、是否需要管理员/UAC 授权（免密项 vs 系统时区/关闭物理网卡 IPv6 授权项）明明白白列成清单，按需修复绝不暗箱操作。

---

<a id="architecture"></a>

## 🛡️ 内置 Clash 黄金标准防漏架构（6 大支柱）

新电脑装好 Clash Verge 导入订阅后，无需手动折腾复杂规则，点击面板内的 **「一键套用此标准方案」**（自动备份旧配置到 `~/.claude-cli-monitor/backups/`），即可部署整套防漏分流体系：

```mermaid
flowchart LR
    A["终端 claude / 浏览器流量"] --> B{"断网急停闸门开启?"}
    B -- "是 (PROCESS-NAME,claude)" --> R["REJECT 物理阻断"]
    B -- "否" --> C{"命中 STUN 端口 3478/5349/19302<br/>或 Claude 生态 15 域名?"}
    C -- "命中 (最高优先级置顶)" --> P["Fail-Closed 代理组<br/>(剥离 DIRECT, 杜绝直连逃逸)"]
    C -- "未命中" --> D{"命中国内主流白名单<br/>或 direct / cncidr 规则集?"}
    D -- "国内流量 (阿里/腾讯 DoH)" --> L["DIRECT 高速直连"]
    D -- "其余海外流量 (隧道加密 DoH)" --> P
```

1. **TUN 虚拟网卡与 DNS 接管锁定**：自动确保 `verge.yaml` 中 `enable_tun_mode` 与 `enable_dns_settings` 开启。
2. **Fail-Closed 禁直连逃逸代理组**：自动建立无 `DIRECT` 选项的 `Claude` 组，剥离主代理组与 `GLOBAL` 组中的直连逃逸项并净化 `sub-rules`。
3. **Claude 全家族 + MCP + 生态 15 域名置顶**：涵盖 `claude.ai`、`anthropic.com`、`claudeusercontent.com`、MCP 域名及 Turnstile / Stripe / Intercom / Datadog 依赖。
4. **WebRTC / STUN 协议端口双置顶**：`DST-PORT 3478 / 5349 / 19302` 优先级高于任何国内规则，彻底封堵 UDP 真实 IP 暴露。
5. **双栈防污染 Split-DNS + TLS/QUIC 嗅探**：`Fake-IP (198.18.0.1/16)` 配合国内 DoH 直连、海外 DoH 强制走代理隧道。
6. **纯净国内主流白名单 + Loyalsoldier `direct` / `cncidr` 双规则集**：国内网站与 IP 段满速直连不耗节点流量，零私人杂项域名污染。

---

<a id="usage"></a>

## 📖 使用说明

### 日常操作三步走
1. **启动常驻**：打开应用后，macOS 顶部菜单栏（或 Windows 右下角系统托盘）会出现 `>_` 盾牌图标并自动完成首轮全量体检。
2. **查看状态灯（共 5 种状态）**：
   - 🟢 **环境安全**：隧道在线、出口位于支持地区且评分良好、无 DNS/UDP 泄漏、时区语言一致（菜单栏安静显示纯图标）。
   - 🔵 **正在检测**：并发探测进行中。
   - 🟠 **存在风险**：基本可用但有环境偏差（如时区不符、IPv6 未关、缺少 STUN 置顶规则、存在环境变量覆盖）。
   - 🔴 **高危阻断**：触发安全红线（如代理未运行、TUN 掉线、出口落入 CN/HK 等受限区、UDP 真实 IP 暴露）。
   - 🟠 **CLI 已断网**（圆点带横杠）：你已主动开启「切断 CLI 联网」保护闸门，可放心切换节点或排查环境，确认全绿后再点「恢复 CLI 联网」。
3. **截图分享防社工**：向他人或社区提问截图前，点击顶栏 **「隐藏 IP」** 按钮，面板所有公网 IPv4 会实时打码为 `A.B.*.*`，IPv6 打码为前两段，保护你的节点隐私。

---

<a id="privacy"></a>

## 🔒 隐私与安全红线

- **零云端会话追踪**：所有探测请求均由你本机客户端使用无 Cookie、无缓存的临时会话直接发起，**绝不向任何后端上报多出口关联指纹或设备标识**。
- **凭据零明文**：本地审计对 API Key、Auth Token、代理密码一律执行长度掩码脱敏，绝不写入界面、日志或临时文件。
- **纯本地历史存储**：出口 IP 变更历史仅保存在本机 `~/.claude-cli-monitor/ip-history.json`（权限 `0600`，最多保留最近 10 条），随时可一键清空。

---

## 🛠️ 从源码构建与测试

### macOS（Swift 6 / AppKit & SwiftUI）
```bash
# 运行沙盒脚本测试与纯模型单元测试
bash ./tests/scripts-test.sh

# 编译 Universal 双架构 App 并打包 Release .dmg / .zip
bash ./scripts/package-dmg.sh ./dist
```

### Windows（C# / .NET 8 WPF）
```powershell
# 运行 Windows xUnit 单元测试
dotnet test .\windows\Tests\CCMonitor.Tests.csproj -c Release

# 编译单文件原生程序 CCMonitor.exe，并打包 Portable.zip（安装 Inno Setup 6 时自动产出 Setup.exe）
.\windows\build-windows.ps1
```

---

<a id="contact"></a>

## 🤝 合作联系

商务与项目合作，欢迎前往 X（Twitter）私信联系：**[@WuKongBuilds](https://x.com/WuKongBuilds)**

---

## 📄 开源协议

本项目基于 [MIT License](LICENSE) 开源发布。
