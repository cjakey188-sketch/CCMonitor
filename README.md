<div align="center">

<img src="assets/icon-2048.png" width="80" alt="CCMonitor Icon" />

# CCMonitor

**Native Anti-Leak Sentinel & IP Purity Audit Dashboard for Claude Code CLI Developers (macOS & Windows 10/11)**

Menu Bar & System Tray Resident · 3-Way Split-Tunnel Audit · Raw RFC 5389 STUN/DNS Leak Probes · Process Kill-Switch · English / 中文 · Zero Telemetry

<p>
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![macOS](https://img.shields.io/badge/macOS-14%20%7C%2015%20%7C%2026%20Liquid%20Glass-0ea5e9.svg)](#download)
[![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-2563eb.svg)](#download)
[![Privacy](https://img.shields.io/badge/Telemetry-Zero%20Tracking-22c55e.svg)](#privacy)
[![Release](https://img.shields.io/badge/Releases-Download%20Installers-f59e0b.svg)](../../releases/latest)

[**📦 Download**](#download) · [**✨ Key Features**](#features) · [**🛡️ Anti-Leak Architecture**](#architecture) · [**📖 Usage Guide**](#usage) · [**🤝 Contact**](#contact)

<br />

<img src="assets/panel-preview.png" width="940" alt="CCMonitor Dashboard Screenshot" />

</div>

---

## 🎯 Why CCMonitor?

When working heavily in the terminal with `Claude Code CLI`, most account risk events happen silently due to **subtle split-tunnel leaks or host fingerprint drift** rather than user behavior:

- After a proxy client update or system sleep/wake cycle, the **TUN virtual interface drops**, causing the terminal `claude` binary to send direct TCP handshakes over your real ISP IP;
- Misconfigured routing rules send browser traffic through your proxy while `api.anthropic.com`, Cloudflare Turnstile, or **UDP STUN ports leak your real residential IP**;
- Leftover overrides in `~/.claude/settings.json` or shell profiles (`ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, `HTTPS_PROXY`) silently bypass your intended tunnel;
- Duplicate `npm` and `native` CLI installations conflict in `PATH`, or your system timezone / browser OAuth `Accept-Language` clashes with your exit IP region.

Web-based IP checkers cannot inspect your **local TUN adapter, Clash routing rules, CLI credentials, or environment variable overrides**—nor can they alert you the moment a tunnel drops. **CCMonitor** brings all of these into a lightweight, native menu-bar & system-tray sentinel.

---

<a id="download"></a>

## 📦 Download & Installation

Grab the latest prebuilt installers from [**GitHub Releases**](../../releases/latest):

| Platform | Package | Target & Compatibility | How to Install |
|---|---|---|---|
| **macOS Installer (Recommended)** | `CCMonitor-v*-macOS-Universal.dmg` | Universal (`Apple Silicon` & `Intel`)<br>Supports **macOS 14 / 15 / 26+** | Open the `.dmg` and drag `CCMonitor.app` into `Applications` |
| **macOS Portable Archive** | `CCMonitor-v*-macOS-Universal.zip` | Native **Apple Liquid Glass** on macOS 26 (graceful material fallback on 14/15) | Unzip and move `CCMonitor.app` to `Applications` |
| **Windows Installer (Recommended)** | `CCMonitor-v*-Windows-x64-Setup.exe` | Windows 10 / 11 (x64, native .NET 8 WPF, self-contained — no runtime install needed) | Run the setup wizard (optional desktop shortcut & tray auto-start) |
| **Windows Portable Archive** | `CCMonitor-v*-Windows-x64-Portable.zip` | Windows 10 / 11 (x64, zero-install single-file exe — no runtime install needed) | Unzip and run `CCMonitor.exe` directly |

> [!TIP]
> **First-Launch Security Prompts (Open-Source Builds)**
> - **macOS (Gatekeeper)**: Open-source builds use ad-hoc code signing. If macOS reports an unverified developer on first launch, run this one-liner in Terminal:
>   ```bash
>   xattr -cr /Applications/CCMonitor.app
>   ```
> - **Windows (SmartScreen)**: Open-source builds are unsigned. If Windows Defender SmartScreen displays a warning on first launch, click **More info** → **Run anyway**.

---

<a id="features"></a>

## ✨ Key Features

### 1. Side-by-Side 3-Way Exit IP Verification
Instead of checking a single generic endpoint, the dashboard concurrently probes and compares:
- **Domestic Direct Exit IPv4**: Verifies that domestic traffic bypasses your proxy cleanly without wasting bandwidth;
- **Cloudflare Exit IP**: Checks your general international web proxy exit;
- **Claude AI Handshake Exit IP (Primary Benchmark)**: Connects directly to `claude.ai` / `anthropic.com` edge nodes to verify the exact exit IP, geo-location, and ISP seen by Anthropic.

### 2. IP Purity Trust Score & Threat Intelligence
- **0–100 Trust Score**: Quantifies IP reputation (`Purest` / `Clean` / `Good` / `Neutral` / `Suspicious`), automatically forcing a `0` score and raising a critical red banner if your exit lands in a restricted region (`CN`, `HK`, `MO`, `RU`, etc.);
- **Residential vs. Datacenter Classification**: Extracts `ASN` and ISP metadata to distinguish **Residential ISP** connections from **Hosting / Datacenter** ranges;
- **5-Point Security Audit**: Checks `VPN`, `Proxy`, `Tor`, `Crawler`, and `Historical Abuse` flags, backed by automatic multi-source GeoIP failover.

### 3. Raw Socket DNS & WebRTC/UDP Leak Detection
- **Hand-Crafted RFC 5389 UDP STUN Probe**: Built directly on native POSIX / Winsock UDP sockets with zero browser dependencies. Concurrently probes both domestic STUN servers and global nodes (`Google` / `Cloudflare`) to catch real UDP IP leaks immediately;
- **Two-Layer DNS Leak Audit**: Verifies local Fake-IP (`198.18.*`) tunnel hijacking for `api.anthropic.com` & `claude.ai`, paired with external encrypted EDNS resolver country verification.

### 4. Deep Local Claude Code CLI Diagnostics
- **Binary & Multi-Channel Conflict Detection**: Locates `claude` in `PATH`, checks version and install method (`native` / `Homebrew` / `npm`), and warns when multiple installations coexist;
- **Auth & Live Process Tracking**: Non-intrusively inspects `~/.claude.json` and OS credential store status, counts active `claude` terminal processes, and displays truncated `userID` / `machineID` digests;
- **Redacted Environment Override Audit**: Scans `~/.claude/settings.json` (`env`) and process environment variables (`ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `HTTPS_PROXY`, etc.)—**strictly masking all secrets and tokens so plaintext credentials never appear on screen or in logs**;
- **Dual-Track Language & DST-Aware Timezone Checks**: Separates **Default Browser `Accept-Language` (OAuth web login surface)** from **OS System Locale**, and compares UTC offsets with full Daylight Saving Time awareness.

### 5. Three-Tier Real-Time Sentinel (Menu Bar & System Tray)

<p align="center">
  <img src="assets/menubar-preview.png" width="420" alt="Menu Bar Sentinel Preview" />
</p>

- **Instant OS Event Listeners**: Reacts immediately (with smart debouncing) to Wi-Fi switches, TUN interface drops, system wake-from-sleep, and timezone changes;
- **15s Zero-Traffic Local Heartbeat**: Monitors proxy core health, TUN status, and active Clash node selection entirely offline;
- **5m Ultra-Light Trace Check**: Fetches a ~150-byte edge trace and triggers a full refresh only if your exit IP changes or enters a restricted region;
- **Non-Intrusive Native Alerts**: Plays a subtle alert sound and posts a native banner notification (with automatic IP masking) without stealing keyboard focus from your terminal.

### 6. Instant Process-Scoped CLI Kill-Switch, Live Kernel Audit & One-Click Repair
- **Live Clash Verge / Mihomo Audit**: Connects directly to the running Mihomo controller (Unix socket on macOS / hashed named pipe `\\.\pipe\verge-mihomo-*` on Windows) to verify that all 6 gold-standard rules are actually active in memory—never trusting stale config files alone;
- **Cut / Restore CLI Network**: Injects top-priority `REJECT` rules into Clash (covering native `claude` / `claude.exe` as well as npm-installed `node.exe` Anthropic traffic on Windows, enforcing `find-process-mode: strict`, closing active CLI sockets immediately, and auto-rolling back on error)—freezing terminal `claude` traffic while keeping your browser and other apps online;
- **5-Step Transparent Repair Checklist**: Clearly previews every file edit, command, and admin/UAC requirement before repairing TUN mode, pinned routing rules, system timezone, or physical Wi-Fi/Ethernet IPv6 bypasses.

---

<a id="architecture"></a>

## 🛡️ Gold-Standard Clash Anti-Leak Architecture (6 Pillars)

On a fresh machine with Clash Verge installed, click **"Apply Standard Profile"** (automatically backing up existing configs to `~/.claude-cli-monitor/backups/`) to deploy a complete 6-pillar routing architecture:

```mermaid
flowchart LR
    A["Terminal claude / Browser Traffic"] --> B{"CLI Kill-Switch Active?"}
    B -- "Yes (PROCESS-NAME,claude)" --> R["REJECT Immediately"]
    B -- "No" --> C{"Matches STUN Ports 3478/5349/19302<br/>or 15 Claude Ecosystem Domains?"}
    C -- "Match (Top Priority Pinned)" --> P["Fail-Closed Proxy Group<br/>(DIRECT Stripped, Zero Escape)"]
    C -- "No Match" --> D{"Matches Curated Domestic List<br/>or Loyalsoldier direct / cncidr?"}
    D -- "Domestic (Direct DoH)" --> L["DIRECT High-Speed"]
    D -- "Global Traffic (Tunnel DoH)" --> P
```

1. **TUN & DNS Hijack Lock**: Ensures `enable_tun_mode` and `enable_dns_settings` stay enabled in `verge.yaml`.
2. **Fail-Closed Proxy Groups**: Builds a `DIRECT`-free `Claude` group, strips direct-escape entries from primary & `GLOBAL` groups, and sanitizes `sub-rules`.
3. **15 Pinned Claude & Ecosystem Domains**: Pins `claude.ai`, `anthropic.com`, `claudeusercontent.com`, MCP endpoints, and Turnstile / Stripe / Intercom / Datadog dependencies.
4. **Pinned STUN/WebRTC Ports**: Places `DST-PORT 3478 / 5349 / 19302` above all domestic bypass rules to eliminate UDP real-IP exposure.
5. **Dual-Stack Split-DNS & TLS/QUIC Sniffer**: Combines `Fake-IP (198.18.0.1/16)` with domestic DoH for direct routes and tunneled DoH for international traffic.
6. **Clean Public Domestic Whitelist + Loyalsoldier `direct` / `cncidr` Rule-Sets**: Fast direct routing for domestic services with zero private domain clutter.

---

<a id="usage"></a>

## 📖 Usage Guide

1. **Launch & Resident Mode**: Once started, the `>_` shield icon resides in the macOS menu bar or Windows system tray. Left-click to toggle the dashboard; right-click for quick actions.
2. **5 Health States at a Glance**:
   - 🟢 **Safe**: Tunnel active, exit IP in a supported region with a strong Trust Score, zero DNS/UDP leaks, and consistent timezone/language.
   - 🔵 **Checking**: Concurrent probes in progress.
   - 🟠 **Warning**: Connected, with minor drift (e.g., timezone mismatch, IPv6 enabled, missing STUN port rule, or CLI env overrides).
   - 🔴 **Danger**: Critical exposure risk (proxy stopped, TUN offline, exit IP in a restricted region, or STUN UDP leak detected).
   - 🟠 **CLI Blocked** (orange dot with bar): Process-level CLI kill-switch is intentionally active while you switch nodes or troubleshoot.
3. **One-Click IP Masking for Screenshots**: Toggle **"Hide IP"** in the header bar before sharing screenshots publicly—all IPv4 addresses mask to `A.B.*.*` and IPv6 addresses to their first two hextets.

---

<a id="privacy"></a>

## 🔒 Privacy & Security Guarantees

- **Zero Telemetry & Zero Session Correlation**: All network probes run directly from your machine using ephemeral, cookie-free HTTP sessions. No multi-exit session fingerprints or device IDs are ever reported to any server.
- **Strict Credential Redaction**: API keys, OAuth tokens, and proxy passwords are never displayed in plaintext, logged, or written to disk.
- **100% Local History**: Exit IP history is stored exclusively at `~/.claude-cli-monitor/ip-history.json` (`0600` permissions, capped at the 10 most recent entries) and can be cleared anytime.

---

## 🛠️ Build from Source

### macOS (Swift 6 / AppKit & SwiftUI)
```bash
# Run sandboxed script tests & Swift model unit tests
bash ./tests/scripts-test.sh

# Build Universal binary (.app) and package Release .dmg / .zip
bash ./scripts/package-dmg.sh ./dist
```

### Windows (C# / .NET 8 WPF)
```powershell
# Run Windows xUnit tests
dotnet test .\windows\Tests\CCMonitor.Tests.csproj -c Release

# Build self-contained single-file CCMonitor.exe, Portable.zip, and (with Inno Setup 6) Setup.exe
.\windows\build-windows.ps1
```

---

<a id="contact"></a>

## 🤝 Contact & Collaboration

For collaborations or inquiries, feel free to reach out via DM on X (Twitter): **[@WuKongBuilds](https://x.com/WuKongBuilds)**

---

## 📄 License

Released under the [MIT License](LICENSE).
