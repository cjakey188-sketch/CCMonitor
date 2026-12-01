import SwiftUI
import AppKit

@MainActor
enum ReadmeScreenshotGenerator {
    static func makeDemoViewModel() -> MonitorViewModel {
        let vm = MonitorViewModel()
        vm.appearanceMode = .dark
        vm.maskIPs = true
        vm.sentinelEnabled = true
        vm.lastTriggerReason = "实时哨兵巡检"
        vm.lastCheckedAt = Date()
        vm.lastSentinelHeartbeatAt = Date()

        vm.chinaCard = EndpointIPCardState(
            loading: false,
            ip: "114.114.88.21",
            countryCode: "CN",
            geoSummary: "中国 · 上海 · 中国电信直连分流",
            sourceNote: "ipw.cn"
        )
        vm.cloudflareCard = EndpointIPCardState(
            loading: false,
            ip: "198.51.100.42",
            countryCode: "US",
            geoSummary: "美国 · 加利福尼亚 · 洛杉矶 · AT&T Services",
            sourceNote: "Cloudflare Trace"
        )
        vm.claudeCard = EndpointIPCardState(
            loading: false,
            ip: "198.51.100.42",
            countryCode: "US",
            geoSummary: "美国 · 加利福尼亚 · 洛杉矶 · AT&T Internet",
            sourceNote: "Claude Edge"
        )

        let risk = IPRiskReport(
            ip: "198.51.100.42",
            country: "美国",
            countryCode: "US",
            region: "California",
            city: "Los Angeles",
            timezone: "America/Los_Angeles",
            asn: "AS7018",
            organization: "AT&T Enterprises, LLC",
            isp: "AT&T Internet",
            isResidential: true,
            companyType: "isp",
            isVpn: false,
            isProxy: false,
            isTor: false,
            isCrawler: false,
            isAbuser: false,
            rawTrustScore: 97,
            sourceLabel: "主情报源"
        )
        vm.riskReport = risk
        vm.riskLoading = false
        vm.trustResult = TrustEvaluation.evaluate(
            ip: risk.ip,
            countryCode: "US",
            rawScore: 97,
            isResidential: true,
            isVpn: false,
            isProxy: false,
            isTor: false,
            isAbuser: false
        )

        vm.availabilityLoading = false
        vm.availabilityItems = [
            AvailabilityItem(name: "api.anthropic.com", subtitle: "Claude Code CLI 核心接口", reachable: true, latencyMs: 148),
            AvailabilityItem(name: "claude.ai", subtitle: "Claude Web 主站", reachable: true, latencyMs: 162),
            AvailabilityItem(name: "anthropic.com", subtitle: "Anthropic 官网与认证", reachable: true, latencyMs: 155),
        ]

        vm.dnsReport = DNSLeakReport(
            loading: false,
            tunnelFakeIPActive: true,
            claudeFakeIPDetail: "Fake-IP 隧道已接管 (198.18.0.14)",
            resolverIP: "198.51.100.53",
            resolverCountryCode: "US",
            resolverISP: "Cloudflare DoH (Proxy Tunnel)",
            isLeaked: false,
            statusText: "未检测到泄露",
            level: .ok
        )

        vm.udpReport = UDPLeakReport(
            loading: false,
            exposedIPs: ["198.51.100.42"],
            isLeaked: false,
            statusText: "未检测到泄露",
            detail: "UDP 出口与 Claude 出口一致",
            level: .ok
        )

        var std = ClashStandardStatus()
        std.tunEnabled = true
        std.failClosedGroup = true
        std.domainsPinned = true
        std.stunPortsPinned = true
        std.splitDnsAndSniffer = true
        std.chinaSplitTunnel = true

        var host = HostCLIAuditSnapshot()
        host.proxyMode = "clash-verge"
        host.proxyName = "Clash Verge"
        host.proxyAlive = true
        host.tunUp = true
        host.rulesPinned = true
        host.rulesDetail = "Claude 域名与 STUN 端口均已置顶"
        host.clashStandard = std
        host.bodyguardAlive = true
        host.bodyguardState = "守护运行中"
        host.ipv6Off = true
        host.appleLocale = "en_US"
        host.preferredLanguage = "en-US"
        host.defaultBrowserName = "Chrome"
        host.browserAcceptLanguages = "en-US, en"
        host.localTimezone = "America/Los_Angeles"
        host.vmStatus = "物理机 (Apple Silicon)"
        host.isVirtualMachine = false
        host.cjkFonts = []
        host.cliFound = true
        host.cliPath = "~/.local/bin/claude"
        host.cliRealPath = "~/.local/share/claude/versions/2.1.12"
        host.cliVersion = "2.1.12 (Claude Code)"
        host.cliInstallSource = "native (官方原生安装)"
        host.cliConflicts = []
        host.cliLoggedIn = true
        host.cliAccountName = "DevBuilder"
        host.cliAccountEmail = "dev@example.com"
        host.cliKeychainValid = true
        host.cliRunningCount = 1
        host.userID = "a8f3920c4e71b2d09c41ef8012ab34cd90ef5612a8b7c6d5e4f3a2b19081e4d2"
        host.machineID = "f4190bc82d7e4a6190c3b5d7e8f10293a4b5c6d7e8f90123456789abcdef7721"
        host.settingsEnv = [:]

        vm.hostAudit = host
        vm.hostAuditLoading = false
        vm.envFindings = []

        var nb = NetblockState()
        nb.applied = false
        nb.blockedInFile = false
        nb.tunOn = true
        nb.coreConnected = true
        vm.netblock = nb

        vm.ipHistory = [
            IPHistoryEntry(ip: "198.51.100.42", countryCode: "US", location: "美国 Los Angeles", timestamp: Date()),
        ]
        return vm
    }

    static func render(outputPath: String, iconPath: String) {
        let iconImg = NSImage(contentsOfFile: iconPath)

        // 使用纯 SwiftUI 原生组件完整复刻真实面板（避开 ImageRenderer 不支持的 NSScrollView / NSVisualEffectView / NSPopUpButton）
        let showcase = ShowcaseProductShot(iconImage: iconImg, vm: makeDemoViewModel())
            .frame(width: 1120, height: 930)
            .environment(\.colorScheme, .dark)

        let renderer = ImageRenderer(content: showcase)
        renderer.scale = 2.0

        guard let cgImage = renderer.cgImage else {
            fputs("Failed to render screenshot CGImage\n", stderr)
            exit(1)
        }

        let rep = NSBitmapImageRep(cgImage: cgImage)
        guard let pngData = rep.representation(using: .png, properties: [:]) else {
            fputs("Failed to encode PNG\n", stderr)
            exit(1)
        }

        let outURL = URL(fileURLWithPath: outputPath)
        try? FileManager.default.createDirectory(at: outURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        try! pngData.write(to: outURL, options: .atomic)
        print("Generated screenshot: \(outURL.path) (\(cgImage.width)x\(cgImage.height))")
    }
}

private struct ShowcaseProductShot: View {
    let iconImage: NSImage?
    @ObservedObject var vm: MonitorViewModel

    private func card<C: View>(emphasized: Bool = false, @ViewBuilder content: () -> C) -> some View {
        let shape = RoundedRectangle(cornerRadius: 16, style: .continuous)
        return VStack(alignment: .leading, spacing: 9) {
            content()
        }
        .padding(14)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(
            ZStack {
                shape.fill(
                    LinearGradient(
                        colors: [
                            Color.white.opacity(emphasized ? 0.11 : 0.075),
                            Color.white.opacity(emphasized ? 0.055 : 0.035),
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
                if emphasized {
                    shape.fill(Color(red: 0.13, green: 0.72, blue: 0.42).opacity(0.08))
                }
            }
        )
        .overlay(
            shape.strokeBorder(
                LinearGradient(
                    colors: [
                        Color.white.opacity(emphasized ? 0.32 : 0.18),
                        Color.white.opacity(0.05),
                    ],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                lineWidth: 0.9
            )
        )
    }

    private func pillButton(_ text: String, icon: String? = nil, bg: Color = Color.white.opacity(0.09), fg: Color = .white) -> some View {
        HStack(spacing: 5) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 11, weight: .semibold))
            }
            Text(text)
                .font(.system(size: 11.5, weight: .semibold))
        }
        .foregroundStyle(fg)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .fixedSize(horizontal: true, vertical: false)
        .background(bg, in: Capsule())
        .overlay(Capsule().strokeBorder(Color.white.opacity(0.16), lineWidth: 0.7))
    }

    var body: some View {
        ZStack {
            // macOS Tahoe 深海极光桌面壁纸背景
            LinearGradient(
                colors: [
                    Color(red: 0.04, green: 0.07, blue: 0.15),
                    Color(red: 0.07, green: 0.13, blue: 0.25),
                    Color(red: 0.10, green: 0.08, blue: 0.21),
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            .overlay(
                RadialGradient(
                    colors: [Color(red: 0.12, green: 0.65, blue: 0.92).opacity(0.26), .clear],
                    center: .topTrailing,
                    startRadius: 30,
                    endRadius: 560
                )
            )
            .overlay(
                RadialGradient(
                    colors: [Color(red: 0.38, green: 0.32, blue: 0.92).opacity(0.24), .clear],
                    center: .bottomLeading,
                    startRadius: 40,
                    endRadius: 580
                )
            )

            // 主软件面板窗口
            VStack(spacing: 0) {
                // 1. 顶部液态玻璃工具栏（带 macOS 红黄绿窗口圆点）
                HStack(spacing: 12) {
                    HStack(spacing: 7) {
                        Circle().fill(Color(red: 1.0, green: 0.37, blue: 0.34)).frame(width: 11.5, height: 11.5)
                        Circle().fill(Color(red: 0.99, green: 0.74, blue: 0.18)).frame(width: 11.5, height: 11.5)
                        Circle().fill(Color(red: 0.16, green: 0.78, blue: 0.25)).frame(width: 11.5, height: 11.5)
                    }
                    .padding(.trailing, 4)

                    if let iconImage {
                        Image(nsImage: iconImage)
                            .resizable()
                            .frame(width: 32, height: 32)
                    }

                    VStack(alignment: .leading, spacing: 1) {
                        HStack(spacing: 7) {
                            Text("CCMonitor")
                                .font(.system(size: 14.5, weight: .bold))
                                .foregroundStyle(.white)
                            StatusTag(text: "环境安全", level: .ok)
                        }
                        Text("触发：实时哨兵巡检 · 15s 零流量心跳巡检中 · 隐私打码已开启")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.white.opacity(0.62))
                    }

                    Spacer()

                    HStack(spacing: 7) {
                        pillButton("哨兵开启", icon: "dot.radiowaves.left.and.right", fg: Color(red: 0.25, green: 0.90, blue: 0.55))
                        pillButton("已隐藏 IP", icon: "eye.slash.fill")
                        pillButton("切断 CLI 联网", icon: "wifi.slash", bg: Color(red: 0.85, green: 0.20, blue: 0.22).opacity(0.85))
                        pillButton("一键修复", icon: "wand.and.stars", bg: Color.white.opacity(0.06), fg: .white.opacity(0.5))
                        pillButton("重新检测", icon: "arrow.clockwise")
                        pillButton("中文", icon: "globe")
                    }
                }
                .padding(.horizontal, 18)
                .padding(.vertical, 13)
                .background(Color.white.opacity(0.055))
                .overlay(alignment: .bottom) {
                    Rectangle().fill(Color.white.opacity(0.10)).frame(height: 0.8)
                }

                // 面板主体内容
                VStack(spacing: 12) {
                    // 第 1 排：三出口并排英雄卡
                    HStack(spacing: 12) {
                        heroCard(title: "中国出口 IPv4", icon: "network", flag: "🇨🇳", ip: "114.114.*.*", geo: "中国 · 上海 · 中国电信直连分流", emphasized: false)
                        heroCard(title: "Cloudflare 出口 IP", icon: "cloud.fill", flag: "🇺🇸", ip: "198.51.*.*", geo: "美国 · 加利福尼亚 · 洛杉矶 · AT&T", emphasized: false)
                        heroCard(title: "Claude AI 出口 IP", icon: "sparkles", flag: "🇺🇸", ip: "198.51.*.*", geo: "美国 · 加利福尼亚 · 洛杉矶 · AT&T Internet", emphasized: true)
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    // 第 2 排：信任评分 + IP 属性 + 安全检测
                    HStack(spacing: 12) {
                        card {
                            CardSectionHeader("Claude AI 信任评分 (Trust Score)", icon: "gauge.with.dots.needle.67percent")
                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                Text("97")
                                    .font(.system(size: 34, weight: .heavy, design: .rounded))
                                    .foregroundStyle(Color(red: 0.16, green: 0.82, blue: 0.46))
                                StatusTag(text: "极度纯净", level: .ok)
                            }
                            Text("该 IP 信誉极好 · 原生家庭住宅宽带")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.white.opacity(0.65))
                            ZStack(alignment: .leading) {
                                Capsule()
                                    .fill(LinearGradient(colors: [.red, .orange, .yellow, .green], startPoint: .leading, endPoint: .trailing))
                                    .frame(height: 7)
                                Circle()
                                    .fill(.white)
                                    .frame(width: 13, height: 13)
                                    .offset(x: 278)
                            }
                            .padding(.vertical, 3)
                            Spacer(minLength: 0)
                            MetricRow(label: "Claude 支持地区") {
                                StatusTag(text: "正常支持 (US)", level: .ok)
                            }
                        }

                        card {
                            CardSectionHeader("Claude AI 出口 IP 属性", icon: "building.2.crop.circle")
                            MetricRow(label: "国家 / 地区") { Text("🇺🇸 美国").font(.system(size: 12, weight: .medium)) }
                            MetricRow(label: "城市") { Text("California · Los Angeles").font(.system(size: 12, weight: .medium)) }
                            MetricRow(label: "IP 属性") {
                                HStack(spacing: 4) {
                                    StatusTag(text: "家庭住宅 IP", level: .ok)
                                    Text("(ISP)").font(.system(size: 11)).foregroundStyle(.secondary)
                                }
                            }
                            MetricRow(label: "ASN") { Text("AS7018").font(.system(size: 12, weight: .medium, design: .monospaced)) }
                            MetricRow(label: "运营商") { Text("AT&T Internet").font(.system(size: 12)) }
                        }

                        card {
                            CardSectionHeader("Claude AI 出口 IP 安全检测", icon: "lock.shield")
                            MetricRow(label: "VPN") { StatusTag(text: "未检测到", level: .ok) }
                            MetricRow(label: "代理 (Proxy)") { StatusTag(text: "未检测到", level: .ok) }
                            MetricRow(label: "Tor 节点") { StatusTag(text: "未检测到", level: .ok) }
                            MetricRow(label: "机器人 (Crawler)") { StatusTag(text: "否", level: .ok) }
                            MetricRow(label: "历史滥用记录") { StatusTag(text: "无记录", level: .ok) }
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    // 第 3 排：可用性延迟 + DNS 泄露 + WebRTC UDP 泄露
                    HStack(spacing: 12) {
                        card {
                            CardSectionHeader("Claude 可用性与延迟", icon: "bolt.horizontal.circle")
                            latencyRow("api.anthropic.com", ms: 148)
                            latencyRow("claude.ai", ms: 162)
                            latencyRow("anthropic.com", ms: 155)
                        }

                        card {
                            CardSectionHeader("DNS 泄露检测", icon: "magnifyingglass.circle")
                            MetricRow(label: "状态") { StatusTag(text: "未检测到泄露", level: .ok) }
                            MetricRow(label: "隧道 Fake-IP") { StatusTag(text: "已接管 (198.18.*)", level: .ok) }
                            MetricRow(label: "DNS 出口 IP") { Text(verbatim: "🇺🇸 198.51.*.*").font(.system(size: 12, design: .monospaced)) }
                            MetricRow(label: "解析服务商") { Text("Cloudflare DoH (Tunnel)").font(.system(size: 11.5)).foregroundStyle(.secondary) }
                        }

                        card {
                            CardSectionHeader("WebRTC / UDP 泄露检测", icon: "dot.radiowaves.left.and.right")
                            MetricRow(label: "状态") { StatusTag(text: "未检测到泄露", level: .ok) }
                            MetricRow(label: "UDP 出口 IP") { Text(verbatim: "198.51.*.*").font(.system(size: 12, design: .monospaced)) }
                            MetricRow(label: "结论") { Text("STUN 4 节点交叉验证与 Claude 出口一致").font(.system(size: 11.5)).foregroundStyle(.secondary) }
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    // 第 4 排：本地 Claude Code CLI 体检 + 本机防漏与环境一致性
                    HStack(spacing: 12) {
                        card {
                            CardSectionHeader("本地 Claude Code CLI 专项体检", icon: "terminal.fill")
                            MetricRow(label: "CLI 二进制与版本") { StatusTag(text: "2.1.12 (Claude Code)", level: .ok) }
                            MetricRow(label: "安装方式与路径") { Text("native · ~/.local/bin/claude").font(.system(size: 11.5, design: .monospaced)).foregroundStyle(.secondary) }
                            MetricRow(label: "多渠道安装冲突") { StatusTag(text: "单一来源无冲突", level: .ok) }
                            MetricRow(label: "账号登录与联网闸门") {
                                HStack(spacing: 6) {
                                    StatusTag(text: "已登录", level: .ok)
                                    StatusTag(text: "允许联网 · 活跃 1 个", level: .ok)
                                }
                            }
                            MetricRow(label: "userID / machineID") { Text("a8f3920c…81e4d2 · f4190bc8…ef7721").font(.system(size: 11, design: .monospaced)).foregroundStyle(.secondary) }
                            MetricRow(label: "环境变量覆盖审计") { StatusTag(text: "无覆盖 · 纯净走系统隧道", level: .ok) }
                        }

                        card {
                            CardSectionHeader("macOS / Windows 本机防漏与一致性", icon: "desktopcomputer")
                            MetricRow(label: "代理内核 & TUN 网卡") {
                                HStack(spacing: 6) {
                                    StatusTag(text: "Clash Verge 运行中", level: .ok)
                                    StatusTag(text: "TUN 在线 (198.18.*)", level: .ok)
                                }
                            }
                            MetricRow(label: "置顶路由与 STUN 规则") { StatusTag(text: "Claude 域名与 STUN 端口均已置顶", level: .ok) }
                            MetricRow(label: "内置 Clash 黄金标准方案") { StatusTag(text: "6 / 6 支柱已完整启用", level: .ok) }
                            MetricRow(label: "时区与出口一致性") { StatusTag(text: "时区一致 (America/Los_Angeles)", level: .ok) }
                            MetricRow(label: "浏览器语言 (网页 / OAuth)") { StatusTag(text: "语言一致 (EN) · Chrome: en-US", level: .ok) }
                            MetricRow(label: "Wi-Fi IPv6 旁路防护") { StatusTag(text: "已关闭 IPv6", level: .ok) }
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
                .padding(16)
            }
            .frame(width: 1052)
            .background(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .fill(Color(red: 0.07, green: 0.10, blue: 0.18).opacity(0.92))
            )
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(
                        LinearGradient(
                            colors: [Color.white.opacity(0.26), Color.white.opacity(0.07)],
                            startPoint: .top,
                            endPoint: .bottom
                        ),
                        lineWidth: 1.1
                    )
            )
            .shadow(color: .black.opacity(0.55), radius: 30, x: 0, y: 18)
        }
    }

    private func heroCard(title: String, icon: String, flag: String, ip: String, geo: String, emphasized: Bool) -> some View {
        card(emphasized: emphasized) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(emphasized ? Color(red: 0.16, green: 0.82, blue: 0.46) : .secondary)
                Text(title)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Image(systemName: "doc.on.doc")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
            }
            HStack(alignment: .firstTextBaseline, spacing: 7) {
                Text(flag).font(.system(size: 18))
                Text(ip)
                    .font(.system(size: 19, weight: .bold, design: .monospaced))
                    .foregroundStyle(.white)
            }
            Text(geo)
                .font(.system(size: 11.5))
                .foregroundStyle(.white.opacity(0.64))
                .lineLimit(1)
        }
    }

    private func latencyRow(_ host: String, ms: Int) -> some View {
        MetricRow(label: host) {
            HStack(spacing: 6) {
                StatusTag(text: "正常", level: .ok)
                Text("\(ms) ms")
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
        }
    }
}

@main
struct ScreenshotCLI {
    static func main() {
        MainActor.assumeIsolated {
            _ = NSApplication.shared
            let args = CommandLine.arguments
            let outPath = args.count > 1 ? args[1] : "cli-monitor/assets/panel-preview.png"
            let iconPath = args.count > 2 ? args[2] : "cli-monitor/assets/icon-2048.png"
            ReadmeScreenshotGenerator.render(outputPath: outPath, iconPath: iconPath)
        }
    }
}
