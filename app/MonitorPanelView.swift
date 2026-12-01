import SwiftUI

struct MonitorPanelView: View {
    @ObservedObject var vm: MonitorViewModel
    @State private var showStatusLegendSheet = false

    private var preferredScheme: ColorScheme? {
        switch vm.appearanceMode {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }

    var body: some View {
        ZStack {
            UnderWindowBlurView()
                .ignoresSafeArea()

            LinearGradient(
                colors: [
                    GlassPalette.color(for: vm.overallHealth).opacity(0.08),
                    Color.cyan.opacity(0.04),
                    Color.indigo.opacity(0.05),
                ],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            .ignoresSafeArea()

            VStack(spacing: 0) {
                AdaptiveGlassContainer(spacing: 10) {
                    topHeaderBar
                        .padding(.horizontal, 18)
                        .padding(.top, 8)
                        .padding(.bottom, 12)
                }
                .background(.ultraThinMaterial)
                .overlay(alignment: .bottom) {
                    Divider().opacity(0.35)
                }
                .zIndex(20)

                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        alertBannersSection
                        AdaptiveGlassContainer(spacing: 12) { heroIPRow }
                        AdaptiveGlassContainer(spacing: 12) { riskAndPurityRow }
                        AdaptiveGlassContainer(spacing: 12) { availabilityAndLeakRow }
                        AdaptiveGlassContainer(spacing: 12) { cliAndHostAuditRow }
                        AdaptiveGlassContainer(spacing: 12) { clashStandardCard }
                        AdaptiveGlassContainer(spacing: 12) { repairPlanCard }
                        AdaptiveGlassContainer(spacing: 12) { ipHistoryCard }
                    }
                    .padding(18)
                }
                .scrollClipDisabled(false)
                .clipped()
            }
        }
        .frame(minWidth: 960, idealWidth: 1040, minHeight: 680, idealHeight: 810)
        .preferredColorScheme(preferredScheme)
        .sheet(isPresented: $vm.showRepairSheet) {
            RepairChecklistSheet(vm: vm)
                .preferredColorScheme(preferredScheme)
        }
        .sheet(isPresented: $showStatusLegendSheet) {
            StatusLegendSheet(currentHealth: vm.overallHealth, lang: vm.language)
                .preferredColorScheme(preferredScheme)
        }
    }

    // MARK: - 1. 顶部液态玻璃工具栏（支持中英即时切换）

    private var topHeaderBar: some View {
        HStack(spacing: 9) {
            HStack(spacing: 10) {
                Image(nsImage: AppIconLoader.image)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: 34, height: 34)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))

                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 6) {
                        Text("CCMonitor")
                            .font(.system(size: 15, weight: .bold))
                        overallHealthPill
                        Button {
                            showStatusLegendSheet = true
                        } label: {
                            Image(systemName: "questionmark.circle")
                                .font(.system(size: 13.5, weight: .medium))
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .help(vm.tr("View 5 health states & menu bar icon legend", "查看 5 种环境状态与顶部菜单栏图标说明"))
                    }
                    Text(headerSubtitle)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 10)

            // 实时哨兵巡检菜单
            Menu {
                Text(vm.sentinelEnabled
                    ? vm.tr("Real-Time Sentinel: Active", "实时哨兵运行中")
                    : vm.tr("Real-Time Sentinel: Paused", "实时哨兵已暂停"))
                Text(vm.tr(
                    "Events: NIC / Wi-Fi / TUN · Sleep Wake · Timezone · Node Switch",
                    "监听：网卡/Wi-Fi/TUN · 休眠唤醒 · 时区 · 换节点"
                ))
                Text(vm.tr(
                    "Timers: 15s Offline Heartbeat · 5m Lightweight Trace",
                    "定时：15s 零流量本机心跳 · 5m 轻量出口核验"
                ))
                if let hb = vm.lastSentinelHeartbeatAt {
                    Text(vm.tr("Last Heartbeat: \(formatShortTime(hb))", "最近心跳：\(formatShortTime(hb))"))
                }
                Divider()
                Button {
                    vm.sentinelEnabled.toggle()
                } label: {
                    Text(vm.sentinelEnabled
                        ? vm.tr("Pause Background Sentinel", "暂停后台自动巡检")
                        : vm.tr("Resume Background Sentinel", "开启后台自动巡检"))
                }
                Button {
                    vm.sendTestAlert()
                } label: {
                    Text(vm.tr("Send Test Alert Notification", "发送一次测试告警通知"))
                }
            } label: {
                HStack(spacing: 5) {
                    Circle()
                        .fill(vm.sentinelEnabled ? Color.green : Color.secondary.opacity(0.5))
                        .frame(width: 7, height: 7)
                    Text(vm.sentinelEnabled
                        ? vm.tr("Sentinel On", "哨兵开启")
                        : vm.tr("Sentinel Off", "哨兵暂停"))
                        .font(.system(size: 12, weight: .medium))
                }
            }
            .menuStyle(.button)
            .adaptiveGlassButton()
            .help(vm.tr("Real-time network, timezone & proxy node sentinel", "实时监测网络/时区/节点变化并即时告警"))

            Button {
                vm.maskIPs.toggle()
            } label: {
                Label(
                    vm.maskIPs ? vm.tr("IP Hidden", "已隐藏 IP") : vm.tr("Hide IP", "隐藏 IP"),
                    systemImage: vm.maskIPs ? "eye.slash.fill" : "eye"
                )
                .font(.system(size: 12, weight: .medium))
            }
            .adaptiveGlassButton()

            let isNetBlocked = vm.netblock.applied || vm.netblock.blockedInFile
            Button {
                vm.toggleNetblock()
            } label: {
                Label(
                    isNetBlocked ? vm.tr("Restore CLI", "恢复 CLI 联网") : vm.tr("Cut CLI Net", "切断 CLI 联网"),
                    systemImage: isNetBlocked ? "network" : "wifi.slash"
                )
                .font(.system(size: 12, weight: .semibold))
            }
            .adaptiveGlassButton(prominent: true)
            .tint(isNetBlocked ? .orange : .red.opacity(0.82))
            .disabled(vm.netblock.busy || vm.fixBusy)

            let pendingCount = vm.repairPlanItems.filter(\.needsFix).count
            let canFix = !vm.hostAuditLoading && pendingCount > 0 && !vm.fixBusy && !vm.netblock.busy && !vm.standardBusy
            if canFix {
                Button {
                    vm.showRepairSheet = true
                } label: {
                    Label(vm.tr("Quick Fix (\(pendingCount))", "一键修复 (\(pendingCount))"), systemImage: "wand.and.stars")
                        .font(.system(size: 12, weight: .semibold))
                }
                .adaptiveGlassButton(prominent: true)
                .tint(.blue)
            } else {
                Button {
                    vm.showRepairSheet = true
                } label: {
                    Label(
                        vm.fixBusy ? vm.tr("Fixing…", "修复中…") : vm.tr("Quick Fix", "一键修复"),
                        systemImage: "wand.and.stars"
                    )
                    .font(.system(size: 12, weight: .medium))
                }
                .adaptiveGlassButton()
                .disabled(true)
                .opacity(0.5)
            }

            Button {
                vm.refreshAll()
            } label: {
                HStack(spacing: 5) {
                    if vm.isRefreshing {
                        ProgressView()
                            .controlSize(.mini)
                            .scaleEffect(0.85)
                    } else {
                        Image(systemName: "arrow.clockwise")
                            .font(.system(size: 11.5, weight: .medium))
                    }
                    Text(vm.isRefreshing ? vm.tr("Checking…", "检测中…") : vm.tr("Re-check", "重新检测"))
                        .font(.system(size: 12, weight: .medium))
                }
            }
            .adaptiveGlassButton()
            .disabled(vm.fixBusy || vm.isRefreshing)

            // 语言即时切换菜单 (English / 简体中文)
            Menu {
                ForEach(AppLanguage.allCases, id: \.rawValue) { lang in
                    Button {
                        vm.language = lang
                    } label: {
                        if vm.language == lang {
                            Label(lang.displayName, systemImage: "checkmark")
                        } else {
                            Text(lang.displayName)
                        }
                    }
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "globe")
                        .font(.system(size: 11.5, weight: .medium))
                    Text(vm.language.shortBadge)
                        .font(.system(size: 11.5, weight: .semibold))
                }
            }
            .menuStyle(.button)
            .adaptiveGlassButton()
            .help("Switch Language / 切换界面语言")

            // 外观模式切换菜单
            Menu {
                ForEach(AppearanceMode.allCases, id: \.rawValue) { mode in
                    Button {
                        vm.appearanceMode = mode
                    } label: {
                        if vm.appearanceMode == mode {
                            Label(mode.label(in: vm.language), systemImage: "checkmark")
                        } else {
                            Text(mode.label(in: vm.language))
                        }
                    }
                }
            } label: {
                Image(systemName: appearanceIcon)
                    .font(.system(size: 12.5, weight: .medium))
            }
            .menuStyle(.button)
            .adaptiveGlassButton()
            .help(vm.tr("Switch Appearance", "切换外观模式"))
        }
    }

    private var overallHealthPill: some View {
        let color = GlassPalette.color(for: vm.overallHealth)
        return Text(vm.overallHealth.title(in: vm.language))
            .font(.system(size: 11, weight: .bold))
            .foregroundStyle(color)
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(color.opacity(0.15), in: Capsule())
    }

    private var headerSubtitle: String {
        if vm.fixBusy || vm.netblock.busy || vm.standardBusy, !vm.actionBanner.isEmpty {
            return vm.actionBanner
        }
        if let ts = vm.lastCheckedAt {
            let hbText = vm.sentinelEnabled
                ? vm.tr("15s heartbeat active", "15s 心跳巡检中")
                : vm.tr("Sentinel paused", "哨兵已暂停")
            return vm.tr(
                "Trigger: \(vm.localizedTriggerReason) · Updated \(formatShortTime(ts)) · \(hbText)",
                "触发：\(vm.localizedTriggerReason) · 更新于 \(formatShortTime(ts)) · \(hbText)"
            )
        }
        return vm.tr(
            "Probing 3-way split exits & local Claude Code CLI environment…",
            "以本地 Claude Code CLI 为基准 · 正在并发探测分流与环境…"
        )
    }

    private func formatShortTime(_ date: Date) -> String {
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss"
        return fmt.string(from: date)
    }

    private var appearanceIcon: String {
        switch vm.appearanceMode {
        case .system: return "circle.lefthalf.filled"
        case .light: return "sun.max.fill"
        case .dark: return "moon.fill"
        }
    }

    // MARK: - 条件风险横幅与操作提示

    @ViewBuilder
    private var alertBannersSection: some View {
        if !vm.actionBanner.isEmpty && !vm.fixBusy && !vm.netblock.busy {
            GlassCard(tint: Color.blue.opacity(0.12), cornerRadius: 14, padding: 11, equalHeight: false) {
                HStack(spacing: 8) {
                    Image(systemName: "info.circle.fill")
                        .foregroundStyle(.blue)
                    Text(vm.actionBanner)
                        .font(.system(size: 12.5, weight: .medium))
                    Spacer()
                    Button(vm.tr("Dismiss", "关闭")) { vm.dismissActionBanner() }
                        .font(.system(size: 11))
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                }
            }
        }

        if vm.clashHasNoSubscription {
            let noSubImported = vm.clashSubscriptionCount == 0
            GlassCard(tint: Color.orange.opacity(0.22), cornerRadius: 14, padding: 13, equalHeight: false) {
                HStack(alignment: .top, spacing: 11) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(.orange)
                        .padding(.top, 1)

                    VStack(alignment: .leading, spacing: 5) {
                        Text(noSubImported
                            ? vm.tr("Clash Verge Has No Subscription Imported", "Clash Verge 尚未导入任何代理订阅")
                            : vm.tr("Clash Verge Has No Active Subscription Selected", "Clash Verge 尚未选中任何代理订阅")
                        )
                        .font(.system(size: 13, weight: .bold))

                        Text(noSubImported
                            ? vm.tr(
                                "Your Clash Verge has no proxy subscription yet, so routing rules, 15 pinned Claude domains, STUN port locks, and exit checks cannot take effect (Quick Fix cannot bypass this prerequisite). Open Clash Verge → Profiles, import & select a subscription, then click Re-check.",
                                "检测到你的 Clash Verge 里还没有导入代理订阅，这会导致代理分流、15 域名置顶、STUN 端口封堵及出口检测等多项均无法处理（继续点一键修复也无法生效）。请先打开 Clash Verge → 左侧「订阅」导入并选中一个节点订阅，再点「重新检测」。"
                            )
                            : vm.tr(
                                "Your Clash Verge currently has no subscription selected (current: null), so routing rules, 15 pinned domains, and STUN locks are not loaded by the core. Open Clash Verge → Profiles, click a subscription to activate it, then click Re-check.",
                                "检测到你的 Clash Verge 当前未选中任何订阅，内核处于空规则状态，因此分流、15 域名置顶与 STUN 端口封堵均无法加载生效。请先打开 Clash Verge → 左侧「订阅」点击启用一个订阅，再点「重新检测」。"
                            )
                        )
                        .font(.system(size: 12))
                        .foregroundStyle(.primary.opacity(0.88))
                        .fixedSize(horizontal: false, vertical: true)

                        HStack(spacing: 8) {
                            Button {
                                vm.openClashVerge()
                            } label: {
                                Label(vm.tr("Open Clash Verge", "打开 Clash Verge"), systemImage: "arrow.up.forward.app")
                                    .font(.system(size: 11.5, weight: .semibold))
                            }
                            .adaptiveGlassButton(prominent: true)
                            .tint(.orange)
                            .controlSize(.small)

                            Button {
                                vm.refreshAll(reason: "选中订阅后复检")
                            } label: {
                                Label(vm.tr("Done, Re-check Now", "我已选好，重新检测"), systemImage: "arrow.clockwise")
                                    .font(.system(size: 11.5, weight: .medium))
                            }
                            .adaptiveGlassButton()
                            .controlSize(.small)
                            .disabled(vm.isRefreshing)
                        }
                        .padding(.top, 2)
                    }
                    Spacer(minLength: 0)
                }
            }
        }

        if vm.trustResult.isRestricted, let regionName = vm.trustResult.restrictedRegionName {
            GlassCard(tint: Color.red.opacity(0.20), cornerRadius: 14, padding: 12, equalHeight: false) {
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.octagon.fill")
                        .font(.system(size: 16))
                        .foregroundStyle(.red)
                    Text(vm.tr(
                        "Claude AI exit is in a restricted region (\(regionName)) — high account ban risk! Switch proxy nodes before launching Claude Code CLI.",
                        "当前 Claude AI 出口位于受限区域（\(regionName)），极易触发账号风控封禁，请先切换代理节点后再使用 Claude Code CLI。"
                    ))
                    .font(.system(size: 12.5, weight: .semibold))
                }
            }
        }

        if vm.hasIPv6Environment {
            GlassCard(tint: Color.orange.opacity(0.16), cornerRadius: 14, padding: 12, equalHeight: false) {
                HStack(spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 15))
                        .foregroundStyle(.orange)
                    Text(vm.tr(
                        "IPv6 environment detected (or Wi-Fi IPv6 is enabled). IPv6 is not recommended for Claude Code — click 'Quick Fix' above to disable IPv6.",
                        "检测到当前处于 IPv6 环境（或本机 Wi-Fi IPv6 未关闭）。不建议在 IPv6 下访问 Claude Code，可点击右上角「一键修复」查看修复项并关闭 IPv6。"
                    ))
                    .font(.system(size: 12.5, weight: .medium))
                }
            }
        }
    }

    // MARK: - 2. 上区：三出口 IP 并排等高英雄卡片

    private var heroIPRow: some View {
        HStack(alignment: .top, spacing: 12) {
            heroIPCard(
                title: vm.tr("China Direct IPv4", "中国出口 IPv4"),
                icon: "network",
                state: vm.chinaCard,
                fallbackFlag: "🇨🇳",
                emphasized: false
            )
            heroIPCard(
                title: vm.tr("Cloudflare Exit IP", "Cloudflare 出口 IP"),
                icon: "cloud.fill",
                state: vm.cloudflareCard,
                fallbackFlag: "☁️",
                emphasized: false
            )
            heroIPCard(
                title: vm.tr("Claude AI Exit IP", "Claude AI 出口 IP"),
                icon: "sparkles",
                state: vm.claudeCard,
                fallbackFlag: "🤖",
                emphasized: true
            )
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private func heroIPCard(
        title: String,
        icon: String,
        state: EndpointIPCardState,
        fallbackFlag: String,
        emphasized: Bool
    ) -> some View {
        GlassCard(
            tint: emphasized ? GlassPalette.color(for: vm.overallHealth).opacity(0.09) : nil,
            cornerRadius: 18,
            padding: 15
        ) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(emphasized ? GlassPalette.color(for: vm.overallHealth) : .secondary)
                Text(title)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                if let ip = state.ip, !ip.isEmpty {
                    Button {
                        vm.copyToPasteboard(ip)
                        vm.actionBanner = vm.tr("Copied \(title)", "已复制 \(title)")
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help(vm.tr("Copy Exit IP", "复制出口 IP"))
                }
            }

            if state.loading {
                SkeletonBar(width: 175, height: 22)
                    .padding(.vertical, 2)
                SkeletonBar(width: 210, height: 12)
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 7) {
                    Text(!state.countryCode.isEmpty ? RegionHelper.flagEmoji(for: state.countryCode) : fallbackFlag)
                        .font(.system(size: 18))
                    Text(verbatim: vm.formattedIP(state.ip))
                        .font(.system(size: 18, weight: .bold, design: .monospaced))
                        .foregroundStyle(state.ip == nil ? .secondary : .primary)
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                        .textSelection(.enabled)
                }
                let fallbackText = state.ip == nil
                    ? vm.tr("Exit unreachable", "未获取到该分流出口")
                    : vm.tr("Location unknown", "归属地未知")
                Text(state.geoSummary.isEmpty ? fallbackText : state.geoSummary)
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .help(state.geoSummary)
            }
        }
    }

    // MARK: - 3. 下区第 1 排：信任评分 + IP 属性 + 安全检测（严格等高）

    private var riskAndPurityRow: some View {
        HStack(alignment: .top, spacing: 12) {
            trustScoreCard
            ipPropertiesCard
            ipSecurityCard
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private var trustScoreCard: some View {
        let eval = vm.trustResult
        let scoreColor = GlassPalette.color(for: eval.tier)
        return GlassCard {
            CardSectionHeader(vm.tr("Claude AI Trust Score", "Claude AI 信任评分 (Trust Score)"), icon: "gauge.with.dots.needle.67percent")

            if vm.riskLoading && vm.claudeCard.loading {
                SkeletonBar(width: 90, height: 34)
                SkeletonBar(width: 200, height: 12)
                Spacer(minLength: 0)
            } else {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(eval.score.map(String.init) ?? "—")
                        .font(.system(size: 36, weight: .heavy, design: .rounded))
                        .foregroundStyle(eval.score == nil ? .secondary : scoreColor)
                    StatusTag(
                        text: eval.badgeText,
                        level: eval.isRestricted ? .danger : (eval.score == nil ? .neutral : (eval.tier == .safe ? .ok : (eval.tier == .info ? .info : (eval.tier == .warn ? .warn : .danger))))
                    )
                }

                Text(eval.caption)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)

                VStack(spacing: 4) {
                    GeometryReader { geo in
                        let progress = CGFloat(eval.score ?? 0) / 100.0
                        ZStack(alignment: .leading) {
                            Capsule()
                                .fill(
                                    LinearGradient(
                                        colors: [.red, .orange, .yellow, .green],
                                        startPoint: .leading,
                                        endPoint: .trailing
                                    )
                                )
                                .frame(height: 8)
                                .opacity(eval.score == nil ? 0.25 : 0.88)

                            if eval.score != nil {
                                Circle()
                                    .fill(.white)
                                    .frame(width: 14, height: 14)
                                    .shadow(color: .black.opacity(0.28), radius: 2, y: 1)
                                    .offset(x: max(0, min(geo.size.width - 14, geo.size.width * progress - 7)))
                            }
                        }
                    }
                    .frame(height: 14)

                    HStack {
                        Text(vm.tr("0 High Risk", "0 高危"))
                        Spacer()
                        Text("25")
                        Spacer()
                        Text("50")
                        Spacer()
                        Text("75")
                        Spacer()
                        Text(vm.tr("100 Trusted", "100 可信"))
                    }
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                }
                .padding(.top, 2)

                Spacer(minLength: 0)

                Divider().opacity(0.2)

                MetricRow(label: vm.tr("Claude Region", "Claude 支持地区")) {
                    if eval.isRestricted {
                        StatusTag(text: vm.tr("Restricted", "受限区域"), level: .danger)
                    } else if vm.effectiveClaudeCountryCode.isEmpty {
                        StatusTag(text: vm.tr("Unknown", "未知"), level: .neutral)
                    } else {
                        StatusTag(
                            text: vm.tr("Supported (\(vm.effectiveClaudeCountryCode))", "正常支持 (\(vm.effectiveClaudeCountryCode))"),
                            level: .ok
                        )
                    }
                }
            }
        }
    }

    private var ipPropertiesCard: some View {
        let r = vm.riskReport
        return GlassCard {
            CardSectionHeader(vm.tr("Claude AI Exit IP Properties", "Claude AI 出口 IP 属性"), icon: "building.2.crop.circle")

            if vm.riskLoading && r == nil {
                ForEach(0..<5, id: \.self) { _ in SkeletonBar(width: 160, height: 13) }
            } else {
                MetricRow(label: vm.tr("Country / Region", "国家 / 地区")) {
                    let cc = vm.effectiveClaudeCountryCode
                    let localizedCountry = RegionHelper.countryDisplayName(for: cc, lang: vm.language)
                    let text = !localizedCountry.isEmpty ? localizedCountry : (r?.country ?? "")
                    Text(text.isEmpty ? vm.tr("Unknown", "未知") : "\(RegionHelper.flagEmoji(for: cc)) \(text)")
                        .font(.system(size: 12.5, weight: .medium))
                }
                MetricRow(label: vm.tr("City", "城市")) {
                    let city = [r?.region, r?.city].compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
                    Text(city.isEmpty ? vm.tr("Unknown", "未知") : city)
                        .font(.system(size: 12.5, weight: .medium))
                        .lineLimit(1)
                }
                MetricRow(label: vm.tr("IP Type", "IP 属性")) {
                    HStack(spacing: 5) {
                        if r?.isResidential == true {
                            StatusTag(text: vm.tr("Residential IP", "家庭住宅 IP"), level: .ok)
                        } else if r?.isResidential == false {
                            StatusTag(text: vm.tr("Datacenter IP", "机房 IP"), level: .warn)
                        } else {
                            StatusTag(text: vm.tr("Unknown", "未知"), level: .neutral)
                        }
                        if let ct = r?.companyType, !ct.isEmpty {
                            Text("(\(ct.uppercased()))")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                MetricRow(label: "ASN") {
                    Text((r?.asn.isEmpty == false) ? (r?.asn ?? "") : vm.tr("Unknown", "未知"))
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .textSelection(.enabled)
                }
                MetricRow(label: vm.tr("ISP / Org", "运营商")) {
                    let org = (r?.organization.isEmpty == false) ? (r?.organization ?? "") : (r?.isp ?? "")
                    Text(org.isEmpty ? vm.tr("Unknown", "未知") : org)
                        .font(.system(size: 12))
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .help(org)
                }
            }
        }
    }

    private var ipSecurityCard: some View {
        let r = vm.riskReport
        return GlassCard {
            CardSectionHeader(vm.tr("Claude AI Exit Security Audit", "Claude AI 出口 IP 安全检测"), icon: "lock.shield")

            if vm.riskLoading && r == nil {
                ForEach(0..<5, id: \.self) { _ in SkeletonBar(width: 140, height: 13) }
            } else {
                MetricRow(label: "VPN") {
                    BoolRiskBadge(
                        value: r?.isVpn,
                        positiveLabel: vm.tr("Detected", "检测到 VPN"),
                        negativeLabel: vm.tr("None", "未检测到")
                    )
                }
                MetricRow(label: vm.tr("Proxy", "代理 (Proxy)")) {
                    BoolRiskBadge(
                        value: r?.isProxy,
                        positiveLabel: vm.tr("Detected", "检测到代理"),
                        negativeLabel: vm.tr("None", "未检测到")
                    )
                }
                MetricRow(label: vm.tr("Tor Node", "Tor 节点")) {
                    BoolRiskBadge(
                        value: r?.isTor,
                        positiveLabel: vm.tr("Tor Exit", "Tor 出口"),
                        negativeLabel: vm.tr("None", "未检测到")
                    )
                }
                MetricRow(label: vm.tr("Bot / Crawler", "机器人 (Crawler)")) {
                    BoolRiskBadge(
                        value: r?.isCrawler,
                        positiveLabel: vm.tr("Yes", "是"),
                        negativeLabel: vm.tr("No", "否")
                    )
                }
                MetricRow(label: vm.tr("Abuse History", "历史滥用记录")) {
                    BoolRiskBadge(
                        value: r?.isAbuser,
                        positiveLabel: vm.tr("Flagged", "存在记录"),
                        negativeLabel: vm.tr("Clean", "无记录")
                    )
                }
            }
        }
    }

    // MARK: - 4. 下区第 2 排：可用性延迟 + DNS 泄露 + WebRTC UDP 泄露（严格等高）

    private var availabilityAndLeakRow: some View {
        HStack(alignment: .top, spacing: 12) {
            availabilityCard
            dnsLeakCard
            udpLeakCard
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private var availabilityCard: some View {
        GlassCard {
            CardSectionHeader(vm.tr("Claude Availability & Latency", "Claude 可用性与延迟"), icon: "bolt.horizontal.circle") {
                Button {
                    vm.refreshAvailabilityOnly()
                } label: {
                    Text(vm.availabilityLoading ? vm.tr("Pinging", "测速中") : vm.tr("Refresh", "刷新"))
                        .font(.system(size: 11, weight: .medium))
                }
                .adaptiveGlassButton()
                .controlSize(.small)
                .disabled(vm.availabilityLoading)
            }

            ForEach(vm.availabilityItems) { item in
                MetricRow(label: item.name) {
                    if vm.availabilityLoading && item.latencyMs == nil && !item.restrictedBlocked {
                        SkeletonBar(width: 72, height: 13)
                    } else if item.restrictedBlocked || !item.reachable {
                        StatusTag(text: vm.tr("Unreachable", "不可访问"), level: .danger)
                    } else if let ms = item.latencyMs {
                        HStack(spacing: 6) {
                            let lvl: CheckLevel = ms < 250 ? .ok : (ms < 500 ? .info : .warn)
                            let txt = ms < 250
                                ? vm.tr("Fast", "正常")
                                : (ms < 500 ? vm.tr("Good", "良好") : vm.tr("Slow", "较慢"))
                            StatusTag(text: txt, level: lvl)
                            Text("\(ms) ms")
                                .font(.system(size: 11.5, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
    }

    private var dnsLeakCard: some View {
        let d = vm.dnsReport
        return GlassCard {
            CardSectionHeader(vm.tr("DNS Leak Check", "DNS 泄露检测"), icon: "magnifyingglass.circle")

            if d.loading {
                SkeletonBar(width: 140, height: 14)
                SkeletonBar(width: 180, height: 13)
            } else {
                MetricRow(label: vm.tr("Status", "状态")) {
                    StatusTag(text: d.localizedStatusText(in: vm.language), level: d.level)
                }
                MetricRow(label: vm.tr("Fake-IP Tunnel", "隧道 Fake-IP")) {
                    StatusTag(
                        text: d.tunnelFakeIPActive
                            ? vm.tr("Hijacked (198.18.*)", "已接管 (198.18.*)")
                            : vm.tr("No Fake-IP Hit", "未命中 Fake-IP"),
                        level: d.tunnelFakeIPActive ? .ok : .warn
                    )
                }
                MetricRow(label: vm.tr("DNS Exit IP", "DNS 出口 IP")) {
                    if let rip = d.resolverIP {
                        Text(verbatim: "\(RegionHelper.flagEmoji(for: d.resolverCountryCode)) \(vm.formattedIP(rip))")
                            .font(.system(size: 12, design: .monospaced))
                    } else {
                        Text(vm.tr("Unexposed", "未暴露"))
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                }
                if !d.resolverISP.isEmpty {
                    MetricRow(label: vm.tr("Resolver ISP", "解析服务商")) {
                        Text(d.resolverISP)
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                }
            }
        }
    }

    private var udpLeakCard: some View {
        let u = vm.udpReport
        return GlassCard {
            CardSectionHeader(vm.tr("WebRTC / UDP Leak Check", "WebRTC / UDP 泄露检测"), icon: "dot.radiowaves.left.and.right")

            if u.loading {
                SkeletonBar(width: 140, height: 14)
                SkeletonBar(width: 180, height: 13)
            } else {
                MetricRow(label: vm.tr("Status", "状态")) {
                    StatusTag(text: u.localizedStatusText(in: vm.language), level: u.level)
                }
                MetricRow(label: vm.tr("UDP Exit IP", "UDP 出口 IP")) {
                    if u.exposedIPs.isEmpty {
                        Text(vm.tr("Zero UDP Exposure", "无公网 UDP 暴露"))
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    } else {
                        Text(verbatim: u.exposedIPs.map { vm.formattedIP($0) }.joined(separator: ", "))
                            .font(.system(size: 12, design: .monospaced))
                            .lineLimit(1)
                    }
                }
                MetricRow(label: vm.tr("Verdict", "结论")) {
                    Text(u.localizedDetail(in: vm.language))
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        }
    }

    // MARK: - 5. 下区第 3 排：本地 Claude Code CLI 专项体检 + macOS 本机一致性（严格等高）

    private var cliAndHostAuditRow: some View {
        HStack(alignment: .top, spacing: 12) {
            claudeCodeCLICard
            macOSHostAuditCard
        }
        .fixedSize(horizontal: false, vertical: true)
    }

    private var claudeCodeCLICard: some View {
        let h = vm.hostAudit
        return GlassCard {
            CardSectionHeader(vm.tr("Local Claude Code CLI Diagnostics", "本地 Claude Code CLI 专项体检"), icon: "terminal.fill")

            if vm.hostAuditLoading {
                ForEach(0..<6, id: \.self) { _ in SkeletonBar(width: 220, height: 13) }
            } else {
                MetricRow(label: vm.tr("CLI Binary & Version", "CLI 二进制与版本")) {
                    if h.cliFound {
                        StatusTag(text: h.cliVersion.isEmpty ? vm.tr("Installed", "已安装") : h.cliVersion, level: .ok)
                    } else {
                        StatusTag(text: vm.tr("claude not in PATH", "PATH 未找到 claude"), level: .danger)
                    }
                }

                MetricRow(label: vm.tr("Install Source & Path", "安装方式与路径")) {
                    let src = h.localizedInstallSource(in: vm.language)
                    let pathInfo = h.cliFound ? "\(src) · \(h.cliPath)" : vm.tr("Not Installed", "未安装")
                    Text(pathInfo)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(h.cliRealPath.isEmpty ? h.cliPath : h.cliRealPath)
                }

                MetricRow(label: vm.tr("Install Conflicts", "多渠道安装冲突")) {
                    if h.cliConflicts.isEmpty {
                        StatusTag(text: vm.tr("Single Source · Clean", "单一来源无冲突"), level: .ok)
                    } else {
                        StatusTag(
                            text: vm.tr("\(h.cliConflicts.count) Coexisting Copies", "发现 \(h.cliConflicts.count) 份并存"),
                            level: .warn
                        )
                    }
                }

                MetricRow(label: vm.tr("Auth & Credentials", "账号登录与凭证")) {
                    if h.cliLoggedIn {
                        let who = !h.cliAccountName.isEmpty
                            ? h.cliAccountName
                            : (!h.cliAccountEmail.isEmpty ? h.cliAccountEmail : vm.tr("Keychain Valid", "Keychain 已授权"))
                        HStack(spacing: 6) {
                            StatusTag(text: vm.tr("Logged In", "已登录"), level: .ok)
                            Text(who)
                                .font(.system(size: 12, weight: .medium))
                                .lineLimit(1)
                        }
                    } else {
                        StatusTag(text: vm.tr("Logged Out", "未登录 (logged out)"), level: .neutral)
                    }
                }

                MetricRow(label: vm.tr("Processes & Kill-Switch", "终端进程与联网闸门")) {
                    let blocked = vm.netblock.applied || vm.netblock.blockedInFile
                    HStack(spacing: 6) {
                        StatusTag(
                            text: blocked ? vm.tr("CLI Blocked", "联网已切断") : vm.tr("Network Allowed", "允许联网"),
                            level: blocked ? .warn : .ok
                        )
                        Text(vm.tr("Active: \(h.cliRunningCount)", "活跃进程 \(h.cliRunningCount) 个"))
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    }
                }

                Divider().opacity(0.2)

                MetricRow(label: "userID") {
                    idCopyBadge(value: h.userID, label: "userID")
                }
                MetricRow(label: "machineID") {
                    idCopyBadge(value: h.machineID, label: "machineID")
                }

                Divider().opacity(0.2)

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(vm.tr("Routing & Env Override Audit", "分流与环境变量覆盖审计"))
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(.secondary)
                        Spacer()
                        if vm.envFindings.isEmpty {
                            StatusTag(text: vm.tr("No Overrides · Pure Tunnel", "无覆盖 · 纯净走系统隧道"), level: .ok)
                        } else {
                            StatusTag(
                                text: vm.tr("\(vm.envFindings.count) Override(s)", "检测到 \(vm.envFindings.count) 项覆盖"),
                                level: .warn
                            )
                        }
                    }

                    ForEach(vm.envFindings) { item in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                StatusTag(text: item.source, level: item.level)
                                Text(item.key)
                                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                                Spacer()
                                Text(item.displayValue)
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Text(item.note)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                        .padding(7)
                        .background(.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                }
            }
        }
    }

    private func idCopyBadge(value: String, label: String) -> some View {
        Group {
            if value.isEmpty {
                Text(vm.tr("(Empty)", "（空）"))
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(.secondary)
            } else {
                HStack(spacing: 5) {
                    let short = value.count > 18 ? "\(value.prefix(8))…\(value.suffix(6))" : value
                    Text(short)
                        .font(.system(size: 11.5, design: .monospaced))
                        .help(value)
                    Button {
                        vm.copyToPasteboard(value)
                        vm.actionBanner = vm.tr("Copied \(label)", "已复制 \(label)")
                    } label: {
                        Image(systemName: "doc.on.doc")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
        }
    }

    private var macOSHostAuditCard: some View {
        let h = vm.hostAudit
        let tzVerdict = vm.timezoneVerdict
        let browserLangVerdict = vm.browserLanguageVerdict
        let machineLangVerdict = vm.machineLanguageVerdict
        return GlassCard {
            CardSectionHeader(vm.tr("macOS Host Anti-Leak & Consistency", "macOS 本机防漏与环境一致性"), icon: "desktopcomputer")

            if vm.hostAuditLoading {
                ForEach(0..<8, id: \.self) { _ in SkeletonBar(width: 220, height: 13) }
            } else {
                MetricRow(label: vm.tr("Proxy Core", "代理客户端内核")) {
                    StatusTag(
                        text: h.proxyAlive
                            ? vm.tr("\(h.proxyName) Running", "\(h.proxyName) 运行中")
                            : vm.tr("\(h.proxyName) Stopped", "\(h.proxyName) 未运行"),
                        level: h.proxyAlive ? .ok : .danger
                    )
                }

                MetricRow(label: vm.tr("TUN Virtual Interface", "TUN 虚拟网卡")) {
                    StatusTag(
                        text: h.tunUp
                            ? vm.tr("Active (198.18.*)", "在线接管 (198.18.*)")
                            : vm.tr("Offline (Direct Leak Risk)", "未在线（存在直连风险）"),
                        level: h.tunUp ? .ok : .danger
                    )
                }

                MetricRow(label: vm.tr("Pinned Routes & STUN Rules", "置顶路由与 STUN 规则")) {
                    StatusTag(text: h.localizedRulesDetail(in: vm.language), level: h.rulesPinned ? .ok : .warn)
                }

                MetricRow(label: vm.tr("Kill-Switch Daemon", "断网急停保镖")) {
                    StatusTag(text: h.localizedBodyguardState(in: vm.language), level: h.bodyguardAlive ? .ok : .neutral)
                }

                Divider().opacity(0.2)

                MetricRow(label: vm.tr("Timezone Consistency", "时区与出口一致性")) {
                    VStack(alignment: .trailing, spacing: 2) {
                        StatusTag(text: tzVerdict.summary, level: tzVerdict.level)
                        if !tzVerdict.detail.isEmpty {
                            Text(tzVerdict.detail)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.trailing)
                        }
                    }
                }

                MetricRow(label: vm.tr("Browser Language (Web / OAuth)", "浏览器语言（网页 / OAuth）")) {
                    VStack(alignment: .trailing, spacing: 2) {
                        StatusTag(text: browserLangVerdict.summary, level: browserLangVerdict.level)
                        if !browserLangVerdict.detail.isEmpty {
                            Text(browserLangVerdict.detail)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.trailing)
                        }
                        if browserLangVerdict.level == .warn {
                            Text(vm.tr("Manual: put English first in browser settings", "手动项：建议在浏览器语言设置中将英文置顶"))
                                .font(.system(size: 10.5))
                                .foregroundStyle(.tertiary)
                                .multilineTextAlignment(.trailing)
                        }
                    }
                }

                MetricRow(label: vm.tr("OS Language / Locale", "本机系统语言 / Locale")) {
                    VStack(alignment: .trailing, spacing: 2) {
                        StatusTag(text: machineLangVerdict.summary, level: machineLangVerdict.level)
                        if !machineLangVerdict.detail.isEmpty {
                            Text(machineLangVerdict.detail)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.trailing)
                        }
                        if machineLangVerdict.level == .warn {
                            Text(vm.tr("Manual: Quick Fix does not change OS language", "手动项：一键修复不修改系统语言（对齐浏览器即可）"))
                                .font(.system(size: 10.5))
                                .foregroundStyle(.tertiary)
                                .multilineTextAlignment(.trailing)
                        }
                    }
                }

                MetricRow(label: vm.tr("Wi-Fi IPv6 Bypass Guard", "Wi-Fi IPv6 旁路防护")) {
                    StatusTag(
                        text: h.ipv6Off ? vm.tr("IPv6 Disabled", "已关闭 IPv6") : vm.tr("IPv6 Enabled", "IPv6 未关闭"),
                        level: h.ipv6Off ? .ok : .warn
                    )
                }

                MetricRow(label: vm.tr("Hardware & Font Fingerprint", "硬件与字体指纹")) {
                    let hasCJK = !h.cjkFonts.isEmpty
                    let vmStr = h.localizedVmStatus(in: vm.language)
                    if h.isVirtualMachine {
                        StatusTag(text: vmStr, level: .warn)
                    } else if hasCJK {
                        StatusTag(
                            text: vm.tr("\(vmStr) · \(h.cjkFonts.count) CJK Font(s)", "\(vmStr) · 含 \(h.cjkFonts.count) 款中文办公字体"),
                            level: .info
                        )
                    } else {
                        StatusTag(
                            text: vm.tr("\(vmStr) · Clean Fonts", "\(vmStr) · 无额外地区字体"),
                            level: .ok
                        )
                    }
                }
            }
        }
    }

    // MARK: - 5a. 内置 Clash 黄金标准分流防漏方案卡片（6 大支柱）

    private var clashStandardCard: some View {
        let std = vm.clashStandard
        let pillars = std.pillars(in: vm.language)
        return GlassCard(equalHeight: false) {
            CardSectionHeader(
                vm.tr("Built-in Clash Gold-Standard Anti-Leak Profile (6 Pillars)", "内置 Clash 黄金标准分流防漏方案（6 大支柱）"),
                icon: "shield.checkered"
            ) {
                HStack(spacing: 8) {
                    if vm.hostAuditLoading {
                        SkeletonBar(width: 90, height: 14)
                    } else if std.isFullyApplied {
                        StatusTag(text: vm.tr("6 / 6 Active", "6 / 6 已完整启用"), level: .ok)
                    } else {
                        StatusTag(text: vm.tr("\(std.enabledCount) / 6 Active", "已启用 \(std.enabledCount) / 6 项"), level: .warn)
                    }

                    let canApplyStd = !vm.hostAuditLoading && !std.isFullyApplied && !vm.standardBusy && !vm.fixBusy && !vm.netblock.busy
                    if canApplyStd {
                        Button {
                            vm.applyClashStandard()
                        } label: {
                            Label(
                                vm.tr("Apply Standard Profile", "一键套用此标准方案"),
                                systemImage: "sparkles.rectangle.stack"
                            )
                            .font(.system(size: 11.5, weight: .semibold))
                        }
                        .adaptiveGlassButton(prominent: true)
                        .tint(.indigo)
                        .controlSize(.small)
                    } else {
                        Button {} label: {
                            Label(
                                vm.standardBusy
                                    ? vm.tr("Deploying…", "正在部署…")
                                    : (std.isFullyApplied ? vm.tr("Standard Active", "标准方案已生效") : vm.tr("Checking…", "检测中…")),
                                systemImage: "sparkles.rectangle.stack"
                            )
                            .font(.system(size: 11.5, weight: .medium))
                        }
                        .adaptiveGlassButton()
                        .controlSize(.small)
                        .disabled(true)
                        .opacity(0.5)
                    }
                }
            }

            Text(vm.tr(
                "After importing your proxy subscription in Clash Verge, click 'Apply Standard Profile' to automatically deploy fail-closed groups, STUN port locks, dual-stack Split-DNS, and clean domestic split-tunneling (existing configs backed up to ~/.claude-cli-monitor/backups/):",
                "新电脑安装 Clash Verge 并导入订阅后，点「一键套用此标准方案」即可自动写入整套防直连逃逸、STUN 端口封堵、双栈防污染 DNS 与国内外精准分流规则（保留原有自定义直连项并自动备份到 ~/.claude-cli-monitor/backups/）："
            ))
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)
            .fixedSize(horizontal: false, vertical: true)

            if vm.clashHasNoSubscription {
                NoSubscriptionInlineHintView(vm: vm)
            }

            VStack(spacing: 8) {
                ForEach(0..<3, id: \.self) { rowIdx in
                    HStack(alignment: .top, spacing: 10) {
                        ForEach(0..<2, id: \.self) { colIdx in
                            let item = pillars[rowIdx * 2 + colIdx]
                            HStack(alignment: .top, spacing: 8) {
                                Image(systemName: item.enabled ? "checkmark.circle.fill" : "exclamationmark.circle.fill")
                                    .font(.system(size: 13.5))
                                    .foregroundStyle(item.enabled ? Color.green : Color.orange)
                                    .padding(.top, 1)

                                VStack(alignment: .leading, spacing: 2) {
                                    Text(item.title)
                                        .font(.system(size: 12, weight: .semibold))
                                    Text(item.subtitle)
                                        .font(.system(size: 11))
                                        .foregroundStyle(.secondary)
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                                Spacer(minLength: 0)
                            }
                            .padding(10)
                            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                            .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 11, style: .continuous)
                                    .strokeBorder(item.enabled ? Color.green.opacity(0.18) : Color.orange.opacity(0.28), lineWidth: 0.7)
                            )
                        }
                    }
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
    }

    // MARK: - 5b. 一键修复完整工作清单卡片（5 项）

    private var repairPlanCard: some View {
        let items = vm.repairPlanItems
        let pendingCount = items.filter(\.needsFix).count
        return GlassCard(equalHeight: false) {
            CardSectionHeader(
                vm.tr("Quick Fix Transparent Checklist (5 Steps)", "一键修复工作内容清单（共 5 项）"),
                icon: "wand.and.stars"
            ) {
                HStack(spacing: 8) {
                    if vm.hostAuditLoading {
                        SkeletonBar(width: 90, height: 14)
                    } else if pendingCount > 0 {
                        StatusTag(text: vm.tr("\(pendingCount) Pending", "\(pendingCount) 项待修复"), level: .warn)
                    } else {
                        StatusTag(text: vm.tr("All Ready", "全部已就绪"), level: .ok)
                    }
                    let canRunFix = !vm.hostAuditLoading && pendingCount > 0 && !vm.fixBusy && !vm.netblock.busy && !vm.standardBusy
                    if canRunFix {
                        Button {
                            vm.runOneClickFix()
                        } label: {
                            Text(vm.tr("Run Quick Fix", "立即执行修复"))
                                .font(.system(size: 11.5, weight: .semibold))
                        }
                        .adaptiveGlassButton(prominent: true)
                        .controlSize(.small)
                    } else {
                        Button {} label: {
                            Text(vm.fixBusy ? vm.tr("Fixing…", "正在修复…") : vm.tr("No Fix Needed", "无需修复"))
                                .font(.system(size: 11.5, weight: .medium))
                        }
                        .adaptiveGlassButton()
                        .controlSize(.small)
                        .disabled(true)
                        .opacity(0.5)
                    }
                }
            }

            Text(vm.tr(
                "Quick Fix only touches items marked as needing repair, preserving your proxy groups, custom rules, and Claude Code credentials:",
                "一键修复仅针对下述标记为「待修复」的项目执行，保留你的现有代理组划分、自定义直连规则与 Claude Code 登录凭证："
            ))
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)

            if vm.clashHasNoSubscription {
                NoSubscriptionInlineHintView(vm: vm)
            }

            VStack(spacing: 8) {
                ForEach(items) { item in
                    let badgeColor: Color = item.needsFix ? Color.orange : (item.cannotAutoAlign ? Color.secondary : Color.green)
                    let statusLevel: CheckLevel = item.needsFix ? .warn : (item.cannotAutoAlign ? .neutral : .ok)
                    HStack(alignment: .top, spacing: 10) {
                        Text("\(item.id)")
                            .font(.system(size: 11, weight: .bold, design: .monospaced))
                            .foregroundStyle(badgeColor)
                            .frame(width: 20, height: 20)
                            .background(badgeColor.opacity(0.14), in: Circle())
                            .padding(.top, 1)

                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text(item.title)
                                    .font(.system(size: 12.5, weight: .semibold))
                                StatusTag(
                                    text: item.requiresAdmin
                                        ? vm.tr("Admin Prompt", "需管理员密码")
                                        : vm.tr("No Password", "免密码"),
                                    level: item.requiresAdmin ? .info : .neutral
                                )
                                Spacer()
                                StatusTag(
                                    text: item.currentStatusText,
                                    level: statusLevel
                                )
                            }
                            Text(item.actionDetail)
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                            Text(vm.tr("Target: \(item.targetScope)", "作用目标：\(item.targetScope)"))
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundStyle(.tertiary)
                        }
                    }
                    .padding(10)
                    .background(.primary.opacity(0.035), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                }
            }

            if !vm.repairLogs.isEmpty {
                RepairLogBoxView(vm: vm, title: vm.tr("Latest Repair Execution Log", "最近一次修复执行日志"))
            }

            Text(vm.tr(
                "Note: When timezone or IPv6 is updated, macOS DNS cache (dscacheutil -flushcache) is flushed automatically before re-checking.",
                "附注：当时区或 IPv6 发生修改后，会自动顺带执行一次 macOS 本地 DNS 缓存刷新（dscacheutil -flushcache）并重跑面板检测，零副作用。"
            ))
            .font(.system(size: 11))
            .foregroundStyle(.tertiary)
        }
    }

    // MARK: - 6. 底部卡片：Claude AI 出口 IP 本地历史记录

    private var ipHistoryCard: some View {
        GlassCard(equalHeight: false) {
            CardSectionHeader(vm.tr("Claude AI Exit IP Local History", "Claude AI 出口 IP 历史记录"), icon: "clock.arrow.circlepath") {
                HStack(spacing: 10) {
                    Text(vm.tr(
                        "\(vm.ipHistory.count) record(s) · 100% local storage, zero telemetry",
                        "\(vm.ipHistory.count) 条记录 · 100% 本地隐私存储，零远端上报"
                    ))
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    if !vm.ipHistory.isEmpty {
                        Button(vm.tr("Clear", "清除")) {
                            vm.clearHistory()
                        }
                        .font(.system(size: 11, weight: .medium))
                        .adaptiveGlassButton()
                        .controlSize(.small)
                    }
                }
            }

            if vm.ipHistory.isEmpty {
                Text(vm.tr(
                    "No history yet (recorded locally once initial Claude exit check completes)",
                    "暂无历史记录（完成首次 Claude 出口探测后自动记录本地快照）"
                ))
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .padding(.vertical, 4)
            } else {
                VStack(spacing: 6) {
                    ForEach(Array(vm.ipHistory.enumerated()), id: \.element.id) { idx, entry in
                        HStack(spacing: 10) {
                            Text(formatHistoryDate(entry.timestamp))
                                .font(.system(size: 12, design: .monospaced))
                                .foregroundStyle(idx == 0 ? .primary : .secondary)
                            if idx == 0 {
                                StatusTag(text: vm.tr("Current", "当前"), level: .ok)
                            }
                            Spacer()
                            Text(verbatim: "\(RegionHelper.flagEmoji(for: entry.countryCode)) \(vm.formattedIP(entry.ip))")
                                .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                            if !entry.location.isEmpty {
                                Text(entry.location)
                                    .font(.system(size: 12))
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 3)
                        if idx < vm.ipHistory.count - 1 {
                            Divider().opacity(0.15)
                        }
                    }
                }
            }
        }
    }

    private func formatHistoryDate(_ date: Date) -> String {
        let fmt = DateFormatter()
        fmt.dateFormat = "MM-dd HH:mm"
        return fmt.string(from: date)
    }
}

// MARK: - 共享提示条与修复日志组件

struct NoSubscriptionInlineHintView: View {
    @ObservedObject var vm: MonitorViewModel

    var body: some View {
        let noSubImported = vm.clashSubscriptionCount == 0
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 12))
                .foregroundStyle(.orange)
            Text(noSubImported
                ? vm.tr("Prerequisite missing: import & select a subscription in Clash Verge first.", "前置条件缺失：请先在 Clash Verge 导入并选中订阅，规则才能加载到内核。")
                : vm.tr("Prerequisite missing: select an active subscription in Clash Verge first.", "前置条件缺失：请先在 Clash Verge 选中一个订阅，规则才能加载到内核。")
            )
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(.primary.opacity(0.9))
            .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 6)
            Button(vm.tr("Open Clash Verge", "打开 Clash Verge")) {
                vm.openClashVerge()
            }
            .font(.system(size: 11, weight: .semibold))
            .buttonStyle(.plain)
            .foregroundStyle(.orange)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Color.orange.opacity(0.32), lineWidth: 0.7)
        )
    }
}

struct RepairLogBoxView: View {
    @ObservedObject var vm: MonitorViewModel
    let title: String

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Text(title)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    vm.copyToPasteboard(vm.repairLogs.joined(separator: "\n"))
                    vm.actionBanner = vm.tr("Copied repair log", "已复制修复日志")
                } label: {
                    Label(vm.tr("Copy", "复制"), systemImage: "doc.on.doc")
                        .font(.system(size: 10.5, weight: .medium))
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)

                Button {
                    vm.clearRepairLogs()
                } label: {
                    Label(vm.tr("Clear", "清除"), systemImage: "xmark.circle")
                        .font(.system(size: 10.5, weight: .medium))
                }
                .buttonStyle(.plain)
                .foregroundStyle(.secondary)
                .disabled(vm.fixBusy)
                .opacity(vm.fixBusy ? 0.4 : 1.0)
            }

            ForEach(Array(vm.repairLogs.enumerated()), id: \.offset) { _, line in
                Text("• \(line)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(line.contains("✗") ? Color.red : (line.contains("⚠️") ? Color.orange : .primary))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.blue.opacity(0.06), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

// MARK: - 一键修复完整工作清单弹窗

struct RepairChecklistSheet: View {
    @ObservedObject var vm: MonitorViewModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "wand.and.stars")
                    .font(.system(size: 18, weight: .semibold))
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(vm.tr("Quick Fix Checklist (5 Steps)", "一键修复工作清单（共 5 项）"))
                        .font(.system(size: 16, weight: .bold))
                    Text(vm.tr(
                        "Repairs only items currently flagged, keeping existing proxy groups & custom direct rules intact.",
                        "自动检测并仅修改当前标记为「待修复」的项目，保留现有代理组划分与自定义直连规则。"
                    ))
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    dismiss()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }
            .padding(18)

            Divider().opacity(0.3)

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    if vm.clashHasNoSubscription {
                        NoSubscriptionInlineHintView(vm: vm)
                    }

                    ForEach(vm.repairPlanItems) { item in
                        let badgeColor: Color = item.needsFix ? Color.orange : (item.cannotAutoAlign ? Color.secondary : Color.green)
                        let statusLevel: CheckLevel = item.needsFix ? .warn : (item.cannotAutoAlign ? .neutral : .ok)
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                Text("\(item.id)")
                                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                                    .foregroundStyle(badgeColor)
                                    .frame(width: 20, height: 20)
                                    .background(
                                        badgeColor.opacity(0.15),
                                        in: Circle()
                                    )

                                Text(item.title)
                                    .font(.system(size: 13, weight: .semibold))

                                StatusTag(
                                    text: item.requiresAdmin
                                        ? vm.tr("Admin Prompt", "需管理员密码")
                                        : vm.tr("No Password", "免密码"),
                                    level: item.requiresAdmin ? .info : .neutral
                                )

                                Spacer()

                                StatusTag(
                                    text: item.currentStatusText,
                                    level: statusLevel
                                )
                            }

                            Text(item.actionDetail)
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(.leading, 28)

                            Text(vm.tr("Target: \(item.targetScope)", "作用目标：\(item.targetScope)"))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.tertiary)
                                .padding(.leading, 28)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .strokeBorder(item.needsFix ? Color.orange.opacity(0.30) : Color.primary.opacity(0.07), lineWidth: 0.75)
                        )
                    }

                    if !vm.repairLogs.isEmpty {
                        RepairLogBoxView(vm: vm, title: vm.tr("Repair Progress & Logs", "执行进度与日志"))
                    }
                }
                .padding(18)
            }

            Divider().opacity(0.3)

            HStack {
                let pending = vm.repairPlanItems.filter(\.needsFix).count
                let canRunSheetFix = !vm.hostAuditLoading && pending > 0 && !vm.fixBusy && !vm.netblock.busy && !vm.standardBusy
                Text(pending > 0
                    ? vm.tr("\(pending) item(s) need repair", "当前共 \(pending) 项需要修复")
                    : vm.tr("All items are healthy — no repair needed", "当前所有检查项均已就绪，无需执行修复"))
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)

                Spacer()

                Button(vm.tr("Close", "关闭")) {
                    dismiss()
                }
                .adaptiveGlassButton()

                if canRunSheetFix {
                    Button {
                        vm.runOneClickFix()
                    } label: {
                        Label(vm.tr("Run Quick Fix", "立即执行修复"), systemImage: "wand.and.stars")
                            .font(.system(size: 12.5, weight: .semibold))
                    }
                    .adaptiveGlassButton(prominent: true)
                } else {
                    Button {} label: {
                        Label(vm.fixBusy ? vm.tr("Fixing…", "正在执行修复…") : vm.tr("No Fix Needed", "无需修复"), systemImage: "wand.and.stars")
                            .font(.system(size: 12.5, weight: .medium))
                    }
                    .adaptiveGlassButton()
                    .disabled(true)
                    .opacity(0.5)
                }
            }
            .padding(16)
        }
        .frame(width: 660, height: 580)
        .background(.regularMaterial)
    }
}

// MARK: - 5 种环境状态与顶部菜单栏图标说明弹窗

struct StatusLegendSheet: View {
    let currentHealth: OverallHealth
    let lang: AppLanguage
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 10) {
                Image(systemName: "questionmark.circle.fill")
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(L10n.tr("Health States & Menu Bar Icon Legend (5 States)", "环境状态与系统菜单栏图标说明（共 5 种状态）", lang: lang))
                        .font(.system(size: 16, weight: .bold))
                    Text(L10n.tr(
                        "The status pill and the macOS menu bar `>_` shield icon reflect these 5 states in real time:",
                        "面板左上角状态标签与 macOS 顶部菜单栏 `>_` 盾牌图标实时同步以下 5 种工作状态：",
                        lang: lang
                    ))
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                }
                Spacer()
                Button {
                    dismiss()
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 18))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
            }
            .padding(18)

            Divider().opacity(0.3)

            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(OverallHealth.legendItems(in: lang)) { item in
                        let isCurrent = (item.health == currentHealth)
                        let color = GlassPalette.color(for: item.health)
                        HStack(alignment: .top, spacing: 14) {
                            ZStack {
                                RoundedRectangle(cornerRadius: 12, style: .continuous)
                                    .fill(Color.black.opacity(0.72))
                                    .frame(width: 52, height: 52)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                                            .strokeBorder(color.opacity(0.35), lineWidth: 0.8)
                                    )
                                Image(nsImage: MenuBarDarkPreviewHelper.renderOnDark(health: item.health))
                                    .resizable()
                                    .interpolation(.high)
                                    .frame(width: 32, height: 32)
                            }
                            .padding(.top, 2)

                            VStack(alignment: .leading, spacing: 5) {
                                HStack(spacing: 7) {
                                    Text(item.health.title(in: lang))
                                        .font(.system(size: 13.5, weight: .bold))
                                        .foregroundStyle(color)

                                    Text(item.badgeLabel)
                                        .font(.system(size: 11, weight: .medium))
                                        .foregroundStyle(.secondary)
                                        .padding(.horizontal, 7)
                                        .padding(.vertical, 2)
                                        .background(.primary.opacity(0.06), in: Capsule())

                                    if isCurrent {
                                        StatusTag(text: L10n.tr("Current", "当前状态", lang: lang), level: .ok)
                                    }

                                    Spacer()
                                }

                                Text(item.summary)
                                    .font(.system(size: 12))
                                    .foregroundStyle(.primary.opacity(0.9))
                                    .fixedSize(horizontal: false, vertical: true)

                                Text(L10n.tr("Menu Bar: \(item.menuBarBehavior)", "菜单栏表现：\(item.menuBarBehavior)", lang: lang))
                                    .font(.system(size: 11))
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(.primary.opacity(isCurrent ? 0.065 : 0.035), in: RoundedRectangle(cornerRadius: 13, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 13, style: .continuous)
                                .strokeBorder(isCurrent ? color.opacity(0.45) : Color.primary.opacity(0.07), lineWidth: isCurrent ? 1.1 : 0.7)
                        )
                    }
                }
                .padding(18)
            }

            Divider().opacity(0.3)

            HStack {
                Text(L10n.tr(
                    "Tip: Left-click the menu bar icon to toggle this dashboard; right-click for quick actions.",
                    "提示：左键点击顶部菜单栏图标可随时呼出/收起本面板，右键可打开快捷操作菜单。",
                    lang: lang
                ))
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
                Spacer()
                Button(L10n.tr("Got It", "知道了", lang: lang)) {
                    dismiss()
                }
                .adaptiveGlassButton(prominent: true)
            }
            .padding(16)
        }
        .frame(width: 650, height: 560)
        .background(.regularMaterial)
    }
}

private enum MenuBarDarkPreviewHelper {
    static func renderOnDark(health: OverallHealth) -> NSImage {
        let size = NSSize(width: 36, height: 36)
        let dark = NSAppearance(named: .darkAqua)
        return NSImage(size: size, flipped: true) { rect in
            if let dark {
                dark.performAsCurrentDrawingAppearance {
                    MenuBarIconRenderer.makeStatusImage(health: health).draw(in: rect)
                }
            } else {
                MenuBarIconRenderer.makeStatusImage(health: health).draw(in: rect)
            }
            return true
        }
    }
}
