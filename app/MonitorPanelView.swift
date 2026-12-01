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
                        .help(vm.tr("Status Legend", "状态说明"))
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
                    ? vm.tr("Sentinel: On", "实时哨兵：运行中")
                    : vm.tr("Sentinel: Off", "实时哨兵：已暂停"))
                Text(vm.tr(
                    "Watches: Network / Wake / Timezone / Node",
                    "监听：网络 / 唤醒 / 时区 / 节点"
                ))
                Text(vm.tr(
                    "Interval: 15s local · 5m exit",
                    "巡检：15s 本机 · 5m 出口"
                ))
                if let hb = vm.lastSentinelHeartbeatAt {
                    Text(vm.tr("Last Check: \(formatShortTime(hb))", "最近心跳：\(formatShortTime(hb))"))
                }
                Divider()
                Button {
                    vm.sentinelEnabled.toggle()
                } label: {
                    Text(vm.sentinelEnabled
                        ? vm.tr("Pause Sentinel", "暂停哨兵")
                        : vm.tr("Resume Sentinel", "开启哨兵"))
                }
                Button {
                    vm.sendTestAlert()
                } label: {
                    Text(vm.tr("Test Notification", "测试通知"))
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
            .help(vm.tr("Real-time sentinel", "实时哨兵"))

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
                ? vm.tr("Sentinel on", "哨兵运行中")
                : vm.tr("Sentinel off", "哨兵已暂停")
            return "\(vm.localizedTriggerReason) · \(formatShortTime(ts)) · \(hbText)"
        }
        return vm.tr("Checking network & host…", "正在检测网络与本机环境…")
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
                            ? vm.tr("No Subscription in Clash Verge", "Clash Verge 未导入订阅")
                            : vm.tr("No Subscription Selected", "Clash Verge 未选中订阅")
                        )
                        .font(.system(size: 13, weight: .bold))

                        Text(noSubImported
                            ? vm.tr(
                                "Routing, 15 pinned domains, and STUN rules won't work until you import and select a subscription in Clash Verge.",
                                "当前无代理订阅，分流、域名与 STUN 规则均无法生效。请先在 Clash Verge 导入并选中订阅。"
                            )
                            : vm.tr(
                                "No subscription is selected, so kernel rules are empty. Select one in Clash Verge first.",
                                "当前未选中订阅，内核规则为空。请先在 Clash Verge 选中一个订阅。"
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
                                Label(vm.tr("Re-check", "重新检测"), systemImage: "arrow.clockwise")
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
                        "Claude exit is in a restricted region (\(regionName)). Switch proxy nodes first.",
                        "Claude 出口位于受限地区（\(regionName)），请先切换代理节点。"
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
                        "Wi-Fi IPv6 is enabled. Disable it via Quick Fix to avoid tunnel bypass.",
                        "Wi-Fi IPv6 未关闭，建议通过「一键修复」关闭以避免绕过隧道。"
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
                    ? vm.tr("Unreachable", "获取失败")
                    : vm.tr("Unknown", "归属地未知")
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
            CardSectionHeader(vm.tr("Trust Score", "信任评分"), icon: "gauge.with.dots.needle.67percent")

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
                            text: vm.tr("Supported (\(vm.effectiveClaudeCountryCode))", "支持 (\(vm.effectiveClaudeCountryCode))"),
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
            CardSectionHeader(vm.tr("Exit IP Info", "出口 IP 属性"), icon: "building.2.crop.circle")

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
                            StatusTag(text: vm.tr("Residential", "住宅 IP"), level: .ok)
                        } else if r?.isResidential == false {
                            StatusTag(text: vm.tr("Datacenter", "机房 IP"), level: .warn)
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
            CardSectionHeader(vm.tr("IP Security", "IP 安全检测"), icon: "lock.shield")

            if vm.riskLoading && r == nil {
                ForEach(0..<5, id: \.self) { _ in SkeletonBar(width: 140, height: 13) }
            } else {
                MetricRow(label: "VPN") {
                    BoolRiskBadge(
                        value: r?.isVpn,
                        positiveLabel: vm.tr("Yes", "是"),
                        negativeLabel: vm.tr("No", "否")
                    )
                }
                MetricRow(label: vm.tr("Proxy", "代理")) {
                    BoolRiskBadge(
                        value: r?.isProxy,
                        positiveLabel: vm.tr("Yes", "是"),
                        negativeLabel: vm.tr("No", "否")
                    )
                }
                MetricRow(label: vm.tr("Tor", "Tor")) {
                    BoolRiskBadge(
                        value: r?.isTor,
                        positiveLabel: vm.tr("Yes", "是"),
                        negativeLabel: vm.tr("No", "否")
                    )
                }
                MetricRow(label: vm.tr("Crawler", "爬虫")) {
                    BoolRiskBadge(
                        value: r?.isCrawler,
                        positiveLabel: vm.tr("Yes", "是"),
                        negativeLabel: vm.tr("No", "否")
                    )
                }
                MetricRow(label: vm.tr("Abuse", "滥用记录")) {
                    BoolRiskBadge(
                        value: r?.isAbuser,
                        positiveLabel: vm.tr("Flagged", "有记录"),
                        negativeLabel: vm.tr("Clean", "无")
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
            CardSectionHeader(vm.tr("Service Latency", "服务延迟"), icon: "bolt.horizontal.circle") {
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
            CardSectionHeader(vm.tr("DNS Leak", "DNS 泄露"), icon: "magnifyingglass.circle")

            if d.loading {
                SkeletonBar(width: 140, height: 14)
                SkeletonBar(width: 180, height: 13)
            } else {
                MetricRow(label: vm.tr("Status", "状态")) {
                    StatusTag(text: d.localizedStatusText(in: vm.language), level: d.level)
                }
                MetricRow(label: vm.tr("Fake-IP", "Fake-IP")) {
                    StatusTag(
                        text: d.tunnelFakeIPActive
                            ? vm.tr("Active (198.18.*)", "正常 (198.18.*)")
                            : vm.tr("Inactive", "未接管"),
                        level: d.tunnelFakeIPActive ? .ok : .warn
                    )
                }
                MetricRow(label: vm.tr("DNS Exit IP", "DNS 出口")) {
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
                    MetricRow(label: vm.tr("Resolver", "解析商")) {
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
            CardSectionHeader(vm.tr("WebRTC / UDP Leak", "WebRTC / UDP 泄露"), icon: "dot.radiowaves.left.and.right")

            if u.loading {
                SkeletonBar(width: 140, height: 14)
                SkeletonBar(width: 180, height: 13)
            } else {
                MetricRow(label: vm.tr("Status", "状态")) {
                    StatusTag(text: u.localizedStatusText(in: vm.language), level: u.level)
                }
                MetricRow(label: vm.tr("UDP Exit", "UDP 出口")) {
                    if u.exposedIPs.isEmpty {
                        Text(vm.tr("None", "无暴露"))
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    } else {
                        Text(verbatim: u.exposedIPs.map { vm.formattedIP($0) }.joined(separator: ", "))
                            .font(.system(size: 12, design: .monospaced))
                            .lineLimit(1)
                    }
                }
                MetricRow(label: vm.tr("Detail", "说明")) {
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
            CardSectionHeader(vm.tr("Claude Code CLI", "Claude Code CLI"), icon: "terminal.fill")

            if vm.hostAuditLoading {
                ForEach(0..<6, id: \.self) { _ in SkeletonBar(width: 220, height: 13) }
            } else {
                MetricRow(label: vm.tr("Version", "版本")) {
                    if h.cliFound {
                        StatusTag(text: h.cliVersion.isEmpty ? vm.tr("Installed", "已安装") : h.cliVersion, level: .ok)
                    } else {
                        StatusTag(text: vm.tr("Not in PATH", "未在 PATH 中找到"), level: .danger)
                    }
                }

                MetricRow(label: vm.tr("Path", "路径")) {
                    let src = h.localizedInstallSource(in: vm.language)
                    let pathInfo = h.cliFound ? "\(src) · \(h.cliPath)" : vm.tr("Not Installed", "未安装")
                    Text(pathInfo)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .help(h.cliRealPath.isEmpty ? h.cliPath : h.cliRealPath)
                }

                MetricRow(label: vm.tr("Conflicts", "多版本冲突")) {
                    if h.cliConflicts.isEmpty {
                        StatusTag(text: vm.tr("Clean", "无冲突"), level: .ok)
                    } else {
                        StatusTag(
                            text: vm.tr("\(h.cliConflicts.count) copies", "\(h.cliConflicts.count) 份并存"),
                            level: .warn
                        )
                    }
                }

                MetricRow(label: vm.tr("Auth", "登录态")) {
                    if h.cliLoggedIn {
                        let who = !h.cliAccountName.isEmpty
                            ? h.cliAccountName
                            : (!h.cliAccountEmail.isEmpty ? h.cliAccountEmail : vm.tr("Keychain", "Keychain"))
                        HStack(spacing: 6) {
                            StatusTag(text: vm.tr("Logged In", "已登录"), level: .ok)
                            Text(who)
                                .font(.system(size: 12, weight: .medium))
                                .lineLimit(1)
                        }
                    } else {
                        StatusTag(text: vm.tr("Logged Out", "未登录"), level: .neutral)
                    }
                }

                MetricRow(label: vm.tr("CLI Processes", "CLI 进程与联网")) {
                    let blocked = vm.netblock.applied || vm.netblock.blockedInFile
                    HStack(spacing: 6) {
                        StatusTag(
                            text: blocked ? vm.tr("Blocked", "已切断") : vm.tr("Allowed", "允许联网"),
                            level: blocked ? .warn : .ok
                        )
                        Text(vm.tr("\(h.cliRunningCount) active", "\(h.cliRunningCount) 个运行中"))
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
                        Text(vm.tr("Env Overrides", "环境变量覆盖"))
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundStyle(.secondary)
                        Spacer()
                        if vm.envFindings.isEmpty {
                            StatusTag(text: vm.tr("None", "无覆盖"), level: .ok)
                        } else {
                            StatusTag(
                                text: vm.tr("\(vm.envFindings.count) found", "\(vm.envFindings.count) 项覆盖"),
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
            CardSectionHeader(vm.tr("Host Environment", "本机环境"), icon: "desktopcomputer")

            if vm.hostAuditLoading {
                ForEach(0..<8, id: \.self) { _ in SkeletonBar(width: 220, height: 13) }
            } else {
                MetricRow(label: vm.tr("Proxy Core", "代理内核")) {
                    StatusTag(
                        text: h.proxyAlive
                            ? vm.tr("\(h.proxyName) Running", "\(h.proxyName) 运行中")
                            : vm.tr("\(h.proxyName) Stopped", "\(h.proxyName) 未运行"),
                        level: h.proxyAlive ? .ok : .danger
                    )
                }

                MetricRow(label: vm.tr("TUN", "TUN 网卡")) {
                    StatusTag(
                        text: h.tunUp
                            ? vm.tr("Online (198.18.*)", "在线 (198.18.*)")
                            : vm.tr("Offline", "离线"),
                        level: h.tunUp ? .ok : .danger
                    )
                }

                MetricRow(label: vm.tr("Pinned & STUN Rules", "置顶与 STUN 规则")) {
                    StatusTag(text: h.localizedRulesDetail(in: vm.language), level: h.rulesPinned ? .ok : .warn)
                }

                MetricRow(label: vm.tr("Bodyguard Daemon", "系统保镖")) {
                    StatusTag(text: h.localizedBodyguardState(in: vm.language), level: h.bodyguardAlive ? .ok : .neutral)
                }

                Divider().opacity(0.2)

                MetricRow(label: vm.tr("Timezone", "时区")) {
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

                MetricRow(label: vm.tr("Browser Language", "浏览器语言")) {
                    VStack(alignment: .trailing, spacing: 2) {
                        StatusTag(text: browserLangVerdict.summary, level: browserLangVerdict.level)
                        if !browserLangVerdict.detail.isEmpty {
                            Text(browserLangVerdict.detail)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.trailing)
                        }
                        if browserLangVerdict.level == .warn {
                            Text(vm.tr("Put English first in browser settings", "请在浏览器语言设置中将英文置顶"))
                                .font(.system(size: 10.5))
                                .foregroundStyle(.tertiary)
                                .multilineTextAlignment(.trailing)
                        }
                    }
                }

                MetricRow(label: vm.tr("OS Language", "系统语言")) {
                    VStack(alignment: .trailing, spacing: 2) {
                        StatusTag(text: machineLangVerdict.summary, level: machineLangVerdict.level)
                        if !machineLangVerdict.detail.isEmpty {
                            Text(machineLangVerdict.detail)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.trailing)
                        }
                        if machineLangVerdict.level == .warn {
                            Text(vm.tr("Quick Fix won't change OS language", "一键修复不改系统语言，对齐浏览器即可"))
                                .font(.system(size: 10.5))
                                .foregroundStyle(.tertiary)
                                .multilineTextAlignment(.trailing)
                        }
                    }
                }

                MetricRow(label: "Wi-Fi IPv6") {
                    StatusTag(
                        text: h.ipv6Off ? vm.tr("Disabled", "已关闭") : vm.tr("Enabled", "未关闭"),
                        level: h.ipv6Off ? .ok : .warn
                    )
                }

                MetricRow(label: vm.tr("Hardware & Fonts", "硬件与字体")) {
                    let hasCJK = !h.cjkFonts.isEmpty
                    let vmStr = h.localizedVmStatus(in: vm.language)
                    if h.isVirtualMachine {
                        StatusTag(text: vmStr, level: .warn)
                    } else if hasCJK {
                        StatusTag(
                            text: vm.tr("\(vmStr) · \(h.cjkFonts.count) CJK fonts", "\(vmStr) · \(h.cjkFonts.count) 款中文字体"),
                            level: .info
                        )
                    } else {
                        StatusTag(
                            text: vm.tr("\(vmStr) · Clean", "\(vmStr) · 正常"),
                            level: .ok
                        )
                    }
                }
            }
        }
    }

    // MARK: - 5a. Clash 分流方案卡片（6 项）

    private var clashStandardCard: some View {
        let std = vm.clashStandard
        let pillars = std.pillars(in: vm.language)
        return GlassCard(equalHeight: false) {
            CardSectionHeader(
                vm.tr("Clash Anti-Leak Profile (6)", "Clash 分流方案（6 项）"),
                icon: "shield.checkered"
            ) {
                HStack(spacing: 8) {
                    if vm.hostAuditLoading {
                        SkeletonBar(width: 90, height: 14)
                    } else if std.isFullyApplied {
                        StatusTag(text: vm.tr("6 / 6 Active", "6 / 6 正常"), level: .ok)
                    } else {
                        StatusTag(text: vm.tr("\(std.enabledCount) / 6 Active", "\(std.enabledCount) / 6 正常"), level: .warn)
                    }

                    let canApplyStd = !vm.hostAuditLoading && !std.isFullyApplied && !vm.standardBusy && !vm.fixBusy && !vm.netblock.busy
                    if canApplyStd {
                        Button {
                            vm.applyClashStandard()
                        } label: {
                            Label(
                                vm.tr("Apply Profile", "一键套用"),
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
                                    ? vm.tr("Applying…", "套用中…")
                                    : (std.isFullyApplied ? vm.tr("Active", "已启用") : vm.tr("Checking…", "检测中…")),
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
                "Configures fail-closed groups, STUN locks, Split-DNS & domestic bypass (backups in ~/.claude-cli-monitor/backups/).",
                "自动配置防直连逃逸、STUN 端口、Split-DNS 与国内分流（原配置备份至 ~/.claude-cli-monitor/backups/）。"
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
                vm.tr("Quick Fix (5 Steps)", "一键修复（5 项）"),
                icon: "wand.and.stars"
            ) {
                HStack(spacing: 8) {
                    if vm.hostAuditLoading {
                        SkeletonBar(width: 90, height: 14)
                    } else if pendingCount > 0 {
                        StatusTag(text: vm.tr("\(pendingCount) Pending", "\(pendingCount) 项待修复"), level: .warn)
                    } else {
                        StatusTag(text: vm.tr("All Ready", "全部就绪"), level: .ok)
                    }
                    let canRunFix = !vm.hostAuditLoading && pendingCount > 0 && !vm.fixBusy && !vm.netblock.busy && !vm.standardBusy
                    if canRunFix {
                        Button {
                            vm.runOneClickFix()
                        } label: {
                            Text(vm.tr("Run Fix", "执行修复"))
                                .font(.system(size: 11.5, weight: .semibold))
                        }
                        .adaptiveGlassButton(prominent: true)
                        .controlSize(.small)
                    } else {
                        Button {} label: {
                            Text(vm.fixBusy ? vm.tr("Fixing…", "修复中…") : vm.tr("No Fix Needed", "无需修复"))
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
                "Only fixes pending items; preserves proxy groups, custom rules & credentials.",
                "仅处理「待修复」项，保留现有代理组、自定义规则与登录态。"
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
                RepairLogBoxView(vm: vm, title: vm.tr("Repair Log", "修复日志"))
            }

            Text(vm.tr(
                "Note: Updating timezone or IPv6 also flushes DNS cache and re-checks.",
                "注：修改时区或 IPv6 后会自动刷新 DNS 缓存并复检。"
            ))
            .font(.system(size: 11))
            .foregroundStyle(.tertiary)
        }
    }

    // MARK: - 6. 底部卡片：出口 IP 历史

    private var ipHistoryCard: some View {
        GlassCard(equalHeight: false) {
            CardSectionHeader(vm.tr("Exit IP History", "出口 IP 历史"), icon: "clock.arrow.circlepath") {
                HStack(spacing: 10) {
                    Text(vm.tr(
                        "\(vm.ipHistory.count) · Local only",
                        "\(vm.ipHistory.count) 条 · 仅存本地"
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
                Text(vm.tr("No history yet", "暂无记录"))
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
                ? vm.tr("Import & select a subscription in Clash Verge first.", "请先在 Clash Verge 导入并选中订阅，规则才能生效。")
                : vm.tr("Select an active subscription in Clash Verge first.", "请先在 Clash Verge 选中一个订阅，规则才能生效。")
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
                    Text(vm.tr("Quick Fix (5 Steps)", "一键修复（5 项）"))
                        .font(.system(size: 16, weight: .bold))
                    Text(vm.tr(
                        "Fixes pending items only; keeps proxy groups & custom rules.",
                        "仅处理「待修复」项，保留现有代理组与自定义规则。"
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
                        RepairLogBoxView(vm: vm, title: vm.tr("Repair Log", "修复日志"))
                    }
                }
                .padding(18)
            }

            Divider().opacity(0.3)

            HStack {
                let pending = vm.repairPlanItems.filter(\.needsFix).count
                let canRunSheetFix = !vm.hostAuditLoading && pending > 0 && !vm.fixBusy && !vm.netblock.busy && !vm.standardBusy
                Text(pending > 0
                    ? vm.tr("\(pending) pending", "\(pending) 项待修复")
                    : vm.tr("All ready", "全部就绪，无需修复"))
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
                        Label(vm.tr("Run Fix", "执行修复"), systemImage: "wand.and.stars")
                            .font(.system(size: 12.5, weight: .semibold))
                    }
                    .adaptiveGlassButton(prominent: true)
                } else {
                    Button {} label: {
                        Label(vm.fixBusy ? vm.tr("Fixing…", "修复中…") : vm.tr("No Fix Needed", "无需修复"), systemImage: "wand.and.stars")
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

// MARK: - 状态说明弹窗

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
                    Text(L10n.tr("Status Legend", "状态说明", lang: lang))
                        .font(.system(size: 16, weight: .bold))
                    Text(L10n.tr(
                        "Dashboard badge and menu bar icon show 5 states:",
                        "面板状态与菜单栏盾牌图标对应以下 5 种状态：",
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
                    "Left-click menu bar icon to toggle panel; right-click for menu.",
                    "左键图标开/关面板，右键打开快捷菜单。",
                    lang: lang
                ))
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
                Spacer()
                Button(L10n.tr("Done", "关闭", lang: lang)) {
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
