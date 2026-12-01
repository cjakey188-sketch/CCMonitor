import Foundation

// MARK: - 双语语言环境与线程安全本地化引擎 (English / 简体中文)

enum AppLanguage: String, CaseIterable, Codable, Equatable, Sendable {
    case en = "en"
    case zh = "zh"

    var displayName: String {
        switch self {
        case .en: return "English"
        case .zh: return "简体中文"
        }
    }

    var shortBadge: String {
        switch self {
        case .en: return "EN"
        case .zh: return "中文"
        }
    }

    static func detectSystemDefault() -> AppLanguage {
        let first = (Locale.preferredLanguages.first ?? Locale.current.identifier).lowercased()
        return first.hasPrefix("zh") ? .zh : .en
    }
}

private final class LanguageStorageBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: AppLanguage = .zh

    func get() -> AppLanguage {
        lock.lock()
        defer { lock.unlock() }
        return value
    }

    func set(_ newValue: AppLanguage) {
        lock.lock()
        value = newValue
        lock.unlock()
    }
}

enum L10n {
    private static let box = LanguageStorageBox()

    static var current: AppLanguage {
        get { box.get() }
        set { box.set(newValue) }
    }

    static func tr(_ en: String, _ zh: String, lang: AppLanguage = current) -> String {
        lang == .en ? en : zh
    }
}

// MARK: - 通用健康等级与外观模式

enum CheckLevel: String, Equatable, Sendable {
    case loading
    case ok
    case info
    case warn
    case danger
    case neutral
}

enum AppearanceMode: String, CaseIterable, Equatable, Sendable {
    case system = "跟随系统"
    case light = "亮色"
    case dark = "暗色"

    func label(in lang: AppLanguage = L10n.current) -> String {
        switch self {
        case .system: return L10n.tr("System", "跟随系统", lang: lang)
        case .light: return L10n.tr("Light", "亮色", lang: lang)
        case .dark: return L10n.tr("Dark", "暗色", lang: lang)
        }
    }
}

enum OverallHealth: Equatable, Sendable {
    case checking
    case safe
    case warning
    case danger
    case cliBlocked

    var title: String {
        title(in: L10n.current)
    }

    func title(in lang: AppLanguage) -> String {
        switch self {
        case .checking: return L10n.tr("Checking", "正在检测", lang: lang)
        case .safe: return L10n.tr("Safe", "环境安全", lang: lang)
        case .warning: return L10n.tr("At Risk", "存在风险", lang: lang)
        case .danger: return L10n.tr("Critical", "高危阻断", lang: lang)
        case .cliBlocked: return L10n.tr("CLI Blocked", "CLI 已断网", lang: lang)
        }
    }

    var symbolName: String {
        switch self {
        case .checking: return "shield.lefthalf.filled"
        case .safe: return "checkmark.shield.fill"
        case .warning: return "exclamationmark.shield.fill"
        case .danger: return "xmark.shield.fill"
        case .cliBlocked: return "wifi.slash"
        }
    }

    static func evaluate(
        isChecking: Bool,
        netblockActive: Bool,
        isRestrictedRegion: Bool,
        trustScore: Int?,
        hasUDPLeak: Bool,
        hasDNSLeak: Bool,
        hostCriticalFail: Bool,
        hasWarnings: Bool
    ) -> OverallHealth {
        if netblockActive { return .cliBlocked }
        if isChecking { return .checking }
        if isRestrictedRegion || hasUDPLeak || hostCriticalFail { return .danger }
        if let score = trustScore, score < 25 { return .danger }
        if hasDNSLeak || hasWarnings { return .warning }
        if let score = trustScore, score < 70 { return .warning }
        return .safe
    }

    static var legendItems: [HealthLegendItem] {
        legendItems(in: L10n.current)
    }

    static func legendItems(in lang: AppLanguage) -> [HealthLegendItem] {
        [
            HealthLegendItem(
                health: .safe,
                badgeLabel: L10n.tr("Green Dot · Adaptive Shield", "绿点 · 自适应盾牌", lang: lang),
                summary: L10n.tr(
                    "Proxy core & TUN (198.18.*) are active, Claude exit IP is in a supported region with a good Trust Score, zero DNS/UDP leaks, and timezone/language/pinned rules are consistent.",
                    "代理内核与 TUN (198.18.*) 在线接管，Claude 出口位于支持地区且信任评分良好，无 DNS / WebRTC UDP 泄漏，时区、语言及置顶规则均正常。",
                    lang: lang
                ),
                menuBarBehavior: L10n.tr(
                    "Quietly displays only the shield icon in the menu bar without extra text.",
                    "顶部菜单栏仅安静展示纯图标，不附带多余地区字母。",
                    lang: lang
                )
            ),
            HealthLegendItem(
                health: .checking,
                badgeLabel: L10n.tr("Cyan Dot · Adaptive Shield", "青蓝点 · 自适应盾牌", lang: lang),
                summary: L10n.tr(
                    "Concurrently probing 3-way split exits (Domestic / Cloudflare / Claude), IP purity score, DNS & STUN leak checks, and local Claude Code CLI diagnostics.",
                    "正在并发探测三路分流出口（国内 / Cloudflare / Claude）、IP 纯净度评分、DNS 与 STUN 防漏以及本机 Claude Code CLI 状态。",
                    lang: lang
                ),
                menuBarBehavior: L10n.tr(
                    "Shows a cyan indicator dot until all probes settle.",
                    "顶部菜单栏展示青蓝色状态圆点图标，检测完成后自动切回对应结果。",
                    lang: lang
                )
            ),
            HealthLegendItem(
                health: .warning,
                badgeLabel: L10n.tr("Orange Dot · Orange Shield", "橙点 · 橙色盾牌", lang: lang),
                summary: L10n.tr(
                    "Connected, but with moderate environment drift: timezone mismatch, Wi-Fi IPv6 enabled, missing pinned or STUN rules, domestic DNS resolver detected, low Trust Score, or CLI env overrides.",
                    "基本连通可用，但存在中度环境偏差：如本机时区与出口不一致、Wi-Fi IPv6 未关闭、置顶或 STUN 端口规则缺失、DNS 疑似走国内解析、出口评分偏低，或 CLI 存在环境变量分流覆盖。",
                    lang: lang
                ),
                menuBarBehavior: L10n.tr(
                    "Posts a soft banner alert and shows a concise orange reason next to the menu bar icon.",
                    "发送轻提示通知，并在菜单栏图标旁显示橙色简短原因（如 ⚡ 时区不符）。",
                    lang: lang
                )
            ),
            HealthLegendItem(
                health: .danger,
                badgeLabel: L10n.tr("Red Dot · Red Shield", "红点 · 红色盾牌", lang: lang),
                summary: L10n.tr(
                    "Critical anti-leak or risk line breached: TUN adapter dropped, proxy stopped, Claude exit landed in a restricted region (CN/HK/etc.), STUN exposed a non-proxy UDP IP, or endpoint unreachable.",
                    "触发风控或防漏红线：如 TUN 虚拟网卡掉线、代理客户端停止运行、Claude 出口落入 CN/HK 等受限区域、STUN 发现真实 UDP IP 暴露，或出口完全不可达。",
                    lang: lang
                ),
                menuBarBehavior: L10n.tr(
                    "Immediately plays an alert sound, delivers a time-sensitive notification, and highlights a red warning in the menu bar.",
                    "立即触发高优先级系统通知与警示音，菜单栏醒目红字告警（如 ⚠️ TUN掉线 / ⚠️ 受限区）。",
                    lang: lang
                )
            ),
            HealthLegendItem(
                health: .cliBlocked,
                badgeLabel: L10n.tr("Barred Orange Dot · Orange Shield", "带横杠橙点 · 橙色盾牌", lang: lang),
                summary: L10n.tr(
                    "CLI network kill-switch is intentionally active. Top-priority PROCESS-NAME,claude,REJECT blocks only terminal claude traffic while keeping browsers and other apps online.",
                    "已主动开启「切断 CLI 联网」保护闸门，Clash 顶层 PROCESS-NAME,claude,REJECT 规则生效中，仅拦截终端 claude 进程出网，不影响浏览器与其他应用。",
                    lang: lang
                ),
                menuBarBehavior: L10n.tr(
                    "Shows an orange barred badge and 'CLI Blocked' label in the menu bar.",
                    "菜单栏显示橙色禁行横杠圆点与「断网保护」标记，提醒当前终端 CLI 处于安全断网态。",
                    lang: lang
                )
            ),
        ]
    }
}

struct HealthLegendItem: Equatable, Identifiable, Sendable {
    var id: String { "\(health)" }
    var health: OverallHealth
    var badgeLabel: String
    var summary: String
    var menuBarBehavior: String
}

// MARK: - IP 隐私打码与公网提取

enum IPMasker {
    static func isIPv6(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.contains(":") && !trimmed.contains(" ")
    }

    static func truncateIPv6(_ ip: String, limit: Int = 22) -> String {
        guard isIPv6(ip), ip.count > limit else { return ip }
        return String(ip.prefix(limit - 2)) + "…"
    }

    static func mask(_ raw: String, enabled: Bool) -> String {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard enabled, !text.isEmpty else { return raw }
        let v4Parts = text.split(separator: ".", omittingEmptySubsequences: false)
        if v4Parts.count == 4 && v4Parts.allSatisfy({ Int($0).map { (0...255).contains($0) } ?? false }) {
            return "\(v4Parts[0]).\(v4Parts[1]).*.*"
        }
        if isIPv6(text) {
            let v6Parts = text.split(separator: ":", omittingEmptySubsequences: true)
            if v6Parts.count >= 2 {
                return "\(v6Parts[0]):\(v6Parts[1]):*"
            }
            return "*:*"
        }
        return raw
    }
}

enum PublicIPExtractor {
    static func isPublicIPv4(_ candidate: String) -> Bool {
        let parts = candidate.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        let octets = parts.compactMap { Int($0) }
        guard octets.count == 4, octets.allSatisfy({ (0...255).contains($0) }) else { return false }
        let a = octets[0], b = octets[1]
        if a == 0 || a == 10 || a == 127 { return false }
        if a == 169 && b == 254 { return false }
        if a == 172 && (16...31).contains(b) { return false }
        if a == 192 && b == 168 { return false }
        if a == 198 && (b == 18 || b == 19) { return false } // Fake-IP / benchmark
        if a == 100 && (64...127).contains(b) { return false } // CGNAT
        if a >= 224 { return false }
        return true
    }

    static func firstPublicIPv4(in text: String) -> String? {
        let pattern = #"\b(?:\d{1,3}\.){3}\d{1,3}\b"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
        let nsRange = NSRange(text.startIndex..<text.endIndex, in: text)
        for match in regex.matches(in: text, range: nsRange) {
            guard let range = Range(match.range, in: text) else { continue }
            let ip = String(text[range])
            if isPublicIPv4(ip) { return ip }
        }
        return nil
    }
}

enum TraceParser {
    static func parse(_ text: String) -> (ip: String?, loc: String?) {
        var ip: String?
        var loc: String?
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
            let val = parts[1].trimmingCharacters(in: .whitespacesAndNewlines)
            guard !val.isEmpty else { continue }
            if key == "ip" { ip = val }
            else if key == "loc" { loc = val.uppercased() }
        }
        return (ip, loc)
    }
}

// MARK: - 地区、国旗与受限区域规则

enum RegionHelper {
    static let restrictedRegionsZh: [String: String] = [
        "CN": "中国大陆",
        "HK": "香港",
        "MO": "澳门",
        "RU": "俄罗斯",
        "KP": "朝鲜",
        "IR": "伊朗",
        "SY": "叙利亚",
        "CU": "古巴",
        "BY": "白俄罗斯",
        "VE": "委内瑞拉",
    ]

    static let restrictedRegionsEn: [String: String] = [
        "CN": "Mainland China",
        "HK": "Hong Kong",
        "MO": "Macau",
        "RU": "Russia",
        "KP": "North Korea",
        "IR": "Iran",
        "SY": "Syria",
        "CU": "Cuba",
        "BY": "Belarus",
        "VE": "Venezuela",
    ]

    static let multiTimezoneCountries: Set<String> = [
        "US", "CA", "RU", "AU", "BR", "MX", "ID", "KZ", "MN", "CD",
    ]

    static let representativeTimezones: [String: String] = [
        "CN": "Asia/Shanghai", "TW": "Asia/Taipei", "HK": "Asia/Hong_Kong", "MO": "Asia/Macau",
        "JP": "Asia/Tokyo", "KR": "Asia/Seoul", "SG": "Asia/Singapore", "MY": "Asia/Kuala_Lumpur",
        "TH": "Asia/Bangkok", "VN": "Asia/Ho_Chi_Minh", "ID": "Asia/Jakarta", "PH": "Asia/Manila",
        "IN": "Asia/Kolkata", "AE": "Asia/Dubai", "IL": "Asia/Jerusalem", "TR": "Europe/Istanbul",
        "RU": "Europe/Moscow", "UA": "Europe/Kyiv", "GB": "Europe/London", "IE": "Europe/Dublin",
        "FR": "Europe/Paris", "DE": "Europe/Berlin", "IT": "Europe/Rome", "ES": "Europe/Madrid",
        "NL": "Europe/Amsterdam", "CH": "Europe/Zurich", "SE": "Europe/Stockholm", "PL": "Europe/Warsaw",
        "US": "America/Los_Angeles", "CA": "America/Toronto", "MX": "America/Mexico_City",
        "BR": "America/Sao_Paulo", "AR": "America/Argentina/Buenos_Aires",
        "AU": "Australia/Sydney", "NZ": "Pacific/Auckland", "ZA": "Africa/Johannesburg",
    ]

    /// 仅在拿到出口精确 IANA 时区，或出口位于单时区国家时返回自动对齐目标；跨时区国家（如 US/CA/AU）缺少精确值时绝不盲猜。
    static func repairTargetTimezone(exactTZ: String?, countryCode: String?) -> String {
        let exact = (exactTZ ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !exact.isEmpty, TimeZone(identifier: exact) != nil {
            return exact
        }
        let cc = (countryCode ?? "").trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard !cc.isEmpty, !multiTimezoneCountries.contains(cc) else {
            return ""
        }
        return representativeTimezones[cc] ?? ""
    }

    static let countryLanguages: [String: [String]] = [
        "CN": ["zh"], "TW": ["zh"], "HK": ["zh", "en"], "MO": ["zh", "en"],
        "JP": ["ja"], "KR": ["ko"], "SG": ["en", "zh", "ms", "ta"], "MY": ["ms", "en", "zh", "ta"],
        "TH": ["th"], "VN": ["vi"], "ID": ["id", "en"], "PH": ["en", "tl", "fil"], "IN": ["en", "hi"],
        "US": ["en"], "GB": ["en"], "IE": ["en", "ga"], "AU": ["en"], "NZ": ["en", "mi"], "CA": ["en", "fr"],
        "DE": ["de"], "AT": ["de"], "CH": ["de", "fr", "it", "rm"], "BE": ["nl", "fr", "de"],
        "FR": ["fr"], "IT": ["it"], "ES": ["es"], "PT": ["pt"], "NL": ["nl"],
        "SE": ["sv"], "NO": ["no", "nb", "nn"], "DK": ["da"], "FI": ["fi", "sv"], "PL": ["pl"],
        "BR": ["pt"], "AR": ["es"], "MX": ["es"], "CL": ["es"],
    ]

    static func restrictedName(for countryCode: String?, lang: AppLanguage = L10n.current) -> String? {
        guard let code = countryCode?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
              !code.isEmpty else { return nil }
        return lang == .en ? restrictedRegionsEn[code] : restrictedRegionsZh[code]
    }

    static func flagEmoji(for countryCode: String?) -> String {
        guard let raw = countryCode?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
              raw.count == 2 else { return "🌐" }
        let scalars = raw.unicodeScalars
        guard scalars.allSatisfy({ $0.value >= 65 && $0.value <= 90 }) else { return "🌐" }
        var out = String.UnicodeScalarView()
        for s in scalars {
            if let regional = UnicodeScalar(127397 + s.value) {
                out.append(regional)
            }
        }
        return String(out)
    }

    static func countryDisplayName(for code: String?, lang: AppLanguage = L10n.current) -> String {
        guard let cc = code?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(), !cc.isEmpty else {
            return ""
        }
        let locID = (lang == .en) ? "en_US" : "zh_Hans"
        return Locale(identifier: locID).localizedString(forRegionCode: cc) ?? cc
    }
}

// MARK: - 信任评分与风控判定

enum TrustTier: Equatable, Sendable {
    case safe
    case info
    case warn
    case danger
    case neutral
}

struct TrustResult: Equatable, Sendable {
    var score: Int?
    var badgeText: String
    var caption: String
    var tier: TrustTier
    var isRestricted: Bool
    var restrictedRegionName: String?
    var isEstimated: Bool
}

enum TrustEvaluation {
    static func evaluate(
        ip: String?,
        countryCode: String?,
        rawScore: Int?,
        isResidential: Bool?,
        isVpn: Bool?,
        isProxy: Bool?,
        isTor: Bool?,
        isAbuser: Bool?,
        lang: AppLanguage = L10n.current
    ) -> TrustResult {
        guard let ip, !ip.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return TrustResult(
                score: nil,
                badgeText: L10n.tr("No Data", "无数据", lang: lang),
                caption: L10n.tr("No Claude AI exit IP acquired yet", "未获取到 Claude AI 出口 IP，无法评分", lang: lang),
                tier: .neutral, isRestricted: false, restrictedRegionName: nil, isEstimated: false
            )
        }
        if let restricted = RegionHelper.restrictedName(for: countryCode, lang: lang) {
            return TrustResult(
                score: 0,
                badgeText: L10n.tr("Blocked", "不可访问", lang: lang),
                caption: L10n.tr(
                    "Exit is in a restricted region (\(restricted)) — high ban risk",
                    "处于不可访问区域（\(restricted)），Claude 会严格风控",
                    lang: lang
                ),
                tier: .danger, isRestricted: true, restrictedRegionName: restricted, isEstimated: false
            )
        }

        var finalScore = rawScore
        var estimated = false
        if finalScore == nil {
            let hasSignals = isResidential != nil || isVpn != nil || isProxy != nil || isTor != nil || isAbuser != nil
            if hasSignals {
                estimated = true
                var s = (isResidential == true) ? 88 : ((isResidential == false) ? 58 : 70)
                if isTor == true { s -= 45 }
                if isAbuser == true { s -= 25 }
                if isProxy == true { s -= 15 }
                if isVpn == true { s -= 12 }
                finalScore = max(0, min(100, s))
            }
        }

        guard let score = finalScore.map({ max(0, min(100, $0)) }) else {
            return TrustResult(
                score: nil,
                badgeText: L10n.tr("No Data", "无数据", lang: lang),
                caption: L10n.tr("No reputation score available for this IP", "该 IP 暂无评分数据", lang: lang),
                tier: .neutral, isRestricted: false, restrictedRegionName: nil, isEstimated: false
            )
        }

        let suffix = estimated ? L10n.tr(" (Multi-source est.)", "（多源估算）", lang: lang) : ""
        if score >= 95 {
            return TrustResult(
                score: score,
                badgeText: L10n.tr("Purest", "极度纯净", lang: lang),
                caption: L10n.tr("Excellent IP reputation", "该 IP 信誉极好", lang: lang) + suffix,
                tier: .safe, isRestricted: false, restrictedRegionName: nil, isEstimated: estimated
            )
        } else if score >= 80 {
            return TrustResult(
                score: score,
                badgeText: L10n.tr("Clean", "纯净", lang: lang),
                caption: L10n.tr("Strong IP reputation", "该 IP 信誉优异", lang: lang) + suffix,
                tier: .safe, isRestricted: false, restrictedRegionName: nil, isEstimated: estimated
            )
        } else if score >= 50 {
            return TrustResult(
                score: score,
                badgeText: L10n.tr("Good", "良好", lang: lang),
                caption: L10n.tr("Minor risk signals detected", "该 IP 存在轻微风险", lang: lang) + suffix,
                tier: .info, isRestricted: false, restrictedRegionName: nil, isEstimated: estimated
            )
        } else if score >= 25 {
            return TrustResult(
                score: score,
                badgeText: L10n.tr("Neutral", "中性", lang: lang),
                caption: L10n.tr("Moderate IP risk detected", "该 IP 存在一定风险", lang: lang) + suffix,
                tier: .warn, isRestricted: false, restrictedRegionName: nil, isEstimated: estimated
            )
        } else {
            return TrustResult(
                score: score,
                badgeText: L10n.tr("Suspicious", "可疑", lang: lang),
                caption: L10n.tr("High risk IP — consider switching nodes", "该 IP 风险极高", lang: lang) + suffix,
                tier: .danger, isRestricted: false, restrictedRegionName: nil, isEstimated: estimated
            )
        }
    }
}

// MARK: - 时区与语言一致性比对

struct ConsistencyVerdict: Equatable, Sendable {
    var level: CheckLevel
    var summary: String
    var detail: String
}

enum TimezoneCheck {
    static func formatUTCOffset(seconds: Int) -> String {
        let mins = seconds / 60
        let sign = mins >= 0 ? "+" : "-"
        let absMins = abs(mins)
        let h = absMins / 60
        let m = absMins % 60
        return m == 0 ? "UTC\(sign)\(h)" : String(format: "UTC%@%d:%02d", sign, h, m)
    }

    static func evaluate(
        localTzID: String,
        claudeTzID: String?,
        claudeCountryCode: String?,
        now: Date = Date(),
        lang: AppLanguage = L10n.current
    ) -> ConsistencyVerdict {
        let localTZ = TimeZone(identifier: localTzID) ?? .current
        let localSec = localTZ.secondsFromGMT(for: now)
        let localLabel = "\(localTZ.identifier) (\(formatUTCOffset(seconds: localSec)))"

        let exactTZ = claudeTzID?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let cc = claudeCountryCode?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() ?? ""
        let isMultiTZCountry = RegionHelper.multiTimezoneCountries.contains(cc)
        let isExact = !exactTZ.isEmpty && TimeZone(identifier: exactTZ) != nil
        let resolvedRemoteID = isExact ? exactTZ : (isMultiTZCountry ? "" : (RegionHelper.representativeTimezones[cc] ?? ""))

        let isMainlandTZ = (localTZ.identifier == "Asia/Shanghai" || localTZ.identifier == "Asia/Urumqi" || localTZ.identifier == "Asia/Chongqing")
        if isMainlandTZ {
            if !resolvedRemoteID.isEmpty, let remoteTZ = TimeZone(identifier: resolvedRemoteID) {
                let remoteSec = remoteTZ.secondsFromGMT(for: now)
                let remoteTag = isExact ? remoteTZ.identifier : "\(remoteTZ.identifier)" + L10n.tr(" (est.)", "（按地区估算）", lang: lang)
                return ConsistencyVerdict(
                    level: .warn,
                    summary: L10n.tr("Mainland China TZ Not Recommended", "不推荐使用中国大陆时区", lang: lang),
                    detail: L10n.tr(
                        "Local \(localLabel) vs Exit \(remoteTag) (\(formatUTCOffset(seconds: remoteSec)))",
                        "本机 \(localLabel) vs 出口 \(remoteTag) (\(formatUTCOffset(seconds: remoteSec)))",
                        lang: lang
                    )
                )
            }
            return ConsistencyVerdict(
                level: .warn,
                summary: L10n.tr("Mainland China TZ Not Recommended", "不推荐使用中国大陆时区", lang: lang),
                detail: L10n.tr("Local \(localLabel)", "本机 \(localLabel)", lang: lang)
            )
        }

        if !isExact && isMultiTZCountry {
            return ConsistencyVerdict(
                level: .neutral,
                summary: L10n.tr("Exact Exit TZ Unavailable", "未获取精确出口时区", lang: lang),
                detail: L10n.tr(
                    "Local \(localLabel) · \(cc) spans multiple timezones, cannot auto-align",
                    "本机 \(localLabel) · \(cc) 为跨时区国家，无法自动对齐",
                    lang: lang
                )
            )
        }

        guard !resolvedRemoteID.isEmpty, let remoteTZ = TimeZone(identifier: resolvedRemoteID) else {
            return ConsistencyVerdict(
                level: .neutral,
                summary: localLabel,
                detail: L10n.tr("Waiting for exit timezone", "等待出口时区数据", lang: lang)
            )
        }

        let remoteSec = remoteTZ.secondsFromGMT(for: now)
        let diffMinutes = abs(remoteSec - localSec) / 60
        if diffMinutes <= 60 {
            return ConsistencyVerdict(
                level: .ok,
                summary: L10n.tr("Matched", "时区一致", lang: lang),
                detail: localLabel
            )
        }

        let diffHours = Int(round(Double(remoteSec - localSec) / 3600.0))
        let diffText: String
        if lang == .en {
            diffText = diffHours == 0 ? "offset differs" : (diffHours > 0 ? "exit +\(diffHours)h" : "exit \(diffHours)h")
        } else {
            diffText = diffHours == 0 ? "偏移略有差异" : (diffHours > 0 ? "出口快 \(diffHours) 小时" : "出口慢 \(-diffHours) 小时")
        }
        let remoteTag = isExact ? remoteTZ.identifier : "\(remoteTZ.identifier)" + L10n.tr(" (est.)", "（按地区估算）", lang: lang)
        return ConsistencyVerdict(
            level: .warn,
            summary: L10n.tr("Mismatch", "时区不一致", lang: lang),
            detail: L10n.tr(
                "Local \(localLabel) · Exit \(remoteTag) (\(formatUTCOffset(seconds: remoteSec)), \(diffText))",
                "本机 \(localLabel) · 出口 \(remoteTag) (\(formatUTCOffset(seconds: remoteSec))，\(diffText))",
                lang: lang
            )
        )
    }
}

enum LanguageCheck {
    static func primaryCode(from raw: String) -> String {
        let firstItem = raw
            .split(separator: ",")
            .first
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) } ?? ""
        let token = firstItem.split(separator: ";").first.map(String.init) ?? firstItem
        return token
            .replacingOccurrences(of: "_", with: "-")
            .split(separator: "-")
            .first
            .map { String($0).lowercased() } ?? ""
    }

    static func evaluate(
        localLanguage: String,
        claudeCountryCode: String?,
        lang: AppLanguage = L10n.current
    ) -> ConsistencyVerdict {
        let trimmed = localLanguage.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return ConsistencyVerdict(level: .neutral, summary: L10n.tr("Unknown", "未知", lang: lang), detail: "")
        }
        let primary = primaryCode(from: trimmed)
        let cc = claudeCountryCode?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() ?? ""
        guard let accepted = RegionHelper.countryLanguages[cc], !accepted.isEmpty, !primary.isEmpty else {
            return ConsistencyVerdict(
                level: .neutral,
                summary: trimmed,
                detail: L10n.tr("Waiting for exit country", "等待出口国家数据", lang: lang)
            )
        }
        if accepted.contains(primary) {
            return ConsistencyVerdict(
                level: .ok,
                summary: L10n.tr("Matched", "语言一致", lang: lang),
                detail: trimmed
            )
        }
        return ConsistencyVerdict(
            level: .warn,
            summary: L10n.tr("Mismatch", "语言不一致", lang: lang),
            detail: L10n.tr(
                "Current \(trimmed) · Expected \(accepted.joined(separator: " / "))",
                "当前 \(trimmed) · 出口常用 \(accepted.joined(separator: " / "))",
                lang: lang
            )
        )
    }

    static func evaluateBrowser(
        browserName: String?,
        acceptLanguages: String?,
        claudeCountryCode: String?,
        lang: AppLanguage = L10n.current
    ) -> ConsistencyVerdict {
        let browser = (browserName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let langs = (acceptLanguages ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let labelPrefix = browser.isEmpty ? L10n.tr("Default Browser", "默认浏览器", lang: lang) : browser
        guard !langs.isEmpty else {
            return ConsistencyVerdict(
                level: .neutral,
                summary: L10n.tr("Follows OS", "未读到独立配置", lang: lang),
                detail: L10n.tr("\(labelPrefix) follows system language", "\(labelPrefix) 跟随系统语言", lang: lang)
            )
        }
        let formattedList = langs
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .prefix(3)
            .joined(separator: ", ")
        let primary = primaryCode(from: langs)
        let cc = claudeCountryCode?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() ?? ""
        guard let accepted = RegionHelper.countryLanguages[cc], !accepted.isEmpty, !primary.isEmpty else {
            return ConsistencyVerdict(
                level: .neutral,
                summary: "\(labelPrefix): \(formattedList)",
                detail: L10n.tr("Waiting for exit country", "等待出口国家数据", lang: lang)
            )
        }
        if accepted.contains(primary) {
            return ConsistencyVerdict(
                level: .ok,
                summary: L10n.tr("Matched (\(primary.uppercased()))", "语言一致 (\(primary.uppercased()))", lang: lang),
                detail: "\(labelPrefix): \(formattedList)"
            )
        }
        return ConsistencyVerdict(
            level: .warn,
            summary: L10n.tr("Browser Mismatch", "浏览器语言不一致", lang: lang),
            detail: L10n.tr(
                "\(labelPrefix) top: \(formattedList) · Expected \(accepted.joined(separator: " / "))",
                "\(labelPrefix) 首位 \(formattedList) · 出口常用 \(accepted.joined(separator: " / "))",
                lang: lang
            )
        )
    }

    static func evaluateMachine(
        preferredLanguage: String,
        appleLocale: String,
        browserMatched: Bool,
        claudeCountryCode: String?,
        lang: AppLanguage = L10n.current
    ) -> ConsistencyVerdict {
        let sysLang = preferredLanguage.trimmingCharacters(in: .whitespacesAndNewlines)
        let locale = appleLocale.trimmingCharacters(in: .whitespacesAndNewlines)
        let shownLang = sysLang.isEmpty ? (locale.isEmpty ? L10n.tr("Unknown", "未知", lang: lang) : locale) : sysLang
        let sysPrimary = primaryCode(from: shownLang)
        let localePrimary = primaryCode(from: locale)
        let cc = claudeCountryCode?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() ?? ""

        guard let accepted = RegionHelper.countryLanguages[cc], !accepted.isEmpty else {
            let detail = locale.isEmpty ? "" : "Locale: \(locale)"
            return ConsistencyVerdict(level: .neutral, summary: shownLang, detail: detail)
        }

        if accepted.contains(sysPrimary) {
            let detail = locale.isEmpty ? shownLang : "\(shownLang) · Locale \(locale)"
            return ConsistencyVerdict(
                level: .ok,
                summary: L10n.tr("Matched", "系统语言一致", lang: lang),
                detail: detail
            )
        }

        if browserMatched || accepted.contains(localePrimary) {
            let locNote = locale.isEmpty ? "" : " · Locale \(locale)"
            return ConsistencyVerdict(
                level: .info,
                summary: L10n.tr("OS \(shownLang)", "系统 \(shownLang)", lang: lang),
                detail: L10n.tr("Web OAuth uses browser language\(locNote)", "网页 OAuth 走浏览器语言\(locNote)", lang: lang)
            )
        }

        return ConsistencyVerdict(
            level: .warn,
            summary: L10n.tr("OS Language Mismatch", "机器语言不一致", lang: lang),
            detail: L10n.tr(
                "OS \(shownLang)\(locale.isEmpty ? "" : " (\(locale))") · Expected \(accepted.joined(separator: " / "))",
                "系统 \(shownLang)\(locale.isEmpty ? "" : " (\(locale))") · 出口常用 \(accepted.joined(separator: " / "))",
                lang: lang
            )
        )
    }
}

// MARK: - 内置 Clash 黄金标准架构状态（6 大支柱）

struct ClashStandardPillar: Equatable, Identifiable, Sendable {
    var id: String
    var title: String
    var subtitle: String
    var enabled: Bool
}

struct ClashStandardStatus: Codable, Equatable, Sendable {
    var tunEnabled: Bool = false
    var failClosedGroup: Bool = false
    var domainsPinned: Bool = false
    var stunPortsPinned: Bool = false
    var splitDnsAndSniffer: Bool = false
    var chinaSplitTunnel: Bool = false
    var mode: String? = nil
    var source: String? = nil
    var noActiveProfile: Bool? = nil
    var subscriptionCount: Int? = nil
    var missingStunPorts: [String]? = nil
    var rulesDetail: String? = nil

    var pillars: [ClashStandardPillar] {
        pillars(in: L10n.current)
    }

    func pillars(in lang: AppLanguage) -> [ClashStandardPillar] {
        [
            ClashStandardPillar(
                id: "tun",
                title: L10n.tr("TUN Adapter & DNS Hijack", "TUN 虚拟网卡与 DNS 接管", lang: lang),
                subtitle: L10n.tr(
                    "Locks enable_tun_mode & enable_dns_settings on in verge.yaml",
                    "verge.yaml 锁定 enable_tun_mode 与 enable_dns_settings 开启",
                    lang: lang
                ),
                enabled: tunEnabled
            ),
            ClashStandardPillar(
                id: "failclosed",
                title: L10n.tr("Fail-Closed Proxy Groups", "Fail-Closed 禁直连逃逸代理组", lang: lang),
                subtitle: L10n.tr(
                    "Builds a DIRECT-free Claude group, strips DIRECT from primary/GLOBAL groups & sanitizes sub-rules",
                    "自动建立无 DIRECT 的 Claude 组，剥离主代理组与 GLOBAL 组中的 DIRECT 并净化 sub-rules",
                    lang: lang
                ),
                enabled: failClosedGroup
            ),
            ClashStandardPillar(
                id: "domains",
                title: L10n.tr("15 Pinned Claude & Ecosystem Domains", "Claude 全家族 + MCP + 生态 15 域名置顶", lang: lang),
                subtitle: L10n.tr(
                    "Forces claude.ai / anthropic.com / MCP / Turnstile / Stripe / Intercom / Datadog through proxy",
                    "claude.ai / anthropic.com / MCP / Turnstile / Stripe / Intercom / Datadog 强制走代理",
                    lang: lang
                ),
                enabled: domainsPinned
            ),
            ClashStandardPillar(
                id: "stun",
                title: L10n.tr("Pinned WebRTC / STUN Ports & Domains", "WebRTC / STUN 协议端口 + 域名双置顶", lang: lang),
                subtitle: L10n.tr(
                    "Places DST-PORT 3478/5349/19302 above domestic rules to block UDP real-IP leaks",
                    "DST-PORT 3478/5349/19302 高于任何国内直连规则，彻底封堵浏览器 UDP 真实 IP 暴露",
                    lang: lang
                ),
                enabled: stunPortsPinned
            ),
            ClashStandardPillar(
                id: "dns",
                title: L10n.tr("Dual-Stack Split-DNS & TLS/QUIC Sniffer", "双栈防污染 Split-DNS + TLS/QUIC 嗅探", lang: lang),
                subtitle: L10n.tr(
                    "Fake-IP (198.18.0.1/16) + domestic DoH for direct routes + tunneled DoH for global traffic",
                    "Fake-IP (198.18.0.1/16) + 国内阿里/腾讯 DoH + 海外经代理隧道 DoH + Sniffer",
                    lang: lang
                ),
                enabled: splitDnsAndSniffer
            ),
            ClashStandardPillar(
                id: "split",
                title: L10n.tr("Curated Domestic List + direct/cncidr Split", "国内主流白名单 + direct/cncidr 高速直连分流", lang: lang),
                subtitle: L10n.tr(
                    "Routes domestic traffic directly at full speed while keeping global & Claude traffic tunneled",
                    "国内网站与 IP 段直连不耗节点流量，海外与 Claude 生态稳定走代理隧道",
                    lang: lang
                ),
                enabled: chinaSplitTunnel
            ),
        ]
    }

    var enabledCount: Int {
        pillars.filter(\.enabled).count
    }

    var isFullyApplied: Bool {
        enabledCount == 6
    }
}

// MARK: - 一键修复透明工作清单模型（5 项真实检查项）

struct RepairPlanItem: Equatable, Identifiable, Sendable {
    var id: Int
    var title: String
    var actionDetail: String
    var targetScope: String
    var requiresAdmin: Bool
    var needsFix: Bool
    var currentStatusText: String
    var cannotAutoAlign: Bool = false
}

enum RepairPlanBuilder {
    static func build(
        audit: HostCLIAuditSnapshot,
        targetTimezone: String,
        timezoneMismatch: Bool,
        timezoneCanAutoAlign: Bool = true,
        lang: AppLanguage = L10n.current
    ) -> [RepairPlanItem] {
        let tunNeedsFix = !audit.proxyAlive || !audit.tunUp
        let isGlobalProxy = audit.rulesDetail.contains("全局代理")
            || audit.clashStandard?.mode?.lowercased() == "global"
        let domainNeedsFix: Bool
        let stunNeedsFix: Bool
        if let std = audit.clashStandard {
            domainNeedsFix = !isGlobalProxy && !std.domainsPinned
            stunNeedsFix = !isGlobalProxy && !std.stunPortsPinned
        } else {
            domainNeedsFix = !isGlobalProxy && !audit.rulesPinned && !audit.rulesDetail.contains("域名已置顶")
            stunNeedsFix = !isGlobalProxy && !audit.rulesPinned
        }
        let noProfile = audit.clashStandard?.noActiveProfile == true
        let subCount = audit.clashStandard?.subscriptionCount ?? 0
        let missingPorts = audit.clashStandard?.missingStunPorts ?? []

        let tzClean = targetTimezone.trimmingCharacters(in: .whitespacesAndNewlines)
        let tzNeedsFix = timezoneMismatch && !tzClean.isEmpty
        let tzCannotAutoAlign = !tzNeedsFix && !timezoneCanAutoAlign && tzClean.isEmpty
        let ipv6NeedsFix = !audit.ipv6Off

        let noProfileLabel = subCount == 0
            ? L10n.tr("Import Subscription in Clash Verge First", "需先在 Clash Verge 导入订阅", lang: lang)
            : L10n.tr("Select Subscription in Clash Verge First", "需先在 Clash Verge 选中订阅", lang: lang)

        let domainStatusText: String
        if !domainNeedsFix {
            domainStatusText = L10n.tr("Pinned", "域名规则已置顶", lang: lang)
        } else if noProfile {
            domainStatusText = noProfileLabel
        } else {
            domainStatusText = L10n.tr("Pending Pin", "待写入置顶", lang: lang)
        }

        let stunStatusText: String
        if !stunNeedsFix {
            stunStatusText = L10n.tr("STUN Pinned", "STUN 端口已置顶", lang: lang)
        } else if noProfile {
            stunStatusText = noProfileLabel
        } else if !missingPorts.isEmpty && missingPorts.count < 3 {
            let portStr = missingPorts.joined(separator: "/")
            stunStatusText = L10n.tr("Missing STUN (\(portStr))", "待补齐 STUN (\(portStr))", lang: lang)
        } else {
            stunStatusText = L10n.tr("Pending STUN Pin", "待补齐 STUN 端口置顶", lang: lang)
        }

        let tzStatusText: String
        if tzNeedsFix {
            tzStatusText = L10n.tr("Sync → \(tzClean)", "待对齐 → \(tzClean)", lang: lang)
        } else if tzCannotAutoAlign {
            tzStatusText = L10n.tr("Cannot Auto-Align (No Exact TZ)", "无法自动对齐（缺精确出口时区）", lang: lang)
        } else {
            tzStatusText = L10n.tr("Matched (Skip)", "时区已一致（跳过）", lang: lang)
        }

        return [
            RepairPlanItem(
                id: 1,
                title: L10n.tr("Start Proxy Core & Restore TUN Adapter", "启动代理客户端并恢复 TUN 虚拟网卡", lang: lang),
                actionDetail: L10n.tr(
                    "Checks Clash Verge core health; if enable_tun_mode was reset to false in verge.yaml, restores it to true and waits for 198.18.* interface.",
                    "检测 Clash Verge 内核是否在线；若 verge.yaml 中 enable_tun_mode 被重置为 false，自动改回 true 并等待 198.18.* 虚拟网卡接管。",
                    lang: lang
                ),
                targetScope: "Clash Verge / verge.yaml",
                requiresAdmin: false,
                needsFix: tunNeedsFix,
                currentStatusText: tunNeedsFix
                    ? L10n.tr("Needs Fix (Core/TUN offline)", "待修复（内核或 TUN 未就绪）", lang: lang)
                    : L10n.tr("Online (Skip)", "已在线（跳过）", lang: lang)
            ),
            RepairPlanItem(
                id: 2,
                title: L10n.tr("Pin 15 Claude & Ecosystem Domains", "智能置顶 Claude 全家族与生态依赖域名", lang: lang),
                actionDetail: L10n.tr(
                    "Preserves existing proxy groups & custom direct rules while pinning Claude, MCP, and Turnstile/Stripe/Intercom/Datadog domains.",
                    "保留你现有的代理组划分与自定义直连规则，确保 Claude 核心、MCP 与 Turnstile/Stripe/Intercom/Datadog 生态域名置顶走代理。",
                    lang: lang
                ),
                targetScope: "Merge.yaml / Script.js / Live Kernel",
                requiresAdmin: false,
                needsFix: domainNeedsFix,
                currentStatusText: domainStatusText
            ),
            RepairPlanItem(
                id: 3,
                title: L10n.tr("Pin WebRTC / STUN Ports (3478 / 5349 / 19302)", "智能补全 WebRTC / STUN 协议端口置顶（3478 / 5349 / 19302）", lang: lang),
                actionDetail: L10n.tr(
                    "Places DST-PORT 3478/5349/19302 ahead of domestic bypass rules and verifies them against live Mihomo /rules.",
                    "在保留原有自定义分流脚本与私有直连域名的前提下，将 DST-PORT 3478/5349/19302 置顶并复检内核实时规则生效。",
                    lang: lang
                ),
                targetScope: "Merge.yaml + Script.js (UDP 3478/5349/19302)",
                requiresAdmin: false,
                needsFix: stunNeedsFix,
                currentStatusText: stunStatusText
            ),
            RepairPlanItem(
                id: 4,
                title: L10n.tr("Sync System Timezone to Claude Exit", "同步系统时区至当前 Claude 出口时区", lang: lang),
                actionDetail: tzClean.isEmpty
                    ? (tzCannotAutoAlign
                        ? L10n.tr(
                            "Exit IP is in a multi-timezone country without an exact IANA timezone; skipping auto-alignment to avoid setting the wrong coast.",
                            "出口位于跨时区国家且未拿到精确 IANA 时区，为避免误改到错误城市，不会自动修改系统时区。",
                            lang: lang
                        )
                        : L10n.tr(
                            "Reads current Claude AI exit timezone and aligns system timezone via systemsetup.",
                            "读取当前 Claude AI 出口所在时区，不一致时调用 systemsetup -settimezone 同步锁定。",
                            lang: lang
                        ))
                    : L10n.tr(
                        "Aligns local timezone (\(audit.localTimezone)) to exit timezone \(tzClean).",
                        "将本机时区（当前 \(audit.localTimezone)）对齐至出口目标时区 \(tzClean)。",
                        lang: lang
                    ),
                targetScope: "/usr/sbin/systemsetup -settimezone",
                requiresAdmin: true,
                needsFix: tzNeedsFix,
                currentStatusText: tzStatusText,
                cannotAutoAlign: tzCannotAutoAlign
            ),
            RepairPlanItem(
                id: 5,
                title: L10n.tr("Disable Wi-Fi IPv6 Bypass", "关闭 Wi-Fi IPv6 防双栈旁路泄漏", lang: lang),
                actionDetail: L10n.tr(
                    "Runs networksetup -setv6off Wi-Fi to prevent dual-stack IPv6 traffic from bypassing the IPv4 tunnel.",
                    "执行 networksetup -setv6off Wi-Fi，防止系统通过物理网卡 IPv6 绕过代理隧道直连。",
                    lang: lang
                ),
                targetScope: "networksetup -setv6off Wi-Fi",
                requiresAdmin: true,
                needsFix: ipv6NeedsFix,
                currentStatusText: ipv6NeedsFix
                    ? L10n.tr("Disable IPv6", "待关闭 IPv6", lang: lang)
                    : L10n.tr("IPv6 Off (Skip)", "IPv6 已关闭（跳过）", lang: lang)
            ),
        ]
    }
}

// MARK: - Claude Code CLI 环境变量与 settings.json 审计（严格脱敏）

struct EnvOverrideFinding: Equatable, Identifiable, Sendable {
    var id: String { "\(source):\(key)" }
    var key: String
    var source: String
    var displayValue: String
    var level: CheckLevel
    var note: String
}

enum CLIEnvAudit {
    static let watchedKeys: [(key: String, secret: Bool, urlLike: Bool, level: CheckLevel, noteEn: String, noteZh: String)] = [
        ("ANTHROPIC_BASE_URL", false, true, .warn, "Custom API endpoint; traffic may bypass official domains", "自定义 API 端点，流量可能绕过官方域名"),
        ("ANTHROPIC_API_KEY", true, false, .warn, "API Key auth active; overrides OAuth account isolation", "使用 API Key 认证，优先于 OAuth 账号隔离"),
        ("ANTHROPIC_AUTH_TOKEN", true, false, .warn, "Custom Auth Token authentication active", "使用自定义 Auth Token 认证"),
        ("CLAUDE_CODE_OAUTH_TOKEN", true, false, .warn, "OAuth Token injected via environment variable", "环境变量注入 OAuth Token"),
        ("HTTPS_PROXY", false, true, .info, "Explicit HTTPS proxy override", "显式指定 HTTPS 代理"),
        ("HTTP_PROXY", false, true, .info, "Explicit HTTP proxy override", "显式指定 HTTP 代理"),
        ("ALL_PROXY", false, true, .info, "Explicit all-protocol proxy override", "显式指定全协议代理"),
        ("NO_PROXY", false, false, .info, "Explicit direct-bypass host list", "显式指定直连绕过列表"),
        ("CLAUDE_CONFIG_DIR", false, false, .info, "Custom CLI config directory redirected", "重定向了 CLI 配置目录"),
        ("CLAUDE_CODE_USE_BEDROCK", false, false, .info, "AWS Bedrock backend enabled", "启用 AWS Bedrock 后端"),
        ("CLAUDE_CODE_USE_VERTEX", false, false, .info, "GCP Vertex backend enabled", "启用 GCP Vertex 后端"),
    ]

    static func sanitizeURL(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed), let scheme = comps.scheme, let host = comps.host else {
            if let atIndex = trimmed.lastIndex(of: "@") {
                return "***@" + String(trimmed[trimmed.index(after: atIndex)...])
            }
            return String(trimmed.prefix(48))
        }
        let portPart = comps.port.map { ":\($0)" } ?? ""
        let authMask = (comps.user != nil || comps.password != nil) ? "***@" : ""
        return "\(scheme)://\(authMask)\(host)\(portPart)"
    }

    static func evaluate(
        settingsEnv: [String: String],
        processEnv: [String: String],
        lang: AppLanguage = L10n.current
    ) -> [EnvOverrideFinding] {
        var findings: [EnvOverrideFinding] = []
        for item in watchedKeys {
            let note = (lang == .en) ? item.noteEn : item.noteZh
            if let val = settingsEnv[item.key], !val.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let shown = item.secret
                    ? L10n.tr("Set (redacted, len \(val.count))", "已设置（已隐藏，长度 \(val.count)）", lang: lang)
                    : (item.urlLike ? sanitizeURL(val) : String(val.prefix(60)))
                findings.append(EnvOverrideFinding(key: item.key, source: "settings.json", displayValue: shown, level: item.level, note: note))
            } else if let val = processEnv[item.key], !val.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let shown = item.secret
                    ? L10n.tr("Set (redacted, len \(val.count))", "已设置（已隐藏，长度 \(val.count)）", lang: lang)
                    : (item.urlLike ? sanitizeURL(val) : String(val.prefix(60)))
                let procSrc = L10n.tr("Process Env", "进程环境", lang: lang)
                findings.append(EnvOverrideFinding(key: item.key, source: procSrc, displayValue: shown, level: item.level, note: note))
            }
        }
        return findings
    }
}

// MARK: - 本地出口 IP 历史记录（24h 去重 + 最多 10 条）

struct IPHistoryEntry: Codable, Equatable, Identifiable, Sendable {
    var id: String { "\(ip)-\(timestamp.timeIntervalSince1970)" }
    var ip: String
    var countryCode: String
    var location: String
    var timestamp: Date
}

enum IPHistoryStore {
    static let maxEntries = 10

    static func record(
        ip: String,
        countryCode: String,
        location: String,
        now: Date = Date(),
        existing: [IPHistoryEntry]
    ) -> [IPHistoryEntry] {
        let cleanIP = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleanIP.isEmpty else { return existing }
        if let latest = existing.first {
            let hours = now.timeIntervalSince(latest.timestamp) / 3600.0
            if latest.ip == cleanIP && hours >= 0 && hours < 24.0 {
                return existing
            }
        }
        var updated = existing
        updated.insert(
            IPHistoryEntry(
                ip: cleanIP,
                countryCode: countryCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
                location: location.trimmingCharacters(in: .whitespacesAndNewlines),
                timestamp: now
            ),
            at: 0
        )
        if updated.count > maxEntries {
            updated = Array(updated.prefix(maxEntries))
        }
        return updated
    }
}

// MARK: - RFC 5389 STUN Binding 报文编解码

enum STUNCodec {
    static let magicCookie: UInt32 = 0x2112_A442

    static func buildBindingRequest(transactionID: [UInt8]) -> Data {
        precondition(transactionID.count == 12, "STUN transaction ID must be 12 bytes")
        var bytes: [UInt8] = [
            0x00, 0x01,             // Binding Request
            0x00, 0x00,             // Message Length = 0
            0x21, 0x12, 0xA4, 0x42, // Magic Cookie
        ]
        bytes.append(contentsOf: transactionID)
        return Data(bytes)
    }

    static func parseBindingResponse(_ data: Data, transactionID: [UInt8]) -> String? {
        let bytes = [UInt8](data)
        guard bytes.count >= 20 else { return nil }
        guard bytes[0] == 0x01 && bytes[1] == 0x01 else { return nil }
        guard Array(bytes[8..<20]) == transactionID else { return nil }

        let cookieBytes: [UInt8] = [0x21, 0x12, 0xA4, 0x42]
        var pos = 20
        while pos + 4 <= bytes.count {
            let attrType = (UInt16(bytes[pos]) << 8) | UInt16(bytes[pos + 1])
            let attrLen = Int((UInt16(bytes[pos + 2]) << 8) | UInt16(bytes[pos + 3]))
            let valStart = pos + 4
            let valEnd = valStart + attrLen
            guard valEnd <= bytes.count else { break }

            if attrType == 0x0020 && attrLen >= 8 && bytes[valStart + 1] == 0x01 {
                let b0 = bytes[valStart + 4] ^ cookieBytes[0]
                let b1 = bytes[valStart + 5] ^ cookieBytes[1]
                let b2 = bytes[valStart + 6] ^ cookieBytes[2]
                let b3 = bytes[valStart + 7] ^ cookieBytes[3]
                return "\(b0).\(b1).\(b2).\(b3)"
            }
            if attrType == 0x0001 && attrLen >= 8 && bytes[valStart + 1] == 0x01 {
                let b0 = bytes[valStart + 4]
                let b1 = bytes[valStart + 5]
                let b2 = bytes[valStart + 6]
                let b3 = bytes[valStart + 7]
                return "\(b0).\(b1).\(b2).\(b3)"
            }

            let padding = (4 - (attrLen % 4)) % 4
            pos = valEnd + padding
        }
        return nil
    }
}

// MARK: - 面板展示状态聚合结构与即时双语转换

struct EndpointIPCardState: Equatable, Sendable {
    var loading: Bool = true
    var ip: String?
    var countryCode: String = ""
    var geoSummary: String = ""
    var sourceNote: String = ""
}

struct IPRiskReport: Equatable, Sendable {
    var ip: String
    var country: String = ""
    var countryCode: String = ""
    var region: String = ""
    var city: String = ""
    var timezone: String = ""
    var asn: String = ""
    var organization: String = ""
    var isp: String = ""
    var isResidential: Bool?
    var companyType: String = ""
    var isVpn: Bool?
    var isProxy: Bool?
    var isTor: Bool?
    var isCrawler: Bool?
    var isAbuser: Bool?
    var rawTrustScore: Int?
    var sourceLabel: String = ""
}

struct AvailabilityItem: Equatable, Identifiable, Sendable {
    var id: String { name }
    var name: String
    var subtitle: String
    var reachable: Bool
    var latencyMs: Int?
    var restrictedBlocked: Bool = false
}

struct DNSLeakReport: Equatable, Sendable {
    var loading: Bool = true
    var tunnelFakeIPActive: Bool = false
    var claudeFakeIPDetail: String = ""
    var resolverIP: String?
    var resolverCountryCode: String = ""
    var resolverISP: String = ""
    var isLeaked: Bool = false
    var statusText: String = "检测中…"
    var level: CheckLevel = .loading

    func localizedStatusText(in lang: AppLanguage) -> String {
        if loading { return L10n.tr("Checking…", "检测中…", lang: lang) }
        if isLeaked { return L10n.tr("Possible Leak (CN DNS)", "可能泄露（中国 DNS）", lang: lang) }
        if !tunnelFakeIPActive && resolverIP == nil {
            return L10n.tr("Fake-IP Tunnel Inactive", "DNS 未走 Fake-IP 隧道", lang: lang)
        }
        if resolverIP == nil {
            return L10n.tr("Encrypted DNS / Unexposed", "加密 DNS / 未暴露出口", lang: lang)
        }
        return L10n.tr("No Leak Detected", "未检测到泄露", lang: lang)
    }
}

struct UDPLeakReport: Equatable, Sendable {
    var loading: Bool = true
    var exposedIPs: [String] = []
    var isLeaked: Bool = false
    var statusText: String = "检测中…"
    var detail: String = ""
    var level: CheckLevel = .loading

    func localizedStatusText(in lang: AppLanguage) -> String {
        if loading { return L10n.tr("Checking…", "检测中…", lang: lang) }
        if exposedIPs.isEmpty { return L10n.tr("UDP Blocked / Zero Exposure", "UDP 不出网 / 零暴露", lang: lang) }
        if isLeaked { return L10n.tr("Non-Proxy UDP IP Exposed", "发现非代理 UDP 出口", lang: lang) }
        if level == .ok { return L10n.tr("No Leak Detected", "未检测到泄露", lang: lang) }
        return L10n.tr("UDP Exit Acquired", "已获取 UDP 出口", lang: lang)
    }

    func localizedDetail(in lang: AppLanguage) -> String {
        if exposedIPs.isEmpty { return L10n.tr("No public STUN UDP response", "STUN 无公网 UDP 响应", lang: lang) }
        if isLeaked { return L10n.tr("Mismatches Claude exit IP", "与 Claude 出口不一致", lang: lang) }
        if level == .ok { return L10n.tr("UDP exit matches Claude exit IP", "UDP 出口与 Claude 出口一致", lang: lang) }
        return L10n.tr("Waiting for Claude exit comparison", "等待 Claude 出口比对", lang: lang)
    }
}

struct HostCLIAuditSnapshot: Codable, Equatable, Sendable {
    var proxyMode: String = "clash-verge"
    var proxyName: String = "Clash Verge"
    var proxyAlive: Bool = false
    var tunUp: Bool = false
    var rulesPinned: Bool = false
    var rulesDetail: String = ""
    var clashStandard: ClashStandardStatus? = nil
    var activeProxyDigest: String? = nil
    var bodyguardState: String = "未检测"
    var bodyguardAlive: Bool = false
    var ipv6Off: Bool = false
    var appleLocale: String = ""
    var preferredLanguage: String = ""
    var defaultBrowserName: String? = nil
    var browserAcceptLanguages: String? = nil
    var localTimezone: String = TimeZone.current.identifier
    var vmStatus: String = "未知"
    var isVirtualMachine: Bool = false
    var gpuName: String = ""
    var cjkFonts: [String] = []

    var cliFound: Bool = false
    var cliPath: String = ""
    var cliRealPath: String = ""
    var cliVersion: String = ""
    var cliInstallSource: String = ""
    var cliConflicts: [String] = []
    var cliLoggedIn: Bool = false
    var cliAccountName: String = ""
    var cliAccountEmail: String = ""
    var cliKeychainValid: Bool = false
    var cliRunningCount: Int = 0
    var userID: String = ""
    var machineID: String = ""
    var settingsEnv: [String: String] = [:]

    func localizedRulesDetail(in lang: AppLanguage) -> String {
        guard lang == .en else { return rulesDetail.isEmpty ? "未检测" : rulesDetail }
        if rulesDetail.contains("全局代理") { return "Global Proxy Mode (All Tunneled)" }
        if rulesDetail.contains("均已置顶") { return "Claude Domains & STUN Ports Pinned" }
        if rulesDetail.contains("缺少 STUN") {
            if let missing = clashStandard?.missingStunPorts, !missing.isEmpty {
                return "Domains Pinned, Missing STUN (\(missing.joined(separator: "/")))"
            }
            return "Domains Pinned, Missing STUN Ports"
        }
        if rulesDetail.contains("缺少 Claude 域名") { return "STUN Ports Pinned, Missing Claude Domains" }
        if rulesDetail.contains("尚未导入任何订阅") { return "No Subscription Imported in Clash Verge (Rules Inactive)" }
        if rulesDetail.contains("未选中订阅") { return "No Active Clash Verge Subscription (Rules Not Loaded)" }
        if rulesDetail.contains("空壳") { return "Empty Runtime Shell (Refresh Clash Verge Profile)" }
        if rulesDetail.contains("Fake-IP") { return "\(proxyName) Fake-IP Routing Active" }
        if rulesDetail.contains("未生效") { return "Clash Pinned Rules Inactive" }
        return rulesPinned ? "Pinned" : "No Pinned Rules Detected"
    }

    func localizedBodyguardState(in lang: AppLanguage) -> String {
        if bodyguardAlive {
            return L10n.tr("Daemon Active", "守护运行中", lang: lang)
        }
        return L10n.tr("Optional (Built-in Sentinel)", "未安装（可用内置哨兵）", lang: lang)
    }

    func localizedInstallSource(in lang: AppLanguage) -> String {
        guard lang == .en else { return cliInstallSource }
        if cliInstallSource.contains("native") { return "native (Official)" }
        if cliInstallSource.contains("自定义") { return "Custom Path" }
        if cliInstallSource.contains("未安装") { return "Not Installed" }
        return cliInstallSource
    }

    func localizedVmStatus(in lang: AppLanguage) -> String {
        guard lang == .en else { return vmStatus }
        let gpuPart = gpuName.isEmpty ? "" : " (\(gpuName))"
        return isVirtualMachine ? "Virtual Machine\(gpuPart)" : "Physical Mac\(gpuPart)"
    }
}

struct NetblockState: Equatable, Sendable {
    var busy: Bool = false
    var applied: Bool = false
    var blockedInFile: Bool = false
    var tunOn: Bool = false
    var coreConnected: Bool = false
    var note: String = ""
}

// MARK: - 实时哨兵异常判定与边沿去重告警引擎

enum SystemAlertSeverity: String, Equatable, Sendable {
    case warning
    case critical
}

struct SystemAlertEvent: Equatable, Identifiable, Sendable {
    var id: String { key }
    var key: String
    var severity: SystemAlertSeverity
    var title: String
    var body: String
    var menuBarText: String
}

struct AlertEvaluationOutput: Equatable, Sendable {
    var toNotify: [SystemAlertEvent]
    var updatedKeys: Set<String>
    var menuBarAlertText: String?
}

enum AlertDecisionEngine {
    static func evaluate(
        previousKeys: Set<String>,
        previousClaudeIP: String?,
        claudeIP: String?,
        countryCode: String,
        geoSummary: String,
        isRestricted: Bool,
        restrictedName: String?,
        udpLeaked: Bool,
        dnsLeaked: Bool,
        timezoneMismatch: Bool,
        hostLoaded: Bool,
        host: HostCLIAuditSnapshot,
        netblockActive: Bool,
        lang: AppLanguage = L10n.current
    ) -> AlertEvaluationOutput {
        if netblockActive {
            return AlertEvaluationOutput(toNotify: [], updatedKeys: [], menuBarAlertText: nil)
        }

        let cliNote: String
        if hostLoaded && host.cliRunningCount > 0 {
            cliNote = L10n.tr(
                " (\(host.cliRunningCount) active terminal claude process(es)!)",
                "（当前有 \(host.cliRunningCount) 个终端 claude 进程正在运行！）",
                lang: lang
            )
        } else {
            cliNote = ""
        }

        var activeIssues: [SystemAlertEvent] = []

        if hostLoaded {
            if !host.proxyAlive {
                activeIssues.append(SystemAlertEvent(
                    key: "critical:proxy_down",
                    severity: .critical,
                    title: L10n.tr("Proxy Client Stopped", "代理客户端已停止运行", lang: lang),
                    body: L10n.tr(
                        "\(host.proxyName) core is offline — direct IP exposure risk\(cliNote)",
                        "\(host.proxyName) 内核未在线，Claude Code 存在直连中断或暴露风险\(cliNote)",
                        lang: lang
                    ),
                    menuBarText: L10n.tr("⚠️ Proxy Down", "⚠️ 代理停止", lang: lang)
                ))
            } else if !host.tunUp {
                activeIssues.append(SystemAlertEvent(
                    key: "critical:tun_down",
                    severity: .critical,
                    title: L10n.tr("TUN Adapter Dropped", "TUN 虚拟网卡已掉线", lang: lang),
                    body: L10n.tr(
                        "No 198.18.* tunnel interface found — terminal traffic may bypass proxy\(cliNote)",
                        "未检测到 198.18.* 隧道接管，终端流量可能绕过代理直连\(cliNote)",
                        lang: lang
                    ),
                    menuBarText: L10n.tr("⚠️ TUN Down", "⚠️ TUN掉线", lang: lang)
                ))
            }
        }

        let cc = countryCode.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if isRestricted {
            let rName = restrictedName
                ?? RegionHelper.restrictedName(for: cc, lang: lang)
                ?? (cc.isEmpty ? L10n.tr("Restricted", "受限区域", lang: lang) : cc)
            let masked = claudeIP.map { IPMasker.mask($0, enabled: true) } ?? L10n.tr("Unknown", "未知", lang: lang)
            activeIssues.append(SystemAlertEvent(
                key: "critical:restricted:\(cc)",
                severity: .critical,
                title: L10n.tr("Claude Exit in Restricted Region (\(rName))", "Claude 出口落入受限高危区域（\(rName)）", lang: lang),
                body: L10n.tr(
                    "Current exit \(masked) is in \(rName) — switch proxy nodes immediately\(cliNote)",
                    "当前出口 \(masked) 位于 \(rName)，极易触发封号风控，请立即切换节点\(cliNote)",
                    lang: lang
                ),
                menuBarText: L10n.tr("⚠️ Restricted(\(cc.isEmpty ? rName : cc))", "⚠️ 受限区(\(cc.isEmpty ? rName : cc))", lang: lang)
            ))
        }

        if udpLeaked {
            activeIssues.append(SystemAlertEvent(
                key: "critical:udp_leak",
                severity: .critical,
                title: L10n.tr("WebRTC / UDP Leak Detected", "检测到 WebRTC / UDP 出口泄漏", lang: lang),
                body: L10n.tr(
                    "STUN returned a public IP different from your Claude proxy exit\(cliNote)",
                    "STUN 探测返回了与 Claude 代理出口不一致的公网 IP\(cliNote)",
                    lang: lang
                ),
                menuBarText: L10n.tr("⚠️ UDP Leak", "⚠️ UDP泄露", lang: lang)
            ))
        }

        if let prev = previousClaudeIP, !prev.isEmpty,
           let cur = claudeIP, !cur.isEmpty,
           prev != cur {
            let maskedCur = IPMasker.mask(cur, enabled: true)
            let locDesc = !geoSummary.isEmpty ? geoSummary : (cc.isEmpty ? L10n.tr("Unknown", "未知地区", lang: lang) : cc)
            activeIssues.append(SystemAlertEvent(
                key: "warning:ip_changed:\(cur)",
                severity: .warning,
                title: L10n.tr("Claude AI Exit IP Changed", "Claude AI 出口 IP 已变更", lang: lang),
                body: L10n.tr(
                    "New exit: \(locDesc) (\(maskedCur))\(cliNote)",
                    "当前新出口：\(locDesc) (\(maskedCur))\(cliNote)",
                    lang: lang
                ),
                menuBarText: L10n.tr("⚡ IP Changed", "⚡ IP变更", lang: lang)
            ))
        }

        if dnsLeaked {
            activeIssues.append(SystemAlertEvent(
                key: "warning:dns_leak",
                severity: .warning,
                title: L10n.tr("Potential Domestic DNS Leak", "DNS 解析疑似泄漏至国内服务器", lang: lang),
                body: L10n.tr(
                    "Claude exit is overseas while a domestic DNS resolver answered — check Split-DNS.",
                    "Claude 出口在海外但检测到国内 DNS 解析器响应，建议检查 Split-DNS 配置。",
                    lang: lang
                ),
                menuBarText: L10n.tr("⚡ DNS Risk", "⚡ DNS风险", lang: lang)
            ))
        }

        if hostLoaded && timezoneMismatch {
            activeIssues.append(SystemAlertEvent(
                key: "warning:tz_mismatch",
                severity: .warning,
                title: L10n.tr("Timezone Mismatches Claude Exit", "本机时区与 Claude 出口不一致", lang: lang),
                body: L10n.tr(
                    "Local timezone (\(host.localTimezone)) differs from exit region — click Quick Fix to align.",
                    "本机时区 (\(host.localTimezone)) 与当前出口地区偏移不符，可打开面板一键对齐。",
                    lang: lang
                ),
                menuBarText: L10n.tr("⚡ TZ Mismatch", "⚡ 时区不符", lang: lang)
            ))
        }

        if hostLoaded && !host.ipv6Off {
            activeIssues.append(SystemAlertEvent(
                key: "warning:ipv6_on",
                severity: .warning,
                title: L10n.tr("Wi-Fi IPv6 Enabled", "Wi-Fi IPv6 尚未关闭", lang: lang),
                body: L10n.tr(
                    "Dual-stack IPv6 may bypass the IPv4 tunnel — consider disabling Wi-Fi IPv6.",
                    "开启双栈可能导致部分请求绕过 IPv4 隧道，建议关闭 Wi-Fi IPv6。",
                    lang: lang
                ),
                menuBarText: L10n.tr("⚡ IPv6 On", "⚡ IPv6开启", lang: lang)
            ))
        }

        if hostLoaded && host.proxyAlive && host.tunUp && !host.rulesPinned {
            if host.clashStandard?.noActiveProfile == true {
                let noSub = (host.clashStandard?.subscriptionCount ?? 0) == 0
                activeIssues.append(SystemAlertEvent(
                    key: "warning:no_clash_profile",
                    severity: .warning,
                    title: noSub
                        ? L10n.tr("No Subscription Imported in Clash Verge", "Clash Verge 尚未导入代理订阅", lang: lang)
                        : L10n.tr("No Active Subscription Selected in Clash Verge", "Clash Verge 尚未选中代理订阅", lang: lang),
                    body: L10n.tr(
                        "Import and select a subscription in Clash Verge first — pinned routes and STUN locks cannot activate without one.",
                        "请先在 Clash Verge 导入并选中一个代理订阅，否则分流规则、域名置顶与 STUN 端口封堵均无法加载生效。",
                        lang: lang
                    ),
                    menuBarText: L10n.tr("⚠️ No Subscription", "⚠️ 无订阅", lang: lang)
                ))
            } else {
                activeIssues.append(SystemAlertEvent(
                    key: "warning:rules_unpinned",
                    severity: .warning,
                    title: L10n.tr("Missing Pinned Clash / STUN Rules", "Clash 置顶路由或 STUN 端口规则缺失", lang: lang),
                    body: host.localizedRulesDetail(in: lang),
                    menuBarText: L10n.tr("⚡ Rules Missing", "⚡ 规则缺失", lang: lang)
                ))
            }
        }

        let newAlerts = activeIssues.filter { !previousKeys.contains($0.key) }

        var nextKeys = Set(activeIssues.map(\.key))
        if let cur = claudeIP, !cur.isEmpty, previousKeys.contains("warning:ip_changed:\(cur)") {
            nextKeys.insert("warning:ip_changed:\(cur)")
        }

        let persistentForBar = activeIssues.filter { !$0.key.hasPrefix("warning:ip_changed:") }
        let topBarEvent = persistentForBar.first(where: { $0.severity == .critical })
            ?? persistentForBar.first

        return AlertEvaluationOutput(
            toNotify: newAlerts,
            updatedKeys: nextKeys,
            menuBarAlertText: topBarEvent?.menuBarText
        )
    }
}
