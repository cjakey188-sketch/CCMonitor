import Foundation
import AppKit
import Network

// MARK: - 本地历史文件存储（权限 0700 / 0600）

enum IPHistoryPersistence {
    static var defaultFileURL: URL {
        URL(fileURLWithPath: NSHomeDirectory())
            .appendingPathComponent(".claude-cli-monitor", isDirectory: true)
            .appendingPathComponent("ip-history.json", isDirectory: false)
    }

    static func load(from url: URL = defaultFileURL) -> [IPHistoryEntry] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return (try? decoder.decode([IPHistoryEntry].self, from: data)) ?? []
    }

    static func save(_ entries: [IPHistoryEntry], to url: URL = defaultFileURL) {
        let dir = url.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: dir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(entries) else { return }

        let tmp = url.appendingPathExtension("tmp")
        try? data.write(to: tmp, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tmp.path)
        _ = try? FileManager.default.replaceItemAt(url, withItemAt: tmp)
        if !FileManager.default.fileExists(atPath: url.path) {
            try? FileManager.default.moveItem(at: tmp, to: url)
        }
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    static func clear(at url: URL = defaultFileURL) {
        try? FileManager.default.removeItem(at: url)
    }
}

// MARK: - 脚本输出解析与异步执行器

enum NetblockOutputParser {
    static func parse(_ raw: String, previous: NetblockState = NetblockState()) -> NetblockState {
        var state = previous
        state.busy = false
        var failText = ""
        var noteText = ""
        var sawApplied = false

        for line in raw.split(whereSeparator: \.isNewline) {
            let text = String(line)
            if text.hasPrefix("FAIL:") {
                failText = String(text.dropFirst(5)).trimmingCharacters(in: .whitespaces)
                continue
            }
            let parts = text.split(separator: "=", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { continue }
            switch parts[0] {
            case "blocked": state.blockedInFile = (parts[1] == "1")
            case "applied":
                state.applied = (parts[1] == "1")
                sawApplied = true
            case "tun": state.tunOn = (parts[1] == "1")
            case "core": state.coreConnected = (parts[1] == "1")
            case "note": noteText = parts[1]
            default: break
            }
        }
        if !sawApplied && !state.coreConnected {
            state.applied = state.blockedInFile
        }
        if !failText.isEmpty {
            state.note = failText
        } else if !noteText.isEmpty {
            state.note = noteText
        }
        return state
    }
}

private final class ScriptDeadline: @unchecked Sendable {
    private let lock = NSLock()
    private var expired = false

    func expire(_ process: Process) {
        lock.lock()
        defer { lock.unlock() }
        guard process.isRunning else { return }
        expired = true
        process.terminate()
    }

    var timedOut: Bool {
        lock.lock()
        defer { lock.unlock() }
        return expired
    }
}

struct LocalScriptRunner: Sendable {
    let guardScriptPath: String

    init(sourceFile: String = #filePath) {
        self.guardScriptPath = Self.locateGuardScript(sourceFile: sourceFile)
    }

    private static func locateGuardScript(sourceFile: String) -> String {
        var candidates: [URL] = []
        if let resURL = Bundle.main.resourceURL {
            candidates.append(resURL.appendingPathComponent("scripts/cli-guard.sh"))
        }
        if let execURL = Bundle.main.executableURL {
            candidates.append(
                execURL
                    .deletingLastPathComponent()
                    .deletingLastPathComponent()
                    .appendingPathComponent("Resources/scripts/cli-guard.sh")
            )
        }
        let sourceRoot = URL(fileURLWithPath: sourceFile)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        candidates.append(sourceRoot.appendingPathComponent("scripts/cli-guard.sh"))
        candidates.append(URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("cli-monitor/scripts/cli-guard.sh"))

        for url in candidates where FileManager.default.isReadableFile(atPath: url.path) {
            return url.path
        }
        return candidates.first?.path ?? ""
    }

    func execute(_ args: [String], timeout: TimeInterval = 25) async -> (output: String, exitCode: Int32, timedOut: Bool) {
        let script = guardScriptPath
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                guard !script.isEmpty, FileManager.default.fileExists(atPath: script) else {
                    continuation.resume(returning: ("FAIL:找不到内置检测脚本 cli-guard.sh", 127, false))
                    return
                }
                let tmp = FileManager.default.temporaryDirectory
                    .appendingPathComponent("cli-monitor-out-\(UUID().uuidString).txt")
                guard FileManager.default.createFile(atPath: tmp.path, contents: nil, attributes: [.posixPermissions: 0o600]),
                      let fh = try? FileHandle(forWritingTo: tmp) else {
                    continuation.resume(returning: ("FAIL:无法创建临时输出文件", 1, false))
                    return
                }
                defer {
                    try? fh.close()
                    try? FileManager.default.removeItem(at: tmp)
                }

                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/bin/bash")
                proc.arguments = [script] + args
                proc.standardOutput = fh
                proc.standardError = fh

                do {
                    try proc.run()
                } catch {
                    continuation.resume(returning: ("FAIL:无法启动检测脚本 \(error.localizedDescription)", 1, false))
                    return
                }

                let deadline = ScriptDeadline()
                let watchdog = DispatchWorkItem { deadline.expire(proc) }
                DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: watchdog)
                proc.waitUntilExit()
                watchdog.cancel()

                let data = (try? Data(contentsOf: tmp)) ?? Data()
                let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                continuation.resume(returning: (text, proc.terminationStatus, deadline.timedOut))
            }
        }
    }
}

// MARK: - 渐进式主面板状态与实时哨兵协调器

@MainActor
final class MonitorViewModel: ObservableObject {
    @Published var chinaCard = EndpointIPCardState()
    @Published var cloudflareCard = EndpointIPCardState()
    @Published var claudeCard = EndpointIPCardState()

    @Published var riskLoading = true
    @Published var riskReport: IPRiskReport?
    @Published var trustResult = TrustEvaluation.evaluate(
        ip: nil, countryCode: nil, rawScore: nil,
        isResidential: nil, isVpn: nil, isProxy: nil, isTor: nil, isAbuser: nil
    )

    @Published var availabilityLoading = true
    @Published var availabilityItems: [AvailabilityItem] = [
        AvailabilityItem(name: "api.anthropic.com", subtitle: "Claude Code CLI 核心接口", reachable: false, latencyMs: nil),
        AvailabilityItem(name: "claude.ai", subtitle: "Claude Web 主站", reachable: false, latencyMs: nil),
        AvailabilityItem(name: "anthropic.com", subtitle: "Anthropic 官网与认证", reachable: false, latencyMs: nil),
    ]

    @Published var dnsReport = DNSLeakReport()
    @Published var udpReport = UDPLeakReport()

    @Published var hostAuditLoading = true
    @Published var hostAudit = HostCLIAuditSnapshot()
    @Published var envFindings: [EnvOverrideFinding] = []

    @Published var netblock = NetblockState()
    @Published var fixBusy = false
    @Published var standardBusy = false
    @Published var showRepairSheet = false
    @Published var repairLogs: [String] = []
    @Published var actionBanner = ""

    @Published var ipHistory: [IPHistoryEntry] = []
    @Published var maskIPs = false
    @Published var appearanceMode: AppearanceMode = .system
    @Published var language: AppLanguage = .zh {
        didSet {
            L10n.current = language
            UserDefaults.standard.set(language.rawValue, forKey: "cli_monitor.app_language")
            recomputeLocalizedDerivedState()
        }
    }
    @Published var lastCheckedAt: Date?

    // 实时哨兵状态
    @Published var sentinelEnabled = true {
        didSet {
            if sentinelEnabled {
                startSentinel()
            } else {
                stopSentinelTimersOnly()
            }
        }
    }
    var lastSentinelHeartbeatAt: Date?
    @Published var lastTriggerReason: String = "启动初检"
    @Published private(set) var isRefreshing = false
    @Published private(set) var currentMenuBarAlertText: String?

    var onStatusBarUpdate: ((OverallHealth, String, String?) -> Void)?
    var onSystemAlerts: (([SystemAlertEvent]) -> Void)?

    private let network = NetworkProbeService()
    private let scripts = LocalScriptRunner()
    private var probeGeneration = 0
    private var activeTasks = 0

    // 边沿去重状态与观察器
    private var activeAlertKeys: Set<String> = []
    private var lastConfirmedClaudeIP: String?
    private var lastObservedProxyDigest: String?
    private var sentinelStarted = false
    private var pathMonitor: NWPathMonitor?
    private let pathMonitorQueue = DispatchQueue(label: "local.claude-code-monitor.netpath", qos: .utility)
    private var didReceiveInitialPath = false
    private var debounceTask: Task<Void, Never>?
    private var localHeartbeatTimer: Timer?
    private var remoteTraceTimer: Timer?
    private var systemObserverTokens: [NSObjectProtocol] = []
    private var heartbeatRunning = false

    init() {
        let initialLang: AppLanguage
        if let saved = UserDefaults.standard.string(forKey: "cli_monitor.app_language"),
           let parsed = AppLanguage(rawValue: saved) {
            initialLang = parsed
        } else {
            initialLang = AppLanguage.detectSystemDefault()
        }
        L10n.current = initialLang
        self.language = initialLang
        self.ipHistory = IPHistoryPersistence.load()
    }

    func tr(_ en: String, _ zh: String) -> String {
        L10n.tr(en, zh, lang: language)
    }

    var localizedTriggerReason: String {
        guard language == .en else { return lastTriggerReason }
        switch lastTriggerReason {
        case "启动初检": return "Initial Check"
        case "手动检测": return "Manual Check"
        case "菜单栏刷新": return "Menu Bar Refresh"
        case "实时哨兵巡检": return "Sentinel Check"
        case "代理节点或隧道状态切换": return "Node / Tunnel Switched"
        case "网络路径/网卡状态变化": return "Network Path Changed"
        case "系统休眠唤醒": return "Wake from Sleep"
        case "系统时区变更": return "Timezone Changed"
        case "系统地区/语言设置变更": return "Locale Changed"
        case "定时巡检发现出口状态变动": return "Periodic Exit Check"
        case "一键修复后复检": return "Post-Fix Re-check"
        case "套用标准方案后复检": return "Post-Standard Re-check"
        case "选中订阅后复检": return "Post-Subscription Re-check"
        default: return lastTriggerReason
        }
    }

    private func recomputeLocalizedDerivedState() {
        let ip = riskReport?.ip ?? claudeCard.ip
        let cc = effectiveClaudeCountryCode.isEmpty ? nil : effectiveClaudeCountryCode
        trustResult = TrustEvaluation.evaluate(
            ip: ip,
            countryCode: cc,
            rawScore: riskReport?.rawTrustScore,
            isResidential: riskReport?.isResidential,
            isVpn: riskReport?.isVpn,
            isProxy: riskReport?.isProxy,
            isTor: riskReport?.isTor,
            isAbuser: riskReport?.isAbuser,
            lang: language
        )
        if !hostAuditLoading {
            envFindings = CLIEnvAudit.evaluate(
                settingsEnv: hostAudit.settingsEnv,
                processEnv: ProcessInfo.processInfo.environment,
                lang: language
            )
        }
        evaluateAlertsAndSyncBar()
    }

    var effectiveClaudeCountryCode: String {
        if let cc = riskReport?.countryCode, !cc.isEmpty { return cc.uppercased() }
        if !claudeCard.countryCode.isEmpty { return claudeCard.countryCode.uppercased() }
        return ""
    }

    var hasIPv6Environment: Bool {
        if let ip = claudeCard.ip, IPMasker.isIPv6(ip) { return true }
        if let ip = cloudflareCard.ip, IPMasker.isIPv6(ip) { return true }
        if !hostAuditLoading && !hostAudit.ipv6Off { return true }
        return false
    }

    var targetRepairTimezone: String {
        RegionHelper.repairTargetTimezone(
            exactTZ: riskReport?.timezone,
            countryCode: effectiveClaudeCountryCode
        )
    }

    var timezoneVerdict: ConsistencyVerdict {
        TimezoneCheck.evaluate(
            localTzID: hostAudit.localTimezone,
            claudeTzID: riskReport?.timezone,
            claudeCountryCode: effectiveClaudeCountryCode
        )
    }

    var browserLanguageVerdict: ConsistencyVerdict {
        LanguageCheck.evaluateBrowser(
            browserName: hostAudit.defaultBrowserName,
            acceptLanguages: hostAudit.browserAcceptLanguages,
            claudeCountryCode: effectiveClaudeCountryCode
        )
    }

    var machineLanguageVerdict: ConsistencyVerdict {
        LanguageCheck.evaluateMachine(
            preferredLanguage: hostAudit.preferredLanguage,
            appleLocale: hostAudit.appleLocale,
            browserMatched: browserLanguageVerdict.level == .ok,
            claudeCountryCode: effectiveClaudeCountryCode
        )
    }

    var clashStandard: ClashStandardStatus {
        hostAudit.clashStandard ?? ClashStandardStatus()
    }

    var clashHasNoSubscription: Bool {
        guard !hostAuditLoading else { return false }
        return hostAudit.proxyMode == "clash-verge" && hostAudit.clashStandard?.noActiveProfile == true
    }

    var clashSubscriptionCount: Int {
        hostAudit.clashStandard?.subscriptionCount ?? 0
    }

    var repairPlanItems: [RepairPlanItem] {
        let tzTarget = targetRepairTimezone
        let isMultiUnresolved = tzTarget.isEmpty
            && RegionHelper.multiTimezoneCountries.contains(effectiveClaudeCountryCode)
            && timezoneVerdict.level != .ok
        return RepairPlanBuilder.build(
            audit: hostAudit,
            targetTimezone: tzTarget,
            timezoneMismatch: timezoneVerdict.level == .warn,
            timezoneCanAutoAlign: !isMultiUnresolved
        )
    }

    var needsHostFix: Bool {
        guard !hostAuditLoading else { return false }
        return repairPlanItems.contains(where: \.needsFix)
    }

    var overallHealth: OverallHealth {
        let criticalFail = !hostAuditLoading && (!hostAudit.proxyAlive || !hostAudit.tunUp || claudeCard.ip == nil)
        let langWarn = browserLanguageVerdict.level == .warn || machineLanguageVerdict.level == .warn
        let hasWarn = (!hostAuditLoading && (!hostAudit.rulesPinned || !hostAudit.ipv6Off || timezoneVerdict.level == .warn || langWarn))
            || !envFindings.isEmpty
        return OverallHealth.evaluate(
            isChecking: isRefreshing && claudeCard.loading,
            netblockActive: netblock.applied || netblock.blockedInFile,
            isRestrictedRegion: trustResult.isRestricted,
            trustScore: trustResult.score,
            hasUDPLeak: udpReport.isLeaked,
            hasDNSLeak: dnsReport.isLeaked,
            hostCriticalFail: criticalFail,
            hasWarnings: hasWarn
        )
    }

    func formattedIP(_ ip: String?) -> String {
        guard let ip, !ip.isEmpty else { return tr("Failed", "获取失败") }
        if maskIPs {
            return IPMasker.mask(ip, enabled: true)
        }
        return IPMasker.truncateIPv6(ip)
    }

    func copyToPasteboard(_ value: String) {
        guard !value.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
    }

    private func evaluateAlertsAndSyncBar() {
        // 首次启动且核心卡片还在加载时不抢跑报残缺状态；但一旦本机审计发现 TUN/代理掉线可立即报警
        let canEvaluate = !hostAuditLoading || !claudeCard.loading
        if canEvaluate {
            let output = AlertDecisionEngine.evaluate(
                previousKeys: activeAlertKeys,
                previousClaudeIP: lastConfirmedClaudeIP,
                claudeIP: claudeCard.ip,
                countryCode: effectiveClaudeCountryCode,
                geoSummary: claudeCard.geoSummary,
                isRestricted: trustResult.isRestricted,
                restrictedName: trustResult.restrictedRegionName,
                udpLeaked: !udpReport.loading && udpReport.isLeaked,
                dnsLeaked: !dnsReport.loading && dnsReport.isLeaked,
                timezoneMismatch: !claudeCard.loading && timezoneVerdict.level == .warn,
                hostLoaded: !hostAuditLoading,
                host: hostAudit,
                netblockActive: netblock.applied || netblock.blockedInFile
            )
            activeAlertKeys = output.updatedKeys
            if currentMenuBarAlertText != output.menuBarAlertText {
                currentMenuBarAlertText = output.menuBarAlertText
            }
            if let curIP = claudeCard.ip, !curIP.isEmpty {
                lastConfirmedClaudeIP = curIP
            }
            if !output.toNotify.isEmpty {
                onSystemAlerts?(output.toNotify)
            }
        }
        onStatusBarUpdate?(overallHealth, effectiveClaudeCountryCode, currentMenuBarAlertText)
    }

    // MARK: - 实时哨兵（系统事件驱动 + 15s 零流量本机心跳 + 5m 轻量出口复核）

    func startSentinel() {
        if !sentinelStarted {
            sentinelStarted = true
            setupNetworkAndSystemObservers()
        }
        guard sentinelEnabled else { return }
        scheduleSentinelTimers()
    }

    private func stopSentinelTimersOnly() {
        localHeartbeatTimer?.invalidate()
        localHeartbeatTimer = nil
        remoteTraceTimer?.invalidate()
        remoteTraceTimer = nil
        debounceTask?.cancel()
    }

    private func setupNetworkAndSystemObservers() {
        // 1. NWPathMonitor：Wi-Fi 切换、物理断网重连、TUN utun 网卡掉线/上线即时监听
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if !self.didReceiveInitialPath {
                    self.didReceiveInitialPath = true
                    return
                }
                guard self.sentinelEnabled else { return }
                self.scheduleDebouncedRefresh(reason: "网络路径/网卡状态变化", delaySeconds: 1.8)
            }
        }
        monitor.start(queue: pathMonitorQueue)
        pathMonitor = monitor

        // 2. Mac 休眠唤醒监听
        let wakeTok = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.sentinelEnabled else { return }
                self.scheduleDebouncedRefresh(reason: "系统休眠唤醒", delaySeconds: 2.5)
            }
        }
        systemObserverTokens.append(wakeTok)

        // 3. 系统时区 / 地区变更即时监听
        let tzTok = NotificationCenter.default.addObserver(
            forName: .NSSystemTimeZoneDidChange,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            NSTimeZone.resetSystemTimeZone()
            Task { @MainActor [weak self] in
                guard let self, self.sentinelEnabled else { return }
                self.scheduleDebouncedRefresh(reason: "系统时区变更", delaySeconds: 0.8)
            }
        }
        systemObserverTokens.append(tzTok)

        let locTok = NotificationCenter.default.addObserver(
            forName: NSLocale.currentLocaleDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.sentinelEnabled else { return }
                self.scheduleDebouncedRefresh(reason: "系统地区/语言设置变更", delaySeconds: 0.8)
            }
        }
        systemObserverTokens.append(locTok)
    }

    private func scheduleSentinelTimers() {
        stopSentinelTimersOnly()

        // 高频纯本机心跳（每 15 秒，0 外网流量，毫秒级抓 TUN 掉线、代理退出与 Clash 节点切换）
        let localTimer = Timer(timeInterval: 15.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.performSilentLocalHeartbeat()
            }
        }
        RunLoop.main.add(localTimer, forMode: .common)
        localHeartbeatTimer = localTimer

        // 低频轻量出口核验（每 5 分钟仅请求 150 字节 trace，仅在出口真变化时升级全量检测，防第三方限流）
        let remoteTimer = Timer(timeInterval: 300.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.performPeriodicExitVerification()
            }
        }
        RunLoop.main.add(remoteTimer, forMode: .common)
        remoteTraceTimer = remoteTimer
    }

    private func scheduleDebouncedRefresh(reason: String, delaySeconds: Double) {
        debounceTask?.cancel()
        debounceTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(delaySeconds * 1_000_000_000))
            guard !Task.isCancelled, let self, self.sentinelEnabled else { return }
            guard !self.fixBusy && !self.standardBusy && !self.netblock.busy else { return }
            self.refreshAll(reason: reason)
        }
    }

    private func performSilentLocalHeartbeat() async {
        guard sentinelEnabled, !isRefreshing, !heartbeatRunning, !fixBusy, !standardBusy, !netblock.busy else {
            return
        }
        heartbeatRunning = true
        defer { heartbeatRunning = false }

        let runner = self.scripts
        async let auditRes = runner.execute(["audit"], timeout: 10)
        async let netRes = runner.execute(["netblock", "status"], timeout: 8)
        let (auditOut, netOut) = await (auditRes, netRes)

        guard sentinelEnabled, !isRefreshing else { return }

        var nodeChanged = false
        if let data = auditOut.output.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(HostCLIAuditSnapshot.self, from: data) {
            let prevTun = self.hostAudit.tunUp
            if self.hostAudit != decoded {
                self.hostAudit = decoded
            }
            if self.hostAuditLoading {
                self.hostAuditLoading = false
            }
            let nextEnv = CLIEnvAudit.evaluate(
                settingsEnv: decoded.settingsEnv,
                processEnv: ProcessInfo.processInfo.environment
            )
            if self.envFindings != nextEnv {
                self.envFindings = nextEnv
            }
            if let digest = decoded.activeProxyDigest, !digest.isEmpty {
                if let prevDigest = lastObservedProxyDigest, prevDigest != digest {
                    nodeChanged = true
                }
                lastObservedProxyDigest = digest
            }
            // 若 TUN 从掉线恢复上线，也自动重测一次外网出口
            if !prevTun && decoded.tunUp {
                nodeChanged = true
            }
        }
        let nextNet = NetblockOutputParser.parse(netOut.output, previous: self.netblock)
        if self.netblock != nextNet {
            self.netblock = nextNet
        }
        self.lastSentinelHeartbeatAt = Date()
        self.evaluateAlertsAndSyncBar()

        if nodeChanged {
            self.refreshAll(reason: "代理节点或隧道状态切换")
        }
    }

    private func performPeriodicExitVerification() async {
        guard sentinelEnabled, !isRefreshing, !fixBusy, !standardBusy, !netblock.busy else { return }
        // 若主动断网中或已知代理/TUN 离线，不发外网请求
        guard hostAudit.proxyAlive && hostAudit.tunUp else { return }

        let trace = await network.quickProbeClaudeTrace()
        guard sentinelEnabled, !isRefreshing else { return }
        lastSentinelHeartbeatAt = Date()

        let currentIP = claudeCard.ip ?? ""
        let newIP = trace.ip ?? ""
        let newRestricted = RegionHelper.restrictedName(for: trace.loc) != nil

        if newIP.isEmpty || newRestricted || (!currentIP.isEmpty && newIP != currentIP) || currentIP.isEmpty {
            refreshAll(reason: "定时巡检发现出口状态变动")
        }
    }

    func sendTestAlert() {
        let demo = SystemAlertEvent(
            key: "test:\(UUID().uuidString)",
            severity: .warning,
            title: tr("Claude Code Sentinel Test Alert", "Claude Code 环境哨兵告警测试"),
            body: tr(
                "Notifications & alert sounds are working! You will be alerted immediately on TUN drops, restricted exits, UDP leaks, or IP changes.",
                "通知与提示音工作正常！当检测到 TUN 掉线、受限地区出口、UDP 泄漏或节点 IP 变动时会立即这样提醒你。"
            ),
            menuBarText: tr("⚡ Test Alert", "⚡ 告警测试")
        )
        onSystemAlerts?([demo])
        actionBanner = tr(
            "Test alert notification sent (check top-right banner & sound)",
            "已发送系统测试告警通知（请留意屏幕右上角横幅与提示音）"
        )
    }

    // MARK: - 全量并发渐进式检测（Stale-While-Revalidate 无闪烁增量更新）

    func refreshAll(reason: String = "手动检测") {
        probeGeneration += 1
        let gen = probeGeneration
        activeTasks = 4
        if !isRefreshing {
            isRefreshing = true
        }
        if lastTriggerReason != reason {
            lastTriggerReason = reason
        }
        if reason == "手动检测" && !actionBanner.isEmpty {
            actionBanner = ""
        }

        // 仅在首次冷启动（尚无任何历史结果）时显示骨架加载态；后续重测保留旧数据原地比对，仅更新有变化的内容，杜绝整页闪屏
        let isColdStart = (lastCheckedAt == nil && claudeCard.ip == nil && hostAuditLoading)
        if isColdStart {
            chinaCard = EndpointIPCardState(loading: true)
            cloudflareCard = EndpointIPCardState(loading: true)
            claudeCard = EndpointIPCardState(loading: true)
            riskLoading = true
            riskReport = nil
            trustResult = TrustEvaluation.evaluate(
                ip: nil, countryCode: nil, rawScore: nil,
                isResidential: nil, isVpn: nil, isProxy: nil, isTor: nil, isAbuser: nil
            )
            availabilityLoading = true
            dnsReport = DNSLeakReport(loading: true)
            udpReport = UDPLeakReport(loading: true)
            hostAuditLoading = true
        }
        onStatusBarUpdate?(overallHealth, effectiveClaudeCountryCode, currentMenuBarAlertText)

        let net = self.network
        let runner = self.scripts

        // 任务 1：中国出口 IPv4
        Task {
            let card = await net.fetchChinaExit()
            guard gen == self.probeGeneration else { return }
            if self.chinaCard != card {
                self.chinaCard = card
            }
            self.finishSubtask(gen: gen)
        }

        // 任务 2：Cloudflare 出口 IP
        Task {
            let card = await net.fetchCloudflareExit()
            guard gen == self.probeGeneration else { return }
            if self.cloudflareCard != card {
                self.cloudflareCard = card
            }
            self.finishSubtask(gen: gen)
        }

        // 任务 3：Claude AI 出口 IP -> 扇出风险、可用性、DNS、UDP 并发检测
        Task {
            let (rawClaudeExit, locHint) = await net.fetchClaudeExit()
            guard gen == self.probeGeneration else { return }

            var claudeExit = rawClaudeExit
            // 若出口 IP 未变且之前已填充更完整的归属地描述，保留完整描述避免副标题先变短再变长
            if let ip = claudeExit.ip,
               ip == self.claudeCard.ip,
               self.claudeCard.geoSummary.count > claudeExit.geoSummary.count {
                claudeExit.geoSummary = self.claudeCard.geoSummary
            }
            if self.claudeCard != claudeExit {
                self.claudeCard = claudeExit
            }

            let claudeIP = claudeExit.ip
            let initialCC = claudeExit.countryCode.isEmpty ? locHint : claudeExit.countryCode
            let initialRestricted = RegionHelper.restrictedName(for: initialCC) != nil

            self.activeTasks += 3

            Task {
                let items = await net.measureAvailability(restricted: initialRestricted)
                guard gen == self.probeGeneration else { return }
                if self.availabilityItems != items {
                    self.availabilityItems = items
                }
                if self.availabilityLoading {
                    self.availabilityLoading = false
                }
                self.finishSubtask(gen: gen)
            }

            Task {
                let dns = await net.detectDNSLeak(claudeCountryCode: initialCC)
                guard gen == self.probeGeneration else { return }
                if self.dnsReport != dns {
                    self.dnsReport = dns
                }
                self.finishSubtask(gen: gen)
            }

            Task {
                let udp = await net.detectUDPLeak(claudeIP: claudeIP)
                guard gen == self.probeGeneration else { return }
                if self.udpReport != udp {
                    self.udpReport = udp
                }
                self.finishSubtask(gen: gen)
            }

            if let ip = claudeIP {
                let report = await net.fetchClaudeRisk(ip: ip, locHint: locHint)
                guard gen == self.probeGeneration else { return }
                if self.riskReport != report {
                    self.riskReport = report
                }
                let eval = TrustEvaluation.evaluate(
                    ip: ip,
                    countryCode: report.countryCode.isEmpty ? initialCC : report.countryCode,
                    rawScore: report.rawTrustScore,
                    isResidential: report.isResidential,
                    isVpn: report.isVpn,
                    isProxy: report.isProxy,
                    isTor: report.isTor,
                    isAbuser: report.isAbuser
                )
                if self.trustResult != eval {
                    self.trustResult = eval
                }
                if self.riskLoading {
                    self.riskLoading = false
                }

                let richGeo = [report.country, report.region, report.city, report.isp]
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                    .joined(separator: " · ")
                if !richGeo.isEmpty && self.claudeCard.geoSummary.count < richGeo.count && self.claudeCard.geoSummary != richGeo {
                    self.claudeCard.geoSummary = richGeo
                }
                if self.claudeCard.countryCode.isEmpty && !report.countryCode.isEmpty {
                    self.claudeCard.countryCode = report.countryCode
                }

                if eval.isRestricted {
                    let blockedItems = self.availabilityItems.map {
                        var copy = $0
                        copy.reachable = false
                        copy.latencyMs = nil
                        copy.restrictedBlocked = true
                        return copy
                    }
                    if self.availabilityItems != blockedItems {
                        self.availabilityItems = blockedItems
                    }
                }

                let locLabel = !report.city.isEmpty ? "\(report.country) \(report.city)" : report.country
                let updatedHistory = IPHistoryStore.record(
                    ip: ip,
                    countryCode: report.countryCode.isEmpty ? (initialCC ?? "") : report.countryCode,
                    location: locLabel,
                    existing: self.ipHistory
                )
                if updatedHistory != self.ipHistory {
                    self.ipHistory = updatedHistory
                    IPHistoryPersistence.save(updatedHistory)
                }
            } else {
                if self.riskReport != nil {
                    self.riskReport = nil
                }
                let emptyEval = TrustEvaluation.evaluate(
                    ip: nil, countryCode: nil, rawScore: nil,
                    isResidential: nil, isVpn: nil, isProxy: nil, isTor: nil, isAbuser: nil
                )
                if self.trustResult != emptyEval {
                    self.trustResult = emptyEval
                }
                if self.riskLoading {
                    self.riskLoading = false
                }
            }
            self.finishSubtask(gen: gen)
        }

        // 任务 4：本机环境与本地 Claude Code CLI 审计 + 断网状态同步
        Task {
            async let auditRes = runner.execute(["audit"], timeout: 15)
            async let netRes = runner.execute(["netblock", "status"], timeout: 10)
            let (auditOut, netOut) = await (auditRes, netRes)
            guard gen == self.probeGeneration else { return }

            if let data = auditOut.output.data(using: .utf8),
               let decoded = try? JSONDecoder().decode(HostCLIAuditSnapshot.self, from: data) {
                if self.hostAudit != decoded {
                    self.hostAudit = decoded
                }
                let nextEnv = CLIEnvAudit.evaluate(
                    settingsEnv: decoded.settingsEnv,
                    processEnv: ProcessInfo.processInfo.environment
                )
                if self.envFindings != nextEnv {
                    self.envFindings = nextEnv
                }
                if let digest = decoded.activeProxyDigest, !digest.isEmpty {
                    self.lastObservedProxyDigest = digest
                }
            }
            if self.hostAuditLoading {
                self.hostAuditLoading = false
            }
            let nextNet = NetblockOutputParser.parse(netOut.output, previous: self.netblock)
            if self.netblock != nextNet {
                self.netblock = nextNet
            }
            self.lastSentinelHeartbeatAt = Date()
            self.finishSubtask(gen: gen)
        }
    }

    private func finishSubtask(gen: Int) {
        guard gen == probeGeneration else { return }
        activeTasks = max(0, activeTasks - 1)
        if activeTasks == 0 {
            lastCheckedAt = Date()
            if isRefreshing {
                isRefreshing = false
            }
            if !fixBusy && !repairLogs.isEmpty && lastTriggerReason != "一键修复后复检" && !needsHostFix && !clashHasNoSubscription {
                repairLogs = []
            }
        }
        evaluateAlertsAndSyncBar()
    }

    // MARK: - 单卡刷新与轻量防护动作

    func refreshAvailabilityOnly() {
        guard !availabilityLoading else { return }
        availabilityLoading = true
        let restricted = trustResult.isRestricted
        let net = self.network
        Task {
            let items = await net.measureAvailability(restricted: restricted)
            self.availabilityItems = items
            self.availabilityLoading = false
        }
    }

    func toggleNetblock() {
        guard !netblock.busy && !fixBusy else { return }
        let turnOn = !(netblock.applied || netblock.blockedInFile)
        netblock.busy = true
        actionBanner = turnOn
            ? tr("Cutting terminal claude network…", "正在切断终端 claude 进程联网…")
            : tr("Restoring terminal claude network…", "正在恢复终端 claude 进程联网…")
        let runner = self.scripts
        Task {
            let res = await runner.execute(["netblock", turnOn ? "on" : "off"], timeout: 25)
            let parsed = NetblockOutputParser.parse(res.output, previous: self.netblock)
            self.netblock = parsed
            if self.language == .en {
                if parsed.applied {
                    self.actionBanner = parsed.tunOn
                        ? "Terminal claude network cut off"
                        : "Rule active, but TUN is off (may be bypassed)"
                } else {
                    self.actionBanner = res.exitCode == 0 ? "Terminal claude network restored" : parsed.note
                }
            } else {
                self.actionBanner = parsed.note
            }
            self.evaluateAlertsAndSyncBar()
        }
    }

    func runOneClickFix() {
        guard !fixBusy && !netblock.busy else { return }
        fixBusy = true
        let targetTZ = targetRepairTimezone
        repairLogs = [tr(
            "Running Quick Fix (macOS admin prompt may appear for Timezone / IPv6 changes)…",
            "正在执行一键修复（若涉及时区或 IPv6 变更，会弹出系统管理员授权框）…"
        )]
        actionBanner = tr("Running host environment repair…", "正在执行本机环境修复…")
        let runner = self.scripts
        Task {
            let args = targetTZ.isEmpty ? ["fix"] : ["fix", targetTZ]
            let res = await runner.execute(args, timeout: 120)
            self.fixBusy = false
            let fixLines = res.output
                .split(whereSeparator: \.isNewline)
                .map(String.init)
                .filter { $0.hasPrefix("FIX:") }
                .map { String($0.dropFirst(4)) }
            let defaultDone = res.timedOut
                ? self.tr("Repair timed out, please retry", "修复超时，请重试")
                : self.tr("Quick Fix completed ✓", "修复流程结束")
            self.repairLogs = fixLines.isEmpty ? [defaultDone] : fixLines
            let hasWarnOrErr = res.timedOut
                || res.exitCode != 0
                || fixLines.contains(where: { $0.contains("⚠️") || $0.contains("✗") })
            let summary: String
            if self.language == .en && !hasWarnOrErr {
                summary = "Quick Fix completed ✓"
            } else if res.timedOut {
                summary = defaultDone
            } else {
                let highlights = fixLines.filter { $0.contains("⚠️") || $0.contains("✗") }
                if highlights.count >= 2 {
                    summary = highlights.prefix(2).joined(separator: " · ")
                } else {
                    summary = highlights.first ?? fixLines.last ?? defaultDone
                }
            }
            self.refreshAll(reason: "一键修复后复检")
            self.actionBanner = summary
        }
    }

    func applyClashStandard() {
        guard !standardBusy && !fixBusy && !netblock.busy else { return }
        standardBusy = true
        actionBanner = tr(
            "Deploying Clash 6-Pillar Gold Standard profile (backing up existing configs)…",
            "正在写入并热重载内置 Clash 黄金标准分流防漏方案（自动备份旧配置）…"
        )
        let runner = self.scripts
        Task {
            let res = await runner.execute(["apply-standard"], timeout: 45)
            self.standardBusy = false
            if res.output.contains("STANDARD:OK") {
                self.refreshAll(reason: "套用标准方案后复检")
                self.actionBanner = self.tr(
                    "Clash 6-Pillar Gold Standard enabled (backups saved in ~/.claude-cli-monitor/backups/)",
                    "已启用全套 Clash 黄金标准分流防漏方案（原配置已备份至 ~/.claude-cli-monitor/backups/）"
                )
            } else if let range = res.output.range(of: "STANDARD:PENDING_PROFILE:") {
                let detail = String(res.output[range.upperBound...])
                    .split(whereSeparator: \.isNewline)
                    .first
                    .map(String.init)?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                self.refreshAll(reason: "套用标准方案后复检")
                self.actionBanner = self.language == .en
                    ? "Rules saved to Merge.yaml / Script.js — select an active subscription in Clash Verge and refresh to activate"
                    : "⚠️ \(detail.isEmpty ? "配置已写入，请先在 Clash Verge 选中订阅并刷新生效" : detail)"
            } else {
                let msg = res.output.replacingOccurrences(of: "FAIL:", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
                self.refreshAll(reason: "套用标准方案后复检")
                self.actionBanner = msg.isEmpty
                    ? self.tr("Failed to apply standard profile — check if Clash Verge is installed", "部署标准方案失败，请检查 Clash Verge 是否已安装")
                    : msg
            }
        }
    }

    func clearRepairLogs() {
        guard !fixBusy else { return }
        repairLogs = []
    }

    func dismissActionBanner() {
        actionBanner = ""
        if !fixBusy {
            repairLogs = []
        }
    }

    func openClashVerge() {
        let appURL = URL(fileURLWithPath: "/Applications/Clash Verge.app")
        if FileManager.default.fileExists(atPath: appURL.path) {
            NSWorkspace.shared.openApplication(at: appURL, configuration: NSWorkspace.OpenConfiguration()) { _, _ in }
            return
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        proc.arguments = ["-a", "Clash Verge"]
        try? proc.run()
    }

    func clearHistory() {
        ipHistory = []
        IPHistoryPersistence.clear()
    }
}
