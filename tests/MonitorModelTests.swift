import Foundation

@main
struct MonitorModelTests {
    static func main() {
        testIPMasker()
        testRegionAndTrustScore()
        testTimezoneAndLanguageChecks()
        testCLIEnvAudit()
        testIPHistoryStore()
        testSTUNCodecAndTraceParser()
        testOverallHealth()
        testRiskPayloadParsers()
        testPersistenceAndScriptParsers()
        testBrowserVsMachineLanguageAndRepairPlan()
        testAlertDecisionEngine()
        testMenuBarIconRenderer()
        testEnglishLocalization()
        print("MonitorModelTests OK")
    }

    static func expect(_ condition: @autoclosure () -> Bool, _ message: String) {
        if !condition() {
            fputs("FAIL: \(message)\n", stderr)
            exit(1)
        }
    }

    static func testIPMasker() {
        expect(IPMasker.mask("198.51.100.42", enabled: false) == "198.51.100.42", "未开启打码时保持原 IPv4")
        expect(IPMasker.mask("198.51.100.42", enabled: true) == "198.51.*.*", "开启打码后 IPv4 隐藏后两段")
        expect(IPMasker.mask("2001:db8:85a3::8a2e:370:7334", enabled: true) == "2001:db8:*", "开启打码后 IPv6 仅保留前两段")
        expect(IPMasker.mask("获取失败", enabled: true) == "获取失败", "非 IP 文本不误伤")
        expect(IPMasker.isIPv6("2001:db8::1") == true && IPMasker.isIPv6("203.0.113.5") == false, "IPv6 判定准确")
    }

    static func testRegionAndTrustScore() {
        expect(RegionHelper.restrictedName(for: "cn") == "中国大陆", "CN 属于受限区域")
        expect(RegionHelper.restrictedName(for: "HK") == "香港", "HK 属于受限区域")
        expect(RegionHelper.restrictedName(for: "US") == nil, "US 非受限区域")
        expect(RegionHelper.flagEmoji(for: "us") == "🇺🇸", "国旗 Emoji 转换正确")

        let noIP = TrustEvaluation.evaluate(
            ip: nil, countryCode: nil, rawScore: nil,
            isResidential: nil, isVpn: nil, isProxy: nil, isTor: nil, isAbuser: nil
        )
        expect(noIP.score == nil && noIP.badgeText == "无数据", "无出口 IP 时不给分")

        let restricted = TrustEvaluation.evaluate(
            ip: "203.0.113.8", countryCode: "HK", rawScore: 96,
            isResidential: true, isVpn: false, isProxy: false, isTor: false, isAbuser: false
        )
        expect(restricted.score == 0 && restricted.isRestricted && restricted.badgeText == "不可访问", "受限地区强制置 0 分并标不可访问")

        let pure = TrustEvaluation.evaluate(
            ip: "198.51.100.9", countryCode: "US", rawScore: 97,
            isResidential: true, isVpn: false, isProxy: false, isTor: false, isAbuser: false
        )
        expect(pure.score == 97 && pure.tier == .safe && pure.badgeText == "极度纯净", "95+ 为极度纯净")

        let fallbackResidential = TrustEvaluation.evaluate(
            ip: "198.51.100.10", countryCode: "US", rawScore: nil,
            isResidential: true, isVpn: false, isProxy: false, isTor: false, isAbuser: false
        )
        expect((fallbackResidential.score ?? 0) >= 80 && fallbackResidential.isEstimated, "无后端评分但住宅无风险时给出高分估算")

        let fallbackDatacenter = TrustEvaluation.evaluate(
            ip: "198.51.100.11", countryCode: "US", rawScore: nil,
            isResidential: false, isVpn: true, isProxy: true, isTor: false, isAbuser: true
        )
        expect((fallbackDatacenter.score ?? 100) < 50 && fallbackDatacenter.isEstimated, "机房+代理+滥用估算为低分风险")
    }

    static func testTimezoneAndLanguageChecks() {
        let winter = Date(timeIntervalSince1970: 1_767_225_600) // Jan 2026
        let cnWarn = TimezoneCheck.evaluate(
            localTzID: "Asia/Shanghai", claudeTzID: "America/Los_Angeles", claudeCountryCode: "US", now: winter
        )
        expect(cnWarn.level == .warn && cnWarn.summary.contains("中国大陆时区"), "本地为 Asia/Shanghai 时提示大陆时区警告")

        let matched = TimezoneCheck.evaluate(
            localTzID: "America/Los_Angeles", claudeTzID: "America/Los_Angeles", claudeCountryCode: "US", now: winter
        )
        expect(matched.level == .ok && matched.summary == "时区一致", "同偏移时区判定一致")

        let mismatched = TimezoneCheck.evaluate(
            localTzID: "Europe/London", claudeTzID: "America/New_York", claudeCountryCode: "US", now: winter
        )
        expect(mismatched.level == .warn && mismatched.summary == "时区不一致", "跨时区超过 1 小时判定不一致")

        // 回归：达拉斯出口 (America/Chicago) 在未拿到精确 IANA 时区时，绝不默认按洛杉矶误报差 2 小时或自动改洛杉矶
        let chicagoNoExact = TimezoneCheck.evaluate(
            localTzID: "America/Chicago", claudeTzID: nil, claudeCountryCode: "US", now: winter
        )
        expect(chicagoNoExact.level == .neutral, "美国多时区缺少精确时区时不误报橙色不一致")
        expect(RegionHelper.repairTargetTimezone(exactTZ: nil, countryCode: "US").isEmpty, "美国缺精确时区时不返回洛杉矶作为自动修复目标")
        expect(RegionHelper.repairTargetTimezone(exactTZ: "America/Chicago", countryCode: "US") == "America/Chicago", "拿到精确时区时保留达拉斯 America/Chicago")
        expect(RegionHelper.repairTargetTimezone(exactTZ: nil, countryCode: "JP") == "Asia/Tokyo", "单时区国家仍可安全回退代表时区")

        // 回归：本地为中国大陆时区但出口为美国（即便缺精确时区）仍应提示大陆时区风险，但修复目标不盲猜洛杉矶
        let cnWithUsNoExact = TimezoneCheck.evaluate(
            localTzID: "Asia/Shanghai", claudeTzID: nil, claudeCountryCode: "US", now: winter
        )
        expect(cnWithUsNoExact.level == .warn && cnWithUsNoExact.summary.contains("中国大陆时区"), "大陆时区+美国出口即便缺精确值仍告警")

        let langOk = LanguageCheck.evaluate(localLanguage: "en-US", claudeCountryCode: "US")
        expect(langOk.level == .ok && langOk.summary == "语言一致", "美区英文一致")

        let langSgZh = LanguageCheck.evaluate(localLanguage: "zh-Hans-SG", claudeCountryCode: "SG")
        expect(langSgZh.level == .ok, "新加坡多语环境兼容中文")

        let langWarn = LanguageCheck.evaluate(localLanguage: "zh-Hans-CN", claudeCountryCode: "US")
        expect(langWarn.level == .warn && langWarn.summary == "语言不一致", "美区中文语言提示不一致")
    }

    static func testCLIEnvAudit() {
        let settingsEnv = [
            "ANTHROPIC_API_KEY": "sk-ant-super-secret-value-do-not-print",
            "ANTHROPIC_BASE_URL": "https://relay.example.com/v1",
            "HTTPS_PROXY": "http://user:secretpass@127.0.0.1:7890",
        ]
        let processEnv = [
            "CLAUDE_CONFIG_DIR": "/tmp/custom-claude",
            "UNRELATED_VAR": "hello",
        ]
        let findings = CLIEnvAudit.evaluate(settingsEnv: settingsEnv, processEnv: processEnv)
        expect(findings.count == 4, "精确识别 4 个敏感/分流环境变量")
        let joined = findings.map { "\($0.key)=\($0.displayValue)" }.joined(separator: " | ")
        expect(!joined.contains("sk-ant-super-secret"), "绝不暴露 API Key 明文")
        expect(!joined.contains("secretpass"), "绝不暴露代理 URL 中的密码")
        expect(joined.contains("127.0.0.1:7890"), "保留脱敏后的代理主机端口方便排障")
        expect(joined.contains("https://relay.example.com"), "保留非凭据 Base URL 主机信息")
    }

    static func testIPHistoryStore() {
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        var list: [IPHistoryEntry] = []
        list = IPHistoryStore.record(ip: "198.51.100.1", countryCode: "us", location: "Los Angeles", now: t0, existing: list)
        expect(list.count == 1, "首次记录写入")

        list = IPHistoryStore.record(ip: "198.51.100.1", countryCode: "us", location: "Los Angeles", now: t0.addingTimeInterval(3600), existing: list)
        expect(list.count == 1, "24 小时内相同 IP 不重复写入")

        list = IPHistoryStore.record(ip: "198.51.100.2", countryCode: "us", location: "Seattle", now: t0.addingTimeInterval(7200), existing: list)
        expect(list.count == 2 && list[0].ip == "198.51.100.2", "IP 变更立即插到最前")

        list = IPHistoryStore.record(ip: "198.51.100.2", countryCode: "us", location: "Seattle", now: t0.addingTimeInterval(7200 + 25 * 3600), existing: list)
        expect(list.count == 3, "超过 24 小时后相同 IP 记录新快照")

        for i in 3...15 {
            list = IPHistoryStore.record(
                ip: "198.51.100.\(i)", countryCode: "us", location: "City\(i)",
                now: t0.addingTimeInterval(Double(i) * 100_000), existing: list
            )
        }
        expect(list.count == 10, "最多保留最近 10 条记录")
    }

    static func testSTUNCodecAndTraceParser() {
        let tx: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
        let req = STUNCodec.buildBindingRequest(transactionID: tx)
        expect(req.count == 20, "STUN Binding Request 固定 20 字节")

        // 构造一个包含 XOR-MAPPED-ADDRESS (0x0020) IPv4 = 198.51.100.77 的合法 STUN Binding Success Response (0x0101)
        // Magic cookie: 0x21 0x12 0xA4 0x42; IP: 198(0xC6).51(0x33).100(0x64).77(0x4D)
        let xoredIP: [UInt8] = [0xC6 ^ 0x21, 0x33 ^ 0x12, 0x64 ^ 0xA4, 0x4D ^ 0x42]
        var resp: [UInt8] = [
            0x01, 0x01,             // Binding Success Response
            0x00, 0x0C,             // Message Length = 12
            0x21, 0x12, 0xA4, 0x42, // Magic Cookie
        ]
        resp.append(contentsOf: tx)
        resp.append(contentsOf: [
            0x00, 0x20,             // Attribute: XOR-MAPPED-ADDRESS
            0x00, 0x08,             // Length: 8
            0x00, 0x01,             // Reserved + Family IPv4 (0x01)
            0x30, 0x2A,             // X-Port
        ])
        resp.append(contentsOf: xoredIP)
        let parsedIP = STUNCodec.parseBindingResponse(Data(resp), transactionID: tx)
        expect(parsedIP == "198.51.100.77", "RFC 5389 XOR-MAPPED-ADDRESS 解码准确")

        let trace = TraceParser.parse("fl=29f1\nip=203.0.113.88\nloc=US\nts=123\n")
        expect(trace.ip == "203.0.113.88" && trace.loc == "US", "cdn-cgi/trace 解析准确")

        let cnHTML = "您的iP地址是：[114.114.114.114] 来自：中国"
        expect(PublicIPExtractor.firstPublicIPv4(in: cnHTML) == "114.114.114.114", "HTML 提取公网 IPv4 准确")
        expect(PublicIPExtractor.firstPublicIPv4(in: "内网 192.168.1.1 fake 198.18.0.2 公网 203.0.113.66") == "203.0.113.66", "自动跳过私网和 Fake-IP 网段")
    }

    static func testOverallHealth() {
        let blocked = OverallHealth.evaluate(
            isChecking: false, netblockActive: true, isRestrictedRegion: false,
            trustScore: 95, hasUDPLeak: false, hasDNSLeak: false, hostCriticalFail: false, hasWarnings: false
        )
        expect(blocked == .cliBlocked, "断网开启时优先显示 CLI 已断网状态")

        let danger = OverallHealth.evaluate(
            isChecking: false, netblockActive: false, isRestrictedRegion: true,
            trustScore: 0, hasUDPLeak: false, hasDNSLeak: false, hostCriticalFail: false, hasWarnings: false
        )
        expect(danger == .danger, "受限区域判为高危阻断")

        let safe = OverallHealth.evaluate(
            isChecking: false, netblockActive: false, isRestrictedRegion: false,
            trustScore: 88, hasUDPLeak: false, hasDNSLeak: false, hostCriticalFail: false, hasWarnings: false
        )
        expect(safe == .safe, "全部健康时判为环境安全")
    }

    static func testRiskPayloadParsers() {
        let primaryJSON = """
        {
          "ip": "198.51.100.25",
          "is_datacenter": false,
          "isResidential": true,
          "is_vpn": false,
          "is_proxy": false,
          "is_tor": false,
          "is_crawler": false,
          "is_abuser": false,
          "company_type": "isp",
          "company_name": "Comcast Cable",
          "asn": 7922,
          "asOrganization": "Comcast Cable Communications, LLC",
          "country": "United States",
          "countryCode": "us",
          "region": "California",
          "city": "Los Angeles",
          "timezone": "America/Los_Angeles",
          "trust_score": 94
        }
        """.data(using: .utf8)!

        let primary = RiskPayloadParser.parseNetCoffeeRisk(data: primaryJSON, ip: "198.51.100.25")
        expect(primary != nil, "主源 JSON 解析成功")
        expect(primary?.rawTrustScore == 94, "解析出 trust_score")
        expect(primary?.isResidential == true && primary?.companyType == "isp", "解析出住宅与 ISP 属性")
        expect(primary?.asn == "AS7922" && primary?.countryCode == "US", "ASN 与国家码规范化")
        expect(primary?.timezone == "America/Los_Angeles", "解析出精确时区")

        let ipinfoFallback = """
        {
          "ip": "203.0.113.44",
          "city": "Seattle",
          "region": "Washington",
          "country": "US",
          "org": "AS7922 Comcast Cable Communications, LLC",
          "timezone": "America/Los_Angeles"
        }
        """.data(using: .utf8)!
        let ipApiComFallback = """
        {
          "status": "success",
          "country": "United States",
          "countryCode": "US",
          "regionName": "Washington",
          "city": "Seattle",
          "timezone": "America/Los_Angeles",
          "isp": "Comcast Cable",
          "as": "AS7922 Comcast Cable",
          "mobile": false,
          "proxy": false,
          "hosting": false
        }
        """.data(using: .utf8)!

        let fallback = RiskPayloadParser.parseFallbackRisk(
            ipinfoData: ipinfoFallback,
            ipapiData: nil,
            ipApiComData: ipApiComFallback,
            ip: "203.0.113.44",
            locHint: "US"
        )
        expect(fallback.city == "Seattle" && fallback.countryCode == "US", "备源补齐国家与城市")
        expect(fallback.asn == "AS7922" && fallback.isResidential == true, "备源从 hosting=false 推断住宅属性并提取 ASN")
        expect(fallback.isProxy == false, "备源提取 proxy=false")

        let dallasTZ = RiskPayloadParser.extractTimezone(
            ipinfoData: #"{"timezone":"America/Chicago"}"#.data(using: .utf8),
            ipApiComData: nil
        )
        expect(dallasTZ == "America/Chicago", "主源缺时区时可从 ipinfo 补齐达拉斯 America/Chicago")
    }

    static func testPersistenceAndScriptParsers() {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("cli-monitor-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        let fileURL = tempRoot.appendingPathComponent("ip-history.json")
        let sample = [
            IPHistoryEntry(ip: "198.51.100.5", countryCode: "US", location: "Portland", timestamp: Date(timeIntervalSince1970: 1_700_001_000)),
        ]
        IPHistoryPersistence.save(sample, to: fileURL)
        let loaded = IPHistoryPersistence.load(from: fileURL)
        expect(loaded == sample, "本地 IP 历史落盘并重新读取一致")

        let perms = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)[.posixPermissions] as? NSNumber)?.uint16Value ?? 0
        expect(perms == 0o600, "IP 历史文件权限严格为 0600")

        IPHistoryPersistence.clear(at: fileURL)
        expect(IPHistoryPersistence.load(from: fileURL).isEmpty, "清除后历史为空")

        let nb = NetblockOutputParser.parse("blocked=1\napplied=1\ntun=1\ncore=1\nclosed=2\nnote=已切断终端 claude 联网\n")
        expect(nb.applied && nb.blockedInFile && nb.tunOn && nb.coreConnected, "netblock 状态解析准确")
        expect(nb.note == "已切断终端 claude 联网", "netblock 备注解析准确")
    }

    static func testBrowserVsMachineLanguageAndRepairPlan() {
        let browserOk = LanguageCheck.evaluateBrowser(
            browserName: "Chrome",
            acceptLanguages: "en-US,en,zh-CN",
            claudeCountryCode: "US"
        )
        expect(browserOk.level == .ok && browserOk.summary.contains("语言一致"), "浏览器首位 en-US 与美区出口判定一致")

        let browserWarn = LanguageCheck.evaluateBrowser(
            browserName: "Chrome",
            acceptLanguages: "zh-CN,zh,en-US",
            claudeCountryCode: "US"
        )
        expect(browserWarn.level == .warn && browserWarn.summary.contains("不一致"), "浏览器首位 zh-CN 与美区出口判定不一致")

        let machineInfo = LanguageCheck.evaluateMachine(
            preferredLanguage: "zh-Hans-CN",
            appleLocale: "en_US",
            browserMatched: true,
            claudeCountryCode: "US"
        )
        expect(machineInfo.level == .info, "浏览器语言已对齐且 Locale 为 en_US 时，系统中文仅作参考提示不报黄警")

        var audit = HostCLIAuditSnapshot()
        audit.proxyAlive = true
        audit.tunUp = true
        audit.rulesPinned = false
        audit.rulesDetail = "域名已置顶，缺少 STUN 端口置顶"
        audit.ipv6Off = true
        audit.localTimezone = "America/Los_Angeles"

        let plan = RepairPlanBuilder.build(
            audit: audit,
            targetTimezone: "America/Los_Angeles",
            timezoneMismatch: false
        )
        expect(plan.count == 5, "一键修复仅列出 5 项真实检查项，收尾刷新不冒充第 6 项风险")
        expect(plan.filter(\.needsFix).count == 1, "仅缺 STUN 端口置顶时待修复计数严格为 1（不再连带第 6 项变 2）")
        expect(plan[2].needsFix == true && plan[2].title.contains("STUN"), "缺少 STUN 端口置顶时第 3 项标记为待修复")
        expect(plan[3].needsFix == false && plan[4].needsFix == false, "时区与 IPv6 已正常时标记为无需修改")

        var healthyAudit = audit
        healthyAudit.rulesPinned = true
        healthyAudit.rulesDetail = "Claude 域名与 STUN 端口均已置顶"
        let healthyPlan = RepairPlanBuilder.build(
            audit: healthyAudit,
            targetTimezone: "America/Los_Angeles",
            timezoneMismatch: false
        )
        expect(!healthyPlan.contains(where: \.needsFix), "5 项全部就绪时无任何待修复项，修复按钮应处于非激活禁用态")

        var std = ClashStandardStatus()
        std.tunEnabled = true
        std.failClosedGroup = true
        std.domainsPinned = true
        std.stunPortsPinned = true
        std.splitDnsAndSniffer = true
        std.chinaSplitTunnel = true
        expect(std.isFullyApplied && std.enabledCount == 6, "6 项标准特性全部满足时判定为完整启用")

        // 回归：清单第 2 项（域名）与第 3 项（STUN 3 端口）彻底解耦，并展示无订阅与不可自动对齐状态
        var decoupledAudit = healthyAudit
        decoupledAudit.rulesPinned = false
        var partialStd = std
        partialStd.domainsPinned = true
        partialStd.stunPortsPinned = false
        partialStd.missingStunPorts = ["5349", "19302"]
        decoupledAudit.clashStandard = partialStd
        let decoupledPlan = RepairPlanBuilder.build(
            audit: decoupledAudit,
            targetTimezone: "",
            timezoneMismatch: false,
            timezoneCanAutoAlign: false
        )
        expect(decoupledPlan[1].needsFix == false, "域名已置顶时第 2 项独立判绿，不受 STUN 缺失连坐")
        expect(decoupledPlan[2].needsFix == true && decoupledPlan[2].currentStatusText.contains("5349/19302"), "第 3 项独立标出缺失的 STUN 端口")
        expect(decoupledPlan[3].needsFix == false && decoupledPlan[3].cannotAutoAlign == true, "多时区无精确出口时区时第 4 项标为无法自动对齐")

        var noSubStd = std
        noSubStd.domainsPinned = false
        noSubStd.stunPortsPinned = false
        noSubStd.noActiveProfile = true
        noSubStd.subscriptionCount = 0
        decoupledAudit.clashStandard = noSubStd
        let noSubImportedPlan = RepairPlanBuilder.build(
            audit: decoupledAudit,
            targetTimezone: "America/Chicago",
            timezoneMismatch: false
        )
        expect(noSubImportedPlan[1].currentStatusText.contains("导入订阅") && noSubImportedPlan[2].currentStatusText.contains("导入订阅"), "尚未导入任何订阅时明确提示导入订阅")

        noSubStd.subscriptionCount = 2
        decoupledAudit.clashStandard = noSubStd
        let noSubPlan = RepairPlanBuilder.build(
            audit: decoupledAudit,
            targetTimezone: "America/Chicago",
            timezoneMismatch: false
        )
        expect(noSubPlan[1].currentStatusText.contains("选中订阅") && noSubPlan[2].currentStatusText.contains("选中订阅"), "已有订阅但 current 为空时明确提示选中订阅")

        let noSubAlert = AlertDecisionEngine.evaluate(
            previousKeys: [],
            previousClaudeIP: nil,
            claudeIP: "198.51.100.10",
            countryCode: "US",
            geoSummary: "United States",
            isRestricted: false,
            restrictedName: nil,
            udpLeaked: false,
            dnsLeaked: false,
            timezoneMismatch: false,
            hostLoaded: true,
            host: decoupledAudit,
            netblockActive: false
        )
        expect(noSubAlert.menuBarAlertText == "⚠️ 无订阅", "Clash Verge 无订阅时菜单栏直接提示「⚠️ 无订阅」")

        expect(decoupledAudit.localizedBodyguardState(in: .zh).contains("内置哨兵"), "未装独立保镖时提示可使用内置哨兵")
    }

    static func testAlertDecisionEngine() {
        var healthyHost = HostCLIAuditSnapshot()
        healthyHost.proxyAlive = true
        healthyHost.tunUp = true
        healthyHost.rulesPinned = true
        healthyHost.ipv6Off = true
        healthyHost.localTimezone = "America/Los_Angeles"
        healthyHost.cliRunningCount = 2

        // 1. 正常状态无告警、菜单栏无异常红字
        let step1 = AlertDecisionEngine.evaluate(
            previousKeys: [],
            previousClaudeIP: nil,
            claudeIP: "198.51.100.10",
            countryCode: "US",
            geoSummary: "United States · Los Angeles",
            isRestricted: false,
            restrictedName: nil,
            udpLeaked: false,
            dnsLeaked: false,
            timezoneMismatch: false,
            hostLoaded: true,
            host: healthyHost,
            netblockActive: false
        )
        expect(step1.toNotify.isEmpty && step1.menuBarAlertText == nil, "全绿环境下不触发任何告警")

        // 2. TUN 突然掉线：立即触发 critical 告警，菜单栏显示醒目「⚠️ TUN掉线」，且连续巡检同一故障不重复轰炸通知
        var tunDroppedHost = healthyHost
        tunDroppedHost.tunUp = false
        let step2 = AlertDecisionEngine.evaluate(
            previousKeys: step1.updatedKeys,
            previousClaudeIP: "198.51.100.10",
            claudeIP: "198.51.100.10",
            countryCode: "US",
            geoSummary: "United States · Los Angeles",
            isRestricted: false,
            restrictedName: nil,
            udpLeaked: false,
            dnsLeaked: false,
            timezoneMismatch: false,
            hostLoaded: true,
            host: tunDroppedHost,
            netblockActive: false
        )
        expect(step2.toNotify.count == 1 && step2.toNotify[0].severity == .critical, "TUN 掉线立即产出高危通知")
        expect(step2.toNotify[0].body.contains("2 个"), "告警正文提示当前活跃的终端 claude 进程数")
        expect(step2.menuBarAlertText == "⚠️ TUN掉线", "菜单栏直接展示具体高危故障简写")

        let step2Repeat = AlertDecisionEngine.evaluate(
            previousKeys: step2.updatedKeys,
            previousClaudeIP: "198.51.100.10",
            claudeIP: "198.51.100.10",
            countryCode: "US",
            geoSummary: "United States · Los Angeles",
            isRestricted: false,
            restrictedName: nil,
            udpLeaked: false,
            dnsLeaked: false,
            timezoneMismatch: false,
            hostLoaded: true,
            host: tunDroppedHost,
            netblockActive: false
        )
        expect(step2Repeat.toNotify.isEmpty && step2Repeat.menuBarAlertText == "⚠️ TUN掉线", "同一故障持续期间保持菜单栏红警但不重复刷通知")

        // 3. TUN 恢复后再次切节点导致出口 IP 变更 + 落入受限地区：通知正文必须对 IP 自动脱敏
        let step3 = AlertDecisionEngine.evaluate(
            previousKeys: [],
            previousClaudeIP: "198.51.100.10",
            claudeIP: "203.0.113.99",
            countryCode: "HK",
            geoSummary: "Hong Kong",
            isRestricted: true,
            restrictedName: "香港",
            udpLeaked: false,
            dnsLeaked: false,
            timezoneMismatch: true,
            hostLoaded: true,
            host: healthyHost,
            netblockActive: false
        )
        expect(step3.toNotify.contains(where: { $0.severity == .critical && $0.title.contains("受限") }), "受限地区触发高危告警")
        let allBodies = step3.toNotify.map(\.body).joined(separator: " ")
        expect(!allBodies.contains("203.0.113.99") && allBodies.contains("203.0.*.*"), "系统通知正文自动对出口 IP 打码脱敏")
        expect(step3.menuBarAlertText == "⚠️ 受限区(HK)", "菜单栏红字优先展示最高等级受限区告警")
    }

    static func testMenuBarIconRenderer() {
        for state in [OverallHealth.checking, .safe, .warning, .danger, .cliBlocked] {
            let img = MenuBarIconRenderer.makeStatusImage(health: state)
            expect(img.size.width == 18 && img.size.height == 18, "菜单栏图标尺寸严格为 18x18pt")
            expect(img.tiffRepresentation != nil, "菜单栏矢量图标可正常栅格化渲染 (\(state.title))")
        }
        expect(OverallHealth.legendItems.count == 5, "环境状态说明完整包含全部 5 种状态")
        expect(OverallHealth.legendItems.allSatisfy { !$0.summary.isEmpty && !$0.menuBarBehavior.isEmpty }, "每种状态均包含触发条件与菜单栏表现说明")

        let onBadge = MenuBarIconRenderer.makeStatusPillBadge(text: "开启", isOn: true)
        let offBadge = MenuBarIconRenderer.makeStatusPillBadge(text: "关闭", isOn: false)
        expect(onBadge.size.height == 17 && onBadge.size.width >= 28 && onBadge.tiffRepresentation != nil, "实时哨兵开启圆角矩形徽章正常渲染")
        expect(offBadge.size.height == 17 && offBadge.size.width >= 28 && offBadge.tiffRepresentation != nil, "实时哨兵关闭圆角矩形徽章正常渲染")
        let sentinelAttr = MenuBarIconRenderer.makeSentinelMenuAttributedTitle(label: "实时哨兵", badgeText: "开启", isOn: true)
        expect(sentinelAttr.string.contains("实时哨兵") && sentinelAttr.length > "实时哨兵  ".count, "右键菜单实时哨兵富文本包含圆角矩形状态附件")
    }

    static func testEnglishLocalization() {
        expect(OverallHealth.safe.title(in: .en) == "Safe", "英文安全状态文案正确")
        expect(OverallHealth.cliBlocked.title(in: .en) == "CLI Blocked", "英文断网状态文案正确")

        let pureEn = TrustEvaluation.evaluate(
            ip: "198.51.100.9", countryCode: "US", rawScore: 97,
            isResidential: true, isVpn: false, isProxy: false, isTor: false, isAbuser: false,
            lang: .en
        )
        expect(pureEn.badgeText == "Purest" && pureEn.caption.contains("Excellent"), "英文信任评分文案正确")

        let restrictedEn = TrustEvaluation.evaluate(
            ip: "203.0.113.8", countryCode: "HK", rawScore: 90,
            isResidential: true, isVpn: false, isProxy: false, isTor: false, isAbuser: false,
            lang: .en
        )
        expect(restrictedEn.score == 0 && restrictedEn.badgeText == "Blocked" && restrictedEn.restrictedRegionName == "Hong Kong", "英文受限区域文案正确")

        let tzEn = TimezoneCheck.evaluate(
            localTzID: "Asia/Shanghai", claudeTzID: "America/Los_Angeles", claudeCountryCode: "US",
            now: Date(timeIntervalSince1970: 1_767_225_600), lang: .en
        )
        expect(tzEn.level == .warn && tzEn.summary.contains("Mainland China"), "英文大陆时区告警文案正确")

        var host = HostCLIAuditSnapshot()
        host.proxyAlive = true
        host.tunUp = false
        let alertEn = AlertDecisionEngine.evaluate(
            previousKeys: [], previousClaudeIP: nil, claudeIP: "198.51.100.9",
            countryCode: "US", geoSummary: "US", isRestricted: false, restrictedName: nil,
            udpLeaked: false, dnsLeaked: false, timezoneMismatch: false,
            hostLoaded: true, host: host, netblockActive: false, lang: .en
        )
        expect(alertEn.menuBarAlertText == "⚠️ TUN Down", "英文菜单栏告警文案正确")
    }
}
