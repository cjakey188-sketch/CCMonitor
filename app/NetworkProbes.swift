import Foundation
import Darwin

// MARK: - 风险与归属地报文解析器（纯函数，可直接单测）

enum RiskPayloadParser {
    private static let residentialKeywords = [
        "comcast", "at&t", "verizon", "spectrum", "charter", "cox", "t-mobile", "cable", "residential",
        "ntt", "kddi", "softbank", "ocn", "so-net", "hinet", "chunghwa", "fareastone",
        "singtel", "starhub", "hkt", "pccw", "hkbn", "sky", "virgin", "vodafone", "telekom",
    ]

    private static let datacenterKeywords = [
        "amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean", "vultr", "linode",
        "akamai", "choopa", "hetzner", "ovh", "oracle", "alibaba", "tencent", "cloudflare",
        "datacamp", "cogent", "psychz", "zenlayer", "multacom", "racknerd", "dmit", "bandwagon",
    ]

    static func inferResidential(orgText: String, companyType: String, hostingFlag: Bool?) -> Bool? {
        let lowerType = companyType.lowercased()
        if lowerType == "isp" { return true }
        if lowerType == "hosting" { return false }
        let low = orgText.lowercased()
        if datacenterKeywords.contains(where: { low.contains($0) }) { return false }
        if residentialKeywords.contains(where: { low.contains($0) }) { return true }
        if let hostingFlag { return !hostingFlag }
        return nil
    }

    static func normalizeASN(_ raw: Any?) -> String {
        if let num = raw as? Int { return "AS\(num)" }
        if let str = raw as? String {
            let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return "" }
            let token = trimmed.split(separator: " ").first.map(String.init) ?? trimmed
            if token.uppercased().hasPrefix("AS") { return token.uppercased() }
            if token.allSatisfy(\.isNumber) { return "AS\(token)" }
            return token
        }
        return ""
    }

    static func stripASNPrefix(from org: String) -> String {
        let trimmed = org.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.uppercased().hasPrefix("AS") else { return trimmed }
        let parts = trimmed.split(separator: " ", maxSplits: 1)
        if parts.count == 2 && parts[0].dropFirst(2).allSatisfy(\.isNumber) {
            return String(parts[1]).trimmingCharacters(in: .whitespaces)
        }
        return trimmed
    }

    static func parseNetCoffeeRisk(data: Data, ip: String) -> IPRiskReport? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }
        guard !obj.isEmpty else { return nil }
        let cc = ((obj["countryCode"] as? String) ?? (obj["country_code"] as? String) ?? "").uppercased()
        let asn = normalizeASN(obj["asn"])
        let asOrg = (obj["asOrganization"] as? String) ?? (obj["company_name"] as? String) ?? ""
        let companyType = (obj["company_type"] as? String) ?? ""
        let isDC = obj["is_datacenter"] as? Bool
        let explicitRes = obj["isResidential"] as? Bool
        let isRes = explicitRes ?? inferResidential(orgText: asOrg, companyType: companyType, hostingFlag: isDC)

        let rawScore: Int?
        if let s = obj["trust_score"] as? Int {
            rawScore = s
        } else if let d = obj["trust_score"] as? Double {
            rawScore = Int(d.rounded())
        } else {
            rawScore = nil
        }

        // 确保至少包含有效国家或 ASN 或评分，否则视为无效空响应
        if cc.isEmpty && asn.isEmpty && rawScore == nil {
            return nil
        }

        return IPRiskReport(
            ip: (obj["ip"] as? String) ?? ip,
            country: (obj["country"] as? String) ?? "",
            countryCode: cc,
            region: (obj["region"] as? String) ?? "",
            city: (obj["city"] as? String) ?? "",
            timezone: (obj["timezone"] as? String) ?? "",
            asn: asn,
            organization: asOrg,
            isp: (obj["company_name"] as? String) ?? asOrg,
            isResidential: isRes,
            companyType: companyType,
            isVpn: obj["is_vpn"] as? Bool,
            isProxy: obj["is_proxy"] as? Bool,
            isTor: obj["is_tor"] as? Bool,
            isCrawler: obj["is_crawler"] as? Bool,
            isAbuser: obj["is_abuser"] as? Bool,
            rawTrustScore: rawScore,
            sourceLabel: "主情报源"
        )
    }

    static func parseFallbackRisk(
        ipinfoData: Data?,
        ipapiData: Data?,
        ipApiComData: Data?,
        ip: String,
        locHint: String?
    ) -> IPRiskReport {
        let info = ipinfoData.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] } ?? [:]
        let ipapi = ipapiData.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] } ?? [:]
        let ipcom = ipApiComData.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] } ?? [:]

        let cc = [
            info["country"] as? String,
            ipapi["country_code"] as? String,
            ipcom["countryCode"] as? String,
            locHint,
        ]
        .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() }
        .first { $0.count == 2 } ?? ""

        let countryName = [
            ipcom["country"] as? String,
            ipapi["country_name"] as? String,
            RegionHelper.countryDisplayName(for: cc),
        ]
        .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
        .first { !$0.isEmpty } ?? ""

        let region = [
            info["region"] as? String,
            ipapi["region"] as? String,
            ipcom["regionName"] as? String,
        ]
        .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
        .first { !$0.isEmpty } ?? ""

        let city = [
            info["city"] as? String,
            ipapi["city"] as? String,
            ipcom["city"] as? String,
        ]
        .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
        .first { !$0.isEmpty } ?? ""

        let tz = [
            info["timezone"] as? String,
            ipapi["timezone"] as? String,
            ipcom["timezone"] as? String,
        ]
        .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
        .first { !$0.isEmpty } ?? ""

        let infoOrgRaw = (info["org"] as? String) ?? ""
        let ipcomAsRaw = (ipcom["as"] as? String) ?? ""
        let asn = [
            normalizeASN(ipapi["asn"]),
            normalizeASN(infoOrgRaw),
            normalizeASN(ipcomAsRaw),
        ].first { !$0.isEmpty } ?? ""

        let org = [
            stripASNPrefix(from: infoOrgRaw),
            ipapi["org"] as? String,
            ipcom["isp"] as? String,
            stripASNPrefix(from: ipcomAsRaw),
        ]
        .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
        .first { !$0.isEmpty } ?? ""

        let hostingFlag = ipcom["hosting"] as? Bool
        let proxyFlag = ipcom["proxy"] as? Bool
        let companyType = (hostingFlag == true) ? "hosting" : ((hostingFlag == false) ? "isp" : "")
        let isRes = inferResidential(orgText: org, companyType: companyType, hostingFlag: hostingFlag)

        return IPRiskReport(
            ip: ip,
            country: countryName,
            countryCode: cc,
            region: region,
            city: city,
            timezone: tz,
            asn: asn,
            organization: org,
            isp: (ipcom["isp"] as? String) ?? org,
            isResidential: isRes,
            companyType: companyType,
            isVpn: nil,
            isProxy: proxyFlag,
            isTor: nil,
            isCrawler: nil,
            isAbuser: nil,
            rawTrustScore: nil,
            sourceLabel: "多源回退"
        )
    }

    static func extractTimezone(ipinfoData: Data?, ipApiComData: Data?) -> String {
        let info = ipinfoData.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] } ?? [:]
        let ipcom = ipApiComData.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] } ?? [:]
        return [
            info["timezone"] as? String,
            ipcom["timezone"] as? String,
        ]
        .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
        .first { !$0.isEmpty && TimeZone(identifier: $0) != nil } ?? ""
    }
}

// MARK: - 原生并发网络探测引擎（零会话上报）

struct NetworkProbeService: Sendable {
    private let session: URLSession

    init() {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 7
        cfg.timeoutIntervalForResource = 10
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.httpCookieAcceptPolicy = .never
        cfg.httpShouldSetCookies = false
        self.session = URLSession(configuration: cfg)
    }

    private func getData(_ urlString: String, timeout: TimeInterval = 6.0, headers: [String: String] = [:]) async -> (Data, Int)? {
        guard let url = URL(string: urlString) else { return nil }
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: timeout)
        req.setValue("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15", forHTTPHeaderField: "User-Agent")
        for (k, v) in headers {
            req.setValue(v, forHTTPHeaderField: k)
        }
        do {
            let (data, resp) = try await session.data(for: req)
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            return (data, code)
        } catch {
            return nil
        }
    }

    // 1. 中国分流出口 IPv4
    func fetchChinaExit() async -> EndpointIPCardState {
        let candidates: [(url: String, label: String)] = [
            ("https://4.ipw.cn", "ipw.cn"),
            ("https://myip.ipip.net/json", "ipip.net"),
            ("https://2026.ip138.com/", "ip138"),
            ("https://my.ip.cn/", "ip.cn"),
        ]
        for cand in candidates {
            guard let (data, code) = await getData(cand.url, timeout: 4.5), (200..<300).contains(code) else {
                continue
            }
            let text = String(decoding: data, as: UTF8.self)
            // 先看 myip.ipip.net/json 是否直接带 location 数组
            if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let dataDict = obj["data"] as? [String: Any],
               let ip = dataDict["ip"] as? String,
               PublicIPExtractor.isPublicIPv4(ip) {
                let locArr = (dataDict["location"] as? [String])?.filter { !$0.isEmpty } ?? []
                let cc = (locArr.first?.contains("中国") == true) ? "CN" : ""
                if L10n.current == .zh {
                    let summary = locArr.joined(separator: " ")
                    if !summary.isEmpty {
                        return EndpointIPCardState(loading: false, ip: ip, countryCode: cc, geoSummary: summary, sourceNote: cand.label)
                    }
                }
                return await enrichEndpointCard(ip: ip, locHint: cc, sourceNote: cand.label)
            }
            if let ip = PublicIPExtractor.firstPublicIPv4(in: text) {
                return await enrichEndpointCard(ip: ip, locHint: nil, sourceNote: cand.label)
            }
        }
        return EndpointIPCardState(loading: false, ip: nil, countryCode: "", geoSummary: L10n.tr("Domestic probe unreachable", "国内探测源未响应"), sourceNote: "")
    }

    // 2. Cloudflare 出口 IP
    func fetchCloudflareExit() async -> EndpointIPCardState {
        let urls = [
            "https://1.1.1.1/cdn-cgi/trace",
            "https://www.cloudflare.com/cdn-cgi/trace",
        ]
        for u in urls {
            guard let (data, code) = await getData(u, timeout: 5.5), code == 200 else { continue }
            let parsed = TraceParser.parse(String(decoding: data, as: UTF8.self))
            if let ip = parsed.ip {
                return await enrichEndpointCard(ip: ip, locHint: parsed.loc, sourceNote: "Cloudflare Trace")
            }
        }
        return EndpointIPCardState(loading: false, ip: nil, countryCode: "", geoSummary: L10n.tr("Cloudflare unreachable", "Cloudflare 不可达"), sourceNote: "")
    }

    // 3. Claude AI 实际分流握手出口 IP
    func fetchClaudeExit() async -> (card: EndpointIPCardState, locHint: String?) {
        let urls = [
            "https://claude.ai/cdn-cgi/trace",
            "https://www.anthropic.com/cdn-cgi/trace",
        ]
        for u in urls {
            guard let (data, code) = await getData(u, timeout: 6.5), code == 200 else { continue }
            let parsed = TraceParser.parse(String(decoding: data, as: UTF8.self))
            if let ip = parsed.ip {
                let card = await enrichEndpointCard(ip: ip, locHint: parsed.loc, sourceNote: "Claude Edge")
                return (card, parsed.loc)
            }
        }
        return (
            EndpointIPCardState(loading: false, ip: nil, countryCode: "", geoSummary: L10n.tr("Claude edge unreachable", "Claude 边缘节点不可达"), sourceNote: ""),
            nil
        )
    }

    // 3b. 轻量后台心跳专用：仅拉取 ~150 字节 trace 判断出口 IP 与地区是否变化，避免频繁请求第三方风险 API
    func quickProbeClaudeTrace() async -> (ip: String?, loc: String?) {
        let urls = [
            "https://claude.ai/cdn-cgi/trace",
            "https://www.anthropic.com/cdn-cgi/trace",
        ]
        for u in urls {
            guard let (data, code) = await getData(u, timeout: 5.0), code == 200 else { continue }
            let parsed = TraceParser.parse(String(decoding: data, as: UTF8.self))
            if parsed.ip != nil {
                return parsed
            }
        }
        return (nil, nil)
    }

    // 为任意出口 IP 补充国家/省市/ISP 描述
    func enrichEndpointCard(ip: String, locHint: String?, sourceNote: String) async -> EndpointIPCardState {
        let encoded = ip.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? ip
        if let (data, code) = await getData(
            "https://ip.net.coffee/api/geoip/\(encoded)",
            timeout: 4.5,
            headers: ["Accept": "application/json"]
        ), code == 200,
           let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            let cc = ((obj["country_code"] as? String) ?? locHint ?? "").uppercased()
            let parts = [
                obj["country"] as? String,
                obj["region"] as? String,
                obj["city"] as? String,
                obj["isp"] as? String,
            ]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            if !parts.isEmpty {
                return EndpointIPCardState(loading: false, ip: ip, countryCode: cc, geoSummary: parts.joined(separator: " · "), sourceNote: sourceNote)
            }
        }

        if let (data, code) = await getData("https://ipinfo.io/\(encoded)/json", timeout: 4.5), code == 200,
           let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
            let cc = ((obj["country"] as? String) ?? locHint ?? "").uppercased()
            let org = RiskPayloadParser.stripASNPrefix(from: (obj["org"] as? String) ?? "")
            let parts = [
                RegionHelper.countryDisplayName(for: cc),
                obj["region"] as? String,
                obj["city"] as? String,
                org,
            ]
            .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            if !parts.isEmpty {
                return EndpointIPCardState(loading: false, ip: ip, countryCode: cc, geoSummary: parts.joined(separator: " · "), sourceNote: sourceNote)
            }
        }

        let fallbackCC = (locHint ?? "").uppercased()
        let fallbackGeo = RegionHelper.countryDisplayName(for: fallbackCC)
        return EndpointIPCardState(loading: false, ip: ip, countryCode: fallbackCC, geoSummary: fallbackGeo, sourceNote: sourceNote)
    }

    // 4. Claude AI 出口 IP 风险与纯净度详情（主源 + 多源并发回退，严禁上报 /api/session）
    func fetchClaudeRisk(ip: String, locHint: String?) async -> IPRiskReport {
        let encoded = ip.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? ip
        if let (data, code) = await getData(
            "https://ip.net.coffee/api/iprisk/\(encoded)",
            timeout: 7.5,
            headers: ["Accept": "application/json"]
        ), code == 200,
           var parsed = RiskPayloadParser.parseNetCoffeeRisk(data: data, ip: ip) {
            // 主情报源偶发缺少精确 IANA timezone 字段：并发补查 ipinfo / ip-api，避免美国等跨时区国家误回退
            if parsed.timezone.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                async let infoPair = getData("https://ipinfo.io/\(encoded)/json", timeout: 4.0)
                async let ipcomPair = getData("http://ip-api.com/json/\(encoded)?fields=status,timezone", timeout: 4.0)
                let (infoRes, ipcomRes) = await (infoPair, ipcomPair)
                let exactTZ = RiskPayloadParser.extractTimezone(
                    ipinfoData: (infoRes?.1 == 200) ? infoRes?.0 : nil,
                    ipApiComData: (ipcomRes?.1 == 200) ? ipcomRes?.0 : nil
                )
                if !exactTZ.isEmpty {
                    parsed.timezone = exactTZ
                }
            }
            return parsed
        }

        async let infoPair = getData("https://ipinfo.io/\(encoded)/json", timeout: 5.0)
        async let ipapiPair = getData("https://ipapi.co/\(encoded)/json/", timeout: 5.0)
        async let ipcomPair = getData(
            "http://ip-api.com/json/\(encoded)?fields=status,country,countryCode,regionName,city,isp,org,as,mobile,proxy,hosting,timezone",
            timeout: 5.0
        )
        let (infoRes, ipapiRes, ipcomRes) = await (infoPair, ipapiPair, ipcomPair)
        return RiskPayloadParser.parseFallbackRisk(
            ipinfoData: (infoRes?.1 == 200) ? infoRes?.0 : nil,
            ipapiData: (ipapiRes?.1 == 200) ? ipapiRes?.0 : nil,
            ipApiComData: (ipcomRes?.1 == 200) ? ipcomRes?.0 : nil,
            ip: ip,
            locHint: locHint
        )
    }

    // 5. Claude 生态与 CLI 核心 API 握手可用性与延迟
    func measureAvailability(restricted: Bool) async -> [AvailabilityItem] {
        let targets: [(name: String, subtitle: String, url: String)] = [
            ("api.anthropic.com", "Claude Code CLI 核心接口", "https://api.anthropic.com/v1/models"),
            ("claude.ai", "Claude Web 主站", "https://claude.ai/cdn-cgi/trace"),
            ("anthropic.com", "Anthropic 官网与认证", "https://www.anthropic.com/cdn-cgi/trace"),
        ]
        if restricted {
            return targets.map {
                AvailabilityItem(name: $0.name, subtitle: $0.subtitle, reachable: false, latencyMs: nil, restrictedBlocked: true)
            }
        }
        return await withTaskGroup(of: (Int, AvailabilityItem).self) { group in
            for (idx, t) in targets.enumerated() {
                group.addTask {
                    let start = ContinuousClock.now
                    if let (_, code) = await self.getData(t.url, timeout: 6.5), code > 0 {
                        let elapsed = ContinuousClock.now - start
                        let ms = Int(Double(elapsed.components.seconds) * 1000.0 + Double(elapsed.components.attoseconds) / 1e15)
                        return (idx, AvailabilityItem(name: t.name, subtitle: t.subtitle, reachable: true, latencyMs: max(1, ms), restrictedBlocked: false))
                    }
                    return (idx, AvailabilityItem(name: t.name, subtitle: t.subtitle, reachable: false, latencyMs: nil, restrictedBlocked: false))
                }
            }
            var collected: [(Int, AvailabilityItem)] = []
            for await item in group {
                collected.append(item)
            }
            return collected.sorted { $0.0 < $1.0 }.map(\.1)
        }
    }

    // 6. DNS 泄露双层检测（本机 Fake-IP 隧道检查 + 外部权威 EDNS 出口探测）
    func detectDNSLeak(claudeCountryCode: String?) async -> DNSLeakReport {
        let localCheck = await Task.detached(priority: .utility) { () -> (Bool, String) in
            let apiIP = Self.resolveFirstIPv4(host: "api.anthropic.com")
            let webIP = Self.resolveFirstIPv4(host: "claude.ai")
            let apiFake = apiIP?.hasPrefix("198.18.") == true
            let webFake = webIP?.hasPrefix("198.18.") == true
            if apiFake && webFake {
                return (true, "Fake-IP 隧道已接管 (\(apiIP ?? ""))")
            }
            let detail = "api=\(apiIP ?? "空") · web=\(webIP ?? "空")"
            return (false, detail)
        }.value

        let token = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        var resolverIP: String?
        var resolverGeo = ""
        var resolverCC = ""

        for ednsURL in [
            "https://\(token).edns.ip-api.com/json",
            "http://\(token).edns.ip-api.com/json",
        ] {
            if let (data, code) = await getData(ednsURL, timeout: 5.5), code == 200,
               let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
               let dnsObj = obj["dns"] as? [String: Any] {
                resolverIP = dnsObj["ip"] as? String
                resolverGeo = (dnsObj["geo"] as? String) ?? ""
                if resolverIP != nil { break }
            }
        }

        if let rip = resolverIP {
            let card = await enrichEndpointCard(ip: rip, locHint: nil, sourceNote: "")
            resolverCC = card.countryCode
            if !card.geoSummary.isEmpty {
                resolverGeo = card.geoSummary
            }
        }

        let claudeCC = (claudeCountryCode ?? "").uppercased()
        let claudeOutsideCN = !claudeCC.isEmpty && claudeCC != "CN"
        let dnsInCN = (resolverCC == "CN") || resolverGeo.contains("China") || resolverGeo.contains("中国")

        if claudeOutsideCN && dnsInCN {
            return DNSLeakReport(
                loading: false,
                tunnelFakeIPActive: localCheck.0,
                claudeFakeIPDetail: localCheck.1,
                resolverIP: resolverIP,
                resolverCountryCode: resolverCC.isEmpty ? "CN" : resolverCC,
                resolverISP: resolverGeo,
                isLeaked: true,
                statusText: "可能泄露（中国 DNS）",
                level: .warn
            )
        }

        if !localCheck.0 && resolverIP == nil {
            return DNSLeakReport(
                loading: false,
                tunnelFakeIPActive: false,
                claudeFakeIPDetail: localCheck.1,
                resolverIP: nil,
                resolverCountryCode: "",
                resolverISP: "",
                isLeaked: false,
                statusText: "DNS 未走 Fake-IP 隧道",
                level: .warn
            )
        }

        return DNSLeakReport(
            loading: false,
            tunnelFakeIPActive: localCheck.0,
            claudeFakeIPDetail: localCheck.1,
            resolverIP: resolverIP,
            resolverCountryCode: resolverCC,
            resolverISP: resolverGeo,
            isLeaked: false,
            statusText: resolverIP == nil ? "加密 DNS / 未暴露出口" : "未检测到泄露",
            level: .ok
        )
    }

    // 7. 原生 POSIX UDP Socket 多节点并发 STUN 泄露探测
    func detectUDPLeak(claudeIP: String?) async -> UDPLeakReport {
        let servers: [(host: String, port: UInt16)] = [
            ("stun.miwifi.com", 3478),
            ("stun.chat.bilibili.com", 3478),
            ("stun.l.google.com", 19302),
            ("stun.cloudflare.com", 3478),
        ]

        let discovered = await withTaskGroup(of: String?.self) { group in
            for server in servers {
                group.addTask {
                    await Task.detached(priority: .utility) {
                        Self.querySTUNServer(host: server.host, port: server.port, timeoutSec: 2)
                    }.value
                }
            }
            var ips: [String] = []
            for await candidate in group {
                if let ip = candidate, PublicIPExtractor.isPublicIPv4(ip), !ips.contains(ip) {
                    ips.append(ip)
                }
            }
            return ips
        }

        if discovered.isEmpty {
            return UDPLeakReport(
                loading: false,
                exposedIPs: [],
                isLeaked: false,
                statusText: "UDP 不出网 / 零暴露",
                detail: "STUN 无公网 UDP 响应",
                level: .ok
            )
        }

        let cleanClaude = claudeIP?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !cleanClaude.isEmpty {
            let mismatched = discovered.filter { $0 != cleanClaude }
            if !mismatched.isEmpty {
                return UDPLeakReport(
                    loading: false,
                    exposedIPs: discovered,
                    isLeaked: true,
                    statusText: "发现非代理 UDP 出口",
                    detail: "与 Claude 出口不一致",
                    level: .danger
                )
            }
            return UDPLeakReport(
                loading: false,
                exposedIPs: discovered,
                isLeaked: false,
                statusText: "未检测到泄露",
                detail: "UDP 出口与 Claude 出口一致",
                level: .ok
            )
        }

        return UDPLeakReport(
            loading: false,
            exposedIPs: discovered,
            isLeaked: false,
            statusText: "已获取 UDP 出口",
            detail: "等待 Claude 出口比对",
            level: .info
        )
    }

    // MARK: - POSIX DNS & UDP STUN 底层工具

    private static func resolveFirstIPv4(host: String) -> String? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else {
            return nil
        }
        defer { freeaddrinfo(res) }
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let node = cur {
            if node.pointee.ai_family == AF_INET, let addrPtr = node.pointee.ai_addr {
                let sin = addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var addr = sin.sin_addr
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let bytes = buf.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
                    return String(decoding: bytes, as: UTF8.self)
                }
            }
            cur = node.pointee.ai_next
        }
        return nil
    }

    private static func querySTUNServer(host: String, port: UInt16, timeoutSec: Int) -> String? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_protocol = IPPROTO_UDP
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &res) == 0, let info = res else {
            return nil
        }
        defer { freeaddrinfo(res) }

        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var tv = timeval(tv_sec: timeoutSec, tv_usec: 300_000)
        _ = withUnsafePointer(to: &tv) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }
        _ = withUnsafePointer(to: &tv) { ptr in
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, ptr, socklen_t(MemoryLayout<timeval>.size))
        }

        var tx = [UInt8](repeating: 0, count: 12)
        for i in 0..<12 { tx[i] = UInt8.random(in: 0...255) }
        let reqData = STUNCodec.buildBindingRequest(transactionID: tx)

        let sent = reqData.withUnsafeBytes { rawBuf -> ssize_t in
            guard let base = rawBuf.baseAddress else { return -1 }
            return sendto(fd, base, reqData.count, 0, info.pointee.ai_addr, info.pointee.ai_addrlen)
        }
        guard sent == reqData.count else { return nil }

        var recvBuf = [UInt8](repeating: 0, count: 512)
        let n = recvfrom(fd, &recvBuf, recvBuf.count, 0, nil, nil)
        guard n >= 20 else { return nil }
        return STUNCodec.parseBindingResponse(Data(recvBuf.prefix(n)), transactionID: tx)
    }
}
