using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using ClaudeCodeMonitor.Models;

namespace ClaudeCodeMonitor.Services
{
    public sealed class NetworkProbeService
    {
        private readonly HttpClient _http;

        private static readonly string[] ResidentialKeywords =
        {
            "comcast", "at&t", "verizon", "spectrum", "charter", "cox", "t-mobile", "cable", "residential",
            "ntt", "kddi", "softbank", "ocn", "so-net", "hinet", "chunghwa", "fareastone",
            "singtel", "starhub", "hkt", "pccw", "hkbn", "sky", "virgin", "vodafone", "telekom"
        };

        private static readonly string[] DatacenterKeywords =
        {
            "amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean", "vultr", "linode",
            "akamai", "choopa", "hetzner", "ovh", "oracle", "alibaba", "tencent", "cloudflare",
            "datacamp", "cogent", "psychz", "zenlayer", "multacom", "racknerd", "dmit", "bandwagon"
        };

        public NetworkProbeService()
        {
            var handler = new SocketsHttpHandler
            {
                UseCookies = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                ConnectTimeout = TimeSpan.FromSeconds(5)
            };
            _http = new HttpClient(handler)
            {
                Timeout = TimeSpan.FromSeconds(8)
            };
            _http.DefaultRequestHeaders.UserAgent.ParseAdd("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36");
        }

        private async Task<(string Body, int StatusCode)?> GetStringAsync(string url, double timeoutSeconds = 6.0)
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.CacheControl = new System.Net.Http.Headers.CacheControlHeaderValue { NoCache = true, NoStore = true };
                using var resp = await _http.SendAsync(req, cts.Token).ConfigureAwait(false);
                var body = await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                return (body, (int)resp.StatusCode);
            }
            catch
            {
                return null;
            }
        }

        public async Task<EndpointIPCardState> FetchChinaExitAsync()
        {
            var candidates = new (string Url, string Label)[]
            {
                ("https://4.ipw.cn", "ipw.cn"),
                ("https://myip.ipip.net/json", "ipip.net"),
                ("https://2026.ip138.com/", "ip138"),
                ("https://my.ip.cn/", "ip.cn")
            };

            foreach (var cand in candidates)
            {
                var res = await GetStringAsync(cand.Url, 4.5).ConfigureAwait(false);
                if (res == null || res.Value.StatusCode < 200 || res.Value.StatusCode >= 300) continue;

                try
                {
                    using var doc = JsonDocument.Parse(res.Value.Body);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                        doc.RootElement.TryGetProperty("data", out var dataEl) &&
                        dataEl.ValueKind == JsonValueKind.Object &&
                        dataEl.TryGetProperty("ip", out var ipEl))
                    {
                        var jip = ipEl.GetString() ?? "";
                        if (PublicIPExtractor.IsPublicIPv4(jip))
                        {
                            var locs = new List<string>();
                            if (dataEl.TryGetProperty("location", out var locArr) && locArr.ValueKind == JsonValueKind.Array)
                            {
                                foreach (var item in locArr.EnumerateArray())
                                {
                                    var s = item.GetString()?.Trim();
                                    if (!string.IsNullOrEmpty(s)) locs.Add(s);
                                }
                            }
                            string cc = locs.FirstOrDefault()?.Contains("中国") == true ? "CN" : "";
                            if (L10n.Current == AppLanguage.Zh && locs.Count > 0)
                            {
                                return new EndpointIPCardState
                                {
                                    Loading = false,
                                    Ip = jip,
                                    CountryCode = cc,
                                    GeoSummary = string.Join(" ", locs),
                                    SourceNote = cand.Label
                                };
                            }
                            return await EnrichEndpointCardAsync(jip, cc, cand.Label).ConfigureAwait(false);
                        }
                    }
                }
                catch { }

                var extracted = PublicIPExtractor.FirstPublicIPv4(res.Value.Body);
                if (extracted != null)
                {
                    return await EnrichEndpointCardAsync(extracted, null, cand.Label).ConfigureAwait(false);
                }
            }

            return new EndpointIPCardState { Loading = false, Ip = null, GeoSummary = L10n.Tr("Domestic probe unreachable", "国内探测源未响应") };
        }

        public async Task<EndpointIPCardState> FetchCloudflareExitAsync()
        {
            foreach (var u in new[] { "https://1.1.1.1/cdn-cgi/trace", "https://www.cloudflare.com/cdn-cgi/trace" })
            {
                var res = await GetStringAsync(u, 5.5).ConfigureAwait(false);
                if (res == null || res.Value.StatusCode != 200) continue;
                var parsed = TraceParser.Parse(res.Value.Body);
                if (!string.IsNullOrEmpty(parsed.Ip))
                {
                    return await EnrichEndpointCardAsync(parsed.Ip, parsed.Loc, "Cloudflare Trace").ConfigureAwait(false);
                }
            }
            return new EndpointIPCardState { Loading = false, Ip = null, GeoSummary = L10n.Tr("Cloudflare unreachable", "Cloudflare 不可达") };
        }

        public async Task<(EndpointIPCardState Card, string? LocHint)> FetchClaudeExitAsync()
        {
            foreach (var u in new[] { "https://claude.ai/cdn-cgi/trace", "https://www.anthropic.com/cdn-cgi/trace" })
            {
                var res = await GetStringAsync(u, 6.5).ConfigureAwait(false);
                if (res == null || res.Value.StatusCode != 200) continue;
                var parsed = TraceParser.Parse(res.Value.Body);
                if (!string.IsNullOrEmpty(parsed.Ip))
                {
                    var card = await EnrichEndpointCardAsync(parsed.Ip, parsed.Loc, "Claude Edge").ConfigureAwait(false);
                    return (card, parsed.Loc);
                }
            }
            return (new EndpointIPCardState { Loading = false, Ip = null, GeoSummary = L10n.Tr("Claude edge unreachable", "Claude 边缘节点不可达") }, null);
        }

        public async Task<(string? Ip, string? Loc)> QuickProbeClaudeTraceAsync()
        {
            foreach (var u in new[] { "https://claude.ai/cdn-cgi/trace", "https://www.anthropic.com/cdn-cgi/trace" })
            {
                var res = await GetStringAsync(u, 5.0).ConfigureAwait(false);
                if (res == null || res.Value.StatusCode != 200) continue;
                var parsed = TraceParser.Parse(res.Value.Body);
                if (!string.IsNullOrEmpty(parsed.Ip)) return parsed;
            }
            return (null, null);
        }

        public async Task<EndpointIPCardState> EnrichEndpointCardAsync(string ip, string? locHint, string sourceNote)
        {
            var encoded = Uri.EscapeDataString(ip);
            var geoRes = await GetStringAsync($"https://ip.net.coffee/api/geoip/{encoded}", 4.5).ConfigureAwait(false);
            if (geoRes != null && geoRes.Value.StatusCode == 200)
            {
                try
                {
                    using var doc = JsonDocument.Parse(geoRes.Value.Body);
                    var r = doc.RootElement;
                    if (r.ValueKind == JsonValueKind.Object)
                    {
                        var cc = (GetStr(r, "country_code") ?? locHint ?? "").ToUpperInvariant();
                        var parts = new[] { GetStr(r, "country"), GetStr(r, "region"), GetStr(r, "city"), GetStr(r, "isp") }
                            .Where(s => !string.IsNullOrWhiteSpace(s))
                            .ToArray();
                        if (parts.Length > 0)
                        {
                            return new EndpointIPCardState
                            {
                                Loading = false,
                                Ip = ip,
                                CountryCode = cc,
                                GeoSummary = string.Join(" · ", parts),
                                SourceNote = sourceNote
                            };
                        }
                    }
                }
                catch { }
            }

            var infoRes = await GetStringAsync($"https://ipinfo.io/{encoded}/json", 4.5).ConfigureAwait(false);
            if (infoRes != null && infoRes.Value.StatusCode == 200)
            {
                try
                {
                    using var doc = JsonDocument.Parse(infoRes.Value.Body);
                    var r = doc.RootElement;
                    if (r.ValueKind == JsonValueKind.Object)
                    {
                        var cc = (GetStr(r, "country") ?? locHint ?? "").ToUpperInvariant();
                        var org = StripAsnPrefix(GetStr(r, "org") ?? "");
                        var parts = new[] { RegionHelper.CountryDisplayName(cc), GetStr(r, "region"), GetStr(r, "city"), org }
                            .Where(s => !string.IsNullOrWhiteSpace(s))
                            .ToArray();
                        if (parts.Length > 0)
                        {
                            return new EndpointIPCardState
                            {
                                Loading = false,
                                Ip = ip,
                                CountryCode = cc,
                                GeoSummary = string.Join(" · ", parts),
                                SourceNote = sourceNote
                            };
                        }
                    }
                }
                catch { }
            }

            var fallbackCC = (locHint ?? "").ToUpperInvariant();
            return new EndpointIPCardState
            {
                Loading = false,
                Ip = ip,
                CountryCode = fallbackCC,
                GeoSummary = RegionHelper.CountryDisplayName(fallbackCC),
                SourceNote = sourceNote
            };
        }

        public async Task<IPRiskReport> FetchClaudeRiskAsync(string ip, string? locHint)
        {
            var encoded = Uri.EscapeDataString(ip);
            var primaryRes = await GetStringAsync($"https://ip.net.coffee/api/iprisk/{encoded}", 7.5).ConfigureAwait(false);
            if (primaryRes != null && primaryRes.Value.StatusCode == 200)
            {
                var parsed = ParsePrimaryRisk(primaryRes.Value.Body, ip);
                if (parsed != null)
                {
                    // Backfill exact IANA timezone when primary source omits it (prevents mis-aligning multi-TZ countries like US/CA)
                    if (string.IsNullOrWhiteSpace(parsed.Timezone))
                    {
                        var tInfoTz = GetStringAsync($"https://ipinfo.io/{encoded}/json", 4.0);
                        var tIpcomTz = GetStringAsync($"http://ip-api.com/json/{encoded}?fields=status,timezone", 4.0);
                        await Task.WhenAll(tInfoTz, tIpcomTz).ConfigureAwait(false);
                        var exactTz = ExtractTimezone(
                            tInfoTz.Result?.StatusCode == 200 ? tInfoTz.Result.Value.Body : null,
                            tIpcomTz.Result?.StatusCode == 200 ? tIpcomTz.Result.Value.Body : null);
                        if (!string.IsNullOrEmpty(exactTz))
                        {
                            parsed.Timezone = exactTz;
                        }
                    }
                    return parsed;
                }
            }

            var tInfo = GetStringAsync($"https://ipinfo.io/{encoded}/json", 5.0);
            var tIpapi = GetStringAsync($"https://ipapi.co/{encoded}/json/", 5.0);
            var tIpcom = GetStringAsync($"http://ip-api.com/json/{encoded}?fields=status,country,countryCode,regionName,city,isp,org,as,mobile,proxy,hosting,timezone", 5.0);
            await Task.WhenAll(tInfo, tIpapi, tIpcom).ConfigureAwait(false);

            return ParseFallbackRisk(
                tInfo.Result?.StatusCode == 200 ? tInfo.Result.Value.Body : null,
                tIpapi.Result?.StatusCode == 200 ? tIpapi.Result.Value.Body : null,
                tIpcom.Result?.StatusCode == 200 ? tIpcom.Result.Value.Body : null,
                ip,
                locHint);
        }

        public static string ExtractTimezone(string? infoJson, string? ipcomJson)
        {
            using var dInfo = SafeParse(infoJson);
            using var dIpcom = SafeParse(ipcomJson);
            var tz1 = dInfo != null ? GetStr(dInfo.RootElement, "timezone") : null;
            if (!string.IsNullOrWhiteSpace(tz1)) return tz1!;
            var tz2 = dIpcom != null ? GetStr(dIpcom.RootElement, "timezone") : null;
            return tz2 ?? "";
        }

        public async Task<List<AvailabilityItem>> MeasureAvailabilityAsync(bool restricted)
        {
            var targets = new (string Name, string Subtitle, string Url)[]
            {
                ("api.anthropic.com", "Claude Code CLI 核心接口", "https://api.anthropic.com/v1/models"),
                ("claude.ai", "Claude Web 主站", "https://claude.ai/cdn-cgi/trace"),
                ("anthropic.com", "Anthropic 官网与认证", "https://www.anthropic.com/cdn-cgi/trace")
            };

            if (restricted)
            {
                return targets.Select(t => new AvailabilityItem
                {
                    Name = t.Name,
                    Subtitle = t.Subtitle,
                    Reachable = false,
                    RestrictedBlocked = true
                }).ToList();
            }

            var tasks = targets.Select(async t =>
            {
                var sw = Stopwatch.StartNew();
                var res = await GetStringAsync(t.Url, 6.5).ConfigureAwait(false);
                sw.Stop();
                if (res != null && res.Value.StatusCode > 0)
                {
                    return new AvailabilityItem
                    {
                        Name = t.Name,
                        Subtitle = t.Subtitle,
                        Reachable = true,
                        LatencyMs = Math.Max(1, (int)sw.ElapsedMilliseconds)
                    };
                }
                return new AvailabilityItem { Name = t.Name, Subtitle = t.Subtitle, Reachable = false };
            });

            var arr = await Task.WhenAll(tasks).ConfigureAwait(false);
            return arr.ToList();
        }

        public async Task<DNSLeakReport> DetectDnsLeakAsync(string? claudeCountryCode)
        {
            var (fakeOk, fakeDetail) = await Task.Run(async () =>
            {
                var apiIp = await ResolveFirstIPv4Async("api.anthropic.com").ConfigureAwait(false);
                var webIp = await ResolveFirstIPv4Async("claude.ai").ConfigureAwait(false);
                bool aFake = apiIp?.StartsWith("198.18.", StringComparison.Ordinal) == true;
                bool wFake = webIp?.StartsWith("198.18.", StringComparison.Ordinal) == true;
                if (aFake && wFake) return (true, $"Fake-IP 隧道已接管 ({apiIp})");
                return (false, $"api={apiIp ?? "空"} · web={webIp ?? "空"}");
            }).ConfigureAwait(false);

            string token = Guid.NewGuid().ToString("N");
            string? resolverIp = null;
            string resolverGeo = "";
            string resolverCC = "";

            foreach (var url in new[] { $"https://{token}.edns.ip-api.com/json", $"http://{token}.edns.ip-api.com/json" })
            {
                var res = await GetStringAsync(url, 5.5).ConfigureAwait(false);
                if (res != null && res.Value.StatusCode == 200)
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(res.Value.Body);
                        if (doc.RootElement.TryGetProperty("dns", out var dnsObj) && dnsObj.ValueKind == JsonValueKind.Object)
                        {
                            resolverIp = GetStr(dnsObj, "ip");
                            resolverGeo = GetStr(dnsObj, "geo") ?? "";
                            if (!string.IsNullOrEmpty(resolverIp)) break;
                        }
                    }
                    catch { }
                }
            }

            if (!string.IsNullOrEmpty(resolverIp))
            {
                var card = await EnrichEndpointCardAsync(resolverIp, null, "").ConfigureAwait(false);
                resolverCC = card.CountryCode;
                if (!string.IsNullOrEmpty(card.GeoSummary)) resolverGeo = card.GeoSummary;
            }

            var claudeCC = (claudeCountryCode ?? "").ToUpperInvariant();
            bool claudeOutsideCN = !string.IsNullOrEmpty(claudeCC) && claudeCC != "CN";
            bool dnsInCN = resolverCC == "CN" || resolverGeo.Contains("China", StringComparison.OrdinalIgnoreCase) || resolverGeo.Contains("中国");

            if (claudeOutsideCN && dnsInCN)
            {
                return new DNSLeakReport
                {
                    Loading = false,
                    TunnelFakeIPActive = fakeOk,
                    ClaudeFakeIPDetail = fakeDetail,
                    ResolverIP = resolverIp,
                    ResolverCountryCode = string.IsNullOrEmpty(resolverCC) ? "CN" : resolverCC,
                    ResolverISP = resolverGeo,
                    IsLeaked = true,
                    StatusText = "可能泄露（中国 DNS）",
                    Level = CheckLevel.Warn
                };
            }

            if (!fakeOk && resolverIp == null)
            {
                return new DNSLeakReport
                {
                    Loading = false,
                    TunnelFakeIPActive = false,
                    ClaudeFakeIPDetail = fakeDetail,
                    StatusText = "DNS 未走 Fake-IP 隧道",
                    Level = CheckLevel.Warn
                };
            }

            return new DNSLeakReport
            {
                Loading = false,
                TunnelFakeIPActive = fakeOk,
                ClaudeFakeIPDetail = fakeDetail,
                ResolverIP = resolverIp,
                ResolverCountryCode = resolverCC,
                ResolverISP = resolverGeo,
                IsLeaked = false,
                StatusText = resolverIp == null ? "加密 DNS / 未暴露出口" : "未检测到泄露",
                Level = CheckLevel.Ok
            };
        }

        public async Task<UDPLeakReport> DetectUdpLeakAsync(string? claudeIp)
        {
            var servers = new (string Host, int Port)[]
            {
                ("stun.miwifi.com", 3478),
                ("stun.chat.bilibili.com", 3478),
                ("stun.l.google.com", 19302),
                ("stun.cloudflare.com", 3478)
            };

            var results = await Task.WhenAll(servers.Select(s => QueryStunServerAsync(s.Host, s.Port))).ConfigureAwait(false);
            var discovered = results
                .Where(ip => !string.IsNullOrEmpty(ip) && PublicIPExtractor.IsPublicIPv4(ip!))
                .Select(ip => ip!)
                .Distinct(StringComparer.Ordinal)
                .ToList();

            if (discovered.Count == 0)
            {
                return new UDPLeakReport
                {
                    Loading = false,
                    StatusText = "UDP 不出网 / 零暴露",
                    Detail = "STUN 无公网 UDP 响应",
                    Level = CheckLevel.Ok
                };
            }

            var cleanClaude = (claudeIp ?? "").Trim();
            if (!string.IsNullOrEmpty(cleanClaude))
            {
                bool mismatch = discovered.Any(ip => ip != cleanClaude);
                if (mismatch)
                {
                    return new UDPLeakReport
                    {
                        Loading = false,
                        ExposedIPs = discovered,
                        IsLeaked = true,
                        StatusText = "发现非代理 UDP 出口",
                        Detail = "与 Claude 出口不一致",
                        Level = CheckLevel.Danger
                    };
                }
                return new UDPLeakReport
                {
                    Loading = false,
                    ExposedIPs = discovered,
                    IsLeaked = false,
                    StatusText = "未检测到泄露",
                    Detail = "UDP 出口与 Claude 出口一致",
                    Level = CheckLevel.Ok
                };
            }

            return new UDPLeakReport
            {
                Loading = false,
                ExposedIPs = discovered,
                IsLeaked = false,
                StatusText = "已获取 UDP 出口",
                Detail = "等待 Claude 出口比对",
                Level = CheckLevel.Info
            };
        }

        private static async Task<string?> ResolveFirstIPv4Async(string host)
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3.5));
                var addrs = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, cts.Token).ConfigureAwait(false);
                return addrs.FirstOrDefault()?.ToString();
            }
            catch
            {
                return null;
            }
        }

        private static async Task<string?> QueryStunServerAsync(string host, int port)
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(2300));
                var addrs = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, cts.Token).ConfigureAwait(false);
                var target = addrs.FirstOrDefault();
                if (target == null) return null;

                using var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                var tx = RandomNumberGenerator.GetBytes(12);
                var req = STUNCodec.BuildBindingRequest(tx);
                var ep = new IPEndPoint(target, port);

                await udp.SendToAsync(req.AsMemory(), SocketFlags.None, ep, cts.Token).ConfigureAwait(false);
                var buf = new byte[512];
                var recv = await udp.ReceiveFromAsync(buf.AsMemory(), SocketFlags.None, ep, cts.Token).ConfigureAwait(false);
                return STUNCodec.ParseBindingResponse(buf, recv.ReceivedBytes, tx);
            }
            catch
            {
                return null;
            }
        }

        private static IPRiskReport? ParsePrimaryRisk(string json, string ip)
        {
            try
            {
                using var doc = JsonDocument.Parse(json);
                var r = doc.RootElement;
                if (r.ValueKind != JsonValueKind.Object) return null;

                var cc = (GetStr(r, "countryCode") ?? GetStr(r, "country_code") ?? "").ToUpperInvariant();
                var asn = NormalizeAsn(r.TryGetProperty("asn", out var asnEl) ? asnEl : default);
                var asOrg = GetStr(r, "asOrganization") ?? GetStr(r, "company_name") ?? "";
                var companyType = GetStr(r, "company_type") ?? "";
                bool? isDc = GetBool(r, "is_datacenter");
                bool? isRes = GetBool(r, "isResidential") ?? InferResidential(asOrg, companyType, isDc);

                int? rawScore = null;
                if (r.TryGetProperty("trust_score", out var scEl) && scEl.ValueKind == JsonValueKind.Number)
                {
                    rawScore = (int)Math.Round(scEl.GetDouble());
                }

                if (string.IsNullOrEmpty(cc) && string.IsNullOrEmpty(asn) && !rawScore.HasValue) return null;

                return new IPRiskReport
                {
                    Ip = GetStr(r, "ip") ?? ip,
                    Country = GetStr(r, "country") ?? "",
                    CountryCode = cc,
                    Region = GetStr(r, "region") ?? "",
                    City = GetStr(r, "city") ?? "",
                    Timezone = GetStr(r, "timezone") ?? "",
                    Asn = asn,
                    Organization = asOrg,
                    Isp = GetStr(r, "company_name") ?? asOrg,
                    IsResidential = isRes,
                    CompanyType = companyType,
                    IsVpn = GetBool(r, "is_vpn"),
                    IsProxy = GetBool(r, "is_proxy"),
                    IsTor = GetBool(r, "is_tor"),
                    IsCrawler = GetBool(r, "is_crawler"),
                    IsAbuser = GetBool(r, "is_abuser"),
                    RawTrustScore = rawScore
                };
            }
            catch
            {
                return null;
            }
        }

        private static IPRiskReport ParseFallbackRisk(string? infoJson, string? ipapiJson, string? ipcomJson, string ip, string? locHint)
        {
            using var dInfo = SafeParse(infoJson);
            using var dIpapi = SafeParse(ipapiJson);
            using var dIpcom = SafeParse(ipcomJson);

            var rInfo = dInfo?.RootElement ?? default;
            var rIpapi = dIpapi?.RootElement ?? default;
            var rIpcom = dIpcom?.RootElement ?? default;

            var cc = FirstNonEmpty(GetStr(rInfo, "country"), GetStr(rIpapi, "country_code"), GetStr(rIpcom, "countryCode"), locHint).ToUpperInvariant();
            var countryName = FirstNonEmpty(GetStr(rIpcom, "country"), GetStr(rIpapi, "country_name"), RegionHelper.CountryDisplayName(cc));
            var region = FirstNonEmpty(GetStr(rInfo, "region"), GetStr(rIpapi, "region"), GetStr(rIpcom, "regionName"));
            var city = FirstNonEmpty(GetStr(rInfo, "city"), GetStr(rIpapi, "city"), GetStr(rIpcom, "city"));
            var tz = FirstNonEmpty(GetStr(rInfo, "timezone"), GetStr(rIpapi, "timezone"), GetStr(rIpcom, "timezone"));

            var infoOrgRaw = GetStr(rInfo, "org") ?? "";
            var ipcomAsRaw = GetStr(rIpcom, "as") ?? "";
            var asn = FirstNonEmpty(
                rIpapi.ValueKind == JsonValueKind.Object && rIpapi.TryGetProperty("asn", out var aEl) ? NormalizeAsn(aEl) : "",
                NormalizeAsnString(infoOrgRaw),
                NormalizeAsnString(ipcomAsRaw));

            var org = FirstNonEmpty(StripAsnPrefix(infoOrgRaw), GetStr(rIpapi, "org"), GetStr(rIpcom, "isp"), StripAsnPrefix(ipcomAsRaw));
            bool? hosting = GetBool(rIpcom, "hosting");
            bool? proxy = GetBool(rIpcom, "proxy");
            string companyType = hosting == true ? "hosting" : (hosting == false ? "isp" : "");

            return new IPRiskReport
            {
                Ip = ip,
                Country = countryName,
                CountryCode = cc,
                Region = region,
                City = city,
                Timezone = tz,
                Asn = asn,
                Organization = org,
                Isp = GetStr(rIpcom, "isp") ?? org,
                IsResidential = InferResidential(org, companyType, hosting),
                CompanyType = companyType,
                IsProxy = proxy
            };
        }

        private static JsonDocument? SafeParse(string? s)
        {
            if (string.IsNullOrWhiteSpace(s)) return null;
            try { return JsonDocument.Parse(s); } catch { return null; }
        }

        private static string? GetStr(JsonElement el, string prop)
        {
            if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.String)
                return v.GetString()?.Trim();
            return null;
        }

        private static bool? GetBool(JsonElement el, string prop)
        {
            if (el.ValueKind == JsonValueKind.Object && el.TryGetProperty(prop, out var v))
            {
                if (v.ValueKind == JsonValueKind.True) return true;
                if (v.ValueKind == JsonValueKind.False) return false;
            }
            return null;
        }

        private static string FirstNonEmpty(params string?[] items) =>
            items.FirstOrDefault(x => !string.IsNullOrWhiteSpace(x))?.Trim() ?? "";

        private static string NormalizeAsn(JsonElement el)
        {
            if (el.ValueKind == JsonValueKind.Number && el.TryGetInt64(out var n)) return $"AS{n}";
            if (el.ValueKind == JsonValueKind.String) return NormalizeAsnString(el.GetString() ?? "");
            return "";
        }

        private static string NormalizeAsnString(string raw)
        {
            var t = raw.Trim();
            if (string.IsNullOrEmpty(t)) return "";
            var tok = t.Split(' ')[0];
            if (tok.StartsWith("AS", StringComparison.OrdinalIgnoreCase)) return tok.ToUpperInvariant();
            if (tok.All(char.IsDigit)) return $"AS{tok}";
            return "";
        }

        private static string StripAsnPrefix(string org)
        {
            var t = org.Trim();
            if (!t.StartsWith("AS", StringComparison.OrdinalIgnoreCase)) return t;
            var parts = t.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 2 && parts[0].Substring(2).All(char.IsDigit)) return parts[1].Trim();
            return t;
        }

        private static bool? InferResidential(string orgText, string companyType, bool? hostingFlag)
        {
            var ct = companyType.ToLowerInvariant();
            if (ct == "isp") return true;
            if (ct == "hosting") return false;
            var low = orgText.ToLowerInvariant();
            if (DatacenterKeywords.Any(k => low.Contains(k))) return false;
            if (ResidentialKeywords.Any(k => low.Contains(k))) return true;
            if (hostingFlag.HasValue) return !hostingFlag.Value;
            return null;
        }
    }
}
