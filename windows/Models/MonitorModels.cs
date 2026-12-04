using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace ClaudeCodeMonitor.Models
{
    public enum AppLanguage
    {
        En,
        Zh
    }

    public enum AppearanceMode
    {
        System,
        Dark,
        Light
    }

    public sealed class UiSettings
    {
        [JsonPropertyName("language")]
        public string Language { get; set; } = "";

        [JsonPropertyName("darkMode")]
        public bool DarkMode { get; set; } = true;

        [JsonPropertyName("appearance")]
        public string Appearance { get; set; } = "";
    }

    public static class L10n
    {
        private static readonly object Sync = new();
        private static AppLanguage _current = DetectSystemDefault();

        public static AppLanguage Current
        {
            get { lock (Sync) return _current; }
            set { lock (Sync) _current = value; }
        }

        public static AppLanguage DetectSystemDefault()
        {
            var ui = CultureInfo.InstalledUICulture.Name;
            return ui.StartsWith("zh", StringComparison.OrdinalIgnoreCase) ? AppLanguage.Zh : AppLanguage.En;
        }

        public static string Tr(string en, string zh, AppLanguage? lang = null) =>
            (lang ?? Current) == AppLanguage.En ? en : zh;

        private static string SettingsPath =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude-cli-monitor", "ui-settings.json");

        public static AppearanceMode ParseAppearance(UiSettings settings)
        {
            if (!string.IsNullOrWhiteSpace(settings.Appearance))
            {
                return settings.Appearance.Trim().ToLowerInvariant() switch
                {
                    "system" => AppearanceMode.System,
                    "light" => AppearanceMode.Light,
                    "dark" => AppearanceMode.Dark,
                    _ => settings.DarkMode ? AppearanceMode.Dark : AppearanceMode.Light
                };
            }
            return settings.DarkMode ? AppearanceMode.Dark : AppearanceMode.Light;
        }

        public static bool IsSystemAppsLightTheme()
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
                if (key?.GetValue("AppsUseLightTheme") is int v) return v == 1;
            }
            catch { }
            return false;
        }

        public static bool IsSystemTaskbarLightTheme()
        {
            try
            {
                using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
                if (key?.GetValue("SystemUsesLightTheme") is int v) return v == 1;
            }
            catch { }
            return false;
        }

        public static bool ResolveEffectiveDarkMode(AppearanceMode mode) => mode switch
        {
            AppearanceMode.Dark => true,
            AppearanceMode.Light => false,
            _ => !IsSystemAppsLightTheme()
        };

        public static string AppearanceLabel(AppearanceMode mode, AppLanguage? lang = null) => mode switch
        {
            AppearanceMode.System => Tr("System", "跟随系统", lang),
            AppearanceMode.Light => Tr("Light", "亮色", lang),
            _ => Tr("Dark", "暗色", lang)
        };

        public static UiSettings LoadSettings()
        {
            try
            {
                if (File.Exists(SettingsPath))
                {
                    var s = JsonSerializer.Deserialize<UiSettings>(File.ReadAllText(SettingsPath, Encoding.UTF8));
                    if (s != null) return s;
                }
            }
            catch { }
            return new UiSettings
            {
                Language = DetectSystemDefault() == AppLanguage.Zh ? "zh" : "en",
                DarkMode = true,
                Appearance = "system"
            };
        }

        public static void SaveSettings(AppLanguage lang, bool darkMode) =>
            SaveSettings(lang, darkMode ? AppearanceMode.Dark : AppearanceMode.Light);

        public static void SaveSettings(AppLanguage lang, AppearanceMode appearance)
        {
            try
            {
                var dir = Path.GetDirectoryName(SettingsPath)!;
                Directory.CreateDirectory(dir);
                var json = JsonSerializer.Serialize(new UiSettings
                {
                    Language = lang == AppLanguage.En ? "en" : "zh",
                    DarkMode = ResolveEffectiveDarkMode(appearance),
                    Appearance = appearance.ToString().ToLowerInvariant()
                }, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(SettingsPath, json, Encoding.UTF8);
            }
            catch { }
        }
    }

    public enum CheckLevel
    {
        Loading,
        Ok,
        Info,
        Warn,
        Danger,
        Neutral
    }

    public enum OverallHealth
    {
        Checking,
        Safe,
        Warning,
        Danger,
        CliBlocked
    }

    public enum TrustTier
    {
        Safe,
        Info,
        Warn,
        Danger,
        Neutral
    }

    public static class OverallHealthHelper
    {
        public static string Title(this OverallHealth h, AppLanguage? lang = null) => h switch
        {
            OverallHealth.Checking => L10n.Tr("Checking", "正在检测", lang),
            OverallHealth.Safe => L10n.Tr("Safe", "环境安全", lang),
            OverallHealth.Warning => L10n.Tr("At Risk", "存在风险", lang),
            OverallHealth.Danger => L10n.Tr("Critical", "高危阻断", lang),
            OverallHealth.CliBlocked => L10n.Tr("CLI Blocked", "CLI 已断网", lang),
            _ => L10n.Tr("Unknown", "未知", lang)
        };

        public static OverallHealth Evaluate(
            bool isChecking,
            bool netblockActive,
            bool isRestrictedRegion,
            int? trustScore,
            bool hasUdpLeak,
            bool hasDnsLeak,
            bool hostCriticalFail,
            bool hasWarnings)
        {
            if (netblockActive) return OverallHealth.CliBlocked;
            if (isChecking) return OverallHealth.Checking;
            if (isRestrictedRegion || hasUdpLeak || hostCriticalFail) return OverallHealth.Danger;
            if (trustScore.HasValue && trustScore.Value < 25) return OverallHealth.Danger;
            if (hasDnsLeak || hasWarnings) return OverallHealth.Warning;
            if (trustScore.HasValue && trustScore.Value < 70) return OverallHealth.Warning;
            return OverallHealth.Safe;
        }
    }

    public static class IPMasker
    {
        public static bool IsIPv6(string? text)
        {
            if (string.IsNullOrWhiteSpace(text)) return false;
            var t = text.Trim();
            return t.Contains(':') && !t.Contains(' ');
        }

        public static string TruncateIPv6(string ip, int limit = 22)
        {
            if (!IsIPv6(ip) || ip.Length <= limit) return ip;
            return ip.Substring(0, limit - 2) + "…";
        }

        public static string Mask(string? raw, bool enabled)
        {
            if (string.IsNullOrWhiteSpace(raw)) return L10n.Tr("Failed", "获取失败");
            var text = raw.Trim();
            if (!enabled) return TruncateIPv6(text);

            var v4 = text.Split('.');
            if (v4.Length == 4 && v4.All(p => int.TryParse(p, out var n) && n >= 0 && n <= 255))
            {
                return $"{v4[0]}.{v4[1]}.*.*";
            }

            if (IsIPv6(text))
            {
                var v6 = text.Split(':', StringSplitOptions.RemoveEmptyEntries);
                return v6.Length >= 2 ? $"{v6[0]}:{v6[1]}:*" : "*:*";
            }

            return text;
        }
    }

    public static class PublicIPExtractor
    {
        private static readonly Regex IPv4Regex = new(@"\b(?:\d{1,3}\.){3}\d{1,3}\b", RegexOptions.Compiled);

        public static bool IsPublicIPv4(string candidate)
        {
            var parts = candidate.Split('.');
            if (parts.Length != 4) return false;
            var octets = new int[4];
            for (int i = 0; i < 4; i++)
            {
                if (!int.TryParse(parts[i], out var n) || n < 0 || n > 255) return false;
                octets[i] = n;
            }
            int a = octets[0], b = octets[1];
            if (a == 0 || a == 10 || a == 127) return false;
            if (a == 169 && b == 254) return false;
            if (a == 172 && b >= 16 && b <= 31) return false;
            if (a == 192 && b == 168) return false;
            if (a == 198 && (b == 18 || b == 19)) return false;
            if (a == 100 && b >= 64 && b <= 127) return false;
            if (a >= 224) return false;
            return true;
        }

        public static string? FirstPublicIPv4(string text)
        {
            foreach (Match m in IPv4Regex.Matches(text))
            {
                if (IsPublicIPv4(m.Value)) return m.Value;
            }
            return null;
        }
    }

    public static class TraceParser
    {
        public static (string? Ip, string? Loc) Parse(string text)
        {
            string? ip = null;
            string? loc = null;
            foreach (var rawLine in text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
            {
                var idx = rawLine.IndexOf('=');
                if (idx <= 0) continue;
                var k = rawLine.Substring(0, idx).Trim();
                var v = rawLine.Substring(idx + 1).Trim();
                if (string.IsNullOrEmpty(v)) continue;
                if (k == "ip") ip = v;
                else if (k == "loc") loc = v.ToUpperInvariant();
            }
            return (ip, loc);
        }
    }

    public static class RegionHelper
    {
        public static readonly Dictionary<string, string> RestrictedRegionsZh = new(StringComparer.OrdinalIgnoreCase)
        {
            ["CN"] = "中国大陆", ["HK"] = "香港", ["MO"] = "澳门", ["RU"] = "俄罗斯", ["KP"] = "朝鲜",
            ["IR"] = "伊朗", ["SY"] = "叙利亚", ["CU"] = "古巴", ["BY"] = "白俄罗斯", ["VE"] = "委内瑞拉"
        };

        public static readonly Dictionary<string, string> RestrictedRegionsEn = new(StringComparer.OrdinalIgnoreCase)
        {
            ["CN"] = "Mainland China", ["HK"] = "Hong Kong", ["MO"] = "Macau", ["RU"] = "Russia", ["KP"] = "North Korea",
            ["IR"] = "Iran", ["SY"] = "Syria", ["CU"] = "Cuba", ["BY"] = "Belarus", ["VE"] = "Venezuela"
        };

        public static readonly HashSet<string> MultiTimezoneCountries = new(StringComparer.OrdinalIgnoreCase)
        {
            "US", "CA", "RU", "AU", "BR", "MX", "ID", "KZ", "MN", "CD"
        };

        public static readonly Dictionary<string, string> RepresentativeTimezones = new(StringComparer.OrdinalIgnoreCase)
        {
            ["CN"] = "Asia/Shanghai", ["TW"] = "Asia/Taipei", ["HK"] = "Asia/Hong_Kong", ["MO"] = "Asia/Macau",
            ["JP"] = "Asia/Tokyo", ["KR"] = "Asia/Seoul", ["SG"] = "Asia/Singapore", ["MY"] = "Asia/Kuala_Lumpur",
            ["TH"] = "Asia/Bangkok", ["VN"] = "Asia/Ho_Chi_Minh", ["ID"] = "Asia/Jakarta", ["PH"] = "Asia/Manila",
            ["IN"] = "Asia/Kolkata", ["AE"] = "Asia/Dubai", ["IL"] = "Asia/Jerusalem", ["TR"] = "Europe/Istanbul",
            ["RU"] = "Europe/Moscow", ["UA"] = "Europe/Kyiv", ["GB"] = "Europe/London", ["IE"] = "Europe/Dublin",
            ["FR"] = "Europe/Paris", ["DE"] = "Europe/Berlin", ["IT"] = "Europe/Rome", ["ES"] = "Europe/Madrid",
            ["NL"] = "Europe/Amsterdam", ["CH"] = "Europe/Zurich", ["SE"] = "Europe/Stockholm", ["PL"] = "Europe/Warsaw",
            ["US"] = "America/Los_Angeles", ["CA"] = "America/Toronto", ["MX"] = "America/Mexico_City",
            ["BR"] = "America/Sao_Paulo", ["AR"] = "America/Argentina/Buenos_Aires",
            ["AU"] = "Australia/Sydney", ["NZ"] = "Pacific/Auckland", ["ZA"] = "Africa/Johannesburg"
        };

        public static readonly Dictionary<string, string> IanaToWindowsTimezone = new(StringComparer.OrdinalIgnoreCase)
        {
            ["America/Los_Angeles"] = "Pacific Standard Time",
            ["America/Vancouver"] = "Pacific Standard Time",
            ["America/Denver"] = "Mountain Standard Time",
            ["America/Phoenix"] = "US Mountain Standard Time",
            ["America/Chicago"] = "Central Standard Time",
            ["America/New_York"] = "Eastern Standard Time",
            ["America/Toronto"] = "Eastern Standard Time",
            ["Europe/London"] = "GMT Standard Time",
            ["Europe/Dublin"] = "GMT Standard Time",
            ["Europe/Berlin"] = "W. Europe Standard Time",
            ["Europe/Amsterdam"] = "W. Europe Standard Time",
            ["Europe/Zurich"] = "W. Europe Standard Time",
            ["Europe/Stockholm"] = "W. Europe Standard Time",
            ["Europe/Rome"] = "W. Europe Standard Time",
            ["Europe/Paris"] = "Romance Standard Time",
            ["Europe/Madrid"] = "Romance Standard Time",
            ["Asia/Tokyo"] = "Tokyo Standard Time",
            ["Asia/Seoul"] = "Korea Standard Time",
            ["Asia/Singapore"] = "Singapore Standard Time",
            ["Asia/Kuala_Lumpur"] = "Singapore Standard Time",
            ["Asia/Taipei"] = "Taipei Standard Time",
            ["Asia/Hong_Kong"] = "China Standard Time",
            ["Asia/Shanghai"] = "China Standard Time",
            ["Australia/Sydney"] = "AUS Eastern Standard Time",
            ["Pacific/Auckland"] = "New Zealand Standard Time"
        };

        public static readonly Dictionary<string, string[]> CountryLanguages = new(StringComparer.OrdinalIgnoreCase)
        {
            ["CN"] = new[] { "zh" }, ["TW"] = new[] { "zh" }, ["HK"] = new[] { "zh", "en" }, ["MO"] = new[] { "zh", "en" },
            ["JP"] = new[] { "ja" }, ["KR"] = new[] { "ko" }, ["SG"] = new[] { "en", "zh", "ms", "ta" },
            ["MY"] = new[] { "ms", "en", "zh", "ta" }, ["TH"] = new[] { "th" }, ["VN"] = new[] { "vi" },
            ["ID"] = new[] { "id", "en" }, ["PH"] = new[] { "en", "tl" }, ["IN"] = new[] { "en", "hi" },
            ["US"] = new[] { "en" }, ["GB"] = new[] { "en" }, ["IE"] = new[] { "en", "ga" },
            ["AU"] = new[] { "en" }, ["NZ"] = new[] { "en" }, ["CA"] = new[] { "en", "fr" },
            ["DE"] = new[] { "de" }, ["AT"] = new[] { "de" }, ["CH"] = new[] { "de", "fr", "it" },
            ["FR"] = new[] { "fr" }, ["IT"] = new[] { "it" }, ["ES"] = new[] { "es" },
            ["PT"] = new[] { "pt" }, ["NL"] = new[] { "nl" }, ["SE"] = new[] { "sv" },
            ["PL"] = new[] { "pl" }, ["BR"] = new[] { "pt" }, ["AR"] = new[] { "es" }, ["MX"] = new[] { "es" }
        };

        public static string? RestrictedName(string? countryCode, AppLanguage? lang = null)
        {
            if (string.IsNullOrWhiteSpace(countryCode)) return null;
            var map = (lang ?? L10n.Current) == AppLanguage.En ? RestrictedRegionsEn : RestrictedRegionsZh;
            return map.TryGetValue(countryCode.Trim(), out var name) ? name : null;
        }

        public static string FlagBadge(string? countryCode)
        {
            if (string.IsNullOrWhiteSpace(countryCode)) return "🌐";
            var cc = countryCode.Trim().ToUpperInvariant();
            if (cc.Length != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z') return "🌐";
            return $"[{cc}]";
        }

        public static string CountryDisplayName(string? code, AppLanguage? lang = null)
        {
            if (string.IsNullOrWhiteSpace(code)) return "";
            var cc = code.Trim().ToUpperInvariant();
            var r = RestrictedName(cc, lang);
            if (r != null) return r;
            try
            {
                var ri = new RegionInfo(cc);
                return (lang ?? L10n.Current) == AppLanguage.En ? ri.EnglishName : ri.DisplayName;
            }
            catch
            {
                return cc;
            }
        }

        public static TimeZoneInfo? ResolveTimeZone(string id)
        {
            if (string.IsNullOrWhiteSpace(id)) return null;
            var clean = id.Trim();
            if (TimeZoneInfo.TryFindSystemTimeZoneById(clean, out var tz)) return tz;
            if (IanaToWindowsTimezone.TryGetValue(clean, out var winId) &&
                TimeZoneInfo.TryFindSystemTimeZoneById(winId, out var wtz))
            {
                return wtz;
            }
            if (TimeZoneInfo.TryConvertIanaIdToWindowsId(clean, out var converted) &&
                TimeZoneInfo.TryFindSystemTimeZoneById(converted, out var ctz))
            {
                return ctz;
            }
            return null;
        }

        public static string? ResolveWindowsTimeZoneId(string ianaOrWinId)
        {
            if (string.IsNullOrWhiteSpace(ianaOrWinId)) return null;
            var clean = ianaOrWinId.Trim();
            if (IanaToWindowsTimezone.TryGetValue(clean, out var mapped)) return mapped;
            if (TimeZoneInfo.TryConvertIanaIdToWindowsId(clean, out var converted)) return converted;
            if (TimeZoneInfo.TryFindSystemTimeZoneById(clean, out var direct)) return direct.Id;
            return null;
        }
    }

    public sealed class TrustResult
    {
        public int? Score { get; init; }
        public string BadgeText { get; init; } = "";
        public string Caption { get; init; } = "";
        public TrustTier Tier { get; init; } = TrustTier.Neutral;
        public bool IsRestricted { get; init; }
        public string? RestrictedRegionName { get; init; }
        public bool IsEstimated { get; init; }
    }

    public static class TrustEvaluation
    {
        public static TrustResult Evaluate(
            string? ip,
            string? countryCode,
            int? rawScore,
            bool? isResidential,
            bool? isVpn,
            bool? isProxy,
            bool? isTor,
            bool? isAbuser,
            AppLanguage? lang = null)
        {
            var l = lang ?? L10n.Current;
            if (string.IsNullOrWhiteSpace(ip))
            {
                return new TrustResult
                {
                    Score = null,
                    BadgeText = L10n.Tr("No Data", "无数据", l),
                    Caption = L10n.Tr("No Claude AI exit IP acquired yet", "未获取到 Claude AI 出口 IP，无法评分", l),
                    Tier = TrustTier.Neutral
                };
            }

            var restricted = RegionHelper.RestrictedName(countryCode, l);
            if (restricted != null)
            {
                return new TrustResult
                {
                    Score = 0,
                    BadgeText = L10n.Tr("Blocked", "不可访问", l),
                    Caption = L10n.Tr($"Exit is in a restricted region ({restricted}) — high ban risk", $"处于不可访问区域（{restricted}），Claude 会严格风控", l),
                    Tier = TrustTier.Danger,
                    IsRestricted = true,
                    RestrictedRegionName = restricted
                };
            }

            int? finalScore = rawScore;
            bool estimated = false;
            if (!finalScore.HasValue)
            {
                bool hasSignals = isResidential.HasValue || isVpn.HasValue || isProxy.HasValue || isTor.HasValue || isAbuser.HasValue;
                if (hasSignals)
                {
                    estimated = true;
                    int s = isResidential == true ? 88 : (isResidential == false ? 58 : 70);
                    if (isTor == true) s -= 45;
                    if (isAbuser == true) s -= 25;
                    if (isProxy == true) s -= 15;
                    if (isVpn == true) s -= 12;
                    finalScore = Math.Clamp(s, 0, 100);
                }
            }

            if (!finalScore.HasValue)
            {
                return new TrustResult
                {
                    Score = null,
                    BadgeText = L10n.Tr("No Data", "无数据", l),
                    Caption = L10n.Tr("No reputation score available for this IP", "该 IP 暂无评分数据", l),
                    Tier = TrustTier.Neutral
                };
            }

            int score = Math.Clamp(finalScore.Value, 0, 100);
            string suffix = estimated ? L10n.Tr(" (Multi-source est.)", "（多源估算）", l) : "";
            if (score >= 95)
                return new TrustResult { Score = score, BadgeText = L10n.Tr("Purest", "极度纯净", l), Caption = L10n.Tr("Excellent IP reputation", "该 IP 信誉极好", l) + suffix, Tier = TrustTier.Safe, IsEstimated = estimated };
            if (score >= 80)
                return new TrustResult { Score = score, BadgeText = L10n.Tr("Clean", "纯净", l), Caption = L10n.Tr("Strong IP reputation", "该 IP 信誉优异", l) + suffix, Tier = TrustTier.Safe, IsEstimated = estimated };
            if (score >= 50)
                return new TrustResult { Score = score, BadgeText = L10n.Tr("Good", "良好", l), Caption = L10n.Tr("Minor risk signals detected", "该 IP 存在轻微风险", l) + suffix, Tier = TrustTier.Info, IsEstimated = estimated };
            if (score >= 25)
                return new TrustResult { Score = score, BadgeText = L10n.Tr("Neutral", "中性", l), Caption = L10n.Tr("Moderate IP risk detected", "该 IP 存在一定风险", l) + suffix, Tier = TrustTier.Warn, IsEstimated = estimated };
            return new TrustResult { Score = score, BadgeText = L10n.Tr("Suspicious", "可疑", l), Caption = L10n.Tr("High risk IP — consider switching nodes", "该 IP 风险极高", l) + suffix, Tier = TrustTier.Danger, IsEstimated = estimated };
        }
    }

    public sealed class ConsistencyVerdict
    {
        public CheckLevel Level { get; init; } = CheckLevel.Neutral;
        public string Summary { get; init; } = "";
        public string Detail { get; init; } = "";
        public bool CannotAutoAlign { get; init; }
    }

    public static class TimezoneCheck
    {
        public static string FormatUtcOffset(TimeSpan offset)
        {
            var sign = offset.TotalMinutes >= 0 ? "+" : "-";
            var abs = offset.Duration();
            return abs.Minutes == 0 ? $"UTC{sign}{(int)abs.TotalHours}" : $"UTC{sign}{(int)abs.TotalHours}:{abs.Minutes:D2}";
        }

        public static ConsistencyVerdict Evaluate(string localTzId, string? claudeTzId, string? claudeCountryCode, AppLanguage? lang = null)
        {
            var l = lang ?? L10n.Current;
            TimeZoneInfo.ClearCachedData();
            var now = DateTimeOffset.UtcNow;
            var localTz = RegionHelper.ResolveTimeZone(localTzId) ?? TimeZoneInfo.Local;
            var localOffset = localTz.GetUtcOffset(now);
            var localLabel = $"{localTz.Id} ({FormatUtcOffset(localOffset)})";

            string exact = (claudeTzId ?? "").Trim();
            string cc = (claudeCountryCode ?? "").Trim().ToUpperInvariant();
            bool isMultiTzCountry = RegionHelper.MultiTimezoneCountries.Contains(cc);
            bool isExact = !string.IsNullOrEmpty(exact) && RegionHelper.ResolveTimeZone(exact) != null;
            string resolvedRemote = isExact
                ? exact
                : (isMultiTzCountry ? "" : (RegionHelper.RepresentativeTimezones.TryGetValue(cc, out var rep) ? rep : ""));

            bool isMainlandTz = localTz.Id.Equals("China Standard Time", StringComparison.OrdinalIgnoreCase)
                || localTzId.Equals("Asia/Shanghai", StringComparison.OrdinalIgnoreCase)
                || localTzId.Equals("Asia/Urumqi", StringComparison.OrdinalIgnoreCase)
                || localTzId.Equals("Asia/Chongqing", StringComparison.OrdinalIgnoreCase);

            var remoteTz = RegionHelper.ResolveTimeZone(resolvedRemote);
            if (isMainlandTz)
            {
                if (remoteTz != null)
                {
                    var remOff = remoteTz.GetUtcOffset(now);
                    var remoteTag = isExact ? resolvedRemote : resolvedRemote + L10n.Tr(" (est.)", "（按地区估算）", l);
                    return new ConsistencyVerdict
                    {
                        Level = CheckLevel.Warn,
                        Summary = L10n.Tr("Mainland China TZ Not Recommended", "不推荐使用中国大陆时区", l),
                        Detail = L10n.Tr(
                            $"Local {localLabel} vs Exit {remoteTag} ({FormatUtcOffset(remOff)})",
                            $"本机 {localLabel} vs 出口 {remoteTag} ({FormatUtcOffset(remOff)})", l)
                    };
                }
                return new ConsistencyVerdict
                {
                    Level = CheckLevel.Warn,
                    Summary = L10n.Tr("Mainland China TZ Not Recommended", "不推荐使用中国大陆时区", l),
                    Detail = L10n.Tr($"Local {localLabel}", $"本机 {localLabel}", l),
                    CannotAutoAlign = !isExact && isMultiTzCountry
                };
            }

            if (!isExact && isMultiTzCountry)
            {
                return new ConsistencyVerdict
                {
                    Level = CheckLevel.Neutral,
                    Summary = L10n.Tr("Exact Exit TZ Unavailable", "未获取精确出口时区", l),
                    Detail = L10n.Tr(
                        $"Local {localLabel} · {cc} spans multiple timezones, cannot auto-align",
                        $"本机 {localLabel} · {cc} 为跨时区国家，无法自动对齐", l),
                    CannotAutoAlign = true
                };
            }

            if (remoteTz == null)
            {
                return new ConsistencyVerdict
                {
                    Level = CheckLevel.Neutral,
                    Summary = localLabel,
                    Detail = L10n.Tr("Waiting for exit timezone", "等待出口时区数据", l)
                };
            }

            var remoteOffset = remoteTz.GetUtcOffset(now);
            var diffMins = Math.Abs((remoteOffset - localOffset).TotalMinutes);
            if (diffMins <= 60)
            {
                return new ConsistencyVerdict
                {
                    Level = CheckLevel.Ok,
                    Summary = L10n.Tr("Matched", "时区一致", l),
                    Detail = localLabel
                };
            }

            int diffHours = (int)Math.Round((remoteOffset - localOffset).TotalHours);
            string diffText = l == AppLanguage.En
                ? (diffHours == 0 ? "offset differs" : (diffHours > 0 ? $"exit +{diffHours}h" : $"exit {diffHours}h"))
                : (diffHours == 0 ? "偏移略有差异" : (diffHours > 0 ? $"出口快 {diffHours} 小时" : $"出口慢 {-diffHours} 小时"));
            var tag = isExact ? resolvedRemote : resolvedRemote + L10n.Tr(" (est.)", "（按地区估算）", l);
            return new ConsistencyVerdict
            {
                Level = CheckLevel.Warn,
                Summary = L10n.Tr("Mismatch", "时区不一致", l),
                Detail = L10n.Tr(
                    $"Local {localLabel} · Exit {tag} ({FormatUtcOffset(remoteOffset)}, {diffText})",
                    $"本机 {localLabel} · 出口 {tag} ({FormatUtcOffset(remoteOffset)}，{diffText})", l)
            };
        }
    }

    public static class LanguageCheck
    {
        public static string PrimaryCode(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            var first = raw.Split(',')[0].Trim().Split(';')[0].Trim();
            return first.Replace('_', '-').Split('-')[0].ToLowerInvariant();
        }

        public static ConsistencyVerdict EvaluateBrowser(string? browserName, string? acceptLanguages, string? claudeCountryCode, AppLanguage? lang = null)
        {
            var l = lang ?? L10n.Current;
            var browser = string.IsNullOrWhiteSpace(browserName) ? L10n.Tr("Default Browser", "默认浏览器", l) : browserName.Trim();
            var langs = (acceptLanguages ?? "").Trim();
            if (string.IsNullOrEmpty(langs))
            {
                return new ConsistencyVerdict
                {
                    Level = CheckLevel.Neutral,
                    Summary = L10n.Tr("Follows OS", "未读到独立配置", l),
                    Detail = L10n.Tr($"{browser} follows OS language", $"{browser} 跟随系统语言", l)
                };
            }
            var shownList = string.Join(", ", langs.Split(',').Select(x => x.Trim()).Take(3));
            var primary = PrimaryCode(langs);
            var cc = (claudeCountryCode ?? "").Trim().ToUpperInvariant();
            if (!RegionHelper.CountryLanguages.TryGetValue(cc, out var accepted) || accepted.Length == 0 || string.IsNullOrEmpty(primary))
            {
                return new ConsistencyVerdict
                {
                    Level = CheckLevel.Neutral,
                    Summary = $"{browser}: {shownList}",
                    Detail = L10n.Tr("Waiting for exit country", "等待出口国家数据", l)
                };
            }
            if (accepted.Contains(primary, StringComparer.OrdinalIgnoreCase))
            {
                return new ConsistencyVerdict
                {
                    Level = CheckLevel.Ok,
                    Summary = L10n.Tr($"Matched ({primary.ToUpperInvariant()})", $"语言一致 ({primary.ToUpperInvariant()})", l),
                    Detail = $"{browser}: {shownList}"
                };
            }
            return new ConsistencyVerdict
            {
                Level = CheckLevel.Warn,
                Summary = L10n.Tr("Browser Mismatch", "浏览器语言不一致", l),
                Detail = L10n.Tr($"{browser} top: {shownList} · Expected {string.Join(" / ", accepted)}", $"{browser} 首位 {shownList} · 出口常用 {string.Join(" / ", accepted)}", l)
            };
        }

        public static ConsistencyVerdict EvaluateMachine(string preferredLanguage, string locale, bool browserMatched, string? claudeCountryCode, AppLanguage? lang = null)
        {
            var l = lang ?? L10n.Current;
            var sysLang = string.IsNullOrWhiteSpace(preferredLanguage) ? (string.IsNullOrWhiteSpace(locale) ? L10n.Tr("Unknown", "未知", l) : locale) : preferredLanguage.Trim();
            var sysPrimary = PrimaryCode(sysLang);
            var locPrimary = PrimaryCode(locale);
            var cc = (claudeCountryCode ?? "").Trim().ToUpperInvariant();
            if (!RegionHelper.CountryLanguages.TryGetValue(cc, out var accepted) || accepted.Length == 0)
            {
                return new ConsistencyVerdict { Level = CheckLevel.Neutral, Summary = sysLang, Detail = string.IsNullOrEmpty(locale) ? "" : $"Locale: {locale}" };
            }
            if (accepted.Contains(sysPrimary, StringComparer.OrdinalIgnoreCase))
            {
                return new ConsistencyVerdict { Level = CheckLevel.Ok, Summary = L10n.Tr("Matched", "系统语言一致", l), Detail = $"{sysLang} · Locale {locale}" };
            }
            if (browserMatched || accepted.Contains(locPrimary, StringComparer.OrdinalIgnoreCase))
            {
                return new ConsistencyVerdict
                {
                    Level = CheckLevel.Info,
                    Summary = L10n.Tr($"OS {sysLang}", $"系统 {sysLang}", l),
                    Detail = L10n.Tr($"Web OAuth uses browser language · Locale {locale}", $"网页 OAuth 走浏览器语言 · Locale {locale}", l)
                };
            }
            return new ConsistencyVerdict
            {
                Level = CheckLevel.Warn,
                Summary = L10n.Tr("OS Language Mismatch", "机器语言不一致", l),
                Detail = L10n.Tr($"OS {sysLang} ({locale}) · Expected {string.Join(" / ", accepted)}", $"系统 {sysLang} ({locale}) · 出口常用 {string.Join(" / ", accepted)}", l)
            };
        }
    }

    public sealed class EnvOverrideFinding
    {
        public string Key { get; init; } = "";
        public string Source { get; init; } = "";
        public string DisplayValue { get; init; } = "";
        public CheckLevel Level { get; init; } = CheckLevel.Info;
        public string Note { get; init; } = "";
    }

    public static class CLIEnvAudit
    {
        private static readonly (string Key, bool Secret, bool UrlLike, CheckLevel Level, string NoteEn, string NoteZh)[] Watched =
        {
            ("ANTHROPIC_BASE_URL", false, true, CheckLevel.Warn, "Custom API endpoint; may bypass official domains", "自定义 API 端点，流量可能绕过官方域名"),
            ("ANTHROPIC_API_KEY", true, false, CheckLevel.Warn, "API Key auth active; overrides OAuth isolation", "使用 API Key 认证，优先于 OAuth 账号隔离"),
            ("ANTHROPIC_AUTH_TOKEN", true, false, CheckLevel.Warn, "Custom Auth Token active", "使用自定义 Auth Token 认证"),
            ("CLAUDE_CODE_OAUTH_TOKEN", true, false, CheckLevel.Warn, "OAuth Token injected via env var", "环境变量注入 OAuth Token"),
            ("HTTPS_PROXY", false, true, CheckLevel.Info, "Explicit HTTPS proxy override", "显式指定 HTTPS 代理"),
            ("HTTP_PROXY", false, true, CheckLevel.Info, "Explicit HTTP proxy override", "显式指定 HTTP 代理"),
            ("ALL_PROXY", false, true, CheckLevel.Info, "Explicit all-protocol proxy override", "显式指定全协议代理"),
            ("NO_PROXY", false, false, CheckLevel.Info, "Explicit direct-bypass host list", "显式指定直连绕过列表"),
            ("CLAUDE_CONFIG_DIR", false, false, CheckLevel.Info, "CLI config directory redirected", "重定向了 CLI 配置目录"),
            ("CLAUDE_CODE_USE_BEDROCK", false, false, CheckLevel.Info, "AWS Bedrock backend enabled", "启用 AWS Bedrock 后端"),
            ("CLAUDE_CODE_USE_VERTEX", false, false, CheckLevel.Info, "GCP Vertex backend enabled", "启用 GCP Vertex 后端")
        };

        public static string SanitizeUrl(string raw)
        {
            var trimmed = raw.Trim();
            if (Uri.TryCreate(trimmed, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
            {
                var auth = !string.IsNullOrEmpty(uri.UserInfo) ? "***@" : "";
                var port = uri.IsDefaultPort ? "" : $":{uri.Port}";
                return $"{uri.Scheme}://{auth}{uri.Host}{port}";
            }
            var at = trimmed.LastIndexOf('@');
            if (at >= 0) return "***@" + trimmed.Substring(at + 1);
            return trimmed.Length > 48 ? trimmed.Substring(0, 48) : trimmed;
        }

        public static List<EnvOverrideFinding> Evaluate(Dictionary<string, string> settingsEnv, AppLanguage? lang = null)
        {
            var l = lang ?? L10n.Current;
            var list = new List<EnvOverrideFinding>();
            foreach (var w in Watched)
            {
                var note = l == AppLanguage.En ? w.NoteEn : w.NoteZh;
                if (settingsEnv.TryGetValue(w.Key, out var sv) && !string.IsNullOrWhiteSpace(sv))
                {
                    var shown = w.Secret ? L10n.Tr($"Set (redacted, len {sv.Length})", $"已设置（已隐藏，长度 {sv.Length}）", l) : (w.UrlLike ? SanitizeUrl(sv) : (sv.Length > 60 ? sv.Substring(0, 60) : sv));
                    list.Add(new EnvOverrideFinding { Key = w.Key, Source = "settings.json", DisplayValue = shown, Level = w.Level, Note = note });
                }
                else
                {
                    var pv = Environment.GetEnvironmentVariable(w.Key);
                    if (!string.IsNullOrWhiteSpace(pv))
                    {
                        var shown = w.Secret ? L10n.Tr($"Set (redacted, len {pv.Length})", $"已设置（已隐藏，长度 {pv.Length}）", l) : (w.UrlLike ? SanitizeUrl(pv) : (pv.Length > 60 ? pv.Substring(0, 60) : pv));
                        list.Add(new EnvOverrideFinding { Key = w.Key, Source = L10n.Tr("Process Env", "进程环境", l), DisplayValue = shown, Level = w.Level, Note = note });
                    }
                }
            }
            return list;
        }
    }

    public sealed class IPHistoryEntry
    {
        [JsonPropertyName("ip")]
        public string Ip { get; set; } = "";

        [JsonPropertyName("countryCode")]
        public string CountryCode { get; set; } = "";

        [JsonPropertyName("location")]
        public string Location { get; set; } = "";

        [JsonPropertyName("timestamp")]
        public DateTimeOffset Timestamp { get; set; }
    }

    public static class IPHistoryStore
    {
        public const int MaxEntries = 10;

        public static string DefaultFilePath =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude-cli-monitor", "ip-history.json");

        public static List<IPHistoryEntry> Load()
        {
            try
            {
                var p = DefaultFilePath;
                if (!File.Exists(p)) return new List<IPHistoryEntry>();
                var json = File.ReadAllText(p, Encoding.UTF8);
                return JsonSerializer.Deserialize<List<IPHistoryEntry>>(json) ?? new List<IPHistoryEntry>();
            }
            catch
            {
                return new List<IPHistoryEntry>();
            }
        }

        public static void Save(List<IPHistoryEntry> entries)
        {
            try
            {
                var p = DefaultFilePath;
                var dir = Path.GetDirectoryName(p)!;
                Directory.CreateDirectory(dir);
                var tmp = p + ".tmp";
                var json = JsonSerializer.Serialize(entries, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(tmp, json, Encoding.UTF8);
                File.Move(tmp, p, overwrite: true);
            }
            catch { }
        }

        public static void Clear()
        {
            try
            {
                if (File.Exists(DefaultFilePath)) File.Delete(DefaultFilePath);
            }
            catch { }
        }

        public static List<IPHistoryEntry> Record(string ip, string countryCode, string location, List<IPHistoryEntry> existing)
        {
            var clean = ip.Trim();
            if (string.IsNullOrEmpty(clean)) return existing;
            var now = DateTimeOffset.UtcNow;
            if (existing.Count > 0)
            {
                var latest = existing[0];
                var hours = (now - latest.Timestamp).TotalHours;
                if (latest.Ip == clean && hours >= 0 && hours < 24.0) return existing;
            }
            var updated = new List<IPHistoryEntry>(existing.Count + 1)
            {
                new IPHistoryEntry
                {
                    Ip = clean,
                    CountryCode = countryCode.Trim().ToUpperInvariant(),
                    Location = location.Trim(),
                    Timestamp = now
                }
            };
            updated.AddRange(existing);
            if (updated.Count > MaxEntries) updated = updated.Take(MaxEntries).ToList();
            return updated;
        }
    }

    public static class STUNCodec
    {
        public static byte[] BuildBindingRequest(byte[] transactionId)
        {
            if (transactionId.Length != 12) throw new ArgumentException("STUN transaction ID must be 12 bytes");
            var req = new byte[20];
            req[0] = 0x00; req[1] = 0x01;
            req[2] = 0x00; req[3] = 0x00;
            req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42;
            Buffer.BlockCopy(transactionId, 0, req, 8, 12);
            return req;
        }

        public static string? ParseBindingResponse(byte[] bytes, int length, byte[] transactionId)
        {
            if (length < 20) return null;
            if (bytes[0] != 0x01 || bytes[1] != 0x01) return null;
            for (int i = 0; i < 12; i++)
            {
                if (bytes[8 + i] != transactionId[i]) return null;
            }

            byte[] cookie = { 0x21, 0x12, 0xA4, 0x42 };
            int pos = 20;
            while (pos + 4 <= length)
            {
                int attrType = (bytes[pos] << 8) | bytes[pos + 1];
                int attrLen = (bytes[pos + 2] << 8) | bytes[pos + 3];
                int valStart = pos + 4;
                int valEnd = valStart + attrLen;
                if (valEnd > length) break;

                if (attrType == 0x0020 && attrLen >= 8 && bytes[valStart + 1] == 0x01)
                {
                    return $"{bytes[valStart + 4] ^ cookie[0]}.{bytes[valStart + 5] ^ cookie[1]}.{bytes[valStart + 6] ^ cookie[2]}.{bytes[valStart + 7] ^ cookie[3]}";
                }
                if (attrType == 0x0001 && attrLen >= 8 && bytes[valStart + 1] == 0x01)
                {
                    return $"{bytes[valStart + 4]}.{bytes[valStart + 5]}.{bytes[valStart + 6]}.{bytes[valStart + 7]}";
                }

                int pad = (4 - (attrLen % 4)) % 4;
                pos = valEnd + pad;
            }
            return null;
        }
    }

    public sealed class EndpointIPCardState
    {
        public bool Loading { get; set; } = true;
        public string? Ip { get; set; }
        public string CountryCode { get; set; } = "";
        public string GeoSummary { get; set; } = "";
        public string SourceNote { get; set; } = "";
    }

    public sealed class IPRiskReport
    {
        public string Ip { get; set; } = "";
        public string Country { get; set; } = "";
        public string CountryCode { get; set; } = "";
        public string Region { get; set; } = "";
        public string City { get; set; } = "";
        public string Timezone { get; set; } = "";
        public string Asn { get; set; } = "";
        public string Organization { get; set; } = "";
        public string Isp { get; set; } = "";
        public bool? IsResidential { get; set; }
        public string CompanyType { get; set; } = "";
        public bool? IsVpn { get; set; }
        public bool? IsProxy { get; set; }
        public bool? IsTor { get; set; }
        public bool? IsCrawler { get; set; }
        public bool? IsAbuser { get; set; }
        public int? RawTrustScore { get; set; }
    }

    public sealed class AvailabilityItem
    {
        public string Name { get; set; } = "";
        public string Subtitle { get; set; } = "";
        public bool Reachable { get; set; }
        public int? LatencyMs { get; set; }
        public bool RestrictedBlocked { get; set; }
    }

    public sealed class DNSLeakReport
    {
        public bool Loading { get; set; } = true;
        public bool TunnelFakeIPActive { get; set; }
        public string ClaudeFakeIPDetail { get; set; } = "";
        public string? ResolverIP { get; set; }
        public string ResolverCountryCode { get; set; } = "";
        public string ResolverISP { get; set; } = "";
        public bool IsLeaked { get; set; }
        public string StatusText { get; set; } = "检测中…";
        public CheckLevel Level { get; set; } = CheckLevel.Loading;

        public string LocalizedStatusText(AppLanguage lang)
        {
            if (Loading) return L10n.Tr("Checking…", "检测中…", lang);
            if (IsLeaked) return L10n.Tr("Possible Leak (CN DNS)", "可能泄露（中国 DNS）", lang);
            if (!TunnelFakeIPActive && ResolverIP == null) return L10n.Tr("Fake-IP Tunnel Inactive", "DNS 未走 Fake-IP 隧道", lang);
            if (ResolverIP == null) return L10n.Tr("Encrypted DNS / Unexposed", "加密 DNS / 未暴露出口", lang);
            return L10n.Tr("No Leak Detected", "未检测到泄露", lang);
        }
    }

    public sealed class UDPLeakReport
    {
        public bool Loading { get; set; } = true;
        public List<string> ExposedIPs { get; set; } = new();
        public bool IsLeaked { get; set; }
        public string StatusText { get; set; } = "检测中…";
        public string Detail { get; set; } = "";
        public CheckLevel Level { get; set; } = CheckLevel.Loading;

        public string LocalizedStatusText(AppLanguage lang)
        {
            if (Loading) return L10n.Tr("Checking…", "检测中…", lang);
            if (ExposedIPs.Count == 0) return L10n.Tr("UDP Blocked / Zero Exposure", "UDP 不出网 / 零暴露", lang);
            if (IsLeaked) return L10n.Tr("Non-Proxy UDP IP Exposed", "发现非代理 UDP 出口", lang);
            if (Level == CheckLevel.Ok) return L10n.Tr("No Leak Detected", "未检测到泄露", lang);
            return L10n.Tr("UDP Exit Acquired", "已获取 UDP 出口", lang);
        }

        public string LocalizedDetail(AppLanguage lang)
        {
            if (ExposedIPs.Count == 0) return L10n.Tr("No public STUN UDP response", "STUN 无公网 UDP 响应", lang);
            if (IsLeaked) return L10n.Tr("Mismatches Claude exit IP", "与 Claude 出口不一致", lang);
            if (Level == CheckLevel.Ok) return L10n.Tr("UDP exit matches Claude exit IP", "UDP 出口与 Claude 出口一致", lang);
            return L10n.Tr("Waiting for Claude exit comparison", "等待 Claude 出口比对", lang);
        }
    }

    public sealed class ClashStandardPillar
    {
        public string Id { get; init; } = "";
        public string Title { get; init; } = "";
        public string Subtitle { get; init; } = "";
        public bool Enabled { get; init; }
    }

    public sealed class ClashStandardStatus
    {
        public bool TunEnabled { get; set; }
        public bool FailClosedGroup { get; set; }
        public bool DomainsPinned { get; set; }
        public bool StunPortsPinned { get; set; }
        public bool SplitDnsAndSniffer { get; set; }
        public bool ChinaSplitTunnel { get; set; }
        public bool NoActiveProfile { get; set; }
        public int SubscriptionCount { get; set; }
        public List<string> MissingStunPorts { get; set; } = new();

        public List<ClashStandardPillar> GetPillars(AppLanguage? lang = null)
        {
            var l = lang ?? L10n.Current;
            return new List<ClashStandardPillar>
            {
                new ClashStandardPillar
                {
                    Id = "tun",
                    Title = L10n.Tr("TUN & DNS Hijack", "TUN 网卡与 DNS 接管", l),
                    Subtitle = L10n.Tr("Keeps TUN mode & DNS tunnel active in Mihomo", "保持 TUN 模式与 DNS 隧道实时在线", l),
                    Enabled = TunEnabled
                },
                new ClashStandardPillar
                {
                    Id = "failclosed",
                    Title = L10n.Tr("Fail-Closed Groups", "Fail-Closed 禁直连组", l),
                    Subtitle = L10n.Tr("DIRECT-free Claude group; strips DIRECT escape entries", "无 DIRECT 的 Claude 组，剥离代理组直连逃逸项", l),
                    Enabled = FailClosedGroup
                },
                new ClashStandardPillar
                {
                    Id = "domains",
                    Title = L10n.Tr("15 Pinned Claude Domains", "Claude 与生态 15 域名置顶", l),
                    Subtitle = L10n.Tr("claude.ai / anthropic.com / Turnstile / Stripe pinned in kernel", "运行态内核已置顶 claude.ai / anthropic.com / Turnstile / Stripe", l),
                    Enabled = DomainsPinned
                },
                new ClashStandardPillar
                {
                    Id = "stun",
                    Title = L10n.Tr("STUN Ports (3478/5349/19302)", "STUN 端口（3478/5349/19302）", l),
                    Subtitle = MissingStunPorts.Count > 0
                        ? L10n.Tr($"Missing ports: {string.Join("/", MissingStunPorts)}", $"缺失端口：{string.Join("/", MissingStunPorts)}", l)
                        : L10n.Tr("DST-PORT 3478/5349/19302 pinned ahead of CN direct rules", "DST-PORT 3478/5349/19302 排在国内直连规则之前", l),
                    Enabled = StunPortsPinned
                },
                new ClashStandardPillar
                {
                    Id = "dns",
                    Title = L10n.Tr("Split-DNS & Sniffer", "双栈 Split-DNS 与嗅探", l),
                    Subtitle = L10n.Tr("Fake-IP (198.18.0.1/16) + domestic/tunneled DoH + TLS/QUIC sniffer", "Fake-IP (198.18.0.1/16) + 国内外分流 DoH + TLS/QUIC 嗅探", l),
                    Enabled = SplitDnsAndSniffer
                },
                new ClashStandardPillar
                {
                    Id = "split",
                    Title = L10n.Tr("Domestic Direct Split", "国内直连分流", l),
                    Subtitle = L10n.Tr("Routes CN sites directly while keeping global & Claude tunneled", "国内站点直连，海外与 Claude 生态走代理隧道", l),
                    Enabled = ChinaSplitTunnel
                }
            };
        }

        public int EnabledCount => new[] { TunEnabled, FailClosedGroup, DomainsPinned, StunPortsPinned, SplitDnsAndSniffer, ChinaSplitTunnel }.Count(x => x);
        public bool IsFullyApplied => EnabledCount == 6;
    }

    public sealed class HostCLIAuditSnapshot
    {
        public string ProxyName { get; set; } = "Clash Verge";
        public bool ProxyAlive { get; set; }
        public bool TunUp { get; set; }
        public bool RulesPinned { get; set; }
        public bool DomainsPinnedInKernel { get; set; }
        public bool StunPinnedInKernel { get; set; }
        public bool WrittenOnlyNotLoaded { get; set; }
        public bool LiveControllerConnected { get; set; }
        public string ClashAuditSource { get; set; } = "none"; // "live-api" | "runtime-yaml" | "tun-fallback" | "none"
        public string ControllerEndpointSummary { get; set; } = "";
        public bool IsShellConfig { get; set; }
        public string RulesDetail { get; set; } = "";
        public ClashStandardStatus ClashStandard { get; set; } = new();
        public string ActiveProxyDigest { get; set; } = "";
        public bool Ipv6Off { get; set; }
        public string Locale { get; set; } = "";
        public string PreferredLanguage { get; set; } = "";
        public string DefaultBrowserName { get; set; } = "";
        public string BrowserAcceptLanguages { get; set; } = "";
        public string LocalTimezone { get; set; } = TimeZoneInfo.Local.Id;
        public string VmStatus { get; set; } = "物理机";
        public string VmDetail { get; set; } = "";
        public bool IsVirtualMachine { get; set; }
        public List<string> CjkFonts { get; set; } = new();

        public bool CliFound { get; set; }
        public string CliPath { get; set; } = "";
        public string CliVersion { get; set; } = "";
        public string CliInstallSource { get; set; } = "未安装";
        public List<string> CliConflicts { get; set; } = new();
        public bool CliLoggedIn { get; set; }
        public string CliAccountDisplay { get; set; } = "";
        public int CliRunningCount { get; set; }
        public string UserID { get; set; } = "";
        public string MachineID { get; set; } = "";
        public Dictionary<string, string> SettingsEnv { get; set; } = new();

        public string LocalizedRulesDetail(AppLanguage lang)
        {
            if (IsShellConfig && !LiveControllerConnected)
            {
                return L10n.Tr(
                    "Empty shell config (no active subscription loaded)",
                    "空壳配置（未激活订阅或配置为空）",
                    lang);
            }
            if (WrittenOnlyNotLoaded)
            {
                return L10n.Tr(
                    "Written to profile files, NOT loaded in live kernel (click Quick Fix to reload)",
                    "规则已写进增强文件，正在运行的内核尚未加载（点一键修复热重载）",
                    lang);
            }
            if (!LiveControllerConnected && ClashAuditSource == "runtime-yaml")
            {
                if (RulesPinned && RulesDetail.Contains("全局"))
                {
                    return L10n.Tr(
                        "Static YAML: Global Mode (Mihomo controller unreachable)",
                        "仅静态配置：全局模式（未连上 Mihomo 内核控制接口）",
                        lang);
                }
                if (DomainsPinnedInKernel && StunPinnedInKernel)
                {
                    return L10n.Tr(
                        "Static YAML only (Mihomo controller unreachable)",
                        "仅静态配置含置顶规则（未连上 Mihomo 内核控制接口）",
                        lang);
                }
                if (DomainsPinnedInKernel && !StunPinnedInKernel)
                {
                    return L10n.Tr(
                        "Static YAML: Domains Pinned, Missing STUN (controller unreachable)",
                        "仅静态配置：域名已置顶，缺 STUN（未连上内核控制接口）",
                        lang);
                }
                return L10n.Tr(
                    "Static YAML: Pinned Rules Missing (controller unreachable)",
                    "仅静态配置且缺少置顶规则（未连上内核控制接口）",
                    lang);
            }
            if (RulesPinned && RulesDetail.Contains("全局"))
            {
                return L10n.Tr("Global Proxy Mode (All Tunneled)", "全局代理模式（全部流量走隧道）", lang);
            }
            if (DomainsPinnedInKernel && StunPinnedInKernel)
            {
                return L10n.Tr("Claude Domains & STUN Ports Active in Kernel", "内核已生效：Claude 域名与 STUN 端口均已置顶", lang);
            }
            if (DomainsPinnedInKernel && !StunPinnedInKernel)
            {
                return L10n.Tr("Domains Pinned, Missing STUN Ports in Kernel", "域名已置顶，运行内核缺少 STUN 端口置顶", lang);
            }
            if (!DomainsPinnedInKernel && StunPinnedInKernel)
            {
                return L10n.Tr("STUN Pinned, Missing Claude Domains in Kernel", "STUN 端口已置顶，运行内核缺少 Claude 域名置顶", lang);
            }
            if (RulesPinned)
            {
                return L10n.Tr($"{ProxyName} TUN Active", $"{ProxyName} TUN 隧道在线", lang);
            }
            return L10n.Tr("Pinned Rules Not Active in Kernel", "运行内核未加载置顶规则", lang);
        }

        public string LocalizedInstallSource(AppLanguage lang)
        {
            if (lang == AppLanguage.Zh) return CliInstallSource;
            if (CliInstallSource.Contains("npm")) return "npm Global Package";
            if (CliInstallSource.Contains("native")) return "native (Official Binary)";
            return CliFound ? CliInstallSource : "Not Installed";
        }

        public string LocalizedVmStatus(AppLanguage lang)
        {
            var suffix = string.IsNullOrEmpty(VmDetail) ? "" : $" ({VmDetail})";
            if (IsVirtualMachine) return L10n.Tr($"Virtual Machine{suffix}", $"虚拟机环境{suffix}", lang);
            return L10n.Tr($"Physical PC{suffix}", $"物理机{suffix}", lang);
        }
    }

    public sealed class NetblockState
    {
        public bool Busy { get; set; }
        public bool Applied { get; set; }
        public bool BlockedInFile { get; set; }
        public bool TunOn { get; set; }
        public bool CoreConnected { get; set; }
        public string Note { get; set; } = "";
    }

    public sealed class RepairPlanItem
    {
        public int Id { get; init; }
        public string Title { get; init; } = "";
        public string ActionDetail { get; init; } = "";
        public string TargetScope { get; init; } = "";
        public bool RequiresAdmin { get; init; }
        public bool NeedsFix { get; init; }
        public bool CannotAutoAlign { get; init; }
        public string CurrentStatusText { get; init; } = "";
    }

    public static class RepairPlanBuilder
    {
        public static List<RepairPlanItem> Build(
            HostCLIAuditSnapshot audit,
            string targetTimezone,
            bool timezoneMismatch,
            AppLanguage? lang = null,
            bool timezoneCannotAutoAlign = false)
        {
            var l = lang ?? L10n.Current;
            bool noSub = audit.ClashStandard.NoActiveProfile;
            bool tunNeedsFix = !audit.ProxyAlive || !audit.TunUp;
            bool domainNeedsFix = !noSub && !audit.RulesPinned && !audit.DomainsPinnedInKernel;
            bool stunNeedsFix = !noSub && !audit.RulesPinned && !audit.StunPinnedInKernel;
            string tzClean = (targetTimezone ?? "").Trim();
            bool tzNeedsFix = timezoneMismatch && !timezoneCannotAutoAlign && !string.IsNullOrEmpty(tzClean);
            bool ipv6NeedsFix = !audit.Ipv6Off;

            return new List<RepairPlanItem>
            {
                new RepairPlanItem
                {
                    Id = 1,
                    Title = L10n.Tr("Proxy Core & TUN Adapter", "代理内核与 TUN 网卡", l),
                    ActionDetail = L10n.Tr(
                        "Ensures Clash Verge / Mihomo is running with enable_tun_mode: true and 198.18.* active.",
                        "检查 Clash Verge / Mihomo 在线状态，恢复 enable_tun_mode 并等待 198.18.* 接管。", l),
                    TargetScope = "Clash Verge / verge.yaml",
                    RequiresAdmin = false,
                    NeedsFix = tunNeedsFix,
                    CurrentStatusText = tunNeedsFix
                        ? L10n.Tr("Needs Fix", "待修复", l)
                        : L10n.Tr("Online", "已在线", l)
                },
                new RepairPlanItem
                {
                    Id = 2,
                    Title = L10n.Tr("Pin 15 Claude Domains", "置顶 15 个 Claude 域名", l),
                    ActionDetail = L10n.Tr(
                        "Writes pinned rules to Merge.yaml / clash-verge.yaml and hot-reloads Mihomo.",
                        "写入 Merge.yaml 与运行态配置并热重载 Mihomo 内核生效。", l),
                    TargetScope = "Merge.yaml + clash-verge.yaml + Mihomo Pipe/HTTP",
                    RequiresAdmin = false,
                    NeedsFix = domainNeedsFix,
                    CannotAutoAlign = noSub,
                    CurrentStatusText = noSub
                        ? L10n.Tr("No Subscription", "未选中订阅", l)
                        : (domainNeedsFix
                            ? (audit.WrittenOnlyNotLoaded
                                ? L10n.Tr("Reload Needed", "待重载内核", l)
                                : L10n.Tr("Pending", "待置顶", l))
                            : (audit.LiveControllerConnected
                                ? L10n.Tr("Active", "已生效", l)
                                : L10n.Tr("Static Only", "仅静态配置", l)))
                },
                new RepairPlanItem
                {
                    Id = 3,
                    Title = L10n.Tr("Pin STUN Ports (3478/5349/19302)", "置顶 STUN 端口（3478/5349/19302）", l),
                    ActionDetail = L10n.Tr(
                        "Places DST-PORT 3478/5349/19302 ahead of CN direct rules and verifies via /rules.",
                        "将 DST-PORT 3478/5349/19302 排在国内直连之前并核验 /rules。", l),
                    TargetScope = "UDP 3478 / 5349 / 19302",
                    RequiresAdmin = false,
                    NeedsFix = stunNeedsFix,
                    CannotAutoAlign = noSub,
                    CurrentStatusText = noSub
                        ? L10n.Tr("No Subscription", "未选中订阅", l)
                        : (stunNeedsFix
                            ? (audit.WrittenOnlyNotLoaded
                                ? L10n.Tr("Reload Needed", "待重载内核", l)
                                : L10n.Tr("Pending", "待补齐", l))
                            : (audit.LiveControllerConnected
                                ? L10n.Tr("Active", "已生效", l)
                                : L10n.Tr("Static Only", "仅静态配置", l)))
                },
                new RepairPlanItem
                {
                    Id = 4,
                    Title = L10n.Tr("Align System Timezone", "对齐系统时区", l),
                    ActionDetail = timezoneCannotAutoAlign
                        ? L10n.Tr(
                            "Exit country spans multiple timezones and exact IANA TZ is unavailable — skipped to prevent wrong alignment.",
                            "出口国家跨多个时区且未获取到精确 IANA 时区，为防止误改已跳过自动对齐。", l)
                        : (string.IsNullOrEmpty(tzClean)
                            ? L10n.Tr("Aligns Windows timezone to Claude exit region.", "将 Windows 系统时区对齐至 Claude 出口时区。", l)
                            : L10n.Tr($"Aligns {audit.LocalTimezone} → {tzClean}.", $"将本机 {audit.LocalTimezone} 对齐至 {tzClean}。", l)),
                    TargetScope = "Set-TimeZone (UAC)",
                    RequiresAdmin = true,
                    NeedsFix = tzNeedsFix,
                    CannotAutoAlign = timezoneCannotAutoAlign,
                    CurrentStatusText = timezoneCannotAutoAlign
                        ? L10n.Tr("Cannot Auto-Align", "无法自动对齐", l)
                        : (tzNeedsFix
                            ? L10n.Tr($"Sync → {tzClean}", $"对齐 → {tzClean}", l)
                            : L10n.Tr("Matched", "已一致", l))
                },
                new RepairPlanItem
                {
                    Id = 5,
                    Title = L10n.Tr("Disable Physical NIC IPv6", "关闭物理网卡 IPv6", l),
                    ActionDetail = L10n.Tr(
                        "Unbinds ms_tcpip6 on active physical adapters only (preserves TUN/WSL) and flushes DNS.",
                        "仅解除活动物理网卡的 ms_tcpip6 绑定（保留 TUN/WSL）并刷新 DNS 缓存。", l),
                    TargetScope = "Physical NIC ms_tcpip6 (UAC)",
                    RequiresAdmin = true,
                    NeedsFix = ipv6NeedsFix,
                    CurrentStatusText = ipv6NeedsFix
                        ? L10n.Tr("Pending", "待关闭", l)
                        : L10n.Tr("Disabled", "已关闭", l)
                }
            };
        }
    }

    public sealed class SystemAlertEvent
    {
        public string Key { get; init; } = "";
        public bool Critical { get; init; }
        public string Title { get; init; } = "";
        public string Body { get; init; } = "";
        public string TrayStatusText { get; init; } = "";
    }

    public static class AlertDecisionEngine
    {
        public static (List<SystemAlertEvent> ToNotify, HashSet<string> NextKeys, string? TrayAlertText) Evaluate(
            HashSet<string> previousKeys,
            string? previousClaudeIP,
            string? claudeIP,
            string countryCode,
            string geoSummary,
            bool isRestricted,
            string? restrictedName,
            bool udpLeaked,
            bool dnsLeaked,
            bool timezoneMismatch,
            bool hostLoaded,
            HostCLIAuditSnapshot host,
            bool netblockActive,
            AppLanguage? lang = null)
        {
            var l = lang ?? L10n.Current;
            if (netblockActive)
            {
                return (new List<SystemAlertEvent>(), new HashSet<string>(), null);
            }

            string cliNote = (hostLoaded && host.CliRunningCount > 0)
                ? L10n.Tr($" ({host.CliRunningCount} active terminal claude process(es)!)", $"（当前有 {host.CliRunningCount} 个终端 claude 进程正在运行！）", l)
                : "";

            var issues = new List<SystemAlertEvent>();
            if (hostLoaded)
            {
                if (!host.ProxyAlive)
                {
                    issues.Add(new SystemAlertEvent
                    {
                        Key = "critical:proxy_down",
                        Critical = true,
                        Title = L10n.Tr("Proxy Client Stopped", "代理客户端已停止运行", l),
                        Body = L10n.Tr($"{host.ProxyName} core is offline — direct IP exposure risk{cliNote}", $"{host.ProxyName} 内核未在线，Claude Code 存在直连中断或暴露风险{cliNote}", l),
                        TrayStatusText = L10n.Tr("Proxy Down", "代理停止", l)
                    });
                }
                else if (!host.TunUp)
                {
                    issues.Add(new SystemAlertEvent
                    {
                        Key = "critical:tun_down",
                        Critical = true,
                        Title = L10n.Tr("TUN Adapter Dropped", "TUN 虚拟网卡已掉线", l),
                        Body = L10n.Tr($"No 198.18.* tunnel interface found — traffic may bypass proxy{cliNote}", $"未检测到 198.18.* 隧道接管，终端流量可能绕过代理直连{cliNote}", l),
                        TrayStatusText = L10n.Tr("TUN Down", "TUN掉线", l)
                    });
                }
            }

            var cc = (countryCode ?? "").Trim().ToUpperInvariant();
            if (isRestricted)
            {
                var rName = restrictedName ?? RegionHelper.RestrictedName(cc, l) ?? (string.IsNullOrEmpty(cc) ? L10n.Tr("Restricted", "受限区域", l) : cc);
                var masked = IPMasker.Mask(claudeIP, true);
                issues.Add(new SystemAlertEvent
                {
                    Key = $"critical:restricted:{cc}",
                    Critical = true,
                    Title = L10n.Tr($"Claude Exit in Restricted Region ({rName})", $"Claude 出口落入受限高危区域（{rName}）", l),
                    Body = L10n.Tr($"Current exit {masked} is in {rName} — switch nodes immediately{cliNote}", $"当前出口 {masked} 位于 {rName}，极易触发封号风控，请立即切换节点{cliNote}", l),
                    TrayStatusText = L10n.Tr($"Restricted({(string.IsNullOrEmpty(cc) ? rName : cc)})", $"受限区({(string.IsNullOrEmpty(cc) ? rName : cc)})", l)
                });
            }

            if (udpLeaked)
            {
                issues.Add(new SystemAlertEvent
                {
                    Key = "critical:udp_leak",
                    Critical = true,
                    Title = L10n.Tr("WebRTC / UDP Leak Detected", "检测到 WebRTC / UDP 出口泄漏", l),
                    Body = L10n.Tr($"STUN returned a public IP different from your Claude proxy exit{cliNote}", $"STUN 探测返回了与 Claude 代理出口不一致的公网 IP{cliNote}", l),
                    TrayStatusText = L10n.Tr("UDP Leak", "UDP泄露", l)
                });
            }

            if (!string.IsNullOrEmpty(previousClaudeIP) && !string.IsNullOrEmpty(claudeIP) && previousClaudeIP != claudeIP)
            {
                var maskedCur = IPMasker.Mask(claudeIP, true);
                var locDesc = !string.IsNullOrEmpty(geoSummary) ? geoSummary : (string.IsNullOrEmpty(cc) ? L10n.Tr("Unknown", "未知地区", l) : cc);
                issues.Add(new SystemAlertEvent
                {
                    Key = $"warning:ip_changed:{claudeIP}",
                    Critical = false,
                    Title = L10n.Tr("Claude AI Exit IP Changed", "Claude AI 出口 IP 已变更", l),
                    Body = L10n.Tr($"New exit: {locDesc} ({maskedCur}){cliNote}", $"当前新出口：{locDesc} ({maskedCur}){cliNote}", l),
                    TrayStatusText = L10n.Tr("IP Changed", "IP变更", l)
                });
            }

            if (dnsLeaked)
            {
                issues.Add(new SystemAlertEvent
                {
                    Key = "warning:dns_leak",
                    Critical = false,
                    Title = L10n.Tr("Potential Domestic DNS Leak", "DNS 解析疑似泄漏至国内服务器", l),
                    Body = L10n.Tr("Claude exit is overseas while a domestic DNS resolver answered.", "Claude 出口在海外但检测到国内 DNS 解析器响应，建议检查 Split-DNS 配置。", l),
                    TrayStatusText = L10n.Tr("DNS Risk", "DNS风险", l)
                });
            }

            if (hostLoaded && timezoneMismatch)
            {
                issues.Add(new SystemAlertEvent
                {
                    Key = "warning:tz_mismatch",
                    Critical = false,
                    Title = L10n.Tr("Timezone Mismatch", "时区不符", l),
                    Body = L10n.Tr($"Local {host.LocalTimezone} differs from exit.", $"本机 {host.LocalTimezone} 与出口不符。", l),
                    TrayStatusText = L10n.Tr("TZ Mismatch", "时区不符", l)
                });
            }

            if (hostLoaded && !host.Ipv6Off)
            {
                issues.Add(new SystemAlertEvent
                {
                    Key = "warning:ipv6_on",
                    Critical = false,
                    Title = L10n.Tr("Physical NIC IPv6 Enabled", "物理网卡 IPv6 未关闭", l),
                    Body = L10n.Tr("Disable physical NIC IPv6 to prevent tunnel bypass.", "建议关闭物理网卡 IPv6 防止绕过隧道。", l),
                    TrayStatusText = L10n.Tr("IPv6 On", "IPv6开启", l)
                });
            }

            if (hostLoaded && host.ProxyAlive && host.TunUp && !host.RulesPinned)
            {
                if (host.ClashStandard.NoActiveProfile)
                {
                    bool noSub = host.ClashStandard.SubscriptionCount == 0;
                    issues.Add(new SystemAlertEvent
                    {
                        Key = "warning:no_clash_profile",
                        Critical = false,
                        Title = noSub
                            ? L10n.Tr("No Subscription in Clash Verge", "Clash Verge 未导入订阅", l)
                            : L10n.Tr("No Subscription Selected", "Clash Verge 未选中订阅", l),
                        Body = L10n.Tr("Import and select a subscription in Clash Verge first.", "请先在 Clash Verge 导入并选中订阅。", l),
                        TrayStatusText = L10n.Tr("No Subscription", "无订阅", l)
                    });
                }
                else
                {
                    issues.Add(new SystemAlertEvent
                    {
                        Key = "warning:rules_unpinned",
                        Critical = false,
                        Title = L10n.Tr("Pinned Rules Missing", "置顶或 STUN 规则缺失", l),
                        Body = host.LocalizedRulesDetail(l),
                        TrayStatusText = L10n.Tr("Rules Missing", "规则缺失", l)
                    });
                }
            }

            var toNotify = issues.Where(e => !previousKeys.Contains(e.Key)).ToList();
            var nextKeys = new HashSet<string>(issues.Select(e => e.Key));
            if (!string.IsNullOrEmpty(claudeIP) && previousKeys.Contains($"warning:ip_changed:{claudeIP}"))
            {
                nextKeys.Add($"warning:ip_changed:{claudeIP}");
            }

            var persistent = issues.Where(e => !e.Key.StartsWith("warning:ip_changed:", StringComparison.Ordinal)).ToList();
            var top = persistent.FirstOrDefault(e => e.Critical) ?? persistent.FirstOrDefault();
            return (toNotify, nextKeys, top?.TrayStatusText);
        }
    }
}
