using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using ClaudeCodeMonitor.Models;
using Microsoft.Win32;

namespace ClaudeCodeMonitor.Services
{
    public sealed class WindowsAuditService
    {
        private const string StandardMarker = "claude-cli-monitor:standard-v1";
        private const string NetblockRule = "PROCESS-NAME,claude.exe,REJECT";
        private static readonly string[] NetblockNodeRules =
        {
            "AND,((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,anthropic.com)),REJECT",
            "AND,((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,claude.ai)),REJECT",
            "AND,((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,claude.com)),REJECT"
        };
        private static readonly string[] AllNetblockRules =
        {
            NetblockRule,
            "AND,((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,anthropic.com)),REJECT",
            "AND,((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,claude.ai)),REJECT",
            "AND,((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,claude.com)),REJECT"
        };
        private const string NetblockMarker = "claude-cli-monitor:netblock";
        private const string WrapBegin = "// >>> claude-cli-monitor:netblock >>>";
        private const string WrapEnd = "// <<< claude-cli-monitor:netblock <<<";

        private static readonly string[] CoreClaudeDomains =
        {
            "claude.ai", "claude.com", "anthropic.com",
            "claudeusercontent.com", "claudemcpcontent.com", "claudemcpclient.com"
        };

        private static readonly string[] EcosystemDomains =
        {
            "challenges.cloudflare.com", "datadoghq.com", "segment.io",
            "stripe.com", "stripe.network", "stripecdn.com",
            "intercom.io", "intercomcdn.com", "intercomassets.com",
            "edns.ip-api.com"
        };

        private static readonly string[] StunPorts = { "3478", "5349", "19302" };
        private static readonly string[] StunDomains = { "stun.miwifi.com", "stun.chat.bilibili.com" };

        private static readonly string[] PublicDomesticInfra =
        {
            "aliyuncs.com", "alibabadns.com", "aliyuncsslb.com",
            "tencentcos.cn", "tencent-cloud.cn", "cdn-go.cn", "tencentcloudapi.com",
            "myqcloud.com", "cloudbase.net", "vivo.com.cn", "huawei.com",
            "oppomobile.com", "mi.com", "beian.gov.cn", "mps.gov.cn"
        };

        private static readonly string[] VirtualAdapterKeywords =
        {
            "meta", "mihomo", "clash", "wintun", "sing-tun", "utun",
            "wireguard", "tailscale", "zerotier", "tap-windows", "openvpn", "nordlynx", "radmin",
            "vethernet", "hyper-v", "wsl", "vmware", "virtualbox", "vbox", "npcap",
            "loopback", "bluetooth", "wi-fi direct", "wan miniport", "km-test", "teredo", "isatap"
        };

        private readonly record struct MihomoEndpoint(bool IsNamedPipe, string Target, string Secret);

        private sealed class LiveKernelAudit
        {
            public bool Connected { get; init; }
            public string Mode { get; init; } = "rule";
            public bool TunEnabled { get; init; }
            public bool ClaudeCorePinned { get; init; }
            public bool EcosystemPinned { get; init; }
            public bool StunPortsPinned { get; init; }
            public bool HasFailClosedClaudeGroup { get; init; }
            public bool ChinaSplitActive { get; init; }
            public string MatchTarget { get; init; } = "";
            public List<string> MissingStunPorts { get; init; } = new();
        }

        private readonly HttpClient _tcpHttp = new(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromMilliseconds(1500)
        })
        {
            Timeout = TimeSpan.FromSeconds(6)
        };

        public static string ClashVergeDir =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "io.github.clash-verge-rev.clash-verge-rev");

        /// <summary>
        /// Reads the current Windows system timezone directly from the Registry after clearing .NET's cached TimeZoneInfo.
        /// Fixes stale startup-cached timezone when Set-TimeZone changes the OS timezone while the monitor is running.
        /// </summary>
        public static string ReadUncachedWindowsTimezoneId()
        {
            TimeZoneInfo.ClearCachedData();
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\TimeZoneInformation");
                var raw = (key?.GetValue("TimeZoneKeyName") as string)?.Trim().TrimEnd('\0');
                if (!string.IsNullOrEmpty(raw))
                {
                    if (TimeZoneInfo.TryFindSystemTimeZoneById(raw, out var tz))
                        return tz.Id;
                    return raw;
                }
            }
            catch { }
            return TimeZoneInfo.Local.Id;
        }

        public async Task<HostCLIAuditSnapshot> AuditAsync()
        {
            return await Task.Run(async () =>
            {
                var snap = new HostCLIAuditSnapshot
                {
                    LocalTimezone = ReadUncachedWindowsTimezoneId(),
                    Locale = CultureInfo.CurrentCulture.Name,
                    PreferredLanguage = CultureInfo.InstalledUICulture.Name
                };

                // 1. Proxy process & TUN / Physical IPv6 detection
                var procs = SafeProcessNames();
                if (procs.Contains("verge-mihomo") || procs.Contains("clash-verge"))
                {
                    snap.ProxyName = "Clash Verge";
                    snap.ProxyAlive = true;
                }
                else if (procs.Contains("flclashcore") || procs.Contains("flclash"))
                {
                    snap.ProxyName = "FlClash";
                    snap.ProxyAlive = true;
                }
                else if (procs.Contains("v2rayn"))
                {
                    snap.ProxyName = "v2rayN";
                    snap.ProxyAlive = true;
                }
                else if (procs.Contains("sing-box") || procs.Contains("mihomo"))
                {
                    snap.ProxyName = procs.Contains("sing-box") ? "sing-box" : "Mihomo";
                    snap.ProxyAlive = true;
                }

                snap.Ipv6Off = InspectAdaptersAndIpv6(out bool tunUp);
                snap.TunUp = tunUp;

                // 2. Live Clash / Mihomo kernel & 6-pillar inspection
                var clashDir = ClashVergeDir;
                var rtPath = Path.Combine(clashDir, "clash-verge.yaml");
                var vergePath = Path.Combine(clashDir, "verge.yaml");
                var mergePath = Path.Combine(clashDir, "profiles", "Merge.yaml");
                var scriptPath = Path.Combine(clashDir, "profiles", "Script.js");

                var rtText = SafeReadText(rtPath);
                var vergeText = SafeReadText(vergePath);
                var mergeText = SafeReadText(mergePath);
                var scriptText = SafeReadText(scriptPath);
                var (hasActiveProfile, subscriptionCount) = InspectProfilesState(clashDir);
                bool shellConfig = File.Exists(rtPath) && IsShellRuntimeConfig(rtText);
                bool noActiveProfile = hasActiveProfile == false || (shellConfig && hasActiveProfile != true);
                snap.IsShellConfig = shellConfig;
                bool diskEnhancementsHaveRules =
                    (mergeText.Contains("DOMAIN-SUFFIX,claude.ai,") && mergeText.Contains("DST-PORT,3478,")) ||
                    scriptText.Contains(StandardMarker);

                MihomoEndpoint? ctrl = null;
                if (Directory.Exists(clashDir))
                {
                    ctrl = await ResolveLiveControllerAsync(clashDir).ConfigureAwait(false);
                }

                bool liveAudited = false;
                if (ctrl != null)
                {
                    var live = await InspectLiveKernelAsync(ctrl.Value).ConfigureAwait(false);
                    if (live.Connected)
                    {
                        liveAudited = true;
                        snap.LiveControllerConnected = true;
                        snap.ClashAuditSource = "live-api";
                        snap.ControllerEndpointSummary = ctrl.Value.IsNamedPipe
                            ? $@"\\.\pipe\{ctrl.Value.Target}"
                            : ctrl.Value.Target;

                        if (live.Mode == "global")
                        {
                            snap.DomainsPinnedInKernel = true;
                            snap.StunPinnedInKernel = true;
                            snap.RulesPinned = true;
                            snap.RulesDetail = "全局代理模式（全部流量走隧道）";
                        }
                        else
                        {
                            snap.DomainsPinnedInKernel = live.ClaudeCorePinned;
                            snap.StunPinnedInKernel = live.StunPortsPinned;
                            snap.RulesPinned = snap.DomainsPinnedInKernel && snap.StunPinnedInKernel;
                            snap.WrittenOnlyNotLoaded = !snap.RulesPinned && diskEnhancementsHaveRules;
                            snap.RulesDetail = snap.LocalizedRulesDetail(L10n.Current);
                        }

                        snap.ClashStandard = new ClashStandardStatus
                        {
                            TunEnabled = snap.TunUp && (live.TunEnabled || vergeText.Contains("enable_tun_mode: true")),
                            FailClosedGroup = live.HasFailClosedClaudeGroup || HasFailClosedClaudeGroupInYaml(rtText),
                            DomainsPinned = live.Mode == "global" || (live.ClaudeCorePinned && live.EcosystemPinned),
                            StunPortsPinned = live.Mode == "global" || live.StunPortsPinned,
                            SplitDnsAndSniffer = rtText.Contains("enhanced-mode: fake-ip") && rtText.Contains("sniffer:"),
                            ChinaSplitTunnel = live.ChinaSplitActive || rtText.Contains("RULE-SET,cncidr,DIRECT") || rtText.Contains("RULE-SET,direct,DIRECT"),
                            NoActiveProfile = noActiveProfile && !snap.RulesPinned,
                            SubscriptionCount = subscriptionCount,
                            MissingStunPorts = live.Mode == "global" ? new List<string>() : live.MissingStunPorts
                        };
                        snap.ActiveProxyDigest = await ComputeProxyDigestAsync(clashDir, ctrl).ConfigureAwait(false);
                    }
                }

                if (!liveAudited && File.Exists(rtPath))
                {
                    snap.LiveControllerConnected = false;
                    snap.ClashAuditSource = "runtime-yaml";
                    snap.IsShellConfig = IsShellRuntimeConfig(rtText);

                    if (snap.IsShellConfig)
                    {
                        snap.DomainsPinnedInKernel = false;
                        snap.StunPinnedInKernel = false;
                        snap.RulesPinned = false;
                        snap.WrittenOnlyNotLoaded = diskEnhancementsHaveRules;
                        snap.RulesDetail = snap.LocalizedRulesDetail(L10n.Current);
                        snap.ClashStandard = new ClashStandardStatus
                        {
                            TunEnabled = vergeText.Contains("enable_tun_mode: true") && (!snap.ProxyAlive || snap.TunUp),
                            NoActiveProfile = noActiveProfile,
                            SubscriptionCount = subscriptionCount,
                            MissingStunPorts = StunPorts.ToList()
                        };
                    }
                    else
                    {
                        var (rtCore, rtEco, rtStun, rtMode, rtMissingStun) = AnalyzeYamlRulesOrder(rtText);
                        if (rtMode == "global")
                        {
                            snap.DomainsPinnedInKernel = true;
                            snap.StunPinnedInKernel = true;
                            snap.RulesPinned = true;
                            snap.RulesDetail = "全局代理模式（全部流量走隧道）";
                        }
                        else
                        {
                            snap.DomainsPinnedInKernel = rtCore;
                            snap.StunPinnedInKernel = rtStun;
                            snap.RulesPinned = rtCore && rtStun;
                            snap.WrittenOnlyNotLoaded = !snap.RulesPinned && diskEnhancementsHaveRules;
                            snap.RulesDetail = snap.LocalizedRulesDetail(L10n.Current);
                        }

                        snap.ClashStandard = new ClashStandardStatus
                        {
                            TunEnabled = vergeText.Contains("enable_tun_mode: true") && (!snap.ProxyAlive || snap.TunUp),
                            FailClosedGroup = HasFailClosedClaudeGroupInYaml(rtText),
                            DomainsPinned = rtMode == "global" || (rtCore && rtEco),
                            StunPortsPinned = rtMode == "global" || rtStun,
                            SplitDnsAndSniffer = rtText.Contains("enhanced-mode: fake-ip") && rtText.Contains("sniffer:"),
                            ChinaSplitTunnel = rtText.Contains("RULE-SET,cncidr,DIRECT") || rtText.Contains("RULE-SET,direct,DIRECT") || rtText.Contains("DOMAIN-SUFFIX,alibabadns.com,DIRECT"),
                            NoActiveProfile = noActiveProfile && !snap.RulesPinned,
                            SubscriptionCount = subscriptionCount,
                            MissingStunPorts = rtMode == "global" ? new List<string>() : rtMissingStun
                        };
                    }
                    snap.ActiveProxyDigest = await ComputeProxyDigestAsync(clashDir, null).ConfigureAwait(false);
                }
                else if (!liveAudited && tunUp)
                {
                    snap.LiveControllerConnected = false;
                    snap.ClashAuditSource = "tun-fallback";
                    snap.DomainsPinnedInKernel = true;
                    snap.StunPinnedInKernel = true;
                    snap.RulesPinned = true;
                    snap.RulesDetail = snap.LocalizedRulesDetail(L10n.Current);
                }

                // 3. Default Browser Accept-Languages
                (snap.DefaultBrowserName, snap.BrowserAcceptLanguages) = DetectBrowserLanguages(snap.PreferredLanguage);

                // 4. VM & CJK Fonts
                (snap.IsVirtualMachine, snap.VmDetail, snap.VmStatus) = DetectVmStatus();
                snap.CjkFonts = DetectCjkFonts();

                // 5. Local Claude Code CLI Audit
                AuditLocalCli(snap);
                return snap;
            }).ConfigureAwait(false);
        }

        public async Task<NetblockState> GetNetblockStatusAsync()
        {
            var state = new NetblockState();
            var clashDir = ClashVergeDir;
            if (!Directory.Exists(clashDir))
            {
                state.Note = L10n.Tr("Clash Verge config directory not found", "未找到 Clash Verge 配置目录");
                return state;
            }
            var mergePath = Path.Combine(clashDir, "profiles", "Merge.yaml");
            state.BlockedInFile = FileHasNetblockRule(mergePath);

            var ctrl = await ResolveLiveControllerAsync(clashDir).ConfigureAwait(false);
            if (ctrl == null)
            {
                state.Applied = state.BlockedInFile;
                state.Note = L10n.Tr("Mihomo controller not connected", "未连上 Clash 内核控制接口");
                return state;
            }

            try
            {
                var cfgJson = await CallControllerAsync(ctrl.Value, HttpMethod.Get, "/configs", null).ConfigureAwait(false);
                var rulesJson = await CallControllerAsync(ctrl.Value, HttpMethod.Get, "/rules", null).ConfigureAwait(false);
                state.CoreConnected = cfgJson != null && rulesJson != null;
                if (cfgJson != null)
                {
                    using var doc = JsonDocument.Parse(cfgJson);
                    if (doc.RootElement.TryGetProperty("tun", out var tunEl) &&
                        tunEl.ValueKind == JsonValueKind.Object &&
                        tunEl.TryGetProperty("enable", out var enEl) &&
                        enEl.ValueKind == JsonValueKind.True)
                    {
                        state.TunOn = true;
                    }
                }
                if (rulesJson != null)
                {
                    state.Applied = LiveRulesContainNetblock(rulesJson);
                }
            }
            catch
            {
                state.CoreConnected = false;
                state.Applied = state.BlockedInFile;
            }
            return state;
        }

        public async Task<NetblockState> ToggleNetblockAsync(bool enable)
        {
            var state = new NetblockState();
            var clashDir = ClashVergeDir;
            if (!Directory.Exists(clashDir))
            {
                state.Note = L10n.Tr("Clash Verge config directory not found", "未找到 Clash Verge 配置目录");
                return state;
            }

            var mergePath = Path.Combine(clashDir, "profiles", "Merge.yaml");
            var rtPath = Path.Combine(clashDir, "clash-verge.yaml");
            var scriptPath = Path.Combine(clashDir, "profiles", "Script.js");

            if (!File.Exists(rtPath))
            {
                state.Note = L10n.Tr("Active Clash runtime config (clash-verge.yaml) not found", "找不到正在使用的 Clash 运行配置");
                return state;
            }

            var ctrl = await ResolveLiveControllerAsync(clashDir).ConfigureAwait(false);
            if (ctrl == null)
            {
                state.Note = L10n.Tr("Cannot reach Mihomo kernel controller; ensure Clash Verge is running", "未连上 Mihomo 内核控制接口，请确认 Clash Verge 正在运行");
                return state;
            }

            var savedMerge = File.Exists(mergePath) ? File.ReadAllText(mergePath, Encoding.UTF8) : null;
            var savedRt = File.ReadAllText(rtPath, Encoding.UTF8);
            var savedScript = File.Exists(scriptPath) ? File.ReadAllText(scriptPath, Encoding.UTF8) : null;

            if (IsShellRuntimeConfig(savedRt))
            {
                state.CoreConnected = true;
                state.Note = L10n.Tr(
                    "Active clash-verge.yaml is an empty shell (no subscription selected); refusing to overwrite live kernel.",
                    "当前 clash-verge.yaml 为空壳配置（未选中有效订阅），已拒绝热重载覆盖内核。");
                return state;
            }

            try
            {
                var mergeText = savedMerge ?? "prepend-rules:\n";
                var rtText = savedRt;
                var scriptText = savedScript;

                if (enable)
                {
                    mergeText = InsertNetblockRule(mergeText, "prepend-rules:", true);
                    rtText = EnsureProcessMode(InsertNetblockRule(rtText, "rules:", false));
                    if (scriptText != null)
                    {
                        var bak = Path.Combine(clashDir, "profiles", "Script.js.bak-cli-monitor");
                        if (!scriptText.Contains(WrapBegin) && !scriptText.Contains(StandardMarker) && !File.Exists(bak))
                        {
                            File.Copy(scriptPath, bak, false);
                        }
                        scriptText = PatchScriptNetblock(scriptText);
                    }
                }
                else
                {
                    mergeText = StripNetblockRules(mergeText);
                    rtText = StripNetblockRules(rtText);
                }

                WriteAtomic(mergePath, mergeText);
                WriteAtomic(rtPath, rtText);
                if (scriptText != null) WriteAtomic(scriptPath, scriptText);

                bool reloadOk = await ReloadKernelConfigAsync(ctrl.Value, rtPath, rtText).ConfigureAwait(false);
                if (!reloadOk)
                    throw new InvalidOperationException(L10n.Tr("Kernel rejected config reload", "内核拒绝重载配置"));

                var rulesJson = await CallControllerAsync(ctrl.Value, HttpMethod.Get, "/rules", null).ConfigureAwait(false) ?? "";
                bool applied = LiveRulesContainNetblock(rulesJson);
                if (enable && !applied)
                    throw new InvalidOperationException(L10n.Tr("Netblock rule did not activate in kernel; rolled back", "断网规则未在内核生效，已自动回滚"));
                if (!enable && applied)
                    throw new InvalidOperationException(L10n.Tr("Netblock rule could not be removed; rolled back", "断网规则未能移除，已自动回滚"));

                if (enable)
                {
                    await CloseActiveClaudeConnectionsAsync(ctrl.Value).ConfigureAwait(false);
                }

                state.CoreConnected = true;
                state.Applied = applied;
                state.BlockedInFile = FileHasNetblockRule(mergePath);
                state.Note = enable
                    ? L10n.Tr("Blocked terminal Claude CLI network (claude.exe + npm/node→Anthropic)", "已切断终端 Claude CLI 联网（claude.exe + npm/node→Claude 域名）")
                    : L10n.Tr("Restored terminal Claude CLI network access", "已恢复终端 Claude CLI 联网");
                return state;
            }
            catch (Exception ex)
            {
                if (savedMerge == null) { if (File.Exists(mergePath)) File.Delete(mergePath); } else WriteAtomic(mergePath, savedMerge);
                WriteAtomic(rtPath, savedRt);
                if (savedScript != null) WriteAtomic(scriptPath, savedScript);
                try
                {
                    await ReloadKernelConfigAsync(ctrl.Value, rtPath, savedRt).ConfigureAwait(false);
                }
                catch { }
                state.Note = ex.Message;
                return state;
            }
        }

        public async Task<(bool Ok, string Message)> ApplyClashStandardAsync()
        {
            var clashDir = ClashVergeDir;
            if (!Directory.Exists(clashDir))
            {
                return (false, L10n.Tr(
                    "Clash Verge config directory not found. Please install and launch Clash Verge once first.",
                    "未检测到 Clash Verge 配置目录，请先安装并打开一次 Clash Verge"));
            }

            try
            {
                var ctrl = await ResolveLiveControllerAsync(clashDir).ConfigureAwait(false);
                var primaryGroup = await DetectPrimaryGroupAsync(clashDir, ctrl).ConfigureAwait(false);
                var vergePath = Path.Combine(clashDir, "verge.yaml");
                var mergePath = Path.Combine(clashDir, "profiles", "Merge.yaml");
                var scriptPath = Path.Combine(clashDir, "profiles", "Script.js");
                var rtPath = Path.Combine(clashDir, "clash-verge.yaml");

                var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
                var backupDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".claude-cli-monitor", "backups", stamp);
                Directory.CreateDirectory(backupDir);
                foreach (var f in new[] { vergePath, mergePath, scriptPath, rtPath })
                {
                    if (File.Exists(f)) File.Copy(f, Path.Combine(backupDir, Path.GetFileName(f)), true);
                }

                UpdateVergeYaml(vergePath);
                UpgradeMergeYaml(mergePath, primaryGroup);
                var chinaRules = LoadEmbeddedChinaDomains();
                var stdJs = BuildStandardScriptJs(primaryGroup, chinaRules);
                WriteAtomic(scriptPath, stdJs);

                bool verifiedLive = false;
                if (File.Exists(rtPath) && !IsShellRuntimeConfig(SafeReadText(rtPath)))
                {
                    var newRt = PatchRuntimeConfigFullPinnedRules(rtPath, primaryGroup);
                    if (ctrl != null)
                    {
                        await ReloadKernelConfigAsync(ctrl.Value, rtPath, newRt).ConfigureAwait(false);
                        var live = await InspectLiveKernelAsync(ctrl.Value).ConfigureAwait(false);
                        verifiedLive = live.Connected && live.ClaudeCorePinned && live.EcosystemPinned && live.StunPortsPinned && live.HasFailClosedClaudeGroup;
                    }
                }

                // Restart Clash Verge if running so Tauri compiles Script.js + Merge.yaml into full 6-pillar clash-verge.yaml
                var procs = SafeProcessNames();
                if (!verifiedLive && (procs.Contains("clash-verge") || procs.Contains("verge-mihomo")))
                {
                    await RestartClashVergeAndEnsurePinnedAsync(clashDir, primaryGroup).ConfigureAwait(false);
                }

                return (true, L10n.Tr(
                    $"Applied 6-Pillar Clash Gold Standard & reloaded kernel (backup saved to {backupDir})",
                    $"已启用全套 Clash 黄金标准方案并重载运行内核（原配置已备份至 {backupDir}）"));
            }
            catch (Exception ex)
            {
                return (false, L10n.Tr($"Failed to apply standard profile: {ex.Message}", $"部署标准方案失败：{ex.Message}"));
            }
        }

        public async Task<List<string>> RunOneClickFixAsync(string? targetTimezone)
        {
            var logs = new List<string>
            {
                L10n.Tr("Starting Quick Fix for local Claude Code environment…", "开始一键修复本机 CLI 环境…")
            };
            var clashDir = ClashVergeDir;
            bool needClashRestart = false;

            if (Directory.Exists(clashDir))
            {
                var vergePath = Path.Combine(clashDir, "verge.yaml");
                if (File.Exists(vergePath))
                {
                    var vt = SafeReadText(vergePath);
                    if (Regex.IsMatch(vt, @"^enable_tun_mode:\s*false\b", RegexOptions.Multiline))
                    {
                        UpdateVergeYaml(vergePath);
                        needClashRestart = true;
                        logs.Add(L10n.Tr("Restored enable_tun_mode: true in verge.yaml", "已恢复 verge.yaml 中 enable_tun_mode: true"));
                    }
                }

                var procs = SafeProcessNames();
                InspectAdaptersAndIpv6(out bool tunUpNow);
                if (!procs.Contains("verge-mihomo") && !procs.Contains("clash-verge"))
                {
                    var exeCand = FindClashVergeExe();
                    if (exeCand != null)
                    {
                        try
                        {
                            Process.Start(new ProcessStartInfo { FileName = exeCand, UseShellExecute = true });
                            logs.Add(L10n.Tr("Launching Clash Verge…", "正在启动 Clash Verge 客户端…"));
                            await WaitForTunAndControllerAsync(clashDir, 12000).ConfigureAwait(false);
                        }
                        catch { }
                    }
                }
                else if (!tunUpNow)
                {
                    needClashRestart = true;
                }
            }

            // Check uncached system timezone & physical NIC IPv6 BEFORE running UAC PowerShell
            var currentWinTz = ReadUncachedWindowsTimezoneId();
            var adminCmds = new List<string>();
            bool willChangeTimezone = false;

            if (!string.IsNullOrWhiteSpace(targetTimezone))
            {
                var winTz = RegionHelper.ResolveWindowsTimeZoneId(targetTimezone);
                if (!string.IsNullOrEmpty(winTz))
                {
                    var curVerdict = TimezoneCheck.Evaluate(currentWinTz, targetTimezone, null);
                    if (curVerdict.Level == CheckLevel.Warn && !string.Equals(currentWinTz, winTz, StringComparison.OrdinalIgnoreCase))
                    {
                        var escaped = winTz.Replace("'", "''");
                        adminCmds.Add($"Set-TimeZone -Id '{escaped}'");
                        willChangeTimezone = true;
                    }
                }
            }

            var physicalIpv6Nics = GetPhysicalIpv6EnabledAdapterNames();
            if (physicalIpv6Nics.Count > 0)
            {
                foreach (var nicName in physicalIpv6Nics)
                {
                    var escapedNic = nicName.Replace("'", "''");
                    adminCmds.Add($"Disable-NetAdapterBinding -Name '{escapedNic}' -ComponentID ms_tcpip6 -Confirm:$false -ErrorAction SilentlyContinue");
                }
                logs.Add(L10n.Tr(
                    $"Targeting physical NIC(s) only for IPv6 unbind: {string.Join(", ", physicalIpv6Nics)}",
                    $"仅针对物理网卡关闭 IPv6（保留 TUN/WSL 等虚拟网卡）：{string.Join("、", physicalIpv6Nics)}"));
            }

            if (adminCmds.Count > 0)
            {
                adminCmds.Add("Clear-DnsClientCache -ErrorAction SilentlyContinue");
                adminCmds.Add("ipconfig /flushdns | Out-Null");
                var script = string.Join("; ", adminCmds);
                logs.Add(L10n.Tr(
                    "Requesting Administrator (UAC) permission to sync timezone / disable NIC IPv6…",
                    "正在请求管理员权限 (UAC) 同步系统时区 / 关闭物理网卡 IPv6…"));
                bool uacOk = await Task.Run(() =>
                {
                    try
                    {
                        var psi = new ProcessStartInfo
                        {
                            FileName = "powershell.exe",
                            Arguments = $"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"{script}\"",
                            Verb = "runas",
                            UseShellExecute = true,
                            WindowStyle = ProcessWindowStyle.Hidden
                        };
                        using var p = Process.Start(psi);
                        p?.WaitForExit(30000);
                        return p?.ExitCode == 0;
                    }
                    catch
                    {
                        return false;
                    }
                }).ConfigureAwait(false);

                TimeZoneInfo.ClearCachedData();
                if (uacOk)
                {
                    if (willChangeTimezone) needClashRestart = true; // Restart verge-mihomo so kernel clock picks up new OS timezone
                    logs.Add(L10n.Tr("Windows timezone / IPv6 / DNS cache updated ✓", "系统时区 / 网卡 IPv6 / DNS 缓存已修复 ✓"));
                }
                else
                {
                    logs.Add(L10n.Tr("UAC prompt cancelled or command did not complete ✗", "管理员授权被取消或执行未完成 ✗"));
                }
            }

            // Pin rules into Merge.yaml + Script.js + live clash-verge.yaml and verify in running verge-mihomo kernel
            if (Directory.Exists(clashDir))
            {
                bool rulesOk = await EnsureRulesPinnedInLiveKernelAsync(clashDir, forceRestartClash: needClashRestart).ConfigureAwait(false);
                if (rulesOk)
                {
                    logs.Add(L10n.Tr(
                        "Pinned Claude domains & STUN ports verified active in live Mihomo kernel ✓",
                        "Claude 域名与 STUN 端口置顶已在运行态内核生效 ✓"));
                }
                else
                {
                    logs.Add(L10n.Tr(
                        "Rules written to config, but live Mihomo kernel could not be verified — please restart Clash Verge ✗",
                        "置顶规则已写入，但未能核验运行态内核加载，请手动重启一次 Clash Verge ✗"));
                }
            }

            var finalLog = logs.LastOrDefault(l => l.Contains('✗'))
                ?? L10n.Tr("Quick Fix completed — all verified items updated ✓", "一键修复完成，已核验运行态内核与系统实况 ✓");
            logs.Add(finalLog);
            return logs;
        }

        // ---------------- Live Kernel & Controller Helpers ----------------

        private async Task<bool> EnsureRulesPinnedInLiveKernelAsync(string clashDir, bool forceRestartClash)
        {
            var ctrl = await ResolveLiveControllerAsync(clashDir).ConfigureAwait(false);
            var primaryGroup = await DetectPrimaryGroupAsync(clashDir, ctrl).ConfigureAwait(false);

            var mergePath = Path.Combine(clashDir, "profiles", "Merge.yaml");
            var scriptPath = Path.Combine(clashDir, "profiles", "Script.js");
            var rtPath = Path.Combine(clashDir, "clash-verge.yaml");

            UpgradeMergeYaml(mergePath, primaryGroup);
            if (!File.Exists(scriptPath) || SafeReadText(scriptPath).Contains(StandardMarker))
            {
                var chinaRules = LoadEmbeddedChinaDomains();
                WriteAtomic(scriptPath, BuildStandardScriptJs(primaryGroup, chinaRules));
            }

            if (!forceRestartClash && File.Exists(rtPath) && ctrl != null)
            {
                var curLive = await InspectLiveKernelAsync(ctrl.Value).ConfigureAwait(false);
                if (curLive.Connected && (curLive.Mode == "global" || (curLive.ClaudeCorePinned && curLive.StunPortsPinned)))
                {
                    return true;
                }

                if (IsShellRuntimeConfig(SafeReadText(rtPath)))
                {
                    return false;
                }

                var newRt = PatchRuntimeConfigFullPinnedRules(rtPath, primaryGroup);
                bool reloaded = await ReloadKernelConfigAsync(ctrl.Value, rtPath, newRt).ConfigureAwait(false);
                if (reloaded)
                {
                    var afterLive = await InspectLiveKernelAsync(ctrl.Value).ConfigureAwait(false);
                    if (afterLive.Connected && (afterLive.Mode == "global" || (afterLive.ClaudeCorePinned && afterLive.StunPortsPinned)))
                    {
                        return true;
                    }
                }
            }

            // Fallback (or forced when TUN/Timezone changed): restart Clash Verge & re-verify live kernel
            return await RestartClashVergeAndEnsurePinnedAsync(clashDir, primaryGroup).ConfigureAwait(false);
        }

        private async Task<bool> RestartClashVergeAndEnsurePinnedAsync(string clashDir, string fallbackGroup)
        {
            async Task<bool> TryHotReloadExistingControllerAsync()
            {
                var rtOnly = Path.Combine(clashDir, "clash-verge.yaml");
                if (!File.Exists(rtOnly) || IsShellRuntimeConfig(SafeReadText(rtOnly))) return false;
                var c = await ResolveLiveControllerAsync(clashDir).ConfigureAwait(false);
                if (c == null) return false;
                var grp = await DetectPrimaryGroupAsync(clashDir, c).ConfigureAwait(false);
                var newRt = PatchRuntimeConfigFullPinnedRules(rtOnly, grp);
                if (await ReloadKernelConfigAsync(c.Value, rtOnly, newRt).ConfigureAwait(false))
                {
                    var lv = await InspectLiveKernelAsync(c.Value).ConfigureAwait(false);
                    return lv.Connected && (lv.Mode == "global" || (lv.ClaudeCorePinned && lv.StunPortsPinned));
                }
                return false;
            }

            string? clashExe = GetRunningClashVergeExePath() ?? FindClashVergeExe();
            if (string.IsNullOrEmpty(clashExe) || !File.Exists(clashExe))
            {
                return await TryHotReloadExistingControllerAsync().ConfigureAwait(false);
            }

            bool anyKillFailed = false;
            foreach (var procName in new[] { "clash-verge", "Clash Verge", "verge-mihomo" })
            {
                try
                {
                    foreach (var p in Process.GetProcessesByName(procName))
                    {
                        try { p.Kill(); p.WaitForExit(3000); }
                        catch { anyKillFailed = true; }
                        finally { p.Dispose(); }
                    }
                }
                catch { anyKillFailed = true; }
            }

            // If Clash Verge / Mihomo is running elevated (Service Mode), do NOT spawn a duplicate GUI;
            // fall back to non-elevated Named Pipe hot-reload instead.
            if (anyKillFailed && (SafeProcessNames().Contains("clash-verge") || SafeProcessNames().Contains("verge-mihomo")))
            {
                return await TryHotReloadExistingControllerAsync().ConfigureAwait(false);
            }

            await Task.Delay(1200).ConfigureAwait(false);

            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = clashExe,
                    WorkingDirectory = Path.GetDirectoryName(clashExe) ?? "",
                    UseShellExecute = true
                });
            }
            catch
            {
                return false;
            }

            var ctrl = await WaitForTunAndControllerAsync(clashDir, 15000).ConfigureAwait(false);
            if (ctrl == null) return false;

            var live = await InspectLiveKernelAsync(ctrl.Value).ConfigureAwait(false);
            if (live.Connected && (live.Mode == "global" || (live.ClaudeCorePinned && live.StunPortsPinned)))
            {
                return true;
            }

            // If Clash Verge regenerated clash-verge.yaml without applying Merge/Script, patch runtime & hot-reload over Named Pipe
            var rtPath = Path.Combine(clashDir, "clash-verge.yaml");
            if (File.Exists(rtPath) && !IsShellRuntimeConfig(SafeReadText(rtPath)))
            {
                var grp = await DetectPrimaryGroupAsync(clashDir, ctrl).ConfigureAwait(false);
                var patched = PatchRuntimeConfigFullPinnedRules(rtPath, grp);
                if (await ReloadKernelConfigAsync(ctrl.Value, rtPath, patched).ConfigureAwait(false))
                {
                    var recheck = await InspectLiveKernelAsync(ctrl.Value).ConfigureAwait(false);
                    return recheck.Connected && (recheck.Mode == "global" || (recheck.ClaudeCorePinned && recheck.StunPortsPinned));
                }
            }
            return false;
        }

        private async Task<MihomoEndpoint?> WaitForTunAndControllerAsync(string clashDir, int maxWaitMs)
        {
            var sw = Stopwatch.StartNew();
            MihomoEndpoint? lastCtrl = null;
            while (sw.ElapsedMilliseconds < maxWaitMs)
            {
                await Task.Delay(900).ConfigureAwait(false);
                InspectAdaptersAndIpv6(out bool tunUp);
                var ctrl = await ResolveLiveControllerAsync(clashDir).ConfigureAwait(false);
                if (ctrl != null)
                {
                    lastCtrl = ctrl;
                    if (tunUp) return ctrl;
                }
            }
            return lastCtrl;
        }

        private async Task<bool> ReloadKernelConfigAsync(MihomoEndpoint ctrl, string rtPath, string rtText)
        {
            // Method 1: Reload from file path on disk (preserves relative ruleset paths in Mihomo)
            var pathBody = JsonSerializer.Serialize(new { path = rtPath });
            var res1 = await CallControllerAsync(ctrl, HttpMethod.Put, "/configs?force=true", pathBody, timeoutMs: 8000).ConfigureAwait(false);
            if (res1 != null)
            {
                var check = await InspectLiveKernelAsync(ctrl).ConfigureAwait(false);
                if (check.Connected && (check.ClaudeCorePinned || !rtText.Contains("DOMAIN-SUFFIX,claude.ai,")))
                    return true;
            }

            // Method 2: Fallback inline YAML payload
            var payloadBody = JsonSerializer.Serialize(new { payload = rtText });
            var res2 = await CallControllerAsync(ctrl, HttpMethod.Put, "/configs?force=true", payloadBody, timeoutMs: 8000).ConfigureAwait(false);
            return res2 != null;
        }

        private async Task<LiveKernelAudit> InspectLiveKernelAsync(MihomoEndpoint ctrl)
        {
            var tCfg = CallControllerAsync(ctrl, HttpMethod.Get, "/configs", null, 3500);
            var tRules = CallControllerAsync(ctrl, HttpMethod.Get, "/rules", null, 4500);
            var tProxies = CallControllerAsync(ctrl, HttpMethod.Get, "/proxies", null, 3500);
            await Task.WhenAll(tCfg, tRules, tProxies).ConfigureAwait(false);

            var cfgJson = tCfg.Result;
            var rulesJson = tRules.Result;
            var proxiesJson = tProxies.Result;
            if (cfgJson == null || rulesJson == null)
            {
                return new LiveKernelAudit { Connected = false };
            }

            string mode = "rule";
            bool tunEn = false;
            try
            {
                using var cdoc = JsonDocument.Parse(cfgJson);
                if (cdoc.RootElement.TryGetProperty("mode", out var mEl) && mEl.ValueKind == JsonValueKind.String)
                    mode = (mEl.GetString() ?? "rule").ToLowerInvariant();
                if (cdoc.RootElement.TryGetProperty("tun", out var tEl) && tEl.ValueKind == JsonValueKind.Object &&
                    tEl.TryGetProperty("enable", out var enEl) && enEl.ValueKind == JsonValueKind.True)
                    tunEn = true;
            }
            catch { }

            bool hasFailClosedClaude = false;
            if (!string.IsNullOrEmpty(proxiesJson))
            {
                try
                {
                    using var pdoc = JsonDocument.Parse(proxiesJson);
                    if (pdoc.RootElement.TryGetProperty("proxies", out var px) && px.ValueKind == JsonValueKind.Object &&
                        px.TryGetProperty("Claude", out var claudeGrp) && claudeGrp.ValueKind == JsonValueKind.Object)
                    {
                        bool hasDirect = false;
                        if (claudeGrp.TryGetProperty("all", out var allArr) && allArr.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var item in allArr.EnumerateArray())
                            {
                                if (string.Equals(item.GetString(), "DIRECT", StringComparison.OrdinalIgnoreCase))
                                    hasDirect = true;
                            }
                        }
                        hasFailClosedClaude = !hasDirect;
                    }
                }
                catch { }
            }

            int firstCnDirectIdx = int.MaxValue;
            int idxClaudeAi = -1;
            int idxAnthropic = -1;
            int idxTurnstile = -1;
            int idxStripe = -1;
            var stunPortIdx = new Dictionary<string, int>(StringComparer.Ordinal);
            int cnDomainRuleCount = 0;
            bool hasRuleSetSplit = false;
            string matchTarget = "";

            try
            {
                using var rdoc = JsonDocument.Parse(rulesJson);
                if (rdoc.RootElement.TryGetProperty("rules", out var arr) && arr.ValueKind == JsonValueKind.Array)
                {
                    int idx = 0;
                    foreach (var item in arr.EnumerateArray())
                    {
                        var type = item.TryGetProperty("type", out var tEl) ? (tEl.GetString() ?? "") : "";
                        var payload = item.TryGetProperty("payload", out var pEl) ? (pEl.GetString() ?? "") : "";
                        var proxy = item.TryGetProperty("proxy", out var xEl) ? (xEl.GetString() ?? "") : "";

                        var typeLow = type.ToLowerInvariant();
                        var payLow = payload.Trim().ToLowerInvariant();
                        bool isDirect = proxy.Equals("DIRECT", StringComparison.OrdinalIgnoreCase)
                                     || proxy.Equals("PASS", StringComparison.OrdinalIgnoreCase)
                                     || proxy.Equals("COMPATIBLE", StringComparison.OrdinalIgnoreCase);
                        bool isTunneled = !isDirect && !proxy.StartsWith("REJECT", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(proxy);

                        if (isDirect)
                        {
                            if ((typeLow == "geoip" && payLow == "cn") ||
                                (typeLow == "ruleset" && (payLow == "cncidr" || payLow == "direct" || payLow == "china-domain" || payLow == "cn")) ||
                                (typeLow == "domainsuffix" && payLow == "cn"))
                            {
                                if (idx < firstCnDirectIdx) firstCnDirectIdx = idx;
                            }
                            if (typeLow == "ruleset" && (payLow == "cncidr" || payLow == "direct"))
                                hasRuleSetSplit = true;
                            if (typeLow == "domainsuffix")
                                cnDomainRuleCount++;
                        }
                        else if (isTunneled)
                        {
                            if (typeLow is "domainsuffix" or "domain")
                            {
                                if (payLow == "claude.ai" && idxClaudeAi < 0) idxClaudeAi = idx;
                                else if (payLow == "anthropic.com" && idxAnthropic < 0) idxAnthropic = idx;
                                else if (payLow == "challenges.cloudflare.com" && idxTurnstile < 0) idxTurnstile = idx;
                                else if (payLow == "stripe.com" && idxStripe < 0) idxStripe = idx;
                            }
                            else if (typeLow == "dstport")
                            {
                                foreach (var sp in StunPorts)
                                {
                                    if ((payLow == sp || payLow.Split('/', ',').Any(seg => seg.Trim() == sp)) && !stunPortIdx.ContainsKey(sp))
                                    {
                                        stunPortIdx[sp] = idx;
                                    }
                                }
                            }
                        }

                        if (typeLow == "match" && isTunneled && string.IsNullOrEmpty(matchTarget))
                        {
                            matchTarget = proxy;
                        }
                        idx++;
                    }
                }
            }
            catch { }

            bool corePinned = idxClaudeAi >= 0 && idxAnthropic >= 0 && idxClaudeAi < firstCnDirectIdx && idxAnthropic < firstCnDirectIdx;
            bool ecoPinned = idxTurnstile >= 0 && idxStripe >= 0 && idxTurnstile < firstCnDirectIdx && idxStripe < firstCnDirectIdx;
            var missingStun = StunPorts.Where(sp => !(stunPortIdx.TryGetValue(sp, out var sIdx) && sIdx < firstCnDirectIdx)).ToList();
            bool stunPinned = missingStun.Count == 0;

            return new LiveKernelAudit
            {
                Connected = true,
                Mode = mode,
                TunEnabled = tunEn,
                ClaudeCorePinned = corePinned,
                EcosystemPinned = ecoPinned,
                StunPortsPinned = stunPinned,
                HasFailClosedClaudeGroup = hasFailClosedClaude,
                ChinaSplitActive = hasRuleSetSplit || cnDomainRuleCount >= 30,
                MatchTarget = matchTarget,
                MissingStunPorts = missingStun
            };
        }

        private static List<string> EnumerateDynamicMihomoPipes()
        {
            var found = new List<string>();
            try
            {
                foreach (var full in Directory.GetFiles(@"\\.\pipe\"))
                {
                    var name = NormalizePipeName(full);
                    if (string.IsNullOrEmpty(name)) continue;
                    var low = name.ToLowerInvariant();
                    if (low.Contains("mihomo") || (low.Contains("clash-verge") && !low.Equals("clash-verge-service")))
                    {
                        found.Add(name);
                    }
                }
            }
            catch { }

            return found
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(n =>
                {
                    var low = n.ToLowerInvariant();
                    if (low.StartsWith("verge-mihomo-sidecar", StringComparison.Ordinal)) return 0;
                    if (low.Equals("verge-mihomo", StringComparison.Ordinal)) return 1;
                    if (low.Contains("verge-mihomo", StringComparison.Ordinal)) return 2;
                    if (low.Contains("mihomo", StringComparison.Ordinal)) return 3;
                    return 4;
                })
                .ThenBy(n => n, StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        private static bool IsValidMihomoVersionResponse(string? body)
        {
            if (string.IsNullOrWhiteSpace(body)) return false;
            try
            {
                using var doc = JsonDocument.Parse(body);
                return doc.RootElement.ValueKind == JsonValueKind.Object &&
                       doc.RootElement.TryGetProperty("version", out var vEl) &&
                       vEl.ValueKind == JsonValueKind.String &&
                       !string.IsNullOrWhiteSpace(vEl.GetString());
            }
            catch
            {
                return false;
            }
        }

        private async Task<MihomoEndpoint?> ResolveLiveControllerAsync(string root)
        {
            string secret = "";
            var pipeCandidates = new List<string>();
            var httpCandidates = new List<string>();

            foreach (var fn in new[] { "clash-verge.yaml", "verge.yaml", "config.yaml" })
            {
                var txt = SafeReadText(Path.Combine(root, fn));
                if (string.IsNullOrEmpty(txt)) continue;

                if (string.IsNullOrEmpty(secret))
                {
                    var ms = Regex.Match(txt, @"^secret:[ \t]*(.+)$", RegexOptions.Multiline);
                    if (ms.Success) secret = StripYamlVal(ms.Groups[1].Value);
                }

                var mp = Regex.Match(txt, @"^external-controller-pipe:[ \t]*(.+)$", RegexOptions.Multiline);
                if (mp.Success)
                {
                    var normPipe = NormalizePipeName(StripYamlVal(mp.Groups[1].Value));
                    if (!string.IsNullOrEmpty(normPipe) && !pipeCandidates.Contains(normPipe, StringComparer.OrdinalIgnoreCase))
                        pipeCandidates.Add(normPipe);
                }

                var me = Regex.Match(txt, @"^external-controller:[ \t]*(.+)$", RegexOptions.Multiline);
                if (me.Success)
                {
                    var ep = StripYamlVal(me.Groups[1].Value);
                    if (!string.IsNullOrEmpty(ep) && !httpCandidates.Contains(ep, StringComparer.OrdinalIgnoreCase))
                        httpCandidates.Add(ep);
                }
            }

            // Dynamically discover Clash Verge Rev 2.x hashed sidecar pipes (e.g. verge-mihomo-sidecar-release-<sha256>)
            foreach (var dynPipe in EnumerateDynamicMihomoPipes())
            {
                if (!pipeCandidates.Contains(dynPipe, StringComparer.OrdinalIgnoreCase))
                    pipeCandidates.Add(dynPipe);
            }

            foreach (var defPipe in new[] { "verge-mihomo", "clash-verge-mihomo", "mihomo" })
            {
                if (!pipeCandidates.Contains(defPipe, StringComparer.OrdinalIgnoreCase))
                    pipeCandidates.Add(defPipe);
            }
            foreach (var defHttp in new[] { "127.0.0.1:9097", "127.0.0.1:9090" })
            {
                if (!httpCandidates.Contains(defHttp, StringComparer.OrdinalIgnoreCase))
                    httpCandidates.Add(defHttp);
            }

            // 1. Probe Windows Named Pipes first (Clash Verge Rev 2.x default on Windows)
            foreach (var pipeName in pipeCandidates)
            {
                var cand = new MihomoEndpoint(true, pipeName, secret);
                var ver = await CallControllerAsync(cand, HttpMethod.Get, "/version", null, timeoutMs: 900).ConfigureAwait(false);
                if (IsValidMihomoVersionResponse(ver)) return cand;

                if (!string.IsNullOrEmpty(secret))
                {
                    var noAuthCand = new MihomoEndpoint(true, pipeName, "");
                    var ver2 = await CallControllerAsync(noAuthCand, HttpMethod.Get, "/version", null, timeoutMs: 900).ConfigureAwait(false);
                    if (IsValidMihomoVersionResponse(ver2)) return noAuthCand;
                }
            }

            // 2. Fallback to TCP external-controller
            foreach (var rawEp in httpCandidates)
            {
                var full = rawEp.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || rawEp.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                    ? rawEp
                    : $"http://{rawEp}";
                if (!Uri.TryCreate(full, UriKind.Absolute, out var uri) || uri.Port <= 0) continue;
                var host = uri.Host is "0.0.0.0" or "::" ? "127.0.0.1" : uri.Host;
                var cand = new MihomoEndpoint(false, $"{uri.Scheme}://{host}:{uri.Port}", secret);
                var ver = await CallControllerAsync(cand, HttpMethod.Get, "/version", null, timeoutMs: 900).ConfigureAwait(false);
                if (IsValidMihomoVersionResponse(ver)) return cand;

                if (!string.IsNullOrEmpty(secret))
                {
                    var noAuthCand = new MihomoEndpoint(false, $"{uri.Scheme}://{host}:{uri.Port}", "");
                    var ver2 = await CallControllerAsync(noAuthCand, HttpMethod.Get, "/version", null, timeoutMs: 900).ConfigureAwait(false);
                    if (IsValidMihomoVersionResponse(ver2)) return noAuthCand;
                }
            }

            return null;
        }

        private static string NormalizePipeName(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return "";
            var s = raw.Trim();
            foreach (var prefix in new[] { @"\\.\pipe\", "//./pipe/", @"\??\pipe\" })
            {
                if (s.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    s = s.Substring(prefix.Length);
                    break;
                }
            }
            return s.Trim();
        }

        private async Task<string?> CallControllerAsync(MihomoEndpoint ctrl, HttpMethod method, string path, string? jsonBody, int timeoutMs = 6000)
        {
            try
            {
                using var cts = new CancellationTokenSource(timeoutMs);
                if (ctrl.IsNamedPipe)
                {
                    var pipeName = ctrl.Target;
                    int connectBudget = Math.Min(700, timeoutMs);
                    using var handler = new SocketsHttpHandler
                    {
                        UseProxy = false,
                        ConnectTimeout = TimeSpan.FromMilliseconds(connectBudget),
                        ConnectCallback = async (_, ct) =>
                        {
                            var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                            try
                            {
                                using var linkCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                                linkCts.CancelAfter(connectBudget);
                                await pipe.ConnectAsync(linkCts.Token).ConfigureAwait(false);
                                return pipe;
                            }
                            catch
                            {
                                pipe.Dispose();
                                throw;
                            }
                        }
                    };
                    using var client = new HttpClient(handler) { Timeout = TimeSpan.FromMilliseconds(timeoutMs) };
                    using var req = new HttpRequestMessage(method, "http://localhost" + path);
                    req.Headers.ConnectionClose = true;
                    if (!string.IsNullOrEmpty(ctrl.Secret))
                    {
                        req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", ctrl.Secret);
                    }
                    if (jsonBody != null)
                    {
                        req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
                    }
                    using var resp = await client.SendAsync(req, cts.Token).ConfigureAwait(false);
                    if (!resp.IsSuccessStatusCode) return null;
                    return await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                }
                else
                {
                    using var req = new HttpRequestMessage(method, ctrl.Target + path);
                    if (!string.IsNullOrEmpty(ctrl.Secret))
                    {
                        req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", ctrl.Secret);
                    }
                    if (jsonBody != null)
                    {
                        req.Content = new StringContent(jsonBody, Encoding.UTF8, "application/json");
                    }
                    using var resp = await _tcpHttp.SendAsync(req, cts.Token).ConfigureAwait(false);
                    if (!resp.IsSuccessStatusCode) return null;
                    return await resp.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
                }
            }
            catch
            {
                return null;
            }
        }

        private async Task CloseActiveClaudeConnectionsAsync(MihomoEndpoint ctrl)
        {
            var json = await CallControllerAsync(ctrl, HttpMethod.Get, "/connections", null).ConfigureAwait(false);
            if (string.IsNullOrEmpty(json)) return;
            try
            {
                using var doc = JsonDocument.Parse(json);
                if (!doc.RootElement.TryGetProperty("connections", out var arr) || arr.ValueKind != JsonValueKind.Array) return;
                foreach (var item in arr.EnumerateArray())
                {
                    if (!item.TryGetProperty("id", out var idEl) || !item.TryGetProperty("metadata", out var meta)) continue;
                    var id = idEl.GetString();
                    var proc = (meta.TryGetProperty("process", out var p1) ? p1.GetString() : null)
                            ?? (meta.TryGetProperty("processPath", out var p2) ? p2.GetString() : null) ?? "";
                    var host = (meta.TryGetProperty("host", out var h1) ? h1.GetString() : null) ?? "";
                    bool isClaudeBin = proc.Equals("claude.exe", StringComparison.OrdinalIgnoreCase)
                                    || proc.EndsWith(@"\claude.exe", StringComparison.OrdinalIgnoreCase);
                    bool isNodeClaude = (proc.Equals("node.exe", StringComparison.OrdinalIgnoreCase)
                                         || proc.EndsWith(@"\node.exe", StringComparison.OrdinalIgnoreCase))
                                        && (host.Equals("anthropic.com", StringComparison.OrdinalIgnoreCase)
                                            || host.EndsWith(".anthropic.com", StringComparison.OrdinalIgnoreCase)
                                            || host.Equals("claude.ai", StringComparison.OrdinalIgnoreCase)
                                            || host.EndsWith(".claude.ai", StringComparison.OrdinalIgnoreCase)
                                            || host.Equals("claude.com", StringComparison.OrdinalIgnoreCase)
                                            || host.EndsWith(".claude.com", StringComparison.OrdinalIgnoreCase));
                    if (!string.IsNullOrEmpty(id) && (isClaudeBin || isNodeClaude))
                    {
                        await CallControllerAsync(ctrl, HttpMethod.Delete, $"/connections/{id}", null).ConfigureAwait(false);
                    }
                }
            }
            catch { }
        }

        // ---------------- Physical NIC IPv6 & TUN Inspection ----------------

        private static bool IsPhysicalAdapter(NetworkInterface ni, IPInterfaceProperties props, out bool isTun)
        {
            isTun = false;
            var desc = (ni.Name + " " + ni.Description).ToLowerInvariant();
            bool isVirtualOrTun = VirtualAdapterKeywords.Any(k => desc.Contains(k));

            foreach (var ua in props.UnicastAddresses)
            {
                if (ua.Address.AddressFamily == AddressFamily.InterNetwork &&
                    ua.Address.ToString().StartsWith("198.18.", StringComparison.Ordinal))
                {
                    isTun = true;
                    isVirtualOrTun = true;
                }
            }

            if (isVirtualOrTun) return false;
            return ni.NetworkInterfaceType == NetworkInterfaceType.Wireless80211
                || ni.NetworkInterfaceType == NetworkInterfaceType.Ethernet
                || ni.NetworkInterfaceType == NetworkInterfaceType.GigabitEthernet
                || ni.NetworkInterfaceType == NetworkInterfaceType.FastEthernetT;
        }

        public static List<string> GetPhysicalIpv6EnabledAdapterNames()
        {
            var names = new List<string>();
            if (IsPhysicalIpv6DisabledInRegistry()) return names;
            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    var props = ni.GetIPProperties();
                    if (!IsPhysicalAdapter(ni, props, out _)) continue;
                    bool hasAnyV6Addr = props.UnicastAddresses.Any(u => u.Address.AddressFamily == AddressFamily.InterNetworkV6);
                    if (ni.Supports(NetworkInterfaceComponent.IPv6) || hasAnyV6Addr)
                    {
                        if (!string.IsNullOrWhiteSpace(ni.Name) && !names.Contains(ni.Name, StringComparer.OrdinalIgnoreCase))
                            names.Add(ni.Name);
                    }
                }
            }
            catch { }
            return names;
        }

        private static bool InspectAdaptersAndIpv6(out bool tunUp)
        {
            tunUp = false;
            bool physicalHasIpv6 = false;
            bool registryDisabledPhysicalIpv6 = IsPhysicalIpv6DisabledInRegistry();

            try
            {
                foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                    var props = ni.GetIPProperties();
                    bool isPhysical = IsPhysicalAdapter(ni, props, out bool isTun);
                    if (isTun) tunUp = true;

                    if (isPhysical)
                    {
                        bool hasAnyV6Addr = props.UnicastAddresses.Any(u => u.Address.AddressFamily == AddressFamily.InterNetworkV6);
                        if (ni.Supports(NetworkInterfaceComponent.IPv6) || hasAnyV6Addr)
                        {
                            physicalHasIpv6 = true;
                        }
                    }
                }
            }
            catch { }

            return registryDisabledPhysicalIpv6 || !physicalHasIpv6;
        }

        private static bool IsPhysicalIpv6DisabledInRegistry()
        {
            try
            {
                using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters");
                if (key?.GetValue("DisabledComponents") is int val)
                {
                    // 0xFF = all IPv6 disabled; bit 0x10 = IPv6 disabled on all non-tunnel (physical) interfaces
                    if ((val & 0xFF) == 0xFF || (val & 0x10) != 0)
                        return true;
                }
            }
            catch { }
            return false;
        }

        // ---------------- Proxy Group & Runtime Config Patching ----------------

        private async Task<string> DetectPrimaryGroupAsync(string root, MihomoEndpoint? ctrl)
        {
            var builtin = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "DIRECT", "REJECT", "REJECT-DROP", "GLOBAL", "PASS", "PASS-RULE", "COMPATIBLE"
            };
            var preferredOrder = new[] { "Claude", "Residential", "US-Residential", "PROXY", "Proxy", "节点选择", "自动选择" };

            // 1. Query live Mihomo /proxies and /rules first so we NEVER pick a non-existent outbound name
            if (ctrl != null)
            {
                var existing = new HashSet<string>(StringComparer.Ordinal);
                var selectors = new List<string>();
                string matchTarget = "";

                var pxJson = await CallControllerAsync(ctrl.Value, HttpMethod.Get, "/proxies", null, 2500).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(pxJson))
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(pxJson);
                        if (doc.RootElement.TryGetProperty("proxies", out var px) && px.ValueKind == JsonValueKind.Object)
                        {
                            foreach (var prop in px.EnumerateObject())
                            {
                                existing.Add(prop.Name);
                                if (!builtin.Contains(prop.Name) && prop.Value.ValueKind == JsonValueKind.Object)
                                {
                                    var pType = prop.Value.TryGetProperty("type", out var tEl) ? (tEl.GetString() ?? "") : "";
                                    if (pType.Equals("Selector", StringComparison.OrdinalIgnoreCase))
                                        selectors.Add(prop.Name);
                                }
                            }
                        }
                    }
                    catch { }
                }

                var rlJson = await CallControllerAsync(ctrl.Value, HttpMethod.Get, "/rules", null, 2500).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(rlJson))
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(rlJson);
                        if (doc.RootElement.TryGetProperty("rules", out var arr) && arr.ValueKind == JsonValueKind.Array)
                        {
                            foreach (var item in arr.EnumerateArray())
                            {
                                var tp = item.TryGetProperty("type", out var tEl) ? (tEl.GetString() ?? "") : "";
                                var pr = item.TryGetProperty("proxy", out var xEl) ? (xEl.GetString() ?? "") : "";
                                if (tp.Equals("Match", StringComparison.OrdinalIgnoreCase) && !builtin.Contains(pr) && !string.IsNullOrEmpty(pr))
                                {
                                    matchTarget = pr;
                                    break;
                                }
                            }
                        }
                    }
                    catch { }
                }

                foreach (var pref in preferredOrder)
                {
                    if (selectors.Contains(pref)) return pref;
                }
                if (!string.IsNullOrEmpty(matchTarget) && (existing.Count == 0 || existing.Contains(matchTarget)))
                {
                    return matchTarget;
                }
                if (selectors.Count > 0) return selectors[0];
                var firstNonBuiltin = existing.FirstOrDefault(n => !builtin.Contains(n));
                if (!string.IsNullOrEmpty(firstNonBuiltin)) return firstNonBuiltin;
            }

            // 2. Fallback: parse clash-verge.yaml (supporting any YAML key order, flow maps, and MATCH target)
            var txt = SafeReadText(Path.Combine(root, "clash-verge.yaml"));
            if (!string.IsNullOrEmpty(txt))
            {
                var mClaude = Regex.Match(txt, @"^\s*-\s*""?DOMAIN-SUFFIX,claude\.ai,([^,\r\n""#]+)", RegexOptions.Multiline);
                if (mClaude.Success)
                {
                    var g = mClaude.Groups[1].Value.Trim();
                    if (!string.IsNullOrEmpty(g) && !builtin.Contains(g)) return g;
                }

                var mMatch = Regex.Match(txt, @"^\s*-\s*""?MATCH,([^,\r\n""#]+)", RegexOptions.Multiline);
                string yamlMatchTarget = mMatch.Success ? mMatch.Groups[1].Value.Trim() : "";

                var yamlGroups = ExtractProxyGroupsFromYaml(txt, builtin);
                foreach (var pref in preferredOrder)
                {
                    if (yamlGroups.Contains(pref)) return pref;
                }
                if (!string.IsNullOrEmpty(yamlMatchTarget) && !builtin.Contains(yamlMatchTarget))
                {
                    return yamlMatchTarget;
                }
                if (yamlGroups.Count > 0) return yamlGroups[0];
            }

            return "PROXY";
        }

        private static List<string> ExtractProxyGroupsFromYaml(string txt, HashSet<string> builtin)
        {
            var result = new List<string>();
            bool inPg = false;
            string curName = "";
            string curType = "";

            void FlushCurrent()
            {
                if (!string.IsNullOrEmpty(curName) && !builtin.Contains(curName) &&
                    (string.IsNullOrEmpty(curType) || curType.Equals("select", StringComparison.OrdinalIgnoreCase)))
                {
                    if (!result.Contains(curName)) result.Add(curName);
                }
                curName = "";
                curType = "";
            }

            foreach (var rawLn in txt.Replace("\r\n", "\n").Split('\n'))
            {
                if (rawLn.StartsWith("proxy-groups:")) { inPg = true; continue; }
                if (inPg && rawLn.Length > 0 && !char.IsWhiteSpace(rawLn[0]) && rawLn[0] != '-')
                {
                    FlushCurrent();
                    break;
                }
                if (!inPg) continue;

                var trimmed = rawLn.Trim();
                if (trimmed.StartsWith("- "))
                {
                    FlushCurrent();
                    // Handle inline flow syntax: - { name: "FOO", type: select, ... }
                    if (trimmed.Contains('{'))
                    {
                        var fn = Regex.Match(trimmed, @"\bname:\s*([^,}]+)");
                        var ft = Regex.Match(trimmed, @"\btype:\s*([A-Za-z0-9_-]+)");
                        if (fn.Success) curName = StripYamlVal(fn.Groups[1].Value);
                        if (ft.Success) curType = StripYamlVal(ft.Groups[1].Value);
                        FlushCurrent();
                        continue;
                    }
                    trimmed = trimmed.Substring(2).Trim();
                }

                var mn = Regex.Match(trimmed, @"^name:\s*(.+)$");
                if (mn.Success) curName = StripYamlVal(mn.Groups[1].Value);
                var mt = Regex.Match(trimmed, @"^type:\s*([A-Za-z0-9_-]+)");
                if (mt.Success) curType = StripYamlVal(mt.Groups[1].Value);
            }
            FlushCurrent();
            return result;
        }

        private static string FormatYamlRuleItem(string indent, string ruleBody)
        {
            bool needsQuotes = ruleBody.IndexOfAny(new[] { '#', ':', '[', ']', '{', '}', '\'', '"' }) >= 0;
            if (!needsQuotes) return $"{indent}- {ruleBody}";
            var escaped = ruleBody.Replace("\\", "\\\\").Replace("\"", "\\\"");
            return $"{indent}- \"{escaped}\"";
        }

        public static bool YamlSectionHasItems(string text, string key)
        {
            if (string.IsNullOrWhiteSpace(text)) return false;
            var lines = text.Replace("\r\n", "\n").Split('\n');
            var pat = new Regex($@"^{Regex.Escape(key)}:[ \t]*(.*)$");
            for (int idx = 0; idx < lines.Length; idx++)
            {
                var ln = lines[idx];
                if (ln.Length > 0 && char.IsWhiteSpace(ln[0])) continue;
                var m = pat.Match(ln);
                if (!m.Success) continue;
                var rem = Regex.Split(m.Groups[1].Value.Trim(), @"\s+#")[0].Trim();
                if (!string.IsNullOrEmpty(rem))
                {
                    if (rem is "[]" or "{}" or "null" or "~" or "None") return false;
                    if (rem.StartsWith('[') && rem.EndsWith(']'))
                        return !string.IsNullOrWhiteSpace(rem.Substring(1, rem.Length - 2));
                    return true;
                }
                for (int j = idx + 1; j < lines.Length; j++)
                {
                    var nxt = lines[j];
                    var stripped = nxt.Trim();
                    if (string.IsNullOrEmpty(stripped) || stripped.StartsWith('#')) continue;
                    if (!char.IsWhiteSpace(nxt[0]) && nxt[0] != '-') break;
                    if (stripped.StartsWith("- ")) return true;
                }
                return false;
            }
            return false;
        }

        public static bool IsShellRuntimeConfig(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return true;
            bool hasRules = YamlSectionHasItems(text, "rules");
            bool hasProxies = YamlSectionHasItems(text, "proxies");
            bool hasGroups = YamlSectionHasItems(text, "proxy-groups");
            bool hasProviders = Regex.IsMatch(
                text.Replace("\r\n", "\n"),
                @"^proxy-providers:\s*(?!\{\s*\}|\[\s*\]|null|~)(?:\S|\n[ \t]+\S)",
                RegexOptions.Multiline);
            return !hasRules && !hasProxies && !hasGroups && !hasProviders;
        }

        internal static string PatchRuntimeConfigFullPinnedRules(string rtPath, string primaryGroup)
        {
            var txt = File.ReadAllText(rtPath, Encoding.UTF8).Replace("\r\n", "\n");
            if (Regex.IsMatch(txt, @"^mode:\s*direct\b", RegexOptions.Multiline))
            {
                txt = Regex.Replace(txt, @"^mode:\s*direct\b", "mode: rule", RegexOptions.Multiline);
            }

            var pinnedBodies = new List<string>();
            foreach (var p in StunPorts) pinnedBodies.Add($"DST-PORT,{p},{primaryGroup}");
            foreach (var sd in StunDomains) pinnedBodies.Add($"DOMAIN,{sd},{primaryGroup}");
            foreach (var cd in CoreClaudeDomains) pinnedBodies.Add($"DOMAIN-SUFFIX,{cd},{primaryGroup}");
            pinnedBodies.Add($"DOMAIN-KEYWORD,claude,{primaryGroup}");
            pinnedBodies.Add($"DOMAIN-KEYWORD,anthropic,{primaryGroup}");
            foreach (var ed in EcosystemDomains) pinnedBodies.Add($"DOMAIN-SUFFIX,{ed},{primaryGroup}");

            var managedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var r in pinnedBodies)
            {
                var sp = r.Split(',');
                managedKeys.Add($"{sp[0]}:{sp[1]}");
            }

            var lines = txt.Split('\n').ToList();
            int rulesHeaderIdx = lines.FindIndex(l =>
                l.Length > 0 && !char.IsWhiteSpace(l[0]) &&
                Regex.IsMatch(l.Trim(), @"^rules:[ \t]*(?:\[\s*\])?(?:[ \t]*#.*)?$"));

            if (rulesHeaderIdx >= 0)
            {
                bool wasInlineEmpty = Regex.IsMatch(lines[rulesHeaderIdx].Trim(), @"^rules:[ \t]*\[\s*\](?:[ \t]*#.*)?$");
                if (wasInlineEmpty)
                {
                    lines[rulesHeaderIdx] = "rules:";
                }

                int blockEnd = wasInlineEmpty ? rulesHeaderIdx + 1 : lines.Count;
                if (!wasInlineEmpty)
                {
                    for (int k = rulesHeaderIdx + 1; k < lines.Count; k++)
                    {
                        var ln = lines[k];
                        if (ln.Length > 0 && !char.IsWhiteSpace(ln[0]) && ln[0] != '-' && ln[0] != '#')
                        {
                            blockEnd = k;
                            break;
                        }
                    }
                }

                string indent = "  ";
                for (int k = rulesHeaderIdx + 1; k < blockEnd; k++)
                {
                    var raw = lines[k];
                    if (raw.TrimStart().StartsWith("- "))
                    {
                        indent = raw.Substring(0, raw.Length - raw.TrimStart().Length);
                        break;
                    }
                }

                var topProcessLines = new List<string>();
                var restRuleLines = new List<string>();
                for (int k = rulesHeaderIdx + 1; k < blockEnd; k++)
                {
                    var raw = lines[k];
                    var trimmed = raw.Trim();
                    if (!trimmed.StartsWith("- "))
                    {
                        restRuleLines.Add(raw);
                        continue;
                    }
                    if (IsNetblockLine(raw))
                    {
                        topProcessLines.Add(raw);
                        continue;
                    }
                    var body = trimmed.Substring(2).Split('#')[0].Trim().Trim('"', '\'');
                    var parts = body.Split(',');
                    if (parts.Length >= 2)
                    {
                        var rType = parts[0].Trim().ToUpperInvariant();
                        var rPay = parts[1].Trim();
                        if (rType.StartsWith("PROCESS-", StringComparison.Ordinal))
                        {
                            topProcessLines.Add(raw);
                            continue;
                        }
                        if (managedKeys.Contains($"{rType}:{rPay}"))
                        {
                            continue; // Deduplicate & promote to top
                        }
                    }
                    restRuleLines.Add(raw);
                }

                var rebuilt = new List<string>();
                rebuilt.AddRange(topProcessLines);
                foreach (var pb in pinnedBodies)
                {
                    rebuilt.Add(FormatYamlRuleItem(indent, pb));
                }
                rebuilt.AddRange(restRuleLines);

                lines.RemoveRange(rulesHeaderIdx + 1, blockEnd - (rulesHeaderIdx + 1));
                lines.InsertRange(rulesHeaderIdx + 1, rebuilt);
            }
            else
            {
                lines.Add("rules:");
                foreach (var pb in pinnedBodies)
                {
                    lines.Add(FormatYamlRuleItem("  ", pb));
                }
                lines.Add(FormatYamlRuleItem("  ", $"MATCH,{primaryGroup}"));
            }

            var updated = string.Join("\n", lines);
            WriteAtomic(rtPath, updated);
            return updated;
        }

        public static (bool? HasActive, int SubscriptionCount) InspectProfilesState(string clashDir)
        {
            var profPath = Path.Combine(clashDir, "profiles.yaml");
            if (!File.Exists(profPath)) return (null, 0);
            var text = SafeReadText(profPath);
            if (string.IsNullOrEmpty(text)) return (null, 0);

            bool hasActive = false;
            var mCur = Regex.Match(text, @"^current:[ \t]*(.*)$", RegexOptions.Multiline);
            if (mCur.Success)
            {
                var val = Regex.Split(mCur.Groups[1].Value.Trim(), @"\s+#")[0].Trim().Trim('"', '\'');
                if (!string.IsNullOrEmpty(val) &&
                    !val.Equals("null", StringComparison.OrdinalIgnoreCase) &&
                    !val.Equals("~", StringComparison.Ordinal) &&
                    !val.Equals("none", StringComparison.OrdinalIgnoreCase))
                {
                    hasActive = true;
                }
            }

            int subCount = 0;
            foreach (var ln in text.Replace("\r\n", "\n").Split('\n'))
            {
                var mt = Regex.Match(ln, @"^\s*type:\s*([A-Za-z0-9_-]+)\s*$");
                if (mt.Success && (mt.Groups[1].Value.Equals("remote", StringComparison.OrdinalIgnoreCase) ||
                                   mt.Groups[1].Value.Equals("local", StringComparison.OrdinalIgnoreCase)))
                {
                    subCount++;
                }
            }
            return (hasActive, subCount);
        }

        public bool OpenClashVerge()
        {
            var exe = GetRunningClashVergeExePath() ?? FindClashVergeExe();
            if (string.IsNullOrEmpty(exe) || !File.Exists(exe)) return false;
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = exe,
                    WorkingDirectory = Path.GetDirectoryName(exe) ?? "",
                    UseShellExecute = true
                });
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static (bool CorePinned, bool EcoPinned, bool StunPinned, string Mode, List<string> MissingStunPorts) AnalyzeYamlRulesOrder(string txt)
        {
            var modeMatch = Regex.Match(txt, @"^mode:\s*([A-Za-z]+)", RegexOptions.Multiline);
            var mode = modeMatch.Success ? modeMatch.Groups[1].Value.ToLowerInvariant() : "rule";

            int firstCnDirect = int.MaxValue;
            int idxClaude = -1, idxAnthropic = -1, idxTurnstile = -1;
            var stunFound = new Dictionary<string, int>(StringComparer.Ordinal);

            int idx = 0;
            foreach (var raw in txt.Replace("\r\n", "\n").Split('\n'))
            {
                var s = raw.Trim();
                if (!s.StartsWith("- ")) continue;
                var body = s.Substring(2).Split('#')[0].Trim().Trim('"', '\'');
                var p = body.Split(',');
                if (p.Length < 3) { idx++; continue; }
                var t = p[0].Trim().ToUpperInvariant();
                var pay = p[1].Trim().ToLowerInvariant();
                var tgt = p[2].Trim();
                bool isDirect = tgt.Equals("DIRECT", StringComparison.OrdinalIgnoreCase);

                if (isDirect && ((t == "GEOIP" && pay == "cn") || (t == "RULE-SET" && (pay == "cncidr" || pay == "direct")) || (t == "DOMAIN-SUFFIX" && pay == "cn")))
                {
                    if (idx < firstCnDirect) firstCnDirect = idx;
                }
                else if (!isDirect && !tgt.StartsWith("REJECT", StringComparison.OrdinalIgnoreCase))
                {
                    if (t == "DOMAIN-SUFFIX" && pay == "claude.ai" && idxClaude < 0) idxClaude = idx;
                    if (t == "DOMAIN-SUFFIX" && pay == "anthropic.com" && idxAnthropic < 0) idxAnthropic = idx;
                    if (t == "DOMAIN-SUFFIX" && pay == "challenges.cloudflare.com" && idxTurnstile < 0) idxTurnstile = idx;
                    if (t == "DST-PORT" && StunPorts.Contains(pay) && !stunFound.ContainsKey(pay)) stunFound[pay] = idx;
                }
                idx++;
            }

            bool core = idxClaude >= 0 && idxAnthropic >= 0 && idxClaude < firstCnDirect && idxAnthropic < firstCnDirect;
            bool eco = idxTurnstile >= 0 && idxTurnstile < firstCnDirect;
            var missingStun = StunPorts.Where(sp => !(stunFound.TryGetValue(sp, out var sIdx) && sIdx < firstCnDirect)).ToList();
            bool stun = missingStun.Count == 0;
            return (core, eco, stun, mode, missingStun);
        }

        private static bool HasFailClosedClaudeGroupInYaml(string rtText) =>
            Regex.IsMatch(rtText, @"^\s*-\s*""?name:\s*""?Claude""?\s*$", RegexOptions.Multiline) ||
            rtText.Contains("name: \"Claude\"") ||
            rtText.Contains("name: Claude");

        private async Task<string> ComputeProxyDigestAsync(string root, MihomoEndpoint? ctrl)
        {
            var parts = new List<string>();
            var rt = Path.Combine(root, "clash-verge.yaml");
            if (File.Exists(rt)) parts.Add(File.GetLastWriteTimeUtc(rt).Ticks.ToString());

            if (ctrl != null)
            {
                var pxJson = await CallControllerAsync(ctrl.Value, HttpMethod.Get, "/proxies", null, 2500).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(pxJson))
                {
                    try
                    {
                        using var doc = JsonDocument.Parse(pxJson);
                        if (doc.RootElement.TryGetProperty("proxies", out var px) && px.ValueKind == JsonValueKind.Object)
                        {
                            foreach (var prop in px.EnumerateObject().OrderBy(p => p.Name))
                            {
                                if (prop.Value.ValueKind == JsonValueKind.Object && prop.Value.TryGetProperty("now", out var nEl))
                                {
                                    parts.Add($"{prop.Name}={nEl.GetString()}");
                                }
                            }
                        }
                    }
                    catch { }
                }
            }

            if (parts.Count == 0) return "";
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("|", parts)));
            return Convert.ToHexString(hash).Substring(0, 12).ToLowerInvariant();
        }

        // ---------------- Internal Host & CLI Helpers ----------------

        private static HashSet<string> SafeProcessNames()
        {
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    try { set.Add(p.ProcessName); } catch { }
                    finally { p.Dispose(); }
                }
            }
            catch { }
            return set;
        }

        private static string? GetRunningClashVergeExePath()
        {
            foreach (var name in new[] { "clash-verge", "Clash Verge" })
            {
                try
                {
                    foreach (var p in Process.GetProcessesByName(name))
                    {
                        try
                        {
                            var fn = p.MainModule?.FileName;
                            if (!string.IsNullOrEmpty(fn) && File.Exists(fn)) return fn;
                        }
                        catch { }
                        finally { p.Dispose(); }
                    }
                }
                catch { }
            }
            return null;
        }

        private static (string BrowserName, string AcceptLangs) DetectBrowserLanguages(string fallbackLang)
        {
            string progId = "";
            try
            {
                using var uc = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice");
                progId = (uc?.GetValue("ProgId") as string ?? "").ToLowerInvariant();
            }
            catch { }

            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var candidates = new (string Match, string Label, string UserData)[]
            {
                ("chrome", "Chrome", Path.Combine(localApp, @"Google\Chrome\User Data")),
                ("msedge", "Edge", Path.Combine(localApp, @"Microsoft\Edge\User Data")),
                ("brave", "Brave", Path.Combine(localApp, @"BraveSoftware\Brave-Browser\User Data"))
            };

            foreach (var c in candidates)
            {
                if (!string.IsNullOrEmpty(progId) && progId.Contains(c.Match))
                {
                    var al = ReadChromiumAcceptLangs(c.UserData);
                    return (c.Label, string.IsNullOrEmpty(al) ? fallbackLang : al);
                }
            }

            foreach (var c in candidates)
            {
                var al = ReadChromiumAcceptLangs(c.UserData);
                if (!string.IsNullOrEmpty(al)) return (c.Label, al);
            }

            return ("Edge", fallbackLang);
        }

        private static string ReadChromiumAcceptLangs(string userDataDir)
        {
            try
            {
                if (!Directory.Exists(userDataDir)) return "";
                var profiles = new List<string>();
                var localState = Path.Combine(userDataDir, "Local State");
                if (File.Exists(localState))
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(localState, Encoding.UTF8));
                    if (doc.RootElement.TryGetProperty("profile", out var pEl) &&
                        pEl.TryGetProperty("last_used", out var lu) &&
                        lu.ValueKind == JsonValueKind.String)
                    {
                        var s = lu.GetString();
                        if (!string.IsNullOrEmpty(s)) profiles.Add(s);
                    }
                }
                if (!profiles.Contains("Default")) profiles.Add("Default");

                foreach (var prof in profiles)
                {
                    var pref = Path.Combine(userDataDir, prof, "Preferences");
                    if (!File.Exists(pref)) continue;
                    using var pdoc = JsonDocument.Parse(File.ReadAllText(pref, Encoding.UTF8));
                    if (pdoc.RootElement.TryGetProperty("intl", out var intl) &&
                        intl.TryGetProperty("accept_languages", out var al) &&
                        al.ValueKind == JsonValueKind.String)
                    {
                        var res = al.GetString()?.Trim();
                        if (!string.IsNullOrEmpty(res)) return res;
                    }
                }
            }
            catch { }
            return "";
        }

        private static (bool IsVm, string Detail, string Status) DetectVmStatus()
        {
            try
            {
                using var bios = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
                var mfg = ((bios?.GetValue("SystemManufacturer") as string ?? "") + " " + (bios?.GetValue("SystemProductName") as string ?? "")).Trim();
                var low = mfg.ToLowerInvariant();
                if (low.Contains("vmware") || low.Contains("virtual") || low.Contains("parallels") || low.Contains("qemu") || low.Contains("kvm"))
                {
                    return (true, mfg, L10n.Tr($"Virtual Machine ({mfg})", $"虚拟机环境 ({mfg})"));
                }
                if (!string.IsNullOrWhiteSpace(mfg))
                {
                    return (false, mfg, L10n.Tr($"Physical PC ({mfg})", $"物理机 ({mfg})"));
                }
            }
            catch { }
            return (false, "", L10n.Tr("Physical PC", "物理机"));
        }

        private static List<string> DetectCjkFonts()
        {
            var found = new List<string>();
            try
            {
                var fontsDir = Environment.GetFolderPath(Environment.SpecialFolder.Fonts);
                if (!Directory.Exists(fontsDir)) return found;
                var patterns = new[] { "simsun", "simhei", "msyh", "deng", "simkai", "fangsong" };
                foreach (var file in Directory.EnumerateFiles(fontsDir))
                {
                    var name = Path.GetFileName(file).ToLowerInvariant();
                    if ((name.EndsWith(".ttf") || name.EndsWith(".ttc") || name.EndsWith(".otf")) &&
                        patterns.Any(p => name.Contains(p)))
                    {
                        found.Add(Path.GetFileName(file));
                        if (found.Count >= 8) break;
                    }
                }
            }
            catch { }
            return found;
        }

        private static void AuditLocalCli(HostCLIAuditSnapshot snap)
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            var searchDirs = new List<string>();
            var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            searchDirs.AddRange(pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries));
            searchDirs.Add(Path.Combine(home, ".local", "bin"));
            searchDirs.Add(Path.Combine(home, ".claude", "local"));
            searchDirs.Add(Path.Combine(localApp, "Programs", "claude"));
            searchDirs.Add(Path.Combine(appData, "npm"));

            string cliPath = "";
            foreach (var dir in searchDirs)
            {
                foreach (var ext in new[] { "claude.exe", "claude.cmd" })
                {
                    try
                    {
                        var cand = Path.Combine(dir.Trim(), ext);
                        if (File.Exists(cand))
                        {
                            cliPath = cand;
                            break;
                        }
                    }
                    catch { }
                }
                if (!string.IsNullOrEmpty(cliPath)) break;
            }

            snap.CliFound = !string.IsNullOrEmpty(cliPath);
            snap.CliPath = cliPath;
            if (snap.CliFound)
            {
                snap.CliVersion = RunQuickCommand(cliPath, "--version");
                var lowPath = cliPath.ToLowerInvariant();
                snap.CliInstallSource = lowPath.Contains("npm") || lowPath.EndsWith(".cmd")
                    ? "npm 全局包"
                    : "native (官方原生二进制)";
            }

            var conflicts = new List<string>();
            if (File.Exists(Path.Combine(appData, "npm", "claude.cmd"))) conflicts.Add("npm: claude.cmd");
            if (File.Exists(Path.Combine(home, ".local", "bin", "claude.exe")) || File.Exists(Path.Combine(localApp, "Programs", "claude", "claude.exe")))
                conflicts.Add("Native: claude.exe");
            snap.CliConflicts = conflicts.Count > 1 ? conflicts : new List<string>();

            var cfgFile = Path.Combine(home, ".claude.json");
            if (File.Exists(cfgFile))
            {
                try
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(cfgFile, Encoding.UTF8));
                    var r = doc.RootElement;
                    if (r.ValueKind == JsonValueKind.Object)
                    {
                        if (r.TryGetProperty("userID", out var uid) && uid.ValueKind == JsonValueKind.String)
                            snap.UserID = uid.GetString() ?? "";
                        if (r.TryGetProperty("machineID", out var mid) && mid.ValueKind == JsonValueKind.String)
                            snap.MachineID = mid.GetString() ?? "";
                        if (r.TryGetProperty("oauthAccount", out var oa) && oa.ValueKind == JsonValueKind.Object)
                        {
                            var dn = oa.TryGetProperty("displayName", out var dEl) ? dEl.GetString() : null;
                            var em = oa.TryGetProperty("emailAddress", out var eEl) ? eEl.GetString() : null;
                            snap.CliAccountDisplay = !string.IsNullOrWhiteSpace(dn) ? dn! : (em ?? "");
                        }
                    }
                }
                catch { }
            }

            bool credFileValid = File.Exists(Path.Combine(home, ".claude", ".credentials.json"));
            snap.CliLoggedIn = !string.IsNullOrWhiteSpace(snap.CliAccountDisplay) || credFileValid;

            snap.CliRunningCount = CountActiveClaudeProcesses();

            var settingsFile = Path.Combine(home, ".claude", "settings.json");
            if (File.Exists(settingsFile))
            {
                try
                {
                    using var sdoc = JsonDocument.Parse(File.ReadAllText(settingsFile, Encoding.UTF8));
                    if (sdoc.RootElement.ValueKind == JsonValueKind.Object &&
                        sdoc.RootElement.TryGetProperty("env", out var envEl) &&
                        envEl.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in envEl.EnumerateObject())
                        {
                            var val = prop.Value.ToString();
                            if (!string.IsNullOrWhiteSpace(val))
                            {
                                snap.SettingsEnv[prop.Name] = val;
                            }
                        }
                    }
                }
                catch { }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_BASIC_INFORMATION
        {
            public IntPtr Reserved1;
            public IntPtr PebBaseAddress;
            public IntPtr Reserved2_0;
            public IntPtr Reserved2_1;
            public IntPtr UniqueProcessId;
            public IntPtr Reserved3;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, int dwSize, out IntPtr lpNumberOfBytesRead);

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass, ref PROCESS_BASIC_INFORMATION processInformation, int processInformationLength, out int returnLength);

        private static string TryReadProcessCommandLine(int pid)
        {
            if (IntPtr.Size != 8) return "";
            const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
            const uint PROCESS_VM_READ = 0x0010;
            IntPtr hProc = IntPtr.Zero;
            try
            {
                hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, false, pid);
                if (hProc == IntPtr.Zero) return "";

                var pbi = new PROCESS_BASIC_INFORMATION();
                if (NtQueryInformationProcess(hProc, 0, ref pbi, Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _) != 0 ||
                    pbi.PebBaseAddress == IntPtr.Zero)
                {
                    return "";
                }

                var ptrBuf = new byte[8];
                if (!ReadProcessMemory(hProc, IntPtr.Add(pbi.PebBaseAddress, 0x20), ptrBuf, 8, out _))
                    return "";
                var procParams = new IntPtr(BitConverter.ToInt64(ptrBuf, 0));
                if (procParams == IntPtr.Zero) return "";

                var uniBuf = new byte[16];
                if (!ReadProcessMemory(hProc, IntPtr.Add(procParams, 0x70), uniBuf, 16, out _))
                    return "";
                ushort byteLen = BitConverter.ToUInt16(uniBuf, 0);
                var cmdPtr = new IntPtr(BitConverter.ToInt64(uniBuf, 8));
                if (byteLen == 0 || byteLen > 32768 || cmdPtr == IntPtr.Zero) return "";

                var cmdBuf = new byte[byteLen];
                if (!ReadProcessMemory(hProc, cmdPtr, cmdBuf, byteLen, out IntPtr read) || read.ToInt64() <= 0)
                    return "";
                int validBytes = (int)Math.Min(read.ToInt64(), byteLen) & ~1;
                return validBytes > 0 ? Encoding.Unicode.GetString(cmdBuf, 0, validBytes) : "";
            }
            catch
            {
                return "";
            }
            finally
            {
                if (hProc != IntPtr.Zero) CloseHandle(hProc);
            }
        }

        internal static bool IsClaudeNodeCommandLine(string cmdLine)
        {
            if (string.IsNullOrWhiteSpace(cmdLine)) return false;
            var low = cmdLine.ToLowerInvariant();
            return low.Contains(@"@anthropic-ai\claude-code")
                || low.Contains("@anthropic-ai/claude-code")
                || low.Contains(@"\claude-code\cli.js")
                || low.Contains("/claude-code/cli.js");
        }

        public static int CountActiveClaudeProcesses()
        {
            int count = 0;
            try
            {
                var claudeProcs = Process.GetProcessesByName("claude");
                count += claudeProcs.Length;
                foreach (var p in claudeProcs) p.Dispose();
            }
            catch { }

            try
            {
                var nodeProcs = Process.GetProcessesByName("node");
                foreach (var p in nodeProcs)
                {
                    try
                    {
                        var cmd = TryReadProcessCommandLine(p.Id);
                        if (IsClaudeNodeCommandLine(cmd)) count++;
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }
            catch { }

            return count;
        }

        private static string RunQuickCommand(string fileName, string args)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = args,
                    CreateNoWindow = true,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using var p = Process.Start(psi);
                if (p == null) return "";
                var outText = p.StandardOutput.ReadLine() ?? "";
                p.WaitForExit(3500);
                return outText.Trim();
            }
            catch
            {
                return "";
            }
        }

        // ---------------- Netblock & Gold Standard Generators ----------------

        internal static bool LiveRulesContainNetblock(string json)
        {
            try
            {
                using var doc = JsonDocument.Parse(json);
                if (!doc.RootElement.TryGetProperty("rules", out var arr) || arr.ValueKind != JsonValueKind.Array) return false;
                foreach (var item in arr.EnumerateArray())
                {
                    var t = item.TryGetProperty("type", out var tEl) ? tEl.GetString() ?? "" : "";
                    var p = item.TryGetProperty("payload", out var pEl) ? pEl.GetString() ?? "" : "";
                    var x = item.TryGetProperty("proxy", out var xEl) ? xEl.GetString() ?? "" : "";
                    if (!x.StartsWith("REJECT", StringComparison.OrdinalIgnoreCase)) continue;

                    if (t.Equals("ProcessName", StringComparison.OrdinalIgnoreCase) &&
                        (p.Equals("claude", StringComparison.OrdinalIgnoreCase) || p.Equals("claude.exe", StringComparison.OrdinalIgnoreCase)))
                    {
                        return true;
                    }
                    if (t.Equals("AND", StringComparison.OrdinalIgnoreCase) &&
                        p.Contains("node.exe", StringComparison.OrdinalIgnoreCase) &&
                        (p.Contains("anthropic.com", StringComparison.OrdinalIgnoreCase) ||
                         p.Contains("claude.ai", StringComparison.OrdinalIgnoreCase) ||
                         p.Contains("claude.com", StringComparison.OrdinalIgnoreCase)))
                    {
                        return true;
                    }
                }
            }
            catch { }
            return false;
        }

        private static bool IsNetblockLine(string line)
        {
            if (line.Contains(NetblockMarker) || line.Contains("claude-switcher:netblock")) return true;
            var s = line.Trim();
            if (!s.StartsWith("- ")) return false;
            var body = s.Substring(2).Split('#')[0].Trim().Trim('"', '\'');
            if (body.Equals("PROCESS-NAME,claude,REJECT", StringComparison.OrdinalIgnoreCase) ||
                body.Equals("PROCESS-NAME,claude.exe,REJECT", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            foreach (var nr in NetblockNodeRules)
            {
                if (body.Equals(nr, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        private static bool FileHasNetblockRule(string path) =>
            File.Exists(path) && File.ReadAllLines(path, Encoding.UTF8).Any(IsNetblockLine);

        internal static string StripNetblockRules(string text)
        {
            var kept = text.Split('\n').Where(ln => !IsNetblockLine(ln));
            return string.Join("\n", kept);
        }

        private static string EnsureProcessMode(string text)
        {
            var lines = text.Replace("\r\n", "\n").Split('\n').ToList();
            for (int i = 0; i < lines.Count; i++)
            {
                var ln = lines[i];
                if (ln.Length > 0 && !char.IsWhiteSpace(ln[0]) && ln.TrimStart().StartsWith("find-process-mode:"))
                {
                    var val = StripYamlVal(ln.Split(':', 2)[1]).ToLowerInvariant();
                    if (val is "strict" or "always") return string.Join("\n", lines);
                    lines[i] = "find-process-mode: strict";
                    return string.Join("\n", lines);
                }
            }
            int insertAt = lines.Count > 0 && lines[0].Trim() == "---" ? 1 : 0;
            lines.Insert(insertAt, "find-process-mode: strict");
            return string.Join("\n", lines);
        }

        internal static string InsertNetblockRule(string text, string key, bool withComment)
        {
            var cleaned = StripNetblockRules(text.Replace("\r\n", "\n"));
            var lines = cleaned.Split('\n').ToList();
            var suffix = withComment ? $" # {NetblockMarker}" : "";
            var rulesToInsert = AllNetblockRules.Select(r => r + suffix).ToList();
            var emptyPat = new Regex($@"^{Regex.Escape(key)}[ \t]*\[\s*\](?:[ \t]*#.*)?$");
            var commentPat = new Regex($@"^{Regex.Escape(key)}[ \t]*#.*$");

            for (int i = 0; i < lines.Count; i++)
            {
                var ln = lines[i];
                if (ln.Length > 0 && char.IsWhiteSpace(ln[0])) continue;
                var trimmed = ln.Trim();

                if (emptyPat.IsMatch(trimmed))
                {
                    lines[i] = key;
                    lines.InsertRange(i + 1, rulesToInsert.Select(rb => $"  - {rb}"));
                    return string.Join("\n", lines);
                }

                if (trimmed != key && !commentPat.IsMatch(trimmed)) continue;
                string indent = "  ";
                for (int j = i + 1; j < lines.Count; j++)
                {
                    var raw = lines[j];
                    if (raw.TrimStart().StartsWith("- "))
                    {
                        indent = raw.Substring(0, raw.Length - raw.TrimStart().Length);
                        break;
                    }
                    if (raw.Length > 0 && !char.IsWhiteSpace(raw[0]) && raw[0] != '-' && raw[0] != '#')
                    {
                        break;
                    }
                }
                lines.InsertRange(i + 1, rulesToInsert.Select(rb => $"{indent}- {rb}"));
                return string.Join("\n", lines);
            }

            if (key != "prepend-rules:") throw new InvalidOperationException(L10n.Tr($"Missing {key} in config", $"配置中未找到 {key}"));
            var appended = string.Join("\n", rulesToInsert.Select(rb => $"  - {rb}"));
            return cleaned.TrimEnd() + $"\nprepend-rules:\n{appended}\n";
        }

        private static string PatchScriptNetblock(string text)
        {
            if (text.Contains(WrapBegin) || text.Contains(StandardMarker)) return text;
            var allNbJson = JsonSerializer.Serialize(AllNetblockRules);
            var block = $@"
{WrapBegin}
;(function () {{
  if (typeof main !== ""function"") return;
  var _prevMain = main;
  var _nbRules = {allNbJson};
  var _isNb = function (r) {{
    if (typeof r !== ""string"") return false;
    var low = r.trim().toLowerCase();
    if (low.indexOf(""and,((process-name,node.exe),(domain-suffix,"") === 0 && low.indexOf("",reject"") > 0) return true;
    var p = r.split("","");
    return p.length >= 3 && p[0].trim().toUpperCase() === ""PROCESS-NAME""
      && (p[1].trim().toLowerCase() === ""claude"" || p[1].trim().toLowerCase() === ""claude.exe"")
      && p[2].trim().toUpperCase().indexOf(""REJECT"") === 0;
  }};
  main = function (config) {{
    var inc = (config && Array.isArray(config.rules)) ? config.rules : [];
    var pre = (config && Array.isArray(config[""prepend-rules""])) ? config[""prepend-rules""] : [];
    var had = inc.concat(pre).some(_isNb);
    var res = _prevMain.apply(this, arguments) || config;
    if (res && typeof res === ""object"") {{
      var rules = Array.isArray(res.rules) ? res.rules : [];
      if (had || rules.some(_isNb)) {{
        res[""find-process-mode""] = res[""find-process-mode""] || ""strict"";
        res.rules = _nbRules.concat(rules.filter(function (x) {{ return !_isNb(x); }}));
      }}
    }}
    return res;
  }};
}})();
{WrapEnd}
";
            if (string.IsNullOrWhiteSpace(text)) return "function main(config) { return config; }\n" + block;
            return text.TrimEnd() + "\n" + block;
        }

        private static void UpdateVergeYaml(string vergePath)
        {
            if (File.Exists(vergePath))
            {
                var txt = File.ReadAllText(vergePath, Encoding.UTF8);
                txt = Regex.IsMatch(txt, @"^enable_tun_mode:", RegexOptions.Multiline)
                    ? Regex.Replace(txt, @"^enable_tun_mode:\s*false\b", "enable_tun_mode: true", RegexOptions.Multiline)
                    : txt.TrimEnd() + "\nenable_tun_mode: true\n";
                txt = Regex.IsMatch(txt, @"^enable_dns_settings:", RegexOptions.Multiline)
                    ? Regex.Replace(txt, @"^enable_dns_settings:\s*false\b", "enable_dns_settings: true", RegexOptions.Multiline)
                    : txt.TrimEnd() + "\nenable_dns_settings: true\n";
                WriteAtomic(vergePath, txt);
            }
            else
            {
                WriteAtomic(vergePath, "enable_tun_mode: true\nenable_dns_settings: true\n");
            }
        }

        private static void UpgradeMergeYaml(string mergePath, string primaryGroup)
        {
            var existingLines = File.Exists(mergePath) ? File.ReadAllLines(mergePath, Encoding.UTF8) : Array.Empty<string>();
            var netblockLines = existingLines.Where(IsNetblockLine).Distinct().ToList();

            var managedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in StunPorts) managedKeys.Add($"DST-PORT:{p}");
            foreach (var sd in StunDomains) managedKeys.Add($"DOMAIN:{sd}");
            foreach (var cd in CoreClaudeDomains) managedKeys.Add($"DOMAIN-SUFFIX:{cd}");
            foreach (var ed in EcosystemDomains) managedKeys.Add($"DOMAIN-SUFFIX:{ed}");
            managedKeys.Add("DOMAIN-KEYWORD:claude");
            managedKeys.Add("DOMAIN-KEYWORD:anthropic");

            var customProcess = new List<string>();
            var customTail = new List<string>();
            foreach (var ln in existingLines)
            {
                if (IsNetblockLine(ln)) continue;
                var s = ln.Trim();
                if (!s.StartsWith("- ")) continue;
                var body = s.Substring(2).Split('#')[0].Trim().Trim('"', '\'');
                var parts = body.Split(',');
                if (parts.Length < 3) continue;
                var rType = parts[0].Trim().ToUpperInvariant();
                var rPay = parts[1].Trim();
                if (managedKeys.Contains($"{rType}:{rPay}")) continue;
                var formatted = FormatYamlRuleItem("  ", body);
                if (rType.StartsWith("PROCESS-", StringComparison.Ordinal))
                {
                    if (!customProcess.Contains(formatted)) customProcess.Add(formatted);
                }
                else
                {
                    if (!customTail.Contains(formatted)) customTail.Add(formatted);
                }
            }

            var sb = new StringBuilder();
            sb.AppendLine("# Profile Enhancement Merge Template for Clash Verge");
            sb.AppendLine();
            sb.AppendLine("profile:");
            sb.AppendLine("  store-selected: true");
            sb.AppendLine();
            sb.AppendLine("prepend-rules:");
            foreach (var nb in netblockLines) sb.AppendLine("  " + nb.Trim());
            foreach (var cp in customProcess) sb.AppendLine(cp);
            foreach (var p in StunPorts) sb.AppendLine(FormatYamlRuleItem("  ", $"DST-PORT,{p},{primaryGroup}"));
            foreach (var sd in StunDomains) sb.AppendLine(FormatYamlRuleItem("  ", $"DOMAIN,{sd},{primaryGroup}"));
            foreach (var cd in CoreClaudeDomains) sb.AppendLine(FormatYamlRuleItem("  ", $"DOMAIN-SUFFIX,{cd},{primaryGroup}"));
            sb.AppendLine(FormatYamlRuleItem("  ", $"DOMAIN-KEYWORD,claude,{primaryGroup}"));
            sb.AppendLine(FormatYamlRuleItem("  ", $"DOMAIN-KEYWORD,anthropic,{primaryGroup}"));
            foreach (var ed in EcosystemDomains) sb.AppendLine(FormatYamlRuleItem("  ", $"DOMAIN-SUFFIX,{ed},{primaryGroup}"));
            foreach (var ct in customTail) sb.AppendLine(ct);
            WriteAtomic(mergePath, sb.ToString());
        }

        private static List<string> LoadEmbeddedChinaDomains()
        {
            var merged = new List<string> { "DOMAIN-SUFFIX,cn,DIRECT", "DOMAIN-SUFFIX,xn--fiqs8s,DIRECT" };
            try
            {
                using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("china-domains.json");
                if (stream != null)
                {
                    var list = JsonSerializer.Deserialize<List<string>>(stream);
                    if (list != null && list.Count > 0) merged = list;
                }
            }
            catch { }

            // Optional user-local private extension list (~/.claude-cli-monitor/custom-domains.json)
            try
            {
                var customPath = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                    ".claude-cli-monitor",
                    "custom-domains.json");
                if (File.Exists(customPath))
                {
                    var customList = JsonSerializer.Deserialize<List<string>>(File.ReadAllText(customPath, Encoding.UTF8));
                    if (customList != null)
                    {
                        foreach (var raw in customList)
                        {
                            var s = (raw ?? "").Trim();
                            if (string.IsNullOrEmpty(s) || s.StartsWith('#')) continue;
                            string norm = s.Contains(',') ? s : $"DOMAIN-SUFFIX,{s.TrimStart('.')},DIRECT";
                            var low = norm.ToLowerInvariant();
                            if (low.Contains("claude") || low.Contains("anthropic") || low.Contains("ip-api.com")) continue;
                            merged.Add(norm);
                        }
                    }
                }
            }
            catch { }

            return merged.Distinct(StringComparer.Ordinal).ToList();
        }

        private static string BuildStandardScriptJs(string primaryGroup, List<string> chinaRules)
        {
            var chinaJson = JsonSerializer.Serialize(chinaRules);
            var infraJson = JsonSerializer.Serialize(PublicDomesticInfra);
            var coreJson = JsonSerializer.Serialize(CoreClaudeDomains);
            var ecoJson = JsonSerializer.Serialize(EcosystemDomains);
            var stunPortsJson = JsonSerializer.Serialize(StunPorts);
            var stunDomsJson = JsonSerializer.Serialize(StunDomains);
            var prefJson = JsonSerializer.Serialize(primaryGroup);
            var nbRulesJson = JsonSerializer.Serialize(AllNetblockRules);

            return $@"// {StandardMarker}
const CHINA_DOMAIN_RULES = {chinaJson};
const DOMESTIC_INFRA_DOMAINS = {infraJson};
const CORE_CLAUDE_DOMAINS = {coreJson};
const ECOSYSTEM_DOMAINS = {ecoJson};
const STUN_PORTS = {stunPortsJson};
const STUN_DOMAINS = {stunDomsJson};
const PREFERRED_GROUP = {prefJson};
const NETBLOCK_RULES = {nbRulesJson};
const ESCAPE = new Set([""DIRECT"", ""COMPATIBLE"", ""PASS"", ""PASS-RULE""]);
const BUILTIN = new Set([""DIRECT"", ""REJECT"", ""REJECT-DROP"", ""COMPATIBLE"", ""PASS"", ""PASS-RULE"", ""GLOBAL""]);

function isClaudeRule(r) {{
  if (typeof r !== ""string"") return false;
  const p = r.split("","");
  if (p.length < 3) return false;
  const pl = p[1].trim().toLowerCase();
  return pl.includes(""claude"") || pl.includes(""anthropic"");
}}

function isNetblockRule(r) {{
  if (typeof r !== ""string"") return false;
  const low = r.trim().toLowerCase();
  if (low.indexOf(""and,((process-name,node.exe),(domain-suffix,"") === 0 && low.indexOf("",reject"") > 0) return true;
  const p = r.split("","");
  if (p.length < 3) return false;
  const n = p[1].trim().toLowerCase();
  return p[0].trim().toUpperCase() === ""PROCESS-NAME"" && (n === ""claude"" || n === ""claude.exe"") && p[2].trim().toUpperCase().indexOf(""REJECT"") === 0;
}}

function stripEscape(g) {{
  if (!g || !Array.isArray(g.proxies)) return;
  const cleaned = g.proxies.filter((x) => !ESCAPE.has(x));
  if (cleaned.length > 0) g.proxies = cleaned;
}}

function main(config) {{
  if (!config || typeof config !== ""object"") return config;
  const proxies = Array.isArray(config.proxies) ? config.proxies : [];
  const groups = Array.isArray(config[""proxy-groups""]) ? config[""proxy-groups""] : [];
  const providers = (config[""proxy-providers""] && typeof config[""proxy-providers""] === ""object"") ? config[""proxy-providers""] : {{}};
  const incomingRules = Array.isArray(config.rules) ? config.rules : [];
  const prependRules = Array.isArray(config[""prepend-rules""]) ? config[""prepend-rules""] : [];
  const hasReal = proxies.some((p) => p && p.name && !BUILTIN.has(p.name)) || Object.keys(providers).length > 0;

  let claudeGroup = groups.find((g) => g && g.name === ""Claude"");
  if (!claudeGroup) {{
    claudeGroup = hasReal
      ? {{ name: ""Claude"", type: ""select"", ""include-all"": true, ""exclude-type"": ""Direct|Compatible|Pass|Reject"" }}
      : {{ name: ""Claude"", type: ""select"", proxies: [""REJECT""] }};
    groups.unshift(claudeGroup);
  }} else {{
    stripEscape(claudeGroup);
  }}

  const groupNames = groups.map((g) => g && g.name).filter(Boolean);
  let primaryGroup = [PREFERRED_GROUP, ""Residential"", ""US-Residential"", ""PROXY"", ""Proxy"", ""节点选择"", ""自动选择""]
    .find((c) => c && c !== ""Claude"" && c !== ""GLOBAL"" && groupNames.includes(c));
  if (!primaryGroup) {{
    const fs = groups.find((g) => g && g.type === ""select"" && g.name && !BUILTIN.has(g.name) && g.name !== ""Claude"");
    primaryGroup = fs ? fs.name : ""Claude"";
  }}
  groups.forEach((g) => {{ if (g && g.name === primaryGroup) stripEscape(g); }});

  const domesticDNS = [""https://dns.alidns.com/dns-query"", ""https://doh.pub/dns-query"", ""223.5.5.5"", ""119.29.29.29""];
  const nsPolicy = Object.assign({{}}, (config.dns && config.dns[""nameserver-policy""]) || {{}});
  nsPolicy[""+.cn""] = domesticDNS;
  DOMESTIC_INFRA_DOMAINS.forEach((d) => {{ nsPolicy[""+."" + d] = domesticDNS; }});

  config.dns = Object.assign({{}}, config.dns || {{}}, {{
    enable: true,
    ipv6: true,
    ""enhanced-mode"": ""fake-ip"",
    ""fake-ip-range"": ""198.18.0.1/16"",
    ""respect-rules"": true,
    ""default-nameserver"": [""223.5.5.5"", ""119.29.29.29""],
    ""proxy-server-nameserver"": [""223.5.5.5"", ""119.29.29.29""],
    ""direct-nameserver"": domesticDNS,
    nameserver: [""https://1.1.1.1/dns-query#"" + primaryGroup, ""https://8.8.8.8/dns-query#"" + primaryGroup],
    ""nameserver-policy"": nsPolicy
  }});

  config.sniffer = {{
    enable: true,
    ""force-dns-mapping"": true,
    ""parse-pure-ip"": true,
    ""override-destination"": true,
    sniff: {{ HTTP: {{ ports: [80] }}, TLS: {{ ports: [443, 8443] }}, QUIC: {{ ports: [443, 8443] }} }}
  }};

  config[""rule-providers""] = Object.assign({{}}, config[""rule-providers""] || {{}}, {{
    direct: {{ type: ""http"", behavior: ""domain"", format: ""yaml"", url: ""https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt"", path: ""./ruleset/direct.yaml"", interval: 86400 }},
    cncidr: {{ type: ""http"", behavior: ""ipcidr"", format: ""yaml"", url: ""https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/cncidr.txt"", path: ""./ruleset/cncidr.yaml"", interval: 86400 }}
  }});

  const netblockOn = incomingRules.concat(prependRules).some(isNetblockRule);
  if (netblockOn) config[""find-process-mode""] = config[""find-process-mode""] || ""strict"";

  const pinned = [];
  STUN_PORTS.forEach((p) => pinned.push(""DST-PORT,"" + p + "","" + primaryGroup));
  STUN_DOMAINS.forEach((d) => pinned.push(""DOMAIN,"" + d + "","" + primaryGroup));
  CORE_CLAUDE_DOMAINS.forEach((d) => pinned.push(""DOMAIN-SUFFIX,"" + d + "","" + primaryGroup));
  pinned.push(""DOMAIN-KEYWORD,claude,"" + primaryGroup);
  pinned.push(""DOMAIN-KEYWORD,anthropic,"" + primaryGroup);
  ECOSYSTEM_DOMAINS.forEach((d) => pinned.push(""DOMAIN-SUFFIX,"" + d + "","" + primaryGroup));

  const lanMust = [""IP-CIDR,127.0.0.0/8,DIRECT,no-resolve"", ""IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"", ""IP-CIDR,172.16.0.0/12,DIRECT,no-resolve"", ""IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"", ""IP-CIDR,100.64.0.0/10,DIRECT,no-resolve""];
  const infraRules = DOMESTIC_INFRA_DOMAINS.map((d) => ""DOMAIN-SUFFIX,"" + d + "",DIRECT"");
  const filtered = incomingRules.filter((r) => typeof r === ""string"" && !isNetblockRule(r) && !isClaudeRule(r) && !r.startsWith(""MATCH,""));

  delete config[""prepend-rules""];
  if (config.mode === ""direct"") config.mode = ""rule"";
  config.rules = (netblockOn ? NETBLOCK_RULES : [])
    .concat(pinned)
    .concat(lanMust)
    .concat(infraRules)
    .concat(CHINA_DOMAIN_RULES)
    .concat([""RULE-SET,direct,DIRECT"", ""RULE-SET,cncidr,DIRECT,no-resolve""])
    .concat(filtered)
    .concat([""MATCH,"" + primaryGroup]);
  return config;
}}
";
        }

        private static string? FindClashVergeExe()
        {
            var localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var progFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            var progFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            foreach (var cand in new[]
            {
                Path.Combine(progFiles, "Clash Verge", "clash-verge.exe"),
                Path.Combine(progFiles, "Clash Verge", "Clash Verge.exe"),
                Path.Combine(localApp, "Programs", "Clash Verge", "clash-verge.exe"),
                Path.Combine(localApp, "Programs", "Clash Verge", "Clash Verge.exe"),
                Path.Combine(localApp, "Clash Verge", "clash-verge.exe"),
                Path.Combine(progFilesX86, "Clash Verge", "clash-verge.exe")
            })
            {
                if (!string.IsNullOrEmpty(cand) && File.Exists(cand)) return cand;
            }
            return null;
        }

        private static string SafeReadText(string path)
        {
            try { return File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8) : ""; }
            catch { return ""; }
        }

        private static string StripYamlVal(string raw) =>
            raw.Split('#')[0].Trim().Trim('"', '\'');

        private static void WriteAtomic(string path, string content)
        {
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var tmp = path + ".tmp";
            File.WriteAllText(tmp, content, new UTF8Encoding(false));
            File.Move(tmp, path, overwrite: true);
        }
    }
}
