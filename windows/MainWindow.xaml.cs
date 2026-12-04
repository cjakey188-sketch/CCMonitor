using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Linq;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using ClaudeCodeMonitor.Models;
using ClaudeCodeMonitor.Services;
using Microsoft.Win32;

namespace ClaudeCodeMonitor
{
    public partial class MainWindow : Window
    {
        private readonly NetworkProbeService _network = new();
        private readonly WindowsAuditService _audit = new();

        private EndpointIPCardState _chinaCard = new();
        private EndpointIPCardState _cfCard = new();
        private EndpointIPCardState _claudeCard = new();
        private IPRiskReport? _riskReport;
        private TrustResult _trustResult = TrustEvaluation.Evaluate(null, null, null, null, null, null, null, null);
        private List<AvailabilityItem> _availability = new();
        private DNSLeakReport _dnsReport = new();
        private UDPLeakReport _udpReport = new();
        private HostCLIAuditSnapshot _hostAudit = new();
        private List<EnvOverrideFinding> _envFindings = new();
        private NetblockState _netblock = new();
        private List<IPHistoryEntry> _history = new();

        private bool _hostAuditLoading = true;
        private bool _riskLoading = true;
        private bool _availabilityLoading = true;
        private bool _maskIps;
        private AppearanceMode _appearanceMode = AppearanceMode.System;
        private bool _darkMode = true;
        private bool _fixBusy;
        private bool _standardBusy;
        private int _probeGeneration;
        private int _activeTasks;
        private string _lastTriggerKey = "startup";
        private DateTime? _lastCheckedAt;
        private DateTime? _lastHeartbeatAt;
        private List<string> _repairLogs = new();

        private HashSet<string> _activeAlertKeys = new();
        private string? _lastConfirmedClaudeIp;
        private string? _lastProxyDigest;
        private DispatcherTimer? _localHeartbeatTimer;
        private DispatcherTimer? _remoteTraceTimer;
        private DispatcherTimer? _eventDebounceTimer;
        private string _pendingDebounceReason = "netchange";
        private NetworkAddressChangedEventHandler? _netChangedHandler;
        private PowerModeChangedEventHandler? _powerModeHandler;
        private EventHandler? _timeChangedHandler;
        private UserPreferenceChangedEventHandler? _userPrefHandler;
        private bool _heartbeatBusy;
        private string _lastStandardSig = "";
        private string _lastRepairSig = "";
        private string _lastHistorySig = "";
        private readonly Dictionary<Panel, string> _metricRowSigs = new();

        private readonly record struct MetricRowSpec(
            string Label,
            string Value,
            CheckLevel Level,
            bool AsPill = true,
            string? TrailingNote = null,
            bool Monospace = false);

        private void InvalidateRenderCache()
        {
            _lastStandardSig = "";
            _lastRepairSig = "";
            _lastHistorySig = "";
            _metricRowSigs.Clear();
        }

        public bool AllowExplicitClose { get; set; }
        public bool SentinelEnabled { get; private set; } = true;
        public bool IsNetBlocked => _netblock.Applied || _netblock.BlockedInFile;

        public Action<OverallHealth, string?>? OnTrayStateChanged { get; set; }
        public Action<List<SystemAlertEvent>>? OnSystemAlerts { get; set; }
        public Action? OnTestNotification { get; set; }

        private static string Tr(string en, string zh) => L10n.Tr(en, zh);

        public MainWindow()
        {
            var settings = L10n.LoadSettings();
            if (!string.IsNullOrWhiteSpace(settings.Language))
            {
                L10n.Current = settings.Language.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
                    ? AppLanguage.Zh
                    : AppLanguage.En;
            }
            _appearanceMode = L10n.ParseAppearance(settings);
            _darkMode = L10n.ResolveEffectiveDarkMode(_appearanceMode);

            InitializeComponent();
            ClampWindowToWorkArea();
            SourceInitialized += (_, _) => ApplyWindowTitleBarTheme(_darkMode);
            ApplyThemeResources(_darkMode);
            _trustResult = TrustEvaluation.Evaluate(null, null, null, null, null, null, null, null);
            _history = IPHistoryStore.Load();
            Closing += OnWindowClosing;
            Closed += (_, _) => CleanupSentinel();
            RenderAll();
        }

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        private void ApplyWindowTitleBarTheme(bool dark)
        {
            try
            {
                var hwnd = new WindowInteropHelper(this).Handle;
                if (hwnd == IntPtr.Zero) return;
                int useDark = dark ? 1 : 0;
                const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
                const int DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19;
                const int DWMWA_WINDOW_CORNER_PREFERENCE = 33;
                const int DWMWA_CAPTION_COLOR = 35;

                if (DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ref useDark, sizeof(int)) != 0)
                {
                    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref useDark, sizeof(int));
                }

                int cornerPref = 2; // DWMWCP_ROUND (Windows 11+, safely ignored on Windows 10)
                DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, ref cornerPref, sizeof(int));

                // COLORREF is 0x00BBGGRR: Dark Header #171E2C -> 0x002C1E17, Light Header #F8FAFC -> 0x00FCFAF8
                int captionColor = dark ? 0x002C1E17 : 0x00FCFAF8;
                DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, ref captionColor, sizeof(int));
            }
            catch { }
        }

        private void ClampWindowToWorkArea()
        {
            try
            {
                var wa = SystemParameters.WorkArea;
                if (wa.Width > 0 && wa.Height > 0)
                {
                    double maxW = Math.Max(MinWidth, wa.Width - 24);
                    double maxH = Math.Max(MinHeight, wa.Height - 24);
                    if (Width > maxW) Width = maxW;
                    if (Height > maxH) Height = maxH;
                    if (MinHeight > wa.Height - 16) MinHeight = Math.Max(480, wa.Height - 16);
                    if (MinWidth > wa.Width - 16) MinWidth = Math.Max(720, wa.Width - 16);
                }
            }
            catch { }
        }

        public void StartMonitor()
        {
            SetupSentinel();
            TriggerRefresh("startup");
        }

        public void ToggleLanguage()
        {
            var next = L10n.Current == AppLanguage.En ? AppLanguage.Zh : AppLanguage.En;
            L10n.Current = next;
            L10n.SaveSettings(next, _appearanceMode);

            // Re-evaluate localized derived models immediately without waiting for network
            var cc = EffectiveClaudeCountryCode;
            _trustResult = TrustEvaluation.Evaluate(
                _claudeCard.Ip, cc, _riskReport?.RawTrustScore, _riskReport?.IsResidential,
                _riskReport?.IsVpn, _riskReport?.IsProxy, _riskReport?.IsTor, _riskReport?.IsAbuser, next);
            _envFindings = CLIEnvAudit.Evaluate(_hostAudit.SettingsEnv, next);
            InvalidateRenderCache();

            RenderAll();
            EvaluateAlertsAndTray();
        }

        private void OnWindowClosing(object? sender, CancelEventArgs e)
        {
            if (!AllowExplicitClose)
            {
                e.Cancel = true;
                Hide();
            }
        }

        private void ScheduleDebouncedRefresh(string reasonKey, int delayMs = 1800)
        {
            if (!SentinelEnabled) return;
            Dispatcher.BeginInvoke(() =>
            {
                if (!SentinelEnabled) return;
                _pendingDebounceReason = reasonKey;
                if (_eventDebounceTimer == null)
                {
                    _eventDebounceTimer = new DispatcherTimer();
                    _eventDebounceTimer.Tick += (_, _) =>
                    {
                        _eventDebounceTimer?.Stop();
                        if (SentinelEnabled && !_fixBusy && !_standardBusy && !_netblock.Busy && _activeTasks == 0)
                        {
                            TriggerRefresh(_pendingDebounceReason);
                        }
                    };
                }
                _eventDebounceTimer.Stop();
                _eventDebounceTimer.Interval = TimeSpan.FromMilliseconds(delayMs);
                _eventDebounceTimer.Start();
            });
        }

        private void SetupSentinel()
        {
            _netChangedHandler = (_, _) => ScheduleDebouncedRefresh("netchange", 1800);
            NetworkChange.NetworkAddressChanged += _netChangedHandler;

            _powerModeHandler = (_, args) =>
            {
                if (args.Mode == PowerModes.Resume)
                {
                    ScheduleDebouncedRefresh("resume", 2500);
                }
            };
            SystemEvents.PowerModeChanged += _powerModeHandler;

            _timeChangedHandler = (_, _) =>
            {
                TimeZoneInfo.ClearCachedData();
                ScheduleDebouncedRefresh("timechange", 1200);
            };
            SystemEvents.TimeChanged += _timeChangedHandler;

            _userPrefHandler = (_, args) =>
            {
                if (args.Category == UserPreferenceCategory.General)
                {
                    Dispatcher.BeginInvoke(() =>
                    {
                        bool nextDark = L10n.ResolveEffectiveDarkMode(_appearanceMode);
                        if (nextDark != _darkMode)
                        {
                            _darkMode = nextDark;
                            ApplyThemeResources(_darkMode);
                            InvalidateRenderCache();
                            RenderAll();
                        }
                        EvaluateAlertsAndTray();
                    });
                }
            };
            SystemEvents.UserPreferenceChanged += _userPrefHandler;

            _localHeartbeatTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(15) };
            _localHeartbeatTimer.Tick += async (_, _) => await PerformSilentHeartbeatAsync();
            _localHeartbeatTimer.Start();

            _remoteTraceTimer = new DispatcherTimer { Interval = TimeSpan.FromMinutes(5) };
            _remoteTraceTimer.Tick += async (_, _) => await PerformRemoteTraceCheckAsync();
            _remoteTraceTimer.Start();
        }

        private void CleanupSentinel()
        {
            _localHeartbeatTimer?.Stop();
            _remoteTraceTimer?.Stop();
            _eventDebounceTimer?.Stop();
            if (_netChangedHandler != null)
            {
                NetworkChange.NetworkAddressChanged -= _netChangedHandler;
                _netChangedHandler = null;
            }
            if (_powerModeHandler != null)
            {
                SystemEvents.PowerModeChanged -= _powerModeHandler;
                _powerModeHandler = null;
            }
            if (_timeChangedHandler != null)
            {
                SystemEvents.TimeChanged -= _timeChangedHandler;
                _timeChangedHandler = null;
            }
            if (_userPrefHandler != null)
            {
                SystemEvents.UserPreferenceChanged -= _userPrefHandler;
                _userPrefHandler = null;
            }
        }

        public void ToggleSentinel()
        {
            SentinelEnabled = !SentinelEnabled;
            if (SentinelEnabled)
            {
                _localHeartbeatTimer?.Start();
                _remoteTraceTimer?.Start();
            }
            else
            {
                _localHeartbeatTimer?.Stop();
                _remoteTraceTimer?.Stop();
            }
            RenderHeaderAndBanners();
            EvaluateAlertsAndTray();
        }

        private async Task PerformSilentHeartbeatAsync()
        {
            if (!SentinelEnabled || _activeTasks > 0 || _heartbeatBusy || _fixBusy || _standardBusy || _netblock.Busy) return;
            _heartbeatBusy = true;
            try
            {
                var prevTun = _hostAudit.TunUp;
                var snap = await _audit.AuditAsync();
                var nb = await _audit.GetNetblockStatusAsync();
                if (_activeTasks > 0) return;

                _hostAudit = snap;
                _hostAuditLoading = false;
                _lastHeartbeatAt = DateTime.Now;
                _envFindings = CLIEnvAudit.Evaluate(snap.SettingsEnv);
                _netblock = nb;

                bool nodeChanged = false;
                if (!string.IsNullOrEmpty(snap.ActiveProxyDigest))
                {
                    if (!string.IsNullOrEmpty(_lastProxyDigest) && _lastProxyDigest != snap.ActiveProxyDigest)
                        nodeChanged = true;
                    _lastProxyDigest = snap.ActiveProxyDigest;
                }
                if (!prevTun && snap.TunUp) nodeChanged = true;

                RenderAll();
                EvaluateAlertsAndTray();

                if (nodeChanged)
                {
                    TriggerRefresh("nodeswitch");
                }
            }
            finally
            {
                _heartbeatBusy = false;
            }
        }

        private async Task PerformRemoteTraceCheckAsync()
        {
            if (!SentinelEnabled || _activeTasks > 0 || _fixBusy || _standardBusy || _netblock.Busy) return;
            if (!_hostAudit.ProxyAlive || !_hostAudit.TunUp) return;

            var trace = await _network.QuickProbeClaudeTraceAsync();
            if (_activeTasks > 0) return;

            var curIp = _claudeCard.Ip ?? "";
            var newIp = trace.Ip ?? "";
            bool restricted = RegionHelper.RestrictedName(trace.Loc) != null;
            if (string.IsNullOrEmpty(newIp) || restricted || (curIp.Length > 0 && newIp != curIp) || curIp.Length == 0)
            {
                TriggerRefresh("periodic");
            }
        }

        public void TriggerRefresh(string reasonKey = "manual")
        {
            _probeGeneration++;
            int gen = _probeGeneration;
            _activeTasks = 4;
            _lastTriggerKey = reasonKey;

            // Stale-While-Revalidate: only show empty skeleton/loading states on initial cold start;
            // subsequent re-checks keep existing values visible and update only changed metrics in place.
            bool isColdStart = !_lastCheckedAt.HasValue && _claudeCard.Ip == null && _hostAuditLoading;
            if (isColdStart)
            {
                _chinaCard = new EndpointIPCardState { Loading = true };
                _cfCard = new EndpointIPCardState { Loading = true };
                _claudeCard = new EndpointIPCardState { Loading = true };
                _riskLoading = true;
                _riskReport = null;
                _trustResult = TrustEvaluation.Evaluate(null, null, null, null, null, null, null, null);
                _availabilityLoading = true;
                _dnsReport = new DNSLeakReport { Loading = true };
                _udpReport = new UDPLeakReport { Loading = true };
                _hostAuditLoading = true;
                RenderAll();
            }
            else
            {
                RenderHeaderAndBanners();
            }
            EvaluateAlertsAndTray();

            _ = RunChinaProbeAsync(gen);
            _ = RunCloudflareProbeAsync(gen);
            _ = RunClaudeAndDownstreamProbeAsync(gen);
            _ = RunHostAuditProbeAsync(gen);
        }

        private string LocalizedTriggerReason() => _lastTriggerKey switch
        {
            "startup" => Tr("Initial check", "启动初检"),
            "netchange" => Tr("NIC / network change", "网络路径/网卡状态变化"),
            "resume" => Tr("System wake / resume", "系统休眠唤醒"),
            "timechange" => Tr("System time / timezone change", "系统时间或时区变更"),
            "nodeswitch" => Tr("Proxy node / TUN switched", "代理节点或隧道状态切换"),
            "periodic" => Tr("Scheduled exit check", "定时巡检发现出口变动"),
            "postfix" => Tr("Post-fix verification", "一键修复后复检"),
            "poststandard" => Tr("Post-standard verification", "套用标准方案后复检"),
            "tray" => Tr("Tray menu refresh", "托盘菜单刷新"),
            _ => Tr("Manual check", "手动检测")
        };

        private async Task RunChinaProbeAsync(int gen)
        {
            var card = await _network.FetchChinaExitAsync();
            if (gen != _probeGeneration) return;
            _chinaCard = card;
            RenderHeroCards();
            FinishSubtask(gen);
        }

        private async Task RunCloudflareProbeAsync(int gen)
        {
            var card = await _network.FetchCloudflareExitAsync();
            if (gen != _probeGeneration) return;
            _cfCard = card;
            RenderHeroCards();
            FinishSubtask(gen);
        }

        private async Task RunClaudeAndDownstreamProbeAsync(int gen)
        {
            var (claudeExit, locHint) = await _network.FetchClaudeExitAsync();
            if (gen != _probeGeneration) return;
            if (!string.IsNullOrEmpty(claudeExit.Ip) &&
                claudeExit.Ip == _claudeCard.Ip &&
                _claudeCard.GeoSummary.Length > claudeExit.GeoSummary.Length)
            {
                claudeExit.GeoSummary = _claudeCard.GeoSummary;
            }
            _claudeCard = claudeExit;
            RenderHeroCards();

            string? ip = claudeExit.Ip;
            string? initCC = string.IsNullOrEmpty(claudeExit.CountryCode) ? locHint : claudeExit.CountryCode;
            bool initRestricted = RegionHelper.RestrictedName(initCC) != null;

            _activeTasks += 3;

            _ = Task.Run(async () =>
            {
                var items = await _network.MeasureAvailabilityAsync(initRestricted);
                await Dispatcher.InvokeAsync(() =>
                {
                    if (gen != _probeGeneration) return;
                    _availability = items;
                    _availabilityLoading = false;
                    RenderAvailabilityAndLeaks();
                    FinishSubtask(gen);
                });
            });

            _ = Task.Run(async () =>
            {
                var dns = await _network.DetectDnsLeakAsync(initCC);
                await Dispatcher.InvokeAsync(() =>
                {
                    if (gen != _probeGeneration) return;
                    _dnsReport = dns;
                    RenderAvailabilityAndLeaks();
                    FinishSubtask(gen);
                });
            });

            _ = Task.Run(async () =>
            {
                var udp = await _network.DetectUdpLeakAsync(ip);
                await Dispatcher.InvokeAsync(() =>
                {
                    if (gen != _probeGeneration) return;
                    _udpReport = udp;
                    RenderAvailabilityAndLeaks();
                    FinishSubtask(gen);
                });
            });

            if (!string.IsNullOrEmpty(ip))
            {
                var report = await _network.FetchClaudeRiskAsync(ip, locHint);
                if (gen != _probeGeneration) return;
                _riskReport = report;
                var cc = string.IsNullOrEmpty(report.CountryCode) ? initCC : report.CountryCode;
                _trustResult = TrustEvaluation.Evaluate(
                    ip, cc, report.RawTrustScore, report.IsResidential,
                    report.IsVpn, report.IsProxy, report.IsTor, report.IsAbuser);
                _riskLoading = false;

                var richGeo = string.Join(" · ", new[] { report.Country, report.Region, report.City, report.Isp }.Where(s => !string.IsNullOrWhiteSpace(s)));
                if (!string.IsNullOrEmpty(richGeo) && richGeo.Length > _claudeCard.GeoSummary.Length)
                {
                    _claudeCard.GeoSummary = richGeo;
                    RenderHeroCards();
                }
                if (string.IsNullOrEmpty(_claudeCard.CountryCode) && !string.IsNullOrEmpty(report.CountryCode))
                    _claudeCard.CountryCode = report.CountryCode;

                var locLabel = !string.IsNullOrEmpty(report.City) ? $"{report.Country} {report.City}" : report.Country;
                var nextHist = IPHistoryStore.Record(ip, cc ?? "", locLabel, _history);
                if (nextHist.Count != _history.Count || (nextHist.Count > 0 && _history.Count > 0 && nextHist[0].Timestamp != _history[0].Timestamp))
                {
                    _history = nextHist;
                    IPHistoryStore.Save(_history);
                    RenderHistory();
                }
                RenderPurityAndRisk();
                RenderCliAndHostAudit();
                RenderClashStandardAndRepair();
            }
            else
            {
                _riskReport = null;
                _trustResult = TrustEvaluation.Evaluate(null, null, null, null, null, null, null, null);
                _riskLoading = false;
                RenderPurityAndRisk();
            }

            FinishSubtask(gen);
        }

        private async Task RunHostAuditProbeAsync(int gen)
        {
            var tAudit = _audit.AuditAsync();
            var tNet = _audit.GetNetblockStatusAsync();
            await Task.WhenAll(tAudit, tNet);
            if (gen != _probeGeneration) return;

            _hostAudit = tAudit.Result;
            _envFindings = CLIEnvAudit.Evaluate(_hostAudit.SettingsEnv);
            if (!string.IsNullOrEmpty(_hostAudit.ActiveProxyDigest))
                _lastProxyDigest = _hostAudit.ActiveProxyDigest;
            _hostAuditLoading = false;
            _netblock = tNet.Result;
            RenderCliAndHostAudit();
            RenderClashStandardAndRepair();
            FinishSubtask(gen);
        }

        private void FinishSubtask(int gen)
        {
            if (gen != _probeGeneration) return;
            _activeTasks = Math.Max(0, _activeTasks - 1);
            if (_activeTasks == 0) _lastCheckedAt = DateTime.Now;
            RenderHeaderAndBanners();
            EvaluateAlertsAndTray();
        }

        private string EffectiveClaudeCountryCode =>
            !string.IsNullOrEmpty(_riskReport?.CountryCode) ? _riskReport!.CountryCode.ToUpperInvariant()
            : (!string.IsNullOrEmpty(_claudeCard.CountryCode) ? _claudeCard.CountryCode.ToUpperInvariant() : "");

        private string TargetRepairTimezone
        {
            get
            {
                var exact = (_riskReport?.Timezone ?? "").Trim();
                if (!string.IsNullOrEmpty(exact) && RegionHelper.ResolveTimeZone(exact) != null)
                    return exact;
                var cc = EffectiveClaudeCountryCode;
                if (RegionHelper.MultiTimezoneCountries.Contains(cc))
                    return "";
                return RegionHelper.RepresentativeTimezones.TryGetValue(cc, out var rep) ? rep : "";
            }
        }

        private OverallHealth ComputeOverallHealth()
        {
            var tzVerdict = TimezoneCheck.Evaluate(_hostAudit.LocalTimezone, _riskReport?.Timezone, EffectiveClaudeCountryCode);
            var bLang = LanguageCheck.EvaluateBrowser(_hostAudit.DefaultBrowserName, _hostAudit.BrowserAcceptLanguages, EffectiveClaudeCountryCode);
            var mLang = LanguageCheck.EvaluateMachine(_hostAudit.PreferredLanguage, _hostAudit.Locale, bLang.Level == CheckLevel.Ok, EffectiveClaudeCountryCode);
            bool crit = !_hostAuditLoading && (!_hostAudit.ProxyAlive || !_hostAudit.TunUp || string.IsNullOrEmpty(_claudeCard.Ip));
            bool warn = (!_hostAuditLoading && (!_hostAudit.RulesPinned || !_hostAudit.Ipv6Off || tzVerdict.Level == CheckLevel.Warn || bLang.Level == CheckLevel.Warn || mLang.Level == CheckLevel.Warn))
                        || _envFindings.Count > 0;

            return OverallHealthHelper.Evaluate(
                isChecking: _activeTasks > 0 && _claudeCard.Loading,
                netblockActive: IsNetBlocked,
                isRestrictedRegion: _trustResult.IsRestricted,
                trustScore: _trustResult.Score,
                hasUdpLeak: _udpReport.IsLeaked,
                hasDnsLeak: _dnsReport.IsLeaked,
                hostCriticalFail: crit,
                hasWarnings: warn);
        }

        private void EvaluateAlertsAndTray()
        {
            var health = ComputeOverallHealth();
            string? trayAlert = null;
            if (!_hostAuditLoading || !_claudeCard.Loading)
            {
                var tzVerdict = TimezoneCheck.Evaluate(_hostAudit.LocalTimezone, _riskReport?.Timezone, EffectiveClaudeCountryCode);
                var (toNotify, nextKeys, barText) = AlertDecisionEngine.Evaluate(
                    _activeAlertKeys,
                    _lastConfirmedClaudeIp,
                    _claudeCard.Ip,
                    EffectiveClaudeCountryCode,
                    _claudeCard.GeoSummary,
                    _trustResult.IsRestricted,
                    _trustResult.RestrictedRegionName,
                    !_udpReport.Loading && _udpReport.IsLeaked,
                    !_dnsReport.Loading && _dnsReport.IsLeaked,
                    !_claudeCard.Loading && tzVerdict.Level == CheckLevel.Warn,
                    !_hostAuditLoading,
                    _hostAudit,
                    IsNetBlocked);

                _activeAlertKeys = nextKeys;
                trayAlert = barText;
                if (!string.IsNullOrEmpty(_claudeCard.Ip)) _lastConfirmedClaudeIp = _claudeCard.Ip;
                if (toNotify.Count > 0) OnSystemAlerts?.Invoke(toNotify);
            }
            OnTrayStateChanged?.Invoke(health, trayAlert);
        }

        // ---------------- UI Rendering ----------------

        private void RenderAll()
        {
            RenderStaticChrome();
            RenderHeaderAndBanners();
            RenderHeroCards();
            RenderPurityAndRisk();
            RenderAvailabilityAndLeaks();
            RenderCliAndHostAudit();
            RenderClashStandardAndRepair();
            RenderHistory();
        }

        private void RenderStaticChrome()
        {
            Title = "CCMonitor";
            AppTitleText.Text = "CCMonitor";
            BtnDismissBanner.Content = Tr("Dismiss", "关闭");
            BtnStatusLegend.ToolTip = Tr("Status legend", "状态说明");
            BtnLangLabel.Text = L10n.Current == AppLanguage.En ? "EN" : "中文";
            BtnLang.ToolTip = L10n.Current == AppLanguage.En ? "Switch to 简体中文" : "切换为 English";
            BtnThemeLabel.Text = L10n.AppearanceLabel(_appearanceMode);
            BtnTheme.ToolTip = Tr("Appearance: System / Dark / Light", "切换外观：跟随系统 / 暗色 / 亮色");
            BtnThemeIcon.Data = Geometry.Parse(_appearanceMode switch
            {
                AppearanceMode.System => "M12,2 A10,10 0 1 0 12,22 A10,10 0 1 0 12,2 Z M12,2 L12,22",
                AppearanceMode.Light => "M12,7 A5,5 0 1 0 12,17 A5,5 0 1 0 12,7 Z M12,2 L12,4 M12,20 L12,22 M4.9,4.9 L6.3,6.3 M17.7,17.7 L19.1,19.1 M2,12 L4,12 M20,12 L22,12 M4.9,19.1 L6.3,17.7 M17.7,6.3 L19.1,4.9",
                _ => "M21,12.8 A9,9 0 1 1 11.2,3 A7,7 0 0 0 21,12.8 Z"
            });

            BtnOpenClashVerge.Content = Tr("Open Clash Verge", "打开 Clash Verge");
            BtnNoSubRecheck.Content = Tr("Re-check", "重新检测");
            BtnStdOpenClash.Content = Tr("Open Clash Verge", "打开 Clash Verge");
            BtnRepairOpenClash.Content = Tr("Open Clash Verge", "打开 Clash Verge");

            ChinaCardTitle.Text = Tr("China Direct IPv4", "中国出口 IPv4");
            CfCardTitle.Text = Tr("Cloudflare Exit", "Cloudflare 出口 IP");
            ClaudeCardTitle.Text = Tr("Claude AI Exit", "Claude AI 出口 IP");
            var copyTip = Tr("Copy Exit IP", "复制出口 IP");
            BtnCopyChinaIp.ToolTip = copyTip;
            BtnCopyCfIp.ToolTip = copyTip;
            BtnCopyClaudeIp.ToolTip = copyTip;

            TrustCardTitle.Text = Tr("Trust Score", "信任评分");
            TrustScaleLow.Text = Tr("0 High Risk", "0 高危");
            TrustScaleHigh.Text = Tr("100 Trusted", "100 可信");
            RegionSupportLabel.Text = Tr("Claude Region", "Claude 支持地区");
            IpPropsCardTitle.Text = Tr("Exit IP Info", "出口 IP 属性");
            IpSecurityCardTitle.Text = Tr("IP Security", "IP 安全检测");

            AvailCardTitle.Text = Tr("Service Latency", "服务延迟");
            BtnPingRefresh.Content = Tr("Ping", "刷新");
            DnsCardTitle.Text = Tr("DNS Leak", "DNS 泄露");
            UdpCardTitle.Text = Tr("WebRTC / UDP Leak", "WebRTC / UDP 泄露");

            CliCardTitle.Text = Tr("Claude Code CLI", "Claude Code CLI");
            HostCardTitle.Text = Tr("Host Environment", "本机环境");

            StandardCardTitle.Text = Tr("Clash Anti-Leak Profile (6)", "Clash 分流方案（6 项）");
            StandardDescText.Text = Tr(
                "Configures fail-closed groups, STUN locks, Split-DNS & domestic bypass (backups in ~/.claude-cli-monitor/backups/).",
                "自动配置防直连逃逸、STUN 端口、Split-DNS 与国内分流（原配置备份至 ~/.claude-cli-monitor/backups/）。");

            RepairCardTitle.Text = Tr("Quick Fix (5 Steps)", "一键修复（5 项）");
            RepairDescText.Text = Tr(
                "Only fixes pending items; preserves proxy groups, custom rules & login credentials.",
                "仅处理「待修复」项，保留现有代理组、自定义规则与登录态。");
            RepairLogTitle.Text = Tr("Repair Log", "修复日志");
            BtnCopyRepairLog.Content = Tr("Copy", "复制");
            BtnClearRepairLog.Content = Tr("Clear", "清空");

            HistoryCardTitle.Text = Tr("Exit IP History (Local Only)", "出口 IP 历史（仅存本地）");
            BtnClearHistory.Content = Tr("Clear", "清除");

            Ipv6BannerText.Text = Tr(
                "Physical NIC IPv6 is enabled (or exit IP is IPv6). Click Quick Fix to disable physical NIC IPv6.",
                "检测到物理网卡未关闭 IPv6（或当前出口为 IPv6），建议点击「一键修复」关闭物理网卡 IPv6。");
        }

        private void RenderHeaderAndBanners()
        {
            var health = ComputeOverallHealth();
            var hColor = HealthColor(health);
            OverallPillText.Text = health.Title();
            OverallPillText.Foreground = new SolidColorBrush(hColor);
            OverallPill.Background = new SolidColorBrush(Color.FromArgb(34, hColor.R, hColor.G, hColor.B));
            OverallPill.BorderBrush = new SolidColorBrush(Color.FromArgb(72, hColor.R, hColor.G, hColor.B));

            if (_lastCheckedAt.HasValue)
            {
                var sentinelStatus = SentinelEnabled
                    ? Tr("Sentinel on", "哨兵运行中")
                    : Tr("Sentinel off", "哨兵已暂停");
                HeaderSubtitleText.Text = $"{LocalizedTriggerReason()} · {_lastCheckedAt.Value:HH:mm:ss} · {sentinelStatus}";
            }
            else
            {
                HeaderSubtitleText.Text = Tr(
                    "Checking network & host…",
                    "正在检测网络与本机环境…");
            }

            BtnSentinelLabel.Text = SentinelEnabled
                ? Tr("Sentinel On ▾", "哨兵开启 ▾")
                : Tr("Sentinel Off ▾", "哨兵暂停 ▾");
            if (SentinelEnabled)
            {
                var em = _darkMode ? Color.FromRgb(52, 211, 153) : Color.FromRgb(5, 150, 105);
                BtnSentinel.Background = new SolidColorBrush(Color.FromArgb(_darkMode ? (byte)32 : (byte)26, 16, 185, 129));
                BtnSentinel.BorderBrush = new SolidColorBrush(Color.FromArgb(76, 16, 185, 129));
                BtnSentinel.Foreground = new SolidColorBrush(em);
            }
            else
            {
                BtnSentinel.Background = (Brush)FindResource("PillBg");
                BtnSentinel.BorderBrush = (Brush)FindResource("PillBorder");
                BtnSentinel.Foreground = (Brush)FindResource("TextSecondary");
            }

            BtnMaskIpLabel.Text = _maskIps
                ? Tr("IP Hidden", "已隐藏 IP")
                : Tr("Hide IP", "隐藏 IP");

            BtnNetblockLabel.Text = IsNetBlocked
                ? Tr("Restore CLI", "恢复 CLI 联网")
                : Tr("Cut CLI Net", "切断 CLI 联网");
            BtnNetblock.Background = new SolidColorBrush(IsNetBlocked ? Color.FromArgb(220, 234, 88, 12) : Color.FromArgb(220, 220, 38, 38));
            BtnNetblock.BorderBrush = new SolidColorBrush(IsNetBlocked ? Color.FromArgb(100, 253, 186, 116) : Color.FromArgb(100, 252, 165, 165));
            BtnNetblock.IsEnabled = !_netblock.Busy && !_fixBusy;

            var tzVerdict = TimezoneCheck.Evaluate(_hostAudit.LocalTimezone, _riskReport?.Timezone, EffectiveClaudeCountryCode);
            var repairItems = RepairPlanBuilder.Build(_hostAudit, TargetRepairTimezone, tzVerdict.Level == CheckLevel.Warn, null, tzVerdict.CannotAutoAlign);
            int pendingFixes = repairItems.Count(x => x.NeedsFix);
            bool canFix = !_hostAuditLoading && pendingFixes > 0 && !_fixBusy && !_netblock.Busy && !_standardBusy;

            if (!_hostAuditLoading && pendingFixes == 0 && _repairLogs.Count > 0 && !_fixBusy)
            {
                _repairLogs.Clear();
                RenderRepairLogs();
            }

            BtnOneClickFixLabel.Text = _fixBusy
                ? Tr("Fixing…", "修复中…")
                : (pendingFixes > 0 ? Tr($"Quick Fix ({pendingFixes})", $"一键修复 ({pendingFixes})") : Tr("Quick Fix", "一键修复"));
            BtnOneClickFix.IsEnabled = canFix;
            if (canFix)
            {
                BtnOneClickFix.Background = new SolidColorBrush(Color.FromArgb(215, 37, 99, 235));
                BtnOneClickFix.BorderBrush = new SolidColorBrush(Color.FromArgb(95, 147, 197, 253));
                BtnOneClickFix.Foreground = Brushes.White;
            }
            else
            {
                BtnOneClickFix.Background = (Brush)FindResource("PillBg");
                BtnOneClickFix.BorderBrush = (Brush)FindResource("PillBorder");
                BtnOneClickFix.Foreground = (Brush)FindResource("TextSecondary");
            }

            BtnRunFixInline.Content = _fixBusy
                ? Tr("Fixing…", "修复中…")
                : (pendingFixes > 0 ? Tr($"Run Fix ({pendingFixes})", $"执行修复 ({pendingFixes})") : Tr("All Ready ✓", "全部就绪 ✓"));
            BtnRunFixInline.IsEnabled = canFix;

            BtnRefreshLabel.Text = _activeTasks > 0 ? Tr("Checking…", "检测中…") : Tr("Re-check", "重新检测");
            BtnRefresh.IsEnabled = !_fixBusy && _activeTasks == 0;

            bool showNoSub = !_hostAuditLoading && _hostAudit.ClashStandard.NoActiveProfile;
            if (showNoSub)
            {
                bool noImported = _hostAudit.ClashStandard.SubscriptionCount == 0;
                NoSubBannerTitle.Text = noImported
                    ? Tr("No Subscription in Clash Verge", "Clash Verge 未导入订阅")
                    : Tr("No Subscription Selected", "Clash Verge 未选中订阅");
                NoSubBannerBody.Text = noImported
                    ? Tr("Routing, 15 pinned domains, and STUN rules won't work until you import and select a subscription in Clash Verge.",
                         "当前无代理订阅，分流、域名与 STUN 规则均无法生效。请先在 Clash Verge 导入并选中订阅。")
                    : Tr("No subscription is selected, so kernel rules are empty. Select one in Clash Verge first.",
                         "当前未选中订阅，内核规则为空。请先在 Clash Verge 选中一个订阅。");
                var inlineHint = noImported
                    ? Tr("Import & select a subscription in Clash Verge first.", "请先在 Clash Verge 导入并选中订阅，规则才能生效。")
                    : Tr("Select an active subscription in Clash Verge first.", "请先在 Clash Verge 选中一个订阅，规则才能生效。");
                StandardNoSubHintText.Text = inlineHint;
                RepairNoSubHintText.Text = inlineHint;
                NoSubBannerCard.Visibility = Visibility.Visible;
                StandardNoSubHint.Visibility = Visibility.Visible;
                RepairNoSubHint.Visibility = Visibility.Visible;
            }
            else
            {
                NoSubBannerCard.Visibility = Visibility.Collapsed;
                StandardNoSubHint.Visibility = Visibility.Collapsed;
                RepairNoSubHint.Visibility = Visibility.Collapsed;
            }

            if (_trustResult.IsRestricted && !string.IsNullOrEmpty(_trustResult.RestrictedRegionName))
            {
                RestrictedBannerText.Text = Tr(
                    $"⚠ Claude exit is in a restricted region ({_trustResult.RestrictedRegionName}). Switch proxy nodes first.",
                    $"⚠ Claude 出口位于受限地区（{_trustResult.RestrictedRegionName}），请先切换代理节点。");
                RestrictedBannerCard.Visibility = Visibility.Visible;
            }
            else
            {
                RestrictedBannerCard.Visibility = Visibility.Collapsed;
            }

            bool hasV6 = IPMasker.IsIPv6(_claudeCard.Ip) || IPMasker.IsIPv6(_cfCard.Ip) || (!_hostAuditLoading && !_hostAudit.Ipv6Off);
            Ipv6BannerCard.Visibility = hasV6 ? Visibility.Visible : Visibility.Collapsed;
        }

        private static void UpdateCountryBadge(Border badge, TextBlock codeText, EndpointIPCardState state)
        {
            var cc = (state.CountryCode ?? "").Trim().ToUpperInvariant();
            if (!state.Loading && cc.Length == 2)
            {
                codeText.Text = cc;
                badge.Visibility = Visibility.Visible;
            }
            else
            {
                badge.Visibility = Visibility.Collapsed;
            }
        }

        private void RenderHeroCards()
        {
            var checking = Tr("Checking…", "检测中…");
            var noData = Tr("Unreachable", "获取失败");

            UpdateCountryBadge(ChinaCountryBadge, ChinaCountryCodeText, _chinaCard);
            ChinaIpText.Text = _chinaCard.Loading ? checking : IPMasker.Mask(_chinaCard.Ip, _maskIps);
            ChinaGeoText.Text = _chinaCard.Loading
                ? Tr("Probing domestic direct split…", "正在探测国内直连分流…")
                : (string.IsNullOrEmpty(_chinaCard.GeoSummary) ? noData : _chinaCard.GeoSummary);

            UpdateCountryBadge(CfCountryBadge, CfCountryCodeText, _cfCard);
            CfIpText.Text = _cfCard.Loading ? checking : IPMasker.Mask(_cfCard.Ip, _maskIps);
            CfGeoText.Text = _cfCard.Loading
                ? Tr("Probing general proxy exit…", "正在探测通用代理出口…")
                : (string.IsNullOrEmpty(_cfCard.GeoSummary) ? noData : _cfCard.GeoSummary);

            UpdateCountryBadge(ClaudeCountryBadge, ClaudeCountryCodeText, _claudeCard);
            ClaudeIpText.Text = _claudeCard.Loading ? checking : IPMasker.Mask(_claudeCard.Ip, _maskIps);
            ClaudeGeoText.Text = _claudeCard.Loading
                ? Tr("Probing Claude handshake exit…", "正在探测 Claude 握手出口…")
                : (string.IsNullOrEmpty(_claudeCard.GeoSummary) ? noData : _claudeCard.GeoSummary);
        }

        private void RenderPurityAndRisk()
        {
            var tColor = TierColor(_trustResult.Tier);
            TrustScoreNumber.Text = _trustResult.Score?.ToString() ?? "—";
            TrustScoreNumber.Foreground = new SolidColorBrush(tColor);
            TrustBadgeText.Text = (_riskLoading && _claudeCard.Loading) ? Tr("Scoring", "评分中") : _trustResult.BadgeText;
            TrustBadgeText.Foreground = new SolidColorBrush(tColor);
            TrustBadge.Background = new SolidColorBrush(Color.FromArgb(34, tColor.R, tColor.G, tColor.B));
            TrustBadge.BorderBrush = new SolidColorBrush(Color.FromArgb(72, tColor.R, tColor.G, tColor.B));
            TrustCaptionText.Text = _trustResult.Caption;
            UpdateTrustThumbPosition();

            var cc = EffectiveClaudeCountryCode;
            var unknown = Tr("Unknown", "未知");
            var regColor = _trustResult.IsRestricted
                ? LevelColor(CheckLevel.Danger)
                : (string.IsNullOrEmpty(cc) ? LevelColor(CheckLevel.Neutral) : LevelColor(CheckLevel.Ok));
            RegionSupportText.Text = _trustResult.IsRestricted
                ? Tr("Restricted", "受限区域")
                : (string.IsNullOrEmpty(cc) ? unknown : Tr($"Supported ({cc})", $"支持 ({cc})"));
            RegionSupportText.Foreground = new SolidColorBrush(regColor);
            RegionSupportBadge.Background = new SolidColorBrush(Color.FromArgb(34, regColor.R, regColor.G, regColor.B));
            RegionSupportBadge.BorderBrush = new SolidColorBrush(Color.FromArgb(72, regColor.R, regColor.G, regColor.B));

            var r = _riskReport;
            string? typeNote = !string.IsNullOrWhiteSpace(r?.CompanyType) ? $"({r!.CompanyType.ToUpperInvariant()})" : null;
            var propRows = new List<MetricRowSpec>
            {
                new(Tr("Country / Region", "国家 / 地区"),
                    string.IsNullOrEmpty(cc) ? unknown : $"{cc} · {(string.IsNullOrEmpty(r?.Country) ? RegionHelper.CountryDisplayName(cc) : r!.Country)}",
                    CheckLevel.Neutral, AsPill: false),
                new(Tr("City", "城市"),
                    string.Join(" · ", new[] { r?.Region, r?.City }.Where(s => !string.IsNullOrWhiteSpace(s))) is { Length: > 0 } city ? city : unknown,
                    CheckLevel.Neutral, AsPill: false),
                new(Tr("IP Type", "IP 属性"),
                    r?.IsResidential == true ? Tr("Residential", "住宅 IP") : (r?.IsResidential == false ? Tr("Datacenter", "机房 IP") : unknown),
                    r?.IsResidential == true ? CheckLevel.Ok : (r?.IsResidential == false ? CheckLevel.Warn : CheckLevel.Neutral),
                    AsPill: true, TrailingNote: typeNote),
                new("ASN", string.IsNullOrEmpty(r?.Asn) ? unknown : r!.Asn, CheckLevel.Neutral, AsPill: false, Monospace: true),
                new(Tr("ISP / Org", "运营商"),
                    !string.IsNullOrEmpty(r?.Organization) ? r!.Organization : (!string.IsNullOrEmpty(r?.Isp) ? r!.Isp : unknown),
                    CheckLevel.Neutral, AsPill: false)
            };
            SyncMetricRows(IpPropsList, propRows);

            var secRows = new List<MetricRowSpec>
            {
                MakeBoolRiskRow("VPN", r?.IsVpn, Tr("Yes", "是"), Tr("No", "否")),
                MakeBoolRiskRow(Tr("Proxy", "代理"), r?.IsProxy, Tr("Yes", "是"), Tr("No", "否")),
                MakeBoolRiskRow("Tor", r?.IsTor, Tr("Yes", "是"), Tr("No", "否")),
                MakeBoolRiskRow(Tr("Crawler", "爬虫"), r?.IsCrawler, Tr("Yes", "是"), Tr("No", "否")),
                MakeBoolRiskRow(Tr("Abuse", "滥用记录"), r?.IsAbuser, Tr("Flagged", "有"), Tr("None", "无"))
            };
            SyncMetricRows(IpSecurityList, secRows);
        }

        private void RenderAvailabilityAndLeaks()
        {
            var lang = L10n.Current;
            var availRows = new List<MetricRowSpec>();
            if (_availabilityLoading && _availability.Count == 0)
            {
                var pinging = Tr("Testing…", "测速中…");
                availRows.Add(new("api.anthropic.com", pinging, CheckLevel.Loading, AsPill: false));
                availRows.Add(new("claude.ai", pinging, CheckLevel.Loading, AsPill: false));
                availRows.Add(new("anthropic.com", pinging, CheckLevel.Loading, AsPill: false));
            }
            else
            {
                foreach (var item in _availability)
                {
                    if (item.RestrictedBlocked || !item.Reachable)
                    {
                        availRows.Add(new(item.Name, Tr("Blocked", "不可访问"), CheckLevel.Danger, AsPill: true));
                    }
                    else
                    {
                        int ms = item.LatencyMs ?? 0;
                        var lvl = ms < 250 ? CheckLevel.Ok : (ms < 500 ? CheckLevel.Info : CheckLevel.Warn);
                        var tag = ms < 500 ? Tr("OK", "正常") : Tr("Slow", "较慢");
                        availRows.Add(new(item.Name, tag, lvl, AsPill: true, TrailingNote: $"{ms} ms", Monospace: true));
                    }
                }
            }
            SyncMetricRows(AvailabilityList, availRows);

            var dnsRows = new List<MetricRowSpec>
            {
                new(Tr("Status", "状态"), _dnsReport.LocalizedStatusText(lang), _dnsReport.Level, AsPill: true),
                new("Fake-IP",
                    _dnsReport.TunnelFakeIPActive ? Tr("Active (198.18.*)", "正常 (198.18.*)") : Tr("Inactive", "未接管"),
                    _dnsReport.TunnelFakeIPActive ? CheckLevel.Ok : CheckLevel.Warn, AsPill: true),
                new(Tr("DNS Exit", "DNS 出口"),
                    string.IsNullOrEmpty(_dnsReport.ResolverIP) ? Tr("Unexposed", "未暴露") : IPMasker.Mask(_dnsReport.ResolverIP, _maskIps),
                    CheckLevel.Neutral, AsPill: false, Monospace: !string.IsNullOrEmpty(_dnsReport.ResolverIP))
            };
            if (!string.IsNullOrEmpty(_dnsReport.ResolverISP))
                dnsRows.Add(new(Tr("Resolver", "解析商"), _dnsReport.ResolverISP, CheckLevel.Neutral, AsPill: false));
            SyncMetricRows(DnsLeakList, dnsRows);

            var udpRows = new List<MetricRowSpec>
            {
                new(Tr("Status", "状态"), _udpReport.LocalizedStatusText(lang), _udpReport.Level, AsPill: true),
                new(Tr("UDP Exit", "UDP 出口"),
                    _udpReport.ExposedIPs.Count == 0 ? Tr("None", "无暴露") : string.Join(", ", _udpReport.ExposedIPs.Select(x => IPMasker.Mask(x, _maskIps))),
                    CheckLevel.Neutral, AsPill: false, Monospace: _udpReport.ExposedIPs.Count > 0),
                new(Tr("Note", "说明"), _udpReport.LocalizedDetail(lang), CheckLevel.Neutral, AsPill: false)
            };
            SyncMetricRows(UdpLeakList, udpRows);
        }

        private void RenderCliAndHostAudit()
        {
            var lang = L10n.Current;
            var cliRows = new List<MetricRowSpec>();
            var h = _hostAudit;
            if (_hostAuditLoading)
            {
                cliRows.Add(new(Tr("Local CLI Audit", "本地 CLI 体检"), Tr("Reading…", "读取中…"), CheckLevel.Loading, AsPill: false));
            }
            else
            {
                cliRows.Add(new(Tr("Version", "版本"),
                    h.CliFound ? (string.IsNullOrEmpty(h.CliVersion) ? Tr("Installed", "已安装") : h.CliVersion) : Tr("Not in PATH", "未找到 claude"),
                    h.CliFound ? CheckLevel.Ok : CheckLevel.Danger, AsPill: true));
                cliRows.Add(new(Tr("Channel", "安装渠道"), h.LocalizedInstallSource(lang), CheckLevel.Neutral, AsPill: false, Monospace: true));
                cliRows.Add(new(Tr("Conflicts", "多版本冲突"),
                    h.CliConflicts.Count == 0 ? Tr("None", "无冲突") : Tr($"{h.CliConflicts.Count} binaries", $"发现 {h.CliConflicts.Count} 份"),
                    h.CliConflicts.Count == 0 ? CheckLevel.Ok : CheckLevel.Warn, AsPill: true));
                cliRows.Add(new(Tr("Auth", "登录状态"),
                    h.CliLoggedIn ? (string.IsNullOrEmpty(h.CliAccountDisplay) ? Tr("Logged in", "已登录") : Tr($"Logged in · {h.CliAccountDisplay}", $"已登录 · {h.CliAccountDisplay}")) : Tr("Not logged in", "未登录"),
                    h.CliLoggedIn ? CheckLevel.Ok : CheckLevel.Neutral, AsPill: true));
                cliRows.Add(new(Tr("Net & Processes", "联网与进程"),
                    Tr($"{(IsNetBlocked ? "Blocked" : "Allowed")} · {h.CliRunningCount} running", $"{(IsNetBlocked ? "已断网" : "允许联网")} · {h.CliRunningCount} 个运行中"),
                    IsNetBlocked ? CheckLevel.Warn : CheckLevel.Ok, AsPill: true));
                cliRows.Add(new("userID / machineID", $"{SummarizeId(h.UserID)} · {SummarizeId(h.MachineID)}", CheckLevel.Neutral, AsPill: false, Monospace: true));
                cliRows.Add(new(Tr("Env Overrides", "环境变量覆盖"),
                    _envFindings.Count == 0 ? Tr("Clean", "无覆盖") : Tr($"{_envFindings.Count} active", $"{_envFindings.Count} 项覆盖"),
                    _envFindings.Count == 0 ? CheckLevel.Ok : CheckLevel.Warn, AsPill: true));
                foreach (var f in _envFindings)
                {
                    cliRows.Add(new($"  ↳ {f.Key}", f.DisplayValue, f.Level, AsPill: true));
                }
            }
            SyncMetricRows(CliAuditList, cliRows);

            var hostRows = new List<MetricRowSpec>();
            if (_hostAuditLoading)
            {
                hostRows.Add(new(Tr("Host Audit", "本机体检"), Tr("Reading…", "读取中…"), CheckLevel.Loading, AsPill: false));
            }
            else
            {
                var tzVerdict = TimezoneCheck.Evaluate(h.LocalTimezone, _riskReport?.Timezone, EffectiveClaudeCountryCode, lang);
                var bLang = LanguageCheck.EvaluateBrowser(h.DefaultBrowserName, h.BrowserAcceptLanguages, EffectiveClaudeCountryCode, lang);
                var mLang = LanguageCheck.EvaluateMachine(h.PreferredLanguage, h.Locale, bLang.Level == CheckLevel.Ok, EffectiveClaudeCountryCode, lang);

                hostRows.Add(new(Tr("Proxy Core", "代理内核"),
                    h.ProxyAlive ? Tr($"{h.ProxyName} Running", $"{h.ProxyName} 运行中") : Tr($"{h.ProxyName} Stopped", $"{h.ProxyName} 未运行"),
                    h.ProxyAlive ? CheckLevel.Ok : CheckLevel.Danger, AsPill: true));
                hostRows.Add(new("TUN",
                    h.TunUp ? Tr("Active (198.18.*)", "在线 (198.18.*)") : Tr("Offline", "未在线"),
                    h.TunUp ? CheckLevel.Ok : CheckLevel.Danger, AsPill: true));
                var rulesLevel = (h.RulesPinned && (h.LiveControllerConnected || h.ClashAuditSource == "tun-fallback"))
                    ? CheckLevel.Ok
                    : CheckLevel.Warn;
                hostRows.Add(new(Tr("Kernel & STUN Rules", "置顶与 STUN 规则"),
                    h.LocalizedRulesDetail(lang),
                    rulesLevel, AsPill: true));
                hostRows.Add(new(Tr("Timezone", "时区"),
                    $"{tzVerdict.Summary} ({h.LocalTimezone})",
                    tzVerdict.Level, AsPill: true));
                hostRows.Add(new(Tr("Browser Language", "浏览器语言"),
                    $"{bLang.Summary} · {h.DefaultBrowserName}",
                    bLang.Level, AsPill: true));
                hostRows.Add(new(Tr("OS Language", "系统语言"),
                    mLang.Summary,
                    mLang.Level, AsPill: true));
                hostRows.Add(new(Tr("Physical NIC IPv6", "物理网卡 IPv6"),
                    h.Ipv6Off ? Tr("Disabled", "已关闭") : Tr("Enabled", "未关闭"),
                    h.Ipv6Off ? CheckLevel.Ok : CheckLevel.Warn, AsPill: true));
                var vmLabel = h.LocalizedVmStatus(lang);
                hostRows.Add(new(Tr("Hardware & Fonts", "硬件与字体"),
                    h.CjkFonts.Count > 0 ? Tr($"{vmLabel} · {h.CjkFonts.Count} CJK fonts", $"{vmLabel} · {h.CjkFonts.Count} 款中文字体") : vmLabel,
                    h.IsVirtualMachine ? CheckLevel.Warn : CheckLevel.Info, AsPill: true));
            }
            SyncMetricRows(HostAuditList, hostRows);
        }

        private void RenderClashStandardAndRepair()
        {
            var lang = L10n.Current;
            var std = _hostAudit.ClashStandard;
            bool liveVerifiedFull = _hostAudit.LiveControllerConnected && std.IsFullyApplied;
            if (liveVerifiedFull)
            {
                StandardSummaryBadge.Text = Tr("6 / 6 Active in Kernel", "6 / 6 已在内核生效");
            }
            else if (!_hostAudit.LiveControllerConnected && _hostAudit.ClashAuditSource == "runtime-yaml")
            {
                StandardSummaryBadge.Text = Tr($"{std.EnabledCount} / 6 (Static · Unverified)", $"静态配置 {std.EnabledCount} / 6（未连上内核）");
            }
            else
            {
                StandardSummaryBadge.Text = Tr($"{std.EnabledCount} / 6 Active", $"已生效 {std.EnabledCount} / 6 项");
            }
            var stdColor = liveVerifiedFull ? LevelColor(CheckLevel.Ok) : LevelColor(CheckLevel.Warn);
            StandardSummaryBadge.Foreground = new SolidColorBrush(stdColor);
            StandardSummaryPill.Background = new SolidColorBrush(Color.FromArgb(34, stdColor.R, stdColor.G, stdColor.B));
            StandardSummaryPill.BorderBrush = new SolidColorBrush(Color.FromArgb(72, stdColor.R, stdColor.G, stdColor.B));

            BtnApplyStandard.IsEnabled = !_hostAuditLoading && !liveVerifiedFull && !_standardBusy && !_fixBusy && !_netblock.Busy;
            BtnApplyStandard.Content = _standardBusy
                ? Tr("Applying…", "正在部署…")
                : (liveVerifiedFull ? Tr("Active ✓", "已启用 ✓") : Tr("Apply Profile", "一键套用"));

            var pillars = std.GetPillars(lang);
            var stdSig = $"{lang}|{_darkMode}|" + string.Join(";", pillars.Select(p => $"{p.Id}:{p.Enabled}:{p.Subtitle}"));
            if (_lastStandardSig != stdSig)
            {
                _lastStandardSig = stdSig;
                StandardPillarsGrid.Children.Clear();
                foreach (var p in pillars)
                {
                    var c = p.Enabled ? LevelColor(CheckLevel.Ok) : LevelColor(CheckLevel.Warn);
                    var bd = new Border
                    {
                        CornerRadius = new CornerRadius(12),
                        Padding = new Thickness(11, 9, 11, 9),
                        Margin = new Thickness(4),
                        Background = (Brush)FindResource("SubtleFill"),
                        BorderBrush = new SolidColorBrush(Color.FromArgb(55, c.R, c.G, c.B)),
                        BorderThickness = new Thickness(0.9)
                    };
                    var row = new Grid();
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                    var iconBadge = new Border
                    {
                        Width = 18,
                        Height = 18,
                        CornerRadius = new CornerRadius(9),
                        Margin = new Thickness(0, 1, 9, 0),
                        VerticalAlignment = VerticalAlignment.Top,
                        Background = new SolidColorBrush(Color.FromArgb(38, c.R, c.G, c.B)),
                        Child = new TextBlock
                        {
                            Text = p.Enabled ? "✓" : "!",
                            FontSize = 11,
                            FontWeight = FontWeights.Bold,
                            Foreground = new SolidColorBrush(c),
                            HorizontalAlignment = HorizontalAlignment.Center,
                            VerticalAlignment = VerticalAlignment.Center
                        }
                    };
                    Grid.SetColumn(iconBadge, 0);

                    var sp = new StackPanel();
                    sp.Children.Add(new TextBlock
                    {
                        Text = p.Title,
                        FontSize = 12,
                        FontWeight = FontWeights.SemiBold,
                        Foreground = (Brush)FindResource("TextPrimary")
                    });
                    sp.Children.Add(new TextBlock
                    {
                        Text = p.Subtitle,
                        FontSize = 11,
                        Foreground = (Brush)FindResource("TextSecondary"),
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(0, 2.5, 0, 0)
                    });
                    Grid.SetColumn(sp, 1);

                    row.Children.Add(iconBadge);
                    row.Children.Add(sp);
                    bd.Child = row;
                    StandardPillarsGrid.Children.Add(bd);
                }
            }

            var tzVerdict = TimezoneCheck.Evaluate(_hostAudit.LocalTimezone, _riskReport?.Timezone, EffectiveClaudeCountryCode, lang);
            var repairItems = RepairPlanBuilder.Build(_hostAudit, TargetRepairTimezone, tzVerdict.Level == CheckLevel.Warn, lang, tzVerdict.CannotAutoAlign);
            var repairSig = $"{lang}|{_darkMode}|" + string.Join(";", repairItems.Select(i => $"{i.Id}:{i.NeedsFix}:{i.CannotAutoAlign}:{i.CurrentStatusText}:{i.ActionDetail}"));
            if (_lastRepairSig != repairSig)
            {
                _lastRepairSig = repairSig;
                RepairPlanList.Children.Clear();
                foreach (var item in repairItems)
                {
                    var c = item.NeedsFix
                        ? LevelColor(CheckLevel.Warn)
                        : (item.CannotAutoAlign ? LevelColor(CheckLevel.Neutral) : LevelColor(CheckLevel.Ok));
                    var bd = new Border
                    {
                        CornerRadius = new CornerRadius(12),
                        Padding = new Thickness(12, 10, 12, 10),
                        Margin = new Thickness(0, 0, 0, 7),
                        Background = (Brush)FindResource("SubtleFill"),
                        BorderBrush = (Brush)FindResource("CardBorder"),
                        BorderThickness = new Thickness(0.8)
                    };
                    var outer = new Grid();
                    outer.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                    outer.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                    var stepCircle = new Border
                    {
                        Width = 22,
                        Height = 22,
                        CornerRadius = new CornerRadius(11),
                        Margin = new Thickness(0, 1, 10, 0),
                        VerticalAlignment = VerticalAlignment.Top,
                        Background = new SolidColorBrush(Color.FromArgb(36, c.R, c.G, c.B)),
                        Child = new TextBlock
                        {
                            Text = item.Id.ToString(),
                            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                            FontSize = 11,
                            FontWeight = FontWeights.Bold,
                            Foreground = new SolidColorBrush(c),
                            HorizontalAlignment = HorizontalAlignment.Center,
                            VerticalAlignment = VerticalAlignment.Center
                        }
                    };
                    Grid.SetColumn(stepCircle, 0);

                    var body = new StackPanel();
                    var headerGrid = new Grid();
                    headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                    headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                    var titleWrap = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
                    titleWrap.Children.Add(new TextBlock
                    {
                        Text = item.Title,
                        FontSize = 12.5,
                        FontWeight = FontWeights.SemiBold,
                        VerticalAlignment = VerticalAlignment.Center
                    });
                    var privColor = item.RequiresAdmin ? LevelColor(CheckLevel.Info) : LevelColor(CheckLevel.Neutral);
                    titleWrap.Children.Add(CreateStatusPill(
                        item.RequiresAdmin ? Tr("UAC Admin", "需 UAC") : Tr("No Admin", "免密码"),
                        privColor,
                        new Thickness(8, 0, 0, 0)));
                    Grid.SetColumn(titleWrap, 0);

                    var statusPill = CreateStatusPill(item.CurrentStatusText, c, new Thickness(10, 0, 0, 0));
                    Grid.SetColumn(statusPill, 1);

                    headerGrid.Children.Add(titleWrap);
                    headerGrid.Children.Add(statusPill);

                    body.Children.Add(headerGrid);
                    body.Children.Add(new TextBlock
                    {
                        Text = item.ActionDetail,
                        FontSize = 11.5,
                        Foreground = (Brush)FindResource("TextSecondary"),
                        TextWrapping = TextWrapping.Wrap,
                        Margin = new Thickness(0, 4, 0, 0)
                    });
                    body.Children.Add(new TextBlock
                    {
                        Text = Tr($"Target: {item.TargetScope}", $"作用目标：{item.TargetScope}"),
                        FontFamily = new FontFamily("Cascadia Mono, Consolas, Microsoft YaHei UI"),
                        FontSize = 10.5,
                        Foreground = (Brush)FindResource("TextMuted"),
                        Margin = new Thickness(0, 3, 0, 0)
                    });
                    Grid.SetColumn(body, 1);

                    outer.Children.Add(stepCircle);
                    outer.Children.Add(body);
                    bd.Child = outer;
                    RepairPlanList.Children.Add(bd);
                }
            }
        }

        private void RenderHistory()
        {
            BtnClearHistory.Visibility = _history.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
            var histSig = $"{L10n.Current}|{_darkMode}|{_maskIps}|" + string.Join(";", _history.Select(h => $"{h.Ip}:{h.Timestamp.ToUnixTimeSeconds()}"));
            if (_lastHistorySig == histSig) return;
            _lastHistorySig = histSig;

            HistoryList.Children.Clear();
            if (_history.Count == 0)
            {
                HistoryList.Children.Add(new TextBlock
                {
                    Text = Tr(
                        "No local exit IP history yet (recorded automatically after the first Claude exit probe).",
                        "暂无历史记录（完成首次 Claude 出口探测后自动记录本地快照）"),
                    FontSize = 12,
                    Foreground = (Brush)FindResource("TextSecondary")
                });
                return;
            }

            for (int i = 0; i < _history.Count; i++)
            {
                var e = _history[i];
                var grid = new Grid { Margin = new Thickness(0, 4, 0, 4) };
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                var leftWrap = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center, Margin = new Thickness(0, 0, 12, 0) };
                leftWrap.Children.Add(new TextBlock
                {
                    Text = $"{e.Timestamp.ToLocalTime():MM-dd HH:mm}",
                    FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                    FontSize = 12,
                    VerticalAlignment = VerticalAlignment.Center,
                    Foreground = i == 0 ? (Brush)FindResource("TextPrimary") : (Brush)FindResource("TextSecondary")
                });
                if (i == 0)
                {
                    leftWrap.Children.Add(CreateStatusPill(Tr("Current", "当前"), LevelColor(CheckLevel.Ok), new Thickness(8, 0, 0, 0)));
                }
                Grid.SetColumn(leftWrap, 0);

                var cc = (e.CountryCode ?? "").Trim().ToUpperInvariant();
                var ipMasked = IPMasker.Mask(e.Ip, _maskIps);
                var rightText = string.IsNullOrEmpty(e.Location)
                    ? $"{(cc.Length == 2 ? cc + "  " : "")}{ipMasked}"
                    : $"{(cc.Length == 2 ? cc + "  " : "")}{ipMasked}   {e.Location}";
                var right = new TextBlock
                {
                    Text = rightText,
                    FontFamily = new FontFamily("Cascadia Mono, Consolas, Microsoft YaHei UI"),
                    FontSize = 12,
                    TextAlignment = TextAlignment.Right,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    VerticalAlignment = VerticalAlignment.Center,
                    ToolTip = rightText
                };
                Grid.SetColumn(right, 1);

                grid.Children.Add(leftWrap);
                grid.Children.Add(right);
                HistoryList.Children.Add(grid);
            }
        }

        private static Border CreateStatusPill(string text, Color color, Thickness? margin = null)
        {
            return new Border
            {
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(9, 2.5, 9, 2.5),
                Margin = margin ?? new Thickness(0),
                Background = new SolidColorBrush(Color.FromArgb(34, color.R, color.G, color.B)),
                BorderBrush = new SolidColorBrush(Color.FromArgb(72, color.R, color.G, color.B)),
                BorderThickness = new Thickness(0.8),
                VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock
                {
                    Text = text,
                    FontSize = 11,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = new SolidColorBrush(color),
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    ToolTip = text
                }
            };
        }

        private void SyncMetricRows(Panel parent, List<MetricRowSpec> rows)
        {
            var sig = $"{_darkMode}|" + string.Join("||", rows.Select(r => $"{r.Label}|{r.Value}|{r.Level}|{r.AsPill}|{r.TrailingNote}|{r.Monospace}"));
            if (_metricRowSigs.TryGetValue(parent, out var prevSig) && prevSig == sig) return;
            _metricRowSigs[parent] = sig;

            var primaryBrush = (Brush)FindResource("TextPrimary");
            var secondaryBrush = (Brush)FindResource("TextSecondary");

            parent.Children.Clear();
            foreach (var row in rows)
            {
                var grid = new Grid { Margin = new Thickness(0, 4, 0, 4) };
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

                var lblTb = new TextBlock
                {
                    Text = row.Label,
                    FontSize = 12,
                    Foreground = secondaryBrush,
                    Margin = new Thickness(0, 0, 12, 0),
                    VerticalAlignment = VerticalAlignment.Center
                };
                Grid.SetColumn(lblTb, 0);

                bool usePill = row.AsPill && row.Level is CheckLevel.Ok or CheckLevel.Info or CheckLevel.Warn or CheckLevel.Danger;
                UIElement rightElement;
                if (usePill)
                {
                    var c = LevelColor(row.Level);
                    var pill = CreateStatusPill(row.Value, c);
                    if (!string.IsNullOrWhiteSpace(row.TrailingNote))
                    {
                        var wrap = new StackPanel
                        {
                            Orientation = Orientation.Horizontal,
                            HorizontalAlignment = HorizontalAlignment.Right,
                            VerticalAlignment = VerticalAlignment.Center
                        };
                        wrap.Children.Add(pill);
                        wrap.Children.Add(new TextBlock
                        {
                            Text = row.TrailingNote,
                            FontFamily = row.Monospace ? new FontFamily("Cascadia Mono, Consolas") : FontFamily,
                            FontSize = 11.5,
                            Foreground = secondaryBrush,
                            Margin = new Thickness(7, 0, 0, 0),
                            VerticalAlignment = VerticalAlignment.Center
                        });
                        rightElement = wrap;
                    }
                    else
                    {
                        pill.HorizontalAlignment = HorizontalAlignment.Right;
                        rightElement = pill;
                    }
                }
                else
                {
                    var valTb = new TextBlock
                    {
                        Text = row.Value,
                        FontFamily = row.Monospace ? new FontFamily("Cascadia Mono, Consolas, Microsoft YaHei UI") : FontFamily,
                        FontSize = 12,
                        FontWeight = row.Level == CheckLevel.Neutral ? FontWeights.Medium : FontWeights.Normal,
                        Foreground = row.Level == CheckLevel.Loading ? secondaryBrush : primaryBrush,
                        HorizontalAlignment = HorizontalAlignment.Stretch,
                        TextAlignment = TextAlignment.Right,
                        TextTrimming = TextTrimming.CharacterEllipsis,
                        VerticalAlignment = VerticalAlignment.Center,
                        ToolTip = row.Value
                    };
                    rightElement = valTb;
                }
                Grid.SetColumn(rightElement, 1);

                grid.Children.Add(lblTb);
                grid.Children.Add(rightElement);
                parent.Children.Add(grid);
            }
        }

        private MetricRowSpec MakeBoolRiskRow(string label, bool? hit, string hitText, string cleanText)
        {
            if (!hit.HasValue) return new MetricRowSpec(label, Tr("Unknown", "未知"), CheckLevel.Neutral, AsPill: false);
            return hit.Value
                ? new MetricRowSpec(label, hitText, CheckLevel.Danger, AsPill: true)
                : new MetricRowSpec(label, cleanText, CheckLevel.Ok, AsPill: true);
        }

        private static string SummarizeId(string raw)
        {
            if (string.IsNullOrWhiteSpace(raw)) return L10n.Tr("(Empty)", "（空）");
            return raw.Length > 18 ? $"{raw.Substring(0, 8)}…{raw.Substring(raw.Length - 6)}" : raw;
        }

        private static Color LevelColor(CheckLevel level) => level switch
        {
            CheckLevel.Ok => Color.FromRgb(34, 197, 94),
            CheckLevel.Info => Color.FromRgb(56, 189, 248),
            CheckLevel.Warn => Color.FromRgb(245, 158, 11),
            CheckLevel.Danger => Color.FromRgb(239, 68, 68),
            _ => Color.FromRgb(148, 163, 184)
        };

        private static Color TierColor(TrustTier tier) => tier switch
        {
            TrustTier.Safe => Color.FromRgb(34, 197, 94),
            TrustTier.Info => Color.FromRgb(132, 204, 22),
            TrustTier.Warn => Color.FromRgb(245, 158, 11),
            TrustTier.Danger => Color.FromRgb(239, 68, 68),
            _ => Color.FromRgb(148, 163, 184)
        };

        private static Color HealthColor(OverallHealth health) => health switch
        {
            OverallHealth.Safe => Color.FromRgb(34, 197, 94),
            OverallHealth.Checking => Color.FromRgb(56, 189, 248),
            OverallHealth.Warning => Color.FromRgb(245, 158, 11),
            OverallHealth.CliBlocked => Color.FromRgb(249, 115, 22),
            OverallHealth.Danger => Color.FromRgb(239, 68, 68),
            _ => Color.FromRgb(148, 163, 184)
        };

        private void ApplyThemeResources(bool dark)
        {
            if (dark)
            {
                Resources["BgPrimary"] = new SolidColorBrush(Color.FromRgb(17, 22, 33));
                Resources["CanvasBgBrush"] = new LinearGradientBrush(
                    new GradientStopCollection
                    {
                        new(Color.FromRgb(19, 25, 38), 0.0),
                        new(Color.FromRgb(15, 20, 31), 0.55),
                        new(Color.FromRgb(17, 24, 36), 1.0)
                    },
                    new Point(0, 0), new Point(1, 1));
                Resources["HeaderBg"] = new SolidColorBrush(Color.FromArgb(242, 23, 30, 44));
                Resources["CardBgBrush"] = new LinearGradientBrush(
                    new GradientStopCollection
                    {
                        new(Color.FromArgb(232, 29, 37, 54), 0.0),
                        new(Color.FromArgb(230, 24, 32, 48), 1.0)
                    },
                    new Point(0, 0), new Point(0, 1));
                Resources["PrimaryCardBgBrush"] = new LinearGradientBrush(
                    new GradientStopCollection
                    {
                        new(Color.FromArgb(232, 24, 44, 50), 0.0),
                        new(Color.FromArgb(230, 24, 34, 49), 1.0)
                    },
                    new Point(0, 0), new Point(1, 1));
                Resources["PrimaryCardBorder"] = new SolidColorBrush(Color.FromArgb(72, 16, 185, 129));
                Resources["CardBorder"] = new SolidColorBrush(Color.FromArgb(30, 255, 255, 255));
                Resources["SubtleFill"] = new SolidColorBrush(Color.FromArgb(16, 255, 255, 255));
                Resources["SubtleHoverFill"] = new SolidColorBrush(Color.FromArgb(30, 255, 255, 255));
                Resources["DividerBrush"] = new SolidColorBrush(Color.FromArgb(24, 255, 255, 255));
                Resources["PillBg"] = new SolidColorBrush(Color.FromArgb(24, 255, 255, 255));
                Resources["PillBorder"] = new SolidColorBrush(Color.FromArgb(38, 255, 255, 255));
                Resources["PillHoverBg"] = new SolidColorBrush(Color.FromArgb(40, 255, 255, 255));
                Resources["CountryBadgeBg"] = new SolidColorBrush(Color.FromArgb(38, 59, 130, 246));
                Resources["CountryBadgeFg"] = new SolidColorBrush(Color.FromRgb(147, 197, 253));
                Resources["TextPrimary"] = new SolidColorBrush(Color.FromRgb(241, 245, 249));
                Resources["TextSecondary"] = new SolidColorBrush(Color.FromRgb(148, 163, 184));
                Resources["TextMuted"] = new SolidColorBrush(Color.FromRgb(100, 116, 139));
                Resources["ScrollThumbBrush"] = new SolidColorBrush(Color.FromArgb(62, 148, 163, 184));
                Resources["ScrollThumbHoverBrush"] = new SolidColorBrush(Color.FromArgb(120, 148, 163, 184));
                Resources["ScrollThumbDragBrush"] = new SolidColorBrush(Color.FromArgb(170, 148, 163, 184));
                Resources["MenuBg"] = new SolidColorBrush(Color.FromArgb(248, 26, 34, 51));
                Resources["MenuBorder"] = new SolidColorBrush(Color.FromArgb(46, 255, 255, 255));
                Resources["MenuHoverBg"] = new SolidColorBrush(Color.FromArgb(36, 255, 255, 255));
            }
            else
            {
                Resources["BgPrimary"] = new SolidColorBrush(Color.FromRgb(238, 242, 247));
                Resources["CanvasBgBrush"] = new LinearGradientBrush(
                    new GradientStopCollection
                    {
                        new(Color.FromRgb(241, 245, 249), 0.0),
                        new(Color.FromRgb(234, 240, 247), 1.0)
                    },
                    new Point(0, 0), new Point(1, 1));
                Resources["HeaderBg"] = new SolidColorBrush(Color.FromArgb(244, 248, 250, 252));
                Resources["CardBgBrush"] = new LinearGradientBrush(
                    new GradientStopCollection
                    {
                        new(Color.FromArgb(248, 255, 255, 255), 0.0),
                        new(Color.FromArgb(245, 251, 253, 255), 1.0)
                    },
                    new Point(0, 0), new Point(0, 1));
                Resources["PrimaryCardBgBrush"] = new LinearGradientBrush(
                    new GradientStopCollection
                    {
                        new(Color.FromArgb(248, 240, 253, 249), 0.0),
                        new(Color.FromArgb(246, 255, 255, 255), 1.0)
                    },
                    new Point(0, 0), new Point(1, 1));
                Resources["PrimaryCardBorder"] = new SolidColorBrush(Color.FromArgb(90, 16, 185, 129));
                Resources["CardBorder"] = new SolidColorBrush(Color.FromArgb(24, 15, 23, 42));
                Resources["SubtleFill"] = new SolidColorBrush(Color.FromArgb(10, 15, 23, 42));
                Resources["SubtleHoverFill"] = new SolidColorBrush(Color.FromArgb(20, 15, 23, 42));
                Resources["DividerBrush"] = new SolidColorBrush(Color.FromArgb(20, 15, 23, 42));
                Resources["PillBg"] = new SolidColorBrush(Color.FromArgb(14, 15, 23, 42));
                Resources["PillBorder"] = new SolidColorBrush(Color.FromArgb(26, 15, 23, 42));
                Resources["PillHoverBg"] = new SolidColorBrush(Color.FromArgb(24, 15, 23, 42));
                Resources["CountryBadgeBg"] = new SolidColorBrush(Color.FromArgb(28, 37, 99, 235));
                Resources["CountryBadgeFg"] = new SolidColorBrush(Color.FromRgb(29, 78, 216));
                Resources["TextPrimary"] = new SolidColorBrush(Color.FromRgb(15, 23, 42));
                Resources["TextSecondary"] = new SolidColorBrush(Color.FromRgb(100, 116, 139));
                Resources["TextMuted"] = new SolidColorBrush(Color.FromRgb(148, 163, 184));
                Resources["ScrollThumbBrush"] = new SolidColorBrush(Color.FromArgb(72, 100, 116, 139));
                Resources["ScrollThumbHoverBrush"] = new SolidColorBrush(Color.FromArgb(130, 100, 116, 139));
                Resources["ScrollThumbDragBrush"] = new SolidColorBrush(Color.FromArgb(180, 100, 116, 139));
                Resources["MenuBg"] = new SolidColorBrush(Color.FromArgb(252, 255, 255, 255));
                Resources["MenuBorder"] = new SolidColorBrush(Color.FromArgb(30, 15, 23, 42));
                Resources["MenuHoverBg"] = new SolidColorBrush(Color.FromArgb(16, 15, 23, 42));
            }
            ApplyWindowTitleBarTheme(dark);
        }

        private void ShowActionBanner(string message)
        {
            ActionBannerText.Text = message;
            ActionBannerCard.Visibility = string.IsNullOrWhiteSpace(message) ? Visibility.Collapsed : Visibility.Visible;
        }

        private void UpdateTrustThumbPosition()
        {
            if (!_trustResult.Score.HasValue)
            {
                TrustGradientTrack.Opacity = 0.28;
                TrustThumbDot.Visibility = Visibility.Collapsed;
                return;
            }
            TrustGradientTrack.Opacity = 0.90;
            double width = TrustBarHost.ActualWidth;
            if (width <= 0)
            {
                TrustThumbDot.Visibility = Visibility.Collapsed;
                return;
            }
            double progress = Math.Clamp(_trustResult.Score.Value, 0, 100) / 100.0;
            double left = Math.Clamp(width * progress - 7.0, 0.0, Math.Max(0.0, width - 14.0));
            Canvas.SetLeft(TrustThumbDot, left);
            TrustThumbDot.Visibility = Visibility.Visible;
        }

        private void TrustBarHost_SizeChanged(object sender, SizeChangedEventArgs e) => UpdateTrustThumbPosition();

        private void RenderRepairLogs()
        {
            RepairLogList.Children.Clear();
            if (_repairLogs.Count == 0)
            {
                RepairLogCard.Visibility = Visibility.Collapsed;
                return;
            }
            var defaultBrush = (Brush)FindResource("TextSecondary");
            foreach (var line in _repairLogs)
            {
                Brush fg = defaultBrush;
                if (line.Contains('✗')) fg = new SolidColorBrush(LevelColor(CheckLevel.Danger));
                else if (line.Contains('⚠')) fg = new SolidColorBrush(LevelColor(CheckLevel.Warn));
                else if (line.Contains('✓')) fg = new SolidColorBrush(LevelColor(CheckLevel.Ok));

                RepairLogList.Children.Add(new TextBlock
                {
                    Text = line,
                    FontFamily = new FontFamily("Consolas, Microsoft YaHei UI"),
                    FontSize = 11,
                    Foreground = fg,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 1.5, 0, 1.5)
                });
            }
            RepairLogCard.Visibility = Visibility.Visible;
        }

        // ---------------- Button Handlers ----------------

        private void BtnStatusLegend_Click(object sender, RoutedEventArgs e)
        {
            var msg = Tr(
                "• Safe (Green): Tunnel active, rules pinned, no leaks, clean exit IP.\n" +
                "• At Risk (Amber): Non-critical issues (e.g. IPv6 enabled, timezone mismatch, missing rules or subscription).\n" +
                "• Critical (Red): Restricted region, UDP leak, proxy/TUN offline, or very low IP trust.\n" +
                "• CLI Blocked (Orange): Terminal Claude CLI network intentionally cut via Netblock.\n" +
                "• Checking (Blue): Running initial network and host diagnostics.",
                "• 环境安全（绿）：隧道在线、置顶规则生效、无泄漏且出口信誉良好。\n" +
                "• 存在风险（黄）：存在待优化项（如物理网卡 IPv6 未关、时区不符、缺置顶规则或未选订阅）。\n" +
                "• 高危阻断（红）：出口落入受限地区、UDP 泄漏、代理/TUN 掉线或 IP 信誉极低。\n" +
                "• CLI 已断网（橙）：已手动通过 Netblock 切断终端 Claude CLI 联网。\n" +
                "• 正在检测（蓝）：正在进行初始网络与本机审计。");
            MessageBox.Show(this, msg, Tr("Status Legend", "状态徽章说明"), MessageBoxButton.OK, MessageBoxImage.Information);
        }

        private void BtnSentinel_Click(object sender, RoutedEventArgs e)
        {
            var menu = new ContextMenu();
            var toggleItem = new MenuItem
            {
                Header = SentinelEnabled
                    ? Tr("Pause Real-time Sentinel", "暂停实时哨兵巡检")
                    : Tr("Resume Real-time Sentinel", "开启实时哨兵巡检")
            };
            toggleItem.Click += (_, _) => ToggleSentinel();
            menu.Items.Add(toggleItem);

            var hbText = _lastHeartbeatAt.HasValue
                ? Tr($"Last heartbeat: {_lastHeartbeatAt.Value:HH:mm:ss}", $"上次心跳：{_lastHeartbeatAt.Value:HH:mm:ss}")
                : Tr("Heartbeat interval: 15s", "后台巡检间隔：15 秒");
            menu.Items.Add(new MenuItem { Header = hbText, IsEnabled = false });
            menu.Items.Add(new Separator());

            var testNotif = new MenuItem { Header = Tr("Send Test Notification", "发送测试通知") };
            testNotif.Click += (_, _) => OnTestNotification?.Invoke();
            menu.Items.Add(testNotif);

            menu.PlacementTarget = BtnSentinel;
            menu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom;
            menu.IsOpen = true;
        }

        private void BtnOpenClashVerge_Click(object sender, RoutedEventArgs e)
        {
            if (!_audit.OpenClashVerge())
            {
                ShowActionBanner(Tr(
                    "Clash Verge executable not found. Please launch Clash Verge manually.",
                    "未找到 Clash Verge 程序路径，请手动打开 Clash Verge。"));
            }
        }

        private void BtnCopyRepairLog_Click(object sender, RoutedEventArgs e)
        {
            if (_repairLogs.Count == 0) return;
            Clipboard.SetText(string.Join(Environment.NewLine, _repairLogs));
            ShowActionBanner(Tr("Copied repair log", "已复制修复日志"));
        }

        private void BtnClearRepairLog_Click(object sender, RoutedEventArgs e)
        {
            _repairLogs.Clear();
            RenderRepairLogs();
        }

        private void BtnMaskIp_Click(object sender, RoutedEventArgs e)
        {
            _maskIps = !_maskIps;
            RenderAll();
        }

        public async void TriggerToggleNetblock()
        {
            if (_netblock.Busy || _fixBusy) return;
            bool enable = !IsNetBlocked;
            _netblock.Busy = true;
            ShowActionBanner(enable
                ? Tr("Cutting terminal Claude CLI network access…", "正在切断终端 Claude CLI 联网…")
                : Tr("Restoring terminal Claude CLI network access…", "正在恢复终端 Claude CLI 联网…"));
            RenderHeaderAndBanners();

            _netblock = await _audit.ToggleNetblockAsync(enable);
            ShowActionBanner(_netblock.Note);
            RenderAll();
            EvaluateAlertsAndTray();
        }

        private void BtnNetblock_Click(object sender, RoutedEventArgs e) => TriggerToggleNetblock();

        private async void BtnOneClickFix_Click(object sender, RoutedEventArgs e)
        {
            if (_fixBusy || _netblock.Busy || _standardBusy) return;
            var tzVerdict = TimezoneCheck.Evaluate(_hostAudit.LocalTimezone, _riskReport?.Timezone, EffectiveClaudeCountryCode);
            var pending = RepairPlanBuilder
                .Build(_hostAudit, TargetRepairTimezone, tzVerdict.Level == CheckLevel.Warn, null, tzVerdict.CannotAutoAlign)
                .Where(x => x.NeedsFix)
                .ToList();
            if (pending.Count == 0) return;

            var summaryLines = pending.Select(x =>
                $"• {x.Id}. {x.Title}" + (x.RequiresAdmin ? Tr(" [UAC Admin]", " [需 UAC 管理员]") : ""));
            var confirmMsg = Tr(
                $"Run Quick Fix for {pending.Count} pending item(s)?\n\n{string.Join("\n", summaryLines)}\n\nExisting proxy groups, custom rules, and Claude login credentials will be preserved.",
                $"确认执行以下 {pending.Count} 项一键修复？\n\n{string.Join("\n", summaryLines)}\n\n不会改动现有代理组、自定义规则与 Claude 登录态。");
            var choice = MessageBox.Show(this, confirmMsg, Tr("Confirm Quick Fix", "确认执行一键修复"), MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (choice != MessageBoxResult.Yes) return;

            _fixBusy = true;
            ShowActionBanner(Tr("Running Quick Fix & reloading live Mihomo kernel…", "正在执行一键修复并热重载运行态内核…"));
            RenderHeaderAndBanners();

            var logs = await _audit.RunOneClickFixAsync(TargetRepairTimezone);
            _fixBusy = false;
            _repairLogs = logs;
            RenderRepairLogs();
            ShowActionBanner(logs.LastOrDefault() ?? Tr("Quick Fix finished", "修复完成"));
            TriggerRefresh("postfix");
        }

        private void BtnRefresh_Click(object sender, RoutedEventArgs e) => TriggerRefresh("manual");

        private void BtnLang_Click(object sender, RoutedEventArgs e) => ToggleLanguage();

        private void BtnTheme_Click(object sender, RoutedEventArgs e)
        {
            _appearanceMode = _appearanceMode switch
            {
                AppearanceMode.System => AppearanceMode.Dark,
                AppearanceMode.Dark => AppearanceMode.Light,
                _ => AppearanceMode.System
            };
            _darkMode = L10n.ResolveEffectiveDarkMode(_appearanceMode);
            L10n.SaveSettings(L10n.Current, _appearanceMode);
            ApplyThemeResources(_darkMode);
            InvalidateRenderCache();
            RenderAll();
        }

        private void BtnDismissBanner_Click(object sender, RoutedEventArgs e) => ActionBannerCard.Visibility = Visibility.Collapsed;

        private void CopyIp(string? ip, string label)
        {
            if (string.IsNullOrWhiteSpace(ip)) return;
            Clipboard.SetText(ip);
            ShowActionBanner(Tr($"Copied {label}", $"已复制 {label}"));
        }

        private void BtnCopyChinaIp_Click(object sender, RoutedEventArgs e) => CopyIp(_chinaCard.Ip, Tr("China Direct IPv4", "中国出口 IPv4"));
        private void BtnCopyCfIp_Click(object sender, RoutedEventArgs e) => CopyIp(_cfCard.Ip, Tr("Cloudflare Exit IP", "Cloudflare 出口 IP"));
        private void BtnCopyClaudeIp_Click(object sender, RoutedEventArgs e) => CopyIp(_claudeCard.Ip, Tr("Claude AI Exit IP", "Claude AI 出口 IP"));

        private async void BtnPingRefresh_Click(object sender, RoutedEventArgs e)
        {
            if (_availabilityLoading) return;
            _availabilityLoading = true;
            BtnPingRefresh.IsEnabled = false;
            _availability = await _network.MeasureAvailabilityAsync(_trustResult.IsRestricted);
            _availabilityLoading = false;
            BtnPingRefresh.IsEnabled = true;
            RenderAvailabilityAndLeaks();
        }

        private async void BtnApplyStandard_Click(object sender, RoutedEventArgs e)
        {
            if (_standardBusy || _fixBusy || _netblock.Busy) return;
            _standardBusy = true;
            ShowActionBanner(Tr(
                "Deploying 6-Pillar Clash Gold Standard & reloading kernel…",
                "正在写入并重载内置 Clash 黄金标准分流防漏方案…"));
            RenderClashStandardAndRepair();

            var (ok, msg) = await _audit.ApplyClashStandardAsync();
            _standardBusy = false;
            ShowActionBanner(msg);
            if (ok) TriggerRefresh("poststandard");
            else RenderClashStandardAndRepair();
        }

        private void BtnClearHistory_Click(object sender, RoutedEventArgs e)
        {
            _history.Clear();
            IPHistoryStore.Clear();
            InvalidateRenderCache();
            RenderHistory();
        }
    }
}
