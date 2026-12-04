using System;
using System.Collections.Generic;
using System.Linq;
using System.Media;
using System.Threading;
using System.Windows;
using ClaudeCodeMonitor.Models;

namespace ClaudeCodeMonitor
{
    public partial class App : Application
    {
        private const string SingleInstanceMutexName = @"Local\CCMonitor_SingleInstance";
        private const string ActivateEventName = @"Local\CCMonitor_Activate";

        private Mutex? _singleInstanceMutex;
        private EventWaitHandle? _activateEvent;
        private ManualResetEvent? _shutdownSignal;
        private System.Windows.Forms.NotifyIcon? _trayIcon;
        private System.Drawing.Icon? _currentIconHandle;
        private MainWindow? _mainWindow;
        private OverallHealth? _lastTrayIconHealth;
        private bool? _lastTrayLightTaskbar;
        private string _lastTrayMenuSig = "";
        private bool _cleanedUp;

        private static string Tr(string en, string zh) => L10n.Tr(en, zh);

        protected override void OnStartup(StartupEventArgs e)
        {
            base.OnStartup(e);

            var settings = L10n.LoadSettings();
            if (!string.IsNullOrWhiteSpace(settings.Language))
            {
                L10n.Current = settings.Language.StartsWith("zh", StringComparison.OrdinalIgnoreCase)
                    ? AppLanguage.Zh
                    : AppLanguage.En;
            }

            _singleInstanceMutex = new Mutex(true, SingleInstanceMutexName, out bool createdNew);
            if (!createdNew)
            {
                bool signaled = false;
                try
                {
                    using var existingEvt = EventWaitHandle.OpenExisting(ActivateEventName);
                    signaled = existingEvt.Set();
                }
                catch { }

                if (!signaled)
                {
                    MessageBox.Show(
                        Tr("CCMonitor is already running in the system tray.", "CCMonitor 已在系统托盘运行中。"),
                        "CCMonitor",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                }
                _singleInstanceMutex.Dispose();
                _singleInstanceMutex = null;
                Shutdown();
                return;
            }

            StartSingleInstanceActivationListener();

            _mainWindow = new MainWindow();
            SetupTrayIcon();

            _mainWindow.OnTrayStateChanged = UpdateTrayAppearance;
            _mainWindow.OnSystemAlerts = DeliverAlerts;
            _mainWindow.OnTestNotification = ShowTestNotification;

            bool startMinimized = e.Args.Any(a => a.Equals("--background", StringComparison.OrdinalIgnoreCase));
            if (!startMinimized)
            {
                ShowPanel();
            }

            _mainWindow.StartMonitor();
        }

        private void StartSingleInstanceActivationListener()
        {
            try
            {
                _activateEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateEventName);
                _shutdownSignal = new ManualResetEvent(false);
                var handles = new WaitHandle[] { _activateEvent, _shutdownSignal };
                var t = new Thread(() =>
                {
                    try
                    {
                        while (WaitHandle.WaitAny(handles) == 0)
                        {
                            Dispatcher.BeginInvoke(ShowPanel);
                        }
                    }
                    catch { }
                })
                {
                    IsBackground = true,
                    Name = "CCMonitor-SingleInstanceListener"
                };
                t.Start();
            }
            catch { }
        }

        private void SetupTrayIcon()
        {
            _trayIcon = new System.Windows.Forms.NotifyIcon
            {
                Visible = true,
                Text = Tr("CCMonitor (Left-click: Panel, Right-click: Menu)", "CCMonitor（左键开面板 · 右键菜单）")
            };
            UpdateTrayAppearance(OverallHealth.Checking, null);

            _trayIcon.MouseClick += (_, args) =>
            {
                if (args.Button == System.Windows.Forms.MouseButtons.Left)
                {
                    Dispatcher.Invoke(TogglePanel);
                }
            };
            _trayIcon.BalloonTipClicked += (_, _) => Dispatcher.Invoke(ShowPanel);
            RebuildTrayMenu();
        }

        private void RebuildTrayMenu(bool force = false)
        {
            if (_trayIcon == null || _mainWindow == null) return;
            var sig = $"{L10n.Current}|{_mainWindow.SentinelEnabled}|{_mainWindow.IsNetBlocked}";
            if (!force && sig == _lastTrayMenuSig && _trayIcon.ContextMenuStrip != null) return;
            _lastTrayMenuSig = sig;

            var menu = new System.Windows.Forms.ContextMenuStrip();

            var openItem = new System.Windows.Forms.ToolStripMenuItem(
                Tr("Open Dashboard", "打开面板"));
            openItem.Click += (_, _) => Dispatcher.Invoke(ShowPanel);
            menu.Items.Add(openItem);

            var refreshItem = new System.Windows.Forms.ToolStripMenuItem(
                Tr("Re-check", "重新检测"));
            refreshItem.Click += (_, _) => Dispatcher.Invoke(() =>
            {
                ShowPanel();
                _mainWindow.TriggerRefresh("tray");
            });
            menu.Items.Add(refreshItem);

            var sentinelTitle = _mainWindow.SentinelEnabled
                ? Tr("Sentinel · On", "实时哨兵 · 开启")
                : Tr("Sentinel · Off", "实时哨兵 · 关闭");
            var sentinelItem = new System.Windows.Forms.ToolStripMenuItem(sentinelTitle);
            sentinelItem.Click += (_, _) => Dispatcher.Invoke(() =>
            {
                _mainWindow.ToggleSentinel();
                RebuildTrayMenu(force: true);
            });
            menu.Items.Add(sentinelItem);

            var netTitle = _mainWindow.IsNetBlocked
                ? Tr("Restore CLI Network", "恢复 CLI 联网")
                : Tr("Cut CLI Network", "切断 CLI 联网");
            var netItem = new System.Windows.Forms.ToolStripMenuItem(netTitle);
            netItem.Click += (_, _) => Dispatcher.Invoke(() => _mainWindow.TriggerToggleNetblock());
            menu.Items.Add(netItem);

            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());

            var langTitle = L10n.Current == AppLanguage.En
                ? "English → 切换简体中文"
                : "简体中文 → Switch to English";
            var langItem = new System.Windows.Forms.ToolStripMenuItem(langTitle);
            langItem.Click += (_, _) => Dispatcher.Invoke(() => _mainWindow.ToggleLanguage());
            menu.Items.Add(langItem);

            menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());

            var exitItem = new System.Windows.Forms.ToolStripMenuItem(
                Tr("Quit", "退出"));
            exitItem.Click += (_, _) => Dispatcher.Invoke(ExitApplication);
            menu.Items.Add(exitItem);

            var prevMenu = _trayIcon.ContextMenuStrip;
            _trayIcon.ContextMenuStrip = menu;
            prevMenu?.Dispose();
        }

        private void UpdateTrayAppearance(OverallHealth health, string? alertShort)
        {
            if (_trayIcon == null) return;
            bool lightTaskbar = L10n.IsSystemTaskbarLightTheme();
            if (_lastTrayIconHealth != health || _lastTrayLightTaskbar != lightTaskbar || _currentIconHandle == null)
            {
                var nextIcon = TrayIconRenderer.CreateStatusIcon(health, lightTaskbar);
                var prev = _currentIconHandle;
                _currentIconHandle = nextIcon;
                _trayIcon.Icon = nextIcon;
                _lastTrayIconHealth = health;
                _lastTrayLightTaskbar = lightTaskbar;
                prev?.Dispose();
            }

            string suffix = health == OverallHealth.CliBlocked
                ? Tr(" · CLI Blocked", " · 断网保护")
                : (!string.IsNullOrEmpty(alertShort) ? $" · {alertShort}" : $" · {health.Title()}");
            var tip = $"CCMonitor{suffix}";
            var clampedTip = tip.Length > 63 ? tip.Substring(0, 63) : tip;
            if (_trayIcon.Text != clampedTip)
            {
                _trayIcon.Text = clampedTip;
            }
            RebuildTrayMenu();
        }

        private void DeliverAlerts(List<SystemAlertEvent> alerts)
        {
            if (_trayIcon == null || alerts.Count == 0) return;
            bool critical = alerts.Any(a => a.Critical);
            if (critical) SystemSounds.Hand.Play();
            else SystemSounds.Asterisk.Play();

            var top = alerts.FirstOrDefault(a => a.Critical) ?? alerts[0];
            _trayIcon.ShowBalloonTip(
                6000,
                top.Title,
                top.Body,
                critical ? System.Windows.Forms.ToolTipIcon.Error : System.Windows.Forms.ToolTipIcon.Warning);
        }

        private void ShowTestNotification()
        {
            if (_trayIcon == null) return;
            SystemSounds.Asterisk.Play();
            _trayIcon.ShowBalloonTip(
                4500,
                Tr("CCMonitor Notification Ready", "CCMonitor 系统通知正常"),
                Tr("Background sentinel alerts will appear here when proxy, IP, or leak risks occur.",
                   "当代理掉线、出口切区或发生 DNS/UDP 泄漏时，系统告警会第一时间推送到这里。"),
                System.Windows.Forms.ToolTipIcon.Info);
        }

        private void TogglePanel()
        {
            if (_mainWindow == null) return;
            if (_mainWindow.IsVisible && _mainWindow.WindowState != WindowState.Minimized && _mainWindow.IsActive)
            {
                _mainWindow.Hide();
            }
            else
            {
                ShowPanel();
            }
        }

        private void ShowPanel()
        {
            if (_mainWindow == null) return;
            if (!_mainWindow.IsVisible) _mainWindow.Show();
            if (_mainWindow.WindowState == WindowState.Minimized) _mainWindow.WindowState = WindowState.Normal;
            _mainWindow.Activate();
            _mainWindow.Topmost = true;
            _mainWindow.Topmost = false;
            _mainWindow.Focus();
        }

        private void CleanupResources()
        {
            if (_cleanedUp) return;
            _cleanedUp = true;

            try { _shutdownSignal?.Set(); } catch { }
            if (_trayIcon != null)
            {
                try
                {
                    _trayIcon.Visible = false;
                    var menu = _trayIcon.ContextMenuStrip;
                    _trayIcon.ContextMenuStrip = null;
                    menu?.Dispose();
                    _trayIcon.Dispose();
                }
                catch { }
                _trayIcon = null;
            }
            try { _currentIconHandle?.Dispose(); } catch { }
            _currentIconHandle = null;

            try { _activateEvent?.Dispose(); } catch { }
            _activateEvent = null;
            try { _shutdownSignal?.Dispose(); } catch { }
            _shutdownSignal = null;

            if (_singleInstanceMutex != null)
            {
                try { _singleInstanceMutex.ReleaseMutex(); } catch { }
                try { _singleInstanceMutex.Dispose(); } catch { }
                _singleInstanceMutex = null;
            }
        }

        protected override void OnExit(ExitEventArgs e)
        {
            CleanupResources();
            base.OnExit(e);
        }

        private void ExitApplication()
        {
            if (_mainWindow != null)
            {
                _mainWindow.AllowExplicitClose = true;
                _mainWindow.Close();
            }
            CleanupResources();
            Shutdown();
        }
    }
}
