using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;

namespace ClaudeCodeMonitorSetup
{
    internal static class Program
    {
        private const string ExeName = "CCMonitor.exe";
        private const string UninstallKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\CCMonitor";
        private const string RunKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Run";

        private static bool _isZh = CultureInfo.InstalledUICulture.Name.StartsWith("zh", StringComparison.OrdinalIgnoreCase);
        private static string Tr(string en, string zh) => _isZh ? zh : en;
        private static string CurrentAppName => "CCMonitor";

        [STAThread]
        public static void Main(string[] args)
        {
            if (args.Any(a => a.Equals("--uninstall", StringComparison.OrdinalIgnoreCase)))
            {
                RunUninstaller();
                return;
            }

            var app = new Application();
            app.Run(BuildInstallerWindow());
        }

        private static Window BuildInstallerWindow()
        {
            var defaultInstallDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Programs",
                "CCMonitor");

            var win = new Window
            {
                Width = 560,
                Height = 415,
                ResizeMode = ResizeMode.NoResize,
                WindowStartupLocation = WindowStartupLocation.CenterScreen,
                Background = new SolidColorBrush(Color.FromRgb(14, 19, 32)),
                Foreground = new SolidColorBrush(Color.FromRgb(241, 245, 249)),
                FontFamily = new FontFamily("Segoe UI, Microsoft YaHei UI")
            };

            var root = new Grid { Margin = new Thickness(26) };
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            root.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            root.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // Header
            var header = new DockPanel { Margin = new Thickness(0, 0, 0, 18) };
            var btnLang = new Button
            {
                Width = 68,
                Height = 28,
                Background = new SolidColorBrush(Color.FromArgb(35, 255, 255, 255)),
                Foreground = Brushes.White,
                BorderThickness = new Thickness(0),
                VerticalAlignment = VerticalAlignment.Center
            };
            DockPanel.SetDock(btnLang, Dock.Right);
            header.Children.Add(btnLang);

            var headerLeft = new StackPanel { Orientation = Orientation.Horizontal };
            var badge = new Border
            {
                Width = 46,
                Height = 46,
                CornerRadius = new CornerRadius(12),
                Margin = new Thickness(0, 0, 14, 0),
                Background = new LinearGradientBrush(Color.FromRgb(56, 189, 248), Color.FromRgb(99, 102, 241), 45)
            };
            badge.Child = new TextBlock
            {
                Text = ">_",
                FontFamily = new FontFamily("Consolas"),
                FontSize = 18,
                FontWeight = FontWeights.Bold,
                Foreground = Brushes.White,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center
            };
            headerLeft.Children.Add(badge);

            var titleStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
            var titleTb = new TextBlock { FontSize = 19, FontWeight = FontWeights.Bold };
            var subTb = new TextBlock
            {
                FontSize = 12,
                Foreground = new SolidColorBrush(Color.FromRgb(148, 163, 184)),
                Margin = new Thickness(0, 3, 0, 0)
            };
            titleStack.Children.Add(titleTb);
            titleStack.Children.Add(subTb);
            headerLeft.Children.Add(titleStack);
            header.Children.Add(headerLeft);
            Grid.SetRow(header, 0);
            root.Children.Add(header);

            // Body Card
            var card = new Border
            {
                Background = new SolidColorBrush(Color.FromArgb(205, 24, 33, 54)),
                BorderBrush = new SolidColorBrush(Color.FromArgb(40, 255, 255, 255)),
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(18)
            };
            var body = new StackPanel();
            var dirLabel = new TextBlock
            {
                FontSize = 12,
                Foreground = new SolidColorBrush(Color.FromRgb(148, 163, 184)),
                Margin = new Thickness(0, 0, 0, 6)
            };
            body.Children.Add(dirLabel);

            var pathBox = new TextBox
            {
                Text = defaultInstallDir,
                FontSize = 12.5,
                Padding = new Thickness(10, 7, 10, 7),
                Background = new SolidColorBrush(Color.FromArgb(140, 15, 23, 42)),
                Foreground = Brushes.White,
                BorderBrush = new SolidColorBrush(Color.FromArgb(55, 255, 255, 255)),
                Margin = new Thickness(0, 0, 0, 14)
            };
            body.Children.Add(pathBox);

            var cbDesktop = new CheckBox
            {
                IsChecked = true,
                Foreground = Brushes.White,
                FontSize = 12.5,
                Margin = new Thickness(0, 0, 0, 8)
            };
            var cbAutostart = new CheckBox
            {
                IsChecked = true,
                Foreground = Brushes.White,
                FontSize = 12.5,
                Margin = new Thickness(0, 0, 0, 8)
            };
            var cbLaunch = new CheckBox
            {
                IsChecked = true,
                Foreground = Brushes.White,
                FontSize = 12.5,
                Margin = new Thickness(0, 0, 0, 12)
            };
            body.Children.Add(cbDesktop);
            body.Children.Add(cbAutostart);
            body.Children.Add(cbLaunch);

            var statusText = new TextBlock
            {
                FontSize = 11.5,
                Foreground = new SolidColorBrush(Color.FromRgb(148, 163, 184)),
                TextWrapping = TextWrapping.Wrap
            };
            body.Children.Add(statusText);
            card.Child = body;
            Grid.SetRow(card, 1);
            root.Children.Add(card);

            // Footer buttons
            var footer = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(0, 18, 0, 0)
            };
            var btnCancel = new Button
            {
                Width = 96,
                Height = 36,
                Margin = new Thickness(0, 0, 10, 0),
                Background = new SolidColorBrush(Color.FromArgb(35, 255, 255, 255)),
                Foreground = Brushes.White,
                BorderThickness = new Thickness(0)
            };
            btnCancel.Click += (_, _) => win.Close();

            var btnInstall = new Button
            {
                Width = 140,
                Height = 36,
                FontWeight = FontWeights.Bold,
                Background = new SolidColorBrush(Color.FromRgb(37, 99, 235)),
                Foreground = Brushes.White,
                BorderThickness = new Thickness(0)
            };

            void ApplyTexts()
            {
                win.Title = Tr("CCMonitor · Setup", "CCMonitor · 安装向导");
                btnLang.Content = _isZh ? "🌐 中文" : "🌐 EN";
                titleTb.Text = CurrentAppName;
                subTb.Text = Tr(
                    "Native Windows 10 / 11 (x64) Anti-Leak & Environment Monitor",
                    "Windows 10 / 11 (x64) 原生环境安全与防漏检测客户端");
                dirLabel.Text = Tr("Install Directory:", "安装目录：");
                cbDesktop.Content = Tr("Create Desktop shortcut", "创建桌面快捷方式");
                cbAutostart.Content = Tr("Launch in system tray at Windows sign-in (Recommended)", "开机自动在右下角系统托盘常驻巡检（推荐）");
                cbLaunch.Content = Tr("Launch CCMonitor after installation", "安装完成后立即启动 CCMonitor");
                statusText.Text = Tr(
                    "No Administrator rights required. Can be uninstalled anytime from Windows Apps & Features.",
                    "免管理员权限即可安装，支持随时在 Windows「应用和功能」中一键卸载。");
                btnCancel.Content = Tr("Cancel", "取消");
                btnInstall.Content = Tr("Install Now", "立即安装");
            }

            btnLang.Click += (_, _) =>
            {
                _isZh = !_isZh;
                ApplyTexts();
            };
            ApplyTexts();

            btnInstall.Click += async (_, _) =>
            {
                var targetDir = pathBox.Text.Trim();
                if (string.IsNullOrEmpty(targetDir)) return;

                btnInstall.IsEnabled = false;
                btnCancel.IsEnabled = false;
                btnLang.IsEnabled = false;
                btnInstall.Content = Tr("Installing…", "正在安装…");
                statusText.Text = Tr("Stopping old instances and extracting binary…", "正在停止旧进程并释放主程序文件…");
                statusText.Foreground = new SolidColorBrush(Color.FromRgb(56, 189, 248));

                bool desktop = cbDesktop.IsChecked == true;
                bool autostart = cbAutostart.IsChecked == true;
                bool launch = cbLaunch.IsChecked == true;

                try
                {
                    var installedExe = await Task.Run(() => PerformInstall(targetDir, desktop, autostart));
                    statusText.Text = Tr("✅ Installed successfully!", "✅ 安装成功！");
                    statusText.Foreground = new SolidColorBrush(Color.FromRgb(34, 197, 94));
                    if (launch)
                    {
                        Process.Start(new ProcessStartInfo { FileName = installedExe, UseShellExecute = true });
                    }
                    await Task.Delay(500);
                    win.Close();
                }
                catch (Exception ex)
                {
                    statusText.Text = Tr($"Installation failed: {ex.Message}", $"安装失败：{ex.Message}");
                    statusText.Foreground = new SolidColorBrush(Color.FromRgb(239, 68, 68));
                    btnInstall.IsEnabled = true;
                    btnCancel.IsEnabled = true;
                    btnLang.IsEnabled = true;
                    btnInstall.Content = Tr("Retry Install", "重试安装");
                }
            };

            footer.Children.Add(btnCancel);
            footer.Children.Add(btnInstall);
            Grid.SetRow(footer, 2);
            root.Children.Add(footer);

            win.Content = root;
            return win;
        }

        private static string PerformInstall(string targetDir, bool createDesktopShortcut, bool enableAutostart)
        {
            foreach (var procName in new[] { "CCMonitor", "ClaudeCodeMonitor" })
            {
                foreach (var p in Process.GetProcessesByName(procName))
                {
                    try { p.Kill(); p.WaitForExit(3000); } catch { }
                    finally { p.Dispose(); }
                }
            }

            Directory.CreateDirectory(targetDir);
            var targetExe = Path.Combine(targetDir, ExeName);

            using (var resStream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.gz"))
            {
                if (resStream == null)
                    throw new InvalidOperationException(Tr("Embedded installer payload missing", "安装包内嵌载荷缺失"));
                using var gz = new GZipStream(resStream, CompressionMode.Decompress);
                using var fs = new FileStream(targetExe, FileMode.Create, FileAccess.Write, FileShare.None);
                gz.CopyTo(fs);
            }

            var selfPath = Environment.ProcessPath;
            var uninstallExe = Path.Combine(targetDir, "Uninstall.exe");
            if (!string.IsNullOrEmpty(selfPath) && File.Exists(selfPath))
            {
                File.Copy(selfPath, uninstallExe, overwrite: true);
            }

            var appLabel = CurrentAppName;
            var startMenuDir = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
            CreateWindowsShortcut(Path.Combine(startMenuDir, $"{appLabel}.lnk"), targetExe, targetDir);

            if (createDesktopShortcut)
            {
                var desktopDir = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                CreateWindowsShortcut(Path.Combine(desktopDir, $"{appLabel}.lnk"), targetExe, targetDir);
            }

            using (var runKey = Registry.CurrentUser.CreateSubKey(RunKeyPath))
            {
                runKey?.DeleteValue("ClaudeCodeMonitor", false);
                if (enableAutostart)
                    runKey?.SetValue("CCMonitor", $"\"{targetExe}\" --background");
                else
                    runKey?.DeleteValue("CCMonitor", false);
            }

            using (var unKey = Registry.CurrentUser.CreateSubKey(UninstallKeyPath))
            {
                unKey?.SetValue("DisplayName", appLabel);
                unKey?.SetValue("DisplayIcon", targetExe);
                var asmVer = System.Reflection.Assembly.GetExecutingAssembly().GetName().Version;
                var displayVer = asmVer != null ? $"{asmVer.Major}.{asmVer.Minor}.{asmVer.Build}" : "1.0.4";
                unKey?.SetValue("DisplayVersion", displayVer);
                unKey?.SetValue("Publisher", "CCMonitor Contributors");
                unKey?.SetValue("InstallLocation", targetDir);
                unKey?.SetValue("UninstallString", $"\"{uninstallExe}\" --uninstall");
                unKey?.SetValue("NoModify", 1, RegistryValueKind.DWord);
                unKey?.SetValue("NoRepair", 1, RegistryValueKind.DWord);
            }

            return targetExe;
        }

        private static void CreateWindowsShortcut(string lnkPath, string targetExe, string workingDir)
        {
            var ps = $"$s=(New-Object -COM WScript.Shell).CreateShortcut('{lnkPath.Replace("'", "''")}'); " +
                     $"$s.TargetPath='{targetExe.Replace("'", "''")}'; " +
                     $"$s.WorkingDirectory='{workingDir.Replace("'", "''")}'; " +
                     $"$s.IconLocation='{targetExe.Replace("'", "''")},0'; " +
                     "$s.Save()";
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"{ps}\"",
                CreateNoWindow = true,
                UseShellExecute = false
            });
            p?.WaitForExit(5000);
        }

        private static void RunUninstaller()
        {
            var appLabel = CurrentAppName;
            if (MessageBox.Show(
                    Tr($"Are you sure you want to uninstall {appLabel}?", $"确定要卸载 {appLabel} 吗？"),
                    appLabel,
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question) != MessageBoxResult.Yes)
                return;

            foreach (var procName in new[] { "CCMonitor", "ClaudeCodeMonitor" })
            {
                foreach (var p in Process.GetProcessesByName(procName))
                {
                    try { p.Kill(); p.WaitForExit(3000); } catch { }
                    finally { p.Dispose(); }
                }
            }

            string? installDir = null;
            using (var unKey = Registry.CurrentUser.OpenSubKey(UninstallKeyPath))
            {
                installDir = unKey?.GetValue("InstallLocation") as string;
            }
            Registry.CurrentUser.DeleteSubKeyTree(UninstallKeyPath, false);
            using (var runKey = Registry.CurrentUser.OpenSubKey(RunKeyPath, writable: true))
            {
                runKey?.DeleteValue("CCMonitor", false);
                runKey?.DeleteValue("ClaudeCodeMonitor", false);
            }

            foreach (var label in new[] { "CCMonitor", "Claude Code Monitor", "Claude Code 环境检测器" })
            {
                var startLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), $"{label}.lnk");
                var deskLnk = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), $"{label}.lnk");
                if (File.Exists(startLnk)) File.Delete(startLnk);
                if (File.Exists(deskLnk)) File.Delete(deskLnk);
            }

            if (!string.IsNullOrEmpty(installDir) && Directory.Exists(installDir))
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/C ping 127.0.0.1 -n 2 > nul & rmdir /s /q \"{installDir}\"",
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
            }

            MessageBox.Show(
                Tr($"{appLabel} has been uninstalled.", $"{appLabel} 已成功卸载。"),
                appLabel,
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
    }
}
