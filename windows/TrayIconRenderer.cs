using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using ClaudeCodeMonitor.Models;

namespace ClaudeCodeMonitor
{
    public static class TrayIconRenderer
    {
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool DestroyIcon(IntPtr hIcon);

        public static Icon CreateStatusIcon(OverallHealth health, bool? forceLightTaskbar = null)
        {
            bool lightTaskbar = forceLightTaskbar ?? L10n.IsSystemTaskbarLightTheme();
            using var bmp = new Bitmap(32, 32);
            using (var g = Graphics.FromImage(bmp))
            {
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.Clear(Color.Transparent);

                Color normalShield = lightTaskbar
                    ? Color.FromArgb(30, 41, 59)   // Dark slate for light Windows taskbar
                    : Color.FromArgb(236, 242, 255);

                Color shieldColor = health switch
                {
                    OverallHealth.Danger => Color.FromArgb(239, 68, 68),
                    OverallHealth.Warning or OverallHealth.CliBlocked => Color.FromArgb(234, 138, 12),
                    _ => normalShield
                };

                Color dotColor = health switch
                {
                    OverallHealth.Safe => Color.FromArgb(34, 197, 94),
                    OverallHealth.Checking => Color.FromArgb(56, 189, 248),
                    OverallHealth.Warning or OverallHealth.CliBlocked => Color.FromArgb(249, 115, 22),
                    OverallHealth.Danger => Color.FromArgb(239, 68, 68),
                    _ => Color.Gray
                };

                using var shieldPath = new GraphicsPath();
                shieldPath.AddLines(new[]
                {
                    new PointF(16f, 2.5f),
                    new PointF(27.5f, 6.2f),
                    new PointF(27.5f, 16.0f),
                    new PointF(16f, 29.0f),
                    new PointF(4.5f, 16.0f),
                    new PointF(4.5f, 6.2f)
                });
                shieldPath.CloseFigure();

                using (var fill = new SolidBrush(Color.FromArgb(lightTaskbar ? 28 : 42, shieldColor)))
                {
                    g.FillPath(fill, shieldPath);
                }
                using (var pen = new Pen(shieldColor, 2.4f) { LineJoin = LineJoin.Round })
                {
                    g.DrawPath(pen, shieldPath);
                }

                // Draw `>_` CLI prompt inside shield
                using (var promptPen = new Pen(shieldColor, 2.4f) { StartCap = LineCap.Round, EndCap = LineCap.Round, LineJoin = LineJoin.Round })
                {
                    g.DrawLines(promptPen, new[]
                    {
                        new PointF(9.8f, 11.0f),
                        new PointF(14.2f, 14.8f),
                        new PointF(9.8f, 18.6f)
                    });
                    g.DrawLine(promptPen, 16.0f, 18.6f, 21.2f, 18.6f);
                }

                // Status badge dot at bottom-right
                var haloColor = lightTaskbar ? Color.FromArgb(235, 241, 245, 249) : Color.FromArgb(220, 15, 23, 42);
                using (var bgCut = new SolidBrush(haloColor))
                {
                    g.FillEllipse(bgCut, 19.5f, 19.5f, 11.5f, 11.5f);
                }
                using (var badge = new SolidBrush(dotColor))
                {
                    g.FillEllipse(badge, 21.0f, 21.0f, 8.5f, 8.5f);
                }

                if (health == OverallHealth.CliBlocked)
                {
                    using var barPen = new Pen(Color.White, 1.8f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
                    g.DrawLine(barPen, 23.0f, 25.2f, 27.5f, 25.2f);
                }
            }

            IntPtr hIcon = bmp.GetHicon();
            try
            {
                using var temp = Icon.FromHandle(hIcon);
                return (Icon)temp.Clone();
            }
            finally
            {
                DestroyIcon(hIcon);
            }
        }
    }
}
