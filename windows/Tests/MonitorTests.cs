using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using ClaudeCodeMonitor;
using ClaudeCodeMonitor.Models;
using ClaudeCodeMonitor.Services;
using Xunit;

namespace CCMonitor.Tests
{
    public sealed class MonitorModelsTests
    {
        [Fact]
        public void OverallHealth_PrioritizesNetblockThenDangerThenWarningThenSafe()
        {
            Assert.Equal(OverallHealth.CliBlocked, OverallHealthHelper.Evaluate(true, true, true, 0, true, true, true, true));
            Assert.Equal(OverallHealth.Checking, OverallHealthHelper.Evaluate(true, false, false, null, false, false, false, false));
            Assert.Equal(OverallHealth.Danger, OverallHealthHelper.Evaluate(false, false, true, 99, false, false, false, false));
            Assert.Equal(OverallHealth.Danger, OverallHealthHelper.Evaluate(false, false, false, 99, true, false, false, false));
            Assert.Equal(OverallHealth.Danger, OverallHealthHelper.Evaluate(false, false, false, 20, false, false, false, false));
            Assert.Equal(OverallHealth.Warning, OverallHealthHelper.Evaluate(false, false, false, 90, false, true, false, false));
            Assert.Equal(OverallHealth.Warning, OverallHealthHelper.Evaluate(false, false, false, 60, false, false, false, false));
            Assert.Equal(OverallHealth.Safe, OverallHealthHelper.Evaluate(false, false, false, 95, false, false, false, false));
        }

        [Fact]
        public void TrustEvaluation_HandlesRestrictedAndEstimatedScores()
        {
            var restricted = TrustEvaluation.Evaluate("1.2.3.4", "CN", 98, true, false, false, false, false, AppLanguage.En);
            Assert.True(restricted.IsRestricted);
            Assert.Equal(0, restricted.Score);
            Assert.Equal(TrustTier.Danger, restricted.Tier);

            var purest = TrustEvaluation.Evaluate("198.51.100.42", "US", 100, true, false, false, false, false, AppLanguage.Zh);
            Assert.False(purest.IsRestricted);
            Assert.Equal(100, purest.Score);
            Assert.Equal(TrustTier.Safe, purest.Tier);

            var est = TrustEvaluation.Evaluate("1.2.3.4", "JP", null, true, false, false, false, false, AppLanguage.En);
            Assert.True(est.IsEstimated);
            Assert.Equal(88, est.Score);
        }

        [Fact]
        public void TimezoneCheck_MultiTimezoneCountryWithoutExactTzRefusesAutoAlign()
        {
            var v = TimezoneCheck.Evaluate("Eastern Standard Time", "", "US", AppLanguage.En);
            Assert.Equal(CheckLevel.Neutral, v.Level);
            Assert.True(v.CannotAutoAlign);
            Assert.Contains("Exact Exit TZ Unavailable", v.Summary);

            var matched = TimezoneCheck.Evaluate("Pacific Standard Time", "America/Los_Angeles", "US", AppLanguage.En);
            Assert.Equal(CheckLevel.Ok, matched.Level);
            Assert.False(matched.CannotAutoAlign);

            var mainland = TimezoneCheck.Evaluate("China Standard Time", "America/Los_Angeles", "US", AppLanguage.Zh);
            Assert.Equal(CheckLevel.Warn, mainland.Level);
            Assert.Contains("不推荐使用中国大陆时区", mainland.Summary);
        }

        [Fact]
        public void RepairPlanBuilder_HandlesNoSubscriptionAndCannotAutoAlign()
        {
            var snap = new HostCLIAuditSnapshot
            {
                ProxyAlive = true,
                TunUp = true,
                Ipv6Off = false,
                RulesPinned = false,
                LiveControllerConnected = true,
                ClashStandard = new ClashStandardStatus
                {
                    NoActiveProfile = true,
                    SubscriptionCount = 0
                }
            };

            var items = RepairPlanBuilder.Build(snap, "", false, AppLanguage.En, timezoneCannotAutoAlign: true);
            Assert.Equal(5, items.Count);
            Assert.False(items[1].NeedsFix);
            Assert.True(items[1].CannotAutoAlign);
            Assert.Equal("No Subscription", items[1].CurrentStatusText);

            Assert.False(items[2].NeedsFix);
            Assert.True(items[2].CannotAutoAlign);

            Assert.False(items[3].NeedsFix);
            Assert.True(items[3].CannotAutoAlign);
            Assert.Equal("Cannot Auto-Align", items[3].CurrentStatusText);

            Assert.True(items[4].NeedsFix); // IPv6 enabled
        }

        [Fact]
        public void AlertDecisionEngine_EmitsNoSubscriptionIpv6AndRulesMissingWarnings()
        {
            var snap = new HostCLIAuditSnapshot
            {
                ProxyAlive = true,
                TunUp = true,
                RulesPinned = false,
                Ipv6Off = false,
                ClashStandard = new ClashStandardStatus
                {
                    NoActiveProfile = true,
                    SubscriptionCount = 0
                }
            };

            var (toNotify, nextKeys, trayText) = AlertDecisionEngine.Evaluate(
                new HashSet<string>(), null, "198.51.100.42", "US", "US",
                false, null, false, false, false, true, snap, false, AppLanguage.En);

            Assert.Contains("warning:ipv6_on", nextKeys);
            Assert.Contains("warning:no_clash_profile", nextKeys);
            Assert.Equal(2, toNotify.Count);
            Assert.False(string.IsNullOrEmpty(trayText));

            // When subscription exists but rules are unpinned
            snap.ClashStandard.NoActiveProfile = false;
            var (_, nextKeys2, _) = AlertDecisionEngine.Evaluate(
                new HashSet<string>(), null, "198.51.100.42", "US", "US",
                false, null, false, false, false, true, snap, false, AppLanguage.En);
            Assert.Contains("warning:rules_unpinned", nextKeys2);
        }

        [Fact]
        public void NetworkProbe_ExtractTimezoneFallsBackCleanly()
        {
            var fromInfo = NetworkProbeService.ExtractTimezone("{\"timezone\":\"America/New_York\"}", "{\"timezone\":\"America/Chicago\"}");
            Assert.Equal("America/New_York", fromInfo);

            var fromIpcom = NetworkProbeService.ExtractTimezone("{\"city\":\"NY\"}", "{\"status\":\"success\",\"timezone\":\"America/Chicago\"}");
            Assert.Equal("America/Chicago", fromIpcom);

            Assert.Equal("", NetworkProbeService.ExtractTimezone(null, "{}"));
        }

        [Fact]
        public void MaskerAndParsers_HandleIpv4Ipv6AndTrace()
        {
            Assert.Equal("198.51.*.*", IPMasker.Mask("198.51.100.42", true));
            Assert.Equal("2606:4700:*", IPMasker.Mask("2606:4700:4700::1111", true));
            Assert.False(PublicIPExtractor.IsPublicIPv4("198.18.0.1"));
            Assert.False(PublicIPExtractor.IsPublicIPv4("192.168.1.10"));
            Assert.True(PublicIPExtractor.IsPublicIPv4("198.51.100.42"));

            var (ip, loc) = TraceParser.Parse("fl=12f\nip=198.51.100.42\nloc=us\n");
            Assert.Equal("198.51.100.42", ip);
            Assert.Equal("US", loc);
        }
    }

    public sealed class WindowsAuditServiceTests
    {
        [Fact]
        public void IsShellRuntimeConfig_DetectsEmptyShellVsPopulatedConfig()
        {
            const string shell = "mode: rule\nproxies: []\nproxy-groups: []\nrules: []\n";
            Assert.True(WindowsAuditService.IsShellRuntimeConfig(shell));
            Assert.True(WindowsAuditService.IsShellRuntimeConfig("   "));

            const string valid = "mode: rule\nproxies:\n  - { name: Node1, type: ss }\nrules: []\n";
            Assert.False(WindowsAuditService.IsShellRuntimeConfig(valid));
        }

        [Fact]
        public void PatchRuntimeConfigFullPinnedRules_ExpandsInlineEmptyRulesWithoutDuplicates()
        {
            var tmpDir = Path.Combine(Path.GetTempPath(), "ccmonitor-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                var rtPath = Path.Combine(tmpDir, "clash-verge.yaml");
                File.WriteAllText(rtPath, "mode: direct\nproxies:\n  - { name: N1 }\nrules: [] # auto\ntun:\n  enable: true\n");

                var updated = WindowsAuditService.PatchRuntimeConfigFullPinnedRules(rtPath, "PROXY");
                var lines = updated.Split('\n');

                Assert.Equal(1, lines.Count(l => l.Trim() == "rules:"));
                Assert.DoesNotContain("rules: []", updated);
                Assert.Contains("mode: rule", updated);
                Assert.Contains("- DST-PORT,3478,PROXY", updated);
                Assert.Contains("- DOMAIN-SUFFIX,claude.ai,PROXY", updated);
                Assert.Contains("tun:", updated);
            }
            finally
            {
                try { Directory.Delete(tmpDir, true); } catch { }
            }
        }

        [Fact]
        public void NetblockRules_InsertDetectAndStripNativeAndNpmRulesOnInlineEmptyRules()
        {
            const string yaml = "mode: rule\nrules: []\n";
            var inserted = WindowsAuditService.InsertNetblockRule(yaml, "rules:", false);
            Assert.DoesNotContain("rules: []", inserted);
            Assert.Contains("PROCESS-NAME,claude.exe,REJECT", inserted);
            Assert.Contains("AND,((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,anthropic.com)),REJECT", inserted);
            Assert.Contains("AND,((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,claude.ai)),REJECT", inserted);
            Assert.Contains("AND,((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,claude.com)),REJECT", inserted);

            var stripped = WindowsAuditService.StripNetblockRules(inserted);
            Assert.DoesNotContain("claude.exe", stripped);
            Assert.DoesNotContain("node.exe", stripped);

            Assert.True(WindowsAuditService.LiveRulesContainNetblock(
                "{\"rules\":[{\"type\":\"AND\",\"payload\":\"((PROCESS-NAME,node.exe),(DOMAIN-SUFFIX,anthropic.com))\",\"proxy\":\"REJECT\"}]}"));
            Assert.True(WindowsAuditService.LiveRulesContainNetblock(
                "{\"rules\":[{\"type\":\"ProcessName\",\"payload\":\"claude.exe\",\"proxy\":\"REJECT\"}]}"));
            Assert.False(WindowsAuditService.LiveRulesContainNetblock(
                "{\"rules\":[{\"type\":\"DomainSuffix\",\"payload\":\"claude.ai\",\"proxy\":\"PROXY\"}]}"));
        }

        [Fact]
        public void InspectProfilesState_ParsesMissingEmptyAndActiveSubscriptions()
        {
            var tmpDir = Path.Combine(Path.GetTempPath(), "ccmonitor-prof-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tmpDir);
            try
            {
                var missing = WindowsAuditService.InspectProfilesState(tmpDir);
                Assert.Null(missing.HasActive);
                Assert.Equal(0, missing.SubscriptionCount);

                var prof = Path.Combine(tmpDir, "profiles.yaml");
                File.WriteAllText(prof, "current: null\nitems:\n  - uid: Merge\n    type: merge\n");
                var noSub = WindowsAuditService.InspectProfilesState(tmpDir);
                Assert.False(noSub.HasActive);
                Assert.Equal(0, noSub.SubscriptionCount);

                File.WriteAllText(prof, "current: r12345\nitems:\n  - uid: r12345\n    type: remote\n  - uid: l67890\n    type: local\n");
                var active = WindowsAuditService.InspectProfilesState(tmpDir);
                Assert.True(active.HasActive);
                Assert.Equal(2, active.SubscriptionCount);
            }
            finally
            {
                try { Directory.Delete(tmpDir, true); } catch { }
            }
        }

        [Fact]
        public void IsClaudeNodeCommandLine_MatchesOnlyClaudeCodeCli()
        {
            Assert.True(WindowsAuditService.IsClaudeNodeCommandLine(@"node.exe C:\Users\Dev\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js"));
            Assert.True(WindowsAuditService.IsClaudeNodeCommandLine("node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"));
            Assert.False(WindowsAuditService.IsClaudeNodeCommandLine(@"node.exe C:\app\server.js"));
            Assert.False(WindowsAuditService.IsClaudeNodeCommandLine(""));
        }

        [Fact]
        public void TrayIconRenderer_RendersCleanlyForDarkAndLightTaskbars()
        {
            foreach (OverallHealth h in Enum.GetValues(typeof(OverallHealth)))
            {
                using var darkIcon = TrayIconRenderer.CreateStatusIcon(h, forceLightTaskbar: false);
                using var lightIcon = TrayIconRenderer.CreateStatusIcon(h, forceLightTaskbar: true);
                Assert.Equal(32, darkIcon.Width);
                Assert.Equal(32, lightIcon.Width);
            }
        }
    }
}
