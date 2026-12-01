#!/bin/bash
# 独立沙盒测试：验证 cli-guard.sh 与 cli-netblock.py（不触碰真实 HOME 与本机 Clash）。
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
guard="$root/scripts/cli-guard.sh"
netpy="$root/scripts/cli-netblock.py"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

test -f "$guard"
test -f "$netpy"
bash -n "$guard"

clash="$work/home/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
chrome_prof="$work/home/Library/Application Support/Google/Chrome/Profile 2"
mkdir -p "$clash/profiles" "$chrome_prof" "$work/home/.claude" "$work/bin"

cat > "$work/home/Library/Application Support/Google/Chrome/Local State" << 'EOF'
{"profile":{"last_used":"Profile 2"}}
EOF
cat > "$chrome_prof/Preferences" << 'EOF'
{"intl":{"accept_languages":"en-US,en,zh-CN"}}
EOF

# 1. 构造沙盒 ~/.claude.json、~/.claude/settings.json 与假 claude 命令
cat > "$work/home/.claude.json" << 'EOF'
{
  "userID": "uid-demo-12345678",
  "machineID": "mid-demo-87654321",
  "oauthAccount": {
    "displayName": "DevCLI",
    "emailAddress": "dev@example.com"
  }
}
EOF

cat > "$work/home/.claude/settings.json" << 'EOF'
{
  "env": {
    "ANTHROPIC_API_KEY": "sk-ant-do-not-expose-me-9999",
    "ANTHROPIC_BASE_URL": "https://gateway.example.com/v1",
    "HTTPS_PROXY": "http://u:secret@127.0.0.1:7890"
  }
}
EOF

cat > "$work/bin/claude" << 'EOF'
#!/bin/bash
if [ "${1:-}" = "--version" ]; then
  echo "2.1.0 (Claude Code)"
  exit 0
fi
exit 0
EOF
chmod +x "$work/bin/claude"

cat > "$clash/clash-verge.yaml" << 'EOF'
mode: rule
proxy-groups:
  - name: US-Residential
    type: select
rules:
  - DOMAIN-SUFFIX,claude.ai,US-Residential
  - DST-PORT,3478,US-Residential
EOF

audit_json=$(HOME="$work/home" PATH="$work/bin:$PATH" CLI_MONITOR_SKIP_KEYCHAIN=1 bash "$guard" audit)
python3 -B - "$audit_json" << 'PY'
import json, sys
obj = json.loads(sys.argv[1])
assert obj["cliFound"] is True, obj
assert "2.1.0" in obj["cliVersion"], obj
assert obj["cliLoggedIn"] is True, obj
assert obj["cliAccountName"] == "DevCLI", obj
assert obj["cliAccountEmail"] == "dev@example.com", obj
assert obj["userID"] == "uid-demo-12345678", obj
assert obj["machineID"] == "mid-demo-87654321", obj
assert obj["rulesPinned"] is True, obj
assert obj["defaultBrowserName"] == "Chrome", obj
assert obj["browserAcceptLanguages"] == "en-US,en,zh-CN", obj
env_map = obj["settingsEnv"]
assert "ANTHROPIC_API_KEY" in env_map, env_map
assert "sk-ant-do-not-expose" not in sys.argv[1], sys.argv[1]
assert "secret@" not in sys.argv[1], sys.argv[1]
assert env_map["ANTHROPIC_BASE_URL"] == "https://gateway.example.com/v1"
PY

# 2. write-merge-rules：保留自有规则与断网标记，去重写入 13 域名 + 3 STUN 端口
cat > "$clash/profiles/Merge.yaml" << 'EOF'
profile:
  store-selected: true

prepend-rules:
  - PROCESS-NAME,claude,REJECT # claude-cli-monitor:netblock
  - PROCESS-PATH-REGEX,wechat,DIRECT
  - DOMAIN-SUFFIX,claude.ai,US-Residential
EOF

HOME="$work/home" bash "$guard" write-merge-rules
HOME="$work/home" bash "$guard" write-merge-rules

python3 -B - "$clash/profiles/Merge.yaml" << 'PY'
import pathlib, sys
lines = [l.strip() for l in pathlib.Path(sys.argv[1]).read_text().splitlines() if l.strip()]
i_nb = lines.index("- PROCESS-NAME,claude,REJECT # claude-cli-monitor:netblock")
i_ai = lines.index("- DOMAIN-SUFFIX,claude.ai,US-Residential")
i_an = lines.index("- DOMAIN-SUFFIX,anthropic.com,US-Residential")
i_st = lines.index("- DST-PORT,3478,US-Residential")
i_wx = lines.index("- PROCESS-PATH-REGEX,wechat,DIRECT")
assert i_nb < i_wx < i_st < i_ai < i_an, lines
assert lines.count("- DOMAIN-SUFFIX,claude.ai,US-Residential") == 1
assert lines.count("- DST-PORT,3478,US-Residential") == 1
assert "- DST-PORT,5349,US-Residential" in lines
assert "- DST-PORT,19302,US-Residential" in lines
PY

# 3. cli-netblock.py：on / off 对称且兼容无 Script.js 的纯 Merge.yaml 场景 + 有 Script.js 场景
cat > "$clash/profiles/Script.js" << 'EOF'
function main(config) {
  return config;
}
EOF

on_out=$(NET_ACTION=on NET_CLASH_DIR="$clash" NET_SKIP_API=1 NET_SOCK= python3 -B "$netpy")
printf '%s\n' "$on_out" | grep -qx 'blocked=1'
grep -q 'PROCESS-NAME,claude,REJECT' "$clash/profiles/Merge.yaml"
grep -q 'PROCESS-NAME,claude,REJECT' "$clash/clash-verge.yaml"
grep -q '^find-process-mode: strict' "$clash/clash-verge.yaml"

off_out=$(NET_ACTION=off NET_CLASH_DIR="$clash" NET_SKIP_API=1 NET_SOCK= python3 -B "$netpy")
printf '%s\n' "$off_out" | grep -qx 'blocked=0'
! grep -q 'PROCESS-NAME,claude,REJECT' "$clash/profiles/Merge.yaml"
! grep -q 'PROCESS-NAME,claude,REJECT' "$clash/clash-verge.yaml"

# 4. cli-netblock.py：跳过失效残留 Unix Socket
dead_sock="$work/dead.sock"
python3 -B - "$dead_sock" << 'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.bind(sys.argv[1])
s.close()
PY
python3 -B - "$root/scripts" "$dead_sock" << 'PY'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("cli_netblock", pathlib.Path(sys.argv[1]) / "cli-netblock.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
assert mod._socket_alive(sys.argv[2]) is False
assert mod._socket_alive(sys.argv[2] + ".missing") is False
PY

# 5. clash-standard.py / apply-standard：一键部署全套标准架构并用 JavaScriptCore 实跑验证生成的 Script.js
fresh_home="$work/fresh_home"
fresh_clash="$fresh_home/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
mkdir -p "$fresh_clash/profiles" "$fresh_home/.claude-cli-monitor"
cat > "$fresh_home/.claude-cli-monitor/custom-domains.json" << 'EOF'
[
  "internal-dev.example",
  "DOMAIN-SUFFIX,custom-direct.example,DIRECT"
]
EOF
cat > "$fresh_clash/verge.yaml" << 'EOF'
enable_tun_mode: false
enable_dns_settings: false
EOF
cat > "$fresh_clash/profiles/Merge.yaml" << 'EOF'
prepend-rules:
  - PROCESS-PATH-REGEX,wechatwebdevtools\.app,DIRECT
EOF
cat > "$fresh_clash/clash-verge.yaml" << 'EOF'
mode: rule
proxy-groups:
  - name: MyResidential
    type: select
    proxies:
      - US-Node-1
      - DIRECT
rules:
  - MATCH,MyResidential
EOF

std_out=$(HOME="$fresh_home" CLAUDE_STANDARD_NO_RESTART=1 bash "$guard" apply-standard)
printf '%s\n' "$std_out" | grep -q 'STANDARD:OK'
grep -q '^enable_tun_mode: true' "$fresh_clash/verge.yaml"
grep -q '^enable_dns_settings: true' "$fresh_clash/verge.yaml"
grep -q 'wechatwebdevtools' "$fresh_clash/profiles/Merge.yaml"
grep -q 'DST-PORT,3478,' "$fresh_clash/profiles/Merge.yaml"

# 用 osascript JavaScript 引擎真实执行生成的全局 Script.js，验证全部 6 大标准支柱
{
  cat "$fresh_clash/profiles/Script.js"
  cat << 'JS'
;
var sample = {
  mode: "direct",
  proxies: [{ name: "US-Node-1", type: "ss" }],
  "proxy-groups": [
    { name: "MyResidential", type: "select", proxies: ["US-Node-1", "DIRECT"] }
  ],
  rules: [
    "PROCESS-NAME,claude,REJECT",
    "PROCESS-PATH-REGEX,wechatwebdevtools\\.app,DIRECT",
    "DOMAIN-SUFFIX,claude.ai,DIRECT",
    "DOMAIN-SUFFIX,github.com,MyResidential"
  ],
  "sub-rules": {
    "sub1": ["DOMAIN-SUFFIX,claude.ai,DIRECT", "DOMAIN-SUFFIX,foo.com,DIRECT"]
  }
};
var out = main(sample, "test");
if (out.mode !== "rule") throw new Error("mode not forced to rule");
if (out["find-process-mode"] !== "strict") throw new Error("strict process mode not set when netblock active");
var myGrp = out["proxy-groups"].find(function(g){ return g.name === "MyResidential"; });
if (myGrp.proxies.indexOf("DIRECT") !== -1) throw new Error("DIRECT not stripped from primary group");
var claudeGrp = out["proxy-groups"].find(function(g){ return g.name === "Claude"; });
if (!claudeGrp) throw new Error("Fail-Closed Claude group missing");
var globalGrp = out["proxy-groups"].find(function(g){ return g.name === "GLOBAL"; });
if (!globalGrp || globalGrp.proxies.indexOf("DIRECT") !== -1) throw new Error("GLOBAL group unsafe");
if (!out.dns || out.dns["enhanced-mode"] !== "fake-ip") throw new Error("Split-DNS fake-ip missing");
if (!out.sniffer || out.sniffer.enable !== true) throw new Error("Sniffer missing");
if (!out["rule-providers"] || !out["rule-providers"].cncidr || !out["rule-providers"].direct) throw new Error("direct/cncidr providers missing");
if (out.rules[0] !== "PROCESS-NAME,claude,REJECT") throw new Error("netblock must be rule[0], got " + out.rules[0]);
var prependOnly = {
  mode: "rule",
  proxies: [{ name: "US-Node-1", type: "ss" }],
  "proxy-groups": [
    { name: "MyResidential", type: "select", proxies: ["US-Node-1"] }
  ],
  rules: ["DOMAIN-SUFFIX,example.com,MyResidential"],
  "prepend-rules": ["PROCESS-NAME,claude,REJECT"]
};
var outPre = main(prependOnly, "test");
if (outPre.rules[0] !== "PROCESS-NAME,claude,REJECT") throw new Error("prepend netblock dropped, got " + outPre.rules[0]);
var idxWechat = out.rules.indexOf("PROCESS-PATH-REGEX,wechatwebdevtools\\.app,DIRECT");
var idxStun = out.rules.indexOf("DST-PORT,3478,MyResidential");
var idxAnthropic = out.rules.findIndex(function(r){ return r.indexOf("DOMAIN-SUFFIX,anthropic.com,") === 0; });
var idxCn = out.rules.indexOf("DOMAIN-SUFFIX,cn,DIRECT");
var idxCncidr = out.rules.indexOf("RULE-SET,cncidr,DIRECT,no-resolve");
if (!(idxWechat > 0 && idxStun > idxWechat && idxCn > idxStun && idxCn > idxAnthropic && idxCncidr > idxCn)) {
  throw new Error("Rule priority order broken: " + JSON.stringify([idxWechat, idxStun, idxAnthropic, idxCn, idxCncidr]));
}
if (out["sub-rules"].sub1.length !== 1) throw new Error("Claude rule escaped in sub-rules");
if (out.rules.indexOf("DOMAIN-SUFFIX,internal-dev.example,DIRECT") === -1) throw new Error("custom-domains.json bare domain not merged");
if (out.rules.indexOf("DOMAIN-SUFFIX,custom-direct.example,DIRECT") === -1) throw new Error("custom-domains.json full rule not merged");
if (out.rules.indexOf("DOMAIN-SUFFIX,edns.ip-api.com,MyResidential") === -1) throw new Error("edns.ip-api.com not pinned to proxy");
console.log("JS_STANDARD_VERIFIED");
JS
} > "$work/verify_std.js"
osascript -l JavaScript "$work/verify_std.js" > "$work/verify_std.out" 2>&1
grep -qx 'JS_STANDARD_VERIFIED' "$work/verify_std.out"

echo "scripts-test OK"
