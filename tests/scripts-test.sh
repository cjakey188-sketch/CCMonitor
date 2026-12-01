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
  - DOMAIN-SUFFIX,anthropic.com,US-Residential
  - DOMAIN-SUFFIX,challenges.cloudflare.com,US-Residential
  - DST-PORT,3478,US-Residential
  - DST-PORT,5349,US-Residential
  - DST-PORT,19302,US-Residential
EOF

audit_json=$(HOME="$work/home" PATH="$work/bin:$PATH" CLI_MONITOR_SKIP_KEYCHAIN=1 CLASH_NO_PROC_SCAN=1 CLASH_CTRL_SOCK= bash "$guard" audit)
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
assert obj["clashStandard"]["domainsPinned"] is True, obj
assert obj["clashStandard"]["stunPortsPinned"] is True, obj
assert obj["defaultBrowserName"] == "Chrome", obj
assert obj["browserAcceptLanguages"] == "en-US,en,zh-CN", obj
env_map = obj["settingsEnv"]
assert "ANTHROPIC_API_KEY" in env_map, env_map
assert "sk-ant-do-not-expose" not in sys.argv[1], sys.argv[1]
assert "secret@" not in sys.argv[1], sys.argv[1]
assert env_map["ANTHROPIC_BASE_URL"] == "https://gateway.example.com/v1"
PY

# 1b. 仅置顶 3478 缺少 5349/19302 时：域名应为 True、STUN 应为 False 且列出缺失端口
cat > "$clash/clash-verge.yaml" << 'EOF'
mode: rule
proxy-groups:
  - name: US-Residential
    type: select
rules:
  - DOMAIN-SUFFIX,claude.ai,US-Residential
  - DOMAIN-SUFFIX,anthropic.com,US-Residential
  - DOMAIN-SUFFIX,challenges.cloudflare.com,US-Residential
  - DST-PORT,3478,US-Residential
EOF
partial_json=$(HOME="$work/home" PATH="$work/bin:$PATH" CLI_MONITOR_SKIP_KEYCHAIN=1 CLASH_NO_PROC_SCAN=1 CLASH_CTRL_SOCK= bash "$guard" audit)
python3 -B - "$partial_json" << 'PY'
import json, sys
obj = json.loads(sys.argv[1])
assert obj["rulesPinned"] is False, obj
assert obj["clashStandard"]["domainsPinned"] is True, obj
assert obj["clashStandard"]["stunPortsPinned"] is False, obj
assert obj["clashStandard"]["missingStunPorts"] == ["5349", "19302"], obj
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

HOME="$work/home" CLASH_NO_PROC_SCAN=1 CLASH_CTRL_SOCK= bash "$guard" write-merge-rules
HOME="$work/home" CLASH_NO_PROC_SCAN=1 CLASH_CTRL_SOCK= bash "$guard" write-merge-rules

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

on_out=$(NET_ACTION=on NET_CLASH_DIR="$clash" NET_SKIP_API=1 NET_SOCK= CLASH_NO_PROC_SCAN=1 python3 -B "$netpy")
printf '%s\n' "$on_out" | grep -qx 'blocked=1'
grep -q 'PROCESS-NAME,claude,REJECT' "$clash/profiles/Merge.yaml"
grep -q 'PROCESS-NAME,claude,REJECT' "$clash/clash-verge.yaml"
grep -q '^find-process-mode: strict' "$clash/clash-verge.yaml"

off_out=$(NET_ACTION=off NET_CLASH_DIR="$clash" NET_SKIP_API=1 NET_SOCK= CLASH_NO_PROC_SCAN=1 python3 -B "$netpy")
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

std_out=$(HOME="$fresh_home" CLAUDE_STANDARD_NO_RESTART=1 CLASH_NO_PROC_SCAN=1 CLASH_CTRL_SOCK= bash "$guard" apply-standard)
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

# 6. 回归测试：解析带空格与连字符路径的 verge-mihomo 进程参数 (-d / -f / -ext-ctl-unix)
python3 -B - "$root/scripts" << 'PY'
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location("clash_standard", pathlib.Path(sys.argv[1]) / "clash-standard.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cmd = (
    "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo "
    "-d /Library/Application Support/io.github.clash-verge-rev.clash-verge-rev "
    "-f /Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/runtime/config.yaml "
    "-ext-ctl-unix /var/run/clash-verge-service/users/501/verge-mihomo.sock"
)
parsed = mod.parse_mihomo_cmdline(cmd)
assert str(parsed["config_path"]) == "/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/runtime/config.yaml", parsed
assert parsed["ext_ctl_unix"] == "/var/run/clash-verge-service/users/501/verge-mihomo.sock", parsed
PY

# 7. 回归测试：空壳 clash-verge.yaml (proxies: [] / rules: []) + profiles.yaml current: null 绝不误报生效，且备份去重
shell_home="$work/shell_home"
shell_clash="$shell_home/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
mkdir -p "$shell_clash/profiles"
cat > "$shell_clash/profiles.yaml" << 'EOF'
current: null
items: []
EOF
cat > "$shell_clash/clash-verge.yaml" << 'EOF'
mixed-port: 7897
external-controller-unix: /var/folders/xx/verge-mihomo.sock
proxies: []
proxy-groups: []
rules: []
EOF
cat > "$shell_clash/profiles/Merge.yaml" << 'EOF'
prepend-rules:
  - DST-PORT,3478,PROXY
  - DST-PORT,5349,PROXY
  - DST-PORT,19302,PROXY
  - DOMAIN-SUFFIX,claude.ai,PROXY
  - DOMAIN-SUFFIX,anthropic.com,PROXY
  - DOMAIN-SUFFIX,challenges.cloudflare.com,PROXY
EOF

shell_audit=$(HOME="$shell_home" CLI_MONITOR_SKIP_KEYCHAIN=1 CLASH_NO_PROC_SCAN=1 CLASH_CTRL_SOCK= bash "$guard" audit)
python3 -B - "$shell_audit" << 'PY'
import json, sys
obj = json.loads(sys.argv[1])
assert obj["rulesPinned"] is False, obj
assert obj["clashStandard"]["domainsPinned"] is False, obj
assert obj["clashStandard"]["stunPortsPinned"] is False, obj
assert obj["clashStandard"]["noActiveProfile"] is True, obj
assert obj["clashStandard"]["subscriptionCount"] == 0, obj
assert "尚未导入任何订阅" in obj["rulesDetail"], obj
PY

set +e
pending_out=$(HOME="$shell_home" CLAUDE_STANDARD_NO_RESTART=1 CLASH_NO_PROC_SCAN=1 CLASH_CTRL_SOCK= bash "$guard" apply-standard 2>&1)
pending_rc=$?
set -e
test "$pending_rc" -eq 2
printf '%s\n' "$pending_out" | grep -q '^STANDARD:PENDING_PROFILE:'
! printf '%s\n' "$pending_out" | grep -q '^STANDARD:OK'

# 连续运行两次 apply-standard，未变更文件不产生重复备份目录
set +e
HOME="$shell_home" CLAUDE_STANDARD_NO_RESTART=1 CLASH_NO_PROC_SCAN=1 CLASH_CTRL_SOCK= bash "$guard" apply-standard >/dev/null 2>&1
set -e
backup_cnt=$(find "$shell_home/.claude-cli-monitor/backups" -mindepth 1 -maxdepth 1 -type d | wc -l | tr -d ' ')
test "$backup_cnt" -eq 1

# fix_env 遇到无订阅空壳时诚实返回警告，绝不谎报「已生效 ✓」
set +e
fix_out=$(HOME="$shell_home" CLAUDE_FIX_SKIP_START=1 CLAUDE_FIX_SKIP_ADMIN=1 CLAUDE_STANDARD_NO_RESTART=1 CLASH_NO_PROC_SCAN=1 CLASH_CTRL_SOCK= bash "$guard" fix 2>&1)
fix_rc=$?
set -e
test "$fix_rc" -eq 2
printf '%s\n' "$fix_out" | grep -q 'FIX:⚠️'
! printf '%s\n' "$fix_out" | grep -q '已在内核生效 ✓'

# cli-netblock.py 遇到空壳配置必须拒绝热重载以免清空节点
set +e
nb_shell_out=$(NET_ACTION=on NET_CLASH_DIR="$shell_clash" NET_SKIP_API=1 NET_SOCK= CLASH_NO_PROC_SCAN=1 python3 -B "$netpy" 2>&1)
nb_shell_rc=$?
set -e
test "$nb_shell_rc" -eq 1
printf '%s\n' "$nb_shell_out" | grep -q '空壳'

# 8. 回归测试：真实 runtime/config.yaml 含 inline `rules: []` + 真实活跃 Unix 控制套接字热重载与复检
live_home="$work/live_home"
live_clash="$live_home/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
mkdir -p "$live_clash/profiles" "$live_clash/runtime"
cat > "$live_clash/profiles.yaml" << 'EOF'
current: sub123
EOF
# clash-verge.yaml 是空壳并指向过期路径
cat > "$live_clash/clash-verge.yaml" << 'EOF'
external-controller-unix: /var/folders/stale/verge-mihomo.sock
proxies: []
proxy-groups: []
rules: []
EOF
# 服务目录的 runtime/config.yaml 有真实代理与 inline rules: []
cat > "$live_clash/runtime/config.yaml" << 'EOF'
mode: rule
proxies:
  - name: US-Dallas-Res
    type: ss
proxy-groups:
  - name: Residential
    type: select
    proxies:
      - US-Dallas-Res
rules: []
EOF

python3 -B - "$root/scripts" "$live_clash" "$work/mock-mihomo.sock" << 'PY'
import http.server, importlib.util, json, os, pathlib, socket, socketserver, sys, threading

scripts_dir = pathlib.Path(sys.argv[1])
clash_dir = pathlib.Path(sys.argv[2])
sock_path = sys.argv[3]
rt_file = clash_dir / "runtime" / "config.yaml"

state = {"rules": [], "reloads": 0, "last_payload": ""}

def parse_rules_from_yaml(text):
    out = []
    in_r = False
    for ln in text.splitlines():
        if ln.startswith("rules:"):
            in_r = True
            continue
        if in_r and ln and not ln.startswith((" ", "\t", "-")):
            break
        if in_r and ln.lstrip().startswith("- "):
            parts = [p.strip() for p in ln.lstrip()[2:].split(",")]
            if len(parts) >= 3:
                tmap = {"DOMAIN-SUFFIX": "DomainSuffix", "DST-PORT": "DstPort", "DOMAIN": "Domain", "PROCESS-NAME": "ProcessName"}
                out.append({"type": tmap.get(parts[0].upper(), parts[0]), "payload": parts[1], "proxy": parts[2]})
    return out

def handle_api(method, path, body=None):
    if method == "GET" and path == "/rules":
        return 200, {"rules": state["rules"]}
    if method == "GET" and path == "/configs":
        return 200, {"mode": "rule", "tun": {"enable": True}}
    if method == "GET" and path == "/proxies":
        return 200, {"proxies": {"Residential": {"type": "Selector", "now": "US-Dallas-Res"}}}
    if method == "PUT" and path.startswith("/configs"):
        payload = (body or {}).get("payload", "")
        assert "US-Dallas-Res" in payload, "绝不能向内核热重载空壳配置"
        state["reloads"] += 1
        state["last_payload"] = payload
        state["rules"] = parse_rules_from_yaml(payload)
        return 204, {}
    return 404, None

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        code, obj = handle_api("GET", self.path)
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)
    def do_PUT(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode("utf-8", "replace")
        code, _ = handle_api("PUT", self.path, json.loads(raw))
        self.send_response(code)
        self.end_headers()

class UnixServer(socketserver.UnixStreamServer):
    allow_reuse_address = True

if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = UnixServer(sock_path, Handler)
th = threading.Thread(target=srv.serve_forever, daemon=True)
th.start()

# Detect whether the host environment allows AF_UNIX connect (CI / real macOS: yes; restricted sandbox: fallback to in-process dispatch)
can_unix_connect = False
probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    probe.settimeout(0.5)
    probe.connect(sock_path)
    can_unix_connect = True
except OSError:
    can_unix_connect = False
finally:
    probe.close()

try:
    os.environ["CLASH_NO_PROC_SCAN"] = "1"
    os.environ["CLASH_RUNTIME_CONFIG"] = str(rt_file)
    os.environ["CLASH_CTRL_SOCK"] = sock_path
    os.environ["HOME"] = str(clash_dir.parent.parent.parent)

    spec = importlib.util.spec_from_file_location("clash_standard", scripts_dir / "clash-standard.py")
    std_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(std_mod)

    if not can_unix_connect:
        std_mod._socket_alive = lambda p: p == sock_path
        std_mod.controller_request = lambda ctrl, method, path, body=None, timeout=3.0: (
            handle_api(method, path, body) if ctrl[1] == sock_path else (0, None)
        )

    before = std_mod.inspect_status(clash_dir)
    assert before["source"] == "live-api", before
    assert before["controllerEndpoint"] == sock_path, before
    assert before["domainsPinned"] is False and before["stunPortsPinned"] is False, before

    res = std_mod.patch_runtime_and_hot_reload(clash_dir, "Residential")
    assert res["status"] == "ok" and res["verified"] is True and res["reloaded"] is True, res
    assert res["socket"] == sock_path, res
    assert state["reloads"] == 1, state

    after = std_mod.inspect_status(clash_dir)
    assert after["domainsPinned"] is True and after["stunPortsPinned"] is True, after
    assert after["missingStunPorts"] == [], after

    # 同样验证 cli-netblock.py 兼容 inline rules: []
    nb_spec = importlib.util.spec_from_file_location("cli_netblock", scripts_dir / "cli-netblock.py")
    nb_mod = importlib.util.module_from_spec(nb_spec)
    nb_spec.loader.exec_module(nb_mod)
    patched_empty = nb_mod.insert_rule("mode: rule\nrules: []\n", "rules:", False)
    assert "rules:\n  - PROCESS-NAME,claude,REJECT\n" in patched_empty, patched_empty
finally:
    srv.shutdown()
    srv.server_close()
PY

echo "scripts-test OK"
