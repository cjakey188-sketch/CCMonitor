#!/bin/bash
# Claude Code CLI 独立环境检测与轻量防护脚本
# 用法: cli-guard.sh audit | fix [target_iana_tz] | write-merge-rules | netblock [status|on|off]
set -u
export LC_ALL=en_US.UTF-8

SCRIPT_DIR="$(CDPATH= cd "$(dirname "$0")" && pwd)"
CLASH_DIR="$HOME/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
FLCLASH_DIR="$HOME/Library/Application Support/com.follow.clash"

detect_proxy_group() {
    local grp=""
    grp=$(SCRIPT_DIR_ENV="$SCRIPT_DIR" CLASH_ROOT_ENV="$CLASH_DIR" python3 -B - << 'PY' 2>/dev/null || true
import importlib.util, os
from pathlib import Path

spec = importlib.util.spec_from_file_location("clash_standard", Path(os.environ["SCRIPT_DIR_ENV"]) / "clash-standard.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
print(mod.detect_primary_group(Path(os.environ["CLASH_ROOT_ENV"])))
PY
)
    printf '%s' "${grp:-PROXY}"
}

tun_up() {
    ifconfig 2>/dev/null | grep -q 'inet 198\.18\.'
}

write_merge_rules() {
    local grp
    grp=$(detect_proxy_group)
    SCRIPT_DIR_ENV="$SCRIPT_DIR" CLASH_ROOT_ENV="$CLASH_DIR" PRIMARY_GRP_ENV="$grp" python3 -B - << 'PY'
import importlib.util, os
from pathlib import Path

spec = importlib.util.spec_from_file_location("clash_standard", Path(os.environ["SCRIPT_DIR_ENV"]) / "clash-standard.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
root = Path(os.environ["CLASH_ROOT_ENV"])
mod.upgrade_merge_yaml(root / "profiles/Merge.yaml", os.environ["PRIMARY_GRP_ENV"])
PY
}

audit_json() {
    CLI_SCRIPT_DIR="$SCRIPT_DIR" CLI_MONITOR_SKIP_KEYCHAIN="${CLI_MONITOR_SKIP_KEYCHAIN:-0}" python3 -B - << 'PY'
import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

home = Path.home()
clash_dir = home / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
flclash_dir = home / "Library/Application Support/com.follow.clash"

def run_cmd(args, timeout=4):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip()
    except Exception:
        return 1, ""

def pgrep(pattern, exact=False):
    cmd = ["pgrep", "-x" if exact else "-f", pattern]
    rc, _ = run_cmd(cmd, timeout=2)
    return rc == 0

# 1. 代理客户端与 TUN 状态
proxy_mode = "clash-verge"
proxy_name = "Clash Verge"
proxy_alive = False

if pgrep("verge-mihomo"):
    proxy_mode, proxy_name, proxy_alive = "clash-verge", "Clash Verge", True
elif pgrep("FlClashCore") or pgrep("FlClash", exact=True):
    proxy_mode, proxy_name, proxy_alive = "flclash", "FlClash", True
elif pgrep("BettboxCore") or pgrep("Bettbox", exact=True):
    proxy_mode, proxy_name, proxy_alive = "bettbox", "Bettbox", True
elif pgrep("/Contents/MacOS/ClashX") or pgrep("ClashX", exact=True) or pgrep("ClashX Pro", exact=True) or pgrep("ClashX Meta", exact=True):
    proxy_mode, proxy_name, proxy_alive = "clashx", "ClashX", True
elif pgrep("Surge"):
    proxy_mode, proxy_name, proxy_alive = "surge", "Surge", True
elif pgrep("sing-box"):
    proxy_mode, proxy_name, proxy_alive = "sing-box", "sing-box", True
else:
    _, nc_out = run_cmd(["scutil", "--nc", "list"], timeout=2)
    if "com.liguangming.Shadowrocket" in nc_out and "(Connected)" in nc_out:
        proxy_mode, proxy_name, proxy_alive = "shadowrocket", "Shadowrocket", True
    elif flclash_dir.is_dir() and not clash_dir.is_dir():
        proxy_mode, proxy_name = "flclash", "FlClash"

_, ifc = run_cmd(["ifconfig"], timeout=3)
tun_up = bool(re.search(r"inet 198\.18\.", ifc))

# 2. Clash 置顶规则与 STUN 端口（复用 clash-standard.py 单一真值：优先内核实时 /rules，其次进程 -f 真实运行态配置，绝不误判空壳）
rules_pinned = False
rules_detail = "未检测到置顶规则"
clash_standard = None
std_mod = None
std_py = Path(os.environ.get("CLI_SCRIPT_DIR", "")) / "clash-standard.py"
if std_py.is_file() and clash_dir.is_dir():
    try:
        spec = importlib.util.spec_from_file_location("clash_standard", std_py)
        std_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(std_mod)
        clash_standard = std_mod.inspect_status(clash_dir)
    except Exception:
        clash_standard = None
        std_mod = None

if isinstance(clash_standard, dict):
    mode_val = str(clash_standard.get("mode") or "rule").lower()
    if mode_val == "global":
        rules_pinned = True
        rules_detail = "全局代理模式（全部流量走隧道）"
    else:
        rules_pinned = bool(clash_standard.get("domainsPinned")) and bool(clash_standard.get("stunPortsPinned"))
        rules_detail = str(clash_standard.get("rulesDetail") or ("Claude 域名与 STUN 端口均已置顶" if rules_pinned else "Clash 置顶规则未生效"))
elif tun_up:
    # 非 Clash Verge 客户端用 Fake-IP 解析行为判定
    _, dig_out = run_cmd(["dig", "+short", "+time=2", "+tries=1", "api.anthropic.com"], timeout=3)
    first_ip = (dig_out.splitlines() or [""])[0].strip()
    if first_ip.startswith("198.18."):
        rules_pinned = True
        rules_detail = f"{proxy_name} Fake-IP 路由正常"

# 3. 保镖守护、IPv6、系统语言与时区
bg_rc, _ = run_cmd(["launchctl", "print", "system/local.claude-bodyguard"], timeout=2)
bodyguard_alive = (bg_rc == 0)
bodyguard_state = "守护运行中" if bodyguard_alive else "未安装或未运行"

_, wifi_info = run_cmd(["networksetup", "-getinfo", "Wi-Fi"], timeout=3)
ipv6_off = any(line.lower().startswith("ipv6:") and "off" in line.lower() for line in wifi_info.splitlines())

_, apple_locale = run_cmd(["defaults", "read", "-g", "AppleLocale"], timeout=2)
_, langs_raw = run_cmd(["defaults", "read", "-g", "AppleLanguages"], timeout=2)
pref_lang = ""
for line in langs_raw.splitlines():
    cleaned = line.strip().strip('(), "')
    if cleaned:
        pref_lang = cleaned
        break

# 3b. 默认浏览器语言（对应网页 navigator.languages / Accept-Language 与 Claude OAuth 登录页口径）
import plistlib

default_browser_bundle = ""
ls_plist = home / "Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist"
if ls_plist.is_file():
    try:
        ls_obj = plistlib.loads(ls_plist.read_bytes())
        for handler in ls_obj.get("LSHandlers", []):
            if str(handler.get("LSHandlerURLScheme", "")).lower() == "https":
                default_browser_bundle = str(handler.get("LSHandlerRoleAll", "")).lower()
                break
    except Exception:
        pass

chromium_map = {
    "com.google.chrome": ("Chrome", home / "Library/Application Support/Google/Chrome", "com.google.Chrome"),
    "company.thebrowser.browser": ("Arc", home / "Library/Application Support/Arc/User Data", "company.thebrowser.Browser"),
    "com.microsoft.edgemac": ("Edge", home / "Library/Application Support/Microsoft Edge", "com.microsoft.edgemac"),
    "com.brave.browser": ("Brave", home / "Library/Application Support/BraveSoftware/Brave-Browser", "com.brave.Browser"),
}

def read_chromium_langs(user_data_dir, bundle_domain):
    if user_data_dir.is_dir():
        profiles_to_try = []
        local_state = user_data_dir / "Local State"
        if local_state.is_file():
            try:
                st = json.loads(local_state.read_text(encoding="utf-8", errors="replace"))
                last_used = st.get("profile", {}).get("last_used", "")
                if last_used:
                    profiles_to_try.append(last_used)
            except Exception:
                pass
        if "Default" not in profiles_to_try:
            profiles_to_try.append("Default")
        for prof in profiles_to_try:
            pref_file = user_data_dir / prof / "Preferences"
            if pref_file.is_file():
                try:
                    pobj = json.loads(pref_file.read_text(encoding="utf-8", errors="replace"))
                    al = str(pobj.get("intl", {}).get("accept_languages") or "").strip()
                    if al:
                        return al
                except Exception:
                    pass
    rc_app, app_langs = run_cmd(["defaults", "read", bundle_domain, "AppleLanguages"], timeout=2)
    if rc_app == 0 and app_langs:
        for ln in app_langs.splitlines():
            cl = ln.strip().strip('(), "')
            if cl:
                return cl
    return ""

browser_name = ""
browser_langs = ""
if default_browser_bundle in chromium_map:
    b_label, b_dir, b_dom = chromium_map[default_browser_bundle]
    browser_name = b_label
    browser_langs = read_chromium_langs(b_dir, b_dom)
elif "safari" in default_browser_bundle:
    browser_name = "Safari"
    rc_s, s_langs = run_cmd(["defaults", "read", "com.apple.Safari", "AppleLanguages"], timeout=2)
    if rc_s == 0 and s_langs:
        for ln in s_langs.splitlines():
            cl = ln.strip().strip('(), "')
            if cl:
                browser_langs = cl
                break
    if not browser_langs:
        browser_langs = pref_lang
elif "firefox" in default_browser_bundle:
    browser_name = "Firefox"
    browser_langs = pref_lang
else:
    # 未显式设置 LaunchServices 时，按常见已装 Chromium 浏览器自动探测
    for _, (b_label, b_dir, b_dom) in chromium_map.items():
        al = read_chromium_langs(b_dir, b_dom)
        if al:
            browser_name = b_label
            browser_langs = al
            break
    if not browser_name:
        browser_name = "Safari"
        browser_langs = pref_lang

local_tz = ""
try:
    link = os.readlink("/etc/localtime")
    if "/zoneinfo/" in link:
        local_tz = link.split("/zoneinfo/", 1)[1]
except OSError:
    pass
if not local_tz:
    local_tz = "UTC"

# 4. 虚拟机/GPU 与地区特征字体
_, hv_vmm = run_cmd(["sysctl", "-n", "kern.hv_vmm_present"], timeout=2)
_, sp_disp = run_cmd(["system_profiler", "SPDisplaysDataType"], timeout=4)
gpu_name = ""
for line in sp_disp.splitlines():
    if "Chipset Model:" in line:
        gpu_name = line.split(":", 1)[1].strip()
        break
is_vm = (hv_vmm == "1") or any(k in gpu_name.lower() for k in ("virtual", "vmware", "parallels", "virtualbox", "llvmpipe"))
vm_status = f"虚拟机环境 ({gpu_name or 'VMM'})" if is_vm else (f"物理机 ({gpu_name})" if gpu_name else "物理机")

cjk_patterns = ("simsun", "simhei", "simkai", "simfang", "msyh", "msjh", "dengxian", "wqy", "fzshu", "fzkai", "fzhei", "fangsong")
cjk_fonts = []
for font_dir in (Path("/Library/Fonts"), home / "Library/Fonts"):
    if not font_dir.is_dir():
        continue
    try:
        for entry in font_dir.iterdir():
            low = entry.name.lower()
            if low.endswith((".ttf", ".ttc", ".otf")) and any(p in low for p in cjk_patterns):
                cjk_fonts.append(entry.name)
    except OSError:
        pass
cjk_fonts = sorted(set(cjk_fonts))[:8]

# 5. 本地 Claude Code CLI 专项检测
search_paths = os.environ.get("PATH", "").split(":") + [
    str(home / ".local/bin"),
    str(home / ".claude/local"),
    "/opt/homebrew/bin",
    "/usr/local/bin",
]
cli_path = ""
for d in search_paths:
    if not d:
        continue
    cand = Path(d) / "claude"
    try:
        if cand.is_file() and os.access(cand, os.X_OK):
            cli_path = str(cand)
            break
    except OSError:
        continue

cli_found = bool(cli_path)
cli_real = os.path.realpath(cli_path) if cli_found else ""
cli_version = ""
cli_source = "未安装"
if cli_found:
    _, cli_version = run_cmd([cli_path, "--version"], timeout=4)
    cli_version = (cli_version.splitlines() or [""])[0].strip()
    if ".claude/local" in cli_real or ".local/share/claude" in cli_real or ".local/bin" in cli_real:
        cli_source = "native (官方原生安装)"
    elif "/opt/homebrew/" in cli_real or "/usr/local/Cellar/" in cli_real:
        cli_source = "Homebrew"
    elif "node_modules" in cli_real or ".npm" in cli_real or ".bun" in cli_real:
        cli_source = "npm / bun"
    else:
        cli_source = "自定义路径"

conflicts = []
if shutil.which("brew"):
    b_rc, b_out = run_cmd(["brew", "list", "--versions", "claude-code"], timeout=4)
    if b_rc == 0 and b_out:
        conflicts.append("Homebrew: " + b_out.splitlines()[0])
if shutil.which("npm"):
    n_rc, _ = run_cmd(["npm", "ls", "-g", "--depth=0", "@anthropic-ai/claude-code"], timeout=4)
    if n_rc == 0:
        conflicts.append("npm 全局包: @anthropic-ai/claude-code")
if (home / ".local/share/claude").is_dir() or (home / ".claude/local").is_dir():
    conflicts.append("Native 官方目录安装")
if len(conflicts) <= 1:
    conflicts = []

# 6. ~/.claude.json 登录态与标识 + Keychain + 运行进程数 + settings.json 脱敏读取
claude_cfg = {}
cfg_file = home / ".claude.json"
if cfg_file.is_file():
    try:
        loaded = json.loads(cfg_file.read_text(encoding="utf-8", errors="replace"))
        if isinstance(loaded, dict):
            claude_cfg = loaded
    except Exception:
        pass

oauth = claude_cfg.get("oauthAccount") if isinstance(claude_cfg.get("oauthAccount"), dict) else {}
acct_name = str(oauth.get("displayName") or "").strip()
acct_email = str(oauth.get("emailAddress") or "").strip()
user_id = str(claude_cfg.get("userID") or "").strip()
machine_id = str(claude_cfg.get("machineID") or "").strip()

keychain_valid = False
if os.environ.get("CLI_MONITOR_SKIP_KEYCHAIN") != "1":
    kc_rc, kc_out = run_cmd(["security", "find-generic-password", "-s", "Claude Code-credentials", "-w"], timeout=3)
    if kc_rc == 0 and kc_out:
        try:
            kc_obj = json.loads(kc_out)
            kc_oauth = kc_obj.get("claudeAiOauth") if isinstance(kc_obj, dict) else None
            if isinstance(kc_oauth, dict) and (kc_oauth.get("accessToken") or kc_oauth.get("refreshToken")):
                keychain_valid = True
        except Exception:
            keychain_valid = True

cli_logged_in = bool(acct_email or acct_name or keychain_valid)

uid_str = str(os.getuid())
_, ps_out = run_cmd(["ps", "-axo", "pid=,uid=,comm=,args="], timeout=3)
running_count = 0
for line in ps_out.splitlines():
    parts = line.split(None, 3)
    if len(parts) < 3 or parts[1] != uid_str:
        continue
    comm = parts[2]
    args = parts[3] if len(parts) > 3 else ""
    if re.search(r"(^|/)(claude|claude\.exe)$", comm):
        running_count += 1
    elif re.search(r"(^|/)(node|bun)$", comm) and "@anthropic-ai/claude-code" in args:
        running_count += 1

secret_keys = {"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"}

def redact_env_value(k, v):
    s = str(v).strip()
    if not s:
        return ""
    if k in secret_keys or "TOKEN" in k or "SECRET" in k or "KEY" in k:
        return "*" * len(s)
    if "://" in s and "@" in s:
        try:
            sp = urlsplit(s)
            if sp.hostname:
                port = f":{sp.port}" if sp.port else ""
                return f"{sp.scheme}://***@{sp.hostname}{port}"
        except Exception:
            pass
        return "***@" + s.rsplit("@", 1)[-1]
    return s

settings_env = {}
settings_file = home / ".claude" / "settings.json"
if settings_file.is_file():
    try:
        st_obj = json.loads(settings_file.read_text(encoding="utf-8", errors="replace"))
        raw_env = st_obj.get("env") if isinstance(st_obj, dict) else None
        if isinstance(raw_env, dict):
            for k, v in raw_env.items():
                if v is not None and str(v).strip():
                    settings_env[str(k)] = redact_env_value(str(k), v)
    except Exception:
        pass

# 计算本地代理选中节点摘要（复用 -ext-ctl-unix 活跃控制套接字 + profiles.yaml 读取，零外网请求、哈希脱敏）
import hashlib
digest_src = []
rt_cfg_str = (clash_standard or {}).get("runtimeConfigPath") if isinstance(clash_standard, dict) else ""
rt_cfg_path = Path(rt_cfg_str) if rt_cfg_str else (clash_dir / "clash-verge.yaml")
if rt_cfg_path.is_file():
    try:
        digest_src.append(str(int(rt_cfg_path.stat().st_mtime)))
    except OSError:
        pass
prof_yaml = clash_dir / "profiles.yaml"
if prof_yaml.is_file():
    try:
        for ln in prof_yaml.read_text(encoding="utf-8", errors="replace").splitlines():
            if "current:" in ln or "now:" in ln:
                digest_src.append(ln.strip())
    except OSError:
        pass

if std_mod is not None and clash_dir.is_dir():
    try:
        ctrl = std_mod.resolve_controller(clash_dir)
        px_code, px_obj = std_mod.controller_request(ctrl, "GET", "/proxies", timeout=1.2)
        if px_code == 200 and isinstance(px_obj, dict) and isinstance(px_obj.get("proxies"), dict):
            for gname, gval in sorted(px_obj["proxies"].items()):
                if isinstance(gval, dict) and "now" in gval:
                    digest_src.append(f"{gname}={gval.get('now')}")
    except Exception:
        pass
active_proxy_digest = hashlib.sha256("|".join(digest_src).encode("utf-8")).hexdigest()[:12] if digest_src else ""

payload = {
    "proxyMode": proxy_mode,
    "proxyName": proxy_name,
    "proxyAlive": proxy_alive,
    "tunUp": tun_up,
    "rulesPinned": rules_pinned,
    "rulesDetail": rules_detail,
    "clashStandard": clash_standard,
    "activeProxyDigest": active_proxy_digest,
    "bodyguardState": bodyguard_state,
    "bodyguardAlive": bodyguard_alive,
    "ipv6Off": ipv6_off,
    "appleLocale": apple_locale,
    "preferredLanguage": pref_lang,
    "defaultBrowserName": browser_name,
    "browserAcceptLanguages": browser_langs,
    "localTimezone": local_tz,
    "vmStatus": vm_status,
    "isVirtualMachine": is_vm,
    "gpuName": gpu_name,
    "cjkFonts": cjk_fonts,
    "cliFound": cli_found,
    "cliPath": cli_path,
    "cliRealPath": cli_real,
    "cliVersion": cli_version,
    "cliInstallSource": cli_source,
    "cliConflicts": conflicts,
    "cliLoggedIn": cli_logged_in,
    "cliAccountName": acct_name,
    "cliAccountEmail": acct_email,
    "cliKeychainValid": keychain_valid,
    "cliRunningCount": running_count,
    "userID": user_id,
    "machineID": machine_id,
    "settingsEnv": settings_env,
}
print(json.dumps(payload, ensure_ascii=False))
PY
}

fix_env() {
    local target_tz="${1:-}"
    local had_error=0
    local had_warning=0
    local admin_cancelled=0
    echo "FIX:开始一键修复本机 CLI 环境"

    if [ -d "$CLASH_DIR" ]; then
        if [ "${CLAUDE_FIX_SKIP_START:-0}" != "1" ]; then
            if ! pgrep -f verge-mihomo >/dev/null 2>&1; then
                echo "FIX:正在启动 Clash Verge..."
                open -a "Clash Verge" >/dev/null 2>&1 || true
            fi
            for _ in $(seq 1 30); do
                pgrep -f verge-mihomo >/dev/null 2>&1 && tun_up && break
                sleep 1
            done
            if ! tun_up && [ -f "$CLASH_DIR/verge.yaml" ] && grep -q '^enable_tun_mode: false' "$CLASH_DIR/verge.yaml"; then
                echo "FIX:检测到 Clash Verge TUN 被关闭，正在恢复..."
                osascript -e 'tell application "Clash Verge" to quit' >/dev/null 2>&1 || true
                sleep 2
                sed -i '' 's/^enable_tun_mode: false/enable_tun_mode: true/' "$CLASH_DIR/verge.yaml"
                open -a "Clash Verge" >/dev/null 2>&1 || true
                for _ in $(seq 1 30); do
                    tun_up && break
                    sleep 1
                done
            fi
        fi

        local need_rules_fix
        need_rules_fix=$(CLASH_STANDARD_DIR="$CLASH_DIR" python3 -B "$SCRIPT_DIR/clash-standard.py" status 2>/dev/null | python3 -B -c '
import json, sys
try:
    d = json.load(sys.stdin)
    if str(d.get("mode", "")).lower() == "global":
        print("0")
    elif d.get("domainsPinned") and d.get("stunPortsPinned"):
        print("0")
    else:
        print("1")
except Exception:
    print("1")
')

        if [ "${need_rules_fix:-1}" = "1" ]; then
            echo "FIX:正在检查并写入 Clash 置顶域名与 STUN 端口规则（自动备份并复检内核）..."
            local apply_out=""
            local apply_rc=0
            apply_out=$(CLASH_STANDARD_DIR="$CLASH_DIR" python3 -B "$SCRIPT_DIR/clash-standard.py" apply 2>&1) || apply_rc=$?
            local first_line
            first_line=$(printf '%s\n' "$apply_out" | head -n 1)
            if [ "$apply_rc" -eq 0 ] && printf '%s\n' "$apply_out" | grep -q '^STANDARD:OK'; then
                if [ "${CLAUDE_STANDARD_NO_RESTART:-0}" != "1" ]; then
                    for _ in $(seq 1 20); do
                        tun_up && break
                        sleep 1
                    done
                fi
                echo "FIX:标准分流与 STUN 端口置顶规则已在内核生效 ✓"
            elif printf '%s\n' "$apply_out" | grep -q '^STANDARD:PENDING_PROFILE:'; then
                local pending_msg="${first_line#STANDARD:PENDING_PROFILE:}"
                echo "FIX:⚠️ ${pending_msg}"
                had_warning=1
            else
                local fail_msg="${first_line#FAIL:}"
                echo "FIX:规则未在内核生效：${fail_msg:-未知错误} ✗"
                had_error=1
            fi
        else
            echo "FIX:Clash 置顶域名与 STUN 端口规则已生效（跳过） ✓"
        fi
    fi

    if [ "${CLAUDE_FIX_SKIP_ADMIN:-0}" != "1" ]; then
        local admin_cmds=""
        if [ -n "$target_tz" ] && [[ "$target_tz" =~ ^[A-Za-z_]+/[A-Za-z_]+(/[A-Za-z_]+)?$ ]] && [ -e "/var/db/timezone/zoneinfo/$target_tz" ]; then
            local cur_tz
            cur_tz=$(readlink /etc/localtime 2>/dev/null || true)
            if [ "$cur_tz" != "/var/db/timezone/zoneinfo/$target_tz" ]; then
                admin_cmds="${admin_cmds}/usr/sbin/systemsetup -settimezone '$target_tz'; "
                if launchctl print system/local.tz-watchdog >/dev/null 2>&1; then
                    echo "FIX:提示：检测到系统运行着 local.tz-watchdog 时区守护进程，若其锁定了其他城市可能会自动回滚时区"
                fi
            fi
        fi

        local v6
        v6=$(networksetup -getinfo Wi-Fi 2>/dev/null | grep -i '^IPv6:' || true)
        if ! echo "$v6" | grep -qi 'off'; then
            admin_cmds="${admin_cmds}networksetup -setv6off Wi-Fi; "
        fi

        if [ -n "$admin_cmds" ]; then
            admin_cmds="${admin_cmds}dscacheutil -flushcache; killall -HUP mDNSResponder"
            echo "FIX:正在请求管理员权限以同步时区/关闭 IPv6..."
            if osascript <<ASEOF >/dev/null 2>&1
do shell script "$admin_cmds" with prompt "Claude Code 环境修复需要管理员权限" with administrator privileges
ASEOF
            then
                echo "FIX:时区 / IPv6 / DNS 缓存已修复 ✓"
            else
                echo "FIX:⚠️ 管理员授权已取消或执行失败，时区 / IPv6 未变更"
                admin_cancelled=1
            fi
        else
            echo "FIX:时区与 IPv6 状态正常 ✓"
        fi
    fi

    if [ "$had_error" -eq 1 ]; then
        echo "FIX:修复未完全成功，请查看上方日志 ✗"
        return 1
    fi
    if [ "$had_warning" -eq 1 ] && [ "$admin_cancelled" -eq 1 ]; then
        echo "FIX:⚠️ 部分步骤需手动处理（请先在 Clash Verge 选中订阅，并确认管理员授权）"
        return 2
    fi
    if [ "$had_warning" -eq 1 ]; then
        echo "FIX:⚠️ 规则已写入配置，请在 Clash Verge 选中订阅并刷新使其生效"
        return 2
    fi
    if [ "$admin_cancelled" -eq 1 ]; then
        echo "FIX:⚠️ 已完成免密项，需管理员权限的时区/IPv6 已跳过"
        return 2
    fi

    echo "FIX:一键修复完成 ✓"
    return 0
}

case "${1:-audit}" in
    audit) audit_json ;;
    fix) fix_env "${2:-}" ;;
    write-merge-rules) write_merge_rules ;;
    apply-standard)
        CLASH_STANDARD_DIR="${CLASH_STANDARD_DIR:-$CLASH_DIR}" python3 -B "$SCRIPT_DIR/clash-standard.py" apply
        ;;
    standard-status)
        CLASH_STANDARD_DIR="${CLASH_STANDARD_DIR:-$CLASH_DIR}" python3 -B "$SCRIPT_DIR/clash-standard.py" status
        ;;
    netblock)
        NET_ACTION="${2:-status}" NET_CLASH_DIR="${NET_CLASH_DIR:-$CLASH_DIR}" python3 -B "$SCRIPT_DIR/cli-netblock.py"
        ;;
    *)
        echo "用法: cli-guard.sh audit | fix [target_tz] | apply-standard | standard-status | write-merge-rules | netblock [status|on|off]" >&2
        exit 2
        ;;
esac
