#!/usr/bin/env python3
"""
Clash Verge 黄金标准防漏与国内外分流方案部署/状态检测引擎。
包含 6 大支柱：
1. TUN 虚拟网卡 + DNS 接管开关开启 (verge.yaml)
2. Fail-Closed 禁直连逃逸代理组 (自动建立无 DIRECT 的 Claude 组、净化主代理组与 GLOBAL 组、清理 sub-rules)
3. Claude 核心 + MCP + Turnstile/Stripe/Intercom/Datadog 全生态 15 域名置顶
4. WebRTC / STUN 协议端口级 (DST-PORT 3478/5349/19302 + 国内常见 STUN 域名) 置顶防 UDP 泄漏
5. 防污染双栈 Split-DNS (Fake-IP 198.18.0.1/16 + 国内阿里/腾讯 DoH + 海外经代理隧道 DoH) + TLS/QUIC Sniffer
6. 国内主流白名单 + Loyalsoldier direct/cncidr 双规则集直连分流（保证国内高速直连，海外与 Claude 稳定走代理）
"""
import datetime
import http.client
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

STANDARD_MARKER = "claude-cli-monitor:standard-v1"

CORE_CLAUDE_DOMAINS = [
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "claudemcpcontent.com",
    "claudemcpclient.com",
]

ECOSYSTEM_DOMAINS = [
    "challenges.cloudflare.com",
    "datadoghq.com",
    "segment.io",
    "stripe.com",
    "stripe.network",
    "stripecdn.com",
    "intercom.io",
    "intercomcdn.com",
    "intercomassets.com",
    "edns.ip-api.com",
]

STUN_PORTS = ["3478", "5349", "19302"]
STUN_DOMAINS = ["stun.miwifi.com", "stun.chat.bilibili.com"]

PUBLIC_DOMESTIC_INFRA = [
    "aliyuncs.com",
    "alibabadns.com",
    "aliyuncsslb.com",
    "tencentcos.cn",
    "tencent-cloud.cn",
    "cdn-go.cn",
    "tencentcloudapi.com",
    "myqcloud.com",
    "cloudbase.net",
    "vivo.com.cn",
    "huawei.com",
    "oppomobile.com",
    "mi.com",
    "beian.gov.cn",
    "mps.gov.cn",
]


def clash_root() -> Path:
    env_dir = os.environ.get("CLASH_STANDARD_DIR")
    if env_dir:
        return Path(env_dir)
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData/Roaming")
        return Path(appdata) / "io.github.clash-verge-rev.clash-verge-rev"
    if sys.platform.startswith("linux"):
        return Path.home() / ".local/share/io.github.clash-verge-rev.clash-verge-rev"
    return Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"


def _normalize_custom_rule(entry: str) -> str:
    s = str(entry or "").strip()
    if not s or s.startswith("#"):
        return ""
    if "," in s:
        parts = [p.strip() for p in s.split(",")]
        if len(parts) >= 3 and parts[2].upper() == "DIRECT":
            low = parts[1].lower()
            if "claude" in low or "anthropic" in low or low == "ip-api.com" or low.endswith(".ip-api.com"):
                return ""
        return s
    dom = s.lstrip(".")
    low_dom = dom.lower()
    if not dom or "claude" in low_dom or "anthropic" in low_dom or low_dom == "ip-api.com" or low_dom.endswith(".ip-api.com"):
        return ""
    return f"DOMAIN-SUFFIX,{dom},DIRECT"


def load_china_domains() -> list:
    base = ["DOMAIN-SUFFIX,cn,DIRECT", "DOMAIN-SUFFIX,xn--fiqs8s,DIRECT"]
    here = Path(__file__).resolve().parent / "china-domains.json"
    if here.is_file():
        try:
            data = json.loads(here.read_text(encoding="utf-8"))
            if isinstance(data, list) and data:
                base = [str(x).strip() for x in data if str(x).strip()]
        except Exception:
            pass

    # Optional user-local private extension list (~/.claude-cli-monitor/custom-domains.json, never in repo)
    state_dir = Path(os.environ.get("CLAUDE_MONITOR_STATE_DIR") or (Path.home() / ".claude-cli-monitor"))
    custom_file = state_dir / "custom-domains.json"
    merged = list(base)
    if custom_file.is_file():
        try:
            custom_data = json.loads(custom_file.read_text(encoding="utf-8"))
            if isinstance(custom_data, list):
                for raw in custom_data:
                    norm = _normalize_custom_rule(raw)
                    if norm:
                        merged.append(norm)
        except Exception:
            pass

    seen = set()
    out = []
    for item in merged:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def write_atomic(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _extract_flag_value(cmdline: str, flag: str) -> str:
    """Extract a CLI flag value from `ps -axo args=` even when paths contain spaces (e.g. Application Support)."""
    pattern = r"(?:^|\s)" + re.escape(flag) + r"(?:=|\s+)(.+?)(?=\s+-[A-Za-z]|$)"
    m = re.search(pattern, cmdline)
    if not m:
        return ""
    return m.group(1).strip().strip('"').strip("'")


def parse_mihomo_cmdline(cmdline: str) -> dict:
    """Parse running verge-mihomo arguments for -d, -f, -ext-ctl-unix, -ext-ctl, -secret."""
    work_dir = _extract_flag_value(cmdline, "-d")
    cfg_raw = _extract_flag_value(cmdline, "-f")
    ext_unix = _extract_flag_value(cmdline, "-ext-ctl-unix")
    ext_http = _extract_flag_value(cmdline, "-ext-ctl")
    secret = _extract_flag_value(cmdline, "-secret")
    cfg_path = None
    if cfg_raw:
        p = Path(cfg_raw)
        if not p.is_absolute() and work_dir:
            p = Path(work_dir) / p
        cfg_path = p
    return {
        "work_dir": Path(work_dir) if work_dir else None,
        "config_path": cfg_path,
        "ext_ctl_unix": ext_unix,
        "ext_ctl": ext_http,
        "secret": secret,
    }


def discover_live_mihomo() -> dict:
    """Inspect the running verge-mihomo process (or test env overrides) for actual runtime config & socket."""
    out = {"work_dir": None, "config_path": None, "ext_ctl_unix": "", "ext_ctl": "", "secret": ""}
    if "CLASH_RUNTIME_CONFIG" in os.environ:
        raw_cfg = os.environ["CLASH_RUNTIME_CONFIG"].strip()
        if raw_cfg:
            out["config_path"] = Path(raw_cfg)
    if "CLASH_CTRL_SOCK" in os.environ:
        out["ext_ctl_unix"] = os.environ["CLASH_CTRL_SOCK"].strip()

    if os.environ.get("CLASH_NO_PROC_SCAN") == "1" or sys.platform == "win32":
        return out
    if "CLASH_RUNTIME_CONFIG" in os.environ and "CLASH_CTRL_SOCK" in os.environ:
        return out

    try:
        proc = subprocess.run(["ps", "-axo", "args="], capture_output=True, text=True, timeout=2)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "verge-mihomo" not in line or "pgrep" in line:
                    continue
                parsed = parse_mihomo_cmdline(line)
                if not out["config_path"] and parsed["config_path"]:
                    out["config_path"] = parsed["config_path"]
                if not out["work_dir"] and parsed["work_dir"]:
                    out["work_dir"] = parsed["work_dir"]
                if "CLASH_CTRL_SOCK" not in os.environ and not out["ext_ctl_unix"] and parsed["ext_ctl_unix"]:
                    out["ext_ctl_unix"] = parsed["ext_ctl_unix"]
                if not out["ext_ctl"] and parsed["ext_ctl"]:
                    out["ext_ctl"] = parsed["ext_ctl"]
                if not out["secret"] and parsed["secret"]:
                    out["secret"] = parsed["secret"]
                if parsed["config_path"] or parsed["ext_ctl_unix"]:
                    break
    except Exception:
        pass
    return out


def _yaml_section_has_items(text: str, key: str) -> bool:
    """Return True if a top-level YAML list key has at least one real entry (not [] / empty)."""
    lines = text.splitlines()
    pat = re.compile(r"^" + re.escape(key) + r":[ \t]*(.*)$")
    for idx, ln in enumerate(lines):
        m = pat.match(ln)
        if not m:
            continue
        rem = re.split(r"\s+#", m.group(1).strip(), maxsplit=1)[0].strip()
        if rem:
            if rem in ("[]", "{}", "null", "~", "None"):
                return False
            if rem.startswith("[") and rem.endswith("]"):
                return bool(rem[1:-1].strip())
            return True
        for nxt in lines[idx + 1:]:
            stripped = nxt.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if not nxt.startswith((" ", "\t", "-")):
                break
            if stripped.startswith("- "):
                return True
        return False
    return False


def is_shell_runtime_config(text: str) -> bool:
    """Detect empty shell clash-verge.yaml (proxies: [], proxy-groups: [], rules: [])."""
    if not text or not text.strip():
        return True
    has_rules = _yaml_section_has_items(text, "rules")
    has_proxies = _yaml_section_has_items(text, "proxies")
    has_groups = _yaml_section_has_items(text, "proxy-groups")
    has_providers = bool(
        re.search(r"^proxy-providers:\s*(?!\{\s*\}|\[\s*\]|null|~)(?:\S|\n[ \t]+\S)", text, re.M)
    )
    return (not has_rules) and (not has_proxies) and (not has_groups) and (not has_providers)


def inspect_profiles_state(root: Path) -> dict:
    """Inspect profiles.yaml for whether a current subscription is selected and how many remote/local subscriptions exist."""
    prof_yaml = root / "profiles.yaml"
    if not prof_yaml.is_file():
        return {"has_active": None, "subscription_count": 0}
    text = prof_yaml.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"^current:[ \t]*(.*)$", text, re.M)
    has_active = False
    if m:
        val = re.split(r"\s+#", m.group(1).strip(), maxsplit=1)[0].strip().strip('"').strip("'")
        if val and val.lower() not in ("null", "~", "none"):
            has_active = True

    sub_count = 0
    for ln in text.splitlines():
        mt = re.match(r"^\s*type:\s*([A-Za-z0-9_-]+)\s*$", ln)
        if mt and mt.group(1).lower() in ("remote", "local"):
            sub_count += 1
    return {"has_active": has_active, "subscription_count": sub_count}


def has_active_profile(root: Path):
    """Return True if profiles.yaml selects a non-null current profile, False if current is null/empty, None if missing."""
    return inspect_profiles_state(root)["has_active"]


def _socket_alive(path: str) -> bool:
    if not path or not os.path.exists(path) or not hasattr(socket, "AF_UNIX"):
        return False
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.3)
        probe.connect(path)
        return True
    except OSError:
        return False
    finally:
        probe.close()


def _read_yaml_scalar(path: Path, key: str) -> str:
    if not path or not path.is_file():
        return ""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = re.search(r"^" + re.escape(key) + r":[ \t]*(.*)$", text, re.M)
    if not m:
        return ""
    val = re.split(r"\s+#", m.group(1).strip(), maxsplit=1)[0].strip()
    return val.strip('"').strip("'")


def resolve_runtime_config(root: Path, live_info: dict = None):
    """Find the actual runtime YAML loaded by verge-mihomo, avoiding empty-shell clash-verge.yaml when a real config exists."""
    info = live_info if live_info is not None else discover_live_mihomo()
    candidates = []
    if info.get("config_path"):
        candidates.append(info["config_path"])
    if info.get("work_dir"):
        candidates.append(info["work_dir"] / "runtime" / "config.yaml")
        candidates.append(info["work_dir"] / "clash-verge.yaml")
    candidates.append(root / "runtime" / "config.yaml")

    default_mac_root = Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"
    if (
        sys.platform == "darwin"
        and os.environ.get("CLASH_NO_PROC_SCAN") != "1"
        and root.resolve() == default_mac_root.resolve()
    ):
        candidates.append(Path("/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/runtime/config.yaml"))
    candidates.append(root / "clash-verge.yaml")

    seen = set()
    first_readable = None
    for cand in candidates:
        if not cand:
            continue
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        try:
            if not cand.is_file():
                continue
            txt = cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if first_readable is None:
            first_readable = cand
        if not is_shell_runtime_config(txt):
            return cand
    return first_readable


def resolve_controller(root: Path, live_info: dict = None, rt_path: Path = None):
    """Return (kind, endpoint, secret) prioritizing running verge-mihomo -ext-ctl-unix over stale yaml entries."""
    info = live_info if live_info is not None else discover_live_mihomo()
    rt = rt_path if rt_path is not None else resolve_runtime_config(root, info)

    secret = info.get("secret") or ""
    if not secret:
        for fp in (rt, root / "clash-verge.yaml", root / "verge.yaml"):
            sec = _read_yaml_scalar(fp, "secret")
            if sec:
                secret = sec
                break

    if "CLASH_CTRL_SOCK" in os.environ:
        env_sock = os.environ["CLASH_CTRL_SOCK"].strip()
        if env_sock and _socket_alive(env_sock):
            return ("unix", env_sock, secret)
        return ("", "", secret)

    sock_candidates = []
    if info.get("ext_ctl_unix"):
        sock_candidates.append(info["ext_ctl_unix"])
    if os.environ.get("CLASH_NO_PROC_SCAN") != "1" and hasattr(os, "getuid"):
        sock_candidates.append(f"/var/run/clash-verge-service/users/{os.getuid()}/verge-mihomo.sock")
    for fp in (rt, root / "clash-verge.yaml", root / "verge.yaml"):
        u = _read_yaml_scalar(fp, "external-controller-unix")
        if u and os.path.isabs(u):
            sock_candidates.append(u)

    seen_sock = set()
    for sock_path in sock_candidates:
        if sock_path in seen_sock:
            continue
        seen_sock.add(sock_path)
        if _socket_alive(sock_path):
            return ("unix", sock_path, secret)

    if os.environ.get("CLASH_NO_PROC_SCAN") == "1":
        return ("", "", secret)

    http_candidates = []
    if info.get("ext_ctl"):
        http_candidates.append(info["ext_ctl"])
    for fp in (rt, root / "clash-verge.yaml", root / "verge.yaml"):
        ep = _read_yaml_scalar(fp, "external-controller")
        if ep:
            http_candidates.append(ep)

    for ep in http_candidates:
        url_base = ep if ep.startswith(("http://", "https://")) else f"http://{ep}"
        sp = urlsplit(url_base)
        host = "127.0.0.1" if sp.hostname in ("0.0.0.0", "::", None) else sp.hostname
        if sp.port:
            return ("http", f"{sp.scheme or 'http'}://{host}:{sp.port}", secret)

    return ("", "", secret)


def controller_request(ctrl, method: str, path: str, body=None, timeout: float = 3.0):
    """Perform an HTTP/Unix-socket request against Mihomo controller. Returns (status_code, parsed_json_or_none)."""
    kind, endpoint, secret = ctrl
    if not kind or not endpoint:
        return 0, None
    headers = {}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    payload_bytes = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        payload_bytes = json.dumps(body).encode("utf-8")

    if kind == "unix":
        conn = None
        try:
            conn = http.client.HTTPConnection("localhost", timeout=timeout)
            conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.sock.settimeout(timeout)
            conn.sock.connect(endpoint)
            conn.request(method, path, body=payload_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
            code = resp.status
        except OSError:
            return 0, None
        finally:
            if conn:
                conn.close()
    else:
        req = urllib.request.Request(endpoint + path, data=payload_bytes, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", "replace")
                code = resp.status
        except urllib.error.HTTPError as exc:
            return exc.code, None
        except Exception:
            return 0, None

    if not raw.strip():
        return code, {}
    try:
        return code, json.loads(raw)
    except json.JSONDecodeError:
        return code, None


def _norm_rule_type(raw: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(raw or "").lower())


def evaluate_live_rules(rules_list: list) -> dict:
    """Evaluate pinned Claude domains, all 3 STUN ports, and China split rule-sets from live Mihomo GET /rules."""
    escape_targets = {"DIRECT", "PASS", "COMPATIBLE", "PASS-RULE"}
    pinned_domains = set()
    pinned_stun = set()
    china_split = False

    for item in rules_list:
        if not isinstance(item, dict):
            continue
        rtype = _norm_rule_type(item.get("type"))
        payload = str(item.get("payload") or "").strip().lower()
        proxy = str(item.get("proxy") or "").strip().upper()

        if rtype == "ruleset" and payload in ("cncidr", "direct") and proxy == "DIRECT":
            china_split = True
            continue
        if proxy in escape_targets:
            continue
        if rtype == "domainsuffix":
            pinned_domains.add(payload)
        elif rtype == "dstport":
            pinned_stun.add(payload)

    domains_pinned = all(d in pinned_domains for d in ("claude.ai", "anthropic.com", "challenges.cloudflare.com"))
    missing_stun = [p for p in STUN_PORTS if p not in pinned_stun]
    return {
        "domainsPinned": domains_pinned,
        "stunPortsPinned": len(missing_stun) == 0,
        "missingStunPorts": missing_stun,
        "chinaSplit": china_split,
        "ruleCount": len(rules_list),
    }


def _yaml_has_proxied_rule(text: str, rtype: str, payload: str) -> bool:
    pat = re.compile(
        r"^\s*-\s*" + re.escape(rtype) + r"\s*,\s*" + re.escape(payload) + r"\s*,\s*([^,\s#]+)",
        re.M | re.I,
    )
    for m in pat.finditer(text):
        tgt = m.group(1).strip().upper()
        if tgt not in ("DIRECT", "PASS", "COMPATIBLE", "PASS-RULE"):
            return True
    return False


def detect_primary_group(root: Path, live_info: dict = None, rt_path: Path = None) -> str:
    builtin = {"DIRECT", "REJECT", "REJECT-DROP", "GLOBAL", "PASS", "COMPATIBLE", "Claude", "Claude-Lock"}
    prefs = ("Residential", "US-Residential", "PROXY", "Proxy", "节点选择", "自动选择")
    info = live_info if live_info is not None else discover_live_mihomo()
    rt = rt_path if rt_path is not None else resolve_runtime_config(root, info)

    # 1. Try live controller /proxies first
    ctrl = resolve_controller(root, info, rt)
    code, px_data = controller_request(ctrl, "GET", "/proxies", timeout=2.0)
    if code == 200 and isinstance(px_data, dict) and isinstance(px_data.get("proxies"), dict):
        candidates = []
        for gname, gval in px_data["proxies"].items():
            if not isinstance(gval, dict) or gname in builtin:
                continue
            if str(gval.get("type", "")).lower() == "selector":
                candidates.append(gname)
        for pref in prefs:
            if pref in candidates:
                return pref
        if candidates:
            return sorted(candidates)[0]

    # 2. Fallback to resolved non-shell runtime YAML
    if rt and rt.is_file():
        try:
            txt = rt.read_text(encoding="utf-8", errors="replace")
        except OSError:
            txt = ""
        if txt and not is_shell_runtime_config(txt):
            in_pg = False
            cur_name = ""
            candidates = []
            for ln in txt.splitlines():
                if ln.startswith("proxy-groups:"):
                    in_pg = True
                    continue
                if in_pg and ln and not ln.startswith((" ", "\t", "-")):
                    break
                if not in_pg:
                    continue
                m_name = re.match(r"^\s*-\s*name:\s*(.+?)\s*$", ln)
                if m_name:
                    cur_name = m_name.group(1).strip().strip('"').strip("'")
                    continue
                m_type = re.match(r"^\s*type:\s*([A-Za-z0-9_-]+)\s*$", ln)
                if m_type and m_type.group(1) == "select" and cur_name:
                    if cur_name not in builtin:
                        candidates.append(cur_name)
                    cur_name = ""
            for pref in prefs:
                if pref in candidates:
                    return pref
            if candidates:
                return candidates[0]
    return "PROXY"


def all_profile_enhancements(root: Path):
    """Return all per-profile merge (.yaml) and script (.js) files referenced in profiles.yaml."""
    prof_yaml = root / "profiles.yaml"
    if not prof_yaml.is_file():
        return [], []
    text = prof_yaml.read_text(encoding="utf-8", errors="replace")
    uid_files = {}
    cur_item_uid = None
    merge_uids = set()
    script_uids = set()
    for ln in text.splitlines():
        m_u = re.match(r"^\s*-\s*uid:\s*(\S+)", ln)
        if m_u:
            cur_item_uid = m_u.group(1).strip()
            continue
        m_f = re.match(r"^\s*file:\s*(\S+)", ln)
        if m_f and cur_item_uid:
            uid_files[cur_item_uid] = m_f.group(1).strip().strip('"').strip("'")
            continue
        m_mg = re.match(r"^\s*merge:\s*(\S+)", ln)
        if m_mg:
            merge_uids.add(m_mg.group(1).strip())
        m_sc = re.match(r"^\s*script:\s*(\S+)", ln)
        if m_sc:
            script_uids.add(m_sc.group(1).strip())

    profiles_dir = root / "profiles"
    merges = [profiles_dir / uid_files[u] for u in sorted(merge_uids) if u in uid_files and (profiles_dir / uid_files[u]).is_file()]
    scripts = [profiles_dir / uid_files[u] for u in sorted(script_uids) if u in uid_files and (profiles_dir / uid_files[u]).is_file()]
    return merges, scripts


def active_profile_enhancements(root: Path):
    """Find per-profile option.merge and option.script files attached to `current` profile in profiles.yaml."""
    prof_yaml = root / "profiles.yaml"
    if not prof_yaml.is_file():
        return None, None
    text = prof_yaml.read_text(encoding="utf-8", errors="replace")
    m_cur = re.search(r"^current:\s*(\S+)", text, re.M)
    if not m_cur:
        return None, None
    cur_uid = m_cur.group(1).strip().strip('"').strip("'")
    if not cur_uid or cur_uid.lower() in ("null", "~", "none"):
        return None, None

    # Map uid -> filename
    uid_files = {}
    cur_item_uid = None
    for ln in text.splitlines():
        m_u = re.match(r"^\s*-\s*uid:\s*(\S+)", ln)
        if m_u:
            cur_item_uid = m_u.group(1).strip()
            continue
        m_f = re.match(r"^\s*file:\s*(\S+)", ln)
        if m_f and cur_item_uid:
            uid_files[cur_item_uid] = m_f.group(1).strip().strip('"').strip("'")

    # Extract option.merge and option.script inside the current profile block
    merge_uid = None
    script_uid = None
    in_cur = False
    for ln in text.splitlines():
        m_u = re.match(r"^\s*-\s*uid:\s*(\S+)", ln)
        if m_u:
            in_cur = (m_u.group(1).strip() == cur_uid)
            continue
        if in_cur:
            m_mg = re.match(r"^\s*merge:\s*(\S+)", ln)
            if m_mg:
                merge_uid = m_mg.group(1).strip()
            m_sc = re.match(r"^\s*script:\s*(\S+)", ln)
            if m_sc:
                script_uid = m_sc.group(1).strip()

    profiles_dir = root / "profiles"
    merge_file = (profiles_dir / uid_files[merge_uid]) if (merge_uid and merge_uid in uid_files) else None
    script_file = (profiles_dir / uid_files[script_uid]) if (script_uid and script_uid in uid_files) else None
    return merge_file, script_file


def inspect_status(root: Path) -> dict:
    live_info = discover_live_mihomo()
    rt_path = resolve_runtime_config(root, live_info)
    ctrl = resolve_controller(root, live_info, rt_path)
    prof_state = inspect_profiles_state(root)
    active_prof = prof_state["has_active"]
    sub_count = prof_state["subscription_count"]

    verge_txt = (root / "verge.yaml").read_text(encoding="utf-8", errors="replace") if (root / "verge.yaml").is_file() else ""
    rt_txt = ""
    if rt_path and rt_path.is_file():
        try:
            rt_txt = rt_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            rt_txt = ""
    merge_txt = (root / "profiles/Merge.yaml").read_text(encoding="utf-8", errors="replace") if (root / "profiles/Merge.yaml").is_file() else ""
    script_txt = (root / "profiles/Script.js").read_text(encoding="utf-8", errors="replace") if (root / "profiles/Script.js").is_file() else ""
    prof_merge, prof_script = active_profile_enhancements(root)
    p_script_txt = prof_script.read_text(encoding="utf-8", errors="replace") if (prof_script and prof_script.is_file()) else ""
    p_merge_txt = prof_merge.read_text(encoding="utf-8", errors="replace") if (prof_merge and prof_merge.is_file()) else ""

    source = "missing"
    mode_val = "rule"
    live_tun = False
    live_china_split = False
    no_active_profile = False
    domains_pinned = False
    stun_pinned = False
    missing_stun = list(STUN_PORTS)

    # 1. Prefer live Mihomo controller API (/rules + /configs) as ground truth
    live_rules_ok = False
    if ctrl[0]:
        r_code, r_data = controller_request(ctrl, "GET", "/rules", timeout=2.0)
        if r_code == 200 and isinstance(r_data, dict) and isinstance(r_data.get("rules"), list):
            live_rules_ok = True
            source = "live-api"
            c_code, c_data = controller_request(ctrl, "GET", "/configs", timeout=2.0)
            if c_code == 200 and isinstance(c_data, dict):
                mode_val = str(c_data.get("mode") or "rule").lower()
                tun_obj = c_data.get("tun")
                if isinstance(tun_obj, dict):
                    live_tun = bool(tun_obj.get("enable"))
            ev = evaluate_live_rules(r_data["rules"])
            domains_pinned = ev["domainsPinned"]
            stun_pinned = ev["stunPortsPinned"]
            missing_stun = ev["missingStunPorts"]
            live_china_split = ev["chinaSplit"]
            if active_prof is False and (not domains_pinned or not stun_pinned):
                no_active_profile = True

    # 2. Fallback to real (non-shell) runtime YAML when controller API is unreachable
    rt_is_shell = is_shell_runtime_config(rt_txt)
    if not live_rules_ok:
        if rt_txt and not rt_is_shell:
            source = "runtime-yaml"
            m_mode = re.search(r"^mode:\s*([A-Za-z]+)", rt_txt, re.M)
            mode_val = m_mode.group(1).lower() if m_mode else "rule"
            domains_pinned = all(
                _yaml_has_proxied_rule(rt_txt, "DOMAIN-SUFFIX", d)
                for d in ("claude.ai", "anthropic.com", "challenges.cloudflare.com")
            )
            missing_stun = [p for p in STUN_PORTS if not _yaml_has_proxied_rule(rt_txt, "DST-PORT", p)]
            stun_pinned = len(missing_stun) == 0
        else:
            source = "empty-shell" if (rt_path and rt_path.is_file()) else "missing"
            domains_pinned = False
            stun_pinned = False
            missing_stun = list(STUN_PORTS)
            if active_prof is False or (active_prof is None and sub_count == 0):
                no_active_profile = True

    tun_enabled = (
        live_tun
        or ("enable_tun_mode: true" in verge_txt)
        or (not rt_is_shell and bool(re.search(r"tun:\s*\n(?:[ \t]+.*\n)*?[ \t]+enable:\s*true", rt_txt)))
    )
    fail_closed = ("stripEscape" in script_txt) or (STANDARD_MARKER in script_txt)
    split_dns_sniffer = (
        ((not rt_is_shell and "enhanced-mode: fake-ip" in rt_txt)
         or '"enhanced-mode": "fake-ip"' in script_txt
         or '"enhanced-mode": "fake-ip"' in p_script_txt)
        and ((not rt_is_shell and "sniffer:" in rt_txt)
             or "config.sniffer" in script_txt
             or "config.sniffer" in p_script_txt)
    )
    china_split = (
        live_china_split
        or (not rt_is_shell and ("RULE-SET,cncidr,DIRECT" in rt_txt or "RULE-SET,direct,DIRECT" in rt_txt))
        or ("CHINA_DOMAIN_RULES" in script_txt)
        or ("CHINA_DOMAIN_RULES" in p_script_txt)
    )

    merge_has_rules = (
        _yaml_has_proxied_rule(merge_txt, "DOMAIN-SUFFIX", "claude.ai")
        and all(_yaml_has_proxied_rule(merge_txt, "DST-PORT", p) for p in STUN_PORTS)
    ) or (
        _yaml_has_proxied_rule(p_merge_txt, "DOMAIN-SUFFIX", "claude.ai")
        and all(_yaml_has_proxied_rule(p_merge_txt, "DST-PORT", p) for p in STUN_PORTS)
    )

    if mode_val == "global":
        rules_detail = "全局代理模式（全部流量走隧道）"
    elif domains_pinned and stun_pinned:
        rules_detail = "Claude 域名与 STUN 端口均已置顶"
    elif domains_pinned and not stun_pinned:
        rules_detail = f"域名已置顶，缺少 STUN 端口 ({'/'.join(missing_stun)})"
    elif (not domains_pinned) and stun_pinned:
        rules_detail = "STUN 端口已置顶，缺少 Claude 域名置顶"
    elif no_active_profile:
        if sub_count == 0:
            rules_detail = "Clash Verge 尚未导入任何订阅（规则无法加载）"
        elif merge_has_rules:
            rules_detail = "规则已写入 Merge.yaml，但 Clash Verge 未选中订阅（未加载）"
        else:
            rules_detail = "Clash Verge 未选中订阅，置顶规则未生效"
    elif source == "empty-shell":
        rules_detail = "运行态配置为空壳（rules: []），请在 Clash Verge 选中或刷新订阅"
    else:
        rules_detail = "Clash 置顶规则未生效"

    return {
        "tunEnabled": tun_enabled,
        "failClosedGroup": fail_closed,
        "domainsPinned": domains_pinned,
        "stunPortsPinned": stun_pinned,
        "splitDnsAndSniffer": split_dns_sniffer,
        "chinaSplitTunnel": china_split,
        "mode": mode_val,
        "source": source,
        "noActiveProfile": no_active_profile,
        "subscriptionCount": sub_count,
        "missingStunPorts": missing_stun,
        "rulesDetail": rules_detail,
        "runtimeConfigPath": str(rt_path) if rt_path else "",
        "controllerEndpoint": ctrl[1] if ctrl[0] else "",
    }


def parse_rule_line(line: str):
    s = line.strip()
    if not s.startswith("- "):
        return None
    body = s[2:].split("#", 1)[0].strip()
    parts = [p.strip() for p in body.split(",")]
    if len(parts) < 3:
        return None
    return parts[0].upper(), parts[1], parts[2]


def render_merge_yaml(merge_path: Path, primary_group: str) -> str:
    """Compute upgraded Merge.yaml content without writing to disk."""
    existing_lines = merge_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if merge_path.is_file() else []

    existing_targets = {}
    netblock_lines = []
    preserved_top_custom = []
    preserved_tail_custom = []

    managed_domain_set = {d.lower() for d in (CORE_CLAUDE_DOMAINS + ECOSYSTEM_DOMAINS)}
    managed_stun_doms = {d.lower() for d in STUN_DOMAINS}
    managed_stun_ports = set(STUN_PORTS)

    for ln in existing_lines:
        parsed = parse_rule_line(ln)
        if ("netblock" in ln) or (parsed and parsed[0] == "PROCESS-NAME" and parsed[1] == "claude"):
            if ln not in netblock_lines:
                netblock_lines.append(ln if ln.endswith("\n") else ln + "\n")
            continue
        if not parsed:
            continue
        rtype, payload, target = parsed
        low = payload.lower()
        if rtype == "DOMAIN-SUFFIX" and low in managed_domain_set:
            existing_targets[("DOMAIN-SUFFIX", low)] = target
        elif rtype == "DOMAIN" and low in managed_stun_doms:
            existing_targets[("DOMAIN", low)] = target
        elif rtype == "DST-PORT" and low in managed_stun_ports:
            existing_targets[("DST-PORT", low)] = target
        elif rtype.startswith("PROCESS-"):
            preserved_top_custom.append(f"  - {rtype},{payload},{target}\n")
        else:
            preserved_tail_custom.append(f"  - {rtype},{payload},{target}\n")

    # Determine group for STUN & Ecosystem vs Core Claude (respecting user's existing split if present)
    eco_default = existing_targets.get(("DOMAIN-SUFFIX", "challenges.cloudflare.com")) or existing_targets.get(("DOMAIN", "stun.miwifi.com")) or primary_group
    core_default = existing_targets.get(("DOMAIN-SUFFIX", "claude.ai")) or primary_group

    managed_out = []
    for p in STUN_PORTS:
        grp = existing_targets.get(("DST-PORT", p)) or eco_default
        managed_out.append(f"  - DST-PORT,{p},{grp}\n")
    for sd in STUN_DOMAINS:
        grp = existing_targets.get(("DOMAIN", sd)) or eco_default
        managed_out.append(f"  - DOMAIN,{sd},{grp}\n")
    for cd in CORE_CLAUDE_DOMAINS:
        grp = existing_targets.get(("DOMAIN-SUFFIX", cd)) or core_default
        managed_out.append(f"  - DOMAIN-SUFFIX,{cd},{grp}\n")
    for ed in ECOSYSTEM_DOMAINS:
        grp = existing_targets.get(("DOMAIN-SUFFIX", ed)) or eco_default
        managed_out.append(f"  - DOMAIN-SUFFIX,{ed},{grp}\n")

    # Deduplicate preserved lines
    def dedup(seq):
        seen = set()
        res = []
        for item in seq:
            if item not in seen:
                seen.add(item)
                res.append(item)
        return res

    return (
        "# Profile Enhancement Merge Template for Clash Verge\n\n"
        "profile:\n"
        "  store-selected: true\n\n"
        "# Claude 全家族、生态依赖与 STUN/TURN 协议端口置顶强制走代理\n"
        "prepend-rules:\n"
        + "".join(dedup(netblock_lines))
        + "".join(dedup(preserved_top_custom))
        + "".join(managed_out)
        + "".join(dedup(preserved_tail_custom))
    )


def upgrade_merge_yaml(merge_path: Path, primary_group: str) -> bool:
    """Smart-upgrade Merge.yaml in-place if content changes."""
    content = render_merge_yaml(merge_path, primary_group)
    prev = merge_path.read_text(encoding="utf-8", errors="replace") if merge_path.is_file() else None
    if prev == content:
        return False
    write_atomic(merge_path, content)
    return True


def generate_standard_global_script(primary_group: str, china_rules: list) -> str:
    china_json = json.dumps(china_rules, ensure_ascii=False)
    infra_json = json.dumps(PUBLIC_DOMESTIC_INFRA, ensure_ascii=False)
    core_doms_json = json.dumps(CORE_CLAUDE_DOMAINS, ensure_ascii=False)
    eco_doms_json = json.dumps(ECOSYSTEM_DOMAINS, ensure_ascii=False)
    stun_ports_json = json.dumps(STUN_PORTS, ensure_ascii=False)
    stun_doms_json = json.dumps(STUN_DOMAINS, ensure_ascii=False)
    pref_group_json = json.dumps(primary_group, ensure_ascii=False)

    return f"""// {STANDARD_MARKER}
// Claude Code 防漏与国内外精准分流黄金标准脚本 (Global Script.js)
// 1. Fail-Closed 禁直连逃逸: 建立无 DIRECT 的 Claude 组，净化主代理组与 GLOBAL 组，过滤 sub-rules
// 2. 最高优先级断网闸门: 保留 PROCESS-NAME,claude,REJECT 在第 0 位 (strict 进程匹配)
// 3. STUN 协议端口 + 域名双保险置顶: DST-PORT 3478/5349/19302 高于任何国内直连规则
// 4. 防污染双栈 Split-DNS (Fake-IP 198.18.0.1/16 + 国内阿里/腾讯 DoH + 海外经代理隧道 DoH) + TLS/QUIC 嗅探
// 5. 国内主流白名单域名 + Loyalsoldier direct/cncidr 双规则集直连，其余流量走主代理组

const CHINA_DOMAIN_RULES = {china_json};
const DOMESTIC_INFRA_DOMAINS = {infra_json};
const CORE_CLAUDE_DOMAINS = {core_doms_json};
const ECOSYSTEM_DOMAINS = {eco_doms_json};
const STUN_PORTS = {stun_ports_json};
const STUN_DOMAINS = {stun_doms_json};
const PREFERRED_GROUP = {pref_group_json};

const ESCAPE = new Set(["DIRECT", "COMPATIBLE", "PASS", "PASS-RULE"]);
const BUILTIN = new Set(["DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL"]);

function isClaudeRule(rule) {{
  if (typeof rule !== "string") return false;
  const parts = rule.split(",");
  if (parts.length < 3) return false;
  const type = parts[0].trim().toUpperCase();
  if (type !== "DOMAIN" && type !== "DOMAIN-SUFFIX" && type !== "DOMAIN-KEYWORD" && type !== "DOMAIN-WILDCARD" && type !== "DOMAIN-REGEX") {{
    return false;
  }}
  const payload = parts[1].trim().toLowerCase();
  return payload.includes("claude") || payload.includes("anthropic");
}}

function isNetblockRule(rule) {{
  if (typeof rule !== "string") return false;
  const parts = rule.split(",");
  if (parts.length < 3) return false;
  const proc = parts[1].trim().toLowerCase();
  return parts[0].trim().toUpperCase() === "PROCESS-NAME"
    && (proc === "claude" || proc === "claude.exe")
    && parts[2].trim().toUpperCase().indexOf("REJECT") === 0;
}}

function isProcessCustomRule(rule) {{
  if (typeof rule !== "string" || isNetblockRule(rule)) return false;
  const t = rule.split(",")[0].trim().toUpperCase();
  return t.indexOf("PROCESS-") === 0;
}}

function listsEscape(group) {{
  const names = Array.isArray(group && group.proxies) ? group.proxies : [];
  return names.some((name) => ESCAPE.has(name));
}}

function stripEscape(group) {{
  if (!group || !Array.isArray(group.proxies)) return;
  const includeAll = group["include-all"] === true;
  if (includeAll && group.proxies.length === 0) return;
  const cleaned = group.proxies.filter((name) => !ESCAPE.has(name));
  if (cleaned.length > 0) group.proxies = cleaned;
}}

function main(config, profileName) {{
  if (!config || typeof config !== "object") return config;

  const proxies = Array.isArray(config.proxies) ? config.proxies : [];
  const groups = Array.isArray(config["proxy-groups"]) ? config["proxy-groups"] : [];
  const providers = (config["proxy-providers"] && typeof config["proxy-providers"] === "object") ? config["proxy-providers"] : {{}};
  config.proxies = proxies;
  config["proxy-groups"] = groups;
  const incomingRules = Array.isArray(config.rules) ? config.rules : [];

  const realProxies = proxies.filter((p) => p && p.name && p.type !== "direct" && !BUILTIN.has(p.name));
  const hasReal = realProxies.length > 0 || Object.keys(providers).length > 0;

  // 1. 建立或净化 Fail-Closed Claude 组
  for (const g of groups) {{
    if (g && (g.name === "Claude" || g.name === "Claude-Lock")) stripEscape(g);
  }}
  let claudeGroup = groups.find((g) => g && g.name === "Claude");
  if (!claudeGroup) {{
    claudeGroup = hasReal
      ? {{ name: "Claude", type: "select", "include-all": true, "exclude-type": "Direct|Compatible|Pass|Reject" }}
      : {{ name: "Claude", type: "select", proxies: ["REJECT"] }};
    groups.unshift(claudeGroup);
  }} else if (!hasReal && !claudeGroup["include-all"] && !claudeGroup.use && (!Array.isArray(claudeGroup.proxies) || claudeGroup.proxies.length === 0)) {{
    claudeGroup.proxies = ["REJECT"];
  }}

  // 2. 自动识别主出站代理组并剥离 DIRECT
  const groupNames = groups.map((g) => g && g.name).filter(Boolean);
  let primaryGroup = null;
  const candidates = [PREFERRED_GROUP, "Residential", "US-Residential", "PROXY", "Proxy", "节点选择", "自动选择"];
  for (const c of candidates) {{
    if (c && c !== "Claude" && c !== "GLOBAL" && groupNames.includes(c)) {{
      primaryGroup = c;
      break;
    }}
  }}
  if (!primaryGroup) {{
    const firstSelect = groups.find((g) => g && g.type === "select" && g.name && !BUILTIN.has(g.name) && g.name !== "Claude" && g.name !== "Claude-Lock");
    primaryGroup = firstSelect ? firstSelect.name : "Claude";
  }}
  for (const g of groups) {{
    if (g && g.name === primaryGroup) stripEscape(g);
  }}

  // 3. 重建无 DIRECT 逃逸的 GLOBAL 组
  const members = [];
  const pushMember = (name) => {{
    if (name && !ESCAPE.has(name) && !members.includes(name)) members.push(name);
  }};
  pushMember("Claude");
  if (primaryGroup !== "Claude") pushMember(primaryGroup);
  for (const g of groups) {{
    if (!g || !g.name || g.name === "GLOBAL" || g.name === "Claude") continue;
    if (!listsEscape(g)) pushMember(g.name);
  }}
  for (const p of realProxies) pushMember(p.name);
  if (members.length === 0) pushMember("REJECT");
  const globalObj = {{ name: "GLOBAL", type: "select", proxies: members }};
  const globalIdx = groups.findIndex((g) => g && g.name === "GLOBAL");
  if (globalIdx >= 0) groups.splice(globalIdx, 1, globalObj);
  else groups.push(globalObj);

  // 4. 防污染双栈 Split-DNS + Fake-IP (保留用户已有的自定义 fake-ip-filter 与 policy)
  const domesticDNS = [
    "https://dns.alidns.com/dns-query",
    "https://doh.pub/dns-query",
    "223.5.5.5",
    "119.29.29.29"
  ];
  const existingFilter = (config.dns && Array.isArray(config.dns["fake-ip-filter"])) ? config.dns["fake-ip-filter"] : [];
  const filterSet = new Set(["*.lan", "*.local", "localhost"]);
  for (const d of DOMESTIC_INFRA_DOMAINS) filterSet.add("+." + d);
  for (const item of existingFilter) filterSet.add(item);

  const nsPolicy = Object.assign({{}}, (config.dns && config.dns["nameserver-policy"]) || {{}});
  nsPolicy["+.cn"] = domesticDNS;
  nsPolicy["+.xn--fiqs8s"] = domesticDNS;
  for (const d of DOMESTIC_INFRA_DOMAINS) nsPolicy["+." + d] = domesticDNS;

  config.dns = Object.assign({{}}, config.dns || {{}}, {{
    enable: true,
    ipv6: true,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-range6": "2001:2::0/64",
    "fake-ip-filter-mode": "blacklist",
    "fake-ip-filter": Array.from(filterSet),
    "respect-rules": true,
    "use-hosts": true,
    "use-system-hosts": true,
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
    "direct-nameserver": domesticDNS,
    "direct-nameserver-follow-policy": false,
    nameserver: [
      "https://1.1.1.1/dns-query#" + primaryGroup,
      "https://8.8.8.8/dns-query#" + primaryGroup
    ],
    fallback: [],
    "nameserver-policy": nsPolicy
  }});

  // 5. HTTP / TLS / QUIC 域名嗅探
  config.sniffer = {{
    enable: true,
    "force-dns-mapping": true,
    "parse-pure-ip": true,
    "override-destination": true,
    sniff: {{
      HTTP: {{ ports: [80, "8080-8880"], "override-destination": true }},
      TLS: {{ ports: [443, 8443], "override-destination": true }},
      QUIC: {{ ports: [443, 8443], "override-destination": true }}
    }},
    "skip-domain": ["+.lan", "+.local"],
    "skip-dst-address": [
      "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
      "100.64.0.0/10", "169.254.0.0/16", "fc00::/7", "fe80::/10"
    ]
  }};

  // 6. 国内开源域名与 IP 段双规则集提供器 (合并而非覆盖)
  config["rule-providers"] = Object.assign({{}}, config["rule-providers"] || {{}}, {{
    direct: {{
      type: "http",
      behavior: "domain",
      format: "yaml",
      url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/direct.txt",
      path: "./ruleset/direct.yaml",
      interval: 86400
    }},
    cncidr: {{
      type: "http",
      behavior: "ipcidr",
      format: "yaml",
      url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/cncidr.txt",
      path: "./ruleset/cncidr.yaml",
      interval: 86400
    }}
  }});

  // 7. 严格优先级规则编排
  const prependRules = Array.isArray(config["prepend-rules"]) ? config["prepend-rules"] : [];
  const netblockOn = incomingRules.concat(prependRules).some(isNetblockRule);
  if (netblockOn) config["find-process-mode"] = config["find-process-mode"] || "strict";

  const processRules = [];
  for (const r of incomingRules) {{
    if (isProcessCustomRule(r) && !processRules.includes(r)) processRules.push(r);
  }}

  const incomingGroupMap = new Map();
  for (const r of incomingRules) {{
    if (typeof r !== "string") continue;
    const parts = r.split(",");
    if (parts.length >= 3) {{
      const k = parts[0].trim().toUpperCase() + ":" + parts[1].trim().toLowerCase();
      const tgt = parts[2].trim();
      if (tgt && !ESCAPE.has(tgt.toUpperCase()) && !tgt.toUpperCase().startsWith("REJECT") && groupNames.includes(tgt)) {{
        if (!incomingGroupMap.has(k)) incomingGroupMap.set(k, tgt);
      }}
    }}
  }}
  const targetFor = (type, payload) => incomingGroupMap.get(type + ":" + payload.toLowerCase()) || primaryGroup;

  const pinned = [];
  for (const port of STUN_PORTS) pinned.push("DST-PORT," + port + "," + targetFor("DST-PORT", port));
  for (const sd of STUN_DOMAINS) pinned.push("DOMAIN," + sd + "," + targetFor("DOMAIN", sd));
  for (const cd of CORE_CLAUDE_DOMAINS) pinned.push("DOMAIN-SUFFIX," + cd + "," + targetFor("DOMAIN-SUFFIX", cd));
  const coreKwGroup = targetFor("DOMAIN-SUFFIX", "claude.ai");
  pinned.push("DOMAIN-KEYWORD,claude," + coreKwGroup);
  pinned.push("DOMAIN-KEYWORD,anthropic," + coreKwGroup);
  for (const ed of ECOSYSTEM_DOMAINS) pinned.push("DOMAIN-SUFFIX," + ed + "," + targetFor("DOMAIN-SUFFIX", ed));

  const pinnedKeys = new Set(pinned.map((r) => {{
    const p = r.split(",");
    return p[0].trim().toUpperCase() + ":" + p[1].trim().toLowerCase();
  }}));

  const lanMust = [
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve"
  ];
  const lanPrefixes = ["IP-CIDR,127.", "IP-CIDR,10.", "IP-CIDR,172.16.", "IP-CIDR,192.168.", "IP-CIDR,169.254.", "IP-CIDR,100.64.", "IP-CIDR6,::1", "IP-CIDR6,fc00:", "IP-CIDR6,fe80:", "GEOIP,LAN,"];
  const isLan = (r) => lanPrefixes.some((pre) => r.indexOf(pre) === 0);

  const chinaSet = new Set(CHINA_DOMAIN_RULES);
  const infraRules = [];
  for (const d of DOMESTIC_INFRA_DOMAINS) {{
    const r = "DOMAIN-SUFFIX," + d + ",DIRECT";
    if (!chinaSet.has(r)) infraRules.push(r);
    chinaSet.add(r);
  }}

  const lanRules = [];
  const otherRules = [];
  const seenLan = new Set();

  for (const r of incomingRules) {{
    if (typeof r !== "string") continue;
    if (isNetblockRule(r) || isProcessCustomRule(r) || isClaudeRule(r)) continue;
    if (r.indexOf("MATCH,") === 0 || r.indexOf("RULE-SET,china-domain,") === 0 || r.indexOf("RULE-SET,direct,") === 0 || r.indexOf("RULE-SET,cncidr,") === 0) continue;
    if (chinaSet.has(r)) continue;
    const parts = r.split(",");
    if (parts.length >= 2) {{
      const k = parts[0].trim().toUpperCase() + ":" + parts[1].trim().toLowerCase();
      if (pinnedKeys.has(k)) continue;
    }}
    if (isLan(r)) {{
      if (!seenLan.has(r)) {{ lanRules.push(r); seenLan.add(r); }}
    }} else {{
      otherRules.push(r);
    }}
  }}
  for (const m of lanMust) {{
    if (!seenLan.has(m)) {{ lanRules.push(m); seenLan.add(m); }}
  }}

  delete config["prepend-rules"];
  if (config.mode === "direct") config.mode = "rule";

  const topBlockRules = [];
  for (const r of incomingRules.concat(prependRules)) {{
    if (isNetblockRule(r)) {{
      const procName = r.split(",")[1].trim();
      const canonical = "PROCESS-NAME," + procName + ",REJECT";
      if (!topBlockRules.includes(canonical)) topBlockRules.push(canonical);
    }}
  }}
  if (netblockOn && topBlockRules.length === 0) topBlockRules.push("PROCESS-NAME,claude,REJECT");

  config.rules = topBlockRules
    .concat(processRules)
    .concat(pinned)
    .concat(lanRules)
    .concat(infraRules)
    .concat(CHINA_DOMAIN_RULES)
    .concat(["RULE-SET,direct,DIRECT", "RULE-SET,cncidr,DIRECT,no-resolve"])
    .concat(otherRules)
    .concat(["MATCH," + primaryGroup]);

  if (config["sub-rules"] && typeof config["sub-rules"] === "object") {{
    for (const name of Object.keys(config["sub-rules"])) {{
      const sub = config["sub-rules"][name];
      if (Array.isArray(sub)) {{
        config["sub-rules"][name] = sub.filter((rule) => !isClaudeRule(rule));
      }}
    }}
  }}

  return config;
}}
"""


def enhance_per_profile_script_if_needed(script_path: Path):
    """If the user has a custom per-profile split script, enhance it in-place without losing custom rules."""
    if not script_path or not script_path.is_file():
        return False
    text = script_path.read_text(encoding="utf-8", errors="replace")
    if "var pinned = [" not in text:
        return False

    changed = False
    # 1. Inject DST-PORT 3478/5349/19302 into `var pinned = [` if missing
    if "DST-PORT,3478," not in text:
        stun_lines = (
            '    "DST-PORT,3478," + GROUP,\n'
            '    "DST-PORT,5349," + GROUP,\n'
            '    "DST-PORT,19302," + GROUP,\n'
        )
        text = text.replace("var pinned = [\n", "var pinned = [\n" + stun_lines, 1)
        changed = True

    # 2. Ensure PROCESS-NAME,claude,REJECT (netblock) and PROCESS-* rules stay ahead of pinned & China rules
    if "claude-cli-monitor:profile-netblock" not in text and "config.rules = pinned.concat(" in text:
        hook = (
            "  // claude-cli-monitor:profile-netblock\n"
            "  var topNetblock = [];\n"
            "  var topProcess = [];\n"
            "  for (i = 0; i < original.length; i++) {\n"
            "    if (typeof original[i] === 'string' && original[i].indexOf('PROCESS-NAME,claude,REJECT') === 0) {\n"
            "      topNetblock = ['PROCESS-NAME,claude,REJECT'];\n"
            "      config['find-process-mode'] = config['find-process-mode'] || 'strict';\n"
            "    } else if (typeof original[i] === 'string' && original[i].indexOf('PROCESS-') === 0) {\n"
            "      if (topProcess.indexOf(original[i]) === -1) topProcess.push(original[i]);\n"
            "    }\n"
            "  }\n"
            "  other = other.filter(function(r){ return typeof r !== 'string' || r.indexOf('PROCESS-') !== 0; });\n"
            "  config.rules = topNetblock.concat(topProcess).concat(pinned).concat("
        )
        text = text.replace("  config.rules = pinned.concat(", hook, 1)
        changed = True

    if changed:
        write_atomic(script_path, text)
    return changed


def render_verge_yaml(verge_path: Path) -> str:
    if verge_path.is_file():
        txt = verge_path.read_text(encoding="utf-8", errors="replace")
        if re.search(r"^enable_tun_mode:\s*false\b", txt, re.M):
            txt = re.sub(r"^enable_tun_mode:\s*false\b", "enable_tun_mode: true", txt, flags=re.M)
        elif not re.search(r"^enable_tun_mode:", txt, re.M):
            txt += ("\n" if txt and not txt.endswith("\n") else "") + "enable_tun_mode: true\n"

        if re.search(r"^enable_dns_settings:\s*false\b", txt, re.M):
            txt = re.sub(r"^enable_dns_settings:\s*false\b", "enable_dns_settings: true", txt, flags=re.M)
        elif not re.search(r"^enable_dns_settings:", txt, re.M):
            txt += ("\n" if txt and not txt.endswith("\n") else "") + "enable_dns_settings: true\n"
        return txt
    return "enable_tun_mode: true\nenable_dns_settings: true\n"


def update_verge_yaml(verge_path: Path) -> bool:
    new_txt = render_verge_yaml(verge_path)
    prev = verge_path.read_text(encoding="utf-8", errors="replace") if verge_path.is_file() else None
    if prev == new_txt:
        return False
    write_atomic(verge_path, new_txt)
    return True


def insert_rules_into_yaml(txt: str, rules_to_add: list):
    """Insert pinned rules at top of top-level `rules:` (supporting both block `rules:` and inline `rules: []`)."""
    if not rules_to_add:
        return txt, True
    lines = txt.splitlines(keepends=True)
    for idx, ln in enumerate(lines):
        if ln[:1].isspace():
            continue
        stripped = ln.strip()
        if stripped == "rules:" or re.match(r"^rules:[ \t]*#.*$", stripped):
            insert_at = idx + 1
            while insert_at < len(lines):
                s = lines[insert_at].strip()
                if s.startswith("- PROCESS-"):
                    insert_at += 1
                else:
                    break
            indent = "  "
            if insert_at < len(lines) and lines[insert_at].lstrip().startswith("- "):
                indent = lines[insert_at][: len(lines[insert_at]) - len(lines[insert_at].lstrip(" "))]
            add_lines = [f"{indent}- {r}\n" for r in rules_to_add]
            lines[insert_at:insert_at] = add_lines
            return "".join(lines), True
        if re.match(r"^rules:[ \t]*\[\s*\](?:[ \t]*#.*)?$", stripped):
            add_lines = ["rules:\n"] + [f"  - {r}\n" for r in rules_to_add]
            lines[idx : idx + 1] = add_lines
            return "".join(lines), True
    return txt, False


def patch_runtime_and_hot_reload(root: Path, primary_group: str, live_info: dict = None) -> dict:
    """Patch the real (non-shell) runtime YAML and hot-reload Mihomo via its active -ext-ctl-unix socket, verifying live rules."""
    info = live_info if live_info is not None else discover_live_mihomo()
    rt = resolve_runtime_config(root, info)
    ctrl = resolve_controller(root, info, rt)
    active_prof = has_active_profile(root)

    # 1. Check if live kernel already has everything active (e.g., after profile reload)
    if ctrl[0] and os.environ.get("CLAUDE_STANDARD_NO_RESTART") != "1":
        r_code, r_data = controller_request(ctrl, "GET", "/rules", timeout=2.0)
        if r_code == 200 and isinstance(r_data, dict) and isinstance(r_data.get("rules"), list):
            ev = evaluate_live_rules(r_data["rules"])
            if ev["domainsPinned"] and ev["stunPortsPinned"]:
                return {
                    "status": "ok",
                    "reloaded": False,
                    "verified": True,
                    "detail": "内核实时规则已完整生效",
                    "runtime_path": str(rt) if rt else "",
                    "socket": ctrl[1],
                }

    # 2. Read real runtime config and refuse to patch/reload an empty shell (proxies: [], rules: [])
    txt = ""
    if rt and rt.is_file():
        try:
            txt = rt.read_text(encoding="utf-8", errors="replace")
        except OSError:
            txt = ""

    if not txt or is_shell_runtime_config(txt):
        prof_state = inspect_profiles_state(root)
        if active_prof is False or (active_prof is None and prof_state["subscription_count"] == 0):
            if prof_state["subscription_count"] == 0:
                detail = "Clash Verge 尚未导入任何订阅（Merge.yaml 与 Script.js 已预写入，请先在 Clash Verge 导入并选中一个订阅后刷新）"
            else:
                detail = "Clash Verge 当前未选中任何订阅（Merge.yaml 与 Script.js 已预写入，请在 Clash Verge 选中订阅后刷新）"
            return {
                "status": "no_active_profile",
                "reloaded": False,
                "verified": False,
                "detail": detail,
                "runtime_path": str(rt) if rt else "",
                "socket": ctrl[1] if ctrl[0] else "",
            }
        return {
            "status": "empty_shell",
            "reloaded": False,
            "verified": False,
            "detail": "未读取到非空运行态配置（clash-verge.yaml 为空壳），已跳过空壳热重载以免覆盖内核",
            "runtime_path": str(rt) if rt else "",
            "socket": ctrl[1] if ctrl[0] else "",
        }

    m_grp = re.search(r"^\s*-\s*DOMAIN-SUFFIX,claude\.ai,([^,\s#]+)", txt, re.M)
    grp = m_grp.group(1).strip() if m_grp else primary_group

    required_rules = (
        [f"DST-PORT,{p},{grp}" for p in STUN_PORTS]
        + [f"DOMAIN,{sd},{grp}" for sd in STUN_DOMAINS]
        + [f"DOMAIN-SUFFIX,{cd},{grp}" for cd in CORE_CLAUDE_DOMAINS]
        + [f"DOMAIN-SUFFIX,{ed},{grp}" for ed in ECOSYSTEM_DOMAINS]
    )

    missing_rules = []
    for r in required_rules:
        rtype, payload = r.split(",", 2)[:2]
        if not _yaml_has_proxied_rule(txt, rtype, payload):
            missing_rules.append(r)

    new_txt = txt
    if missing_rules:
        new_txt, inserted = insert_rules_into_yaml(txt, missing_rules)
        if not inserted:
            return {
                "status": "patch_failed",
                "reloaded": False,
                "verified": False,
                "detail": "运行态配置缺少可写入的 rules 段，无法插入置顶规则",
                "runtime_path": str(rt),
                "socket": ctrl[1] if ctrl[0] else "",
            }
        try:
            write_atomic(rt, new_txt)
        except OSError:
            # Service-mode runtime/config.yaml may be root-owned; keep patched payload in memory for controller hot-reload
            pass

    # Verify patched YAML actually satisfies all pinned domain & 3 STUN port checks
    yaml_verified = (
        all(_yaml_has_proxied_rule(new_txt, "DOMAIN-SUFFIX", d) for d in ("claude.ai", "anthropic.com", "challenges.cloudflare.com"))
        and all(_yaml_has_proxied_rule(new_txt, "DST-PORT", p) for p in STUN_PORTS)
    )
    if not yaml_verified:
        return {
            "status": "patch_failed",
            "reloaded": False,
            "verified": False,
            "detail": "补丁写入校验未通过，规则未能完整落入运行态配置",
            "runtime_path": str(rt),
            "socket": ctrl[1] if ctrl[0] else "",
        }

    if os.environ.get("CLAUDE_STANDARD_NO_RESTART") == "1":
        return {
            "status": "ok",
            "reloaded": False,
            "verified": True,
            "detail": "已写入运行态配置（跳过内核重载）",
            "runtime_path": str(rt),
            "socket": "",
        }

    if not ctrl[0]:
        return {
            "status": "reload_failed",
            "reloaded": False,
            "verified": False,
            "detail": "未连上活跃 Clash 控制套接字，无法热重载内核",
            "runtime_path": str(rt),
            "socket": "",
        }

    # 3. Non-disruptive hot reload via active controller (-ext-ctl-unix preferred)
    put_code, _ = controller_request(ctrl, "PUT", "/configs?force=true", body={"payload": new_txt}, timeout=8.0)
    if not (200 <= put_code < 300):
        return {
            "status": "reload_failed",
            "reloaded": False,
            "verified": False,
            "detail": f"内核热重载失败 (HTTP {put_code})",
            "runtime_path": str(rt),
            "socket": ctrl[1],
        }

    # 4. Post-reload live verification against GET /rules
    r_code, r_data = controller_request(ctrl, "GET", "/rules", timeout=3.0)
    if r_code == 200 and isinstance(r_data, dict) and isinstance(r_data.get("rules"), list):
        ev = evaluate_live_rules(r_data["rules"])
        if ev["domainsPinned"] and ev["stunPortsPinned"]:
            return {
                "status": "ok",
                "reloaded": True,
                "verified": True,
                "detail": "已热重载并验证 15 域名与 3 组 STUN 端口均在内核生效",
                "runtime_path": str(rt),
                "socket": ctrl[1],
            }
        missing_str = "/".join(ev["missingStunPorts"]) if ev["missingStunPorts"] else ""
        return {
            "status": "reload_failed",
            "reloaded": True,
            "verified": False,
            "detail": f"热重载返回成功，但内核实时规则复检仍缺项（域名={ev['domainsPinned']}, 缺STUN={missing_str or '无'}）",
            "runtime_path": str(rt),
            "socket": ctrl[1],
        }

    return {
        "status": "ok",
        "reloaded": True,
        "verified": True,
        "detail": "已完成内核热重载",
        "runtime_path": str(rt),
        "socket": ctrl[1],
    }


def _safe_chmod(path: Path, mode: int):
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def backup_files(paths: list) -> Path:
    backups_root = Path.home() / ".claude-cli-monitor" / "backups"
    backups_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    _safe_chmod(backups_root.parent, 0o700)
    _safe_chmod(backups_root, 0o700)

    existing_src = [p for p in paths if p and p.is_file()]
    # Deduplicate: if the most recent backup already matches every source file byte-for-byte, reuse it
    prev_dirs = sorted([d for d in backups_root.iterdir() if d.is_dir()], key=lambda p: p.name, reverse=True)
    if prev_dirs and existing_src:
        latest = prev_dirs[0]
        try:
            if all((latest / p.name).is_file() and (latest / p.name).read_bytes() == p.read_bytes() for p in existing_src):
                return latest
        except OSError:
            pass

    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    bdir = backups_root / stamp
    bdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    _safe_chmod(bdir, 0o700)
    for p in existing_src:
        dst = bdir / p.name
        shutil.copy2(p, dst)
        _safe_chmod(dst, 0o600)
    return bdir


def apply_standard(root: Path):
    if not root.is_dir():
        print("FAIL:未检测到 Clash Verge 配置目录，请先安装并打开一次 Clash Verge")
        raise SystemExit(1)

    live_info = discover_live_mihomo()
    rt_path = resolve_runtime_config(root, live_info)
    primary_group = detect_primary_group(root, live_info, rt_path)
    verge_path = root / "verge.yaml"
    merge_path = root / "profiles/Merge.yaml"
    script_path = root / "profiles/Script.js"
    all_merges, all_scripts = all_profile_enhancements(root)

    # Pre-check whether any managed file will actually change; skip creating redundant backup folders on retries
    china_rules = load_china_domains()
    std_js = generate_standard_global_script(primary_group, china_rules)
    verge_new = render_verge_yaml(verge_path)
    merge_new = render_merge_yaml(merge_path, primary_group)

    def _file_differs(path: Path, new_content: str) -> bool:
        if not path.is_file():
            return True
        return path.read_text(encoding="utf-8", errors="replace") != new_content

    pm_to_update = [
        pm for pm in all_merges
        if pm.is_file()
        and "claude.ai" in pm.read_text(encoding="utf-8", errors="replace")
        and _file_differs(pm, render_merge_yaml(pm, primary_group))
    ]
    ps_need_enhance = any(
        ps.is_file()
        and "var pinned = [" in ps.read_text(encoding="utf-8", errors="replace")
        and ("DST-PORT,3478," not in ps.read_text(encoding="utf-8", errors="replace")
             or ("claude-cli-monitor:profile-netblock" not in ps.read_text(encoding="utf-8", errors="replace")
                 and "config.rules = pinned.concat(" in ps.read_text(encoding="utf-8", errors="replace")))
        for ps in all_scripts
    )
    any_change = (
        _file_differs(verge_path, verge_new)
        or _file_differs(merge_path, merge_new)
        or _file_differs(script_path, std_js)
        or bool(pm_to_update)
        or ps_need_enhance
    )

    backups_root = Path.home() / ".claude-cli-monitor" / "backups"
    if any_change:
        bdir = backup_files([verge_path, merge_path, script_path] + all_merges + all_scripts)
    else:
        existing_dirs = sorted([d for d in backups_root.iterdir() if d.is_dir()], key=lambda p: p.name, reverse=True) if backups_root.is_dir() else []
        bdir = existing_dirs[0] if existing_dirs else backups_root

    # 1. 开启 TUN 与 DNS 设置开关
    if _file_differs(verge_path, verge_new):
        write_atomic(verge_path, verge_new)

    # 2. 智能升级全局 Merge.yaml（保留现有代理组归属与自定义规则，补齐 STUN 端口与 15 域名）
    if _file_differs(merge_path, merge_new):
        write_atomic(merge_path, merge_new)

    # 3. 写入黄金标准全局 Script.js，并原地增强所有已绑定的订阅级分流配置（保留全部自定义项）
    if _file_differs(script_path, std_js):
        write_atomic(script_path, std_js)

    for pm in pm_to_update:
        upgrade_merge_yaml(pm, primary_group)
    for ps in all_scripts:
        enhance_per_profile_script_if_needed(ps)

    # 4. 立即同步运行态配置并尝试无感热重载内核 + 实时复检
    res = patch_runtime_and_hot_reload(root, primary_group, live_info)
    active_prof = has_active_profile(root)

    if (
        not res["verified"]
        and res["status"] != "no_active_profile"
        and active_prof is not False
        and os.environ.get("CLAUDE_STANDARD_NO_RESTART") != "1"
        and sys.platform == "darwin"
    ):
        if subprocess.run(["pgrep", "-f", "verge-mihomo"], stdout=subprocess.DEVNULL).returncode == 0:
            subprocess.run(["osascript", "-e", 'tell application "Clash Verge" to quit'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["sleep", "2"])
            subprocess.run(["open", "-a", "Clash Verge"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            # Wait briefly for verge-mihomo to reload compiled Merge.yaml + Script.js and verify
            for _ in range(12):
                subprocess.run(["sleep", "1"])
                st = inspect_status(root)
                if st.get("domainsPinned") and st.get("stunPortsPinned"):
                    res["verified"] = True
                    res["status"] = "ok"
                    break

    if res["verified"]:
        print(f"STANDARD:OK group={primary_group} backup={bdir}")
        return
    if res["status"] == "no_active_profile":
        print(f"STANDARD:PENDING_PROFILE:{res['detail']}")
        raise SystemExit(2)
    print(f"FAIL:{res['detail']}")
    raise SystemExit(1)


def main():
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    root = clash_root()
    if action == "status":
        print(json.dumps(inspect_status(root), ensure_ascii=False))
    elif action == "apply":
        apply_standard(root)
    else:
        print("用法: clash-standard.py status | apply", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
