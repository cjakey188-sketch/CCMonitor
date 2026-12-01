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


def detect_primary_group(root: Path) -> str:
    builtin = {"DIRECT", "REJECT", "GLOBAL", "PASS", "COMPATIBLE", "Claude", "Claude-Lock"}
    rt = root / "clash-verge.yaml"
    if rt.is_file():
        txt = rt.read_text(encoding="utf-8", errors="replace")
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
        for pref in ("Residential", "US-Residential", "PROXY", "Proxy", "节点选择", "自动选择"):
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
    verge_txt = (root / "verge.yaml").read_text(encoding="utf-8", errors="replace") if (root / "verge.yaml").is_file() else ""
    rt_txt = (root / "clash-verge.yaml").read_text(encoding="utf-8", errors="replace") if (root / "clash-verge.yaml").is_file() else ""
    merge_txt = (root / "profiles/Merge.yaml").read_text(encoding="utf-8", errors="replace") if (root / "profiles/Merge.yaml").is_file() else ""
    script_txt = (root / "profiles/Script.js").read_text(encoding="utf-8", errors="replace") if (root / "profiles/Script.js").is_file() else ""
    prof_merge, prof_script = active_profile_enhancements(root)
    p_script_txt = prof_script.read_text(encoding="utf-8", errors="replace") if (prof_script and prof_script.is_file()) else ""
    p_merge_txt = prof_merge.read_text(encoding="utf-8", errors="replace") if (prof_merge and prof_merge.is_file()) else ""

    has_rt = bool(rt_txt.strip())
    tun_enabled = ("enable_tun_mode: true" in verge_txt) or bool(re.search(r"tun:\s*\n(?:[ \t]+.*\n)*?[ \t]+enable:\s*true", rt_txt))
    fail_closed = ("stripEscape" in script_txt) or (STANDARD_MARKER in script_txt)
    if has_rt:
        domains_pinned = (
            "DOMAIN-SUFFIX,claude.ai," in rt_txt
            and "DOMAIN-SUFFIX,anthropic.com," in rt_txt
            and "DOMAIN-SUFFIX,challenges.cloudflare.com," in rt_txt
        )
        stun_pinned = all(f"DST-PORT,{p}," in rt_txt for p in STUN_PORTS)
    else:
        domains_pinned = (
            "DOMAIN-SUFFIX,claude.ai," in merge_txt
            and "DOMAIN-SUFFIX,challenges.cloudflare.com," in merge_txt
        )
        stun_pinned = (
            all(f"DST-PORT,{p}," in merge_txt for p in STUN_PORTS)
            or all(f"DST-PORT,{p}," in p_merge_txt for p in STUN_PORTS)
            or all(f"DST-PORT,{p}," in p_script_txt for p in STUN_PORTS)
        )
    split_dns_sniffer = (
        ("enhanced-mode: fake-ip" in rt_txt or '"enhanced-mode": "fake-ip"' in script_txt or '"enhanced-mode": "fake-ip"' in p_script_txt)
        and ("sniffer:" in rt_txt or "config.sniffer" in script_txt or "config.sniffer" in p_script_txt)
    )
    china_split = (
        ("RULE-SET,cncidr,DIRECT" in rt_txt)
        or ("RULE-SET,direct,DIRECT" in rt_txt)
        or ("CHINA_DOMAIN_RULES" in script_txt)
        or ("CHINA_DOMAIN_RULES" in p_script_txt)
    )

    return {
        "tunEnabled": tun_enabled,
        "failClosedGroup": fail_closed,
        "domainsPinned": domains_pinned,
        "stunPortsPinned": stun_pinned,
        "splitDnsAndSniffer": split_dns_sniffer,
        "chinaSplitTunnel": china_split,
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


def upgrade_merge_yaml(merge_path: Path, primary_group: str):
    """Smart-upgrade Merge.yaml: preserve user custom rules & existing group targets, ensure STUN ports + 15 domains."""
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

    content = (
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
    write_atomic(merge_path, content)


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


def update_verge_yaml(verge_path: Path):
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
        write_atomic(verge_path, txt)
    else:
        write_atomic(verge_path, "enable_tun_mode: true\nenable_dns_settings: true\n")


def patch_runtime_and_hot_reload(root: Path, primary_group: str):
    """Ensure live clash-verge.yaml has all STUN ports + 15 Claude/Ecosystem domains pinned at the top and hot-reload Mihomo."""
    rt = root / "clash-verge.yaml"
    if not rt.is_file():
        return False
    txt = rt.read_text(encoding="utf-8", errors="replace")

    m_grp = re.search(r"^\s*-\s*DOMAIN-SUFFIX,claude\.ai,([^,\s#]+)", txt, re.M)
    grp = m_grp.group(1).strip() if m_grp else primary_group

    required_rules = (
        [f"DST-PORT,{p},{grp}" for p in STUN_PORTS]
        + [f"DOMAIN,{sd},{grp}" for sd in STUN_DOMAINS]
        + [f"DOMAIN-SUFFIX,{cd},{grp}" for cd in CORE_CLAUDE_DOMAINS]
        + [f"DOMAIN-SUFFIX,{ed},{grp}" for ed in ECOSYSTEM_DOMAINS]
    )

    missing_prefixes = []
    for r in required_rules:
        key_prefix = ",".join(r.split(",")[:2]) + ","
        if key_prefix not in txt:
            missing_prefixes.append(r)

    new_txt = txt
    if missing_prefixes:
        lines = txt.splitlines(keepends=True)
        for idx, ln in enumerate(lines):
            if ln.strip() == "rules:":
                insert_at = idx + 1
                while insert_at < len(lines):
                    s = lines[insert_at].strip()
                    if s.startswith("- PROCESS-"):
                        insert_at += 1
                    else:
                        break
                indent = ""
                if insert_at < len(lines) and lines[insert_at].startswith("  - "):
                    indent = "  "
                add_lines = [f"{indent}- {r}\n" for r in missing_prefixes]
                lines[insert_at:insert_at] = add_lines
                break
        new_txt = "".join(lines)
        write_atomic(rt, new_txt)

    if os.environ.get("CLAUDE_STANDARD_NO_RESTART") == "1":
        return True

    secret = ""
    http_controllers = []
    candidates = []
    for fname in ("clash-verge.yaml", "verge.yaml"):
        fpath = root / fname
        if fpath.is_file():
            ftxt = fpath.read_text(encoding="utf-8", errors="replace")
            if not secret:
                m_sec = re.search(r"^secret:\s*(.+)$", ftxt, re.M)
                if m_sec:
                    secret = re.split(r"\s+#", m_sec.group(1).strip().strip('"').strip("'"), maxsplit=1)[0].strip()
            m_u = re.search(r"^external-controller-unix:\s*(.+)$", ftxt, re.M)
            if m_u:
                u = m_u.group(1).strip().strip('"').strip("'")
                if os.path.isabs(u):
                    candidates.append(u)
            m_ep = re.search(r"^external-controller:\s*(.+)$", ftxt, re.M)
            if m_ep:
                ep = re.split(r"\s+#", m_ep.group(1).strip().strip('"').strip("'"), maxsplit=1)[0].strip()
                if ep:
                    http_controllers.append(ep)
    if hasattr(os, "getuid"):
        candidates.append(f"/var/run/clash-verge-service/users/{os.getuid()}/verge-mihomo.sock")

    payload = json.dumps({"payload": new_txt}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"

    # 1. Try non-disruptive hot reload via Unix socket (macOS / Linux)
    for sock_path in candidates:
        if not os.path.exists(sock_path) or not hasattr(socket, "AF_UNIX"):
            continue
        conn = None
        try:
            conn = http.client.HTTPConnection("localhost", timeout=8)
            conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.sock.settimeout(8)
            conn.sock.connect(sock_path)
            conn.request("PUT", "/configs?force=true", body=payload, headers=headers)
            resp = conn.getresponse()
            resp.read()
            if 200 <= resp.status < 300:
                return True
        except OSError:
            continue
        finally:
            if conn:
                conn.close()

    # 2. Fallback to HTTP external-controller (Windows / TCP controller)
    for ep in http_controllers:
        url_base = ep if ep.startswith(("http://", "https://")) else f"http://{ep}"
        sp = urlsplit(url_base)
        host = "127.0.0.1" if sp.hostname in ("0.0.0.0", "::", None) else sp.hostname
        if not sp.port:
            continue
        try:
            req = urllib.request.Request(
                f"{sp.scheme or 'http'}://{host}:{sp.port}/configs?force=true",
                data=payload,
                headers=headers,
                method="PUT",
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                if 200 <= resp.status < 300:
                    return True
        except Exception:
            continue
    return False


def _safe_chmod(path: Path, mode: int):
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def backup_files(paths: list) -> Path:
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    bdir = Path.home() / ".claude-cli-monitor" / "backups" / stamp
    bdir.mkdir(parents=True, exist_ok=True, mode=0o700)
    _safe_chmod(bdir.parent.parent, 0o700)
    _safe_chmod(bdir.parent, 0o700)
    _safe_chmod(bdir, 0o700)
    for p in paths:
        if p and p.is_file():
            dst = bdir / p.name
            shutil.copy2(p, dst)
            _safe_chmod(dst, 0o600)
    return bdir


def apply_standard(root: Path):
    if not root.is_dir():
        print("FAIL:未检测到 Clash Verge 配置目录，请先安装并打开一次 Clash Verge")
        raise SystemExit(1)

    primary_group = detect_primary_group(root)
    verge_path = root / "verge.yaml"
    merge_path = root / "profiles/Merge.yaml"
    script_path = root / "profiles/Script.js"
    all_merges, all_scripts = all_profile_enhancements(root)

    bdir = backup_files([verge_path, merge_path, script_path] + all_merges + all_scripts)

    # 1. 开启 TUN 与 DNS 设置开关
    update_verge_yaml(verge_path)

    # 2. 智能升级全局 Merge.yaml（保留现有代理组归属与自定义规则，补齐 STUN 端口与 15 域名）
    upgrade_merge_yaml(merge_path, primary_group)

    # 3. 写入黄金标准全局 Script.js，并原地增强所有已绑定的订阅级分流配置（保留全部自定义项）
    china_rules = load_china_domains()
    std_js = generate_standard_global_script(primary_group, china_rules)
    write_atomic(script_path, std_js)

    for pm in all_merges:
        if pm.is_file() and "claude.ai" in pm.read_text(encoding="utf-8", errors="replace"):
            upgrade_merge_yaml(pm, primary_group)
    for ps in all_scripts:
        enhance_per_profile_script_if_needed(ps)

    # 4. 立即同步运行态配置并尝试无感热重载内核
    reloaded = patch_runtime_and_hot_reload(root, primary_group)
    if not reloaded and os.environ.get("CLAUDE_STANDARD_NO_RESTART") != "1" and sys.platform == "darwin":
        if subprocess.run(["pgrep", "-f", "verge-mihomo"], stdout=subprocess.DEVNULL).returncode == 0:
            subprocess.run(["osascript", "-e", 'tell application "Clash Verge" to quit'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["sleep", "2"])
            subprocess.run(["open", "-a", "Clash Verge"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    print(f"STANDARD:OK group={primary_group} backup={bdir}")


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
