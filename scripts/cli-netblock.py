#!/usr/bin/env python3
"""Toggle a top-priority Clash REJECT rule targeting only the terminal `claude` CLI process."""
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

PROC_TARGET = "claude.exe" if sys.platform == "win32" else "claude"
RULE = f"PROCESS-NAME,{PROC_TARGET},REJECT"
MARKER = "claude-cli-monitor:netblock"
LEGACY_MARKER = "claude-switcher:netblock"
WRAP_BEGIN = "// >>> claude-cli-monitor:netblock >>>"
WRAP_END = "// <<< claude-cli-monitor:netblock <<<"

WRAP_BLOCK = f"""{WRAP_BEGIN}
;(function () {{
  if (typeof main !== "function") return;
  var _prevMain = main;
  var _isNetblock = function (rule) {{
    if (typeof rule !== "string") return false;
    var parts = rule.split(",");
    if (parts.length < 3) return false;
    var p = parts[1].trim().toLowerCase();
    return parts[0].trim().toUpperCase() === "PROCESS-NAME"
      && (p === "claude" || p === "claude.exe")
      && parts[2].trim().toUpperCase().indexOf("REJECT") === 0;
  }};
  main = function (config) {{
    var incoming = (config && Array.isArray(config.rules)) ? config.rules : [];
    var prepend = (config && Array.isArray(config["prepend-rules"])) ? config["prepend-rules"] : [];
    var hadBlock = incoming.concat(prepend).some(_isNetblock);
    var res = _prevMain.apply(this, arguments) || config;
    if (res && typeof res === "object") {{
      var rules = Array.isArray(res.rules) ? res.rules : [];
      var active = hadBlock || rules.some(_isNetblock);
      if (active) {{
        res["find-process-mode"] = res["find-process-mode"] || "strict";
        res.rules = ["{RULE}"].concat(rules.filter(function (r) {{ return !_isNetblock(r); }}));
      }}
    }}
    return res;
  }};
}})();
{WRAP_END}
"""


class Fail(Exception):
    pass


def is_rule_line(line):
    if MARKER in line or LEGACY_MARKER in line:
        return True
    stripped = line.strip()
    if not stripped.startswith("- "):
        return False
    body = stripped[2:].split("#", 1)[0].strip()
    return body in ("PROCESS-NAME,claude,REJECT", "PROCESS-NAME,claude.exe,REJECT")


def strip_rules(text):
    return "".join(line for line in text.splitlines(keepends=True) if not is_rule_line(line))


def ensure_process_mode(text):
    """Ensure top-level find-process-mode is strict/always so hot-reloaded runtime YAML enforces PROCESS-NAME immediately."""
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        if line[:1].isspace() or not line.strip().startswith("find-process-mode:"):
            continue
        value = line.split(":", 1)[1].split("#", 1)[0].strip().strip('"').strip("'").lower()
        if value in ("strict", "always"):
            return text
        lines[index] = "find-process-mode: strict\n"
        return "".join(lines)
    insert_at = 1 if lines and lines[0].strip() == "---" else 0
    lines.insert(insert_at, "find-process-mode: strict\n")
    return "".join(lines)


def insert_rule(text, key, comment):
    text = strip_rules(text)
    lines = text.splitlines(keepends=True)
    rule_body = RULE + (" # " + MARKER if comment else "")
    for index, line in enumerate(lines):
        if line.strip() != key:
            continue
        indent = "  " if key == "prepend-rules:" else ""
        for nxt in lines[index + 1:]:
            raw = nxt.lstrip("\n")
            if raw.strip().startswith("- "):
                indent = raw[:len(raw) - len(raw.lstrip(" "))]
                break
        lines.insert(index + 1, indent + "- " + rule_body + "\n")
        return "".join(lines)
    if key != "prepend-rules:":
        raise Fail("配置里没有 " + key)
    if text and not text.endswith("\n"):
        text += "\n"
    text += "prepend-rules:\n  - " + rule_body + "\n"
    return text


def patch_script(text):
    if WRAP_BEGIN in text or LEGACY_MARKER in text or "claude-cli-monitor:standard-v1" in text:
        return text
    if not text.strip():
        return "function main(config) { return config; }\n" + WRAP_BLOCK
    if not re.search(r"function\s+main\s*\(", text):
        return text
    if not text.endswith("\n"):
        text += "\n"
    return text + WRAP_BLOCK


def write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def snapshot(paths):
    return {p: (p.read_text(encoding="utf-8", errors="replace") if p.exists() else None) for p in paths}


def restore(saved):
    for path, text in saved.items():
        if text is None:
            if path.exists():
                path.unlink()
        else:
            write_text(path, text)


def _socket_alive(path):
    if not path or not os.path.exists(path) or not hasattr(socket, "AF_UNIX"):
        return False
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.2)
        probe.connect(path)
        return True
    except OSError:
        return False
    finally:
        probe.close()


def read_yaml_scalar(path, key):
    if not path.is_file():
        return ""
    m = re.search(r"^" + re.escape(key) + r":[ \t]*(.*)$", path.read_text(encoding="utf-8", errors="replace"), re.M)
    if not m:
        return ""
    val = m.group(1).strip().strip('"').strip("'")
    return re.split(r"\s+#", val, maxsplit=1)[0].strip()


def resolve_controller(clash_root=None):
    """Return (kind, endpoint, secret) where kind is 'unix', 'http', or ''."""
    secret = ""
    if clash_root:
        for fname in ("clash-verge.yaml", "verge.yaml"):
            sec = read_yaml_scalar(clash_root / fname, "secret")
            if sec:
                secret = sec
                break

    if "NET_SOCK" in os.environ:
        env_sock = os.environ["NET_SOCK"]
        if _socket_alive(env_sock):
            return ("unix", env_sock, secret)
        return ("", "", secret)

    candidates = []
    if clash_root:
        for fname in ("clash-verge.yaml", "verge.yaml"):
            unix_cfg = read_yaml_scalar(clash_root / fname, "external-controller-unix")
            if unix_cfg and os.path.isabs(unix_cfg):
                candidates.append(unix_cfg)
    if hasattr(os, "getuid"):
        uid = os.environ.get("NET_UID") or str(os.getuid())
        candidates.append(f"/var/run/clash-verge-service/users/{uid}/verge-mihomo.sock")
    for cand in candidates:
        if _socket_alive(cand):
            return ("unix", cand, secret)

    if clash_root:
        for fname in ("clash-verge.yaml", "verge.yaml"):
            ep = read_yaml_scalar(clash_root / fname, "external-controller")
            if not ep:
                continue
            url_base = ep if ep.startswith(("http://", "https://")) else f"http://{ep}"
            sp = urlsplit(url_base)
            host = "127.0.0.1" if sp.hostname in ("0.0.0.0", "::", None) else sp.hostname
            if sp.port:
                return ("http", f"{sp.scheme or 'http'}://{host}:{sp.port}", secret)

    return ("", "", secret)


def api(ctrl, method, path, body=None):
    kind, endpoint, secret = ctrl
    if not kind or not endpoint:
        raise Fail("未连上 Clash 控制接口")

    headers = {"Content-Type": "application/json"}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    payload_bytes = json.dumps(body).encode("utf-8") if body is not None else None

    if kind == "unix":
        conn = None
        try:
            conn = http.client.HTTPConnection("localhost", timeout=12)
            conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.sock.settimeout(12)
            conn.sock.connect(endpoint)
            conn.request(method, path, body=payload_bytes, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", "replace")
            code = resp.status
        except OSError as exc:
            raise Fail(f"代理内核没有响应 ({exc})")
        finally:
            if conn:
                conn.close()
    else:
        req = urllib.request.Request(endpoint + path, data=payload_bytes, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                raw = resp.read().decode("utf-8", "replace")
                code = resp.status
        except urllib.error.HTTPError as exc:
            code = exc.code
            raw = ""
        except Exception as exc:
            raise Fail(f"代理内核没有响应 ({exc})")

    if not (200 <= code < 300):
        raise Fail("代理内核拒绝了这次修改")
    if not raw.strip():
        return {}
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raise Fail("代理内核返回的内容无法读取")


def live_rules(ctrl):
    data = api(ctrl, "GET", "/rules")
    rules = data.get("rules") if isinstance(data, dict) else None
    return rules if isinstance(rules, list) else []


def rule_applied(rules):
    for item in rules:
        if not isinstance(item, dict):
            continue
        if (str(item.get("type", "")).lower() == "processname"
                and str(item.get("payload", "")).lower() in ("claude", "claude.exe")
                and str(item.get("proxy", "")).upper().startswith("REJECT")):
            return True
    return False


def tun_on(ctrl):
    data = api(ctrl, "GET", "/configs")
    tun = data.get("tun") if isinstance(data, dict) else None
    return bool(isinstance(tun, dict) and tun.get("enable"))


def reload_payload(ctrl, text):
    api(ctrl, "PUT", "/configs?force=true", {"payload": text})


def claude_ports():
    if sys.platform == "win32":
        return set()
    found = subprocess.run(["pgrep", "-x", "claude"], capture_output=True, text=True)
    pids = [item for item in found.stdout.split() if item.isdigit()]
    if not pids:
        return set()
    listed = subprocess.run(["lsof", "-nP", "-a", "-p", ",".join(pids), "-i"], capture_output=True, text=True)
    ports = set()
    for line in listed.stdout.splitlines()[1:]:
        parts = line.split()
        if not parts:
            continue
        local = parts[-1].split("->", 1)[0]
        if ":" not in local:
            continue
        port = local.rsplit(":", 1)[-1]
        if port.isdigit():
            ports.add(port)
    return ports


def close_claude_connections(ctrl):
    try:
        ports = claude_ports()
        data = api(ctrl, "GET", "/connections")
    except Fail:
        return 0
    connections = data.get("connections") if isinstance(data, dict) else None
    if not isinstance(connections, list):
        return 0
    closed = 0
    for item in connections:
        if not isinstance(item, dict):
            continue
        meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
        port = str(meta.get("sourcePort") or "")
        proc_name = str(meta.get("process") or meta.get("processPath") or "").lower()
        ident = item.get("id")
        is_claude_proc = proc_name in ("claude", "claude.exe") or proc_name.endswith(("/claude", "\\claude.exe"))
        if ident and (is_claude_proc or (ports and port in ports)):
            try:
                api(ctrl, "DELETE", "/connections/" + str(ident))
                closed += 1
            except Fail:
                continue
    return closed


def emit(fields, fail=None):
    lines = []
    if fail:
        lines.append("FAIL:" + fail)
    for key in ("blocked", "applied", "tun", "core", "closed"):
        lines.append(f"{key}={fields.get(key, 0)}")
    note = fields.get("note") or ""
    if note:
        lines.append("note=" + note)
    print("\n".join(lines))
    raise SystemExit(1 if fail else 0)


def paths_from_env():
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA") or str(Path.home() / "AppData/Roaming")
        default_dir = Path(appdata) / "io.github.clash-verge-rev.clash-verge-rev"
    elif sys.platform.startswith("linux"):
        default_dir = Path.home() / ".local/share/io.github.clash-verge-rev.clash-verge-rev"
    else:
        default_dir = Path.home() / "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev"

    raw = os.environ.get("NET_CLASH_DIR")
    root = Path(raw) if raw else default_dir
    if not root.exists():
        raise Fail("未找到 Clash Verge 配置目录")
    return (
        root,
        root / "profiles" / "Merge.yaml",
        root / "clash-verge.yaml",
        root / "profiles" / "Script.js",
    )


def file_has_rule(path):
    if not path.is_file():
        return False
    return any(is_rule_line(line) for line in path.read_text(encoding="utf-8", errors="replace").splitlines())


def apply_files(merge, runtime, script, enabled):
    merge_text = merge.read_text(encoding="utf-8", errors="replace") if merge.is_file() else "prepend-rules:\n"
    if not runtime.is_file():
        raise Fail("找不到正在使用的 Clash 运行配置")
    runtime_text = runtime.read_text(encoding="utf-8", errors="replace")
    script_text = script.read_text(encoding="utf-8", errors="replace") if script.is_file() else None
    if enabled:
        merge_text = insert_rule(merge_text, "prepend-rules:", True)
        runtime_text = ensure_process_mode(insert_rule(runtime_text, "rules:", False))
        if script_text is not None:
            backup = script.with_name("Script.js.bak-cli-monitor")
            if WRAP_BEGIN not in script_text and LEGACY_MARKER not in script_text and not backup.exists():
                shutil.copyfile(script, backup)
            script_text = patch_script(script_text)
    else:
        merge_text = strip_rules(merge_text)
        runtime_text = strip_rules(runtime_text)
    return merge_text, runtime_text, script_text


def main():
    action = os.environ.get("NET_ACTION") or "status"
    if action not in ("status", "on", "off"):
        emit({}, "用法: cli-netblock.py (NET_ACTION=status|on|off)")
    try:
        root, merge, runtime, script = paths_from_env()
    except Fail as exc:
        emit({"core": 0, "tun": 0}, str(exc))

    skip = os.environ.get("NET_SKIP_API") == "1"
    ctrl = ("", "", "") if skip else resolve_controller(root)
    fields = {"blocked": 0, "applied": 0, "tun": 0, "core": 0, "closed": 0, "note": ""}

    if action == "status":
        fields["blocked"] = 1 if file_has_rule(merge) else 0
        if skip or not ctrl[0]:
            fields["note"] = "" if skip else "未连上 Clash 控制接口"
            emit(fields)
        try:
            fields["core"] = 1
            fields["tun"] = 1 if tun_on(ctrl) else 0
            fields["applied"] = 1 if rule_applied(live_rules(ctrl)) else 0
        except Fail as exc:
            fields["note"] = str(exc)
            fields["core"] = 0
        emit(fields)

    if skip:
        try:
            merge_text, runtime_text, script_text = apply_files(merge, runtime, script, action == "on")
        except Fail as exc:
            emit(fields, str(exc))
        write_text(merge, merge_text)
        write_text(runtime, runtime_text)
        if script_text is not None:
            write_text(script, script_text)
        fields["blocked"] = 1 if action == "on" else 0
        fields["note"] = "已写入配置（未重载内核）"
        emit(fields)

    if not ctrl[0]:
        emit(fields, "未连上 Clash 控制接口，无法切换断网规则")

    saved = snapshot((merge, runtime, script))
    try:
        merge_text, runtime_text, script_text = apply_files(merge, runtime, script, action == "on")
        write_text(merge, merge_text)
        write_text(runtime, runtime_text)
        if script_text is not None:
            write_text(script, script_text)
        reload_payload(ctrl, runtime_text)
        applied = rule_applied(live_rules(ctrl))
        if action == "on" and not applied:
            raise Fail("断网规则未在内核生效，已自动回滚")
        if action == "off" and applied:
            raise Fail("断网规则未能移除，已自动回滚")
        fields["core"] = 1
        fields["tun"] = 1 if tun_on(ctrl) else 0
        fields["applied"] = 1 if applied else 0
        fields["blocked"] = 1 if file_has_rule(merge) else 0
        if action == "on":
            fields["closed"] = close_claude_connections(ctrl)
            fields["note"] = "已切断终端 claude 联网" if fields["tun"] else "规则已生效，但 TUN 未开，可能被绕过"
        else:
            fields["note"] = "已恢复终端 claude 联网"
        emit(fields)
    except Fail as exc:
        restore(saved)
        try:
            if runtime.is_file():
                reload_payload(ctrl, runtime.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            pass
        emit(fields, str(exc))
    except Exception:
        restore(saved)
        try:
            if runtime.is_file():
                reload_payload(ctrl, runtime.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            pass
        emit(fields, "切换终端断网规则失败，已回滚")


if __name__ == "__main__":
    main()
