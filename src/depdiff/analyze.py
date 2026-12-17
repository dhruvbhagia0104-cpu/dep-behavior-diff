"""Diff two behaviour profiles and turn the differences into scored findings."""

from __future__ import annotations

import base64
import re
from collections import Counter, defaultdict

from .events import Event
from .honeytokens import SENSITIVE_PATTERNS

SEVERITY_WEIGHT = {"critical": 60, "high": 30, "medium": 12, "low": 3, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

SHELLS = re.compile(r"(^|/)(sh|bash|dash|zsh|ash|busybox)( |$)")
NET_TOOLS = re.compile(r"(^|/|\s)(curl|wget|nc|ncat|netcat|socat|ssh|scp|telnet|ftp|tftp)( |$)")
RECON = re.compile(r"(^|/|\s)(whoami|id|uname|hostname|ifconfig|ip|ps|env|printenv|cat /etc/passwd|lsb_release)( |$)")
DECODE_EXEC = re.compile(r"(base64 -d|base64 --decode|\| *(sh|bash)|python3?\S* -c|chmod \+x|/dev/tcp/)")
PERSISTENCE = re.compile(r"(~/\.(bashrc|bash_profile|profile|zshrc)|crontab|/etc/cron|systemd|autostart|"
                         r"/etc/rc\.local|~/\.config/fish|\.ssh/authorized_keys|/etc/ld\.so\.preload)")
RISKY_MODULES = {
    "socket": "raw network sockets", "ssl": "TLS connections", "http.client": "HTTP client",
    "urllib.request": "HTTP requests", "ftplib": "FTP", "smtplib": "email sending",
    "subprocess": "running external programs", "pty": "pseudo-terminals (reverse shells)",
    "ctypes": "native code / memory access", "marshal": "loading compiled bytecode",
    "base64": "base64 encoding (often used to hide payloads)", "zlib": "compression",
    "telnetlib": "telnet", "webbrowser": "opening browsers", "getpass": "reading passwords",
    "sqlite3": "reading SQLite DBs (browser cookies, wallets)",
}


def sensitive_label(path: str) -> str | None:
    for rx, label in SENSITIVE_PATTERNS:
        if re.search(rx, path):
            return label
    return None


def profile(events: list[Event]) -> dict[tuple, int]:
    return Counter(e.key for e in events)


def diff_profiles(old: list[Event], new: list[Event]) -> dict:
    po, pn = profile(old), profile(new)
    added = {k: v for k, v in pn.items() if k not in po}
    removed = {k: v for k, v in po.items() if k not in pn}
    common = {k for k in pn if k in po}
    out: dict = defaultdict(lambda: defaultdict(lambda: {"added": [], "removed": [], "unchanged": 0}))
    for (phase, kind, target), n in sorted(added.items()):
        out[phase][kind]["added"].append({"target": target, "count": n})
    for (phase, kind, target), n in sorted(removed.items()):
        out[phase][kind]["removed"].append({"target": target, "count": n})
    for phase, kind, _ in common:
        out[phase][kind]["unchanged"] += 1
    return {ph: dict(kinds) for ph, kinds in out.items()}, set(added)


def _f(sev, rule, title, detail, phase=None, evidence=None):
    return {"severity": sev, "rule": rule, "title": title, "detail": detail,
            "phase": phase, "evidence": evidence or []}


B64_BLOB = re.compile(r"[A-Za-z0-9+/=_-]{24,}")


def contains_marker(payload: str, marker: str) -> bool:
    """Marker in the clear, or hidden inside base64 / hex / urlsafe-b64 blobs."""
    if not marker:
        return False
    if marker in payload or marker.encode().hex() in payload.lower():
        return True
    for blob in B64_BLOB.findall(payload):
        for dec in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                if marker.encode() in dec(blob + "=" * (-len(blob) % 4)):
                    return True
            except Exception:
                continue
    return False


def decoded_blobs(payload: str, limit: int = 1500) -> str | None:
    """Return any base64 blobs in the payload that decode to readable text."""
    out = []
    for blob in B64_BLOB.findall(payload):
        if len(blob) < 40:
            continue
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
        except Exception:
            continue
        text = raw.decode("utf-8", "replace")
        printable = sum(c.isprintable() or c in "\n\t" for c in text) / max(1, len(text))
        if printable > 0.9:
            out.append(text)
    joined = "\n".join(out)
    return joined[:limit] if joined else None


MERGEABLE = {"recon-exec", "new-exec", "risky-module", "shell-exec", "write-outside-env", "write-home"}


def merge_findings(findings: list[dict]) -> list[dict]:
    merged: list[dict] = []
    index: dict[tuple, dict] = {}
    for f in findings:
        key = (f["rule"], f["phase"], f["severity"])
        if f["rule"] in MERGEABLE and key in index:
            m = index[key]
            m["evidence"].extend(e for e in f["evidence"] if e not in m["evidence"])
            m["count"] = m.get("count", 1) + 1
            continue
        f = {**f, "evidence": list(f["evidence"])}
        index[key] = f
        merged.append(f)
    for m in merged:
        if m.get("count", 1) > 1:
            m["detail"] = f"{m['count']} new occurrences: " + ", ".join(f"`{e}`" for e in m["evidence"][:6])
            m["evidence"] = ["\n".join(m["evidence"][:20])]
    return merged


def findings_for(new_events: list[Event], added_keys: set, static_changes: list[dict],
                 marker: str, new_meta: dict) -> list[dict]:
    findings: list[dict] = []
    new_only = [e for e in new_events if e.key in added_keys]
    seen: set = set()

    def once(key) -> bool:
        if key in seen:
            return False
        seen.add(key)
        return True

    # --- 1. Confirmed exfiltration: honeytoken marker left the sandbox ------
    for e in new_events:
        if e.kind == "payload" and contains_marker(e.detail, marker) and once(("exfil", e.target)):
            findings.append(_f("critical", "honeytoken-exfiltration",
                               f"Decoy credentials were sent to {e.target}",
                               "A planted fake secret appeared in outbound network traffic. "
                               "This is direct evidence of credential theft.",
                               e.phase, [e.target, e.detail[:900]]
                               + ([decoded] if (decoded := decoded_blobs(e.detail)) else [])))

    for e in new_only:
        t = e.target
        if e.kind == "file_read":
            label = sensitive_label(t)
            if label and once(("sens", t)):
                sev = "critical" if e.phase == "import" or "key" in label.lower() or "credential" in label.lower() or "token" in label.lower() else "high"
                findings.append(_f(sev, "sensitive-file-access",
                                   f"Reads {label}", f"New version accesses `{t}`"
                                   + ("" if e.ok else " (file not present, attempt still recorded)"),
                                   e.phase, [t]))
        elif e.kind == "file_write":
            if PERSISTENCE.search(t) and once(("persist", t)):
                findings.append(_f("high", "persistence", "Modifies a startup / persistence location",
                                   f"Writes to `{t}`", e.phase, [t]))
            elif t.endswith(".pth") and "pip-build-env" not in t and once(("pth", t)):
                findings.append(_f("high", "pth-hook", "Installs a .pth startup hook",
                                   f"`{t}` executes on every Python interpreter start", e.phase, [t]))
            elif not t.startswith(("<SITE>", "<VENV>", "<TMP>", "<WORK>", "<REL>", "/tmp", "~")) and once(("wout", t)):
                findings.append(_f("medium", "write-outside-env", "Writes outside the virtualenv",
                                   f"Writes to `{t}`", e.phase, [t]))
            elif t.startswith("~") and once(("whome", t)):
                findings.append(_f("medium", "write-home", "Writes into the home directory",
                                   f"Writes to `{t}`", e.phase, [t]))
        elif e.kind == "exec":
            if t.startswith("pip-internal") or not once(("exec", t)):
                continue
            if DECODE_EXEC.search(t):
                findings.append(_f("high", "obfuscated-exec", "Runs an obfuscated / piped command",
                                   f"`{t}`", e.phase, [t]))
            elif NET_TOOLS.search(t):
                findings.append(_f("high", "network-tool-exec", "Launches a network tool",
                                   f"`{t}`", e.phase, [t]))
            elif SHELLS.search(t):
                findings.append(_f("high" if e.phase == "import" else "medium", "shell-exec",
                                   "Spawns a shell", f"`{t}`", e.phase, [t]))
            elif RECON.search(t):
                findings.append(_f("medium", "recon-exec", "Runs system reconnaissance commands",
                                   f"`{t}`", e.phase, [t]))
            else:
                findings.append(_f("low", "new-exec", "Runs a new program", f"`{t}`", e.phase, [t]))
        elif e.kind == "dns" and once(("dns", t)):
            findings.append(_f("high", "dns-lookup", f"Looks up {t}",
                               f"New DNS query for `{t}` during {e.phase}. Packages should not "
                               f"reach the network on {e.phase}.", e.phase, [t]))
        elif e.kind in ("net_connect", "net_send") and not t.startswith("unix:") and once(("net", t)):
            findings.append(_f("high", "network-connect", f"Connects to {t}",
                               f"New outbound connection attempt during {e.phase}", e.phase, [t]))
        elif e.kind == "payload" and ("exfil", t) not in seen and once(("payload", t)):
            findings.append(_f("high", "data-sent", f"Sends data to {t}",
                               "Bytes were sent to a remote host (captured by the sinkhole)",
                               e.phase, [t, e.detail[:600]]))
        elif e.kind == "priv" and once(("priv", t)):
            findings.append(_f("high", "privilege", "Privilege / debugging syscall", f"`{t}`", e.phase, [t]))
        elif e.kind == "module_load" and not t.startswith("site:"):
            base = t.split(".")[0] if t not in RISKY_MODULES else t
            for mod in (t, base):
                if mod in RISKY_MODULES and once(("mod", mod, e.phase)):
                    findings.append(_f("medium" if e.phase == "import" else "low", "risky-module",
                                       f"Newly loads `{mod}` at {e.phase}",
                                       f"{RISKY_MODULES[mod].capitalize()} — the old version did not load this.",
                                       e.phase, [mod]))
                    break

    # --- static changes ------------------------------------------------------
    for c in static_changes:
        t = c["type"]
        if t == "new_pth":
            findings.append(_f("high", "static-pth", "New .pth file in package", c["detail"], "static"))
        elif t == "format_downgrade":
            findings.append(_f("medium", "static-sdist", "Wheel replaced by source distribution", c["detail"], "static"))
        elif t == "new_setup_py":
            findings.append(_f("low", "static-setup-py", "setup.py added", c["detail"], "static"))
        elif t == "new_dependency":
            findings.append(_f("medium", "static-new-dep", f"New dependency: {c['detail']}",
                               "A dependency that the old version did not pull in", "static", [c["detail"]]))
        elif t == "new_code_pattern":
            sev = "medium" if c["pattern"] in ("exec_decode", "home_secrets", "base64_blob") else "low"
            findings.append(_f(sev, f"static-{c['pattern']}", f"New code pattern: {c['pattern'].replace('_', ' ')}",
                               f"Found in {c['detail']}", "static"))
        elif t == "size_jump":
            findings.append(_f("low", "static-size", "Large size increase", c["detail"], "static"))

    if new_meta.get("install_failed"):
        findings.append(_f("info", "install-failed", "New version failed to install in the sandbox",
                           new_meta["install_failed"], "install"))

    findings.sort(key=lambda f: SEVERITY_ORDER.index(f["severity"]))
    return merge_findings(findings)


def score(findings: list[dict]) -> tuple[int, str]:
    total = sum(SEVERITY_WEIGHT[f["severity"]] for f in findings)
    s = min(100, total)
    sevs = {f["severity"] for f in findings}
    if "critical" in sevs:
        verdict = "malicious"
    elif "high" in sevs:
        verdict = "suspicious"
    elif "medium" in sevs:
        verdict = "review"
    else:
        verdict = "safe"
    return s, verdict
