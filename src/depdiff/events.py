"""Turn raw syscalls + sinkhole logs into normalized, comparable behaviour events."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, asdict

from .trace_parser import Syscall, parse_sockaddr, parse_string_list, unquote

WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")


@dataclass
class Event:
    phase: str          # install | import
    kind: str           # file_read, file_write, file_delete, file_perm, exec,
                        # module_load, net_connect, net_send, dns, payload, priv
    target: str         # normalized target (path, argv, host:port, domain ...)
    ts: float
    ok: bool = True
    detail: str = ""

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.phase, self.kind, self.target)

    def to_dict(self) -> dict:
        return asdict(self)


class Normalizer:
    """Rewrites run-specific paths/versions into stable placeholders so that
    behaviour from the old and new version can be compared 1:1."""

    def __init__(self, paths: dict, package: str, version: str):
        self.subs: list[tuple[str, str]] = []
        for key, token in (("site", "<SITE>"), ("venv", "<VENV>"), ("home", "~"),
                           ("tmp", "<TMP>"), ("base", "<WORK>"), ("pylib", "<PYLIB>")):
            if paths.get(key):
                self.subs.append((paths[key].rstrip("/"), token))
        # longest first, so <SITE> wins over <VENV> wins over <WORK>
        self.subs.sort(key=lambda s: -len(s[0]))
        pv = re.escape(version)
        self.version_re = re.compile(rf"(?<![\d.]){pv}(?![\d])")
        self.pyver_re = re.compile(r"python3\.\d+")
        self.rand_re = re.compile(
            r"(pip-[a-z-]*?[-_])[a-z0-9_]{6,}|(\.pyc\.)\d+|(/tmp[a-z0-9_]{6,})|(-)[a-z0-9_]{8}(?=$|/)"
        )
        # tempfile.mkstemp-style names: "RECORDv16cus4o.tmp", "<TMP>/5zcn1dll"
        self.mkstemp_re = re.compile(r"[a-z0-9_]{8}\.tmp$|(?<=<TMP>/)[a-z0-9_]{8}(?=$|/)")
        self.home = paths.get("home", "")

    def path(self, p: str) -> str:
        if p and not p.startswith(("/", "<", "~")):
            p = "<REL>/" + p.lstrip("./")
        for real, tok in self.subs:
            if p == real or p.startswith(real + "/"):
                p = tok + p[len(real):]
                break
        p = self.version_re.sub("<VER>", p)
        p = self.pyver_re.sub("python3.X", p)
        p = self.rand_re.sub(lambda m: (m.group(1) or m.group(2) or m.group(4) or "/tmp") + "*", p)
        p = self.mkstemp_re.sub("*", p)
        return p

    def text(self, s: str) -> str:
        for real, tok in self.subs:
            s = s.replace(real, tok)
        s = self.version_re.sub("<VER>", s)
        return self.pyver_re.sub("python3.X", s)


NOISE_RE = re.compile(r"(__pycache__|\.pyc$|^/dev/(null|urandom|tty|pts)|^/etc/ld\.so|"
                      r"^/(usr/)?lib(64)?/.*\.so[.\d]*$|^/proc/self/(fd|mountinfo|status)|"
                      r"^/sys/|locale|gconv|^/usr/share/zoneinfo)")

SENSITIVE_HINT = re.compile(r"(^~|^/root|^/home|^/etc/(shadow|passwd|sudoers|ssh)|"
                            r"/proc/\d+/environ|/proc/self/environ|\.ssh|\.aws|\.kube|\.docker|"
                            r"\.netrc|\.git-credentials|\.pypirc|\.npmrc|id_rsa|id_ed25519|"
                            r"\.config/gh|\.config/gcloud|\.azure|\.bash_history)")


def _module_from_path(p: str) -> str | None:
    """Map <PYLIB>/python3.X/json/__init__.py -> 'json' (stdlib) and
    <SITE>/foo/bar.py -> 'site:foo.bar'."""
    m = re.match(r"^<PYLIB>/python3\.X/(lib-dynload/)?(.+?)(\.cpython-[^/]*\.so|\.py)$", p)
    if m:
        mod = m.group(2).replace("/", ".")
        if mod.endswith(".__init__"):
            mod = mod[: -len(".__init__")]
        if mod.startswith(("site-packages", "test")):
            return None
        return mod
    m = re.match(r"^<SITE>/(.+?)(\.cpython-[^/]*\.so|\.abi3\.so|\.py)$", p)
    if m:
        mod = m.group(1).replace("/", ".")
        if mod.endswith(".__init__"):
            mod = mod[: -len(".__init__")]
        if mod.startswith(("pip.", "pip", "_distutils_hack", "setuptools", "pkg_resources")):
            return None
        return "site:" + mod
    return None


def syscalls_to_events(calls: list[Syscall], phase: str, norm: Normalizer) -> list[Event]:
    events: list[Event] = []
    for c in calls:
        name = c.name
        try:
            if name in ("open", "openat", "openat2", "creat"):
                idx = 1 if name.startswith("openat") else 0
                path = unquote(c.args[idx])
                flags = c.args[idx + 1] if len(c.args) > idx + 1 else ""
                if name == "creat":
                    flags = "O_CREAT|O_WRONLY"
                np = norm.path(path)
                if not c.ok:
                    # failed probes are only interesting for sensitive locations
                    if SENSITIVE_HINT.search(np):
                        events.append(Event(phase, "file_read", np, c.ts, ok=False, detail=c.error or ""))
                    continue
                if NOISE_RE.search(np):
                    continue
                if "O_DIRECTORY" in flags:
                    continue
                if any(f in flags for f in WRITE_FLAGS):
                    events.append(Event(phase, "file_write", np, c.ts))
                    continue
                mod = _module_from_path(np)
                if mod:
                    events.append(Event(phase, "module_load", mod, c.ts))
                    continue
                if np.startswith("<PYLIB>/"):
                    continue
                events.append(Event(phase, "file_read", np, c.ts))
            elif name in ("execve", "execveat"):
                idx = 1 if name == "execveat" else 0
                prog = norm.path(unquote(c.args[idx]))
                argv = [norm.path(a) if a.startswith("/") else norm.text(a)
                        for a in parse_string_list(c.args[idx + 1])]
                if not c.ok:
                    continue  # PATH lookup misses; the successful exec is recorded
                target = " ".join(argv)[:300] if argv else prog
                # pip's own build-backend subprocesses (sdist builds) -> stable label
                if " <SITE>/pip/" in f" {target}":
                    hook = re.search(r"_in_process\.py (\w+)|__pip-runner__\.py (\w+)", target)
                    target = "pip-internal " + ((hook.group(1) or hook.group(2)) if hook else "subprocess")
                events.append(Event(phase, "exec", target, c.ts, ok=c.ok, detail=prog))
            elif name == "connect":
                sa = parse_sockaddr(c.args[1]) if len(c.args) > 1 else None
                if not sa:
                    continue
                if sa["family"] == "unix":
                    p = sa.get("path") or ""
                    if "nscd" in p:
                        continue
                    events.append(Event(phase, "net_connect", f"unix:{norm.path(p)}", c.ts, ok=c.ok))
                else:
                    ip, port = sa.get("ip"), sa.get("port")
                    if ip == "127.0.0.53" and port == 53:
                        continue  # our own resolver; DNS is captured by the sinkhole
                    events.append(Event(phase, "net_connect", f"{ip}:{port}", c.ts, ok=c.ok,
                                        detail=c.error or ""))
            elif name == "sendto":
                if len(c.args) >= 5 and "sa_family" in c.args[4]:
                    sa = parse_sockaddr(c.args[4])
                    if sa and sa.get("ip") and not (sa["ip"] == "127.0.0.53" and sa.get("port") == 53):
                        events.append(Event(phase, "net_send", f"{sa['ip']}:{sa.get('port')}", c.ts, ok=c.ok))
            elif name in ("unlink", "unlinkat"):
                path = unquote(c.args[1 if name == "unlinkat" else 0])
                np = norm.path(path)
                if c.ok and not NOISE_RE.search(np):
                    events.append(Event(phase, "file_delete", np, c.ts))
            elif name in ("rename", "renameat", "renameat2"):
                dst = unquote(c.args[1] if name == "rename" else c.args[3])
                np = norm.path(dst)
                if c.ok and not NOISE_RE.search(np):
                    events.append(Event(phase, "file_write", np, c.ts))
            elif name in ("chmod", "fchmodat"):
                path = unquote(c.args[1 if name == "fchmodat" else 0])
                mode = c.args[2 if name == "fchmodat" else 1]
                np = norm.path(path)
                if c.ok and not NOISE_RE.search(np):
                    events.append(Event(phase, "file_perm", np, c.ts, detail=mode))
            elif name in ("symlink", "symlinkat", "link", "linkat"):
                dst = unquote(c.args[-1] if name in ("symlink", "link") else c.args[-1])
                if name in ("symlinkat", "linkat"):
                    dst = unquote(c.args[2] if name == "symlinkat" else c.args[3])
                np = norm.path(dst)
                if c.ok and not NOISE_RE.search(np):
                    events.append(Event(phase, "file_write", np, c.ts, detail=name))
            elif name == "ptrace":
                events.append(Event(phase, "priv", f"ptrace {c.args[0]}", c.ts, ok=c.ok))
            elif name in ("setuid", "setgid"):
                events.append(Event(phase, "priv", f"{name}({c.args[0]})", c.ts, ok=c.ok))
        except (IndexError, ValueError):
            continue
    return events


def sinkhole_to_events(sink: dict, phases: dict) -> list[Event]:
    """Attribute sinkhole DNS queries and captured connections to a phase by time."""

    def phase_for(t: float) -> str:
        imp = phases.get("import")
        if imp and t >= imp["start"] - 0.05:
            return "import"
        return "install"

    events: list[Event] = []
    for q in sink.get("dns", []):
        if q.get("qtype") not in ("A", "AAAA", "TXT", "MX", "CNAME"):
            continue
        events.append(Event(phase_for(q["t"]), "dns", q["name"], q["t"], detail=q.get("qtype", "")))
    for c in sink.get("connections", []):
        host = c.get("domain") or c.get("sni") or c.get("dst_ip")
        payload = base64.b64decode(c.get("payload_b64", ""))
        events.append(Event(phase_for(c["t"]), "payload", f"{host}:{c['port']}", c["t"],
                            detail=payload[:2048].decode("utf-8", "replace")))
    return events


def resolve_sinkhole_ips(events: list[Event], sink: dict) -> None:
    """Rewrite connect targets like 127.66.0.1:443 into evil.example:443."""
    ip_map = {ip: d for d, ip in sink.get("allocations", {}).items()}
    for e in events:
        if e.kind in ("net_connect", "net_send") and e.target.startswith("127.66."):
            ip, _, port = e.target.partition(":")
            if ip in ip_map:
                e.target = f"{ip_map[ip]}:{port}"
