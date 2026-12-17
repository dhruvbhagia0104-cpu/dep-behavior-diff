"""Parse `strace -f -ttt` output into structured syscall records."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

LINE_RE = re.compile(r"^(?P<pid>\d+)\s+(?P<ts>\d+\.\d+)\s+(?P<rest>.*)$")
CALL_RE = re.compile(r"^(?P<name>\w+)\((?P<args>.*)\)\s+=\s+(?P<ret>-?\d+|\?|0x[0-9a-f]+)(?P<tail>.*)$", re.S)
UNFINISHED = " <unfinished ...>"
RESUMED_RE = re.compile(r"^<\.\.\. (?P<name>\w+) resumed>(?P<rest>.*)$", re.S)


@dataclass
class Syscall:
    pid: int
    ts: float
    name: str
    args: list[str]
    ret: str
    error: str | None = None
    raw: str = field(default="", repr=False)

    @property
    def ok(self) -> bool:
        return self.error is None and self.ret not in ("?",) and not self.ret.startswith("-")


def split_args(s: str) -> list[str]:
    """Split a syscall argument list on top-level commas."""
    out, depth, cur, in_str, esc = [], 0, [], False, False
    for ch in s:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch in "[{(":
            depth += 1
            cur.append(ch)
        elif ch in "]})":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur).strip())
    return out


_ESC = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "v": "\v", "f": "\f", "0": "\0"}


def unquote(s: str) -> str:
    """Decode a C-style quoted strace string (drops a trailing '...')."""
    s = s.strip()
    if s.endswith("..."):
        s = s[:-3]
    if not (s.startswith('"') and s.endswith('"')):
        return s
    s = s[1:-1]
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            if n == "x" and i + 3 < len(s):
                try:
                    out.append(chr(int(s[i + 2 : i + 4], 16)))
                    i += 4
                    continue
                except ValueError:
                    pass
            if n.isdigit():
                j = i + 1
                while j < len(s) and j < i + 4 and s[j] in "01234567":
                    j += 1
                out.append(chr(int(s[i + 1 : j], 8)))
                i = j
                continue
            out.append(_ESC.get(n, n))
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def parse_string_list(s: str) -> list[str]:
    s = s.strip()
    if s.startswith("[") and s.endswith("]"):
        return [unquote(a) for a in split_args(s[1:-1]) if a and a != "..."]
    return []


def parse_trace(text: str) -> list[Syscall]:
    pending: dict[int, tuple[float, str]] = {}
    calls: list[Syscall] = []
    for line in text.splitlines():
        m = LINE_RE.match(line)
        if not m:
            continue
        pid, ts, rest = int(m["pid"]), float(m["ts"]), m["rest"]
        if rest.startswith("+++") or rest.startswith("---"):
            continue
        if rest.endswith(UNFINISHED):
            pending[pid] = (ts, rest[: -len(UNFINISHED)])
            continue
        r = RESUMED_RE.match(rest)
        if r:
            if pid not in pending:
                continue
            ts0, head = pending.pop(pid)
            rest, ts = head + r["rest"], ts0
        c = CALL_RE.match(rest)
        if not c:
            continue
        tail = c["tail"].strip()
        err = None
        if c["ret"].startswith("-") and tail:
            err = tail.split()[0]
        calls.append(
            Syscall(pid=pid, ts=ts, name=c["name"], args=split_args(c["args"]),
                    ret=c["ret"], error=err, raw=line[:600])
        )
    return calls


SOCKADDR_PORT = re.compile(r"sin6?_port=htons\((\d+)\)")
SOCKADDR_V4 = re.compile(r'sin_addr=inet_addr\("([^"]+)"\)')
SOCKADDR_V6 = re.compile(r'inet_pton\(AF_INET6,\s*"([^"]+)"')
SOCKADDR_UNIX = re.compile(r'sun_path=(@?"[^"]*")')


def parse_sockaddr(arg: str) -> dict | None:
    if "AF_INET6" in arg:
        port = SOCKADDR_PORT.search(arg)
        ip = SOCKADDR_V6.search(arg)
        return {"family": "inet6", "ip": ip and ip.group(1), "port": port and int(port.group(1))}
    if "AF_INET" in arg:
        port = SOCKADDR_PORT.search(arg)
        ip = SOCKADDR_V4.search(arg)
        return {"family": "inet", "ip": ip and ip.group(1), "port": port and int(port.group(1))}
    if "AF_UNIX" in arg:
        p = SOCKADDR_UNIX.search(arg)
        return {"family": "unix", "path": p and unquote(p.group(1).lstrip("@"))}
    return None
