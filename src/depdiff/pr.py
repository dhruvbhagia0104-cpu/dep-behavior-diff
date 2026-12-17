"""Find pinned version bumps between two git refs (e.g. a Dependabot PR)."""

from __future__ import annotations

import re
import subprocess

PIN_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*==\s*([^\s;#\\]+)")
REQ_FILE_RE = re.compile(r"(^|/)(requirements[^/]*\.(txt|in)|constraints[^/]*\.txt)$")


def parse_pins(text: str) -> dict[str, str]:
    pins = {}
    for line in text.splitlines():
        m = PIN_RE.match(line)
        if m:
            pins[re.sub(r"[-_.]+", "-", m.group(1)).lower()] = m.group(3)
    return pins


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def changed_pins(base: str, head: str = "HEAD") -> list[tuple[str, str, str]]:
    files = [f for f in _git("diff", "--name-only", f"{base}...{head}").splitlines() if REQ_FILE_RE.search(f)]
    bumps: dict[str, tuple[str, str]] = {}
    for f in files:
        try:
            old = parse_pins(_git("show", f"{base}:{f}"))
        except subprocess.CalledProcessError:
            old = {}
        try:
            new = parse_pins(_git("show", f"{head}:{f}"))
        except subprocess.CalledProcessError:
            new = {}
        for pkg, ver in new.items():
            if pkg in old and old[pkg] != ver:
                bumps[pkg] = (old[pkg], ver)
    return [(p, o, n) for p, (o, n) in sorted(bumps.items())]
