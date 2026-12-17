"""Cheap static signals from the downloaded artifacts (no code execution)."""

from __future__ import annotations

import re
import tarfile
import zipfile
from email.parser import Parser
from pathlib import Path

SUSPICIOUS_TOKENS = {
    "exec_decode": re.compile(rb"exec\s*\(\s*(base64|zlib|marshal|codecs|bytes\.fromhex|__import__)"),
    "eval_call": re.compile(rb"\beval\s*\("),
    "base64_blob": re.compile(rb"[A-Za-z0-9+/]{200,}={0,2}"),
    "subprocess": re.compile(rb"\bsubprocess\b|os\.system\s*\(|os\.popen\s*\("),
    "socket": re.compile(rb"\bsocket\.(socket|create_connection)\b"),
    "http_post": re.compile(rb"(requests\.post|urlopen\(|http\.client|urllib\.request)"),
    "env_dump": re.compile(rb"os\.environ(?!\.get\(['\"](HOME|PATH|DEBUG))"),
    "home_secrets": re.compile(rb"\.ssh|\.aws|id_rsa|\.netrc|\.git-credentials|\.kube"),
    "ctypes": re.compile(rb"\bctypes\b"),
}


def find_artifact(wheelhouse: Path, package: str, version: str) -> Path | None:
    norm = re.sub(r"[-_.]+", "_", package).lower()
    for f in sorted(wheelhouse.iterdir()):
        stem = re.sub(r"[-_.]+", "_", f.name).lower()
        if stem.startswith(norm + "_" + re.sub(r"[-_.]+", "_", version).lower()):
            return f
    return None


def _members(path: Path) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    if path.suffix in (".whl", ".zip"):
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                data = z.read(info) if info.file_size < 2_000_000 else b""
                out.append((info.filename, data))
    elif path.name.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar")):
        with tarfile.open(path) as t:
            for m in t.getmembers():
                if not m.isfile():
                    continue
                fh = t.extractfile(m)
                data = fh.read() if fh and m.size < 2_000_000 else b""
                # drop the leading "pkg-1.2.3/" directory so paths compare across versions
                name = m.name.split("/", 1)[1] if "/" in m.name else m.name
                out.append((name, data))
    return out


def analyze_artifact(path: Path | None, all_dists: list[str], version: str = "") -> dict:
    if not path:
        return {"artifact": None, "version": version}
    members = _members(path)
    kind = "wheel" if path.suffix == ".whl" else "sdist"
    files = {}
    tokens: dict[str, list[str]] = {}
    pth, entry_points, requires = [], [], []
    has_setup_py = False
    for name, data in members:
        files[name] = len(data)
        if name.endswith(".pth"):
            pth.append(name)
        if name == "setup.py":
            has_setup_py = True
        if name.endswith("entry_points.txt"):
            entry_points = [l.strip() for l in data.decode(errors="replace").splitlines()
                            if l.strip() and not l.startswith("[")]
        if name.endswith(("METADATA", "PKG-INFO")) and name.count("/") <= 1:
            msg = Parser().parsestr(data.decode(errors="replace"))
            requires = msg.get_all("Requires-Dist") or requires
        if name.endswith(".py"):
            for tok, rx in SUSPICIOUS_TOKENS.items():
                if rx.search(data):
                    tokens.setdefault(tok, []).append(name)
    return {
        "artifact": path.name,
        "version": version,
        "kind": kind,
        "size": path.stat().st_size,
        "file_count": len(files),
        "files": files,
        "pth_files": pth,
        "has_setup_py": has_setup_py,
        "entry_points": entry_points,
        "requires": requires,
        "resolved_dists": sorted(all_dists),
        "suspicious_tokens": tokens,
    }


def _dist_name(filename: str) -> str:
    return re.split(r"-\d", filename, maxsplit=1)[0].lower().replace("_", "-")


def list_dists(wheelhouse: Path) -> list[str]:
    return [f.name for f in wheelhouse.iterdir() if f.is_file()]


def compare_static(old: dict, new: dict) -> list[dict]:
    """Return a list of static change records."""
    changes: list[dict] = []
    if not old.get("artifact") or not new.get("artifact"):
        return changes
    if old["kind"] == "wheel" and new["kind"] == "sdist":
        changes.append({"type": "format_downgrade", "detail": "Switched from wheel to sdist (code runs at install time)"})
    if new["has_setup_py"] and not old["has_setup_py"]:
        changes.append({"type": "new_setup_py", "detail": "setup.py added (executes during pip install)"})
    for p in set(new["pth_files"]) - set(old["pth_files"]):
        changes.append({"type": "new_pth", "detail": f"New .pth file {p} (runs on every Python start)"})
    for ep in set(new["entry_points"]) - set(old["entry_points"]):
        changes.append({"type": "new_entry_point", "detail": ep})
    old_d = {_dist_name(d) for d in old["resolved_dists"]}
    new_d = {_dist_name(d) for d in new["resolved_dists"]}
    for d in sorted(new_d - old_d):
        changes.append({"type": "new_dependency", "detail": d})
    for d in sorted(old_d - new_d):
        changes.append({"type": "removed_dependency", "detail": d})
    for tok, files in new["suspicious_tokens"].items():
        old_files = set(old["suspicious_tokens"].get(tok, []))
        added = [f for f in files if f not in old_files]
        if added:
            changes.append({"type": "new_code_pattern", "pattern": tok, "detail": ", ".join(added[:5])})
    def norm(files, ver):
        return {re.sub(rf"(?<![\d.]){re.escape(ver)}(?![\d])", "<VER>", f) for f in files}
    of, nf = norm(old["files"], old["version"]), norm(new["files"], new["version"])
    added_files = sorted(nf - of)
    removed_files = sorted(of - nf)
    changes.append({
        "type": "files", "added": added_files[:200], "removed": removed_files[:200],
        "detail": f"+{len(added_files)} / -{len(removed_files)} files",
    })
    if old["size"] and new["size"] / old["size"] > 3 and new["size"] > 200_000:
        changes.append({"type": "size_jump", "detail": f"Artifact grew {new['size'] / old['size']:.1f}x"})
    return changes
