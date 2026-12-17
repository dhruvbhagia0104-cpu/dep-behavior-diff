"""Download artifacts WITHOUT executing any package code on the host.

`pip download` of a source distribution runs its setup.py to read metadata,
which would let a malicious package run before it ever reaches the sandbox.
So we:
  1. fetch the package's own artifact as a plain file (wheel preferred, sdist
     only as a file copy / HTTP download, never built), and
  2. download its dependencies with --only-binary=:all:, which never builds or
     executes anything.
"""

from __future__ import annotations

import json
import re
import shutil
import urllib.request
from pathlib import Path

from .static import analyze_artifact, find_artifact

PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"


def _norm(s: str) -> str:
    return re.sub(r"[-_.]+", "_", s).lower()


def _find_links(pip_args: list[str]) -> list[Path]:
    out = []
    for i, a in enumerate(pip_args):
        if a in ("--find-links", "-f") and i + 1 < len(pip_args):
            p = Path(pip_args[i + 1])
            if p.is_dir():
                out.append(p)
    return out


def _index_url(pip_args: list[str]) -> str | None:
    for i, a in enumerate(pip_args):
        if a in ("--index-url", "-i") and i + 1 < len(pip_args):
            return pip_args[i + 1]
    return None


def _from_find_links(dirs: list[Path], package: str, version: str, dest: Path) -> Path | None:
    prefix = f"{_norm(package)}_{_norm(version)}"
    candidates = []
    for d in dirs:
        for f in d.iterdir():
            n = _norm(f.name)
            if n.startswith(prefix) and (n[len(prefix):][:1] in ("_", "") or n[len(prefix):].startswith("_tar")):
                candidates.append(f)
    candidates.sort(key=lambda f: (not f.name.endswith(".whl"), f.name))
    if not candidates:
        return None
    dest.mkdir(parents=True, exist_ok=True)
    return Path(shutil.copy2(candidates[0], dest / candidates[0].name))


def _sdist_from_pypi(package: str, version: str, dest: Path) -> Path | None:
    with urllib.request.urlopen(PYPI_JSON.format(name=package, version=version), timeout=30) as r:
        data = json.load(r)
    for u in data.get("urls", []):
        if u["packagetype"] == "sdist":
            dest.mkdir(parents=True, exist_ok=True)
            target = dest / u["filename"]
            with urllib.request.urlopen(u["url"], timeout=120) as r, open(target, "wb") as fh:
                shutil.copyfileobj(r, fh)
            return target
    return None


def fetch(backend, package: str, version: str, dest: Path, pip_args: list[str], log=print) -> list[str]:
    """Populate `dest` with the package artifact and its binary dependencies.
    Returns notes about anything that could not be fetched safely."""
    notes: list[str] = []
    links = _find_links(pip_args)
    art = _from_find_links(links, package, version, dest) if links else None
    if art is None:
        try:
            backend.pip_download(["--no-deps", "--only-binary=:all:", f"{package}=={version}", *pip_args], dest)
        except Exception:
            if _index_url(pip_args):
                raise
            art = _sdist_from_pypi(package, version, dest)
            if art is None:
                raise
            notes.append("no compatible wheel; using sdist (its setup.py runs only inside the sandbox)")
    art = find_artifact(dest, package, version)
    if art is None:
        raise RuntimeError(f"could not fetch {package}=={version}")

    requires = analyze_artifact(art, []).get("requires") or []
    if requires:
        reqfile = dest.parent / f"requires-{version}.txt"
        reqfile.write_text("\n".join(requires) + "\n")
        try:
            backend.pip_download(["--only-binary=:all:", "-r", str(reqfile), *pip_args], dest)
        except Exception as e:
            notes.append(f"some dependencies have no wheels and were not fetched: {str(e)[-300:]}")
    elif art.name.endswith((".tar.gz", ".zip")):
        notes.append("sdist declares no static dependencies; install may fail if it needs any")
    return notes
