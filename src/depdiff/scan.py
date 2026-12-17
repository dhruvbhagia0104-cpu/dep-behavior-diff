"""Orchestrates a full old-vs-new behavioural scan."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .analyze import contains_marker, diff_profiles, findings_for, score, sensitive_label
from .backends import get_backend
from .fetch import fetch
from .events import Event, Normalizer, resolve_sinkhole_ips, sinkhole_to_events, syscalls_to_events
from .honeytokens import make_marker, plant
from .static import analyze_artifact, compare_static, find_artifact, list_dists
from .trace_parser import parse_trace

BOOTSTRAP_CACHE = Path.home() / ".cache" / "depdiff" / "bootstrap"
# Not /tmp (the sandbox mounts a fresh tmpfs there) and not $HOME (masked by decoys).
WORK_ROOT = Path(os.environ.get("DEPDIFF_WORKDIR", "/var/tmp/depdiff"))


def _bootstrap(backend, pip_args: list[str]) -> Path:
    """setuptools/wheel so sdists can be built offline inside the sandbox."""
    target = BOOTSTRAP_CACHE / backend.name
    if not target.exists() or not any(target.iterdir()):
        public = [a for a in pip_args if a not in ("--no-index",)]
        # drop local find-links for the bootstrap download
        cleaned, skip = [], False
        for a in public:
            if skip:
                skip = False
                continue
            if a in ("--find-links", "-f"):
                skip = True
                continue
            cleaned.append(a)
        backend.pip_download(["--only-binary=:all:", "setuptools", "wheel", *cleaned], target)
    return target


def _run_version(backend, package: str, version: str, root: Path, pip_args: list[str],
                 bootstrap: Path, marker: str, log) -> dict:
    work = root / f"v-{version}"
    wheelhouse = work / "wheelhouse"
    work.mkdir(parents=True)
    log(f"[{version}] downloading (no code execution)")
    fetch_notes = fetch(backend, package, version, wheelhouse, pip_args, log)
    shutil.copytree(bootstrap, work / "bootstrap")
    dists = list_dists(wheelhouse)
    static = analyze_artifact(find_artifact(wheelhouse, package, version), dists, version)

    home = work / "home"
    env = plant(home, marker)
    (work / "config.json").write_text(json.dumps({
        "package": package,
        "version": version,
        "isolation": backend.name,
        "honey_home": "home",
        "find_links": ["wheelhouse", "bootstrap"],
        "env": env,
        "timeout": 300,
    }, indent=1))
    log(f"[{version}] running in sandbox ({backend.name})")
    t0 = time.time()
    backend.run(work)
    duration = time.time() - t0

    results = json.loads((work / "results.json").read_text())
    sink = json.loads((work / "sinkhole.json").read_text())
    paths = results["paths"]
    # Docker paths are container paths; the normalizer only needs them to match the trace.
    norm = Normalizer(paths, package, version)
    events: list[Event] = []
    for phase in ("install", "import"):
        tf = work / f"{phase}.trace"
        if tf.exists():
            events += syscalls_to_events(parse_trace(tf.read_text(errors="replace")), phase, norm)
    events += sinkhole_to_events(sink, results["phases"])
    resolve_sinkhole_ips(events, sink)
    events.sort(key=lambda e: e.ts)

    install = results["phases"]["install"]
    meta = {
        "version": version,
        "duration_s": round(duration, 2),
        "python": results.get("python_version"),
        "install_rc": install["returncode"],
        "install_failed": install["stderr_tail"][-800:] if install["returncode"] != 0 else None,
        "import_names": results.get("import_names", []),
        "imports": results.get("imports", {}),
        "notes": fetch_notes + results.get("notes", []),
        "t0": install["start"],
        "phase_bounds": {k: [v["start"], v["end"]] for k, v in results["phases"].items()},
    }
    return {"events": events, "static": static, "meta": meta, "sink": sink, "work": work}


NOTABLE = {"exec", "dns", "net_connect", "net_send", "payload", "file_write", "file_delete",
           "file_perm", "priv", "file_read"}


def _timeline(events: list[Event], t0: float, added: set, limit: int = 400) -> list[dict]:
    out = []
    for e in events:
        if e.kind not in NOTABLE:
            continue
        if e.kind == "file_read" and not sensitive_label(e.target):
            continue
        if e.kind in ("file_write", "file_delete", "file_perm") and e.target.startswith(
                ("<SITE>", "<TMP>", "<VENV>", "<WORK>", "<REL>")) and not e.target.endswith(".pth"):
            continue  # ordinary install/build activity inside the env
        if e.kind == "exec" and e.target.startswith("pip-internal"):
            continue
        out.append({"t": round(e.ts - t0, 4), "phase": e.phase, "kind": e.kind,
                    "target": e.target, "new": e.key in added, "ok": e.ok,
                    "detail": e.detail[:300] if e.kind == "payload" else e.detail})
    if len(out) > limit:
        new = [x for x in out if x["new"]]
        rest = [x for x in out if not x["new"]][: max(0, limit - len(new))]
        out = sorted(new + rest, key=lambda x: x["t"])
    return out


def _network(events: list[Event], marker: str) -> list[dict]:
    hosts: dict[str, dict] = {}
    for e in events:
        if e.kind not in ("dns", "net_connect", "net_send", "payload"):
            continue
        if e.target.startswith("unix:"):
            continue
        host = e.target.rsplit(":", 1)[0] if e.kind != "dns" else e.target
        h = hosts.setdefault(host, {"host": host, "ports": set(), "phases": set(), "kinds": set(),
                                    "bytes": 0, "exfil": False, "payload_preview": None})
        if e.kind != "dns" and ":" in e.target:
            h["ports"].add(e.target.rsplit(":", 1)[1])
        h["phases"].add(e.phase)
        h["kinds"].add(e.kind)
        if e.kind == "payload":
            h["bytes"] += len(e.detail)
            h["payload_preview"] = h["payload_preview"] or e.detail[:800]
            if contains_marker(e.detail, marker):
                h["exfil"] = True
    out = []
    for h in hosts.values():
        out.append({**h, "ports": sorted(h["ports"]), "phases": sorted(h["phases"]), "kinds": sorted(h["kinds"])})
    return out


def _stats(events: list[Event]) -> dict:
    s: dict[str, int] = {}
    for e in events:
        s[e.kind] = s.get(e.kind, 0) + 1
    return s


def run_scan(package: str, old: str, new: str, backend: str = "auto",
             pip_args: list[str] | None = None, keep: bool = False, log=print) -> dict:
    pip_args = pip_args or []
    be = get_backend(backend)
    WORK_ROOT.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix="scan-", dir=WORK_ROOT))
    started = time.time()
    try:
        bootstrap = _bootstrap(be, pip_args)
        marker = make_marker()
        with ThreadPoolExecutor(max_workers=2) as pool:
            fo = pool.submit(_run_version, be, package, old, root, pip_args, bootstrap, marker, log)
            fn = pool.submit(_run_version, be, package, new, root, pip_args, bootstrap, marker, log)
            ro, rn = fo.result(), fn.result()

        diff, added = diff_profiles(ro["events"], rn["events"])
        static_changes = compare_static(ro["static"], rn["static"])
        findings = findings_for(rn["events"], added, static_changes, marker, rn["meta"])
        risk, verdict = score(findings)
        old_keys = {e.key for e in ro["events"]}
        removed = {k for k in old_keys if k not in {e.key for e in rn["events"]}}

        for r in (ro, rn):
            r["static"].pop("files", None)

        report = {
            "id": uuid.uuid4().hex[:12],
            "tool_version": __version__,
            "ecosystem": "pypi",
            "package": package,
            "old_version": old,
            "new_version": new,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "backend": be.name,
            "duration_s": round(time.time() - started, 1),
            "verdict": verdict,
            "risk_score": risk,
            "findings": findings,
            "diff": diff,
            "static": {"old": ro["static"], "new": rn["static"], "changes": static_changes},
            "runs": {"old": ro["meta"], "new": rn["meta"]},
            "stats": {"old": _stats(ro["events"]), "new": _stats(rn["events"])},
            "network": {"old": _network(ro["events"], marker), "new": _network(rn["events"], marker)},
            "timeline": {
                "old": _timeline(ro["events"], ro["meta"]["t0"], removed),
                "new": _timeline(rn["events"], rn["meta"]["t0"], added),
            },
            "honeytoken_marker": marker,
        }
        return report
    finally:
        if keep:
            log(f"kept sandbox workdir: {root}")
        else:
            shutil.rmtree(root, ignore_errors=True)
