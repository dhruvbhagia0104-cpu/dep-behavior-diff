"""Command line interface.

    depdiff scan requests 2.31.0 2.32.3
    depdiff pr --base origin/main --markdown comment.md
    depdiff serve
    depdiff demo
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .report import render_markdown
from .store import DEFAULT_DB, Store

FAIL_LEVELS = {"never": 99, "malicious": 3, "suspicious": 2, "review": 1}
VERDICT_RANK = {"safe": 0, "review": 1, "suspicious": 2, "malicious": 3}


def _pip_args(a) -> list[str]:
    args = []
    if a.index_url:
        args += ["--index-url", a.index_url]
    for fl in a.find_links or []:
        args += ["--find-links", fl]
    if a.no_index:
        args.append("--no-index")
    return args


def _log(quiet: bool):
    return (lambda *_: None) if quiet else (lambda m: print(m, file=sys.stderr))


def _summary(r: dict) -> str:
    icon = {"malicious": "🛑", "suspicious": "⚠️ ", "review": "🔎", "safe": "✅"}[r["verdict"]]
    out = [f"{icon} {r['package']} {r['old_version']} → {r['new_version']}: "
           f"{r['verdict'].upper()} (risk {r['risk_score']}/100, {len(r['findings'])} findings, {r['duration_s']}s)"]
    for f in r["findings"][:15]:
        out.append(f"   [{f['severity']:>8}] {f['title']}  ({f['phase']})")
    return "\n".join(out)


def cmd_scan(a) -> int:
    from .scan import run_scan
    r = run_scan(a.package, a.old, a.new, backend=a.backend, pip_args=_pip_args(a),
                 keep=a.keep, log=_log(a.quiet))
    Store(a.db).save(r)
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1))
    if a.markdown:
        Path(a.markdown).write_text(render_markdown([r], a.dashboard_url))
    print(_summary(r))
    return 1 if VERDICT_RANK[r["verdict"]] >= FAIL_LEVELS[a.fail_on] else 0


def cmd_pr(a) -> int:
    from .pr import changed_pins
    from .scan import run_scan
    bumps = changed_pins(a.base, a.head)
    reports = []
    for pkg, old, new in bumps:
        try:
            r = run_scan(pkg, old, new, backend=a.backend, pip_args=_pip_args(a), log=_log(a.quiet))
            Store(a.db).save(r)
            print(_summary(r))
        except Exception as e:  # keep scanning other packages
            r = {"package": pkg, "old_version": old, "new_version": new, "error": str(e)}
            print(f"❓ {pkg} {old} → {new}: error: {e}", file=sys.stderr)
        reports.append(r)
    if a.json:
        Path(a.json).write_text(json.dumps(reports, indent=1))
    if a.markdown:
        Path(a.markdown).write_text(render_markdown(reports, a.dashboard_url))
    worst = max((VERDICT_RANK.get(r.get("verdict", "safe"), 0) for r in reports), default=0)
    return 1 if worst >= FAIL_LEVELS[a.fail_on] else 0


def cmd_serve(a) -> int:
    import uvicorn
    from .server import create_app
    print(f"depdiff dashboard → http://{a.host}:{a.port}", file=sys.stderr)
    uvicorn.run(create_app(a.db, a.backend), host=a.host, port=a.port, log_level="warning")
    return 0


def cmd_import(a) -> int:
    store = Store(a.db)
    for f in a.files:
        data = json.loads(Path(f).read_text())
        for r in data if isinstance(data, list) else [data]:
            if "verdict" in r:
                store.save(r)
                print(f"imported {r['package']} {r['old_version']} → {r['new_version']}")
    return 0


def cmd_export_site(a) -> int:
    """Static dashboard + data, ready for GitHub Pages (no server needed)."""
    import shutil
    from .server import WEB_DIST
    out = Path(a.out)
    if not WEB_DIST.exists():
        print("dashboard not built: cd web && npm ci && npm run build", file=sys.stderr)
        return 2
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(WEB_DIST, out)
    store = Store(a.db)
    scans = store.list(limit=a.limit)
    (out / "api" / "scans").mkdir(parents=True)
    (out / "api" / "meta.json").write_text(json.dumps({"mode": "static", "can_scan": False, "backend": None}))
    (out / "api" / "scans.json").write_text(json.dumps({"scans": scans}))
    for s in scans:
        (out / "api" / "scans" / f"{s['id']}.json").write_text(json.dumps(store.get(s["id"])))
    (out / ".nojekyll").write_text("")
    print(f"exported {len(scans)} scans to {out}")
    return 0


def cmd_demo(a) -> int:
    from .scan import run_scan
    fixtures = Path(__file__).resolve().parents[2] / "fixtures" / "dist"
    if not fixtures.exists():
        print("demo fixtures not found; run `python fixtures/build.py` from the repo root", file=sys.stderr)
        return 2
    for old, new in (("1.3.0", "1.4.0"), ("1.4.0", "1.4.1")):
        r = run_scan("acme-telemetry", old, new, backend=a.backend,
                     pip_args=["--no-index", "--find-links", str(fixtures)], log=_log(False))
        Store(a.db).save(r)
        print(_summary(r))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="depdiff", description="Behavioural diffing of dependency updates")
    p.add_argument("--db", default=str(DEFAULT_DB), help="SQLite database for scan history")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--backend", choices=["auto", "docker", "local"], default="auto")
        sp.add_argument("--index-url")
        sp.add_argument("--find-links", action="append")
        sp.add_argument("--no-index", action="store_true")
        sp.add_argument("--json", help="write the full JSON report here")
        sp.add_argument("--markdown", help="write a PR-comment markdown summary here")
        sp.add_argument("--dashboard-url")
        sp.add_argument("--fail-on", choices=list(FAIL_LEVELS), default="malicious")
        sp.add_argument("-q", "--quiet", action="store_true")

    s = sub.add_parser("scan", help="diff two versions of a PyPI package")
    s.add_argument("package")
    s.add_argument("old")
    s.add_argument("new")
    s.add_argument("--keep", action="store_true", help="keep sandbox workdirs for debugging")
    common(s)
    s.set_defaults(func=cmd_scan)

    pr = sub.add_parser("pr", help="scan every pinned version bump between two git refs")
    pr.add_argument("--base", required=True)
    pr.add_argument("--head", default="HEAD")
    common(pr)
    pr.set_defaults(func=cmd_pr)

    sv = sub.add_parser("serve", help="run the web dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--backend", choices=["auto", "docker", "local"], default="auto")
    sv.set_defaults(func=cmd_serve)

    im = sub.add_parser("import", help="import JSON reports (e.g. from CI artifacts)")
    im.add_argument("files", nargs="+")
    im.set_defaults(func=cmd_import)

    ex = sub.add_parser("export-site", help="write a static dashboard (for GitHub Pages)")
    ex.add_argument("out")
    ex.add_argument("--limit", type=int, default=500)
    ex.set_defaults(func=cmd_export_site)

    d = sub.add_parser("demo", help="scan the bundled harmless 'poisoned update' demo")
    d.add_argument("--backend", choices=["auto", "docker", "local"], default="auto")
    d.set_defaults(func=cmd_demo)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
