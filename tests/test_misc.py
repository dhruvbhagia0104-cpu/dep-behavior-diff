import json

from fastapi.testclient import TestClient

from depdiff.pr import parse_pins
from depdiff.report import MARKER, render_markdown
from depdiff.server import create_app
from depdiff.store import Store

REPORT = {
    "id": "abc123", "package": "acme", "old_version": "1.0", "new_version": "1.1",
    "verdict": "malicious", "risk_score": 90, "created_at": "2026-01-01T00:00:00+00:00",
    "duration_s": 3.2,
    "findings": [{"severity": "critical", "rule": "r", "title": "Reads SSH private key",
                  "detail": "d", "phase": "import", "evidence": ["~/.ssh/id_rsa"]}],
}


def test_parse_pins():
    pins = parse_pins("Requests==2.31.0\n# c\nfoo[bar]==1.0 ; python_version>'3'\nbaz>=1\n")
    assert pins == {"requests": "2.31.0", "foo": "1.0"}


def test_markdown_has_marker_and_table():
    md = render_markdown([REPORT])
    assert md.startswith(MARKER)
    assert "MALICIOUS" in md and "Reads SSH private key" in md


def test_store_and_api(tmp_path):
    db = tmp_path / "s.db"
    Store(db).save(REPORT)
    c = TestClient(create_app(db, backend="local"))
    scans = c.get("/api/scans.json").json()["scans"]
    assert scans[0]["id"] == "abc123" and scans[0]["finding_count"] == 1
    assert c.get("/api/scans/abc123.json").json()["package"] == "acme"
    assert c.get("/api/scans/nope.json").status_code == 404
    bad = c.post("/api/jobs", json={"package": "x; rm -rf /", "old_version": "1", "new_version": "2"})
    assert bad.status_code == 422
