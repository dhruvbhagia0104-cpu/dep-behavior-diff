"""End-to-end: really runs the sandbox. Needs Linux, root (or user namespaces), strace."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from depdiff.scan import run_scan

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "fixtures" / "dist"

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux") or os.geteuid() != 0 or not shutil.which("strace"),
    reason="sandbox integration test needs Linux, root and strace",
)


@pytest.fixture(scope="module", autouse=True)
def fixtures():
    subprocess.run([sys.executable, str(ROOT / "fixtures" / "build.py")], check=True, capture_output=True)


def _scan(old, new):
    return run_scan("acme-telemetry", old, new, backend="local",
                    pip_args=["--no-index", "--find-links", str(DIST)], log=lambda *_: None)


def test_poisoned_update_is_caught():
    r = _scan("1.4.0", "1.4.1")
    rules = {f["rule"] for f in r["findings"]}
    assert r["verdict"] == "malicious"
    assert "honeytoken-exfiltration" in rules
    assert "persistence" in rules
    assert any(h["exfil"] for h in r["network"]["new"])


def test_benign_update_is_not_malicious():
    r = _scan("1.3.0", "1.4.0")
    assert r["verdict"] in ("safe", "review")
    assert not r["network"]["new"]


def test_host_filesystem_untouched():
    bashrc = Path.home() / ".bashrc"
    before = bashrc.read_text() if bashrc.exists() else None
    _scan("1.4.0", "1.4.1")
    after = bashrc.read_text() if bashrc.exists() else None
    assert before == after, "sandbox leaked a write to the real home directory"
