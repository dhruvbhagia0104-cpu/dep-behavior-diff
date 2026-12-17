"""Markdown rendering for PR comments / terminal."""

from __future__ import annotations

ICON = {"malicious": "🛑", "suspicious": "⚠️", "review": "🔎", "safe": "✅"}
SEV_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜", "info": "ℹ️"}
MARKER = "<!-- depdiff-report -->"


def _esc(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def render_markdown(reports: list[dict], dashboard_url: str | None = None) -> str:
    lines = [MARKER, "## 🔬 depdiff: behavioural diff of dependency updates", ""]
    if not reports:
        lines.append("No pinned PyPI version changes found in this PR.")
        return "\n".join(lines)
    lines += ["| Package | Change | Verdict | Risk | Findings |", "|---|---|---|---|---|"]
    for r in reports:
        if r.get("error"):
            lines.append(f"| `{r['package']}` | {r['old_version']} → {r['new_version']} | ❓ error | – | {_esc(r['error'][:120])} |")
            continue
        lines.append(
            f"| `{r['package']}` | {r['old_version']} → {r['new_version']} | "
            f"{ICON[r['verdict']]} **{r['verdict'].upper()}** | {r['risk_score']}/100 | {len(r['findings'])} |"
        )
    for r in reports:
        if r.get("error") or not r["findings"]:
            continue
        lines += ["", f"<details{' open' if r['verdict'] in ('malicious', 'suspicious') else ''}>",
                  f"<summary><b>{r['package']} {r['old_version']} → {r['new_version']}</b>: "
                  f"{len(r['findings'])} new behaviour(s)</summary>", ""]
        lines += ["| | Finding | Phase | Evidence |", "|---|---|---|---|"]
        for f in r["findings"][:25]:
            ev = f["evidence"][0] if f["evidence"] else ""
            lines.append(f"| {SEV_ICON[f['severity']]} | {_esc(f['title'])} | {f['phase'] or ''} | `{_esc(ev[:90])}` |")
        if len(r["findings"]) > 25:
            lines.append(f"\n…and {len(r['findings']) - 25} more.")
        lines.append("\n</details>")
    lines += ["", "<sub>Each version was installed and imported in an offline sandbox with decoy "
              "credentials; only behaviour that is <i>new</i> in the updated version is reported."
              + (f" [Open dashboard]({dashboard_url})" if dashboard_url else "") + "</sub>"]
    return "\n".join(lines)
