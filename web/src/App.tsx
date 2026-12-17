import { useCallback, useEffect, useMemo, useState } from "react";
import { api } from "./api";
import { Trace } from "./Trace";
import type { Finding, Job, Meta, NetHost, Report, ScanSummary, Severity, Verdict } from "./types";

const VERDICT_TEXT: Record<Verdict, string> = {
  malicious: "Malicious",
  suspicious: "Suspicious",
  review: "Needs review",
  safe: "Safe to merge",
};
const VERDICT_ADVICE: Record<Verdict, string> = {
  malicious: "Do not merge. The update did something only an attacker would do.",
  suspicious: "Hold the merge until someone has looked at the new behaviour below.",
  review: "Probably fine, but a person should glance at the changes first.",
  safe: "No new risky behaviour compared with the version you run today.",
};
const SEV_TEXT: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};
const KIND_LABEL: Record<string, string> = {
  file_read: "Files read",
  file_write: "Files written",
  file_delete: "Files deleted",
  file_perm: "Permission changes",
  exec: "Programs run",
  module_load: "Modules loaded",
  net_connect: "Connections",
  net_send: "Packets sent",
  dns: "DNS lookups",
  payload: "Data sent",
  priv: "Privileged calls",
};

function useHashRoute(): string {
  const [hash, setHash] = useState(window.location.hash);
  useEffect(() => {
    const on = () => setHash(window.location.hash);
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return hash.replace(/^#\/?/, "");
}

function timeAgo(iso: string): string {
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short" });
}

/* ------------------------------------------------------------------ shell */

export default function App() {
  const route = useHashRoute();
  const [meta, setMeta] = useState<Meta | null>(null);
  const [scans, setScans] = useState<ScanSummary[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [dialog, setDialog] = useState(false);

  const refresh = useCallback(() => {
    api.scans().then(setScans).catch((e) => setLoadError(String(e.message ?? e)));
  }, []);
  useEffect(() => {
    api.meta().then(setMeta);
    refresh();
  }, [refresh]);

  const scanId = route.startsWith("scan/") ? route.slice(5) : null;

  return (
    <div className="shell">
      <aside className="rail">
        <a href="#/" className="brand" aria-label="depdiff home">
          <svg viewBox="0 0 32 20" aria-hidden="true">
            <path d="M1 14h6V6h3v12h3V2h3v12h3V8h3v6h8" />
          </svg>
          <span>depdiff</span>
        </a>
        {meta?.can_scan && (
          <button className="btn primary wide" onClick={() => setDialog(true)}>
            Scan an update
          </button>
        )}
        <nav aria-label="Scan history">
          <h3 className="rail-h">History</h3>
          {scans === null && !loadError && <p className="muted small">Loading scans…</p>}
          {scans?.length === 0 && <p className="muted small">No scans yet.</p>}
          <ul className="history">
            {scans?.map((s) => (
              <li key={s.id}>
                <a href={`#/scan/${s.id}`} className={scanId === s.id ? "current" : undefined}>
                  <span className={`dot v-${s.verdict}`} aria-label={VERDICT_TEXT[s.verdict]} />
                  <span className="h-pkg">{s.package}</span>
                  <span className="h-ver">
                    {s.old_version} → {s.new_version}
                  </span>
                  <span className="h-when">{timeAgo(s.created_at)}</span>
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <p className="rail-foot muted small">
          {meta?.mode === "static"
            ? "Read-only snapshot published from CI."
            : meta?.can_scan
              ? `Sandbox: ${meta.backend}`
              : "Browsing only: no sandbox on this machine."}
        </p>
      </aside>

      <main className="main">
        {loadError && (
          <div className="notice error">
            Couldn't load scan history ({loadError}). Check that <code>depdiff serve</code> is running.
          </div>
        )}
        {scanId ? (
          <ScanPage id={scanId} />
        ) : (
          <Overview scans={scans ?? []} canScan={!!meta?.can_scan} onScan={() => setDialog(true)} />
        )}
      </main>

      {dialog && (
        <NewScanDialog
          onClose={() => setDialog(false)}
          onDone={(id) => {
            setDialog(false);
            refresh();
            window.location.hash = `#/scan/${id}`;
          }}
        />
      )}
    </div>
  );
}

/* --------------------------------------------------------------- overview */

function Overview({ scans, canScan, onScan }: { scans: ScanSummary[]; canScan: boolean; onScan: () => void }) {
  const counts = useMemo(() => {
    const c: Record<Verdict, number> = { malicious: 0, suspicious: 0, review: 0, safe: 0 };
    scans.forEach((s) => c[s.verdict]++);
    return c;
  }, [scans]);
  const flagged = scans.filter((s) => s.verdict === "malicious" || s.verdict === "suspicious");

  return (
    <div className="overview">
      <header className="ov-head">
        <h1 className="display">Did the update change what the code does?</h1>
        <p className="lede">
          depdiff installs the version you run today and the version a pull request wants, each in an
          offline sandbox stocked with decoy credentials, and reports only the behaviour that is new.
        </p>
      </header>

      {scans.length === 0 ? (
        <div className="empty">
          <h2>Run your first comparison</h2>
          <p>
            {canScan ? (
              <>
                Pick a package and two versions, or try the built-in demo with{" "}
                <code>depdiff demo</code>.
              </>
            ) : (
              <>
                Scans come from the GitHub Action on dependency pull requests, or from{" "}
                <code>depdiff scan &lt;package&gt; &lt;old&gt; &lt;new&gt;</code> on a Linux machine.
              </>
            )}
          </p>
          {canScan && (
            <button className="btn primary" onClick={onScan}>
              Scan an update
            </button>
          )}
        </div>
      ) : (
        <>
          <div className="tally" role="list">
            {(Object.keys(counts) as Verdict[]).map((v) => (
              <div key={v} role="listitem" className={`tally-item v-${v}`}>
                <span className="tally-n">{counts[v]}</span>
                <span className="tally-l">{VERDICT_TEXT[v]}</span>
              </div>
            ))}
          </div>

          {flagged.length > 0 && (
            <section>
              <h2 className="sub">Updates to hold back</h2>
              <ScanTable scans={flagged} />
            </section>
          )}
          <section>
            <h2 className="sub">All scans</h2>
            <ScanTable scans={scans} />
          </section>
        </>
      )}
    </div>
  );
}

function ScanTable({ scans }: { scans: ScanSummary[] }) {
  return (
    <table className="scans">
      <thead>
        <tr>
          <th>Package</th>
          <th>Update</th>
          <th>Verdict</th>
          <th className="num">Risk</th>
          <th className="num">New behaviours</th>
          <th>Scanned</th>
        </tr>
      </thead>
      <tbody>
        {scans.map((s) => (
          <tr key={s.id} onClick={() => (window.location.hash = `#/scan/${s.id}`)}>
            <td>
              <a href={`#/scan/${s.id}`} className="pkg-link">
                {s.package}
              </a>
            </td>
            <td className="mono">
              {s.old_version} → {s.new_version}
            </td>
            <td>
              <span className={`verdict-tag v-${s.verdict}`}>{VERDICT_TEXT[s.verdict]}</span>
            </td>
            <td className="num">{s.risk_score}</td>
            <td className="num">{s.finding_count}</td>
            <td className="muted">{timeAgo(s.created_at)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/* ------------------------------------------------------------- scan page */

function ScanPage({ id }: { id: string }) {
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setReport(null);
    setError(null);
    api.scan(id).then(setReport).catch((e) => setError(String(e.message ?? e)));
  }, [id]);

  if (error) return <div className="notice error">This scan couldn't be loaded: {error}</div>;
  if (!report) return <p className="muted pad">Loading scan…</p>;

  return (
    <article className="scan">
      <ScanHeader r={report} />
      <Trace report={report} />
      <Findings findings={report.findings} />
      <Network r={report} />
      <BehaviourDiff r={report} />
      <RunDetails r={report} />
    </article>
  );
}

function RiskBar({ score, verdict }: { score: number; verdict: Verdict }) {
  const segs = 20;
  const lit = Math.round((score / 100) * segs);
  return (
    <div className="riskbar" role="meter" aria-valuemin={0} aria-valuemax={100} aria-valuenow={score} aria-label="Risk score">
      {Array.from({ length: segs }, (_, i) => (
        <span key={i} className={i < lit ? `on v-${verdict}` : undefined} />
      ))}
    </div>
  );
}

function ScanHeader({ r }: { r: Report }) {
  return (
    <header className="scan-head">
      <div className="scan-title">
        <h1 className="display pkg">{r.package}</h1>
        <p className="versions">
          <span className="mono">{r.old_version}</span>
          <svg viewBox="0 0 40 12" aria-hidden="true">
            <path d="M0 6h36M31 1l6 5-6 5" />
          </svg>
          <span className="mono">{r.new_version}</span>
        </p>
      </div>
      <div className={`stamp v-${r.verdict}`}>
        <div className="stamp-row">
          <strong>{VERDICT_TEXT[r.verdict]}</strong>
          <span className="score">
            {r.risk_score}
            <small>/100 risk</small>
          </span>
        </div>
        <RiskBar score={r.risk_score} verdict={r.verdict} />
        <p>{VERDICT_ADVICE[r.verdict]}</p>
      </div>
    </header>
  );
}

function Findings({ findings }: { findings: Finding[] }) {
  const [showLow, setShowLow] = useState(false);
  const main = findings.filter((f) => !["low", "info"].includes(f.severity));
  const minor = findings.filter((f) => ["low", "info"].includes(f.severity));
  const shown = showLow ? findings : main;

  return (
    <section aria-labelledby="findings-h">
      <div className="section-head">
        <h2 id="findings-h">What's new in this update</h2>
        <p className="muted">
          {findings.length === 0
            ? "Nothing. The new version behaved the same as the old one."
            : `${main.length} finding${main.length === 1 ? "" : "s"} worth attention${
                minor.length ? `, ${minor.length} minor` : ""
              }.`}
        </p>
      </div>
      {shown.length > 0 && (
        <ol className="findings">
          {shown.map((f, i) => (
            <FindingRow key={i} f={f} />
          ))}
        </ol>
      )}
      {minor.length > 0 && (
        <button className="btn ghost" onClick={() => setShowLow((v) => !v)} aria-expanded={showLow}>
          {showLow ? "Hide minor findings" : `Show ${minor.length} minor finding${minor.length === 1 ? "" : "s"}`}
        </button>
      )}
    </section>
  );
}

function FindingRow({ f }: { f: Finding }) {
  const [open, setOpen] = useState(f.severity === "critical");
  const payload = f.evidence[1];
  const decoded = f.evidence[2];
  return (
    <li className={`finding s-${f.severity}`}>
      <button className="finding-main" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
        <span className="sev">{SEV_TEXT[f.severity]}</span>
        <span className="f-title">{f.title}</span>
        <span className="f-phase muted">{f.phase === "static" ? "in the code" : `during ${f.phase}`}</span>
        <svg className="chev" viewBox="0 0 12 12" aria-hidden="true">
          <path d="M3 4.5l3 3 3-3" />
        </svg>
      </button>
      {open && (
        <div className="finding-body">
          <p>{f.detail.replace(/`/g, "")}</p>
          {f.evidence[0] && <code className="block">{f.evidence[0]}</code>}
          {payload && (
            <>
              <p className="muted small">Captured by the sandbox's fake internet:</p>
              <pre className="payload">{payload}</pre>
            </>
          )}
          {decoded && (
            <>
              <p className="muted small">The same data with its base64 encoding removed:</p>
              <pre className="payload decoded">{decoded}</pre>
            </>
          )}
        </div>
      )}
    </li>
  );
}

function HostList({ hosts, label }: { hosts: NetHost[]; label: string }) {
  return (
    <div className="net-col">
      <h3>{label}</h3>
      {hosts.length === 0 ? (
        <p className="muted">No network activity.</p>
      ) : (
        <ul className="hosts">
          {hosts.map((h) => (
            <li key={h.host} className={h.exfil ? "exfil" : undefined}>
              <span className="mono host">{h.host}</span>
              <span className="muted small">
                {h.ports.length ? `port ${h.ports.join(", ")}, ` : "DNS only, "}
                during {h.phases.join(" and ")}
                {h.bytes ? `, ${h.bytes} bytes sent` : ""}
              </span>
              {h.exfil && <span className="exfil-tag">Leaked decoy credentials</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Network({ r }: { r: Report }) {
  return (
    <section aria-labelledby="net-h">
      <div className="section-head">
        <h2 id="net-h">Network</h2>
        <p className="muted">
          The sandbox has no real internet. A fake resolver answers every lookup and records whatever the
          package tries to send.
        </p>
      </div>
      <div className="net">
        <HostList hosts={r.network.old} label={`${r.old_version} contacted`} />
        <HostList hosts={r.network.new} label={`${r.new_version} contacted`} />
      </div>
    </section>
  );
}

function BehaviourDiff({ r }: { r: Report }) {
  const phases = ["install", "import"].filter((p) => r.diff[p]);
  const [phase, setPhase] = useState(phases[phases.length - 1] ?? "import");
  const [filter, setFilter] = useState("");
  const kinds = Object.entries(r.diff[phase] ?? {}).sort(
    ([, a], [, b]) => b.added.length + b.removed.length - (a.added.length + a.removed.length),
  );
  const q = filter.trim().toLowerCase();

  return (
    <section aria-labelledby="diff-h">
      <div className="section-head">
        <h2 id="diff-h">Full behaviour diff</h2>
        <p className="muted">Everything that differs, before any rules are applied. Paths are normalised so the two runs line up.</p>
      </div>
      <div className="diff-controls">
        <div className="seg" role="tablist" aria-label="Phase">
          {phases.map((p) => (
            <button key={p} role="tab" aria-selected={phase === p} onClick={() => setPhase(p)}>
              {p === "install" ? "pip install" : "import"}
            </button>
          ))}
        </div>
        <input
          className="filter"
          type="search"
          placeholder="Filter paths, commands, hosts"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          aria-label="Filter behaviour diff"
        />
      </div>
      <div className="diff-kinds">
        {kinds.map(([kind, cell]) => {
          const added = cell.added.filter((x) => !q || x.target.toLowerCase().includes(q));
          const removed = cell.removed.filter((x) => !q || x.target.toLowerCase().includes(q));
          if (q && !added.length && !removed.length) return null;
          return (
            <details key={kind} open={added.length + removed.length > 0 && added.length + removed.length < 12}>
              <summary>
                <span>{KIND_LABEL[kind] ?? kind}</span>
                <span className="counts">
                  <span className="plus">+{added.length}</span>
                  <span className="minus">−{removed.length}</span>
                  <span className="muted">{cell.unchanged} unchanged</span>
                </span>
              </summary>
              {added.length + removed.length === 0 ? (
                <p className="muted small pad-s">No differences.</p>
              ) : (
                <ul className="difflines">
                  {added.map((x) => (
                    <li key={"a" + x.target} className="add">
                      <span aria-label="added">+</span>
                      <code>{x.target}</code>
                      {x.count > 1 && <em>×{x.count}</em>}
                    </li>
                  ))}
                  {removed.map((x) => (
                    <li key={"r" + x.target} className="rem">
                      <span aria-label="removed">−</span>
                      <code>{x.target}</code>
                      {x.count > 1 && <em>×{x.count}</em>}
                    </li>
                  ))}
                </ul>
              )}
            </details>
          );
        })}
      </div>
    </section>
  );
}

function RunDetails({ r }: { r: Report }) {
  const files = r.static.changes.find((c) => c.type === "files");
  return (
    <section aria-labelledby="run-h" className="run-details">
      <div className="section-head">
        <h2 id="run-h">How this scan ran</h2>
      </div>
      <dl className="facts">
        <div>
          <dt>Sandbox</dt>
          <dd>{r.backend === "docker" ? "Docker container, no network" : "Linux namespaces, no network, read-only host"}</dd>
        </div>
        <div>
          <dt>Took</dt>
          <dd>{r.duration_s}s</dd>
        </div>
        <div>
          <dt>Python</dt>
          <dd>{r.runs.new.python}</dd>
        </div>
        <div>
          <dt>Artifacts</dt>
          <dd className="mono small">
            {String(r.static.old.artifact ?? "?")}
            <br />
            {String(r.static.new.artifact ?? "?")}
          </dd>
        </div>
        <div>
          <dt>Modules imported</dt>
          <dd className="mono small">
            {Object.entries(r.runs.new.imports).map(([k, v]) => (
              <span key={k} className={v === "ok" ? undefined : "bad"}>
                {k}
                {v === "ok" ? "" : ` (${v})`}{" "}
              </span>
            ))}
          </dd>
        </div>
        {files && (
          <div>
            <dt>Files in package</dt>
            <dd>{files.detail}</dd>
          </div>
        )}
      </dl>
      {[...r.runs.old.notes, ...r.runs.new.notes].length > 0 && (
        <ul className="notes small muted">
          {[...new Set([...r.runs.old.notes, ...r.runs.new.notes])].map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

/* ---------------------------------------------------------- new scan */

function NewScanDialog({ onClose, onDone }: { onClose: () => void; onDone: (id: string) => void }) {
  const [pkg, setPkg] = useState("");
  const [oldV, setOldV] = useState("");
  const [newV, setNewV] = useState("");
  const [job, setJob] = useState<Job | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && !job && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [job, onClose]);

  useEffect(() => {
    if (!job || job.status !== "running") return;
    const t = setInterval(async () => {
      const j = await api.job(job.id);
      setJob(j);
      if (j.status === "done" && j.scan_id) onDone(j.scan_id);
      if (j.status === "error") setError(j.error ?? "The scan failed.");
    }, 1000);
    return () => clearInterval(t);
  }, [job, onDone]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      setJob(await api.startJob({ package: pkg.trim(), old_version: oldV.trim(), new_version: newV.trim() }));
    } catch (err) {
      setError(String((err as Error).message));
    }
  }

  const running = job?.status === "running";
  return (
    <div className="scrim" onClick={() => !running && onClose()}>
      <form className="dialog" onSubmit={submit} onClick={(e) => e.stopPropagation()} aria-labelledby="dlg-h">
        <h2 id="dlg-h">Scan an update</h2>
        <p className="muted small">Both versions are downloaded from PyPI and run in the sandbox. Usually under a minute.</p>
        <label>
          Package
          <input autoFocus required value={pkg} onChange={(e) => setPkg(e.target.value)} placeholder="requests" disabled={running} />
        </label>
        <div className="two">
          <label>
            Version you run now
            <input required value={oldV} onChange={(e) => setOldV(e.target.value)} placeholder="2.31.0" disabled={running} />
          </label>
          <label>
            Version to check
            <input required value={newV} onChange={(e) => setNewV(e.target.value)} placeholder="2.32.3" disabled={running} />
          </label>
        </div>
        {running && (
          <ul className="joblog mono small" aria-live="polite">
            {job.log.length === 0 ? <li>Starting…</li> : job.log.map((l, i) => <li key={i}>{l}</li>)}
          </ul>
        )}
        {error && <p className="notice error small">{error}</p>}
        <div className="actions">
          <button type="button" className="btn ghost" onClick={onClose} disabled={running}>
            Cancel
          </button>
          <button className="btn primary" disabled={running}>
            {running ? "Scanning…" : "Start scan"}
          </button>
        </div>
      </form>
    </div>
  );
}
