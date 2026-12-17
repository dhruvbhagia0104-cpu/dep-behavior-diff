import { useMemo, useState } from "react";
import type { Report, RunMeta, TimelineEvent } from "./types";

const W = 1000;
const INSTALL_W = 640;
const GAP = 24;
const IMPORT_X = INSTALL_W + GAP;
const IMPORT_W = W - IMPORT_X;
const TRACK_H = 64;

type Group = "network" | "process" | "secret" | "file" | "other";

export const GROUP_LABEL: Record<Group, string> = {
  network: "Network",
  process: "Process launched",
  secret: "Secret / credential access",
  file: "File change",
  other: "Other",
};

export function groupOf(e: TimelineEvent): Group {
  if (["dns", "net_connect", "net_send", "payload"].includes(e.kind)) return "network";
  if (e.kind === "exec" || e.kind === "priv") return "process";
  if (e.kind === "file_read") return "secret";
  if (e.kind.startsWith("file_")) return "file";
  return "other";
}

const KIND_TEXT: Record<string, string> = {
  dns: "DNS lookup",
  net_connect: "Connection attempt",
  net_send: "Packet sent",
  payload: "Data sent",
  exec: "Program run",
  priv: "Privileged call",
  file_read: "Read",
  file_write: "Wrote",
  file_delete: "Deleted",
  file_perm: "Changed permissions",
};

function xFor(e: TimelineEvent, run: RunMeta): number {
  const b = run.phase_bounds[e.phase];
  if (!b) return 0;
  const start = b[0] - run.t0;
  const dur = Math.max(b[1] - b[0], 0.001);
  const f = Math.min(1, Math.max(0, (e.t - start) / dur));
  return e.phase === "install" ? 4 + f * (INSTALL_W - 8) : IMPORT_X + 4 + f * (IMPORT_W - 8);
}

interface Tick { e: TimelineEvent; x: number; track: "old" | "new" }

export function Trace({ report }: { report: Report }) {
  const [active, setActive] = useState<Tick | null>(null);
  const ticks = useMemo(() => {
    const out: Tick[] = [];
    for (const track of ["old", "new"] as const) {
      for (const e of report.timeline[track]) out.push({ e, x: xFor(e, report.runs[track]), track });
    }
    // draw "same" ticks first so new/removed ones sit on top
    return out.sort((a, b) => Number(a.e.new) - Number(b.e.new));
  }, [report]);

  const newCount = report.timeline.new.filter((e) => e.new).length;
  const goneCount = report.timeline.old.filter((e) => e.new).length;

  const trackY = { old: 28, new: 28 + TRACK_H + 36 };
  const H = trackY.new + TRACK_H + 8;

  return (
    <section className="trace" aria-labelledby="trace-h">
      <div className="section-head">
        <h2 id="trace-h">Behaviour trace</h2>
        <p className="muted">
          Each tick is something the package did. Tall ticks on the lower track are new in{" "}
          {report.new_version}
          {newCount ? ` (${newCount})` : ""}; tall ticks above are behaviour that disappeared
          {goneCount ? ` (${goneCount})` : ""}.
        </p>
      </div>
      <div className="trace-frame">
        <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Old and new version behaviour over install and import phases">
          <text x={0} y={14} className="phase-label">pip install</text>
          <text x={IMPORT_X} y={14} className="phase-label">import</text>
          {(["old", "new"] as const).map((track) => {
            const y = trackY[track];
            return (
              <g key={track}>
                <rect x={0} y={y} width={INSTALL_W} height={TRACK_H} className="track-bg" />
                <rect x={IMPORT_X} y={y} width={IMPORT_W} height={TRACK_H} className="track-bg" />
                <line x1={0} x2={W} y1={y + TRACK_H} y2={y + TRACK_H} className="baseline" />
                <text x={W} y={y - 6} textAnchor="end" className="track-label">
                  {track === "old" ? report.old_version : report.new_version}
                  {track === "new" ? "  (update)" : "  (current)"}
                </text>
              </g>
            );
          })}
          {ticks.map((t, i) => {
            const y0 = trackY[t.track] + TRACK_H;
            const h = t.e.new ? TRACK_H - 6 : 14;
            const g = groupOf(t.e);
            const cls = `tick g-${g} ${t.e.new ? (t.track === "new" ? "is-new" : "is-gone") : "is-same"}${
              active === t ? " is-active" : ""
            }`;
            return (
              <g key={i} className={cls}>
                <line x1={t.x} x2={t.x} y1={y0} y2={y0 - h} />
                {t.e.new && t.track === "new" && <circle cx={t.x} cy={y0 - h} r={3.2} />}
                <rect
                  x={t.x - 4}
                  y={y0 - TRACK_H}
                  width={8}
                  height={TRACK_H}
                  className="hit"
                  tabIndex={t.e.new ? 0 : -1}
                  onMouseEnter={() => setActive(t)}
                  onFocus={() => setActive(t)}
                  onClick={() => setActive(t)}
                >
                  <title>{`${KIND_TEXT[t.e.kind] ?? t.e.kind}: ${t.e.target}`}</title>
                </rect>
              </g>
            );
          })}
        </svg>
        <ul className="legend">
          {(["network", "process", "secret", "file"] as Group[]).map((g) => (
            <li key={g}>
              <span className={`swatch g-${g}`} />
              {GROUP_LABEL[g]}
            </li>
          ))}
        </ul>
      </div>
      <div className="trace-detail" aria-live="polite">
        {active ? (
          <>
            <span className={`pill g-${groupOf(active.e)}`}>{KIND_TEXT[active.e.kind] ?? active.e.kind}</span>
            <span className="muted">
              Version {active.track === "new" ? report.new_version : report.old_version}, during {active.e.phase},{" "}
              {active.e.t.toFixed(2)}s in.
              {active.e.new ? (active.track === "new" ? " New in this update." : " No longer happens.") : ""}
            </span>
            <code className="block">{active.e.target}</code>
            {active.e.kind === "payload" && active.e.detail && <pre className="payload">{active.e.detail}</pre>}
          </>
        ) : (
          <span className="muted">Point at a tick to see exactly what happened.</span>
        )}
      </div>
    </section>
  );
}
