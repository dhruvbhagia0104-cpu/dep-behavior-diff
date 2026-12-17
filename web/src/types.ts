export type Verdict = "malicious" | "suspicious" | "review" | "safe";
export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface ScanSummary {
  id: string;
  package: string;
  old_version: string;
  new_version: string;
  verdict: Verdict;
  risk_score: number;
  created_at: string;
  duration_s: number;
  finding_count: number;
}

export interface Finding {
  severity: Severity;
  rule: string;
  title: string;
  detail: string;
  phase: string | null;
  evidence: string[];
}

export interface TimelineEvent {
  t: number;
  phase: "install" | "import";
  kind: string;
  target: string;
  new: boolean;
  ok: boolean;
  detail: string;
}

export interface NetHost {
  host: string;
  ports: string[];
  phases: string[];
  kinds: string[];
  bytes: number;
  exfil: boolean;
  payload_preview: string | null;
}

export interface RunMeta {
  version: string;
  duration_s: number;
  python: string;
  install_rc: number;
  install_failed: string | null;
  import_names: string[];
  imports: Record<string, string>;
  notes: string[];
  t0: number;
  phase_bounds: Record<string, [number, number]>;
}

export interface DiffItem { target: string; count: number }
export interface DiffCell { added: DiffItem[]; removed: DiffItem[]; unchanged: number }

export interface StaticChange { type: string; detail: string; pattern?: string; added?: string[]; removed?: string[] }

export interface Report {
  id: string;
  package: string;
  old_version: string;
  new_version: string;
  created_at: string;
  backend: string;
  duration_s: number;
  verdict: Verdict;
  risk_score: number;
  findings: Finding[];
  diff: Record<string, Record<string, DiffCell>>;
  static: { old: Record<string, unknown>; new: Record<string, unknown>; changes: StaticChange[] };
  runs: { old: RunMeta; new: RunMeta };
  stats: { old: Record<string, number>; new: Record<string, number> };
  network: { old: NetHost[]; new: NetHost[] };
  timeline: { old: TimelineEvent[]; new: TimelineEvent[] };
}

export interface Meta { mode: "server" | "static"; backend: string | null; can_scan: boolean; reason?: string | null }

export interface Job {
  id: string;
  status: "running" | "done" | "error";
  log: string[];
  scan_id: string | null;
  error: string | null;
}
