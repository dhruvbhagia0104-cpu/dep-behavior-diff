import type { Job, Meta, Report, ScanSummary } from "./types";

// Relative URLs: work under `depdiff serve` and as a static GitHub Pages site.
async function get<T>(path: string): Promise<T> {
  const r = await fetch(path, { cache: "no-store" });
  if (!r.ok) throw new Error(`${r.status} ${r.statusText} for ${path}`);
  return r.json() as Promise<T>;
}

export const api = {
  meta: () =>
    get<Meta>("api/meta.json").catch(
      (): Meta => ({ mode: "static", backend: null, can_scan: false }),
    ),
  scans: () => get<{ scans: ScanSummary[] }>("api/scans.json").then((d) => d.scans),
  scan: (id: string) => get<Report>(`api/scans/${encodeURIComponent(id)}.json`),
  startJob: async (body: { package: string; old_version: string; new_version: string }) => {
    const r = await fetch("api/jobs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!r.ok) {
      const detail = await r.json().catch(() => null);
      throw new Error(detail?.detail?.[0]?.msg ?? `Could not start the scan (${r.status})`);
    }
    return (await r.json()) as Job;
  },
  job: (id: string) => get<Job>(`api/jobs/${id}`),
};
