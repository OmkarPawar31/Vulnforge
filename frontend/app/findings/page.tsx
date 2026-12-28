"use client";
import { useEffect, useState } from "react";
import { Nav } from "@/components/Nav";
import { apiFetch } from "@/lib/api";

type Finding = {
  fingerprint: string; target_id: string; source: string; title: string; state: string; severity: string;
  risk?: { band?: string; score?: number; factors?: { reason?: string }[] };
  cve_id?: string | null; kev?: { listed?: boolean }; address?: string; port?: number; last_seen?: string;
};

type Me = { username: string; role: string };
const STATES = ["suspected", "validated", "resolved", "false_positive"];

export default function Page() {
  const [me, setMe] = useState<Me | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [state, setState] = useState("");
  const [severity, setSeverity] = useState("");
  const [err, setErr] = useState<string | null>(null);

  async function load() {
    try {
      setMe(await apiFetch<Me>("/auth/me"));
      const q = new URLSearchParams();
      if (state) q.set("state", state);
      if (severity) q.set("severity", severity);
      const suffix = q.toString() ? `?${q}` : "";
      setFindings((await apiFetch<{ items: Finding[] }>(`/findings${suffix}`)).items || []);
      setErr(null);
    } catch (e) { setErr(e instanceof Error ? e.message : "Failed to load"); }
  }
  useEffect(() => { load(); }, [state, severity]);

  async function changeState(fingerprint: string, next: string) {
    try {
      await apiFetch(`/findings/${encodeURIComponent(fingerprint)}`, { method: "PATCH", body: JSON.stringify({ state: next }) });
      await load();
    } catch (e) { setErr(e instanceof Error ? e.message : "Update failed"); }
  }

  return (
    <>
      <Nav />
      <main>
        <div className="panel">
          <h1>Findings</h1>
          <p className="muted">Scanner emits evidence; API analyser derives CVE/KEV findings. Info findings are stored but not risk-ranked.</p>
          <div className="row" style={{ marginBottom: 12 }}>
            <select value={state} onChange={e => setState(e.target.value)}>
              <option value="">all states</option>
              {STATES.map(s => <option key={s} value={s}>{s}</option>)}
              <option value="open">open (legacy)</option>
              <option value="closed">closed (legacy)</option>
            </select>
            <select value={severity} onChange={e => setSeverity(e.target.value)}>
              <option value="">all severities</option>
              <option value="info">info</option><option value="low">low</option><option value="medium">medium</option><option value="high">high</option><option value="critical">critical</option>
            </select>
            <button type="button" onClick={load}>Refresh</button>
          </div>
          {err && <p className="error">{err}</p>}
          <table>
            <thead><tr><th>Severity</th><th>Risk</th><th>Source</th><th>Title</th><th>Target/Address</th><th>State</th><th>Action</th></tr></thead>
            <tbody>
              {findings.map(f => (
                <tr key={f.fingerprint}>
                  <td>{f.severity}{f.kev?.listed ? " KEV" : ""}</td>
                  <td>{typeof f.risk?.score === "number" ? `${f.risk.score} (${f.risk.band || ""})` : "-"}</td>
                  <td>{f.source}{f.cve_id ? `/${f.cve_id}` : ""}</td>
                  <td title={(f.risk?.factors || []).map(x => x.reason).filter(Boolean).join("; ")}>{f.title}</td>
                  <td><code>{f.address || f.target_id}{f.port ? `:${f.port}` : ""}</code></td>
                  <td>{f.state}</td>
                  <td>{me && me.role !== "viewer" ? (
                    <select defaultValue="" onChange={e => { if (e.target.value) changeState(f.fingerprint, e.target.value); e.target.value = ""; }}>
                      <option value="">Set state...</option>
                      {STATES.filter(s => s !== f.state).map(s => <option key={s} value={s}>{s}</option>)}
                    </select>
                  ) : "-"}</td>
                </tr>
              ))}
              {findings.length === 0 && <tr><td colSpan={7} className="muted">No findings.</td></tr>}
            </tbody>
          </table>
        </div>
      </main>
    </>
  );
}
