"use client";
import { FormEvent, useEffect, useState } from "react";
import { Nav } from "@/components/Nav";
import { apiFetch } from "@/lib/api";

type Scan = {
  scan_id: string; target_id: string; profile: string; web?: boolean; status: string;
  error?: string | null; coverage?: { nmap?: string; zap?: string };
  stats?: { hosts?: number; open_ports?: number; zap_alerts?: number; findings?: number; ranked_findings?: number };
  parent_scan_id?: string | null;
};
type Target = { target_id: string; name: string; value: string; active: boolean; kind: string };
type Me = { username: string; role: string };
type Compare = { scan_a: string; scan_b: string; counts: Record<string, number>; items: Record<string, unknown[]> } | null;

export default function Page() {
  const [me, setMe] = useState<Me | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState("");
  const [profile, setProfile] = useState("quick");
  const [web, setWeb] = useState(false);
  const [parentScanId, setParentScanId] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [compare, setCompare] = useState<Compare>(null);

  async function load() {
    try {
      setMe(await apiFetch<Me>("/auth/me"));
      const t = (await apiFetch<{ items: Target[] }>("/targets")).items || [];
      setTargets(t);
      setScans((await apiFetch<{ items: Scan[] }>("/scans")).items || []);
    } catch (e) { setErr(e instanceof Error ? e.message : "Failed to load"); }
  }
  useEffect(() => { load(); }, []);

  async function onCreate(e: FormEvent) {
    e.preventDefault(); setErr(null); setMsg(null);
    try {
      const body: Record<string, unknown> = { target_id: targetId, profile, web, active_web: false };
      if (parentScanId) body.parent_scan_id = parentScanId;
      await apiFetch("/scans", { method: "POST", body: JSON.stringify(body) });
      setMsg("Scan queued."); setParentScanId(""); await load();
    } catch (e) { setErr(e instanceof Error ? e.message : "Create failed"); }
  }
  async function cancel(id: string) {
    setErr(null); setMsg(null);
    try { await apiFetch(`/scans/${id}/cancel`, { method: "POST" }); setMsg("Cancel requested."); await load(); }
    catch (e) { setErr(e instanceof Error ? e.message : "Cancel failed"); }
  }
  async function doCompare(scanId: string, baseline: string) {
    setErr(null); setCompare(null);
    try { setCompare(await apiFetch<Compare>(`/scans/${encodeURIComponent(scanId)}/compare?baseline=${encodeURIComponent(baseline)}`)); }
    catch (e) { setErr(e instanceof Error ? e.message : "Compare failed"); }
  }
  function reportUrl(scanId: string) {
    return `${process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000/api/v1"}/reports/scan/${encodeURIComponent(scanId)}?format=md`;
  }

  const selectedTarget = targets.find(t => t.target_id === targetId);
  const targetScans = scans.filter(s => s.target_id === targetId && (s.status === "completed" || s.status === "scanned"));

  return (
    <>
      <Nav />
      <main>
        <div className="panel">
          <h1>Scans</h1>
          <p className="muted">Nmap + optional passive ZAP. Scanner re-validates scope; API analyser generates findings after scan.</p>
          {err && <p className="error">{err}</p>}
          {msg && <p style={{ color: "#15803d" }}>{msg}</p>}
          {me && me.role !== "viewer" && (
            <form onSubmit={onCreate} style={{ marginBottom: 12 }}>
              <div className="row">
                <select value={targetId} onChange={e => { setTargetId(e.target.value); setParentScanId(""); }}>
                  <option value="">Select target</option>
                  {targets.filter(t => t.active).map(t => <option key={t.target_id} value={t.target_id}>{t.name} ({t.value})</option>)}
                </select>
                <select value={profile} onChange={e => setProfile(e.target.value)}><option value="quick">quick</option><option value="standard">standard</option></select>
                <label><input type="checkbox" checked={web} onChange={e => setWeb(e.target.checked)} disabled={selectedTarget?.kind !== "url"} /> Passive web (ZAP, URL targets)</label>
                <select value={parentScanId} onChange={e => setParentScanId(e.target.value)}>
                  <option value="">No baseline (retest optional)</option>
                  {targetScans.map(s => <option key={s.scan_id} value={s.scan_id}>baseline: {s.scan_id}</option>)}
                </select>
                <button className="primary" type="submit" disabled={!targetId}>Queue scan</button>
                <button type="button" onClick={load}>Refresh</button>
              </div>
            </form>
          )}
          <table>
            <thead><tr><th>Scan</th><th>Target</th><th>Profile</th><th>Status</th><th>Nmap</th><th>ZAP</th><th>Open ports</th><th>Findings</th><th>Action</th></tr></thead>
            <tbody>
              {scans.map(s => (
                <tr key={s.scan_id}>
                  <td><code>{s.scan_id}</code>{s.parent_scan_id ? <div className="muted">parent: {s.parent_scan_id}</div> : null}</td>
                  <td><code>{s.target_id}</code></td><td>{s.profile}{s.web ? " +web" : ""}</td>
                  <td>{s.status}{s.error ? ` (${s.error})` : ""}</td><td>{s.coverage?.nmap || "-"}</td><td>{s.coverage?.zap || "-"}</td>
                  <td>{s.stats?.open_ports ?? "-"}</td><td>{s.stats?.findings ?? "-"}</td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    {(s.status === "queued" || s.status === "running") && me?.role !== "viewer" ? <button onClick={() => cancel(s.scan_id)}>Cancel</button> : null}
                    {(s.status === "completed" || s.status === "scanned") ? (
                      <>
                        <a href={`/reports/${encodeURIComponent(s.scan_id)}`} target="_blank" rel="noreferrer" style={{ marginLeft: 6 }}>Print report</a>
                        <a href={reportUrl(s.scan_id)} target="_blank" rel="noreferrer" style={{ marginLeft: 6 }}>MD</a>
                      </>
                    ) : null}
                    {s.parent_scan_id && (s.status === "completed") ? <button style={{ marginLeft: 6 }} onClick={() => doCompare(s.scan_id, s.parent_scan_id!)}>Compare</button> : null}
                  </td>
                </tr>
              ))}
              {scans.length === 0 && <tr><td colSpan={9} className="muted">No scans yet.</td></tr>}
            </tbody>
          </table>
          {compare && (
            <div style={{ marginTop: 16 }}>
              <h2>Retest comparison</h2>
              <p className="muted">Baseline {compare.scan_a} → {compare.scan_b}</p>
              <div className="row" style={{ marginBottom: 8 }}>
                {Object.entries(compare.counts || {}).map(([k, v]) => <span key={k} className="panel" style={{ padding: "6px 10px" }}><b>{k}</b>: {String(v)}</span>)}
              </div>
              <pre style={{ whiteSpace: "pre-wrap", fontSize: 12 }}>{JSON.stringify(compare.items, null, 2)}</pre>
            </div>
          )}
        </div>
      </main>
    </>
  );
}
