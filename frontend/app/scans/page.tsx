"use client";
import { FormEvent, useEffect, useState } from "react";
import { Nav } from "@/components/Nav";
import { apiFetch } from "@/lib/api";

type Scan = { scan_id: string; target_id: string; profile: string; status: string; error?: string | null; coverage?: { nmap?: string; zap?: string }; stats?: { hosts?: number; open_ports?: number } };
type Target = { target_id: string; name: string; value: string; active: boolean };
type Me = { username: string; role: string };

export default function Page() {
  const [me, setMe] = useState<Me | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [targetId, setTargetId] = useState("");
  const [profile, setProfile] = useState("quick");
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  async function load() {
    try {
      setMe(await apiFetch<Me>("/auth/me"));
      setTargets((await apiFetch<{ items: Target[] }>("/targets")).items || []);
      setScans((await apiFetch<{ items: Scan[] }>("/scans")).items || []);
    } catch (e) { setErr(e instanceof Error ? e.message : "Failed to load"); }
  }
  useEffect(() => { load(); }, []);

  async function onCreate(e: FormEvent) {
    e.preventDefault(); setErr(null); setMsg(null);
    try {
      await apiFetch("/scans", { method: "POST", body: JSON.stringify({ target_id: targetId, profile, web: false, active_web: false }) });
      setMsg("Scan queued."); await load();
    } catch (e) { setErr(e instanceof Error ? e.message : "Create failed"); }
  }
  async function cancel(id: string) {
    setErr(null); setMsg(null);
    try { await apiFetch(`/scans/${id}/cancel`, { method: "POST" }); setMsg("Cancel requested."); await load(); }
    catch (e) { setErr(e instanceof Error ? e.message : "Cancel failed"); }
  }

  return (
    <>
      <Nav />
      <main>
        <div className="panel">
          <h1>Scans</h1>
          <p className="muted">V2: Nmap scan jobs with lease/cancel. Scanner re-validates scope before execution.</p>
          {err && <p className="error">{err}</p>}
          {msg && <p style={{ color: "#15803d" }}>{msg}</p>}
          {me && me.role !== "viewer" && (
            <form onSubmit={onCreate} style={{ marginBottom: 12 }}>
              <div className="row">
                <select value={targetId} onChange={e => setTargetId(e.target.value)}>
                  <option value="">Select target</option>
                  {targets.filter(t => t.active).map(t => <option key={t.target_id} value={t.target_id}>{t.name} ({t.value})</option>)}
                </select>
                <select value={profile} onChange={e => setProfile(e.target.value)}><option value="quick">quick</option><option value="standard">standard</option></select>
                <button className="primary" type="submit" disabled={!targetId}>Queue scan</button>
                <button type="button" onClick={load}>Refresh</button>
              </div>
            </form>
          )}
          <table>
            <thead><tr><th>Scan</th><th>Target</th><th>Profile</th><th>Status</th><th>Nmap</th><th>Open ports</th><th>Action</th></tr></thead>
            <tbody>
              {scans.map(s => (
                <tr key={s.scan_id}>
                  <td><code>{s.scan_id}</code></td><td><code>{s.target_id}</code></td><td>{s.profile}</td>
                  <td>{s.status}{s.error ? ` (${s.error})` : ""}</td><td>{s.coverage?.nmap || "-"}</td><td>{s.stats?.open_ports ?? "-"}</td>
                  <td>{(s.status === "queued" || s.status === "running") && me?.role !== "viewer" ? <button onClick={() => cancel(s.scan_id)}>Cancel</button> : "-"}</td>
                </tr>
              ))}
              {scans.length === 0 && <tr><td colSpan={7} className="muted">No scans yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </main>
    </>
  );
}
