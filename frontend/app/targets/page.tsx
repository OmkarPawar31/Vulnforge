"use client";
import { FormEvent, useEffect, useState } from "react";
import { Nav } from "@/components/Nav";
import { apiFetch } from "@/lib/api";

type Target = { target_id: string; name: string; kind: string; value: string; addresses: string[]; criticality: string; active: boolean; attestation?: { basis: string; authorised_by: string } };
type Me = { username: string; role: string };
type Decision = { allowed: boolean; normalised: string; addresses: string[]; reasons: string[] };

export default function Page() {
  const [me, setMe] = useState<Me | null>(null);
  const [items, setItems] = useState<Target[]>([]);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [kind, setKind] = useState("ip");
  const [value, setValue] = useState("");
  const [criticality, setCriticality] = useState("medium");
  const [basis, setBasis] = useState("owned");
  const [authorisedBy, setAuthorisedBy] = useState("");
  const [note, setNote] = useState("");
  const [preview, setPreview] = useState<Decision | null>(null);

  async function load() {
    try {
      const m = await apiFetch<Me>("/auth/me");
      setMe(m);
      const t = await apiFetch<{ items: Target[] }>("/targets");
      setItems(t.items || []);
    } catch (e) { setErr(e instanceof Error ? e.message : "Failed to load"); }
  }
  useEffect(() => { load(); }, []);

  async function onValidate(e: FormEvent) {
    e.preventDefault(); setErr(null); setMsg(null);
    try { setPreview(await apiFetch<Decision>("/targets/validate", { method: "POST", body: JSON.stringify({ kind, value }) })); }
    catch (e) { setErr(e instanceof Error ? e.message : "Validation failed"); }
  }
  async function onCreate(e: FormEvent) {
    e.preventDefault(); setErr(null); setMsg(null);
    try {
      await apiFetch<Target>("/targets", { method: "POST", body: JSON.stringify({ name, kind, value, criticality, tags: [], attestation: { confirmed: true, basis, authorised_by: authorisedBy, note } }) });
      setMsg("Target registered."); setName(""); setValue(""); setAuthorisedBy(""); setNote(""); setPreview(null); await load();
    } catch (e) { setErr(e instanceof Error ? e.message : "Create failed"); }
  }

  return (
    <>
      <Nav />
      <main>
        <div className="panel">
          <h1>Targets</h1>
          <p className="muted">Lab-only scope: 172.28.0.0/24. Admins register targets with attestation; tester/admin can preview validation.</p>
          {err && <p className="error">{err}</p>}
          {msg && <p style={{ color: "#15803d" }}>{msg}</p>}
          {me && me.role !== "viewer" && (
            <form onSubmit={onValidate} style={{ marginBottom: 12 }}>
              <div className="row">
                <select value={kind} onChange={e => setKind(e.target.value)}><option value="ip">ip</option><option value="cidr">cidr</option><option value="url">url</option></select>
                <input placeholder="Value (e.g. 172.28.0.10 or http://172.28.0.10:3000/)" value={value} onChange={e => setValue(e.target.value)} style={{ minWidth: 320 }} />
                <button type="submit">Validate</button>
              </div>
            </form>
          )}
          {preview && (
            <div className="panel" style={{ marginBottom: 12 }}>
              <strong>{preview.allowed ? "Allowed" : "Denied"}</strong> — normalised: <code>{preview.normalised || "(none)"}</code>
              {preview.reasons.length > 0 && <div className="muted">Reasons: {preview.reasons.join("; ")}</div>}
              {preview.addresses.length > 0 && <div className="muted">Addresses: {preview.addresses.join(", ")}</div>}
            </div>
          )}
          {me?.role === "admin" && (
            <form onSubmit={onCreate} style={{ marginBottom: 16 }}>
              <div className="row" style={{ marginBottom: 8 }}>
                <input placeholder="Name" value={name} onChange={e => setName(e.target.value)} />
                <select value={criticality} onChange={e => setCriticality(e.target.value)}><option value="low">low</option><option value="medium">medium</option><option value="high">high</option></select>
                <select value={basis} onChange={e => setBasis(e.target.value)}><option value="owned">owned</option><option value="written_authorisation">written_authorisation</option></select>
                <input placeholder="Authorised by" value={authorisedBy} onChange={e => setAuthorisedBy(e.target.value)} />
                <input placeholder="Note (optional)" value={note} onChange={e => setNote(e.target.value)} />
                <button className="primary" type="submit">Register target</button>
              </div>
              <div className="muted">Requires confirmed attestation (checked on submit). Uses the value/kind entered above.</div>
            </form>
          )}
          <table>
            <thead><tr><th>Name</th><th>Kind</th><th>Value</th><th>Criticality</th><th>Active</th><th>Attested by</th></tr></thead>
            <tbody>
              {items.map(t => (<tr key={t.target_id}><td>{t.name}</td><td>{t.kind}</td><td><code>{t.value}</code></td><td>{t.criticality}</td><td>{String(t.active)}</td><td>{t.attestation?.authorised_by || "-"}</td></tr>))}
              {items.length === 0 && <tr><td colSpan={6} className="muted">No targets yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </main>
    </>
  );
}
