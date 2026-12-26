"use client";
import { FormEvent, useState } from "react";
import { useRouter } from "next/navigation";
import { apiFetch } from "@/lib/api";

export default function LoginPage() {
  const router = useRouter();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null); setLoading(true);
    try {
      await apiFetch("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) });
      router.push("/");
      router.refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally { setLoading(false); }
  }

  return (
    <main>
      <div className="panel" style={{maxWidth:420, margin:"60px auto"}}>
        <h1>VulnForge Light</h1>
        <p className="muted">Authorised lab scanning only.</p>
        <form onSubmit={onSubmit}>
          <div style={{display:"grid", gap:10}}>
            <input placeholder="Username" value={username} onChange={e=>setUsername(e.target.value)} autoComplete="username" />
            <input placeholder="Password" type="password" value={password} onChange={e=>setPassword(e.target.value)} autoComplete="current-password" />
            <button className="primary" disabled={loading} type="submit">{loading ? "Signing in..." : "Sign in"}</button>
            {error && <div className="error" role="alert">{error}</div>}
          </div>
        </form>
      </div>
    </main>
  );
}
