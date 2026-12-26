"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Nav } from "@/components/Nav";
import { apiFetch } from "@/lib/api";

type Me = { username: string; role: string };

export default function Home() {
  const router = useRouter();
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiFetch<Me>("/auth/me").then(setMe).catch((e) => {
      const msg = e instanceof Error ? e.message : "";
      if (msg.includes("401") || msg.toLowerCase().includes("not authenticated")) router.push("/login");
      else setError(msg || "Failed to load session");
    });
  }, [router]);

  return (
    <>
      <Nav />
      <main>
        <div className="panel">
          <h1>Dashboard</h1>
          {error && <p className="error">{error}</p>}
          {!me && !error && <p className="muted">Loading...</p>}
          {me && (
            <>
              <p>Signed in as <strong>{me.username}</strong> ({me.role}).</p>
              <p className="muted">V0 baseline: auth, RBAC, audit log, isolated compose stack. Targets/scans/findings arrive in V1-V4.</p>
            </>
          )}
        </div>
      </main>
    </>
  );
}
