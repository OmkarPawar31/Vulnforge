"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { apiFetch } from "@/lib/api";

export function Nav() {
  const router = useRouter();
  async function logout() {
    try { await apiFetch("/auth/logout", { method: "POST" }); } finally { router.push("/login"); router.refresh(); }
  }
  return (
    <nav>
      <Link href="/">VulnForge</Link>
      <Link href="/targets">Targets</Link>
      <Link href="/scans">Scans</Link>
      <Link href="/findings">Findings</Link>
      <span style={{marginLeft:"auto"}} />
      <button onClick={logout}>Logout</button>
    </nav>
  );
}
