"use client";
import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { Nav } from "@/components/Nav";
import { API_URL, apiFetch } from "@/lib/api";

type Report = {
  summary: {
    scan_id?: string;
    target_id?: string;
    status?: string;
    profile?: string;
    created_at?: string;
    started_at?: string;
    finished_at?: string;
    duration_s?: number;
    coverage?: Record<string, string>;
    stats?: Record<string, unknown>;
    finding_count?: number;
    open_ranked_count?: number;
    info_count?: number;
    kev_open_count?: number;
  };
  summary_by_band?: Record<string, number>;
  summary_by_state?: Record<string, number>;
  findings?: Finding[];
  open_findings?: Finding[];
  informational?: Finding[];
  false_positives?: Finding[];
  resolved_in_scan?: Finding[];
  comparison?: {
    scan_a?: string;
    scan_b?: string;
    comparable?: boolean;
    not_comparable_reasons?: string[];
    counts?: Record<string, number>;
  } | null;
  authorisation_scope?: {
    target_name?: string;
    target_kind?: string;
    target_value?: string;
    tags?: string[];
    criticality?: string;
    allowed_cidrs?: string;
    deny_cidrs?: string;
    attestation?: Record<string, unknown>;
  };
  methodology?: { notes?: string[]; kev_catalog_date?: string; nvd_retrieved_at?: string };
  tool_versions?: Record<string, unknown>;
  scope_checks?: Record<string, unknown>[];
  unassessed_services?: Record<string, unknown>[];
  unassessed_notes?: string[];
  not_comparable?: Record<string, unknown>[];
  cve_truncation?: Record<string, unknown>[];
  limitations?: string;
  markdown?: string;
};

type Finding = {
  fingerprint?: string;
  title?: string;
  source?: string;
  kind?: string;
  severity?: string;
  state?: string;
  cve_id?: string | null;
  kev?: { listed?: boolean };
  address?: string;
  port?: number;
  evidence?: unknown;
  risk?: { score?: number; band?: string; factors?: { reason?: string }[] };
};

function fmt(value: unknown): string {
  if (value === null || value === undefined || value === "") return "-";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function FindingTable({ rows, empty }: { rows?: Finding[]; empty: string }) {
  if (!rows || rows.length === 0) return <p className="muted">{empty}</p>;
  return (
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Risk</th>
          <th>Source</th>
          <th>Title</th>
          <th>Address</th>
          <th>State</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((f, i) => (
          <tr key={f.fingerprint || i}>
            <td>{fmt(f.severity)}{f.kev?.listed ? " KEV" : ""}</td>
            <td>{typeof f.risk?.score === "number" ? `${f.risk.score} (${f.risk.band || ""})` : "-"}</td>
            <td>{fmt(f.source)}{f.cve_id ? `/${f.cve_id}` : ""}</td>
            <td>
              {fmt(f.title)}
              {(f.risk?.factors || []).some(x => x.reason) && (
                <div className="muted" style={{ fontSize: 12 }}>
                  {(f.risk?.factors || []).map(x => x.reason).filter(Boolean).join("; ")}
                </div>
              )}
            </td>
            <td><code>{fmt(f.address)}{f.port ? `:${f.port}` : ""}</code></td>
            <td>{fmt(f.state)}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function Page() {
  const params = useParams<{ scanId: string }>();
  const scanId = params.scanId;
  const [report, setReport] = useState<Report | null>(null);
  const [baseline, setBaseline] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    const q = new URLSearchParams(window.location.search).get("baseline");
    setBaseline(q);
    apiFetch<Report>(`/reports/scan/${encodeURIComponent(scanId)}${q ? `?baseline=${encodeURIComponent(q)}` : ""}`)
      .then(setReport)
      .catch(e => setErr(e instanceof Error ? e.message : "Failed to load report"));
  }, [scanId]);

  const mdUrl = `${API_URL}/reports/scan/${encodeURIComponent(scanId)}?format=md${baseline ? `&baseline=${encodeURIComponent(baseline)}` : ""}`;

  return (
    <>
      <div className="no-print"><Nav /></div>
      <main>
        {err && <div className="panel"><p className="error">{err}</p></div>}
        {!report && !err && <div className="panel"><p className="muted">Loading report...</p></div>}
        {report && (
          <div className="panel">
            <div className="row no-print" style={{ justifyContent: "space-between", marginBottom: 16 }}>
              <h1 style={{ margin: 0 }}>VulnForge Scan Report</h1>
              <div className="row">
                <button type="button" className="primary" onClick={() => window.print()}>Print / Save PDF</button>
                <a href={mdUrl} target="_blank" rel="noreferrer"><button type="button">Markdown</button></a>
              </div>
            </div>

            <h2>Summary</h2>
            <table>
              <tbody>
                <tr><th>Scan</th><td><code>{fmt(report.summary.scan_id)}</code></td><th>Status</th><td>{fmt(report.summary.status)}</td></tr>
                <tr><th>Target</th><td><code>{fmt(report.authorisation_scope?.target_value || report.summary.target_id)}</code></td><th>Profile</th><td>{fmt(report.summary.profile)}</td></tr>
                <tr><th>Created</th><td>{fmt(report.summary.created_at)}</td><th>Finished</th><td>{fmt(report.summary.finished_at)}</td></tr>
                <tr><th>Coverage</th><td>nmap={fmt(report.summary.coverage?.nmap)} zap={fmt(report.summary.coverage?.zap)}</td><th>Duration (s)</th><td>{fmt(report.summary.duration_s)}</td></tr>
                <tr><th>Open ranked</th><td>{fmt(report.summary.open_ranked_count)}</td><th>Informational</th><td>{fmt(report.summary.info_count)}</td></tr>
                <tr><th>KEV-listed open</th><td>{fmt(report.summary.kev_open_count)}</td><th>By risk band</th><td>{Object.entries(report.summary_by_band || {}).map(([k, v]) => `${k}=${v}`).join(", ") || "-"}</td></tr>
              </tbody>
            </table>

            <h2>Authorisation and Scope</h2>
            <table>
              <tbody>
                <tr><th>Name</th><td>{fmt(report.authorisation_scope?.target_name)}</td><th>Kind</th><td>{fmt(report.authorisation_scope?.target_kind)}</td></tr>
                <tr><th>Criticality</th><td>{fmt(report.authorisation_scope?.criticality)}</td><th>Tags</th><td>{fmt((report.authorisation_scope?.tags || []).join(", "))}</td></tr>
                <tr><th>Allowed CIDRs</th><td>{fmt(report.authorisation_scope?.allowed_cidrs)}</td><th>Deny CIDRs</th><td>{fmt(report.authorisation_scope?.deny_cidrs)}</td></tr>
                {report.authorisation_scope?.attestation && (
                  <tr><th>Attestation</th><td colSpan={3}>{fmt(report.authorisation_scope.attestation)}</td></tr>
                )}
              </tbody>
            </table>

            <h2>Methodology and Tool Versions</h2>
            <p className="muted">
              Nmap: {fmt(report.tool_versions?.nmap)} | ZAP: {fmt(report.tool_versions?.zap)} |
              NVD: {fmt(report.tool_versions?.nvd_status)} | KEV: {fmt(report.tool_versions?.kev_status)}{" "}
              ({fmt(report.tool_versions?.kev_catalog_date)})
            </p>
            <ul>
              {(report.methodology?.notes || []).map((n, i) => <li key={i}>{n}</li>)}
            </ul>

            <h3>Scope Check Log</h3>
            <table>
              <thead><tr><th>Stage</th><th>Tool</th><th>Allowed</th><th>Reasons</th></tr></thead>
              <tbody>
                {(report.scope_checks || []).map((sc, i) => (
                  <tr key={i}>
                    <td>{fmt(sc.stage)}</td><td>{fmt(sc.tool)}</td><td>{fmt(sc.allowed)}</td><td>{fmt(sc.reasons)}</td>
                  </tr>
                ))}
                {(report.scope_checks || []).length === 0 && <tr><td colSpan={4} className="muted">No scope checks recorded.</td></tr>}
              </tbody>
            </table>

            <h2>Open Ranked Findings</h2>
            <FindingTable rows={report.open_findings} empty="No open ranked findings." />

            {report.comparison && (
              <>
                <h2>Retest Comparison</h2>
                <p className="muted">
                  Baseline {fmt(report.comparison.scan_a)} → {fmt(report.comparison.scan_b)} |
                  comparable={fmt(report.comparison.comparable)}
                </p>
                <p>{Object.entries(report.comparison.counts || {}).map(([k, v]) => `${k}=${v}`).join(", ") || "-"}</p>
                {(report.comparison.not_comparable_reasons || []).length > 0 && (
                  <p className="muted">Not comparable: {(report.comparison.not_comparable_reasons || []).join("; ")}</p>
                )}
              </>
            )}

            <details style={{ marginTop: 16 }}>
              <summary><h2 style={{ display: "inline" }}>Informational Findings ({report.informational?.length || 0})</h2></summary>
              <FindingTable rows={report.informational} empty="No informational findings." />
            </details>

            <details style={{ marginTop: 16 }}>
              <summary><h2 style={{ display: "inline" }}>False Positives ({report.false_positives?.length || 0})</h2></summary>
              <FindingTable rows={report.false_positives} empty="No false positives." />
            </details>

            <details style={{ marginTop: 16 }}>
              <summary><h2 style={{ display: "inline" }}>Resolved in Scan ({report.resolved_in_scan?.length || 0})</h2></summary>
              <FindingTable rows={report.resolved_in_scan} empty="No findings resolved in this scan." />
            </details>

            {(report.unassessed_notes || []).length > 0 && (
              <>
                <h2>Unassessed Services and Coverage Gaps</h2>
                <ul>{(report.unassessed_notes || []).map((n, i) => <li key={i}>{n}</li>)}</ul>
              </>
            )}

            <h2>Limitations</h2>
            <p>{report.limitations}</p>
          </div>
        )}
      </main>
    </>
  );
}
