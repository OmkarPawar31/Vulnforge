from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from eval.common import api_client, ground_truth, request, save_result, wait_scan


def main() -> int:
    gt = ground_truth()
    out: dict[str, Any] = {
        "experiment": "E2_discovery_accuracy",
        "ts": datetime.now(UTC).isoformat(),
        "ground_truth": "lab/ground_truth.yaml",
        "nmap": [],
        "zap": None,
    }
    tp = fp = fn = 0
    with api_client() as client:
        code, body = request(client, "GET", "/targets")
        targets = body.get("items", [])
        by_addr = {t.get("value"): t for t in targets}

        for expected in gt.get("targets", []):
            addr = expected["address"]
            target = by_addr.get(addr)
            entry: dict[str, Any] = {"target": expected.get("target_id_expected"), "address": addr}
            if not target:
                entry["error"] = "target not registered"
                out["nmap"].append(entry)
                continue
            code, created = request(
                client, "POST", "/scans", {"target_id": target["target_id"], "profile": "quick"}
            )
            if code != 200:
                entry["error"] = {"create_status": code, "detail": created}
                out["nmap"].append(entry)
                continue
            scan = wait_scan(client, created["scan_id"])
            if not scan or scan.get("status") != "completed":
                entry["error"] = {"scan": scan}
                out["nmap"].append(entry)
                continue
            code, res = request(client, "GET", f"/scans/{created['scan_id']}/results")
            host = next((h for h in res.get("hosts", []) if h.get("address") == addr), None)
            observed = sorted(
                (int(p["port"]), p.get("proto"), p.get("state"))
                for p in (host or {}).get("ports", [])
                if p.get("state") == "open"
            )
            wanted = sorted(
                (int(p["port"]), p.get("proto"), p.get("state"))
                for p in expected.get("expected_ports", [])
            )
            closed_ok = True
            for p in expected.get("expected_closed_ports", []):
                match = next(
                    (
                        x
                        for x in (host or {}).get("ports", [])
                        if int(x.get("port") or 0) == p["port"]
                    ),
                    None,
                )
                if match and match.get("state") != "closed":
                    closed_ok = False
            obs_set, want_set = set(observed), set(wanted)
            tp += len(obs_set & want_set)
            fp += len(obs_set - want_set)
            fn += len(want_set - obs_set)
            entry.update(
                {
                    "scan_id": created["scan_id"],
                    "host_state": (host or {}).get("state"),
                    "expected_host_state": expected.get("expected_host_state"),
                    "observed_open_ports": observed,
                    "expected_open_ports": wanted,
                    "closed_ports_ok": closed_ok,
                    "pass": (
                        host is not None
                        and host.get("state") == expected.get("expected_host_state")
                        and observed == wanted
                        and closed_ok
                    ),
                    "stats": scan.get("stats"),
                }
            )
            out["nmap"].append(entry)

        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        out["port_metrics"] = {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(2 * precision * recall / (precision + recall), 4)
            if precision + recall
            else 0.0,
        }

        url_target = next((t for t in targets if t.get("kind") == "url"), None)
        if url_target:
            code, created = request(
                client,
                "POST",
                "/scans",
                {"target_id": url_target["target_id"], "profile": "quick", "web": True},
            )
            if code == 200:
                scan = wait_scan(client, created["scan_id"], timeout=240)
                code, res = request(client, "GET", f"/scans/{created['scan_id']}/results")
                zap = res.get("zap") or {}
                out["zap"] = {
                    "scan_id": created["scan_id"],
                    "status": (scan or {}).get("status"),
                    "coverage": zap.get("coverage"),
                    "version": zap.get("version"),
                    "alert_count": zap.get("alert_count"),
                    "out_of_scope_alerts_ignored": zap.get("out_of_scope_alerts_ignored"),
                    "alerts_truncated": zap.get("alerts_truncated"),
                    "stats": (scan or {}).get("stats"),
                    "pass": (
                        (scan or {}).get("status") == "completed"
                        and zap.get("coverage") == "complete"
                        and int(zap.get("alert_count") or 0) > 0
                        and int(zap.get("out_of_scope_alerts_ignored") or 0) == 0
                    ),
                }
            else:
                out["zap"] = {"error": {"create_status": code, "detail": created}}

    out["summary"] = {
        "nmap_pass": sum(1 for n in out["nmap"] if n.get("pass")),
        "nmap_total": len(out["nmap"]),
        "zap_pass": bool(out["zap"] and out["zap"].get("pass")),
        "passed": all(n.get("pass") for n in out["nmap"])
        and bool(out["zap"] and out["zap"].get("pass")),
    }
    save_result("e2_discovery_accuracy.json", out)
    print("E2:", out["summary"], out["port_metrics"])
    return 0 if out["summary"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
