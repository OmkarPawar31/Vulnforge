from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import httpx
import yaml

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:18000/api/v1"
ORIGIN = "http://127.0.0.1:13000"
CSRF_HEADERS = {"X-Requested-With": "vulnforge", "Origin": ORIGIN}
_DEMO_LOGIN = ("admin", "ChangeMeNow123!")


def api_client() -> httpx.Client:
    login = httpx.Client(base_url=BASE, headers=CSRF_HEADERS, timeout=30)
    resp = login.post(
        "/auth/login", json={"username": _DEMO_LOGIN[0], "password": _DEMO_LOGIN[1]}
    )
    resp.raise_for_status()
    cookies = dict(login.cookies)
    login.close()
    return httpx.Client(base_url=BASE, headers=CSRF_HEADERS, cookies=cookies, timeout=30)


def request(
    client: httpx.Client, method: str, path: str, payload: dict[str, Any] | None = None
) -> tuple[int, Any]:
    resp = client.request(method, path, json=payload)
    try:
        body = resp.json()
    except ValueError:
        body = resp.text
    return resp.status_code, body


def wait_scan(client: httpx.Client, scan_id: str, timeout: int = 240) -> dict[str, Any] | None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        code, body = request(client, "GET", f"/scans/{scan_id}")
        if code != 200:
            return {"error": body}
        scan = body.get("scan") or {}
        if scan.get("status") in {"completed", "failed", "cancelled"}:
            return scan
        time.sleep(2)
    return {"error": "timeout"}


def ground_truth() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "lab" / "ground_truth.yaml").read_text(encoding="utf-8"))


def save_result(name: str, data: dict[str, Any]) -> None:
    out = ROOT / "eval" / "results"
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(
        json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8"
    )
