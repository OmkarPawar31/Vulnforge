from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import httpx
import yaml

ROOT = Path(__file__).resolve().parents[1]
_DOTENV: dict[str, str] = {}
for _line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
    if _line.strip() and not _line.lstrip().startswith("#") and "=" in _line:
        _key, _value = _line.split("=", 1)
        _DOTENV[_key.strip()] = _value.strip()
_API_PORT = _DOTENV.get("VULNFORGE_API_PORT", "18000")
_WEB_PORT = _DOTENV.get("VULNFORGE_FRONTEND_PORT", "13000")
BASE = os.environ.get("VULNFORGE_API_URL", f"http://127.0.0.1:{_API_PORT}/api/v1")
ORIGIN = os.environ.get("VULNFORGE_ORIGIN", _DOTENV.get("CORS_ORIGIN", f"http://127.0.0.1:{_WEB_PORT}"))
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
