from __future__ import annotations

from typing import Any

import pytest
from fastapi.routing import APIRoute
from httpx import AsyncClient

CSRF = {"Origin": "http://127.0.0.1:13000", "X-Requested-With": "vulnforge"}

_TARGET_PAYLOAD = {
    "name": "x",
    "kind": "ip",
    "value": "172.28.0.10",
    "attestation": {"confirmed": True, "basis": "owned", "authorised_by": "t", "note": ""},
}
_VALIDATE = {"kind": "ip", "value": "172.28.0.10"}
_SCAN = {"target_id": "tgt_missing", "profile": "quick"}

# (method, template, concrete, query, body, expected by role with CSRF: none/viewer/tester/admin)
ROUTES: list[tuple[str, str, str, dict[str, Any] | None, dict[str, Any] | None, dict[str, int]]] = [
    (
        "GET",
        "/api/v1/health",
        "/api/v1/health",
        None,
        None,
        {"none": 200, "viewer": 200, "tester": 200, "admin": 200},
    ),
    (
        "POST",
        "/api/v1/auth/login",
        "/api/v1/auth/login",
        None,
        {"username": "admin", "password": "WrongPass12345!"},
        {"none": 401, "viewer": 401, "tester": 401, "admin": 401},
    ),
    (
        "POST",
        "/api/v1/auth/logout",
        "/api/v1/auth/logout",
        None,
        None,
        {"none": 200, "viewer": 200, "tester": 200, "admin": 200},
    ),
    (
        "GET",
        "/api/v1/auth/me",
        "/api/v1/auth/me",
        None,
        None,
        {"none": 401, "viewer": 200, "tester": 200, "admin": 200},
    ),
    (
        "GET",
        "/api/v1/system/status",
        "/api/v1/system/status",
        None,
        None,
        {"none": 401, "viewer": 403, "tester": 403, "admin": 200},
    ),
    (
        "GET",
        "/api/v1/targets",
        "/api/v1/targets",
        None,
        None,
        {"none": 401, "viewer": 200, "tester": 200, "admin": 200},
    ),
    (
        "POST",
        "/api/v1/targets",
        "/api/v1/targets",
        None,
        _TARGET_PAYLOAD,
        {"none": 401, "viewer": 403, "tester": 403, "admin": 200},
    ),
    (
        "POST",
        "/api/v1/targets/validate",
        "/api/v1/targets/validate",
        None,
        _VALIDATE,
        {"none": 401, "viewer": 403, "tester": 200, "admin": 200},
    ),
    (
        "PATCH",
        "/api/v1/targets/{target_id}",
        "/api/v1/targets/tgt_missing",
        None,
        {"tags": ["lab"]},
        {"none": 401, "viewer": 403, "tester": 403, "admin": 404},
    ),
    (
        "GET",
        "/api/v1/scans",
        "/api/v1/scans",
        None,
        None,
        {"none": 401, "viewer": 200, "tester": 200, "admin": 200},
    ),
    (
        "POST",
        "/api/v1/scans",
        "/api/v1/scans",
        None,
        _SCAN,
        {"none": 401, "viewer": 403, "tester": 404, "admin": 404},
    ),
    (
        "GET",
        "/api/v1/scans/{scan_id}",
        "/api/v1/scans/missing",
        None,
        None,
        {"none": 401, "viewer": 404, "tester": 404, "admin": 404},
    ),
    (
        "POST",
        "/api/v1/scans/{scan_id}/cancel",
        "/api/v1/scans/missing/cancel",
        None,
        None,
        {"none": 401, "viewer": 403, "tester": 404, "admin": 404},
    ),
    (
        "POST",
        "/api/v1/scans/{scan_id}/retest",
        "/api/v1/scans/missing/retest",
        None,
        {},
        {"none": 401, "viewer": 403, "tester": 404, "admin": 404},
    ),
    (
        "GET",
        "/api/v1/scans/{scan_id}/results",
        "/api/v1/scans/missing/results",
        None,
        None,
        {"none": 401, "viewer": 404, "tester": 404, "admin": 404},
    ),
    (
        "GET",
        "/api/v1/scans/{scan_id}/compare",
        "/api/v1/scans/missing/compare",
        {"baseline": "b"},
        None,
        {"none": 401, "viewer": 404, "tester": 404, "admin": 404},
    ),
    (
        "GET",
        "/api/v1/scans/{a}/compare/{b}",
        "/api/v1/scans/a/compare/b",
        None,
        None,
        {"none": 401, "viewer": 404, "tester": 404, "admin": 404},
    ),
    (
        "GET",
        "/api/v1/findings",
        "/api/v1/findings",
        None,
        None,
        {"none": 401, "viewer": 200, "tester": 200, "admin": 200},
    ),
    (
        "GET",
        "/api/v1/findings/by-scan/{scan_id}",
        "/api/v1/findings/by-scan/missing",
        None,
        None,
        {"none": 401, "viewer": 200, "tester": 200, "admin": 200},
    ),
    (
        "GET",
        "/api/v1/findings/{finding_id}",
        "/api/v1/findings/missing",
        None,
        None,
        {"none": 401, "viewer": 404, "tester": 404, "admin": 404},
    ),
    (
        "PATCH",
        "/api/v1/findings/{finding_id}",
        "/api/v1/findings/missing",
        None,
        {"state": "validated", "note": "confirmed"},
        {"none": 401, "viewer": 403, "tester": 404, "admin": 404},
    ),
    (
        "GET",
        "/api/v1/reports/scan/{scan_id}",
        "/api/v1/reports/scan/missing",
        None,
        None,
        {"none": 401, "viewer": 404, "tester": 404, "admin": 404},
    ),
    (
        "GET",
        "/api/v1/stats/overview",
        "/api/v1/stats/overview",
        None,
        None,
        {"none": 401, "viewer": 200, "tester": 200, "admin": 200},
    ),
    (
        "GET",
        "/api/v1/eval/runs",
        "/api/v1/eval/runs",
        None,
        None,
        {"none": 401, "viewer": 200, "tester": 200, "admin": 200},
    ),
    (
        "GET",
        "/api/v1/eval/runs/{run_id}",
        "/api/v1/eval/runs/missing",
        None,
        None,
        {"none": 401, "viewer": 404, "tester": 404, "admin": 404},
    ),
]

_MATRIX_CASES = [
    (method, template, concrete, query, body, role, expected[role])
    for (method, template, concrete, query, body, expected) in ROUTES
    for role in ("none", "viewer", "tester", "admin")
]


def _has_require_roles(dependant: Any) -> bool:
    for sub in getattr(dependant, "dependencies", []) or []:
        call = getattr(sub, "call", None)
        qual = getattr(call, "__qualname__", "") if call is not None else ""
        if qual.startswith("require_roles."):
            return True
        if _has_require_roles(sub):
            return True
    return False


def _iter_api_routes(router: Any, prefix: str = "") -> Any:
    for route in getattr(router, "routes", []):
        if isinstance(route, APIRoute):
            yield prefix + route.path, route
        elif hasattr(route, "original_router"):
            ctx = getattr(route, "include_context", None)
            yield from _iter_api_routes(
                route.original_router, prefix + str(getattr(ctx, "prefix", "") or "")
            )


def test_every_api_route_covered_and_rbac_guarded(app: Any) -> None:
    covered: set[tuple[str, str]] = {(m, t) for (m, t, *_rest) in ROUTES}
    public = {
        ("GET", "/api/v1/health"),
        ("POST", "/api/v1/auth/login"),
        ("POST", "/api/v1/auth/logout"),
    }
    seen: set[tuple[str, str]] = set()
    for path, route in _iter_api_routes(app):
        if not path.startswith("/api/v1"):
            continue
        for method in route.methods or []:
            if method in {"HEAD", "OPTIONS"}:
                continue
            key = (method, path)
            seen.add(key)
            assert key in covered, f"Route {key} missing from RBAC matrix"
            if key not in public:
                assert _has_require_roles(route.dependant), f"Route {key} lacks require_roles"
    assert covered == seen


@pytest.mark.asyncio
@pytest.mark.parametrize("method,template,concrete,query,body,role,expected", _MATRIX_CASES)
async def test_route_role_matrix_with_csrf(
    client: AsyncClient,
    fake_db: Any,
    method: str,
    template: str,
    concrete: str,
    query: dict[str, Any] | None,
    body: dict[str, Any] | None,
    role: str,
    expected: int,
) -> None:
    if role != "none":
        fake_db.users.docs["admin"]["role"] = role
        login = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": "ChangeMeNow123!"},
            headers=CSRF,
        )
        assert login.status_code == 200
    r = await client.request(method, concrete, params=query, headers=CSRF, json=body)
    assert r.status_code == expected, (method, template, role, r.status_code, r.text)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method,template,concrete,query,body,expected",
    [(m, t, c, q, b, exp) for (m, t, c, q, b, e) in ROUTES for exp in [e["none"]] if m != "GET"],
)
async def test_unauthenticated_mutating_without_csrf_is_403(
    client: AsyncClient,
    method: str,
    template: str,
    concrete: str,
    query: dict[str, Any] | None,
    body: dict[str, Any] | None,
    expected: int,
) -> None:
    r = await client.request(method, concrete, params=query, json=body)
    assert r.status_code == 403, (method, template, r.status_code, r.text)
