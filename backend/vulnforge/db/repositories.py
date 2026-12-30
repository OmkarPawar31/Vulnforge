from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from typing import Any

from pymongo.asynchronous.database import AsyncDatabase

AuditDoc = dict[str, object]
MAX_PAGE_SIZE = 200


def assert_safe_filter(filt: dict[str, Any]) -> None:
    for key, value in filt.items():
        if key.startswith("$") or key.startswith("."):
            raise ValueError("operator or dotted key not allowed in user filter")
        if isinstance(value, dict):
            for sub in value:
                if str(sub).startswith("$"):
                    raise ValueError("operator keys must come from server allowlist")


def encode_cursor(values: list[Any]) -> str:
    raw = json.dumps(values, default=str).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def decode_cursor(token: str | None) -> list[Any] | None:
    if not token:
        return None
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, list):
            raise ValueError("bad cursor")
        return data
    except Exception as exc:
        raise ValueError("invalid cursor") from exc


async def write_audit_log(
    db: AsyncDatabase[AuditDoc],
    *,
    actor: str | None,
    action: str,
    target: str,
    result: str,
    ip: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    doc: AuditDoc = {
        "ts": datetime.now(UTC),
        "actor": actor,
        "action": action,
        "target": target,
        "result": result,
        "details": details or {},
        "ip": ip,
    }
    await db.audit_log.insert_one(doc)
