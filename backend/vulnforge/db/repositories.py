from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pymongo.asynchronous.database import AsyncDatabase

AuditDoc = dict[str, object]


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
