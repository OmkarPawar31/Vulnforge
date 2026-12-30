from __future__ import annotations

import asyncio
from typing import cast

from pydantic import BaseModel
from pymongo import ASCENDING, IndexModel

from vulnforge.config import get_settings
from vulnforge.db.client import close_client, get_db
from vulnforge.db.models import MODEL_BY_COLLECTION, validator_doc_for


async def ensure_indexes() -> None:
    settings = get_settings()
    db = get_db(settings)
    existing = await db.list_collection_names()
    for name in [
        "users",
        "targets",
        "scan_jobs",
        "scan_results",
        "findings",
        "scan_findings",
        "nvd_cache",
        "kev",
        "audit_log",
        "eval_runs",
        "worker_status",
    ]:
        if name not in existing:
            await db.create_collection(name)
    for coll_name, model in MODEL_BY_COLLECTION.items():
        validator = validator_doc_for(cast(type[BaseModel], model))
        await db.command(
            "collMod",
            coll_name,
            validator={"$jsonSchema": validator["$jsonSchema"]},
            validationLevel=validator["validationLevel"],
            validationAction=validator["validationAction"],
        )

    await db.users.create_indexes(
        [IndexModel([("username", ASCENDING)], unique=True, name="uniq_username")]
    )
    await db.targets.create_indexes(
        [
            IndexModel([("value", ASCENDING)], unique=True, name="uniq_target_value"),
            IndexModel([("active", ASCENDING)], name="active"),
        ]
    )
    await db.scan_jobs.create_indexes(
        [
            IndexModel([("status", ASCENDING), ("created_at", ASCENDING)], name="status_created"),
            IndexModel([("target_id", ASCENDING)], name="target"),
            IndexModel([("lease.until", ASCENDING)], name="lease_until"),
        ]
    )
    await db.scan_results.create_indexes(
        [IndexModel([("scan_id", ASCENDING), ("kind", ASCENDING)], name="scan_kind")]
    )
    await db.worker_status.create_indexes(
        [IndexModel([("last_seen", ASCENDING)], name="last_seen")]
    )
    await db.findings.create_indexes(
        [
            IndexModel(
                [("target_id", ASCENDING), ("fingerprint", ASCENDING)],
                unique=True,
                name="uniq_fingerprint",
            ),
            IndexModel([("state", ASCENDING), ("risk.score", ASCENDING)], name="state_risk"),
            IndexModel([("target_id", ASCENDING)], name="target"),
        ]
    )
    await db.scan_findings.create_indexes(
        [
            IndexModel(
                [("scan_id", ASCENDING), ("fingerprint", ASCENDING)],
                unique=True,
                name="uniq_scan_fingerprint",
            ),
            IndexModel([("target_id", ASCENDING)], name="target"),
        ]
    )
    await db.nvd_cache.create_indexes(
        [
            IndexModel([("cpe", ASCENDING)], unique=True, name="uniq_cpe"),
            IndexModel([("expires_at", ASCENDING)], expireAfterSeconds=0, name="ttl_expires"),
        ]
    )
    await db.kev.create_indexes([IndexModel([("cve_id", ASCENDING)], unique=True, name="uniq_cve")])
    await db.audit_log.create_indexes(
        [
            IndexModel([("actor", ASCENDING), ("ts", ASCENDING)], name="actor_ts"),
            IndexModel([("action", ASCENDING), ("ts", ASCENDING)], name="action_ts"),
        ]
    )
    eval_indexes = await db.eval_runs.index_information()
    if "uniq_run" in eval_indexes and not eval_indexes["uniq_run"].get("sparse"):
        await db.eval_runs.drop_index("uniq_run")
    await db.eval_runs.create_indexes(
        [IndexModel([("run_id", ASCENDING)], unique=True, sparse=True, name="uniq_run")]
    )


async def _amain() -> None:
    try:
        await ensure_indexes()
    finally:
        await close_client()


def main() -> None:
    asyncio.run(_amain())


if __name__ == "__main__":
    main()
