from __future__ import annotations

import argparse
import asyncio
import sys
from datetime import UTC, datetime
from pathlib import Path

repo_root = Path(__file__).resolve().parents[1]
backend_dir = repo_root / "backend"
sys.path.insert(0, str(backend_dir if backend_dir.is_dir() else repo_root))

from vulnforge.config import get_settings  # noqa: E402
from vulnforge.db.client import close_client, get_db  # noqa: E402
from vulnforge.security.passwords import hash_password  # noqa: E402


async def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--username", required=True)
    parser.add_argument("--password", required=True)
    parser.add_argument("--role", default="admin", choices=["admin", "tester", "viewer"])
    args = parser.parse_args()
    if len(args.password) < 12:
        raise SystemExit("password must be at least 12 characters")
    settings = get_settings()
    db = get_db(settings)
    doc = {
        "username": args.username,
        "password_hash": hash_password(args.password),
        "role": args.role,
        "active": True,
        "failed_logins": 0,
        "locked_until": None,
        "created_at": datetime.now(UTC),
    }
    existing = await db.users.find_one({"username": args.username})
    if existing:
        await db.users.update_one({"_id": existing["_id"]}, {"$set": doc})
        print(f"updated user: {args.username}")
    else:
        await db.users.insert_one(doc)
        print(f"created user: {args.username}")
    await close_client()


if __name__ == "__main__":
    asyncio.run(main())
