from __future__ import annotations

import os
import sys
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("MONGO_URI", "mongodb://localhost:27017/vulnforge_test")
os.environ.setdefault("MONGO_DB", "vulnforge_test")
os.environ.setdefault("JWT_SECRET", "test-secret-0123456789abcdef0123456789abcdef")
os.environ.setdefault("CORS_ORIGIN", "http://127.0.0.1:3000")
os.environ.setdefault("COOKIE_SECURE", "false")

_REPO_ROOT = Path(__file__).resolve().parents[1]
for _candidate in (_REPO_ROOT, _REPO_ROOT / "backend"):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from vulnforge.api.main import create_app  # noqa: E402
from vulnforge.security.passwords import hash_password  # noqa: E402


class FakeUsers:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    async def find_one(self, filt: dict[str, Any]) -> dict[str, Any] | None:
        username = filt.get("username")
        doc = self.docs.get(str(username)) if username is not None else None
        return dict(doc) if doc else None

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any]) -> None:
        target = None
        if "_id" in filt:
            for doc in self.docs.values():
                if doc.get("_id") == filt["_id"]:
                    target = doc
                    break
        elif "username" in filt:
            target = self.docs.get(str(filt["username"]))
        if target is None:
            return
        for k, v in update.get("$set", {}).items():
            target[k] = v

    async def insert_one(self, doc: dict[str, Any]) -> None:
        d = dict(doc)
        d.setdefault("_id", f"id-{d['username']}")
        self.docs[str(d["username"])] = d


class FakeAuditLog:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    async def insert_one(self, doc: dict[str, Any]) -> None:
        self.events.append(dict(doc))


class FakeTargets:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    async def find_one(
        self, filt: dict[str, Any], projection: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        for doc in self.docs:
            if all(doc.get(k) == v for k, v in filt.items()):
                d = dict(doc)
                if projection and projection.get("_id") == 0:
                    d.pop("_id", None)
                return d
        return None

    async def insert_one(self, doc: dict[str, Any]) -> None:
        d = dict(doc)
        d.setdefault("_id", f"t-{len(self.docs) + 1}")
        self.docs.append(d)

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any]) -> None:
        for doc in self.docs:
            if all(doc.get(k) == v for k, v in filt.items()):
                for k, v in update.get("$set", {}).items():
                    doc[k] = v
                return

    def find(self, filt: dict[str, Any], projection: dict[str, Any] | None = None):  # noqa: ANN201
        parent = self

        class _Cursor:
            def __init__(self) -> None:
                self._items = [
                    dict(d) for d in parent.docs if all(d.get(k) == v for k, v in filt.items())
                ]
                for d in self._items:
                    if projection and projection.get("_id") == 0:
                        d.pop("_id", None)

            def sort(self, key: str, direction: int):
                self._items.sort(key=lambda d: d.get(key), reverse=direction == -1)
                return self

            def limit(self, n: int):
                self._items = self._items[:n]
                return self

            def __aiter__(self):
                async def gen():
                    for item in self._items:
                        yield item

                return gen()

        return _Cursor()


class FakeScanJobs:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def _match(self, doc: dict[str, Any], filt: dict[str, Any]) -> bool:
        for k, v in filt.items():
            if k == "status" and isinstance(v, dict) and "$in" in v:
                if doc.get("status") not in v["$in"]:
                    return False
                continue
            if isinstance(v, dict) and "$ne" in v:
                if doc.get(k) == v["$ne"]:
                    return False
                continue
            if k == "lease.until" and isinstance(v, dict) and "$lt" in v:
                lu = (doc.get("lease") or {}).get("until")
                if not (lu and lu < v["$lt"]):
                    return False
                continue
            if "." in k:
                a, b = k.split(".", 1)
                cur = doc.get(a)
                if not isinstance(cur, dict) or cur.get(b) != v:
                    return False
                continue
            if isinstance(v, dict):
                return False
            if doc.get(k) != v:
                return False
        return True

    async def find_one(
        self,
        filt: dict[str, Any],
        projection: dict[str, Any] | None = None,
        sort: Any = None,
    ) -> dict[str, Any] | None:
        items = [dict(d) for d in self.docs if self._match(d, filt)]
        if sort:
            for key, direction in reversed(sort):
                items.sort(key=lambda d: d.get(key), reverse=direction == -1)
        if not items:
            return None
        d = items[0]
        if projection and projection.get("_id") == 0:
            d.pop("_id", None)
        return d

    async def insert_one(self, doc: dict[str, Any]) -> None:
        d = dict(doc)
        d.setdefault("_id", f"s-{len(self.docs) + 1}")
        self.docs.append(d)

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any]) -> None:
        for doc in self.docs:
            if not self._match(doc, filt):
                continue
            for k, v in update.get("$set", {}).items():
                if "." in k:
                    a, b = k.split(".", 1)
                    doc.setdefault(a, {})
                    if isinstance(doc[a], dict):
                        doc[a][b] = v
                    else:
                        doc[k] = v
                else:
                    doc[k] = v
            for k, v in update.get("$push", {}).items():
                doc.setdefault(k, []).append(v)
            return

    async def update_many(self, filt: dict[str, Any], update: dict[str, Any]) -> Any:
        n = 0
        for doc in self.docs:
            if not self._match(doc, filt):
                continue
            for k, v in update.get("$set", {}).items():
                if "." in k:
                    a, b = k.split(".", 1)
                    doc.setdefault(a, {})
                    if isinstance(doc[a], dict):
                        doc[a][b] = v
                    else:
                        doc[k] = v
                else:
                    doc[k] = v
            n += 1

        class _R:
            modified_count = n

        return _R()

    async def find_one_and_update(
        self,
        filt: dict[str, Any],
        update: dict[str, Any],
        sort: Any = None,
        return_document: Any = None,
    ):
        items = [(idx, d) for idx, d in enumerate(self.docs) if self._match(d, filt)]
        if sort:
            for key, direction in reversed(sort):
                items.sort(key=lambda x: x[1].get(key), reverse=direction == -1)
        if not items:
            return None
        _, doc = items[0]
        for k, v in update.get("$set", {}).items():
            if "." in k:
                a, b = k.split(".", 1)
                doc.setdefault(a, {})
                if isinstance(doc[a], dict):
                    doc[a][b] = v
                else:
                    doc[k] = v
            else:
                doc[k] = v
        return dict(doc)

    def find(self, filt: dict[str, Any], projection: dict[str, Any] | None = None):  # noqa: ANN201
        parent = self

        class _Cursor:
            def __init__(self) -> None:
                self._items = [dict(d) for d in parent.docs if parent._match(d, filt)]
                for d in self._items:
                    if projection and projection.get("_id") == 0:
                        d.pop("_id", None)

            def sort(self, key: str, direction: int):
                self._items.sort(key=lambda d: d.get(key), reverse=direction == -1)
                return self

            def limit(self, n: int):
                self._items = self._items[:n]
                return self

            def __aiter__(self):
                async def gen():
                    for item in self._items:
                        yield item

                return gen()

        return _Cursor()


class FakeScanResults:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    async def insert_one(self, doc: dict[str, Any]) -> None:
        d = dict(doc)
        d.setdefault("_id", f"r-{len(self.docs) + 1}")
        self.docs.append(d)

    def find(self, filt: dict[str, Any], projection: dict[str, Any] | None = None):  # noqa: ANN201
        parent = self

        class _Cursor:
            def __init__(self) -> None:
                self._items = [
                    dict(d) for d in parent.docs if all(d.get(k) == v for k, v in filt.items())
                ]
                for d in self._items:
                    if projection and projection.get("_id") == 0:
                        d.pop("_id", None)

            def sort(self, *args: Any, **kwargs: Any):
                return self

            def limit(self, n: int):
                self._items = self._items[:n]
                return self

            def __aiter__(self):
                async def gen():
                    for item in self._items:
                        yield item

                return gen()

        return _Cursor()


class FakeUpsertCollection:
    def __init__(self) -> None:
        self.docs: list[dict[str, Any]] = []

    def _match(self, doc: dict[str, Any], filt: dict[str, Any]) -> bool:
        return all(doc.get(k) == v for k, v in filt.items())

    async def find_one(
        self, filt: dict[str, Any], projection: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        for doc in self.docs:
            if self._match(doc, filt):
                d = dict(doc)
                if projection and projection.get("_id") == 0:
                    d.pop("_id", None)
                return d
        return None

    async def insert_one(self, doc: dict[str, Any]) -> None:
        d = dict(doc)
        d.setdefault("_id", f"u-{len(self.docs) + 1}")
        self.docs.append(d)

    async def update_one(
        self, filt: dict[str, Any], update: dict[str, Any], upsert: bool = False
    ) -> None:
        for doc in self.docs:
            if self._match(doc, filt):
                for k, v in update.get("$set", {}).items():
                    doc[k] = v
                return
        if upsert:
            doc = dict(filt)
            for k, v in update.get("$set", {}).items():
                doc[k] = v
            for k, v in update.get("$setOnInsert", {}).items():
                doc[k] = v
            self.docs.append(doc)

    def find(self, filt: dict[str, Any], projection: dict[str, Any] | None = None):  # noqa: ANN201
        parent = self

        class _Cursor:
            def __init__(self) -> None:
                self._items = [dict(d) for d in parent.docs if parent._match(d, filt)]
                for d in self._items:
                    if projection and projection.get("_id") == 0:
                        d.pop("_id", None)

            def sort(self, key: str, direction: int):
                def _val(d: dict[str, Any]) -> Any:
                    if "." in key:
                        a, b = key.split(".", 1)
                        cur = d.get(a)
                        return cur.get(b) if isinstance(cur, dict) else None
                    return d.get(key)

                self._items.sort(key=_val, reverse=direction == -1)
                return self

            def limit(self, n: int):
                self._items = self._items[:n]
                return self

            def __aiter__(self):
                async def gen():
                    for item in self._items:
                        yield item

                return gen()

        return _Cursor()


class FakeDB:
    def __init__(self) -> None:
        self.users = FakeUsers()
        self.audit_log = FakeAuditLog()
        self.targets = FakeTargets()
        self.scan_jobs = FakeScanJobs()
        self.scan_results = FakeScanResults()
        self.findings = FakeUpsertCollection()
        self.scan_findings = FakeUpsertCollection()
        self.nvd_cache = FakeUpsertCollection()
        self.kev = FakeUpsertCollection()


@pytest.fixture
def fake_db() -> FakeDB:
    db = FakeDB()
    db.users.docs["admin"] = {
        "_id": "u1",
        "username": "admin",
        "password_hash": hash_password("ChangeMeNow123!"),
        "role": "admin",
        "active": True,
        "failed_logins": 0,
        "locked_until": None,
        "created_at": datetime.now(UTC),
    }
    return db


@pytest_asyncio.fixture
async def app(monkeypatch: pytest.MonkeyPatch, fake_db: FakeDB) -> AsyncGenerator[Any, None]:
    from vulnforge.api.routes import auth as auth_routes
    from vulnforge.api.routes import findings as findings_routes
    from vulnforge.api.routes import scans as scans_routes
    from vulnforge.api.routes import targets as targets_routes
    from vulnforge.db import client as db_client

    from vulnforge.api.routes import reports as reports_routes

    monkeypatch.setattr(db_client, "get_db", lambda settings=None: fake_db)
    monkeypatch.setattr(auth_routes, "get_db", lambda settings=None: fake_db)
    monkeypatch.setattr(targets_routes, "get_db", lambda settings=None: fake_db)
    monkeypatch.setattr(scans_routes, "get_db", lambda settings=None: fake_db)
    monkeypatch.setattr(findings_routes, "get_db", lambda settings=None: fake_db)
    monkeypatch.setattr(reports_routes, "get_db", lambda settings=None: fake_db)

    async def _noop_close() -> None:
        return None

    monkeypatch.setattr(db_client, "close_client", _noop_close)
    auth_routes.reset_login_limiter()
    application = create_app()
    yield application


@pytest_asyncio.fixture
async def client(app: Any) -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
