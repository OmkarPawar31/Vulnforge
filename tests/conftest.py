from __future__ import annotations

import copy
import os
import re
import sys
from collections.abc import AsyncGenerator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

os.environ["APP_ENV"] = "test"
os.environ["MONGO_URI"] = "mongodb://localhost:27017/vulnforge_test"
os.environ["MONGO_DB"] = "vulnforge_test"
os.environ["JWT_SECRET"] = "test-" + "secret-0123456789abcdef0123456789abcdef"
os.environ.setdefault("CORS_ORIGIN", "http://127.0.0.1:13000")
os.environ["COOKIE_SECURE"] = "false"
os.environ["SCOPE_ALLOWED_CIDRS"] = "172.28.0.0/24"
os.environ["SCOPE_DENY_CIDRS"] = "172.28.0.2/32,172.28.0.3/32"
os.environ["NVD_API_KEY"] = ""

_REPO_ROOT = Path(__file__).resolve().parents[1]
for _candidate in (_REPO_ROOT, _REPO_ROOT / "backend"):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

from vulnforge.api.main import create_app  # noqa: E402
from vulnforge.security.passwords import hash_password  # noqa: E402


def _norm_dt(v: Any) -> Any:
    if isinstance(v, datetime):
        if v.tzinfo is None:
            return v.replace(tzinfo=UTC)
        return v.astimezone(UTC)
    return v


def _cmp_eq(a: Any, b: Any) -> bool:
    a = _norm_dt(a)
    b = _norm_dt(b)
    try:
        return bool(a == b)
    except Exception:  # noqa: BLE001
        return False


def _dig(doc: Any, parts: list[str]) -> list[Any]:
    if not parts:
        return [doc]
    head, rest = parts[0], parts[1:]
    out: list[Any] = []
    if isinstance(doc, dict):
        if head in doc:
            out.extend(_dig(doc[head], rest))
    elif isinstance(doc, list):
        if head.isdigit():
            idx = int(head)
            if 0 <= idx < len(doc):
                out.extend(_dig(doc[idx], rest))
        for item in doc:
            if isinstance(item, dict) and head in item:
                out.extend(_dig(item[head], rest))
    return out


def _values(doc: dict[str, Any], key: str) -> list[Any]:
    vals = _dig(doc, key.split("."))
    expanded: list[Any] = list(vals)
    for v in vals:
        if isinstance(v, list):
            expanded.extend(v)
    return expanded


def _cmp_op(val: Any, op_val: Any, op: str) -> bool:
    val = _norm_dt(val)
    op_val = _norm_dt(op_val)
    try:
        if op == "$lt":
            return val is not None and val < op_val
        if op == "$lte":
            return val is not None and val <= op_val
        if op == "$gt":
            return val is not None and val > op_val
        if op == "$gte":
            return val is not None and val >= op_val
    except TypeError:
        return False
    return False


def _match_ops(vals: list[Any], cond: dict[str, Any], doc: dict[str, Any], key: str) -> bool:
    for op, arg in cond.items():
        if op == "$eq":
            if not any(_cmp_eq(v, arg) for v in vals):
                return False
        elif op == "$ne":
            if any(_cmp_eq(v, arg) for v in vals):
                return False
        elif op == "$in":
            candidates = [arg] if not isinstance(arg, (list, tuple, set)) else list(arg)
            if not any(_cmp_eq(v, c) for v in vals for c in candidates):
                return False
        elif op == "$nin":
            candidates = list(arg) if isinstance(arg, (list, tuple, set)) else [arg]
            if any(_cmp_eq(v, c) for v in vals for c in candidates):
                return False
        elif op in {"$lt", "$lte", "$gt", "$gte"}:
            if not any(_cmp_op(v, arg, op) for v in vals):
                return False
        elif op == "$exists":
            exists = bool(_dig(doc, key.split(".")))
            if bool(arg) != exists:
                return False
        elif op == "$regex":
            if not any(isinstance(v, str) and re.search(str(arg), v) for v in vals):
                return False
        elif op == "$size":
            raw = _dig(doc, key.split("."))
            if not any(isinstance(v, list) and len(v) == int(arg) for v in raw):
                return False
        elif op == "$not":
            if isinstance(arg, dict) and _match_ops(vals, arg, doc, key):
                return False
        elif op == "$elemMatch":
            if not any(isinstance(v, dict) and _match(v, arg) for v in vals):
                return False
        else:
            raise AssertionError(f"Unsupported fake Mongo operator: {op}")
    return True


def _match(doc: dict[str, Any], filt: dict[str, Any] | None) -> bool:
    if not filt:
        return True
    for k, v in filt.items():
        if k == "$or":
            if not any(_match(doc, sub) for sub in v):
                return False
            continue
        if k == "$and":
            if not all(_match(doc, sub) for sub in v):
                return False
            continue
        if k == "$nor":
            if any(_match(doc, sub) for sub in v):
                return False
            continue
        if k.startswith("$"):
            raise AssertionError(f"Unsupported fake top-level operator: {k}")
        vals = _values(doc, k)
        if isinstance(v, dict):
            if not _match_ops(vals, v, doc, k):
                return False
        else:
            raw = _dig(doc, k.split("."))
            if not (any(_cmp_eq(x, v) for x in vals) or any(x == v for x in raw)):
                return False
    return True


def _set_path(doc: dict[str, Any], key: str, value: Any) -> None:
    parts = key.split(".")
    cur: dict[str, Any] = doc
    for p in parts[:-1]:
        nxt = cur.get(p)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[p] = nxt
        cur = nxt
    cur[parts[-1]] = copy.deepcopy(value)


def _unset_path(doc: dict[str, Any], key: str) -> None:
    parts = key.split(".")
    cur: Any = doc
    for p in parts[:-1]:
        if not isinstance(cur, dict) or p not in cur:
            return
        cur = cur[p]
    if isinstance(cur, dict):
        cur.pop(parts[-1], None)


def _apply_update(doc: dict[str, Any], update: dict[str, Any], is_insert: bool) -> None:
    for k, v in update.get("$set", {}).items():
        _set_path(doc, k, v)
    if is_insert:
        for k, v in update.get("$setOnInsert", {}).items():
            _set_path(doc, k, v)
    for k, v in update.get("$inc", {}).items():
        cur = _dig(doc, k.split("."))
        base = cur[0] if cur and isinstance(cur[0], (int, float)) else 0
        _set_path(doc, k, base + v)
    for k, v in update.get("$push", {}).items():
        cur = _dig(doc, k.split("."))
        lst = list(cur[0]) if cur and isinstance(cur[0], list) else []
        if isinstance(v, dict) and "$each" in v:
            lst.extend(copy.deepcopy(v["$each"]))
        else:
            lst.append(copy.deepcopy(v))
        _set_path(doc, k, lst)
    for k, v in update.get("$pull", {}).items():
        cur = _dig(doc, k.split("."))
        lst = list(cur[0]) if cur and isinstance(cur[0], list) else []
        if isinstance(v, dict):
            lst = [item for item in lst if not (isinstance(item, dict) and _match(item, v))]
        else:
            lst = [item for item in lst if not _cmp_eq(item, v)]
        _set_path(doc, k, lst)
    for k in update.get("$unset", {}):
        _unset_path(doc, k)


def _sort_key(key: str):
    def _inner(d: dict[str, Any]) -> tuple[int, Any]:
        vals = _values(d, key)
        v = vals[0] if vals else None
        v = _norm_dt(v)
        if v is None:
            return (1, 0)
        if isinstance(v, bool):
            return (0, int(v))
        if isinstance(v, (int, float)):
            return (0, v)
        if isinstance(v, datetime):
            return (0, v.timestamp())
        return (2, str(v))

    return _inner


def _apply_projection(doc: dict[str, Any], projection: dict[str, Any] | None) -> dict[str, Any]:
    d = copy.deepcopy(doc)
    if not projection:
        return d
    include_keys = [k for k, flag in projection.items() if flag and k != "_id"]
    if include_keys:
        out: dict[str, Any] = {}
        if projection.get("_id", 1):
            if "_id" in d:
                out["_id"] = d["_id"]
        for k in include_keys:
            for v in _dig(d, k.split("."))[:1]:
                _set_path(out, k, v)
        return out
    for k, flag in projection.items():
        if not flag:
            _unset_path(d, k)
    return d


class FakeResult:
    def __init__(
        self,
        *,
        matched_count: int = 0,
        modified_count: int = 0,
        deleted_count: int = 0,
        upserted_id: Any = None,
    ) -> None:
        self.matched_count = matched_count
        self.modified_count = modified_count
        self.deleted_count = deleted_count
        self.upserted_id = upserted_id


class FakeCursor:
    def __init__(self, items: list[dict[str, Any]]) -> None:
        self._items = items

    def sort(self, key: Any, direction: int | None = None) -> FakeCursor:
        if isinstance(key, str):
            pairs = [(key, direction if direction is not None else 1)]
        else:
            pairs = list(key)
        for k, d in reversed(pairs):
            self._items.sort(key=_sort_key(str(k)), reverse=int(d) == -1)
        return self

    def limit(self, n: int) -> FakeCursor:
        if n and n > 0:
            self._items = self._items[:n]
        return self

    def skip(self, n: int) -> FakeCursor:
        if n and n > 0:
            self._items = self._items[n:]
        return self

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        if length is None:
            return list(self._items)
        return self._items[:length]

    def __aiter__(self):
        async def gen():
            for item in self._items:
                yield copy.deepcopy(item)

        return gen()


class FakeCollection:
    def __init__(self, prefix: str = "doc") -> None:
        self.docs: list[dict[str, Any]] = []
        self._prefix = prefix
        self._seq = 0

    def _next_id(self) -> str:
        self._seq += 1
        return f"{self._prefix}-{self._seq}"

    def find(
        self, filt: dict[str, Any] | None = None, projection: dict[str, Any] | None = None
    ) -> FakeCursor:
        items = [_apply_projection(d, projection) for d in self.docs if _match(d, filt or {})]
        return FakeCursor(items)

    async def find_one(
        self,
        filt: dict[str, Any],
        projection: dict[str, Any] | None = None,
        sort: Any = None,
    ) -> dict[str, Any] | None:
        cur = self.find(filt, projection)
        if sort:
            cur.sort(sort)
        items = await cur.limit(1).to_list(1)
        return items[0] if items else None

    async def insert_one(self, doc: dict[str, Any]) -> FakeResult:
        d = copy.deepcopy(doc)
        if "_id" not in d:
            d["_id"] = self._next_id()
        doc.setdefault("_id", d["_id"])
        self.docs.append(d)
        return FakeResult(matched_count=1, modified_count=1, upserted_id=d["_id"])

    async def insert_many(self, docs: list[dict[str, Any]]) -> FakeResult:
        ids = []
        for d in docs:
            res = await self.insert_one(d)
            ids.append(res.upserted_id)
        r = FakeResult(matched_count=len(ids), modified_count=len(ids))
        r.inserted_ids = ids  # type: ignore[attr-defined]
        return r

    async def update_one(
        self, filt: dict[str, Any], update: dict[str, Any], upsert: bool = False
    ) -> FakeResult:
        for d in self.docs:
            if _match(d, filt):
                _apply_update(d, update, is_insert=False)
                return FakeResult(matched_count=1, modified_count=1)
        if upsert:
            base: dict[str, Any] = {}
            for k, v in filt.items():
                if not k.startswith("$") and not isinstance(v, dict):
                    _set_path(base, k, v)
            _apply_update(base, update, is_insert=True)
            base.setdefault("_id", self._next_id())
            self.docs.append(base)
            return FakeResult(upserted_id=base["_id"])
        return FakeResult()

    async def update_many(self, filt: dict[str, Any], update: dict[str, Any]) -> FakeResult:
        n = 0
        for d in self.docs:
            if _match(d, filt):
                _apply_update(d, update, is_insert=False)
                n += 1
        return FakeResult(matched_count=n, modified_count=n)

    async def find_one_and_update(
        self,
        filt: dict[str, Any],
        update: dict[str, Any],
        sort: Any = None,
        return_document: Any = None,
        projection: dict[str, Any] | None = None,
        upsert: bool = False,
    ) -> dict[str, Any] | None:
        matched = [(idx, d) for idx, d in enumerate(self.docs) if _match(d, filt)]
        if sort:
            for key, direction in reversed(list(sort)):
                matched.sort(
                    key=lambda pair: _sort_key(str(key))(pair[1]), reverse=int(direction) == -1
                )
        if not matched:
            if upsert:
                base = {
                    k: v
                    for k, v in filt.items()
                    if not k.startswith("$") and not isinstance(v, dict)
                }
                _apply_update(base, update, is_insert=True)
                base.setdefault("_id", self._next_id())
                self.docs.append(base)
                return copy.deepcopy(base)
            return None
        _, doc = matched[0]
        before = copy.deepcopy(doc)
        _apply_update(doc, update, is_insert=False)
        after = return_document in (1, "after", "AFTER")
        chosen = doc if after else before
        return _apply_projection(chosen, projection)

    async def delete_one(self, filt: dict[str, Any]) -> FakeResult:
        for i, d in enumerate(self.docs):
            if _match(d, filt):
                self.docs.pop(i)
                return FakeResult(deleted_count=1)
        return FakeResult()

    async def delete_many(self, filt: dict[str, Any]) -> FakeResult:
        keep = [d for d in self.docs if not _match(d, filt)]
        n = len(self.docs) - len(keep)
        self.docs = keep
        return FakeResult(deleted_count=n)

    async def count_documents(
        self, filt: dict[str, Any] | None = None, limit: int | None = None
    ) -> int:
        n = sum(1 for d in self.docs if _match(d, filt or {}))
        return min(n, limit) if limit else n

    async def distinct(self, key: str, filt: dict[str, Any] | None = None) -> list[Any]:
        out: list[Any] = []
        for d in self.docs:
            if _match(d, filt or {}):
                for v in _values(d, key):
                    if v not in out:
                        out.append(v)
        return out

    async def bulk_write(self, ops: list[Any]) -> FakeResult:
        n = 0
        for op in ops:
            filt = getattr(op, "_filter", None) or getattr(op, "filter", {})
            upd = getattr(op, "_doc", None) or getattr(op, "document", {})
            upsert = bool(getattr(op, "_upsert", False) or getattr(op, "upsert", False))
            await self.update_one(filt, upd, upsert=upsert)
            n += 1
        return FakeResult(matched_count=n, modified_count=n)

    async def create_index(self, *args: Any, **kwargs: Any) -> str:
        return "index"

    async def create_indexes(self, *args: Any, **kwargs: Any) -> list[str]:
        return []


class FakeUsers:
    def __init__(self) -> None:
        self.docs: dict[str, dict[str, Any]] = {}

    async def find_one(
        self, filt: dict[str, Any], projection: dict[str, Any] | None = None
    ) -> dict[str, Any] | None:
        for doc in self.docs.values():
            if _match(doc, filt):
                return _apply_projection(doc, projection)
        return None

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any]) -> FakeResult:
        for doc in self.docs.values():
            if _match(doc, filt):
                _apply_update(doc, update, is_insert=False)
                return FakeResult(matched_count=1, modified_count=1)
        return FakeResult()

    async def insert_one(self, doc: dict[str, Any]) -> None:
        d = copy.deepcopy(doc)
        d.setdefault("_id", f"id-{d['username']}")
        self.docs[str(d["username"])] = d


class FakeAuditLog(FakeCollection):
    def __init__(self) -> None:
        super().__init__(prefix="audit")
        self.events: list[dict[str, Any]] = self.docs

    async def insert_one(self, doc: dict[str, Any]) -> FakeResult:
        return await super().insert_one(doc)


class FakeDB:
    def __init__(self) -> None:
        self.users = FakeUsers()
        self.audit_log = FakeAuditLog()
        self.targets = FakeCollection("t")
        self.scan_jobs = FakeCollection("s")
        self.scan_results = FakeCollection("r")
        self.findings = FakeCollection("f")
        self.scan_findings = FakeCollection("sf")
        self.nvd_cache = FakeCollection("nc")
        self.kev = FakeCollection("kev")
        self.eval_runs = FakeCollection("ev")
        self.worker_status = FakeCollection("ws")

    async def command(self, name: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return {"ok": 1}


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
    from vulnforge.api import main as api_main
    from vulnforge.api.routes import auth as auth_routes
    from vulnforge.api.routes import eval as eval_routes
    from vulnforge.api.routes import findings as findings_routes
    from vulnforge.api.routes import reports as reports_routes
    from vulnforge.api.routes import scans as scans_routes
    from vulnforge.api.routes import stats as stats_routes
    from vulnforge.api.routes import system as system_routes
    from vulnforge.api.routes import targets as targets_routes
    from vulnforge.db import client as db_client

    for mod in (
        db_client,
        api_main,
        auth_routes,
        targets_routes,
        scans_routes,
        findings_routes,
        reports_routes,
        system_routes,
        stats_routes,
        eval_routes,
    ):
        monkeypatch.setattr(mod, "get_db", lambda settings=None: fake_db, raising=False)

    async def _noop_close() -> None:
        return None

    monkeypatch.setattr(db_client, "close_client", _noop_close)
    auth_routes.reset_login_limiter()
    scans_routes.reset_scan_rate_limiter()
    yield create_app()
    auth_routes.reset_login_limiter()
    scans_routes.reset_scan_rate_limiter()


@pytest_asyncio.fixture
async def client(app: Any) -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
