from __future__ import annotations

from typing import Any

import pytest

from vulnforge.db import bootstrap
from vulnforge.db.models import MODEL_BY_COLLECTION, validator_doc_for


@pytest.mark.asyncio
async def test_ensure_indexes_applies_json_schema_validator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    commands: list[tuple[str, tuple[Any, ...], dict[str, Any]]] = []

    class FakeDB:
        async def list_collection_names(self) -> list[str]:
            return list(MODEL_BY_COLLECTION)

        async def create_collection(self, name: str) -> None:
            return None

        async def command(self, name: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
            commands.append((name, args, kwargs))
            return {"ok": 1}

        def __getattr__(self, name: str) -> Any:
            class Indexes:
                async def create_indexes(self, *args: Any, **kwargs: Any) -> list[str]:
                    return []

                async def index_information(self) -> dict[str, Any]:
                    return {}

            return Indexes()

    fake_db = FakeDB()
    monkeypatch.setattr(bootstrap, "get_settings", lambda: None)
    monkeypatch.setattr(bootstrap, "get_db", lambda settings=None: fake_db)

    await bootstrap.ensure_indexes()

    coll_mods = {args[0]: kwargs for cmd, args, kwargs in commands if cmd == "collMod"}
    assert set(coll_mods) == set(MODEL_BY_COLLECTION)
    for name, kwargs in coll_mods.items():
        expected = validator_doc_for(MODEL_BY_COLLECTION[name])
        assert kwargs["validator"] == {"$jsonSchema": expected["$jsonSchema"]}
        assert kwargs["validationLevel"] == expected["validationLevel"]
        assert kwargs["validationAction"] == expected["validationAction"]
