from __future__ import annotations

import asyncio
from typing import Any

import pytest

from vulnforge.scanner import runner
from vulnforge.scanner.profiles import get_profile


@pytest.mark.asyncio
async def test_run_nmap_builds_exact_argv_without_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    class _Stream:
        async def read(self, _n: int) -> bytes:
            return b""

    class _Proc:
        pid = 4242
        returncode = 0
        stdout = _Stream()
        stderr = _Stream()

        async def wait(self) -> int:
            return 0

    async def _fake_exec(*cmd: str, **kwargs: Any) -> _Proc:
        captured["cmd"] = list(cmd)
        captured["kwargs"] = kwargs
        return _Proc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_exec)
    addresses = ["172.28.0.10", "172.28.0.11"]
    result = await runner.run_nmap(addresses, "standard")
    assert result.returncode == 0
    assert captured["cmd"] == ["nmap", *get_profile("standard").args, *addresses]
    assert captured["kwargs"]["start_new_session"] is True
    assert "shell" not in captured["kwargs"]
    assert set(captured["kwargs"]["env"]) == {"PATH", "LC_ALL"}
    assert ";" not in " ".join(captured["cmd"])
    assert "|" not in " ".join(captured["cmd"])

    await runner.run_nmap(["172.28.0.10"], "quick")
    assert captured["cmd"] == ["nmap", *get_profile("quick").args, "172.28.0.10"]
