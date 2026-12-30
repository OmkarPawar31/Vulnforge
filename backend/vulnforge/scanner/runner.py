from __future__ import annotations

import asyncio
import contextlib
import os
import signal
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from vulnforge.scanner.nmap_parser import (
    parse_nmap_partial_xml,
    parse_nmap_version,
    parse_nmap_xml,
)
from vulnforge.scanner.profiles import get_profile


@dataclass
class RunResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    cancelled: bool


async def _kill_group(proc: asyncio.subprocess.Process) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        await asyncio.wait_for(proc.wait(), timeout=3)
    except TimeoutError:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proc.wait(), timeout=5)


async def run_nmap(
    addresses: list[str],
    profile_name: str,
    *,
    cancel_event: asyncio.Event | None = None,
    output_cap_bytes: int = 2_000_000,
) -> RunResult:
    profile = get_profile(profile_name)
    cmd = ["nmap", *profile.args, *addresses]
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
        env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"},
    )
    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []
    total = 0
    timed_out = False
    cancelled = False

    async def _read(stream: asyncio.StreamReader | None, sink: list[bytes]) -> None:
        nonlocal total
        if stream is None:
            return
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                return
            total += len(chunk)
            if total <= output_cap_bytes:
                sink.append(chunk)

    async def _watch_cancel() -> None:
        nonlocal cancelled
        if cancel_event is None:
            return
        while not cancel_event.is_set():
            if proc.returncode is not None:
                return
            await asyncio.sleep(0.2)
        if proc.returncode is None:
            cancelled = True
            await _kill_group(proc)

    readers_task: asyncio.Future[tuple[None, None]] = asyncio.gather(
        _read(proc.stdout, stdout_chunks), _read(proc.stderr, stderr_chunks)
    )
    watcher = asyncio.create_task(_watch_cancel())
    try:
        await asyncio.wait_for(asyncio.shield(readers_task), timeout=profile.timeout_s)
        await asyncio.wait_for(proc.wait(), timeout=5)
    except TimeoutError:
        if not cancelled:
            timed_out = True
        await _kill_group(proc)
    finally:
        if not watcher.done():
            watcher.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await watcher
        if not readers_task.done():
            try:
                await asyncio.wait_for(readers_task, timeout=3)
            except TimeoutError:
                readers_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await readers_task

    if proc.returncode is None:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(proc.wait(), timeout=3)

    return RunResult(
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=b"".join(stdout_chunks).decode("utf-8", errors="replace"),
        stderr=b"".join(stderr_chunks).decode("utf-8", errors="replace"),
        timed_out=timed_out,
        cancelled=cancelled,
    )


async def scan_nmap(
    addresses: list[str], profile_name: str, *, cancel_event: asyncio.Event | None = None
) -> dict[str, Any]:
    res = await run_nmap(addresses, profile_name, cancel_event=cancel_event)
    coverage = "complete"
    hosts: list[dict[str, Any]] = []
    error = None
    if res.cancelled:
        coverage = "partial"
        error = "cancelled"
    elif res.timed_out:
        coverage = "partial"
        error = "timeout"
    nmap_version = parse_nmap_version(res.stdout)
    if res.stdout.strip():
        try:
            hosts = parse_nmap_xml(res.stdout)
        except Exception as exc:
            hosts = []
            if res.cancelled or res.timed_out or res.returncode != 0:
                try:
                    hosts = parse_nmap_partial_xml(res.stdout)
                except Exception:
                    hosts = []
                coverage = "partial"
                error = error or f"partial_xml:{exc.__class__.__name__}"
            else:
                coverage = "failed"
                error = f"xml_parse_error: {exc.__class__.__name__}"
    if res.returncode != 0 and coverage == "complete":
        coverage = "partial" if hosts else "failed"
        error = error or (res.stderr.strip()[:500] or f"nmap exit {res.returncode}")
    if (
        not hosts
        and not res.cancelled
        and not res.timed_out
        and res.returncode == 0
        and coverage != "failed"
    ):
        coverage = "partial"
        error = error or "no host records in nmap XML"
    return {
        "tool": "nmap",
        "profile": profile_name,
        "nmap_version": nmap_version,
        "coverage": coverage,
        "hosts": hosts,
        "returncode": res.returncode,
        "timed_out": res.timed_out,
        "cancelled": res.cancelled,
        "error": error,
        "finished_at": datetime.now(UTC).isoformat(),
        "stdout_bytes": len(res.stdout.encode("utf-8", errors="ignore")),
    }
