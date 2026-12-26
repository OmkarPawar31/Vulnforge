from __future__ import annotations

import asyncio

from vulnforge.scanner.runner import RunResult, scan_nmap

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94" args="nmap -sT">
  <host>
    <status state="up"/>
    <address addr="172.28.0.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
      <port protocol="tcp" portid="22"><state state="closed"/><service name="ssh"/></port>
    </ports>
  </host>
</nmaprun>
"""


async def _fake_run_nmap(*args, **kwargs):
    return RunResult(returncode=0, stdout=SAMPLE_XML, stderr="", timed_out=False, cancelled=False)


def test_scan_nmap_returns_version_and_mixed_port_states(monkeypatch) -> None:
    monkeypatch.setattr("vulnforge.scanner.runner.run_nmap", _fake_run_nmap)
    result = asyncio.run(scan_nmap(["172.28.0.10"], "quick"))
    assert result["coverage"] == "complete"
    assert result["nmap_version"] == "nmap 7.94"
    ports = result["hosts"][0]["ports"]
    assert {p["port"]: p["state"] for p in ports} == {80: "open", 22: "closed"}
