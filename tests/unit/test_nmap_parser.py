from __future__ import annotations

import pytest

from vulnforge.scanner.nmap_parser import parse_nmap_xml
from vulnforge.scanner.profiles import get_profile

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sT" start="1" version="7.94">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="172.28.0.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="3000">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Node.js Express framework" version="4.17.1" extrainfo="">
          <cpe>cpe:/a:expressjs:express:4.17.1</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed" reason="conn-refused"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_parse_nmap_xml_extracts_ports_and_states() -> None:
    hosts = parse_nmap_xml(SAMPLE_XML)
    assert len(hosts) == 1
    h = hosts[0]
    assert h["address"] == "172.28.0.10"
    assert h["state"] == "up"
    assert len(h["ports"]) == 2
    by_port = {p["port"]: p for p in h["ports"]}
    assert by_port[3000]["state"] == "open"
    assert by_port[3000]["service"] == "http"
    assert by_port[3000]["product"] == "Node.js Express framework"
    assert by_port[3000]["cpe"] == ["cpe:/a:expressjs:express:4.17.1"]
    assert by_port[22]["state"] == "closed"
    assert by_port[22]["service"] == "ssh"


def test_profiles_are_fixed() -> None:
    q = get_profile("quick")
    s = get_profile("standard")
    assert q.args[:2] == ["-sT", "-Pn"]
    assert "-sT" in s.args
    assert "nmap" not in q.args
    with pytest.raises(ValueError):
        get_profile("aggressive")
