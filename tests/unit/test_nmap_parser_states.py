from __future__ import annotations

from vulnforge.scanner.nmap_parser import parse_nmap_version, parse_nmap_xml


def test_parse_nmap_version_from_xml() -> None:
    xml = """<?xml version="1.0"?><nmaprun scanner="nmap" version="7.94" args="nmap"></nmaprun>"""
    assert parse_nmap_version(xml) == "nmap 7.94"


def test_parse_nmap_xml_keeps_filtered_and_down_host() -> None:
    xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94">
  <host>
    <status state="down" reason="no-response"/>
    <address addr="172.28.0.99" addrtype="ipv4"/>
  </host>
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="172.28.0.11" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="filtered" reason="no-response"/>
        <service name="http"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="closed" reason="conn-refused"/>
        <service name="https"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""
    hosts = parse_nmap_xml(xml)
    assert [h["state"] for h in hosts] == ["down", "up"]
    ports = hosts[1]["ports"]
    assert {p["port"]: p["state"] for p in ports} == {80: "filtered", 443: "closed"}
