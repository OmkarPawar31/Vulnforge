from __future__ import annotations

from xml.etree.ElementTree import ParseError

import pytest

from vulnforge.scanner.nmap_parser import parse_nmap_partial_xml, parse_nmap_xml

_XML = """<nmaprun scanner="nmap" version="7.95"><host><status state="up"/>
<address addr="172.28.0.10" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="80"><state state="open"/>
<service name="http" product="Apache httpd" version="2.4.49"/></port>
<port protocol="tcp" portid="81"><state state="closed"/>
<service name="http"/></port>
<port protocol="tcp" portid="82"><state state="filtered"/>
<service name="unknown"/></port>
</ports></host></nmaprun>"""


def test_missing_cpe_and_closed_filtered_states() -> None:
    hosts = parse_nmap_xml(_XML)
    assert len(hosts) == 1
    ports = {p["port"]: p for p in hosts[0]["ports"]}
    assert ports[80]["state"] == "open"
    assert ports[80]["cpe"] == []
    assert ports[80]["banner"] == "Apache httpd 2.4.49"
    assert ports[81]["state"] == "closed"
    assert ports[81]["cpe"] == []
    assert ports[82]["state"] == "filtered"


def test_oversized_banner_is_truncated() -> None:
    huge = "A" * 500
    xml = f"""<nmaprun><host><status state="up"/>
    <address addr="172.28.0.10" addrtype="ipv4"/><ports>
    <port protocol="tcp" portid="80"><state state="open"/>
    <service name="http" product="{huge}" version="{huge}" extrainfo="{huge}">
    <cpe>{huge}</cpe></service></port></ports></host></nmaprun>"""
    host = parse_nmap_xml(xml)[0]
    port = host["ports"][0]
    assert len(port["banner"]) <= 200
    assert len(port["product"]) <= 200
    assert len(port["version"]) <= 200
    assert len(port["cpe"][0]) <= 200


@pytest.mark.parametrize(
    "xml",
    [
        "<nmaprun><host><status state='up'/><ports></nmaprun>",
        "<nmaprun><host>",
    ],
)
def test_malformed_xml_rejected(xml: str) -> None:
    with pytest.raises((ValueError, ParseError)):
        parse_nmap_xml(xml)


@pytest.mark.parametrize(
    "xml",
    [
        '<!DOCTYPE nmaprun [<!ENTITY xx "boom">]><nmaprun>&xx;</nmaprun>',
        '<!ENTITY xxe SYSTEM "file:///etc/passwd"><nmaprun>&xxe;</nmaprun>',
    ],
)
def test_xml_entity_attack_rejected(xml: str) -> None:
    with pytest.raises(ValueError, match="DOCTYPE/ENTITY"):
        parse_nmap_xml(xml)
    with pytest.raises(ValueError, match="DOCTYPE/ENTITY"):
        parse_nmap_partial_xml(xml)


def test_benign_nmap_doctype_accepted() -> None:
    xml = f'<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE nmaprun>\n{_XML}'
    hosts = parse_nmap_xml(xml)
    assert len(hosts) == 1
    assert hosts[0]["address"] == "172.28.0.10"
    partial = parse_nmap_partial_xml(xml)
    assert len(partial) == 1


def test_oversized_xml_rejected() -> None:
    xml = "<nmaprun>" + (" " * 2_000_001) + "</nmaprun>"
    with pytest.raises(ValueError, match="too large"):
        parse_nmap_xml(xml)
