from __future__ import annotations

import logging
import re
from typing import Any

from defusedxml import ElementTree as ET  # type: ignore[import-untyped]

_HOST_BLOCK_RE = re.compile(r"<host\b[^>]*>.*?</host>", re.DOTALL)
_NMAP_VERSION_ATTR_RE = re.compile(r'\bversion="([0-9]+(?:\.[0-9A-Za-z-]*)*)"')
_DOCTYPE_RE = re.compile(r"<!DOCTYPE\b[^>]*>", re.IGNORECASE)
_BENIGN_DOCTYPE_RE = re.compile(r"^\s*<!DOCTYPE\s+nmaprun\s*>\s*$", re.IGNORECASE)


def _text(el: Any, path: str) -> str | None:
    node = el.find(path)
    if node is None:
        return None
    if node.text and node.text.strip():
        return str(node.text.strip())
    return None


def _attr(el: Any, name: str) -> str | None:
    v = el.get(name)
    return str(v) if v is not None else None


def _check_xml_safety(xml_text: str) -> str:
    if not isinstance(xml_text, str):
        raise ValueError("nmap xml must be text")
    if len(xml_text.encode("utf-8", errors="ignore")) > 2_000_000:
        raise ValueError("nmap xml too large")
    if "<!ENTITY" in xml_text.upper():
        raise ValueError("DOCTYPE/ENTITY not allowed in nmap XML")
    for match in _DOCTYPE_RE.finditer(xml_text):
        if not _BENIGN_DOCTYPE_RE.match(match.group(0)):
            raise ValueError("DOCTYPE/ENTITY not allowed in nmap XML")
    return _DOCTYPE_RE.sub("", xml_text)


def _parse_root(xml_text: str) -> Any:
    return ET.fromstring(_check_xml_safety(xml_text))


def _hosts_from_root(root: Any) -> list[dict[str, Any]]:
    hosts: list[dict[str, Any]] = []
    for host in root.findall("host"):
        status = host.find("status")
        state = _attr(status, "state") if status is not None else "unknown"
        addr_el = host.find("address")
        address = _attr(addr_el, "addr") if addr_el is not None else None
        if not address:
            continue
        ports_out: list[dict[str, Any]] = []
        ports_el = host.find("ports")
        if ports_el is not None:
            for port in ports_el.findall("port"):
                portid = int(_attr(port, "portid") or "0")
                if not (1 <= portid <= 65535):
                    continue
                state_el = port.find("state")
                pstate = _attr(state_el, "state") if state_el is not None else "unknown"
                if pstate not in {"open", "closed", "filtered", "unknown"}:
                    pstate = "unknown"
                service = port.find("service")
                cpes = []
                if service is not None:
                    for cpe in service.findall("cpe"):
                        if cpe.text:
                            cpes.append(cpe.text.strip()[:200])
                banner = None
                if service is not None:
                    parts = [
                        p
                        for p in [
                            _attr(service, "product"),
                            _attr(service, "version"),
                            _attr(service, "extrainfo"),
                        ]
                        if p
                    ]
                    if parts:
                        banner = " ".join(parts)[:200]

                def _clean_attr(name: str, svc: Any = service) -> str | None:
                    if svc is None:
                        return None
                    v = _attr(svc, name)
                    return v[:200] if v is not None else None

                ports_out.append(
                    {
                        "port": portid,
                        "proto": (_attr(port, "protocol") or "tcp")[:20],
                        "state": pstate,
                        "service": _clean_attr("name"),
                        "product": _clean_attr("product"),
                        "version": _clean_attr("version"),
                        "cpe": cpes[:10],
                        "banner": banner,
                    }
                )
        hosts.append({"address": address, "state": state or "unknown", "ports": ports_out})
    return hosts


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    return _hosts_from_root(_parse_root(xml_text))


def parse_nmap_partial_xml(xml_text: str) -> list[dict[str, Any]]:
    blocks = _HOST_BLOCK_RE.findall(_check_xml_safety(xml_text))
    if not blocks:
        return []
    wrapped = "<nmaprun>" + "".join(blocks) + "</nmaprun>"
    return _hosts_from_root(ET.fromstring(wrapped))


def parse_nmap_version(xml_text: str) -> str | None:
    if not xml_text.strip():
        return None
    try:
        root = ET.fromstring(xml_text)
        version = _attr(root, "version")
        if version:
            return f"nmap {version}"[:120]
    except Exception:
        logging.getLogger(__name__).debug("nmap version XML parse failed", exc_info=True)
    m_start = re.search(r"<nmaprun\b[^>]*>", xml_text[:4000])
    if m_start:
        m = _NMAP_VERSION_ATTR_RE.search(m_start.group(0))
        if m:
            return f"nmap {m.group(1)}"[:120]
    return None
