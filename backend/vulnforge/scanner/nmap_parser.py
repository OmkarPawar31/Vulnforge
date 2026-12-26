from __future__ import annotations

from typing import Any

from defusedxml import ElementTree as ET  # type: ignore[import-untyped]


def _text(el: Any, path: str) -> str | None:
    node = el.find(path)
    if node is None:
        return None
    # for <elem key="...">value
    if node.text and node.text.strip():
        return str(node.text.strip())
    return None


def _attr(el: Any, name: str) -> str | None:
    v = el.get(name)
    return str(v) if v is not None else None


def parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    if len(xml_text.encode("utf-8", errors="ignore")) > 2_000_000:
        raise ValueError("nmap xml too large")
    root = ET.fromstring(xml_text)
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
                state_el = port.find("state")
                pstate = _attr(state_el, "state") if state_el is not None else "unknown"
                service = port.find("service")
                cpes = []
                if service is not None:
                    for cpe in service.findall("cpe"):
                        if cpe.text:
                            cpes.append(cpe.text.strip()[:200])
                banner = None
                # use product/version/extrainfo as compact banner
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
                ports_out.append(
                    {
                        "port": int(_attr(port, "portid") or "0"),
                        "proto": _attr(port, "protocol") or "tcp",
                        "state": pstate,
                        "service": _attr(service, "name") if service is not None else None,
                        "product": _attr(service, "product") if service is not None else None,
                        "version": _attr(service, "version") if service is not None else None,
                        "cpe": cpes[:10],
                        "banner": banner,
                    }
                )
        hosts.append({"address": address, "state": state or "unknown", "ports": ports_out})
    return hosts


def parse_nmap_version(xml_text: str) -> str | None:
    if not xml_text.strip():
        return None
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return None
    version = _attr(root, "version")
    if version:
        return f"nmap {version}"[:120]
    return None
