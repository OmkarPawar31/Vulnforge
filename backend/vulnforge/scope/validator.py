from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_DOTTED_QUAD_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_DEFAULT_DENY = [
    ipaddress.ip_network("172.28.0.2/32"),  # scanner
    ipaddress.ip_network("172.28.0.3/32"),  # zap
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    normalised: str
    addresses: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "normalised": self.normalised,
            "addresses": self.addresses,
            "reasons": self.reasons,
        }


def _deny(
    reason: str,
    *,
    normalised: str = "",
    addresses: list[str] | None = None,
    reasons: list[str] | None = None,
) -> Decision:
    all_reasons = list(reasons or [])
    if reason not in all_reasons:
        all_reasons.append(reason)
    return Decision(False, normalised, addresses or [], all_reasons)


def _parse_networks(value: str) -> list[ipaddress.IPv4Network]:
    nets: list[ipaddress.IPv4Network] = []
    for part in [p.strip() for p in value.split(",") if p.strip()]:
        net = ipaddress.ip_network(part, strict=True)
        if not isinstance(net, ipaddress.IPv4Network):
            raise ValueError("only IPv4 networks are supported")
        nets.append(net)
    return nets


def _to_v4_networks(values: list[str] | str) -> list[ipaddress.IPv4Network]:
    if isinstance(values, str):
        return _parse_networks(values)
    nets: list[ipaddress.IPv4Network] = []
    for n in values:
        net = ipaddress.ip_network(n, strict=True)
        if not isinstance(net, ipaddress.IPv4Network):
            raise ValueError("only IPv4 networks are supported")
        nets.append(net)
    return nets


def _load_scope(
    *, allowed_cidrs: list[str] | str, deny_cidrs: list[str] | str
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv4Network]]:
    return _to_v4_networks(allowed_cidrs), _to_v4_networks(deny_cidrs)


def _base_checks(value: Any) -> str | None:
    if not isinstance(value, str):
        return "value must be a string"
    if value == "":
        return "value is empty"
    if len(value) > 200:
        return "value too long"
    if _CONTROL_RE.search(value):
        return "control characters not allowed"
    if any(ch.isspace() for ch in value):
        return "whitespace not allowed"
    try:
        value.encode("ascii")
    except UnicodeEncodeError:
        return "non-ascii characters not allowed"
    return None


def _is_network_or_broadcast(addr: ipaddress.IPv4Address) -> bool:
    # Reject common /24 network+broadcast markers.
    last = int(str(addr).split(".")[-1])
    return last in {0, 255}


def _address_allowed(
    addr: ipaddress.IPv4Address,
    allowed: list[ipaddress.IPv4Network],
    deny: list[ipaddress.IPv4Network],
) -> list[str]:
    reasons: list[str] = []
    if not any(addr in net for net in allowed):
        reasons.append("address outside allowed CIDRs")
    if any(addr in net for net in deny):
        reasons.append("address in deny-list")
    if any(addr in net for net in _DEFAULT_DENY):
        reasons.append("address in default deny-list")
    if addr.is_global:
        reasons.append("global/public addresses are not allowed")
    if addr.is_loopback:
        reasons.append("loopback address not allowed")
    if addr.is_link_local:
        reasons.append("link-local address not allowed")
    if addr.is_multicast:
        reasons.append("multicast address not allowed")
    if addr.is_reserved:
        reasons.append("reserved address not allowed")
    if addr.is_unspecified:
        reasons.append("unspecified address not allowed")
    if _is_network_or_broadcast(addr):
        reasons.append("network or broadcast address not allowed")
    return reasons


def validate(
    value: Any,
    kind: Any,
    *,
    allowed_cidrs: list[str] | str = "172.28.0.0/24",
    deny_cidrs: list[str] | str = "",
) -> Decision:
    base_err = _base_checks(value)
    if base_err:
        return _deny(base_err)
    if not isinstance(value, str):
        return _deny("value must be a string")
    if not isinstance(kind, str):
        return _deny("unsupported target kind")

    try:
        allowed, deny = _load_scope(allowed_cidrs=allowed_cidrs, deny_cidrs=deny_cidrs)
    except ValueError as exc:
        return _deny(f"invalid scope config: {exc}")

    for net in allowed:
        if net.is_global:
            return _deny("server misconfiguration: allowed CIDR contains global address")

    kind = kind.lower().strip()
    if kind == "ip":
        if not _DOTTED_QUAD_RE.fullmatch(value):
            return _deny("ip must be a strict dotted-quad IPv4 address")
        try:
            addr = ipaddress.IPv4Address(value)
        except ValueError:
            return _deny("invalid IPv4 address")
        addr_reasons = _address_allowed(addr, allowed, deny)
        if addr_reasons:
            return _deny(
                addr_reasons[0],
                normalised=str(addr),
                addresses=[str(addr)],
                reasons=addr_reasons,
            )
        return Decision(True, str(addr), [str(addr)], [])

    if kind == "cidr":
        if "/" not in value:
            return _deny("cidr must include prefix length")
        # reject non-strict forms like leading zeros via explicit check
        ip_part, prefix_part = value.split("/", 1)
        if not _DOTTED_QUAD_RE.fullmatch(ip_part) or not prefix_part.isdigit():
            return _deny("cidr must be strict dotted-quad IPv4 with numeric prefix")
        try:
            net = ipaddress.IPv4Network(value, strict=True)
        except ValueError:
            return _deny("invalid or non-strict IPv4 CIDR")
        if net.prefixlen < 27:
            return _deny("cidr prefix must be /27 or more specific (max 32 addresses)")
        if net.num_addresses > 32:
            return _deny("cidr too large")
        if _is_network_or_broadcast(net.network_address) or _is_network_or_broadcast(
            net.broadcast_address
        ):
            return _deny("network or broadcast address not allowed", normalised=str(net))
        addresses = (
            [str(a) for a in net.hosts()]
            if net.prefixlen <= 30
            else [
                str(ipaddress.IPv4Address(int(net.network_address) + i))
                for i in range(net.num_addresses)
            ]
        )
        cidr_reasons: list[str] = []
        for addr_s in addresses:
            cidr_reasons.extend(_address_allowed(ipaddress.IPv4Address(addr_s), allowed, deny))
        # dedupe while preserving order
        deduped: list[str] = []
        for r in cidr_reasons:
            if r not in deduped:
                deduped.append(r)
        if deduped:
            return _deny(deduped[0], normalised=str(net), addresses=addresses, reasons=deduped)
        return Decision(True, str(net), addresses, [])

    if kind == "url":
        if "\\" in value:
            return _deny("backslashes not allowed in URL")
        if "@" in value:
            return _deny("URL userinfo is not allowed")
        if "#" in value:
            return _deny("URL fragments are not allowed")
        try:
            parts = urlsplit(value)
        except ValueError:
            return _deny("invalid URL")
        if parts.scheme not in {"http", "https"}:
            return _deny("URL scheme must be http or https")
        if not parts.hostname:
            return _deny("URL host is required")
        if parts.username or parts.password:
            return _deny("URL userinfo is not allowed")
        if parts.path and len(parts.path) > 200:
            return _deny("URL path too long")
        if parts.query:
            # allow empty? prompt doesn't forbid query but examples focus on path; keep conservative
            pass
        host = parts.hostname
        if not _DOTTED_QUAD_RE.fullmatch(host):
            return _deny("URL host must be a strict dotted-quad IPv4 address")
        try:
            addr = ipaddress.IPv4Address(host)
        except ValueError:
            return _deny("invalid IPv4 host in URL")
        try:
            port = parts.port
        except ValueError:
            return _deny("URL port out of range")
        if port is None:
            port = 443 if parts.scheme == "https" else 80
        if port < 1 or port > 65535:
            return _deny("URL port out of range")
        reasons = _address_allowed(addr, allowed, deny)
        normalised = f"{parts.scheme.lower()}://{addr}:{port}{parts.path or '/'}"
        if parts.query:
            normalised += f"?{parts.query}"
        if reasons:
            return _deny(reasons[0], normalised=normalised, addresses=[str(addr)], reasons=reasons)
        return Decision(True, normalised, [str(addr)], [])

    return _deny("unsupported target kind")
