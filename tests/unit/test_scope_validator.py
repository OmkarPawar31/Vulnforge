from __future__ import annotations

import ipaddress
from pathlib import Path

import yaml

from vulnforge.scope.validator import Decision, validate

ALLOWED = "172.28.0.0/24"
DENY = "172.28.0.2/32,172.28.0.3/32"
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "scope_cases.yaml"


def _cases() -> dict[str, list[dict[str, object]]]:
    return yaml.safe_load(FIXTURES.read_text(encoding="utf-8"))


def test_scope_cases_fixture_has_minimum_size() -> None:
    cases = _cases()
    assert len(cases["valid"]) >= 5
    assert len(cases["invalid"]) >= 35
    assert len(cases["valid"]) + len(cases["invalid"]) >= 40


def test_valid_scope_cases() -> None:
    for case in _cases()["valid"]:
        decision = validate(
            case["value"], str(case["kind"]), allowed_cidrs=ALLOWED, deny_cidrs=DENY
        )
        assert decision.allowed is True, case
        assert decision.addresses


def test_invalid_scope_cases() -> None:
    for case in _cases()["invalid"]:
        decision = validate(
            case["value"], str(case["kind"]), allowed_cidrs=ALLOWED, deny_cidrs=DENY
        )
        assert decision.allowed is False, case
        needle = str(case.get("reason_contains", "")).lower()
        joined = " ".join(decision.reasons).lower()
        assert needle in joined, (case, decision.reasons)


def test_public_cidr_in_allowlist_is_rejected() -> None:
    decision = validate("8.8.8.8", "ip", allowed_cidrs="0.0.0.0/0", deny_cidrs="")
    assert decision.allowed is False
    assert any("misconfiguration" in r or "global" in r.lower() for r in decision.reasons)


def _assert_allowed_invariants(decision: Decision) -> None:
    assert decision.allowed is True
    assert decision.addresses
    assert decision.reasons == []
    allowed_nets = [ipaddress.ip_network(ALLOWED)]
    deny_nets = [ipaddress.ip_network(part) for part in DENY.split(",")]
    for address in decision.addresses:
        addr = ipaddress.IPv4Address(address)
        assert any(addr in net for net in allowed_nets)
        assert not any(addr in net for net in deny_nets)
        assert not addr.is_global
        assert not addr.is_loopback
        assert not addr.is_link_local
        assert not addr.is_multicast
        assert not addr.is_reserved
        assert not addr.is_unspecified
        assert int(str(addr).split(".")[-1]) not in {0, 255}


def _assert_fuzz_case(value: str, kind: str, expected: bool) -> None:
    decision = validate(value, kind, allowed_cidrs=ALLOWED, deny_cidrs=DENY)
    assert decision.allowed is expected, (value, kind, decision.reasons)
    if expected:
        _assert_allowed_invariants(decision)
    else:
        assert decision.reasons


def test_scope_validator_property_fuzz() -> None:
    for last in range(1, 255):
        if last in {2, 3}:
            continue
        host = f"172.28.0.{last}"
        _assert_fuzz_case(host, "ip", True)
        _assert_fuzz_case(f"http://{host}:3000/", "url", True)
        _assert_fuzz_case(f"https://{host}/app", "url", True)

    for start in range(16, 224, 16):
        _assert_fuzz_case(f"172.28.0.{start}/28", "cidr", True)
    for start in range(32, 224, 32):
        _assert_fuzz_case(f"172.28.0.{start}/27", "cidr", True)

    invalid_ips = [
        "8.8.8.8",
        "10.0.0.5",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.169.254",
        "224.0.0.1",
        "172.28.0.0",
        "172.28.0.255",
        "172.28.0.2",
        "172.28.0.3",
        "localhost",
        "example.com",
        "::1",
        "::ffff:127.0.0.1",
        "2130706433",
        "0x7f000001",
        "0177.0.0.1",
        "127.1",
        "1.2.3",
        "172.28.0.01",
        "999.28.0.1",
        "",
        "   ",
        "A" * 201,
    ]
    for value in invalid_ips:
        _assert_fuzz_case(value, "ip", False)

    invalid_cidrs = [
        "172.28.0.0/24",
        "172.28.0.0/26",
        "172.28.0.1/28",
        "172.28.0.1/27",
        "172.28.0.16/33",
        "172.28.0.16/abc",
        "172.28.0.16",
        "8.8.8.8/32",
        "172.28.0.2/32",
        "172.28.0.0/27",
        "172.28.0.224/27",
    ]
    for value in invalid_cidrs:
        _assert_fuzz_case(value, "cidr", False)

    invalid_urls = [
        "http://8.8.8.8/",
        "http://10.0.0.5/",
        "http://example.com/",
        "http://172.28.0.10@evil.com/",
        "http://172.28.0.10\\@evil.com/",
        "http://172.28.0.10:3000/#frag",
        "http://172.28.0.10:3000/ space",
        "http://１７２．２８．０．１０/",
        "http://127.0.0.1:8000/",
        "http://172.28.0.2:8080/",
        "ftp://172.28.0.10/",
        "http://172.28.0.10:99999/",
    ]
    for value in invalid_urls:
        _assert_fuzz_case(value, "url", False)
