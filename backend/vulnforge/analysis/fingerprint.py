from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MULTI_SLASH = re.compile(r"/{2,}")
_REDACT = re.compile(
    r"(?i)(?P<key>\b(?:set-cookie|cookie|authorization)\b)\s*[:=]\s*(?P<val>\"[^\"]*\"|'[^']*'|[^\r\n;,}]+)",
)


def clean_text(value: object, max_len: int = 2000) -> str:
    text = _CONTROL.sub("", str(value if value is not None else "")).strip()
    return text[:max_len]


def redact(value: object, max_len: int = 2000) -> str:
    text = clean_text(value, max_len=max_len * 4)
    return _REDACT.sub(lambda m: f"{m.group('key')}: [REDACTED]", text)[:max_len]


def normalise_path(url: str) -> str:
    try:
        parts = urlsplit(clean_text(url, 500))
    except ValueError:
        return "/"
    scheme = parts.scheme.lower()
    host = parts.hostname.lower() if parts.hostname else ""
    port = f":{parts.port}" if parts.port else ""
    path = _MULTI_SLASH.sub("/", parts.path or "/")
    if not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{host}{port}{path}" if scheme and host else path


def _hash(prefix: str, parts: list[str]) -> str:
    raw = "|".join([prefix, *(clean_text(p, 500) for p in parts)]).encode("utf-8", errors="replace")
    return f"{prefix}_{hashlib.sha256(raw).hexdigest()[:20]}"


def cve_fingerprint(
    target_id: str, address: str, port: int, proto: str, cve_id: str
) -> str:
    return _hash("cve", [target_id, address, str(port), proto.lower(), cve_id.upper()])


def web_fingerprint(
    target_id: str, plugin_id: str, method: str, url: str, parameter: str
) -> str:
    return _hash(
        "web",
        [target_id, clean_text(plugin_id, 80), clean_text(method, 20).upper(), normalise_path(url), clean_text(parameter, 200)],
    )
