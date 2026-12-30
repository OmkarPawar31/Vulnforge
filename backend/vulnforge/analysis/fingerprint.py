from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urlsplit

_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MULTI_SLASH = re.compile(r"/{2,}")
_REDACT = re.compile(
    r"(?i)(?P<key>[\"']?(?:set-cookie|cookie|authorization)[\"']?)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<val>\"[^\"]*\"|'[^']*'|[^\r\n,;\]}]+)"
)
_SECRET_KEYS = frozenset({"cookie", "set-cookie", "authorization"})


def clean_text(value: object, max_len: int = 2000) -> str:
    text = _CONTROL.sub("", str(value if value is not None else "")).strip()
    return text[:max_len]


def _redact_obj(value: object, depth: int = 0) -> object:
    if depth > 6:
        return clean_text(value, 500)
    if isinstance(value, dict):
        out: dict[str, object] = {}
        for k, v in list(value.items())[:50]:
            key = clean_text(k, 100)
            if key.lower() in _SECRET_KEYS:
                out[key] = "[REDACTED]"
            else:
                out[key] = _redact_obj(v, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [_redact_obj(v, depth + 1) for v in list(value)[:20]]
    if isinstance(value, str):
        return _REDACT.sub(lambda m: f"{m.group('key')}{m.group('sep')}[REDACTED]", value)
    return value


def redact(value: object, max_len: int = 2000) -> str:
    if isinstance(value, (dict, list, tuple)):
        prepared = json.dumps(_redact_obj(value), ensure_ascii=False, default=str)
    else:
        prepared = str(value if value is not None else "")
    prepared = _CONTROL.sub("", prepared)
    prepared = _REDACT.sub(lambda m: f"{m.group('key')}{m.group('sep')}[REDACTED]", prepared)
    return prepared.strip()[:max_len]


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


def path_only(url: str) -> str:
    try:
        parts = urlsplit(clean_text(url, 500))
    except ValueError:
        return "/"
    path = _MULTI_SLASH.sub("/", parts.path or "/")
    return path if path.startswith("/") else "/" + path


def _hash(prefix: str, parts: list[str]) -> str:
    raw = "|".join([prefix, *(clean_text(p, 500) for p in parts)]).encode("utf-8", errors="replace")
    return f"{prefix}_{hashlib.sha256(raw).hexdigest()[:20]}"


def cve_fingerprint(target_id: str, address: str, port: int, proto: str, cve_id: str) -> str:
    return _hash("cve", [target_id, address, str(port), proto.lower(), cve_id.upper()])


def web_fingerprint(target_id: str, plugin_id: str, method: str, url: str, parameter: str) -> str:
    return _hash(
        "web",
        [
            target_id,
            clean_text(plugin_id, 80),
            clean_text(method, 20).upper(),
            normalise_path(url),
            clean_text(parameter, 200),
        ],
    )
