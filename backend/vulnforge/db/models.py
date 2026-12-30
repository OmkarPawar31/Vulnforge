from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TargetKind(StrEnum):
    ip = "ip"
    cidr = "cidr"
    url = "url"


class Criticality(StrEnum):
    low = "low"
    medium = "medium"
    high = "high"


class ScanProfile(StrEnum):
    quick = "quick"
    standard = "standard"


class ScanStatus(StrEnum):
    queued = "queued"
    running = "running"
    scanned = "scanned"
    analysing = "analysing"
    completed = "completed"
    failed = "failed"
    cancelled = "cancelled"


class CoverageStatus(StrEnum):
    pending = "pending"
    complete = "complete"
    partial = "partial"
    skipped = "skipped"
    failed = "failed"


class FindingKind(StrEnum):
    cve_match = "cve_match"
    web_alert = "web_alert"


class FindingState(StrEnum):
    suspected = "suspected"
    validated = "validated"
    false_positive = "false_positive"
    resolved = "resolved"


class Severity(StrEnum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class _Base(BaseModel):
    model_config = ConfigDict(extra="allow")


class TargetModel(_Base):
    target_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=120)
    kind: TargetKind
    value: str = Field(min_length=1, max_length=200)
    addresses: list[str] = Field(default_factory=list, max_length=32)
    tags: list[str] = Field(default_factory=list)
    criticality: Criticality = Criticality.medium
    active: bool
    created_at: datetime | None = None
    updated_at: datetime | None = None


class ScanJobModel(_Base):
    scan_id: str = Field(min_length=1, max_length=128)
    target_id: str = Field(min_length=1, max_length=128)
    profile: ScanProfile
    web: bool = False
    active_web: bool = False
    status: ScanStatus
    cancel_requested: bool = False
    coverage: dict[str, CoverageStatus] | None = None
    parent_scan_id: str | None = Field(default=None, max_length=128)
    error: str | None = Field(default=None, max_length=500)
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None


class FindingModel(_Base):
    finding_id: str | None = Field(default=None, max_length=128)
    target_id: str = Field(min_length=1, max_length=128)
    fingerprint: str = Field(min_length=1, max_length=128)
    kind: FindingKind
    title: str = Field(min_length=1, max_length=300)
    severity: Severity
    state: FindingState
    state_history: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    first_seen_scan: str | None = Field(default=None, max_length=128)
    last_seen_scan: str | None = Field(default=None, max_length=128)
    evidence: Any = None
    remediation: str | None = None
    references: list[str] = Field(default_factory=list, max_length=5)


MODEL_BY_COLLECTION = {
    "targets": TargetModel,
    "scan_jobs": ScanJobModel,
    "findings": FindingModel,
}

_BSON_SIMPLE = {
    "string": "string",
    "boolean": "bool",
    "object": "object",
    "array": "array",
}


def _convert_node(node: dict[str, Any], defs: dict[str, Any], depth: int = 0) -> dict[str, Any]:
    if depth > 12:
        return {}
    if "$ref" in node:
        ref_name = str(node["$ref"]).rsplit("/", 1)[-1]
        target = defs.get(ref_name, {})
        return _convert_node(dict(target), defs, depth + 1)
    if "anyOf" in node:
        variants = [_convert_node(v, defs, depth + 1) for v in node["anyOf"] if isinstance(v, dict)]
        bson_types: list[str] = []
        has_null = False
        enum_vals: list[Any] | None = None
        for v in variants:
            bt = v.get("bsonType")
            vals = bt if isinstance(bt, list) else ([bt] if bt else [])
            for x in vals:
                if x == "null":
                    has_null = True
                elif x not in bson_types:
                    bson_types.append(x)
            if "enum" in v and enum_vals is None:
                enum_vals = list(v["enum"])
        out: dict[str, Any] = {}
        final_types = list(bson_types)
        if has_null and "null" not in final_types:
            final_types.append("null")
        if final_types:
            out["bsonType"] = final_types if len(final_types) > 1 else final_types[0]
        else:
            out["bsonType"] = "null" if has_null else ["object", "null"]
        if enum_vals is not None:
            if has_null and None not in enum_vals:
                enum_vals.append(None)
            out["enum"] = enum_vals
        return out
    out = {}
    t = node.get("type")
    if t == "null":
        return {"bsonType": "null"}
    if node.get("format") == "date-time":
        out["bsonType"] = ["date", "null"] if node.get("nullable") else "date"
    elif t == "integer":
        out["bsonType"] = ["int", "long", "double"]
    elif t == "number":
        out["bsonType"] = ["double", "int", "long"]
    elif t in _BSON_SIMPLE:
        out["bsonType"] = _BSON_SIMPLE[t]
    elif isinstance(t, list):
        out["bsonType"] = [_BSON_SIMPLE.get(x, x) for x in t]
    if "enum" in node:
        out["enum"] = list(node["enum"])
    for src, dst in (
        ("minLength", "minLength"),
        ("maxLength", "maxLength"),
        ("minimum", "minimum"),
        ("maximum", "maximum"),
        ("minItems", "minItems"),
        ("maxItems", "maxItems"),
    ):
        if src in node:
            out[dst] = node[src]
    if t == "object":
        out["additionalProperties"] = True
        props = node.get("properties")
        if isinstance(props, dict):
            out["properties"] = {
                k: _convert_node(v, defs, depth + 1)
                for k, v in props.items()
                if isinstance(v, dict)
            }
        req = node.get("required")
        if isinstance(req, list):
            out["required"] = list(req)
    if t == "array" and isinstance(node.get("items"), dict):
        item_schema = _convert_node(node["items"], defs, depth + 1)
        if item_schema.get("bsonType") == "string" or item_schema.get("enum"):
            out["items"] = item_schema
    return out


def mongo_validator_for(model: type[BaseModel]) -> dict[str, Any]:
    raw = model.model_json_schema()
    defs = raw.get("$defs") or {}
    schema = _convert_node(raw, defs)
    schema["additionalProperties"] = True
    return schema


def validator_doc_for(model: type[BaseModel]) -> dict[str, Any]:
    return {
        "$jsonSchema": mongo_validator_for(model),
        "validationLevel": "moderate",
        "validationAction": "error",
    }
