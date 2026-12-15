"""Minimal JSON-Schema validator (stdlib only) for the qrt-trust/1.0 evidence contracts.

Sections:
  1. Supported keyword subset (anything else is rejected, never silently ignored)
  2. Schema store + $ref resolution (cross-file, JSON-pointer)
  3. Recursive checker
  4. Public API: validate(), assert_valid(), check_schema_supported()
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"
SCHEMA_NAMES = (
    "run_metadata", "guest_event", "host_event", "vcpu_mapping", "sync_marker",
    "interval", "deadline_measurement", "attribution_result",
    "qualification_verdict", "evidence_completeness", "clock_alignment",
)

# --- 1. supported keywords --------------------------------------------------
_ANNOTATIONS = {"$schema", "$id", "title", "description", "$defs", "examples", "$comment"}
_ASSERTIONS = {
    "type", "enum", "const", "required", "properties", "additionalProperties", "items",
    "minItems", "minimum", "maximum", "minLength", "pattern", "$ref",
    "oneOf", "anyOf", "allOf", "if", "then", "else",
}


class SchemaError(Exception):
    """The schema itself uses something this validator does not implement."""


# --- 2. store / refs ----------------------------------------------------------
_store: dict[str, dict] = {}


def load_store(schema_dir: Path = SCHEMA_DIR) -> dict[str, dict]:
    if not _store:
        for p in sorted(schema_dir.glob("*.schema.json")):
            _store[p.name] = json.loads(p.read_text(encoding="utf-8"))
    return _store


def _resolve(ref: str, doc: str) -> tuple[Any, str]:
    fname, _, pointer = ref.partition("#")
    fname = fname or doc
    store = load_store()
    if fname not in store:
        raise SchemaError(f"unknown schema file in $ref: {ref}")
    node: Any = store[fname]
    for part in [p for p in pointer.split("/") if p]:
        node = node[part.replace("~1", "/").replace("~0", "~")]
    return node, fname


# --- 3. checker ---------------------------------------------------------------
def _is_type(v: Any, t: str) -> bool:
    if t == "object":
        return isinstance(v, dict)
    if t == "array":
        return isinstance(v, list)
    if t == "string":
        return isinstance(v, str)
    if t == "boolean":
        return isinstance(v, bool)
    if t == "null":
        return v is None
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    raise SchemaError(f"unsupported type {t}")


def _check(inst: Any, sch: Any, doc: str, path: str, errs: list[str]) -> None:
    if sch is True:
        return
    if sch is False:
        errs.append(f"{path}: not allowed")
        return
    for k in sch:
        if k not in _ANNOTATIONS and k not in _ASSERTIONS:
            raise SchemaError(f"unsupported keyword {k!r}")
    if "$ref" in sch:
        sub, subdoc = _resolve(sch["$ref"], doc)
        _check(inst, sub, subdoc, path, errs)
    if "type" in sch:
        types = sch["type"] if isinstance(sch["type"], list) else [sch["type"]]
        if not any(_is_type(inst, t) for t in types):
            errs.append(f"{path}: expected type {types}, got {type(inst).__name__}")
            return
    if "const" in sch and not (inst == sch["const"] and type(inst) is type(sch["const"])):
        errs.append(f"{path}: expected const {sch['const']!r}")
    if "enum" in sch and inst not in sch["enum"]:
        errs.append(f"{path}: {inst!r} not in {sch['enum']}")
    if isinstance(inst, str):
        if "minLength" in sch and len(inst) < sch["minLength"]:
            errs.append(f"{path}: string shorter than {sch['minLength']}")
        if "pattern" in sch and not re.search(sch["pattern"], inst):
            errs.append(f"{path}: does not match {sch['pattern']}")
    if _is_type(inst, "number"):
        if "minimum" in sch and inst < sch["minimum"]:
            errs.append(f"{path}: below minimum {sch['minimum']}")
        if "maximum" in sch and inst > sch["maximum"]:
            errs.append(f"{path}: above maximum {sch['maximum']}")
    if isinstance(inst, dict):
        for r in sch.get("required", []):
            if r not in inst:
                errs.append(f"{path}: missing required property {r!r}")
        props = sch.get("properties", {})
        for k, v in inst.items():
            if k in props:
                _check(v, props[k], doc, f"{path}.{k}", errs)
            elif "additionalProperties" in sch:
                _check(v, sch["additionalProperties"], doc, f"{path}.{k}", errs)
    if isinstance(inst, list):
        if "minItems" in sch and len(inst) < sch["minItems"]:
            errs.append(f"{path}: fewer than {sch['minItems']} items")
        if "items" in sch:
            for i, v in enumerate(inst):
                _check(v, sch["items"], doc, f"{path}[{i}]", errs)
    for key in ("allOf",):
        for sub in sch.get(key, []):
            _check(inst, sub, doc, path, errs)
    if "anyOf" in sch:
        if not any(_ok(inst, s, doc) for s in sch["anyOf"]):
            errs.append(f"{path}: matches none of anyOf")
    if "oneOf" in sch:
        n = sum(_ok(inst, s, doc) for s in sch["oneOf"])
        if n != 1:
            errs.append(f"{path}: matches {n} of oneOf branches (need exactly 1)")
    if "if" in sch:
        branch = "then" if _ok(inst, sch["if"], doc) else "else"
        if branch in sch:
            _check(inst, sch[branch], doc, path, errs)


def _ok(inst: Any, sch: Any, doc: str) -> bool:
    e: list[str] = []
    _check(inst, sch, doc, "$", e)
    return not e


# --- 4. public API -----------------------------------------------------------
def validate(instance: Any, name: str) -> list[str]:
    """Return a list of error strings ([] means valid) for schema `name` (e.g. 'guest_event')."""
    fname = f"{name}.schema.json"
    store = load_store()
    if fname not in store:
        raise SchemaError(f"unknown schema {name!r}")
    errs: list[str] = []
    _check(instance, store[fname], fname, "$", errs)
    return errs


def assert_valid(instance: Any, name: str) -> None:
    errs = validate(instance, name)
    if errs:
        raise ValueError(f"{name} invalid: " + "; ".join(errs[:8]))


def check_schema_supported() -> list[str]:
    """Walk all schema files; report keywords this validator would reject."""
    bad: list[str] = []

    def walk(node: Any, where: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                if where.endswith(("/properties", "/$defs")):
                    walk(v, f"{where}/{k}")  # k is a user name, not a keyword
                    continue
                if k not in _ANNOTATIONS and k not in _ASSERTIONS:
                    bad.append(f"{where}: unsupported keyword {k!r}")
                walk(v, f"{where}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{where}[{i}]")

    for fname, doc in load_store().items():
        walk(doc, fname)
    return bad
