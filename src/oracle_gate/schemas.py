"""Offline JSON Schema registry and validator.

All schemas live in the installed package and are wired into a
``referencing.Registry`` keyed by their absolute ``$id``.  Validation therefore
never performs network I/O, even when a schema uses ``$ref``.
"""

from __future__ import annotations

import json
import pathlib
from functools import lru_cache
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

SCHEMA_DIR = pathlib.Path(__file__).resolve().parent / "schemas"
SCHEMA_SUFFIX = ".schema.json"


def schema_files() -> list[pathlib.Path]:
    return sorted(SCHEMA_DIR.glob(f"*{SCHEMA_SUFFIX}"))


def _load_schemas() -> dict[str, dict[str, Any]]:
    schemas: dict[str, dict[str, Any]] = {}
    for path in schema_files():
        data = json.loads(path.read_text(encoding="utf-8"))
        schema_id = data.get("$id")
        if not isinstance(schema_id, str) or not schema_id:
            raise RuntimeError(f"schema {path.name} is missing a string $id")
        schemas[path.name] = data
    return schemas


SCHEMAS: dict[str, dict[str, Any]] = _load_schemas()


def _build_registry() -> Registry:
    resources = [
        (
            schema["$id"],
            Resource.from_contents(schema, default_specification=DRAFT202012),
        )
        for schema in SCHEMAS.values()
    ]
    return Registry().with_resources(resources)


REGISTRY: Registry = _build_registry()


def normalize_schema_name(name: str) -> str:
    """Accept ``contract``, ``contract.schema`` or ``contract.schema.json``."""

    candidate = name.strip()
    if candidate in SCHEMAS:
        return candidate
    if candidate.endswith(".schema"):
        candidate = f"{candidate}.json"
    elif not candidate.endswith(SCHEMA_SUFFIX):
        candidate = f"{candidate}{SCHEMA_SUFFIX}"
    if candidate in SCHEMAS:
        return candidate
    # Also allow the full $id URI.
    for filename, schema in SCHEMAS.items():
        if schema.get("$id") == name:
            return filename
    raise KeyError(f"unknown schema {name!r}; available: {sorted(SCHEMAS)}")


def load_schema(name: str) -> dict[str, Any]:
    return SCHEMAS[normalize_schema_name(name)]


@lru_cache(maxsize=None)
def _validator(name: str) -> Draft202012Validator:
    filename = normalize_schema_name(name)
    return Draft202012Validator(
        SCHEMAS[filename],
        registry=REGISTRY,
        format_checker=FormatChecker(),
    )


def _json_pointer(parts: list[Any]) -> str:
    if not parts:
        return ""
    escaped = [str(part).replace("~", "~0").replace("/", "~1") for part in parts]
    return "/" + "/".join(escaped)


def validate_schema(name: str, data: Any) -> dict[str, Any]:
    """Validate ``data`` and return structured, deterministic errors.

    Shape::

        {"valid": bool,
         "errors": [{"path": "/acceptance_criteria/0",
                     "schema_path": "/properties/...",
                     "validator": "required",
                     "message": "..."}]}
    """

    validator = _validator(name)
    errors: list[dict[str, Any]] = []
    for error in sorted(
        validator.iter_errors(data),
        key=lambda exc: (list(exc.absolute_path), list(exc.absolute_schema_path)),
    ):
        errors.append(
            {
                "path": _json_pointer(list(error.absolute_path)),
                "schema_path": _json_pointer(list(error.absolute_schema_path)),
                "validator": str(error.validator),
                "message": error.message,
            }
        )
    return {"valid": not errors, "errors": errors}


def is_valid(name: str, data: Any) -> bool:
    return bool(validate_schema(name, data)["valid"])


def available_schemas() -> list[str]:
    return sorted(SCHEMAS)
