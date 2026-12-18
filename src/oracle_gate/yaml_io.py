"""Strict YAML / JSON I/O and canonical hashing.

The harness feeds declarative YAML.  PyYAML silently keeps the last value of a
duplicate mapping key, which is a fail-open security bug for contracts,
configs and state ledgers.  Every loader in this module rejects duplicate keys.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from typing import Any

import yaml


class StrictLoadError(ValueError):
    """Raised when a document is not safe, unambiguous declarative data."""


class DuplicateKeyError(StrictLoadError):
    """Raised when a YAML or JSON mapping repeats a key."""


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys at every mapping depth."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False):  # type: ignore[override]
        seen: set[Any] = set()
        for key_node, _value_node in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                key = self.construct_object(key_node, deep=deep)
                try:
                    duplicate = key in seen
                except TypeError as exc:  # unhashable key -> unsafe declarative data
                    raise StrictLoadError("unhashable mapping key") from exc
                if duplicate:
                    raise DuplicateKeyError(
                        f"duplicate key {key!r} at line {key_node.start_mark.line + 1}"
                    )
                seen.add(key)
            else:
                raise StrictLoadError("non-scalar mapping keys are not permitted")
        return super().construct_mapping(node, deep=deep)


def load_yaml_text(text: str) -> Any:
    """Parse YAML text with duplicate-key rejection and safe construction."""

    try:
        return yaml.load(text, Loader=_UniqueKeySafeLoader)
    except DuplicateKeyError:
        raise
    except yaml.YAMLError as exc:
        raise StrictLoadError(f"invalid YAML: {exc}") from exc


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate key {key!r}")
        result[key] = value
    return result


def load_json_text(text: str) -> Any:
    """Parse JSON text rejecting duplicate object keys."""

    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_json_object,
            parse_constant=_reject_constant,
        )
    except DuplicateKeyError:
        raise
    except json.JSONDecodeError as exc:
        raise StrictLoadError(f"invalid JSON: {exc}") from exc


def _reject_constant(value: str) -> Any:
    raise StrictLoadError(f"non-finite JSON number is not permitted: {value}")


def read_bytes(path: str | pathlib.Path) -> bytes:
    return pathlib.Path(path).read_bytes()


def decode_text(data: bytes, *, path: str | pathlib.Path = "<bytes>") -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise StrictLoadError(f"{path}: not valid UTF-8") from exc


def load_yaml_file(path: str | pathlib.Path) -> Any:
    path = pathlib.Path(path)
    return load_yaml_text(decode_text(path.read_bytes(), path=path))


def load_json_file(path: str | pathlib.Path) -> Any:
    path = pathlib.Path(path)
    return load_json_text(decode_text(path.read_bytes(), path=path))


def load_structured_file(path: str | pathlib.Path) -> Any:
    """Load a JSON or YAML file, choosing by suffix (JSON is valid YAML too)."""

    path = pathlib.Path(path)
    data = path.read_bytes()
    text = decode_text(data, path=path)
    if path.suffix.lower() == ".json":
        return load_json_text(text)
    return load_yaml_text(text)


def canonical_json(data: Any) -> str:
    """Serialize to deterministic canonical JSON (UTF-8, sorted keys, no spaces)."""

    return json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# Explicit alias for callers that hash raw contract bytes.
sha256_raw = sha256_bytes


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def canonical_sha256(data: Any) -> str:
    """SHA-256 over canonical JSON bytes."""

    return sha256_text(canonical_json(data))


def dump_yaml(data: Any) -> str:
    """Dump deterministic, human-readable YAML (not security-sensitive)."""

    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=True)


def dump_json(data: Any, *, indent: int = 2) -> str:
    return json.dumps(data, indent=indent, ensure_ascii=False, sort_keys=False) + "\n"
