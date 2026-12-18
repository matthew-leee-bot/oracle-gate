"""Small structured-result helpers shared by every gate runner."""

from __future__ import annotations

from typing import Any, Iterable


def violation(code: str, message: str, path: str = "") -> dict[str, Any]:
    """Create one deterministic, JSON-serializable violation record.

    Messages must never contain holdout payload values.  Callers are
    responsible for redacting secret material before constructing them.
    """

    item: dict[str, Any] = {"code": code, "message": message}
    if path:
        item["path"] = path
    return item


def gate_result(violations: Iterable[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    """Return the canonical ``{"passed": bool, "violations": [...]}`` shape."""

    items = list(violations)
    result: dict[str, Any] = {"passed": not items, "violations": items}
    result.update(extra)
    return result


def merge_results(*results: dict[str, Any]) -> dict[str, Any]:
    """Merge gate results while de-duplicating identical violations."""

    seen: set[tuple[str, str, str]] = set()
    merged: list[dict[str, Any]] = []
    for result in results:
        for item in result.get("violations", []):
            key = (
                str(item.get("code", "")),
                str(item.get("message", "")),
                str(item.get("path", "")),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(item)
    return gate_result(merged)


def has_code(result: dict[str, Any], code: str) -> bool:
    return any(item.get("code") == code for item in result.get("violations", []))


def codes(result: dict[str, Any]) -> set[str]:
    return {str(item.get("code", "")) for item in result.get("violations", [])}
