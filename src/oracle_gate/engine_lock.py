"""Owner-promoted ``engine.lock`` loader and fail-closed validator.

Implements SPEC.md §7.1(2) and §7.2 M2: ``ORACLE_REPO/engine.lock`` pins the
promoted ``oracle-gate`` commit SHA (and optional container image digest).
Every validation failure -- missing file, schema mismatch, unpromoted status,
``null``/non-40-hex/all-zeros SHA, or missing promoter -- fails closed.
"""

from __future__ import annotations

import pathlib
import re
from typing import Any

from .results import gate_result, violation
from .schemas import validate_schema
from .yaml_io import StrictLoadError, load_structured_file

ZERO_SHA = "0" * 40
ZERO_DIGEST = "sha256:" + ("0" * 64)
_HEX40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class EngineLockError(ValueError):
    """Raised when ``engine.lock`` is missing, invalid, or unpromoted."""

    def __init__(self, code: str, message: str, violations: list[dict[str, Any]] | None = None):
        self.code = code
        self.violations = list(violations) if violations is not None else [violation(code, message)]
        super().__init__(f"{code}: {message}")


def is_valid_pinned_sha(value: Any) -> bool:
    """Return ``True`` iff ``value`` is a 40-char hex commit SHA and NOT all zeros."""

    if not isinstance(value, str):
        return False
    cleaned = value.strip()
    if not _HEX40_RE.match(cleaned):
        return False
    if cleaned == ZERO_SHA:
        return False
    return True


def validate_engine_lock(data: Any) -> dict[str, Any]:
    """Validate parsed ``engine.lock`` data fail-closed and return a gate result."""

    if not isinstance(data, dict):
        return gate_result(
            [violation("ENGINE_LOCK_INVALID", "engine.lock must be a YAML/JSON mapping")]
        )

    violations: list[dict[str, Any]] = []
    schema_res = validate_schema("engine-lock", data)
    for error in schema_res["errors"]:
        violations.append(
            violation(
                "ENGINE_LOCK_SCHEMA_INVALID",
                f"engine.lock schema error: {error['message']}",
                error["path"],
            )
        )

    status = data.get("status")
    if status != "promoted":
        violations.append(
            violation(
                "ENGINE_LOCK_NOT_PROMOTED",
                f"engine.lock status is {status!r}; expected 'promoted'",
                "/status",
            )
        )

    pinned_sha = data.get("pinned_sha")
    if not is_valid_pinned_sha(pinned_sha):
        if pinned_sha is None:
            detail = "engine.lock pinned_sha is null/missing"
        elif pinned_sha == ZERO_SHA:
            detail = "engine.lock pinned_sha must not be the all-zeros placeholder SHA"
        else:
            detail = "engine.lock pinned_sha must be a non-zero 40-character hex commit SHA"
        violations.append(violation("ENGINE_LOCK_INVALID_SHA", detail, "/pinned_sha"))

    promoted_by = data.get("promoted_by")
    if not isinstance(promoted_by, str) or not promoted_by.strip():
        violations.append(
            violation(
                "ENGINE_LOCK_MISSING_PROMOTER",
                "promoted engine.lock must declare a non-empty promoted_by owner login",
                "/promoted_by",
            )
        )

    digest = data.get("pinned_image_digest")
    if digest is not None:
        if (
            not isinstance(digest, str)
            or not _DIGEST_RE.match(digest)
            or digest == ZERO_DIGEST
        ):
            violations.append(
                violation(
                    "ENGINE_LOCK_INVALID_DIGEST",
                    "engine.lock pinned_image_digest must be a non-zero sha256:<64-hex> digest",
                    "/pinned_image_digest",
                )
            )

    normalized_sha = pinned_sha.strip().lower() if is_valid_pinned_sha(pinned_sha) else None
    return gate_result(
        violations,
        engine_repo=data.get("engine_repo") if isinstance(data.get("engine_repo"), str) else None,
        status=status,
        pinned_sha=normalized_sha,
        pinned_image_digest=digest if isinstance(digest, str) else None,
        promoted_by=promoted_by.strip() if isinstance(promoted_by, str) and promoted_by.strip() else None,
    )


def load_engine_lock(path: str | pathlib.Path) -> dict[str, Any]:
    """Read and validate an ``engine.lock`` file, raising ``EngineLockError`` fail-closed."""

    target = pathlib.Path(path)
    if not target.is_file():
        raise EngineLockError(
            "ENGINE_LOCK_NOT_FOUND",
            f"engine.lock file {str(target)!r} does not exist",
        )
    try:
        data = load_structured_file(target)
    except (OSError, StrictLoadError) as exc:
        raise EngineLockError(
            "ENGINE_LOCK_INVALID",
            f"could not parse engine.lock {str(target)!r}: {exc}",
        ) from exc

    result = validate_engine_lock(data)
    if not result["passed"]:
        first = result["violations"][0]
        raise EngineLockError(
            str(first["code"]),
            str(first["message"]),
            result["violations"],
        )
    return {
        "schema_version": data["schema_version"],
        "engine_repo": result["engine_repo"],
        "status": result["status"],
        "pinned_sha": result["pinned_sha"],
        "pinned_image_digest": result["pinned_image_digest"],
        "promoted_by": result["promoted_by"],
    }
