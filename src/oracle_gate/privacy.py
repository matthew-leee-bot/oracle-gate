"""Contrastive Overlap Linter and Sanitizer Leak Guard (SPEC.md §2.3, §4.3.1).

Only *secret value tokens* are extracted:

* hidden concrete input leaf values,
* hidden-row IDs (``concrete_cases[].id`` / ``property_generators[].id``),
* undisclosed expected-output leaf values,
* Digital Twin scenario parameter values.

Endpoint paths, HTTP methods, JSON field names, booleans, standard HTTP status
codes, single-digit integers and terms/bounds already declared in
``public_packet.interface_notes`` / ``smoke_examples`` are explicitly exempt.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Iterable, Iterator

from .constants import HTTP_METHODS, STANDARD_HTTP_STATUS_CODES
from .results import violation
from .yaml_io import canonical_json

PRIVACY_CODE = "PRIVACY_BOUNDARY_VIOLATION"
LEAK_GUARD_CODE = "SANITIZER_LEAK_GUARD_TRIPPED"

_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
_NUMBER_RE = re.compile(r"[0-9]+(?:\.[0-9]+)?")
_SHA_RE = re.compile(r"^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
_HEX_ISH_RE = re.compile(r"^(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
_BOUNDARY_BEFORE = r"(?<![A-Za-z0-9])"
_BOUNDARY_AFTER = r"(?![A-Za-z0-9])"
_NUM_BOUNDARY_BEFORE = r"(?<![A-Za-z0-9])(?<!\d\.)"
_NUM_BOUNDARY_AFTER = r"(?![A-Za-z0-9])(?!\.\d)"
_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\ufeff]")

_METHODS_UPPER = {method.upper() for method in HTTP_METHODS}
_STATUS_CODES = set(STANDARD_HTTP_STATUS_CODES)

_SKIP_EXPECT_KEYS = frozenset(
    {
        "db_views",
        "twin_assertions",
    }
)
_SKIP_DB_VIEW_KEYS = frozenset({"service", "view", "order_by"})


def _normalize_token(value: Any) -> str | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        return format(value, ".15g")
    if isinstance(value, str):
        text = value.strip()
        return text or None
    return None


def _iter_json_leaves(value: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], Any]]:
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _iter_json_leaves(item, (*path, str(key)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _iter_json_leaves(item, (*path, str(index)))
    else:
        yield path, value


def _iter_expect_leaves(
    value: Any, path: tuple[str, ...] = ()
) -> Iterator[tuple[tuple[str, ...], Any]]:
    if isinstance(value, dict):
        if set(value) == {"expr"}:
            return
        for key, item in value.items():
            if key in _SKIP_EXPECT_KEYS:
                if key == "db_views" and isinstance(item, list):
                    for index, assertion in enumerate(item):
                        if not isinstance(assertion, dict):
                            continue
                        for sub_key, sub_value in assertion.items():
                            if sub_key in _SKIP_DB_VIEW_KEYS:
                                continue
                            yield from _iter_json_leaves(
                                sub_value, (*path, str(key), str(index), str(sub_key))
                            )
                continue
            yield from _iter_expect_leaves(item, (*path, str(key)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _iter_expect_leaves(item, (*path, str(index)))
    else:
        yield path, value


def _iter_smoke_leaves(value: Any) -> Iterator[Any]:
    if isinstance(value, dict):
        for item in value.values():
            yield from _iter_smoke_leaves(item)
    elif isinstance(value, list):
        for item in value:
            yield from _iter_smoke_leaves(item)
    else:
        yield value


def _declared_terms_from_text(text: str) -> set[str]:
    terms: set[str] = set()
    for match in _WORD_RE.findall(text or ""):
        terms.add(match.casefold())
    for match in _NUMBER_RE.findall(text or ""):
        terms.add(match.casefold())
        try:
            terms.add(str(int(float(match))))
        except ValueError:
            pass
    return terms


def _interface_terms(contract: dict[str, Any]) -> set[str]:
    packet = contract.get("public_packet")
    if not isinstance(packet, dict):
        return set()
    return _declared_terms_from_text(str(packet.get("interface_notes") or ""))


def _smoke_input_terms(contract: dict[str, Any]) -> set[str]:
    terms: set[str] = set()
    packet = contract.get("public_packet")
    if not isinstance(packet, dict):
        return terms
    for example in packet.get("smoke_examples") or []:
        if not isinstance(example, dict):
            continue
        for leaf in _iter_smoke_leaves(example.get("input")):
            token = _normalize_token(leaf)
            if token:
                terms.add(token.casefold())
                terms |= _declared_terms_from_text(token)
    return terms


def _declared_terms(contract: dict[str, Any]) -> set[str]:
    terms: set[str] = set()
    packet = contract.get("public_packet")
    if not isinstance(packet, dict):
        return terms
    terms |= _declared_terms_from_text(str(packet.get("interface_notes") or ""))
    for example in packet.get("smoke_examples") or []:
        if not isinstance(example, dict):
            continue
        for leaf in _iter_smoke_leaves(example.get("input")):
            token = _normalize_token(leaf)
            if token:
                terms.add(token.casefold())
                terms |= _declared_terms_from_text(token)
        terms |= _declared_terms_from_text(str(example.get("expect_summary") or ""))
    return terms


def _global_exempt(value: Any) -> bool:
    if isinstance(value, bool) or value is None:
        return True
    if isinstance(value, int):
        return 0 <= value <= 9 or value in _STATUS_CODES
    if isinstance(value, float):
        if value.is_integer():
            integer = int(value)
            return 0 <= integer <= 9 or integer in _STATUS_CODES
        return False
    if not isinstance(value, str):
        return True
    text = value.strip()
    if not text:
        return True
    if len(text) < 2:
        return True
    upper = text.upper()
    if upper in _METHODS_UPPER:
        return True
    if text.startswith(("/", "http://", "https://", "ws://", "wss://")):
        return True
    if text.startswith("$"):
        return True
    if text.casefold() in {"true", "false", "null", "none"}:
        return True
    if _SHA_RE.match(text):
        return True
    if re.fullmatch(r"[0-9]+", text):
        number = int(text)
        return 0 <= number <= 9 or number in _STATUS_CODES
    return False


def _declared_exempt(token_text: str, declared: set[str]) -> bool:
    folded = token_text.casefold()
    if folded in declared:
        return True
    try:
        if str(int(float(token_text))).casefold() in declared:
            return True
    except ValueError:
        pass
    return False


def _token_in_text(token_text: str, text: str) -> bool:
    cleaned = _ZERO_WIDTH_RE.sub("", text)
    escaped = re.escape(token_text)
    if _NUMBER_RE.fullmatch(token_text):
        pattern = _NUM_BOUNDARY_BEFORE + escaped + _NUM_BOUNDARY_AFTER
        return re.search(pattern, cleaned, flags=re.IGNORECASE) is not None
    if token_text.isalpha():
        # Pure alphabetic tokens (e.g. enum constants like "UNHEALTHY"):
        # - Case-insensitive against prose/exact/hyphenated tokens (word boundary incl. '_')
        # - Case-sensitive inside snake_case slugs so SPEC §4.1's canonical
        #   invariant "trip_unhealthy_above_error_ratio_floor" does not false-trip on
        #   uppercase enum "UNHEALTHY", while exact-case embedded secrets still trip.
        prose_pat = r"(?<![A-Za-z0-9_])" + escaped + r"(?![A-Za-z0-9_])"
        if re.search(prose_pat, cleaned, flags=re.IGNORECASE) is not None:
            return True
        snake_pat = _BOUNDARY_BEFORE + escaped + _BOUNDARY_AFTER
        return re.search(snake_pat, cleaned) is not None
    pattern = _BOUNDARY_BEFORE + escaped + _BOUNDARY_AFTER
    return re.search(pattern, cleaned, flags=re.IGNORECASE) is not None


def _fingerprint(token_text: str) -> str:
    return hashlib.sha256(token_text.encode("utf-8")).hexdigest()[:12]


def _add_finding(
    findings: list[dict[str, Any]],
    seen: set[tuple[str, str, str]],
    path: str,
    message: str,
    token_text: str,
) -> None:
    fingerprint = _fingerprint(token_text)
    key = (PRIVACY_CODE, path, fingerprint)
    if key in seen:
        return
    seen.add(key)
    item = violation(PRIVACY_CODE, message, path)
    item["token_fingerprint"] = fingerprint
    findings.append(item)


def _concrete_input_tokens(case: dict[str, Any]) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    for _path, leaf in _iter_json_leaves(case.get("input")):
        text = _normalize_token(leaf)
        if text and not _global_exempt(leaf):
            tokens.append((text, "input"))
    scenario = case.get("twin_scenario")
    scenarios = scenario if isinstance(scenario, list) else ([scenario] if isinstance(scenario, dict) else [])
    for item in scenarios:
        if isinstance(item, dict):
            for _path, leaf in _iter_json_leaves(item.get("params")):
                text = _normalize_token(leaf)
                if text and not _global_exempt(leaf):
                    tokens.append((text, "twin_param"))
    return tokens


def _concrete_expect_tokens(case: dict[str, Any]) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    for _path, leaf in _iter_expect_leaves(case.get("expect")):
        text = _normalize_token(leaf)
        if text and not _global_exempt(leaf):
            tokens.append((text, "expected"))
    return tokens


_PROP_GEN_SECRET_KEYS = frozenset(
    {"values", "choices", "enum", "pattern", "string_pattern", "dataset_ref", "const", "literal"}
)


def _property_generator_tokens(prop: dict[str, Any]) -> list[tuple[str, str]]:
    """Extract hidden value literals from property_generators (P1-3)."""

    tokens: list[tuple[str, str]] = []
    generators = prop.get("generators")
    if isinstance(generators, dict):
        for gen_spec in generators.values():
            if not isinstance(gen_spec, dict):
                continue
            for key, value in gen_spec.items():
                if key not in _PROP_GEN_SECRET_KEYS:
                    continue
                for _path, leaf in _iter_json_leaves(value):
                    text = _normalize_token(leaf)
                    if text and not _global_exempt(leaf):
                        tokens.append((text, "property_generator"))

    for template_key in ("request_template", "input_template"):
        template = prop.get(template_key)
        if isinstance(template, dict):
            for _path, leaf in _iter_json_leaves(template):
                text = _normalize_token(leaf)
                if text and not _global_exempt(leaf):
                    tokens.append((text, "property_template"))

    postconditions = prop.get("postconditions")
    if isinstance(postconditions, list):
        for cond in postconditions:
            if not isinstance(cond, dict):
                continue
            rhs = cond.get("rhs")
            if isinstance(rhs, dict) and set(rhs) == {"expr"}:
                continue
            for _path, leaf in _iter_json_leaves(rhs):
                text = _normalize_token(leaf)
                if text and not _global_exempt(leaf):
                    tokens.append((text, "property_postcondition"))

    return tokens


def _oracle_rows(
    contract: dict[str, Any], key: str
) -> Iterator[tuple[str, int, dict[str, Any]]]:
    oracle = contract.get(key)
    if not isinstance(oracle, dict):
        return
    for index, case in enumerate(oracle.get("concrete_cases") or []):
        if isinstance(case, dict):
            yield "concrete", index, case
    for index, prop in enumerate(oracle.get("property_generators") or []):
        if isinstance(prop, dict):
            yield "property", index, prop


def extract_hidden_row_ids(contract: dict[str, Any]) -> list[tuple[str, str]]:
    """Return ``[(row_id, source_path)]`` for every hidden case/property row."""

    rows: list[tuple[str, str]] = []
    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        oracle = contract.get(oracle_key)
        if not isinstance(oracle, dict):
            continue
        for kind, index, row in _oracle_rows(contract, oracle_key):
            row_id = row.get("id")
            if isinstance(row_id, str) and row_id:
                rows.append((row_id, f"/{oracle_key}/{kind}s/{index}/id"))
    return rows


def is_public_exempt_value(value: Any) -> bool:
    """True for boolean, method, path/URL, status-code and single-digit values."""

    return _global_exempt(value)


def extract_public_exempt_terms(contract: dict[str, Any]) -> set[str]:
    """Terms/bounds already declared in interface_notes or smoke examples."""

    return _declared_terms(contract)


def extract_secret_tokens(
    contract: dict[str, Any],
    *,
    declared_exempt: bool = True,
    include_ids: bool = True,
) -> set[str]:
    """Extract secret token strings for the contrastive / sanitizer guards."""

    declared = _declared_terms(contract) if declared_exempt else set()
    tokens: set[str] = set()
    if include_ids:
        for row_id, _path in extract_hidden_row_ids(contract):
            if not _global_exempt(row_id) and not _declared_exempt(row_id, declared):
                tokens.add(row_id)
    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        oracle = contract.get(oracle_key)
        if not isinstance(oracle, dict):
            continue
        for kind, _index, row in _oracle_rows(contract, oracle_key):
            if kind == "concrete":
                candidates = [
                    *_concrete_input_tokens(row),
                    *_concrete_expect_tokens(row),
                ]
            else:
                candidates = _property_generator_tokens(row)
            for text, _source in candidates:
                if _declared_exempt(text, declared):
                    continue
                tokens.add(text)
    return tokens


def lint_contract_privacy(contract: dict[str, Any]) -> list[dict[str, Any]]:
    """Run the full Contrastive Overlap Linter over one contract."""

    if not isinstance(contract, dict):
        return []
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    packet = contract.get("public_packet")
    if not isinstance(packet, dict):
        return findings
    serialized_packet = canonical_json(packet)
    declared = _declared_terms(contract)
    interface_declared = _interface_terms(contract)
    smoke_input_declared = interface_declared | _smoke_input_terms(contract)

    # (a) Hidden-row IDs must never appear anywhere in the public packet.
    for row_id, _source in extract_hidden_row_ids(contract):
        if _token_in_text(row_id, serialized_packet):
            _add_finding(
                findings,
                seen,
                "/public_packet",
                "hidden holdout row identifier appears in public_packet",
                row_id,
            )

    # (b) Secret value tokens must not leak into AC descriptions or public slugs.
    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        oracle = contract.get(oracle_key)
        if not isinstance(oracle, dict):
            continue
        for kind, index, row in _oracle_rows(contract, oracle_key):
            if kind == "concrete":
                secret_items = [
                    *_concrete_input_tokens(row),
                    *_concrete_expect_tokens(row),
                ]
            else:
                secret_items = _property_generator_tokens(row)
            for token_text, source in secret_items:
                if _declared_exempt(token_text, declared):
                    continue
                for ac_index, ac in enumerate(packet.get("acceptance_criteria") or []):
                    if not isinstance(ac, dict):
                        continue
                    description = ac.get("description")
                    if not isinstance(description, str):
                        continue
                    if _token_in_text(token_text, description):
                        ac_id = ac.get("id", "?")
                        _add_finding(
                            findings,
                            seen,
                            f"/public_packet/acceptance_criteria/{ac_index}/description",
                            f"secret {source} token from {oracle_key} row {index} appears in the description of {ac_id}",
                            token_text,
                        )
                for slug_field in ("category", "invariant", "seam"):
                    slug_val = row.get(slug_field)
                    if isinstance(slug_val, str) and _token_in_text(token_text, slug_val):
                        _add_finding(
                            findings,
                            seen,
                            f"/{oracle_key}/{kind}s/{index}/{slug_field}",
                            f"secret {source} token leaks into public-emitted {slug_field} slug",
                            token_text,
                        )

    # (c) A hidden concrete case must not duplicate a public smoke example.
    smoke_tokens: list[set[str]] = []
    for example in packet.get("smoke_examples") or []:
        if not isinstance(example, dict):
            continue
        values: set[str] = set()
        for leaf in _iter_smoke_leaves(example.get("input")):
            text = _normalize_token(leaf)
            if text:
                values.add(text.casefold())
        smoke_tokens.append(values)

    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        oracle = contract.get(oracle_key)
        if not isinstance(oracle, dict):
            continue
        for index, case in enumerate(oracle.get("concrete_cases") or []):
            if not isinstance(case, dict):
                continue
            # Smoke-declared terms are intentionally NOT exempt here: an exact
            # smoke-copy is the tautology this rule exists to catch.
            hidden = {
                text.casefold()
                for text, _source in _concrete_input_tokens(case)
                if not _declared_exempt(text, interface_declared)
            }
            if not hidden:
                continue
            for smoke_values in smoke_tokens:
                if hidden.issubset(smoke_values):
                    _add_finding(
                        findings,
                        seen,
                        f"/{oracle_key}/concrete_cases/{index}/input",
                        "hidden concrete case duplicates a public smoke example",
                        case.get("id", f"row-{index}") or f"row-{index}",
                    )
                    break

    # (d) Undisclosed expected outputs / secret tokens must not leak into a
    # smoke example's public expect_summary.
    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        oracle = contract.get(oracle_key)
        if not isinstance(oracle, dict):
            continue
        for kind, index, row in _oracle_rows(contract, oracle_key):
            if kind == "concrete":
                secret_items = [
                    *_concrete_input_tokens(row),
                    *_concrete_expect_tokens(row),
                ]
            else:
                secret_items = _property_generator_tokens(row)
            for token_text, source in secret_items:
                if _declared_exempt(token_text, smoke_input_declared):
                    continue
                for example_index, example in enumerate(packet.get("smoke_examples") or []):
                    if not isinstance(example, dict):
                        continue
                    summary = example.get("expect_summary")
                    if isinstance(summary, str) and _token_in_text(token_text, summary):
                        _add_finding(
                            findings,
                            seen,
                            f"/public_packet/smoke_examples/{example_index}/expect_summary",
                            f"secret {source} token from {oracle_key} row {index} appears in a public smoke expectation",
                            token_text,
                        )

    return findings


def _iter_public_strings(
    value: Any, path: tuple[str, ...] = ()
) -> Iterator[tuple[tuple[str, ...], str]]:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"schema_version", "external_id"}:
                continue
            if key.endswith("_sha") or key.endswith("_sha256") or "sha256" in key:
                continue
            yield from _iter_public_strings(item, (*path, str(key)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _iter_public_strings(item, (*path, str(index)))
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            return
        if _HEX_ISH_RE.match(text):
            return
        yield path, text


def check_sanitizer_leak(
    public_payload: Any,
    secret_tokens: Iterable[str],
    exempt_tokens: Iterable[str] = (),
) -> list[dict[str, Any]]:
    """Scan serialized public Check Run strings for secret-token leaks."""

    exempt = {str(item).casefold() for item in exempt_tokens if str(item).strip()}
    secrets: list[str] = []
    seen_tokens: set[str] = set()
    for token in secret_tokens:
        text = str(token).strip()
        if not text or text.casefold() in exempt:
            continue
        if _HEX_ISH_RE.match(text) or len(text) < 2:
            continue
        if text.casefold() in seen_tokens:
            continue
        seen_tokens.add(text.casefold())
        secrets.append(text)

    findings: list[dict[str, Any]] = []
    for parts, text in _iter_public_strings(public_payload):
        path = "/" + "/".join(parts) if parts else ""
        for token in secrets:
            if _token_in_text(token, text):
                item = violation(
                    LEAK_GUARD_CODE,
                    "a secret token leaked into a public Check Run field",
                    path,
                )
                item["token_fingerprint"] = _fingerprint(token)
                findings.append(item)
                break
    return findings
