"""Allowlist-only Public Task Packet projection and Phase-A summary rendering."""

from __future__ import annotations

from typing import Any

from .constants import DEFAULT_BUDGETS


def _int_budget(config: dict[str, Any] | None, key: str) -> int:
    if isinstance(config, dict):
        budgets = config.get("budgets")
        if isinstance(budgets, dict) and isinstance(budgets.get(key), int):
            return budgets[key]
    value = DEFAULT_BUDGETS.get(key, 0)
    return value if isinstance(value, int) else 0


def project_public_packet(
    contract: dict[str, Any], config: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Project strictly public, allowlisted contract fields.

    Never includes ``private_oracle_a`` / ``private_oracle_b``, hashes, state,
    or any other private material.
    """

    packet = contract.get("public_packet")
    if not isinstance(packet, dict):
        packet = {}

    max_smoke = _int_budget(config, "max_public_smoke_examples")
    smoke_examples = [
        {
            "ac_id": example.get("ac_id"),
            "input": example.get("input"),
            "expect_summary": example.get("expect_summary"),
        }
        for example in packet.get("smoke_examples") or []
        if isinstance(example, dict)
    ][:max_smoke]

    acceptance_criteria = [
        {
            "id": ac.get("id"),
            "ac_kind": ac.get("ac_kind"),
            "description": ac.get("description"),
        }
        for ac in packet.get("acceptance_criteria") or []
        if isinstance(ac, dict)
    ]

    return {
        "schema_version": "1.0",
        "task_id": contract.get("task_id"),
        "target_repo": contract.get("target_repo"),
        "lane": contract.get("lane"),
        "change_type": contract.get("change_type"),
        "acceptance_criteria": acceptance_criteria,
        "interface_notes": packet.get("interface_notes") or "",
        "smoke_examples": smoke_examples,
    }


project_packet = project_public_packet
project_task_packet = project_public_packet


def _cell(value: Any) -> str:
    if value is None:
        return ""
    return str(value).replace("|", "\\|").replace("\n", " ").strip()


def _short(value: Any, limit: int = 90) -> str:
    text = _cell(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def render_packet_markdown(
    contract: dict[str, Any], config: dict[str, Any] | None = None
) -> str:
    packet = project_public_packet(contract, config)
    lines = [
        f"# Task {_cell(packet.get('task_id'))}",
        "",
        f"- **Target repo:** `{_cell(packet.get('target_repo'))}`",
        f"- **Lane:** `{_cell(packet.get('lane'))}`",
        f"- **Change type:** `{_cell(packet.get('change_type'))}`",
        "",
        "## Acceptance criteria",
        "",
        "| ID | Kind | Description |",
        "|---|---|---|",
    ]
    for ac in packet["acceptance_criteria"]:
        lines.append(
            f"| {_cell(ac.get('id'))} | {_cell(ac.get('ac_kind'))} | {_short(ac.get('description'), 240)} |"
        )
    lines.extend(["", "## Interface notes", "", packet["interface_notes"] or "_(none)_"])
    lines.extend(["", "## Smoke examples", ""])
    if packet["smoke_examples"]:
        for index, example in enumerate(packet["smoke_examples"], start=1):
            lines.append(
                f"{index}. **{_cell(example.get('ac_id'))}** — "
                f"`{_short(example.get('input'), 160)}` → "
                f"{_short(example.get('expect_summary'), 200)}"
            )
    else:
        lines.append("_(none)_")
    lines.append("")
    return "\n".join(lines)


def render_phase_a_summary(contract: dict[str, Any]) -> str:
    """Render the compact Phase-A Owner skim table (includes private rows)."""

    acs = [
        ac
        for ac in (contract.get("public_packet") or {}).get("acceptance_criteria")
        or []
        if isinstance(ac, dict)
    ]
    ac_by_id = {ac.get("id"): ac for ac in acs}
    concrete: list[dict[str, Any]] = []
    properties: list[dict[str, Any]] = []
    for oracle_key in ("private_oracle_a", "private_oracle_b"):
        oracle = contract.get(oracle_key)
        if not isinstance(oracle, dict):
            continue
        for case in oracle.get("concrete_cases") or []:
            if isinstance(case, dict):
                concrete.append({"oracle": oracle_key, **case})
        for prop in oracle.get("property_generators") or []:
            if isinstance(prop, dict):
                properties.append({"oracle": oracle_key, **prop})

    lines = [
        f"# Phase A contract summary — {_cell(contract.get('task_id'))}",
        "",
        (
            f"`{_cell(contract.get('target_repo'))}` · lane `{_cell(contract.get('lane'))}` · "
            f"change_type `{_cell(contract.get('change_type'))}` · "
            f"{len(acs)} ACs · {len(concrete)} concrete · {len(properties)} properties"
        ),
        "",
        "| AC | Kind | Row | Seam | Category | Invariant | Red proof |",
        "|---|---|---|---|---|---|---|",
    ]
    rows = 0
    for case in concrete:
        ac = ac_by_id.get(case.get("ac_id"), {})
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(case.get("ac_id")),
                    _cell(ac.get("ac_kind")),
                    _cell(case.get("id")),
                    _cell(case.get("seam")),
                    _short(case.get("category"), 32),
                    _short(case.get("invariant"), 40),
                    _cell(case.get("red_proof_mode")),
                ]
            )
            + " |"
        )
        rows += 1
    for prop in properties:
        ac = ac_by_id.get(prop.get("ac_id"), {})
        lines.append(
            "| "
            + " | ".join(
                [
                    _cell(prop.get("ac_id")),
                    _cell(ac.get("ac_kind")),
                    _cell(prop.get("id")),
                    _cell(prop.get("seam")),
                    _short(prop.get("category"), 32),
                    _short(prop.get("invariant"), 40),
                    "property",
                ]
            )
            + " |"
        )
        rows += 1

    if rows == 0:
        lines.append("| — | — | — | — | — | — | — |")
    lines.extend(["", "## AC descriptions", ""])
    for ac in acs:
        lines.append(
            f"- **{_cell(ac.get('id'))}** ({_cell(ac.get('ac_kind'))}): {_short(ac.get('description'), 140)}"
        )
    lines.append("")
    return "\n".join(lines)
