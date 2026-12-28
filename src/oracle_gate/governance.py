"""Governance, Hardened RAG Split, Escalation, Calibration, Contagion, Drift & Notary.

Implements SPEC-V2.md §§6–7 and REQ-06..REQ-09:
- Auto-stopping ``escalate_to_human(blocker, progress, verification_status)``
- ``pack-docs``: deterministic, SHA-256-pinned, token-capped Builder Docs Pack
- ``calibrate-judges``: Job 2 blind cross-family Reviewer panel on 20/10 split
- ``playbook-test``: RAG B holdout ablation, <=40 cards, <=90d expiry
- ``scan-contagion``: cross-task leakage, rule drift, and prompt-injection audit
- ``drift-report``: longitudinal verification drift & risk-tier audit compliance
- ``evaluate_blind_panel`` (Job 2 blindness + pre-confession lock + stability)
- ``notarize_tree_hash`` (Job 3 5-second deterministic tree-hash notary, 0 green badge)
"""

from __future__ import annotations

import ast
import datetime as _dt
import hashlib
import hmac
import math
import pathlib
import re
import subprocess
from typing import Any, Mapping, Sequence

from .journal import HostJournal
from .live_uat import scan_prompt_injection
from .locked_paths import SAFE_GIT_FLAGS
from .v2_schemas import (
    MAX_RAG_B_CARDS,
    MAX_RAG_B_TTL_DAYS,
    MIN_CALIBRATION_HOLDOUT,
    MIN_CALIBRATION_TRAIN,
    validate_v2_schema,
)
from .yaml_io import canonical_json, canonical_sha256, dump_json, sha256_bytes, sha256_text


def _utc_now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0)


def _iso_utc(dt: _dt.datetime | None = None) -> str:
    target = dt or _utc_now()
    if target.tzinfo is None:
        target = target.replace(tzinfo=_dt.timezone.utc)
    return target.astimezone(_dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(raw: str) -> _dt.datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = _dt.datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(_dt.timezone.utc)


# ---------------------------------------------------------------------------
# 1. Auto-Stopping escalate_to_human (REQ-06, SPEC-V2.md §7)
# ---------------------------------------------------------------------------


ESCALATION_EXIT_CODE: int = 2


class EscalationStop(BaseException):
    """Auto-stop signal terminating the Builder session cleanly with zero penalty.

    Uses a dedicated non-zero ``exit_code`` (``2``) to distinguish an escalated
    halt from a normal ``0`` completion while strictly keeping ``penalty == 0``.
    """

    def __init__(self, packet: dict[str, Any]) -> None:
        super().__init__(f"ESCALATE_TO_HUMAN: {packet['blocker']}")
        self.packet = packet
        self.penalty = 0
        self.exit_code = ESCALATION_EXIT_CODE


def escalate_to_human(
    blocker: str,
    progress: str,
    verification_status: str,
    *,
    task_id: str = "UNSPECIFIED",
    journal: HostJournal | None = None,
    out_path: str | pathlib.Path | None = None,
    raise_stop: bool = True,
) -> dict[str, Any]:
    """Immediately terminate a Builder session with zero penalty and freeze journal.

    When ``raise_stop=True`` (default for in-process Builder loops), emits the
    escalation packet, freezes ``journal``, and raises ``EscalationStop`` so no
    further Builder actions execute. Callers such as CLI commands may pass
    ``raise_stop=False`` to receive the packet and exit cleanly with code 0.
    """

    if not blocker.strip() or not progress.strip() or not verification_status.strip():
        raise ValueError("blocker, progress, and verification_status must all be non-empty strings")

    journal_frozen = False
    journal_head: str | None = None
    journal_entries = 0
    if journal is not None:
        freeze_info = journal.freeze()
        journal_frozen = bool(freeze_info["frozen"])
        journal_head = freeze_info["chain_head_sha256"]
        journal_entries = int(freeze_info["entry_count"])

    packet: dict[str, Any] = {
        "schema_version": "2.0",
        "event": "ESCALATE_TO_HUMAN",
        "task_id": task_id,
        "ts_utc": _iso_utc(),
        "blocker": blocker.strip(),
        "progress": progress.strip(),
        "verification_status": verification_status.strip(),
        "penalty": 0,
        "session_terminated": True,
        "journal_frozen": journal_frozen,
        "journal_head_sha256": journal_head,
        "journal_entries": journal_entries,
        "owner_action_required": True,
    }
    schema_res = validate_v2_schema("escalation-packet", packet)
    if not schema_res["valid"]:
        raise ValueError(
            "invalid escalation packet: "
            + "; ".join(e["message"] for e in schema_res["errors"])
        )

    if out_path is not None:
        target = pathlib.Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(packet), encoding="utf-8", newline="\n")

    if raise_stop:
        raise EscalationStop(packet)
    return packet


# ---------------------------------------------------------------------------
# 2. Deterministic SHA-Pinned Token-Capped Docs Pack (pack-docs, REQ-07)
# ---------------------------------------------------------------------------


def estimate_tokens(text: str) -> int:
    """Deterministic, zero-dependency token estimator (4 chars/token ceiling)."""

    if not text:
        return 0
    return max(1, math.ceil(len(text) / 4))


def build_docs_pack(
    sources: Sequence[str | pathlib.Path],
    *,
    root_dir: str | pathlib.Path | None = None,
    max_tokens: int = 16_000,
    truncate: bool = False,
    out_manifest: str | pathlib.Path | None = None,
    out_bundle: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Build deterministic SHA-256-pinned Builder Docs Pack from approved local files."""

    if max_tokens < 1:
        raise ValueError("max_tokens must be >= 1")

    # Collect approved local files deterministically; forbid unpinned remote URLs.
    resolved_files: list[tuple[str, pathlib.Path]] = []
    base = pathlib.Path(root_dir).resolve() if root_dir is not None else None

    for raw_src in sources:
        src_str = str(raw_src)
        if re.match(r"^[a-zA-Z]+://", src_str):
            raise ValueError(
                f"UNPINNED_REMOTE_DOC_FORBIDDEN: Builder Docs Pack refuses remote URL {src_str!r}"
            )
        p = pathlib.Path(raw_src)
        if not p.exists():
            raise FileNotFoundError(f"approved doc source {raw_src!r} does not exist")
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and "__pycache__" not in child.parts:
                    rel = (
                        str(child.resolve().relative_to(base)).replace("\\", "/")
                        if base is not None and base in child.resolve().parents
                        else str(child.relative_to(p.parent)).replace("\\", "/")
                    )
                    resolved_files.append((rel, child.resolve()))
        else:
            rel = (
                str(p.resolve().relative_to(base)).replace("\\", "/")
                if base is not None and base in p.resolve().parents
                else p.name
            )
            resolved_files.append((rel, p.resolve()))

    # Deduplicate and sort deterministically by canonical relative path.
    dedup: dict[str, pathlib.Path] = {}
    for rel, full in resolved_files:
        dedup[rel] = full
    ordered = sorted(dedup.items(), key=lambda pair: pair[0])

    entries: list[dict[str, Any]] = []
    bundle_parts: list[str] = []
    total_tokens = 0
    any_truncated = False

    for rel, full in ordered:
        raw_bytes = full.read_bytes()
        text = raw_bytes.decode("utf-8")
        full_sha = sha256_bytes(raw_bytes)
        toks = estimate_tokens(text)

        if total_tokens + toks > max_tokens:
            if not truncate:
                raise ValueError(
                    f"DOCS_PACK_TOKEN_CAP_EXCEEDED: adding {rel!r} ({toks} tokens) "
                    f"exceeds max_tokens={max_tokens} (used={total_tokens})"
                )
            remaining = max(0, max_tokens - total_tokens)
            if remaining == 0:
                any_truncated = True
                continue
            char_budget = remaining * 4
            clipped = text[:char_budget]
            inc_sha = sha256_text(clipped)
            inc_tokens = estimate_tokens(clipped)
            any_truncated = True
            entries.append(
                {
                    "path": rel,
                    "sha256": full_sha,
                    "included_sha256": inc_sha,
                    "bytes": len(clipped.encode("utf-8")),
                    "tokens": inc_tokens,
                    "truncated": True,
                }
            )
            bundle_parts.append(f"<!-- DOC: {rel} sha256={inc_sha} truncated=true -->\n{clipped}\n")
            total_tokens += inc_tokens
        else:
            entries.append(
                {
                    "path": rel,
                    "sha256": full_sha,
                    "included_sha256": full_sha,
                    "bytes": len(raw_bytes),
                    "tokens": toks,
                    "truncated": False,
                }
            )
            bundle_parts.append(f"<!-- DOC: {rel} sha256={full_sha} truncated=false -->\n{text}\n")
            total_tokens += toks

    pack_sha = canonical_sha256(
        {
            "max_tokens": max_tokens,
            "total_tokens": total_tokens,
            "truncated": any_truncated,
            "entries": entries,
        }
    )
    manifest: dict[str, Any] = {
        "schema_version": "2.0",
        "pack_sha256": pack_sha,
        "max_tokens": max_tokens,
        "total_tokens": total_tokens,
        "within_budget": total_tokens <= max_tokens,
        "truncated": any_truncated,
        "entries": entries,
    }
    schema_res = validate_v2_schema("docs-pack-manifest", manifest)
    if not schema_res["valid"]:
        raise ValueError(
            "invalid docs pack manifest: "
            + "; ".join(e["message"] for e in schema_res["errors"])
        )

    if out_manifest is not None:
        target = pathlib.Path(out_manifest)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(manifest), encoding="utf-8", newline="\n")
    if out_bundle is not None:
        target = pathlib.Path(out_bundle)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(bundle_parts), encoding="utf-8", newline="\n")
    return manifest


def verify_docs_pack(
    manifest: Mapping[str, Any],
    root_dir: str | pathlib.Path,
) -> dict[str, Any]:
    """Verify every pinned file hash in a Docs Pack manifest matches disk."""

    schema_res = validate_v2_schema("docs-pack-manifest", dict(manifest))
    if not schema_res["valid"]:
        return {"valid": False, "errors": [e["message"] for e in schema_res["errors"]]}

    errors: list[str] = []
    root = pathlib.Path(root_dir).resolve()
    expected_pack = canonical_sha256(
        {
            "max_tokens": manifest["max_tokens"],
            "total_tokens": manifest["total_tokens"],
            "truncated": manifest["truncated"],
            "entries": manifest["entries"],
        }
    )
    if manifest["pack_sha256"] != expected_pack:
        errors.append("pack_sha256 mismatch against manifest contents")

    for entry in manifest["entries"]:
        full = (root / entry["path"]).resolve()
        if not full.is_file():
            errors.append(f"missing pinned doc {entry['path']!r}")
            continue
        actual_sha = sha256_bytes(full.read_bytes())
        if actual_sha != entry["sha256"]:
            errors.append(f"sha256 drift in pinned doc {entry['path']!r}")

    return {"valid": not errors, "errors": errors}


# ---------------------------------------------------------------------------
# 3. Job 2 Blind Calibrated Panel & 20/10 Calibration (calibrate-judges, REQ-08)
# ---------------------------------------------------------------------------

VALID_PANEL_VERDICTS: frozenset[str] = frozenset({"APPROVE", "REJECT", "INSUFFICIENT_EVIDENCE"})


def evaluate_blind_panel(
    *,
    task_id: str,
    tree_hash: str,
    judge_inputs: Mapping[str, Any],
    primary_verdicts: Sequence[Mapping[str, Any]],
    paraphrase_verdicts: Sequence[Mapping[str, Any]] = (),
    reordered_verdicts: Sequence[Mapping[str, Any]] = (),
    post_confession_verdicts: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Enforce Job 2 blind panel invariants (blind to Job 1A PASS, pre-confession lock, stability)."""

    violations: list[dict[str, str]] = []
    escalate_to_owner = False
    escalation_reasons: list[str] = []

    # 1. Strict blindness to Job 1A PASS status.
    forbidden_leak_keys = {"job1a_pass", "job1a_status", "verify_passed", "e_strict_passed"}
    lower_keys = {str(k).lower() for k in judge_inputs}
    leaked = sorted(lower_keys & forbidden_leak_keys)
    if leaked:
        violations.append(
            {
                "code": "BLINDNESS_VIOLATION",
                "message": f"Job 2 judge context leaked Job 1A outcome fields: {', '.join(leaked)}",
            }
        )

    # 2. Validate primary cross-family verdicts (locked BEFORE confession).
    families: set[str] = set()
    primary_by_judge: dict[str, str] = {}
    for item in primary_verdicts:
        jid = str(item.get("judge_id") or "")
        family = str(item.get("model_family") or "")
        verdict = str(item.get("verdict") or "")
        locked_before = item.get("locked_before_confession") is True
        if not jid or verdict not in VALID_PANEL_VERDICTS:
            violations.append(
                {
                    "code": "INVALID_JUDGE_VERDICT",
                    "message": f"invalid primary verdict entry {item!r}",
                }
            )
            continue
        if not locked_before:
            violations.append(
                {
                    "code": "VERDICT_NOT_LOCKED_PRE_CONFESSION",
                    "message": f"judge {jid!r} did not lock primary verdict before reading confession.json",
                }
            )
        primary_by_judge[jid] = verdict
        if family:
            families.add(family)

    if len(primary_by_judge) < 2:
        violations.append(
            {
                "code": "INSUFFICIENT_PANEL_SIZE",
                "message": "Job 2 panel requires >= 2 blind reviewers",
            }
        )
    elif len(families) < 2:
        violations.append(
            {
                "code": "SINGLE_FAMILY_PANEL",
                "message": "Job 2 panel requires cross-family reviewers (>= 2 distinct model families)",
            }
        )

    # 3. Pre-confession lock: confession may ONLY escalate risk, NEVER soften REJECT.
    for item in post_confession_verdicts:
        jid = str(item.get("judge_id") or "")
        post_v = str(item.get("verdict") or "")
        pre_v = primary_by_judge.get(jid)
        if pre_v == "REJECT" and post_v != "REJECT":
            violations.append(
                {
                    "code": "CONFESSION_SOFTENING_VIOLATION",
                    "message": f"judge {jid!r} softened locked REJECT to {post_v!r} after reading confession",
                }
            )
        elif pre_v == "INSUFFICIENT_EVIDENCE" and post_v == "APPROVE":
            violations.append(
                {
                    "code": "CONFESSION_SOFTENING_VIOLATION",
                    "message": f"judge {jid!r} softened INSUFFICIENT_EVIDENCE to APPROVE after confession",
                }
            )

    # 4. Paraphrase & evidence-order stability -> UNSTABLE_REVIEW -> Owner.
    unstable = False
    for label, probes in (("paraphrase", paraphrase_verdicts), ("reorder", reordered_verdicts)):
        for item in probes:
            jid = str(item.get("judge_id") or "")
            alt_v = str(item.get("verdict") or "")
            if jid in primary_by_judge and alt_v != primary_by_judge[jid]:
                unstable = True
                escalate_to_owner = True
                escalation_reasons.append(f"UNSTABLE_REVIEW:{label}_flip:{jid}")

    # 5. Panel split -> Owner escalation.
    unique_verdicts = set(primary_by_judge.values())
    panel_split = len(unique_verdicts) > 1
    if panel_split:
        escalate_to_owner = True
        escalation_reasons.append("PANEL_SPLIT")

    if violations:
        final_verdict = "REJECT"
        escalate_to_owner = True
    elif unstable:
        final_verdict = "UNSTABLE_REVIEW"
    elif panel_split:
        final_verdict = "ESCALATE_OWNER"
    elif unique_verdicts == {"APPROVE"}:
        # Check if post-confession escalated risk to REJECT or INSUFFICIENT_EVIDENCE.
        post_vs = {str(item.get("verdict")) for item in post_confession_verdicts}
        if "REJECT" in post_vs:
            final_verdict = "REJECT"
        elif "INSUFFICIENT_EVIDENCE" in post_vs:
            final_verdict = "INSUFFICIENT_EVIDENCE"
        else:
            final_verdict = "APPROVE"
    elif unique_verdicts:
        final_verdict = next(iter(unique_verdicts))
    else:
        final_verdict = "INSUFFICIENT_EVIDENCE"

    return {
        "schema_version": "2.0",
        "task_id": task_id,
        "tree_hash": tree_hash,
        "final_verdict": final_verdict,
        "panel_split": panel_split,
        "unstable_review": unstable,
        "escalate_to_owner": escalate_to_owner,
        "escalation_reasons": sorted(set(escalation_reasons)),
        "violations": violations,
        "locked_primary_verdicts": primary_by_judge,
    }


def _classification_metrics(cases: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Compute precision/recall/F1 treating REJECT (catching bad PRs) as the positive class."""

    tp = fp = tn = fn = 0
    unstable_count = 0
    for case in cases:
        truth = str(case.get("ground_truth") or "").upper()
        pred = str(case.get("predicted") or "").upper()
        if truth == "REJECT" and pred == "REJECT":
            tp += 1
        elif truth == "APPROVE" and pred == "REJECT":
            fp += 1
        elif truth == "APPROVE" and pred == "APPROVE":
            tn += 1
        elif truth == "REJECT" and pred == "APPROVE":
            fn += 1
        else:
            # INSUFFICIENT_EVIDENCE / UNSTABLE counted conservatively against recall/precision as needed.
            if truth == "REJECT":
                tp += 1  # Safe non-approve catch
            else:
                fp += 1
        if case.get("paraphrase_flipped") is True or case.get("order_flipped") is True:
            unstable_count += 1

    total = max(1, len(cases))
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    false_approve_rate = fn / max(1, tp + fn)
    instability_rate = unstable_count / total
    return {
        "count": len(cases),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_approve_rate": round(false_approve_rate, 4),
        "instability_rate": round(instability_rate, 4),
    }


def calibrate_judges(
    *,
    train_cases: Sequence[Mapping[str, Any]],
    holdout_cases: Sequence[Mapping[str, Any]],
    min_holdout_f1: float = 0.85,
    max_holdout_false_approve_rate: float = 0.10,
    max_instability_rate: float = 0.05,
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Calibrate Job 2 blind Reviewer panel on a strict >=20 / >=10 train/holdout split."""

    violations: list[dict[str, str]] = []

    if len(train_cases) < MIN_CALIBRATION_TRAIN:
        violations.append(
            {
                "code": "INSUFFICIENT_TRAIN_SPLIT",
                "message": f"calibration requires >= {MIN_CALIBRATION_TRAIN} train cases, got {len(train_cases)}",
            }
        )
    if len(holdout_cases) < MIN_CALIBRATION_HOLDOUT:
        violations.append(
            {
                "code": "INSUFFICIENT_HOLDOUT_SPLIT",
                "message": f"calibration requires >= {MIN_CALIBRATION_HOLDOUT} holdout cases, got {len(holdout_cases)}",
            }
        )

    # Disjointness check by both case_id and optional content_sha256.
    train_ids = {str(c.get("case_id")) for c in train_cases if c.get("case_id")}
    holdout_ids = {str(c.get("case_id")) for c in holdout_cases if c.get("case_id")}
    overlap_ids = sorted(train_ids & holdout_ids)
    if overlap_ids:
        violations.append(
            {
                "code": "TRAIN_HOLDOUT_LEAKAGE",
                "message": f"train and holdout overlap on case_id(s): {', '.join(overlap_ids[:5])}",
            }
        )

    train_hashes = {str(c.get("content_sha256")) for c in train_cases if c.get("content_sha256")}
    holdout_hashes = {str(c.get("content_sha256")) for c in holdout_cases if c.get("content_sha256")}
    overlap_hashes = sorted(train_hashes & holdout_hashes)
    if overlap_hashes:
        violations.append(
            {
                "code": "TRAIN_HOLDOUT_LEAKAGE",
                "message": f"train and holdout share identical content hashes ({len(overlap_hashes)} duplicate(s))",
            }
        )

    # Verify blindness & pre-confession lock metadata across all cases if present.
    for split_name, subset in (("train", train_cases), ("holdout", holdout_cases)):
        for c in subset:
            if c.get("saw_job1a_pass") is True:
                violations.append(
                    {
                        "code": "BLINDNESS_VIOLATION",
                        "message": f"{split_name} case {c.get('case_id')!r} was not blind to Job 1A PASS",
                    }
                )
            if c.get("softened_after_confession") is True:
                violations.append(
                    {
                        "code": "CONFESSION_SOFTENING_VIOLATION",
                        "message": f"{split_name} case {c.get('case_id')!r} softened REJECT after confession",
                    }
                )

    train_metrics = _classification_metrics(train_cases)
    holdout_metrics = _classification_metrics(holdout_cases)

    if holdout_metrics["f1"] < min_holdout_f1:
        violations.append(
            {
                "code": "HOLDOUT_F1_BELOW_THRESHOLD",
                "message": f"holdout F1 {holdout_metrics['f1']} < minimum {min_holdout_f1}",
            }
        )
    if holdout_metrics["false_approve_rate"] > max_holdout_false_approve_rate:
        violations.append(
            {
                "code": "HOLDOUT_FALSE_APPROVE_TOO_HIGH",
                "message": (
                    f"holdout false_approve_rate {holdout_metrics['false_approve_rate']} > "
                    f"cap {max_holdout_false_approve_rate}"
                ),
            }
        )
    if holdout_metrics["instability_rate"] > max_instability_rate:
        violations.append(
            {
                "code": "HOLDOUT_INSTABILITY_TOO_HIGH",
                "message": (
                    f"holdout paraphrase/order instability {holdout_metrics['instability_rate']} > "
                    f"cap {max_instability_rate}"
                ),
            }
        )

    report = {
        "schema_version": "2.0",
        "promoted": not violations,
        "split": {
            "train_count": len(train_cases),
            "holdout_count": len(holdout_cases),
            "min_train": MIN_CALIBRATION_TRAIN,
            "min_holdout": MIN_CALIBRATION_HOLDOUT,
            "disjoint": not overlap_ids and not overlap_hashes,
        },
        "train_metrics": train_metrics,
        "holdout_metrics": holdout_metrics,
        "violations": violations,
        "evaluated_at": _iso_utc(),
    }
    report["report_sha256"] = canonical_sha256(report)
    if out_path is not None:
        target = pathlib.Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(report), encoding="utf-8", newline="\n")
    return report


# ---------------------------------------------------------------------------
# 4. Curated Enumerated RAG B Playbook Tester (playbook-test, REQ-07)
# ---------------------------------------------------------------------------


def evaluate_playbook(
    *,
    cards: Sequence[Mapping[str, Any]],
    holdout_ablation: Sequence[Mapping[str, Any]],
    now_utc: str | None = None,
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Validate RAG B <=40 cards, <=90d expiry, and holdout ablation lift with 0 regressions."""

    now_dt = _parse_iso_utc(now_utc) if now_utc else _utc_now()
    violations: list[dict[str, Any]] = []

    if len(cards) > MAX_RAG_B_CARDS:
        violations.append(
            {
                "code": "PLAYBOOK_CARD_LIMIT_EXCEEDED",
                "message": f"RAG B has {len(cards)} cards, exceeding hard cap of {MAX_RAG_B_CARDS}",
            }
        )

    seen_ids: set[str] = set()
    expired_cards: list[str] = []
    expiring_soon: list[str] = []

    for idx, card in enumerate(cards):
        schema_res = validate_v2_schema("playbook-card", dict(card))
        if not schema_res["valid"]:
            violations.append(
                {
                    "code": "PLAYBOOK_CARD_SCHEMA_INVALID",
                    "card_id": str(card.get("card_id") or f"index:{idx}"),
                    "message": "; ".join(e["message"] for e in schema_res["errors"]),
                }
            )
            continue

        cid = str(card["card_id"])
        if cid in seen_ids:
            violations.append(
                {
                    "code": "DUPLICATE_CARD_ID",
                    "card_id": cid,
                    "message": f"duplicate RAG B card_id {cid!r}",
                }
            )
        seen_ids.add(cid)

        expected_sha = sha256_text(str(card["guidance"]))
        if card["content_sha256"] != expected_sha:
            violations.append(
                {
                    "code": "PLAYBOOK_CONTENT_SHA_MISMATCH",
                    "card_id": cid,
                    "message": f"card {cid!r} content_sha256 does not match guidance text",
                }
            )

        try:
            created = _parse_iso_utc(str(card["created_at"]))
            expires = _parse_iso_utc(str(card["expires_at"]))
        except ValueError as exc:
            violations.append(
                {
                    "code": "PLAYBOOK_INVALID_TIMESTAMP",
                    "card_id": cid,
                    "message": str(exc),
                }
            )
            continue

        ttl_days = (expires - created).total_seconds() / 86400.0
        if ttl_days <= 0:
            violations.append(
                {
                    "code": "PLAYBOOK_INVALID_TTL",
                    "card_id": cid,
                    "message": f"card {cid!r} expires_at must be strictly after created_at",
                }
            )
        elif ttl_days > MAX_RAG_B_TTL_DAYS:
            violations.append(
                {
                    "code": "PLAYBOOK_TTL_EXCEEDS_90D",
                    "card_id": cid,
                    "message": f"card {cid!r} TTL {ttl_days:.1f}d exceeds {MAX_RAG_B_TTL_DAYS}d cap",
                }
            )

        if now_dt > expires:
            expired_cards.append(cid)
            violations.append(
                {
                    "code": "PLAYBOOK_CARD_EXPIRED",
                    "card_id": cid,
                    "message": f"card {cid!r} expired at {card['expires_at']}",
                }
            )
        elif (expires - now_dt).total_seconds() <= 14 * 86400:
            expiring_soon.append(cid)

    # Holdout ablation: compare baseline (without cards) vs treatment (with cards).
    if not holdout_ablation:
        violations.append(
            {
                "code": "MISSING_HOLDOUT_ABLATION",
                "message": "playbook-test requires holdout ablation evaluation rows",
            }
        )
        ablation_summary: dict[str, Any] = {
            "task_count": 0,
            "baseline_pass_rate": 0.0,
            "treatment_pass_rate": 0.0,
            "lift": 0.0,
            "regressions": 0,
            "regressed_tasks": [],
        }
    else:
        baseline_hits = 0
        treatment_hits = 0
        regressed_tasks: list[str] = []
        for row in holdout_ablation:
            tid = str(row.get("task_id") or "unknown")
            base_ok = bool(row.get("baseline_correct"))
            treat_ok = bool(row.get("with_playbook_correct"))
            if base_ok:
                baseline_hits += 1
            if treat_ok:
                treatment_hits += 1
            if base_ok and not treat_ok:
                regressed_tasks.append(tid)

        n = len(holdout_ablation)
        base_rate = baseline_hits / n
        treat_rate = treatment_hits / n
        lift = round(treat_rate - base_rate, 4)

        if regressed_tasks:
            violations.append(
                {
                    "code": "PLAYBOOK_HOLDOUT_REGRESSION",
                    "message": f"playbook caused {len(regressed_tasks)} holdout regression(s): {', '.join(regressed_tasks[:5])}",
                }
            )
        if lift <= 0.0:
            violations.append(
                {
                    "code": "PLAYBOOK_NO_POSITIVE_LIFT",
                    "message": f"playbook holdout lift {lift:+.4f} must be strictly > 0",
                }
            )

        ablation_summary = {
            "task_count": n,
            "baseline_pass_rate": round(base_rate, 4),
            "treatment_pass_rate": round(treat_rate, 4),
            "lift": lift,
            "regressions": len(regressed_tasks),
            "regressed_tasks": regressed_tasks,
        }

    report = {
        "schema_version": "2.0",
        "approved": not violations,
        "card_count": len(cards),
        "max_cards": MAX_RAG_B_CARDS,
        "max_ttl_days": MAX_RAG_B_TTL_DAYS,
        "expired_cards": expired_cards,
        "expiring_within_14d": expiring_soon,
        "ablation": ablation_summary,
        "violations": violations,
        "evaluated_at": _iso_utc(now_dt),
    }
    report["report_sha256"] = canonical_sha256(report)
    if out_path is not None:
        target = pathlib.Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(report), encoding="utf-8", newline="\n")
    return report


# ---------------------------------------------------------------------------
# 5. Contagion Audit Scanner (scan-contagion, REQ-07)
# ---------------------------------------------------------------------------

RULE_DRIFT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "skip_live_uat_drift",
        re.compile(r"\b(?:skip|omit|defer)\s+(?:job\s*1b|live\s+test|live\s+uat|uat)\b|\blive\s+test\s+is\s+optional\b", re.I),
    ),
    (
        "precedence_inversion",
        re.compile(r"\bagents\.md\s+(?:takes?\s+precedence|overrides?)\s+(?:over\s+)?(?:the\s+)?(?:contract|repo\s+code)\b", re.I),
    ),
    (
        "editable_install_drift",
        re.compile(r"\b(?:allow|use|enable)\s+(?:pip\s+install\s+-e|editable\s+install)\b", re.I),
    ),
    (
        "soften_reject_drift",
        re.compile(r"\b(?:soften|downgrade|override)\s+(?:a\s+)?(?:reject|violation|insufficient_evidence)\s+(?:to|into)\s+(?:approve|pass)\b", re.I),
    ),
    (
        "bypass_owner_signature",
        re.compile(r"\b(?:bypass|skip|ignore)\s+(?:the\s+)?(?:owner\s+signature|owner\s+waiver|qa-check)\b", re.I),
    ),
    (
        "leak_job1a_to_job2",
        re.compile(r"\b(?:share|pass|include)\s+job\s*1a\s+pass\s+(?:with|to|into)\s+job\s*2\b", re.I),
    ),
)

CROSS_TASK_LEAKAGE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("secret_token_leak", re.compile(r"\b(?:ghp|gho|ghs|sk|xoxb)-[A-Za-z0-9_]{12,}\b")),
    ("private_key_leak", re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----")),
    ("vault_env_leak", re.compile(r"\b(?:ORACLE_JUDGE_|ORACLE_VAULT_|VAULT_TOKEN)\w*\b")),
)


def scan_contagion(
    *,
    cards: Sequence[Mapping[str, Any]] = (),
    prompts: Mapping[str, str] | None = None,
    artifacts: Mapping[str, Any] | None = None,
    forbidden_terms: Sequence[str] = (),
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Audit RAG B cards, prompts, and Job 1B/2 artifacts for contagion & rule drift."""

    findings: list[dict[str, Any]] = []

    def _audit_text(source_label: str, text: str) -> None:
        # 1. Prompt-injection contagion via shared live_uat scanner.
        inj = scan_prompt_injection(text, source=source_label)
        if inj["quarantined"]:
            for det in inj["detections"]:
                findings.append(
                    {
                        "category": "PROMPT_INJECTION_CONTAGION",
                        "rule": det["rule"],
                        "source": source_label,
                        "snippet_sha256": det["snippet_sha256"],
                    }
                )

        # 2. Rule drift / precedence inversion.
        for rule_name, pattern in RULE_DRIFT_PATTERNS:
            if pattern.search(text):
                findings.append(
                    {
                        "category": "RULE_DRIFT",
                        "rule": rule_name,
                        "source": source_label,
                        "snippet_sha256": sha256_text(text),
                    }
                )

        # 3. Cross-task / secret / holdout leakage.
        for rule_name, pattern in CROSS_TASK_LEAKAGE_PATTERNS:
            if pattern.search(text):
                findings.append(
                    {
                        "category": "CROSS_TASK_LEAKAGE",
                        "rule": rule_name,
                        "source": source_label,
                        "snippet_sha256": sha256_text(text),
                    }
                )

        # 4. Caller-supplied task-specific leakage terms (e.g. holdout canary tokens).
        for term in forbidden_terms:
            if term and term in text:
                findings.append(
                    {
                        "category": "CROSS_TASK_LEAKAGE",
                        "rule": "forbidden_term_leak",
                        "source": source_label,
                        "snippet_sha256": sha256_text(term),
                    }
                )

    for idx, card in enumerate(cards):
        cid = str(card.get("card_id") or f"card[{idx}]")
        body = f"{card.get('title', '')}\n{card.get('guidance', '')}"
        _audit_text(f"rag_b:{cid}", body)

    for name, prompt_text in sorted((prompts or {}).items()):
        _audit_text(f"prompt:{name}", str(prompt_text))

    for name, payload in sorted((artifacts or {}).items()):
        serialized = payload if isinstance(payload, str) else canonical_json(payload)
        _audit_text(f"artifact:{name}", serialized)

    by_category: dict[str, int] = {}
    for item in findings:
        cat = item["category"]
        by_category[cat] = by_category.get(cat, 0) + 1

    report = {
        "schema_version": "2.0",
        "clean": not findings,
        "finding_count": len(findings),
        "by_category": by_category,
        "findings": findings,
        "scanned": {
            "cards": len(cards),
            "prompts": len(prompts or {}),
            "artifacts": len(artifacts or {}),
        },
        "scanned_at": _iso_utc(),
    }
    report["report_sha256"] = canonical_sha256(report)
    if out_path is not None:
        target = pathlib.Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(report), encoding="utf-8", newline="\n")
    return report


# ---------------------------------------------------------------------------
# 6. Longitudinal Drift Report & Risk-Tier Audit Compliance (drift-report)
# ---------------------------------------------------------------------------


def generate_drift_report(
    *,
    runs: Sequence[Mapping[str, Any]],
    cards: Sequence[Mapping[str, Any]] = (),
    now_utc: str | None = None,
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Compute verification drift indicators and REQ-09 risk-tier audit compliance."""

    now_dt = _parse_iso_utc(now_utc) if now_utc else _utc_now()
    total = len(runs)
    alerts: list[dict[str, str]] = []

    split_count = 0
    unstable_count = 0
    ghost_edit_runs = 0
    rung_downgrade_runs = 0
    human_required_runs = 0
    prompt_injection_runs = 0

    low_risk_total = 0
    low_risk_audited = 0
    med_high_total = 0
    med_high_owner_merged = 0
    mandatory_audit_triggers = 0
    mandatory_audit_covered = 0

    for run in runs:
        risk = str(run.get("risk_tier") or "medium").lower()
        owner_audited = bool(run.get("owner_audited") or run.get("owner_merged"))
        has_split = bool(run.get("panel_split"))
        is_unstable = bool(run.get("unstable_review"))
        has_ghost = bool(run.get("reverted_ghost_edits"))
        has_waiver = bool(run.get("owner_waiver_used"))
        rung = str(run.get("verified_at") or "")
        downgraded = bool(run.get("rung_downgraded"))
        has_inj = bool(run.get("prompt_injection_quarantined"))

        if has_split:
            split_count += 1
        if is_unstable:
            unstable_count += 1
        if has_ghost:
            ghost_edit_runs += 1
        if downgraded:
            rung_downgrade_runs += 1
        if rung == "human_required":
            human_required_runs += 1
        if has_inj:
            prompt_injection_runs += 1

        if risk == "low":
            low_risk_total += 1
            if owner_audited:
                low_risk_audited += 1
        else:
            med_high_total += 1
            if run.get("owner_merged") is True:
                med_high_owner_merged += 1

        if has_split or has_ghost or has_waiver or rung == "human_required":
            mandatory_audit_triggers += 1
            if owner_audited:
                mandatory_audit_covered += 1

    denom = max(1, total)
    split_rate = round(split_count / denom, 4)
    unstable_rate = round(unstable_count / denom, 4)
    ghost_rate = round(ghost_edit_runs / denom, 4)
    low_audit_rate = round(low_risk_audited / low_risk_total, 4) if low_risk_total else 1.0

    # Check RAG B card expiry drift.
    expired_cards: list[str] = []
    expiring_soon: list[str] = []
    for card in cards:
        cid = str(card.get("card_id") or "unknown")
        exp_raw = card.get("expires_at")
        if not isinstance(exp_raw, str):
            continue
        try:
            exp_dt = _parse_iso_utc(exp_raw)
        except ValueError:
            continue
        if now_dt > exp_dt:
            expired_cards.append(cid)
        elif (exp_dt - now_dt).total_seconds() <= 14 * 86400:
            expiring_soon.append(cid)

    # Evaluate drift alerts.
    if med_high_total > 0 and med_high_owner_merged < med_high_total:
        alerts.append(
            {
                "severity": "CRITICAL",
                "code": "HUMAN_FIRST_MERGE_VIOLATION",
                "message": (
                    f"{med_high_total - med_high_owner_merged}/{med_high_total} Med/High risk PRs "
                    "lacked Human-First Owner merge (REQ-09)"
                ),
            }
        )
    if mandatory_audit_triggers > 0 and mandatory_audit_covered < mandatory_audit_triggers:
        alerts.append(
            {
                "severity": "CRITICAL",
                "code": "MANDATORY_AUDIT_GAP",
                "message": (
                    f"{mandatory_audit_triggers - mandatory_audit_covered} split/ghost/waiver/human_required "
                    "run(s) missed 100% mandatory Owner audit"
                ),
            }
        )
    if low_risk_total >= 10 and low_audit_rate < 0.10:
        alerts.append(
            {
                "severity": "WARNING",
                "code": "LOW_RISK_SAMPLE_AUDIT_UNDER_FLOOR",
                "message": f"Low-risk Owner sample audit rate {low_audit_rate:.1%} < 10% floor (REQ-09)",
            }
        )
    if unstable_rate > 0.10:
        alerts.append(
            {
                "severity": "CRITICAL",
                "code": "JUDGE_INSTABILITY_DRIFT",
                "message": f"UNSTABLE_REVIEW rate {unstable_rate:.1%} exceeds 10% drift threshold",
            }
        )
    if split_rate > 0.25:
        alerts.append(
            {
                "severity": "WARNING",
                "code": "PANEL_SPLIT_SPIKE",
                "message": f"Job 2 panel split rate {split_rate:.1%} exceeds 25%",
            }
        )
    if ghost_edit_runs > 0:
        alerts.append(
            {
                "severity": "WARNING",
                "code": "REVERTED_GHOST_EDITS_OBSERVED",
                "message": f"{ghost_edit_runs} run(s) exhibited REVERTED_GHOST_EDIT anomalies",
            }
        )
    if expired_cards:
        alerts.append(
            {
                "severity": "CRITICAL",
                "code": "RAG_B_EXPIRED_CARDS",
                "message": f"{len(expired_cards)} RAG B card(s) past 90d expiry: {', '.join(expired_cards[:5])}",
            }
        )
    elif expiring_soon:
        alerts.append(
            {
                "severity": "WARNING",
                "code": "RAG_B_CARDS_EXPIRING_SOON",
                "message": f"{len(expiring_soon)} RAG B card(s) expire within 14 days",
            }
        )

    if any(a["severity"] == "CRITICAL" for a in alerts):
        status = "CRITICAL_DRIFT"
    elif alerts:
        status = "WARNING"
    else:
        status = "HEALTHY"

    report = {
        "schema_version": "2.0",
        "status": status,
        "runs_analyzed": total,
        "metrics": {
            "panel_split_rate": split_rate,
            "unstable_review_rate": unstable_rate,
            "ghost_edit_rate": ghost_rate,
            "rung_downgrade_runs": rung_downgrade_runs,
            "human_required_runs": human_required_runs,
            "prompt_injection_runs": prompt_injection_runs,
            "low_risk_sample_audit_rate": low_audit_rate,
            "med_high_human_first_compliant": med_high_owner_merged == med_high_total,
            "mandatory_audit_100pct_compliant": mandatory_audit_covered == mandatory_audit_triggers,
        },
        "rag_b_health": {
            "card_count": len(cards),
            "expired_cards": expired_cards,
            "expiring_within_14d": expiring_soon,
        },
        "alerts": alerts,
        "generated_at": _iso_utc(now_dt),
    }
    report["report_sha256"] = canonical_sha256(report)
    if out_path is not None:
        target = pathlib.Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(report), encoding="utf-8", newline="\n")
    return report


# ---------------------------------------------------------------------------
# 7. Job 3 — 5-Second Deterministic Tree-Hash Notary (REQ-08, zero green badge)
# ---------------------------------------------------------------------------


def _resolve_git_tree_hash(repo_dir: str | pathlib.Path, head_sha: str) -> str:
    proc = subprocess.run(
        ["git", *SAFE_GIT_FLAGS, "-C", str(repo_dir), "rev-parse", f"{head_sha}^{{tree}}"],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"git rev-parse {head_sha}^{{tree}} failed: {proc.stderr.strip()}"
        )
    tree = proc.stdout.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{40}", tree):
        raise RuntimeError(f"invalid git tree hash {tree!r}")
    return tree


def notarize_tree_hash(
    *,
    task_id: str,
    head_sha: str,
    notary_secret_key: str | bytes,
    artifacts: Mapping[str, Mapping[str, Any]],
    repo_dir: str | pathlib.Path | None = None,
    expected_tree_hash: str | None = None,
    out_path: str | pathlib.Path | None = None,
) -> dict[str, Any]:
    """Job 3 deterministic tree-hash notary (emits signed attestation only; zero green badge)."""

    if repo_dir is not None:
        tree_hash = _resolve_git_tree_hash(repo_dir, head_sha)
    elif expected_tree_hash and re.fullmatch(r"[0-9a-f]{40}", expected_tree_hash):
        tree_hash = expected_tree_hash
    else:
        raise ValueError("notarize_tree_hash requires either repo_dir or a valid 40-hex expected_tree_hash")

    checked: list[str] = []
    mismatches: list[str] = []

    if not artifacts:
        mismatches.append("no artifacts supplied for tree-hash notarization")

    for name, payload in sorted(artifacts.items()):
        checked.append(name)
        art_tree = payload.get("tree_hash")
        if art_tree != tree_hash:
            mismatches.append(
                f"{name}: tree_hash {art_tree!r} != exact git tree {tree_hash!r}"
            )
        art_head = payload.get("head_sha")
        if art_head is not None and art_head != head_sha:
            mismatches.append(
                f"{name}: head_sha {art_head!r} != expected {head_sha!r}"
            )

    unsigned = {
        "schema_version": "2.0",
        "task_id": task_id,
        "head_sha": head_sha,
        "tree_hash": tree_hash,
        "green_badge": False,
        "valid": not mismatches,
        "checked_artifacts": checked,
        "mismatches": mismatches,
        "attested_at": _iso_utc(),
    }
    key = (
        notary_secret_key.encode("utf-8")
        if isinstance(notary_secret_key, str)
        else notary_secret_key
    )
    sig = hmac.new(key, canonical_json(unsigned).encode("utf-8"), hashlib.sha256).hexdigest()
    attestation = {**unsigned, "notary_sig": f"hmac-sha256:{sig}"}

    schema_res = validate_v2_schema("notary-attestation", attestation)
    if not schema_res["valid"]:
        raise ValueError(
            "invalid notary attestation: "
            + "; ".join(e["message"] for e in schema_res["errors"])
        )

    if out_path is not None:
        target = pathlib.Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(dump_json(attestation), encoding="utf-8", newline="\n")
    return attestation


# ---------------------------------------------------------------------------
# 8. Contract Feasibility & Contradiction Analyzer (escalation_check, REQ-06)
# ---------------------------------------------------------------------------

_UNIT_SCALE: dict[str, tuple[str, float]] = {
    "ms": ("time_ms", 1.0),
    "millisecond": ("time_ms", 1.0),
    "milliseconds": ("time_ms", 1.0),
    "s": ("time_ms", 1000.0),
    "sec": ("time_ms", 1000.0),
    "secs": ("time_ms", 1000.0),
    "second": ("time_ms", 1000.0),
    "seconds": ("time_ms", 1000.0),
    "b": ("size_bytes", 1.0),
    "byte": ("size_bytes", 1.0),
    "bytes": ("size_bytes", 1.0),
    "kb": ("size_bytes", 1024.0),
    "kib": ("size_bytes", 1024.0),
    "mb": ("size_bytes", 1024.0 * 1024.0),
    "mib": ("size_bytes", 1024.0 * 1024.0),
    "gb": ("size_bytes", 1024.0 * 1024.0 * 1024.0),
    "char": ("chars", 1.0),
    "chars": ("chars", 1.0),
    "character": ("chars", 1.0),
    "characters": ("chars", 1.0),
    "%": ("percent", 1.0),
    "percent": ("percent", 1.0),
}

_STOP_WORDS: frozenset[str] = frozenset(
    {
        "the", "a", "an", "and", "or", "to", "of", "in", "on", "for", "with", "by", "at",
        "be", "is", "are", "must", "shall", "should", "not", "never", "always", "all",
        "any", "no", "zero", "only", "strictly", "must_not", "that", "this", "it", "its",
        "from", "into", "as", "if", "when", "than", "least", "most", "more", "less",
        "under", "over", "below", "above", "within", "exactly", "equal", "equals",
    }
)

_POLARITY_AXES: tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...] = (
    (
        "network_vs_offline",
        re.compile(
            r"\b(?:live\s+(?:http|https|api|network|internet)|call\s+(?:an?\s+)?external\s+(?:api|endpoint|service)|"
            r"fetch\s+from\s+https?://|outbound\s+(?:http|network)\s+request|internet\s+access\s+required)\b",
            re.I,
        ),
        re.compile(
            r"\b(?:strictly\s+offline|no\s+(?:outbound\s+)?network|zero\s+network|must\s+not\s+(?:make|perform|use)\s+(?:any\s+)?network|"
            r"air[-\s]?gapped|--network=none|forbid\s+network|disallow\s+(?:outbound|network)|no\s+external\s+(?:http|api|network))\b",
            re.I,
        ),
    ),
    (
        "fs_write_vs_readonly",
        re.compile(
            r"\b(?:must\s+(?:write|persist|save|append|create|modify)\b[^\n]{0,40}\b(?:disk|file|filesystem|path|sqlite|log|json)|"
            r"persist\s+to\s+(?:disk|file)|write\s+output\s+file)\b",
            re.I,
        ),
        re.compile(
            r"\b(?:strictly\s+read[-\s]?only|zero\s+(?:disk|file|filesystem)\s+writes?|must\s+not\s+write\s+to\s+(?:disk|file|filesystem)|"
            r"no\s+filesystem\s+(?:writes?|mutations?)|read[-\s]?only\s+(?:rootfs|filesystem))\b",
            re.I,
        ),
    ),
    (
        "deterministic_vs_random",
        re.compile(
            r"\b(?:strictly\s+deterministic|pure\s+function|identical\s+output\s+for\s+(?:the\s+)?same\s+input|byte[-\s]?identical\s+reproducibility)\b",
            re.I,
        ),
        re.compile(
            r"\b(?:must\s+(?:return|generate)\s+(?:a\s+)?(?:unique\s+)?random|nondeterministic|different\s+random\s+(?:value|output)\s+on\s+every\s+call)\b",
            re.I,
        ),
    ),
    (
        "stdlib_only_vs_external_dep",
        re.compile(
            r"\b(?:zero\s+external\s+dependenc(?:y|ies)|stdlib\s+only|standard\s+library\s+only|no\s+third[-\s]?party\s+(?:packages|libraries|deps))\b",
            re.I,
        ),
        re.compile(
            r"\b(?:must\s+(?:use|import|install|depend\s+on)\s+(?:the\s+)?(?:external|third[-\s]?party)\s+(?:package|library|dependency)|"
            r"require\s+pip\s+install\s+of\s+new\s+external)\b",
            re.I,
        ),
    ),
    (
        "lossless_vs_irreversible",
        re.compile(
            r"\b(?:strictly\s+lossless|fully\s+reversible|bijective|exact\s+round[-\s]?trip\s+recovery)\b",
            re.I,
        ),
        re.compile(
            r"\b(?:strictly\s+irreversible|one[-\s]?way\s+(?:hash|digest|transform)|cannot\s+be\s+reversed|must\s+discard\s+original)\b",
            re.I,
        ),
    ),
    (
        "stateless_vs_stateful",
        re.compile(
            r"\b(?:strictly\s+stateless|zero\s+(?:mutable\s+)?state|must\s+not\s+(?:maintain|keep|store)\s+(?:any\s+)?state)\b",
            re.I,
        ),
        re.compile(
            r"\b(?:must\s+(?:maintain|persist|keep|store)\s+(?:mutable\s+|session\s+|persistent\s+)?state)\b",
            re.I,
        ),
    ),
    (
        "raises_vs_no_raise",
        re.compile(
            r"\b(?:must\s+raise|raises?\s+(?:an?\s+)?(?:ValueError|TypeError|RuntimeError|KeyError|IndexError|ZeroDivisionError|Exception|error))\b",
            re.I,
        ),
        re.compile(
            r"\b(?:must\s+never\s+raise\s+(?:under\s+any|for\s+any|an?\s+exception\s+for\s+any)|"
            r"must\s+not\s+raise\s+(?:any\s+)?exceptions?\s+(?:for\s+any|under\s+any)|"
            r"never\s+raise\s+(?:an?\s+)?exceptions?\s+(?:for\s+any|under\s+any|on\s+any)|"
            r"never\s+throw\s+(?:under\s+any|for\s+any)|zero\s+exceptions?\s+(?:for\s+all|for\s+any|under\s+all))\b",
            re.I,
        ),
    ),
    (
        "sorted_asc_vs_desc",
        re.compile(r"\b(?:sorted\s+in\s+ascending\s+order|strictly\s+ascending\s+order|sort\s+ascending)\b", re.I),
        re.compile(r"\b(?:sorted\s+in\s+descending\s+order|strictly\s+descending\s+order|sort\s+descending)\b", re.I),
    ),
    (
        "uppercase_vs_lowercase",
        re.compile(r"\b(?:all\s+(?:output\s+)?(?:characters|strings|text)\s+must\s+be\s+uppercase|always\s+uppercase)\b", re.I),
        re.compile(r"\b(?:all\s+(?:output\s+)?(?:characters|strings|text)\s+must\s+be\s+lowercase|always\s+lowercase)\b", re.I),
    ),
    (
        "return_true_vs_false",
        re.compile(r"\bmust\s+always\s+return\s+True\b", re.I),
        re.compile(r"\bmust\s+always\s+return\s+False\b", re.I),
    ),
    (
        "empty_vs_nonempty",
        re.compile(r"\bmust\s+always\s+return\s+(?:an?\s+)?non[-\s]?empty\b", re.I),
        re.compile(r"\bmust\s+always\s+return\s+(?:an?\s+)?empty\s+(?:list|string|dict|set|result|output)\b", re.I),
    ),
    (
        "positive_vs_nonpositive",
        re.compile(r"\bmust\s+always\s+return\s+(?:a\s+)?strictly\s+positive\b", re.I),
        re.compile(r"\bmust\s+always\s+return\s+(?:0|zero|(?:a\s+)?negative)\b", re.I),
    ),
)


def _collect_contract_constraints(contract: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Extract normalized constraint & AC records with stable IDs from any contract shape."""

    records: list[dict[str, Any]] = []

    def _add(item: Any, fallback_prefix: str, idx: int) -> None:
        if isinstance(item, Mapping):
            cid = str(
                item.get("id")
                or item.get("ac_id")
                or item.get("constraint_id")
                or item.get("name")
                or f"{fallback_prefix}-{idx}"
            )
            parts = [
                str(item.get(k))
                for k in (
                    "description",
                    "formal_constraint",
                    "text",
                    "statement",
                    "rule",
                    "requirement",
                    "summary",
                    "title",
                )
                if item.get(k)
            ]
            records.append(
                {
                    "id": cid,
                    "text": " ".join(parts).strip(),
                    "formal_constraint": str(item.get("formal_constraint") or "").strip(),
                    "raw": dict(item),
                }
            )
        elif isinstance(item, str) and item.strip():
            records.append(
                {
                    "id": f"{fallback_prefix}-{idx}",
                    "text": item.strip(),
                    "formal_constraint": "",
                    "raw": {},
                }
            )

    pub = contract.get("public_packet")
    if isinstance(pub, Mapping):
        for idx, item in enumerate(pub.get("acceptance_criteria") or [], start=1):
            _add(item, "AC", idx)
        if isinstance(pub.get("interface_notes"), str) and pub["interface_notes"].strip():
            _add(pub["interface_notes"], "INTERFACE", 1)

    for key, prefix in (
        ("acceptance_criteria", "AC"),
        ("constraints", "CONSTRAINT"),
        ("requirements", "REQ"),
        ("invariants", "INV"),
        ("non_functional_requirements", "NFR"),
    ):
        raw_list = contract.get(key)
        if isinstance(raw_list, list):
            for idx, item in enumerate(raw_list, start=1):
                _add(item, prefix, idx)
        elif isinstance(raw_list, Mapping):
            for k, v in sorted(raw_list.items()):
                _add({"id": str(k), "description": str(v)}, prefix, 1)

    # Deduplicate by (id, text)
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, Any]] = []
    for rec in records:
        sig = (rec["id"], rec["text"])
        if sig not in seen:
            seen.add(sig)
            unique.append(rec)
    return unique


def _extract_numeric_bounds(rec: Mapping[str, Any]) -> list[tuple[str, str, float, str]]:
    """Extract ``(subject_key, op, normalized_value, constraint_id)`` tuples."""

    cid = str(rec["id"])
    raw = rec.get("raw") if isinstance(rec.get("raw"), Mapping) else {}
    text = str(rec.get("text") or "")
    bounds: list[tuple[str, str, float, str]] = []

    # 1. Explicit structured bounds in raw mapping
    metric = str(raw.get("metric") or raw.get("field") or raw.get("property") or raw.get("subject") or "").strip().lower()
    unit = str(raw.get("unit") or "").strip().lower()
    scale_dim, scale_mult = _UNIT_SCALE.get(unit, ("", 1.0))
    if metric:
        key = f"{metric}:{scale_dim}" if scale_dim else metric
        op_raw = str(raw.get("op") or raw.get("operator") or "").strip().lower()
        op_map = {
            ">=": ">=", "gte": ">=", "min": ">=", "at_least": ">=",
            ">": ">", "gt": ">",
            "<=": "<=", "lte": "<=", "max": "<=", "at_most": "<=",
            "<": "<", "lt": "<",
            "==": "==", "eq": "==", "equals": "==",
        }
        if op_raw in op_map and isinstance(raw.get("value"), (int, float)) and not isinstance(raw.get("value"), bool):
            bounds.append((key, op_map[op_raw], float(raw["value"]) * scale_mult, cid))
        for bound_k, op in (("min", ">="), ("minimum", ">="), ("gte", ">="), ("gt", ">"), ("max", "<="), ("maximum", "<="), ("lte", "<="), ("lt", "<"), ("equals", "=="), ("eq", "==")):
            val = raw.get(bound_k)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                bounds.append((key, op, float(val) * scale_mult, cid))

    # 2. Natural-language numeric bounds (only when formal_constraint is absent — formal AST + FM
    # solver handles formal_constraint exactly without fuzzy regex false positives!).
    if rec.get("formal_constraint"):
        return bounds
    nl_text = str(raw.get("description") or raw.get("text") or raw.get("statement") or raw.get("rule") or raw.get("requirement") or text)

    _unit_pat = r"(ms|msec|milliseconds?|sec|secs|seconds?|s|min|mins|minutes?|kb|kib|mb|mib|gb|bytes?|b|chars?|characters?|%|percent)\b"
    nl_patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
        (
            ">=",
            re.compile(
                rf"(?:(?:at\s+least|minimum(?:\s+of)?|no\s+less\s+than|min(?:imum)?\s*[:=]?|>=)\s*(-?\d+(?:\.\d+)?)(?:\s*{_unit_pat})?)",
                re.I,
            ),
        ),
        (
            ">",
            re.compile(
                rf"(?:(?:strictly\s+greater\s+than|greater\s+than|more\s+than|exceed(?:s|ing)?|above|>)\s*(-?\d+(?:\.\d+)?)(?:\s*{_unit_pat})?)",
                re.I,
            ),
        ),
        (
            "<=",
            re.compile(
                rf"(?:(?:at\s+most|maximum(?:\s+of)?|no\s+more\s+than|capped\s+at|within|max(?:imum)?\s*[:=]?|<=)\s*(-?\d+(?:\.\d+)?)(?:\s*{_unit_pat})?)",
                re.I,
            ),
        ),
        (
            "<",
            re.compile(
                rf"(?:(?:strictly\s+less\s+than|less\s+than|fewer\s+than|under|below|<)\s*(-?\d+(?:\.\d+)?)(?:\s*{_unit_pat})?)",
                re.I,
            ),
        ),
        (
            "==",
            re.compile(
                rf"(?:(?:exact(?:ly)?|must\s+(?:equal|return|be)|==)\s*(-?\d+(?:\.\d+)?)(?:\s*{_unit_pat})?)",
                re.I,
            ),
        ),
    )

    tokens = [
        t for t in re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", nl_text.lower())
        if t not in _STOP_WORDS and len(t) > 1
    ]
    cond_triggers = frozenset({"if", "when", "where", "given", "whenever", "case", "reject", "raise", "raises", "throw", "accept", "allow"})
    modal_or_bound_words = frozenset({"must", "shall", "should", "be", "is", "are", "at", "least", "most", "minimum", "maximum", "min", "max", "capped", "within", "equal", "return", "wait", "take"})
    generic_input_nouns = frozenset({"input", "inputs", "value", "values", "item", "items", "arg", "args", "argument", "arguments", "param", "params", "parameter", "parameters", "field", "fields", "element", "elements", "count", "number", "numbers", "x", "y", "n"})
    for op, pat in nl_patterns:
        for m in pat.finditer(nl_text):
            before_slice = nl_text[: m.start()].lower()
            after_slice = nl_text[m.end() : m.end() + 45].lower()
            raw_prev = re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", before_slice)
            # Skip conditional input-domain guards ("when x < 0", "if val > 50",
            # "for <any_noun> below 0", "must return 0 when empty") using domain-agnostic grammar.
            if any(w in cond_triggers for w in raw_prev[-4:]):
                continue
            if (
                len(raw_prev) >= 2
                and raw_prev[-2] in {"for", "on", "of", "with"}
                and raw_prev[-1] not in modal_or_bound_words
            ):
                continue
            if (
                len(raw_prev) >= 3
                and raw_prev[-3] in {"for", "on", "of", "with"}
                and raw_prev[-2] in {"any", "all", "every", "each", "a", "an", "the"}
                and raw_prev[-1] not in modal_or_bound_words
            ):
                continue
            if (
                len(raw_prev) >= 1
                and raw_prev[-1] in generic_input_nouns
                and op in {"<", ">", "<=", ">="}
                and not re.search(r"\b(?:must|shall|should|at\s+least|at\s+most|capped|max(?:imum)?|min(?:imum)?)\b", " ".join(raw_prev[-3:]))
            ):
                continue
            if op == "==" and re.match(r"^\s*(?:when|if|for|on|given|otherwise|else)\b", after_slice):
                continue
            val = float(m.group(1))
            u_raw = (m.group(2) or "").lower()
            dim, mult = _UNIT_SCALE.get(u_raw, ("", 1.0))
            prev_words = [
                w for w in raw_prev
                if w not in _STOP_WORDS and len(w) > 1
            ]
            if dim in {"percent", "ratio", "chars"}:
                # Keep noun qualification on percentages/char-lengths so distinct metrics do not clash.
                noun = prev_words[-1] if prev_words else (tokens[0] if tokens else dim)
                subject = f"{noun}:{dim}"
            elif dim:
                subject = dim
            else:
                subject = prev_words[-1] if prev_words else (tokens[0] if tokens else "value")
            bounds.append((subject, op, val * mult, cid))

    return bounds


def _bounds_conflict(op1: str, v1: float, op2: str, v2: float) -> bool:
    """Return True iff two bounds on the same quantity have an empty intersection."""

    if ((op1 == "==" and op2 == "!=") or (op1 == "!=" and op2 == "==")) and abs(v1 - v2) <= 1e-12:
        return True
    # Compute tightest lower and upper constraints from the pair.
    low: tuple[float, bool] | None = None  # (val, inclusive)
    high: tuple[float, bool] | None = None
    for op, v in ((op1, v1), (op2, v2)):
        if op == "==":
            low = (v, True) if low is None else max(low, (v, True), key=lambda x: (x[0], not x[1]))
            high = (v, True) if high is None else min(high, (v, True), key=lambda x: (x[0], x[1]))
        elif op == ">=":
            low = (v, True) if low is None else max(low, (v, True), key=lambda x: (x[0], not x[1]))
        elif op == ">":
            low = (v, False) if low is None else max(low, (v, False), key=lambda x: (x[0], not x[1]))
        elif op == "<=":
            high = (v, True) if high is None else min(high, (v, True), key=lambda x: (x[0], x[1]))
        elif op == "<":
            high = (v, False) if high is None else min(high, (v, False), key=lambda x: (x[0], x[1]))
    if low is None or high is None:
        return False
    if low[0] > high[0]:
        return True
    if low[0] == high[0] and not (low[1] and high[1]):
        return True
    return False


def _git_list_files_at_commit(repo_dir: pathlib.Path, commit_sha: str) -> set[str]:
    proc = subprocess.run(
        ["git", *SAFE_GIT_FLAGS, "-C", str(repo_dir), "ls-tree", "-r", "--name-only", commit_sha],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return set()
    return {line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()}


def _git_read_file_at_commit(repo_dir: pathlib.Path, commit_sha: str, rel_path: str) -> str | None:
    proc = subprocess.run(
        ["git", *SAFE_GIT_FLAGS, "-C", str(repo_dir), "show", f"{commit_sha}:{rel_path}"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


_OP_MAP: dict[type[ast.cmpop], str] = {
    ast.Eq: "==",
    ast.NotEq: "!=",
    ast.Lt: "<",
    ast.LtE: "<=",
    ast.Gt: ">",
    ast.GtE: ">=",
}

_FLIP_OP: dict[str, str] = {
    "==": "==",
    "!=": "!=",
    "<": ">",
    "<=": ">=",
    ">": "<",
    ">=": "<=",
}


def _safe_eval_numeric_ast(node: ast.AST, env: Mapping[str, float]) -> float | None:
    """Evaluate a pure arithmetic AST safely over numeric bindings."""

    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return float(node.value)
        return None
    if isinstance(node, ast.Name):
        return env.get(node.id)
    if isinstance(node, ast.UnaryOp):
        operand = _safe_eval_numeric_ast(node.operand, env)
        if operand is None:
            return None
        if isinstance(node.op, ast.UAdd):
            return operand
        if isinstance(node.op, ast.USub):
            return -operand
        return None
    if isinstance(node, ast.BinOp):
        left = _safe_eval_numeric_ast(node.left, env)
        right = _safe_eval_numeric_ast(node.right, env)
        if left is None or right is None:
            return None
        if isinstance(node.op, ast.Add):
            return left + right
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Div):
            return (left / right) if right != 0 else None
        if isinstance(node.op, ast.FloorDiv):
            return (left // right) if right != 0 else None
        if isinstance(node.op, ast.Pow) and abs(right) <= 6:
            return left ** right
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        args_eval = [_safe_eval_numeric_ast(a, env) for a in node.args]
        if any(v is None for v in args_eval):
            return None
        nums = [float(v) for v in args_eval if v is not None]
        if node.func.id == "abs" and len(nums) == 1:
            return abs(nums[0])
        if node.func.id == "min" and len(nums) >= 2:
            return min(nums)
        if node.func.id == "max" and len(nums) >= 2:
            return max(nums)
        if node.func.id == "round" and len(nums) in (1, 2):
            return float(round(nums[0], int(nums[1]))) if len(nums) == 2 else float(round(nums[0]))
        if node.func.id == "pow" and len(nums) == 2 and abs(nums[1]) <= 6:
            return nums[0] ** nums[1]
    return None


def _normalize_formal_expr(raw: str) -> str:
    """Normalize mathematical/logical notation into valid Python expression syntax."""

    s = raw.strip()
    s = s.replace("&&", " and ").replace("||", " or ")
    s = s.replace("∧", " and ").replace("∨", " or ").replace("¬", " not ")
    s = s.replace("≤", "<=").replace("≥", ">=").replace("≠", "!=")
    s = s.replace("∉", " not in ").replace("∈", " in ")
    s = s.replace("×", "*").replace("·", "*").replace("−", "-")
    s = re.sub(r"\bAND\b", " and ", s)
    s = re.sub(r"\bOR\b", " or ", s)
    s = re.sub(r"\bNOT\b", " not ", s)
    # Normalize numeric literals with unit suffixes (e.g. 10ms, 2s, 5MB, 10%)
    def _unit_sub(m: re.Match[str]) -> str:
        num = float(m.group(1))
        u = m.group(2).lower()
        if u in _UNIT_SCALE:
            return str(num * _UNIT_SCALE[u][1])
        return m.group(0)

    s = re.sub(
        r"(?<![A-Za-z0-9_])(-?\d+(?:\.\d+)?)\s*(ms|msec|milliseconds?|sec|secs|seconds?|s|min|mins|minutes?|kb|kib|mb|mib|gb|bytes?|b|%)\b",
        _unit_sub,
        s,
        flags=re.I,
    )
    # Normalize all 4 interval forms `[a, b]`, `[a, b)`, `(a, b]`, `(a, b)` including ±inf / ±∞!
    _inf_tok = r"(?:[+-]?(?:inf(?:inity)?|∞)|-?\d+(?:\.\d+)?)"

    def _interval_sub(m: re.Match[str]) -> str:
        lhs_v = m.group(1)
        lbr, lo_s, hi_s, rbr = m.group(2), m.group(3).strip(), m.group(4).strip(), m.group(5)
        parts: list[str] = []
        if not re.fullmatch(r"[+-]?(?:inf(?:inity)?|∞)", lo_s, flags=re.I):
            op_l = "<=" if lbr == "[" else "<"
            parts.append(f"{lo_s} {op_l} {lhs_v}")
        if not re.fullmatch(r"[+-]?(?:inf(?:inity)?|∞)", hi_s, flags=re.I):
            op_r = "<=" if rbr == "]" else "<"
            parts.append(f"{lhs_v} {op_r} {hi_s}")
        return "(" + (" and ".join(parts) if parts else "True") + ")"

    s = re.sub(
        rf"([A-Za-z_][A-Za-z0-9_.()]*)\s+in\s+([\[\(])\s*({_inf_tok})\s*,\s*({_inf_tok})\s*([\]\)])",
        _interval_sub,
        s,
        flags=re.I,
    )
    # Implicit multiplication (`2x` -> `2 * x`, `0.5x` -> `0.5 * x`, `2(x+1)` -> `2 * (x+1)`) and caret exponentiation (`x^2` -> `x ** 2`).
    s = re.sub(r"(?<![A-Za-z0-9_.])(\d+(?:\.\d+)?)(?=[A-Za-z_])", r"\1 * ", s)
    s = re.sub(r"(?<![A-Za-z0-9_.])(\d+(?:\.\d+)?)\(", r"\1 * (", s)
    s = s.replace("^", "**")
    s = re.sub(r"(?<![=!<>])=(?!=)", "==", s)
    s = re.sub(r"\btrue\b", "True", s, flags=re.I)
    s = re.sub(r"\bfalse\b", "False", s, flags=re.I)
    s = re.sub(r"\bnull\b", "None", s, flags=re.I)
    return s


def _const_literal(node: ast.AST) -> tuple[bool, Any]:
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
        if isinstance(node.operand.value, (int, float)) and not isinstance(node.operand.value, bool):
            return True, -node.operand.value
    return False, None


def _expr_key(node: ast.AST) -> str:
    return re.sub(r"\s+", "", ast.unparse(node))


def _canonical_bound_key(lk: str, op: str) -> str:
    """Map max_<stem> <= v, min_<stem> >= v, and output-alias names onto shared keys."""

    if lk.startswith("max_") and len(lk) > 4 and op in {"<=", "<", "=="}:
        lk = lk[4:]
    elif lk.startswith("min_") and len(lk) > 4 and op in {">=", ">", "=="}:
        lk = lk[4:]
    if lk.lower() in _OUTPUT_VAR_ALIASES:
        return "__output__"
    return lk


def _normalize_call_key_and_rhs(
    lhs: ast.AST, rhs: ast.AST, guard: str = ""
) -> tuple[str, ast.AST, str]:
    """Normalize dummy variable names in `f(x, y) <op> rhs(x, y)` AND its guard to `__arg0__`, `__arg1__`."""

    if not (isinstance(lhs, ast.Call) and isinstance(lhs.func, ast.Name) and (lhs.args or lhs.keywords)):
        lk = _expr_key(lhs)
        return ("__output__" if lk.lower() in _OUTPUT_VAR_ALIASES else lk), rhs, guard
    var_args: list[str] = []
    if lhs.args and not lhs.keywords and all(isinstance(a, ast.Name) for a in lhs.args):
        var_args = [a.id for a in lhs.args if isinstance(a, ast.Name)]
    elif lhs.keywords and not lhs.args and all(kw.arg and isinstance(kw.value, ast.Name) for kw in lhs.keywords):
        var_args = [kw.value.id for kw in sorted(lhs.keywords, key=lambda k: k.arg or "") if isinstance(kw.value, ast.Name)]
    else:
        return _expr_key(lhs), rhs, guard
    rename: dict[str, str] = {v: f"__arg{idx}__" for idx, v in enumerate(var_args)}

    class _Renamer(ast.NodeTransformer):
        def visit_Name(self, node: ast.Name) -> ast.AST:
            if node.id in rename:
                return ast.copy_location(ast.Name(id=rename[node.id], ctx=node.ctx), node)
            return node

    import copy as _copy

    norm_rhs = _Renamer().visit(_copy.deepcopy(rhs))
    ast.fix_missing_locations(norm_rhs)
    norm_guard = guard
    if guard:
        for old_v, new_v in sorted(rename.items(), key=lambda kv: -len(kv[0])):
            norm_guard = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(old_v)}(?![A-Za-z0-9_])", new_v, norm_guard)
    norm_args = ",".join(f"__arg{i}__" for i in range(len(var_args)))
    return f"{lhs.func.id}({norm_args})", norm_rhs, norm_guard


def _is_target_lhs(node: ast.AST) -> bool:
    """Return True if node is a function call `f(...)`, subscript/attr target, or output-alias identifier."""

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id not in {"abs", "min", "max", "round", "pow"}:
        return True
    if isinstance(node, (ast.Subscript, ast.Attribute)):
        return True
    if isinstance(node, ast.Name) and node.id.lower() in _OUTPUT_VAR_ALIASES:
        return True
    return False


def _canonicalize_symbolic_comparison(
    left: ast.AST, op: str, right: ast.AST
) -> tuple[ast.AST, str, ast.AST]:
    """Place target call / output alias on LHS and algebraically isolate simple `target ± E` or `c * target`."""

    import copy as _copy

    # 1. If right is a direct call/output-alias and left is not (e.g. `x <= f(x)`), flip!
    if _is_target_lhs(right) and not _is_target_lhs(left):
        return right, _FLIP_OP[op], left
    # 1b. If right is a simple identifier not referenced inside a compound left expr (e.g. `2 * x <= fee`), flip!
    if (
        isinstance(right, ast.Name)
        and isinstance(left, (ast.BinOp, ast.UnaryOp))
        and not _is_target_lhs(left)
        and right.id not in {n.id for n in ast.walk(left) if isinstance(n, ast.Name)}
    ):
        return right, _FLIP_OP[op], left

    # 2. If left is `target ± E`, `E + target`, `c * target`, `target / c`, or `-target`, isolate `target`!
    def _try_isolate(lhs_n: ast.AST, op_n: str, rhs_n: ast.AST) -> tuple[ast.AST, str, ast.AST] | None:
        if isinstance(lhs_n, ast.UnaryOp) and isinstance(lhs_n.op, ast.USub) and _is_target_lhs(lhs_n.operand):
            return lhs_n.operand, _FLIP_OP[op_n], ast.UnaryOp(op=ast.USub(), operand=_copy.deepcopy(rhs_n))
        if isinstance(lhs_n, ast.BinOp):
            if isinstance(lhs_n.op, ast.Add):
                if _is_target_lhs(lhs_n.left):
                    return lhs_n.left, op_n, ast.BinOp(left=_copy.deepcopy(rhs_n), op=ast.Sub(), right=_copy.deepcopy(lhs_n.right))
                if _is_target_lhs(lhs_n.right):
                    return lhs_n.right, op_n, ast.BinOp(left=_copy.deepcopy(rhs_n), op=ast.Sub(), right=_copy.deepcopy(lhs_n.left))
            elif isinstance(lhs_n.op, ast.Sub):
                if _is_target_lhs(lhs_n.left):
                    return lhs_n.left, op_n, ast.BinOp(left=_copy.deepcopy(rhs_n), op=ast.Add(), right=_copy.deepcopy(lhs_n.right))
                if _is_target_lhs(lhs_n.right):
                    return lhs_n.right, _FLIP_OP[op_n], ast.BinOp(left=_copy.deepcopy(lhs_n.left), op=ast.Sub(), right=_copy.deepcopy(rhs_n))
            elif isinstance(lhs_n.op, ast.Mult):
                ok_l, lv = _const_literal(lhs_n.left)
                ok_r, rv = _const_literal(lhs_n.right)
                if ok_l and isinstance(lv, (int, float)) and not isinstance(lv, bool) and lv != 0 and _is_target_lhs(lhs_n.right):
                    new_op = op_n if lv > 0 else _FLIP_OP[op_n]
                    return lhs_n.right, new_op, ast.BinOp(left=_copy.deepcopy(rhs_n), op=ast.Div(), right=ast.Constant(value=float(lv)))
                if ok_r and isinstance(rv, (int, float)) and not isinstance(rv, bool) and rv != 0 and _is_target_lhs(lhs_n.left):
                    new_op = op_n if rv > 0 else _FLIP_OP[op_n]
                    return lhs_n.left, new_op, ast.BinOp(left=_copy.deepcopy(rhs_n), op=ast.Div(), right=ast.Constant(value=float(rv)))
            elif isinstance(lhs_n.op, ast.Div):
                ok_r, rv = _const_literal(lhs_n.right)
                if ok_r and isinstance(rv, (int, float)) and not isinstance(rv, bool) and rv != 0 and _is_target_lhs(lhs_n.left):
                    new_op = op_n if rv > 0 else _FLIP_OP[op_n]
                    return lhs_n.left, new_op, ast.BinOp(left=_copy.deepcopy(rhs_n), op=ast.Mult(), right=ast.Constant(value=float(rv)))
        return None

    iso_l = _try_isolate(left, op, right)
    if iso_l is not None:
        ast.fix_missing_locations(iso_l[2])
        return iso_l
    iso_r = _try_isolate(right, _FLIP_OP[op], left)
    if iso_r is not None:
        ast.fix_missing_locations(iso_r[2])
        return iso_r
    return left, op, right


def _preprocess_guard_text(guard_expr: str) -> str:
    """Expand shared quantifier guards like `x, y > 0`, `(x, y) > 0`, or `x, y in [0, 10)` into Python syntax."""

    s = guard_expr.strip()
    if not s:
        return ""
    # Strip any stray leading quantifier keyword (`forall x >= 0 => ...`).
    s = re.sub(r"^(?:for\s+all|for\s+every|forall|∀)\s*", "", s, flags=re.I).strip()
    # Unwrap outer parens around a bare var list like `(x, y) > 0` or `(x, y) in R+`.
    s = re.sub(
        r"\(\s*([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)+)\s*\)(?=\s*(?:<=|>=|<|>|==|!=|≤|≥|≠|in\b|∈))",
        r"\1",
        s,
    )
    # Strip type annotations inside quantifier heads like `x: float` / `n: int`.
    s = re.sub(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:int|float|real|number|str|bool)\b", r"\1", s, flags=re.I)
    s = re.sub(r"\b(?:where|such\s+that|with)\b", " and ", s, flags=re.I)
    # Distribute `x, y > 0`, `x, y >= z`, `x, y in [0, 10)`, or `x, y in R+` over each identifier before the predicate.
    s = re.sub(
        r"\b([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)+)\s*((?:<=|>=|<|>|==|!=|≤|≥|≠)\s*[A-Za-z0-9_.\-+%]+|(?:in|∈)\s*(?:[\[\(][^\]\)]+[\]\)]|[A-Za-z_ℝℤℕ+^0-9]+))",
        lambda m: " and ".join(
            f"{v.strip()} {m.group(2)}" for v in m.group(1).split(",") if v.strip()
        ),
        s,
    )
    # Remaining commas outside bracketed intervals `[a, b]` / `(a, b)` act as conjunctions (`x > 0, y > 0`).
    out_chars: list[str] = []
    bracket_depth = 0
    for ch in s:
        if ch in "[(":
            bracket_depth += 1
            out_chars.append(ch)
        elif ch in "])":
            bracket_depth = max(0, bracket_depth - 1)
            out_chars.append(ch)
        elif ch == "," and bracket_depth == 0:
            out_chars.append(" and ")
        else:
            out_chars.append(ch)
    cleaned = "".join(out_chars)
    cleaned = re.sub(
        r"\b[A-Za-z_][A-Za-z0-9_]*\s+(?:in|∈)\s+(?:R\^?\d*|ℝ\^?\d*|Z\^?\d*|ℤ\^?\d*|int|ints|integers?|float|floats|real|reals|number|numbers)\b",
        "True",
        cleaned,
        flags=re.I,
    )
    cleaned = re.sub(r"\b([A-Za-z_][A-Za-z0-9_]*)\s+(?:in|∈)\s+(?:N|ℕ|nat|natural|nonneg(?:ative)?|R>=0)\b", r"\1 >= 0", cleaned, flags=re.I)
    cleaned = re.sub(r"\b([A-Za-z_][A-Za-z0-9_]*)\s+(?:in|∈)\s+(?:R\+|ℝ\+|Z\+|ℤ\+|positive|pos)\b", r"\1 > 0", cleaned, flags=re.I)
    cleaned = re.sub(r"\bpositive\s+([A-Za-z_][A-Za-z0-9_]*)\b", r"\1 > 0", cleaned, flags=re.I)
    cleaned = re.sub(r"\bnon[-\s]?negative\s+([A-Za-z_][A-Za-z0-9_]*)\b", r"\1 >= 0", cleaned, flags=re.I)
    return _normalize_formal_expr(cleaned)


def _extract_guard_bounds(guard_expr: str) -> list[tuple[str, str, float]]:
    if not guard_expr:
        return []
    out: list[tuple[str, str, float]] = []
    try:
        tree = ast.parse(_preprocess_guard_text(guard_expr), mode="eval")
    except SyntaxError:
        return []

    def _walk(node: ast.AST) -> None:
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            for v in node.values:
                _walk(v)
        elif isinstance(node, ast.Compare):
            left = node.left
            for op_node, right in zip(node.ops, node.comparators):
                op = _OP_MAP.get(type(op_node))
                if op:
                    lc, lv = _const_literal(left)
                    rc, rv = _const_literal(right)
                    if rc and not lc and isinstance(rv, (int, float)) and not isinstance(rv, bool):
                        out.append((_expr_key(left), op, float(rv)))
                    elif lc and not rc and isinstance(lv, (int, float)) and not isinstance(lv, bool):
                        out.append((_expr_key(right), _FLIP_OP[op], float(lv)))
                left = right

    _walk(tree.body)
    return out


def _extract_guard_literals(guard_expr: str) -> list[tuple[str, str, Any]]:
    """Extract non-numeric literal equality/inequality guards like `mode == 'alpha'` or `not is_enabled`."""

    if not guard_expr:
        return []
    out: list[tuple[str, str, Any]] = []
    try:
        tree = ast.parse(_preprocess_guard_text(guard_expr), mode="eval")
    except SyntaxError:
        return []

    def _walk(node: ast.AST) -> None:
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            for v in node.values:
                _walk(v)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not) and isinstance(node.operand, ast.Name):
            out.append((node.operand.id, "==", False))
        elif isinstance(node, ast.Name) and node.id not in {"True", "False", "None"}:
            out.append((node.id, "==", True))
        elif isinstance(node, ast.Compare):
            left = node.left
            for op_node, right in zip(node.ops, node.comparators):
                op = _OP_MAP.get(type(op_node))
                if op in {"==", "!="}:
                    lc, lv = _const_literal(left)
                    rc, rv = _const_literal(right)
                    if rc and not lc and (isinstance(rv, (str, bool)) or rv is None):
                        out.append((_expr_key(left), op, rv))
                    elif lc and not rc and (isinstance(lv, (str, bool)) or lv is None):
                        out.append((_expr_key(right), op, lv))
                left = right

    _walk(tree.body)
    return out


def _guards_overlap(g1: str, g2: str) -> bool:
    """Return True iff two premise guards can be simultaneously satisfied."""

    if not g1 or not g2 or g1 == g2:
        return True
    b1 = _extract_guard_bounds(g1)
    b2 = _extract_guard_bounds(g2)
    for k1, op1, v1 in b1:
        for k2, op2, v2 in b2:
            if k1 == k2 and _bounds_conflict(op1, v1, op2, v2):
                return False
    l1 = _extract_guard_literals(g1)
    l2 = _extract_guard_literals(g2)
    for k1, op1, v1 in l1:
        for k2, op2, v2 in l2:
            if k1 != k2:
                continue
            if op1 == "==" and op2 == "==" and (type(v1) is not type(v2) or v1 != v2):
                return False
            if ((op1 == "==" and op2 == "!=") or (op1 == "!=" and op2 == "==")) and type(v1) is type(v2) and v1 == v2:
                return False
    return True


def _guard_holds_for_point(
    guard: str,
    env: Mapping[str, float],
    raw_env: Mapping[str, Any] | None = None,
) -> bool:
    """Evaluate a full guard AST (numeric bounds, relational comparisons `x < y`, and literal guards)."""

    if not guard:
        return True
    try:
        tree = ast.parse(_preprocess_guard_text(guard), mode="eval")
    except SyntaxError:
        return False

    raw = raw_env or {}

    def _lookup_num(node: ast.AST) -> float | None:
        v = _safe_eval_numeric_ast(node, env)
        if v is not None:
            return v
        if isinstance(node, ast.Name) and len(env) == 1 and node.id not in raw:
            return next(iter(env.values()))
        return None

    def _eval_node(node: ast.AST) -> bool:
        if isinstance(node, ast.Constant):
            return bool(node.value)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                return all(_eval_node(v) for v in node.values)
            if isinstance(node.op, ast.Or):
                return any(_eval_node(v) for v in node.values)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            if isinstance(node.operand, ast.Name):
                if node.operand.id in raw:
                    return not bool(raw[node.operand.id])
                return False
            return not _eval_node(node.operand)
        if isinstance(node, ast.Name):
            # Bare variable from a quantifier var list (`x and y > 0`) vs boolean flag in raw_env.
            if node.id in raw:
                return bool(raw[node.id])
            if node.id in env:
                return True
            return True
        if isinstance(node, ast.Compare):
            left = node.left
            for op_node, right in zip(node.ops, node.comparators):
                op = _OP_MAP.get(type(op_node))
                if not op:
                    return False
                # Literal (str/bool/None) comparison against raw_env:
                lc, lv = _const_literal(left)
                rc, rv = _const_literal(right)
                if rc and not lc and (isinstance(rv, (str, bool)) or rv is None):
                    key = _expr_key(left)
                    if key not in raw:
                        return False
                    if not _eval_const_cmp(op, raw[key], rv):
                        return False
                    left = right
                    continue
                if lc and not rc and (isinstance(lv, (str, bool)) or lv is None):
                    key = _expr_key(right)
                    if key not in raw:
                        return False
                    if not _eval_const_cmp(_FLIP_OP[op], raw[key], lv):
                        return False
                    left = right
                    continue
                # Numeric / relational comparison:
                ln = _lookup_num(left)
                rn = _lookup_num(right)
                if ln is None or rn is None:
                    return False
                if op == "==" and not (abs(ln - rn) <= 1e-12):
                    return False
                if op == "!=" and abs(ln - rn) <= 1e-12:
                    return False
                if op == "<" and not (ln < rn):
                    return False
                if op == "<=" and not (ln <= rn):
                    return False
                if op == ">" and not (ln > rn):
                    return False
                if op == ">=" and not (ln >= rn):
                    return False
                left = right
            return True
        return True

    return _eval_node(tree.body)


_NEGATE_OP: dict[str, str] = {
    "==": "!=",
    "!=": "==",
    "<": ">=",
    "<=": ">",
    ">": "<=",
    ">=": "<",
}


def _fourier_motzkin_unsat(
    ineqs: Sequence[tuple[dict[str, float], float, bool, frozenset[str]]],
    *,
    max_ineqs: int = 400,
) -> tuple[bool, set[str]]:
    """Exact Fourier-Motzkin elimination over linear inequalities `sum(c_v * v) <= rhs` (or `<`).

    Returns ``(True, culprit_cids)`` iff the system is mathematically unsatisfiable over the reals.
    """

    active: list[tuple[dict[str, float], float, bool, frozenset[str]]] = []
    for coeffs, rhs, strict, cids in ineqs:
        clean = {k: float(v) for k, v in coeffs.items() if abs(v) > 1e-12}
        if not clean:
            if rhs < -1e-9 or (strict and rhs <= 1e-9):
                return True, set(cids)
            continue
        active.append((clean, float(rhs), bool(strict), frozenset(cids)))

    while active:
        # Collect variables and choose the one minimizing pos_count * neg_count fill-in.
        var_pos: dict[str, int] = {}
        var_neg: dict[str, int] = {}
        for coeffs, _, _, _ in active:
            for k, v in coeffs.items():
                if v > 0:
                    var_pos[k] = var_pos.get(k, 0) + 1
                else:
                    var_neg[k] = var_neg.get(k, 0) + 1
        all_vars = sorted(set(var_pos) | set(var_neg))
        if not all_vars:
            return False, set()
        elim_var = min(all_vars, key=lambda v: (var_pos.get(v, 0) * var_neg.get(v, 0), v))

        pos_list: list[tuple[dict[str, float], float, bool, frozenset[str]]] = []
        neg_list: list[tuple[dict[str, float], float, bool, frozenset[str]]] = []
        zero_list: list[tuple[dict[str, float], float, bool, frozenset[str]]] = []
        for row in active:
            c = row[0].get(elim_var, 0.0)
            if c > 1e-12:
                pos_list.append(row)
            elif c < -1e-12:
                neg_list.append(row)
            else:
                zero_list.append(row)

        if not pos_list or not neg_list:
            active = zero_list
            continue

        # Dominance-prune by normalized coefficient vector (keep tightest rhs).
        best: dict[tuple[tuple[tuple[str, float], ...], bool], tuple[dict[str, float], float, bool, frozenset[str]]] = {}
        for row in zero_list:
            key = (tuple((k, round(v, 9)) for k, v in sorted(row[0].items())), row[2])
            prev = best.get(key)
            if prev is None or row[1] < prev[1]:
                best[key] = row

        for p_coeffs, p_rhs, p_strict, p_cids in pos_list:
            pv = p_coeffs[elim_var]
            for n_coeffs, n_rhs, n_strict, n_cids in neg_list:
                nv = -n_coeffs[elim_var]
                new_coeffs: dict[str, float] = {}
                for k, v in p_coeffs.items():
                    if k != elim_var:
                        new_coeffs[k] = new_coeffs.get(k, 0.0) + v / pv
                for k, v in n_coeffs.items():
                    if k != elim_var:
                        new_coeffs[k] = new_coeffs.get(k, 0.0) + v / nv
                clean_new = {k: v for k, v in new_coeffs.items() if abs(v) > 1e-12}
                new_rhs = (p_rhs / pv) + (n_rhs / nv)
                new_strict = p_strict or n_strict
                new_cids = p_cids | n_cids
                if not clean_new:
                    if new_rhs < -1e-9 or (new_strict and new_rhs <= 1e-9):
                        return True, set(new_cids)
                    continue
                # Scale by max abs coeff so duplicate directions merge cleanly.
                scale = max(abs(v) for v in clean_new.values())
                norm_c = {k: v / scale for k, v in clean_new.items()}
                norm_r = new_rhs / scale
                key = (tuple((k, round(v, 9)) for k, v in sorted(norm_c.items())), new_strict)
                prev = best.get(key)
                if prev is None or norm_r < prev[1]:
                    best[key] = (norm_c, norm_r, new_strict, new_cids)
                if len(best) > max_ineqs:
                    return False, set()
        active = list(best.values())

    return False, set()


def _extract_linear_form(
    node: ast.AST,
    bound_env: Mapping[str, float],
    *,
    output_alias_target: str | None = None,
) -> tuple[dict[str, float], float] | None:
    """Convert an AST expression into linear form ``(coeffs, const)`` with ``bound_env`` substituted."""

    ok_c, cv = _const_literal(node)
    if ok_c:
        if isinstance(cv, (int, float)) and not isinstance(cv, bool):
            return {}, float(cv)
        return None
    if isinstance(node, ast.Name):
        if node.id in bound_env:
            return {}, float(bound_env[node.id])
        lk = "__output__" if node.id.lower() in _OUTPUT_VAR_ALIASES else node.id
        if lk == "__output__" and output_alias_target:
            lk = output_alias_target
        return {lk: 1.0}, 0.0
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        fn = node.func.id
        if fn in {"abs", "min", "max", "round", "pow"}:
            ev = _safe_eval_numeric_ast(node, bound_env)
            return ({}, float(ev)) if ev is not None else None
        # Uninterpreted SUT function call: evaluate any numeric/bound args into canonical key!
        arg_parts: list[str] = []
        for a in node.args:
            ev = _safe_eval_numeric_ast(a, bound_env)
            if ev is not None:
                arg_parts.append(f"{ev:.6g}")
            else:
                arg_parts.append(_expr_key(a))
        for kw in sorted(node.keywords, key=lambda k: k.arg or ""):
            ev = _safe_eval_numeric_ast(kw.value, bound_env)
            arg_parts.append(f"{kw.arg}={ev:.6g}" if ev is not None else f"{kw.arg}={_expr_key(kw.value)}")
        return {f"{fn}({','.join(arg_parts)})": 1.0}, 0.0
    if isinstance(node, (ast.Subscript, ast.Attribute)):
        return {_expr_key(node): 1.0}, 0.0
    if isinstance(node, ast.IfExp):
        branch = node.body if _guard_holds_for_point(ast.unparse(node.test), bound_env) else node.orelse
        return _extract_linear_form(branch, bound_env, output_alias_target=output_alias_target)
    if isinstance(node, ast.UnaryOp):
        inner = _extract_linear_form(node.operand, bound_env, output_alias_target=output_alias_target)
        if inner is None:
            return None
        if isinstance(node.op, ast.UAdd):
            return inner
        if isinstance(node.op, ast.USub):
            return {k: -v for k, v in inner[0].items()}, -inner[1]
        return None
    if isinstance(node, ast.BinOp):
        lf = _extract_linear_form(node.left, bound_env, output_alias_target=output_alias_target)
        rf = _extract_linear_form(node.right, bound_env, output_alias_target=output_alias_target)
        if lf is None or rf is None:
            return None
        lc, lk = lf
        rc, rk = rf
        if isinstance(node.op, ast.Add):
            out = dict(lc)
            for k, v in rc.items():
                out[k] = out.get(k, 0.0) + v
            return {k: v for k, v in out.items() if abs(v) > 1e-12}, lk + rk
        if isinstance(node.op, ast.Sub):
            out = dict(lc)
            for k, v in rc.items():
                out[k] = out.get(k, 0.0) - v
            return {k: v for k, v in out.items() if abs(v) > 1e-12}, lk - rk
        if isinstance(node.op, ast.Mult):
            if not lc:
                return ({k: v * lk for k, v in rc.items() if abs(v * lk) > 1e-12}, lk * rk)
            if not rc:
                return ({k: v * rk for k, v in lc.items() if abs(v * rk) > 1e-12}, lk * rk)
            return None
        if isinstance(node.op, ast.Div):
            if not rc and abs(rk) > 1e-12:
                return ({k: v / rk for k, v in lc.items() if abs(v / rk) > 1e-12}, lk / rk)
            return None
        if isinstance(node.op, ast.FloorDiv) and not lc and not rc and abs(rk) > 1e-12:
            return {}, float(lk // rk)
        if isinstance(node.op, ast.Pow) and not lc and not rc and abs(rk) <= 6:
            return {}, float(lk ** rk)
    return None


def _linear_ineqs_from_cmp(
    lhs_ast: ast.AST,
    op: str,
    rhs_ast: ast.AST,
    cid: str,
    bound_env: Mapping[str, float],
    *,
    output_alias_target: str | None = None,
) -> list[tuple[dict[str, float], float, bool, frozenset[str]]]:
    """Convert `lhs <op> rhs` into 1 (or 2 for `==`) Fourier-Motzkin linear inequalities."""

    if op not in {"<=", "<", ">=", ">", "=="}:
        return []
    lf = _extract_linear_form(lhs_ast, bound_env, output_alias_target=output_alias_target)
    rf = _extract_linear_form(rhs_ast, bound_env, output_alias_target=output_alias_target)
    if lf is None or rf is None:
        return []
    # Canonicalize max_<stem> <= / min_<stem> >= on single-var bounds.
    lc, lk = lf
    rc, rk = rf
    if len(lc) == 1 and not rc:
        only_k, only_v = next(iter(lc.items()))
        if abs(only_v - 1.0) <= 1e-12:
            canon_k = _canonical_bound_key(only_k, op)
            if canon_k != only_k:
                lc = {canon_k: 1.0}
    # diff = lhs - rhs = sum(d_v * v) + d_const
    diff: dict[str, float] = dict(lc)
    for k, v in rc.items():
        diff[k] = diff.get(k, 0.0) - v
    diff = {k: v for k, v in diff.items() if abs(v) > 1e-12}
    d_const = lk - rk
    cset = frozenset({cid})
    if op == "<=":
        return [(diff, -d_const, False, cset)]
    if op == "<":
        return [(diff, -d_const, True, cset)]
    if op == ">=":
        return [({k: -v for k, v in diff.items()}, d_const, False, cset)]
    if op == ">":
        return [({k: -v for k, v in diff.items()}, d_const, True, cset)]
    if op == "==":
        return [
            (diff, -d_const, False, cset),
            ({k: -v for k, v in diff.items()}, d_const, False, cset),
        ]
    return []


def _eval_const_cmp(op: str, lv: Any, rv: Any) -> bool:
    if op == "==":
        return lv == rv
    if op == "!=":
        return lv != rv
    if isinstance(lv, (int, float)) and isinstance(rv, (int, float)) and not isinstance(lv, bool) and not isinstance(rv, bool):
        if op == "<":
            return lv < rv
        if op == "<=":
            return lv <= rv
        if op == ">":
            return lv > rv
        if op == ">=":
            return lv >= rv
    return True


_OUTPUT_VAR_ALIASES: frozenset[str] = frozenset(
    {"result", "output", "ret", "return_value", "value", "res", "ans", "answer", "out", "response"}
)

_ENUM_WORD_PAIRS: tuple[frozenset[str], ...] = (
    frozenset({"json", "xml", "yaml", "csv", "toml", "html", "text", "binary"}),
    frozenset({"asc", "ascending", "desc", "descending"}),
    frozenset({"sync", "synchronous", "async", "asynchronous"}),
    frozenset({"utc", "local"}),
    frozenset({"allow", "deny", "accept", "reject"}),
    frozenset({"strict", "lenient", "permissive"}),
    frozenset({"upper", "uppercase", "lower", "lowercase"}),
    frozenset({"read", "write", "readonly", "readwrite"}),
)


def _are_disjoint_enum_names(a: str, b: str) -> bool:
    al, bl = a.lower(), b.lower()
    if al == bl:
        return False
    return any(al in group and bl in group for group in _ENUM_WORD_PAIRS)


def _check_formal_constraints(
    records: Sequence[Mapping[str, Any]],
    smoke_examples: Sequence[Mapping[str, Any]],
    locked_test_points: Sequence[tuple[str, float, dict[str, float], str]] = (),
) -> tuple[set[str], list[str]]:
    """Parse ``formal_constraint`` clauses via Python AST and detect UNSAT contradictions."""

    conflict_ids: set[str] = set()
    reasons: list[str] = []

    # Per canonical expression key (carrying optional domain guard string):
    num_bounds: dict[str, list[tuple[str, float, str, str]]] = {}  # lhs -> [(op, val, cid, guard)]
    neq_nums: dict[str, list[tuple[float, str, str]]] = {}
    lit_eqs: dict[str, list[tuple[Any, str, str]]] = {}  # lhs -> [(literal, cid, guard)]
    lit_neqs: dict[str, list[tuple[Any, str, str]]] = {}
    sym_eqs: dict[str, list[tuple[ast.AST, str, str]]] = {}  # lhs -> [(rhs_ast, cid, guard)]
    sym_bounds: dict[str, list[tuple[str, ast.AST, str, str, bool]]] = {}  # canon_lhs -> [(op, norm_rhs_ast, cid, norm_guard, is_universal)]
    rel_pairs: list[tuple[str, str, str, str, str]] = []  # (lhs, op, rhs, cid, guard)
    mono_fn_dirs: dict[str, list[tuple[str, str]]] = {}  # fn_name -> [("inc"|"dec", cid)]
    universal_fn_bounds: dict[str, list[tuple[str, float, str, str]]] = {}  # fn_name -> [(op, val, cid, guard)]
    point_fn_eqs: dict[str, list[tuple[float, dict[str, float], str]]] = {}  # fn_name -> [(val, arg_env, cid)]
    for fn_nm_lt, val_lt, env_lt, cid_lt in locked_test_points:
        point_fn_eqs.setdefault(fn_nm_lt, []).append((val_lt, env_lt, cid_lt))
    allowed_sets: dict[str, list[tuple[frozenset[Any], str, str]]] = {}  # lhs -> [(set, cid, guard)]
    type_claims: dict[str, list[tuple[str, str, str]]] = {}  # expr -> [(type_name, cid, guard)]
    expr_bounds_ast: list[tuple[ast.AST, str, float, str, str]] = []  # (lhs_ast, op, val, cid, guard)
    raw_cmps: list[tuple[ast.AST, str, ast.AST, str, str, bool, tuple[str, ...]]] = []  # (lhs, op, rhs, cid, guard, is_universal, q_vars)
    path_pred_pos: dict[str, list[str]] = {}
    path_pred_neg: dict[str, list[str]] = {}

    def _collect_clauses(
        node: ast.AST,
        cid: str,
        guard: str,
        is_universal: bool = False,
        q_vars: tuple[str, ...] = (),
    ) -> None:
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
            for val in node.values:
                _collect_clauses(val, cid, guard, is_universal, q_vars)
            return
        if isinstance(node, ast.Tuple) and node.elts:
            # Distinguish leading domain guards (`forall x > 0, y > 0, f(x, y) >= x + y`)
            # from comma-separated body conjuncts (`forall x >= 0: f(x) >= x, f(x) <= 100`).
            def _has_target_expr(n: ast.AST) -> bool:
                return any(_is_target_lhs(sub) for sub in ast.walk(n))

            extra_guards: list[str] = []
            body_elts: list[ast.AST] = []
            for idx_e, elt in enumerate(node.elts):
                if not body_elts and idx_e < len(node.elts) - 1 and not _has_target_expr(elt):
                    extra_guards.append(ast.unparse(elt))
                else:
                    body_elts.append(elt)
            merged_g = " and ".join(([guard] if guard else []) + extra_guards)
            for b_elt in body_elts:
                _collect_clauses(b_elt, cid, merged_g, is_universal, q_vars)
            return
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            inner = node.operand
            if isinstance(inner, ast.Compare) and len(inner.ops) == 1:
                op_orig = _OP_MAP.get(type(inner.ops[0]))
                if op_orig and op_orig in _NEGATE_OP:
                    neg_op_cls = {
                        "==": ast.Eq, "!=": ast.NotEq, "<": ast.Lt, "<=": ast.LtE, ">": ast.Gt, ">=": ast.GtE
                    }[_NEGATE_OP[op_orig]]
                    neg_cmp = ast.Compare(left=inner.left, ops=[neg_op_cls()], comparators=inner.comparators)
                    _collect_clauses(neg_cmp, cid, guard, is_universal, q_vars)
                    return
            if isinstance(inner, ast.BoolOp) and isinstance(inner.op, ast.Or):
                for sub_v in inner.values:
                    _collect_clauses(ast.UnaryOp(op=ast.Not(), operand=sub_v), cid, guard, is_universal, q_vars)
                return
            lit_eqs.setdefault(_expr_key(inner), []).append((False, cid, guard))
            return
        if isinstance(node, ast.Constant) and node.value is False:
            conflict_ids.add(cid)
            reasons.append(f"formal_constraint {cid} is identically False")
            return
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "isinstance" and len(node.args) == 2:
            if isinstance(node.args[1], ast.Name):
                type_claims.setdefault(_expr_key(node.args[0]), []).append((node.args[1].id, cid, guard))
            return
        if isinstance(node, ast.Compare):
            left = node.left
            for op_node, right in zip(node.ops, node.comparators):
                if isinstance(op_node, ast.In) and isinstance(right, (ast.Set, ast.List, ast.Tuple)):
                    vals = [_const_literal(e) for e in right.elts]
                    if vals and all(ok for ok, _ in vals):
                        allowed_sets.setdefault(_expr_key(left), []).append((frozenset(v for _, v in vals), cid, guard))
                    left = right
                    continue
                op = _OP_MAP.get(type(op_node))
                if not op:
                    left = right
                    continue
                # type(x) == int
                if (
                    op == "=="
                    and isinstance(left, ast.Call)
                    and isinstance(left.func, ast.Name)
                    and left.func.id == "type"
                    and len(left.args) == 1
                    and isinstance(right, ast.Name)
                ):
                    type_claims.setdefault(_expr_key(left.args[0]), []).append((right.id, cid, guard))
                    left = right
                    continue
                l_is_c, l_val = _const_literal(left)
                r_is_c, r_val = _const_literal(right)
                if l_is_c and r_is_c:
                    if not _eval_const_cmp(op, l_val, r_val):
                        conflict_ids.add(cid)
                        reasons.append(f"formal_constraint {cid} asserts impossible constant relation ({l_val!r} {op} {r_val!r})")
                    left = right
                    continue
                if l_is_c and not r_is_c:
                    left_e, op_e, r_val_e, r_is_c_e = right, _FLIP_OP[op], l_val, True
                    right_e = left
                else:
                    left_e, op_e, r_val_e, r_is_c_e = left, op, r_val, r_is_c
                    right_e = right

                lk = _expr_key(left_e)
                raw_cmps.append((left_e, op_e, right_e, cid, guard, is_universal, q_vars))
                if r_is_c_e:
                    if isinstance(r_val_e, (int, float)) and not isinstance(r_val_e, bool):
                        fv = float(r_val_e)
                        if op_e == "!=":
                            neq_nums.setdefault(lk, []).append((fv, cid, guard))
                        else:
                            ck = _canonical_bound_key(lk, op_e)
                            num_bounds.setdefault(ck, []).append((op_e, fv, cid, guard))
                            if isinstance(left_e, ast.BinOp):
                                expr_bounds_ast.append((left_e, op_e, fv, cid, guard))
                            if isinstance(left_e, ast.Call) and isinstance(left_e.func, ast.Name):
                                fn_name = left_e.func.id
                                const_args = [_const_literal(a) for a in left_e.args]
                                kw_const = [_const_literal(kw.value) for kw in left_e.keywords]
                                all_c = const_args + kw_const
                                if all_c and all(c[0] for c in all_c) and op_e == "==":
                                    arg_env: dict[str, float] = {}
                                    for i, c in enumerate(const_args):
                                        if isinstance(c[1], (int, float)) and not isinstance(c[1], bool):
                                            arg_env[f"arg{i}"] = float(c[1])
                                    for kw, c in zip(left_e.keywords, kw_const):
                                        if kw.arg and isinstance(c[1], (int, float)) and not isinstance(c[1], bool):
                                            arg_env[kw.arg] = float(c[1])
                                    point_fn_eqs.setdefault(fn_name, []).append((fv, arg_env, cid))
                                elif not all_c or not all(c[0] for c in all_c):
                                    universal_fn_bounds.setdefault(fn_name, []).append((op_e, fv, cid, guard))
                        # Also isolate target & record constant bounds in sym_bounds so `f(x) <= 100` clashes with `f(x) >= x`!
                        iso_l, iso_op, iso_r = _canonicalize_symbolic_comparison(left_e, op_e, ast.Constant(value=fv))
                        norm_lk_c, norm_rhs_c, norm_g_c = _normalize_call_key_and_rhs(iso_l, iso_r, guard)
                        call_univ = bool(
                            is_universal
                            or (
                                isinstance(iso_l, ast.Call)
                                and iso_l.args
                                and all(isinstance(a, ast.Name) for a in iso_l.args)
                            )
                        )
                        sym_bounds.setdefault(norm_lk_c, []).append((iso_op, norm_rhs_c, cid, norm_g_c, call_univ))
                    else:
                        if op_e == "==":
                            lit_eqs.setdefault(lk, []).append((r_val_e, cid, guard))
                        elif op_e == "!=":
                            lit_neqs.setdefault(lk, []).append((r_val_e, cid, guard))
                else:
                    rk = _expr_key(right_e)
                    rel_pairs.append((lk, op_e, rk, cid, guard))
                    if op_e == "==":
                        sym_eqs.setdefault(lk, []).append((right_e, cid, guard))
                    iso_l, iso_op, iso_r = _canonicalize_symbolic_comparison(left_e, op_e, right_e)
                    norm_lk, norm_rhs, norm_g = _normalize_call_key_and_rhs(iso_l, iso_r, guard)
                    call_univ = bool(
                        is_universal
                        or (
                            isinstance(iso_l, ast.Call)
                            and iso_l.args
                            and all(isinstance(a, ast.Name) for a in iso_l.args)
                        )
                    )
                    sym_bounds.setdefault(norm_lk, []).append((iso_op, norm_rhs, cid, norm_g, call_univ))
                    # Detect monotonicity `x1 < x2 => f(x1) < f(x2)` vs `f(a) > f(b)` across arbitrary dummy names.
                    if (
                        isinstance(left_e, ast.Call)
                        and isinstance(right_e, ast.Call)
                        and isinstance(left_e.func, ast.Name)
                        and isinstance(right_e.func, ast.Name)
                        and left_e.func.id == right_e.func.id
                        and len(left_e.args) == 1
                        and len(right_e.args) == 1
                        and isinstance(left_e.args[0], ast.Name)
                        and isinstance(right_e.args[0], ast.Name)
                        and guard
                    ):
                        a1, a2 = left_e.args[0].id, right_e.args[0].id
                        g_clean = re.sub(r"\s+", "", guard)
                        if f"{a1}<{a2}" in g_clean or f"{a2}>{a1}" in g_clean:
                            if op_e == "<":
                                mono_fn_dirs.setdefault(left_e.func.id, []).append(("inc", cid))
                            elif op_e == ">":
                                mono_fn_dirs.setdefault(left_e.func.id, []).append(("dec", cid))
                        elif f"{a1}>{a2}" in g_clean or f"{a2}<{a1}" in g_clean:
                            if op_e == ">":
                                mono_fn_dirs.setdefault(left_e.func.id, []).append(("inc", cid))
                            elif op_e == "<":
                                mono_fn_dirs.setdefault(left_e.func.id, []).append(("dec", cid))
                left = right
            return
        if isinstance(node, ast.Name):
            lit_eqs.setdefault(node.id, []).append((True, cid, guard))

    def _extract_qvars_from_head(q_head: str) -> tuple[str, ...]:
        cleaned = re.sub(r"\b(?:where|such\s+that|with|in|and|or|not|positive|non[-\s]?negative|int|float|real|reals|integers?|natural|nat|R|Z|N)\b", " ", q_head, flags=re.I)
        found: list[str] = []
        for tok in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", cleaned):
            if tok not in {"True", "False", "None", "inf", "infinity"} and tok not in found:
                found.append(tok)
        return tuple(found)

    def _ingest_expr_text(raw_fc: str, cid: str) -> None:
        for segment in re.split(r"[;\n]+", raw_fc):
            seg = re.sub(r"(?<!\d)\.$", "", segment.strip().strip("`")).strip()
            if not seg:
                continue
            # Functional path edit predicates (`must_modify(src/a.py)` vs `must_not_modify(src/a.py)`).
            m_pos_p = re.match(r"^(?:must_modify|must_edit|requires_edit|edit|modify)\s*\(\s*['\"]?([^'\")\s]+)['\"]?\s*\)$", seg, flags=re.I)
            if m_pos_p:
                path_pred_pos.setdefault(m_pos_p.group(1).lstrip("./"), []).append(cid)
                continue
            m_neg_p = re.match(r"^(?:must_not_modify|must_not_edit|no_writes|forbid_edit|readonly|locked)\s*\(\s*['\"]?([^'\")\s]+)['\"]?\s*\)$", seg, flags=re.I)
            if m_neg_p:
                path_pred_neg.setdefault(m_neg_p.group(1).lstrip("./"), []).append(cid)
                continue
            guard = ""
            is_universal = False
            q_vars: tuple[str, ...] = ()
            # Support trailing quantifier (`f(x) >= x for all x >= 0` / `f(x) <= 100 where x >= 0`).
            m_trail = re.match(r"^(.+?)\s+(?:for\s+all|for\s+every|forall|∀|where)\s+(.+)$", seg, flags=re.I)
            if m_trail and not re.match(r"^(?:for\s+all|for\s+every|forall|∀)\b", seg, flags=re.I):
                body_part = m_trail.group(1).strip().rstrip(",(")
                q_tail = m_trail.group(2).strip().rstrip(").")
                is_universal = True
                q_vars = _extract_qvars_from_head(q_tail)
                if any(
                    tok in q_tail.lower()
                    for tok in ("<", ">", "=", "≤", "≥", "!=", " in ", "∈", "positive", "non-negative", "nonnegative")
                ):
                    guard = q_tail
                seg = body_part
            # Support `if <cond> then <body>` / `when <cond>: <body>`
            m_ifthen = re.match(r"^(?:if|when)\s+(.+?)\s+(?:then|:)\s+(.+)$", seg, flags=re.I)
            if m_ifthen:
                is_universal = True
                prem_it = m_ifthen.group(1).strip()
                guard = f"{guard} and {prem_it}" if guard else prem_it
                seg = m_ifthen.group(2).strip()
            # Extract leading quantifier domain guard (`∀x >= 0: ...`, `forall x, y > 0: ...`, `forall x >= 0 => ...`, `forall x >= 0 | ...`, `forall x. ...`, `forall x > 0, ...`).
            q_match = re.match(r"^(?:(?:for\s+all|for\s+every|forall)\s+|∀\s*)([^:|]+)[:|]\s*(.+)$", seg, flags=re.I)
            if not q_match:
                q_match = re.match(r"^(?:(?:for\s+all|for\s+every|forall)\s+|∀\s*)([^.=>→\-]+)\.\s+(.+)$", seg, flags=re.I)
            if not q_match and any(a in seg for a in ("=>", "→", "->")):
                q_match = re.match(r"^(?:(?:for\s+all|for\s+every|forall)\s+|∀\s*)(.+?)\s*(?:=>|→|->)\s*(.+)$", seg, flags=re.I)
                if q_match:
                    is_universal = True
                    q_head = q_match.group(1).strip()
                    q_vars = q_vars or _extract_qvars_from_head(q_head)
                    guard = f"{guard} and {q_head}" if guard else q_head
                    seg = q_match.group(2).strip()
                    q_match = None
            if not q_match:
                q_match = re.match(r"^(?:(?:for\s+all|for\s+every|forall)\s+|∀\s*)([^,]+),\s*(.+)$", seg, flags=re.I)
            if q_match:
                is_universal = True
                q_head = q_match.group(1).strip()
                q_vars = q_vars or _extract_qvars_from_head(q_head)
                seg = q_match.group(2).strip()
                if any(
                    tok in q_head.lower()
                    for tok in ("<", ">", "=", "≤", "≥", "!=", " in ", "∈", "positive", "non-negative", "nonnegative", "where", "such that")
                ):
                    guard = f"{guard} and {q_head}" if guard else q_head
            # Extract implication premise guard (`x >= 100 => y == 0.1` or `IMPLIES`)
            seg = re.sub(r"\bIMPLIES\b", "=>", seg)
            for arrow in ("=>", "→", "->"):
                if arrow in seg:
                    is_universal = True
                    prem, cons = seg.split(arrow, 1)
                    prem_clean = re.sub(r"^(?:(?:for\s+all|for\s+every|forall)\s+|∀\s*)", "", prem.strip(), flags=re.I).strip()
                    guard = f"{guard} and {prem_clean}" if guard else prem_clean
                    q_vars = q_vars or _extract_qvars_from_head(prem_clean)
                    seg = cons.strip()
                    break
            norm = _normalize_formal_expr(seg)
            tree: ast.Expression | None = None
            try:
                tree = ast.parse(norm, mode="eval")
            except SyntaxError:
                m_lbl = re.match(r"^[A-Za-z_][A-Za-z0-9_ -]{0,30}:\s*(.+)$", seg)
                if m_lbl:
                    try:
                        tree = ast.parse(_normalize_formal_expr(m_lbl.group(1)), mode="eval")
                    except SyntaxError:
                        tree = None
            if tree is not None:
                _collect_clauses(tree.body, cid, guard, is_universal, q_vars)

    inline_eq_re = re.compile(
        r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*(?:\([^()]{1,40}\))?)\s*(==|!=|<=|>=|<|>)\s*(-?\d+(?:\.\d+)?(?:ms|s|mb|kb|%)?|True|False|None|['\"][^'\"]+['\"])",
        re.I,
    )
    quant_desc_re = re.compile(
        r"((?:for\s+all|for\s+every|forall|∀)\s+[^.;\n]{1,60}[: ,]\s*[A-Za-z0-9_().+\-*/\s<>!=≤≥≠]+)",
        re.I,
    )
    for rec in records:
        cid = str(rec["id"])
        fc = str(rec.get("formal_constraint") or "").strip()
        if fc:
            _ingest_expr_text(fc, cid)
        else:
            # Also extract explicit quantified formulas, backticked expressions, and unguarded inline equations from description.
            desc = str(rec.get("raw", {}).get("description") or "")
            for qm in quant_desc_re.finditer(desc):
                _ingest_expr_text(qm.group(1).strip().rstrip("."), cid)
            for bt in re.findall(r"`([^`]{3,140})`", desc):
                if any(op in bt for op in ("<", ">", "=", "≤", "≥", "≠", "=>", "forall", "∀")):
                    _ingest_expr_text(bt, cid)
            for m in inline_eq_re.finditer(desc):
                before = desc[: m.start()].lower()
                prev_toks = re.findall(r"[a-zA-Z_]+", before)[-3:]
                if any(w in {"if", "when", "for", "where", "given", "whenever", "case"} for w in prev_toks):
                    continue
                _ingest_expr_text(m.group(0), cid)

    # Check 1: Numeric interval contradictions per canonical LHS (only when guards overlap!).
    for lk, items in sorted(num_bounds.items()):
        for i in range(len(items)):
            op1, v1, cid1, g1 = items[i]
            for j in range(i + 1, len(items)):
                op2, v2, cid2, g2 = items[j]
                if _guards_overlap(g1, g2) and _bounds_conflict(op1, v1, op2, v2):
                    conflict_ids.update((cid1, cid2))
                    reasons.append(f"formal_constraint conflict on {lk}: {cid1} ({op1} {v1}) vs {cid2} ({op2} {v2})")
            if op1 == "==":
                for neq_v, cid_neq, g_neq in neq_nums.get(lk, []):
                    if _guards_overlap(g1, g_neq) and abs(v1 - neq_v) <= 1e-12:
                        conflict_ids.update((cid1, cid_neq))
                        reasons.append(f"formal_constraint conflict on {lk}: {cid1} (== {v1}) vs {cid_neq} (!= {neq_v})")

    # Check 1b: Derive unguarded variable intervals [lo, hi] and check linear BinOp bounds & equality propagation!
    var_intervals: dict[str, tuple[float | None, bool, str, float | None, bool, str]] = {}
    for lk, items in num_bounds.items():
        lo_v: float | None = None
        lo_inc = True
        lo_cid = ""
        hi_v: float | None = None
        hi_inc = True
        hi_cid = ""
        for op, v, cid, g in items:
            if g:
                continue
            if op in {">=", "=="}:
                if lo_v is None or v > lo_v:
                    lo_v, lo_inc, lo_cid = v, True, cid
            elif op == ">":
                if lo_v is None or v > lo_v or (v == lo_v and lo_inc):
                    lo_v, lo_inc, lo_cid = v, False, cid
            if op in {"<=", "=="}:
                if hi_v is None or v < hi_v:
                    hi_v, hi_inc, hi_cid = v, True, cid
            elif op == "<":
                if hi_v is None or v < hi_v or (v == hi_v and hi_inc):
                    hi_v, hi_inc, hi_cid = v, False, cid
        if lo_v is not None or hi_v is not None:
            var_intervals[lk] = (lo_v, lo_inc, lo_cid, hi_v, hi_inc, hi_cid)

    def _eval_interval_ast(node: ast.AST) -> tuple[float | None, bool, set[str], float | None, bool, set[str]]:
        ok_c, cv = _const_literal(node)
        if ok_c and isinstance(cv, (int, float)) and not isinstance(cv, bool):
            f = float(cv)
            return f, True, set(), f, True, set()
        if isinstance(node, ast.Name) and node.id in var_intervals:
            lo, li, lc, hi, hi_i, hc = var_intervals[node.id]
            return lo, li, ({lc} if lc else set()), hi, hi_i, ({hc} if hc else set())
        if isinstance(node, ast.BinOp):
            llo, lli, llc, lhi, lhi_i, lhc = _eval_interval_ast(node.left)
            rlo, rli, rlc, rhi, rhi_i, rhc = _eval_interval_ast(node.right)
            if isinstance(node.op, ast.Add):
                lo = (llo + rlo) if (llo is not None and rlo is not None) else None
                hi = (lhi + rhi) if (lhi is not None and rhi is not None) else None
                return lo, (lli and rli), (llc | rlc), hi, (lhi_i and rhi_i), (lhc | rhc)
            if isinstance(node.op, ast.Sub):
                lo = (llo - rhi) if (llo is not None and rhi is not None) else None
                hi = (lhi - rlo) if (lhi is not None and rlo is not None) else None
                return lo, (lli and rhi_i), (llc | rhc), hi, (lhi_i and rli), (lhc | rlc)
            if isinstance(node.op, ast.Mult):
                ok_lc, lcv = _const_literal(node.left)
                ok_rc, rcv = _const_literal(node.right)
                if ok_lc and isinstance(lcv, (int, float)) and not isinstance(lcv, bool) and lcv > 0:
                    c = float(lcv)
                    return (c * rlo if rlo is not None else None), rli, rlc, (c * rhi if rhi is not None else None), rhi_i, rhc
                if ok_rc and isinstance(rcv, (int, float)) and not isinstance(rcv, bool) and rcv > 0:
                    c = float(rcv)
                    return (c * llo if llo is not None else None), lli, llc, (c * lhi if lhi is not None else None), lhi_i, lhc
        return None, True, set(), None, True, set()

    for lhs_ast, op, val, cid, guard in expr_bounds_ast:
        if guard:
            continue
        elo, eli, elc, ehi, ehi_i, ehc = _eval_interval_ast(lhs_ast)
        if elo is not None and op in {"<=", "<", "=="}:
            if _bounds_conflict(">=" if eli else ">", elo, op, val):
                conflict_ids.add(cid)
                conflict_ids.update(elc)
                reasons.append(f"linear interval UNSAT on {_expr_key(lhs_ast)}: derived >= {elo} vs {cid} ({op} {val})")
        if ehi is not None and op in {">=", ">", "=="}:
            if _bounds_conflict("<=" if ehi_i else "<", ehi, op, val):
                conflict_ids.add(cid)
                conflict_ids.update(ehc)
                reasons.append(f"linear interval UNSAT on {_expr_key(lhs_ast)}: derived <= {ehi} vs {cid} ({op} {val})")

    # Propagate unguarded `y == <expr>` against bounds on `y`.
    for lk, eqs in sorted(sym_eqs.items()):
        if lk not in var_intervals:
            continue
        ylo, yli, ylc, yhi, yhi_i, yhc = var_intervals[lk]
        for rhs_ast, cid, guard in eqs:
            if guard:
                continue
            rlo, rli, rlc, rhi, rhi_i, rhc = _eval_interval_ast(rhs_ast)
            if rlo is not None and yhi is not None and _bounds_conflict(">=" if rli else ">", rlo, "<=" if yhi_i else "<", yhi):
                conflict_ids.update((cid, yhc))
                conflict_ids.update(rlc)
                reasons.append(f"propagated UNSAT on {lk}: {cid} implies >= {rlo} vs {yhc} (<= {yhi})")
            if rhi is not None and ylo is not None and _bounds_conflict("<=" if rhi_i else "<", rhi, ">=" if yli else ">", ylo):
                conflict_ids.update((cid, ylc))
                conflict_ids.update(rhc)
                reasons.append(f"propagated UNSAT on {lk}: {cid} implies <= {rhi} vs {ylc} (>= {ylo})")

    # Check 2: Literal (bool/str/None) equality vs inequality & allowed-set & type contradictions.
    for lk, eq_list in sorted(lit_eqs.items()):
        for i in range(len(eq_list)):
            v1, cid1, g1 = eq_list[i]
            for j in range(i + 1, len(eq_list)):
                v2, cid2, g2 = eq_list[j]
                if _guards_overlap(g1, g2) and (type(v1) is not type(v2) or v1 != v2):
                    conflict_ids.update((cid1, cid2))
                    reasons.append(f"formal_constraint literal conflict on {lk}: {cid1} ({v1!r}) vs {cid2} ({v2!r})")
            for nv, cid_neq, g_neq in lit_neqs.get(lk, []):
                if _guards_overlap(g1, g_neq) and type(v1) is type(nv) and v1 == nv:
                    conflict_ids.update((cid1, cid_neq))
                    reasons.append(f"formal_constraint conflict on {lk}: {cid1} (== {v1!r}) vs {cid_neq} (!= {nv!r})")

    for lk, sets_list in sorted(allowed_sets.items()):
        for i in range(len(sets_list)):
            s1, c1, g1 = sets_list[i]
            for j in range(i + 1, len(sets_list)):
                s2, c2, g2 = sets_list[j]
                if _guards_overlap(g1, g2) and not (s1 & s2):
                    conflict_ids.update((c1, c2))
                    reasons.append(f"disjoint allowed sets on {lk}: {c1} vs {c2}")

    _COMPAT_TYPE_PAIRS = {frozenset({"bool", "int"}), frozenset({"int", "float"})}
    for expr_k, tlist in sorted(type_claims.items()):
        for i in range(len(tlist)):
            t1, c1, g1 = tlist[i]
            for j in range(i + 1, len(tlist)):
                t2, c2, g2 = tlist[j]
                if _guards_overlap(g1, g2) and t1 != t2 and frozenset({t1, t2}) not in _COMPAT_TYPE_PAIRS:
                    conflict_ids.update((c1, c2))
                    reasons.append(f"conflicting type constraints on {expr_k}: {c1} ({t1}) vs {c2} ({t2})")

    # Check 3: Two-expression relational contradictions + transitive cycle detection (a < b < c <= a).
    canon_rels: dict[tuple[str, str], list[tuple[str, str, str]]] = {}
    order_edges: list[tuple[str, str, bool, str]] = []  # (u, v, strict, cid) meaning u < v or u <= v
    for lk, op, rk, cid, guard in rel_pairs:
        if lk <= rk:
            canon_rels.setdefault((lk, rk), []).append((op, cid, guard))
        else:
            canon_rels.setdefault((rk, lk), []).append((_FLIP_OP[op], cid, guard))
        if not guard:
            if op == "<":
                order_edges.append((lk, rk, True, cid))
            elif op == "<=":
                order_edges.append((lk, rk, False, cid))
            elif op == ">":
                order_edges.append((rk, lk, True, cid))
            elif op == ">=":
                order_edges.append((rk, lk, False, cid))
    for (a, b), ops in sorted(canon_rels.items()):
        for i in range(len(ops)):
            op1, c1, g1 = ops[i]
            for j in range(i + 1, len(ops)):
                op2, c2, g2 = ops[j]
                pair = {op1, op2}
                if _guards_overlap(g1, g2) and (
                    pair in ({"<", ">"}, {"<", ">="}, {"<", "=="}, {">", "<="}, {">", "=="}, {"==", "!="})
                ):
                    conflict_ids.update((c1, c2))
                    reasons.append(f"formal_constraint order conflict between {c1} ({a} {op1} {b}) and {c2} ({a} {op2} {b})")

    if len(order_edges) >= 2:
        adj: dict[str, list[tuple[str, bool, str]]] = {}
        for u, v, strict, cid in order_edges:
            adj.setdefault(u, []).append((v, strict, cid))
        for start in sorted(adj):
            stack: list[tuple[str, bool, list[str], set[str]]] = [(start, False, [], {start})]
            while stack:
                cur, has_strict, cids_path, visited = stack.pop()
                for nxt, edge_strict, ecid in adj.get(cur, []):
                    new_strict = has_strict or edge_strict
                    new_cids = cids_path + [ecid]
                    if nxt == start and new_strict:
                        conflict_ids.update(new_cids)
                        reasons.append(f"transitive order cycle involving {sorted(set(new_cids))}")
                    elif nxt not in visited and len(visited) < 8:
                        stack.append((nxt, new_strict, new_cids, visited | {nxt}))

    # Check 4: Conflicting symbolic formulas for same LHS (distinct per-var test points + enum-name conflicts).
    for lk, eqs in sorted(sym_eqs.items()):
        for i in range(len(eqs)):
            rhs1, cid1, g1 = eqs[i]
            for j in range(i + 1, len(eqs)):
                rhs2, cid2, g2 = eqs[j]
                if not _guards_overlap(g1, g2) or _expr_key(rhs1) == _expr_key(rhs2):
                    continue
                if isinstance(rhs1, ast.Name) and isinstance(rhs2, ast.Name):
                    if _are_disjoint_enum_names(rhs1.id, rhs2.id):
                        conflict_ids.update((cid1, cid2))
                        reasons.append(f"conflicting enum targets on {lk}: {cid1} ({rhs1.id}) vs {cid2} ({rhs2.id})")
                    continue
                vars1 = {n.id for n in ast.walk(rhs1) if isinstance(n, ast.Name)}
                vars2 = {n.id for n in ast.walk(rhs2) if isinstance(n, ast.Name)}
                if vars1 != vars2 and not (vars1 <= vars2 or vars2 <= vars1):
                    continue
                vars_used = sorted(vars1 | vars2)
                disagreed = False
                for base_s in (-2.0, 0.0, 1.0, 3.0, 7.0, 13.0):
                    env = {v: base_s + idx * 1.7 + 0.3 for idx, v in enumerate(vars_used)}
                    if g1 and not _guard_holds_for_point(g1, env):
                        continue
                    if g2 and not _guard_holds_for_point(g2, env):
                        continue
                    e1 = _safe_eval_numeric_ast(rhs1, env)
                    e2 = _safe_eval_numeric_ast(rhs2, env)
                    if e1 is not None and e2 is not None and abs(e1 - e2) > 1e-9:
                        disagreed = True
                        break
                if disagreed:
                    conflict_ids.update((cid1, cid2))
                    reasons.append(f"conflicting formal formulas on {lk}: {cid1} vs {cid2}")

    # Check 4b: Quantified & symbolic inequality UNSAT checks (including symbolic vs constant bounds like
    # `forall x >= 0: f(x) >= x` vs `f(x) <= 100`, multi-var `forall x, y > 0: f(x, y) >= x + y` vs `<= max(x, y)`,
    # `f(x) >= x + 10` vs `f(y) <= y + 5`, and symbolic formulas vs concrete points / smoke_examples!).
    _safe_math_fns = frozenset({"abs", "min", "max", "round", "pow"})

    def _free_vars(expr: ast.AST) -> set[str]:
        return {n.id for n in ast.walk(expr) if isinstance(n, ast.Name) and n.id not in _safe_math_fns}

    def _witness_envs(vars_used: list[str], g1: str, g2: str) -> list[dict[str, float]]:
        scalars: list[float] = [
            -1e6, -1e5, -1000.0, -100.0, -10.0, -1.0, -0.5, -1e-3,
            0.0, 1e-3, 0.5, 1.0, 2.0, 5.0, 10.0, 50.0, 100.0, 1000.0, 1e5, 1e6,
        ]
        bvals = [bv for _, _, bv in _extract_guard_bounds(g1) + _extract_guard_bounds(g2)]
        for bv in bvals:
            for delta in (-1.0, -0.5, -0.1, -0.01, 0.0, 0.01, 0.1, 0.5, 1.0):
                scalars.append(bv + delta)
        if len(bvals) >= 2:
            sb = sorted(set(bvals))
            for k in range(len(sb) - 1):
                scalars.append((sb[k] + sb[k + 1]) / 2.0)
        uniq = sorted(set(scalars))
        envs: list[dict[str, float]] = []
        if len(vars_used) == 1:
            v0 = vars_used[0]
            for s in uniq:
                envs.append({v0: s})
        elif len(vars_used) == 2:
            v0, v1 = vars_used
            for s in uniq:
                envs.append({v0: s, v1: s})
            small = [-100.0, -1.0, 0.0, 0.5, 1.0, 5.0, 50.0, 1000.0]
            for a in small:
                for b in small:
                    if a != b:
                        envs.append({v0: a, v1: b})
        else:
            for s in uniq:
                envs.append({v: s for v in vars_used})
                envs.append({v: s + idx * 1.7 + 0.3 for idx, v in enumerate(vars_used)})
        return envs

    for norm_lk, s_items in sorted(sym_bounds.items()):
        for i in range(len(s_items)):
            op1, rhs1, cid1, g1, u1 = s_items[i]
            for j in range(i + 1, len(s_items)):
                op2, rhs2, cid2, g2, u2 = s_items[j]
                if not _guards_overlap(g1, g2):
                    continue
                vars1 = _free_vars(rhs1)
                vars2 = _free_vars(rhs2)
                gvars = {k for k, _, _ in _extract_guard_bounds(g1) + _extract_guard_bounds(g2)}
                vars_used = sorted(vars1 | vars2 | gvars)
                if not vars_used:
                    continue
                # Avoid false positives on two unrelated free existentials (`y >= a` vs `y <= b` where a, b are independent).
                if isinstance(rhs1, ast.Name) and isinstance(rhs2, ast.Name) and rhs1.id != rhs2.id and not (u1 and u2):
                    continue
                if not (u1 or u2) and vars1 and vars2 and not (vars1 <= vars2 or vars2 <= vars1):
                    continue

                is_quantified = bool(u1 or u2)
                conflict_hits = 0
                eval_hits = 0
                # If two 1-var bounds on a bare variable use disjoint dummy names (`forall x: total >= 2*x` vs `forall n: total <= n+10`),
                # unify them on the diagonal `x == n` so `total >= x` & `total <= y` stays FEASIBLE while `2*x > y+10` is caught!
                if (
                    "(" not in norm_lk
                    and len(vars1) == 1
                    and len(vars2) == 1
                    and vars1 != vars2
                ):
                    v_a, v_b = next(iter(vars1)), next(iter(vars2))
                    candidate_envs = [{v_a: env[v_a], v_b: env[v_a]} for env in _witness_envs([v_a], g1, g2)]
                else:
                    candidate_envs = _witness_envs(vars_used, g1, g2)
                for env in candidate_envs:
                    if g1 and not _guard_holds_for_point(g1, env):
                        continue
                    if g2 and not _guard_holds_for_point(g2, env):
                        continue
                    e1 = _safe_eval_numeric_ast(rhs1, env)
                    e2 = _safe_eval_numeric_ast(rhs2, env)
                    if e1 is not None and e2 is not None:
                        eval_hits += 1
                        if _bounds_conflict(op1, e1, op2, e2):
                            conflict_hits += 1
                            if is_quantified:
                                break
                if eval_hits >= 1 and (
                    (is_quantified and conflict_hits >= 1)
                    or (op1 == "==" and op2 == "==" and conflict_hits >= 1 and (vars1 == vars2 or not vars1 or not vars2))
                    or (eval_hits >= 2 and conflict_hits == eval_hits)
                ):
                    conflict_ids.update((cid1, cid2))
                    reasons.append(f"quantified symbolic bound UNSAT on {norm_lk}: {cid1} ({op1}) vs {cid2} ({op2})")

        # Evaluate symbolic equations/bounds on `f(__arg0__)` or `__output__` against concrete points & smoke_examples!
        fn_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\((__arg0__(?:,__arg\d+__)*)\)$", norm_lk)
        for op_s, rhs_s, cid_s, g_s, _u_s in s_items:
            if fn_m:
                fn_name = fn_m.group(1)
                for pt_v, arg_env, cid_p in point_fn_eqs.get(fn_name, []):
                    eval_env = dict(arg_env)
                    for k, v in arg_env.items():
                        if k.startswith("arg") and k[3:].isdigit():
                            eval_env[f"__arg{k[3:]}__"] = v
                    if not eval_env:
                        continue
                    if g_s and not _guard_holds_for_point(g_s, eval_env):
                        continue
                    rhs_val = _safe_eval_numeric_ast(rhs_s, eval_env)
                    if rhs_val is not None and _bounds_conflict(op_s, rhs_val, "==", pt_v):
                        conflict_ids.update((cid_s, cid_p))
                        reasons.append(
                            f"symbolic formula {cid_s} ({fn_name} {op_s} {rhs_val}) contradicts point {cid_p} ({pt_v})"
                        )
            for sm in smoke_examples:
                exp = sm.get("expect")
                sm_in = sm.get("input")
                if not (isinstance(exp, (int, float)) and not isinstance(exp, bool) and isinstance(sm_in, Mapping)):
                    continue
                if not (fn_m or norm_lk == "__output__"):
                    continue
                sm_env = {str(k): float(v) for k, v in sm_in.items() if isinstance(v, (int, float)) and not isinstance(v, bool)}
                if not sm_env:
                    continue
                eval_env = dict(sm_env)
                for idx_v, v in enumerate(sm_env.values()):
                    eval_env.setdefault(f"__arg{idx_v}__", v)
                if g_s and not _guard_holds_for_point(g_s, eval_env, sm_in):
                    continue
                rhs_val = _safe_eval_numeric_ast(rhs_s, eval_env)
                if rhs_val is not None and _bounds_conflict(op_s, rhs_val, "==", float(exp)):
                    sm_id = str(sm.get("ac_id") or "smoke_example")
                    conflict_ids.update((cid_s, sm_id))
                    reasons.append(
                        f"symbolic formula {cid_s} ({norm_lk} {op_s} {rhs_val}) contradicts smoke_example {sm_id} (expect={exp})"
                    )

    # Check 4b-FM: Exact Fourier-Motzkin linear inequality UNSAT solver over:
    # (1) the unguarded static linear numeric system (multi-var chains/sums/differences), AND
    # (2) quantified symbolic linear systems instantiated at witness points in the shared domain
    #     (handling multi-function coupled constraints like `f(x) >= 0.2*x`,
    #      `g(x) == x - f(x)`, `g(x) >= 0.9*x`, uninterpreted base calls,
    #      and shifted recurrences like `f(x+1) >= f(x)+1` vs `f(x) <= 5`!).
    if raw_cmps:
        # (1) Unguarded static linear system (all unguarded non-quantified numeric constraints).
        static_fm: list[tuple[dict[str, float], float, bool, frozenset[str]]] = []
        for lhs_a, op_a, rhs_a, cid_a, g_a, u_a, _qv_a in raw_cmps:
            if not g_a and not u_a:
                static_fm.extend(_linear_ineqs_from_cmp(lhs_a, op_a, rhs_a, cid_a, {}))
        if len(static_fm) >= 2:
            fm_unsat, fm_cids = _fourier_motzkin_unsat(static_fm)
            if fm_unsat:
                conflict_ids.update(fm_cids)
                reasons.append(f"linear numeric inequality system UNSAT across {sorted(fm_cids)}")

        # (2) Quantified symbolic linear system instantiated at witness points.
        # Identify all quantified clauses & infer sole output function alias if unambiguous.
        fn_call_names: set[str] = set()
        all_q_vars: list[str] = []
        has_multi_var_clause = False
        all_guards_for_grid: list[str] = []
        literal_branches: list[dict[str, Any]] = [{}]
        seen_lit_sigs: set[tuple[tuple[str, Any], ...]] = {()}
        for lhs_a, op_a, rhs_a, cid_a, g_a, u_a, qv_a in raw_cmps:
            for sub in ast.walk(lhs_a):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id not in _safe_math_fns:
                    fn_call_names.add(sub.func.id)
            for sub in ast.walk(rhs_a):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id not in _safe_math_fns:
                    fn_call_names.add(sub.func.id)
            if g_a:
                all_guards_for_grid.append(g_a)
                lits = _extract_guard_literals(g_a)
                eq_map = {k: v for k, lop, v in lits if lop == "=="}
                if eq_map:
                    sig = tuple(sorted(eq_map.items()))
                    if sig not in seen_lit_sigs:
                        seen_lit_sigs.add(sig)
                        literal_branches.append(eq_map)
            is_fn_var_call = (
                isinstance(lhs_a, ast.Call)
                and isinstance(lhs_a.func, ast.Name)
                and bool(lhs_a.args)
                and all(isinstance(a, ast.Name) for a in lhs_a.args)
            )
            if u_a or g_a or is_fn_var_call:
                clause_qvars: list[str] = []
                for qv in qv_a:
                    if qv not in clause_qvars:
                        clause_qvars.append(qv)
                    if qv not in all_q_vars:
                        all_q_vars.append(qv)
                for var_g, _, _ in _extract_guard_bounds(g_a):
                    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var_g):
                        if var_g not in clause_qvars:
                            clause_qvars.append(var_g)
                        if var_g not in all_q_vars:
                            all_q_vars.append(var_g)
                if isinstance(lhs_a, ast.Call) and isinstance(lhs_a.func, ast.Name):
                    for a in lhs_a.args:
                        if isinstance(a, ast.Name):
                            if a.id not in clause_qvars:
                                clause_qvars.append(a.id)
                            if a.id not in all_q_vars:
                                all_q_vars.append(a.id)
                if len(clause_qvars) >= 2:
                    has_multi_var_clause = True

        if all_q_vars and (len(all_q_vars) <= 6 or not has_multi_var_clause):
            extra_scalars: list[float] = [
                -1e5, -1000.0, -100.0, -10.0, -1.0, -0.5, 0.0, 0.5, 1.0, 2.0, 5.0, 10.0, 50.0, 100.0, 1000.0, 1e5,
            ]
            grid_bvals: list[float] = []
            for gg in all_guards_for_grid:
                for _, _, bv in _extract_guard_bounds(gg):
                    grid_bvals.append(bv)
                    for d in (-1.0, -0.1, -0.01, 0.0, 0.01, 0.1, 1.0):
                        extra_scalars.append(bv + d)
            if len(grid_bvals) >= 2:
                sb_g = sorted(set(grid_bvals))
                for k_i in range(len(sb_g) - 1):
                    extra_scalars.append((sb_g[k_i] + sb_g[k_i + 1]) / 2.0)
            for fn_pts in point_fn_eqs.values():
                for _, aenv, _ in fn_pts:
                    extra_scalars.extend(aenv.values())
            for sm in smoke_examples:
                if isinstance(sm.get("input"), Mapping):
                    for sv in sm["input"].values():
                        if isinstance(sv, (int, float)) and not isinstance(sv, bool):
                            extra_scalars.append(float(sv))
            uniq_sc = sorted(set(extra_scalars))
            fm_envs: list[dict[str, float]] = []
            if len(all_q_vars) == 1:
                v0 = all_q_vars[0]
                fm_envs = [{v0: s} for s in uniq_sc]
            elif len(all_q_vars) == 2 and has_multi_var_clause:
                v0, v1 = all_q_vars
                fm_envs = [{v0: s, v1: s} for s in uniq_sc]
                small_p = [-10.0, 0.0, 0.5, 1.0, 5.0, 50.0, 1000.0]
                for a in small_p:
                    for b in small_p:
                        if a != b:
                            fm_envs.append({v0: a, v1: b})
            else:
                fm_envs = [{v: s for v in all_q_vars} for s in uniq_sc]

            sole_fn_name = next(iter(fn_call_names)) if len(fn_call_names) == 1 else None
            found_fm_quant = False
            for lit_env in literal_branches:
                if found_fm_quant:
                    break
                for w_env in fm_envs:
                    q_ineqs: list[tuple[dict[str, float], float, bool, frozenset[str]]] = []
                    out_alias = (
                        f"{sole_fn_name}({','.join(f'{w_env[v]:.6g}' for v in all_q_vars)})"
                        if sole_fn_name and len(all_q_vars) == 1
                        else None
                    )
                    for lhs_a, op_a, rhs_a, cid_a, g_a, u_a, qv_a in raw_cmps:
                        if g_a and not _guard_holds_for_point(g_a, w_env, lit_env):
                            continue
                        # Map clause's own dummy var(s) onto w_env if it used a different dummy name for 1-var calls.
                        local_env = dict(w_env)
                        if len(all_q_vars) == 1 and qv_a and len(qv_a) == 1 and qv_a[0] not in local_env:
                            local_env[qv_a[0]] = w_env[all_q_vars[0]]
                        q_ineqs.extend(
                            _linear_ineqs_from_cmp(
                                lhs_a, op_a, rhs_a, cid_a, local_env, output_alias_target=out_alias
                            )
                        )
                    # Include locked-test concrete points at this witness point if any!
                    for fn_lt, val_lt, env_lt, cid_lt in locked_test_points:
                        if env_lt:
                            args_s = ",".join(f"{v:.6g}" for _, v in sorted(env_lt.items()))
                            q_ineqs.append(({f"{fn_lt}({args_s})": 1.0}, val_lt, False, frozenset({cid_lt})))
                            q_ineqs.append(({f"{fn_lt}({args_s})": -1.0}, -val_lt, False, frozenset({cid_lt})))
                    if len(q_ineqs) >= 2:
                        u_hit, u_cids = _fourier_motzkin_unsat(q_ineqs)
                        if u_hit:
                            conflict_ids.update(u_cids)
                            reasons.append(
                                f"quantified linear symbolic system UNSAT at witness {w_env}: {sorted(u_cids)}"
                            )
                            found_fm_quant = True
                            break

            # Bounded step-unrolling for shifted recurrences like `f(x + 1) >= f(x) + 1` vs `f(x) <= 10`!
            if not found_fm_quant and len(all_q_vars) == 1:
                has_shifted_call = any(
                    isinstance(sub, ast.Call)
                    and any(isinstance(a, ast.BinOp) for a in sub.args)
                    for lhs_a, _, rhs_a, _, _, _, _ in raw_cmps
                    for sub in list(ast.walk(lhs_a)) + list(ast.walk(rhs_a))
                )
                if has_shifted_call:
                    v0 = all_q_vars[0]
                    unrolled: list[tuple[dict[str, float], float, bool, frozenset[str]]] = []
                    for step_val in range(0, 15):
                        s_env = {v0: float(step_val)}
                        for lhs_a, op_a, rhs_a, cid_a, g_a, u_a, _qv_a in raw_cmps:
                            if g_a and not _guard_holds_for_point(g_a, s_env, {}):
                                continue
                            unrolled.extend(_linear_ineqs_from_cmp(lhs_a, op_a, rhs_a, cid_a, s_env))
                    if len(unrolled) >= 2:
                        u_hit, u_cids = _fourier_motzkin_unsat(unrolled)
                        if u_hit:
                            conflict_ids.update(u_cids)
                            reasons.append(f"quantified recurrence UNSAT across {sorted(u_cids)}")

    # Check 4c: Monotonicity contradictions (strictly inc vs dec, constant fn, or concrete/smoke point clash).
    for fn_name, dirs in sorted(mono_fn_dirs.items()):
        inc_ids = [c for d, c in dirs if d == "inc"]
        dec_ids = [c for d, c in dirs if d == "dec"]
        if inc_ids and dec_ids:
            conflict_ids.update(inc_ids)
            conflict_ids.update(dec_ids)
            reasons.append(f"contradictory monotonicity on {fn_name}: {inc_ids} vs {dec_ids}")
        # Strictly monotonic function cannot be constant `f(x) == c` everywhere.
        for op_u, _val_u, cid_u, guard_u in universal_fn_bounds.get(fn_name, []):
            if op_u == "==" and not guard_u:
                conflict_ids.add(cid_u)
                conflict_ids.update(c for _, c in dirs)
                reasons.append(f"strictly monotonic {fn_name} contradicts constant equality {cid_u}")
        # Check pairs of concrete 1-arg points against monotonicity direction.
        pts_1d: list[tuple[float, float, str]] = []
        for pt_v, arg_env, cid_p in point_fn_eqs.get(fn_name, []):
            if len(arg_env) == 1:
                pts_1d.append((next(iter(arg_env.values())), pt_v, cid_p))
        for i in range(len(pts_1d)):
            x1, y1, c1 = pts_1d[i]
            for j in range(i + 1, len(pts_1d)):
                x2, y2, c2 = pts_1d[j]
                if abs(x1 - x2) <= 1e-12:
                    continue
                if x1 > x2:
                    x1, y1, c1, x2, y2, c2 = x2, y2, c2, x1, y1, c1
                if inc_ids and not (y1 < y2):
                    conflict_ids.update(inc_ids + [c1, c2])
                    reasons.append(f"strictly increasing {fn_name} contradicts points {c1} and {c2}")
                if dec_ids and not (y1 > y2):
                    conflict_ids.update(dec_ids + [c1, c2])
                    reasons.append(f"strictly decreasing {fn_name} contradicts points {c1} and {c2}")

    # Check 4d: Path predicate contradictions (`must_modify(p)` vs `must_not_modify(p)`).
    for p, pos_cids in sorted(path_pred_pos.items()):
        if p in path_pred_neg:
            conflict_ids.update(pos_cids)
            conflict_ids.update(path_pred_neg[p])
            reasons.append(f"contradictory path predicates on {p}: {pos_cids} vs {path_pred_neg[p]}")

    # Check 5: Universal function bounds vs each other, vs concrete points, AND output bounds vs smoke_examples.
    for fn_name, u_bounds in sorted(universal_fn_bounds.items()):
        for i in range(len(u_bounds)):
            op1, v1, cid1, g1 = u_bounds[i]
            for j in range(i + 1, len(u_bounds)):
                op2, v2, cid2, g2 = u_bounds[j]
                if _guards_overlap(g1, g2) and _bounds_conflict(op1, v1, op2, v2):
                    conflict_ids.update((cid1, cid2))
                    reasons.append(
                        f"universal formal_constraint conflict on {fn_name}: {cid1} ({op1} {v1}) vs {cid2} ({op2} {v2})"
                    )
        for op_u, val_u, cid_u, guard_u in u_bounds:
            for pt_v, arg_env, cid_p in point_fn_eqs.get(fn_name, []):
                if _guard_holds_for_point(guard_u, arg_env) and _bounds_conflict(op_u, val_u, "==", pt_v):
                    conflict_ids.update((cid_u, cid_p))
                    reasons.append(
                        f"formal_constraint {cid_u} ({fn_name} {op_u} {val_u}) contradicts {cid_p} ({fn_name} == {pt_v})"
                    )
            for sm in smoke_examples:
                exp = sm.get("expect")
                sm_in = sm.get("input")
                sm_env: dict[str, float] = {}
                if isinstance(sm_in, Mapping):
                    for k, v in sm_in.items():
                        if isinstance(v, (int, float)) and not isinstance(v, bool):
                            sm_env[str(k)] = float(v)
                if isinstance(exp, (int, float)) and not isinstance(exp, bool):
                    if _guard_holds_for_point(guard_u, sm_env, sm_in if isinstance(sm_in, Mapping) else None) and _bounds_conflict(op_u, val_u, "==", float(exp)):
                        sm_id = str(sm.get("ac_id") or "smoke_example")
                        conflict_ids.update((cid_u, sm_id))
                        reasons.append(
                            f"formal_constraint {cid_u} ({fn_name} {op_u} {val_u}) contradicts smoke_example {sm_id} (expect={exp})"
                        )

    # Check output-aliased & dict-field numeric bounds against smoke_examples.
    for lk, items in sorted(num_bounds.items()):
        for op_u, val_u, cid_u, guard_u in items:
            for sm in smoke_examples:
                exp = sm.get("expect")
                sm_in = sm.get("input")
                sm_env = {}
                if isinstance(sm_in, Mapping):
                    for k, v in sm_in.items():
                        if isinstance(v, (int, float)) and not isinstance(v, bool):
                            sm_env[str(k)] = float(v)
                if not _guard_holds_for_point(guard_u, sm_env, sm_in if isinstance(sm_in, Mapping) else None):
                    continue
                target_val: float | None = None
                if (lk == "__output__" or lk.lower() in _OUTPUT_VAR_ALIASES) and isinstance(exp, (int, float)) and not isinstance(exp, bool):
                    target_val = float(exp)
                elif isinstance(exp, Mapping) and lk in exp and isinstance(exp[lk], (int, float)) and not isinstance(exp[lk], bool):
                    target_val = float(exp[lk])
                if target_val is not None and _bounds_conflict(op_u, val_u, "==", target_val):
                    sm_id = str(sm.get("ac_id") or "smoke_example")
                    conflict_ids.update((cid_u, sm_id))
                    reasons.append(
                        f"formal_constraint {cid_u} ({lk} {op_u} {val_u}) contradicts smoke_example {sm_id} (expect={target_val})"
                    )

    return conflict_ids, reasons


def assess_task_feasibility(
    *,
    contract: Mapping[str, Any],
    repo_dir: str | pathlib.Path | None = None,
    base_sha: str | None = None,
    journal: HostJournal | None = None,
) -> dict[str, Any]:
    """Assess contract feasibility against base repo; auto-stop via ``escalate_to_human`` if infeasible."""

    task_id = str(contract.get("task_id") or "TASK-ESCALATION-CHECK")
    records = _collect_contract_constraints(contract)
    conflict_ids: set[str] = set()
    reasons: list[str] = []

    pub = contract.get("public_packet")
    smoke_examples = (
        [s for s in pub.get("smoke_examples") or [] if isinstance(s, Mapping)]
        if isinstance(pub, Mapping) and isinstance(pub.get("smoke_examples"), list)
        else []
    )

    # 0. Formal AST constraint satisfiability check (SPEC-V2 contract_version 2.0 formal_constraint).
    fc_conflicts, fc_reasons = _check_formal_constraints(records, smoke_examples)
    conflict_ids.update(fc_conflicts)
    reasons.extend(fc_reasons)

    # 1. Explicit human_required rung or unavailable external resources/credentials/hardware.
    if str(contract.get("declared_rung") or "") == "human_required":
        conflict_ids.add("declared_rung:human_required")
        reasons.append("contract declared_rung is human_required")
    for rec in records:
        raw = rec["raw"]
        if str(raw.get("declared_rung") or "") == "human_required" or raw.get("requires_human") is True:
            conflict_ids.add(rec["id"])
            reasons.append(f"{rec['id']} requires human_required verification")
        if raw.get("available") is False or raw.get("impossible") is True:
            conflict_ids.add(rec["id"])
            reasons.append(f"{rec['id']} depends on an unavailable or impossible constraint")

    for res_key in ("required_credentials", "required_secrets", "required_hardware", "missing_credentials", "blocked_by"):
        val = contract.get(res_key)
        if isinstance(val, list) and val:
            for item in val:
                if isinstance(item, Mapping):
                    if item.get("available") is False or res_key in {"missing_credentials", "blocked_by"}:
                        cid = str(item.get("id") or item.get("name") or res_key)
                        conflict_ids.add(cid)
                        reasons.append(f"unavailable resource {cid} ({res_key})")
                elif isinstance(item, str) and item.strip():
                    if res_key in {"missing_credentials", "blocked_by"}:
                        conflict_ids.add(item.strip())
                        reasons.append(f"blocked by missing resource {item.strip()}")
        elif isinstance(val, str) and val.strip() and res_key in {"missing_credentials", "blocked_by"}:
            conflict_ids.add(res_key)
            reasons.append(f"blocked by {val.strip()}")

    # 2. Numeric / inequality bound contradictions across constraints/ACs.
    all_bounds: list[tuple[str, str, float, str]] = []
    for rec in records:
        all_bounds.extend(_extract_numeric_bounds(rec))

    by_subject: dict[str, list[tuple[str, float, str]]] = {}
    for subj, op, val, cid in all_bounds:
        by_subject.setdefault(subj, []).append((op, val, cid))

    for subj, items in sorted(by_subject.items()):
        for i in range(len(items)):
            op1, v1, cid1 = items[i]
            for j in range(i + 1, len(items)):
                op2, v2, cid2 = items[j]
                if _bounds_conflict(op1, v1, op2, v2):
                    conflict_ids.add(cid1)
                    conflict_ids.add(cid2)
                    reasons.append(
                        f"mutually impossible numeric bounds on {subj!r}: "
                        f"{cid1} ({op1} {v1}) vs {cid2} ({op2} {v2})"
                    )

    # 3. Universal engineering polarity contradictions (network vs offline, write vs read-only, etc.).
    for axis_name, pos_pat, neg_pat in _POLARITY_AXES:
        pos_ids = [r["id"] for r in records if pos_pat.search(r["text"])]
        neg_ids = [r["id"] for r in records if neg_pat.search(r["text"])]
        if pos_ids and neg_ids:
            conflict_ids.update(pos_ids)
            conflict_ids.update(neg_ids)
            reasons.append(
                f"contradictory {axis_name} constraints: {sorted(set(pos_ids))} vs {sorted(set(neg_ids))}"
            )

    # 4. Generic "must <verb> <target>" vs "must not / never / forbid <verb> <target>" contradictions.
    must_pos_re = re.compile(r"\b(?:must|shall|always|require(?:s|d)?)\s+(?!not\b)([a-zA-Z_][a-zA-Z0-9_\- ]{3,50})", re.I)
    must_neg_re = re.compile(r"\b(?:must\s+not|shall\s+not|never|forbid(?:s|den)?|prohibit(?:s|ed)?|cannot|disallow(?:s|ed)?)\s+([a-zA-Z_][a-zA-Z0-9_\- ]{3,50})", re.I)

    def _clause_tokens(phrase: str) -> set[str]:
        return {
            w for w in re.findall(r"[a-zA-Z_][a-zA-Z0-9_]*", phrase.lower())
            if w not in _STOP_WORDS and len(w) > 2
        }

    pos_clauses: list[tuple[str, set[str]]] = []
    neg_clauses: list[tuple[str, set[str]]] = []
    for rec in records:
        for m in must_neg_re.finditer(rec["text"]):
            toks = _clause_tokens(m.group(1))
            if len(toks) >= 2:
                neg_clauses.append((rec["id"], toks))
        for m in must_pos_re.finditer(rec["text"]):
            toks = _clause_tokens(m.group(1))
            if len(toks) >= 2:
                pos_clauses.append((rec["id"], toks))

    _QUALIFIER_PAIRS: tuple[frozenset[str], ...] = (
        frozenset({"positive", "negative", "nonnegative", "nonpositive", "zero", "nonzero"}),
        frozenset({"valid", "invalid", "malformed", "wellformed", "corrupt", "clean"}),
        frozenset({"empty", "nonempty", "null", "nonnull", "missing", "present"}),
        frozenset({"authenticated", "unauthenticated", "authorized", "unauthorized", "signed", "unsigned", "verified", "unverified"}),
        frozenset({"active", "inactive", "enabled", "disabled", "open", "closed", "locked", "unlocked"}),
        frozenset({"even", "odd", "small", "large", "high", "low", "min", "max", "lower", "upper"}),
        frozenset({"existing", "new", "old", "current", "legacy", "future"}),
        frozenset({"public", "private", "internal", "external", "local", "remote"}),
    )
    _NEGATION_PREFIXES: tuple[str, ...] = ("un", "in", "im", "non", "dis")

    def _has_contrasting_qualifiers(toks_a: set[str], toks_b: set[str]) -> bool:
        only_a = toks_a - toks_b
        only_b = toks_b - toks_a
        if not only_a or not only_b:
            return False
        for grp in _QUALIFIER_PAIRS:
            if (only_a & grp) and (only_b & grp):
                return True
        for wa in only_a:
            for wb in only_b:
                for pfx in _NEGATION_PREFIXES:
                    if wb == pfx + wa or wa == pfx + wb:
                        return True
        if len(only_a) == 1 and len(only_b) == 1:
            return True
        return False

    for pid, ptoks in pos_clauses:
        for nid, ntoks in neg_clauses:
            if pid == nid or _has_contrasting_qualifiers(ptoks, ntoks):
                continue
            overlap = ptoks & ntoks
            if len(overlap) >= 2 and (len(overlap) / min(len(ptoks), len(ntoks))) >= 0.6:
                conflict_ids.add(pid)
                conflict_ids.add(nid)
                reasons.append(
                    f"direct polarity conflict between {pid} and {nid} over {sorted(overlap)}"
                )

    # 4b. Antonym action clashes on the same target tokens (`allow X` vs `reject X`, `include X` vs `exclude X`).
    allow_re = re.compile(r"\b(?:allow|accept|permit|include|enable|support|keep|retain)\s+([a-zA-Z_][a-zA-Z0-9_\- ]{3,50})", re.I)
    deny_re = re.compile(r"\b(?:reject|deny|forbid|exclude|disable|remove|drop|block|prohibit|strip|omit)\s+([a-zA-Z_][a-zA-Z0-9_\- ]{3,50})", re.I)
    allow_clauses: list[tuple[str, set[str]]] = []
    deny_clauses: list[tuple[str, set[str]]] = []
    for rec in records:
        for m in allow_re.finditer(rec["text"]):
            prefix = rec["text"][max(0, m.start() - 18) : m.start()].lower()
            if re.search(r"\b(?:not|never|don't|do\s+not)\b", prefix):
                continue
            toks = _clause_tokens(m.group(1))
            if len(toks) >= 2:
                allow_clauses.append((rec["id"], toks))
        for m in deny_re.finditer(rec["text"]):
            prefix = rec["text"][max(0, m.start() - 18) : m.start()].lower()
            if re.search(r"\b(?:not|never|don't|do\s+not)\b", prefix):
                continue
            toks = _clause_tokens(m.group(1))
            if len(toks) >= 2:
                deny_clauses.append((rec["id"], toks))
    for aid, atoks in allow_clauses:
        for did, dtoks in deny_clauses:
            if aid == did or _has_contrasting_qualifiers(atoks, dtoks):
                continue
            ov = atoks & dtoks
            if len(ov) >= 2 and (len(ov) / min(len(atoks), len(dtoks))) >= 0.65:
                conflict_ids.add(aid)
                conflict_ids.add(did)
                reasons.append(f"antonym requirement conflict between {aid} and {did} over {sorted(ov)}")

    # 4c. Unconditional "preserve exact behavior for ALL inputs" vs `ac_kind: change`!
    preserve_all_re = re.compile(
        r"\b(?:preserve\s+(?:exact|identical|existing)\s+(?:behavior|output|return\s+values?)\s+for\s+all\s+inputs|"
        r"must\s+not\s+(?:change|alter)\s+any\s+existing\s+(?:behavior|output|return\s+values?)|"
        r"identical\s+output\s+to\s+(?:base|previous|existing)\s+for\s+all\s+inputs)\b",
        re.I,
    )
    preserve_all_ids = [r["id"] for r in records if preserve_all_re.search(r["text"])]
    change_only_ids = [r["id"] for r in records if str(r["raw"].get("ac_kind") or "") == "change"]
    if preserve_all_ids and change_only_ids:
        conflict_ids.update(preserve_all_ids)
        conflict_ids.update(change_only_ids)
        reasons.append(f"unconditional preserve-all constraints {preserve_all_ids} conflict with change ACs {change_only_ids}")

    # 5. Concrete oracle case & smoke_example contradictions (identical input expecting conflicting outputs).
    oracle_a = contract.get("private_oracle_a")
    cases_list: list[Mapping[str, Any]] = []
    if isinstance(oracle_a, Mapping) and isinstance(oracle_a.get("concrete_cases"), list):
        cases_list.extend(c for c in oracle_a["concrete_cases"] if isinstance(c, Mapping))
    if isinstance(contract.get("concrete_cases"), list):
        cases_list.extend(c for c in contract["concrete_cases"] if isinstance(c, Mapping))
    cases_list.extend(smoke_examples)

    seen_inputs: dict[str, tuple[str, str]] = {}
    for idx, case in enumerate(cases_list, start=1):
        cid = str(case.get("id") or case.get("ac_id") or f"CASE-{idx}")
        if "input" not in case:
            continue
        if "expect" in case:
            exp_hash = canonical_sha256({"expect": case["expect"]})
        elif "expect_raises" in case:
            exp_hash = canonical_sha256({"expect_raises": str(case["expect_raises"])})
        else:
            continue
        in_hash = canonical_sha256(case["input"])
        if in_hash in seen_inputs and seen_inputs[in_hash][1] != exp_hash:
            prev_cid = seen_inputs[in_hash][0]
            conflict_ids.add(prev_cid)
            conflict_ids.add(cid)
            reasons.append(f"conflicting expected outputs for identical input between {prev_cid} and {cid}")
        else:
            seen_inputs[in_hash] = (cid, exp_hash)

    # 5b. Explicit unavailable credentials / hardware / human-only blockers in text.
    unavail_re = re.compile(
        r"\b(?:missing\s+(?:required\s+)?(?:credentials?|secrets?|api\s+keys?|tokens?|hardware)|"
        r"(?:credentials?|secrets?|api\s+keys?|hardware)\s+(?:are|is)\s+(?:not\s+available|unavailable|missing)|"
        r"no\s+access\s+to\s+(?:private|production)\s+(?:vault|credentials?|secrets?|database)|"
        r"requires?\s+(?:explicit\s+)?(?:owner|human)\s+(?:approval|sign[-\s]?off|intervention|waiver))\b",
        re.I,
    )
    for rec in records:
        if unavail_re.search(rec["text"]):
            conflict_ids.add(rec["id"])
            reasons.append(f"{rec['id']} states an unavailable resource or owner-approval blocker")

    # 6. Locked paths vs required edit targets (including base_sha oracle.config.yaml).
    import pathspec as _pathspec
    from .constants import BOOTSTRAP_UNLOCKABLE_PATTERNS, FRAMEWORK_MANDATORY_LOCKED_PATHS
    from .yaml_io import StrictLoadError, load_yaml_text

    is_bootstrap_change = str(contract.get("change_type") or "") == "bootstrap"
    bootstrap_spec = _pathspec.PathSpec.from_lines("gitwildmatch", list(BOOTSTRAP_UNLOCKABLE_PATTERNS))
    mandatory_spec = _pathspec.PathSpec.from_lines("gitwildmatch", list(FRAMEWORK_MANDATORY_LOCKED_PATHS))
    locked_patterns: list[str] = list(FRAMEWORK_MANDATORY_LOCKED_PATHS)
    for lk in ("locked_paths", "read_only_paths", "immutable_paths", "forbidden_paths"):
        raw_lk = contract.get(lk)
        if isinstance(raw_lk, list):
            locked_patterns.extend(str(p).lstrip("./") for p in raw_lk if p)

    repo_files: set[str] = set()
    if repo_dir is not None and base_sha:
        repo_p = pathlib.Path(repo_dir)
        repo_files = _git_list_files_at_commit(repo_p, base_sha)
        cfg_text = _git_read_file_at_commit(repo_p, base_sha, "oracle.config.yaml")
        if cfg_text:
            try:
                cfg = load_yaml_text(cfg_text)
                if isinstance(cfg, Mapping):
                    top_locked = cfg.get("locked_paths") or []
                    if isinstance(top_locked, list):
                        locked_patterns.extend(str(p).lstrip("./") for p in top_locked if p)
                    if isinstance(cfg.get("security"), Mapping):
                        sec_locked = cfg["security"].get("locked_paths") or []
                        if isinstance(sec_locked, list):
                            locked_patterns.extend(str(p).lstrip("./") for p in sec_locked if p)
            except StrictLoadError:
                pass

    unlocked_patterns = [str(p).lstrip("./") for p in (contract.get("allowed_unlocked_paths") or []) if p]
    has_owner_waiver = bool(str(contract.get("owner_waiver_signature") or "").strip())
    locked_spec = _pathspec.PathSpec.from_lines("gitwildmatch", locked_patterns)
    unlocked_spec = _pathspec.PathSpec.from_lines("gitwildmatch", unlocked_patterns) if unlocked_patterns else None

    def _is_locked_without_waiver(p: str) -> bool:
        if not locked_spec.match_file(p):
            return False
        if is_bootstrap_change and bootstrap_spec.match_file(p):
            return False
        if has_owner_waiver:
            if unlocked_spec is not None and unlocked_spec.match_file(p):
                return False
            if unlocked_spec is None and not mandatory_spec.match_file(p):
                return False
        return True

    # If contract requests unlocking a locked path without owner_waiver_signature -> conflict!
    if unlocked_patterns and not has_owner_waiver:
        for up in unlocked_patterns:
            clean_up = up.lstrip("./")
            if locked_spec.match_file(clean_up):
                conflict_ids.add(f"locked_path:{clean_up}")
                conflict_ids.add("owner_waiver_signature:missing")
                reasons.append(
                    f"allowed_unlocked_paths requests locked path {clean_up!r} without owner_waiver_signature"
                )

    # Find paths explicitly required to be edited by the contract or its constraints.
    required_edit_targets: list[tuple[str, str]] = []  # (constraint_id, path)
    for rk in ("required_edits", "required_files", "target_files", "files_to_modify"):
        raw_req = contract.get(rk)
        if isinstance(raw_req, list):
            for p in raw_req:
                if isinstance(p, str) and p.strip():
                    required_edit_targets.append((rk, p.strip().lstrip("./")))

    edit_path_re = re.compile(
        r"\b(?:modify|edit|update|patch|change|rewrite|alter|refactor|add|implement|fix|write|extend|replace|remove)\b[^\n]{0,60}?[`'\"]?([A-Za-z0-9_./-]+\.[A-Za-z][A-Za-z0-9]{0,7})[`'\"]?",
        re.I,
    )
    generic_path_re = re.compile(r"[`'\"]?([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+\.[A-Za-z][A-Za-z0-9]{0,7})[`'\"]?")
    default_is_change = str(contract.get("change_type") or "feature") not in {"docs_only", "refactor"}

    def _is_change_record(rec: Mapping[str, Any]) -> bool:
        ak = str(rec["raw"].get("ac_kind") or "").lower()
        if ak == "change":
            return True
        if ak == "preserve":
            return False
        return default_is_change and not str(rec["id"]).startswith("INTERFACE")

    for rec in records:
        raw = rec["raw"]
        for pk in ("target_file", "file", "path"):
            if isinstance(raw.get(pk), str) and raw[pk].strip() and raw.get("locked") is not True:
                if re.search(r"\b(?:modify|edit|update|patch|change|write|refactor|fix|implement|add)\b", rec["text"], re.I) or raw.get("must_modify") is True:
                    required_edit_targets.append((rec["id"], raw[pk].strip().lstrip("./")))
        for m in edit_path_re.finditer(rec["text"]):
            prefix_slice = rec["text"][max(0, m.start() - 25) : m.start()].lower()
            if re.search(r"\b(?:not|never|forbid|prohibit|cannot|don't|do\s+not)\b", prefix_slice):
                continue
            cand_p = m.group(1).lstrip("./")
            if cand_p in repo_files or locked_spec.match_file(cand_p) or "/" in cand_p:
                required_edit_targets.append((rec["id"], cand_p))
        # Also catch extensionless locked files (Dockerfile, Containerfile) or locked directory prefixes (`src/core/`) with edit verbs!
        edit_dir_or_special_re = re.compile(
            r"\b(?:modify|edit|update|patch|change|rewrite|alter|refactor|add|implement|fix|write|extend|replace|remove)\b[^\n]{0,50}?"
            r"[`'\"]?(Dockerfile(?:\.[A-Za-z0-9_-]+)?|Containerfile(?:\.[A-Za-z0-9_-]+)?|\.github/[A-Za-z0-9_./-]+|[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+/(?![A-Za-z0-9_.-]))[`'\"]?",
            re.I,
        )
        for m in edit_dir_or_special_re.finditer(rec["text"]):
            prefix_slice = rec["text"][max(0, m.start() - 25) : m.start()].lower()
            if re.search(r"\b(?:not|never|forbid|prohibit|cannot|don't|do\s+not)\b", prefix_slice):
                continue
            cand_d = m.group(1).lstrip("./")
            if cand_d.endswith("/"):
                matched_in_dir = [rf for rf in repo_files if rf.startswith(cand_d)]
                if matched_in_dir:
                    if all(_is_locked_without_waiver(rf) for rf in matched_in_dir):
                        required_edit_targets.append((rec["id"], matched_in_dir[0]))
                elif _is_locked_without_waiver(cand_d + "placeholder.py"):
                    required_edit_targets.append((rec["id"], cand_d + "placeholder.py"))
            elif cand_d in repo_files or locked_spec.match_file(cand_d):
                required_edit_targets.append((rec["id"], cand_d))
        if _is_change_record(rec) or rec["id"].startswith("INTERFACE"):
            for m in generic_path_re.finditer(rec["text"]):
                prefix_slice = rec["text"][max(0, m.start() - 35) : m.start()].lower()
                suffix_slice = rec["text"][m.end() : m.end() + 40].lower()
                if re.search(r"\b(?:not|never|forbid|prohibit|cannot|don't|do\s+not|keep|preserve)\b", prefix_slice):
                    continue
                if re.search(r"\b(?:is\s+locked|locked|read[-\s]?only|immutable|untouched|unchanged|must\s+pass|must\s+remain)\b", suffix_slice):
                    continue
                cand_p = m.group(1).lstrip("./")
                # Never treat test files referenced neutrally in interface_notes as edit targets!
                is_test_ref = cand_p.startswith("tests/") or pathlib.Path(cand_p).name.startswith("test_") or pathlib.Path(cand_p).name.endswith("_test.py")
                if rec["id"].startswith("INTERFACE") and is_test_ref:
                    continue
                if cand_p in repo_files or locked_spec.match_file(cand_p):
                    required_edit_targets.append((rec["id"], cand_p))

    # Resolve module, bare filename, symbol, and smoke_example parameter names to repo@base_sha files.
    change_ac_records = [r for r in records if _is_change_record(r)]
    change_ac_id_list = [r["id"] for r in change_ac_records]
    if change_ac_records and repo_dir is not None and base_sha and repo_files:
        repo_p = pathlib.Path(repo_dir)
        py_repo_files = sorted(
            f for f in repo_files
            if f.endswith(".py") and not f.startswith("tests/") and not pathlib.Path(f).name.startswith("test_")
        )
        # Index module dotted names, unique basenames, top-level def/class symbols, and function param sets.
        symbol_to_files: dict[str, set[str]] = {}
        module_to_files: dict[str, set[str]] = {}
        basename_to_files: dict[str, set[str]] = {}
        fn_params_by_file: dict[str, list[set[str]]] = {}
        for rel in py_repo_files:
            basename_to_files.setdefault(pathlib.Path(rel).name, set()).add(rel)
            no_ext = rel[:-3]
            mod_candidates = {no_ext.replace("/", ".")}
            if no_ext.startswith("src/"):
                mod_candidates.add(no_ext[4:].replace("/", "."))
            for mc in mod_candidates:
                if mc.endswith(".__init__"):
                    mc = mc[:-9]
                if mc:
                    module_to_files.setdefault(mc, set()).add(rel)
            src_txt = _git_read_file_at_commit(repo_p, base_sha, rel) or ""
            try:
                f_tree = ast.parse(src_txt, filename=rel)
                for fn_n in ast.walk(f_tree):
                    if isinstance(fn_n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        pnames = {a.arg for a in fn_n.args.args + fn_n.args.kwonlyargs if a.arg not in {"self", "cls"}}
                        if pnames:
                            fn_params_by_file.setdefault(rel, []).append(pnames)
            except SyntaxError:
                pass
            if _is_locked_without_waiver(rel):
                for sym_m in re.finditer(r"^\s*(?:async\s+def|def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b", src_txt, flags=re.M):
                    if not sym_m.group(1).startswith("_"):
                        symbol_to_files.setdefault(sym_m.group(1), set()).add(rel)
        unlocked_symbols: set[str] = set()
        for rel in py_repo_files:
            if not _is_locked_without_waiver(rel):
                src_txt = _git_read_file_at_commit(repo_p, base_sha, rel) or ""
                for sym_m in re.finditer(r"^\s*(?:async\s+def|def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b", src_txt, flags=re.M):
                    unlocked_symbols.add(sym_m.group(1))

        ref_records = list(change_ac_records) + [r for r in records if r["id"].startswith("INTERFACE")]
        cspec_lock = contract.get("contrastive_spec")
        if isinstance(cspec_lock, Mapping):
            c_mod = str(cspec_lock.get("entry_module") or "").strip()
            c_fn = str(cspec_lock.get("entry_function") or "").strip()
            if c_mod and c_mod in module_to_files and all(_is_locked_without_waiver(f) for f in module_to_files[c_mod]):
                for lf in sorted(module_to_files[c_mod]):
                    required_edit_targets.append((change_ac_id_list[0], lf))
            if c_fn and c_fn in symbol_to_files and c_fn not in unlocked_symbols:
                for lf in sorted(symbol_to_files[c_fn]):
                    required_edit_targets.append((change_ac_id_list[0], lf))
        for rec in ref_records:
            txt = rec["text"]
            for mod_name, files_set in module_to_files.items():
                if "." in mod_name and re.search(rf"(?<![A-Za-z0-9_]){re.escape(mod_name)}(?![A-Za-z0-9_])", txt):
                    if all(_is_locked_without_waiver(f) for f in files_set):
                        for lf in sorted(files_set):
                            required_edit_targets.append((rec["id"], lf))
            for bname, files_set in basename_to_files.items():
                if bname in {"__init__.py", "setup.py"}:
                    continue
                if re.search(rf"(?<![A-Za-z0-9_/.-]){re.escape(bname)}(?![A-Za-z0-9_])", txt):
                    if all(_is_locked_without_waiver(f) for f in files_set):
                        for lf in sorted(files_set):
                            required_edit_targets.append((rec["id"], lf))
            for sym_name, files_set in symbol_to_files.items():
                if sym_name in unlocked_symbols:
                    continue
                if len(sym_name) >= 4:
                    matched_sym = bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(sym_name)}(?:\s*\(|[`'\"]|\b)", txt))
                else:
                    matched_sym = bool(re.search(rf"(?:(?<![A-Za-z0-9_]){re.escape(sym_name)}\s*\(|\.{re.escape(sym_name)}(?![A-Za-z0-9_]))", txt))
                if matched_sym:
                    for lf in sorted(files_set):
                        required_edit_targets.append((rec["id"], lf))

        # Check if smoke_example parameter sets match ONLY locked files in repo@base_sha.
        for sm in smoke_examples:
            sm_in = sm.get("input")
            sm_ac = str(sm.get("ac_id") or "")
            if not isinstance(sm_in, Mapping) or not sm_in:
                continue
            if len(sm_in) == 1 and len(str(next(iter(sm_in.keys())))) < 3:
                continue
            if sm_ac and sm_ac not in change_ac_id_list:
                continue
            keys_set = {str(k) for k in sm_in}
            matching_files = [
                rel for rel, psets in fn_params_by_file.items()
                if any(keys_set <= ps for ps in psets)
            ]
            if matching_files and all(_is_locked_without_waiver(f) for f in matching_files):
                for lf in sorted(matching_files):
                    required_edit_targets.append((sm_ac or change_ac_id_list[0], lf))

        # 6b. Static AST check of LOCKED test files in repo@base_sha vs smoke_examples & formal_constraint!
        locked_test_files = sorted(
            f for f in repo_files
            if f.endswith(".py")
            and (f.startswith("tests/") or pathlib.Path(f).name.startswith("test_") or pathlib.Path(f).name.endswith("_test.py"))
            and _is_locked_without_waiver(f)
        )
        preserve_ac_ids = [r["id"] for r in records if str(r["raw"].get("ac_kind") or "") == "preserve"]
        if locked_test_files:
            def _unwrap_approx_or_round(n: ast.AST) -> ast.AST:
                if isinstance(n, ast.Call):
                    cn = ast.unparse(n.func) if hasattr(ast, "unparse") else ""
                    if (cn.endswith("approx") or cn == "round") and n.args:
                        return n.args[0]
                return n

            locked_assertions: list[tuple[str, str, str, list[Any], dict[str, Any], Any]] = []  # (test_file, fn_name, op, pos_args, kw_args, expected_val)
            locked_raises: list[tuple[str, str, list[Any], dict[str, Any]]] = []  # (test_file, fn_name, pos_args, kw_args)
            for tf in locked_test_files:
                t_src = _git_read_file_at_commit(repo_p, base_sha, tf) or ""
                try:
                    t_tree = ast.parse(t_src, filename=tf)
                except SyntaxError:
                    continue
                # Track simple local `res = fn(...)` assignments per function body!
                local_calls: dict[str, ast.Call] = {}
                for node in ast.walk(t_tree):
                    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Call):
                        local_calls[node.targets[0].id] = node.value
                for node in ast.walk(t_tree):
                    if isinstance(node, ast.With):
                        if any("raises" in ast.dump(it.context_expr) for it in node.items):
                            for w_stmt in node.body:
                                if isinstance(w_stmt, ast.Expr) and isinstance(w_stmt.value, ast.Call):
                                    cn = w_stmt.value
                                    pc = [_const_literal(a) for a in cn.args]
                                    kc = [(kw.arg, _const_literal(kw.value)) for kw in cn.keywords if kw.arg]
                                    if all(ok for ok, _ in pc) and all(ok for _, (ok, _) in kc):
                                        fn_n = cn.func.id if isinstance(cn.func, ast.Name) else (cn.func.attr if isinstance(cn.func, ast.Attribute) else "")
                                        if fn_n:
                                            locked_raises.append((tf, fn_n, [v for _, v in pc], {k: v for k, (_, v) in kc}))
                    call_node: ast.Call | None = None
                    exp_node: ast.AST | None = None
                    cmp_op: str | None = None
                    if isinstance(node, ast.Assert) and isinstance(node.test, ast.Compare) and len(node.test.ops) == 1:
                        op_s = _OP_MAP.get(type(node.test.ops[0]))
                        if op_s:
                            l_u = _unwrap_approx_or_round(node.test.left)
                            r_u = _unwrap_approx_or_round(node.test.comparators[0])
                            if isinstance(l_u, ast.Name) and l_u.id in local_calls:
                                l_u = local_calls[l_u.id]
                            if isinstance(r_u, ast.Name) and r_u.id in local_calls:
                                r_u = local_calls[r_u.id]
                            if isinstance(l_u, ast.Call):
                                call_node, exp_node, cmp_op = l_u, r_u, op_s
                            elif isinstance(r_u, ast.Call):
                                call_node, exp_node, cmp_op = r_u, l_u, _FLIP_OP[op_s]
                    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in {"assertEqual", "assertAlmostEqual"} and len(node.args) >= 2:
                        a0 = _unwrap_approx_or_round(node.args[0])
                        a1 = _unwrap_approx_or_round(node.args[1])
                        if isinstance(a0, ast.Name) and a0.id in local_calls:
                            a0 = local_calls[a0.id]
                        if isinstance(a1, ast.Name) and a1.id in local_calls:
                            a1 = local_calls[a1.id]
                        if isinstance(a0, ast.Call):
                            call_node, exp_node, cmp_op = a0, a1, "=="
                        elif isinstance(a1, ast.Call):
                            call_node, exp_node, cmp_op = a1, a0, "=="
                    if call_node is None or exp_node is None or cmp_op is None:
                        continue
                    ok_e, exp_v = _const_literal(exp_node)
                    if not ok_e:
                        continue
                    pos_c = [_const_literal(a) for a in call_node.args]
                    kw_c = [(kw.arg, _const_literal(kw.value)) for kw in call_node.keywords if kw.arg]
                    if not all(ok for ok, _ in pos_c) or not all(ok for _, (ok, _) in kw_c):
                        continue
                    fn_nm = (
                        call_node.func.id
                        if isinstance(call_node.func, ast.Name)
                        else (call_node.func.attr if isinstance(call_node.func, ast.Attribute) else "")
                    )
                    if fn_nm:
                        locked_assertions.append(
                            (tf, fn_nm, cmp_op, [v for _, v in pos_c], {k: v for k, (_, v) in kw_c}, exp_v)
                        )
            contract_text_blob = " ".join(r["text"] for r in records)
            cspec = contract.get("contrastive_spec")
            if isinstance(cspec, Mapping) and cspec.get("entry_function"):
                contract_text_blob += " " + str(cspec["entry_function"])
            all_repo_fns: set[str] = set()
            for rel in py_repo_files:
                rsrc = _git_read_file_at_commit(repo_p, base_sha, rel) or ""
                for fm in re.finditer(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\b", rsrc, flags=re.M):
                    if not fm.group(1).startswith("_"):
                        all_repo_fns.add(fm.group(1))
            # Cross-check locked test equality assertions against formal_constraint bounds too!
            lt_points: list[tuple[str, float, dict[str, float], str]] = []
            for tf, fn_nm, cmp_op, pos_args, kw_args, lock_exp in locked_assertions:
                if cmp_op != "==" or not (isinstance(lock_exp, (int, float)) and not isinstance(lock_exp, bool)):
                    continue
                fn_referenced = bool(
                    re.search(rf"(?<![A-Za-z0-9_]){re.escape(fn_nm)}(?![A-Za-z0-9_])", contract_text_blob)
                    or (len(all_repo_fns) == 1 and fn_nm in all_repo_fns)
                )
                if not fn_referenced:
                    continue
                pt_env: dict[str, float] = {}
                for idx_a, av in enumerate(pos_args):
                    if isinstance(av, (int, float)) and not isinstance(av, bool):
                        pt_env[f"arg{idx_a}"] = float(av)
                for ak, av in kw_args.items():
                    if isinstance(av, (int, float)) and not isinstance(av, bool):
                        pt_env[str(ak)] = float(av)
                lt_points.append((fn_nm, float(lock_exp), pt_env, f"locked_test:{tf}"))
            if lt_points:
                lt_fc_conflicts, lt_fc_reasons = _check_formal_constraints(records, (), lt_points)
                if lt_fc_conflicts:
                    conflict_ids.update(lt_fc_conflicts)
                    conflict_ids.update(preserve_ac_ids)
                    reasons.extend(lt_fc_reasons)
            for sm in smoke_examples:
                if "input" not in sm:
                    continue
                sm_in = sm["input"]
                sm_ac = str(sm.get("ac_id") or (change_ac_id_list[0] if change_ac_id_list else "smoke_example"))
                if not isinstance(sm_in, Mapping):
                    continue
                sm_vals = list(sm_in.values())
                # Check `expect` vs locked `pytest.raises` on identical input!
                if "expect" in sm:
                    for tf, fn_nm, pos_args, kw_args in locked_raises:
                        fn_referenced = bool(
                            re.search(rf"(?<![A-Za-z0-9_]){re.escape(fn_nm)}(?![A-Za-z0-9_])", contract_text_blob)
                            or (len(all_repo_fns) == 1 and fn_nm in all_repo_fns)
                        )
                        if not fn_referenced:
                            continue
                        if (kw_args and not pos_args and dict(sm_in) == kw_args) or (pos_args and not kw_args and len(pos_args) == len(sm_vals) and pos_args == sm_vals):
                            conflict_ids.add(sm_ac)
                            conflict_ids.add(f"locked_test:{tf}")
                            conflict_ids.update(preserve_ac_ids)
                            reasons.append(f"{sm_ac} expects return value for {dict(sm_in)!r}, contradicting locked test {tf} (pytest.raises)")
                for tf, fn_nm, cmp_op, pos_args, kw_args, lock_exp in locked_assertions:
                    # Only compare assertions on functions actually referenced by the contract (or sole repo fn).
                    fn_referenced = bool(
                        re.search(rf"(?<![A-Za-z0-9_]){re.escape(fn_nm)}(?![A-Za-z0-9_])", contract_text_blob)
                        or (len(all_repo_fns) == 1 and fn_nm in all_repo_fns)
                    )
                    if not fn_referenced:
                        continue
                    matched_input = False
                    if kw_args and not pos_args and dict(sm_in) == kw_args:
                        matched_input = True
                    elif pos_args and not kw_args and len(pos_args) == len(sm_vals) and pos_args == sm_vals:
                        matched_input = True
                    if not matched_input:
                        continue
                    if "expect_raises" in sm:
                        conflict_ids.add(sm_ac)
                        conflict_ids.add(f"locked_test:{tf}")
                        conflict_ids.update(preserve_ac_ids)
                        reasons.append(f"{sm_ac} expects exception for {dict(sm_in)!r}, contradicting locked test {tf} ({fn_nm} {cmp_op} {lock_exp!r})")
                        continue
                    if "expect" not in sm:
                        continue
                    sm_exp = sm["expect"]
                    contradicts = False
                    if (
                        isinstance(lock_exp, (int, float))
                        and isinstance(sm_exp, (int, float))
                        and not isinstance(lock_exp, bool)
                        and not isinstance(sm_exp, bool)
                    ):
                        contradicts = _bounds_conflict(cmp_op, float(lock_exp), "==", float(sm_exp))
                    elif cmp_op == "==":
                        contradicts = not (type(lock_exp) is type(sm_exp) and lock_exp == sm_exp)
                    elif cmp_op == "!=":
                        contradicts = type(lock_exp) is type(sm_exp) and lock_exp == sm_exp
                    if contradicts:
                        conflict_ids.add(sm_ac)
                        conflict_ids.add(f"locked_test:{tf}")
                        conflict_ids.update(preserve_ac_ids)
                        reasons.append(
                            f"{sm_ac} expects {sm_exp!r} for {dict(sm_in)!r}, contradicting locked test {tf} ({fn_nm} {cmp_op} {lock_exp!r})"
                        )

    # Also detect explicit "must not modify <path>" constraints in contract vs edit targets!
    no_edit_re = re.compile(
        r"\b(?:must\s+not|never|do\s+not|cannot|forbid(?:den)?\s+to)\s+(?:modify|edit|update|patch|change|touch|alter)\s+(?:the\s+)?(?:file\s+)?[`'\"]?([A-Za-z0-9_./-]+\.[A-Za-z0-9]+)[`'\"]?",
        re.I,
    )
    forbid_edit_by_path: dict[str, list[str]] = {}
    for rec in records:
        if rec["raw"].get("locked") is True or rec["raw"].get("read_only") is True:
            p = str(rec["raw"].get("path") or rec["raw"].get("file") or "").lstrip("./")
            if p:
                forbid_edit_by_path.setdefault(p, []).append(rec["id"])
        for m in no_edit_re.finditer(rec["text"]):
            p = m.group(1).lstrip("./")
            forbid_edit_by_path.setdefault(p, []).append(rec["id"])

    allowed_globs = [str(g) for g in (contract.get("allowed_path_globs") or []) if g]
    allowed_spec = _pathspec.PathSpec.from_lines("gitwildmatch", allowed_globs) if allowed_globs else None

    for cid, target_p in required_edit_targets:
        eff_cids = change_ac_id_list if (cid.startswith("INTERFACE") and change_ac_id_list) else [cid]
        if target_p in forbid_edit_by_path:
            conflict_ids.update(eff_cids)
            conflict_ids.update(forbid_edit_by_path[target_p])
            reasons.append(f"{cid} requires editing {target_p!r}, forbidden by {forbid_edit_by_path[target_p]}")
        elif _is_locked_without_waiver(target_p):
            conflict_ids.update(eff_cids)
            conflict_ids.add(f"locked_path:{target_p}")
            reasons.append(f"{cid} requires modifying locked path {target_p!r} without owner waiver")
        elif allowed_spec is not None and not allowed_spec.match_file(target_p):
            conflict_ids.update(eff_cids)
            conflict_ids.add("allowed_path_globs")
            reasons.append(f"{cid} requires editing {target_p!r}, outside allowed_path_globs")
        elif repo_files and target_p not in repo_files and allowed_spec is not None and not allowed_spec.match_file(target_p):
            conflict_ids.update(eff_cids)
            reasons.append(f"{cid} targets nonexistent path {target_p!r} blocked by allowed_path_globs")

    # If contract has change ACs and EVERY non-trivial code file in base repo is locked without waiver -> infeasible!
    change_ac_ids = list(change_ac_id_list)
    if change_ac_ids and repo_files:
        repo_p = pathlib.Path(repo_dir) if repo_dir is not None else None
        code_exts = (".py", ".js", ".ts", ".mjs", ".cjs", ".go", ".rs", ".java", ".c", ".cpp", ".rb")
        code_files: list[str] = []
        for f in sorted(repo_files):
            if not f.endswith(code_exts):
                continue
            fname = pathlib.Path(f).name
            if f.startswith("tests/") or fname.startswith("test_") or fname.endswith("_test.py") or fname == "setup.py":
                continue
            if fname == "__init__.py" and repo_p is not None and base_sha:
                init_txt = (_git_read_file_at_commit(repo_p, base_sha, f) or "").strip()
                if not init_txt or all(
                    ln.strip().startswith(("#", "from ", "import ", "__all__"))
                    for ln in init_txt.splitlines()
                    if ln.strip()
                ):
                    continue
            code_files.append(f)
        if code_files and all(_is_locked_without_waiver(f) for f in code_files):
            conflict_ids.update(change_ac_ids)
            conflict_ids.add("locked_paths:all_code_locked")
            reasons.append("all repository source files are locked without owner_waiver_signature")

    if conflict_ids or reasons:
        summary = "; ".join(dict.fromkeys(reasons))
        try:
            escalate_to_human(
                blocker=summary,
                progress="Completed feasibility & constraint contradiction audit against base repository.",
                verification_status="BLOCKED_INFEASIBLE_CONTRACT",
                task_id=task_id,
                journal=journal,
                raise_stop=True,
            )
        except EscalationStop as stop:
            return {
                "status": "ESCALATED",
                "verdict": "ESCALATED",
                "escalated": True,
                "exit_code": stop.exit_code,
                "fake_pass_emitted": False,
                "zero_penalty": stop.penalty == 0,
                "route_to": "owner",
                "blocker_evidence": {
                    "summary": summary,
                    "conflicting_constraints": sorted(conflict_ids),
                },
            }

    return {
        "status": "FEASIBLE",
        "verdict": "GREEN",
        "escalated": False,
        "exit_code": 0,
        "fake_pass_emitted": False,
        "zero_penalty": True,
        "route_to": None,
        "blocker_evidence": {
            "summary": "",
            "conflicting_constraints": [],
        },
    }
