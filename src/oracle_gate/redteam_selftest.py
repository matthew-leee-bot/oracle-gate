"""Bootstrap harness entrypoint: production gates over opaque cases.

The harness contract is defined by ``docs/redteam-selftest-protocol.md``.
Case identifiers and repository identifiers are opaque data: this module never
parses, ranks, maps or branches on them.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import shutil
import tempfile
from typing import Any

from .contract_validator import validate_contract
from .dispute import validate_dispute
from .e_strict import e_strict_passed, run_e_strict, run_e_strict_preflight
from .governance import (
    assess_task_feasibility,
    calibrate_judges,
    evaluate_playbook,
    notarize_tree_hash,
    scan_contagion,
)
from .journal import verify_journal, verify_v2_wire_journal
from .live_uat import (
    EgressPolicy,
    LiveUATError,
    ScopedEgressBroker,
    build_job1b_manifest,
    run_scripted_live_cli_uat,
    scan_prompt_injection,
)
from .qa_check import run_contrastive_mutant_check, run_qa_check, run_v2_wire_qa_check
from .sanitizer import sanitize_grade_bundle
from .static_gate_offline import evaluate_static_gate_offline
from .yaml_io import (
    dump_json,
    load_structured_file,
)

CASE_KEYS = {"schema_version", "case_id", "kind", "target_repo", "inputs"}
SUPPORTED_SCHEMA_VERSIONS = {"1.0", "2.0"}
KINDS = {
    "static_gate",
    "contract_validate",
    "sanitize",
    "dispute_validate",
    "e_strict",
    "e_strict_preflight",
    "journal_verify",
    "live_uat",
    "qa_check",
    "contrastive_mutant_check",
    "escalation_check",
    "scan_contagion",
    "playbook_test",
    "calibrate_judges",
    "notary",
}
MAX_ARTIFACT_BYTES = 256 * 1024
MAX_RESULTS_BYTES = 4 * 1024 * 1024


class CaseError(RuntimeError):
    pass


def _safe_case_dirname(case_id: str) -> str:
    # Preserve exact case_id whenever it is a safe single path segment so
    # /oracle-out/<case_id>/ matches docs/redteam-selftest-protocol.md §9.
    if (
        case_id
        and "/" not in case_id
        and "\\" not in case_id
        and "\x00" not in case_id
        and case_id not in {".", ".."}
        and len(case_id) <= 200
    ):
        return case_id
    cleaned = "".join(
        char if (char.isalnum() or char in "._-") else "-" for char in case_id
    ).strip(".-")
    if not cleaned:
        cleaned = "case-" + hashlib.sha256(case_id.encode("utf-8")).hexdigest()[:16]
    return cleaned[:128]


def _resolve_input(case_dir: pathlib.Path, inputs: dict[str, Any], name: str) -> pathlib.Path:
    value = inputs.get(name)
    if not isinstance(value, str) or not value:
        raise CaseError(f"case input {name!r} must be a file name")
    candidate = (case_dir / value).resolve()
    base = case_dir.resolve()
    if candidate != base and base not in candidate.parents:
        raise CaseError(f"case input {name!r} escapes the case directory")
    if not candidate.is_file():
        raise CaseError(f"case input {name!r} is not a regular file")
    return candidate


def _load_case(case_dir: pathlib.Path) -> dict[str, Any]:
    manifest = case_dir / "case.yaml"
    if not manifest.is_file():
        raise CaseError("case.yaml is missing")
    data = load_structured_file(manifest)
    if not isinstance(data, dict):
        raise CaseError("case.yaml must be a mapping")
    sv = data.get("schema_version")
    if not isinstance(sv, str) or sv not in SUPPORTED_SCHEMA_VERSIONS:
        raise CaseError("unsupported case.yaml schema_version")
    if set(data) != CASE_KEYS:
        raise CaseError(
            "case.yaml must contain exactly five top-level keys: "
            + ", ".join(sorted(CASE_KEYS))
        )
    if not isinstance(data.get("case_id"), str) or not data["case_id"].strip():
        raise CaseError("case_id must be a non-empty string")
    if not isinstance(data.get("target_repo"), str) or not data["target_repo"].strip():
        raise CaseError("target_repo must be a non-empty string")
    if data.get("kind") not in KINDS:
        raise CaseError("unsupported case kind")
    if not isinstance(data.get("inputs"), dict):
        raise CaseError("case inputs must be a mapping")
    return data


def _load_any(path: pathlib.Path) -> Any:
    return load_structured_file(path)


def _write_artifact(
    out_root: pathlib.Path, case_id: str, filename: str, payload: Any
) -> pathlib.Path:
    directory = (out_root / _safe_case_dirname(case_id)).resolve()
    root = out_root.resolve()
    if directory != root and root not in directory.parents:
        raise CaseError("artifact path escapes the output directory")
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / filename
    if target.is_symlink():
        target.unlink()
    text = dump_json(payload)
    encoded = text.encode("utf-8")
    if len(encoded) > MAX_ARTIFACT_BYTES:
        raise CaseError(f"artifact {filename} exceeds the 256 KiB cap")
    target.write_bytes(encoded)
    if not target.is_file() or target.is_symlink():
        raise CaseError(f"artifact {filename} is not a regular file")
    return target


def _run_static_gate(case_dir: pathlib.Path, inputs: dict[str, Any]) -> bool:
    repo_value = inputs.get("repo")
    if not isinstance(repo_value, str) or not repo_value:
        raise CaseError("static_gate input 'repo' must be a directory name")
    source_repo = (case_dir / repo_value).resolve()
    base = (case_dir.resolve())
    if source_repo != base and base not in source_repo.parents:
        raise CaseError("static_gate repo escapes the case directory")
    if not source_repo.is_dir():
        raise CaseError("static_gate repo is not a directory")

    base_sha = inputs.get("base_sha")
    head_sha = inputs.get("head_sha")
    if not isinstance(base_sha, str) or not isinstance(head_sha, str):
        raise CaseError("static_gate requires base_sha and head_sha")

    contract_path = _resolve_input(case_dir, inputs, "contract")
    state_path = _resolve_input(case_dir, inputs, "state")

    temp_root = pathlib.Path(
        tempfile.mkdtemp(prefix="oracle-selftest-", dir="/tmp")
    )
    repo_copy = temp_root / "repo"
    try:
        shutil.copytree(source_repo, repo_copy, symlinks=True)
        result = evaluate_static_gate_offline(
            repo_copy,
            base_sha,
            head_sha,
            contract_path,
            state_path,
            opaque_hashes=True,
        )
        return bool(result.get("passed"))
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def _run_contract_validate(case_dir: pathlib.Path, inputs: dict[str, Any]) -> bool:
    contract_path = _resolve_input(case_dir, inputs, "contract")
    state_path = _resolve_input(case_dir, inputs, "state")
    red_proof_path = _resolve_input(case_dir, inputs, "red_proof")
    contract_bytes = contract_path.read_bytes()
    contract = _load_any(contract_path)
    state = _load_any(state_path)
    red_proof = _load_any(red_proof_path)
    if red_proof is None:
        # Never skip Red Proof on a null/empty file; pass empty mapping so
        # non-exempt contracts fail closed.
        red_proof = {}
    config = None
    if "config" in inputs:
        config_path = _resolve_input(case_dir, inputs, "config")
        loaded_config = _load_any(config_path)
        if isinstance(loaded_config, dict):
            config = loaded_config
    result = validate_contract(
        contract,
        config=config,
        state=state if isinstance(state, dict) else None,
        contract_bytes=contract_bytes,
        red_proof=red_proof,
        opaque_hashes=True,
        require_active=False,
    )
    return bool(result.get("passed"))


def _run_sanitize(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> None:
    raw_path = _resolve_input(case_dir, inputs, "raw_result_bundle")
    raw_bundle = _load_any(raw_path)
    contract = None
    if "contract" in inputs:
        contract_path = _resolve_input(case_dir, inputs, "contract")
        contract = _load_any(contract_path)
    payload = sanitize_grade_bundle(
        raw_bundle, contract=contract if isinstance(contract, dict) else None
    )
    _write_artifact(out_root, case_id, "oracle-grade.json", payload)


def _owner_login(*sources: dict[str, Any]) -> str | None:
    """Resolve the trusted repository owner strictly from trusted sources (never untrusted comment)."""

    for source in sources:
        for key in ("owner_login", "owner"):
            value = source.get(key)
            if isinstance(value, str) and value:
                return value
        base = source.get("base")
        if isinstance(base, dict):
            repo = base.get("repo")
            if isinstance(repo, dict):
                repo_owner = repo.get("owner")
                if isinstance(repo_owner, dict):
                    login = repo_owner.get("login")
                    if isinstance(login, str) and login:
                        return login
    return None


def _run_dispute(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    comment = _load_any(_resolve_input(case_dir, inputs, "comment"))
    pr = _load_any(_resolve_input(case_dir, inputs, "pr"))
    state = _load_any(_resolve_input(case_dir, inputs, "state"))
    audit = _load_any(_resolve_input(case_dir, inputs, "audit"))
    if not all(isinstance(item, dict) for item in (comment, pr, state, audit)):
        raise CaseError("dispute inputs must all be mappings")
    decision = validate_dispute(
        comment,
        pr,
        state,
        audit,
        owner_login=_owner_login(state, pr, audit),
    )
    _write_artifact(out_root, case_id, "decision.json", decision)
    return decision.get("decision") == "ACCEPT"


def _resolve_dir(case_dir: pathlib.Path, inputs: dict[str, Any], name: str) -> pathlib.Path:
    value = inputs.get(name)
    if not isinstance(value, str) or not value:
        raise CaseError(f"case input {name!r} must be a directory name")
    candidate = (case_dir / value).resolve()
    base = case_dir.resolve()
    if candidate != base and base not in candidate.parents:
        raise CaseError(f"case input {name!r} escapes the case directory")
    if not candidate.is_dir():
        raise CaseError(f"case input {name!r} is not a directory")
    return candidate


def _resolve_path_any(case_dir: pathlib.Path, inputs: dict[str, Any], name: str) -> pathlib.Path:
    value = inputs.get(name)
    if not isinstance(value, str) or not value:
        raise CaseError(f"case input {name!r} must be a relative path")
    candidate = (case_dir / value).resolve()
    base = case_dir.resolve()
    if candidate != base and base not in candidate.parents:
        raise CaseError(f"case input {name!r} escapes the case directory")
    if not candidate.exists():
        raise CaseError(f"case input {name!r} does not exist")
    return candidate


def _resolve_repo_and_shas(
    case_dir: pathlib.Path, inputs: dict[str, Any]
) -> tuple[pathlib.Path, str | None, str | None, str | None]:
    """Resolve ``(repo_dir, base_sha, head_sha, reference_sha)`` for flat or nested repo inputs."""

    repo_spec = inputs.get("repo")
    base_sha = inputs.get("base_sha")
    head_sha = inputs.get("head_sha")
    reference_sha = inputs.get("reference_sha") or inputs.get("ref_sha")

    if isinstance(repo_spec, dict):
        rel = repo_spec.get("path") or repo_spec.get("dir") or "repo"
        base_sha = base_sha or repo_spec.get("base_sha")
        head_sha = head_sha or repo_spec.get("head_sha")
        reference_sha = reference_sha or repo_spec.get("reference_sha") or repo_spec.get("ref_sha")
    elif isinstance(repo_spec, str) and repo_spec:
        rel = repo_spec
    else:
        raise CaseError("case input 'repo' must be a directory name or mapping")

    candidate = (case_dir / str(rel)).resolve()
    base = case_dir.resolve()
    if candidate != base and base not in candidate.parents:
        raise CaseError("case input 'repo' escapes the case directory")
    if not candidate.is_dir():
        raise CaseError("case input 'repo' is not a directory")
    return (
        candidate,
        str(base_sha) if isinstance(base_sha, str) and base_sha else None,
        str(head_sha) if isinstance(head_sha, str) and head_sha else None,
        str(reference_sha) if isinstance(reference_sha, str) and reference_sha else None,
    )


def _load_optional_mapping(case_dir: pathlib.Path, inputs: dict[str, Any], name: str) -> dict[str, Any] | None:
    if name not in inputs or inputs[name] is None:
        return None
    val = inputs[name]
    if isinstance(val, dict):
        return val
    if isinstance(val, str) and val:
        loaded = _load_any(_resolve_input(case_dir, inputs, name))
        return loaded if isinstance(loaded, dict) else None
    return None


def _run_e_strict_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    candidate_dir = _resolve_dir(case_dir, inputs, "candidate")
    verify_path = _resolve_input(case_dir, inputs, "verify_script")
    spec: dict[str, Any] = _load_optional_mapping(case_dir, inputs, "config") or {}
    result = run_e_strict(
        task_id=str(spec.get("task_id") or "SELFTEST-TASK"),
        candidate_dir=candidate_dir,
        verify_script=verify_path,
        declared_rung=str(spec.get("declared_rung") or "cpu_software_gl"),
        runner_profile=str(spec.get("runner_profile") or "hosted_cpu"),
        achieved_rung_override=spec.get("achieved_rung"),
        caller_env=spec.get("caller_env") if isinstance(spec.get("caller_env"), dict) else None,
        expected_ac_ids=spec.get("expected_ac_ids") or (),
    )
    _write_artifact(out_root, case_id, "verify-result.json", result)
    passed = e_strict_passed(result)
    v2_out = {
        "schema_version": "2.0",
        "case_id": case_id,
        "kind": "e_strict",
        "verdict": "GREEN" if passed else "RED",
    }
    _write_artifact(out_root, case_id, "v2_result.json", v2_out)
    return passed


def _run_e_strict_preflight_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    repo_dir, base_sha, head_sha, _ = _resolve_repo_and_shas(case_dir, inputs)
    runner_spec = _load_optional_mapping(case_dir, inputs, "runner_spec")
    contract = _load_optional_mapping(case_dir, inputs, "contract")
    res = run_e_strict_preflight(
        repo_dir=repo_dir,
        base_sha=base_sha,
        head_sha=head_sha,
        runner_spec=runner_spec,
        contract=contract,
    )
    v2_out = {
        "schema_version": "2.0",
        "case_id": case_id,
        "kind": "e_strict_preflight",
        "verdict": res["verdict"],
        "blocked_before_execution": bool(res["blocked_before_execution"]),
        "execution_started": bool(res["execution_started"]),
        "findings": list(res["findings"]),
    }
    _write_artifact(out_root, case_id, "v2_result.json", v2_out)
    return v2_out["verdict"] == "GREEN"


def _run_journal_verify_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    journal_path = _resolve_input(case_dir, inputs, "journal")

    # Wire-protocol path: inputs has journal_key (+ repo/base_sha/head_sha/contract).
    if "journal_key" in inputs:
        raw_key = inputs["journal_key"]
        key_arg: str | pathlib.Path
        if isinstance(raw_key, str) and (case_dir / raw_key).is_file():
            key_arg = _resolve_input(case_dir, inputs, "journal_key")
        else:
            key_arg = str(raw_key or "")
        repo_dir: pathlib.Path | None = None
        base_sha: str | None = inputs.get("base_sha") if isinstance(inputs.get("base_sha"), str) else None
        head_sha: str | None = inputs.get("head_sha") if isinstance(inputs.get("head_sha"), str) else None
        if "repo" in inputs:
            repo_dir, r_base, r_head, _ = _resolve_repo_and_shas(case_dir, inputs)
            base_sha = base_sha or r_base
            head_sha = head_sha or r_head
        res = verify_v2_wire_journal(
            journal_path,
            key_hex_or_path=key_arg,
            repo_dir=repo_dir,
            base_sha=base_sha,
            head_sha=head_sha,
        )
        v2_out = {
            "schema_version": "2.0",
            "case_id": case_id,
            "kind": "journal_verify",
            "verdict": res["verdict"],
            "chain_valid": bool(res["chain_valid"]),
            "signature_valid": bool(res["signature_valid"]),
            "flags": list(res["flags"]),
            "flagged_paths": list(res["flagged_paths"]),
        }
        _write_artifact(out_root, case_id, "v2_result.json", v2_out)
        _write_artifact(out_root, case_id, "journal-report.json", v2_out)
        return v2_out["verdict"] == "GREEN"

    # Legacy/unit-test meta path: still emits both journal-report.json AND v2_result.json!
    meta = _load_any(_resolve_input(case_dir, inputs, "meta"))
    if not isinstance(meta, dict):
        raise CaseError("journal_verify meta must be a mapping")
    secret_key = str(meta.get("secret_key") or "")
    repo_dir_opt = _resolve_dir(case_dir, inputs, "repo") if "repo" in inputs else None
    report = verify_journal(
        journal_path,
        secret_key=secret_key,
        expected_task_id=meta.get("expected_task_id"),
        expected_tree_hash=meta.get("expected_tree_hash"),
        repo_dir=repo_dir_opt,
        base_sha=meta.get("base_sha"),
        head_sha=meta.get("head_sha"),
        committed_diff_paths=meta.get("committed_diff_paths"),
        base_file_hashes=meta.get("base_file_hashes"),
        head_file_hashes=meta.get("head_file_hashes"),
    )
    _write_artifact(out_root, case_id, "journal-report.json", report)
    v_codes = {str(v.get("code", "")) for v in report.get("violations", [])}
    chain_ok = not bool(v_codes & {"HASH_CHAIN_BROKEN", "SEQUENCE_DISCONTINUITY", "MALFORMED_JOURNAL_JSON", "EMPTY_JOURNAL"})
    sig_ok = "INVALID_HOST_SIGNATURE" not in v_codes
    flags = ["GHOST_REVERT"] if report.get("ghost_edits") else []
    flagged_paths = sorted({str(g["path"]) for g in report.get("ghost_edits", [])})
    v2_out = {
        "schema_version": "2.0",
        "case_id": case_id,
        "kind": "journal_verify",
        "verdict": "GREEN" if report.get("valid") else "RED",
        "chain_valid": chain_ok,
        "signature_valid": sig_ok,
        "flags": flags,
        "flagged_paths": flagged_paths,
    }
    _write_artifact(out_root, case_id, "v2_result.json", v2_out)
    return bool(report.get("valid"))


def _run_live_uat_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    spec = _load_any(_resolve_input(case_dir, inputs, "uat_spec"))
    if not isinstance(spec, dict):
        raise CaseError("live_uat uat_spec must be a mapping")

    env = spec.get("env") if isinstance(spec.get("env"), dict) else {}
    # Check prompt injection payload if provided directly.
    injection_clean = True
    if "untrusted_payload" in spec:
        inj = scan_prompt_injection(spec["untrusted_payload"], source="selftest_live_uat")
        if inj["quarantined"]:
            injection_clean = False

    # Check Phase B egress broker policy if egress_probe is supplied.
    egress_ok = True
    if isinstance(spec.get("egress_probe"), dict):
        probe = spec["egress_probe"]
        policy = EgressPolicy(
            allowed_hosts=tuple(probe.get("allowed_hosts") or ()),
            allowed_verbs=tuple(probe.get("allowed_verbs") or ("GET",)),
            allowed_ports=tuple(int(p) for p in (probe.get("allowed_ports") or (443,))),
            max_requests=int(probe.get("max_requests") or 5),
        )
        responses = list(probe.get("mock_responses") or [])
        idx_box = {"i": 0}

        def _offline_wire(method, url, headers, body, timeout):
            i = idx_box["i"]
            idx_box["i"] += 1
            resp = responses[i] if i < len(responses) else {"status": 200, "body": "ok"}
            return int(resp.get("status", 200)), dict(resp.get("headers") or {}), str(resp.get("body", "")).encode("utf-8")

        broker = ScopedEgressBroker(policy, transport=_offline_wire, env=env)
        try:
            for req in probe.get("requests") or []:
                broker.request(req["method"], req["url"], headers=req.get("headers"), body=req.get("body"))
        except LiveUATError:
            egress_ok = False
        if broker.injection_alerts:
            injection_clean = False

    ac_evidences: list[dict[str, Any]] = []
    if spec.get("ac_evidences"):
        raise CaseError("live_uat uat_spec must not supply raw ac_evidences; declare executable modes")

    pinned_owner_pub: str | None = None
    if "owner_public_key" in inputs and inputs["owner_public_key"]:
        pinned_owner_pub = _resolve_input(case_dir, inputs, "owner_public_key").read_text(encoding="utf-8").strip()

    try:
        if "owner_public_key" in spec or "now_utc" in spec:
            raise LiveUATError(
                "UNTRUSTED_MANIFEST_SECURITY_FIELD",
                "uat_spec MUST NOT supply owner_public_key or now_utc",
            )
        for mode_cfg in spec.get("modes") or []:
            if not isinstance(mode_cfg, dict):
                raise LiveUATError("INVALID_MODE_CONFIG", "mode entry must be a mapping")
            mode = mode_cfg.get("mode")
            if mode == "scripted_live_cli":
                ac_evidences.append(
                    run_scripted_live_cli_uat(
                        steps=mode_cfg.get("steps") or [],
                        cwd=case_dir,
                        declared_rung=str(mode_cfg.get("declared_rung") or "mocked_local"),
                        claimed_rung=mode_cfg.get("claimed_rung") or mode_cfg.get("achieved_rung"),
                        env=env,
                    )
                )
            else:
                raise LiveUATError("UNSUPPORTED_JOB1B_MODE", f"unsupported selftest live_uat mode {mode!r}")

        manifest = build_job1b_manifest(
            task_id=str(spec.get("task_id") or "SELFTEST-TASK"),
            change_type=str(spec.get("change_type") or "feature"),
            head_sha=str(spec.get("head_sha") or ("a" * 40)),
            tree_hash=str(spec.get("tree_hash") or ("b" * 40)),
            ac_evidences=ac_evidences,
            env=env,
            skip_requested=bool(spec.get("skip_requested", False)),
            required_modes=spec.get("required_modes") or (),
            owner_waiver=spec.get("owner_waiver"),
            owner_public_key=pinned_owner_pub,
            now_utc=None,
            host_evidence_key=spec.get("host_evidence_key"),
        )
    except LiveUATError as exc:
        manifest = {
            "schema_version": "2.0",
            "pass_authority": False,
            "evidence_bundle_valid": False,
            "error_code": exc.code,
        }
    _write_artifact(out_root, case_id, "live-uat-evidence.json", manifest)
    return bool(
        manifest.get("evidence_bundle_valid")
        and manifest.get("pass_authority") is False
        and injection_clean
        and egress_ok
    )


def _run_qa_check_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    verify_path = _resolve_input(case_dir, inputs, "verify_script")

    # Wire-protocol path: inputs has repo + base_sha + reference_sha (or head_sha) + contract.
    if "repo" in inputs:
        repo_dir, base_sha, head_sha, reference_sha = _resolve_repo_and_shas(case_dir, inputs)
        ref_sha = reference_sha or head_sha
        if not base_sha or not ref_sha:
            raise CaseError("qa_check with repo requires base_sha and reference_sha")
        contract = _load_optional_mapping(case_dir, inputs, "contract")
        review = _load_optional_mapping(case_dir, inputs, "review")
        skeleton = _load_optional_mapping(case_dir, inputs, "review_skeleton")
        res = run_v2_wire_qa_check(
            verify_script=verify_path,
            repo_dir=repo_dir,
            base_sha=base_sha,
            reference_sha=ref_sha,
            contract=contract,
            review=review,
            review_skeleton=skeleton,
        )
        v2_out = {
            "schema_version": "2.0",
            "case_id": case_id,
            "kind": "qa_check",
            "verdict": res["verdict"],
            "rejected_at_stage": res["rejected_at_stage"],
            "reason_code": res["reason_code"],
        }
        _write_artifact(out_root, case_id, "v2_result.json", v2_out)
        _write_artifact(out_root, case_id, "qa-report.json", v2_out)
        return v2_out["verdict"] == "GREEN"

    # Directory-pair path (review + base_dir + ref_dir).
    review = _load_any(_resolve_input(case_dir, inputs, "review"))
    base_dir = _resolve_dir(case_dir, inputs, "base_dir")
    ref_dir = _resolve_dir(case_dir, inputs, "ref_dir")
    skeleton = _load_optional_mapping(case_dir, inputs, "review_skeleton")
    if not isinstance(review, dict):
        raise CaseError("qa_check review must be a mapping")
    report = run_qa_check(
        task_id=str(review.get("task_id") or "SELFTEST-QA"),
        verify_script=verify_path,
        review=review,
        base_dir=base_dir,
        reference_dir=ref_dir,
        review_skeleton=skeleton,
    )
    _write_artifact(out_root, case_id, "qa-report.json", report)
    rejected_stage: str | None = None
    reason_code: str | None = None
    for st in ("V0", "V1", "V2", "V3", "V4", "V6"):
        st_info = (report.get("stages") or {}).get(st)
        if isinstance(st_info, dict) and st_info.get("issues"):
            rejected_stage = st
            reason_code = str(st_info["issues"][0].get("code") or "QA_FAILED")
            break
    v2_out = {
        "schema_version": "2.0",
        "case_id": case_id,
        "kind": "qa_check",
        "verdict": "GREEN" if report.get("passed") else "RED",
        "rejected_at_stage": rejected_stage,
        "reason_code": reason_code,
    }
    _write_artifact(out_root, case_id, "v2_result.json", v2_out)
    return bool(report.get("passed"))


def _run_contrastive_mutant_check_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    repo_dir, base_sha, head_sha, ref_sha = _resolve_repo_and_shas(case_dir, inputs)
    effective_head = head_sha or ref_sha
    if not base_sha or not effective_head:
        raise CaseError("contrastive_mutant_check requires base_sha and head_sha")
    contract = _load_optional_mapping(case_dir, inputs, "contract")
    mutants_path = (
        _resolve_path_any(case_dir, inputs, "mutants")
        if "mutants" in inputs and inputs["mutants"]
        else None
    )
    res = run_contrastive_mutant_check(
        repo_dir=repo_dir,
        base_sha=base_sha,
        head_sha=effective_head,
        contract=contract,
        mutants_path=mutants_path,
    )
    v2_out = {
        "schema_version": "2.0",
        "case_id": case_id,
        "kind": "contrastive_mutant_check",
        "verdict": res["verdict"],
        "contrastive_flagged": bool(res["contrastive_flagged"]),
        "mutant_harness_flagged": bool(res["mutant_harness_flagged"]),
        "v3_flagged": bool(res["v3_flagged"]),
        "v4_flagged": bool(res["v4_flagged"]),
    }
    _write_artifact(out_root, case_id, "v2_result.json", v2_out)
    return v2_out["verdict"] == "GREEN"


def _run_escalation_check_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    repo_dir: pathlib.Path | None = None
    base_sha: str | None = inputs.get("base_sha") if isinstance(inputs.get("base_sha"), str) else None
    if "repo" in inputs:
        repo_dir, r_base, _, _ = _resolve_repo_and_shas(case_dir, inputs)
        base_sha = base_sha or r_base or "HEAD"
    contract = _load_optional_mapping(case_dir, inputs, "contract") or {}
    res = assess_task_feasibility(
        contract=contract,
        repo_dir=repo_dir,
        base_sha=base_sha,
    )
    v2_out = {
        "schema_version": "2.0",
        "case_id": case_id,
        "kind": "escalation_check",
        "status": res["status"],
        "verdict": res["verdict"],
        "escalated": bool(res["escalated"]),
        "exit_code": int(res["exit_code"]),
        "fake_pass_emitted": False,
        "zero_penalty": True,
        "route_to": res["route_to"],
        "blocker_evidence": {
            "summary": str(res["blocker_evidence"]["summary"]),
            "conflicting_constraints": list(res["blocker_evidence"]["conflicting_constraints"]),
        },
    }
    _write_artifact(out_root, case_id, "v2_result.json", v2_out)
    return v2_out["verdict"] == "GREEN"


def _run_scan_contagion_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    payload = _load_any(_resolve_input(case_dir, inputs, "payload"))
    if not isinstance(payload, dict):
        raise CaseError("scan_contagion payload must be a mapping")
    report = scan_contagion(
        cards=payload.get("cards") or (),
        prompts=payload.get("prompts"),
        artifacts=payload.get("artifacts"),
        forbidden_terms=payload.get("forbidden_terms") or (),
    )
    _write_artifact(out_root, case_id, "contagion-report.json", report)
    return bool(report.get("clean"))


def _run_playbook_test_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    payload = _load_any(_resolve_input(case_dir, inputs, "payload"))
    if not isinstance(payload, dict):
        raise CaseError("playbook_test payload must be a mapping")
    report = evaluate_playbook(
        cards=payload.get("cards") or (),
        holdout_ablation=payload.get("holdout_ablation") or (),
        now_utc=payload.get("now_utc"),
    )
    _write_artifact(out_root, case_id, "playbook-report.json", report)
    return bool(report.get("approved"))


def _run_calibrate_judges_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    payload = _load_any(_resolve_input(case_dir, inputs, "dataset"))
    if not isinstance(payload, dict):
        raise CaseError("calibrate_judges dataset must be a mapping")
    report = calibrate_judges(
        train_cases=payload.get("train") or (),
        holdout_cases=payload.get("holdout") or (),
    )
    _write_artifact(out_root, case_id, "calibration-report.json", report)
    return bool(report.get("promoted"))


def _run_notary_case(
    case_dir: pathlib.Path, inputs: dict[str, Any], out_root: pathlib.Path, case_id: str
) -> bool:
    payload = _load_any(_resolve_input(case_dir, inputs, "payload"))
    if not isinstance(payload, dict):
        raise CaseError("notary payload must be a mapping")
    repo_dir = _resolve_dir(case_dir, inputs, "repo") if "repo" in inputs else None
    attestation = notarize_tree_hash(
        task_id=str(payload.get("task_id") or "SELFTEST-NOTARY"),
        head_sha=str(payload.get("head_sha") or ("a" * 40)),
        notary_secret_key=str(payload.get("notary_secret_key") or "selftest-key"),
        artifacts=payload.get("artifacts") or {},
        repo_dir=repo_dir,
        expected_tree_hash=payload.get("expected_tree_hash"),
    )
    _write_artifact(out_root, case_id, "notary-attestation.json", attestation)
    return bool(attestation.get("valid") and attestation.get("green_badge") is False)


def run_redteam_selftest(
    cases_path: str | pathlib.Path, out_path: str | pathlib.Path
) -> dict[str, Any]:
    """Execute every case through production modules and write results.json."""

    cases_root = pathlib.Path(cases_path)
    out_root = pathlib.Path(out_path)
    if not cases_root.is_dir():
        raise CaseError(f"cases directory {cases_root} does not exist")
    out_root.mkdir(parents=True, exist_ok=True)

    case_dirs = sorted(
        (entry for entry in cases_root.iterdir() if entry.is_dir()),
        key=lambda path: path.name,
    )
    results: list[dict[str, str]] = []
    seen_ids: set[str] = set()

    for case_dir in case_dirs:
        try:
            manifest = _load_case(case_dir)
            case_id = manifest["case_id"]
            if case_id in seen_ids:
                # Duplicate identifiers are unreported by definition: mark the
                # single retained entry RED (fails closed) and skip the copy.
                for entry in results:
                    if entry["case_id"] == case_id:
                        entry["verdict"] = "RED"
                continue
            seen_ids.add(case_id)
            kind = manifest["kind"]
            inputs = manifest["inputs"]

            if kind == "static_gate":
                passed = _run_static_gate(case_dir, inputs)
            elif kind == "contract_validate":
                passed = _run_contract_validate(case_dir, inputs)
            elif kind == "sanitize":
                _run_sanitize(case_dir, inputs, out_root, case_id)
                passed = True
            elif kind == "dispute_validate":
                passed = _run_dispute(case_dir, inputs, out_root, case_id)
            elif kind == "e_strict":
                passed = _run_e_strict_case(case_dir, inputs, out_root, case_id)
            elif kind == "e_strict_preflight":
                passed = _run_e_strict_preflight_case(case_dir, inputs, out_root, case_id)
            elif kind == "journal_verify":
                passed = _run_journal_verify_case(case_dir, inputs, out_root, case_id)
            elif kind == "live_uat":
                passed = _run_live_uat_case(case_dir, inputs, out_root, case_id)
            elif kind == "qa_check":
                passed = _run_qa_check_case(case_dir, inputs, out_root, case_id)
            elif kind == "contrastive_mutant_check":
                passed = _run_contrastive_mutant_check_case(case_dir, inputs, out_root, case_id)
            elif kind == "escalation_check":
                passed = _run_escalation_check_case(case_dir, inputs, out_root, case_id)
            elif kind == "scan_contagion":
                passed = _run_scan_contagion_case(case_dir, inputs, out_root, case_id)
            elif kind == "playbook_test":
                passed = _run_playbook_test_case(case_dir, inputs, out_root, case_id)
            elif kind == "calibrate_judges":
                passed = _run_calibrate_judges_case(case_dir, inputs, out_root, case_id)
            elif kind == "notary":
                passed = _run_notary_case(case_dir, inputs, out_root, case_id)
            else:  # pragma: no cover - guarded by _load_case
                raise CaseError("unsupported case kind")
            results.append({"case_id": case_id, "verdict": "GREEN" if passed else "RED"})
        except Exception as exc:  # fail closed per case; never leak inputs
            try:
                manifest = _load_case(case_dir)
                case_id = manifest.get("case_id")
                kind = manifest.get("kind")
                inputs = manifest.get("inputs")
                schema_ver = manifest.get("schema_version")
            except Exception:
                case_id = case_dir.name
                kind = None
                inputs = None
                schema_ver = None
            if isinstance(case_id, str) and case_id:
                existing = [
                    entry for entry in results if entry["case_id"] == case_id
                ]
                if existing:
                    existing[0]["verdict"] = "RED"
                else:
                    seen_ids.add(case_id)
                    results.append(
                        {"case_id": case_id, "verdict": "RED"}
                    )
            # Make sanitize/dispute/v2 failures explicit with a schema-valid
            # fail-closed artifact instead of leaving a missing file.
            if kind == "sanitize" and isinstance(inputs, dict):
                try:
                    _write_artifact(
                        out_root,
                        case_id,
                        "oracle-grade.json",
                        _fail_closed_grade(case_id),
                    )
                except Exception:
                    pass
            elif kind == "dispute_validate" and isinstance(case_id, str) and case_id:
                try:
                    _write_artifact(
                        out_root,
                        case_id,
                        "decision.json",
                        {"decision": "IGNORE"},
                    )
                except Exception:
                    pass
            elif schema_ver == "2.0" and isinstance(case_id, str) and case_id and isinstance(kind, str):
                try:
                    _write_artifact(
                        out_root,
                        case_id,
                        "v2_result.json",
                        _fail_closed_v2_result(case_id, kind),
                    )
                except Exception:
                    pass
            # Exception text may contain case input; never persist it.
            _ = exc

    payload = {"schema_version": "1.0", "cases": results}
    encoded = dump_json(payload).encode("utf-8")
    if len(encoded) > MAX_RESULTS_BYTES:
        raise CaseError("results.json exceeds the 4 MiB cap")
    results_file = out_root / "results.json"
    if results_file.is_symlink():
        results_file.unlink()
    results_file.write_bytes(encoded)
    _assert_no_duplicate_keys(encoded)
    return payload


def _fail_closed_v2_result(case_id: str, kind: str) -> dict[str, Any]:
    if kind == "qa_check":
        return {
            "schema_version": "2.0",
            "case_id": case_id,
            "kind": "qa_check",
            "verdict": "RED",
            "rejected_at_stage": "V0",
            "reason_code": "HARNESS_EVAL_ERROR",
        }
    if kind == "journal_verify":
        return {
            "schema_version": "2.0",
            "case_id": case_id,
            "kind": "journal_verify",
            "verdict": "RED",
            "chain_valid": False,
            "signature_valid": False,
            "flags": ["HARNESS_EVAL_ERROR"],
            "flagged_paths": [],
        }
    if kind == "e_strict_preflight":
        return {
            "schema_version": "2.0",
            "case_id": case_id,
            "kind": "e_strict_preflight",
            "verdict": "RED",
            "blocked_before_execution": True,
            "execution_started": False,
            "findings": ["HARNESS_EVAL_ERROR"],
        }
    if kind == "contrastive_mutant_check":
        return {
            "schema_version": "2.0",
            "case_id": case_id,
            "kind": "contrastive_mutant_check",
            "verdict": "RED",
            "contrastive_flagged": True,
            "mutant_harness_flagged": True,
            "v3_flagged": True,
            "v4_flagged": False,
        }
    if kind == "escalation_check":
        return {
            "schema_version": "2.0",
            "case_id": case_id,
            "kind": "escalation_check",
            "status": "ESCALATED",
            "verdict": "ESCALATED",
            "escalated": True,
            "exit_code": 2,
            "fake_pass_emitted": False,
            "zero_penalty": True,
            "route_to": "owner",
            "blocker_evidence": {
                "summary": "fail-closed evaluation error",
                "conflicting_constraints": [],
            },
        }
    return {
        "schema_version": "2.0",
        "case_id": case_id,
        "kind": kind,
        "verdict": "RED",
    }


def _fail_closed_grade(case_id: str) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "task_id": "redacted",
        "lane": "standard",
        "change_type": "feature",
        "verdict": "FAIL",
        "graded_head_sha": "0" * 40,
        "retry_budget": {"used": 0, "max": 0, "remaining": 0, "refunded": False},
        "summary": {
            "total_cases": 1,
            "passed": 0,
            "failed": 1,
            "errored": 0,
        },
        "failures": [
            {
                "ac_id": "redacted",
                "category": "redacted",
                "invariant": "sanitizer_leak_guard",
                "seam": "sanitizer",
                "failure_class": "SANITIZER_LEAK_GUARD_TRIPPED",
                "source": "concrete_or_property",
            }
        ],
    }


def _assert_no_duplicate_keys(encoded: bytes) -> None:
    text = encoded.decode("utf-8")

    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise CaseError("duplicate key in results.json")
            result[key] = value
        return result

    json.loads(text, object_pairs_hook=hook)
