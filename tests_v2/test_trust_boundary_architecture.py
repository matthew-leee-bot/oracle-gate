"""Architectural trust-boundary tests verifying structural elimination of cross-path drift."""

from __future__ import annotations

import ast
import base64
import dataclasses
import hashlib
import hmac
import importlib
import json
import os
import pathlib
import stat
import sys

import pytest

import oracle_gate.live_uat as live_uat_facade
import oracle_gate.v2.live_uat as live_uat_pkg
import oracle_gate.v2.trust as trust_mod
from oracle_gate.cli import cli
from oracle_gate.v2.journal import verify_v2_wire_journal
from oracle_gate.v2.live_uat import (
    SubprocessContainerAAdapter,
    SubprocessHardwareBenchAdapter,
    build_job1b_manifest,
    run_hardware_bench_uat,
)
from oracle_gate.v2.live_uat.causality import load_contained_frame_bytes
from oracle_gate.v2.qa import QAInputMode, run_qa_check, run_v4_side_effect_probes
from oracle_gate.v2.substrate import (
    IsolationBoundary,
    ResultChannelMode,
    build_scrubbed_env,
    e_strict_passed,
    run_e_strict,
    run_isolated_verify_script,
)
from oracle_gate.v2.trust import (
    FORBIDDEN_MANIFEST_SECURITY_FIELDS,
    LiveUATError,
    TrustedOperatorContext,
    UntrustedManifestGuard,
)
from oracle_gate.yaml_io import canonical_json, sha256_text

ROOT = pathlib.Path(__file__).resolve().parents[1]


def test_single_trusted_substrate_no_raw_subprocess_in_v4_and_shims_enforced(tmp_path: pathlib.Path):
    """V4 side-effect probes MUST route through v2.substrate.sandbox (zero ad-hoc subprocess.run)."""

    v4_src = (ROOT / "src" / "oracle_gate" / "v2" / "qa" / "v4_side_effects.py").read_text(encoding="utf-8")
    tree = ast.parse(v4_src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(a.name != "subprocess" for a in node.names)
        if isinstance(node, ast.ImportFrom):
            assert node.module != "subprocess"

    # Prove V4 blocks a runtime editable-install shim attempt through the shared substrate.
    ref = tmp_path / "ref"
    ref.mkdir()
    (ref / "app.py").write_text("X = 1\n", encoding="utf-8")
    vscript = tmp_path / "verify_v4_shim.sh"
    vscript.write_text(
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "FLAG='-e'\n"
        "pip install $FLAG . || true\n"
        "exit 0\n",
        encoding="utf-8",
    )
    issues, _ = run_v4_side_effect_probes(
        verify_script_path=vscript,
        reference_dir=ref,
        review={"side_effect_probes": [{"id": "P1", "kind": "no_repo_mutation", "target": ""}]},
    )
    codes = {i["code"] for i in issues}
    assert "V4_PREFLIGHT_HOOK_FAILED" in codes


def test_substrate_reports_explicit_isolation_boundary_and_result_channel(tmp_path: pathlib.Path):
    """Isolated verifier runs explicitly distinguish HOST_SUBPROCESS vs OCI_CONTAINER & channel mode."""

    cand = tmp_path / "cand"
    cand.mkdir()
    (cand / "m.py").write_text("VAL = 42\n", encoding="utf-8")

    unstructured = tmp_path / "verify_unstructured.py"
    unstructured.write_text("import m\nassert m.VAL == 42\n", encoding="utf-8")

    scrubbed, findings = build_scrubbed_env()
    assert findings == []
    out_u = run_isolated_verify_script(
        candidate_dir=cand,
        script_real=unstructured,
        scrubbed_env=scrubbed,
        task_id="T-ARCH-1",
        declared_rung="cpu_software_gl",
        achieved_env_rung="cpu_software_gl",
        runner_profile_name="hosted_cpu",
        capture_fs_snapshots=True,
    )
    assert out_u.isolation_boundary is IsolationBoundary.HOST_SUBPROCESS
    assert out_u.result_channel is ResultChannelMode.NONE_UNSTRUCTURED
    assert out_u.proc.returncode == 0
    assert "m.py" in out_u.candidate_before and out_u.candidate_before == out_u.candidate_after

    structured = tmp_path / "verify_structured.py"
    structured.write_text(
        "import json, os, m\n"
        "assert m.VAL == 42\n"
        "fd = int(os.environ['ORACLE_HARNESS_RESULT_FD'])\n"
        "os.write(fd, json.dumps({'ac_results': [{'ac_id': 'AC-1', 'status': 'PASS'}]}).encode())\n",
        encoding="utf-8",
    )
    out_s = run_isolated_verify_script(
        candidate_dir=cand,
        script_real=structured,
        scrubbed_env=scrubbed,
        task_id="T-ARCH-2",
        declared_rung="cpu_software_gl",
        achieved_env_rung="cpu_software_gl",
        runner_profile_name="hosted_cpu",
    )
    assert out_s.isolation_boundary is IsolationBoundary.HOST_SUBPROCESS
    assert out_s.result_channel is ResultChannelMode.HOST_PIPE_FD_CLOEXEC
    assert b'"AC-1"' in out_s.pipe_bytes


def test_typed_trust_boundary_blocks_all_smuggled_security_fields_and_keeps_signing_isolated():
    """UntrustedManifestGuard blocks every trusted field; TrustedOperatorContext is immutable; zero signing in Job 1B."""

    ctx = TrustedOperatorContext.from_cli(host_env={})
    assert dataclasses.is_dataclass(ctx)
    with pytest.raises(dataclasses.FrozenInstanceError):
        ctx.pinned_owner_public_key = "tampered"  # type: ignore[misc]

    for field_name in sorted(FORBIDDEN_MANIFEST_SECURITY_FIELDS):
        with pytest.raises(LiveUATError) as exc_info:
            UntrustedManifestGuard.assert_no_trusted_fields({field_name: "injected"}, scope="manifest")
        assert exc_info.value.code == "UNTRUSTED_MANIFEST_SECURITY_FIELD"

    with pytest.raises(LiveUATError) as ev_exc:
        UntrustedManifestGuard.assert_no_caller_evidence({"ac_evidences": [{"mode": "scripted_live_cli"}]})
    assert ev_exc.value.code == "CALLER_SUPPLIED_EVIDENCE_FORBIDDEN"

    # Signing primitives MUST NEVER leak onto Job 1B or trust verification modules.
    for mod in (live_uat_facade, live_uat_pkg, trust_mod):
        assert not hasattr(mod, "sign_owner_waiver")
        assert not hasattr(mod, "ed25519_sign")
        assert not hasattr(mod, "generate_owner_keypair")


def test_unified_qa_input_mode_contract_and_required_skeleton(tmp_path: pathlib.Path):
    """Explicit FULL_EXAMINER_REVIEW mode fails closed without skeleton; mode is explicitly recorded."""

    base = tmp_path / "base"
    ref = tmp_path / "ref"
    base.mkdir()
    ref.mkdir()
    (base / "m.py").write_text("def f(x):\n    return 0\n", encoding="utf-8")
    (ref / "m.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")
    vscript = tmp_path / "verify.py"
    vscript.write_text("import m\nassert m.f(2) == 3  # AC-1\n", encoding="utf-8")

    rep = run_qa_check(
        task_id="T-QA-MODE",
        verify_script=vscript,
        review={
            "task_id": "T-QA-MODE",
            "change_type": "feature",
            "ac_checks": [
                {
                    "ac_id": "AC-1",
                    "ac_kind": "change",
                    "declared_rung": "cpu_software_gl",
                    "positive_cases": ["f(2)==3"],
                    "negative_cases": ["f(0)!=0"],
                }
            ],
        },
        base_dir=base,
        reference_dir=ref,
        review_skeleton=None,
        input_mode=QAInputMode.FULL_EXAMINER_REVIEW,
        fail_fast=True,
    )
    assert rep["mode"] == "full_examiner_review"
    assert rep["status"] == "VIOLATION"
    assert any(v["code"] == "MISSING_REVIEW_SKELETON" for v in rep["violations"])


def test_setuptools_packaging_and_dockerfile_cli_surface():
    """Every oracle_gate.v2 subpackage has __init__.py (discovered by locked pyproject.toml) & imports cleanly."""

    expected_pkgs = (
        "oracle_gate",
        "oracle_gate.v2",
        "oracle_gate.v2.substrate",
        "oracle_gate.v2.live_uat",
        "oracle_gate.v2.qa",
        "oracle_gate.v2.governance",
    )
    for pkg in expected_pkgs:
        init_file = ROOT / "src" / pathlib.Path(*pkg.split(".")) / "__init__.py"
        assert init_file.is_file(), f"missing __init__.py for {pkg}"
        assert importlib.import_module(pkg) is not None

    required_cmds = {
        "qa-check",
        "pack-docs",
        "calibrate-judges",
        "playbook-test",
        "scan-contagion",
        "drift-report",
        "escalate",
        "e-strict",
        "journal-verify",
        "live-uat",
        "job1b-container-a",
        "job1b-container-b",
        "notary",
        "redteam-selftest",
    }
    assert required_cmds.issubset(set(cli.commands))


def _make_ppm(r: int, g: int, b: int, width: int = 16, height: int = 16) -> bytes:
    header = f"P6\n{width} {height}\n255\n".encode("ascii")
    return header + bytes([r, g, b]) * (width * height)


def test_high1_malformed_or_empty_structured_result_fd_fails_closed(tmp_path: pathlib.Path):
    """HIGH-1: Non-empty structured FD payload without valid ac_results fails closed (never falls back to exit-0 PASS)."""

    cand = tmp_path / "cand"
    cand.mkdir()
    (cand / "m.py").write_text("VAL = 1\n", encoding="utf-8")

    for name, payload in (
        ("empty_ac_list.py", {"ac_results": []}),
        ("status_fail_no_list.py", {"status": "FAIL"}),
        ("non_dict_item.py", {"ac_results": ["PASS"]}),
    ):
        vscript = tmp_path / name
        vscript.write_text(
            "import json, os, m\n"
            "assert m.VAL == 1\n"
            f"os.write(int(os.environ['ORACLE_HARNESS_RESULT_FD']), json.dumps({payload!r}).encode())\n",
            encoding="utf-8",
        )
        res = run_e_strict(
            task_id="T-HIGH1",
            candidate_dir=cand,
            verify_script=vscript,
            declared_rung="mocked_local",
            achieved_rung_override="mocked_local",
        )
        assert e_strict_passed(res) is False, name
        assert res["ac_results"][0]["status"] == "ERROR", name
        assert res["ac_results"][0]["failure_class"] == "MALFORMED_VERIFY_OUTPUT", name


def test_high2_container_mode_mounts_shims_tmp_and_blocks_result_inode_swap(tmp_path: pathlib.Path):
    """HIGH-2: Container mode mounts /oracle-shims:ro & /tmp:rw, protects /oracle-result dir, and rejects inode swap."""

    cand = tmp_path / "cand"
    cand.mkdir()
    (cand / "m.py").write_text("VAL = 7\n", encoding="utf-8")
    vscript = tmp_path / "verify_container.py"
    vscript.write_text(
        "import json, os, m\n"
        "assert m.VAL == 7\n"
        "os.write(int(os.environ['ORACLE_HARNESS_RESULT_FD']), json.dumps({'ac_results': [{'ac_id': 'AC-1', 'status': 'PASS'}]}).encode())\n",
        encoding="utf-8",
    )

    recorded_args = tmp_path / "args.json"
    fake_docker = tmp_path / "fake-docker"
    fake_docker.write_text(
        f"#!{sys.executable}\n"
        "import json, os, pathlib, stat, sys\n"
        "argv = sys.argv[1:]\n"
        f"pathlib.Path({str(recorded_args)!r}).write_text(json.dumps(argv), encoding='utf-8')\n"
        "res_host = None\n"
        "for idx, tok in enumerate(argv):\n"
        "    if tok == '-v' and idx + 1 < len(argv):\n"
        "        spec = argv[idx + 1]\n"
        "        if spec.endswith(':/oracle-result:rw'):\n"
        "            res_host = pathlib.Path(spec.split(':', 1)[0])\n"
        "assert res_host is not None\n"
        "mode = stat.S_IMODE(res_host.stat().st_mode)\n"
        "assert mode == 0o755, f'expected 0o755 on /oracle-result host dir, got {oct(mode)}'\n"
        "target = res_host / 'ac_results.json'\n"
        "assert target.is_file()\n"
        "if os.environ.get('SWAP_INODE') == '1':\n"
        "    target.unlink()\n"
        "    target.write_text(json.dumps({'ac_results': [{'ac_id': 'AC-1', 'status': 'PASS'}]}), encoding='utf-8')\n"
        "else:\n"
        "    with open(target, 'wb') as fh:\n"
        "        fh.write(json.dumps({'ac_results': [{'ac_id': 'AC-1', 'status': 'PASS'}]}).encode())\n"
        "sys.exit(0)\n",
        encoding="utf-8",
    )
    fake_docker.chmod(0o755)

    ok_res = run_e_strict(
        task_id="T-HIGH2-OK",
        candidate_dir=cand,
        verify_script=vscript,
        declared_rung="cpu_software_gl",
        achieved_rung_override="cpu_software_gl",
        container_image="oracle-gate:test",
        container_runtime=str(fake_docker),
        require_container=True,
    )
    assert e_strict_passed(ok_res) is True
    args = json.loads(recorded_args.read_text(encoding="utf-8"))
    assert any(a.endswith(":/oracle-shims:ro") for a in args)
    assert any(a.endswith(":/tmp:rw") for a in args)
    assert any(a.startswith("PATH=/oracle-shims:") for a in args)
    assert "ORACLE_RESULT_PATH=/oracle-result/ac_results.json" not in args

    # Now simulate an inode swap (unlink + recreate ac_results.json) -> MUST fail closed.
    prev_swap = os.environ.get("SWAP_INODE")
    os.environ["SWAP_INODE"] = "1"
    try:
        tampered = run_e_strict(
            task_id="T-HIGH2-TAMPER",
            candidate_dir=cand,
            verify_script=vscript,
            declared_rung="cpu_software_gl",
            achieved_rung_override="cpu_software_gl",
            container_image="oracle-gate:test",
            container_runtime=str(fake_docker),
            require_container=True,
        )
    finally:
        if prev_swap is None:
            os.environ.pop("SWAP_INODE", None)
        else:
            os.environ["SWAP_INODE"] = prev_swap
    assert e_strict_passed(tampered) is False
    assert tampered["hook_scan"]["clean"] is False
    assert any(f.get("check") == "result_channel_tampered" for f in tampered["hook_scan"]["findings"])


def test_high3_v4_differential_rejects_self_fabricated_side_effects_even_when_base_fails(tmp_path: pathlib.Path):
    """HIGH-3: V4 rejects verifier-self-fabricated file_created, external_state, & file_modified even when base_rc != 0."""

    base = tmp_path / "base"
    ref = tmp_path / "ref"
    base.mkdir()
    ref.mkdir()
    (base / "app.py").write_text("def ok():\n    return False\n", encoding="utf-8")
    (ref / "app.py").write_text("def ok():\n    return True\n", encoding="utf-8")
    (base / "existing.txt").write_text("v0\n", encoding="utf-8")
    (ref / "existing.txt").write_text("v0\n", encoding="utf-8")

    # Obfuscated filenames defeat static literal checks, and files are written BEFORE
    # asserting app.ok(), so base exits non-zero (Red-on-Base) while STILL mutating files.
    vscript = tmp_path / "verify_self_fab.py"
    vscript.write_text(
        "import pathlib, app\n"
        "p1 = pathlib.Path('aud' + 'it.log')\n"
        "p1.write_text('fabricated\\n', encoding='utf-8')\n"
        "p2 = pathlib.Path('exis' + 'ting.txt')\n"
        "p2.write_text('fabricated-mod\\n', encoding='utf-8')\n"
        "assert app.ok() is True\n",
        encoding="utf-8",
    )

    issues, _ = run_v4_side_effect_probes(
        verify_script_path=vscript,
        reference_dir=ref,
        base_dir=base,
        review={
            "side_effect_probes": [
                {"id": "P-CREATE", "kind": "file_created", "target": "audit.log"},
                {"id": "P-EXT", "kind": "external_state", "target": "audit.log"},
                {"id": "P-MOD", "kind": "file_modified", "target": "existing.txt"},
            ]
        },
    )
    fab_issues = [i for i in issues if i["code"] == "V4_VERIFIER_SELF_FABRICATED_SIDE_EFFECT"]
    assert len(fab_issues) == 3
    fab_paths = {i.get("path") for i in fab_issues}
    assert fab_paths == {"audit.log", "existing.txt"}
    assert any("external_state" in i.get("message", "") for i in fab_issues)
    assert any("modified identically" in i.get("message", "") for i in fab_issues)


def test_medium1_hardware_bench_ephemeral_workspace_clean_replay(tmp_path: pathlib.Path):
    """MEDIUM-1: SubprocessHardwareBenchAdapter isolates each cycle in an ephemeral workspace leaving cwd pristine."""

    ws = tmp_path / "bench_ws"
    ws.mkdir()
    (ws / "state.txt").write_text("pristine\n", encoding="utf-8")
    ppm1 = base64.b64encode(_make_ppm(10, 20, 30)).decode("ascii")
    ppm2 = base64.b64encode(_make_ppm(40, 50, 60)).decode("ascii")
    bench_script = tmp_path / "bench_stateful.py"
    bench_script.write_text(
        "import json, pathlib, sys\n"
        "req = json.loads(sys.stdin.read())\n"
        "st = pathlib.Path('state.txt')\n"
        "was_pristine = (st.read_text(encoding='utf-8').strip() == 'pristine')\n"
        "st.write_text('mutated\\n', encoding='utf-8')\n"
        "# Fails ONLY when workspace starts pristine; a dirty workspace would spuriously pass replay.\n"
        "out = {\n"
        "  'cycle_index': req['cycle_index'],\n"
        "  'started_at_utc': '2026-01-01T00:00:00Z',\n"
        "  'completed_at_utc': '2026-01-01T00:00:01Z',\n"
        f"  'camera_frames': [{{'ts_utc': '2026-01-01T00:00:00Z', 'frame_bytes_b64': {ppm1!r}}}, {{'ts_utc': '2026-01-01T00:00:01Z', 'frame_bytes_b64': {ppm2!r}}}],\n"
        "  'sensor_readings': [{'ts_utc': '2026-01-01T00:00:00Z', 'channel': 'force_n', 'value': 1.0}, {'ts_utc': '2026-01-01T00:00:01Z', 'channel': 'force_n', 'value': 2.5}],\n"
        "  'actuation_ok': (not was_pristine),\n"
        "}\n"
        "print(json.dumps(out))\n",
        encoding="utf-8",
    )

    adapter = SubprocessHardwareBenchAdapter("bench-iso", [sys.executable, str(bench_script)], cwd=ws)
    ev = run_hardware_bench_uat(
        bench=adapter,
        cycle_commands=[{"op": "press"}],
        declared_rung="mocked_local",
    )
    assert (ws / "state.txt").read_text(encoding="utf-8") == "pristine\n"
    assert ev["failure_discovered"] is True
    assert ev["clean_container_replay"]["clean_container_replayed"] is True
    assert ev["clean_container_replay"]["reproduced"] is True


def test_medium2_frame_path_symlink_and_workspace_escape_rejected(tmp_path: pathlib.Path):
    """MEDIUM-2: Symlinked and out-of-workspace frame_path values are rejected BEFORE resolve across adapters."""

    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside.ppm"
    outside.write_bytes(_make_ppm(1, 2, 3))
    inside = ws / "inside.ppm"
    inside.write_bytes(_make_ppm(4, 5, 6))
    sym = ws / "link.ppm"
    sym.symlink_to(outside)

    # Valid contained frame succeeds.
    assert load_contained_frame_bytes("inside.ppm", ws, error_code="ERR") == inside.read_bytes()

    # Symlink, '..' traversal, and absolute escape all fail closed.
    for bad in ("link.ppm", "../outside.ppm", str(outside)):
        with pytest.raises(LiveUATError) as exc_info:
            load_contained_frame_bytes(bad, ws, error_code="ERR")
        assert exc_info.value.code == "ERR"

    # End-to-end: SubprocessContainerAAdapter rejects symlink frame_path.
    sut = tmp_path / "sut_sym.py"
    sut.write_text(
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    print(json.dumps({'step': 0, 'sim_time_ms': 0, 'frame_path': 'link.ppm', 'visible_text': 'hi'}), flush=True)\n",
        encoding="utf-8",
    )
    container_a = SubprocessContainerAAdapter([sys.executable, str(sut)], cwd=ws)
    try:
        with pytest.raises(LiveUATError) as ca_exc:
            container_a.reset(seed=1, fixed_timestep_ms=16)
        assert ca_exc.value.code == "INVALID_SUT_FRAME_PATH"
    finally:
        container_a.close()

    # End-to-end: SubprocessHardwareBenchAdapter rejects symlink frame_path.
    bench = tmp_path / "bench_sym.py"
    bench.write_text(
        "import json, pathlib, sys\n"
        "_ = sys.stdin.read()\n"
        f"pathlib.Path('evil.ppm').symlink_to({str(outside)!r})\n"
        "print(json.dumps({\n"
        "  'cycle_index': 1, 'started_at_utc': '2026-01-01T00:00:00Z', 'completed_at_utc': '2026-01-01T00:00:01Z',\n"
        "  'camera_frames': [{'ts_utc': '2026-01-01T00:00:00Z', 'frame_path': 'evil.ppm'}],\n"
        "  'sensor_readings': [{'ts_utc': '2026-01-01T00:00:00Z', 'channel': 'c', 'value': 1.0}],\n"
        "  'actuation_ok': True,\n"
        "}))\n",
        encoding="utf-8",
    )
    hw = SubprocessHardwareBenchAdapter("b-sym", [sys.executable, str(bench)], cwd=ws)
    with pytest.raises(LiveUATError) as hw_exc:
        hw.execute_cycle(1, {"op": "test"})
    assert hw_exc.value.code == "BENCH_ARTIFACT_INVALID"


def test_medium3_wire_journal_fails_closed_on_git_diff_error(tmp_path: pathlib.Path):
    """MEDIUM-3: verify_v2_wire_journal fails closed (verdict RED, GIT_DIFF_FAILED) when git diff errors."""

    key_hex = "ab" * 32
    entry_core = {
        "seq": 1,
        "prev_entry_sha256": "0" * 64,
        "tool": "edit_file",
        "path": "src/a.py",
        "content_sha256": "1" * 64,
    }
    entry_sha = sha256_text(canonical_json(entry_core))
    entry = {
        **entry_core,
        "entry_sha256": entry_sha,
        "host_signature": hmac.new(bytes.fromhex(key_hex), entry_sha.encode("utf-8"), hashlib.sha256).hexdigest(),
    }
    journal_path = tmp_path / "journal.jsonl"
    journal_path.write_text(json.dumps(entry) + "\n", encoding="utf-8")
    not_a_repo = tmp_path / "not_a_git_repo"
    not_a_repo.mkdir()

    res = verify_v2_wire_journal(
        journal_path,
        key_hex_or_path=key_hex,
        repo_dir=not_a_repo,
        base_sha="0" * 40,
        head_sha="1" * 40,
    )
    assert res["verdict"] == "RED"
    assert "GIT_DIFF_FAILED" in res["flags"]


def test_low1_job1b_rejects_owner_private_key_and_zero_owner_waiver_import():
    """LOW-1: live_uat package has zero owner_waiver import edges and rejects ed25519-priv keys."""

    live_uat_dir = ROOT / "src" / "oracle_gate" / "v2" / "live_uat"
    for py_path in sorted(live_uat_dir.rglob("*.py")):
        tree = ast.parse(py_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and "owner_waiver" in node.module:
                raise AssertionError(f"forbidden owner_waiver import in {py_path}")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "owner_waiver" not in alias.name

    with pytest.raises(LiveUATError) as exc_info:
        build_job1b_manifest(
            task_id="T-LOW1",
            change_type="bugfix",
            head_sha="a" * 40,
            tree_hash="b" * 64,
            ac_evidences=[],
            required_modes=[],
            host_evidence_key="ed25519-priv:" + "00" * 32,
        )
    assert exc_info.value.code == "FORBIDDEN_OWNER_PRIVATE_KEY_IN_JOB1B"
