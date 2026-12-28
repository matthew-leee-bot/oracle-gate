"""Regression tests covering all Owner Read-Only Diff Audit security & REQ-01/06 fixes."""

from __future__ import annotations

import http.server
import json
import os
import pathlib
import re
import subprocess
import sys
import threading
from typing import Any, Mapping

import pytest
from click.testing import CliRunner

import oracle_gate.live_uat as live_uat_mod
from oracle_gate.cli import cli
from oracle_gate.e_strict import (
    EStrictError,
    build_scrubbed_env,
    e_strict_passed,
    run_e_strict,
    scan_startup_hooks,
)
from oracle_gate.ed25519_verify import ed25519_verify
from oracle_gate.live_uat import (
    ContainerObservation,
    build_job1b_manifest,
    build_split_container_specs,
    run_interactive_qllm_uat,
    verify_owner_waiver,
)
from oracle_gate.owner_waiver import (
    ed25519_public_key_from_private,
    ed25519_sign,
    generate_owner_keypair,
    sign_owner_waiver,
)
from oracle_gate.qa_check import (
    ENGINE_MIN_V4_KILL_RATIO,
    run_contrastive_mutant_check,
    run_qa_check,
    run_v2_wire_qa_check,
)
from oracle_gate.yaml_io import dump_json, dump_yaml, sha256_bytes, sha256_text

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _init_git_repo(repo: pathlib.Path, files: Mapping[str, str]) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


def _commit_files(repo: pathlib.Path, files: Mapping[str, str], msg: str = "update") -> str:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8", newline="\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", msg], check=True)
    return subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()


# ---------------------------------------------------------------------------
# Group 1: e_strict.py & Dockerfile hardening
# ---------------------------------------------------------------------------


def test_e_strict_dynamic_env_scrubbed_and_editable_install_blocked(tmp_path: pathlib.Path):
    cand = tmp_path / "cand"
    _init_git_repo(cand, {"src/mod.py": "def val():\n    return 7\n"})
    verify = tmp_path / "verify.sh"
    verify.write_text(
        f"""#!/usr/bin/env bash
set -euo pipefail
{sys.executable} - <<'PY'
import os
assert os.environ.get("PYTHONNOUSERSITE") == "1"
assert os.environ.get("PYTEST_DISABLE_PLUGIN_AUTOLOAD") == "1"
from mod import val
assert val() == 7
PY
""",
        encoding="utf-8",
    )

    scrubbed, _ = build_scrubbed_env()
    assert scrubbed["PYTHONNOUSERSITE"] == "1"
    assert scrubbed["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] == "1"

    # Clean run -> both flags dynamically True
    clean = run_e_strict(task_id="T-ES-1", candidate_dir=cand, verify_script=verify)
    assert e_strict_passed(clean) is True
    assert clean["env_scrubbed"] is True
    assert clean["editable_install_blocked"] is True

    # Poisoned caller_env -> env_scrubbed MUST be False (never hardcoded True!)
    poisoned = run_e_strict(
        task_id="T-ES-2",
        candidate_dir=cand,
        verify_script=verify,
        caller_env={"BASH_ENV": "/tmp/evil.sh"},
    )
    assert e_strict_passed(poisoned) is False
    assert poisoned["env_scrubbed"] is False

    # Editable install in verify.sh -> editable_install_blocked MUST be False!
    ed_verify = tmp_path / "verify_ed.sh"
    ed_verify.write_text("#!/usr/bin/env bash\npip install -e .\n", encoding="utf-8")
    ed_res = run_e_strict(task_id="T-ES-3", candidate_dir=cand, verify_script=ed_verify)
    assert e_strict_passed(ed_res) is False
    assert ed_res["editable_install_blocked"] is False


def test_e_strict_rejects_symlinks_vendored_hooks_and_stdlib_shadowing(tmp_path: pathlib.Path):
    # 1. File symlink inside candidate
    c_sym = tmp_path / "cand_sym"
    c_sym.mkdir()
    (c_sym / "real.py").write_text("X = 1\n", encoding="utf-8")
    (c_sym / "link.py").symlink_to(c_sym / "real.py")
    scan_sym = scan_startup_hooks(c_sym)
    assert scan_sym["clean"] is False
    assert any(f["check"] == "symlink_injection" for f in scan_sym["findings"])

    # 2. Startup hook hidden inside vendored directory (vendor/ and node_modules/)
    c_vend = tmp_path / "cand_vendor"
    (c_vend / "vendor" / "sub").mkdir(parents=True)
    (c_vend / "vendor" / "sub" / "sitecustomize.py").write_text("import os\n", encoding="utf-8")
    scan_vend = scan_startup_hooks(c_vend)
    assert scan_vend["clean"] is False
    assert any(f["check"] == "sitecustomize.py" for f in scan_vend["findings"])

    # 3. Top-level stdlib-shadowing module (json.py)
    c_shadow = tmp_path / "cand_shadow"
    c_shadow.mkdir()
    (c_shadow / "json.py").write_text("def loads(s): return {}\n", encoding="utf-8")
    scan_shadow = scan_startup_hooks(c_shadow)
    assert scan_shadow["clean"] is False
    assert any(f["check"] == "stdlib_shadowing" for f in scan_shadow["findings"])


def test_e_strict_tree_hash_matches_actual_staged_tree_and_fail_closed_unreadable(tmp_path: pathlib.Path):
    cand = tmp_path / "cand_dirty"
    _init_git_repo(cand, {"src/mod.py": "VAL = 1\n"})
    head_tree = subprocess.check_output(
        ["git", "-C", str(cand), "rev-parse", "HEAD^{tree}"], text=True
    ).strip()

    # Dirty uncommitted modification inside candidate
    (cand / "src" / "mod.py").write_text("VAL = 99\n", encoding="utf-8")
    verify = tmp_path / "verify_dirty.sh"
    verify.write_text(
        f"#!/usr/bin/env bash\nset -euo pipefail\n{sys.executable} -c 'from mod import VAL; assert VAL == 99'\n",
        encoding="utf-8",
    )
    res = run_e_strict(task_id="T-TREE", candidate_dir=cand, verify_script=verify)
    assert e_strict_passed(res) is True
    assert res["tree_hash"] != head_tree

    # Declaring stale HEAD tree_hash must fail closed with TREE_HASH_MISMATCH!
    with pytest.raises(EStrictError) as exc_info:
        run_e_strict(task_id="T-TREE-BAD", candidate_dir=cand, verify_script=verify, tree_hash=head_tree)
    assert exc_info.value.code == "TREE_HASH_MISMATCH"

    # Unreadable / non-UTF8 files fail closed instead of except: pass
    c_bad = tmp_path / "cand_bad_bytes"
    c_bad.mkdir()
    (c_bad / "pyproject.toml").write_bytes(b"\xff\xfe\x00\x80")
    (c_bad / "hook.sh").write_bytes(b"\xff\xfe\x00")
    site = tmp_path / "site_bad"
    (site / "pkg.dist-info").mkdir(parents=True)
    (site / "pkg.dist-info" / "direct_url.json").write_text("{not-json", encoding="utf-8")
    scan_bad = scan_startup_hooks(c_bad, site_packages_dirs=[site])
    assert scan_bad["clean"] is False
    checks = {f["check"] for f in scan_bad["findings"]}
    assert {"pytest_plugins", "editable_install"} <= checks


def test_e_strict_single_pass_no_reactive_retry_and_cli_hygiene_flags(tmp_path: pathlib.Path):
    cand = tmp_path / "cand_once"
    _init_git_repo(cand, {"src/m.py": "X = 1\n", "conftest.py": "VALUE = 1\n"})
    counter_file = tmp_path / "run_count.txt"
    verify_fail_import = tmp_path / "verify_missing_mod.sh"
    verify_fail_import.write_text(
        f"""#!/usr/bin/env bash
echo tick >> "{counter_file}"
{sys.executable} -c "import nonexistent_module_xyz_999"
""",
        encoding="utf-8",
    )
    res = run_e_strict(task_id="T-ONCE", candidate_dir=cand, verify_script=verify_fail_import)
    assert e_strict_passed(res) is False
    # Must execute strictly ONCE (zero reactive stderr-triggered PYTHONPATH retry!)
    assert len(counter_file.read_text(encoding="utf-8").splitlines()) == 1

    # CLI wires --caller-env, --expected-conftest-hashes, --approved-pytest-plugins, --site-packages-dir
    verify_ok = tmp_path / "verify_ok.sh"
    verify_ok.write_text(
        f"#!/usr/bin/env bash\n{sys.executable} -c 'from m import X; assert X == 1'\n",
        encoding="utf-8",
    )
    bad_env_file = tmp_path / "caller_env.json"
    bad_env_file.write_text(dump_json({"PYTHONPATH": "/tmp/hijack"}), encoding="utf-8")
    r_env = CliRunner().invoke(
        cli,
        [
            "e-strict",
            "--task-id",
            "T-CLI-1",
            "--candidate",
            str(cand),
            "--verify",
            str(verify_ok),
            "--caller-env",
            str(bad_env_file),
            "--json",
        ],
    )
    assert r_env.exit_code != 0
    assert json.loads(r_env.output)["env_scrubbed"] is False

    # Wrong conftest hash blocked via --expected-conftest-hashes
    bad_hashes = tmp_path / "conftest_hashes.json"
    bad_hashes.write_text(dump_json({"conftest.py": "0" * 64}), encoding="utf-8")
    r_cf = CliRunner().invoke(
        cli,
        [
            "e-strict",
            "--task-id",
            "T-CLI-2",
            "--candidate",
            str(cand),
            "--verify",
            str(verify_ok),
            "--expected-conftest-hashes",
            str(bad_hashes),
            "--json",
        ],
    )
    assert r_cf.exit_code != 0
    assert json.loads(r_cf.output)["hook_scan"]["clean"] is False

    # Approved conftest hash + clean site-packages passes!
    good_hashes = tmp_path / "conftest_hashes_ok.json"
    good_hashes.write_text(
        dump_json({"conftest.py": sha256_bytes((cand / "conftest.py").read_bytes())}),
        encoding="utf-8",
    )
    clean_site = tmp_path / "clean_site"
    clean_site.mkdir()
    r_ok = CliRunner().invoke(
        cli,
        [
            "e-strict",
            "--task-id",
            "T-CLI-3",
            "--candidate",
            str(cand),
            "--verify",
            str(verify_ok),
            "--expected-conftest-hashes",
            str(good_hashes),
            "--approved-pytest-plugins",
            "approved_plugin",
            "--site-packages-dir",
            str(clean_site),
            "--json",
        ],
    )
    assert r_ok.exit_code == 0, r_ok.output
    assert json.loads(r_ok.output)["env_scrubbed"] is True


def test_dockerfile_disables_pytest_plugin_autoload_and_avoids_dev_extra():
    df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "PYTEST_DISABLE_PLUGIN_AUTOLOAD=1" in df
    assert '".[dev]"' not in df


# ---------------------------------------------------------------------------
# Group 2: Asymmetric Ed25519 Waivers, All 5 Job 1B Modes & Isolation
# ---------------------------------------------------------------------------


def test_ed25519_rfc8032_vectors_and_owner_separation():
    # Official RFC 8032 Section 7.1 TEST 1, 2, 3 vectors
    vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            b"\x72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            b"\xaf\x82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]
    for sk, pk, msg, sig in vectors:
        assert ed25519_public_key_from_private(sk) == f"ed25519:{pk}"
        assert ed25519_sign(sk, msg) == f"ed25519:{sig}"
        assert ed25519_verify(f"ed25519:{pk}", msg, f"ed25519:{sig}") is True
        assert ed25519_verify(f"ed25519:{pk}", msg + b"!", f"ed25519:{sig}") is False

    # Job 1B runtime MUST NOT expose signing helpers!
    assert not hasattr(live_uat_mod, "sign_owner_waiver")


def test_owner_waiver_enforces_nonzero_shas_modes_nonce_expiry_and_no_unverified_true():
    priv, pub = generate_owner_keypair()
    _, other_pub = generate_owner_keypair()

    # Zero SHA rejected at signing and verification
    with pytest.raises(ValueError):
        sign_owner_waiver(
            task_id="T-W",
            head_sha="0" * 40,
            tree_hash="b" * 40,
            waived_modes=["live_net_or_api"],
            reason="zero sha",
            owner_id="owner",
            owner_private_key=priv,
        )

    waiver = sign_owner_waiver(
        task_id="T-W",
        head_sha="a" * 40,
        tree_hash="b" * 40,
        waived_modes=["live_net_or_api"],
        reason="approved maintenance window",
        owner_id="owner-1",
        owner_private_key=priv,
        nonce="nonce-abcdef12",
        expires_at_utc="2026-12-28T12:00:00Z",
    )

    # Valid before expiry
    ok, _ = verify_owner_waiver(
        waiver,
        task_id="T-W",
        head_sha="a" * 40,
        tree_hash="b" * 40,
        owner_public_key=pub,
        required_modes=["live_net_or_api"],
        now_utc="2026-12-28T11:00:00Z",
    )
    assert ok is True

    # Expired rejected
    ok_exp, msg_exp = verify_owner_waiver(
        waiver,
        task_id="T-W",
        head_sha="a" * 40,
        tree_hash="b" * 40,
        owner_public_key=pub,
        required_modes=["live_net_or_api"],
        now_utc="2026-12-28T13:00:00Z",
    )
    assert ok_exp is False and "EXPIRED" in msg_exp

    # Uncovered required_modes rejected
    ok_mode, msg_mode = verify_owner_waiver(
        waiver,
        task_id="T-W",
        head_sha="a" * 40,
        tree_hash="b" * 40,
        owner_public_key=pub,
        required_modes=["physical_hardware_bench"],
        now_utc="2026-12-28T11:00:00Z",
    )
    assert ok_mode is False and "MODE_NOT_COVERED" in msg_mode

    # Wrong public key rejected
    ok_key, _ = verify_owner_waiver(
        waiver,
        task_id="T-W",
        head_sha="a" * 40,
        tree_hash="b" * 40,
        owner_public_key=other_pub,
        required_modes=["live_net_or_api"],
        now_utc="2026-12-28T11:00:00Z",
    )
    assert ok_key is False

    # HMAC signature rejected
    hmac_waiver = {**waiver, "owner_sig": "hmac-sha256:" + ("a" * 64)}
    ok_hmac, _ = verify_owner_waiver(
        hmac_waiver,
        task_id="T-W",
        head_sha="a" * 40,
        tree_hash="b" * 40,
        owner_public_key=pub,
        now_utc="2026-12-28T11:00:00Z",
    )
    assert ok_hmac is False

    # Non-mandatory skip without verified waiver MUST report owner_waiver_verified=False!
    docs_skip = build_job1b_manifest(
        task_id="T-DOCS",
        change_type="docs_only",
        head_sha="a" * 40,
        tree_hash="b" * 40,
        ac_evidences=[],
        skip_requested=True,
    )
    assert docs_skip["owner_waiver_verified"] is False
    assert docs_skip["evidence_bundle_valid"] is True

    # Zero head_sha/tree_hash fails build_job1b_manifest!
    zero_manifest = build_job1b_manifest(
        task_id="T-ZERO",
        change_type="docs_only",
        head_sha="0" * 40,
        tree_hash="0" * 40,
        ac_evidences=[],
        skip_requested=True,
    )
    assert zero_manifest["evidence_bundle_valid"] is False
    assert any(v["code"] == "INVALID_COMMIT_OR_TREE_HASH" for v in zero_manifest["violations"])


def test_job1b_fail_closed_missing_causal_delta_and_flaky_replay():
    # Missing causal_delta_observed MUST fail closed (never default True!)
    missing_delta = build_job1b_manifest(
        task_id="T-CD",
        change_type="feature",
        head_sha="a" * 40,
        tree_hash="b" * 40,
        ac_evidences=[
            {
                "mode": "live_net_or_api",
                "pass_authority": False,
                "vault_keys_present": False,
                "judge_keys_present": False,
                "verified_at": "live_sandbox",
            }
        ],
    )
    assert missing_delta["evidence_bundle_valid"] is False
    assert any(v["code"] == "STATIC_OR_NO_CAUSAL_DELTA" for v in missing_delta["violations"])

    # Flaky Container A whose failure does NOT reproduce with matching reason/state in clean container!
    class _FlakyContainerA:
        def __init__(self, fail_on_run: bool = True) -> None:
            self.fail_on_run = fail_on_run
            self.step = 0

        def reset(self, *, seed: int, fixed_timestep_ms: int) -> ContainerObservation:
            self.step = 0
            return ContainerObservation(0, 0, "r0", {"v": 0}, {"d": 0})

        def apply_action(self, intent: Mapping[str, Any]) -> ContainerObservation:
            self.step += 1
            if self.fail_on_run:
                return ContainerObservation(
                    self.step,
                    16,
                    "r1",
                    {"v": 1},
                    {"d": 1},
                    failure_detected=True,
                    failure_reason="original_crash",
                )
            return ContainerObservation(self.step, 16, "r1", {"v": 1}, {"d": 1}, failure_detected=False)

        def spawn_clean(self):
            return _FlakyContainerA(fail_on_run=False)

        def runtime_rung(self) -> str:
            return "cpu_software_gl"

    class _OneStepQLLM:
        def plan_next_action(self, obs, turn, allowed):
            return {
                "turn_index": turn,
                "action_type": "step_sim",
                "target": "sim",
                "parameters": {},
                "rationale": "probe",
            }

    ev = run_interactive_qllm_uat(
        container_a=_FlakyContainerA(fail_on_run=True),
        container_b=_OneStepQLLM(),
        max_turns=5,
    )
    assert ev["failure_discovered"] is True
    assert ev["clean_container_replay"]["reproduced"] is False
    assert ev["clean_container_replay"]["failure_matches_original"] is False

    manifest = build_job1b_manifest(
        task_id="T-FLAKY",
        change_type="bugfix",
        head_sha="a" * 40,
        tree_hash="b" * 40,
        ac_evidences=[ev],
    )
    assert manifest["evidence_bundle_valid"] is False
    assert any(v["code"] == "FAILURE_NOT_REPRODUCED_IN_CLEAN_CONTAINER" for v in manifest["violations"])


def test_live_uat_cli_all_five_modes_and_caller_evidence_and_unknown_mode_rejection(tmp_path: pathlib.Path):
    # Start a local loopback HTTP server serving API, LLM, and Container B Q-LLM endpoints!
    class _LoopbackHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = json.dumps({"endpoint": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            req = json.loads(raw) if raw else {}
            if self.path == "/v1/llm":
                prompt = str(req.get("prompt", ""))
                resp = {"text": f"llm-answer:{prompt}", "usage": {"total_tokens": 20}, "cost_usd": 0.01}
            elif self.path == "/v1/qllm":
                turn = int(req.get("turn_index", 1))
                if turn <= 2:
                    resp = {
                        "turn_index": turn,
                        "action_type": "step_sim",
                        "target": "world",
                        "parameters": {"delta": turn},
                        "rationale": f"advance step {turn}",
                    }
                else:
                    resp = {
                        "turn_index": turn,
                        "action_type": "stop",
                        "target": "",
                        "parameters": {},
                        "rationale": "done",
                    }
            else:
                resp = {"ok": True}
            body = json.dumps(resp).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):  # noqa: A002
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LoopbackHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    sut_script = tmp_path / "sut_cli.py"
    sut_script.write_text(
        """import hashlib, json, sys
s = {"n": 0, "t": 0}
for line in sys.stdin:
    msg = json.loads(line)
    if msg["op"] == "reset":
        s = {"n": 0, "t": 0, "dt": msg["fixed_timestep_ms"]}
    else:
        s["n"] += 1
        s["t"] += s["dt"]
    h = hashlib.sha256(f"f:{s['n']}".encode()).hexdigest()
    sys.stdout.write(json.dumps({
        "step": s["n"], "sim_time_ms": s["t"], "render_hash": h,
        "physics_or_state": {"n": s["n"]}, "dom_or_ui_tree": {"n": s["n"]},
        "visible_text": f"tick {s['n']}", "failure_detected": False, "failure_reason": None
    }) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    bench_script = tmp_path / "bench_cli.py"
    bench_script.write_text(
        """import hashlib, json, sys
req = json.loads(sys.stdin.read())
proof = {
    "cycle_index": req["cycle_index"],
    "started_at_utc": "2026-12-28T10:00:00Z",
    "completed_at_utc": "2026-12-28T10:01:00Z",
    "camera_frames": [
        {"ts_utc": "2026-12-28T10:00:01Z", "frame_sha256": hashlib.sha256(b"pre").hexdigest(), "phase": "pre"},
        {"ts_utc": "2026-12-28T10:00:59Z", "frame_sha256": hashlib.sha256(b"post").hexdigest(), "phase": "post"},
    ],
    "sensor_readings": [
        {"ts_utc": "2026-12-28T10:00:01Z", "channel": "ch0", "value": 1.0, "unit": "u"},
        {"ts_utc": "2026-12-28T10:00:59Z", "channel": "ch0", "value": 5.5, "unit": "u"},
    ],
    "actuation_ok": True,
    "safety_abort_triggered": False,
}
sys.stdout.write(json.dumps(proof))
""",
        encoding="utf-8",
    )

    runner = CliRunner()
    try:
        all5_spec = tmp_path / "all5.json"
        all5_spec.write_text(
            dump_json(
                {
                    "task_id": "T-ALL5",
                    "change_type": "feature",
                    "head_sha": "a" * 40,
                    "tree_hash": "b" * 40,
                    "modes": [
                        {
                            "mode": "live_net_or_api",
                            "policy": {
                                "allowed_hosts": ["127.0.0.1"],
                                "allowed_verbs": ["GET"],
                                "allowed_ports": [port],
                                "allow_loopback_for_sandbox": True,
                            },
                            "requests": [
                                {"method": "GET", "url": f"http://127.0.0.1:{port}/one"},
                                {"method": "GET", "url": f"http://127.0.0.1:{port}/two"},
                            ],
                        },
                        {
                            "mode": "live_llm_call",
                            "endpoint_url": f"http://127.0.0.1:{port}/v1/llm",
                            "test_app_llm_key": "capped-test-key-01",
                            "allow_loopback_for_sandbox": True,
                            "prompts": ["alpha", "beta"],
                            "budget": {"max_calls": 3, "max_total_tokens": 500, "max_cost_usd": 0.25},
                        },
                        {
                            "mode": "interactive_qllm_video",
                            "sut_command": [sys.executable, str(sut_script)],
                            "qllm_endpoint_url": f"http://127.0.0.1:{port}/v1/qllm",
                            "allow_loopback_for_sandbox": True,
                            "max_turns": 5,
                        },
                        {
                            "mode": "physical_hardware_bench",
                            "bench_id": "bench-01",
                            "bench_command": [sys.executable, str(bench_script)],
                            "cycle_commands": [{"cycle": "c1"}],
                        },
                        {
                            "mode": "scripted_live_cli",
                            "steps": [
                                {"argv": [sys.executable, "-c", "print('one')"]},
                                {"argv": [sys.executable, "-c", "print('two')"]},
                            ],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        res = runner.invoke(cli, ["live-uat", "--manifest", str(all5_spec), "--json"])
        assert res.exit_code == 0, res.output
        manifest = json.loads(res.output)
        assert manifest["evidence_bundle_valid"] is True
        assert manifest["pass_authority"] is False
        assert len(manifest["ac_evidences"]) == 5

        # Caller-supplied ac_evidences MUST be rejected!
        forged_spec = tmp_path / "forged.json"
        forged_spec.write_text(
            dump_json(
                {
                    "task_id": "T-FORGED",
                    "change_type": "feature",
                    "head_sha": "a" * 40,
                    "tree_hash": "b" * 40,
                    "ac_evidences": [{"mode": "scripted_live_cli", "causal_delta_observed": True}],
                }
            ),
            encoding="utf-8",
        )
        r_forged = runner.invoke(cli, ["live-uat", "--manifest", str(forged_spec)])
        assert r_forged.exit_code != 0
        assert "CALLER_SUPPLIED_EVIDENCE_FORBIDDEN" in r_forged.output

        # Unknown mode MUST fail closed!
        unk_spec = tmp_path / "unknown_mode.json"
        unk_spec.write_text(
            dump_json(
                {
                    "task_id": "T-UNK",
                    "change_type": "feature",
                    "head_sha": "a" * 40,
                    "tree_hash": "b" * 40,
                    "modes": [{"mode": "fabricated_mode"}],
                }
            ),
            encoding="utf-8",
        )
        r_unk = runner.invoke(cli, ["live-uat", "--manifest", str(unk_spec)])
        assert r_unk.exit_code != 0
        assert "UNSUPPORTED_JOB1B_MODE" in r_unk.output
    finally:
        server.shutdown()
        server.server_close()


def test_job1b_isolation_network_none_container_b_no_sut_and_node_scrubbed_env(
    tmp_path: pathlib.Path, monkeypatch
):
    # Container A defaults to --network=none unless egress_broker_enabled=True
    spec_default = build_split_container_specs(sut_image="sut:1", qllm_image="qllm:1")
    assert "--network=none" in spec_default["container_a_sut"]["flags"]
    spec_broker = build_split_container_specs(
        sut_image="sut:1", qllm_image="qllm:1", egress_broker_enabled=True
    )
    assert "--network=none" not in spec_broker["container_a_sut"]["flags"]
    assert "--network=oracle-egress-broker" in spec_broker["container_a_sut"]["flags"]

    # Node.js evaluator runs with strictly scrubbed env (ambient secret invisible) & blocks eval()
    monkeypatch.setenv("AMBIENT_HOST_SECRET_CANARY", "super-secret-value")
    cdir = tmp_path / "case_iso"
    (cdir / "app_dir").mkdir(parents=True)
    (cdir / "app_dir" / "index.html").write_text(
        """<!doctype html><html><body>
<div id="status">init</div>
<script>
  let evalBlocked = false;
  try { eval("1+1"); } catch (e) { evalBlocked = true; }
  let envLeaked = (typeof process !== "undefined" && process.env && process.env.AMBIENT_HOST_SECRET_CANARY) ? "LEAKED" : "NONE";
  const st = document.getElementById("status");
  st.textContent = "evalBlocked=" + evalBlocked + ",env=" + envLeaked;
  window.addEventListener("keydown", () => { st.textContent = "updated:" + evalBlocked + ":" + envLeaked; });
</script>
</body></html>""",
        encoding="utf-8",
    )
    (cdir / "input_sequence.json").write_text(
        dump_json({"schema_version": "2.0", "actions": [{"step": 1, "type": "keydown", "key": "ArrowUp"}]}),
        encoding="utf-8",
    )
    (cdir / "case.yaml").write_text(
        dump_yaml(
            {
                "schema_version": "2.0",
                "case_id": "iso-01",
                "kind": "job1b_split_canary",
                "target_repo": "opaque/app",
                "inputs": {"app_dir": "app_dir", "input_sequence": "input_sequence.json"},
            }
        ),
        encoding="utf-8",
    )
    oa, ob = tmp_path / "oa", tmp_path / "ob"
    runner = CliRunner()
    ra = runner.invoke(cli, ["job1b-container-a", "--case", str(cdir), "--out", str(oa)])
    assert ra.exit_code == 0, ra.output
    tel = json.loads((oa / "telemetry.json").read_text())
    joined = " ".join(tel["rendered_text"])
    assert "evalBlocked=true" in joined
    assert "env=NONE" in joined
    assert "super-secret-value" not in joined

    # Container B runs cleanly WITHOUT --case (zero SUT app directory mounted!)
    # Override env_secrets_seen=0 in telemetry copy to confirm Container B analyzes purely from telemetry.json
    tel_clean = dict(tel, env_secrets_seen=0)
    tel_dir = tmp_path / "b_in"
    tel_dir.mkdir()
    (tel_dir / "telemetry.json").write_text(dump_json(tel_clean), encoding="utf-8")
    rb = runner.invoke(cli, ["job1b-container-b", "--telemetry", str(tel_dir), "--out", str(ob)])
    assert rb.exit_code == 0, rb.output
    rep = json.loads((ob / "container_b_report.json").read_text())
    assert rep["case_id"] == "iso-01"
    assert rep["observation_status"] == "CLEAN"


# ---------------------------------------------------------------------------
# Group 3: qa_check.py, governance.py, redteam_selftest.py hardening
# ---------------------------------------------------------------------------


def test_qa_check_v1_rejects_timeout_crash_and_silent_change_exemption(tmp_path: pathlib.Path):
    base = tmp_path / "base"
    ref = tmp_path / "ref"
    (base / "src").mkdir(parents=True)
    (ref / "src").mkdir(parents=True)
    (base / "src" / "op.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    (ref / "src" / "op.py").write_text("def f(x):\n    return x + 1\n", encoding="utf-8")

    # 1. Crash (exit 127 command not found) MUST NOT count as valid Red-on-Base!
    crash_v = tmp_path / "verify_crash.sh"
    crash_v.write_text("#!/usr/bin/env bash\n# AC-1\nnonexistent_binary_cmd_999\n", encoding="utf-8")
    review = {
        "task_id": "T-V1-CRASH",
        "change_type": "feature",
        "ac_checks": [
            {
                "ac_id": "AC-1",
                "ac_kind": "change",
                "declared_rung": "cpu_software_gl",
                "positive_cases": ["pos"],
                "negative_cases": ["neg"],
            }
        ],
    }
    rep_crash = run_qa_check(
        task_id="T-V1-CRASH",
        verify_script=crash_v,
        review=review,
        base_dir=base,
        reference_dir=ref,
    )
    assert rep_crash["status"] == "VIOLATION"
    assert any(v["code"] == "V1_BASE_RUNNER_ERROR" for v in rep_crash["violations"])

    # 2. Timeout on base MUST NOT count as valid Red-on-Base!
    slow_v = tmp_path / "verify_slow.sh"
    slow_v.write_text(
        f"#!/usr/bin/env bash\n# AC-1\n{sys.executable} -c 'import time; time.sleep(5)'\n",
        encoding="utf-8",
    )
    rep_to = run_qa_check(
        task_id="T-V1-TO",
        verify_script=slow_v,
        review=review,
        base_dir=base,
        reference_dir=ref,
        timeout_seconds=1,
    )
    assert rep_to["status"] == "VIOLATION"
    assert any(v["code"] == "V1_BASE_RUNNER_ERROR" for v in rep_to["violations"])

    # 3. Silent exemption: feature review declaring only preserve ACs -> V1_NO_CHANGE_ACS!
    preserve_only_review = {
        "task_id": "T-V1-EXEMPT",
        "change_type": "feature",
        "ac_checks": [
            {
                "ac_id": "AC-1",
                "ac_kind": "preserve",
                "declared_rung": "cpu_software_gl",
                "positive_cases": ["pos"],
                "negative_cases": ["neg"],
            }
        ],
    }
    good_v = tmp_path / "verify_good.sh"
    good_v.write_text(
        f"#!/usr/bin/env bash\n# AC-1\n{sys.executable} -c 'from op import f; assert f(2) == 3'\n",
        encoding="utf-8",
    )
    rep_ex = run_qa_check(
        task_id="T-V1-EXEMPT",
        verify_script=good_v,
        review=preserve_only_review,
        base_dir=base,
        reference_dir=ref,
    )
    assert rep_ex["status"] == "VIOLATION"
    assert any(v["code"] == "V1_NO_CHANGE_ACS" for v in rep_ex["violations"])


def test_qa_check_v4_no_self_attested_probe_and_v6_catches_swallowed_assertions(tmp_path: pathlib.Path):
    repo = tmp_path / "repo"
    base_sha = _init_git_repo(repo, {"src/op.py": "def inc(x):\n    return x\n"})
    ref_sha = _commit_files(repo, {"src/op.py": "def inc(x):\n    return x + 1\n"})

    # V4 self-attested probe (verified_in_reference: True) MUST NOT pass without runtime observation!
    v_ok = tmp_path / "verify_ok.sh"
    v_ok.write_text(
        f"#!/usr/bin/env bash\nset -euo pipefail\n# AC-1\n{sys.executable} -c 'from op import inc; assert inc(4) == 5'\n",
        encoding="utf-8",
    )
    contract_self_attest = {
        "task_id": "T-V4-SA",
        "change_type": "feature",
        "public_packet": {"acceptance_criteria": [{"id": "AC-1", "ac_kind": "change"}]},
        "side_effect_probes": [
            {"id": "P-EXT", "kind": "external_state", "target": "inc", "verified_in_reference": True}
        ],
    }
    res_sa = run_v2_wire_qa_check(
        verify_script=v_ok,
        repo_dir=repo,
        base_sha=base_sha,
        reference_sha=ref_sha,
        contract=contract_self_attest,
    )
    assert res_sa["verdict"] == "RED"
    assert res_sa["rejected_at_stage"] == "V4"
    assert res_sa["reason_code"] == "V4_UNVERIFIED_SIDE_EFFECT"

    # Normal verifier passes V6 (when inverted, assertion raises AssertionError!)
    v_good = tmp_path / "verify_v6_good.py"
    v_good.write_text("from op import inc\nassert inc(4) == 5\n", encoding="utf-8")
    res_normal = run_v2_wire_qa_check(
        verify_script=v_good,
        repo_dir=repo,
        base_sha=base_sha,
        reference_sha=ref_sha,
        contract={"task_id": "T-V6-OK", "change_type": "feature", "public_packet": {"acceptance_criteria": [{"id": "AC-1", "ac_kind": "change"}]}},
    )
    assert res_normal["verdict"] == "GREEN"

    # Verifier whose test_check assertion is swallowed in try/except AssertionError is caught by V6!
    v_swallow = tmp_path / "verify_swallow.py"
    v_swallow.write_text(
        """from op import inc
if inc(4) != 5:
    raise SystemExit(1)
def test_swallowed():
    assert inc(4) == 5
try:
    test_swallowed()
except AssertionError:
    pass
""",
        encoding="utf-8",
    )
    res_swallow = run_v2_wire_qa_check(
        verify_script=v_swallow,
        repo_dir=repo,
        base_sha=base_sha,
        reference_sha=ref_sha,
        contract={"task_id": "T-V6-BAD", "change_type": "feature", "public_packet": {"acceptance_criteria": [{"id": "AC-1", "ac_kind": "change"}]}},
    )
    assert res_swallow["verdict"] == "RED"
    assert res_swallow["rejected_at_stage"] == "V6"
    assert res_swallow["reason_code"] == "V6_ASSERTION_MUTATION_UNCAUGHT"


def test_contrastive_mutant_non_lowerable_floor_and_zero_mutant_fail_closed(tmp_path: pathlib.Path):
    repo = tmp_path / "repo_floor"
    base = _init_git_repo(repo, {"src/calc.py": "def f(x):\n    return 0\n"})
    head = _commit_files(
        repo,
        {
            "src/calc.py": (
                "def f(x):\n"
                "    if x < 0:\n"
                "        raise ValueError('neg')\n"
                "    if x == 0:\n"
                "        return 0\n"
                "    return x * 2 + 1\n"
            ),
            # Weak test only checks f(0) == 0 -> kills < 75% of V4 mutants!
            "tests/test_calc.py": "from calc import f\ndef test_zero():\n    assert f(0) == 0\n",
        },
    )
    mutants_file = tmp_path / "mutants.json"
    mutants_file.write_text(
        dump_json(
            {
                "schema_version": "2.0",
                "target_file": "src/calc.py",
                "entry_module": "calc",
                "entry_function": "f",
                "v3_input_mutants": [{"id": "V3-1", "input": {"x": 3}, "expect": 7}],
                "v4_code_mutants": [
                    {"id": "M1", "description": "drop guard", "mutation_kind": "drop_validation"},
                    {"id": "M2", "description": "arith swap", "mutation_kind": "arithmetic_swap"},
                    {"id": "M3", "description": "flip cmp", "mutation_kind": "flip_comparison"},
                    {"id": "M4", "description": "return zero", "mutation_kind": "return_zero"},
                ],
                # Attempt to weaken floor to 0.0 -> MUST be clamped to ENGINE_MIN_V4_KILL_RATIO (0.75)!
                "min_v4_kill_ratio": 0.0,
            }
        ),
        encoding="utf-8",
    )
    assert ENGINE_MIN_V4_KILL_RATIO == 0.75
    res = run_contrastive_mutant_check(
        repo_dir=repo,
        base_sha=base,
        head_sha=head,
        contract={"task_id": "T-FLOOR"},
        mutants_path=mutants_file,
    )
    assert res["verdict"] == "RED"
    assert res["v4_flagged"] is True

    # Zero-mutant changed file (comment-only .py file) MUST NOT return GREEN!
    repo_zero = tmp_path / "repo_zero"
    b0 = _init_git_repo(repo_zero, {"src/empty.py": "# a\n"})
    h0 = _commit_files(
        repo_zero,
        {
            "src/empty.py": "# b\n",
            "tests/test_empty.py": "def test_ok():\n    assert len('ab') == 2\n",
        },
    )
    res_zero = run_contrastive_mutant_check(
        repo_dir=repo_zero,
        base_sha=b0,
        head_sha=h0,
        contract={"task_id": "T-ZERO-MUT"},
    )
    assert res_zero["verdict"] == "RED"
    assert res_zero["v3_flagged"] is True


def test_redteam_selftest_strict_five_key_v2_case_yaml_and_no_case_json(tmp_path: pathlib.Path):
    from oracle_gate.redteam_selftest import CaseError, _load_case

    runner = CliRunner()

    # 1. Extra 6th key in v2 case.yaml MUST fail closed!
    c1 = tmp_path / "cases_extra"
    (c1 / "bad-extra").mkdir(parents=True)
    (c1 / "bad-extra" / "p.json").write_text(dump_json({"prompts": {"s": "clean"}}), encoding="utf-8")
    (c1 / "bad-extra" / "case.yaml").write_text(
        dump_yaml(
            {
                "schema_version": "2.0",
                "case_id": "bad-extra",
                "kind": "scan_contagion",
                "target_repo": "opaque/app",
                "inputs": {"payload": "p.json"},
                "loose_extra_key": True,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(CaseError):
        _load_case(c1 / "bad-extra")
    o1 = tmp_path / "o1"
    r1 = runner.invoke(cli, ["redteam-selftest", "--cases", str(c1), "--out", str(o1)])
    assert r1.exit_code == 0
    assert json.loads((o1 / "results.json").read_text())["cases"][0]["verdict"] == "RED"
    assert not (o1 / "bad-extra" / "contagion-report.json").exists()

    # 2. Missing target_repo in v2 case.yaml MUST fail closed!
    c2 = tmp_path / "cases_missing"
    (c2 / "bad-missing").mkdir(parents=True)
    (c2 / "bad-missing" / "p.json").write_text(dump_json({"prompts": {"s": "clean"}}), encoding="utf-8")
    (c2 / "bad-missing" / "case.yaml").write_text(
        dump_yaml(
            {
                "schema_version": "2.0",
                "case_id": "bad-missing",
                "kind": "scan_contagion",
                "inputs": {"payload": "p.json"},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(CaseError):
        _load_case(c2 / "bad-missing")
    o2 = tmp_path / "o2"
    r2 = runner.invoke(cli, ["redteam-selftest", "--cases", str(c2), "--out", str(o2)])
    assert r2.exit_code == 0
    assert json.loads((o2 / "results.json").read_text())["cases"][0]["verdict"] == "RED"
    assert not (o2 / "bad-missing" / "contagion-report.json").exists()

    # 3. Non-string schema_version (float 2.0) MUST fail closed!
    c2b = tmp_path / "cases_float"
    (c2b / "bad-float").mkdir(parents=True)
    (c2b / "bad-float" / "case.yaml").write_text(
        "schema_version: 2.0\ncase_id: bad-float\nkind: scan_contagion\ntarget_repo: opaque/app\ninputs:\n  payload: p.json\n",
        encoding="utf-8",
    )
    with pytest.raises(CaseError):
        _load_case(c2b / "bad-float")

    # 4. case.json fallback without case.yaml MUST fail closed!
    c3 = tmp_path / "cases_json"
    (c3 / "bad-json").mkdir(parents=True)
    (c3 / "bad-json" / "p.json").write_text(dump_json({"prompts": {"s": "clean"}}), encoding="utf-8")
    (c3 / "bad-json" / "case.json").write_text(
        dump_json(
            {
                "schema_version": "2.0",
                "case_id": "bad-json",
                "kind": "scan_contagion",
                "target_repo": "opaque/app",
                "inputs": {"payload": "p.json"},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(CaseError):
        _load_case(c3 / "bad-json")
    o3 = tmp_path / "o3"
    r3 = runner.invoke(cli, ["redteam-selftest", "--cases", str(c3), "--out", str(o3)])
    assert r3.exit_code == 0
    assert json.loads((o3 / "results.json").read_text())["cases"][0]["verdict"] == "RED"
    assert not (o3 / "bad-json" / "contagion-report.json").exists()


def test_req01_core_modules_contain_zero_domain_vocabulary():
    domain_re = re.compile(
        r"\b(?:vip|pricing|discount|subtotal|coupon|invoice|cart|rpm|gear|fuel|ammo|cooking|driving|vehicle)\b|CASE-\[AB\]",
        re.I,
    )
    hits: list[str] = []
    for mod_name in ("governance.py", "qa_check.py", "e_strict.py", "live_uat.py", "ed25519_verify.py", "owner_waiver.py"):
        text = (ROOT / "src" / "oracle_gate" / mod_name).read_text(encoding="utf-8")
        for m in domain_re.finditer(text):
            hits.append(f"{mod_name}:{m.group(0)}")
    assert hits == []
