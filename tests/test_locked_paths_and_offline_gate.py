"""Locked-path floor, Fast Lane, archive and offline Job-R gate tests."""

from __future__ import annotations


import pytest

from oracle_gate.capabilities import check_unsupported_capabilities
from oracle_gate.locked_paths import (
    auto_locked_service_paths,
    effective_locked_paths,
    matches_any,
)
from oracle_gate.results import codes
from oracle_gate.static_gate_offline import evaluate_static_gate_offline
from oracle_gate.yaml_io import dump_yaml
from support import (
    base_config,
    build_contract,
    static_gate_repo,
    write_contract_files,
)


def run_gate(tmp_path, repo, base, contract, *, head=None, status="active"):
    contract_path, state_path, _state = write_contract_files(
        tmp_path, contract, status=status
    )
    return evaluate_static_gate_offline(
        repo.path,
        base,
        head or repo.head(),
        contract_path,
        state_path,
        opaque_hashes=True,
    )


def test_gitwildmatch_matches_root_and_nested_dockerfiles():
    assert matches_any("Dockerfile", ["**/Dockerfile*"])
    assert matches_any("api/Dockerfile", ["**/Dockerfile*"])
    assert matches_any("api/Dockerfile.dev", ["**/Dockerfile*"])
    assert matches_any("api/Containerfile", ["**/Containerfile*"])
    assert matches_any(".gitattributes", ["**/.gitattributes"])
    assert matches_any("tests/.gitattributes", ["**/.gitattributes"])
    assert not matches_any("src/module.py", ["**/Dockerfile*"])


def test_effective_locked_paths_union_includes_auto_locked_service_files():
    config = base_config()
    paths = effective_locked_paths(config)
    assert "api/Dockerfile" in paths
    assert "api/.dockerignore" in paths
    assert auto_locked_service_paths(config) == ["api/Dockerfile", "api/.dockerignore"]


@pytest.mark.parametrize("path", ["Dockerfile", "api/Dockerfile", "api/.dockerignore"])
def test_root_and_nested_container_files_are_locked(tmp_path, path: str):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write(path, "changed\n")
    repo.commit("touch container file")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert not result["passed"]
    assert any(
        item["code"] == "LOCKED_PATH_VIOLATION" and item.get("path") == path
        for item in result["violations"]
    )


def test_review_md_fast_lane_edit_is_blocked(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("REVIEW.md", "poisoned review policy\n")
    repo.commit("edit review")
    contract = build_contract(
        lane="fast", change_type="docs_only", ac_kinds=(), include_smoke=False
    )
    result = run_gate(tmp_path, repo, base, contract)
    assert "LOCKED_PATH_VIOLATION" in codes(result)
    assert "FAST_LANE_PATH_VIOLATION" in codes(result)


def test_fast_lane_docs_only_passes(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("docs/guide.md", "# Guide\n")
    repo.commit("docs")
    contract = build_contract(
        lane="fast", change_type="docs_only", ac_kinds=(), include_smoke=False
    )
    result = run_gate(tmp_path, repo, base, contract)
    assert result["passed"], result["violations"]


def test_fast_lane_rejects_executable_extension(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("docs/tool.py", "print('x')\n")
    repo.commit("docs script")
    contract = build_contract(
        lane="fast", change_type="docs_only", ac_kinds=(), include_smoke=False
    )
    result = run_gate(tmp_path, repo, base, contract)
    assert "FAST_LANE_PATH_VIOLATION" in codes(result)


def test_locked_path_rename_catches_both_paths(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.git("mv", "oracle.config.yaml", "oracle.config.txt")
    repo.commit("rename config")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert any(
        item["code"] == "LOCKED_PATH_VIOLATION"
        and item.get("path") == "oracle.config.yaml"
        for item in result["violations"]
    )


def test_bootstrap_unlocks_container_files_only(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("Dockerfile", "FROM scratch\n# bootstrap change\n")
    repo.commit("bootstrap dockerfile")
    contract = build_contract(change_type="bootstrap")
    result = run_gate(tmp_path, repo, base, contract)
    assert result["passed"], result["violations"]


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("oracle.config.yaml", "schema_version: \"1.0\"\n"),
        (".github/workflows/ci.yml", "name: changed\n"),
        ("SPEC.md", "# changed\n"),
        ("REVIEW.md", "changed\n"),
        (".gitattributes", "*.txt export-ignore\n"),
        ("api/Dockerfile", "FROM scratch\n# changed\n"),
    ],
)
def test_bootstrap_unlocks_service_dockerfile_but_not_protected_files(
    tmp_path, path: str, content: str
):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write(path, content)
    repo.commit("bootstrap protected edit")
    contract = build_contract(change_type="bootstrap")
    result = run_gate(tmp_path, repo, base, contract)
    if path == "api/Dockerfile":
        # Auto-locked service Dockerfiles ARE container build files.
        assert "LOCKED_PATH_VIOLATION" not in codes(result)
    else:
        assert any(
            item["code"] == "LOCKED_PATH_VIOLATION" and item.get("path") == path
            for item in result["violations"]
        )


def test_allowed_unlocked_paths_unlocks_repo_extra_only(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("config/production/values.yaml", "value: 2\n")
    repo.commit("extra locked file")
    contract = build_contract()
    contract["allowed_unlocked_paths"] = ["config/production/**"]
    result = run_gate(tmp_path, repo, base, contract)
    assert result["passed"], result["violations"]


@pytest.mark.parametrize("path", ["oracle.config.yaml", "api/Dockerfile"])
def test_allowed_unlocked_paths_cannot_unlock_mandatory_floor(tmp_path, path: str):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write(path, (repo.path / path).read_text() + "\n# changed\n")
    repo.commit("attempt floor unlock")
    contract = build_contract()
    contract["allowed_unlocked_paths"] = [path]
    result = run_gate(tmp_path, repo, base, contract)
    assert any(
        item["code"] == "LOCKED_PATH_VIOLATION" and item.get("path") == path
        for item in result["violations"]
    )


def test_clean_feature_pr_passes(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("src/core.py", "VALUE = 2\n")
    repo.write("tests/test_core.py", "def test_value():\n    assert True\n\ndef test_new():\n    assert VALUE == 2\n")
    repo.commit("feature with tests")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert result["passed"], result["violations"]
    assert "effective_locked_paths" in result


def test_unsupported_capabilities_fail_closed(tmp_path):
    variants = []
    strict = base_config()
    strict["security"]["profile"] = "strict"
    variants.append(strict)

    for language in ("rust", "go"):
        config = base_config()
        config["static_policy"]["languages"] = [language]
        variants.append(config)

    for seam_type in ("browser", "library"):
        config = base_config()
        config["runtime_seams"][0]["type"] = seam_type
        variants.append(config)

    for tool in ("cargo-mutants", "stryker"):
        config = base_config()
        config["unit_tests"]["mutation_gate"]["tool"] = tool
        variants.append(config)

    superuser = base_config()
    superuser["runtime_seams"][0]["ephemeral_services"][0][
        "sut_requires_superuser"
    ] = True
    variants.append(superuser)

    for config in variants:
        findings = check_unsupported_capabilities(config)
        assert any(item["code"] == "UNSUPPORTED_CAPABILITY" for item in findings)

    config = strict
    repo, base = static_gate_repo(tmp_path / "strict", config=config)
    repo.write("src/core.py", "VALUE = 3\n")
    repo.write("tests/test_core.py", "def test_new():\n    assert True\n")
    repo.commit("feature")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert "UNSUPPORTED_CAPABILITY" in codes(result)


def test_unsupported_test_language_but_data_fixtures_pass(tmp_path):
    repo, base = static_gate_repo(tmp_path / "blocked")
    repo.write("tests/legacy_case.sh", "#!/bin/sh\nexit 0\n")
    repo.commit("shell test")
    result = run_gate(tmp_path / "blocked", repo, base, build_contract())
    assert any(
        item["code"] == "UNSUPPORTED_TEST_LANGUAGE"
        and item.get("path") == "tests/legacy_case.sh"
        for item in result["violations"]
    )

    repo, base = static_gate_repo(tmp_path / "fixtures")
    repo.write("tests/fixtures/data.json", "{\"ok\": true}\n")
    repo.write("tests/fixtures/data.csv", "a,b\n1,2\n")
    repo.commit("fixtures")
    result = run_gate(tmp_path / "fixtures", repo, base, build_contract())
    assert "UNSUPPORTED_TEST_LANGUAGE" not in codes(result)


def test_holdout_only_test_paths_exempt_unsupported_language(tmp_path):
    config = base_config()
    config["static_policy"]["holdout_only_test_paths"] = ["tests/legacy/**"]
    repo, base = static_gate_repo(tmp_path / "repo", config=config)
    repo.write("tests/legacy/runner.sh", "#!/bin/sh\nexit 0\n")
    repo.commit("holdout only")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert "UNSUPPORTED_TEST_LANGUAGE" not in codes(result)


def test_missing_unit_tests_on_source_change(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("src/core.py", "VALUE = 4\n")
    repo.commit("source only")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert "MISSING_UNIT_TESTS" in codes(result)

    repo, base = static_gate_repo(tmp_path / "repo2")
    repo.write("src/core.py", "VALUE = 5\n")
    repo.write("tests/test_new.py", "def test_new():\n    assert True\n")
    repo.commit("source with test")
    result = run_gate(tmp_path / "repo2", repo, base, build_contract())
    assert "MISSING_UNIT_TESTS" not in codes(result)


def test_missing_unit_tests_opt_out(tmp_path):
    config = base_config()
    config["unit_tests"]["require_tests_on_feature_bugfix"] = False
    repo, base = static_gate_repo(tmp_path / "repo", config=config)
    repo.write("src/core.py", "VALUE = 6\n")
    repo.commit("source only")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert "MISSING_UNIT_TESTS" not in codes(result)


def test_archive_export_ignore_is_caught(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("tests/.gitattributes", "test_core.py export-ignore\n")
    repo.commit("export ignore")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert any(
        item["code"] == "ARCHIVE_TREE_MISMATCH"
        and item.get("path") == "tests/test_core.py"
        for item in result["violations"]
    )


def test_archive_export_subst_is_caught(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write(".gitattributes", "README.md export-subst\n")
    repo.write("README.md", "# example $Format:%H$\n")
    repo.commit("export subst")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert any(
        item["code"] == "ARCHIVE_TREE_MISMATCH" and item.get("path") == "README.md"
        for item in result["violations"]
    )


def test_contract_allowed_path_globs_are_enforced(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("src/core.py", "VALUE = 7\n")
    repo.write("tests/test_new.py", "def test_new():\n    assert True\n")
    repo.commit("feature")
    contract = build_contract()
    contract["allowed_path_globs"] = ["tests/**"]
    result = run_gate(tmp_path, repo, base, contract)
    assert "PATH_OUTSIDE_CONTRACT_SCOPE" in codes(result)


def test_state_integrity_and_missing_base_config(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.write("src/core.py", "VALUE = 8\n")
    repo.write(
        "tests/test_new.py",
        "from src.core import VALUE\n\ndef test_new():\n    assert VALUE == 8\n",
    )
    repo.commit("feature")
    contract_path, state_path, _ = write_contract_files(tmp_path, build_contract())
    result = evaluate_static_gate_offline(
        repo.path, base, repo.head(), contract_path, state_path, opaque_hashes=True
    )
    assert result["passed"]

    result = evaluate_static_gate_offline(
        repo.path,
        base,
        repo.head(),
        contract_path,
        state_path,
        opaque_hashes=True,
    )
    consumed = evaluate_static_gate_offline(
        repo.path,
        base,
        repo.head(),
        contract_path,
        path_with_status(tmp_path, "consumed"),
        opaque_hashes=True,
    )
    assert "CONTRACT_NOT_ACTIVE" in codes(consumed)

    configless = tmp_path / "configless"
    configless.mkdir()
    from support import GitRepo

    bare_repo = GitRepo(configless)
    bare_repo.write("src/core.py", "VALUE = 9\n")
    bare = bare_repo.commit("no config")
    bare_repo.write("src/core.py", "VALUE = 10\n")
    bare_repo.commit("change")
    result = evaluate_static_gate_offline(
        bare_repo.path,
        bare,
        bare_repo.head(),
        contract_path,
        state_path,
        opaque_hashes=True,
    )
    assert "MISSING_BASE_CONFIG" in codes(result)


def path_with_status(tmp_path, status: str):
    from support import contract_state, build_contract
    from oracle_gate.yaml_io import sha256_bytes

    contract = build_contract()
    contract_path = tmp_path / f"contract-{status}.yaml"
    text = dump_yaml(contract)
    contract_path.write_text(text, encoding="utf-8")
    state = contract_state(contract, status=status)
    state["contract_sha256"] = sha256_bytes(text.encode("utf-8"))
    state_path = tmp_path / f"state-{status}.yaml"
    state_path.write_text(dump_yaml(state), encoding="utf-8")
    return state_path


def test_non_ancestor_head_is_stale(tmp_path):
    repo, base = static_gate_repo(tmp_path / "repo")
    repo.git("checkout", "--orphan", "side")
    repo.write("src/core.py", "VALUE = 11\n")
    repo.write("tests/test_new.py", "def test_new():\n    assert True\n")
    repo.commit("side commit")
    result = run_gate(tmp_path, repo, base, build_contract())
    assert "STALE_BASE_REBASE_REQUIRED" in codes(result)
