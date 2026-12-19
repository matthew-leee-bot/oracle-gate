"""SPEC.md §0.3 zero repo-coupling / zero personal-identifier guard."""

from __future__ import annotations

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]


def banned_identifiers() -> list[str]:
    # Assemble from fragments so this test file itself stays clean.
    return [
        "finance" + "Bot",
        "finance" + "bot",
        "lamp" + "-v2",
        "lamp" + "_v2",
        "dr" + "ive",
    ]


def scanned_files() -> list[pathlib.Path]:
    files: list[pathlib.Path] = []
    for directory in (ROOT / "src", ROOT / "tests", ROOT / "toys"):
        if not directory.exists():
            continue
        files.extend(
            path
            for path in directory.rglob("*")
            if path.is_file()
            and path.suffix not in {".pyc", ".pyo"}
            and "__pycache__" not in path.parts
        )
    files.extend([ROOT / "pyproject.toml", ROOT / "Dockerfile", ROOT / "README.md"])
    return files


def test_no_hardcoded_project_or_repository_identifiers():
    banned = banned_identifiers()
    failures: list[str] = []
    for path in scanned_files():
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for identifier in banned:
            if re.search(re.escape(identifier), text, flags=re.IGNORECASE):
                failures.append(f"{path.relative_to(ROOT)} contains banned identifier")
    assert failures == []


def test_pyproject_is_repo_agnostic_and_declares_required_surface():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'build-backend = "setuptools.build_meta"' in text
    assert 'requires-python = ">=3.11"' in text
    assert "PyYAML>=6.0" in text
    assert "jsonschema>=4.19" in text
    assert "click>=8.1" in text
    assert "pathspec>=0.12" in text
    assert "tree-sitter>=0.25.0" in text
    assert "tree-sitter-python>=0.23.0" in text
    assert "tree-sitter-typescript>=0.23.0" in text
    assert "tree-sitter-javascript>=0.23.0" in text
    assert 'oracle-gate = "oracle_gate.cli:main"' in text
    assert 'oracle_gate = ["schemas/*.json", "queries/*.scm"]' in text


def test_dockerfile_obeys_container_contract():
    text = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in text
    assert "git" in text
    assert "pip install --no-cache-dir ." in text
    assert "/oracle-out" in text
    assert "65532:65532" in text
    assert "PYTHONDONTWRITEBYTECODE=1" in text
    assert "PYTHONUNBUFFERED=1" in text
    assert "HOME=/tmp" in text
    assert 'ENTRYPOINT ["oracle-gate"]' in text
