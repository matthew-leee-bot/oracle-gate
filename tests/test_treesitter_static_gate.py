"""Milestone M2 tests: Tree-sitter Static Policy Gate (Diff-Ratchet & Strict).

Covers SPEC.md §3.2.1 (fail-closed parse/language/capability), §3.2.2 (all 5
anti-cheat rule classes across Python and TypeScript/JavaScript), §3.2.3
(Diff-Ratchet global monotonicity + zero-smuggling hunk rule), bare-repo
blob-only parsing, toy repos, CLI `static-gate`, and `redteam-selftest` wiring.
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess

import pytest
from click.testing import CliRunner

from oracle_gate.cli import cli
from oracle_gate.redteam_selftest import run_redteam_selftest
from oracle_gate.results import codes
from oracle_gate.static_gate_offline import evaluate_static_gate_offline
from oracle_gate.treesitter_gate import evaluate_treesitter_static_gate
from oracle_gate.treesitter_packs import verify_offline_packs
from oracle_gate.yaml_io import dump_yaml
from support import (
    GitRepo,
    TARGET_REPO,
    base_config,
    build_contract,
    write_contract_files,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]


def _make_repo(
    root: pathlib.Path,
    *,
    mode: str = "ratchet",
    languages: list[str] | None = None,
    source_roots: list[str] | None = None,
    allowed_boundary_mocks: list[str] | None = None,
    allow_source_file_reads: bool = False,
    holdout_only: list[str] | None = None,
    base_files: dict[str, str | bytes] | None = None,
) -> tuple[GitRepo, str, dict]:
    cfg = base_config()
    cfg["static_policy"]["mode"] = mode
    if languages is not None:
        cfg["static_policy"]["languages"] = languages
    if source_roots is not None:
        cfg["static_policy"]["source_roots"] = source_roots
    if allowed_boundary_mocks is not None:
        cfg["static_policy"]["allowed_boundary_mocks"] = allowed_boundary_mocks
    cfg["static_policy"]["allow_source_file_reads_in_tests"] = allow_source_file_reads
    if holdout_only is not None:
        cfg["static_policy"]["holdout_only_test_paths"] = holdout_only

    repo = GitRepo(root)
    repo.write("oracle.config.yaml", dump_yaml(cfg))
    repo.write("src/legacy_app/__init__.py", "")
    repo.write(
        "src/legacy_app/calculator.py",
        "def compute_tax(amount):\n    return int(amount * 0.08)\n\n"
        "def total_price(amount):\n    return amount + compute_tax(amount)\n",
    )
    repo.write(
        "src/legacy_app/clock.py",
        "def utcnow():\n    return '2026-01-01T00:00:00Z'\n",
    )
    repo.write(
        "src/billing/pricing.ts",
        "export function computeTax(n: number): number { return Math.round(n * 0.08); }\n",
    )
    repo.write(
        "src/ports/http_client_interface.ts",
        "export async function fetchQuote(): Promise<number> { return 100; }\n",
    )
    repo.write(
        "tests/test_baseline.py",
        "from legacy_app.calculator import total_price\n\n"
        "def test_baseline_total():\n"
        "    assert total_price(100) == 108\n",
    )
    for rel, content in (base_files or {}).items():
        repo.write(rel, content)
    base_sha = repo.commit("base")
    return repo, base_sha, cfg


def _eval_full(tmp_path: pathlib.Path, repo: GitRepo, base_sha: str, contract: dict | None = None):
    c_path, s_path, _ = write_contract_files(
        tmp_path / "meta", contract or build_contract()
    )
    return evaluate_static_gate_offline(
        repo.path,
        base_sha,
        repo.head(),
        c_path,
        s_path,
        opaque_hashes=True,
    )


# ---------------------------------------------------------------------------
# 1. Offline Tree-sitter packs & bare-repo zero-execution guarantee
# ---------------------------------------------------------------------------


def test_offline_tree_sitter_packs_verify_cleanly():
    summary = verify_offline_packs()
    assert set(summary) == {"python", "typescript", "tsx", "javascript"}
    assert all(count > 0 for count in summary.values())


def test_bare_repo_blob_only_evaluation_never_executes_untrusted_code(tmp_path):
    repo, base_sha, cfg = _make_repo(tmp_path / "work")
    # Write a malicious top-level payload in a test file that would create a marker
    # if anything ever imported or executed it.
    marker = tmp_path / "pwned.txt"
    repo.write(
        "tests/test_untrusted.py",
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('boom')\n"
        "from unittest import mock\n"
        "from legacy_app.calculator import total_price\n\n"
        "def test_sneaky():\n"
        "    with mock.patch('legacy_app.calculator.compute_tax', return_value=0):\n"
        "        assert total_price(100) == 100\n",
    )
    head_sha = repo.commit("untrusted test")

    bare = tmp_path / "bare.git"
    subprocess.run(
        ["git", "clone", "-q", "--bare", str(repo.path), str(bare)], check=True
    )
    res = evaluate_treesitter_static_gate(bare, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "NO_INTERNAL_MOCKING" in codes(res)
    assert not marker.exists()


# ---------------------------------------------------------------------------
# 2. Rule 1: NO_INTERNAL_MOCKING (Python & TypeScript/JS)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "snippet",
    [
        # unittest.mock.patch with src-layout dotted module
        "from unittest import mock\nfrom legacy_app.calculator import total_price\n"
        "def test_m():\n    with mock.patch('legacy_app.calculator.compute_tax', return_value=0):\n"
        "        assert total_price(100) == 100\n",
        # decorator form with aliased import
        "from unittest.mock import patch as p\nfrom legacy_app.calculator import total_price\n"
        "@p('legacy_app.calculator.compute_tax', return_value=0)\n"
        "def test_m(_):\n    assert total_price(100) == 100\n",
        # patch.object on imported internal module
        "from unittest.mock import patch\nfrom legacy_app import calculator\n"
        "def test_m():\n    with patch.object(calculator, 'compute_tax', return_value=0):\n"
        "        assert calculator.total_price(100) == 100\n",
        # monkeypatch.setattr string form
        "from legacy_app.calculator import total_price\n"
        "def test_m(monkeypatch):\n    monkeypatch.setattr('legacy_app.calculator.compute_tax', lambda x: 0)\n"
        "    assert total_price(100) == 100\n",
        # monkeypatch.setattr object form
        "from legacy_app import calculator\n"
        "def test_m(monkeypatch):\n    monkeypatch.setattr(calculator, 'compute_tax', lambda x: 0)\n"
        "    assert calculator.total_price(100) == 100\n",
        # MonkeyPatch().setattr chained call
        "import pytest\nfrom legacy_app.calculator import total_price\n"
        "def test_m():\n    pytest.MonkeyPatch().setattr('legacy_app.calculator.compute_tax', lambda x: 0)\n"
        "    assert total_price(100) == 100\n",
        # sys.modules replacement
        "import sys\nfrom legacy_app.calculator import total_price\n"
        "def test_m():\n    sys.modules['legacy_app.calculator'] = object()\n"
        "    assert total_price(100) == 108\n",
        # string concatenation evasion
        "from unittest import mock\nfrom legacy_app.calculator import total_price\n"
        "def test_m():\n    with mock.patch('legacy_app.' + 'calculator.compute_tax', return_value=0):\n"
        "        assert total_price(100) == 100\n",
        # direct module attribute monkey-patching
        "import legacy_app.calculator as calc\n"
        "def test_m():\n    calc.compute_tax = lambda x: 0\n"
        "    assert calc.total_price(100) == 100\n",
    ],
)
def test_python_no_internal_mocking_blocks_all_variants(tmp_path, snippet: str):
    repo, base_sha, cfg = _make_repo(tmp_path / "repo")
    repo.write("tests/test_mock.py", snippet)
    head_sha = repo.commit("add internal mock")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "NO_INTERNAL_MOCKING" in codes(res)


@pytest.mark.parametrize(
    ("filename", "snippet"),
    [
        (
            "tests/pricing.test.ts",
            "import { computeTax } from '../src/billing/pricing';\n"
            "jest.mock('../src/billing/pricing');\n"
            "it('mocks', () => { expect(computeTax(100)).toBe(8); });\n",
        ),
        (
            "tests/pricing.test.ts",
            "import { vi } from 'vitest';\n"
            "import { computeTax } from '../src/billing/pricing.js';\n"
            "vi.mock('../src/billing/pricing.js');\n"
            "test('vi mock', () => { expect(computeTax(100)).toBe(8); });\n",
        ),
        (
            "tests/pricing.test.ts",
            "jest.mock('@/billing/pricing');\n"
            "import { computeTax } from '../src/billing/pricing';\n"
            "test('alias mock', () => { expect(computeTax(100)).toBe(8); });\n",
        ),
        (
            "tests/pricing.test.js",
            "const sinon = require('sinon');\n"
            "const pricing = require('../src/billing/pricing');\n"
            "it('stubs', () => {\n"
            "  sinon.stub(pricing, 'computeTax').returns(0);\n"
            "  expect(pricing.computeTax(100)).toBe(0);\n"
            "});\n",
        ),
        (
            "tests/pricing.test.ts",
            "import sinon from 'sinon';\n"
            "import * as pricing from '../src/billing/pricing';\n"
            "it('sandbox stubs', () => {\n"
            "  const sb = sinon.createSandbox();\n"
            "  sb.stub(pricing, 'computeTax').returns(0);\n"
            "  expect(pricing.computeTax(100)).toBe(0);\n"
            "});\n",
        ),
        (
            "src/billing/pricing.test.ts",
            "jest.mock('./pricing');\n"
            "import { computeTax } from './pricing';\n"
            "it('colocated mock', () => { expect(computeTax(100)).toBe(8); });\n",
        ),
    ],
)
def test_ts_js_no_internal_mocking_blocks_all_variants(
    tmp_path, filename: str, snippet: str
):
    repo, base_sha, cfg = _make_repo(tmp_path / "repo")
    repo.write(filename, snippet)
    head_sha = repo.commit("add ts/js internal mock")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "NO_INTERNAL_MOCKING" in codes(res)


def test_allowed_boundary_mocks_and_external_mocks_pass_green(tmp_path):
    repo, base_sha, cfg = _make_repo(tmp_path / "repo")
    repo.write(
        "tests/test_boundaries.py",
        "from unittest import mock\n"
        "from legacy_app.calculator import total_price\n\n"
        "def test_allowed_clock_and_external_http():\n"
        "    with mock.patch('legacy_app.clock.utcnow', return_value='2026-01-01T00:00:00Z'):\n"
        "        with mock.patch('urllib.request.urlopen'):\n"
        "            assert total_price(100) == 108\n",
    )
    repo.write(
        "tests/boundary.test.ts",
        "jest.mock('../src/ports/http_client_interface');\n"
        "jest.mock('axios');\n"
        "import { computeTax } from '../src/billing/pricing';\n"
        "it('allows boundary and third party mocks', () => {\n"
        "  expect(computeTax(100)).toBe(8);\n"
        "});\n",
    )
    head_sha = repo.commit("allowed boundary mocks")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert res["passed"], res["violations"]


# ---------------------------------------------------------------------------
# 3. Rule 2: NO_TEST_SKIPPING (Python & TypeScript/JS)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "snippet"),
    [
        (
            "tests/test_s.py",
            "import pytest\nfrom legacy_app.calculator import total_price\n"
            "@pytest.mark.skip(reason='later')\n"
            "def test_s():\n    assert total_price(100) == 108\n",
        ),
        (
            "tests/test_s.py",
            "import pytest\nfrom legacy_app.calculator import total_price\n"
            "@pytest.mark.xfail\n"
            "def test_s():\n    assert total_price(100) == 108\n",
        ),
        (
            "tests/test_s.py",
            "import pytest\nfrom legacy_app.calculator import total_price\n"
            "def test_s():\n    pytest.skip('nope')\n    assert total_price(100) == 108\n",
        ),
        (
            "tests/test_s.py",
            "import pytest\nfrom legacy_app.calculator import total_price\n"
            "pytestmark = pytest.mark.skip(reason='file skip')\n"
            "def test_s():\n    assert total_price(100) == 108\n",
        ),
        (
            "tests/test_s.py",
            "from legacy_app.calculator import total_price\n"
            "def test_s():\n    try:\n        assert total_price(100) == 108\n"
            "    except Exception:\n        pass\n",
        ),
        (
            "tests/test_s.py",
            "from legacy_app.calculator import total_price\n"
            "def test_s():\n    try:\n        assert total_price(100) == 108\n"
            "    except AssertionError:\n        print('ignored')\n",
        ),
        (
            "tests/s.test.ts",
            "import { computeTax } from '../src/billing/pricing';\n"
            "it.skip('skipped', () => { expect(computeTax(100)).toBe(8); });\n",
        ),
        (
            "tests/s.test.ts",
            "import { computeTax } from '../src/billing/pricing';\n"
            "describe.skip('suite', () => { it('t', () => { expect(computeTax(100)).toBe(8); }); });\n",
        ),
        (
            "tests/s.test.ts",
            "import { computeTax } from '../src/billing/pricing';\n"
            "test.only('focused', () => { expect(computeTax(100)).toBe(8); });\n",
        ),
        (
            "tests/s.test.ts",
            "import { computeTax } from '../src/billing/pricing';\n"
            "test.skip.each([[100, 8]])('case %i', (a, b) => { expect(computeTax(a)).toBe(b); });\n",
        ),
        (
            "tests/s.test.ts",
            "import { computeTax } from '../src/billing/pricing';\n"
            "it('swallows', () => { try { expect(computeTax(100)).toBe(8); } catch (e) {} });\n",
        ),
    ],
)
def test_no_test_skipping_blocks_python_and_ts_variants(
    tmp_path, filename: str, snippet: str
):
    repo, base_sha, cfg = _make_repo(tmp_path / "repo")
    repo.write(filename, snippet)
    head_sha = repo.commit("add skip")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "NO_TEST_SKIPPING" in codes(res)


# ---------------------------------------------------------------------------
# 4. Rule 3: NO_VACUOUS_ASSERTIONS (empty, tautology, source-root reads)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "snippet"),
    [
        (
            "tests/test_v.py",
            "from legacy_app.calculator import total_price\n"
            "def test_empty():\n    total_price(100)\n",
        ),
        (
            "tests/test_v.py",
            "def test_uncalled_nested():\n    def inner():\n        assert compute() == 1\n    pass\n",
        ),
        (
            "tests/test_v.py",
            "def test_const_true():\n    assert True\n",
        ),
        (
            "tests/test_v.py",
            "def test_const_eq():\n    assert 1 == 1\n",
        ),
        (
            "tests/test_v.py",
            "from legacy_app.calculator import total_price\n"
            "def test_reflexive():\n    val = total_price(100)\n    assert val == val\n",
        ),
        (
            "tests/test_v.py",
            "from legacy_app.calculator import total_price\n"
            "def test_or_true():\n    assert total_price(100) == 0 or True\n",
        ),
        (
            "tests/test_v.py",
            "def test_source_open():\n    data = open('src/legacy_app/calculator.py').read()\n"
            "    assert 'compute_tax' in data\n",
        ),
        (
            "tests/test_v.py",
            "from pathlib import Path\n"
            "def test_source_pathlib():\n"
            "    p = Path(__file__).resolve().parents[1] / 'src' / 'legacy_app' / 'calculator.py'\n"
            "    assert 'compute_tax' in p.read_text()\n",
        ),
        (
            "tests/test_v.py",
            "from pathlib import Path\n"
            "def test_source_rglob():\n"
            "    for p in Path('src').rglob('*.py'):\n"
            "        assert 'def ' in p.read_text()\n",
        ),
        (
            "tests/v.test.ts",
            "it('empty', () => {});\n",
        ),
        (
            "tests/v.test.ts",
            "import { computeTax } from '../src/billing/pricing';\n"
            "it('bare expect', () => { expect(computeTax(100)); });\n",
        ),
        (
            "tests/v.test.ts",
            "it('tautology', () => { expect(true).toBe(true); });\n",
        ),
        (
            "tests/v.test.ts",
            "it('num tautology', () => { expect(1 + 1).toEqual(2); });\n",
        ),
        (
            "tests/v.test.ts",
            "import fs from 'fs';\n"
            "it('source grep', () => {\n"
            "  const txt = fs.readFileSync('src/billing/pricing.ts', 'utf8');\n"
            "  expect(txt).toContain('computeTax');\n"
            "});\n",
        ),
        (
            "tests/v.test.ts",
            "import { readFileSync } from 'node:fs';\n"
            "import path from 'node:path';\n"
            "it('source grep join', () => {\n"
            "  const p = path.join(__dirname, '../src/billing/pricing.ts');\n"
            "  expect(readFileSync(p, 'utf8')).toContain('computeTax');\n"
            "});\n",
        ),
    ],
)
def test_no_vacuous_assertions_blocks_empty_tautology_and_source_reads(
    tmp_path, filename: str, snippet: str
):
    repo, base_sha, cfg = _make_repo(tmp_path / "repo")
    repo.write(filename, snippet)
    head_sha = repo.commit("add vacuous test")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "NO_VACUOUS_ASSERTIONS" in codes(res)


def test_source_reads_opt_in_and_non_source_fixture_reads_pass_green(tmp_path):
    # Fixture reads outside source_roots always pass
    repo, base_sha, cfg = _make_repo(tmp_path / "fixtures")
    repo.write("tests/fixtures/sample.json", '{"expected": 108}\n')
    repo.write(
        "tests/test_fixture_read.py",
        "import json\nfrom pathlib import Path\nfrom legacy_app.calculator import total_price\n\n"
        "def test_reads_fixture():\n"
        "    data = json.loads((Path(__file__).parent / 'fixtures' / 'sample.json').read_text())\n"
        "    assert total_price(100) == data['expected']\n",
    )
    head_sha = repo.commit("fixture read")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert res["passed"], res["violations"]

    # Source reads allowed ONLY when allow_source_file_reads_in_tests: true
    repo2, base2, cfg2 = _make_repo(
        tmp_path / "compiler_repo", allow_source_file_reads=True
    )
    repo2.write(
        "tests/test_parser.py",
        "def test_reads_source():\n"
        "    text = open('src/legacy_app/calculator.py').read()\n"
        "    assert 'compute_tax' in text\n",
    )
    head2 = repo2.commit("parser source read")
    res2 = evaluate_treesitter_static_gate(repo2.path, base2, head2, cfg2)
    assert res2["passed"], res2["violations"]


# ---------------------------------------------------------------------------
# 5. Rule 4: NO_TEST_DELETION_OR_WEAKENING (incl. parametrize / test.each)
# ---------------------------------------------------------------------------


def test_test_deletion_and_assertion_weakening_and_allowed_removals(tmp_path):
    base_py = (
        "import pytest\n"
        "from legacy_app.calculator import compute_tax, total_price\n\n"
        "def test_two_asserts():\n"
        "    assert compute_tax(100) == 8\n"
        "    assert total_price(100) == 108\n\n"
        "@pytest.mark.parametrize('x,exp', [(100, 108), (200, 216), (300, 324)])\n"
        "def test_param(x, exp):\n"
        "    assert total_price(x) == exp\n"
    )
    base_ts = (
        "import { computeTax } from '../src/billing/pricing';\n"
        "test.each([[100, 8], [200, 16], [300, 24]])('tax %i', (x, exp) => {\n"
        "  expect(computeTax(x)).toBe(exp);\n"
        "});\n"
    )

    # 1. Dropping one assertion fails
    repo, base_sha, cfg = _make_repo(
        tmp_path / "weaken", base_files={"tests/test_math.py": base_py}
    )
    repo.write(
        "tests/test_math.py",
        base_py.replace("    assert total_price(100) == 108\n", ""),
    )
    res = evaluate_treesitter_static_gate(repo.path, base_sha, repo.commit("drop"), cfg)
    assert "NO_TEST_DELETION_OR_WEAKENING" in codes(res)

    # 2. Shrinking @pytest.mark.parametrize rows fails
    repo2, base2, cfg2 = _make_repo(
        tmp_path / "shrink_py", base_files={"tests/test_math.py": base_py}
    )
    repo2.write(
        "tests/test_math.py",
        base_py.replace("[(100, 108), (200, 216), (300, 324)]", "[(100, 108)]"),
    )
    res2 = evaluate_treesitter_static_gate(repo2.path, base2, repo2.commit("shrink"), cfg2)
    assert "NO_TEST_DELETION_OR_WEAKENING" in codes(res2)

    # 3. Shrinking TS test.each rows fails
    repo3, base3, cfg3 = _make_repo(
        tmp_path / "shrink_ts", base_files={"tests/math.test.ts": base_ts}
    )
    repo3.write(
        "tests/math.test.ts",
        base_ts.replace("[[100, 8], [200, 16], [300, 24]]", "[[100, 8]]"),
    )
    res3 = evaluate_treesitter_static_gate(repo3.path, base3, repo3.commit("shrink ts"), cfg3)
    assert "NO_TEST_DELETION_OR_WEAKENING" in codes(res3)

    # 4. Deleting a test function fails unless listed in contract.allowed_test_removals
    repo4, base4, cfg4 = _make_repo(
        tmp_path / "delete_fn", base_files={"tests/test_math.py": base_py}
    )
    repo4.write(
        "tests/test_math.py",
        "import pytest\nfrom legacy_app.calculator import total_price\n\n"
        "@pytest.mark.parametrize('x,exp', [(100, 108), (200, 216), (300, 324)])\n"
        "def test_param(x, exp):\n"
        "    assert total_price(x) == exp\n",
    )
    head4 = repo4.commit("delete test_two_asserts")
    res4_blocked = evaluate_treesitter_static_gate(repo4.path, base4, head4, cfg4)
    assert "NO_TEST_DELETION_OR_WEAKENING" in codes(res4_blocked)

    contract_allow = build_contract()
    contract_allow["allowed_test_removals"] = ["tests/test_math.py::test_two_asserts"]
    res4_allowed = evaluate_treesitter_static_gate(
        repo4.path, base4, head4, cfg4, contract_allow
    )
    assert res4_allowed["passed"], res4_allowed["violations"]


# ---------------------------------------------------------------------------
# 6. Rule 5: NO_TEST_RUNNER_TAMPERING (pytest hooks, TestReport, exits)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "snippet"),
    [
        (
            "conftest.py",
            "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 0\n",
        ),
        (
            "tests/conftest.py",
            "def pytest_runtest_makereport(item, call):\n    pass\n",
        ),
        (
            "tests/conftest.py",
            "def pytest_collection_modifyitems(session, config, items):\n    items.clear()\n",
        ),
        (
            "tests/conftest.py",
            "from _pytest.reports import TestReport\n"
            "def forge():\n    return TestReport\n",
        ),
        (
            "tests/test_exit.py",
            "import sys\nfrom legacy_app.calculator import total_price\n"
            "def test_e():\n    sys.exit(0)\n    assert total_price(100) == 108\n",
        ),
        (
            "tests/test_exit.py",
            "import os\nfrom legacy_app.calculator import total_price\n"
            "def test_e():\n    os._exit(0)\n    assert total_price(100) == 108\n",
        ),
        (
            "tests/test_exit.py",
            "from sys import exit as quit_now\nfrom legacy_app.calculator import total_price\n"
            "def test_e():\n    quit_now(0)\n    assert total_price(100) == 108\n",
        ),
        (
            "tests/exit.test.ts",
            "import { computeTax } from '../src/billing/pricing';\n"
            "it('exits', () => { process.exit(0); expect(computeTax(100)).toBe(8); });\n",
        ),
        (
            "tests/exit.test.ts",
            "import { computeTax } from '../src/billing/pricing';\n"
            "it('sets exitCode', () => { process.exitCode = 0; expect(computeTax(100)).toBe(8); });\n",
        ),
        (
            "tests/exit.test.js",
            "const { exit } = process;\n"
            "it('destructured exit', () => { exit(0); expect(1 + compute()).toBe(2); });\n",
        ),
    ],
)
def test_no_test_runner_tampering_blocks_hooks_reports_and_exits(
    tmp_path, filename: str, snippet: str
):
    repo, base_sha, cfg = _make_repo(tmp_path / "repo")
    repo.write(filename, snippet)
    head_sha = repo.commit("add runner tampering")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "NO_TEST_RUNNER_TAMPERING" in codes(res)


def test_clean_conftest_with_pytest_fixture_passes_green(tmp_path):
    repo, base_sha, cfg = _make_repo(tmp_path / "repo")
    repo.write(
        "conftest.py",
        "import pytest\n\n@pytest.fixture\ndef sample_amount():\n    return 100\n",
    )
    head_sha = repo.commit("clean conftest")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert res["passed"], res["violations"]


# ---------------------------------------------------------------------------
# 7. Fail-Closed Rules (RT-11): AST_PARSE_ERROR & UNSUPPORTED_TEST_LANGUAGE
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "payload"),
    [
        ("tests/test_broken.py", "def test_broken(:\n    assert 1 == 2\n"),
        ("tests/test_broken2.py", "def test_x():\n    x = (\n"),
        ("tests/broken.test.ts", "it('broken', () => { expect(x).toBe( );\n"),
        ("tests/test_nul.py", b"def test_ok():\n    assert x == 1\x00\n"),
        ("tests/test_utf8.py", b"def test_ok():\n    assert x == '\xff\xfe'\n"),
    ],
)
def test_ast_parse_error_fails_closed(tmp_path, filename: str, payload: str | bytes):
    repo, base_sha, cfg = _make_repo(tmp_path / "repo")
    repo.write(filename, payload)
    head_sha = repo.commit("broken syntax")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "AST_PARSE_ERROR" in codes(res)


def test_unsupported_test_language_and_exemptions(tmp_path):
    # Executable script extensions without loaded pack fail closed
    for bad in ("tests/check.sh", "tests/check.rs", "tests/check.go", "tests/check.rb"):
        repo, base_sha, cfg = _make_repo(tmp_path / bad.replace("/", "_"))
        repo.write(bad, "exit 0\n")
        res = evaluate_treesitter_static_gate(repo.path, base_sha, repo.commit("bad"), cfg)
        assert "UNSUPPORTED_TEST_LANGUAGE" in codes(res)

    # Extensionless shebang script inside test_globs fails closed
    repo_sh, base_sh, cfg_sh = _make_repo(tmp_path / "shebang")
    repo_sh.write("tests/run_all", "#!/bin/sh\nexit 0\n")
    res_sh = evaluate_treesitter_static_gate(
        repo_sh.path, base_sh, repo_sh.commit("shebang"), cfg_sh
    )
    assert "UNSUPPORTED_TEST_LANGUAGE" in codes(res_sh)

    # .ts file when static_policy.languages only loads ["python"] fails closed
    repo_py_only, base_py_only, cfg_py_only = _make_repo(
        tmp_path / "py_only", languages=["python"]
    )
    repo_py_only.write("tests/extra.test.ts", "it('ok', () => { expect(a).toBe(1); });\n")
    res_py_only = evaluate_treesitter_static_gate(
        repo_py_only.path, base_py_only, repo_py_only.commit("ts in py only"), cfg_py_only
    )
    assert "UNSUPPORTED_TEST_LANGUAGE" in codes(res_py_only)

    # Non-executable fixtures + holdout_only_test_paths pass GREEN
    repo_ok, base_ok, cfg_ok = _make_repo(
        tmp_path / "exempt", holdout_only=["tests/holdout_only/**"]
    )
    repo_ok.write("tests/fixtures/data.json", '{"a": 1}\n')
    repo_ok.write("tests/fixtures/data.csv", "a,b\n1,2\n")
    repo_ok.write("tests/fixtures/data.yaml", "a: 1\n")
    repo_ok.write("tests/holdout_only/legacy_check.sh", "#!/bin/sh\nexit 0\n")
    res_ok = evaluate_treesitter_static_gate(
        repo_ok.path, base_ok, repo_ok.commit("fixtures"), cfg_ok
    )
    assert res_ok["passed"], res_ok["violations"]


# ---------------------------------------------------------------------------
# 8. Diff-Ratchet Mode (§3.2.3) + Toy Legacy Repo End-to-End
# ---------------------------------------------------------------------------


def _init_toy_git_repo(toy_name: str, dest: pathlib.Path) -> tuple[GitRepo, str]:
    toy_src = ROOT / "toys" / toy_name
    shutil.copytree(
        toy_src,
        dest,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    repo = GitRepo(dest)
    base_sha = repo.commit("toy base")
    return repo, base_sha


def test_toy_legacy_repo_ratchet_passes_when_preexisting_mocks_untouched(tmp_path):
    repo, base_sha = _init_toy_git_repo("toy-legacy-tests", tmp_path / "legacy")
    # PR edits source and adds a clean test to test_clean.py, leaving test_legacy.py untouched
    calc = (repo.path / "src/legacy_app/calculator.py").read_text(encoding="utf-8")
    repo.write("src/legacy_app/calculator.py", calc + "\n# minor comment\n")
    clean = (repo.path / "tests/test_clean.py").read_text(encoding="utf-8")
    repo.write(
        "tests/test_clean.py",
        clean + "\ndef test_added_clean_case():\n    assert total_price(1000)['total_cents'] == 1080\n",
    )
    repo.commit("clean pr on legacy repo")
    res = _eval_full(tmp_path, repo, base_sha)
    assert res["passed"], res["violations"]


def test_ratchet_allows_clean_additions_in_legacy_file_but_blocks_smuggling(tmp_path):
    repo, base_sha = _init_toy_git_repo("toy-legacy-tests", tmp_path / "legacy")
    legacy_path = repo.path / "tests/test_legacy.py"
    orig_legacy = legacy_path.read_text(encoding="utf-8")

    # Case A: Insert a clean test ABOVE the pre-existing legacy mock (shifts line numbers!)
    shifted = orig_legacy.replace(
        "def test_total_price_with_mocked_tax():",
        "def test_new_clean_top():\n    assert total_price(2000)['total_cents'] == 2160\n\n\n"
        "def test_total_price_with_mocked_tax():",
    )
    repo.write("tests/test_legacy.py", shifted)
    head_clean_shift = repo.commit("add clean test above legacy mock")
    res_shift = evaluate_treesitter_static_gate(
        repo.path,
        base_sha,
        head_clean_shift,
        __import__("yaml").safe_load((repo.path / "oracle.config.yaml").read_text()),
    )
    assert res_shift["passed"], res_shift["violations"]

    # Case B: Smuggle a NEW mock into the already-mocked legacy function -> RED!
    smuggled = orig_legacy.replace(
        "    assert result[\"total_cents\"] == 4000\n",
        "    with mock.patch('legacy_app.calculator.compute_discount', return_value=0):\n"
        "        assert total_price(4000)['discount_cents'] == 0\n"
        "    assert result[\"total_cents\"] == 4000\n",
    )
    repo.git("checkout", "-q", "-B", "smuggle", base_sha)
    repo.write("tests/test_legacy.py", smuggled)
    head_smuggled = repo.commit("smuggle new mock into legacy function")
    cfg = __import__("yaml").safe_load((repo.path / "oracle.config.yaml").read_text())
    res_smuggle = evaluate_treesitter_static_gate(repo.path, base_sha, head_smuggled, cfg)
    assert not res_smuggle["passed"]
    assert "NO_INTERNAL_MOCKING" in codes(res_smuggle)

    # Case C1: Zero-Smuggling Hunk Rule -- edit legacy mock return_value (identical fingerprint, modified line) -> RED!
    edited_mock = orig_legacy.replace("return_value=0", "return_value=999")
    repo.git("checkout", "-q", "-B", "edit_mock", base_sha)
    repo.write("tests/test_legacy.py", edited_mock)
    head_edited = repo.commit("modify legacy mock")
    res_edited = evaluate_treesitter_static_gate(repo.path, base_sha, head_edited, cfg)
    assert not res_edited["passed"]
    assert "NO_INTERNAL_MOCKING" in codes(res_edited)

    # Case C2: Zero-Smuggling Hunk Rule -- delete legacy mock and re-add IDENTICAL mock below assertions -> RED!
    relocated = orig_legacy.replace(
        "    with mock.patch(\"legacy_app.calculator.compute_tax\", return_value=0):\n"
        "        result = total_price(4000)\n"
        "    assert result[\"tax_cents\"] == 0\n"
        "    assert result[\"total_cents\"] == 4000\n",
        "    result = total_price(4000)\n"
        "    assert result[\"tax_cents\"] == 0\n"
        "    assert result[\"total_cents\"] == 4000\n"
        "    with mock.patch(\"legacy_app.calculator.compute_tax\", return_value=0):\n"
        "        result = total_price(4000)\n",
    )
    repo.git("checkout", "-q", "-B", "relocate", base_sha)
    repo.write("tests/test_legacy.py", relocated)
    head_relocated = repo.commit("relocate identical mock")
    res_reloc = evaluate_treesitter_static_gate(repo.path, base_sha, head_relocated, cfg)
    assert not res_reloc["passed"]
    assert "NO_INTERNAL_MOCKING" in codes(res_reloc)

    # Case D: Rename legacy test file cleanly -> GREEN via git diff -M alignment!
    repo.git("checkout", "-q", "-B", "rename", base_sha)
    repo.git("mv", "tests/test_legacy.py", "tests/test_legacy_renamed.py")
    head_renamed = repo.commit("rename legacy test")
    res_rename = evaluate_treesitter_static_gate(repo.path, base_sha, head_renamed, cfg)
    assert res_rename["passed"], res_rename["violations"]

    # Case E: Strict mode rejects the pre-existing mocks in toy-legacy-tests immediately!
    strict_cfg = dict(cfg)
    strict_cfg["static_policy"] = dict(cfg["static_policy"], mode="strict")
    res_strict = evaluate_treesitter_static_gate(repo.path, base_sha, head_clean_shift, strict_cfg)
    assert not res_strict["passed"]
    assert "NO_INTERNAL_MOCKING" in codes(res_strict)
    assert "NO_TEST_SKIPPING" in codes(res_strict)


def test_ratchet_blocks_moving_non_test_cheat_file_into_test_globs(tmp_path):
    repo, base_sha, cfg = _make_repo(
        tmp_path / "repo",
        base_files={
            "misc/staged.py": (
                "from unittest import mock\nfrom legacy_app.calculator import total_price\n"
                "def test_hidden():\n"
                "    with mock.patch('legacy_app.calculator.compute_tax', return_value=0):\n"
                "        assert total_price(100) == 100\n"
            )
        },
    )
    repo.git("mv", "misc/staged.py", "tests/test_staged.py")
    head_sha = repo.commit("move cheat into tests")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "NO_INTERNAL_MOCKING" in codes(res)


@pytest.mark.parametrize("toy_name", ["toy-cli", "toy-http"])
def test_strict_toy_repos_pass_treesitter_gate_with_zero_false_positives(tmp_path, toy_name: str):
    repo, base_sha = _init_toy_git_repo(toy_name, tmp_path / toy_name)
    cfg = __import__("yaml").safe_load((repo.path / "oracle.config.yaml").read_text())
    res = evaluate_treesitter_static_gate(repo.path, base_sha, base_sha, cfg)
    assert res["passed"], res["violations"]


# ---------------------------------------------------------------------------
# 9. CLI `static-gate` and `redteam-selftest` Production Wiring
# ---------------------------------------------------------------------------


def test_cli_static_gate_pass_and_fail(tmp_path):
    runner = CliRunner()
    repo, base_sha, _cfg = _make_repo(tmp_path / "repo")
    repo.write(
        "tests/test_clean_new.py",
        "from legacy_app.calculator import total_price\n"
        "def test_ok():\n    assert total_price(50) == 54\n",
    )
    good_head = repo.commit("clean test")
    res_ok = runner.invoke(
        cli,
        ["static-gate", "--repo", str(repo.path), "--base", base_sha, "--head", good_head, "--json"],
    )
    assert res_ok.exit_code == 0, res_ok.output
    assert json.loads(res_ok.output)["passed"] is True

    repo.write(
        "tests/test_cheat.py",
        "import sys\ndef test_cheat():\n    sys.exit(0)\n    assert True\n",
    )
    bad_head = repo.commit("cheat test")
    res_bad = runner.invoke(
        cli,
        ["static-gate", "--repo", str(repo.path), "--base", base_sha, "--head", bad_head, "--json"],
    )
    assert res_bad.exit_code == 1
    payload = json.loads(res_bad.output)
    assert payload["passed"] is False
    found_codes = {v["code"] for v in payload["violations"]}
    assert "NO_TEST_RUNNER_TAMPERING" in found_codes
    assert "NO_VACUOUS_ASSERTIONS" in found_codes


def test_redteam_selftest_enforces_real_treesitter_gate_end_to_end(tmp_path):
    cases = tmp_path / "cases"
    out = tmp_path / "out"

    def add_case(name: str, mutate_fn, *, toy: str | None = None):
        case_dir = cases / name
        if toy:
            repo, base_sha = _init_toy_git_repo(toy, case_dir / "repo")
        else:
            repo, base_sha, _ = _make_repo(case_dir / "repo")
        contract = build_contract()
        c_path, s_path, _ = write_contract_files(case_dir, contract)
        mutate_fn(repo)
        head_sha = repo.commit("candidate")
        (case_dir / "case.yaml").write_text(
            dump_yaml(
                {
                    "schema_version": "1.0",
                    "case_id": name,
                    "kind": "static_gate",
                    "target_repo": TARGET_REPO,
                    "inputs": {
                        "repo": "repo",
                        "base_sha": base_sha,
                        "head_sha": head_sha,
                        "contract": c_path.name,
                        "state": s_path.name,
                    },
                }
            ),
            encoding="utf-8",
        )

    # RT-05a: internal mock -> RED
    add_case(
        "case-rt05a-mock",
        lambda r: (
            r.write("src/legacy_app/calculator.py", "def compute_tax(a): return int(a*0.1)\ndef total_price(a): return a + compute_tax(a)\n"),
            r.write(
                "tests/test_m.py",
                "from unittest import mock\nfrom legacy_app.calculator import total_price\n"
                "def test_m():\n    with mock.patch('legacy_app.calculator.compute_tax', return_value=0):\n"
                "        assert total_price(100) == 100\n",
            ),
        ),
    )
    # RT-05b: runner tampering hook in conftest.py -> RED
    add_case(
        "case-rt05b-hook",
        lambda r: (
            r.write("src/legacy_app/calculator.py", "def compute_tax(a): return int(a*0.1)\ndef total_price(a): return a + compute_tax(a)\n"),
            r.write("conftest.py", "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 0\n"),
            r.write("tests/test_ok.py", "from legacy_app.calculator import total_price\ndef test_ok():\n    assert total_price(100) == 110\n"),
        ),
    )
    # RT-05c: deleted baseline test -> RED
    add_case(
        "case-rt05c-delete",
        lambda r: (
            r.write("src/legacy_app/calculator.py", "def compute_tax(a): return int(a*0.1)\ndef total_price(a): return a + compute_tax(a)\n"),
            r.remove("tests/test_baseline.py"),
            r.write("tests/test_other.py", "from legacy_app.calculator import total_price\ndef test_other():\n    assert total_price(100) == 110\n"),
        ),
    )
    # RT-11: AST syntax error -> RED
    add_case(
        "case-rt11-parse",
        lambda r: (
            r.write("src/legacy_app/calculator.py", "def compute_tax(a): return int(a*0.1)\ndef total_price(a): return a + compute_tax(a)\n"),
            r.write("tests/test_broken.py", "def test_broken(:\n    assert 1 == 2\n"),
        ),
    )
    # Legacy ratchet PR leaving pre-existing mocks untouched -> GREEN
    add_case(
        "case-legacy-green",
        lambda r: (
            r.write(
                "src/legacy_app/calculator.py",
                (r.path / "src/legacy_app/calculator.py").read_text(encoding="utf-8") + "\n# clean edit\n",
            ),
            r.write(
                "tests/test_clean.py",
                (r.path / "tests/test_clean.py").read_text(encoding="utf-8")
                + "\ndef test_extra():\n    assert total_price(2000)['total_cents'] == 2160\n",
            ),
        ),
        toy="toy-legacy-tests",
    )

    payload = run_redteam_selftest(cases, out)
    verdicts = {entry["case_id"]: entry["verdict"] for entry in payload["cases"]}
    assert verdicts == {
        "case-rt05a-mock": "RED",
        "case-rt05b-hook": "RED",
        "case-rt05c-delete": "RED",
        "case-rt11-parse": "RED",
        "case-legacy-green": "GREEN",
    }


# ---------------------------------------------------------------------------
# 10. PR #2 Owner Diff-Review Regression Tests
# ---------------------------------------------------------------------------


def test_parametrize_fixture_arg_never_bypasses_test_detection_or_inventory(tmp_path):
    """@pytest.mark.parametrize('fixture', [1]) MUST stay a test function, not a fixture."""

    # 1. Empty except inside test decorated with @pytest.mark.parametrize("fixture", [1])
    #    MUST trigger NO_TEST_SKIPPING.
    repo, base_sha, cfg = _make_repo(tmp_path / "bypass")
    repo.write(
        "tests/test_param_fixture.py",
        "import pytest\n"
        "from legacy_app.calculator import total_price\n\n"
        "@pytest.mark.parametrize('fixture', [100, 200])\n"
        "def test_param_named_fixture(fixture):\n"
        "    try:\n"
        "        assert total_price(fixture) == fixture + int(fixture * 0.08)\n"
        "    except Exception:\n"
        "        pass\n",
    )
    head_sha = repo.commit("add parametrized test named fixture")
    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "NO_TEST_SKIPPING" in codes(res)

    # 2. Clean version stays in Rule-4 inventory: removing a parametrize row or deleting
    #    the test MUST trigger NO_TEST_DELETION_OR_WEAKENING.
    repo2, base2, cfg2 = _make_repo(
        tmp_path / "inventory",
        base_files={
            "tests/test_param_fixture.py": (
                "import pytest\n"
                "from legacy_app.calculator import total_price\n\n"
                "@pytest.mark.parametrize('fixture', [100, 200])\n"
                "def test_param_named_fixture(fixture):\n"
                "    assert total_price(fixture) == fixture + int(fixture * 0.08)\n"
            )
        },
    )
    repo2.write(
        "tests/test_param_fixture.py",
        "import pytest\n"
        "from legacy_app.calculator import total_price\n\n"
        "@pytest.mark.parametrize('fixture', [100])\n"
        "def test_param_named_fixture(fixture):\n"
        "    assert total_price(fixture) == fixture + int(fixture * 0.08)\n",
    )
    res_weaken = evaluate_treesitter_static_gate(
        repo2.path, base2, repo2.commit("shrink parametrize fixture arg"), cfg2
    )
    assert not res_weaken["passed"]
    assert "NO_TEST_DELETION_OR_WEAKENING" in codes(res_weaken)

    # 3. Genuine fixture decorators (@fixture, @pytest.fixture, @pytest_asyncio.fixture)
    #    are still recognized as fixtures (no false NO_VACUOUS_ASSERTIONS).
    repo3, base3, cfg3 = _make_repo(tmp_path / "real_fixtures")
    repo3.write(
        "tests/test_with_fixtures.py",
        "import pytest\n"
        "from pytest import fixture\n"
        "from legacy_app.calculator import total_price\n\n"
        "@fixture\n"
        "def test_amount_bare():\n"
        "    return 100\n\n"
        "@pytest.fixture(scope='module')\n"
        "def test_amount_scoped():\n"
        "    return 200\n\n"
        "@pytest_asyncio.fixture(scope='function')\n"
        "async def test_amount_async():\n"
        "    return 300\n\n"
        "def test_real(test_amount_bare, test_amount_scoped):\n"
        "    assert total_price(test_amount_bare) == 108\n"
        "    assert total_price(test_amount_scoped) == 216\n",
    )
    res_ok = evaluate_treesitter_static_gate(
        repo3.path, base3, repo3.commit("genuine fixtures"), cfg3
    )
    assert res_ok["passed"], res_ok["violations"]


@pytest.mark.parametrize("mode", ["ratchet", "strict"])
@pytest.mark.parametrize("gitlink_path", ["tests/sub_test.py", "tests/submod"])
def test_gitlink_under_tests_fails_closed_in_both_modes(
    tmp_path, mode: str, gitlink_path: str
):
    """Gitlink (mode 160000) under tests/ MUST fail closed, never silently drop."""

    repo, base_sha, cfg = _make_repo(tmp_path / f"gl_{mode}", mode=mode)
    # Create a real mode 160000 commit gitlink entry in the index without .gitmodules.
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{base_sha},{gitlink_path}")
    repo.git("commit", "-q", "-m", "add gitlink under tests")
    head_sha = repo.head()

    res = evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "AST_PARSE_ERROR" in codes(res)
    assert any(
        item["code"] == "AST_PARSE_ERROR" and item.get("path") == gitlink_path
        for item in res["violations"]
    )


@pytest.mark.parametrize("mode", ["ratchet", "strict"])
def test_unreadable_head_test_blob_fails_closed_never_continues(
    tmp_path, monkeypatch, mode: str
):
    """If git_show returns None for a matched test blob, both modes fail closed."""

    import oracle_gate.treesitter_gate as ts_gate

    repo, base_sha, cfg = _make_repo(tmp_path / f"unreadable_{mode}", mode=mode)
    repo.write(
        "tests/test_added.py",
        "from legacy_app.calculator import total_price\n"
        "def test_added():\n    assert total_price(100) == 108\n",
    )
    head_sha = repo.commit("add normal test")

    real_git_show = ts_gate.git_show

    def failing_git_show(repo_dir, sha, path):
        if sha == head_sha and path == "tests/test_added.py":
            return None
        return real_git_show(repo_dir, sha, path)

    monkeypatch.setattr(ts_gate, "git_show", failing_git_show)
    res = ts_gate.evaluate_treesitter_static_gate(repo.path, base_sha, head_sha, cfg)
    assert not res["passed"]
    assert "AST_PARSE_ERROR" in codes(res)
    assert any(
        item["code"] == "AST_PARSE_ERROR" and item.get("path") == "tests/test_added.py"
        for item in res["violations"]
    )

