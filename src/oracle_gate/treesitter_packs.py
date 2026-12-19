"""Offline Tree-sitter grammar and declarative ``.scm`` query pack loader.

Every v1.0 language pack (Python, TypeScript/TSX, JavaScript/JSX) is loaded
from packaged wheels and ``queries/*.scm`` resources with zero network calls
and zero untrusted code execution (SPEC.md §3.2.1).
"""

from __future__ import annotations

import dataclasses
import functools
import importlib.resources
import pathlib
from typing import Any, Iterable

import tree_sitter
import tree_sitter_javascript
import tree_sitter_python
import tree_sitter_typescript

PYTHON_EXTENSIONS: frozenset[str] = frozenset({".py", ".pyw", ".pyi"})
TYPESCRIPT_EXTENSIONS: frozenset[str] = frozenset({".ts", ".mts", ".cts"})
TSX_EXTENSIONS: frozenset[str] = frozenset({".tsx"})
JAVASCRIPT_EXTENSIONS: frozenset[str] = frozenset({".js", ".jsx", ".mjs", ".cjs"})

PACK_BY_EXTENSION: dict[str, str] = {
    **{ext: "python" for ext in PYTHON_EXTENSIONS},
    **{ext: "typescript" for ext in TYPESCRIPT_EXTENSIONS},
    **{ext: "tsx" for ext in TSX_EXTENSIONS},
    **{ext: "javascript" for ext in JAVASCRIPT_EXTENSIONS},
}

PACK_QUERY_FILE: dict[str, str] = {
    "python": "python.scm",
    "typescript": "typescript.scm",
    "tsx": "typescript.scm",
    "javascript": "javascript.scm",
}

# Language pack enablement rules (SPEC.md §3.1 & §3.2.1):
# "typescript" in static_policy.languages enables the v1.0 TypeScript/JS pack;
# "javascript" enables the JS/JSX pack; "python" enables the Python pack.
PACK_TO_CONFIG_LANGUAGES: dict[str, frozenset[str]] = {
    "python": frozenset({"python"}),
    "typescript": frozenset({"typescript"}),
    "tsx": frozenset({"typescript"}),
    "javascript": frozenset({"typescript", "javascript"}),
}


@dataclasses.dataclass(frozen=True)
class LanguagePack:
    name: str
    family: str  # "python" | "js_ts"
    language: tree_sitter.Language
    query: tree_sitter.Query
    query_source: str


@dataclasses.dataclass(frozen=True)
class ParseErrorNode:
    kind: str  # "ERROR" | "MISSING" | "DECODE_ERROR"
    start_line: int
    end_line: int
    start_byte: int
    end_byte: int
    snippet: str


def pack_name_for_path(path: str) -> str | None:
    suffix = pathlib.PurePosixPath(path).suffix.lower()
    return PACK_BY_EXTENSION.get(suffix)


def enabled_packs_for_languages(languages: Iterable[str]) -> frozenset[str]:
    normalized = {lang.strip().lower() for lang in languages if isinstance(lang, str)}
    enabled: set[str] = set()
    for pack_name, providers in PACK_TO_CONFIG_LANGUAGES.items():
        if normalized & providers:
            enabled.add(pack_name)
    return frozenset(enabled)


def pack_for_path_if_enabled(path: str, languages: Iterable[str]) -> str | None:
    pack_name = pack_name_for_path(path)
    if pack_name is None:
        return None
    if pack_name not in enabled_packs_for_languages(languages):
        return None
    return pack_name


def _language_pointer(pack_name: str) -> Any:
    if pack_name == "python":
        return tree_sitter_python.language()
    if pack_name == "typescript":
        return tree_sitter_typescript.language_typescript()
    if pack_name == "tsx":
        return tree_sitter_typescript.language_tsx()
    if pack_name == "javascript":
        return tree_sitter_javascript.language()
    raise KeyError(f"unknown Tree-sitter pack: {pack_name!r}")


def _load_query_source(pack_name: str) -> str:
    filename = PACK_QUERY_FILE[pack_name]
    resource = importlib.resources.files("oracle_gate.queries").joinpath(filename)
    return resource.read_text(encoding="utf-8")


@functools.lru_cache(maxsize=8)
def load_pack(pack_name: str) -> LanguagePack:
    language = tree_sitter.Language(_language_pointer(pack_name))
    query_source = _load_query_source(pack_name)
    query = tree_sitter.Query(language, query_source)
    family = "python" if pack_name == "python" else "js_ts"
    return LanguagePack(
        name=pack_name,
        family=family,
        language=language,
        query=query,
        query_source=query_source,
    )


def parse_blob(
    pack_name: str, blob: bytes
) -> tuple[LanguagePack, tree_sitter.Tree | None, list[ParseErrorNode]]:
    """Parse raw Git blob bytes fail-closed without executing untrusted code."""

    pack = load_pack(pack_name)
    if b"\x00" in blob:
        return (
            pack,
            None,
            [
                ParseErrorNode(
                    kind="DECODE_ERROR",
                    start_line=1,
                    end_line=max(1, blob.count(b"\n") + 1),
                    start_byte=0,
                    end_byte=len(blob),
                    snippet="nul_byte",
                )
            ],
        )
    try:
        blob.decode("utf-8")
    except UnicodeDecodeError:
        return (
            pack,
            None,
            [
                ParseErrorNode(
                    kind="DECODE_ERROR",
                    start_line=1,
                    end_line=max(1, blob.count(b"\n") + 1),
                    start_byte=0,
                    end_byte=len(blob),
                    snippet="invalid_utf8",
                )
            ],
        )

    parser = tree_sitter.Parser(pack.language)
    tree = parser.parse(blob)
    errors = collect_parse_errors(tree, blob)
    return pack, tree, errors


def collect_parse_errors(
    tree: tree_sitter.Tree, source_bytes: bytes
) -> list[ParseErrorNode]:
    """Iteratively collect every Tree-sitter ``ERROR`` and ``MISSING`` node."""

    root = tree.root_node
    if not root.has_error:
        return []

    errors: list[ParseErrorNode] = []
    cursor = root.walk()
    reached_root = False
    while not reached_root:
        node = cursor.node
        descend = True
        if node is not None and (node.is_error or node.type == "ERROR"):
            snippet = _collapse_snippet(source_bytes[node.start_byte : node.end_byte])
            errors.append(
                ParseErrorNode(
                    kind="ERROR",
                    start_line=node.start_point.row + 1,
                    end_line=node.end_point.row + 1,
                    start_byte=node.start_byte,
                    end_byte=node.end_byte,
                    snippet=snippet or "syntax_error",
                )
            )
            descend = False
        elif node is not None and node.is_missing:
            errors.append(
                ParseErrorNode(
                    kind="MISSING",
                    start_line=node.start_point.row + 1,
                    end_line=node.end_point.row + 1,
                    start_byte=node.start_byte,
                    end_byte=node.end_byte,
                    snippet=f"missing:{node.type}",
                )
            )
            descend = False

        if descend and cursor.goto_first_child():
            continue
        if cursor.goto_next_sibling():
            continue
        while True:
            if not cursor.goto_parent():
                reached_root = True
                break
            if cursor.goto_next_sibling():
                break

    if not errors:
        # Defensive fail-closed fallback if root_node.has_error is set without
        # an explicit ERROR/MISSING leaf.
        errors.append(
            ParseErrorNode(
                kind="ERROR",
                start_line=1,
                end_line=max(1, source_bytes.count(b"\n") + 1),
                start_byte=0,
                end_byte=len(source_bytes),
                snippet="syntax_error",
            )
        )
    return errors


def run_query_captures(
    pack: LanguagePack, root: tree_sitter.Node
) -> dict[str, list[tree_sitter.Node]]:
    """Execute the pack's compiled ``.scm`` query against ``root``."""

    cursor = tree_sitter.QueryCursor(pack.query)
    raw = cursor.captures(root)
    return {name: list(nodes) for name, nodes in raw.items()}


def _collapse_snippet(data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    return " ".join(text.split())[:64]


def verify_offline_packs() -> dict[str, int]:
    """Verify every v1.0 grammar and ``.scm`` query pack loads and runs offline."""

    samples = {
        "python": b"def test_ok():\n    assert value == 1\n",
        "typescript": b"it('ok', () => { expect(value).toBe(1); });\n",
        "tsx": b"it('ok', () => { const el = <div />; expect(el).toBeDefined(); });\n",
        "javascript": b"test('ok', () => { expect(value).toBe(1); });\n",
    }
    summary: dict[str, int] = {}
    for pack_name, sample in samples.items():
        pack, tree, errors = parse_blob(pack_name, sample)
        if tree is None or errors:
            raise RuntimeError(f"pack {pack_name!r} failed offline self-check: {errors}")
        captures = run_query_captures(pack, tree.root_node)
        summary[pack_name] = sum(len(nodes) for nodes in captures.values())
    return summary
