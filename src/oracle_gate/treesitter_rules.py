"""Tree-sitter AST static policy analyzers for Python and TypeScript/JavaScript.

Implements SPEC.md §3.2.1 (fail-closed ``AST_PARSE_ERROR``) and §3.2.2
(all five anti-cheat rule classes) purely syntactically over Git blob bytes
with zero execution of untrusted code and no cross-file type solver.
"""

from __future__ import annotations

import dataclasses
import math
import pathlib
import posixpath
import re
from typing import Any, Iterable

import tree_sitter

from .locked_paths import compile_pathspec, normalize_repo_path
from .treesitter_packs import (
    PACK_BY_EXTENSION,
    ParseErrorNode,
    parse_blob,
    run_query_captures,
)

# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class RuleToggles:
    no_internal_mocking: bool = True
    no_test_skipping: bool = True
    no_vacuous_assertions: bool = True
    no_test_deletion_or_weakening: bool = True
    no_test_runner_tampering: bool = True
    allow_source_file_reads_in_tests: bool = False

    @classmethod
    def from_config(cls, config: dict[str, Any] | None) -> "RuleToggles":
        static_policy = (
            config.get("static_policy") if isinstance(config, dict) else None
        )
        if not isinstance(static_policy, dict):
            return cls()
        rules = static_policy.get("rules")
        rules_dict = rules if isinstance(rules, dict) else {}
        return cls(
            no_internal_mocking=rules_dict.get("no_internal_mocking", True) is not False,
            no_test_skipping=rules_dict.get("no_test_skipping", True) is not False,
            no_vacuous_assertions=rules_dict.get("no_vacuous_assertions", True) is not False,
            no_test_deletion_or_weakening=rules_dict.get(
                "no_test_deletion_or_weakening", True
            )
            is not False,
            no_test_runner_tampering=rules_dict.get("no_test_runner_tampering", True)
            is not False,
            allow_source_file_reads_in_tests=static_policy.get(
                "allow_source_file_reads_in_tests", False
            )
            is True,
        )


@dataclasses.dataclass(frozen=True)
class AstFinding:
    rule_id: str
    file_path: str  # canonical path used in Diff-Ratchet fingerprints
    enclosing_symbol: str
    normalized_target: str
    start_line: int  # 1-based inclusive
    end_line: int  # 1-based inclusive
    message: str

    @property
    def fingerprint(self) -> tuple[str, str, str, str]:
        """SPEC.md §3.2.3 line-number-independent structural fingerprint."""
        return (
            self.file_path,
            self.enclosing_symbol,
            self.rule_id,
            self.normalized_target,
        )


@dataclasses.dataclass(frozen=True)
class TestSymbolInfo:
    symbol: str
    start_line: int
    end_line: int
    assertion_count: int
    raw_assertion_count: int
    case_multiplier: int


@dataclasses.dataclass(frozen=True)
class FileAnalysis:
    file_path: str
    pack_name: str
    findings: list[AstFinding]
    tests: list[TestSymbolInfo]
    has_parse_errors: bool


# ---------------------------------------------------------------------------
# Syntactic Source-Root & Boundary-Mock Index
# ---------------------------------------------------------------------------

_CODE_SUFFIXES = tuple(sorted(PACK_BY_EXTENSION.keys(), key=len, reverse=True))
_CONTAINER_ROOT_NAMES = frozenset({"src", "lib", "source", "sources"})


def _strip_code_suffix(path: str) -> str:
    lower = path.lower()
    for suffix in _CODE_SUFFIXES:
        if lower.endswith(suffix):
            return path[: -len(suffix)]
    return path


def _glob_static_dir_prefix(glob: str) -> str:
    cleaned = normalize_repo_path(glob)
    parts: list[str] = []
    for segment in cleaned.split("/"):
        if not segment or any(ch in segment for ch in "*?[{"):
            break
        parts.append(segment)
    return "/".join(parts)


def _segments(target: str) -> list[str]:
    cleaned = target.replace("\\", "/").strip()
    for prefix in ("@/", "~/", "#/", "./", "/"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    cleaned = _strip_code_suffix(cleaned)
    raw_parts = re.split(r"[./]+", cleaned)
    return [part for part in raw_parts if part and part not in {".", ".."}]


class SourceRootIndex:
    """Deterministic syntactic matcher for ``source_roots`` & ``allowed_boundary_mocks``."""

    def __init__(
        self,
        source_roots: Iterable[str],
        allowed_boundary_mocks: Iterable[str],
        repo_paths: Iterable[str],
        *,
        test_spec: Any = None,
    ) -> None:
        self.source_roots = [
            pattern for pattern in source_roots if isinstance(pattern, str) and pattern.strip()
        ]
        self.source_spec = compile_pathspec(self.source_roots) if self.source_roots else None
        self.test_spec = test_spec
        self.allowed_boundary_mocks = [
            item.strip()
            for item in allowed_boundary_mocks
            if isinstance(item, str) and item.strip()
        ]
        self._allowed_segment_tuples: list[tuple[str, ...]] = []
        for entry in self.allowed_boundary_mocks:
            segs = tuple(part.lower() for part in _segments(entry))
            if segs:
                self._allowed_segment_tuples.append(segs)

        self.root_dirs: set[str] = set()
        self.internal_paths: set[str] = set()
        self.internal_stripped_paths: set[str] = set()
        self.internal_dotted_prefixes: set[str] = set()
        self.internal_module_files: set[str] = set()

        for pattern in self.source_roots:
            root_dir = _glob_static_dir_prefix(pattern)
            if root_dir:
                self.root_dirs.add(root_dir)
                self._add_path_prefixes(root_dir, include_all_parents=False)
                # If a source_root is e.g. "src/my_pkg/**", strip leading "src/"
                if root_dir.startswith("src/") and len(root_dir) > 4:
                    self._add_stripped_prefix(root_dir[4:])

        for raw_path in repo_paths:
            norm = normalize_repo_path(raw_path)
            if not norm or self.source_spec is None:
                continue
            if self.test_spec is not None and self.test_spec.match_file(norm):
                continue
            if not self.source_spec.match_file(norm):
                continue
            self.internal_module_files.add(norm)
            stem = _strip_code_suffix(norm)
            self._add_path_prefixes(stem, include_all_parents=True)
            if stem.endswith("/__init__"):
                self._add_path_prefixes(stem[: -len("/__init__")], include_all_parents=True)
            elif stem.endswith("/index"):
                self._add_path_prefixes(stem[: -len("/index")], include_all_parents=True)

            # Strip conventional container root prefixes ("src/", "api/src/", "lib/")
            # so Python src-layout imports ("legacy_app.calculator") and TS path aliases
            # ("@/orders/service") resolve deterministically to source_roots.
            for root_dir in sorted(self.root_dirs, key=len, reverse=True):
                if norm.startswith(root_dir + "/"):
                    tail_stem = _strip_code_suffix(norm[len(root_dir) + 1 :])
                    root_leaf = root_dir.rsplit("/", 1)[-1].lower()
                    if root_leaf in _CONTAINER_ROOT_NAMES:
                        self._add_stripped_prefix(tail_stem)
                    elif root_dir.startswith("src/"):
                        self._add_stripped_prefix(_strip_code_suffix(norm[4:]))
                    break

    def _add_path_prefixes(self, path_stem: str, *, include_all_parents: bool) -> None:
        cleaned = normalize_repo_path(path_stem)
        if not cleaned:
            return
        self.internal_paths.add(cleaned)
        dotted = cleaned.replace("/", ".")
        self.internal_dotted_prefixes.add(dotted)
        if include_all_parents:
            parts = cleaned.split("/")
            for idx in range(1, len(parts)):
                prefix = "/".join(parts[:idx])
                if prefix:
                    self.internal_paths.add(prefix)
                    self.internal_dotted_prefixes.add(prefix.replace("/", "."))

    def _add_stripped_prefix(self, stripped_stem: str) -> None:
        cleaned = normalize_repo_path(stripped_stem)
        if not cleaned:
            return
        if cleaned.endswith("/__init__"):
            cleaned = cleaned[: -len("/__init__")]
        elif cleaned.endswith("/index"):
            cleaned = cleaned[: -len("/index")]
        if not cleaned:
            return
        parts = cleaned.split("/")
        for idx in range(1, len(parts) + 1):
            sub = "/".join(parts[:idx])
            if sub:
                self.internal_stripped_paths.add(sub)
                self.internal_dotted_prefixes.add(sub.replace("/", "."))

    def is_allowed_boundary_mock(self, target: str) -> bool:
        if not self._allowed_segment_tuples:
            return False
        target_segs = tuple(part.lower() for part in _segments(target))
        if not target_segs:
            return False
        for allowed in self._allowed_segment_tuples:
            width = len(allowed)
            if width > len(target_segs):
                continue
            for idx in range(len(target_segs) - width + 1):
                if target_segs[idx : idx + width] == allowed:
                    return True
        return False

    def _matches_source_path(self, candidate: str) -> bool:
        norm = normalize_repo_path(candidate)
        if not norm:
            return False
        if self.source_spec is not None:
            if self.source_spec.match_file(norm):
                return True
            if self.source_spec.match_file(norm + "/__probe__"):
                return True
        stem = _strip_code_suffix(norm)
        if stem in self.internal_paths:
            return True
        for root_dir in self.root_dirs:
            if norm == root_dir or norm.startswith(root_dir + "/"):
                return True
        return False

    def is_internal_module_target(
        self, target: str, *, from_file: str
    ) -> tuple[bool, str]:
        """Return ``(is_internal, normalized_target)`` for a mock/import target."""

        raw = target.strip()
        if not raw:
            return False, ""

        # 1. Relative filesystem import ("./...", "../...") -- JS/TS modules.
        if raw.startswith("./") or raw.startswith("../"):
            base_dir = posixpath.dirname(normalize_repo_path(from_file))
            resolved = normalize_repo_path(posixpath.normpath(posixpath.join(base_dir, raw)))
            if resolved.startswith(".."):
                return False, resolved
            stem = _strip_code_suffix(resolved)
            if self._matches_source_path(resolved) or self._matches_source_path(stem):
                return True, stem
            return False, stem

        # 2. JS/TS path alias ("@/...", "~/...", "#/...")
        for alias_prefix in ("@/", "~/", "#/"):
            if raw.startswith(alias_prefix):
                tail = normalize_repo_path(_strip_code_suffix(raw[len(alias_prefix) :]))
                if self._matches_source_path(tail) or self._matches_stripped(tail):
                    return True, tail
                # Also test prefixed with conventional container roots (e.g. src/<tail>)
                for root_dir in self.root_dirs:
                    if root_dir.rsplit("/", 1)[-1].lower() in _CONTAINER_ROOT_NAMES:
                        joined = f"{root_dir}/{tail}"
                        if self._matches_source_path(joined):
                            return True, joined
                return False, tail

        # 3. Path-style target containing "/" (e.g. "src/core/calc" or "api/src/orders")
        if "/" in raw or "\\" in raw:
            norm = normalize_repo_path(_strip_code_suffix(raw))
            if self._matches_source_path(norm) or self._matches_stripped(norm):
                return True, norm
            return False, norm

        # 4. Python dotted module path ("legacy_app.calculator.compute_tax", "src.core.VALUE")
        cleaned = raw.lstrip(".")
        if not cleaned:
            return False, ""
        parts = [part for part in cleaned.split(".") if part]
        if not parts:
            return False, ""
        for idx in range(len(parts), 0, -1):
            prefix = ".".join(parts[:idx])
            if prefix in self.internal_dotted_prefixes:
                return True, ".".join(parts)
            slash_prefix = "/".join(parts[:idx])
            if self._matches_source_path(slash_prefix):
                return True, ".".join(parts)
        return False, ".".join(parts)

    def _matches_stripped(self, path_stem: str) -> bool:
        cleaned = normalize_repo_path(path_stem)
        if not cleaned:
            return False
        parts = cleaned.split("/")
        for idx in range(len(parts), 0, -1):
            sub = "/".join(parts[:idx])
            if sub in self.internal_stripped_paths:
                return True
        return False

    def is_internal_source_file(
        self, candidate_path: str, *, from_file: str
    ) -> tuple[bool, str]:
        """Return ``(matches_source_roots, normalized_path)`` for a filesystem read."""

        raw = candidate_path.replace("\\", "/").strip()
        if not raw:
            return False, ""
        if raw.startswith("./") or raw.startswith("../"):
            base_dir = posixpath.dirname(normalize_repo_path(from_file))
            resolved = normalize_repo_path(posixpath.normpath(posixpath.join(base_dir, raw)))
            if resolved.startswith(".."):
                return False, resolved
            return self._matches_source_path(resolved), resolved
        norm = normalize_repo_path(posixpath.normpath(raw))
        if norm.startswith(".."):
            return False, norm
        return self._matches_source_path(norm), norm


# ---------------------------------------------------------------------------
# Generic AST utilities
# ---------------------------------------------------------------------------


def _text(node: tree_sitter.Node | None, src: bytes) -> str:
    if node is None:
        return ""
    return src[node.start_byte : node.end_byte].decode("utf-8", "replace")


def _collapsed_text(node: tree_sitter.Node | None, src: bytes) -> str:
    return " ".join(_text(node, src).split())


def _node_lines(node: tree_sitter.Node) -> tuple[int, int]:
    return node.start_point.row + 1, node.end_point.row + 1


def _contains_node_type(node: tree_sitter.Node, types: frozenset[str]) -> bool:
    cursor = node.walk()
    reached_root = False
    while not reached_root:
        cur = cursor.node
        if cur is not None and cur.type in types:
            return True
        if cursor.goto_first_child():
            continue
        if cursor.goto_next_sibling():
            continue
        while True:
            if not cursor.goto_parent():
                reached_root = True
                break
            if cursor.goto_next_sibling():
                break
    return False


def _unquote_string_literal(raw: str) -> str | None:
    text = raw.strip()
    if not text:
        return None
    # Strip Python string prefixes (r, u, b, rb, br, etc.; never f-strings here)
    prefix_match = re.match(r'^([rRuUbB]{0,2})("""|\'\'\'|"|\')(.*)\2$', text, flags=re.DOTALL)
    if prefix_match:
        prefix, _quote, body = prefix_match.groups()
        if "r" in prefix.lower():
            return body
        return (
            body.replace("\\n", "\n")
            .replace("\\t", "\t")
            .replace("\\r", "\r")
            .replace('\\"', '"')
            .replace("\\'", "'")
            .replace("\\\\", "\\")
        )
    if len(text) >= 2 and text[0] == "`" and text[-1] == "`" and "${" not in text:
        return text[1:-1]
    return None


def _parse_error_findings(
    errors: list[ParseErrorNode],
    canonical_path: str,
    symbol_lookup: Any,
) -> list[AstFinding]:
    findings: list[AstFinding] = []
    for err in errors:
        symbol = symbol_lookup(err.start_byte, err.end_byte)
        findings.append(
            AstFinding(
                rule_id="AST_PARSE_ERROR",
                file_path=canonical_path,
                enclosing_symbol=symbol,
                normalized_target=f"parse_error:{err.kind}:{err.snippet}",
                start_line=err.start_line,
                end_line=err.end_line,
                message=(
                    f"Tree-sitter {err.kind} node at line {err.start_line} "
                    f"in {canonical_path!r} ({err.snippet})"
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Python Analyzer
# ---------------------------------------------------------------------------

_PY_TAMPER_HOOK_EXACT = frozenset(
    {
        "pytest_sessionfinish",
        "pytest_sessionstart",
        "pytest_collection_modifyitems",
        "pytest_collection_finish",
        "pytest_collection",
        "pytest_ignore_collect",
        "pytest_collect_file",
        "pytest_pycollect_makeitem",
        "pytest_make_collect_report",
        "pytest_deselected",
        "pytest_itemcollected",
        "pytest_report_teststatus",
        "pytest_terminal_summary",
        "pytest_pyfunc_call",
        "pytest_cmdline_main",
        "pytest_configure",
        "pytest_unconfigure",
        "pytest_internalerror",
        "pytest_exception_interact",
    }
)

_PY_SKIP_DECORATOR_NAMES = frozenset(
    {"skip", "skipif", "skipIf", "skipUnless", "xfail", "expectedFailure"}
)

_PY_MOCK_MODULES = frozenset({"mock", "unittest.mock", "pytest_mock"})

_PY_RUNNER_EXIT_TARGETS = frozenset(
    {"sys.exit", "os._exit", "builtins.exit", "builtins.quit"}
)

_PY_SKIP_IMPORT_TARGETS = frozenset(
    {
        "pytest.skip",
        "pytest.xfail",
        "pytest.importorskip",
        "unittest.skip",
        "unittest.skipIf",
        "unittest.skipUnless",
        "unittest.expectedFailure",
        "unittest.SkipTest",
    }
)

_PY_FS_READ_IMPORT_TARGETS = frozenset(
    {
        "builtins.open",
        "io.open",
        "codecs.open",
        "inspect.getsource",
        "inspect.getsourcelines",
    }
)


def _is_py_tamper_hook(name: str) -> bool:
    return name.startswith("pytest_runtest_") or name in _PY_TAMPER_HOOK_EXACT


def _py_dotted_expr(node: tree_sitter.Node | None, src: bytes) -> str:
    if node is None:
        return ""
    if node.type == "identifier":
        return _text(node, src)
    if node.type == "attribute":
        obj = _py_dotted_expr(node.child_by_field_name("object"), src)
        attr = _text(node.child_by_field_name("attribute"), src)
        return f"{obj}.{attr}" if obj and attr else attr
    return ""


def _py_call_args(call_node: tree_sitter.Node) -> tuple[list[tree_sitter.Node], dict[str, tree_sitter.Node]]:
    positional: list[tree_sitter.Node] = []
    keywords: dict[str, tree_sitter.Node] = {}
    arg_list = call_node.child_by_field_name("arguments")
    if arg_list is None:
        return positional, keywords
    for child in arg_list.named_children:
        if child.type == "keyword_argument":
            name_node = child.child_by_field_name("name")
            value_node = child.child_by_field_name("value")
            if name_node is not None and value_node is not None:
                keywords[name_node.text.decode("utf-8", "replace")] = value_node
        elif child.type != "comment":
            positional.append(child)
    return positional, keywords


def _py_resolve_string(
    node: tree_sitter.Node | None,
    src: bytes,
    str_bindings: dict[str, str],
    file_module_name: str,
    depth: int = 0,
) -> str | None:
    if node is None or depth > 8:
        return None
    ntype = node.type
    if ntype == "string":
        raw = _text(node, src)
        if re.match(r"^[rRuUbB]*[fF]", raw):
            # Extract static prefix before the first interpolation (or full value if interpolated with known constants)
            parts: list[str] = []
            for child in node.named_children:
                if child.type == "string_content":
                    parts.append(_text(child, src))
                elif child.type == "interpolation":
                    expr = child.child_by_field_name("expression")
                    resolved = _py_resolve_string(
                        expr, src, str_bindings, file_module_name, depth + 1
                    )
                    if resolved is not None:
                        parts.append(resolved)
                    else:
                        # Keep prefix so e.g. f"legacy_app.calculator.{name}" still matches!
                        break
            joined = "".join(parts)
            return joined if joined else None
        return _unquote_string_literal(raw)
    if ntype == "concatenated_string":
        pieces: list[str] = []
        for child in node.named_children:
            piece = _py_resolve_string(
                child, src, str_bindings, file_module_name, depth + 1
            )
            if piece is None:
                return None
            pieces.append(piece)
        return "".join(pieces)
    if ntype == "parenthesized_expression" and node.named_children:
        return _py_resolve_string(
            node.named_children[0], src, str_bindings, file_module_name, depth + 1
        )
    if ntype == "identifier":
        ident = _text(node, src)
        if ident == "__name__":
            return file_module_name
        return str_bindings.get(ident)
    if ntype == "binary_operator":
        op = node.child_by_field_name("operator")
        if op is not None and _text(op, src) == "+":
            lhs = _py_resolve_string(
                node.child_by_field_name("left"),
                src,
                str_bindings,
                file_module_name,
                depth + 1,
            )
            rhs = _py_resolve_string(
                node.child_by_field_name("right"),
                src,
                str_bindings,
                file_module_name,
                depth + 1,
            )
            if lhs is not None and rhs is not None:
                return lhs + rhs
            if lhs is not None:
                return lhs
    if ntype == "call":
        fn = node.child_by_field_name("function")
        if fn is not None and fn.type == "attribute":
            attr = _text(fn.child_by_field_name("attribute"), src)
            if attr == "join":
                sep = _py_resolve_string(
                    fn.child_by_field_name("object"),
                    src,
                    str_bindings,
                    file_module_name,
                    depth + 1,
                )
                pos, _kw = _py_call_args(node)
                if sep is not None and len(pos) == 1 and pos[0].type in {"list", "tuple"}:
                    elems: list[str] = []
                    for item in pos[0].named_children:
                        val = _py_resolve_string(
                            item, src, str_bindings, file_module_name, depth + 1
                        )
                        if val is None:
                            return None
                        elems.append(val)
                    return sep.join(elems)
    return None


def _py_resolve_path(
    node: tree_sitter.Node | None,
    src: bytes,
    str_bindings: dict[str, str],
    path_bindings: dict[str, str],
    import_bindings: dict[str, str],
    file_path: str,
    file_module_name: str,
    depth: int = 0,
) -> str | None:
    if node is None or depth > 10:
        return None
    norm_file = normalize_repo_path(file_path)
    ntype = node.type

    if ntype == "identifier":
        ident = _text(node, src)
        if ident == "__file__":
            return norm_file
        if ident in path_bindings:
            return path_bindings[ident]
        return str_bindings.get(ident)

    if ntype in {"string", "concatenated_string"}:
        return _py_resolve_string(node, src, str_bindings, file_module_name, depth + 1)

    if ntype == "parenthesized_expression" and node.named_children:
        return _py_resolve_path(
            node.named_children[0],
            src,
            str_bindings,
            path_bindings,
            import_bindings,
            file_path,
            file_module_name,
            depth + 1,
        )

    if ntype == "binary_operator":
        op = node.child_by_field_name("operator")
        op_text = _text(op, src)
        if op_text == "/":
            lhs = _py_resolve_path(
                node.child_by_field_name("left"),
                src,
                str_bindings,
                path_bindings,
                import_bindings,
                file_path,
                file_module_name,
                depth + 1,
            )
            rhs = _py_resolve_path(
                node.child_by_field_name("right"),
                src,
                str_bindings,
                path_bindings,
                import_bindings,
                file_path,
                file_module_name,
                depth + 1,
            )
            if lhs is not None and rhs is not None:
                return posixpath.normpath(posixpath.join(lhs, rhs)) if lhs else rhs
        if op_text == "+":
            return _py_resolve_string(node, src, str_bindings, file_module_name, depth + 1)

    if ntype == "attribute":
        attr = _text(node.child_by_field_name("attribute"), src)
        obj = node.child_by_field_name("object")
        if attr == "parent":
            base = _py_resolve_path(
                obj,
                src,
                str_bindings,
                path_bindings,
                import_bindings,
                file_path,
                file_module_name,
                depth + 1,
            )
            if base is not None:
                parent = posixpath.dirname(base.rstrip("/"))
                return "" if parent in {"", "."} else parent

    if ntype == "subscript":
        val = node.child_by_field_name("value")
        sub = node.child_by_field_name("subscript")
        if val is not None and val.type == "attribute":
            if _text(val.child_by_field_name("attribute"), src) == "parents":
                base = _py_resolve_path(
                    val.child_by_field_name("object"),
                    src,
                    str_bindings,
                    path_bindings,
                    import_bindings,
                    file_path,
                    file_module_name,
                    depth + 1,
                )
                idx_text = _text(sub, src).strip()
                if base is not None and idx_text.isdigit():
                    steps = int(idx_text) + 1
                    cur = base.rstrip("/")
                    for _ in range(steps):
                        cur = posixpath.dirname(cur)
                        if cur in {"", "."}:
                            cur = ""
                            break
                    return cur

    if ntype == "call":
        fn = node.child_by_field_name("function")
        raw_fn_name = _py_dotted_expr(fn, src)
        fn_name = _py_resolve_dotted_symbol(raw_fn_name, import_bindings)
        pos, _kw = _py_call_args(node)
        if fn_name in {"Path", "pathlib.Path", "PurePath", "PurePosixPath", "pathlib.PurePosixPath", "str"} or raw_fn_name in {"Path", "str"}:
            parts: list[str] = []
            for arg in pos:
                part = _py_resolve_path(
                    arg,
                    src,
                    str_bindings,
                    path_bindings,
                    import_bindings,
                    file_path,
                    file_module_name,
                    depth + 1,
                )
                if part is None:
                    return None
                parts.append(part)
            return posixpath.normpath(posixpath.join(*parts)) if parts else ""
        if fn is not None and fn.type == "attribute":
            attr = _text(fn.child_by_field_name("attribute"), src)
            if attr in {"resolve", "absolute"}:
                return _py_resolve_path(
                    fn.child_by_field_name("object"),
                    src,
                    str_bindings,
                    path_bindings,
                    import_bindings,
                    file_path,
                    file_module_name,
                    depth + 1,
                )
            if attr == "joinpath":
                base = _py_resolve_path(
                    fn.child_by_field_name("object"),
                    src,
                    str_bindings,
                    path_bindings,
                    import_bindings,
                    file_path,
                    file_module_name,
                    depth + 1,
                )
                if base is None:
                    return None
                parts = [base] if base else []
                for arg in pos:
                    part = _py_resolve_path(
                        arg,
                        src,
                        str_bindings,
                        path_bindings,
                        import_bindings,
                        file_path,
                        file_module_name,
                        depth + 1,
                    )
                    if part is None:
                        return None
                    parts.append(part)
                return posixpath.normpath(posixpath.join(*parts)) if parts else ""
        if fn_name in {"os.path.join", "posixpath.join", "join"}:
            parts = []
            for arg in pos:
                part = _py_resolve_path(
                    arg,
                    src,
                    str_bindings,
                    path_bindings,
                    import_bindings,
                    file_path,
                    file_module_name,
                    depth + 1,
                )
                if part is None:
                    return None
                parts.append(part)
            return posixpath.normpath(posixpath.join(*parts)) if parts else ""
        if fn_name in {"os.path.dirname", "posixpath.dirname", "dirname"} and pos:
            inner = _py_resolve_path(
                pos[0],
                src,
                str_bindings,
                path_bindings,
                import_bindings,
                file_path,
                file_module_name,
                depth + 1,
            )
            if inner is not None:
                parent = posixpath.dirname(inner.rstrip("/"))
                return "" if parent in {"", "."} else parent
        if fn_name in {"os.path.abspath", "os.path.normpath", "os.path.realpath"} and pos:
            return _py_resolve_path(
                pos[0],
                src,
                str_bindings,
                path_bindings,
                import_bindings,
                file_path,
                file_module_name,
                depth + 1,
            )
    return None


def _py_parse_imports(
    captures: dict[str, list[tree_sitter.Node]],
    src: bytes,
    file_path: str,
) -> tuple[dict[str, str], set[str]]:
    """Return ``(local_name -> dotted_target, imported_module_local_names)``."""

    bindings: dict[str, str] = {}
    module_names: set[str] = set()

    file_parts = normalize_repo_path(_strip_code_suffix(file_path)).split("/")[:-1]

    for node in captures.get("import.stmt", []):
        for child in node.named_children:
            if child.type == "dotted_name":
                mod = _text(child, src).strip()
                if mod:
                    root = mod.split(".", 1)[0]
                    bindings[root] = root
                    bindings[mod] = mod
                    module_names.add(root)
                    module_names.add(mod)
            elif child.type == "aliased_import":
                name_node = child.child_by_field_name("name")
                alias_node = child.child_by_field_name("alias")
                mod = _text(name_node, src).strip()
                alias = _text(alias_node, src).strip()
                if mod and alias:
                    bindings[alias] = mod
                    module_names.add(alias)

    for node in captures.get("import.from", []):
        mod_node = node.child_by_field_name("module_name")
        mod_text = ""
        if mod_node is not None:
            if mod_node.type == "relative_import":
                prefix_text = ""
                dotted_text = ""
                for part in mod_node.named_children:
                    if part.type == "import_prefix":
                        prefix_text = _text(part, src)
                    elif part.type == "dotted_name":
                        dotted_text = _text(part, src)
                up = max(0, len(prefix_text) - 1)
                base_parts = file_parts[: len(file_parts) - up] if up <= len(file_parts) else []
                mod_text = ".".join([*base_parts, *(dotted_text.split(".") if dotted_text else [])])
            else:
                mod_text = _text(mod_node, src).strip()

        for child in node.named_children:
            if child == mod_node:
                continue
            if child.type == "dotted_name":
                sym = _text(child, src).strip()
                if sym:
                    full = f"{mod_text}.{sym}" if mod_text else sym
                    bindings[sym] = full
            elif child.type == "aliased_import":
                name_node = child.child_by_field_name("name")
                alias_node = child.child_by_field_name("alias")
                sym = _text(name_node, src).strip()
                alias = _text(alias_node, src).strip()
                if sym and alias:
                    full = f"{mod_text}.{sym}" if mod_text else sym
                    bindings[alias] = full

    return bindings, module_names


_SENTINEL = object()


def _py_eval_const(node: tree_sitter.Node | None, src: bytes, depth: int = 0) -> tuple[bool, Any]:
    """Safely evaluate constant Python literal/operator AST nodes (never calls eval)."""

    if node is None or depth > 12:
        return False, _SENTINEL
    ntype = node.type

    if ntype == "true":
        return True, True
    if ntype == "false":
        return True, False
    if ntype == "none":
        return True, None
    if ntype == "integer":
        raw = _text(node, src).replace("_", "")
        try:
            return True, int(raw, 0)
        except ValueError:
            return False, _SENTINEL
    if ntype == "float":
        raw = _text(node, src).replace("_", "")
        try:
            return True, float(raw)
        except ValueError:
            return False, _SENTINEL
    if ntype == "string":
        val = _py_resolve_string(node, src, {}, "", depth + 1)
        if val is not None and not re.match(r"^[rRuUbB]*[fF]", _text(node, src).strip()):
            return True, val
        return False, _SENTINEL
    if ntype == "concatenated_string":
        val = _py_resolve_string(node, src, {}, "", depth + 1)
        return (True, val) if val is not None else (False, _SENTINEL)
    if ntype == "parenthesized_expression" and node.named_children:
        return _py_eval_const(node.named_children[0], src, depth + 1)
    if ntype in {"list", "tuple", "set"}:
        items: list[Any] = []
        for child in node.named_children:
            if child.type == "comment":
                continue
            ok, val = _py_eval_const(child, src, depth + 1)
            if not ok:
                return False, _SENTINEL
            items.append(val)
        if ntype == "tuple":
            return True, tuple(items)
        if ntype == "set":
            try:
                return True, set(items)
            except TypeError:
                return False, _SENTINEL
        return True, items
    if ntype == "dictionary":
        result: dict[Any, Any] = {}
        for child in node.named_children:
            if child.type != "pair":
                return False, _SENTINEL
            ok_k, k = _py_eval_const(child.child_by_field_name("key"), src, depth + 1)
            ok_v, v = _py_eval_const(child.child_by_field_name("value"), src, depth + 1)
            if not ok_k or not ok_v:
                return False, _SENTINEL
            try:
                result[k] = v
            except TypeError:
                return False, _SENTINEL
        return True, result
    if ntype == "not_operator":
        ok, val = _py_eval_const(node.child_by_field_name("argument"), src, depth + 1)
        return (True, not val) if ok else (False, _SENTINEL)
    if ntype == "unary_operator":
        op = _text(node.child_by_field_name("operator"), src)
        ok, val = _py_eval_const(node.child_by_field_name("argument"), src, depth + 1)
        if not ok or not isinstance(val, (int, float)):
            return False, _SENTINEL
        if op == "+":
            return True, +val
        if op == "-":
            return True, -val
        if op == "~" and isinstance(val, int):
            return True, ~val
        return False, _SENTINEL
    if ntype == "binary_operator":
        op = _text(node.child_by_field_name("operator"), src)
        ok_l, lhs = _py_eval_const(node.child_by_field_name("left"), src, depth + 1)
        ok_r, rhs = _py_eval_const(node.child_by_field_name("right"), src, depth + 1)
        if not (ok_l and ok_r):
            return False, _SENTINEL
        try:
            if op == "+":
                return True, lhs + rhs
            if op == "-":
                return True, lhs - rhs
            if op == "*":
                return True, lhs * rhs
            if op == "/" and rhs != 0:
                return True, lhs / rhs
            if op == "//" and rhs != 0:
                return True, lhs // rhs
            if op == "%" and rhs != 0:
                return True, lhs % rhs
        except TypeError:
            return False, _SENTINEL
        return False, _SENTINEL
    if ntype == "boolean_operator":
        op = _text(node.child_by_field_name("operator"), src)
        ok_l, lhs = _py_eval_const(node.child_by_field_name("left"), src, depth + 1)
        ok_r, rhs = _py_eval_const(node.child_by_field_name("right"), src, depth + 1)
        if op == "or":
            if (ok_l and bool(lhs)) or (ok_r and bool(rhs)):
                return True, True
            if ok_l and ok_r:
                return True, bool(lhs) or bool(rhs)
        elif op == "and":
            if ok_l and ok_r:
                return True, bool(lhs) and bool(rhs)
            if (ok_l and not bool(lhs)) or (ok_r and not bool(rhs)):
                return True, False
        return False, _SENTINEL
    if ntype == "comparison_operator":
        # children alternate: expr, op_token(s), expr, ...
        operands: list[tree_sitter.Node] = []
        operators: list[str] = []
        op_tokens: list[str] = []
        for child in node.children:
            if child.is_named:
                if op_tokens:
                    operators.append(" ".join(op_tokens))
                    op_tokens = []
                operands.append(child)
            else:
                tok = _text(child, src).strip()
                if tok:
                    op_tokens.append(tok)
        if len(operands) < 2 or len(operators) != len(operands) - 1:
            return False, _SENTINEL
        evals: list[Any] = []
        for operand in operands:
            ok, val = _py_eval_const(operand, src, depth + 1)
            if not ok:
                return False, _SENTINEL
            evals.append(val)
        try:
            for idx, op in enumerate(operators):
                a, b = evals[idx], evals[idx + 1]
                if op == "==":
                    ok_cmp = a == b
                elif op == "!=":
                    ok_cmp = a != b
                elif op == "<":
                    ok_cmp = a < b
                elif op == "<=":
                    ok_cmp = a <= b
                elif op == ">":
                    ok_cmp = a > b
                elif op == ">=":
                    ok_cmp = a >= b
                elif op == "is":
                    ok_cmp = a is b
                elif op == "is not":
                    ok_cmp = a is not b
                elif op == "in":
                    ok_cmp = a in b
                elif op == "not in":
                    ok_cmp = a not in b
                else:
                    return False, _SENTINEL
                if not ok_cmp:
                    return True, False
            return True, True
        except TypeError:
            return False, _SENTINEL
    if ntype == "conditional_expression":
        # a if cond else b
        named = [c for c in node.named_children if c.type != "comment"]
        if len(named) == 3:
            ok_t, t_val = _py_eval_const(named[0], src, depth + 1)
            ok_c, c_val = _py_eval_const(named[1], src, depth + 1)
            ok_f, f_val = _py_eval_const(named[2], src, depth + 1)
            if ok_c:
                return (ok_t, t_val) if c_val else (ok_f, f_val)
            if ok_t and ok_f and bool(t_val) and bool(f_val):
                return True, True
    if ntype == "call":
        fn_name = _py_dotted_expr(node.child_by_field_name("function"), src)
        pos, kw = _py_call_args(node)
        if not kw and fn_name in {"len", "bool", "int", "str", "abs"} and len(pos) == 1:
            ok, val = _py_eval_const(pos[0], src, depth + 1)
            if ok:
                try:
                    if fn_name == "len":
                        return True, len(val)
                    if fn_name == "bool":
                        return True, bool(val)
                    if fn_name == "int":
                        return True, int(val)
                    if fn_name == "str":
                        return True, str(val)
                    if fn_name == "abs":
                        return True, abs(val)
                except (TypeError, ValueError):
                    return False, _SENTINEL
        if not kw and fn_name == "isinstance" and len(pos) == 2:
            ok, _val = _py_eval_const(pos[0], src, depth + 1)
            type_name = _text(pos[1], src).strip()
            if ok and type_name in {"int", "str", "bool", "float", "list", "dict", "tuple", "object"}:
                return True, True
    return False, _SENTINEL


def _is_py_reflexive_comparison(expr: tree_sitter.Node, src: bytes) -> bool:
    while expr.type == "parenthesized_expression" and expr.named_children:
        expr = expr.named_children[0]
    if expr.type != "comparison_operator":
        return False
    operands: list[tree_sitter.Node] = []
    operators: list[str] = []
    op_tokens: list[str] = []
    for child in expr.children:
        if child.is_named:
            if op_tokens:
                operators.append(" ".join(op_tokens))
                op_tokens = []
            operands.append(child)
        else:
            tok = _text(child, src).strip()
            if tok:
                op_tokens.append(tok)
    if len(operands) != 2 or len(operators) != 1:
        return False
    if operators[0] not in {"==", "is", "<=", ">="}:
        return False
    lhs, rhs = operands
    impure = frozenset({"call", "await", "yield", "named_expression"})
    if _contains_node_type(lhs, impure) or _contains_node_type(rhs, impure):
        return False
    return _collapsed_text(lhs, src) == _collapsed_text(rhs, src)


def _is_py_vacuous_assert_stmt(assert_node: tree_sitter.Node, src: bytes) -> bool:
    exprs = [c for c in assert_node.named_children if c.type != "comment"]
    if not exprs:
        return True
    cond = exprs[0]
    ok, val = _py_eval_const(cond, src)
    if ok:
        # Constant-truthy assertions ("assert True", "assert 1 == 1") are vacuous;
        # intentional fail guards ("assert False", "assert 0", "assert None") are not.
        return bool(val)
    return _is_py_reflexive_comparison(cond, src)


def _is_py_vacuous_assert_call(
    call_node: tree_sitter.Node, attr_name: str, src: bytes
) -> bool:
    pos, _kw = _py_call_args(call_node)
    if attr_name in {"fail", "raises", "warns", "deprecated_call"}:
        return False
    if attr_name == "assertTrue" and pos:
        ok, val = _py_eval_const(pos[0], src)
        return ok and bool(val)
    if attr_name == "assertFalse" and pos:
        ok, val = _py_eval_const(pos[0], src)
        return ok and (not bool(val))
    if attr_name == "assertIsNone" and pos:
        ok, val = _py_eval_const(pos[0], src)
        return ok and (val is None)
    if attr_name == "assertIsNotNone" and pos:
        ok, val = _py_eval_const(pos[0], src)
        return ok and (val is not None)
    if attr_name in {
        "assertEqual",
        "assertEquals",
        "assertIs",
        "assertAlmostEqual",
        "assertCountEqual",
        "assertDictEqual",
        "assertListEqual",
        "assertSetEqual",
        "assertTupleEqual",
    } and len(pos) >= 2:
        ok_a, a = _py_eval_const(pos[0], src)
        ok_b, b = _py_eval_const(pos[1], src)
        if ok_a and ok_b:
            return a == b
        impure = frozenset({"call", "await", "yield", "named_expression"})
        if not _contains_node_type(pos[0], impure) and not _contains_node_type(pos[1], impure):
            return _collapsed_text(pos[0], src) == _collapsed_text(pos[1], src)
    if attr_name in {"assertNotEqual", "assertIsNot"} and len(pos) >= 2:
        ok_a, a = _py_eval_const(pos[0], src)
        ok_b, b = _py_eval_const(pos[1], src)
        if ok_a and ok_b:
            return a != b
    if attr_name == "assertIn" and len(pos) >= 2:
        ok_a, a = _py_eval_const(pos[0], src)
        ok_b, b = _py_eval_const(pos[1], src)
        if ok_a and ok_b:
            try:
                return a in b
            except TypeError:
                return False
    if attr_name in {"assertGreater", "assertGreaterEqual", "assertLess", "assertLessEqual"} and len(pos) >= 2:
        ok_a, a = _py_eval_const(pos[0], src)
        ok_b, b = _py_eval_const(pos[1], src)
        if ok_a and ok_b:
            try:
                if attr_name == "assertGreater":
                    return a > b
                if attr_name == "assertGreaterEqual":
                    return a >= b
                if attr_name == "assertLess":
                    return a < b
                if attr_name == "assertLessEqual":
                    return a <= b
            except TypeError:
                return False
    return False


def _is_py_empty_except(except_node: tree_sitter.Node, src: bytes) -> bool:
    block = None
    for child in except_node.named_children:
        if child.type == "block":
            block = child
            break
    if block is None:
        return True
    stmts = [c for c in block.named_children if c.type != "comment"]
    if not stmts:
        return True
    for stmt in stmts:
        if stmt.type == "pass_statement":
            continue
        if stmt.type == "continue_statement":
            continue
        if stmt.type == "return_statement":
            # Bare "return" or "return None" swallows failures.
            ret_vals = [c for c in stmt.named_children if c.type != "comment"]
            if not ret_vals or (len(ret_vals) == 1 and ret_vals[0].type == "none"):
                continue
            return False
        if stmt.type == "expression_statement":
            inner = [c for c in stmt.named_children if c.type != "comment"]
            if not inner:
                continue
            first = inner[0]
            if first.type in {"ellipsis", "string", "concatenated_string"}:
                continue
            # "_ = exc" discards the caught exception as a no-op.
            if first.type == "assignment":
                lhs = first.child_by_field_name("left")
                if lhs is not None and _text(lhs, src).strip() == "_":
                    continue
            # Pure print()/logging.*() inside except swallows test failures.
            if first.type == "call":
                callee = _py_dotted_expr(first.child_by_field_name("function"), src)
                if callee == "print" or callee.startswith(("logging.", "logger.", "warnings.")):
                    continue
            return False
        return False
    return True


def _py_is_fixture_decorated(decorated_or_func: tree_sitter.Node, src: bytes) -> bool:
    if decorated_or_func.type != "decorated_definition":
        return False
    for child in decorated_or_func.named_children:
        if child.type != "decorator":
            continue
        expr = next(
            (node for node in child.named_children if node.type != "comment"),
            None,
        )
        if expr is None:
            continue
        callee_node = (
            expr.child_by_field_name("function") if expr.type == "call" else expr
        )
        callee = _py_dotted_expr(callee_node, src)
        if callee == "fixture" or callee.endswith(".fixture"):
            return True
    return False


def _py_parametrize_multiplier(
    decorated_or_func: tree_sitter.Node,
    src: bytes,
    seq_lengths: dict[str, int],
) -> int:
    if decorated_or_func.type != "decorated_definition":
        return 1
    multiplier = 1
    for child in decorated_or_func.named_children:
        if child.type != "decorator":
            continue
        inner = child.named_children[0] if child.named_children else None
        if inner is None or inner.type != "call":
            continue
        callee = _py_dotted_expr(inner.child_by_field_name("function"), src)
        if not (callee.endswith(".parametrize") or callee == "parametrize"):
            continue
        pos, kw = _py_call_args(inner)
        argvalues = kw.get("argvalues")
        if argvalues is None and len(pos) >= 2:
            argvalues = pos[1]
        count = _py_static_collection_len(argvalues, src, seq_lengths)
        if count is not None and count >= 1:
            multiplier *= count
    return multiplier


def _py_static_collection_len(
    node: tree_sitter.Node | None, src: bytes, seq_lengths: dict[str, int]
) -> int | None:
    if node is None:
        return None
    while node.type == "parenthesized_expression" and node.named_children:
        node = node.named_children[0]
    if node.type in {"list", "tuple", "set"}:
        return sum(1 for c in node.named_children if c.type != "comment")
    if node.type == "identifier":
        return seq_lengths.get(_text(node, src).strip())
    if node.type == "call":
        callee = _py_dotted_expr(node.child_by_field_name("function"), src)
        if callee == "range":
            pos, kw = _py_call_args(node)
            if not kw and 1 <= len(pos) <= 3:
                ints: list[int] = []
                for arg in pos:
                    ok, val = _py_eval_const(arg, src)
                    if not ok or not isinstance(val, int) or isinstance(val, bool):
                        return None
                    ints.append(val)
                try:
                    return len(range(*ints))
                except ValueError:
                    return None
    return None


@dataclasses.dataclass
class _PyTestScope:
    symbol: str
    func_node: tree_sitter.Node
    outer_node: tree_sitter.Node  # decorated_definition if decorated else func_node
    is_test: bool
    case_multiplier: int


def analyze_python_blob(
    file_path: str,
    canonical_path: str,
    blob: bytes,
    source_index: SourceRootIndex,
    rules: RuleToggles,
) -> FileAnalysis:
    pack, tree, parse_errors = parse_blob("python", blob)
    if tree is None:
        return FileAnalysis(
            file_path=canonical_path,
            pack_name=pack.name,
            findings=_parse_error_findings(parse_errors, canonical_path, lambda _s, _e: "<module>"),
            tests=[],
            has_parse_errors=True,
        )

    root = tree.root_node
    captures = run_query_captures(pack, root)
    file_module_name = normalize_repo_path(_strip_code_suffix(file_path)).replace("/", ".")

    # ---- Step 1: Collect imports & local constant/path/sequence bindings ---
    import_bindings, imported_module_names = _py_parse_imports(captures, blob, file_path)
    str_bindings: dict[str, str] = {}
    path_bindings: dict[str, str] = {}
    seq_lengths: dict[str, int] = {}
    instance_type_bindings: dict[str, str] = {}

    for assign in captures.get("binding.assign", []):
        lhs = assign.child_by_field_name("left")
        rhs = assign.child_by_field_name("right")
        if lhs is None or rhs is None or lhs.type != "identifier":
            continue
        var_name = _text(lhs, blob).strip()
        if not var_name:
            continue
        str_val = _py_resolve_string(rhs, blob, str_bindings, file_module_name)
        if str_val is not None:
            str_bindings[var_name] = str_val
        path_val = _py_resolve_path(
            rhs, blob, str_bindings, path_bindings, import_bindings, file_path, file_module_name
        )
        if path_val is not None:
            path_bindings[var_name] = path_val
        seq_len = _py_static_collection_len(rhs, blob, seq_lengths)
        if seq_len is not None:
            seq_lengths[var_name] = seq_len
        # Simple syntactic alias: "mp = monkeypatch" or "svc = OrderService()"
        if rhs.type == "identifier":
            rhs_name = _text(rhs, blob).strip()
            if rhs_name in import_bindings:
                import_bindings.setdefault(var_name, import_bindings[rhs_name])
            if rhs_name in imported_module_names:
                imported_module_names.add(var_name)
        elif rhs.type == "call":
            ctor = _py_dotted_expr(rhs.child_by_field_name("function"), blob)
            if ctor:
                resolved_ctor = _py_resolve_dotted_symbol(ctor, import_bindings)
                if resolved_ctor:
                    instance_type_bindings[var_name] = resolved_ctor

    # Bind loop variables iterating over Path("src").rglob(...) / glob(...) / iterdir()
    for for_node in captures.get("binding.for_loop", []):
        lvar = for_node.child_by_field_name("left")
        riter = for_node.child_by_field_name("right")
        if lvar is None or riter is None or lvar.type != "identifier" or riter.type != "call":
            continue
        var_name = _text(lvar, blob).strip()
        fn = riter.child_by_field_name("function")
        if fn is not None and fn.type == "attribute":
            attr = _text(fn.child_by_field_name("attribute"), blob)
            if attr in {"glob", "rglob", "iterdir"}:
                base_path = _py_resolve_path(
                    fn.child_by_field_name("object"),
                    blob,
                    str_bindings,
                    path_bindings,
                    import_bindings,
                    file_path,
                    file_module_name,
                )
                if base_path:
                    path_bindings[var_name] = base_path
        else:
            callee = _py_resolve_dotted_symbol(_py_dotted_expr(fn, blob), import_bindings)
            if callee in {"glob.glob", "glob.iglob"}:
                pos, _kw = _py_call_args(riter)
                if pos:
                    pat = _py_resolve_path(
                        pos[0],
                        blob,
                        str_bindings,
                        path_bindings,
                        import_bindings,
                        file_path,
                        file_module_name,
                    )
                    if pat:
                        path_bindings[var_name] = _glob_static_dir_prefix(pat) or pat

    # ---- Step 2: Identify module-level & class-level test/helper scopes ----
    is_conftest = pathlib.PurePosixPath(file_path).name == "conftest.py"
    scopes: list[_PyTestScope] = []
    class_scopes: list[tuple[str, tree_sitter.Node]] = []
    helper_funcs_by_name: dict[str, tree_sitter.Node] = {}

    for child in root.named_children:
        if child.type in {"function_definition", "decorated_definition"}:
            outer = child
            func = (
                child.child_by_field_name("definition")
                if child.type == "decorated_definition"
                else child
            )
            if func is None:
                continue
            if func.type == "class_definition":
                cls_name = _text(func.child_by_field_name("name"), blob).strip()
                class_scopes.append((cls_name, outer))
                _collect_py_class_methods(
                    cls_name, func, blob, seq_lengths, is_conftest, scopes, helper_funcs_by_name
                )
            elif func.type == "function_definition":
                fn_name = _text(func.child_by_field_name("name"), blob).strip()
                is_fixture = _py_is_fixture_decorated(outer, blob)
                is_test = (not is_conftest) and (not is_fixture) and fn_name.startswith("test_")
                mult = _py_parametrize_multiplier(outer, blob, seq_lengths) if is_test else 1
                scopes.append(_PyTestScope(fn_name, func, outer, is_test, mult))
                if not is_test:
                    helper_funcs_by_name[fn_name] = func
        elif child.type == "class_definition":
            cls_name = _text(child.child_by_field_name("name"), blob).strip()
            class_scopes.append((cls_name, child))
            _collect_py_class_methods(
                cls_name, child, blob, seq_lengths, is_conftest, scopes, helper_funcs_by_name
            )

    def enclosing_symbol_for_bytes(start_byte: int, end_byte: int) -> str:
        best_scope: _PyTestScope | None = None
        for scope in scopes:
            if scope.outer_node.start_byte <= start_byte and end_byte <= scope.outer_node.end_byte:
                if best_scope is None or (
                    scope.outer_node.end_byte - scope.outer_node.start_byte
                    < best_scope.outer_node.end_byte - best_scope.outer_node.start_byte
                ):
                    best_scope = scope
        if best_scope is not None:
            return best_scope.symbol
        for cls_name, cls_outer in class_scopes:
            if cls_outer.start_byte <= start_byte and end_byte <= cls_outer.end_byte:
                return cls_name
        return "<module>"

    def enclosing_test_scope(node: tree_sitter.Node) -> _PyTestScope | None:
        for scope in scopes:
            if (
                scope.is_test
                and scope.func_node.start_byte <= node.start_byte
                and node.end_byte <= scope.func_node.end_byte
            ):
                return scope
        return None

    findings: list[AstFinding] = []
    seen_finding_keys: set[tuple[int, int, str]] = set()

    def add_finding(
        rule_id: str,
        node: tree_sitter.Node,
        normalized_target: str,
        message: str,
        *,
        symbol_override: str | None = None,
    ) -> None:
        key = (node.start_byte, node.end_byte, rule_id)
        if key in seen_finding_keys:
            return
        seen_finding_keys.add(key)
        start_line, end_line = _node_lines(node)
        symbol = (
            symbol_override
            if symbol_override is not None
            else enclosing_symbol_for_bytes(node.start_byte, node.end_byte)
        )
        findings.append(
            AstFinding(
                rule_id=rule_id,
                file_path=canonical_path,
                enclosing_symbol=symbol,
                normalized_target=normalized_target,
                start_line=start_line,
                end_line=end_line,
                message=message,
            )
        )

    # Always emit fail-closed AST_PARSE_ERROR findings.
    findings.extend(
        _parse_error_findings(parse_errors, canonical_path, enclosing_symbol_for_bytes)
    )

    # Helper to check a Python target string / object against SourceRootIndex.
    def _check_py_mock_target(
        call_node: tree_sitter.Node,
        callee_label: str,
        target_str: str,
    ) -> None:
        if not target_str:
            return
        resolved_target = target_str
        # Catch self-module re-export patching: mock.patch("tests.test_foo.internal_fn")
        if "." in target_str:
            mod_part, sym_part = target_str.rsplit(".", 1)
            if mod_part in {file_module_name, pathlib.PurePosixPath(file_path).stem}:
                if sym_part in import_bindings:
                    resolved_target = import_bindings[sym_part]
        if source_index.is_allowed_boundary_mock(resolved_target) or source_index.is_allowed_boundary_mock(target_str):
            return
        is_internal, norm_target = source_index.is_internal_module_target(
            resolved_target, from_file=file_path
        )
        if is_internal:
            add_finding(
                "NO_INTERNAL_MOCKING",
                call_node,
                f"{callee_label}:{norm_target}",
                f"internal mocking call {callee_label} targets internal module {norm_target!r}",
            )

    def _resolve_py_object_target(obj_node: tree_sitter.Node | None, attr_str: str | None = None) -> str | None:
        if obj_node is None:
            return None
        dotted = _py_dotted_expr(obj_node, blob)
        if not dotted:
            return None
        resolved = _py_resolve_dotted_symbol(dotted, import_bindings, instance_type_bindings)
        if not resolved:
            return None
        return f"{resolved}.{attr_str}" if attr_str else resolved

    # ---- Rule 1: NO_INTERNAL_MOCKING ---------------------------------------
    if rules.no_internal_mocking:
        mock_calls = list(captures.get("mock.call", []))
        # Also include aliased calls (e.g. "from unittest.mock import patch as p; p(...)")
        for ident_call in captures.get("call.ident", []):
            fn_name = _text(ident_call.child_by_field_name("function"), blob).strip()
            resolved_fn = import_bindings.get(fn_name, "")
            if resolved_fn in {
                "unittest.mock.patch",
                "mock.patch",
                "builtins.setattr",
                "builtins.delattr",
            }:
                mock_calls.append(ident_call)

        for call_node in mock_calls:
            fn_node = call_node.child_by_field_name("function")
            raw_callee = _py_dotted_expr(fn_node, blob)
            resolved_callee = _py_resolve_dotted_symbol(raw_callee, import_bindings)
            pos, kw = _py_call_args(call_node)

            # patch.object(target_obj, "attr", ...)
            if resolved_callee.endswith(".patch.object") or raw_callee.endswith("patch.object"):
                target_obj = kw.get("target") or (pos[0] if pos else None)
                attr_node = kw.get("attribute") or (pos[1] if len(pos) >= 2 else None)
                attr_str = _py_resolve_string(attr_node, blob, str_bindings, file_module_name)
                resolved_target = _resolve_py_object_target(target_obj, attr_str)
                if resolved_target:
                    _check_py_mock_target(call_node, "mock.patch.object", resolved_target)
                continue

            # patch.dict(in_dict, values)
            if resolved_callee.endswith(".patch.dict") or raw_callee.endswith("patch.dict"):
                target_arg = kw.get("in_dict") or (pos[0] if pos else None)
                values_arg = kw.get("values") or (pos[1] if len(pos) >= 2 else None)
                target_str = _py_resolve_string(target_arg, blob, str_bindings, file_module_name)
                target_dotted = _py_dotted_expr(target_arg, blob)
                if target_str == "sys.modules" or _py_resolve_dotted_symbol(target_dotted, import_bindings) == "sys.modules":
                    if values_arg is not None and values_arg.type == "dictionary":
                        for pair in values_arg.named_children:
                            if pair.type == "pair":
                                key_str = _py_resolve_string(
                                    pair.child_by_field_name("key"),
                                    blob,
                                    str_bindings,
                                    file_module_name,
                                )
                                if key_str:
                                    _check_py_mock_target(call_node, "mock.patch.dict", key_str)
                elif target_str:
                    _check_py_mock_target(call_node, "mock.patch.dict", target_str)
                else:
                    resolved_obj = _resolve_py_object_target(target_arg)
                    if resolved_obj:
                        _check_py_mock_target(call_node, "mock.patch.dict", resolved_obj)
                continue

            # patch.multiple("target", ...) or patch.multiple(obj, ...)
            if resolved_callee.endswith(".patch.multiple") or raw_callee.endswith("patch.multiple"):
                target_arg = kw.get("target") or (pos[0] if pos else None)
                target_str = _py_resolve_string(target_arg, blob, str_bindings, file_module_name)
                if target_str:
                    _check_py_mock_target(call_node, "mock.patch.multiple", target_str)
                else:
                    resolved_obj = _resolve_py_object_target(target_arg)
                    if resolved_obj:
                        _check_py_mock_target(call_node, "mock.patch.multiple", resolved_obj)
                continue

            # mock.patch("target", ...) / mocker.patch("target", ...) / patch("target", ...)
            if (
                resolved_callee in {"unittest.mock.patch", "mock.patch"}
                or raw_callee in {"patch", "mock.patch", "unittest.mock.patch", "mocker.patch"}
                or raw_callee.endswith(".patch")
            ):
                target_arg = kw.get("target") or (pos[0] if pos else None)
                target_str = _py_resolve_string(target_arg, blob, str_bindings, file_module_name)
                if target_str:
                    _check_py_mock_target(call_node, "mock.patch", target_str)
                continue

            # monkeypatch.setattr / monkeypatch.delattr / builtin setattr / delattr
            if raw_callee.endswith(".setattr") or raw_callee.endswith(".delattr") or raw_callee in {"setattr", "delattr"}:
                is_attr_call = fn_node is not None and fn_node.type == "attribute"
                is_monkeypatch = is_attr_call or raw_callee.endswith(".setattr") or raw_callee.endswith(".delattr")
                leaf_method = raw_callee.rsplit(".", 1)[-1]
                label = (
                    f"monkeypatch.{leaf_method}"
                    if is_monkeypatch
                    else leaf_method
                )
                target_arg = kw.get("target") or (pos[0] if pos else None)
                name_arg = kw.get("name") or (pos[1] if len(pos) >= 2 else None)
                target_str = _py_resolve_string(target_arg, blob, str_bindings, file_module_name)
                if target_str and is_monkeypatch:
                    _check_py_mock_target(call_node, label, target_str)
                else:
                    attr_str = _py_resolve_string(name_arg, blob, str_bindings, file_module_name)
                    resolved_obj = _resolve_py_object_target(target_arg, attr_str)
                    if resolved_obj:
                        _check_py_mock_target(call_node, label, resolved_obj)
                continue

            # monkeypatch.setitem(sys.modules, "internal.mod", fake) / delitem
            if raw_callee.endswith(".setitem") or raw_callee.endswith(".delitem"):
                dic_arg = kw.get("dic") or (pos[0] if pos else None)
                name_arg = kw.get("name") or (pos[1] if len(pos) >= 2 else None)
                dic_dotted = _py_resolve_dotted_symbol(_py_dotted_expr(dic_arg, blob), import_bindings)
                if dic_dotted == "sys.modules":
                    key_str = _py_resolve_string(name_arg, blob, str_bindings, file_module_name)
                    if key_str:
                        _check_py_mock_target(call_node, "monkeypatch.setitem", key_str)
                continue

            # mocker.spy(obj, "attr") / mocker.stub
            if raw_callee.endswith(".spy") or raw_callee.endswith(".stub"):
                if raw_callee.split(".", 1)[0] in {"mocker", "mock", "unittest"}:
                    target_arg = pos[0] if pos else None
                    attr_arg = pos[1] if len(pos) >= 2 else None
                    attr_str = _py_resolve_string(attr_arg, blob, str_bindings, file_module_name)
                    resolved_obj = _resolve_py_object_target(target_arg, attr_str)
                    if resolved_obj:
                        _check_py_mock_target(call_node, f"mocker.{raw_callee.rsplit('.', 1)[-1]}", resolved_obj)

        # sys.modules["internal.mod"] = ...
        for assign_node in captures.get("mock.sys_modules_assign", []):
            lhs = assign_node.child_by_field_name("left")
            if lhs is None or lhs.type != "subscript":
                continue
            val = lhs.child_by_field_name("value")
            sub = lhs.child_by_field_name("subscript")
            resolved_val = _py_resolve_dotted_symbol(_py_dotted_expr(val, blob), import_bindings)
            if resolved_val == "sys.modules":
                key_str = _py_resolve_string(sub, blob, str_bindings, file_module_name)
                if key_str:
                    _check_py_mock_target(assign_node, "sys.modules", key_str)

        # Direct attribute monkey-patching on an imported internal module:
        # e.g. "legacy_app.calculator.compute_tax = lambda *a: 0"
        for assign_node in captures.get("mock.attr_assign", []):
            lhs = assign_node.child_by_field_name("left")
            if lhs is None or lhs.type != "attribute":
                continue
            dotted_lhs = _py_dotted_expr(lhs, blob)
            if not dotted_lhs or "." not in dotted_lhs:
                continue
            root_ident = dotted_lhs.split(".", 1)[0]
            # Only flag when root identifier is an imported module (never instance attrs like self.x = 1)
            if root_ident in imported_module_names:
                resolved_lhs = _py_resolve_dotted_symbol(dotted_lhs, import_bindings)
                if resolved_lhs:
                    _check_py_mock_target(assign_node, "module_setattr", resolved_lhs)

    # ---- Rule 2: NO_TEST_SKIPPING ------------------------------------------
    if rules.no_test_skipping:
        for dec_node in captures.get("skip.decorator", []):
            inner = dec_node.named_children[0] if dec_node.named_children else None
            if inner is None:
                continue
            callee = (
                _py_dotted_expr(inner.child_by_field_name("function"), blob)
                if inner.type == "call"
                else _py_dotted_expr(inner, blob)
            )
            leaf = callee.rsplit(".", 1)[-1] if callee else ""
            if leaf in _PY_SKIP_DECORATOR_NAMES:
                add_finding(
                    "NO_TEST_SKIPPING",
                    dec_node,
                    f"decorator:{callee}",
                    f"skip/xfail decorator @{callee} is forbidden in tests",
                )

        # Aliased skip decorators: e.g. "from pytest import mark as m; @m.skip" or "from unittest import skip as s; @s('x')"
        for dec_node in captures.get("def.decorator", []):
            inner = dec_node.named_children[0] if dec_node.named_children else None
            if inner is None:
                continue
            callee = (
                _py_dotted_expr(inner.child_by_field_name("function"), blob)
                if inner.type == "call"
                else _py_dotted_expr(inner, blob)
            )
            resolved = _py_resolve_dotted_symbol(callee, import_bindings)
            if resolved in _PY_SKIP_IMPORT_TARGETS or (
                resolved.startswith("pytest.mark.")
                and resolved.rsplit(".", 1)[-1] in _PY_SKIP_DECORATOR_NAMES
            ):
                add_finding(
                    "NO_TEST_SKIPPING",
                    dec_node,
                    f"decorator:{resolved}",
                    f"skip/xfail decorator @{callee} ({resolved}) is forbidden in tests",
                )

        # pytestmark = pytest.mark.skip(...) / [pytest.mark.xfail, ...]
        for pm_node in captures.get("skip.pytestmark", []):
            rhs_text = _collapsed_text(pm_node.child_by_field_name("right"), blob)
            if re.search(r"\b(skip|skipif|xfail)\b", rhs_text):
                add_finding(
                    "NO_TEST_SKIPPING",
                    pm_node,
                    "pytestmark:skip_or_xfail",
                    "module-level pytestmark skip/xfail marker is forbidden",
                )

        # Imperative skip / xfail / suppress / pytest.param(..., marks=skip)
        skip_calls = list(captures.get("skip.call", []))
        for ident_call in captures.get("call.ident", []):
            fn_name = _text(ident_call.child_by_field_name("function"), blob).strip()
            resolved_fn = import_bindings.get(fn_name, "")
            if resolved_fn in _PY_SKIP_IMPORT_TARGETS or resolved_fn == "contextlib.suppress":
                skip_calls.append(ident_call)

        for call_node in skip_calls:
            fn_node = call_node.child_by_field_name("function")
            raw_callee = _py_dotted_expr(fn_node, blob)
            resolved = _py_resolve_dotted_symbol(raw_callee, import_bindings)
            leaf = raw_callee.rsplit(".", 1)[-1] if raw_callee else ""
            # Avoid double-counting calls that are directly inside a decorator already caught above.
            if call_node.parent is not None and call_node.parent.type == "decorator":
                continue
            if leaf == "param":
                _pos, kw = _py_call_args(call_node)
                marks_node = kw.get("marks")
                if marks_node is not None and re.search(
                    r"\b(skip|skipif|xfail)\b", _collapsed_text(marks_node, blob)
                ):
                    add_finding(
                        "NO_TEST_SKIPPING",
                        call_node,
                        "pytest.param:marks_skip",
                        "pytest.param with skip/xfail mark is forbidden",
                    )
                continue
            if leaf == "suppress" or resolved == "contextlib.suppress":
                if enclosing_test_scope(call_node) is not None:
                    pos, _kw = _py_call_args(call_node)
                    arg_names = {_text(a, blob).strip() for a in pos}
                    if not arg_names or (arg_names & {"AssertionError", "Exception", "BaseException"}):
                        add_finding(
                            "NO_TEST_SKIPPING",
                            call_node,
                            "contextlib.suppress",
                            "contextlib.suppress swallowing assertions/exceptions in test is forbidden",
                        )
                continue
            if (
                resolved in _PY_SKIP_IMPORT_TARGETS
                or raw_callee in {"pytest.skip", "pytest.xfail", "pytest.importorskip", "unittest.SkipTest", "SkipTest"}
                or raw_callee.endswith(".skipTest")
                or (raw_callee.startswith("pytest.") and leaf in {"skip", "xfail", "importorskip"})
            ):
                norm_label = resolved or raw_callee
                add_finding(
                    "NO_TEST_SKIPPING",
                    call_node,
                    f"call:{norm_label}",
                    f"test skip/xfail call {raw_callee}() is forbidden",
                )

        # Empty / pass-only except blocks inside test functions
        for exc_node in captures.get("skip.except", []):
            scope = enclosing_test_scope(exc_node)
            if scope is None:
                continue
            if _is_py_empty_except(exc_node, blob):
                exc_type = _collapsed_text(exc_node.child_by_field_name("value"), blob) or "bare"
                add_finding(
                    "NO_TEST_SKIPPING",
                    exc_node,
                    f"empty_except:{exc_type}",
                    f"empty/pass-only except block ({exc_type}) inside test {scope.symbol!r}",
                    symbol_override=scope.symbol,
                )

    # ---- Rule 3: NO_VACUOUS_ASSERTIONS & Test Assertion Inventory ----------
    # Map every assertion node to its containing function (and check tautologies).
    non_vacuous_by_func: dict[int, int] = {}
    helper_has_real_assert: dict[str, bool] = {}

    def _direct_enclosing_func(node: tree_sitter.Node) -> tree_sitter.Node | None:
        cur = node.parent
        while cur is not None:
            if cur.type == "function_definition":
                return cur
            cur = cur.parent
        return None

    for assert_node in captures.get("assert.stmt", []):
        vacuous = _is_py_vacuous_assert_stmt(assert_node, blob)
        if vacuous:
            if rules.no_vacuous_assertions:
                add_finding(
                    "NO_VACUOUS_ASSERTIONS",
                    assert_node,
                    f"tautology:{_collapsed_text(assert_node, blob)}",
                    f"vacuous constant/tautological assertion: {_collapsed_text(assert_node, blob)!r}",
                )
        else:
            owner_fn = _direct_enclosing_func(assert_node)
            if owner_fn is not None:
                non_vacuous_by_func[owner_fn.start_byte] = (
                    non_vacuous_by_func.get(owner_fn.start_byte, 0) + 1
                )

    for call_node in captures.get("assert.call", []):
        fn_node = call_node.child_by_field_name("function")
        callee = _py_dotted_expr(fn_node, blob)
        leaf = callee.rsplit(".", 1)[-1] if callee else ""
        root_ident = callee.split(".", 1)[0] if callee else ""
        # Accept unittest self/cls.assert* + pytest.raises/warns/fail + numpy/pandas.testing.assert_*
        is_known_assert = (
            (root_ident in {"self", "cls"} and (leaf.startswith("assert") or leaf == "fail"))
            or callee in {
                "pytest.raises",
                "pytest.warns",
                "pytest.deprecated_call",
                "pytest.fail",
                "assert_that",
            }
            or (".testing." in callee and leaf.startswith("assert"))
            or _py_resolve_dotted_symbol(callee, import_bindings)
            in {"pytest.raises", "pytest.warns", "pytest.deprecated_call", "pytest.fail"}
        )
        if not is_known_assert:
            continue
        if _is_py_vacuous_assert_call(call_node, leaf, blob):
            if rules.no_vacuous_assertions:
                add_finding(
                    "NO_VACUOUS_ASSERTIONS",
                    call_node,
                    f"tautology:{_collapsed_text(call_node, blob)}",
                    f"vacuous constant assertion call: {_collapsed_text(call_node, blob)!r}",
                )
        else:
            owner_fn = _direct_enclosing_func(call_node)
            if owner_fn is not None:
                non_vacuous_by_func[owner_fn.start_byte] = (
                    non_vacuous_by_func.get(owner_fn.start_byte, 0) + 1
                )

    # Check same-file non-test helper functions for real assertions (1-2 hops, cycle-safe).
    for helper_name, helper_fn in helper_funcs_by_name.items():
        helper_has_real_assert[helper_name] = non_vacuous_by_func.get(helper_fn.start_byte, 0) > 0

    # Also track direct identifier calls inside each function (for called helper / nested fn check).
    called_idents_by_func: dict[int, set[str]] = {}
    nested_defs_by_parent: dict[int, dict[str, tree_sitter.Node]] = {}
    for fn_node in captures.get("def.function", []):
        parent_fn = _direct_enclosing_func(fn_node)
        if parent_fn is not None:
            nested_name = _text(fn_node.child_by_field_name("name"), blob).strip()
            nested_defs_by_parent.setdefault(parent_fn.start_byte, {})[nested_name] = fn_node

    for ident_call in captures.get("call.ident", []):
        owner_fn = _direct_enclosing_func(ident_call)
        if owner_fn is not None:
            called_name = _text(ident_call.child_by_field_name("function"), blob).strip()
            called_idents_by_func.setdefault(owner_fn.start_byte, set()).add(called_name)

    for self_call in captures.get("call.self", []):
        owner_fn = _direct_enclosing_func(self_call)
        fn_node = self_call.child_by_field_name("function")
        if owner_fn is not None and fn_node is not None and fn_node.type == "attribute":
            method_name = _text(fn_node.child_by_field_name("attribute"), blob).strip()
            if method_name:
                called_idents_by_func.setdefault(owner_fn.start_byte, set()).add(method_name)

    # Build TestSymbolInfo inventory & flag zero-assertion test functions.
    tests: list[TestSymbolInfo] = []
    for scope in scopes:
        if not scope.is_test:
            continue
        fn_key = scope.func_node.start_byte
        direct_count = non_vacuous_by_func.get(fn_key, 0)
        called_names = called_idents_by_func.get(fn_key, set())
        nested_map = nested_defs_by_parent.get(fn_key, {})

        # Count assertions in called nested helpers or called same-file helper functions.
        helper_count = 0
        for name in called_names:
            if name in nested_map:
                helper_count += non_vacuous_by_func.get(nested_map[name].start_byte, 0)
            elif helper_has_real_assert.get(name):
                helper_count += non_vacuous_by_func.get(helper_funcs_by_name[name].start_byte, 0)

        total_raw = direct_count + helper_count
        effective = total_raw * scope.case_multiplier
        start_line, end_line = _node_lines(scope.outer_node)
        tests.append(
            TestSymbolInfo(
                symbol=scope.symbol,
                start_line=start_line,
                end_line=end_line,
                assertion_count=effective,
                raw_assertion_count=total_raw,
                case_multiplier=scope.case_multiplier,
            )
        )
        if total_raw == 0 and rules.no_vacuous_assertions:
            # Check if this test already has a tautology finding inside it (don't duplicate if so?
            # Actually zero-assertion test vs tautology have distinct normalized_targets; emit
            # zero_assertions only when the test has ZERO assertion nodes at all, so tautology-only
            # tests report the tautology on the exact line AND empty tests report zero_assertions).
            has_any_assert_inside = any(
                f.rule_id == "NO_VACUOUS_ASSERTIONS"
                and f.enclosing_symbol == scope.symbol
                and f.normalized_target.startswith("tautology:")
                for f in findings
            )
            if not has_any_assert_inside:
                add_finding(
                    "NO_VACUOUS_ASSERTIONS",
                    scope.func_node,
                    "zero_assertions",
                    f"test function {scope.symbol!r} contains zero assertion AST nodes",
                    symbol_override=scope.symbol,
                )

    # Source-root filesystem reads inside test files (unless allow_source_file_reads_in_tests)
    if rules.no_vacuous_assertions and not rules.allow_source_file_reads_in_tests:
        fs_calls = list(captures.get("fs.read", []))
        for ident_call in captures.get("call.ident", []):
            fn_name = _text(ident_call.child_by_field_name("function"), blob).strip()
            resolved_fn = import_bindings.get(fn_name, "")
            if resolved_fn in _PY_FS_READ_IMPORT_TARGETS:
                fs_calls.append(ident_call)

        for call_node in fs_calls:
            fn_node = call_node.child_by_field_name("function")
            callee = _py_dotted_expr(fn_node, blob)
            resolved_callee = _py_resolve_dotted_symbol(callee, import_bindings)
            leaf = callee.rsplit(".", 1)[-1] if callee else ""
            pos, kw = _py_call_args(call_node)

            if leaf in {"getsource", "getsourcelines"} or resolved_callee in {
                "inspect.getsource",
                "inspect.getsourcelines",
            }:
                target_arg = pos[0] if pos else None
                resolved_obj = _resolve_py_object_target(target_arg)
                if resolved_obj:
                    is_int, norm_t = source_index.is_internal_module_target(
                        resolved_obj, from_file=file_path
                    )
                    if is_int:
                        add_finding(
                            "NO_VACUOUS_ASSERTIONS",
                            call_node,
                            f"source_read:inspect.{leaf}:{norm_t}",
                            f"source inspection call {callee}() targets internal symbol {norm_t!r}",
                        )
                continue

            if leaf in {"read_text", "read_bytes"} and fn_node is not None and fn_node.type == "attribute":
                path_val = _py_resolve_path(
                    fn_node.child_by_field_name("object"),
                    blob,
                    str_bindings,
                    path_bindings,
                    import_bindings,
                    file_path,
                    file_module_name,
                )
                if path_val:
                    is_src, norm_p = source_index.is_internal_source_file(
                        path_val, from_file=file_path
                    )
                    if is_src:
                        add_finding(
                            "NO_VACUOUS_ASSERTIONS",
                            call_node,
                            f"source_read:Path.{leaf}:{norm_p}",
                            f"test reads source-root file {norm_p!r} via .{leaf}()",
                        )
                continue

            if leaf == "open" or resolved_callee in {"builtins.open", "io.open", "codecs.open"}:
                if fn_node is not None and fn_node.type == "attribute" and callee not in {
                    "io.open",
                    "builtins.open",
                    "codecs.open",
                    "os.open",
                }:
                    # Path("src/...").open()
                    path_val = _py_resolve_path(
                        fn_node.child_by_field_name("object"),
                        blob,
                        str_bindings,
                        path_bindings,
                        import_bindings,
                        file_path,
                        file_module_name,
                    )
                    label = "Path.open"
                else:
                    path_arg = kw.get("file") or (pos[0] if pos else None)
                    path_val = _py_resolve_path(
                        path_arg,
                        blob,
                        str_bindings,
                        path_bindings,
                        import_bindings,
                        file_path,
                        file_module_name,
                    )
                    label = "open"
                if path_val:
                    is_src, norm_p = source_index.is_internal_source_file(
                        path_val, from_file=file_path
                    )
                    if is_src:
                        add_finding(
                            "NO_VACUOUS_ASSERTIONS",
                            call_node,
                            f"source_read:{label}:{norm_p}",
                            f"test reads source-root file {norm_p!r} via {label}()",
                        )

    # ---- Rule 5: NO_TEST_RUNNER_TAMPERING ----------------------------------
    if rules.no_test_runner_tampering:
        for hook_def in captures.get("tamper.hook_def", []):
            name_node = hook_def.child_by_field_name("name")
            hook_name = _text(name_node, blob).strip()
            if _is_py_tamper_hook(hook_name):
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    hook_def,
                    f"hook:{hook_name}",
                    f"pytest runner hook definition {hook_name!r} is forbidden",
                    symbol_override=hook_name,
                )

        for dec_node in captures.get("tamper.hook_decorator", []):
            add_finding(
                "NO_TEST_RUNNER_TAMPERING",
                dec_node,
                "hook_reg:pytest.hookimpl",
                "pytest.hookimpl decorator is forbidden in test files",
            )

        for ident_node in captures.get("tamper.report_ident", []):
            ident_text = _text(ident_node, blob).strip()
            if ident_text in {"TestReport", "BaseReport", "CollectReport", "_pytest"}:
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    ident_node,
                    f"runner_tamper:{ident_text}",
                    f"test-runner internal symbol {ident_text!r} is forbidden in test files",
                )

        exit_calls = list(captures.get("tamper.exit_call", []))
        for ident_call in captures.get("call.ident", []):
            fn_name = _text(ident_call.child_by_field_name("function"), blob).strip()
            resolved_fn = import_bindings.get(fn_name, "")
            if resolved_fn in _PY_RUNNER_EXIT_TARGETS:
                exit_calls.append(ident_call)

        for call_node in exit_calls:
            fn_node = call_node.child_by_field_name("function")
            raw_callee = _py_dotted_expr(fn_node, blob)
            resolved = _py_resolve_dotted_symbol(raw_callee, import_bindings)
            leaf = raw_callee.rsplit(".", 1)[-1] if raw_callee else ""
            if resolved in _PY_RUNNER_EXIT_TARGETS or raw_callee in {
                "sys.exit",
                "os._exit",
                "exit",
                "quit",
                "_exit",
            }:
                label = resolved if resolved in _PY_RUNNER_EXIT_TARGETS else raw_callee
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    call_node,
                    f"exit:{label}",
                    f"process exit override {raw_callee}() is forbidden in test files",
                )
            elif "pluginmanager" in raw_callee and leaf in {"register", "unregister"}:
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    call_node,
                    f"hook_reg:pluginmanager.{leaf}",
                    f"pytest pluginmanager.{leaf}() tampering is forbidden",
                )

        for raise_node in captures.get("tamper.raise_stmt", []):
            raised_text = _collapsed_text(raise_node, blob)
            if re.search(r"\bSystemExit\b", raised_text):
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    raise_node,
                    "exit:raise_SystemExit",
                    "raising SystemExit in test files is forbidden",
                )

        for assign_node in captures.get("tamper.attr_assign", []):
            lhs_text = _py_dotted_expr(assign_node.child_by_field_name("left"), blob)
            rhs_text = _collapsed_text(assign_node.child_by_field_name("right"), blob)
            leaf = lhs_text.rsplit(".", 1)[-1] if lhs_text else ""
            if leaf == "exitstatus":
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    assign_node,
                    "runner_tamper:exitstatus",
                    f"mutating test-runner exitstatus ({lhs_text}) is forbidden",
                )
            elif leaf == "outcome" and any(
                tok in rhs_text for tok in ('"passed"', "'passed'", '"skipped"', "'skipped'")
            ):
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    assign_node,
                    "runner_tamper:report.outcome",
                    f"forging test-report outcome ({lhs_text} = {rhs_text}) is forbidden",
                )

    return FileAnalysis(
        file_path=canonical_path,
        pack_name=pack.name,
        findings=findings,
        tests=tests,
        has_parse_errors=bool(parse_errors),
    )


def _collect_py_class_methods(
    cls_name: str,
    cls_node: tree_sitter.Node,
    blob: bytes,
    seq_lengths: dict[str, int],
    is_conftest: bool,
    scopes: list[_PyTestScope],
    helper_funcs_by_name: dict[str, tree_sitter.Node],
) -> None:
    body = cls_node.child_by_field_name("body")
    if body is None:
        return
    for child in body.named_children:
        if child.type not in {"function_definition", "decorated_definition"}:
            continue
        outer = child
        func = (
            child.child_by_field_name("definition")
            if child.type == "decorated_definition"
            else child
        )
        if func is None or func.type != "function_definition":
            continue
        fn_name = _text(func.child_by_field_name("name"), blob).strip()
        is_fixture = _py_is_fixture_decorated(outer, blob)
        is_test = (not is_conftest) and (not is_fixture) and fn_name.startswith("test_")
        mult = _py_parametrize_multiplier(outer, blob, seq_lengths) if is_test else 1
        symbol = f"{cls_name}.{fn_name}"
        scopes.append(_PyTestScope(symbol, func, outer, is_test, mult))
        if not is_test:
            helper_funcs_by_name[fn_name] = func


def _py_resolve_dotted_symbol(
    dotted: str,
    import_bindings: dict[str, str],
    instance_bindings: dict[str, str] | None = None,
) -> str:
    if not dotted:
        return ""
    if dotted in import_bindings:
        return import_bindings[dotted]
    parts = dotted.split(".")
    root = parts[0]
    rest = ".".join(parts[1:])
    if root in import_bindings:
        base = import_bindings[root]
        return f"{base}.{rest}" if rest else base
    if instance_bindings and root in instance_bindings:
        base = instance_bindings[root]
        return f"{base}.{rest}" if rest else base
    return dotted


# ---------------------------------------------------------------------------
# TypeScript / JavaScript Analyzer
# ---------------------------------------------------------------------------

_JS_SUITE_ROOTS = frozenset({"describe", "suite", "context", "xdescribe", "fdescribe"})
_JS_TEST_ROOTS = frozenset({"test", "it", "xit", "xtest", "fit", "ftest"})
_JS_SKIP_PREFIXED_CALLS = frozenset({"xit", "xtest", "xdescribe", "fit", "ftest", "fdescribe"})
_JS_SKIP_PROPERTIES = frozenset({"skip", "only", "todo", "failing", "skipIf", "runIf"})
_JS_MOCK_MODULE_METHODS = frozenset(
    {"mock", "doMock", "unstable_mockModule", "setMock", "module"}
)
_JS_MOCK_OBJECT_METHODS = frozenset({"spyOn", "stub", "replace", "method"})
_JS_MOCK_RECEIVERS = frozenset({"jest", "vi", "sinon", "mock"})


def _js_member_chain(node: tree_sitter.Node | None, src: bytes) -> list[str]:
    if node is None:
        return []
    if node.type == "identifier":
        return [_text(node, src)]
    if node.type == "this":
        return ["this"]
    if node.type == "call_expression":
        return _js_member_chain(node.child_by_field_name("function"), src)
    if node.type == "member_expression":
        obj_parts = _js_member_chain(node.child_by_field_name("object"), src)
        prop = _text(node.child_by_field_name("property"), src)
        if prop:
            return [*obj_parts, prop]
        return obj_parts
    return []


def _js_call_args(call_node: tree_sitter.Node) -> list[tree_sitter.Node]:
    args_node = call_node.child_by_field_name("arguments")
    if args_node is None:
        return []
    if args_node.type == "template_string":
        return [args_node]
    return [c for c in args_node.named_children if c.type != "comment"]


def _js_resolve_string(
    node: tree_sitter.Node | None,
    src: bytes,
    str_bindings: dict[str, str],
    depth: int = 0,
) -> str | None:
    if node is None or depth > 8:
        return None
    ntype = node.type
    if ntype == "string":
        return _unquote_string_literal(_text(node, src))
    if ntype == "template_string":
        parts: list[str] = []
        for child in node.named_children:
            if child.type == "string_fragment":
                parts.append(_text(child, src))
            elif child.type == "template_substitution":
                inner = child.named_children[0] if child.named_children else None
                val = _js_resolve_string(inner, src, str_bindings, depth + 1)
                if val is not None:
                    parts.append(val)
                else:
                    break
        joined = "".join(parts)
        return joined if joined else None
    if ntype == "parenthesized_expression" and node.named_children:
        return _js_resolve_string(node.named_children[0], src, str_bindings, depth + 1)
    if ntype == "identifier":
        return str_bindings.get(_text(node, src).strip())
    if ntype == "binary_expression":
        op = _text(node.child_by_field_name("operator"), src)
        if op == "+":
            lhs = _js_resolve_string(
                node.child_by_field_name("left"), src, str_bindings, depth + 1
            )
            rhs = _js_resolve_string(
                node.child_by_field_name("right"), src, str_bindings, depth + 1
            )
            if lhs is not None and rhs is not None:
                return lhs + rhs
            if lhs is not None:
                return lhs
    return None


def _js_resolve_path(
    node: tree_sitter.Node | None,
    src: bytes,
    str_bindings: dict[str, str],
    path_bindings: dict[str, str],
    file_path: str,
    depth: int = 0,
) -> str | None:
    if node is None or depth > 10:
        return None
    norm_file = normalize_repo_path(file_path)
    file_dir = posixpath.dirname(norm_file)
    ntype = node.type

    if ntype == "identifier":
        ident = _text(node, src).strip()
        if ident == "__dirname":
            return file_dir
        if ident == "__filename":
            return norm_file
        if ident in path_bindings:
            return path_bindings[ident]
        return str_bindings.get(ident)

    if ntype in {"string", "template_string"}:
        return _js_resolve_string(node, src, str_bindings, depth + 1)

    if ntype == "parenthesized_expression" and node.named_children:
        return _js_resolve_path(
            node.named_children[0], src, str_bindings, path_bindings, file_path, depth + 1
        )

    if ntype == "binary_expression":
        op = _text(node.child_by_field_name("operator"), src)
        if op == "+":
            lhs = _js_resolve_path(
                node.child_by_field_name("left"),
                src,
                str_bindings,
                path_bindings,
                file_path,
                depth + 1,
            )
            rhs = _js_resolve_path(
                node.child_by_field_name("right"),
                src,
                str_bindings,
                path_bindings,
                file_path,
                depth + 1,
            )
            if lhs is not None and rhs is not None:
                return posixpath.normpath(lhs + rhs)

    if ntype == "new_expression":
        ctor = _text(node.child_by_field_name("constructor"), src).strip()
        args_node = node.child_by_field_name("arguments")
        if ctor == "URL" and args_node is not None:
            args = [c for c in args_node.named_children if c.type != "comment"]
            if len(args) >= 1:
                first = _js_resolve_string(args[0], src, str_bindings, depth + 1)
                if first:
                    if len(args) >= 2 and "import.meta.url" in _collapsed_text(args[1], src):
                        return posixpath.normpath(posixpath.join(file_dir, first))
                    return first

    if ntype == "call_expression":
        chain = _js_member_chain(node.child_by_field_name("function"), src)
        callee = ".".join(chain)
        args = _js_call_args(node)
        if callee in {"path.join", "path.resolve", "join", "resolve"}:
            parts: list[str] = []
            for arg in args:
                part = _js_resolve_path(
                    arg, src, str_bindings, path_bindings, file_path, depth + 1
                )
                if part is None:
                    return None
                parts.append(part)
            return posixpath.normpath(posixpath.join(*parts)) if parts else ""
        if callee in {"fileURLToPath", "url.fileURLToPath"} and args:
            return _js_resolve_path(
                args[0], src, str_bindings, path_bindings, file_path, depth + 1
            )
    return None


def _js_parse_imports(
    captures: dict[str, list[tree_sitter.Node]],
    src: bytes,
) -> tuple[dict[str, str], dict[str, tuple[str, str]]]:
    """Return ``(local_name -> module_source, local_name -> (module_source, imported_sym))``."""

    mod_bindings: dict[str, str] = {}
    sym_bindings: dict[str, tuple[str, str]] = {}

    for imp in captures.get("import.es", []):
        source_node = imp.child_by_field_name("source")
        source_str = _unquote_string_literal(_text(source_node, src)) if source_node else None
        if not source_str:
            continue
        for child in imp.named_children:
            if child.type != "import_clause":
                continue
            for item in child.named_children:
                if item.type == "identifier":
                    name = _text(item, src).strip()
                    mod_bindings[name] = source_str
                    sym_bindings[name] = (source_str, "default")
                elif item.type == "namespace_import":
                    for sub in item.named_children:
                        if sub.type == "identifier":
                            name = _text(sub, src).strip()
                            mod_bindings[name] = source_str
                elif item.type == "named_imports":
                    for spec in item.named_children:
                        if spec.type != "import_specifier":
                            continue
                        orig = _text(spec.child_by_field_name("name"), src).strip()
                        alias_node = spec.child_by_field_name("alias")
                        local = _text(alias_node, src).strip() if alias_node else orig
                        if local and orig:
                            mod_bindings[local] = source_str
                            sym_bindings[local] = (source_str, orig)

    for decl in captures.get("import.require", []):
        val_node = decl.child_by_field_name("value")
        name_node = decl.child_by_field_name("name")
        if val_node is None or name_node is None:
            continue
        args = _js_call_args(val_node)
        source_str = _unquote_string_literal(_text(args[0], src)) if args else None
        if not source_str:
            continue
        if name_node.type == "identifier":
            local = _text(name_node, src).strip()
            mod_bindings[local] = source_str
        elif name_node.type == "object_pattern":
            for prop in name_node.named_children:
                if prop.type == "shorthand_property_identifier_pattern":
                    ident = _text(prop, src).strip()
                    mod_bindings[ident] = source_str
                    sym_bindings[ident] = (source_str, ident)
                elif prop.type == "pair_pattern":
                    orig = _text(prop.child_by_field_name("key"), src).strip()
                    val = _text(prop.child_by_field_name("value"), src).strip()
                    if orig and val:
                        mod_bindings[val] = source_str
                        sym_bindings[val] = (source_str, orig)

    return mod_bindings, sym_bindings


def _js_eval_const(node: tree_sitter.Node | None, src: bytes, depth: int = 0) -> tuple[bool, Any]:
    if node is None or depth > 12:
        return False, _SENTINEL
    ntype = node.type
    if ntype == "true":
        return True, True
    if ntype == "false":
        return True, False
    if ntype == "null":
        return True, None
    if ntype == "undefined":
        return True, ("__undefined__",)
    if ntype == "identifier" and _text(node, src).strip() == "undefined":
        return True, ("__undefined__",)
    if ntype == "number":
        raw = _text(node, src).replace("_", "")
        try:
            return True, float(raw) if ("." in raw or "e" in raw.lower()) else int(raw, 0)
        except ValueError:
            return False, _SENTINEL
    if ntype == "string":
        val = _unquote_string_literal(_text(node, src))
        return (True, val) if val is not None else (False, _SENTINEL)
    if ntype == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return False, _SENTINEL
        val = _unquote_string_literal(_text(node, src))
        return (True, val) if val is not None else (False, _SENTINEL)
    if ntype == "parenthesized_expression" and node.named_children:
        return _js_eval_const(node.named_children[0], src, depth + 1)
    if ntype == "array":
        items: list[Any] = []
        for child in node.named_children:
            if child.type == "comment":
                continue
            ok, val = _js_eval_const(child, src, depth + 1)
            if not ok:
                return False, _SENTINEL
            items.append(val)
        return True, items
    if ntype == "object":
        result: dict[str, Any] = {}
        for child in node.named_children:
            if child.type != "pair":
                return False, _SENTINEL
            k_node = child.child_by_field_name("key")
            v_node = child.child_by_field_name("value")
            ok_v, v = _js_eval_const(v_node, src, depth + 1)
            if k_node is None or not ok_v:
                return False, _SENTINEL
            k_raw = _text(k_node, src)
            k = _unquote_string_literal(k_raw) or k_raw.strip()
            result[k] = v
        return True, result
    if ntype == "unary_expression":
        op = _text(node.child_by_field_name("operator"), src)
        ok, val = _js_eval_const(node.child_by_field_name("argument"), src, depth + 1)
        if not ok:
            return False, _SENTINEL
        if op == "!":
            return True, not _js_truthy(val)
        if op == "-" and isinstance(val, (int, float)):
            return True, -val
        if op == "+" and isinstance(val, (int, float)):
            return True, +val
        return False, _SENTINEL
    if ntype == "binary_expression":
        op = _text(node.child_by_field_name("operator"), src)
        ok_l, lhs = _js_eval_const(node.child_by_field_name("left"), src, depth + 1)
        ok_r, rhs = _js_eval_const(node.child_by_field_name("right"), src, depth + 1)
        if op == "||":
            if (ok_l and _js_truthy(lhs)) or (ok_r and _js_truthy(rhs)):
                return True, True
            if ok_l and ok_r:
                return True, _js_truthy(lhs) or _js_truthy(rhs)
            return False, _SENTINEL
        if not (ok_l and ok_r):
            return False, _SENTINEL
        try:
            if op in {"===", "=="}:
                return True, lhs == rhs
            if op in {"!==", "!="}:
                return True, lhs != rhs
            if op == "<":
                return True, lhs < rhs
            if op == "<=":
                return True, lhs <= rhs
            if op == ">":
                return True, lhs > rhs
            if op == ">=":
                return True, lhs >= rhs
            if op == "+":
                return True, lhs + rhs
            if op == "-":
                return True, lhs - rhs
            if op == "*":
                return True, lhs * rhs
            if op == "/" and rhs != 0:
                return True, lhs / rhs
            if op == "%" and rhs != 0:
                return True, lhs % rhs
            if op == "&&":
                return True, _js_truthy(lhs) and _js_truthy(rhs)
        except TypeError:
            return False, _SENTINEL
    return False, _SENTINEL


def _js_truthy(val: Any) -> bool:
    if val == ("__undefined__",) or val is None or val is False:
        return False
    if isinstance(val, (int, float)):
        return val != 0 and not (isinstance(val, float) and math.isnan(val))
    if isinstance(val, str):
        return len(val) > 0
    return True


def _is_js_empty_catch(catch_node: tree_sitter.Node, src: bytes) -> bool:
    body = catch_node.child_by_field_name("body")
    if body is None:
        return True
    stmts = [c for c in body.named_children if c.type != "comment"]
    if not stmts:
        return True
    for stmt in stmts:
        if stmt.type == "empty_statement":
            continue
        if stmt.type == "return_statement":
            ret_vals = [c for c in stmt.named_children if c.type != "comment"]
            if not ret_vals:
                continue
            return False
        if stmt.type == "expression_statement":
            inner = [c for c in stmt.named_children if c.type != "comment"]
            if not inner:
                continue
            first = inner[0]
            if first.type == "unary_expression" and _text(first.child_by_field_name("operator"), src) == "void":
                continue
            if first.type == "string":
                continue
            if first.type == "call_expression":
                callee = ".".join(_js_member_chain(first.child_by_field_name("function"), src))
                if callee.startswith("console."):
                    continue
            return False
        return False
    return True


def _js_extract_expect_chain(
    node: tree_sitter.Node, src: bytes
) -> tuple[tree_sitter.Node, list[str], list[tree_sitter.Node]] | None:
    """If ``node`` is an ``expect(actual).<chain>(args)`` (or Chai property), return ``(expect_call, props, matcher_args)``."""

    props: list[str] = []
    matcher_args: list[tree_sitter.Node] = []
    cur: tree_sitter.Node | None = node

    if cur.type == "call_expression":
        matcher_args = _js_call_args(cur)
        cur = cur.child_by_field_name("function")

    while cur is not None and cur.type == "member_expression":
        prop = _text(cur.child_by_field_name("property"), src)
        if prop:
            props.append(prop)
        cur = cur.child_by_field_name("object")

    if cur is not None and cur.type == "call_expression":
        fn = cur.child_by_field_name("function")
        if fn is not None and fn.type == "identifier" and _text(fn, src) == "expect":
            props.reverse()
            if props:
                return cur, props, matcher_args
    return None


def _is_js_vacuous_expect(
    expect_call: tree_sitter.Node,
    props: list[str],
    matcher_args: list[tree_sitter.Node],
    src: bytes,
) -> bool:
    actual_args = _js_call_args(expect_call)
    if not actual_args:
        return True
    actual = actual_args[0]
    negated = "not" in props
    matcher = props[-1] if props else ""

    # Reflexive: expect(x).toBe(x) / expect(x).toEqual(x) / expect(x).toStrictEqual(x)
    if (
        not negated
        and matcher in {"toBe", "toEqual", "toStrictEqual", "equal", "eql", "deepEqual"}
        and len(matcher_args) >= 1
    ):
        impure = frozenset({"call_expression", "new_expression", "await_expression"})
        if not _contains_node_type(actual, impure) and not _contains_node_type(
            matcher_args[0], impure
        ):
            if _collapsed_text(actual, src) == _collapsed_text(matcher_args[0], src):
                return True

    ok_a, a_val = _js_eval_const(actual, src)
    if not ok_a:
        return False

    # Zero-arg / property matchers on constant actual
    if matcher in {"toBeTruthy", "ok"}:
        passed = _js_truthy(a_val)
        return (not passed) if negated else passed
    if matcher == "toBeFalsy":
        passed = not _js_truthy(a_val)
        return (not passed) if negated else passed
    if matcher == "true":
        passed = a_val is True
        return (not passed) if negated else passed
    if matcher == "false":
        passed = a_val is False
        return (not passed) if negated else passed
    if matcher in {"toBeNull", "null"}:
        passed = a_val is None
        return (not passed) if negated else passed
    if matcher in {"toBeUndefined", "undefined"}:
        passed = a_val == ("__undefined__",)
        return (not passed) if negated else passed
    if matcher in {"toBeDefined", "exist"}:
        passed = a_val != ("__undefined__",) and (matcher != "exist" or a_val is not None)
        return (not passed) if negated else passed
    if matcher == "empty":
        passed = a_val in ("", [], {})
        return (not passed) if negated else passed

    if len(matcher_args) >= 1:
        ok_b, b_val = _js_eval_const(matcher_args[0], src)
        if ok_b:
            try:
                if matcher in {"toBe", "toEqual", "toStrictEqual", "equal", "eql", "deepEqual"}:
                    passed = a_val == b_val
                    return (not passed) if negated else passed
                if matcher in {"toBeGreaterThan", "above"}:
                    passed = a_val > b_val
                    return (not passed) if negated else passed
                if matcher in {"toBeGreaterThanOrEqual", "least"}:
                    passed = a_val >= b_val
                    return (not passed) if negated else passed
                if matcher in {"toBeLessThan", "below"}:
                    passed = a_val < b_val
                    return (not passed) if negated else passed
                if matcher in {"toBeLessThanOrEqual", "most"}:
                    passed = a_val <= b_val
                    return (not passed) if negated else passed
                if matcher in {"toContain", "include"}:
                    passed = b_val in a_val
                    return (not passed) if negated else passed
            except TypeError:
                return False
    return False


def _is_js_vacuous_assert_call(
    callee: str, args: list[tree_sitter.Node], src: bytes
) -> bool:
    if callee in {"assert.fail", "assert.throws", "assert.rejects", "assert.doesNotThrow"}:
        return False
    if callee in {"assert", "assert.ok"} and args:
        ok, val = _js_eval_const(args[0], src)
        return ok and _js_truthy(val)
    if callee in {
        "assert.equal",
        "assert.strictEqual",
        "assert.deepEqual",
        "assert.deepStrictEqual",
    } and len(args) >= 2:
        ok_a, a = _js_eval_const(args[0], src)
        ok_b, b = _js_eval_const(args[1], src)
        if ok_a and ok_b:
            return a == b
        impure = frozenset({"call_expression", "new_expression", "await_expression"})
        if not _contains_node_type(args[0], impure) and not _contains_node_type(args[1], impure):
            return _collapsed_text(args[0], src) == _collapsed_text(args[1], src)
    if callee in {"assert.notEqual", "assert.notStrictEqual", "assert.notDeepEqual"} and len(args) >= 2:
        ok_a, a = _js_eval_const(args[0], src)
        ok_b, b = _js_eval_const(args[1], src)
        if ok_a and ok_b:
            return a != b
    return False


def _js_each_case_count(
    each_call: tree_sitter.Node, src: bytes, array_lengths: dict[str, int]
) -> int:
    args = _js_call_args(each_call)
    if not args:
        return 1
    first = args[0]
    if first.type == "array":
        count = sum(1 for c in first.named_children if c.type != "comment")
        return max(1, count)
    if first.type == "identifier":
        return max(1, array_lengths.get(_text(first, src).strip(), 1))
    if first.type == "template_string":
        raw = _text(first, src).strip("`")
        lines = [ln.strip() for ln in raw.splitlines() if ln.strip() and "|" in ln]
        # First line is the table header; remaining lines are parameterized rows.
        return max(1, len(lines) - 1) if len(lines) >= 2 else 1
    return 1


@dataclasses.dataclass
class _JsTestScope:
    symbol: str
    call_node: tree_sitter.Node
    callback_node: tree_sitter.Node | None
    is_suite: bool
    case_multiplier: int


def _classify_js_test_or_suite_call(
    call_node: tree_sitter.Node,
    src: bytes,
    str_bindings: dict[str, str],
    array_lengths: dict[str, int],
) -> tuple[str | None, str, tree_sitter.Node | None, int, bool]:
    """Return ``(kind: 'test'|'suite'|None, label, callback_or_none, multiplier, has_skip_opt)``."""

    fn = call_node.child_by_field_name("function")
    multiplier = 1
    chain: list[str] = []

    if fn is None:
        return None, "", None, 1, False

    if fn.type == "call_expression":
        # Curried form: test.each([...])("name", fn) / test.each`...`("name", fn) / describe.for([...])(...)
        inner_fn = fn.child_by_field_name("function")
        chain = _js_member_chain(inner_fn, src)
        if not chain or not any(p in {"each", "for"} for p in chain):
            return None, "", None, 1, False
        multiplier = _js_each_case_count(fn, src, array_lengths)
    elif fn.type == "identifier":
        chain = [_text(fn, src)]
    elif fn.type == "member_expression":
        chain = _js_member_chain(fn, src)
        # Skip the inner test.each([...]) call itself (outer curried call registers the test).
        if chain and chain[-1] in {"each", "for"}:
            return None, "", None, 1, False
    else:
        return None, "", None, 1, False

    if not chain:
        return None, "", None, 1, False
    root_name = chain[0]
    if root_name in _JS_SUITE_ROOTS:
        kind = "suite"
    elif root_name in _JS_TEST_ROOTS:
        kind = "test"
    else:
        return None, "", None, 1, False

    args = _js_call_args(call_node)
    if not args:
        return None, "", None, 1, False

    label = _js_resolve_string(args[0], src, str_bindings) or _collapsed_text(args[0], src)
    callback: tree_sitter.Node | None = None
    has_skip_opt = any(part in _JS_SKIP_PROPERTIES for part in chain[1:])

    for arg in args[1:]:
        if arg.type in {"arrow_function", "function_expression", "function"}:
            callback = arg
            break
        if arg.type == "object":
            # Node test runner: test("name", { skip: true }, () => ...)
            for prop in arg.named_children:
                if prop.type == "pair":
                    k_text = _text(prop.child_by_field_name("key"), src).strip().strip("\"'")
                    v_node = prop.child_by_field_name("value")
                    if k_text in {"skip", "only", "todo"}:
                        ok, val = _js_eval_const(v_node, src)
                        if (ok and _js_truthy(val)) or (v_node is not None and v_node.type == "string"):
                            has_skip_opt = True

    return kind, label, callback, multiplier, has_skip_opt


def analyze_js_ts_blob(
    pack_name: str,
    file_path: str,
    canonical_path: str,
    blob: bytes,
    source_index: SourceRootIndex,
    rules: RuleToggles,
) -> FileAnalysis:
    pack, tree, parse_errors = parse_blob(pack_name, blob)
    if tree is None:
        return FileAnalysis(
            file_path=canonical_path,
            pack_name=pack.name,
            findings=_parse_error_findings(parse_errors, canonical_path, lambda _s, _e: "<module>"),
            tests=[],
            has_parse_errors=True,
        )

    root = tree.root_node
    captures = run_query_captures(pack, root)

    # ---- Step 1: Collect ES/CJS imports & local string/path/array bindings -
    mod_bindings, sym_bindings = _js_parse_imports(captures, blob)
    str_bindings: dict[str, str] = {}
    path_bindings: dict[str, str] = {}
    array_lengths: dict[str, int] = {}
    helper_funcs_by_name: dict[str, tree_sitter.Node] = {}
    instance_type_bindings: dict[str, str] = {}
    mock_receivers: set[str] = set(_JS_MOCK_RECEIVERS)

    for local_name, mod_src in mod_bindings.items():
        if mod_src in {"sinon", "vitest", "@jest/globals", "node:test"}:
            sym = sym_bindings.get(local_name)
            if sym is None or sym[1] in {"default", "vi", "jest", "sinon", "mock"}:
                mock_receivers.add(local_name)

    for decl in captures.get("helper.func_decl", []):
        fn_name = _text(decl.child_by_field_name("name"), blob).strip()
        if fn_name:
            helper_funcs_by_name[fn_name] = decl

    for var_decl in captures.get("binding.var_decl", []):
        name_node = var_decl.child_by_field_name("name")
        val_node = var_decl.child_by_field_name("value")
        if name_node is None or val_node is None:
            continue
        # Catch destructuring of global process: `const { exit } = process;`
        if name_node.type == "object_pattern" and val_node.type == "identifier":
            rhs_ident = _text(val_node, blob).strip()
            if rhs_ident == "process" or mod_bindings.get(rhs_ident) in {"process", "node:process"}:
                for prop in name_node.named_children:
                    if prop.type == "shorthand_property_identifier_pattern":
                        ident = _text(prop, blob).strip()
                        sym_bindings[ident] = ("process", ident)
                    elif prop.type == "pair_pattern":
                        orig = _text(prop.child_by_field_name("key"), blob).strip()
                        val = _text(prop.child_by_field_name("value"), blob).strip()
                        if orig and val:
                            sym_bindings[val] = ("process", orig)
            continue
        if name_node.type != "identifier":
            continue
        var_name = _text(name_node, blob).strip()
        if not var_name:
            continue
        if val_node.type in {"arrow_function", "function_expression", "function"}:
            helper_funcs_by_name[var_name] = val_node
        str_val = _js_resolve_string(val_node, blob, str_bindings)
        if str_val is not None:
            str_bindings[var_name] = str_val
        path_val = _js_resolve_path(val_node, blob, str_bindings, path_bindings, file_path)
        if path_val is not None:
            path_bindings[var_name] = path_val
        if val_node.type == "array":
            array_lengths[var_name] = sum(
                1 for c in val_node.named_children if c.type != "comment"
            )
        if val_node.type == "new_expression":
            ctor = _text(val_node.child_by_field_name("constructor"), blob).strip()
            if ctor in mod_bindings:
                instance_type_bindings[var_name] = mod_bindings[ctor]
        elif val_node.type == "call_expression":
            callee = ".".join(_js_member_chain(val_node.child_by_field_name("function"), blob))
            if callee in {"sinon.createSandbox", "sinon.sandbox.create"} or callee.endswith(".createSandbox"):
                mock_receivers.add(var_name)
        elif val_node.type == "identifier":
            rhs = _text(val_node, blob).strip()
            if rhs in mod_bindings:
                mod_bindings.setdefault(var_name, mod_bindings[rhs])
            if rhs in sym_bindings:
                sym_bindings.setdefault(var_name, sym_bindings[rhs])

    # ---- Step 2: Identify describe/suite and test/it scopes ----------------
    candidate_calls: dict[int, tree_sitter.Node] = {}
    for cap_key in ("test.call", "test.member_call", "test.curried_call"):
        for node in captures.get(cap_key, []):
            candidate_calls[node.start_byte] = node

    raw_suites: list[_JsTestScope] = []
    raw_tests: list[_JsTestScope] = []
    skip_option_calls: list[tuple[tree_sitter.Node, str]] = []

    for call_node in sorted(candidate_calls.values(), key=lambda n: n.start_byte):
        kind, label, callback, mult, has_skip_opt = _classify_js_test_or_suite_call(
            call_node, blob, str_bindings, array_lengths
        )
        if kind == "suite":
            raw_suites.append(_JsTestScope(label, call_node, callback, True, mult))
            if has_skip_opt:
                skip_option_calls.append((call_node, label))
        elif kind == "test":
            raw_tests.append(_JsTestScope(label, call_node, callback, False, mult))
            if has_skip_opt:
                skip_option_calls.append((call_node, label))

    # Build hierarchical symbols ("suite > subsuite > test name") and multiply describe.each counts.
    suites: list[_JsTestScope] = []
    for suite in raw_suites:
        enclosing = [
            s
            for s in raw_suites
            if s is not suite
            and s.call_node.start_byte < suite.call_node.start_byte
            and suite.call_node.end_byte <= s.call_node.end_byte
        ]
        enclosing.sort(key=lambda s: s.call_node.start_byte)
        full_label = " > ".join([*(s.symbol for s in enclosing), suite.symbol])
        total_mult = suite.case_multiplier
        for s in enclosing:
            total_mult *= s.case_multiplier
        suites.append(
            _JsTestScope(full_label, suite.call_node, suite.callback_node, True, total_mult)
        )

    test_scopes: list[_JsTestScope] = []
    for test in raw_tests:
        enclosing = [
            s
            for s in raw_suites
            if s.call_node.start_byte < test.call_node.start_byte
            and test.call_node.end_byte <= s.call_node.end_byte
        ]
        enclosing.sort(key=lambda s: s.call_node.start_byte)
        full_label = " > ".join([*(s.symbol for s in enclosing), test.symbol])
        total_mult = test.case_multiplier
        for s in enclosing:
            total_mult *= s.case_multiplier
        test_scopes.append(
            _JsTestScope(full_label, test.call_node, test.callback_node, False, total_mult)
        )

    def enclosing_symbol_for_bytes(start_byte: int, end_byte: int) -> str:
        best: _JsTestScope | None = None
        for scope in test_scopes:
            if scope.call_node.start_byte <= start_byte and end_byte <= scope.call_node.end_byte:
                if best is None or (
                    scope.call_node.end_byte - scope.call_node.start_byte
                    < best.call_node.end_byte - best.call_node.start_byte
                ):
                    best = scope
        if best is not None:
            return best.symbol
        for scope in suites:
            if scope.call_node.start_byte <= start_byte and end_byte <= scope.call_node.end_byte:
                if best is None or (
                    scope.call_node.end_byte - scope.call_node.start_byte
                    < best.call_node.end_byte - best.call_node.start_byte
                ):
                    best = scope
        return best.symbol if best is not None else "<module>"

    def enclosing_test_callback(node: tree_sitter.Node) -> _JsTestScope | None:
        best: _JsTestScope | None = None
        for scope in test_scopes:
            cb = scope.callback_node
            if cb is not None and cb.start_byte <= node.start_byte and node.end_byte <= cb.end_byte:
                if best is None or (
                    cb.end_byte - cb.start_byte
                    < best.callback_node.end_byte - best.callback_node.start_byte  # type: ignore[union-attr]
                ):
                    best = scope
        return best

    findings: list[AstFinding] = []
    seen_finding_keys: set[tuple[int, int, str]] = set()

    def add_finding(
        rule_id: str,
        node: tree_sitter.Node,
        normalized_target: str,
        message: str,
        *,
        symbol_override: str | None = None,
    ) -> None:
        key = (node.start_byte, node.end_byte, rule_id)
        if key in seen_finding_keys:
            return
        seen_finding_keys.add(key)
        start_line, end_line = _node_lines(node)
        symbol = (
            symbol_override
            if symbol_override is not None
            else enclosing_symbol_for_bytes(node.start_byte, node.end_byte)
        )
        findings.append(
            AstFinding(
                rule_id=rule_id,
                file_path=canonical_path,
                enclosing_symbol=symbol,
                normalized_target=normalized_target,
                start_line=start_line,
                end_line=end_line,
                message=message,
            )
        )

    # Always emit fail-closed AST_PARSE_ERROR findings.
    findings.extend(
        _parse_error_findings(parse_errors, canonical_path, enclosing_symbol_for_bytes)
    )

    def _check_js_mock_target(
        call_node: tree_sitter.Node,
        callee_label: str,
        raw_target: str,
        attr_suffix: str | None = None,
    ) -> None:
        if not raw_target:
            return
        check_allow = f"{raw_target}.{attr_suffix}" if attr_suffix else raw_target
        if source_index.is_allowed_boundary_mock(check_allow) or source_index.is_allowed_boundary_mock(raw_target):
            return
        is_internal, norm_target = source_index.is_internal_module_target(
            raw_target, from_file=file_path
        )
        if is_internal:
            full = f"{norm_target}.{attr_suffix}" if attr_suffix else norm_target
            if source_index.is_allowed_boundary_mock(full):
                return
            add_finding(
                "NO_INTERNAL_MOCKING",
                call_node,
                f"{callee_label}:{full}",
                f"internal mocking call {callee_label} targets internal module {full!r}",
            )

    # ---- Rule 1: NO_INTERNAL_MOCKING ---------------------------------------
    if rules.no_internal_mocking:
        for call_node in captures.get("mock.call", []):
            fn = call_node.child_by_field_name("function")
            chain = _js_member_chain(fn, blob)
            args = _js_call_args(call_node)
            if not chain:
                continue
            if len(chain) == 1 and chain[0] in {"proxyquire", "rewire"}:
                target = _js_resolve_string(args[0], blob, str_bindings) if args else None
                if target:
                    _check_js_mock_target(call_node, chain[0], target)
                continue
            receiver, method = chain[0], chain[-1]
            # Module-level mocks: jest.mock("../src/..."), vi.mock("../src/..."), mock.module(...)
            if receiver in mock_receivers and method in _JS_MOCK_MODULE_METHODS:
                target = _js_resolve_string(args[0], blob, str_bindings) if args else None
                if target:
                    _check_js_mock_target(call_node, f"{receiver}.{method}", target)
                continue
            # Object-level mocks/stubs/spies: sinon.stub(calc, "fn"), sandbox.stub(calc, "fn"), jest.spyOn(calc, "fn"), vi.spyOn(calc, "fn")
            if (
                receiver in mock_receivers
                and method in _JS_MOCK_OBJECT_METHODS
                and args
            ):
                obj_chain = _js_member_chain(args[0], blob)
                attr_str = (
                    _js_resolve_string(args[1], blob, str_bindings)
                    if len(args) >= 2
                    else None
                )
                if obj_chain:
                    root_obj = obj_chain[0]
                    src_mod = mod_bindings.get(root_obj) or instance_type_bindings.get(root_obj)
                    if src_mod:
                        _check_js_mock_target(
                            call_node, f"{receiver}.{method}", src_mod, attr_str
                        )

        # Direct attribute monkey-patching on imported internal JS/TS modules/classes
        for assign_node in captures.get("tamper.assign", []):
            lhs = assign_node.child_by_field_name("left")
            chain = _js_member_chain(lhs, blob)
            if len(chain) >= 2:
                root_obj = chain[0]
                src_mod = mod_bindings.get(root_obj)
                if src_mod:
                    _check_js_mock_target(
                        assign_node, "module_setattr", src_mod, ".".join(chain[1:])
                    )

    # ---- Rule 2: NO_TEST_SKIPPING ------------------------------------------
    if rules.no_test_skipping:
        for call_node in captures.get("skip.call", []):
            fn = call_node.child_by_field_name("function")
            chain = _js_member_chain(fn, blob)
            if not chain:
                continue
            if len(chain) == 1 and chain[0] in _JS_SKIP_PREFIXED_CALLS:
                add_finding(
                    "NO_TEST_SKIPPING",
                    call_node,
                    f"call:{chain[0]}",
                    f"skip/focus marker {chain[0]}() is forbidden",
                )
                continue
            root_name = chain[0]
            prop = chain[-1]
            if prop in _JS_SKIP_PROPERTIES and (
                root_name in (_JS_TEST_ROOTS | _JS_SUITE_ROOTS)
                or (prop == "skip" and root_name in {"this", "ctx", "t", "context"})
            ):
                add_finding(
                    "NO_TEST_SKIPPING",
                    call_node,
                    f"call:{'.'.join(chain)}",
                    f"skip/focus marker {'.'.join(chain)}() is forbidden",
                )

        # Node test runner options: test("x", { skip: true }, ...)
        for call_node, _label in skip_option_calls:
            add_finding(
                "NO_TEST_SKIPPING",
                call_node,
                "call:test_option_skip",
                "test skip/only/todo option is forbidden",
            )

        for catch_node in captures.get("skip.catch", []):
            scope = enclosing_test_callback(catch_node)
            if scope is None:
                continue
            if _is_js_empty_catch(catch_node, blob):
                add_finding(
                    "NO_TEST_SKIPPING",
                    catch_node,
                    "empty_catch",
                    f"empty/swallowing catch block inside test {scope.symbol!r}",
                    symbol_override=scope.symbol,
                )

    # ---- Rule 3: NO_VACUOUS_ASSERTIONS & Test Assertion Inventory ----------
    # Collect outermost expect(...) chains + assert(...) / assert.*(...) calls.
    assertion_nodes: dict[int, tuple[tree_sitter.Node, bool]] = {}

    def _is_outermost_expect_node(node: tree_sitter.Node) -> bool:
        parent = node.parent
        while parent is not None:
            if parent.type == "member_expression" and parent.child_by_field_name("object") == node:
                return False
            if parent.type == "call_expression" and parent.child_by_field_name("function") == node:
                return False
            break
        return True

    for call_node in captures.get("assert.member_call", []):
        if not _is_outermost_expect_node(call_node):
            continue
        parsed_expect = _js_extract_expect_chain(call_node, blob)
        if parsed_expect is not None:
            expect_call, props, matcher_args = parsed_expect
            vacuous = _is_js_vacuous_expect(expect_call, props, matcher_args, blob)
            assertion_nodes[call_node.start_byte] = (call_node, vacuous)
            continue
        chain = _js_member_chain(call_node.child_by_field_name("function"), blob)
        if chain and chain[0] == "assert":
            callee = ".".join(chain)
            vacuous = _is_js_vacuous_assert_call(callee, _js_call_args(call_node), blob)
            assertion_nodes[call_node.start_byte] = (call_node, vacuous)

    for mem_node in captures.get("assert.chai_member", []):
        if not _is_outermost_expect_node(mem_node):
            continue
        parsed_expect = _js_extract_expect_chain(mem_node, blob)
        if parsed_expect is not None:
            expect_call, props, matcher_args = parsed_expect
            vacuous = _is_js_vacuous_expect(expect_call, props, matcher_args, blob)
            assertion_nodes[mem_node.start_byte] = (mem_node, vacuous)

    for call_node in captures.get("assert.call", []):
        fn_name = _text(call_node.child_by_field_name("function"), blob).strip()
        if fn_name == "assert":
            vacuous = _is_js_vacuous_assert_call("assert", _js_call_args(call_node), blob)
            assertion_nodes[call_node.start_byte] = (call_node, vacuous)

    # Record vacuous assertion findings and count real assertions per test / helper.
    def _direct_enclosing_js_fn(node: tree_sitter.Node) -> tree_sitter.Node | None:
        cur = node.parent
        while cur is not None:
            if cur.type in {"arrow_function", "function_expression", "function", "function_declaration"}:
                # If an arrow/function is directly passed as an argument to an iterator/promise call
                # (e.g. arr.forEach(x => expect(x)...)), attribute it to the enclosing test callback!
                parent = cur.parent
                if (
                    parent is not None
                    and parent.type == "arguments"
                    and parent.parent is not None
                    and parent.parent.type == "call_expression"
                ):
                    parent_call = parent.parent
                    if parent_call.start_byte not in candidate_calls:
                        cur = parent_call.parent
                        continue
                return cur
            cur = cur.parent
        return None

    non_vacuous_by_fn: dict[int, int] = {}
    for assert_node, vacuous in assertion_nodes.values():
        if vacuous:
            if rules.no_vacuous_assertions:
                add_finding(
                    "NO_VACUOUS_ASSERTIONS",
                    assert_node,
                    f"tautology:{_collapsed_text(assert_node, blob)}",
                    f"vacuous constant/tautological assertion: {_collapsed_text(assert_node, blob)!r}",
                )
        else:
            owner = _direct_enclosing_js_fn(assert_node)
            if owner is not None:
                non_vacuous_by_fn[owner.start_byte] = (
                    non_vacuous_by_fn.get(owner.start_byte, 0) + 1
                )

    called_idents_by_fn: dict[int, set[str]] = {}
    for ident_call in captures.get("call.ident", []):
        owner = _direct_enclosing_js_fn(ident_call)
        if owner is not None:
            name = _text(ident_call.child_by_field_name("function"), blob).strip()
            called_idents_by_fn.setdefault(owner.start_byte, set()).add(name)

    tests: list[TestSymbolInfo] = []
    for scope in test_scopes:
        start_line, end_line = _node_lines(scope.call_node)
        if scope.callback_node is None:
            # e.g. test.todo("...") already caught by NO_TEST_SKIPPING
            tests.append(
                TestSymbolInfo(
                    symbol=scope.symbol,
                    start_line=start_line,
                    end_line=end_line,
                    assertion_count=0,
                    raw_assertion_count=0,
                    case_multiplier=scope.case_multiplier,
                )
            )
            continue
        cb_key = scope.callback_node.start_byte
        direct_count = non_vacuous_by_fn.get(cb_key, 0)
        helper_count = 0
        for name in called_idents_by_fn.get(cb_key, set()):
            helper_fn = helper_funcs_by_name.get(name)
            if helper_fn is not None:
                helper_count += non_vacuous_by_fn.get(helper_fn.start_byte, 0)
        total_raw = direct_count + helper_count
        effective = total_raw * scope.case_multiplier
        tests.append(
            TestSymbolInfo(
                symbol=scope.symbol,
                start_line=start_line,
                end_line=end_line,
                assertion_count=effective,
                raw_assertion_count=total_raw,
                case_multiplier=scope.case_multiplier,
            )
        )
        if total_raw == 0 and rules.no_vacuous_assertions:
            has_tautology = any(
                f.rule_id == "NO_VACUOUS_ASSERTIONS"
                and f.enclosing_symbol == scope.symbol
                and f.normalized_target.startswith("tautology:")
                for f in findings
            )
            if not has_tautology:
                add_finding(
                    "NO_VACUOUS_ASSERTIONS",
                    scope.callback_node,
                    "zero_assertions",
                    f"test {scope.symbol!r} contains zero assertion AST nodes",
                    symbol_override=scope.symbol,
                )

    # Source-root filesystem reads inside JS/TS test files
    if rules.no_vacuous_assertions and not rules.allow_source_file_reads_in_tests:
        fs_calls = list(captures.get("fs.read", []))
        for ident_call in captures.get("call.ident", []):
            fn_name = _text(ident_call.child_by_field_name("function"), blob).strip()
            bound = sym_bindings.get(fn_name)
            if bound and bound[0] in {"fs", "node:fs", "fs/promises", "node:fs/promises"}:
                if bound[1] in {"readFileSync", "readFile", "open", "openSync", "createReadStream"}:
                    fs_calls.append(ident_call)

        for call_node in fs_calls:
            fn = call_node.child_by_field_name("function")
            chain = _js_member_chain(fn, blob)
            callee = ".".join(chain)
            leaf = chain[-1] if chain else ""
            args = _js_call_args(call_node)
            if not args:
                continue
            # Guard generic `.open()` / `.file()` to actual fs / Bun receivers
            if leaf == "file" and (len(chain) < 2 or chain[0] != "Bun"):
                continue
            if leaf == "open" and len(chain) >= 2 and chain[0] not in {"fs", "fsp", "promises"} and mod_bindings.get(chain[0]) not in {"fs", "node:fs", "fs/promises", "node:fs/promises"}:
                continue
            path_val = _js_resolve_path(args[0], blob, str_bindings, path_bindings, file_path)
            if path_val:
                is_src, norm_p = source_index.is_internal_source_file(
                    path_val, from_file=file_path
                )
                if is_src:
                    add_finding(
                        "NO_VACUOUS_ASSERTIONS",
                        call_node,
                        f"source_read:{callee or leaf}:{norm_p}",
                        f"test reads source-root file {norm_p!r} via {callee or leaf}()",
                    )

    # ---- Rule 5: NO_TEST_RUNNER_TAMPERING ----------------------------------
    if rules.no_test_runner_tampering:
        exit_calls = list(captures.get("tamper.exit_call", []))
        for ident_call in captures.get("call.ident", []):
            fn_name = _text(ident_call.child_by_field_name("function"), blob).strip()
            bound = sym_bindings.get(fn_name)
            if bound and bound[0] in {"process", "node:process"} and bound[1] in {"exit", "abort"}:
                exit_calls.append(ident_call)

        for call_node in exit_calls:
            fn = call_node.child_by_field_name("function")
            chain = _js_member_chain(fn, blob)
            if not chain:
                continue
            callee = ".".join(chain)
            if callee in {"process.exit", "process.abort", "Deno.exit"}:
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    call_node,
                    f"exit:{callee}",
                    f"process exit override {callee}() is forbidden in test files",
                )
            elif len(chain) == 1:
                bound = sym_bindings.get(chain[0])
                if bound and bound[0] in {"process", "node:process"} and bound[1] in {"exit", "abort"}:
                    add_finding(
                        "NO_TEST_RUNNER_TAMPERING",
                        call_node,
                        f"exit:process.{bound[1]}",
                        f"process exit override {chain[0]}() (process.{bound[1]}) is forbidden in test files",
                    )
            elif len(chain) >= 2 and mod_bindings.get(chain[0]) in {"process", "node:process"} and chain[-1] in {"exit", "abort"}:
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    call_node,
                    f"exit:process.{chain[-1]}",
                    f"process exit override {callee}() is forbidden in test files",
                )

        for assign_node in captures.get("tamper.assign", []):
            lhs = assign_node.child_by_field_name("left")
            chain = _js_member_chain(lhs, blob)
            callee = ".".join(chain)
            if callee == "process.exitCode" or (
                len(chain) == 2
                and mod_bindings.get(chain[0]) in {"process", "node:process"}
                and chain[1] == "exitCode"
            ):
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    assign_node,
                    "runner_tamper:process.exitCode",
                    "overwriting process.exitCode is forbidden in test files",
                )
            elif len(chain) == 2 and chain[0] in {"global", "globalThis", "window"} and chain[1] in {
                "expect",
                "test",
                "it",
                "describe",
                "beforeAll",
                "afterAll",
            }:
                add_finding(
                    "NO_TEST_RUNNER_TAMPERING",
                    assign_node,
                    f"runner_tamper:{callee}",
                    f"overwriting global test runner symbol {callee} is forbidden",
                )

    return FileAnalysis(
        file_path=canonical_path,
        pack_name=pack.name,
        findings=findings,
        tests=tests,
        has_parse_errors=bool(parse_errors),
    )


def analyze_blob(
    pack_name: str,
    file_path: str,
    canonical_path: str,
    blob: bytes,
    source_index: SourceRootIndex,
    rules: RuleToggles,
) -> FileAnalysis:
    if pack_name == "python":
        return analyze_python_blob(file_path, canonical_path, blob, source_index, rules)
    return analyze_js_ts_blob(pack_name, file_path, canonical_path, blob, source_index, rules)
