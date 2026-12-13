"""Research-only common source-call evidence contract; no agent promotion."""
from __future__ import annotations

import ast
import hashlib
import tokenize
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_QUERIES = 1000


@dataclass(frozen=True, order=True)
class Anchor:
    path: str
    line: int
    column: int  # one-based UTF-8 byte offset, like CPython AST
    kind: str
    name: str


@dataclass(frozen=True)
class Query:
    id: str
    module: str
    path: str
    line: int
    column: int
    end_line: int
    end_column: int
    lsp_line: int
    lsp_character: int
    spelling: str


@dataclass(frozen=True)
class Observation:
    query_id: str
    backend: str
    status: str
    anchors: tuple[Anchor, ...] = ()
    symbols: tuple[str, ...] = ()
    reason: str = ""
    # Evidence only: not an allocation, call-target uniqueness, or registration.


def key(path, line, column):
    return f"{path}:{line}:{column}"


def call_key(path, node):
    return f"{key(path, node.lineno, node.col_offset + 1)}:{node.end_lineno}:{node.end_col_offset + 1}"


def source_text(path: Path) -> str:
    with tokenize.open(path) as handle:
        return handle.read()


def query_population(index, *, limit=MAX_QUERIES):
    queries = []
    declarations = {}
    for module, unit in sorted(index.modules.items()):
        lines = source_text(index.root / unit.path).split("\n")
        for node in ast.walk(unit.tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                kind = "class" if isinstance(node, ast.ClassDef) else "function"
                anchor = Anchor(unit.path, node.lineno, node.col_offset + 1, kind, node.name)
                declarations.setdefault((unit.path, node.lineno), []).append(anchor)
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            if isinstance(fn, ast.Name):
                spelling = fn.id
                row, byte = fn.lineno, fn.col_offset
            elif isinstance(fn, ast.Attribute):
                spelling = fn.attr
                row = fn.end_lineno
                byte = fn.end_col_offset - len(fn.attr.encode("utf-8"))
            else:
                continue
            # LSP uses UTF-16, not AST byte offsets. Query at the name token.
            prefix = lines[row - 1].encode("utf-8")[:byte].decode("utf-8")
            character = len(prefix.encode("utf-16-le")) // 2
            queries.append(Query(
                call_key(unit.path, node),
                module, unit.path, node.lineno, node.col_offset + 1,
                node.end_lineno, node.end_col_offset + 1, row - 1, character, spelling,
            ))
    # Deterministic, reference-independent sampling when a budget is exceeded.
    # No denominator is silently reduced; unqueried sites are reported.
    unique = {q.id: q for q in queries}
    selected = sorted(unique.values(), key=lambda q: hashlib.sha256(q.id.encode()).digest())
    selected = sorted(selected if limit is None else selected[:limit], key=lambda q: (q.path, q.line, q.column))
    return selected, declarations, len(unique)


def normalize_declaration(root, declarations, path, line, name=None):
    try:
        relative = Path(path).resolve().relative_to(root).as_posix()
    except (ValueError, OSError, TypeError):
        return None
    matches = declarations.get((relative, line), [])
    if name is not None:
        matches = [anchor for anchor in matches if anchor.name == name]
    # Do not guess across lines or infer a declaration by a name alone.
    return matches[0] if len(matches) == 1 else None


def observation(query, backend, anchors=(), symbols=(), reason=""):
    anchors = tuple(sorted(set(anchors)))
    symbols = tuple(sorted(set(symbols)))
    status = ("mixed_declaration_evidence" if anchors and symbols else
              "multiple_local_declarations" if len(anchors) > 1 else
              "local_declaration" if anchors else
              "symbol_only" if symbols else "unresolved")
    return asdict(Observation(query.id, backend, status, anchors, symbols, reason))


def combine(query, rows):
    """Conservative hybrid: no union of incompatible declarations."""
    by_backend = {r["backend"]: r for r in rows}
    sets = [
        {Anchor(**a) for a in r["anchors"]}
        for r in by_backend.values() if r["anchors"]
    ]
    if sets and any(s != sets[0] for s in sets[1:]):
        return observation(query, "hybrid", reason="conflicting_local_declarations")
    symbols = {s for r in rows for s in r["symbols"]}
    # Qualified names are retained as separate evidence in raw rows. Never
    # promote a union of name strings or a single backend's type to ownership.
    if sets and len(sets[0]) == 1 and len(sets) >= 2 and not symbols:
        return observation(query, "hybrid", sets[0], reason="local_anchor_agreement")
    if sets:
        return observation(query, "hybrid", reason="unconfirmed_local_declaration")
    return observation(query, "hybrid", reason=(
        "symbol_evidence_only" if symbols else "no_local_evidence"
    ))
