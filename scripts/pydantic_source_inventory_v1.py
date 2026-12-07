"""Source-only Pydantic candidate inventory; never import scanned source.

This is an independent candidate collector, not an adjudicator or scanner.
Every Python/stub/notebook blob receives a coverage record; no role is silently
excluded. AST matches and role hints are provisional, not truth labels.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import tokenize

from pydantic_supply_chain_candidates import collect, config_candidate, config_facts, counts

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "research/pydantic-source-accuracy-v1/cohort.json"


def git(path, *args):
    return subprocess.check_output(
        ["git", "-C", str(path), *args], stderr=subprocess.PIPE, timeout=600
    )


def role(path):
    parts = [x.lower() for x in PurePosixPath(path).parts]
    if any(x in {".venv", "venv", "site-packages", "dist-packages", "node_modules", "vendor", "vendored"} for x in parts):
        return "bundled_dependency_candidate"
    if any(x in {"test", "tests"} or x.startswith("test_") or x.endswith("_test.py") for x in parts):
        return "test"
    if path.endswith(".ipynb"):
        return "notebook"
    if any(x in {"example", "examples", "demo", "demos", "tutorial", "tutorials"} for x in parts):
        return "example"
    return "application_or_support_unreviewed"


def name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return name(node.value) + "." + node.attr
    if isinstance(node, ast.Subscript):
        return name(node.value)
    return ""


def parse_unit(text, cell=None):
    tree = ast.parse(text)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    def scope(node):
        chain = []
        while node in parents:
            node = parents[node]
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                chain.append(node.name)
        return ".".join(reversed(chain)) or "<module>"
    def loc(node):
        return {"line": node.lineno, "end_line": node.end_lineno, "scope": scope(node), "cell": cell}
    imports, calls, defs, aliases = [], [], [], []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            module = node.module if isinstance(node, ast.ImportFrom) else None
            for a in node.names:
                imports.append({**loc(node), "module": module, "relative_level": getattr(node, "level", 0), "symbol": a.name, "alias": a.asname})
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            defs.append({**loc(node), "name": node.name, "kind": type(node).__name__, "bases": [name(x) for x in getattr(node, "bases", [])]})
        elif isinstance(node, ast.Call):
            callee = name(node.func)
            parent = parents.get(node)
            binding = []
            if isinstance(parent, ast.Assign):
                binding = [name(t) for t in parent.targets]
            elif isinstance(parent, (ast.AnnAssign, ast.NamedExpr)):
                binding = [name(parent.target)]
            calls.append({**loc(node), "callee": callee, "bindings": binding, "parent_kind": type(parent).__name__, "keyword_names": [k.arg for k in node.keywords]})
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            if isinstance(node.value, (ast.Name, ast.Attribute, ast.Subscript)):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                aliases.append({**loc(node), "targets": [name(x) for x in targets], "value": name(node.value)})
    return {"imports": imports, "calls": calls, "definitions": defs, "aliases": aliases, "supply_chain_candidates": collect(tree, parents, loc)}


def units(raw, path):
    if path.endswith(".ipynb"):
        notebook = json.loads(raw)
        for i, cell in enumerate(notebook["cells"]):
            if cell.get("cell_type") == "code":
                src = cell.get("source", "")
                yield i, "".join(src) if isinstance(src, list) else src
    else:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        yield None, raw.decode(encoding)


def inspect(repo, case):
    sha = case["sha"]
    assert git(repo, "rev-parse", "FETCH_HEAD").decode().strip() == sha
    tree = git(repo, "ls-tree", "-rz", "--full-tree", sha)
    entries = []
    for row in tree.split(b"\0"):
        if not row:
            continue
        meta, raw_path = row.split(b"\t", 1)
        mode, kind, blob = meta.decode().split()
        path = raw_path.decode("utf-8", errors="surrogateescape")
        entries.append((mode, kind, blob, path))
    files = []
    configs = []
    symbols = {"Agent", "AbstractAgent", "WrapperAgent", "CollabAgent"}
    # First pass keeps syntactic facts for all units; review may resolve across files.
    for mode, kind, blob, path in entries:
        if kind != "blob" or not path.lower().endswith((".py", ".pyi", ".ipynb")):
            if kind == "blob" and config_candidate(path):
                rec = {"path": path, "blob_sha": blob, "mode": mode, "role_hint": role(path), "facts": [], "status": "read"}
                try:
                    if mode == "120000":
                        raise ValueError("symlink_not_followed")
                    if int(git(repo, "cat-file", "-s", blob)) > 2_000_000:
                        raise ValueError("config_size_limit")
                    raw = git(repo, "cat-file", "blob", blob)
                    actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                    if actual != blob:
                        raise ValueError("Git blob mismatch")
                    if raw.startswith(b"version https://git-lfs.github.com/spec/v1"):
                        raise ValueError("Git LFS pointer")
                    rec["facts"] = config_facts(raw.decode("utf-8-sig"), path)
                except Exception as exc:
                    rec["status"] = "unresolved"
                    rec["reason"] = type(exc).__name__
                configs.append(rec)
            continue
        record = {"path": path, "blob_sha": blob, "mode": mode, "role_hint": role(path), "units": [], "errors": []}
        if mode == "120000":
            record["errors"].append("symlink_not_followed")
            files.append(record)
            continue
        try:
            raw = git(repo, "cat-file", "blob", blob)
            actual = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            if actual != blob:
                raise ValueError("Git blob mismatch")
            if raw.startswith(b"version https://git-lfs.github.com/spec/v1"):
                raise ValueError("Git LFS pointer, source unavailable")
            for cell, source in units(raw, path):
                try:
                    unit = parse_unit(source, cell)
                    record["units"].append(unit)
                    for imp in unit["imports"]:
                        mod = imp["module"] or imp["symbol"]
                        if mod == "pydantic_ai" or mod.startswith("pydantic_ai."):
                            symbols.add(imp["alias"] or imp["symbol"].split(".")[0])
                except (SyntaxError, ValueError) as e:
                    record["errors"].append({"cell": cell, "error": str(e)})
        except Exception as e:
            record["errors"].append(str(e))
        files.append(record)
    # Flag potentially relevant calls, including wrappers/factories with non-Agent
    # names via enclosing definitions and symbol aliases. Preserve all syntactic
    # facts in artifact for manual resolution; this heuristic is not exhaustive.
    changed = True
    while changed:
        prior = len(symbols)
        for f in files:
            for u in f["units"]:
                for a in u["aliases"]:
                    if a["value"].split(".")[-1] in symbols:
                        symbols.update(t.split(".")[-1] for t in a["targets"] if t)
                for d in u["definitions"]:
                    if any(b.split(".")[-1] in symbols for b in d["bases"]):
                        symbols.add(d["name"])
                for call in u["calls"]:
                    if call["callee"].split(".")[-1] in symbols or call["callee"].startswith("pydantic_ai."):
                        if call["scope"] != "<module>":
                            symbols.update(call["scope"].split("."))
        changed = len(symbols) != prior
    for f in files:
        for u in f["units"]:
            u["candidate_calls"] = [c for c in u["calls"] if c["callee"].split(".")[-1] in symbols or "agent" in c["callee"].lower() or c["callee"].startswith("pydantic_ai.")]
        f["status"] = "parse_or_read_unresolved" if f["errors"] else "parsed"
    return {
        "case": case, "tree_sha": git(repo, "rev-parse", sha + "^{tree}").decode().strip(),
        "tree_entries": len(entries), "source_file_count": len(files),
        "non_python_tree_entries": [{"path": p, "mode": m, "kind": k, "sha": b} for m,k,b,p in entries if not (k=="blob" and p.lower().endswith((".py", ".pyi", ".ipynb")))],
        "files": files, "candidate_symbols": sorted(symbols),
        "configuration_candidates": configs, "supply_chain_summary": counts(files, configs),
        "adjudication_complete": False, "certified_precision": None, "certified_recall": None,
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--shard", type=int, required=True, choices=range(4))
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    cases = json.loads(MANIFEST.read_text())["cases"]
    if len(cases) != 34 or len({c["repo"].lower() for c in cases}) != 34:
        raise ValueError("wrong population")
    summaries = []
    for case in cases[args.shard::4]:
        if case["framework_stratum"] != "pydantic-ai" or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", case["repo"]) or not re.fullmatch(r"[0-9a-f]{40}", case["sha"]):
            raise ValueError("invalid pinned target")
        try:
            with tempfile.TemporaryDirectory() as tmp:
                git(tmp, "init", "-q")
                git(tmp, "remote", "add", "origin", "https://github.com/" + case["repo"] + ".git")
                git(tmp, "fetch", "--quiet", "--depth=1", "origin", case["sha"])
                result = inspect(tmp, case)
            out = args.output / (case["case_id"] + ".json")
            out.write_text(json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n")
            summaries.append({"case_id": case["case_id"], "source_files": result["source_file_count"], "unresolved_files": sum(bool(f["errors"]) for f in result["files"]), "candidate_calls": sum(len(u["candidate_calls"]) for f in result["files"] for u in f["units"]), "adjudication_complete": False, "supply_chain_summary": result["supply_chain_summary"]})
        except Exception as e:
            summaries.append({"case_id": case["case_id"], "error": str(e), "adjudication_complete": False})
        print(json.dumps(summaries[-1]), flush=True)
        (args.output / "summary.json").write_text(json.dumps(summaries, indent=2) + "\n")
    if any("error" in s for s in summaries):
        raise SystemExit("One or more pinned repositories unavailable; see artifact")


if __name__ == "__main__":
    main()
