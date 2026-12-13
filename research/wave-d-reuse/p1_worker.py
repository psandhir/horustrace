"""P1A exact-source query study. No framework graph promotion."""
from __future__ import annotations

import argparse
import ast
import json
import resource
import shutil
import tempfile
from collections import Counter, defaultdict
from dataclasses import asdict
from pathlib import Path

from horustrace.pydantic_program_candidate import build_pydantic_program_report
from horustrace.pydantic_sdk_contracts import sdk_dependency_evidence
from p0_backends import astroid_backend, baseline, make_index, pyright_backend
from p0_contract import Query, call_key, query_population, source_text
from p0_run import config
from p1_sdk import install_projection, witnesses

MAX_TARGET_QUERIES = 2000
SDK_NAMES = {"Agent", "tool", "tool_plain", "Tool", "FunctionToolset", "add_tool"}


def select(index, ref):
    queries, declarations, total = query_population(index, limit=None)
    reference = witnesses(ref)
    sites = {(a["path"], a["line"]) for r in reference for a in r["anchors"]
             if a["cell"] is None and a["path"].endswith(".py")}
    aliases = defaultdict(set)
    for _, unit in index.modules.items():
        for n in ast.walk(unit.tree):
            if isinstance(n, ast.ImportFrom) and (
                n.module == "pydantic_ai" or (n.module or "").startswith("pydantic_ai.")
            ):
                for a in n.names:
                    if a.name in SDK_NAMES:
                        aliases[unit.path].add(a.asname or a.name)
    selected, rationale = [], {}
    for q in queries:
        why = []
        if any((q.path, line) in sites for line in range(q.line, q.end_line + 1)):
            why.append("reference_start_line_in_call_span")
        if q.spelling in SDK_NAMES or q.spelling in aliases[q.path]:
            why.append("lexical_sdk_candidate_or_lookalike")
        if why:
            selected.append(q)
            rationale[q.id] = why
    if len(selected) > MAX_TARGET_QUERIES:
        raise ValueError("targeted population exceeds cap; split explicitly, do not sample")
    # Bare decorator member expressions are a distinct query population.
    bare = []
    for module, unit in index.modules.items():
        lines = source_text(index.root / unit.path).split("\n")
        for n in ast.walk(unit.tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for d in n.decorator_list:
                    if isinstance(d, ast.Attribute) and d.attr in {"tool", "tool_plain"}:
                        if isinstance(n, ast.ClassDef):
                            continue
                        prefix = lines[d.end_lineno - 1].encode("utf-8")[
                            :d.end_col_offset-len(d.attr.encode("utf-8"))].decode("utf-8")
                        query = Query(call_key(unit.path, d), module, unit.path, d.lineno,
                                      d.col_offset+1, d.end_lineno, d.end_col_offset+1,
                                      d.end_lineno-1, len(prefix.encode("utf-16-le"))//2, d.attr)
                        selected.append(query)
                        rationale[query.id] = ["bare_registration_decorator"]
                        bare.append(query.id)
    if len(selected) > MAX_TARGET_QUERIES:
        raise ValueError("combined targeted population exceeds cap; split explicitly")
    selected.sort(key=lambda q: (q.path, q.line, q.column, q.end_line, q.end_column))
    return selected, declarations, {"all_call_sites": total, "targeted": len(selected),
                                    "not_targeted": total-len(selected)+len(bare),
                                    "selection": rationale, "bare_decorators": bare,
                                    "index_diagnostics": index.diagnostics}


def evidence_kind(row, sdk):
    """Only exact projection anchors; never use a name-only type as ownership."""
    if sdk["status"] != "projected":
        return "sdk_version_or_projection_unresolved"
    anchors = row["anchors"]
    if not anchors:
        return "no_normalized_declaration"
    if row["status"] != "local_declaration" or row["symbols"] or len(anchors) != 1:
        return "ambiguous_or_mixed"
    if row["backend"] == "pyright" and not row["reason"].startswith(
        "nonlocal_or_non_declaration_locations:0;"
    ):
        return "unresolved_additional_locations"
    anchor = anchors[0]
    if anchor["path"] != sdk["projection_path"]:
        return "target_local_declaration"
    allowed = {("Agent", sdk["class"]["projection_line"]): "sdk_agent_class",
               **{(name, data["projection_line"]): "sdk_" + name
                  for name, data in sdk["methods"].items()}}
    return allowed.get((anchor["name"], anchor["line"]), "unrecognized_projection_anchor")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("baseline", "astroid", "pyright"), required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--cohort-diagnostics", action="store_true")
    args = parser.parse_args()
    ref = json.loads((args.data / "reference.json").read_bytes())
    meta = args.data / "dependencies"
    paths = [p.relative_to(meta) for p in meta.rglob("*") if p.is_file()]
    dep = sdk_dependency_evidence(meta, paths)
    exclusions = json.loads((args.data / "dependency_exclusions.json").read_bytes())
    if exclusions:
        dep["boundaries"].append("excluded_tracked_dependency_inputs")
        dep.update(selection="unresolved", declared_lock_version_candidate=None, contract=None)
    original = make_index(args.root.resolve())
    queries, declarations, population = select(original, ref)
    # The baseline must operate on the original target only. Adding an SDK
    # stub to that index would incorrectly turn external imports into locals.
    if args.backend == "baseline":
        rows, detail = baseline(original, queries, declarations)
        report = build_pydantic_program_report(original, dependency_evidence=dep)
        for key in ("source_constructor_sites", "scoped_registration_witnesses",
                    "variant_registration_witnesses", "class_collection_templates",
                    "factory_invocation_witnesses"):
            detail[key] = report[key]
        if args.cohort_diagnostics:
            # Reuse the reviewed pilot correspondence functions; do not build
            # another ownership resolver or canonical graph.
            from run_wave_d_pilot import (
                correspond, correspond_constructor_sites,
                correspond_factory_variants, correspond_registration_witnesses,
            )
            detail["cohort_diagnostics"] = {
                "entities": correspond(ref, report["semantic_discovery"]["entities"],
                                       original.root, candidate=True),
                "constructor_sites": correspond_constructor_sites(
                    ref, report["source_constructor_sites"]),
                "scoped_strict": correspond_registration_witnesses(
                    ref, report["scoped_registration_witnesses"]),
                "scoped_decorator_reconciled": correspond_registration_witnesses(
                    ref, report["scoped_registration_witnesses"],
                    allow_decorator_anchors=True),
                "variants_strict": correspond_factory_variants(
                    ref, report["factory_invocation_witnesses"],
                    report["variant_registration_witnesses"]),
                "variants_decorator_reconciled": correspond_factory_variants(
                    ref, report["factory_invocation_witnesses"],
                    report["variant_registration_witnesses"],
                    allow_decorator_anchors=True),
                "score_eligible": False,
            }
        sdk = {"status": "baseline_external_import_witness",
               "selected_version": dep.get("declared_lock_version_candidate")}
    else:
        with tempfile.TemporaryDirectory(prefix="p1-overlay-") as directory:
            root = Path(directory) / "source"
            shutil.copytree(args.root, root)
            index = make_index(root)
            sdk = install_projection(root, index, dep, args.data / "sdk",
                                     expand=args.cohort_diagnostics)
            config(root)
            index = make_index(root)
            _, declarations, _ = query_population(index, limit=0)
            if args.backend == "astroid":
                rows, detail = astroid_backend(index, queries, declarations, include_decorators=True)
            else:
                rows, detail = pyright_backend(index, queries, declarations,
                                               targeted_diagnostics=args.cohort_diagnostics)
            # Temporary paths in backend diagnostics must not become identity.
            # Preserve diagnostics, normalize only this known overlay prefix.
            encoded = json.dumps({"rows": rows, "detail": detail}, sort_keys=True)
            encoded = encoded.replace(root.as_posix(), "/approved-overlay")
            decoded = json.loads(encoded)
            rows, detail = decoded["rows"], decoded["detail"]
            for row in rows:
                row["sdk_evidence_kind"] = evidence_kind(row, sdk)
    if [r["query_id"] for r in rows] != [q.id for q in queries]:
        raise ValueError("query population mismatch")
    peak = Path("/sys/fs/cgroup/memory.peak")
    try:
        memory = int(peak.read_text())
    except (ValueError, OSError):
        memory = None
    print(json.dumps({"backend": args.backend, "score_eligible": False,
                      "queries": [asdict(q) for q in queries], "observations": rows,
                      "population": population, "sdk_projection": sdk,
                      "dependency_evidence": dep, "backend_detail": detail,
                      "memory_peak_bytes": memory,
                      "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss},
                     sort_keys=True))


if __name__ == "__main__":
    main()
