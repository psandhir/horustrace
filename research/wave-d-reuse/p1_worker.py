"""P1A exact-source query study. No framework graph promotion."""
from __future__ import annotations

import argparse
import ast
import hashlib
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
from b14_context import lifecycle_bindings, wrapper_bindings
from p1_sdk import git_blob, install_projection, install_scoped_projection, projection_pins, witnesses

MAX_TARGET_QUERIES = 2000
SDK_NAMES = {"Agent", "tool", "tool_plain", "Tool", "FunctionToolset", "add_tool"}


def select(index, ref, *, wrapper_query_ids=(), lifecycle_query_ids=()):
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
        if q.id in wrapper_query_ids:
            why.append("existing_wrapper_template_direct_caller")
        if q.id in lifecycle_query_ids:
            why.append("guarded_wrapper_or_direct_return_factory_caller")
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


def script_lifecycle_population(original, expanded, lifecycle, queries, population):
    """Only known guarded-wrapper/factory callers in admitted script contexts.

    Keep the ordinary targeted population and its contextual report intact.
    Explicitly account for every added query; never promote script allocations.
    """
    if (original.root != expanded.root or
            {m: u.path for m, u in original.modules.items()} != {
                m: u.path for m, u in expanded.modules.items()
                if m not in expanded.script_modules}):
        raise ValueError("script lane changed ordinary module identities")
    rows = [row for row in lifecycle_bindings(expanded)
            if row["module"] in expanded.script_modules
            and row["declaration_module"] not in expanded.script_modules]
    ids = {row["query_id"] for row in rows}
    all_queries, declarations, _ = query_population(expanded, limit=None)
    scripts = [q for q in all_queries if q.module in expanded.script_modules]
    selected = [q for q in scripts if q.id in ids]
    if {q.id for q in selected} != ids:
        raise ValueError("script lifecycle query coverage mismatch")
    if ids & {q.id for q in queries}:
        raise ValueError("script and ordinary populations overlap")
    if len(queries) + len(selected) > MAX_TARGET_QUERIES:
        raise ValueError("script lifecycle queries exceed combined cap; split explicitly")
    combined = sorted([*queries, *selected], key=lambda q: (
        q.path, q.line, q.column, q.end_line, q.end_column))
    result = {**population, "all_call_sites": population["all_call_sites"] + len(scripts),
              "targeted": len(combined),
              "not_targeted": population["not_targeted"] + len(scripts) - len(selected),
              "selection": {**population["selection"], **{
                  q.id: ["non_importable_script_lifecycle_caller"] for q in selected}},
              "script_contexts": {
                  "admitted_paths": sorted(expanded.modules[m].path for m in expanded.script_modules),
                  "remaining_index_diagnostics": expanded.diagnostics,
                  "all_call_sites": len(scripts), "targeted": len(selected),
                  "not_targeted": len(scripts) - len(selected),
                  "score_eligible": False}}
    return combined, declarations, result, [*lifecycle, *rows]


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


def audit_sdk_contract_sources(sdk_dir):
    """Check narrow contracts against pinned inert SDK source, not target imports."""
    from horustrace.pydantic_sdk_contracts import (
        _CONTRACTS, _CONSTRUCTOR_KEYWORDS, _TOOL_KEYWORDS,
    )
    verified = []
    for version, (commit, blob, path, starts) in sorted(projection_pins(expand=True).items()):
        contract = _CONTRACTS[version]
        raw = (sdk_dir / (version + ".txt")).read_bytes()
        if (git_blob(raw) != blob or contract["source_commit"] != commit
                or contract["blob_sha"] != blob or contract["path"] != path):
            raise ValueError("semantic contract source mismatch: " + version)
        tree = ast.parse(raw, filename=path)
        classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Agent"]
        if len(classes) != 1:
            raise ValueError("ambiguous Agent source")
        cls = classes[0]
        methods = {}
        for name, prefix, line in zip(
                ("__init__", "tool", "tool_plain"),
                ("constructor", "tool", "tool_plain"), starts, strict=True):
            signature = contract[prefix + "_signature"]
            candidates = [n for n in cls.body if isinstance(n, ast.FunctionDef)
                          and n.name == name and n.lineno == line]
            if len(candidates) != 1 or signature[0] != line:
                raise ValueError("signature anchor mismatch: " + version + "/" + name)
            node = candidates[0]
            args = node.args
            expected = _CONSTRUCTOR_KEYWORDS[version] if name == "__init__" else _TOOL_KEYWORDS[version]
            actual = {a.arg for a in (*args.args, *args.kwonlyargs) if a.arg != "self"}
            if actual != expected:
                raise ValueError(f"SDK keyword contract mismatch {version}/{name}: "
                                 f"missing={sorted(actual - expected)} extra={sorted(expected - actual)}")
            if args.vararg is not None or any(d is None for d in args.kw_defaults):
                raise ValueError("unexpected required or variadic argument")
            if name == "__init__":
                if ([a.arg for a in args.args] != ["self", "model"]
                        or args.posonlyargs or len(args.defaults) != 1):
                    raise ValueError("constructor positional shape mismatch")
                body_range = contract["constructor_deprecation_and_registration"]
                matches = [n for n in ast.walk(node) if isinstance(n, ast.Call)
                           and ((isinstance(n.func, ast.Name) and n.func.id == "_AgentFunctionToolset")
                                or (isinstance(n.func, ast.Attribute) and n.func.attr == "_register_tool"))
                           and body_range[0] <= n.lineno <= n.end_lineno <= body_range[1]]
            else:
                if ([a.arg for a in args.posonlyargs] != ["self", "func"]
                        or args.args or args.kwarg is not None or len(args.defaults) != 1):
                    raise ValueError("registration positional shape mismatch")
                body_range = contract[name + "_registration"]
                matches = []
                for n in ast.walk(node):
                    if (not isinstance(n, ast.Call) or not isinstance(n.func, ast.Attribute)
                            or not body_range[0] <= n.lineno <= n.end_lineno <= body_range[1]):
                        continue
                    if n.func.attr == "_register_function" and len(n.args) >= 2:
                        context = n.args[1]
                    elif n.func.attr == "add_function":
                        context = next((kw.value for kw in n.keywords if kw.arg == "takes_ctx"), None)
                    else:
                        continue
                    if not isinstance(context, ast.Constant) or context.value is not (name == "tool"):
                        raise ValueError("registration context mismatch: " + version + "/" + name)
                    matches.append(n)
            if not matches:
                raise ValueError("registration body anchor absent: " + version + "/" + name)
            methods[name] = {"signature_line": line, "keywords": sorted(actual),
                             "registration_call_lines": sorted(n.lineno for n in matches)}
        verified.append({"version": version, "source_commit": commit, "blob_sha": blob,
                         "methods": methods, "authority": "unresolved"})
    return verified


MAX_SCOPED_VIEWS = 4


def scoped_view_plan(index, queries, project, shapes, global_dependency):
    """Exact existing query sites only; never infer a new ownership witness."""
    by_site = defaultdict(list)
    for q in queries:
        by_site[(q.path, q.line, q.column)].append(q)
    scopes = {row["scope"]: row for row in project["scopes"]}
    associations = {row["source_path"]: row["scope_candidate"]
                    for row in project["source_associations"]}
    requested, dispositions = defaultdict(list), []
    for row in shapes["constructors"]:
        site = row["site"]
        matches = by_site[(site["path"], site["line"], site["column"])]
        scope = row["scope"]
        record = {"site": site, "scope": scope, "version": row["version"],
                  "query_id": matches[0].id if len(matches) == 1 else None}
        if not row["version"]:
            status = "source_contract_unqualified"
        elif len(matches) != 1:
            status = "missing_or_ambiguous_common_query"
        elif (global_dependency.get("contract") == row["contract"]
              and not global_dependency["boundaries"]):
            status = "already_has_repository_contract"
        else:
            status = "scoped_view_requested"
            requested[scope].append(matches[0].id)
        dispositions.append({**record, "status": status})
    if len(requested) > MAX_SCOPED_VIEWS:
        for record in dispositions:
            if record["status"] == "scoped_view_requested":
                record["status"] = "scoped_view_budget_exceeded"
        requested.clear()
    views = []
    for scope, ids in sorted(requested.items()):
        source = []
        for unit in sorted(index.modules.values(), key=lambda item: item.path):
            if associations.get(unit.path) == scope:
                raw = (index.root / unit.path).read_bytes()
                source.append({"path": unit.path, "module": unit.module,
                               "sha256": hashlib.sha256(raw).hexdigest()})
        views.append({"scope": scope, "contract": scopes[scope]["lock_pair_contract"],
                      "query_ids": sorted(set(ids)), "source": source})
    return {"views": views, "constructor_dispositions": dispositions,
            "registration_scope": "deferred_no_import_closure_or_owner_join",
            "score_eligible": False}


def run_scoped_views(backend, original, queries, plan, sdk_dir):
    """Separate temporary view per project; preserve repository path coordinates."""
    by_id = {q.id: q for q in queries}
    output = []
    for view in plan["views"]:
        selected = [by_id[qid] for qid in view["query_ids"]]
        with tempfile.TemporaryDirectory(prefix="p2-scoped-overlay-") as directory:
            root = Path(directory) / "source"
            root.mkdir()
            for item in view["source"]:
                path = Path(item["path"])
                raw = (original.root / path).read_bytes()
                if hashlib.sha256(raw).hexdigest() != item["sha256"]:
                    raise ValueError("scoped source changed after planning")
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(raw)
            index = make_index(root)
            actual = {unit.path: unit.module for unit in index.modules.values()}
            expected = {item["path"]: item["module"] for item in view["source"]}
            if actual != expected:
                raise ValueError("scoped overlay changed module identities")
            sdk = install_scoped_projection(root, index, view["contract"], sdk_dir)
            config(root)
            index = make_index(root)
            _, declarations, _ = query_population(index, limit=0)
            if backend == "astroid":
                rows, detail = astroid_backend(index, selected, declarations, include_decorators=True)
                metadata = {"module_build_errors": detail["module_build_errors"],
                            "loaded_modules": detail["loaded_modules"]}
            elif backend == "pyright":
                rows, detail = pyright_backend(index, selected, declarations, targeted_diagnostics=True)
                metadata = {"diagnostic_scope": detail["diagnostic_scope"]}
            else:
                raise ValueError("unsupported scoped backend")
            encoded = json.dumps({"rows": rows, "metadata": metadata}, sort_keys=True)
            decoded = json.loads(encoded.replace(root.as_posix(), "/approved-scoped-overlay"))
            rows = decoded["rows"]
            if [r["query_id"] for r in rows] != view["query_ids"]:
                raise ValueError("scoped query population mismatch")
            for row in rows:
                row["sdk_evidence_kind"] = evidence_kind(row, sdk)
            output.append({"scope": view["scope"], "sdk_projection": sdk,
                           "observations": rows, "backend_detail": decoded["metadata"]})
    return output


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
    bindings = wrapper_bindings(original)
    lifecycle = lifecycle_bindings(original)
    queries, declarations, population = select(
        original, ref, wrapper_query_ids={row["query_id"] for row in bindings},
        lifecycle_query_ids={row["query_id"] for row in lifecycle})
    expanded = make_index(args.root.resolve(), script_contexts=True)
    queries, declarations, population, lifecycle = script_lifecycle_population(
        original, expanded, lifecycle, queries, population)
    if args.cohort_diagnostics:
        from horustrace.pydantic_project_scope import project_dependency_evidence, scoped_sdk_shape_evidence

        project = project_dependency_evidence(
            meta, paths, [Path(unit.path) for unit in original.modules.values()], exclusions=exclusions)
        shapes = scoped_sdk_shape_evidence(original, project)
        plan = scoped_view_plan(original, queries, project, shapes, dep)
        script_project = project_dependency_evidence(
            meta, paths, [Path(expanded.modules[m].path) for m in expanded.script_modules],
            exclusions=exclusions)
    # The baseline must operate on the original target only. Adding an SDK
    # stub to that index would incorrectly turn external imports into locals.
    if args.backend == "baseline":
        rows, detail = baseline(expanded, queries, declarations)
        report = build_pydantic_program_report(
            original, dependency_evidence=dep, include_wave_d_candidate=True)
        detail["wave_d_candidate"] = report["wave_d_candidate"]
        from horustrace.wave_d_authority_candidate import assess_candidate_authority

        detail["wave_d_candidate"]["authority_assessment"] = assess_candidate_authority(
            detail["wave_d_candidate"])
        from horustrace.wave_d_path_candidate import assess_candidate_paths

        candidate = detail["wave_d_candidate"]
        candidate["path_assessment"] = assess_candidate_paths(candidate, candidate["authority_assessment"])
        for key in ("source_constructor_sites", "scoped_registration_witnesses",
                    "variant_registration_witnesses", "class_collection_templates",
                    "factory_invocation_witnesses", "class_collection_caller_witnesses"):
            detail[key] = report[key]
        detail["wrapper_bindings"] = bindings
        detail["lifecycle_bindings"] = lifecycle
        if args.cohort_diagnostics:
            detail["script_project_associations"] = script_project["source_associations"]
            detail["sdk_source_contract_audit"] = audit_sdk_contract_sources(args.data / "sdk")
            # Reuse the reviewed pilot correspondence functions; do not build
            # another ownership resolver or canonical graph.
            from run_wave_d_pilot import (
                correspond, correspond_constructor_sites,
                correspond_factory_variants, correspond_registration_witnesses,
            )
            detail["cohort_diagnostics"] = {
                "project_dependency_evidence": project,
                "scoped_sdk_shape_evidence": shapes,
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
            index = make_index(root, script_contexts=True)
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
    if args.cohort_diagnostics:
        detail["scoped_view_plan"] = plan
        if args.backend != "baseline":
            detail["scoped_view_observations"] = run_scoped_views(
                args.backend, original, queries, plan, args.data / "sdk")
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
