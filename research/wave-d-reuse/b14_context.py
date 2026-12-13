"""B14a: candidate-only declaration evidence at the existing wrapper consumer.

Reuse the approved source index, collection templates and explicit argument
binder. No new owner resolver, graph, registration claim or runtime execution.
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from dataclasses import asdict

from p0_contract import call_key


def span(path, node):
    return {"path": path, "line": node.lineno, "column": node.col_offset + 1,
            "end_line": node.end_lineno, "end_column": node.end_col_offset + 1}


def wrapper_bindings(index):
    """One row per direct caller of an existing class collection template.

    Retain invalid/expanded argument attempts. The shape of an initializer
    signature is not a proof that Python dispatches to that initializer.
    """
    # Scanner primitives are worker-only; the host comparison uses stdlib.
    from horustrace.python_program import (
        bind_call_arguments, class_collection_templates, direct_global_call_sites,
    )

    calls = list(direct_global_call_sites(index))
    allocations = [c for c in calls if c.target.kind == "external_import"
                   and (c.target.module, c.target.name) == ("pydantic_ai", "Agent")]
    templates = defaultdict(list)
    for item in class_collection_templates(
            index, allocations, members=frozenset({"tool", "tool_plain"})):
        templates[(item.class_symbol.module, item.class_symbol.name,
                   item.class_symbol.span)].append(item)
    modules = {u.path: name for name, u in index.modules.items()}
    digests = {}
    rows = []
    for call in calls:
        if call.target.kind != "class" or call.expression is None:
            continue
        matches = templates.get((call.target.module, call.target.name, call.target.span), [])
        if not matches:
            continue
        first = matches[0]
        if any(m.initializer != first.initializer for m in matches):
            raise ValueError("inconsistent wrapper initializer templates")
        path = call.site.path
        target = call.target.span.path
        for file in (path, target):
            if file not in digests:
                digests[file] = hashlib.sha256((index.root / file).read_bytes()).hexdigest()
        bound = bind_call_arguments(first.initializer_node, call.expression, skip_receiver=True)
        rows.append({
            "query_id": call_key(path, call.expression),
            "query_span": span(path, call.expression),
            "module": modules[path],
            "lexical_scope": list(call.lexical_scope),
            "declaration": {**asdict(call.target.span), "kind": "class", "name": call.target.name},
            "declaration_module": call.target.module,
            "initializer": span(target, first.initializer_node),
            "template_registrations": sorted(
                [asdict(m.registration) for m in matches],
                key=lambda s: (s["path"], s["line"], s["column"])),
            "source_sha256": {file: digests[file] for file in sorted({path, target})},
            "binding_basis": call.binding_basis,
            "explicit_dispatch_boundary": first.class_has_explicit_dispatch_boundary,
            "argument_shape": "unresolved" if bound is None else "explicit_shape_supported",
            "arguments": [] if bound is None else [
                {"parameter": name, "origin": arg.origin,
                 "span": span(path if arg.origin == "caller" else target, arg.expression)}
                for name, arg in sorted(bound.items())],
            "dispatch": "unresolved", "ownership": "unresolved",
            "runtime_reachability": "not_verified", "effective_authority": "unresolved",
            "new_registration_claim": False,
        })
    return sorted(rows, key=lambda r: r["query_id"])


def _single_anchor(row, backend):
    if (row is None or row["backend"] != backend
            or row["status"] != "local_declaration" or row["symbols"]
            or len(row["anchors"]) != 1):
        return None
    if backend == "pyright" and not row["reason"].startswith(
            "nonlocal_or_non_declaration_locations:0;"):
        return None
    if backend == "astroid" and row["reason"] != "inferred_callee_not_runtime_dispatch":
        return None
    return row["anchors"][0]


def annotate_wrapper_bindings(reports, manifest):
    """Attach exact declaration facts to the retained source-context rows.

    Same lexical project candidate is necessary, not sufficient, for an
    agreement disposition. A conflicting, missing, mixed or cross-scope
    observation is never converted into a new contextual proof.
    """
    baseline = reports["baseline"]
    detail = baseline["backend_detail"]
    staged = {r["path"]: r["sha256"] for r in manifest["files"]}
    if len(staged) != len(manifest["files"]):
        raise ValueError("duplicate staged source path")
    project = detail.get("cohort_diagnostics", {}).get("project_dependency_evidence", {})
    assoc = {r["source_path"]: r["scope_candidate"]
             for r in project.get("source_associations", [])}
    queries = {q["id"]: q for q in baseline["queries"]}
    if len(queries) != len(baseline["queries"]):
        raise ValueError("duplicate query ID")
    observed = {}
    for backend in ("astroid", "pyright"):
        rows = reports[backend]["observations"]
        observed[backend] = {r["query_id"]: r for r in rows}
        if len(observed[backend]) != len(rows):
            raise ValueError("duplicate backend query ID")
    contexts = defaultdict(list)
    for row in detail["class_collection_caller_witnesses"]:
        contexts[row["caller_site"]].append(row)
    result = []
    for row in detail["wrapper_bindings"]:
        qid = row["query_id"]
        source, target = row["query_span"]["path"], row["declaration"]["path"]
        if (set(row["source_sha256"]) != {source, target}
                or any(staged.get(p) != digest for p, digest in row["source_sha256"].items())):
            raise ValueError("wrapper source provenance mismatch")
        q = queries.get(qid)
        if q is None or q["module"] != row["module"] or any(
                q[k] != row["query_span"][k]
                for k in ("path", "line", "column", "end_line", "end_column")):
            raise ValueError("wrapper query provenance mismatch")
        scope = assoc.get(source)
        other_scope = assoc.get(target)
        raw = {b: observed[b].get(qid) for b in observed}
        anchors = {b: _single_anchor(raw[b], b) for b in raw}
        expected = row["declaration"]
        if scope is None or other_scope is None:
            disposition = "project_scope_unresolved"
        elif scope != other_scope:
            disposition = "cross_project_scope_unresolved"
        elif any(a is not None and a != expected for a in anchors.values()):
            disposition = "conflicting_declaration"
        elif all(a == expected for a in anchors.values()):
            disposition = "same_scope_exact_declaration_agreement"
        else:
            disposition = "unconfirmed_declaration"
        site = row["query_span"]
        start = f"{source}:{site['line']}:{site['column']}"
        target_site = f"{target}:{expected['line']}:{expected['column']}"
        init = row["initializer"]
        init_site = f"{target}:{init['line']}:{init['column']}"
        existing = [c for c in contexts[start] if
                    c["class_definition_site"] == target_site and c["initializer_site"] == init_site]
        result.append({"source_binding": row, "scope_candidate": scope,
                       "declaration_scope_candidate": other_scope,
                       "backend_evidence": raw, "normalized_anchors": anchors,
                       "disposition": disposition, "existing_collection_contexts": existing,
                       "dispatch": "unresolved", "ownership": "unresolved",
                       "runtime_reachability": "not_verified",
                       "effective_authority": "unresolved", "new_registration_claim": False})
    return {"rows": result, "score_eligible": False, "new_registration_claims": 0}
