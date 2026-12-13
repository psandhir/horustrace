"""B14a: candidate-only declaration evidence at the existing wrapper consumer.

Reuse the approved source index, collection templates and explicit argument
binder. No new owner resolver, graph, registration claim or runtime execution.
"""
from __future__ import annotations

import ast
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
    return _annotate_bindings(reports, manifest, row_key="wrapper_bindings",
                              include_collection_contexts=True)


def _annotate_bindings(reports, manifest, *, row_key, include_collection_contexts):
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
    associations = [*project.get("source_associations", []),
                    *detail.get("script_project_associations", [])]
    assoc = {r["source_path"]: r["scope_candidate"] for r in associations}
    if len(assoc) != len(associations):
        raise ValueError("duplicate project source association")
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
    for row in detail[row_key]:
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
                    c["class_definition_site"] == target_site and c["initializer_site"] == init_site
                    ] if include_collection_contexts else []
        result.append({"source_binding": row, "scope_candidate": scope,
                       "declaration_scope_candidate": other_scope,
                       "backend_evidence": raw, "normalized_anchors": anchors,
                       "disposition": disposition, "existing_collection_contexts": existing,
                       "dispatch": "unresolved", "ownership": "unresolved",
                       "runtime_reachability": "not_verified",
                       "effective_authority": "unresolved", "new_registration_claim": False})
    return {"rows": result, "score_eligible": False, "new_registration_claims": 0}


def _literal_guard_evidence(index, unit, parents, expression, caller, origin):
    """Literal or unique prior module-constant witness, not type inference.

    Reuse the index resolution only after an exact scope-table check. Keep the
    constant source span separate from the argument use. No target execution,
    closure/local evaluation, name-only lookup, or dynamic global proof.
    """
    if isinstance(expression, ast.Constant):
        return expression, None, "literal_argument_or_default"
    if origin != "caller" or not isinstance(expression, ast.Name) or unit.unsafe:
        return None, None, "unresolved"
    enclosing = []
    node = caller.expression
    while id(node) in parents:
        node = parents[id(node)]
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            enclosing.append(node)
    table = unit.scope
    for node in reversed(enclosing):
        kind = "class" if isinstance(node, ast.ClassDef) else "function"
        matches = [child for child in table.get_children() if child.get_type() == kind
                   and child.get_name() == node.name and child.get_lineno() == node.lineno]
        if len(matches) != 1:
            return None, None, "unresolved"
        table = matches[0]
    try:
        symbol = table.lookup(expression.id)
    except KeyError:
        return None, None, "unresolved"
    if enclosing and not symbol.is_global():
        return None, None, "unresolved"
    target = index.resolve(unit.module, expression.id, before=caller.site.line).symbol
    if (target is None or target.kind != "assignment" or target.module != unit.module
            or not isinstance(target.node.value, ast.Constant)):
        return None, None, "unresolved"
    return target.node.value, span(unit.path, target.node.value), "prior_unique_module_literal"


def lifecycle_bindings(index):
    """Guarded wrapper allocation and direct-return factory source candidates.

    Match existing exact SDK constructor call sites only. No new symbol
    resolution, type checking, runtime dispatch, or registry membership proof.
    A branch disposition is conditional on entering the stated implementation
    with the explicitly bound argument, not evidence the caller executes.
    """
    from pathlib import Path
    from horustrace.python_program import bind_call_arguments, direct_global_call_sites
    from horustrace.source_context import classify_source_context

    calls = list(direct_global_call_sites(index))
    templates = defaultdict(list)
    units = {unit.path: unit for unit in index.modules.values()}
    parents = {
        path: {id(child): node for node in ast.walk(unit.tree)
               for child in ast.iter_child_nodes(node)}
        for path, unit in units.items()
    }

    def add(symbol, allocation, implementation, kind, guard=None, parameter=None):
        templates[(symbol.module, symbol.name, symbol.span)].append(
            (allocation, implementation, kind, guard, parameter))

    for allocation in calls:
        if (allocation.expression is None or allocation.target.kind != "external_import"
                or (allocation.target.module, allocation.target.name) != ("pydantic_ai", "Agent")):
            continue
        path = allocation.site.path
        unit = units[path]
        if unit.unsafe:
            continue
        scope = allocation.lexical_scope
        node = allocation.expression
        parent = parents[path].get(id(node))
        if len(scope) == 1:
            symbol = unit.bindings.get(scope[0])
            if symbol is None or symbol.kind != "function":
                continue
            fn = symbol.node
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.decorator_list:
                continue
            # Direct return, or terminal try containing only the direct return.
            # Handlers and all preceding effects remain unresolved.
            if not isinstance(parent, ast.Return) or parent.value is not node:
                continue
            if parent in fn.body:
                add(symbol, allocation, fn, "direct_return_factory")
            else:
                block = parents[path].get(id(parent))
                if (isinstance(block, ast.Try) and block in fn.body
                        and block.body == [parent] and not block.finalbody and not block.orelse):
                    add(symbol, allocation, fn, "try_return_factory")
        elif len(scope) == 2 and scope[1] == "__init__":
            symbol = unit.bindings.get(scope[0])
            if symbol is None or symbol.kind != "class":
                continue
            cls = symbol.node
            implementations = [n for n in cls.body if isinstance(n, ast.FunctionDef)
                               and n.name == "__init__" and not n.decorator_list]
            if len(implementations) != 1:
                continue
            fn = implementations[0]
            # Other declarations must be exact typing.overload witnesses,
            # not guessed implementations or arbitrary decorators.
            others = [n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                      and n.name == "__init__" and n is not fn]
            def overload_only(n):
                if len(n.decorator_list) != 1 or not isinstance(n.decorator_list[0], ast.Name):
                    return False
                decorator = n.decorator_list[0]
                resolved = index.resolve(symbol.module, decorator.id, before=n.lineno).symbol
                return (resolved is not None and resolved.kind == "external_import"
                        and resolved.module in {"typing", "typing_extensions"}
                        and resolved.name == "overload")
            if not all(overload_only(n) for n in others):
                continue
            if not (isinstance(parent, ast.Assign) and len(parent.targets) == 1
                    and isinstance(parent.targets[0], ast.Name) and parent.value is node):
                continue
            guard = parents[path].get(id(parent))
            body = fn.body[1:] if ast.get_docstring(fn) is not None else fn.body
            # No preceding statements can rebind the tested parameter.
            if not (body and guard is body[0] and isinstance(guard, ast.If)
                    and guard.body == [parent] and not guard.orelse):
                continue
            test = guard.test
            if not (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
                    and len(test.ops) == 1 and isinstance(test.ops[0], ast.Is)
                    and len(test.comparators) == 1 and isinstance(test.comparators[0], ast.Constant)
                    and test.comparators[0].value is None and parent.targets[0].id == test.left.id):
                continue
            names = [a.arg for a in (*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs)]
            if not names or test.left.id not in names[1:]:
                continue
            add(symbol, allocation, fn, "none_guarded_wrapper", guard, test.left.id)

    digests = {}
    rows = []
    for caller in calls:
        if caller.expression is None:
            continue
        matches = templates.get((caller.target.module, caller.target.name, caller.target.span), [])
        for allocation, fn, kind, guard, parameter in matches:
            path, target = caller.site.path, caller.target.span.path
            bound = bind_call_arguments(
                fn, caller.expression, skip_receiver=kind == "none_guarded_wrapper",
                allow_empty_variadic_keywords=True)
            branch = "not_applicable" if guard is None else "guard_argument_unresolved"
            literal_kind = None
            guard_evidence = None
            unmatched = []
            if guard is not None:
                positional = [p.arg for p in (*fn.args.posonlyargs, *fn.args.args)][1:]
                named = set(positional) | {p.arg for p in fn.args.kwonlyargs}
                unmatched = sorted(k.arg for k in caller.expression.keywords
                                   if k.arg is not None and k.arg not in named)
                expression, origin, mapping = None, None, "unresolved"
                if bound is not None and parameter in bound:
                    expression = bound[parameter].expression
                    origin, mapping = bound[parameter].origin, "explicit_shape_bound"
                elif (parameter in positional and len(caller.expression.args) <= len(positional)
                      and not any(isinstance(a, ast.Starred) for a in caller.expression.args)
                      and not any(k.arg is None or k.arg == parameter
                                  for k in caller.expression.keywords)):
                    slot = positional.index(parameter)
                    if slot < len(caller.expression.args):
                        expression, origin = caller.expression.args[slot], "caller"
                        mapping = "positional_slot_only_other_arguments_unresolved"
                if expression is not None:
                    value, definition, basis = _literal_guard_evidence(
                        index, units[path], parents[path], expression, caller, origin)
                    guard_evidence = {
                        "argument_span": span(path if origin == "caller" else target, expression),
                        "mapping": mapping, "basis": basis, "literal_definition_span": definition,
                        "literal_kind": type(value.value).__name__ if value is not None else None,
                        "non_none": value.value is not None if value is not None else None,
                    }
                    if value is not None:
                        literal_kind = type(value.value).__name__
                        if bound is not None:
                            branch = ("none_guard_selected" if value.value is None
                                      else "non_none_literal_excludes_guarded_allocation")
            for file in (path, target):
                if file not in digests:
                    digests[file] = hashlib.sha256((index.root / file).read_bytes()).hexdigest()
            awaited = isinstance(parents[path].get(id(caller.expression)), ast.Await)
            rows.append({
                "query_id": call_key(path, caller.expression),
                "query_span": span(path, caller.expression),
                "module": units[path].module,
                "lexical_scope": list(caller.lexical_scope),
                "declaration": {**asdict(caller.target.span), "kind": caller.target.kind,
                                "name": caller.target.name},
                "declaration_module": caller.target.module,
                "initializer": span(target, fn),
                "allocation_span": span(target, allocation.expression),
                "allocation_binding_basis": allocation.binding_basis,
                "lifecycle_kind": kind,
                "guard_span": span(target, guard.test) if guard is not None else None,
                "guard_parameter": parameter, "guard_literal_kind": literal_kind,
                "guard_argument_evidence": guard_evidence,
                "unmapped_explicit_keyword_names": unmatched,
                "branch_disposition": branch,
                "caller_awaited": awaited,
                "async_implementation": isinstance(fn, ast.AsyncFunctionDef),
                "source_context": classify_source_context(Path(path)),
                "declaration_context": classify_source_context(Path(target)),
                "source_sha256": {file: digests[file] for file in sorted({path, target})},
                "binding_basis": caller.binding_basis,
                "argument_shape": "unresolved" if bound is None else "explicit_shape_supported",
                "arguments": [] if bound is None else [
                    {"parameter": name, "origin": arg.origin,
                     "span": span(path if arg.origin == "caller" else target, arg.expression)}
                    for name, arg in sorted(bound.items())],
                "dispatch": "unresolved", "ownership": "unresolved",
                "callable_membership": "unresolved", "runtime_reachability": "not_verified",
                "effective_authority": "unresolved", "new_registration_claim": False,
            })
    return sorted(rows, key=lambda r: (r["query_id"], r["allocation_span"]["line"],
                                       r["allocation_span"]["column"]))


def annotate_lifecycle_bindings(reports, manifest):
    """Reuse the B14a exact declaration/scope join; no allocation promotion."""
    return _annotate_bindings(reports, manifest, row_key="lifecycle_bindings",
                              include_collection_contexts=False)
