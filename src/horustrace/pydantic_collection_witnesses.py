"""B16 bounded constructor collection evidence using the existing source index.

Source occurrences are not deployed agent identities or effective tool authority.
Only direct constructor calls and literal collections or a single prior local
assignment are supported. Dynamic toolset expressions remain unresolved.
"""
from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path
from typing import Any

from horustrace.python_program import (
    DirectCallSite,
    PythonSourceIndex,
    _Writes,
    direct_global_call_sites,
)
from horustrace.source_context import classify_source_context

_FIELDS = frozenset({"tools", "toolsets", "mcp_servers"})
_CLIENTS = frozenset({"MCPServerStdio", "MCPServerSSE", "MCPServerStreamableHTTP"})


def _key(path: str, node: ast.AST) -> str:
    return f"{path}:{node.lineno}:{node.col_offset + 1}"


def _anchor(call: DirectCallSite) -> str:
    site = call.target.span
    return f"{site.path}:{site.line}:{site.column}"


# Unique assignment + exactly one use is a conservative source
# witness. No alias, mutation, captured load or escape is accepted.
def _prior_value(expr: ast.expr, before: ast.stmt, *, table, scope, module_tree, writes, scope_nodes):
    if not isinstance(expr, ast.Name):
        return expr, None
    try:
        symbol = table.lookup(expr.id)
    except KeyError:
        return None, None
    if (scope is not module_tree and not symbol.is_local()) or symbol.is_parameter():
        return None, None
    if writes.names[expr.id] != 1 or any(
        isinstance(n, ast.Nonlocal) and expr.id in n.names for n in scope_nodes
    ):
        return None, None
    loads = [n for n in scope_nodes if isinstance(n, ast.Name)
             and isinstance(n.ctx, ast.Load) and n.id == expr.id]
    if len(loads) != 1 or loads[0] is not expr:
        return None, None
    for stmt in scope.body:
        if stmt is before:
            break
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
        elif isinstance(stmt, ast.AnnAssign):
            target = stmt.target
        else:
            continue
        if isinstance(target, ast.Name) and target.id == expr.id and stmt.value is not None:
            return stmt.value, stmt
    return None, None



def constructor_collection_witnesses(index: PythonSourceIndex) -> list[dict[str, Any]]:
    """Extract explicit composition without resolving runtime collection values.

    Reuse direct_global_call_sites for imported SDK identity. Only unique
    single-use, prior straight-line assignment values can be substituted in
    the same module or top-level function. No arbitrary points-to expansion.
    """
    calls = list(direct_global_call_sites(index))
    by_node = defaultdict(list)
    for call in calls:
        if call.expression is not None:
            by_node[id(call.expression)].append(call)
    units = {u.path: u for u in index.modules.values()
             if not u.unsafe and u.module not in index.script_modules}
    rows = []
    for owner in calls:
        node = owner.expression
        unit = units.get(owner.site.path)
        if (node is None or unit is None
                or owner.binding_basis != "resolved_source_declaration"
                or (owner.target.kind, owner.target.module, owner.target.name)
                != ("external_import", "pydantic_ai", "Agent")):
            continue
        path = unit.path
        parents = {id(child): parent for parent in ast.walk(unit.tree)
                   for child in ast.iter_child_nodes(parent)}
        # Deliberately exclude nested scopes and class dispatch. A source
        # owner call may be a direct return or RHS of a unique body statement.
        if not owner.lexical_scope:
            scope = unit.tree
            table = unit.scope
        elif len(owner.lexical_scope) == 1:
            fn = unit.bindings.get(owner.lexical_scope[0])
            if fn is None or not isinstance(fn.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            scope = fn.node
            matches = [t for t in unit.scope.get_children()
                       if t.get_type() == "function" and t.get_name() == scope.name
                       and t.get_lineno() == scope.lineno]
            if len(matches) != 1:
                continue
            table = matches[0]
        else:
            continue
        statement = parents.get(id(node))
        if not (isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Return))
                and statement in scope.body and statement.value is node):
            continue
        writes = _Writes()
        for stmt in scope.body:
            writes.visit(stmt)
        scope_nodes = list(ast.walk(scope))
        keywords = [kw for kw in node.keywords if kw.arg in _FIELDS]
        ambiguous = any(kw.arg is None for kw in node.keywords) or len(
            {kw.arg for kw in keywords}) != len(keywords)
        for kw in keywords:
            common = {
                "owner_site": _key(path, node), "owner_import_site": _anchor(owner),
                "source_context": classify_source_context(Path(path)),
                "field": kw.arg, "argument_site": _key(path, kw.value),
            }
            collection, assignment = _prior_value(kw.value, statement, table=table, scope=scope,
                                                  module_tree=unit.tree, writes=writes,
                                                  scope_nodes=scope_nodes)
            if ambiguous or not isinstance(collection, (ast.List, ast.Tuple)):
                rows.append({**common, "status": "collection_unresolved",
                             "collection_site": None, "items": []})
                continue
            items = []
            for position, element in enumerate(collection.elts):
                value, _ = _prior_value(element, assignment or statement, table=table,
                                        scope=scope, module_tree=unit.tree, writes=writes,
                                        scope_nodes=scope_nodes)
                item = {"position": position, "item_site": _key(path, element),
                        "status": "item_unresolved"}
                matching = by_node.get(id(value), [])
                if len(matching) != 1:
                    items.append(item)
                    continue
                call = matching[0]
                target = call.target
                if (call.binding_basis != "resolved_source_declaration"
                        or target.kind != "external_import"
                        or not isinstance(value, ast.Call)
                        or any(isinstance(a, ast.Starred) for a in value.args)
                        or any(k.arg is None for k in value.keywords)):
                    items.append(item)
                    continue
                item.update(constructor_site=_key(path, value),
                            constructor_import_site=_anchor(call))
                if (target.module == "pydantic_ai.mcp" and target.name in _CLIENTS
                        and kw.arg in {"toolsets", "mcp_servers"}):
                    item.update(status="mcp_client_configuration_candidate",
                                client_kind=target.name,
                                configuration_keywords=sorted(k.arg for k in value.keywords))
                elif ((target.module, target.name) == ("pydantic_ai", "Tool")
                      and kw.arg == "tools"):
                    # The wrapper declaration alone is not a callable join.
                    # Require an exact, unshadowed global source function.
                    fn = value.args[0] if len(value.args) == 1 and not any(
                        k.arg == "function" for k in value.keywords) else None
                    if isinstance(fn, ast.Name):
                        try:
                            local = table.lookup(fn.id)
                        except KeyError:
                            local = None
                        if local is not None and (scope is unit.tree or local.is_global()):
                            declared = index.resolve(unit.module, fn.id, before=fn.lineno).symbol
                            if declared is not None and declared.kind == "function":
                                item.update(status="wrapped_callable_candidate",
                                            callable_site=f"{declared.span.path}:{declared.span.line}:{declared.span.column}",
                                            wrapper_options=sorted(k.arg for k in value.keywords))
                items.append(item)
            rows.append({**common, "collection_site": _key(path, collection),
                         "status": "explicit_collection_source_witness", "items": items})
    return sorted(rows, key=lambda row: (row["owner_site"], row["field"], row["argument_site"]))
