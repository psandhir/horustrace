"""Conservative Pydantic source witnesses for factory and MCP bindings."""
from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator

from horustrace.pydantic_lifecycle import ConstructorPhase

_MCP_CONSTRUCTORS = {"MCPServerSSE", "MCPServerStreamableHTTP", "MCPServerStdio"}


def _binding_counts(tree: ast.AST) -> Counter[str]:
    """Overapproximate rebinding, including nested scopes; reject ambiguity."""
    counts: Counter[str] = Counter()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            counts[node.id] += 1
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            counts[node.name] += 1
        elif isinstance(node, ast.arg):
            counts[node.arg] += 1
        elif isinstance(node, ast.alias):
            counts[node.asname or node.name.split(".")[0]] += 1
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            counts[node.name] += 1
        elif isinstance(node, ast.MatchMapping) and node.rest:
            counts[node.rest] += 1
    return counts


def _unique_imports(
    tree: ast.Module, module: str, names: set[str], counts: Counter[str],
) -> dict[str, str]:
    result = {}
    # A star import may replace any binding; do not infer unique provenance.
    if any(
        isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names)
        for node in ast.walk(tree)
    ):
        return result
    for node in tree.body:
        if not isinstance(node, ast.ImportFrom) or node.level or node.module != module:
            continue
        for alias in node.names:
            local = alias.asname or alias.name
            if alias.name in names and counts[local] == 1:
                result[local] = alias.name
    return result


def factory_source_witnesses(
    tree: ast.AST,
) -> dict[str, tuple[ast.Call, dict[str, str | int]]]:
    """Prove a limited factory definition or direct module-level assignment.

    Only uniquely bound, undecorated synchronous factories with a bounded
    straight-line body and a direct Agent return are considered. Arguments
    must be explicit literals at each materialized call. No runtime instance
    count is inferred.
    """
    if not isinstance(tree, ast.Module):
        return {}
    counts = _binding_counts(tree)
    constructors = _unique_imports(tree, "pydantic_ai", {"Agent"}, counts)
    definitions: dict[str, tuple[ast.FunctionDef, ast.Call]] = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or counts[node.name] != 1:
            continue
        if (
            node.decorator_list
            or node.args.posonlyargs
            or node.args.kwonlyargs
            or node.args.vararg
            or node.args.kwarg
            or node.args.defaults
            or not node.body
        ):
            continue
        body = node.body[1:] if ast.get_docstring(node) is not None else node.body
        if not body:
            continue
        # Local literal/name/conditional expressions cannot execute arbitrary
        # helper calls or rebind imported framework names.
        if any(
            not isinstance(statement, ast.Assign)
            or len(statement.targets) != 1
            or not isinstance(statement.targets[0], ast.Name)
            or not all(
                isinstance(part, (ast.Name, ast.Constant, ast.IfExp, ast.Load))
                for part in ast.walk(statement.value)
            )
            for statement in body[:-1]
        ):
            continue
        statement = body[-1]
        if (
            isinstance(statement, ast.Return)
            and isinstance(statement.value, ast.Call)
            and isinstance(statement.value.func, ast.Name)
            and statement.value.func.id in constructors
        ):
            definitions[node.name] = (node, statement.value)

    witnesses: dict[str, tuple[ast.Call, dict[str, str | int]]] = {}
    for statement in tree.body:
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target = statement.targets[0]
        elif isinstance(statement, ast.AnnAssign) and isinstance(
            statement.annotation, (ast.Name, ast.Constant)
        ):
            target = statement.target
        else:
            continue
        value = statement.value
        if (
            not isinstance(target, ast.Name)
            or counts[target.id] != 1
            or not isinstance(value, ast.Call)
            or not isinstance(value.func, ast.Name)
            or value.func.id not in definitions
        ):
            continue
        definition, constructor = definitions[value.func.id]
        if definition.lineno >= value.lineno:
            continue
        parameters = [arg.arg for arg in definition.args.args]
        if len(value.args) > len(parameters):
            continue
        supplied = dict(zip(parameters, value.args, strict=False))
        valid = True
        for keyword in value.keywords:
            if keyword.arg not in parameters or keyword.arg in supplied:
                valid = False
                break
            supplied[keyword.arg] = keyword.value
        if (
            not valid
            or set(supplied) != set(parameters)
            or not all(isinstance(argument, ast.Constant) for argument in supplied.values())
        ):
            continue
        witnesses[target.id] = (constructor, {
            "kind": "factory_assignment",
            "factory": definition.name,
            "factory_definition_line": definition.lineno,
            "line": value.lineno,
            "column": value.col_offset + 1,
            "constructor_line": constructor.lineno,
            "constructor_column": constructor.col_offset + 1,
        })
    # Keep a definition witness for factory-only inventory records. The
    # adapter decides whether such a record actually exists.
    for name, (definition, constructor) in definitions.items():
        witnesses[name] = (constructor, {
            "kind": "factory_definition",
            "factory": name,
            "factory_definition_line": definition.lineno,
            "line": constructor.lineno,
            "column": constructor.col_offset + 1,
            "constructor_line": constructor.lineno,
            "constructor_column": constructor.col_offset + 1,
        })
    return witnesses


def _literal_configuration(call: ast.Call, canonical: str) -> bool:
    """Accept only literal transport inputs with no unknown keyword expansion."""
    keys = ("command", "args") if canonical == "MCPServerStdio" else ("url",)
    if len(call.args) > len(keys):
        return False
    fields = dict(zip(keys, call.args, strict=False))
    for keyword in call.keywords:
        if keyword.arg not in keys or keyword.arg in fields:
            return False
        fields[keyword.arg] = keyword.value
    primary = fields.get(keys[0])
    if not isinstance(primary, ast.Constant) or not isinstance(primary.value, str):
        return False
    if canonical != "MCPServerStdio":
        return primary.value.startswith(("http://", "https://"))
    args = fields.get("args")
    return args is None or (
        isinstance(args, (ast.List, ast.Tuple))
        and all(isinstance(item, ast.Constant) and isinstance(item.value, str)
                for item in args.elts)
    )


def scoped_literal_mcp_calls(
    tree: ast.AST, phases: list[ConstructorPhase],
) -> Iterator[tuple[ConstructorPhase, ast.Call, str]]:
    """Resolve literal inline MCP constructors for single source phases.

    Require unique explicit framework imports and never resolve a server name
    through the adapter's file-wide assignment map.
    """
    if not isinstance(tree, ast.Module):
        return
    counts = _binding_counts(tree)
    imports = _unique_imports(tree, "pydantic_ai.mcp", _MCP_CONSTRUCTORS, counts)
    constructors = _unique_imports(tree, "pydantic_ai", {"Agent"}, counts)
    for phase in phases:
        if (
            phase.conditions
            or sum(item.scope == phase.scope for item in phases) != 1
            or not isinstance(phase.call.func, ast.Name)
            or phase.call.func.id not in constructors
        ):
            continue
        for keyword in phase.call.keywords:
            if keyword.arg not in {"toolsets", "mcp_servers"}:
                continue
            if not isinstance(keyword.value, (ast.List, ast.Tuple)):
                continue
            for item in keyword.value.elts:
                if not isinstance(item, ast.Call) or not isinstance(item.func, ast.Name):
                    continue
                canonical = imports.get(item.func.id)
                if canonical is None or not _literal_configuration(item, canonical):
                    continue
                normalized = ast.copy_location(
                    ast.Call(
                        func=ast.Name(id=canonical, ctx=ast.Load()),
                        args=item.args,
                        keywords=item.keywords,
                    ), item,
                )
                yield phase, normalized, keyword.arg


def unique_module_reference(tree: ast.AST, name: str) -> bool:
    """Require one static binding and no wildcard imports for a module symbol."""
    if not isinstance(tree, ast.Module) or _binding_counts(tree)[name] != 1:
        return False
    return not any(
        isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)
        for node in ast.walk(tree)
    )
