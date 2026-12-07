"""Bounded source witnesses for colliding Pydantic decorator owners."""
from __future__ import annotations

import ast
from collections.abc import Iterator

from horustrace.pydantic_lifecycle import ConstructorPhase

_Function = ast.FunctionDef | ast.AsyncFunctionDef


def _constructor_tails(
    tree: ast.AST, phases: list[ConstructorPhase], *,
    allow_prior_local_setup: bool = False,
) -> Iterator[tuple[ConstructorPhase, list[ast.stmt]]]:
    """Identify bounded straight-line regions after a unique constructor."""
    parents = {
        child: parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    for phase in phases:
        if phase.conditions or sum(p.scope == phase.scope for p in phases) != 1:
            continue
        assignment = parents.get(phase.call)
        if not isinstance(assignment, (ast.Assign, ast.AnnAssign)):
            continue
        function = parents.get(assignment)
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        container = parents.get(function)
        if phase.binding.startswith("self."):
            if (
                not isinstance(container, ast.ClassDef)
                or function.name != "__init__"
                or not function.args.args
                or function.args.args[0].arg != "self"
                or function.decorator_list
            ):
                continue
        elif not isinstance(container, ast.Module) or "." in phase.binding:
            continue
        receiver_name = phase.binding.split(".", 1)[0]
        if any(
            isinstance(n, (ast.Global, ast.Nonlocal)) and receiver_name in n.names
            for n in ast.walk(function)
        ):
            continue
        # A direct local assignment establishes a new source binding even
        # after earlier setup. Keep instance receivers and explicit registrar
        # analysis restricted to the first executable statement.
        body = function.body
        if (
            body and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body = body[1:]
        if assignment not in body:
            continue
        if body[0] is not assignment and (
            not allow_prior_local_setup or "." in phase.binding
        ):
            continue
        # Require a single simple target; chained/unpacking binds are excluded.
        targets = assignment.targets if isinstance(assignment, ast.Assign) else [
            assignment.target
        ]
        if len(targets) != 1 or ast.unparse(targets[0]) != phase.binding:
            continue
        yield phase, body[body.index(assignment) + 1:]


def adjacent_scoped_decorators(
    tree: ast.AST, phases: list[ConstructorPhase],
) -> Iterator[tuple[ConstructorPhase, _Function, ast.AST]]:
    """Resolve immediately adjacent, source-only decorator bindings."""
    for phase, tail in _constructor_tails(tree, phases, allow_prior_local_setup=True):
        for statement in tail:
            if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                break
            if len(statement.decorator_list) != 1:
                break
            decorator = statement.decorator_list[0]
            receiver = decorator.func if isinstance(decorator, ast.Call) else decorator
            if not isinstance(receiver, ast.Attribute):
                break
            if (
                ast.unparse(receiver.value) != phase.binding
                or receiver.attr not in {"tool", "tool_plain"}
                or statement.name in {phase.binding, "self"}
                or isinstance(decorator, ast.Call)
            ):
                break
            yield phase, statement, decorator


def _plain_local_function(statement: _Function) -> bool:
    """Exclude definitions that evaluate arbitrary expressions at creation."""
    args = statement.args
    parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
    if args.vararg is not None:
        parameters.append(args.vararg)
    if args.kwarg is not None:
        parameters.append(args.kwarg)
    return not (
        statement.decorator_list
        or args.defaults
        or any(value is not None for value in args.kw_defaults)
        or any(arg.annotation is not None for arg in parameters)
        or statement.returns is not None
        or getattr(statement, "type_params", [])
    )


def scoped_local_registrations(
    tree: ast.AST, phases: list[ConstructorPhase],
) -> Iterator[tuple[ConstructorPhase, _Function, ast.Call]]:
    """Resolve simple local callable aliases and direct registrar calls.

    A bounded straight-line prefix is interpreted as source evidence only.
    Unsupported statements terminate the prefix, including rebinding the
    agent, imports, branching, arbitrary calls and duplicate definitions.
    Do not fall back to file-wide function names or infer factory returns.
    """
    for phase, tail in _constructor_tails(tree, phases):
        symbols: dict[str, _Function] = {}
        registered: set[str] = set()
        for statement in tail:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if (
                    statement.name in symbols
                    or statement.name in {phase.binding, "self"}
                    or not _plain_local_function(statement)
                ):
                    break
                symbols[statement.name] = statement
                continue
            if isinstance(statement, ast.Assign):
                if len(statement.targets) != 1:
                    break
                target = statement.targets[0]
                if (
                    not isinstance(target, ast.Name)
                    or target.id in {phase.binding, "self"}
                    or not isinstance(statement.value, ast.Name)
                    or statement.value.id not in symbols
                    or target.id in symbols
                ):
                    break
                symbols[target.id] = symbols[statement.value.id]
                continue
            if not isinstance(statement, ast.Expr) or not isinstance(
                statement.value, ast.Call
            ):
                break
            call = statement.value
            if (
                not isinstance(call.func, ast.Attribute)
                or ast.unparse(call.func.value) != phase.binding
                or call.func.attr not in {"tool", "tool_plain"}
                or len(call.args) > 1
            ):
                break
            references = list(call.args)
            seen_keywords: set[str] = set()
            valid = True
            for keyword in call.keywords:
                if keyword.arg is None or keyword.arg in seen_keywords:
                    valid = False
                    break
                seen_keywords.add(keyword.arg)
                if keyword.arg == "func":
                    references.append(keyword.value)
                elif (
                    keyword.arg != "requires_approval"
                    or not isinstance(keyword.value, ast.Constant)
                    or not isinstance(keyword.value.value, bool)
                ):
                    valid = False
                    break
            if not valid or len(references) != 1:
                break
            reference = references[0]
            if not isinstance(reference, ast.Name) or reference.id not in symbols:
                break
            definition = symbols[reference.id]
            if definition.name in registered:
                break
            registered.add(definition.name)
            yield phase, definition, call
