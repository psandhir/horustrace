"""Bounded source witnesses for colliding Pydantic decorator owners."""
from __future__ import annotations

import ast
from collections.abc import Iterator

from horustrace.pydantic_lifecycle import ConstructorPhase

_Function = ast.FunctionDef | ast.AsyncFunctionDef


def adjacent_scoped_decorators(
    tree: ast.AST, phases: list[ConstructorPhase],
) -> Iterator[tuple[ConstructorPhase, _Function, ast.AST]]:
    """Only resolve an unguarded constructor followed immediately by decorators.

    A single assignment in a function body is required. No intervening calls,
    rebinding, conditional constructors, global/nonlocal declarations, nested
    scopes or multiple lifecycle phases are inferred. This is a source binding
    witness, not proof that a function is invoked at runtime.
    """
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
        if any(isinstance(n, (ast.Global, ast.Nonlocal)) for n in ast.walk(function)):
            continue
        # Require the constructor to be the first executable statement.
        body = function.body
        if (
            body and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body = body[1:]
        if not body or body[0] is not assignment:
            continue
        # Require a single simple target; chained/unpacking binds are excluded.
        targets = assignment.targets if isinstance(assignment, ast.Assign) else [
            assignment.target
        ]
        if len(targets) != 1 or ast.unparse(targets[0]) != phase.binding:
            continue
        for statement in body[1:]:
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
                or statement.name == phase.binding
                or isinstance(decorator, ast.Call)
            ):
                break
            yield phase, statement, decorator
