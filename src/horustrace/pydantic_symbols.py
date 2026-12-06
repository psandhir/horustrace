"""Bounded lexical symbol resolution for Pydantic source witnesses.

Resolve only direct, single-binding statements in the same lexical body.
The witnesses do not assert runtime execution, tool availability or effects.
"""
from __future__ import annotations

import ast

_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
_METHODS = {"tool", "tool_plain"}
_STRAIGHT_LINE = (
    ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Expr,
    ast.FunctionDef, ast.AsyncFunctionDef, ast.Pass,
)


def _binding(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "self"
    ):
        return f"self.{node.attr}"
    return None


def _other_binding(
    body: list[ast.stmt], name: str, allowed: ast.AST,
) -> bool:
    """Conservatively reject rebindings, declarations and shadowing.

    Walking nested bodies may decline a valid witness but cannot choose a
    sibling definition merely because its name matches.
    """
    for statement in body:
        for node in ast.walk(statement):
            if node is allowed:
                continue
            if isinstance(node, (ast.Name, ast.Attribute)):
                if isinstance(node.ctx, (ast.Store, ast.Del)) and _binding(node) == name:
                    return True
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                if node.name == name:
                    return True
            elif isinstance(node, ast.alias):
                if (node.asname or node.name.split(".")[0]) == name:
                    return True
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                if name.split(".")[0] in node.names:
                    return True
            elif isinstance(node, ast.ExceptHandler):
                if node.name == name:
                    return True
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
                if node.name == name:
                    return True
            elif isinstance(node, ast.MatchMapping) and node.rest == name:
                return True
    return False


def _receiver_method(expr: ast.AST, binding: str) -> str | None:
    if (
        isinstance(expr, ast.Attribute)
        and expr.attr in _METHODS
        and _binding(expr.value) == binding
    ):
        return expr.attr
    return None


class ScopedSymbolIndex:
    def __init__(self, tree: ast.AST) -> None:
        self.parents = {
            child: parent for parent in ast.walk(tree)
            for child in ast.iter_child_nodes(parent)
        }

    def registrations(self, constructor: ast.Call, binding: str) -> list[dict[str, object]]:
        """Return exact source registration/definition pairs for one constructor."""
        assignment = self.parents.get(constructor)
        if isinstance(assignment, ast.Assign) and len(assignment.targets) == 1:
            target = assignment.targets[0]
        elif isinstance(assignment, ast.AnnAssign):
            target = assignment.target
        else:
            return []
        if assignment.value is not constructor or _binding(target) != binding:
            return []
        scope = self.parents.get(assignment)
        if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            return []
        body = scope.body
        if assignment not in body or _other_binding(body, binding, target):
            return []
        if binding.startswith("self."):
            # Only an explicit instance receiver in a direct class method.
            if not isinstance(scope, _FUNCTIONS):
                return []
            parameters = [*scope.args.posonlyargs, *scope.args.args]
            if (
                not parameters
                or parameters[0].arg != "self"
                or scope.decorator_list
                or not isinstance(self.parents.get(scope), ast.ClassDef)
                or _other_binding(body, "self", target)
            ):
                return []

        witnesses: list[dict[str, object]] = []
        definitions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}

        def record(
            definition: ast.FunctionDef | ast.AsyncFunctionDef,
            registration: ast.AST,
            method: str,
            origin: str,
        ) -> None:
            if _other_binding(body, definition.name, definition):
                return
            witnesses.append({
                "binding": binding,
                "constructor_line": constructor.lineno,
                "constructor_column": constructor.col_offset + 1,
                "tool_name": definition.name,
                "tool_definition_line": definition.lineno,
                "tool_definition_column": definition.col_offset + 1,
                "registration_line": registration.lineno,
                "registration_column": registration.col_offset + 1,
                "binding_origin": origin,
                "registration_method": method,
                "resolution": "same_lexical_body",
                "runtime_effectiveness": "not_verified",
            })

        for statement in body:
            if statement is assignment:
                break
            if isinstance(statement, _FUNCTIONS):
                definitions[statement.name] = statement

        for statement in body[body.index(assignment) + 1:]:
            # A branch, return, loop or exception boundary requires a CFG.
            if not isinstance(statement, _STRAIGHT_LINE):
                break
            if isinstance(statement, _FUNCTIONS):
                for decorator in statement.decorator_list:
                    expression = decorator
                    if isinstance(decorator, ast.Call):
                        if decorator.args:
                            continue
                        expression = decorator.func
                    method = _receiver_method(expression, binding)
                    if method is not None:
                        record(statement, decorator, method, "decorator")
                definitions[statement.name] = statement
            elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
                call = statement.value
                method = _receiver_method(call.func, binding)
                if method is None or len(call.args) > 1:
                    continue
                keyword_targets = [kw.value for kw in call.keywords if kw.arg == "func"]
                targets = [*call.args, *keyword_targets]
                if len(targets) != 1 or not isinstance(targets[0], ast.Name):
                    continue
                definition = definitions.get(targets[0].id)
                if definition is not None:
                    record(definition, call, method, "explicit_registration")
        return witnesses
