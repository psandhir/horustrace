"""Wave D candidate abstract values for a deliberately bounded source subset.

No target execution. Results describe supported source expressions, not
invocation-time reachability, mutable global state, or deployed authority.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass

from horustrace.python_program import (
    PythonSourceIndex,
    SourceSpan,
    Symbol,
    bind_call_arguments,
)


@dataclass(frozen=True, slots=True)
class Unknown:
    reason: str


@dataclass(frozen=True, slots=True)
class Literal:
    value: str | int | float | bool | None


@dataclass(frozen=True, slots=True)
class Collection:
    items: tuple[Value, ...]


@dataclass(frozen=True, slots=True)
class Reference:
    symbol: Symbol


@dataclass(frozen=True, slots=True)
class ExternalCall:
    target: Symbol
    site: SourceSpan
    context: tuple[SourceSpan, ...]
    positional: tuple[Value, ...]
    keywords: tuple[tuple[str, Value], ...]


Value = Unknown | Literal | Collection | Reference | ExternalCall


@dataclass(slots=True)
class _Frame:
    module: str
    before: int | None
    locals: dict[str, Value]
    local_names: set[str]
    stack: tuple[tuple[str, str], ...]
    context: tuple[SourceSpan, ...]


class PythonValueResolver:
    """Resolve direct expressions and simple, undecorated synchronous factories.

    Supported bodies contain local assignments, returns, and if statements
    with literal boolean predicates. Unknown branches stop resolution rather
    than combine incompatible values. Mutable globals, arbitrary attributes,
    loops, effects, decorators, and unsupported argument expansions are not
    established. The result is only a candidate source observation.
    """

    def __init__(
        self, index: PythonSourceIndex, *, max_steps: int = 512,
        max_depth: int = 8, max_collection: int = 64,
    ) -> None:
        if min(max_steps, max_depth, max_collection) < 1:
            raise ValueError("analysis budgets must be positive")
        self.index = index
        self.max_steps = max_steps
        self.max_depth = max_depth
        self.max_collection = max_collection
        self.steps = 0
        self._assignments: set[tuple[str, str]] = set()

    def assignment(self, module: str, name: str, *, before: int | None = None) -> Value:
        self.steps = 0
        self._assignments.clear()
        frame = _Frame(module, before, {}, set(), (), ())
        return self._name(name, frame)

    def _tick(self) -> bool:
        self.steps += 1
        return self.steps <= self.max_steps

    def _name(self, name: str, frame: _Frame) -> Value:
        if not self._tick():
            return Unknown("value_budget_exhausted")
        if name in frame.locals:
            return frame.locals[name]
        if name in frame.local_names:
            return Unknown("unbound_local")
        result = self.index.resolve(frame.module, name, before=frame.before)
        symbol = result.symbol
        if symbol is None:
            return Unknown(result.reason)
        if symbol.kind != "assignment":
            return Reference(symbol)
        key = (symbol.module, symbol.name)
        if key in self._assignments or len(self._assignments) >= self.max_depth:
            return Unknown("assignment_cycle_or_depth")
        self._assignments.add(key)
        try:
            # Assignment expressions are evaluated in their own source context.
            owner = _Frame(
                symbol.module, symbol.span.line, {}, set(), frame.stack, (),
            )
            return self._expr(symbol.node.value, owner)
        finally:
            self._assignments.remove(key)

    def _site(self, node: ast.AST, frame: _Frame) -> SourceSpan:
        return SourceSpan(
            self.index.modules[frame.module].path,
            node.lineno, node.col_offset + 1,
        )

    def _expr(self, node: ast.expr, frame: _Frame) -> Value:
        if not self._tick():
            return Unknown("value_budget_exhausted")
        if isinstance(node, ast.Constant) and (
            node.value is None or isinstance(node.value, (str, int, float, bool))
        ):
            return Literal(node.value)
        if isinstance(node, ast.Name):
            return self._name(node.id, frame)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            receiver = self._name(node.value.id, frame)
            if isinstance(receiver, Reference):
                result = self.index.external_module_member(receiver.symbol, node.attr)
                if result.symbol is not None:
                    return Reference(result.symbol)
            return Unknown("module_member_unresolved")
        if isinstance(node, (ast.List, ast.Tuple)):
            if len(node.elts) > self.max_collection:
                return Unknown("collection_budget_exhausted")
            return Collection(tuple(self._expr(item, frame) for item in node.elts))
        if isinstance(node, ast.IfExp):
            test = self._expr(node.test, frame)
            if not isinstance(test, Literal) or not isinstance(test.value, bool):
                return Unknown("conditional_value_unresolved")
            return self._expr(node.body if test.value else node.orelse, frame)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._expr(node.left, frame)
            right = self._expr(node.right, frame)
            if isinstance(left, Collection) and isinstance(right, Collection):
                # List vs tuple compatibility matters. Only literal same-type
                # operands are supported until collection type is tracked.
                if type(node.left) is not type(node.right) or not isinstance(
                    node.left, (ast.List, ast.Tuple)
                ):
                    return Unknown("collection_type_unresolved")
                if len(left.items) + len(right.items) > self.max_collection:
                    return Unknown("collection_budget_exhausted")
                return Collection(left.items + right.items)
            return Unknown("unsupported_addition")
        if isinstance(node, ast.Call):
            return self._call(node, frame)
        return Unknown("unsupported_expression")

    def _call(self, node: ast.Call, frame: _Frame) -> Value:
        target = self._expr(node.func, frame)
        if not isinstance(target, Reference):
            return Unknown("call_target_unresolved")
        symbol = target.symbol
        site = self._site(node, frame)
        if symbol.kind == "external_import":
            if any(isinstance(arg, ast.Starred) for arg in node.args):
                return Unknown("expanded_call_arguments")
            keys = [item.arg for item in node.keywords]
            if None in keys or len(set(keys)) != len(keys):
                return Unknown("expanded_or_duplicate_keywords")
            return ExternalCall(
                symbol, site, frame.context,
                tuple(self._expr(arg, frame) for arg in node.args),
                tuple((item.arg, self._expr(item.value, frame)) for item in node.keywords),
            )
        function = symbol.node
        if (
            symbol.kind != "function" or not isinstance(function, ast.FunctionDef)
            or function.decorator_list
        ):
            return Unknown("unsupported_callable")
        key = (symbol.module, symbol.name)
        if key in frame.stack or len(frame.stack) >= self.max_depth:
            return Unknown("call_cycle_or_depth")
        bound = bind_call_arguments(function, node)
        if bound is None:
            return Unknown("signature_unresolved")
        # Resolve defaults at definition time, not in the caller's scope.
        definition = _Frame(
            symbol.module, symbol.span.line, {}, set(), frame.stack, frame.context,
        )
        values = {
            name: self._expr(arg.expression, frame if arg.origin == "caller" else definition)
            for name, arg in bound.items()
        }
        if any(isinstance(value, (ExternalCall, Unknown)) for value in values.values()):
            return Unknown("argument_value_unresolved")
        if any(isinstance(part, (ast.Global, ast.Nonlocal, ast.NamedExpr, ast.Delete,
                                 ast.Lambda, ast.ClassDef, ast.AsyncFunctionDef,
                                 ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp))
               or (isinstance(part, ast.FunctionDef) and part is not function)
               for part in ast.walk(function)):
            return Unknown("unsupported_function_scope")
        # The compiler symbol table includes bindings without ast.Name(Store)
        # (imports, exception aliases, pattern captures, annotation-only names).
        # Match the exact module-level function, never a same-name child scope.
        unit = self.index.modules[symbol.module]
        scopes = [
            child for child in unit.scope.get_children()
            if child.get_type() == "function"
            and child.get_name() == function.name
            and child.get_lineno() == function.lineno
        ]
        if len(scopes) != 1:
            return Unknown("function_scope_unresolved")
        local_names = {entry.get_name() for entry in scopes[0].get_symbols() if entry.is_local()}
        local_names.update(values)
        # Restrict globals to declarations preceding the definition. Later
        # rebinding and runtime initialization need stronger lifecycle analysis.
        callee = _Frame(
            symbol.module, symbol.span.line, values, local_names,
            (*frame.stack, key), (*frame.context, site),
        )
        body = function.body[1:] if ast.get_docstring(function) is not None else function.body
        result = self._block(body, callee)
        return result if result is not None else Unknown("no_explicit_return")

    def _block(self, statements: list[ast.stmt], frame: _Frame) -> Value | None:
        for statement in statements:
            if not self._tick():
                return Unknown("value_budget_exhausted")
            if isinstance(statement, ast.Return):
                return self._expr(statement.value, frame) if statement.value else Literal(None)
            if (
                isinstance(statement, ast.Assign) and len(statement.targets) == 1
                and isinstance(statement.targets[0], ast.Name)
            ):
                value = self._expr(statement.value, frame)
                if isinstance(value, Unknown):
                    return value
                frame.locals[statement.targets[0].id] = value
            elif isinstance(statement, ast.If):
                test = self._expr(statement.test, frame)
                if not isinstance(test, Literal) or not isinstance(test.value, bool):
                    return Unknown("conditional_branch_unresolved")
                result = self._block(statement.body if test.value else statement.orelse, frame)
                if result is not None:
                    return result
            else:
                return Unknown("unsupported_statement")
        return None
