"""Wave D candidate abstract values for a deliberately bounded source subset.

No target execution. Results describe supported source expressions, not
invocation-time reachability, mutable global state, or deployed authority.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field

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
    mutation_safe_names: frozenset[str] = frozenset()
    owned_lists: set[str] = field(default_factory=set)
    finite_inputs: frozenset[str] = frozenset()


def _fresh_list_candidates(function: ast.FunctionDef) -> frozenset[str]:
    """Conservative syntactic ownership for mutations of fresh local lists.

    No list alias, parameter mutation, subscript/attribute writes or passing
    a list to an opaque callee before its terminal use. Only explicit append
    and extend receiver loads, and direct terminal return arguments, qualify.
    This is intentionally narrower than general alias/effect analysis.
    """
    candidates = {
        node.targets[0].id for node in ast.walk(function)
        if isinstance(node, ast.Assign) and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.List)
    }
    parents = {
        id(child): node
        for node in ast.walk(function) for child in ast.iter_child_nodes(node)
    }
    for node in ast.walk(function):
        if not isinstance(node, ast.Name) or node.id not in candidates:
            continue
        if not isinstance(node.ctx, ast.Load):
            continue
        parent = parents.get(id(node))
        if isinstance(parent, ast.Attribute) and parent.value is node:
            call = parents.get(id(parent))
            if (
                parent.attr in {"append", "extend"} and isinstance(call, ast.Call)
                and call.func is parent and isinstance(parents.get(id(call)), ast.Expr)
            ):
                continue
        if isinstance(parent, ast.Return) and parent.value is node:
            continue
        # Terminal return f(..., tools=owned) may transfer the list.
        # The bounded evaluator must still resolve the callee and arguments.
        call = parents.get(id(parent)) if isinstance(parent, ast.keyword) else parent
        if (
            isinstance(call, ast.Call) and isinstance(parents.get(id(call)), ast.Return)
            and (node in call.args or isinstance(parent, ast.keyword) and parent.value is node)
        ):
            continue
        candidates.discard(node.id)
    return frozenset(candidates)


def _read_only_collection_inputs(
    function: ast.FunctionDef, candidates: set[str], owned: frozenset[str],
) -> frozenset[str]:
    """Permit only direct iteration or copying into a proven fresh list.

    Do not follow aliases, escaping parameters, rebinding, or arbitrary
    container values. The enclosing function scope must already be supported.
    """
    parents = {
        id(child): node
        for node in ast.walk(function) for child in ast.iter_child_nodes(node)
    }
    for node in ast.walk(function):
        if not isinstance(node, ast.Name) or node.id not in candidates:
            continue
        parent = parents.get(id(node))
        if isinstance(node.ctx, ast.Load):
            if isinstance(parent, ast.For) and parent.iter is node:
                continue
            if (
                isinstance(parent, ast.Call) and len(parent.args) == 1
                and parent.args[0] is node and not parent.keywords
                and isinstance(parent.func, ast.Attribute)
                and parent.func.attr == "extend"
                and isinstance(parent.func.value, ast.Name)
                and parent.func.value.id in owned
                and isinstance(parents.get(id(parent)), ast.Expr)
            ):
                continue
        candidates.discard(node.id)
    return frozenset(candidates)


class PythonValueResolver:
    """Resolve direct expressions and simple, undecorated synchronous factories.

    Supported bodies contain local assignments, returns, literal boolean
    branches, fresh-list append/extend and bounded literal-collection loops.
    Unknown branches stop resolution rather than combine incompatible values.
    Mutable globals, arbitrary attributes, unknown loops, effects, decorators
    and unsupported argument expansions are not established. The result is
    only a candidate source observation.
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
            keywords: list[tuple[str, Value]] = []
            keys: set[str] = set()
            for item in node.keywords:
                pairs: list[tuple[str, ast.expr]] = []
                if item.arg is not None:
                    pairs.append((item.arg, item.value))
                elif isinstance(item.value, ast.Dict):
                    for key, value in zip(item.value.keys, item.value.values, strict=True):
                        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
                            return Unknown("expanded_or_duplicate_keywords")
                        pairs.append((key.value, value))
                else:
                    return Unknown("expanded_or_duplicate_keywords")
                for key, value in pairs:
                    if key in keys or len(keys) >= self.max_collection:
                        return Unknown("expanded_or_duplicate_keywords")
                    keys.add(key)
                    keywords.append((key, self._expr(value, frame)))
            return ExternalCall(
                symbol, site, frame.context,
                tuple(self._expr(arg, frame) for arg in node.args), tuple(keywords),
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
        owned = _fresh_list_candidates(function)
        # Only explicit caller literals with flat source values qualify. Do
        # not infer ownership of module lists, mutable defaults, or objects
        # returned by an opaque call. This is a read-only parameter boundary.
        finite = {
            name for name, arg in bound.items()
            if arg.origin == "caller" and isinstance(arg.expression, (ast.List, ast.Tuple))
            and isinstance(values[name], Collection)
            and all(isinstance(item, (Literal, Reference)) for item in values[name].items)
        }
        callee = _Frame(
            symbol.module, symbol.span.line, values, local_names,
            (*frame.stack, key), (*frame.context, site),
            mutation_safe_names=owned,
            finite_inputs=_read_only_collection_inputs(function, finite, owned),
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
                name = statement.targets[0].id
                frame.locals[name] = value
                frame.owned_lists.discard(name)
                if isinstance(statement.value, ast.List) and name in frame.mutation_safe_names:
                    frame.owned_lists.add(name)
            elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
                failure = self._mutate_list(statement.value, frame)
                if failure is not None:
                    return failure
            elif isinstance(statement, ast.For):
                if (
                    not isinstance(statement.target, ast.Name)
                    or not (
                        isinstance(statement.iter, (ast.List, ast.Tuple))
                        or (isinstance(statement.iter, ast.Name)
                            and statement.iter.id in frame.finite_inputs)
                    )
                    or statement.orelse
                    or any(isinstance(node, (ast.Break, ast.Continue, ast.Return))
                           for node in ast.walk(statement))
                ):
                    return Unknown("loop_shape_unresolved")
                values = self._expr(statement.iter, frame)
                if not isinstance(values, Collection):
                    return Unknown("loop_collection_unresolved")
                for value in values.items:
                    if not self._tick():
                        return Unknown("value_budget_exhausted")
                    if isinstance(value, Unknown):
                        return Unknown("loop_item_unresolved")
                    name = statement.target.id
                    frame.owned_lists.discard(name)
                    frame.locals[name] = value
                    result = self._block(statement.body, frame)
                    if result is not None:
                        return result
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


    def _mutate_list(self, call: ast.Call, frame: _Frame) -> Unknown | None:
        target = call.func
        if not (
            isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
            and target.attr in {"append", "extend"}
            and len(call.args) == 1 and not call.keywords
        ):
            return Unknown("unsupported_statement")
        name = target.value.id
        collection = frame.locals.get(name)
        if name not in frame.owned_lists or not isinstance(collection, Collection):
            return Unknown("list_ownership_unresolved")
        argument = call.args[0]
        if target.attr == "extend" and not (
            isinstance(argument, (ast.List, ast.Tuple))
            or (isinstance(argument, ast.Name) and argument.id in frame.finite_inputs)
        ):
            return Unknown("extend_collection_unresolved")
        value = self._expr(argument, frame)
        if isinstance(value, Unknown):
            return value
        if target.attr == "extend":
            if not isinstance(value, Collection):
                return Unknown("extend_collection_unresolved")
            items = value.items
        else:
            items = (value,)
        if len(collection.items) + len(items) > self.max_collection:
            return Unknown("collection_budget_exhausted")
        frame.locals[name] = Collection(collection.items + items)
        return None
