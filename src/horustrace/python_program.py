"""Bounded, source-only Python program primitives for Wave D.

This candidate index accepts approved paths; it never imports target code.
A resolved name is a unique supported source declaration, not runtime proof.
"""
from __future__ import annotations

import ast
import symtable
import tokenize
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True, slots=True)
class SourceSpan:
    path: str
    line: int
    column: int


@dataclass(frozen=True, slots=True)
class Symbol:
    module: str
    name: str
    kind: str
    span: SourceSpan
    node: ast.AST = field(compare=False, repr=False)


@dataclass(frozen=True, slots=True)
class Resolution:
    symbol: Symbol | None
    reason: str
    witnesses: tuple[SourceSpan, ...] = ()


@dataclass(slots=True)
class SourceUnit:
    module: str
    path: str
    package: str
    tree: ast.Module
    scope: symtable.SymbolTable
    bindings: dict[str, Symbol]
    writes: Counter[str]
    unsafe: bool


class _Writes(ast.NodeVisitor):
    """Collect module writes, including conditional writes, not nested locals."""

    def __init__(self) -> None:
        self.names: Counter[str] = Counter()

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.names[node.id] += 1

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.names[node.name] += 1

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.names[alias.asname or alias.name.split(".")[0]] += 1

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            self.names[alias.asname or alias.name] += 1

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.name:
            self.names[node.name] += 1
        self.generic_visit(node)

    def visit_MatchAs(self, node: ast.MatchAs) -> None:
        if node.name:
            self.names[node.name] += 1
        self.generic_visit(node)

    visit_MatchStar = visit_MatchAs

    def visit_MatchMapping(self, node: ast.MatchMapping) -> None:
        if node.rest:
            self.names[node.rest] += 1
        self.generic_visit(node)


def _span(path: str, node: ast.AST) -> SourceSpan:
    return SourceSpan(path, getattr(node, "lineno", 1), getattr(node, "col_offset", 0) + 1)


def _unit(module: str, path: str, package: str, source: str) -> SourceUnit:
    tree = ast.parse(source, filename=path)
    scope = symtable.symtable(source, path, "exec")
    writes = _Writes()
    writes.visit(tree)
    # Dynamic global mutation is outside this narrow proof envelope.
    unsafe = any(
        isinstance(node, (ast.Global, ast.NamedExpr))
        or (
            isinstance(node, ast.ImportFrom)
            and any(alias.name == "*" for alias in node.names)
        )
        or (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id in {"exec", "eval", "globals", "locals", "vars", "setattr"}
        )
        for node in ast.walk(tree)
    )
    bindings = {}

    def add(name: str, kind: str, node: ast.AST) -> None:
        if writes.names[name] == 1:
            bindings[name] = Symbol(module, name, kind, _span(path, node), node)

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            add(node.name, "function", node)
        elif isinstance(node, ast.ClassDef):
            add(node.name, "class", node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                name = alias.asname or (
                    alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name
                )
                add(name, "import", node)
        elif isinstance(node, ast.Assign) and len(node.targets) == 1:
            if isinstance(node.targets[0], ast.Name):
                add(node.targets[0].id, "assignment", node)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            add(node.target.id, "assignment", node)
    return SourceUnit(module, path, package, tree, scope, bindings, writes.names, unsafe)


class PythonSourceIndex:
    """Explicit roots and unique source module names; no sys.path guessing."""

    def __init__(
        self,
        root: Path,
        paths: list[Path],
        *,
        source_roots: tuple[Path, ...] = (),
        max_hops: int = 16,
        max_source_bytes: int = 1_000_000,
        script_contexts: bool = False,
    ) -> None:
        if max_hops < 1 or max_source_bytes < 1:
            raise ValueError("analysis budgets must be positive")
        self.root = root.resolve()
        self.max_hops = max_hops
        self.modules: dict[str, SourceUnit] = {}
        # Opt-in, path-keyed non-importable execution contexts for research.
        self.script_modules: set[str] = set()
        self.blocked: set[str] = set()
        self.diagnostics: dict[str, str] = {}
        roots = {self.root}
        for item in source_roots:
            candidate = (self.root / item).resolve()
            if not candidate.is_relative_to(self.root):
                raise ValueError("source root outside approved repository")
            roots.add(candidate)
        ordered_roots = sorted(roots, key=lambda item: (-len(item.parts), str(item)))
        seen_paths: set[Path] = set()
        for item in sorted(paths, key=str):
            path = (self.root / item).resolve()
            if not path.is_relative_to(self.root) or path.suffix != ".py":
                self.diagnostics[str(item)] = "unapproved_path"
                continue
            if path in seen_paths:
                continue
            seen_paths.add(path)
            relative = path.relative_to(self.root).as_posix()
            layout = next(base for base in ordered_roots if path.is_relative_to(base))
            parts = list(path.relative_to(layout).with_suffix("").parts)
            is_package = parts[-1] == "__init__"
            if is_package:
                parts.pop()
            script = False
            if not parts or not all(part.isidentifier() for part in parts):
                # A non-identifier filename is not an importable module.
                # Do not invent a package or permit relative imports. Limit
                # this opt-in to otherwise ordinary, non-runtime source roles.
                if script_contexts and parts and not is_package and (
                    all(part.isidentifier() for part in parts[:-1])
                    and not parts[-1].isidentifier()
                ):
                    from horustrace.source_context import classify_source_context
                    script = classify_source_context(Path(relative)) in {
                        "example", "tutorial", "test", "application-support", "cli",
                    }
                if not script:
                    self.diagnostics[relative] = "unsupported_module_name"
                    continue
            # The slash/colon key is outside Python's import namespace. It
            # remains stable across source roots, overlays and repetitions.
            module = "script:" + relative if script else ".".join(parts)
            if module in self.modules or module in self.blocked:
                self.modules.pop(module, None)
                self.blocked.add(module)
                self.diagnostics[relative] = "ambiguous_module"
                continue
            try:
                if path.stat().st_size > max_source_bytes:
                    self.blocked.add(module)
                    self.diagnostics[relative] = "source_budget_exhausted"
                    continue
                with tokenize.open(path) as handle:
                    source = handle.read(max_source_bytes + 1)
                if len(source) > max_source_bytes:
                    self.blocked.add(module)
                    self.diagnostics[relative] = "source_budget_exhausted"
                    continue
                package = "" if script else (module if is_package else module.rpartition(".")[0])
                self.modules[module] = _unit(module, relative, package, source)
                if script:
                    self.script_modules.add(module)
            except (OSError, UnicodeError, SyntaxError, ValueError, RecursionError):
                self.blocked.add(module)
                self.diagnostics[relative] = "unreadable_or_invalid_source"

    def resolve(self, module: str, name: str, *, before: int | None = None) -> Resolution:
        """Resolve a unique supported module binding, following imports and aliases."""
        return self._resolve(module, name, before, ())

    def external_module_member(self, module: Symbol, name: str) -> Resolution:
        """Resolve one explicitly imported module member as declaration evidence.

        Never mistake a repository-local package or blocked module for an
        external dependency. Attribute rebinding at runtime is unverified.
        """
        if module.kind != "module_import":
            return Resolution(None, "unsupported_receiver")
        root = module.module.split(".")[0]
        if any(item == root or item.startswith(root + ".")
               for item in (*self.modules, *self.blocked)):
            return Resolution(None, "local_or_ambiguous_module_member", (module.span,))
        external = Symbol(module.module, name, "external_import", module.span, module.node)
        return Resolution(external, "external_member_declaration", (module.span,))

    @staticmethod
    def _lexical_mutation_allowed(unit: SourceUnit) -> bool:
        """Shared conservative veto for source-only import witnesses."""
        for node in ast.walk(unit.tree):
            if isinstance(node, (ast.Global, ast.NamedExpr)):
                return False
            if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
                return False
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in {"exec", "eval", "globals", "locals", "setattr"}:
                    return False
                if node.func.id == "vars" and not (
                    len(node.args) == 1 and not node.keywords
                    and isinstance(node.args[0], ast.Name)
                ):
                    return False
        return True

    def direct_import_witness(self, module: str, name: str, *, before: int) -> Resolution:
        """Weaker lexical evidence, never usable as an abstract object value.

        A module veto due solely to explicit one-argument vars() calls
        retains prior unique direct imports as source hypotheses. Other
        mutation markers still veto this fallback; the value resolver is
        unchanged. vars(obj) may expose mutable state.
        """
        unit = self.modules.get(module)
        if unit is None or not unit.unsafe:
            return Resolution(None, "no_lexical_fallback")
        if not self._lexical_mutation_allowed(unit):
            return Resolution(None, "unsafe_lexical_import")
        symbol = unit.bindings.get(name)
        if symbol is None or symbol.kind != "import" or symbol.span.line >= before:
            return Resolution(None, "no_prior_unique_import")
        node = symbol.node
        if isinstance(node, ast.Import):
            alias = next(a for a in node.names if (a.asname or a.name.split(".")[0]) == name)
            target = alias.name if alias.asname else alias.name.split(".")[0]
            imported = Symbol(target, "", "module_import", symbol.span, node)
            return Resolution(imported, "lexical_import_only_mutation_unresolved", (symbol.span,))
        if not isinstance(node, ast.ImportFrom) or node.level or not node.module:
            return Resolution(None, "unsupported_lexical_import")
        root = node.module.split(".")[0]
        if any(item == root or item.startswith(root + ".")
               for item in (*self.modules, *self.blocked)):
            return Resolution(None, "local_or_ambiguous_lexical_import")
        alias = next(a for a in node.names if (a.asname or a.name) == name)
        imported = Symbol(node.module, alias.name, "external_import", symbol.span, node)
        return Resolution(imported, "lexical_import_only_mutation_unresolved", (symbol.span,))

    def direct_local_class_witness(self, module: str, name: str, *, before: int) -> Resolution:
        """Retain a unique directly imported local class as lexical evidence.

        A vars-only target module veto may be bypassed only for this source
        declaration witness, never for ordinary value/dispatch resolution.
        """
        unit = self.modules.get(module)
        if unit is None or unit.unsafe:
            return Resolution(None, "unsafe_caller")
        binding = unit.bindings.get(name)
        if binding is None or binding.span.line >= before or not isinstance(
            binding.node, ast.ImportFrom,
        ):
            return Resolution(None, "no_prior_direct_class_import")
        node = binding.node
        alias = next((a for a in node.names if (a.asname or a.name) == name), None)
        if alias is None:
            return Resolution(None, "no_import_alias")
        target = node.module or ""
        if node.level:
            parts = unit.package.split(".") if unit.package else []
            if len(parts) < node.level:
                return Resolution(None, "invalid_relative_import")
            target = ".".join([
                *parts[:len(parts) - node.level + 1], *([target] if target else []),
            ])
        imported = self.modules.get(target)
        if target in self.script_modules or imported is None or not imported.unsafe:
            return Resolution(None, "no_unsafe_local_class")
        if not self._lexical_mutation_allowed(imported):
            return Resolution(None, "unsafe_lexical_import")
        cls = imported.bindings.get(alias.name)
        if cls is None or cls.kind != "class":
            return Resolution(None, "no_unique_class_declaration")
        return Resolution(cls, "lexical_local_class_dispatch_unresolved", (binding.span, cls.span))

    def _resolve(
        self, module: str, name: str, before: int | None,
        trail: tuple[tuple[str, str], ...],
    ) -> Resolution:
        key = (module, name)
        if key in trail:
            return Resolution(None, "resolution_cycle")
        if len(trail) >= self.max_hops:
            return Resolution(None, "resolution_budget_exhausted")
        unit = self.modules.get(module)
        if unit is None:
            return Resolution(None, "missing_or_ambiguous_module")
        if unit.unsafe:
            return Resolution(None, "unsupported_module_mutation")
        symbol = unit.bindings.get(name)
        if symbol is None:
            return Resolution(None, "missing_or_ambiguous_binding")
        if before is not None and symbol.span.line >= before:
            return Resolution(None, "binding_not_prior")
        if symbol.kind == "assignment":
            value = symbol.node.value
            if isinstance(value, ast.Name):
                result = self._resolve(module, value.id, symbol.span.line, (*trail, key))
                return Resolution(
                    result.symbol, result.reason, (symbol.span, *result.witnesses),
                )
            return Resolution(symbol, "source_assignment", (symbol.span,))
        if symbol.kind != "import":
            return Resolution(symbol, "source_declaration", (symbol.span,))
        node = symbol.node
        if isinstance(node, ast.Import):
            alias = next(
                item for item in node.names
                if (item.asname or item.name.split(".")[0]) == name
            )
            target = alias.name if alias.asname else alias.name.split(".")[0]
            imported = Symbol(target, "", "module_import", symbol.span, node)
            return Resolution(imported, "module_import_declaration", (symbol.span,))
        alias = next(item for item in node.names if (item.asname or item.name) == name)
        target = node.module or ""
        if node.level:
            parts = unit.package.split(".") if unit.package else []
            if len(parts) < node.level:
                return Resolution(None, "invalid_relative_import", (symbol.span,))
            prefix = parts[:len(parts) - node.level + 1]
            target = ".".join([*prefix, *([target] if target else [])])
        if target in self.script_modules:
            return Resolution(None, "non_importable_script_context", (symbol.span,))
        if target in self.blocked:
            return Resolution(None, "missing_or_ambiguous_module", (symbol.span,))
        if target in self.modules:
            result = self._resolve(target, alias.name, None, (*trail, key))
            return Resolution(result.symbol, result.reason, (symbol.span, *result.witnesses))
        if node.level or any(
            item == target or item.startswith(target + ".")
            for item in (*self.modules, *self.blocked)
        ):
            return Resolution(None, "unresolved_local_import", (symbol.span,))
        external = Symbol(target, alias.name, "external_import", symbol.span, node)
        return Resolution(external, "external_import_declaration", (symbol.span,))


@dataclass(frozen=True, slots=True)
class BoundArgument:
    expression: ast.expr
    origin: str  # caller or definition


def bind_call_arguments(
    function: ast.FunctionDef | ast.AsyncFunctionDef, call: ast.Call,
    *, skip_receiver: bool = False, allow_empty_variadic_keywords: bool = False,
) -> dict[str, BoundArgument] | None:
    """Bind explicit arguments and defaults without evaluating either.

    Expanded arguments, variadics and invalid signatures are unresolved.
    Default expressions retain their definition context. The opt-in keyword
    variadic mode accepts only calls that bind every explicit keyword to a
    named parameter (the variadic mapping is necessarily empty). It never
    accepts expanded or extra keywords and does not change default callers.
    """
    args = function.args
    if (args.vararg or (args.kwarg and not allow_empty_variadic_keywords)
            or any(isinstance(item, ast.Starred) for item in call.args)):
        return None
    positional = [item.arg for item in (*args.posonlyargs, *args.args)]
    positional_only_count = len(args.posonlyargs)
    if skip_receiver:
        if not positional or len(args.defaults) >= len(positional):
            return None
        positional = positional[1:]
        positional_only_count = max(0, positional_only_count - 1)
    keyword_only = [item.arg for item in args.kwonlyargs]
    if len(call.args) > len(positional):
        return None
    bound = {
        name: BoundArgument(value, "caller")
        for name, value in zip(positional, call.args, strict=False)
    }
    allowed = set(positional[positional_only_count:] + keyword_only)
    for item in call.keywords:
        if item.arg is None or item.arg not in allowed or item.arg in bound:
            return None
        bound[item.arg] = BoundArgument(item.value, "caller")
    defaults = dict(zip(positional[len(positional) - len(args.defaults):], args.defaults,
                        strict=True))
    defaults.update(zip(keyword_only, args.kw_defaults, strict=True))
    for name in [*positional, *keyword_only]:
        if name not in bound:
            value = defaults.get(name)
            if value is None:
                return None
            bound[name] = BoundArgument(value, "definition")
    return bound


@dataclass(frozen=True, slots=True)
class DirectCallSite:
    """A source call occurrence, not a materialized object or runtime execution."""

    target: Symbol
    site: SourceSpan
    lexical_scope: tuple[str, ...]
    binding_basis: str = "resolved_source_declaration"
    expression: ast.Call | None = field(default=None, compare=False, repr=False)


def direct_global_call_sites(index: PythonSourceIndex) -> Iterator[DirectCallSite]:
    """Find direct and single-module-qualified calls to prior global imports.

    Scope tables reject parameters, local and free names. Function/class header
    expressions and implicit comprehension/lambda scopes are not traversed.
    Lexical-only fallbacks stay distinct; no runtime receiver proof.
    """
    for module, unit in sorted(index.modules.items()):
        yield from _direct_calls(index, module, unit, unit.tree.body, unit.scope, ())


def _direct_calls(
    index: PythonSourceIndex, module: str, unit: SourceUnit,
    nodes: list[ast.AST], table: symtable.SymbolTable, scope: tuple[str, ...],
) -> Iterator[DirectCallSite]:
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            kind = "class" if isinstance(node, ast.ClassDef) else "function"
            children = [
                child for child in table.get_children()
                if child.get_type() == kind and child.get_name() == node.name
                and child.get_lineno() == node.lineno
            ]
            if len(children) == 1:
                yield from _direct_calls(
                    index, module, unit, node.body, children[0], (*scope, node.name),
                )
            continue
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp,
                             ast.DictComp, ast.GeneratorExp)):
            continue
        if isinstance(node, ast.Call):
            receiver = node.func
            member = None
            if isinstance(receiver, ast.Attribute) and isinstance(receiver.value, ast.Name):
                member = receiver.attr
                receiver = receiver.value
            if isinstance(receiver, ast.Name):
                try:
                    symbol = table.lookup(receiver.id)
                except KeyError:
                    symbol = None
                if symbol is not None and (not scope or symbol.is_global()):
                    result = index.resolve(module, receiver.id, before=node.lineno)
                    basis = "resolved_source_declaration"
                    if result.reason == "unsupported_module_mutation":
                        result = index.direct_import_witness(
                            module, receiver.id, before=node.lineno,
                        )
                        basis = "lexical_import_only_mutation_unresolved"
                        if result.symbol is None and member is None:
                            result = index.direct_local_class_witness(
                                module, receiver.id, before=node.lineno,
                            )
                            basis = "lexical_local_class_dispatch_unresolved"
                    target = result.symbol
                    if target is not None and member is not None:
                        target = index.external_module_member(target, member).symbol
                    if target is not None:
                        yield DirectCallSite(
                            target, _span(unit.path, node), scope, basis, node,
                        )
        yield from _direct_calls(
            index, module, unit, list(ast.iter_child_nodes(node)), table, scope,
        )


@dataclass(frozen=True, slots=True)
class ScopedReceiverUse:
    """Source use of a unique local allocation, not a materialized object."""

    allocation: DirectCallSite
    use: SourceSpan
    receiver: str
    member: str
    argument: SourceSpan | None
    argument_name: str | None
    callable_definition: Symbol | None
    conditions: tuple[SourceSpan, ...]
    boundary: str
    helper_call: SourceSpan | None = None
    registration_form: str = "member_call"
    registration_expression: ast.expr | None = field(default=None, compare=False, repr=False)


def scoped_receiver_uses(
    index: PythonSourceIndex, allocations: Iterable[DirectCallSite],
    *, members: frozenset[str],
) -> Iterator[ScopedReceiverUse]:
    """Link explicit local allocation assignments to same-function member uses.

    Only unique, unconditional local Name assignments participate. Conditional
    registration locations remain attached; no union into runtime authority.
    Attribute receivers, escaped objects, invocation contexts and lifecycle
    effects remain unresolved. This is a source witness, not a points-to proof.
    """
    sites = {
        (site.site.path, site.site.line, site.site.column): site
        for site in allocations
        if site.lexical_scope
    }
    paths = {path for path, _, _ in sites}
    for module, unit in sorted(index.modules.items()):
        if unit.path not in paths:
            continue
        yield from _scoped_uses(
            index, module, unit, unit.tree.body, unit.scope, sites, members,
        )


def _scoped_uses(
    index: PythonSourceIndex, module: str, unit: SourceUnit, body: list[ast.stmt],
    table: symtable.SymbolTable, sites: dict[tuple[str, int, int], DirectCallSite],
    members: frozenset[str],
) -> Iterator[ScopedReceiverUse]:
    for node in body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        kind = "class" if isinstance(node, ast.ClassDef) else "function"
        children = [
            child for child in table.get_children()
            if child.get_type() == kind and child.get_name() == node.name
            and child.get_lineno() == node.lineno
        ]
        if len(children) != 1:
            continue
        scope = children[0]
        if kind == "function":
            yield from _function_receiver_uses(index, module, unit, node, scope, sites, members)
        elif isinstance(node, ast.ClassDef):
            yield from _class_receiver_uses(index, module, unit, node, scope, sites, members)
        yield from _scoped_uses(index, module, unit, node.body, scope, sites, members)


def _function_receiver_uses(
    index: PythonSourceIndex, module: str, unit: SourceUnit,
    function: ast.FunctionDef | ast.AsyncFunctionDef, table: symtable.SymbolTable,
    sites: dict[tuple[str, int, int], DirectCallSite], members: frozenset[str],
) -> Iterator[ScopedReceiverUse]:
    writes = _Writes()
    for statement in function.body:
        writes.visit(statement)
    # A nested function can rebind a captured receiver or callable.
    for node in ast.walk(function):
        if isinstance(node, ast.Nonlocal):
            writes.names.update(node.names)
    locals_ = {entry.get_name() for entry in table.get_symbols() if entry.is_local()}
    owners: dict[str, DirectCallSite] = {}
    definitions: dict[str, Symbol] = {}

    def callable_definition(expr: ast.expr) -> Symbol | None:
        if not isinstance(expr, ast.Name):
            return None
        if expr.id in locals_:
            return definitions.get(expr.id)
        try:
            symbol = table.lookup(expr.id)
        except KeyError:
            return None
        if not symbol.is_global():
            return None
        result = index.resolve(module, expr.id, before=expr.lineno)
        if result.symbol is not None and result.symbol.kind == "function":
            return result.symbol
        return None

    def uses(
        block: list[ast.stmt], conditions: tuple[SourceSpan, ...] = (),
    ) -> Iterator[ScopedReceiverUse]:
        for statement in block:
            if isinstance(statement, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                break
            if isinstance(statement, ast.If):
                # Distinguish the two branches using their first statement.
                for branch in (statement.body, statement.orelse):
                    if branch:
                        yield from uses(branch, (*conditions, _span(unit.path, branch[0])))
                continue
            if not isinstance(statement, ast.Expr) or not isinstance(statement.value, ast.Call):
                continue
            call = statement.value
            target = call.func
            if not (
                isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name)
                and target.attr in members and target.value.id in owners
            ):
                continue
            allocation = owners[target.value.id]
            arg = call.args[0] if len(call.args) == 1 else None
            definition = callable_definition(arg) if arg is not None else None
            yield ScopedReceiverUse(
                allocation, _span(unit.path, call), target.value.id, target.attr,
                _span(unit.path, arg) if arg is not None else None,
                arg.id if isinstance(arg, ast.Name) else None, definition, conditions,
                "source_only_lifecycle_and_mutation_unverified",
                registration_expression=call,
            )

    for statement in function.body:
        if isinstance(statement, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            break
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
            target, value = statement.targets[0], statement.value
        elif isinstance(statement, ast.AnnAssign):
            target, value = statement.target, statement.value
        if isinstance(target, ast.Name) and target.id in locals_ and writes.names[target.id] == 1:
            if isinstance(value, ast.Call):
                key = (unit.path, value.lineno, value.col_offset + 1)
                if key in sites:
                    owners[target.id] = sites[key]
            elif isinstance(value, ast.Name) and value.id in owners:
                owners[target.id] = owners[value.id]
        if (
            isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef))
            and writes.names[statement.name] == 1
            and not statement.decorator_list
        ):
            definitions[statement.name] = Symbol(
                module, statement.name, "function", _span(unit.path, statement), statement,
            )
        yield from uses([statement])


def _receiver_parameter(method: ast.FunctionDef) -> str | None:
    positional = [*method.args.posonlyargs, *method.args.args]
    if method.decorator_list or not positional:
        return None
    name = positional[0].arg
    writes = _Writes()
    for statement in method.body:
        writes.visit(statement)
    if writes.names[name]:
        return None
    return name


def _class_receiver_uses(
    index: PythonSourceIndex, module: str, unit: SourceUnit, cls: ast.ClassDef,
    table: symtable.SymbolTable, sites: dict[tuple[str, int, int], DirectCallSite],
    members: frozenset[str],
) -> Iterator[ScopedReceiverUse]:
    """Bounded lexical witnesses for initialization and direct same-class helpers.

    Unique source attribute writes are required. No virtual dispatch, object
    identity, constructor compatibility, inheritance or escape proof is implied.
    """
    # Inherited descriptors and metaclass dispatch are not modeled.
    if cls.decorator_list or cls.bases or cls.keywords:
        return
    # Dynamic attribute mutation can bypass syntactic Store/Del accounting.
    if any(
        isinstance(node, ast.Call)
        and (
            isinstance(node.func, ast.Name)
            and node.func.id in {"setattr", "delattr", "vars", "exec", "eval"}
            or isinstance(node.func, ast.Attribute)
            and node.func.attr in {"__setattr__", "__delattr__", "setattr", "delattr"}
        )
        or isinstance(node, ast.Attribute) and node.attr == "__dict__"
        for node in ast.walk(cls)
    ):
        return
    writes = _Writes()
    for stmt in cls.body:
        writes.visit(stmt)
    methods = {
        stmt.name: stmt for stmt in cls.body
        if isinstance(stmt, ast.FunctionDef) and writes.names[stmt.name] == 1
    }
    if any(name in writes.names for name in (
        "__getattribute__", "__getattr__", "__setattr__", "__delattr__", "__new__",
    )):
        return
    init = methods.get("__init__")
    if init is None:
        return
    receiver = _receiver_parameter(init)
    if receiver is None:
        return
    # Any other syntactic attribute write anywhere in the class blocks this
    # source join, even if it may in fact refer to an unrelated receiver.
    attr_writes = Counter(
        node.attr for node in ast.walk(cls)
        if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
    )
    owners: dict[str, DirectCallSite] = {}

    def attribute(expr: ast.expr, owner: str) -> str | None:
        if (
            isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name)
            and expr.value.id == owner
        ):
            return expr.attr
        return None

    def method_scope(method: ast.FunctionDef) -> symtable.SymbolTable | None:
        matches = [
            child for child in table.get_children()
            if child.get_type() == "function" and child.get_name() == method.name
            and child.get_lineno() == method.lineno
        ]
        return matches[0] if len(matches) == 1 else None

    def uses(
        block: list[ast.stmt], owner: str, scope: symtable.SymbolTable,
        helper: SourceSpan | None, conditions: tuple[SourceSpan, ...] = (),
        loop_names: frozenset[str] = frozenset(),
    ) -> Iterator[ScopedReceiverUse]:
        for stmt in block:
            if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                break
            if isinstance(stmt, ast.If):
                for branch in (stmt.body, stmt.orelse):
                    if branch:
                        yield from uses(
                            branch, owner, scope, helper,
                            (*conditions, _span(unit.path, branch[0])), loop_names,
                        )
                continue
            if isinstance(stmt, ast.For) and isinstance(stmt.target, ast.Name):
                # A loop source location is not an enumerated collection.
                yield from uses(
                    stmt.body, owner, scope, helper,
                    (*conditions, _span(unit.path, stmt)), loop_names | {stmt.target.id},
                )
                continue
            form = "member_call"
            definition = None
            arg = None
            argument_name = None
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if len(stmt.decorator_list) != 1:
                    continue
                target = stmt.decorator_list[0]
                site = target
                form = "bare_decorator"
                definition = Symbol(
                    module, stmt.name, "function", _span(unit.path, stmt), stmt,
                )
                argument_name = stmt.name
            elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
                site = stmt.value
                target = site.func
                if len(site.args) == 1:
                    arg = site.args[0]
                    if isinstance(arg, ast.Name):
                        argument_name = arg.id
                        try:
                            symbol = scope.lookup(arg.id)
                        except KeyError:
                            symbol = None
                        if symbol is not None and symbol.is_global() and arg.id not in loop_names:
                            result = index.resolve(module, arg.id, before=arg.lineno)
                            if result.symbol is not None and result.symbol.kind == "function":
                                definition = result.symbol
            else:
                continue
            if not isinstance(target, ast.Attribute) or target.attr not in members:
                continue
            attr = attribute(target.value, owner)
            if attr is None or attr not in owners:
                continue
            yield ScopedReceiverUse(
                owners[attr], _span(unit.path, site), f"{owner}.{attr}", target.attr,
                _span(unit.path, arg) if arg is not None else None,
                argument_name, definition, conditions,
                "same_class_source_witness_dispatch_and_lifecycle_unverified",
                helper, form, site,
            )

    scope = method_scope(init)
    if scope is None:
        return
    for stmt in init.body:
        if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            break
        target: ast.expr | None = None
        value: ast.expr | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, value = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            target, value = stmt.target, stmt.value
        if target is not None and isinstance(value, ast.Call):
            attr = attribute(target, receiver)
            key = (unit.path, value.lineno, value.col_offset + 1)
            if (
                attr is not None and attr_writes[attr] == 1
                and not writes.names[attr] and key in sites
            ):
                owners[attr] = sites[key]
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            name = attribute(call.func, receiver)
            helper = methods.get(name) if name is not None else None
            if (
                helper is not None and helper is not init and attr_writes[helper.name] == 0
                and not call.args and not call.keywords
            ):
                positional = [*helper.args.posonlyargs, *helper.args.args]
                helper_receiver = _receiver_parameter(helper)
                helper_scope = method_scope(helper)
                if (
                    helper_receiver is not None and helper_scope is not None
                    and len(positional) == 1 and not helper.args.kwonlyargs
                    and helper.args.vararg is None and helper.args.kwarg is None
                ):
                    yield from uses(
                        helper.body, helper_receiver, helper_scope, _span(unit.path, call),
                    )
        yield from uses([stmt], receiver, scope, None)


@dataclass(frozen=True, slots=True)
class ClassCollectionTemplate:
    """Lexical parameter/collection/registration chain, not an owner proof."""

    allocation: DirectCallSite
    initializer: SourceSpan
    collection: SourceSpan
    loop: SourceSpan
    registration: SourceSpan
    parameter: SourceSpan | None
    source_kind: str
    collection_attribute: str
    receiver_attribute: str
    member: str
    literal_items: tuple[tuple[SourceSpan, Symbol], ...]
    class_has_explicit_dispatch_boundary: bool
    class_symbol: Symbol
    initializer_node: ast.FunctionDef = field(compare=False, repr=False)
    parameter_name: str | None = None


def class_collection_templates(
    index: PythonSourceIndex, allocations: Iterable[DirectCallSite],
    *, members: frozenset[str], max_collection: int = 64,
) -> Iterator[ClassCollectionTemplate]:
    """Find explicit initializer-to-loop source chains in the existing index.

    A template may describe an inherited class, but never implies resolved
    dispatch, configured instance identity, or membership of a caller's list.
    Only a single direct initializer assignment and a direct one-call loop
    participate. Do not merge these with scoped registration/accuracy counts.
    """
    if max_collection < 1:
        raise ValueError("collection budget must be positive")
    sites = {
        (site.site.path, site.site.line, site.site.column): site
        for site in allocations if len(site.lexical_scope) == 2
    }

    def attr(node: ast.AST, owner: str) -> str | None:
        if (
            isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id == owner
        ):
            return node.attr
        return None

    paths = {path for path, _, _ in sites}
    for module, unit in sorted(index.modules.items()):
        if unit.path not in paths:
            continue
        for cls in unit.tree.body:
            if not isinstance(cls, ast.ClassDef):
                continue
            if unit.writes[cls.name] != 1 or cls.name not in unit.bindings:
                continue
            class_scopes = [
                child for child in unit.scope.get_children()
                if child.get_type() == "class" and child.get_name() == cls.name
                and child.get_lineno() == cls.lineno
            ]
            inits = [
                node for node in cls.body
                if isinstance(node, ast.FunctionDef) and node.name == "__init__"
            ]
            class_writes = _Writes()
            for statement in cls.body:
                class_writes.visit(statement)
            if len(inits) != 1 or len(class_scopes) != 1 or class_writes.names["__init__"] != 1:
                continue
            init = inits[0]
            owner = _receiver_parameter(init)
            if owner is None:
                continue
            scopes = [
                child for child in class_scopes[0].get_children()
                if child.get_type() == "function" and child.get_name() == init.name
                and child.get_lineno() == init.lineno
            ]
            if len(scopes) != 1:
                continue
            scope = scopes[0]
            params = {
                arg.arg: arg for arg in (*init.args.posonlyargs, *init.args.args,
                                        *init.args.kwonlyargs) if arg.arg != owner
            }
            local_writes = _Writes()
            for statement in init.body:
                local_writes.visit(statement)
            # Attribute writes or explicit mutation/escape can invalidate the
            # syntactic source chain. Inheritance remains a separate boundary.
            writes = Counter(
                node.attr for node in ast.walk(cls)
                if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
            )
            if any(isinstance(node, (ast.Global, ast.Nonlocal)) for node in ast.walk(init)):
                continue
            parents = {
                id(child): node for node in ast.walk(init)
                for child in ast.iter_child_nodes(node)
            }
            if any(
                isinstance(node, ast.Name) and node.id == owner and isinstance(node.ctx, ast.Load)
                and not (isinstance(parents.get(id(node)), ast.Attribute)
                         and parents[id(node)].value is node)
                for node in ast.walk(init)
            ):
                continue
            collections: dict[str, tuple[ast.expr, ast.arg | None, str,
                                         tuple[tuple[SourceSpan, Symbol], ...]]] = {}
            owners: dict[str, DirectCallSite] = {}
            for statement in init.body:
                if isinstance(statement, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                    break
                target = None
                value = None
                if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
                    target, value = statement.targets[0], statement.value
                elif isinstance(statement, ast.AnnAssign):
                    target, value = statement.target, statement.value
                name = attr(target, owner) if target is not None else None
                if name is not None and writes[name] == 1 and not class_writes.names[name]:
                    if isinstance(value, ast.Call):
                        site = sites.get((unit.path, value.lineno, value.col_offset + 1))
                        if (
                            site is not None and site.lexical_scope == (cls.name, init.name)
                            and (not unit.unsafe or site.binding_basis ==
                                 "lexical_import_only_mutation_unresolved")
                        ):
                            owners[name] = site
                    parameter = None
                    kind = ""
                    items: list[tuple[SourceSpan, Symbol]] = []
                    expression = value
                    if (
                        isinstance(value, ast.BoolOp) and isinstance(value.op, ast.Or)
                        and len(value.values) == 2 and isinstance(value.values[1], ast.List)
                        and not value.values[1].elts
                    ):
                        expression = value.values[0]
                        kind = "parameter_or_empty_list"
                    if (
                        isinstance(expression, ast.Name) and expression.id in params
                        and not local_writes.names[expression.id]
                        and scope.lookup(expression.id).is_parameter()
                    ):
                        parameter = params[expression.id]
                        kind = kind or "parameter"
                    elif (
                        not unit.unsafe and isinstance(value, (ast.List, ast.Tuple))
                        and len(value.elts) <= max_collection
                    ):
                        kind = "literal_collection"
                        for item in value.elts:
                            if not isinstance(item, ast.Name) or not scope.lookup(item.id).is_global():
                                kind = ""
                                break
                            symbol = index.resolve(module, item.id, before=item.lineno).symbol
                            if symbol is None or symbol.kind != "function":
                                kind = ""
                                break
                            items.append((_span(unit.path, item), symbol))
                    else:
                        kind = ""
                    if kind and value is not None:
                        # No arbitrary reads, mutation or aliases of the
                        # collection in this initializer, except loop iteration.
                        if parameter is not None and any(
                            isinstance(node, ast.Name) and node.id == parameter.arg
                            and isinstance(node.ctx, ast.Load) and node is not expression
                            for node in ast.walk(init)
                        ):
                            continue
                        if any(
                            isinstance(node, ast.Attribute) and attr(node, owner) == name
                            and isinstance(node.ctx, ast.Load)
                            and not (isinstance(parents.get(id(node)), ast.For)
                                     and parents[id(node)].iter is node)
                            for node in ast.walk(init)
                        ):
                            continue
                        collections[name] = (value, parameter, kind, tuple(items))
                if (
                    not isinstance(statement, ast.For) or statement.orelse
                    or not isinstance(statement.target, ast.Name) or len(statement.body) != 1
                    or not isinstance(statement.body[0], ast.Expr)
                    or not isinstance(statement.body[0].value, ast.Call)
                ):
                    continue
                collection = attr(statement.iter, owner)
                call = statement.body[0].value
                if (
                    collection not in collections or not isinstance(call.func, ast.Attribute)
                    or call.func.attr not in members or len(call.args) != 1 or call.keywords
                    or not isinstance(call.args[0], ast.Name)
                    or call.args[0].id != statement.target.id
                    or local_writes.names[statement.target.id] != 1
                    or not scope.lookup(statement.target.id).is_local()
                ):
                    continue
                receiver = attr(call.func.value, owner)
                if receiver not in owners:
                    continue
                expression, parameter, kind, items = collections[collection]
                yield ClassCollectionTemplate(
                    owners[receiver], _span(unit.path, init), _span(unit.path, expression),
                    _span(unit.path, statement), _span(unit.path, call),
                    _span(unit.path, parameter) if parameter is not None else None,
                    kind, collection, receiver, call.func.attr, items,
                    bool(cls.bases or cls.keywords or cls.decorator_list),
                    unit.bindings[cls.name], init, parameter.arg if parameter is not None else None,
                )


@dataclass(frozen=True, slots=True)
class FactoryInvocation:
    """One source call to a function returning a known allocation occurrence."""

    allocation: DirectCallSite
    factory: Symbol
    caller: DirectCallSite
    return_site: SourceSpan
    tuple_index: int | None
    boolean_arguments: tuple[tuple[str, bool], ...]
    branch_values: tuple[tuple[SourceSpan, bool], ...]


def _function_body_nodes(statements: list[ast.stmt]) -> Iterator[ast.AST]:
    """Walk one function body without entering independent lexical scopes."""
    for statement in statements:
        yield statement
        if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        children = list(ast.iter_child_nodes(statement))
        while children:
            child = children.pop()
            yield child
            if not isinstance(child, (
                ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda,
                ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
            )):
                children.extend(ast.iter_child_nodes(child))


def factory_invocations(
    index: PythonSourceIndex, allocations: Iterable[DirectCallSite],
    calls: Iterable[DirectCallSite],
) -> Iterator[FactoryInvocation]:
    """Recognize a narrow return contract, including awaited tuple factories.

    A unique top-level local allocation returned in the final statement is a
    source template, not a runtime object. Direct callers must bind a supported
    signature; async calls require immediate await. Boolean parameter branches
    are specialized only for immutable, unassigned parameters with literal
    caller/default values. Exceptions, effects and reachability are unproved.
    """
    by_path = {unit.path: unit for unit in index.modules.values()}
    templates = {}
    for allocation in allocations:
        if len(allocation.lexical_scope) != 1:
            continue
        unit = by_path[allocation.site.path]
        if unit.unsafe:
            continue
        factory = unit.bindings.get(allocation.lexical_scope[0])
        if factory is None or factory.kind != "function":
            continue
        fn = factory.node
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.decorator_list:
            continue
        if not fn.body or not isinstance(fn.body[-1], ast.Return):
            continue
        ret = fn.body[-1]
        body_nodes = list(_function_body_nodes(fn.body))
        if any(
            isinstance(node, (ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal))
            or isinstance(node, ast.Return) and node is not ret
            for node in body_nodes
        ):
            continue
        writes = _Writes()
        for stmt in fn.body:
            writes.visit(stmt)
        for node in ast.walk(fn):
            if isinstance(node, ast.Nonlocal):
                writes.names.update(node.names)
        owner = None
        for stmt in fn.body[:-1]:
            target: ast.expr | None = None
            value: ast.expr | None = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target, value = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign):
                target, value = stmt.target, stmt.value
            if (
                isinstance(target, ast.Name) and writes.names[target.id] == 1
                and isinstance(value, ast.Call) and _span(unit.path, value) == allocation.site
            ):
                owner = target.id
                break
        if owner is None:
            continue
        value = ret.value
        slot = None
        if isinstance(value, ast.Tuple):
            if any(isinstance(item, ast.Starred) for item in value.elts):
                continue
            matches = [
                i for i, item in enumerate(value.elts)
                if isinstance(item, ast.Name) and item.id == owner
            ]
            if len(matches) != 1:
                continue
            slot = matches[0]
        elif not isinstance(value, ast.Name) or value.id != owner:
            continue
        key = (factory.module, factory.name)
        templates.setdefault(key, []).append((allocation, factory, ret, slot, writes, body_nodes))

    # Reuse the source index and its call resolution, not a parallel symbol table.
    # Parent links distinguish actual await expressions from coroutine creation.
    awaited = {
        id(node.value)
        for unit in index.modules.values()
        for node in ast.walk(unit.tree)
        if isinstance(node, ast.Await) and isinstance(node.value, ast.Call)
    }
    for caller in calls:
        if caller.target.kind != "function":
            continue
        matches = templates.get((caller.target.module, caller.target.name), [])
        if len(matches) != 1:
            continue
        allocation, factory, ret, slot, writes, body_nodes = matches[0]
        call = caller.expression
        if call is None:
            continue
        if isinstance(factory.node, ast.AsyncFunctionDef) != (id(call) in awaited):
            continue
        bound = bind_call_arguments(factory.node, call)
        if bound is None:
            continue
        nonlocal_names = {
            name for node in ast.walk(factory.node)
            if isinstance(node, ast.Nonlocal) for name in node.names
        }
        bools = {
            name: arg.expression.value for name, arg in bound.items()
            if isinstance(arg.expression, ast.Constant)
            and isinstance(arg.expression.value, bool) and not writes.names[name]
            and name not in nonlocal_names
        }
        branches = {}
        for node in body_nodes:
            if isinstance(node, ast.If) and isinstance(node.test, ast.Name):
                if node.test.id not in bools:
                    continue
                for branch, polarity in ((node.body, True), (node.orelse, False)):
                    if branch:
                        branches[_span(factory.span.path, branch[0])] = (
                            bools[node.test.id] == polarity
                        )
        yield FactoryInvocation(
            allocation, factory, caller, _span(factory.span.path, ret), slot,
            tuple(sorted(bools.items())),
            tuple(sorted(branches.items(), key=lambda item: (
                item[0].path, item[0].line, item[0].column,
            ))),
        )


@dataclass(frozen=True, slots=True)
class CollectionReturnAlternative:
    """Separate source return arm, not a union of callable capabilities."""

    site: SourceSpan
    items: tuple[tuple[SourceSpan, Symbol], ...]
    conditions: tuple[tuple[SourceSpan, bool], ...]


@dataclass(frozen=True, slots=True)
class ClassCollectionCaller:
    template: ClassCollectionTemplate
    caller: DirectCallSite
    argument: SourceSpan | None
    producer: DirectCallSite | None
    alternatives: tuple[CollectionReturnAlternative, ...]
    status: str


def _literal_callable_items(
    index: PythonSourceIndex, unit: SourceUnit, scope: symtable.SymbolTable,
    node: ast.expr, *, max_collection: int,
) -> tuple[tuple[SourceSpan, Symbol], ...] | None:
    if not isinstance(node, (ast.List, ast.Tuple)) or len(node.elts) > max_collection:
        return None
    items = []
    for item in node.elts:
        if not isinstance(item, ast.Name):
            return None
        try:
            entry = scope.lookup(item.id)
        except KeyError:
            return None
        if scope.get_type() != "module" and not entry.is_global():
            return None
        symbol = index.resolve(unit.module, item.id, before=item.lineno).symbol
        if symbol is None or symbol.kind != "function":
            return None
        items.append((_span(unit.path, item), symbol))
    return tuple(items)


def _collection_return_arms(
    index: PythonSourceIndex, producer: DirectCallSite, *,
    max_collection: int, max_arms: int,
) -> tuple[CollectionReturnAlternative, ...] | None:
    """Only side-effect-free explicit if/return collection producers.

    Unknown parameter values keep both source predicates, not a claim of
    feasible invocation. Reject any other statements or incomplete returns.
    """
    symbol = producer.target
    fn = symbol.node
    if (
        symbol.kind != "function" or not isinstance(fn, ast.FunctionDef)
        or fn.decorator_list or producer.expression is None
        or producer.binding_basis != "resolved_source_declaration"
    ):
        return None
    bound = bind_call_arguments(fn, producer.expression)
    if bound is None:
        return None
    unit = index.modules[symbol.module]
    scopes = [
        child for child in unit.scope.get_children()
        if child.get_type() == "function" and child.get_name() == fn.name
        and child.get_lineno() == fn.lineno
    ]
    if len(scopes) != 1:
        return None
    scope = scopes[0]
    alternatives: list[CollectionReturnAlternative] = []
    steps = 0

    def walk(
        body: list[ast.stmt], conditions: tuple[tuple[SourceSpan, bool], ...], depth: int,
    ) -> bool:
        nonlocal steps
        if depth > 8:
            return False
        for i, stmt in enumerate(body):
            steps += 1
            if steps > 128 or len(alternatives) >= max_arms:
                return False
            if isinstance(stmt, ast.Return) and stmt.value is not None:
                if i != len(body) - 1:
                    return False
                items = _literal_callable_items(
                    index, unit, scope, stmt.value, max_collection=max_collection,
                )
                if items is None:
                    return False
                alternatives.append(CollectionReturnAlternative(
                    _span(unit.path, stmt), items, conditions,
                ))
                return True
            if not isinstance(stmt, ast.If):
                return False
            test = stmt.test
            if not (
                isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
                and test.left.id in bound and len(test.ops) == 1
                and isinstance(test.ops[0], (ast.Eq, ast.NotEq))
                and len(test.comparators) == 1
                and isinstance(test.comparators[0], ast.Constant)
                and type(test.comparators[0].value) in {int, bool, str, type(None)}
            ):
                return False
            arg = bound[test.left.id].expression
            selected = None
            if isinstance(arg, ast.Constant) and type(arg.value) in {int, bool, str, type(None)}:
                selected = arg.value == test.comparators[0].value
                if isinstance(test.ops[0], ast.NotEq):
                    selected = not selected
            anchor = _span(unit.path, test)
            tail = body[i + 1:]
            if selected is not False and not walk(stmt.body, (*conditions, (anchor, True)), depth + 1):
                return False
            # A complete true arm returns. The false arm continues into an
            # explicit else or the subsequent statements, never a flat union.
            return selected is True or walk(
                [*stmt.orelse, *tail], (*conditions, (anchor, False)), depth + 1,
            )
        return False

    body = fn.body[1:] if ast.get_docstring(fn) is not None else fn.body
    return tuple(alternatives) if walk(body, (), 0) else None


def class_collection_callers(
    index: PythonSourceIndex, templates: Iterable[ClassCollectionTemplate],
    calls: Iterable[DirectCallSite], *, max_collection: int = 64, max_arms: int = 16,
) -> Iterator[ClassCollectionCaller]:
    """Bind explicit class calls to collection templates and source return arms.

    A direct class declaration/import witness and signature do not establish
    actual dispatch. Local forwarding is restricted to a unique prior direct
    assignment with no intervening loads of the collection. No class instance,
    tool authority or runtime reachability is created.
    """
    by_class: dict[tuple[str, str], list[ClassCollectionTemplate]] = {}
    for template in templates:
        by_class.setdefault((template.class_symbol.module, template.class_symbol.name), []).append(
            template,
        )
    call_list = list(calls)
    by_expression = {id(c.expression): c for c in call_list if c.expression is not None}
    units = {unit.path: unit for unit in index.modules.values()}
    parent_cache: dict[str, dict[int, ast.AST]] = {}
    for caller in call_list:
        if caller.target.kind != "class" or caller.expression is None:
            continue
        matches = by_class.get((caller.target.module, caller.target.name), [])
        if not matches:
            continue
        unit = units[caller.site.path]
        if unit.unsafe:
            continue
        # Recover the existing compiler scope using exact AST ancestry.
        if unit.path not in parent_cache:
            parent_cache[unit.path] = {
                id(child): node for node in ast.walk(unit.tree)
                for child in ast.iter_child_nodes(node)
            }
        parents = parent_cache[unit.path]
        ancestors = []
        current = caller.expression
        while id(current) in parents:
            current = parents[id(current)]
            ancestors.append(current)
        scopes = [node for node in reversed(ancestors) if isinstance(
            node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
        )]
        table = unit.scope
        for node in scopes:
            children = [
                child for child in table.get_children()
                if child.get_name() == node.name and child.get_lineno() == node.lineno
                and child.get_type() == ("class" if isinstance(node, ast.ClassDef) else "function")
            ]
            if len(children) != 1:
                break
            table = children[0]
        else:
            block = scopes[-1].body if scopes else unit.tree.body
            statement = parents.get(id(caller.expression))
            if not (
                statement in block and isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return))
                and statement.value is caller.expression
            ):
                continue
            for template in matches:
                bound = bind_call_arguments(
                    template.initializer_node, caller.expression, skip_receiver=True,
                )
                if bound is None:
                    continue
                if template.source_kind == "literal_collection":
                    yield ClassCollectionCaller(template, caller, None, None, (
                        CollectionReturnAlternative(template.collection, template.literal_items, ()),
                    ), "literal_template_membership_candidate")
                    continue
                parameter = template.parameter_name
                if parameter is None or parameter not in bound:
                    continue
                arg = bound[parameter]
                expression = arg.expression
                argument = _span(unit.path, expression) if arg.origin == "caller" else template.parameter
                if isinstance(expression, ast.Constant) and expression.value is None:
                    if template.source_kind == "parameter_or_empty_list":
                        yield ClassCollectionCaller(template, caller, argument, None, (
                            CollectionReturnAlternative(template.collection, (), ()),
                        ), "empty_fallback_candidate")
                    continue
                if arg.origin != "caller":
                    continue
                if isinstance(expression, ast.Name) and table.get_type() == "function":
                    entry = table.lookup(expression.id)
                    if entry.is_local() and not entry.is_parameter():
                        writes = _Writes()
                        for stmt in block:
                            writes.visit(stmt)
                        prior = block[:block.index(statement)]
                        assignments = [
                            stmt for stmt in prior if isinstance(stmt, ast.Assign)
                            and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)
                            and stmt.targets[0].id == expression.id
                        ]
                        if len(assignments) == 1 and writes.names[expression.id] == 1:
                            assigned = assignments[0]
                            interval = prior[prior.index(assigned) + 1:] + [statement]
                            if not any(
                                isinstance(node, ast.Name) and node.id == expression.id
                                and isinstance(node.ctx, ast.Load) and node is not expression
                                for stmt in interval for node in ast.walk(stmt)
                            ) and not any(
                                isinstance(node, ast.Nonlocal) and expression.id in node.names
                                for stmt in block for node in ast.walk(stmt)
                            ):
                                expression = assigned.value
                items = _literal_callable_items(
                    index, unit, table, expression, max_collection=max_collection,
                )
                producer = by_expression.get(id(expression))
                if items is not None:
                    alternatives = (CollectionReturnAlternative(_span(unit.path, expression), items, ()),)
                    status = "explicit_collection_membership_candidate"
                elif producer is not None:
                    alternatives = _collection_return_arms(
                        index, producer, max_collection=max_collection, max_arms=max_arms,
                    )
                    status = "conditional_return_membership_candidate"
                else:
                    alternatives = None
                    status = "collection_membership_unresolved"
                yield ClassCollectionCaller(
                    template, caller, argument, producer,
                    alternatives or (), status if alternatives else "collection_membership_unresolved",
                )
