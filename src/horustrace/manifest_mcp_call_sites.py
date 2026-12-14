"""Bounded static MCP call-site witnesses, not execution or authorization proof.

Reuse the Wave D source index and existing local MCP provider analysis. Only
observed repository source files are read; manifest selectors never drive IO.
"""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path

from horustrace.models import Graph, SourceLocation
from horustrace.python_program import PythonSourceIndex, SourceUnit
from horustrace.source_native_mcp import _registered_provider_tools, _runs_server, _static_script

MAX_WITNESS_FILES = 128


def _source(location: SourceLocation | None, root: Path) -> dict | None:
    if location is None or type(location.line) is not int or location.line < 1:
        return None
    path = location.path.resolve()
    if not path.is_relative_to(root) or path.suffix != ".py":
        return None
    return {"path": path.relative_to(root).as_posix(), "line": location.line,
            "column": location.column}


def _node_site(unit: SourceUnit, node: ast.AST) -> dict:
    return {"path": unit.path, "line": node.lineno, "column": node.col_offset + 1}


def _same_site(location: dict | None, unit: SourceUnit, node: ast.AST) -> bool:
    return location is not None and location == _node_site(unit, node)


def _constructor(
    index: PythonSourceIndex, unit: SourceUnit, name: str, module: str, kind: str,
) -> ast.Call | None:
    symbol = unit.bindings.get(name)
    if symbol is None or symbol.kind != "assignment":
        return None
    node = symbol.node.value
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
        return None
    imported = index.resolve(unit.module, node.func.id, before=node.lineno).symbol
    if imported is None or (imported.kind, imported.module, imported.name) != (
        "external_import", module, kind,
    ):
        return None
    # A local package outside the narrow witness index must not impersonate
    # the external SDK. This is still a source import, not installed API proof.
    package = module.split(".")[0]
    for base in (index.root, index.root / "src"):
        if (base / package).exists() or (base / (package + ".py")).exists():
            return None
    return node


def _mutable_receiver(unit: SourceUnit, name: str) -> bool:
    # Attribute and subscript writes on the source object invalidate this
    # narrow witness; more complex aliasing remains outside our coverage.
    for node in ast.walk(unit.tree):
        if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(
            node.ctx, (ast.Store, ast.Del),
        ):
            receiver = node.value
            while isinstance(receiver, (ast.Attribute, ast.Subscript)):
                receiver = receiver.value
            if isinstance(receiver, ast.Name) and receiver.id == name:
                return True
    return False


def _direct_wrapper(function: ast.AST, owner: str) -> tuple[str, ast.Call] | None:
    if not isinstance(function, ast.AsyncFunctionDef) or len(function.decorator_list) != 1:
        return None
    decorator = function.decorator_list[0]
    if isinstance(decorator, ast.Call):
        if decorator.args or decorator.keywords:
            return None
        decorator = decorator.func
    if not (
        isinstance(decorator, ast.Attribute) and decorator.attr == "tool_plain"
        and isinstance(decorator.value, ast.Name) and decorator.value.id == owner
    ):
        return None
    body = function.body
    if body and isinstance(body[0], ast.Expr) and isinstance(
        body[0].value, ast.Constant,
    ) and isinstance(body[0].value.value, str):
        body = body[1:]
    if len(body) != 1 or not isinstance(body[0], ast.Return):
        return None
    value = body[0].value
    if not isinstance(value, ast.Await) or not isinstance(value.value, ast.Call):
        return None
    call = value.value
    if not (
        isinstance(call.func, ast.Attribute) and call.func.attr == "call_tool"
        and isinstance(call.func.value, ast.Name)
        and len(call.args) == 2 and not call.keywords
        and isinstance(call.args[0], ast.Constant)
        and isinstance(call.args[0].value, str) and call.args[0].value
        and isinstance(call.args[1], ast.Dict)
    ):
        return None
    receiver = call.func.value.id
    args = function.args
    names = {arg.arg for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs)}
    names.update(arg.arg for arg in (args.vararg, args.kwarg) if arg is not None)
    if receiver in names:
        return None
    # Restrict argument evaluation to literal keys and literal/parameter
    # values, so an argument cannot secretly replace the selected receiver.
    for key, item in zip(call.args[1].keys, call.args[1].values, strict=True):
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
            return None
        if not (isinstance(item, ast.Constant) or (
            isinstance(item, ast.Name) and item.id in names
        )):
            return None
    return receiver, call


def _provider_target(
    index: PythonSourceIndex, unit: SourceUnit, client: ast.Call, name: str,
    exports: list[dict],
) -> dict | None:
    if len(client.args) != 2 or client.keywords:
        return None
    script = _static_script(client, {client.func.id})
    if script is None:
        return None
    provider_path = (index.root / unit.path).parent / script
    if provider_path.is_symlink() or not provider_path.resolve().is_relative_to(index.root):
        return None
    if provider_path.resolve().parent != (index.root / unit.path).parent.resolve():
        return None
    relative = provider_path.resolve().relative_to(index.root).as_posix()
    provider = next((item for item in index.modules.values() if item.path == relative), None)
    if provider is None or provider.unsafe:
        return None
    registered = _registered_provider_tools(provider.tree)
    matches = [row for row in registered if row[0] == name]
    if len(matches) != 1:
        return None
    _, line, alias, constructor_line = matches[0]
    constructor = (
        _constructor(index, provider, alias, "mcp.server.fastmcp", "FastMCP")
        or _constructor(index, provider, alias, "fastmcp", "FastMCP")
    )
    if (
        constructor is None or constructor.lineno != constructor_line
        or _mutable_receiver(provider, alias) or not _runs_server(provider.tree, alias)
    ):
        return None
    candidates = [
        row for row in exports
        if row["name"] == name and row["source"] is not None
        and row["source"]["path"] == relative and row["source"]["line"] == line
    ]
    return candidates[0] if len(candidates) == 1 else None


def project_mcp_call_sites(graph: Graph, root: Path) -> list[dict]:
    """Find literal await expressions in directly registered agent-owned tools.

    No claim of call execution, API-version validity, successful transport,
    authorization, general dynamic dispatch coverage or absence of other calls.
    """
    root = root.resolve()
    if not any(agent.mcp_servers for agent in graph.agents):
        return []
    paths = set()
    exports = []
    for item in graph.unbound_tools:
        if item.kind != "mcp_exposed_tool":
            continue
        location = _source(item.location, root)
        if location:
            paths.add(root / location["path"])
            exports.append({"name": item.name, "source": location})
    for agent in graph.agents:
        if not agent.mcp_servers:
            continue
        location = _source(agent.location, root)
        if location:
            paths.add(root / location["path"])
    if not paths or len(paths) > MAX_WITNESS_FILES:
        return []
    index = PythonSourceIndex(root, sorted(paths))
    units = {unit.path: unit for unit in index.modules.values() if not unit.unsafe}
    rows = []
    for agent in graph.agents:
        location = _source(agent.location, root)
        if not agent.mcp_servers or location is None:
            continue
        unit = units.get(location["path"])
        if unit is None:
            continue
        owner = _constructor(index, unit, agent.name, "pydantic_ai", "Agent")
        if (
            owner is None or not _same_site(location, unit, owner)
            or _mutable_receiver(unit, agent.name)
        ):
            continue
        # Reject ambiguous source owners, including repeated graph entries.
        if sum(_source(a.location, root) == location and a.name == agent.name
               for a in graph.agents) != 1:
            continue
        for tool in agent.tools:
            symbol = unit.bindings.get(tool.name)
            if symbol is None or symbol.kind != "function":
                continue
            function = symbol.node
            if not _same_site(_source(tool.location, root), unit, function):
                continue
            if sum(t.name == tool.name and t.location == tool.location
                   for t in agent.tools) != 1:
                continue
            wrapper = _direct_wrapper(function, agent.name)
            if wrapper is None:
                continue
            receiver, call = wrapper
            client = _constructor(index, unit, receiver, "pydantic_ai.mcp", "MCPServerStdio")
            if (
                client is None or client.lineno >= function.lineno
                or owner.lineno >= function.lineno or _mutable_receiver(unit, receiver)
            ):
                continue
            # The same client must be explicitly bound to this exact Agent.
            registrations = [kw.value for kw in owner.keywords
                             if kw.arg in {"mcp_servers", "toolsets"}]
            if (
                any(kw.arg is None for kw in owner.keywords)
                or len(registrations) != 1
                or not isinstance(registrations[0], (ast.List, ast.Tuple))
                or any(isinstance(item, ast.Starred) for item in registrations[0].elts)
            ):
                continue
            if sum(isinstance(item, ast.Name) and item.id == receiver
                   for item in registrations[0].elts) != 1 or client.lineno >= owner.lineno:
                continue
            # Reject alias escapes and arbitrary extra client uses. Only the
            # direct registration and other narrow wrappers may reference it.
            allowed_uses = {
                id(item) for item in registrations[0].elts
                if isinstance(item, ast.Name) and item.id == receiver
            }
            for stmt in unit.tree.body:
                other = _direct_wrapper(stmt, agent.name)
                if other is not None and other[0] == receiver:
                    allowed_uses.add(id(other[1].func.value))
            if any(
                isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                and node.id == receiver and id(node) not in allowed_uses
                for node in ast.walk(unit.tree)
            ):
                continue
            bound = [
                s for s in agent.mcp_servers
                if s.transport == "stdio" and _same_site(_source(s.location, root), unit, client)
            ]
            if len(bound) != 1:
                continue
            target = _provider_target(index, unit, client, call.args[0].value, exports)
            if target is None:
                continue
            site = _node_site(unit, call)
            row = {
                "kind": "agent_call",
                "from": {"name": agent.name, "source": location},
                "to": target,
                "observed": site,
                "owner_tool": {"name": tool.name, "source": _node_site(unit, function)},
                "client_source": _node_site(unit, client),
                "resolution": "resolved",
                "basis": "direct_await_literal_call_in_registered_pydantic_tool",
                "runtime_call_verified": False,
                "authorization_verified": False,
                "sdk_version_verified": False,
            }
            payload = json.dumps(row, sort_keys=True, separators=(",", ":"))
            row["evidence_id"] = "mcp-call:" + hashlib.sha256(payload.encode()).hexdigest()[:24]
            rows.append(row)
    return sorted(rows, key=lambda row: row["evidence_id"])
