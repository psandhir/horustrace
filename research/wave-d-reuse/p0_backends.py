"""Experimental adapters for exact source-call query populations.

Input is an allowlisted read-only source tree in a network-disabled container.
Never import target code, install target dependencies, or emit graph edges.
"""
from __future__ import annotations

import itertools
import json
import subprocess
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote, urlparse

from horustrace.python_program import PythonSourceIndex, direct_global_call_sites
from horustrace.python_values import PythonValueResolver
from p0_contract import call_key, key, normalize_declaration, observation, source_text


def baseline(index, queries, declarations):
    calls = defaultdict(list)
    for call in direct_global_call_sites(index):
        if call.expression is not None:
            calls[call_key(call.site.path, call.expression)].append(call)
    resolver = PythonValueResolver(index)
    results = []
    for query in queries:
        anchors, symbols, reasons = [], [], []
        for call in calls[query.id]:
            target = call.target
            reasons.append(call.binding_basis)
            if target.kind in {"class", "function"}:
                anchor = normalize_declaration(
                    index.root, declarations, index.root / target.span.path,
                    target.span.line, target.name,
                )
                if anchor is not None:
                    anchors.append(anchor)
            elif target.kind == "external_import":
                symbols.append(f"{target.module}.{target.name}")
        # Baseline lexical direct calls are not a complete call graph.
        results.append(observation(
            query, "baseline", anchors, symbols,
            ",".join(sorted(set(reasons))) or "outside_direct_call_subset",
        ))
    # Preserve existing abstract value evidence separately; it is not a
    # comparable declaration population. Bounded module assignments only.
    values = []
    for module, unit in sorted(index.modules.items()):
        for name, symbol in sorted(unit.bindings.items()):
            if symbol.kind != "assignment":
                continue
            if len(values) >= 128:
                break
            value = resolver.assignment(module, name)
            values.append({"module": module, "name": name, "kind": type(value).__name__,
                           "site": key(unit.path, symbol.span.line, symbol.span.column),
                           "value": repr(value)[:1000]})
    return results, {"abstract_value_samples": values, "abstract_value_cap": 128}


def astroid_backend(index, queries, declarations, *, include_decorators=False):
    import astroid
    from astroid.builder import AstroidBuilder
    from astroid.exceptions import AstroidImportError

    manager = astroid.MANAGER
    manager.always_load_extensions = False
    manager.extension_package_whitelist.clear()
    manager.clear_cache()
    # Load only approved source strings without arbitrary import discovery.
    # Builtins are trusted analyzer runtime, not target modules.
    builtin = manager.builtins_module
    modules = {}
    errors = {}
    builder = AstroidBuilder(manager, apply_transforms=False)
    original = manager.ast_from_module_name

    def restricted_module(modname, *args, **kwargs):
        if modname == "builtins":
            return builtin
        if modname in modules and modname not in index.script_modules:
            return modules[modname]
        raise AstroidImportError("module outside approved source scope: {modname}",
                                 modname=modname)

    manager.ast_from_module_name = restricted_module
    try:
        for name, unit in sorted(index.modules.items()):
            if name == "builtins":
                errors[name] = "trusted_builtin_collision"
                continue
            try:
                modules[name] = builder.string_build(
                    source_text(index.root / unit.path), modname=name,
                    path=str(index.root / unit.path),
                )
            except Exception as exc:
                errors[name] = type(exc).__name__
        call_nodes = defaultdict(list)
        for name, module in modules.items():
            unit = index.modules[name]
            for call in module.nodes_of_class(astroid.nodes.Call):
                call_nodes[call_key(unit.path, call)].append(call)
            if include_decorators:
                for node in module.nodes_of_class((astroid.nodes.FunctionDef,
                                                   astroid.nodes.AsyncFunctionDef)):
                    if node.decorators is not None:
                        for expr in node.decorators.nodes:
                            if isinstance(expr, astroid.nodes.Attribute):
                                call_nodes[call_key(unit.path, expr)].append(expr)
        results = []
        for query in queries:
            calls = call_nodes[query.id]
            if len(calls) != 1:
                results.append(observation(query, "astroid", reason="missing_or_ambiguous_ast"))
                continue
            anchors, symbols = [], []
            try:
                expr = calls[0].func if isinstance(calls[0], astroid.nodes.Call) else calls[0]
                inferred = list(itertools.islice(expr.infer(), 33))
                if len(inferred) > 32 or any(v is astroid.Uninferable for v in inferred):
                    results.append(observation(query, "astroid",
                                               reason="inference_unknown_or_budget"))
                    continue
                for value in inferred:
                    if include_decorators and isinstance(value, astroid.bases.BoundMethod):
                        value = value._proxied
                        if isinstance(value, astroid.bases.UnboundMethod):
                            value = value._proxied
                    if not isinstance(value, (astroid.nodes.ClassDef, astroid.nodes.FunctionDef,
                                              astroid.nodes.AsyncFunctionDef)):
                        symbols.append("unsupported_inferred_kind:" + type(value).__name__)
                        continue
                    anchor = normalize_declaration(
                        index.root, declarations, getattr(value.root(), "file", None),
                        value.lineno, value.name,
                    )
                    if anchor is not None:
                        anchors.append(anchor)
                    else:
                        symbols.append(value.qname())
                results.append(observation(query, "astroid", anchors, symbols,
                                           "inferred_callee_not_runtime_dispatch"))
            except Exception as exc:
                results.append(observation(query, "astroid", reason=type(exc).__name__))
        return results, {"module_build_errors": errors, "loaded_modules": len(modules)}
    finally:
        manager.ast_from_module_name = original


class Lsp:
    """Minimal synchronous JSON-RPC client. Outer process has a hard timeout."""
    def __init__(self, root):
        self.root = root
        self.sequence = 0
        self.process = subprocess.Popen(
            ["/usr/local/bin/node", "/opt/reuse-node/node_modules/pyright/langserver.index.js",
             "--stdio"], cwd="/tmp", stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=None,
        )

    def send(self, message):
        payload = json.dumps({"jsonrpc": "2.0", **message}).encode()
        self.process.stdin.write(f"Content-Length: {len(payload)}\r\n\r\n".encode() + payload)
        self.process.stdin.flush()

    def read(self):
        length = None
        while True:
            line = self.process.stdout.readline(8192)
            if not line:
                raise RuntimeError("language server EOF")
            if line in {b"\r\n", b"\n"}:
                break
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
        if length is None or not 0 < length <= 16_000_000:
            raise RuntimeError("invalid language server frame")
        payload = self.process.stdout.read(length)
        if len(payload) != length:
            raise RuntimeError("truncated language server frame")
        return json.loads(payload)

    def request(self, method, params):
        self.sequence += 1
        request_id = self.sequence
        self.send({"id": request_id, "method": method, "params": params})
        while True:
            message = self.read()
            if "method" in message and "id" in message:
                # No dynamic registration, commands, file reads, or user actions.
                if message["method"] == "workspace/configuration":
                    result = [{} for _ in message["params"]["items"]]
                    self.send({"id": message["id"], "result": result})
                else:
                    self.send({"id": message["id"], "error": {
                        "code": -32601, "message": "not supported",
                    }})
            elif message.get("id") == request_id:
                if "error" in message:
                    raise RuntimeError(f"LSP request failed: {method}: {message['error']}")
                return message.get("result")

    def notify(self, method, params):
        self.send({"method": method, "params": params})

    def start(self):
        response = self.request("initialize", {
            "processId": None, "rootUri": self.root.as_uri(),
            "workspaceFolders": [{"uri": self.root.as_uri(), "name": "approved-source"}],
            "capabilities": {"general": {"positionEncodings": ["utf-16"]},
                             "textDocument": {"definition": {"linkSupport": True}}},
        })
        encoding = response.get("capabilities", {}).get("positionEncoding", "utf-16")
        if encoding != "utf-16":
            raise RuntimeError("unexpected LSP position encoding")
        self.notify("initialized", {})
        self.notify("workspace/didChangeConfiguration", {"settings": {
            "python": {"pythonPath": "/usr/local/bin/python"},
            "python.analysis": {"autoSearchPaths": False, "useLibraryCodeForTypes": False},
        }})

    def close(self):
        # Kill rather than waiting on server shutdown after an error.
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()


def pyright_diagnostics(root, query_paths=None):
    """Run supplementary CLI diagnostics; explicit files override project include.

    The full approved import tree is retained. None means legacy whole-project
    diagnostics. An empty targeted population must not fall back to the whole tree.
    """
    command = ["/usr/local/bin/node",
               "/opt/reuse-node/node_modules/pyright/index.js",
               "--project", str(root / "pyrightconfig.json"), "--outputjson"]
    scope = {"mode": "whole_project" if query_paths is None else "query_files",
             "requested_files": None if query_paths is None else sorted(set(query_paths)),
             "timeout_seconds": 90}
    if query_paths is not None:
        files = scope["requested_files"]
        if not files:
            return None, {**scope, "status": "not_applicable_no_queries"}
        for name in files:
            path = root / name
            if (Path(name).is_absolute() or not path.is_file()
                    or not path.resolve().is_relative_to(root.resolve())
                    or path.suffix != ".py"):
                raise ValueError("diagnostic file outside approved Python scope")
            # Pyright treats CLI file specs as patterns. Do not broaden scope
            # for unusual filenames: fail closed rather than glob expansion.
            if any(char in name for char in "*?[]"):
                raise ValueError("unsupported diagnostic file pattern characters")
            command.append(str(path))
    diagnostic = subprocess.run(command, cwd="/tmp", capture_output=True,
                                text=True, timeout=90, check=False)
    if diagnostic.returncode not in (0, 1):
        raise RuntimeError(f"Pyright diagnostic exit {diagnostic.returncode}")
    report = json.loads(diagnostic.stdout)
    if query_paths is not None:
        analyzed = report["summary"]["filesAnalyzed"]
        if analyzed != len(scope["requested_files"]):
            raise ValueError(f"unexpected diagnostic file count: {analyzed}")
    return report, {**scope, "status": "completed"}


def pyright_backend(index, queries, declarations, *, targeted_diagnostics=False):
    server = Lsp(index.root)
    results = []
    opened = set()
    try:
        server.start()
        for query in queries:
            uri = (index.root / query.path).as_uri()
            if uri not in opened:
                server.notify("textDocument/didOpen", {"textDocument": {
                    "uri": uri, "languageId": "python", "version": 1,
                    "text": source_text(index.root / query.path),
                }})
                opened.add(uri)
            params = {"textDocument": {"uri": uri}, "position": {
                "line": query.lsp_line, "character": query.lsp_character,
            }}
            locations = server.request("textDocument/definition", params) or []
            if isinstance(locations, dict):
                locations = [locations]
            anchors, unresolved_locations = [], 0
            for loc in locations:
                target = urlparse(loc.get("targetUri", loc.get("uri", "")))
                span = loc.get("targetSelectionRange", loc.get("range"))
                if target.scheme != "file" or target.netloc or not span:
                    unresolved_locations += 1
                    continue
                path = Path(unquote(target.path))
                start = span["start"]
                # Require the returned selection to begin at the exact
                # declaration name token, not merely a shared source line.
                anchor = normalize_declaration(
                    index.root, declarations, path, start["line"] + 1,
                )
                if anchor is not None:
                    line = source_text(path).split("\n")[start["line"]]
                    raw = line.encode("utf-16-le")
                    token_start = start["character"] * 2
                    token = raw[token_start:token_start + len(
                        anchor.name.encode("utf-16-le")
                    )].decode("utf-16-le")
                    end = span["end"]
                    if (token != anchor.name or end["line"] != start["line"]
                            or end["character"] - start["character"]
                            != len(anchor.name.encode("utf-16-le")) // 2):
                        anchor = None
                if anchor is None:
                    unresolved_locations += 1
                else:
                    anchors.append(anchor)
            # Hover is evidence only, not a name-to-owner join. Keep text
            # bounded and separate from local declaration normalization.
            hover = server.request("textDocument/hover", params) or {}
            hover_text = json.dumps(hover.get("contents", ""), ensure_ascii=True)[:1000]
            results.append(observation(
                query, "pyright", anchors, (),
                f"nonlocal_or_non_declaration_locations:{unresolved_locations};"
                f"hover:{hover_text}",
            ))
    finally:
        server.close()
    # Release the language server before running the independent CLI, avoiding
    # simultaneous whole-index memory pressure.
    report, scope = pyright_diagnostics(
        index.root, [q.path for q in queries] if targeted_diagnostics else None,
    )
    return results, {"opened_files": len(opened), "protocol": "LSP definition+hover",
                     "diagnostic_report": report, "diagnostic_scope": scope}


def make_index(root: Path, *, script_contexts=False):
    paths = sorted(p.relative_to(root) for p in root.rglob("*.py") if p.is_file())
    return PythonSourceIndex(root, paths, source_roots=(
        (Path("src"),) if any(p.parts[0] == "src" for p in paths) else ()
    ), script_contexts=script_contexts)
