"""Source-only supply-chain candidate facts; not a semantic or security oracle."""
from __future__ import annotations

import ast
from collections import Counter
from pathlib import PurePosixPath
import re


def symbol(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return symbol(node.value) + "." + node.attr
    if isinstance(node, ast.Subscript):
        return symbol(node.value)
    return ""


def shape(node, depth=0):
    """Keep structure/symbols, never emit literal credential/URL/prompt values."""
    if node is None:
        return None
    if depth >= 6:
        return {"kind": "depth_limit"}
    if isinstance(node, ast.Constant):
        return {"kind": "constant", "type": type(node.value).__name__,
                **({"value": node.value} if isinstance(node.value, bool) or node.value is None else {})}
    if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)):
        return {"kind": type(node).__name__, "symbol": symbol(node)}
    if isinstance(node, ast.Call):
        return {"kind": "call", "callee": symbol(node.func),
                "args": [shape(a, depth+1) for a in node.args],
                "keywords": [{"name": k.arg, "value": shape(k.value, depth+1)} for k in node.keywords]}
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return {"kind": type(node).__name__, "items": [shape(e, depth+1) for e in node.elts]}
    if isinstance(node, ast.Dict):
        return {"kind": "dict", "entries": [{"key": shape(k, depth+1), "value": shape(v, depth+1)} for k, v in zip(node.keys, node.values)]}
    return {"kind": type(node).__name__, "children": [shape(c, depth+1) for c in ast.iter_child_nodes(node)]}


def categories(callee, keywords=()):
    """Broad nomination only. Names alone never establish entities or authority."""
    short = callee.rsplit(".", 1)[-1].lower()
    full = callee.lower()
    keys = set(keywords)
    out = set()
    if short in {"agent", "collabagent", "wrapperagent", "abstractagent"} or "agent" in short and any(x in short for x in ("create", "build", "make", "get", "init")):
        out.add("agent_or_factory")
    if short in {"tool", "tool_plain", "toolset", "functiontoolset", "abstracttoolset", "add_tool", "register_tool", "add_function", "tool_call", "list_tools", "call_tool", "tool_from_function"} or short.endswith(("toolset", "tool")):
        out.add("tool_or_registration")
    if "mcp" in full or short in {"clientsession", "stdio_client", "sse_client", "streamablehttp_client", "list_tools", "call_tool"}:
        out.add("mcp_client_server_or_catalogue")
    if "skill" in short or "capabilit" in short or short in {"thinking", "hooks", "abstractcapability"}:
        out.add("skill_or_capability")
    if keys & {"tools", "toolsets", "mcp_servers", "builtin_tools", "capabilities", "skills", "agent_calls", "agent_handoffs"}:
        out.add("constructor_binding")
    if short in {"tool", "tool_plain", "add_tool", "register_tool", "add_function", "register_function"}:
        out.add("registration_receiver")
    if short in {"prompt", "resource", "list_resources", "read_resource", "list_prompts", "get_prompt"}:
        out.add("mcp_non_tool_resource_or_prompt")
    if short in {"handoff", "delegate", "delegate_task", "run_sub_agent", "_run_sub_agent", "pipelinecollab", "starcollab", "meshcollab", "collab", "graph", "run", "run_sync", "run_stream", "iter"} or keys & {"agent_calls", "agent_handoffs"}:
        out.add("invocation_workflow_or_delegation")
    if any(x in short for x in ("approv", "guardrail", "authoriz", "authenticate", "validate", "permission", "allowlist", "denylist")) or keys & {"requires_approval", "prepare", "prepare_tools", "defer_loading", "tool_timeout", "allowed_tools", "excluded_tools"}:
        out.add("security_control")
    if short in {"input", "request", "websocket", "receive", "receive_json", "receive_text", "route", "post", "get", "put", "delete", "chat", "command", "on_message"}:
        out.add("ingress_or_io")
    if short in {"open", "write", "write_text", "write_bytes", "read_text", "read_bytes", "unlink", "remove", "rmtree", "mkdir", "rename", "replace", "execute", "executemany", "exec", "eval", "popen", "system", "run", "check_output", "send", "sendmail", "upload", "download", "commit", "get", "post", "put", "patch", "delete", "request"}:
        out.add("sensitive_effect_candidate")
    if short in {"getenv", "environ", "get_secret", "get_password", "credential", "credentials", "load_dotenv", "get_token", "get_access_token"} or keys & {"api_key", "token", "headers", "credentials", "password", "authorization"}:
        out.add("credential_or_identity_candidate")
    if short in {"getattr", "setattr", "eval", "exec", "import_module", "__import__"}:
        out.add("dynamic_resolution")
    return sorted(out)


def collect(tree, parents, loc):
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for a in node.names:
                imports.setdefault(a.asname or a.name, set()).add((node.module or "") + "." + a.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                imports.setdefault(a.asname or a.name.split(".")[0], set()).add(a.name)
    def possible_imports(callee):
        root, _, tail = callee.partition(".")
        return sorted(x + ("." + tail if tail else "") for x in imports.get(root, ()))
    def context(node):
        result = []
        child = node
        while child in parents:
            parent = parents[child]
            if isinstance(parent, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.ExceptHandler, ast.Match, ast.With, ast.AsyncWith)):
                branch = "nested"
                for field in ("body", "orelse", "finalbody", "handlers", "cases", "test"):
                    v = getattr(parent, field, None)
                    if child is v or isinstance(v, list) and child in v:
                        branch = field
                        break
                result.append({"kind": type(parent).__name__, "line": parent.lineno, "column": parent.col_offset, "branch": branch})
            child = parent
        return result
    def item(node, kind, callee, args=(), keywords=(), **extra):
        hints = possible_imports(callee)
        tags = set(categories(callee, [k.arg for k in keywords]))
        for hint in hints:
            tags.update(categories(hint, [k.arg for k in keywords]))
        if not tags:
            return None
        return {**loc(node), "column": node.col_offset, "end_column": node.end_col_offset,
                "kind": kind, "symbol": callee, "import_hints": hints, "categories": sorted(tags),
                "args": [shape(a) for a in args],
                "keywords": [{"name": k.arg, "value": shape(k.value)} for k in keywords],
                "conditions": context(node), "resolution": "candidate_unadjudicated", **extra}
    result = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            p = parents.get(node)
            targets = p.targets if isinstance(p, ast.Assign) else [p.target] if isinstance(p, (ast.AnnAssign, ast.NamedExpr)) else []
            rec = item(node, "call", symbol(node.func), node.args, node.keywords,
                       bindings=[symbol(x) for x in targets], parent_kind=type(p).__name__)
            if rec:
                result.append(rec)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                callee = symbol(dec.func) if isinstance(dec, ast.Call) else symbol(dec)
                rec = item(dec, "decorator", callee, dec.args if isinstance(dec, ast.Call) else (), dec.keywords if isinstance(dec, ast.Call) else (), owner=node.name, owner_line=node.lineno, owner_column=node.col_offset)
                if rec:
                    result.append(rec)
            if isinstance(node, ast.ClassDef):
                for b in node.bases:
                    rec = item(node, "class_base", symbol(b), owner=node.name)
                    if rec:
                        result.append(rec)
    return result


CONFIG_EXT = {".json", ".jsonc", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".md", ".mdx", ".txt", ".sh", ".ps1", ".js", ".ts", ".tsx", ".jsx", ".xml"}
CONFIG_NAMES = {"dockerfile", "makefile", "skill.md", "agents.md", ".env", ".env.example", ".env.sample"}
CONFIG_KEYS = re.compile(r"\b(mcpServers|mcp_servers|mcp_server|mcpServersConfig|toolsets|tools|builtin_tools|skills|capabilities|agent_calls|agent_handoffs|requires_approval|guardrails|allowlist|permissions|api_key|access_token|credentials|transport|command|endpoint)\b", re.I)


def config_candidate(path):
    p = PurePosixPath(path)
    return p.suffix.lower() in CONFIG_EXT or p.name.lower() in CONFIG_NAMES or p.name.lower().startswith(".env.")


def config_facts(text, path):
    # Only key names and coordinates are emitted, not configuration values.
    facts = []
    if PurePosixPath(path).name.lower() == "skill.md":
        facts.append({"line": 1, "key": "SKILL.md", "kind": "skill_definition_candidate"})
    for i, line in enumerate(text.splitlines(), 1):
        for m in CONFIG_KEYS.finditer(line):
            facts.append({"line": i, "column": m.start(), "key": m.group(0), "kind": "text_key_candidate"})
    return facts


def counts(files, configs):
    totals = Counter()
    by_role = {}
    for f in files:
        c = by_role.setdefault(f["role_hint"], Counter())
        for u in f["units"]:
            for item in u.get("supply_chain_candidates", []):
                for tag in item["categories"]:
                    totals[tag] += 1
                    c[tag] += 1
    return {"category_occurrences": dict(totals),
            "by_role": {k: dict(v) for k, v in by_role.items()},
            "config_files": len(configs),
            "config_unresolved": sum(x["status"] != "read" for x in configs),
            "config_key_occurrences": sum(len(x["facts"]) for x in configs)}
