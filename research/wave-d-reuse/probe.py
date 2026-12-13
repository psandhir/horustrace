"""Synthetic capability probe for #700; no target repository is loaded or executed.

Results are backend-specific observations, not agent inventory scores.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.metadata
import itertools
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

FIXTURES = {
    "alias": "from sdk import Agent as A\nresult = A()\n",
    "shadow": "from sdk import Agent\nresult = Agent\nresult = 42\n",
    "factory": "from sdk import Agent\n"
    "def build():\n    return Agent()\nresult = build()\n",
    "tuple_return": "from sdk import Agent\n"
    "def build():\n    return Agent(), 7\nresult, count = build()\n",
    "wrapper": "from sdk import Agent\n"
    "class Wrapper:\n    def __init__(self):\n        self.agent = Agent()\n"
    "result = Wrapper().agent\n",
    "caller_collection": "def read(): pass\ndef write(): pass\n"
    "def choose(admin):\n    if admin:\n        return [read, write]\n"
    "    return [read]\nresult = choose(False)\n",
    "owned_list": "def read(): pass\ndef write(): pass\n"
    "def build():\n    items = []\n    items.append(read)\n"
    "    for item in [write]:\n        items.append(item)\n"
    "    return items\nresult = build()\n",
    "escaped_list": "from opaque import mutate\n"
    "def read(): pass\nitems = [read]\nmutate(items)\nresult = items\n",
    "dynamic_registry": "from opaque import lookup\nresult = lookup('tool')\n",
    "closure": "from sdk import Agent\n"
    "def build():\n    item = Agent()\n    def change():\n"
    "        nonlocal item\n        item = 42\n    change()\n"
    "    return item\nresult = build()\n",
    "lookalike": "from sdk import Agent\n"
    "class Agent:\n    pass\nresult = Agent()\n",
    "invalid_signature": "from sdk import Agent\nresult = Agent(1, 2)\n",
}
SDK = "class Agent:\n    def __init__(self, model='demo'):\n        self.model = model\n"
# These are manual synthetic expectations; unknown is not a negative claim.
EXPECT = {
    "alias": "sdk.Agent instance",
    "shadow": "integer 42, not SDK",
    "factory": "sdk.Agent instance via local return",
    "tuple_return": "sdk.Agent instance in first tuple slot",
    "wrapper": "sdk.Agent instance through attribute",
    "caller_collection": "read only; no write membership",
    "owned_list": "ordered read/write collection",
    "escaped_list": "unresolved membership after opaque mutation",
    "dynamic_registry": "unresolved dynamic lookup",
    "closure": "integer 42 after nonlocal update",
    "lookalike": "local Agent, not SDK",
    "invalid_signature": "invalid call; no valid allocation proof",
}


def astroid_probe(root: Path, source: str) -> dict[str, Any]:
    import astroid

    # No extension loading, target plugins or target imports. The fixture is
    # authored here, not checked out from a target. Astroid may infer stubs.
    manager = astroid.MANAGER
    manager.always_load_extensions = False
    manager.extension_package_whitelist.clear()
    manager.clear_cache()
    manager.ast_from_string(SDK, modname="sdk", filepath=str(root / "sdk.py"))
    module = manager.ast_from_string(source, modname="probe", filepath=str(root / "probe.py"))
    queries = [
        node.args[0] for node in module.nodes_of_class(astroid.nodes.Call)
        if isinstance(node.func, astroid.nodes.Name) and node.func.name == "reveal_type"
    ]
    values = []
    for value in itertools.islice(queries[0].infer(), 33):
        if value is astroid.Uninferable:
            values.append({"unknown": True})
            continue
        values.append({
            "kind": type(value).__name__,
            "qname": value.qname() if hasattr(value, "qname") else None,
            "source": value.as_string()[:500] if hasattr(value, "as_string") else None,
            "line": getattr(value, "lineno", None),
            "file": getattr(value.root(), "file", None),
        })
    return {"values": values[:32], "truncated": len(values) > 32}


def jedi_probe(root: Path, source: str) -> dict[str, Any]:
    import jedi

    project = jedi.Project(
        root, sys_path=[str(root)], smart_sys_path=False, load_unsafe_extensions=False,
    )
    script = jedi.Script(source, path=root / "probe.py", project=project)
    line = len(source.splitlines())
    column = len("reveal_type(") + 2

    def records(names: list[Any]) -> list[dict[str, Any]]:
        return [
            {"name": n.full_name, "kind": n.type, "line": n.line,
             "file": str(n.module_path) if n.module_path else None}
            for n in names[:32]
        ]

    return {
        "definitions": records(script.goto(line, column, follow_imports=True)),
        "inferred": records(script.infer(line, column)),
    }


def pyright_probe(root: Path, executable: str) -> dict[str, Any]:
    config = root / "pyrightconfig.json"
    config.write_text(json.dumps({"include": ["probe.py"], "typeCheckingMode": "basic",
                                  "useLibraryCodeForTypes": False,
                                  "autoSearchPaths": False}), encoding="utf-8")
    process = subprocess.run(
        [executable, "--project", str(config), "--outputjson"],
        cwd=root, capture_output=True, text=True, timeout=30, check=False,
    )
    # Exit 1 is normal when the deliberate invalid-signature fixture is diagnosed.
    return {"returncode": process.returncode, "report": json.loads(process.stdout),
            "stderr": process.stderr[:2000]}


def scalpel_probe(source: str) -> dict[str, Any]:
    from scalpel.cfg import CFGBuilder

    cfg = CFGBuilder().build_from_src("probe", source)
    return {"cfg_type": type(cfg).__name__, "blocks": [
        {"id": block.id, "lines": [
            getattr(statement, "lineno", None) for statement in block.statements
        ], "successors": [edge.target.id for edge in block.exits]}
        for block in itertools.islice(iter(cfg), 256)
    ]}


def baseline_probe(root: Path) -> dict[str, Any]:
    from horustrace.python_program import PythonSourceIndex
    from horustrace.python_values import PythonValueResolver

    index = PythonSourceIndex(root, [root / "probe.py", root / "sdk.py"])
    value = PythonValueResolver(index).assignment("probe", "result")
    return {"kind": type(value).__name__, "value": repr(value)[:4000],
            "index_diagnostics": index.diagnostics}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=["astroid", "jedi", "pyright", "scalpel", "baseline"],
                        required=True)
    parser.add_argument("--fixture", choices=sorted(FIXTURES), required=True)
    parser.add_argument("--pyright", default="pyright")
    args = parser.parse_args()
    raw = FIXTURES[args.fixture]
    source = raw + "reveal_type(result)\n"
    row: dict[str, Any] = {
        "backend": args.backend, "fixture": args.fixture,
        "expected": EXPECT[args.fixture], "source": raw,
        "source_sha256": hashlib.sha256(raw.encode()).hexdigest(),
        "python": sys.version, "score_eligible": False,
    }
    start = time.perf_counter()
    try:
        with tempfile.TemporaryDirectory(prefix="reuse-probe-") as directory:
            root = Path(directory)
            (root / "sdk.py").write_text(SDK, encoding="utf-8")
            (root / "probe.py").write_text(source, encoding="utf-8")
            ast.parse(source)
            if args.backend == "astroid":
                row["version"] = importlib.metadata.version("astroid")
                row["observations"] = astroid_probe(root, source)
            elif args.backend == "jedi":
                row["version"] = importlib.metadata.version("jedi")
                row["observations"] = jedi_probe(root, source)
            elif args.backend == "pyright":
                row["observations"] = pyright_probe(root, args.pyright)
            elif args.backend == "scalpel":
                row["version"] = importlib.metadata.version("python-scalpel")
                row["observations"] = scalpel_probe(source)
            else:
                row["observations"] = baseline_probe(root)
        row["status"] = "observed"
    except Exception as exc:
        row.update(status="error", error=f"{type(exc).__name__}: {exc}")
    row["probe_wall_seconds"] = time.perf_counter() - start
    row["cwd"] = os.getcwd()
    print(json.dumps(row, sort_keys=True))
    return int(row["status"] != "observed")


if __name__ == "__main__":
    raise SystemExit(main())
