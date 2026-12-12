"""P1 hard-negative controls; fixture sources are only parsed, never imported."""
from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from p0_backends import astroid_backend, make_index, pyright_backend
from p0_run import config
from p1_sdk import PINS, git_blob, install_projection, projection, witnesses
from p1_worker import evidence_kind, select

FIXTURE = b"""class Agent:
    def __init__(self, model=None, *, tools=(), **kw): ...
    def tool(self, func=None, /, *, name=None): ...
    def tool_plain(self, func=None, /, *, name=None): ...
"""
VERSION = "fixture"
PIN = ("fixture-commit", git_blob(FIXTURE), (2, 3, 4))


class P1Controls(unittest.TestCase):
    def test_reference_relationships_not_silently_dropped(self):
        ref = {"nodes": [], "claims": [], "relationships": [{
            "id": "edge", "kind": "local_tool_binding",
            "from": "owner", "to": "tool", "status": "explicit_source_registration",
            "evidence_ids": [0],
        }], "source_evidence": [{"path": "probe.py", "line_start": 3}]}
        rows = witnesses(ref)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["from"], "owner")
        self.assertEqual(rows[0]["to"], "tool")
        self.assertEqual(rows[0]["anchors"][0]["line"], 3)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "probe.py").write_text("def f(): pass\n\nregister(f)\n")
            queries, _, population = select(make_index(root), ref)
            self.assertEqual(len(queries), 1)
            self.assertEqual(queries[0].line, 3)
            self.assertIn("reference_start_line_in_call_span",
                          population["selection"][queries[0].id])
        del ref["relationships"]
        with self.assertRaises(KeyError):
            witnesses(ref)


    def test_shape_preserves_argument_rules_and_blob_pin(self):
        with patch.dict(PINS, {VERSION: PIN}):
            source, meta = projection(FIXTURE, VERSION)
            self.assertIn("**kw: Any", source)
            tool = ast.parse(source).body[1].body[1]
            self.assertEqual([a.arg for a in tool.args.posonlyargs], ["self", "func"])
            self.assertEqual([a.arg for a in tool.args.kwonlyargs], ["name"])
            self.assertEqual(meta["methods"]["tool"]["upstream_line"], 3)
            with self.assertRaises(ValueError):
                projection(FIXTURE + b"\n", VERSION)

    def test_version_unknown_and_sdk_collision_do_not_inject(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(PINS, {VERSION: PIN}):
            root = Path(directory)
            index = make_index(root)
            dep = {"declared_lock_version_candidate": None, "boundaries": ["unknown"]}
            self.assertEqual(install_projection(root, index, dep, root)["status"],
                             "unresolved_version_contract")
            (root / "pydantic_ai.py").write_text("class Agent: pass\n")
            dep = {"declared_lock_version_candidate": VERSION, "boundaries": [],
                   "contract": {"source_commit": PIN[0], "blob_sha": PIN[1]}}
            self.assertEqual(install_projection(root, make_index(root), dep, root)["status"],
                             "local_sdk_collision")
            self.assertFalse((root / "pydantic_ai").exists())

    def test_real_adapters_alias_local_lookalike_and_bare_decorator(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(PINS, {VERSION: PIN}):
            root = Path(directory)
            target = root / "source"
            target.mkdir()
            (root / (VERSION + ".txt")).write_bytes(FIXTURE)
            (target / "probe.py").write_text(
                "from pydantic_ai import Agent as A\n"
                "a = A()\n"
                "@a.tool_plain\n"
                "def read(): pass\n"
                "class Agent:\n    pass\n"
                "b = Agent()\n", encoding="utf-8")
            index = make_index(target)
            queries, _, pop = select(index, {"nodes": [], "relationships": [], "claims": []})
            self.assertEqual(len(pop["bare_decorators"]), 1)
            self.assertEqual(len(queries), 3)
            sdk = install_projection(target, index, {
                "declared_lock_version_candidate": VERSION, "boundaries": [],
                "contract": {"source_commit": PIN[0], "blob_sha": PIN[1]},
            }, root)
            config(target)
            index = make_index(target)
            _, declarations, _ = select(index, {"nodes": [], "relationships": [], "claims": []})
            for backend in (astroid_backend, pyright_backend):
                with self.subTest(backend=backend.__name__):
                    kwargs = {"include_decorators": True} if backend is astroid_backend else {}
                    rows, _ = backend(index, queries, declarations, **kwargs)
                    # In-process rows contain tuples; the contract's classification
                    # intentionally accepts JSON-decoded dictionaries or tuples.
                    by_id = {r["query_id"]: r for r in rows}
                    alias = by_id[next(q.id for q in queries if q.line == 2)]
                    local = by_id[next(q.id for q in queries if q.line == 7)]
                    self.assertEqual(evidence_kind(alias, sdk), "sdk_agent_class", alias)
                    self.assertEqual(evidence_kind(local, sdk), "target_local_declaration", local)
                    self.assertEqual(len(rows), 3)


if __name__ == "__main__":
    unittest.main()
