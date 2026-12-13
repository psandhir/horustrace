"""Contract and live-adapter tests inside the research sandbox."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from p0_backends import astroid_backend, baseline, make_index, pyright_backend
from p0_contract import Anchor, combine, observation, query_population
from p0_run import config


class ContractTests(unittest.TestCase):
    def test_nested_spans_and_utf16(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "probe.py").write_text(
                'def f(): pass\nf().g()\ntext = "🧪"; f()\n', encoding="utf-8"
            )
            queries, _, total = query_population(make_index(root))
            self.assertEqual(total, 3)
            self.assertEqual(len({q.id for q in queries}), 3)
            nested = [q for q in queries if q.line == 2]
            self.assertEqual(len(nested), 2)
            self.assertNotEqual(nested[0].end_column, nested[1].end_column)
            self.assertEqual(next(q for q in queries if q.line == 3).lsp_character, 13)

    def test_hybrid_conflict_and_unconfirmed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "probe.py").write_text("f()\n", encoding="utf-8")
            q = query_population(make_index(root))[0][0]
            a = Anchor("a.py", 1, 1, "function", "f")
            b = Anchor("b.py", 1, 1, "function", "f")
            left = observation(q, "baseline", [a])
            right = observation(q, "astroid", [b])
            self.assertEqual(combine(q, [left, right])["reason"],
                             "conflicting_local_declarations")
            self.assertFalse(combine(q, [left])["anchors"])
            self.assertTrue(combine(q, [left, observation(q, "pyright", [a])])["anchors"])
            self.assertFalse(combine(q, [left, observation(q, "pyright", [a]),
                                         observation(q, "astroid", symbols=["external.f"])])["anchors"])


class AdapterControls(unittest.TestCase):
    def test_exact_local_definition_and_no_external_anchor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "sdk.py").write_text("class Agent:\n    pass\n", encoding="utf-8")
            (root / "probe.py").write_text(
                "from sdk import Agent as A\n"
                "from opaque import unresolved\n"
                "a = A()\n"
                "b = unresolved()\n"
                "class Agent:\n    pass\n"
                "c = Agent()\n", encoding="utf-8",
            )
            config(root)
            index = make_index(root)
            queries, declarations, _ = query_population(index)
            for name, backend in (("baseline", baseline), ("astroid", astroid_backend),
                                  ("pyright", pyright_backend)):
                with self.subTest(backend=name):
                    rows, _ = backend(index, queries, declarations)
                    by_id = {r["query_id"]: r for r in rows}
                    alias = by_id[next(q.id for q in queries if q.line == 3)]
                    self.assertEqual(alias["status"], "local_declaration", alias)
                    self.assertEqual(alias["anchors"][0]["path"], "sdk.py")
                    self.assertEqual(alias["anchors"][0]["line"], 1)
                    unknown = by_id[next(q.id for q in queries if q.line == 4)]
                    self.assertFalse(unknown["anchors"], unknown)
                    local = by_id[next(q.id for q in queries if q.line == 7)]
                    self.assertEqual(local["status"], "local_declaration", local)
                    self.assertEqual(local["anchors"][0]["path"], "probe.py")
                    self.assertEqual(local["anchors"][0]["line"], 5)


if __name__ == "__main__":
    unittest.main()
