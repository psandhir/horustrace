"""P2 readiness controls; a green audit must never become a score."""
import ast
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from p0_backends import make_index, pyright_diagnostics
from p0_run import config
from p1_sdk import (PINS, RESEARCH_PINS, git_blob, install_projection,
                    projection, projection_pins)
from p1_run import audit_dependency_inputs, compare_scoped_views
from p1_worker import scoped_view_plan, run_scoped_views, script_lifecycle_population, select
from p0_contract import query_population
from b14_context import (annotate_lifecycle_bindings, lifecycle_bindings,
                         wrapper_bindings, annotate_wrapper_bindings)
from p2_reference import CASE_IDS, audit_case, validate_population


def population_fixture():
    cohort = {"cases": [{"case_id": cid, "repo": "owner/" + cid, "sha": "0"*40}
                        for cid in sorted(CASE_IDS)]}
    reference = {
        "cases": [{"case_id": c["case_id"], "repository": c["repo"], "source_sha": c["sha"]}
                  for c in cohort["cases"]],
        "scope_accountability": {"rows": [
            {"scope_id": f"{cid}:{i}", "case_id": cid, "score_eligible": False,
             "disposition": "partial", "source_role": "unknown"}
            for cid in sorted(CASE_IDS) for i in range(15)
        ]},
        "reference_complete": False, "metrics": {"score_eligible": False},
        "status": "candidate_not_frozen",
    }
    return cohort, reference


class P2Controls(unittest.TestCase):
    def test_numbered_script_context_is_not_importable_and_keeps_guard_witnesses(self):
        wrapper = """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, agent=None, model=None, **extra):
        if agent is None:
            agent = Agent(model)
        self.agent = agent
"""
        source = """from wrapper import Wrapper
MODEL = 'example:model'
def build():
    a = Wrapper(MODEL)
    b = Wrapper(MODEL, unknown=1)
    c = Wrapper(model=MODEL)
    d = Wrapper(*args)
def shadow(MODEL):
    return Wrapper(MODEL)
def shadow_callee(Wrapper):
    return Wrapper(MODEL)
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "wrapper.py").write_text(wrapper, encoding="utf-8")
            (root / "examples").mkdir()
            (root / "examples/01_demo.py").write_text(source, encoding="utf-8")
            relative_source = """from .wrapper import Wrapper
x = Wrapper('model')
"""
            rebind_source = """from wrapper import Wrapper
Wrapper = object
x = Wrapper('model')
"""
            # These are semantic negative controls, not syntax-error controls.
            # Verify both are valid Python before writing them to the source tree.
            ast.parse(relative_source)
            ast.parse(rebind_source)
            (root / "examples/02_relative.py").write_text(relative_source, encoding="utf-8")
            (root / "examples/03_rebind.py").write_text(rebind_source, encoding="utf-8")
            (root / "runtime").mkdir()
            (root / "runtime/01_invalid.py").write_text(source, encoding="utf-8")
            original = make_index(root)
            self.assertEqual(original.script_modules, set())
            self.assertEqual(original.diagnostics["examples/01_demo.py"], "unsupported_module_name")
            expanded = make_index(root, script_contexts=True)
            self.assertEqual(expanded.script_modules, {
                "script:examples/01_demo.py", "script:examples/02_relative.py",
                "script:examples/03_rebind.py"})
            self.assertEqual(expanded.modules["script:examples/01_demo.py"].package, "")
            self.assertEqual(expanded.diagnostics["runtime/01_invalid.py"], "unsupported_module_name")
            ordinary, _, population = select(original, {"nodes": [], "relationships": [], "claims": []})
            selected, _, meta, rows = script_lifecycle_population(
                original, expanded, [], ordinary, population)
            self.assertEqual(len(rows), 5)
            self.assertEqual(meta["script_contexts"]["targeted"], 5)
            self.assertEqual(len(selected), len(ordinary) + 5)
            by_line = {r["query_span"]["line"]: r for r in rows}
            self.assertEqual(by_line[4]["branch_disposition"],
                             "non_none_literal_excludes_guarded_allocation")
            self.assertEqual(by_line[4]["guard_argument_evidence"]["basis"],
                             "prior_unique_module_literal")
            self.assertEqual(by_line[4]["guard_argument_evidence"]["literal_definition_span"]["line"], 2)
            self.assertEqual(by_line[5]["argument_shape"], "unresolved")
            self.assertEqual(by_line[5]["branch_disposition"], "guard_argument_unresolved")
            self.assertEqual(by_line[5]["unmapped_explicit_keyword_names"], ["unknown"])
            self.assertEqual(by_line[5]["guard_argument_evidence"]["mapping"],
                             "positional_slot_only_other_arguments_unresolved")
            self.assertTrue(by_line[5]["guard_argument_evidence"]["non_none"])
            self.assertEqual(by_line[6]["branch_disposition"], "none_guard_selected")
            self.assertIsNone(by_line[7]["guard_argument_evidence"])
            self.assertEqual(by_line[9]["guard_argument_evidence"]["basis"], "unresolved")
            self.assertTrue(all(r["source_context"] == "example" and
                                r["ownership"] == "unresolved" and
                                not r["new_registration_claim"] for r in rows))


    def test_lifecycle_guard_and_factory_return_boundaries(self):
        source = """from typing import overload
from pydantic_ai import Agent
class Wrapper:
    @overload
    def __init__(self, model: str): ...
    def __init__(self, agent=None, model=None, **extra):
        if agent is None:
            agent = Agent(model)
        self.agent = agent
def factory(model):
    try:
        return Agent(model)
    except ImportError:
        raise
def wrong_guard(agent):
    return agent
class Mutating:
    def __init__(self, agent=None):
        agent = None
        if agent is None:
            agent = Agent()
        self.agent = agent
def cases(dynamic):
    a = Wrapper('literal')
    b = Wrapper(model='example')
    c = Wrapper(dynamic)
    d = Wrapper(unknown=1)
    e = Wrapper(*dynamic)
    f = factory('example')
    g = Mutating()
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(source, encoding="utf-8")
            index = make_index(root)
            rows = lifecycle_bindings(index)
            self.assertEqual(len(rows), 6)
            by_line = {row["query_span"]["line"]: row for row in rows}
            first = next(i for i, line in enumerate(source.splitlines(), 1)
                         if "a = Wrapper" in line)
            self.assertEqual(by_line[first]["branch_disposition"],
                             "non_none_literal_excludes_guarded_allocation")
            self.assertEqual(by_line[first]["guard_literal_kind"], "str")
            self.assertEqual(by_line[first + 1]["branch_disposition"], "none_guard_selected")
            self.assertEqual(by_line[first + 2]["branch_disposition"], "guard_argument_unresolved")
            self.assertEqual(by_line[first + 3]["argument_shape"], "unresolved")
            self.assertEqual(by_line[first + 4]["argument_shape"], "unresolved")
            self.assertEqual(by_line[first + 5]["lifecycle_kind"], "try_return_factory")
            self.assertEqual(by_line[first + 5]["callable_membership"], "unresolved")
            self.assertTrue(all(r["ownership"] == "unresolved" and
                                not r["new_registration_claim"] for r in rows))
            queries, _, _ = query_population(index, limit=None)
            ids = {r["query_id"] for r in rows}
            reports = {"baseline": {"queries": [q.__dict__ for q in queries if q.id in ids],
                       "backend_detail": {"lifecycle_bindings": rows,
                                          "class_collection_caller_witnesses": []}}}
            for backend in ("astroid", "pyright"):
                reports[backend] = {"observations": [
                    {"query_id": r["query_id"], "backend": backend,
                     "status": "local_declaration", "symbols": [],
                     "anchors": [r["declaration"]],
                     "reason": ("inferred_callee_not_runtime_dispatch" if backend == "astroid"
                                else "nonlocal_or_non_declaration_locations:0;hover:")}
                    for r in rows]}
            manifest = {"files": [{"path": "app.py", "sha256": rows[0]["source_sha256"]["app.py"]}]}
            result = annotate_lifecycle_bindings(reports, manifest)
            self.assertEqual(len(result["rows"]), 6)
            self.assertTrue(all(r["disposition"] == "project_scope_unresolved" and
                                r["ownership"] == "unresolved" for r in result["rows"]))
            self.assertFalse(result["score_eligible"])
            self.assertEqual(result["new_registration_claims"], 0)
            with self.assertRaisesRegex(ValueError, "source provenance"):
                annotate_lifecycle_bindings(reports, {"files": []})


    def test_wrapper_binding_contexts_preserve_distinct_callers_and_abstentions(self):
        source = """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, tools=None):
        self.tools = tools or []
        self.agent = Agent()
        for tool in self.tools:
            self.agent.tool(tool)
def first(): pass
def second(): pass
def a():
    return Wrapper([first])
def b():
    return Wrapper(tools=[second])
def invalid():
    return Wrapper([], [])
def expanded(args):
    return Wrapper(*args)
def default():
    return Wrapper()
def shadow(Wrapper):
    return Wrapper([])
"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text(source, encoding="utf-8")
            index = make_index(root)
            bindings = wrapper_bindings(index)
            self.assertEqual(len(bindings), 5)
            by_scope = {row["lexical_scope"][0]: row for row in bindings}
            self.assertNotEqual(by_scope["a"]["arguments"], by_scope["b"]["arguments"])
            self.assertEqual(by_scope["invalid"]["argument_shape"], "unresolved")
            self.assertEqual(by_scope["expanded"]["argument_shape"], "unresolved")
            self.assertEqual(by_scope["default"]["arguments"][0]["origin"], "definition")
            self.assertNotIn("shadow", by_scope)
            queries, _, _ = query_population(index, limit=None)
            qids = {row["query_id"] for row in bindings}
            queries = [q.__dict__ for q in queries if q.id in qids]
            project = {"source_associations": [{"source_path": "app.py", "scope_candidate": "."}]}
            reports = {"baseline": {"queries": queries, "backend_detail": {
                "wrapper_bindings": bindings, "class_collection_caller_witnesses": [],
                "cohort_diagnostics": {"project_dependency_evidence": project}}}}
            for backend in ("astroid", "pyright"):
                reports[backend] = {"observations": [
                    {"query_id": row["query_id"], "backend": backend,
                     "status": "local_declaration", "symbols": [],
                     "anchors": [dict(row["declaration"])],
                     "reason": ("inferred_callee_not_runtime_dispatch" if backend == "astroid"
                                else "nonlocal_or_non_declaration_locations:0;hover:")}
                    for row in bindings]}
            manifest = {"files": [{"path": "app.py", "sha256": bindings[0]["source_sha256"]["app.py"]}]}
            result = annotate_wrapper_bindings(reports, manifest)
            self.assertEqual(len(result["rows"]), 5)
            self.assertTrue(all(r["disposition"] == "same_scope_exact_declaration_agreement"
                                and r["dispatch"] == r["ownership"] == "unresolved"
                                for r in result["rows"]))
            self.assertFalse(result["score_eligible"])
            self.assertEqual(result["new_registration_claims"], 0)
            # Additional Pyright locations cannot be hidden by a matching anchor.
            reports["pyright"]["observations"][0]["reason"] = "nonlocal_or_non_declaration_locations:1;hover:"
            self.assertEqual(annotate_wrapper_bindings(reports, manifest)["rows"][0]["disposition"],
                             "unconfirmed_declaration")
            reports["pyright"]["observations"][0]["reason"] = "nonlocal_or_non_declaration_locations:0;hover:"
            reports["pyright"]["observations"][0]["anchors"][0]["line"] += 1
            self.assertEqual(annotate_wrapper_bindings(reports, manifest)["rows"][0]["disposition"],
                             "conflicting_declaration")
            project["source_associations"] = []
            self.assertTrue(all(r["disposition"] == "project_scope_unresolved"
                                for r in annotate_wrapper_bindings(reports, manifest)["rows"]))
            with self.assertRaisesRegex(ValueError, "source provenance"):
                annotate_wrapper_bindings(reports, {"files": []})


    def test_scoped_views_are_isolated_and_agreement_is_not_ownership(self):
        from horustrace.pydantic_sdk_contracts import _CONTRACTS
        from p1_sdk import SDK_PATH

        versions = ("fixture-a", "fixture-b")
        raw = {
            v: ("class Agent:\n    def __init__(self, model=None, *, " + keyword
                + "=None): ...\n    def tool(self, func=None, /): ...\n"
                  "    def tool_plain(self, func=None, /): ...\n").encode()
            for v, keyword in zip(versions, ("alpha", "beta"), strict=True)
        }
        contracts = {
            v: {"version": v, "source_commit": "fixture-" + v, "blob_sha": git_blob(raw[v]),
                "path": SDK_PATH, "constructor_signature": [2, 2],
                "tool_signature": [3, 3], "tool_plain_signature": [4, 4]}
            for v in versions
        }
        pins = {v: (c["source_commit"], c["blob_sha"], SDK_PATH, (2, 3, 4))
                for v, c in contracts.items()}
        with tempfile.TemporaryDirectory() as directory, patch.dict(
                RESEARCH_PINS, pins), patch.dict(_CONTRACTS, contracts):
            root = Path(directory) / "source"
            sdk = Path(directory) / "sdk"
            root.mkdir()
            sdk.mkdir()
            for v in versions:
                (sdk / (v + ".txt")).write_bytes(raw[v])
            for scope in ("a", "b", "outside"):
                (root / scope).mkdir()
                (root / scope / "app.py").write_text(
                    "from pydantic_ai import Agent\na = Agent()\n", encoding="utf-8")
            index = make_index(root)
            queries, _, _ = query_population(index, limit=None)
            project = {
                "scopes": [{"scope": scope, "lock_pair_contract": contracts[v]}
                           for scope, v in zip(("a", "b"), versions, strict=True)],
                "source_associations": [
                    {"source_path": scope + "/app.py", "scope_candidate": scope}
                    for scope in ("a", "b")],
            }
            shapes = {"constructors": [
                {"site": {"path": scope + "/app.py", "line": 2, "column": 5},
                 "scope": scope, "version": v, "contract": contracts[v]}
                for scope, v in zip(("a", "b"), versions, strict=True)]}
            plan = scoped_view_plan(index, queries, project, shapes, {"boundaries": ["unresolved"]})
            self.assertEqual([v["scope"] for v in plan["views"]], ["a", "b"])
            self.assertEqual([[f["path"] for f in v["source"]] for v in plan["views"]],
                             [["a/app.py"], ["b/app.py"]])
            reports = {"baseline": {"queries": [q.__dict__ for q in queries], "backend_detail": {
                "scoped_view_plan": plan, "cohort_diagnostics": {"project_dependency_evidence": project}}}}
            for backend in ("astroid", "pyright"):
                observations = run_scoped_views(backend, index, queries, plan, sdk)
                reports[backend] = {"backend_detail": {"scoped_view_plan": plan,
                                                       "scoped_view_observations": observations}}
                self.assertNotEqual(observations[0]["sdk_projection"]["projection_sha256"],
                                    observations[1]["sdk_projection"]["projection_sha256"])
            manifest = {"files": [f for v in plan["views"] for f in v["source"]]}
            result = compare_scoped_views(reports, manifest)
            self.assertEqual(len(result["observations"]), 2)
            self.assertTrue(all(r["disposition"] == "scoped_sdk_class_anchor_agreement"
                                for r in result["observations"]))
            self.assertTrue(all(r["ownership"] == "unresolved" for r in result["observations"]))
            self.assertEqual(result["new_registration_claims"], 0)
            self.assertFalse(result["score_eligible"])
            with self.assertRaisesRegex(ValueError, "source provenance"):
                compare_scoped_views(reports, {"files": []})
            self.assertFalse((root / "pydantic_ai").exists())


    def test_dependency_raw_hash_audit_preserves_decode_boundary(self):
        manifest = {"dependencies": [
            {"path": "requirements.txt", "sha256": "a" * 64},
            {"path": "poetry.lock", "sha256": "b" * 64},
        ]}
        raw = {"path": "requirements.txt", "sha256": "a" * 64,
               "decode_status": "utf8_decode_failed"}
        dependency = {
            "raw_file_evidence": [raw],
            "diagnostics": {"requirements.txt": "UnicodeDecodeError"},
            "selection": "unresolved", "contract": None,
            "declared_lock_version_candidate": None,
            "boundaries": ["dependency_parse_or_budget_boundary"],
        }
        result = audit_dependency_inputs(manifest, dependency)
        self.assertEqual(result["supported_raw_hashes_verified"], 1)
        self.assertEqual(result["unsupported_staged_files"], 1)
        self.assertEqual(result["utf8_decode_failures"], 1)
        for rows in ([], [raw, raw], [{**raw, "sha256": "c" * 64}]):
            with self.assertRaisesRegex(ValueError, "raw-byte provenance mismatch"):
                audit_dependency_inputs(manifest, {**dependency, "raw_file_evidence": rows})
        with self.assertRaisesRegex(ValueError, "decode diagnostic mismatch"):
            audit_dependency_inputs(manifest, {**dependency, "diagnostics": {}})
        with self.assertRaisesRegex(ValueError, "decode failure must remain unqualified"):
            audit_dependency_inputs(manifest, {**dependency, "contract": {"version": "1.70.0"}})

    def test_bom_decode_audit_rejects_unexpected_status_or_qualification(self):
        raw = {"path": "requirements.txt", "sha256": "a" * 64,
               "decode_status": "utf16le_bom_decoded"}
        manifest = {"dependencies": [{"path": raw["path"], "sha256": raw["sha256"]}]}
        dependency = {"raw_file_evidence": [raw], "diagnostics": {},
                      "selection": "unresolved", "contract": None,
                      "declared_lock_version_candidate": None, "boundaries": []}
        result = audit_dependency_inputs(manifest, dependency)
        self.assertEqual(result["utf16le_bom_decoded"], 1)
        self.assertEqual(result["utf8_decode_failures"], 0)
        with self.assertRaisesRegex(ValueError, "unexpected dependency decode status"):
            audit_dependency_inputs(manifest, {**dependency, "raw_file_evidence": [
                {**raw, "decode_status": "guess_decoded"}]})
        with self.assertRaisesRegex(ValueError, "decode failure must remain unqualified"):
            audit_dependency_inputs(manifest, {**dependency,
                "raw_file_evidence": [{**raw, "decode_status": "utf16le_bom_decode_failed"}],
                "diagnostics": {"requirements.txt": "UnicodeDecodeError"},
                "contract": {"version": "0.3.2"}})

    def test_expanded_pins_are_opt_in_and_version_exact(self):
        self.assertEqual(len(projection_pins()), 3)
        self.assertEqual(len(projection_pins(expand=True)), 13)
        self.assertFalse(set(PINS) & set(RESEARCH_PINS))
        raw = b"""class Agent:
    def __init__(self, model=None, *, result_type=str): ...
    def tool(self, func=None, /, *, retries=None): ...
    def tool_plain(self, func=None, /, *, retries=None): ...
"""
        version = "fixture-research"
        pin = ("fixture-commit", git_blob(raw), "pydantic_ai_slim/pydantic_ai/agent.py",
               (2, 3, 4))
        with tempfile.TemporaryDirectory() as directory, patch.dict(
                RESEARCH_PINS, {version: pin}):
            root = Path(directory)
            source, data = root / "source", root / "data"
            source.mkdir()
            data.mkdir()
            (data / (version + ".txt")).write_bytes(raw)
            dep = {"declared_lock_version_candidate": version, "boundaries": [],
                   "contract": None, "selection": "root_declaration_and_lock_candidate",
                   "installed_version": "not_verified",
                   "runtime_compatibility": "not_verified"}
            index = make_index(source)
            self.assertEqual(install_projection(source, index, dep, data)["status"],
                             "unresolved_version_contract")
            for changed in (
                {"selection": "unresolved"}, {"boundaries": ["unknown"]},
                {"installed_version": version},
                {"declared_lock_version_candidate": version + ".1"},
            ):
                self.assertEqual(install_projection(source, index, {**dep, **changed},
                                                    data, expand=True)["status"],
                                 "unresolved_version_contract")
            self.assertFalse((source / "pydantic_ai").exists())
            contract = {"version": version, "source_commit": pin[0], "blob_sha": pin[1],
                        "path": pin[2], "constructor_signature": [2, 2],
                        "tool_signature": [3, 3], "tool_plain_signature": [4, 4]}
            for malformed in ({"unreviewed": True}, {**contract, "blob_sha": "0"*40},
                              {**contract, "tool_signature": [4, 4]}):
                with self.assertRaisesRegex(ValueError, "differs from reviewed projection pin"):
                    install_projection(source, index, {**dep, "contract": malformed},
                                       data, expand=True)
            semantic = install_projection(source, index, {**dep, "contract": contract},
                                          data, expand=True)
            self.assertEqual(semantic["contract_basis"], "existing_reviewed_semantic_contract")
            (source / semantic["projection_path"]).unlink()
            (source / "pydantic_ai").rmdir()
            result = install_projection(source, index, dep, data, expand=True)
            self.assertEqual(result["status"], "projected")
            self.assertEqual(result["contract_basis"],
                             "research_signature_only_no_production_semantic_contract")
            self.assertEqual(result["upstream_path"], pin[2])
            self.assertIsNone(dep["contract"])
            stub = ast.parse((source / result["projection_path"]).read_text())
            self.assertEqual([a.arg for a in stub.body[1].body[0].args.kwonlyargs],
                             ["result_type"])
            self.assertEqual(install_projection(source, make_index(source), dep,
                                                data, expand=True)["status"],
                             "local_sdk_collision")
            with self.assertRaises(ValueError):
                projection(raw + b"\n", version, expand=True)

    def test_projection_rejects_overload_anchor(self):
        raw = b"""class Agent:
    def __init__(self): ...
    @overload
    def tool(self, func): ...
    def tool_plain(self, func): ...
"""
        with patch.dict(RESEARCH_PINS, {"fixture-overload": (
                "fixture-commit", git_blob(raw), "agent.py", (2, 4, 5))}):
            with self.assertRaisesRegex(ValueError, "implementation signature"):
                projection(raw, "fixture-overload", expand=True)


    def test_targeted_diagnostic_scope_and_dependency_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "dependency.py").write_text(
                "def number() -> int:\n    return 1\n", encoding="utf-8")
            (root / "target.py").write_text(
                "from dependency import number\n"
                "value: str = number()\n", encoding="utf-8")
            (root / "unrelated.py").write_text(
                "unrelated: int = 'bad'\n", encoding="utf-8")
            config(root)
            report, scope = pyright_diagnostics(root, ["target.py", "target.py"])
            self.assertEqual(scope["mode"], "query_files")
            self.assertEqual(scope["requested_files"], ["target.py"])
            self.assertEqual(scope["status"], "completed")
            self.assertEqual(report["summary"]["filesAnalyzed"], 1)
            self.assertTrue(report["generalDiagnostics"])
            self.assertTrue(all(Path(d["file"]).name == "target.py"
                                for d in report["generalDiagnostics"]))
            self.assertTrue(any(d.get("rule") == "reportAssignmentType"
                                for d in report["generalDiagnostics"]))
            empty, boundary = pyright_diagnostics(root, [])
            self.assertIsNone(empty)
            self.assertEqual(boundary["status"], "not_applicable_no_queries")
            with self.assertRaises(ValueError):
                pyright_diagnostics(root, ["../outside.py"])
            (root / "wild*.py").write_text("x = 1\n")
            with self.assertRaises(ValueError):
                pyright_diagnostics(root, ["wild*.py"])


    def test_full_population_and_no_accidental_scoring(self):
        cohort, ref = population_fixture()
        result = validate_population(cohort, ref)
        self.assertEqual(result["cases"], 34)
        self.assertEqual(result["coarse_scopes"], 510)
        self.assertFalse(result["score_eligible"])
        ref["scope_accountability"]["rows"][0]["score_eligible"] = True
        with self.assertRaises(ValueError):
            validate_population(cohort, ref)

    def test_pin_and_duplicate_scope_fail_closed(self):
        cohort, ref = population_fixture()
        ref["cases"][0]["source_sha"] = "1"*40
        with self.assertRaises(ValueError):
            validate_population(cohort, ref)
        cohort, ref = population_fixture()
        ref["scope_accountability"]["rows"][1]["scope_id"] = ref["scope_accountability"]["rows"][0]["scope_id"]
        with self.assertRaises(ValueError):
            validate_population(cohort, ref)

    def test_anchor_audit_keeps_exclusions_and_catches_corruption(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = b"def f():\n    pass\n"
            (root / "probe.py").write_bytes(raw)
            blob = git_blob(raw)
            manifest = {"files": [{"path": "probe.py", "git_blob": blob}]}
            ref = {
                "case_id": "rw-147", "review_status": "bounded", "scope": "fixture",
                "construct_status": {}, "complete": False,
                "nodes": [{"id": "a", "kind": "agent_definition", "evidence_ids": [0]},
                          {"id": "b", "kind": "local_tool", "evidence_ids": [1]}],
                "relationships": [{"id": "rel", "kind": "local_tool_binding",
                                   "from": "a", "to": "b", "evidence_ids": [0, 2]}],
                "claims": [],
                "source_evidence": [
                    {"path": "probe.py", "blob_sha": blob, "line_start": 1, "line_end": 2},
                    {"path": "notebook.ipynb", "cell": 0, "blob_sha": "0"*40,
                     "line_start": 1, "line_end": 2},
                    {"path": "unstaged.py", "blob_sha": "0"*40, "line_start": 1, "line_end": 2},
                ],
            }
            audit = audit_case(ref, manifest, root, [])
            self.assertFalse(audit["errors"])
            self.assertFalse(audit["score_eligible"])
            del ref["construct_status"]
            bounded = audit_case(ref, manifest, root, [])
            self.assertIsNone(bounded["construct_status"])
            self.assertEqual(bounded["construct_status_boundary"], "not_recorded_in_bounded_reference")
            self.assertFalse(bounded["score_eligible"])
            self.assertEqual(audit["anchor_occurrence_dispositions"], {
                "blob_and_line_bounds_verified": 2, "outside_python_file_scope": 1,
                "python_file_not_staged": 1,
            })
            ref["source_evidence"][0].update(line_start=None, line_end=None)
            whole = audit_case(ref, manifest, root, [])
            self.assertFalse(whole["errors"])
            self.assertEqual(whole["anchor_occurrence_dispositions"][
                "whole_file_blob_verified_no_line_anchor"], 2)
            ref["source_evidence"][0]["line_start"] = 1
            self.assertTrue(audit_case(ref, manifest, root, [])["errors"])
            ref["source_evidence"][0]["line_end"] = 100
            self.assertTrue(audit_case(ref, manifest, root, [])["errors"])
            ref["source_evidence"][0]["line_end"] = 2
            ref["relationships"][0]["to"] = "absent"
            self.assertTrue(audit_case(ref, manifest, root, [])["errors"])


if __name__ == "__main__":
    unittest.main()
