from scripts.run_wave_d_pilot import (
    correspond,
    correspond_constructor_sites,
    correspond_factory_variants,
    correspond_registration_witnesses,
)


def test_correspondence_is_not_identity_equivalence(tmp_path):
    ref = {
        "nodes": [
            {"id": "template", "kind": "agent_definition", "evidence_ids": [0]},
            {"id": "notebook", "kind": "agent_definition", "evidence_ids": [1]},
            {"id": "variant", "kind": "agent_variant", "evidence_ids": [0]},
            {"id": "tool", "kind": "local_tool", "evidence_ids": [2]},
        ],
        "source_evidence": [
            {"path": "factory.py", "line_start": 4, "cell": None},
            {"path": "example.ipynb", "line_start": 4, "cell": 1},
            {"path": "tools.py", "line_start": 2, "cell": None},
        ],
    }
    nodes = [
        {"entity_id": name, "kind": "agent",
         "location": {"path": "app.py", "line": line},
         "metadata": {"constructor": "factory.py:4:5"}}
        for name, line in [("a", 1), ("b", 2)]
    ]
    nodes.append({"entity_id": "t", "kind": "tool",
                  "location": {"path": "tools.py", "line": 2}})
    result = correspond(ref, nodes, tmp_path, candidate=True)
    assert result["reference_anchor_population"] == 2
    assert result["mutually_unique_site_candidates"] == {"tool": "t"}
    assert result["ambiguous_reference_ids"] == ["template"]
    assert result["node_candidates"]["template"] == ["a", "b"]
    assert result["reference_excluded_by_kind_or_scope"] == {
        "agent_variant": 1, "non_python_or_notebook_agent_definition": 1,
    }


def test_baseline_absolute_paths_are_normalized(tmp_path):
    ref = {
        "nodes": [{"id": "a", "kind": "agent_definition", "evidence_ids": [0]}],
        "source_evidence": [{"path": "app.py", "line_start": 3, "cell": None}],
    }
    nodes = [
        {"id": "baseline", "kind": "agent",
         "location": {"path": str(tmp_path / "app.py"), "line": 3}},
        {"id": "external", "kind": "agent",
         "location": {"path": str(tmp_path.parent / "app.py"), "line": 3}},
    ]
    result = correspond(ref, nodes, tmp_path, candidate=False)
    assert result["mutually_unique_site_candidates"] == {"a": "baseline"}
    assert result["analysis_ids_without_site_candidate"] == ["external"]


def test_source_occurrences_are_separate_from_identity_matches():
    ref = {
        "nodes": [
            {"id": "definition", "kind": "agent_definition", "evidence_ids": [0]},
            {"id": "variant", "kind": "agent_variant", "evidence_ids": [0]},
        ],
        "source_evidence": [{"path": "factory.py", "line_start": 4, "cell": None}],
    }
    sites = [
        {"path": "factory.py", "line": 4, "column": 9, "source_context": "runtime",
         "binding_basis": "lexical_import_only_mutation_unresolved"},
        {"path": "tests/test_factory.py", "line": 5, "column": 2, "source_context": "test",
         "binding_basis": "resolved_source_declaration"},
    ]
    result = correspond_constructor_sites(ref, sites)
    assert result["matched_definition_count"] == 1
    assert result["reference_definition_population"] == 1
    assert result["candidates_by_reference_id"] == {"definition": [sites[0]]}
    assert result["source_occurrence_context_counts"] == {"runtime": 1, "test": 1}


def test_registration_requires_all_three_anchors_and_unique_matches():
    ref = {
        "nodes": [
            {"id": "agent", "kind": "agent_definition", "evidence_ids": [0]},
            {"id": "tool", "kind": "local_tool", "evidence_ids": [1]},
        ],
        "relationships": [
            {"id": "binding", "kind": "local_tool_binding", "from": "agent",
             "to": "tool", "evidence_ids": [2]},
        ],
        "source_evidence": [
            {"path": "factory.py", "line_start": 4, "cell": None},
            {"path": "tools.py", "line_start": 2, "cell": None},
            {"path": "factory.py", "line_start": 8, "cell": None},
        ],
    }
    witness = {
        "owner_site": "factory.py:4:5", "tool_definition_site": "tools.py:2:1",
        "registration_site": "factory.py:8:5", "source_context": "runtime",
    }
    wrong = {**witness, "registration_site": "factory.py:9:5"}
    result = correspond_registration_witnesses(ref, [witness, wrong])
    assert result["mutually_unique_edge_candidates"] == {"binding": 0}
    assert result["unmatched_witness_indices"] == [1]
    ambiguous = correspond_registration_witnesses(ref, [witness, witness])
    assert not ambiguous["mutually_unique_edge_candidates"]
    assert ambiguous["ambiguous_reference_edges"] == ["binding"]


def test_variant_correspondence_requires_independent_caller_and_template():
    ref = {
        "nodes": [
            {"id": "template", "kind": "agent_definition", "evidence_ids": [0]},
            {"id": "variant", "kind": "agent_variant", "evidence_ids": [1]},
            {"id": "tool", "kind": "local_tool", "evidence_ids": [2]},
        ],
        "relationships": [
            {"id": "v", "kind": "variant_of", "from": "variant",
             "to": "template", "evidence_ids": [1]},
            {"id": "b", "kind": "local_tool_binding", "from": "variant",
             "to": "tool", "evidence_ids": [3]},
        ],
        "source_evidence": [
            {"path": "factory.py", "line_start": 4, "cell": None},
            {"path": "app.py", "line_start": 3, "cell": None},
            {"path": "tools.py", "line_start": 2, "cell": None},
            {"path": "factory.py", "line_start": 5, "cell": None},
        ],
    }
    invocation = {"caller_site": "app.py:3:5", "template_site": "factory.py:4:9"}
    registration = {
        "invocation_index": 0, "tool_definition_site": "tools.py:2:1",
        "registration_site": "factory.py:5:5", "condition_status": "literal_branch_selected",
    }
    result = correspond_factory_variants(ref, [invocation], [registration])
    assert result["mutually_unique_variant_candidates"] == {"variant": 0}
    assert result["mutually_unique_variant_binding_candidates"] == {"b": 0}
    result = correspond_factory_variants(
        ref, [invocation], [{**registration, "condition_status": "literal_branch_excluded"}],
    )
    assert not result["mutually_unique_variant_binding_candidates"]
    assert result["literal_excluded_reference_edge_candidates"] == {"b": [0]}
    result = correspond_factory_variants(
        ref, [{**invocation, "caller_site": "wrong.py:3:5"}], [registration],
    )
    assert not result["mutually_unique_variant_candidates"]
    assert not result["mutually_unique_variant_binding_candidates"]


def test_exact_decorator_coordinate_reconciliation_preserves_strict_metric():
    ref = {
        "nodes": [
            {"id": "agent", "kind": "agent_definition", "evidence_ids": [0]},
            {"id": "tool", "kind": "local_tool", "evidence_ids": [1]},
        ],
        "relationships": [
            {"id": "binding", "kind": "local_tool_binding", "from": "agent",
             "to": "tool", "evidence_ids": [2]},
        ],
        "source_evidence": [
            {"path": "factory.py", "line_start": 4, "cell": None},
            {"path": "tools.py", "line_start": 2, "cell": None},
            {"path": "factory.py", "line_start": 8, "cell": None},
        ],
    }
    witness = {
        "owner_site": "factory.py:4:5", "tool_definition_site": "tools.py:7:1",
        "tool_decorator_sites": ["tools.py:2:2"],
        "registration_site": "factory.py:8:5", "source_context": "runtime",
    }
    assert not correspond_registration_witnesses(
        ref, [witness],
    )["mutually_unique_edge_candidates"]
    reconciled = correspond_registration_witnesses(ref, [witness], allow_decorator_anchors=True)
    assert reconciled["mutually_unique_edge_candidates"] == {"binding": 0}
    for wrong in [
        {**witness, "tool_decorator_sites": ["tools.py:3:2"]},
        {**witness, "registration_site": "factory.py:9:5"},
        {**witness, "owner_site": "factory.py:5:5"},
    ]:
        assert not correspond_registration_witnesses(
            ref, [wrong], allow_decorator_anchors=True,
        )["mutually_unique_edge_candidates"]


def test_variant_decorator_coordinate_never_resurrects_excluded_branch():
    ref = {
        "nodes": [
            {"id": "template", "kind": "agent_definition", "evidence_ids": [0]},
            {"id": "variant", "kind": "agent_variant", "evidence_ids": [1]},
            {"id": "tool", "kind": "local_tool", "evidence_ids": [2]},
        ],
        "relationships": [
            {"id": "v", "kind": "variant_of", "from": "variant",
             "to": "template", "evidence_ids": [1]},
            {"id": "b", "kind": "local_tool_binding", "from": "variant",
             "to": "tool", "evidence_ids": [3]},
        ],
        "source_evidence": [
            {"path": "factory.py", "line_start": 4, "cell": None},
            {"path": "app.py", "line_start": 3, "cell": None},
            {"path": "tools.py", "line_start": 2, "cell": None},
            {"path": "factory.py", "line_start": 5, "cell": None},
        ],
    }
    inv = {"caller_site": "app.py:3:5", "template_site": "factory.py:4:9"}
    row = {
        "invocation_index": 0, "tool_definition_site": "tools.py:7:1",
        "tool_decorator_sites": ["tools.py:2:2"], "registration_site": "factory.py:5:5",
        "condition_status": "literal_branch_excluded",
    }
    result = correspond_factory_variants(ref, [inv], [row], allow_decorator_anchors=True)
    assert not result["mutually_unique_variant_binding_candidates"]
    assert result["literal_excluded_reference_edge_candidates"] == {"b": [0]}
    positive = correspond_factory_variants(
        ref, [inv], [{**row, "condition_status": "literal_branch_selected"}],
        allow_decorator_anchors=True,
    )
    assert positive["mutually_unique_variant_binding_candidates"] == {"b": 0}
