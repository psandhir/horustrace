from scripts.run_wave_d_pilot import correspond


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
