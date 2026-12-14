"""B18 path proposal checks do not manufacture security claims."""
import pytest

from horustrace.wave_d_path_candidate import assess_candidate_path, assess_candidate_paths


def _inputs():
    metadata = {"source_sha256": {"app.py": "a" * 64},
                "predicate_constraints": [{"context_id": "caller", "predicate_site": "app.py:2:1",
                                           "polarity": True}]}
    candidate = {
        "production_projection": False, "score_eligible": False, "authority_claims": 0,
        "source_sha256": {"app.py": "a" * 64},
        "semantic_discovery": {
            "entities": [{"entity_id": x} for x in ("a", "c", "s")],
            "bindings": [
                {"binding_id": "ac", "source_id": "a", "target_id": "c",
                 "kind": "agent_binds_client", "resolution": "partial", "metadata": metadata},
                {"binding_id": "cs", "source_id": "c", "target_id": "s",
                 "kind": "client_connects_to_server", "resolution": "partial",
                 "metadata": {"source_sha256": {"app.py": "a" * 64},
                              "predicate_constraints": [{"context_id": "caller",
                                  "predicate_site": "app.py:2:1", "polarity": False}]}},
            ],
        },
    }
    authority = {"authority_claims": 0, "production_projection": False, "score_eligible": False,
                 "rows": [{"binding_id": "ac", "canonical_agent_id": "a", "target_id": "c",
                           "source_sha256": metadata["source_sha256"],
                           "effective_authority": "unresolved",
                           "dimensions": {"availability": "unknown", "source_effects": "unknown"}}]}
    return candidate, authority


def test_same_context_opposite_conditions_block_path():
    candidate, authority = _inputs()
    result = assess_candidate_path(candidate, authority, ["ac", "cs"], basis="static_dataflow")
    assert result["condition_disposition"] == "contradictory"
    assert "contradictory_conditions" in result["blockers"]
    assert "authority_assessment_missing" in result["blockers"]
    assert not result["static_source_to_sink_established"]
    assert not result["authority_reachability_established"]
    assert result["attack_path_claims"] == result["findings_claims"] == 0


def test_distinct_contexts_not_treated_as_contradictory_or_proven():
    candidate, authority = _inputs()
    candidate["semantic_discovery"]["bindings"][1]["metadata"]["predicate_constraints"][0]["context_id"] = "other"
    result = assess_candidate_path(candidate, authority, ["ac", "cs"], basis="source_bound_ingress_authority")
    assert result["condition_disposition"] == "not_established"
    assert "contradictory_conditions" not in result["blockers"]
    assert not result["authority_reachability_established"]


def test_disconnected_chain_and_wrong_authority_owner_rejected():
    candidate, authority = _inputs()
    with pytest.raises(ValueError, match="discontinuous"):
        assess_candidate_path(candidate, authority, ["cs", "ac"], basis="static_dataflow")
    authority["rows"][0]["canonical_agent_id"] = "s"
    with pytest.raises(ValueError, match="endpoint mismatch"):
        assess_candidate_path(candidate, authority, ["ac"], basis="static_dataflow")


def test_integrated_typed_mcp_proposals_use_actual_owner_context():
    from horustrace.wave_d_authority_candidate import assess_candidate_authority

    candidate, _ = _inputs()
    graph = candidate["semantic_discovery"]
    graph["entities"] = [
        {"entity_id": "a", "kind": "agent", "metadata": {"source_context": "test", "call_context": ["test.py:1:1"]}},
        {"entity_id": "c", "kind": "mcp_client", "metadata": {}},
        {"entity_id": "s", "kind": "mcp_server", "metadata": {}},
        {"entity_id": "t", "kind": "tool", "metadata": {}},
    ]
    graph["bindings"].append({"binding_id": "st", "source_id": "s", "target_id": "t",
                              "kind": "exposes_tool", "resolution": "partial",
                              "metadata": {"source_sha256": {"app.py": "a" * 64}}})
    authority = assess_candidate_authority(candidate)
    result = assess_candidate_paths(candidate, authority)
    assert result["summary"]["proposal_kinds"] == {"mcp_source_composition": 1, "owner_binding": 1}
    chain = next(r for r in result["rows"] if r["proposal_kind"] == "mcp_source_composition")
    assert chain["binding_ids"] == ["ac", "cs", "st"]
    assert chain["call_context"] == ["test.py:1:1"]
    assert chain["source_context"] == "test"
    assert "provider_exposure_not_agent_callability" in chain["blockers"]
    assert "contradictory_conditions" in chain["blockers"]
    assert chain["disposition"] == "blocked_candidate"
    assert result["findings_claims"] == result["attack_path_claims"] == 0
    assert result == assess_candidate_paths(candidate, authority)
    authority["rows"][0]["call_context"] = ["wrong.py:1:1"]
    with pytest.raises(ValueError, match="context mismatch"):
        assess_candidate_paths(candidate, authority)
    authority["rows"][0]["call_context"] = ["test.py:1:1"]
    graph["bindings"][1]["metadata"]["source_sha256"] = {"app.py": "b" * 64}
    with pytest.raises(ValueError, match="provenance mismatch"):
        assess_candidate_paths(candidate, authority)


def test_path_budget_is_explicit(monkeypatch):
    from horustrace import wave_d_path_candidate as module
    candidate, authority = _inputs()
    candidate["semantic_discovery"]["entities"][0].update(kind="agent", metadata={})
    candidate["semantic_discovery"]["entities"][1].update(kind="mcp_client")
    candidate["semantic_discovery"]["entities"][2].update(kind="mcp_server")
    monkeypatch.setattr(module, "_MAX_PROPOSALS", 0)
    result = assess_candidate_paths(candidate, authority)
    assert result["summary"]["budget_exhausted"] is True
    assert result["rows"] == []
