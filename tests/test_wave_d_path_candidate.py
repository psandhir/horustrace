"""B18 path proposal checks do not manufacture security claims."""
import pytest

from horustrace.wave_d_path_candidate import assess_candidate_path


def _inputs():
    metadata = {"source_sha256": {"app.py": "a" * 64},
                "predicate_constraints": [{"context_id": "caller", "predicate_site": "app.py:2:1",
                                           "polarity": True}]}
    candidate = {
        "production_projection": False, "score_eligible": False, "authority_claims": 0,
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
