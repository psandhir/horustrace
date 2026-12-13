"""B17 preserves declared controls without granting authority."""
from copy import deepcopy

import pytest

from horustrace.wave_d_authority_candidate import assess_candidate_authority


def _candidate():
    return {
        "production_projection": False, "score_eligible": False, "authority_claims": 0,
        "semantic_discovery": {
            "entities": [
                {"entity_id": "a", "kind": "agent", "metadata": {"source_context": "test"}},
                {"entity_id": "t", "kind": "tool", "metadata": {}},
                {"entity_id": "s", "kind": "mcp_server", "metadata": {}},
            ],
            "bindings": [
                {"binding_id": "at", "source_id": "a", "target_id": "t",
                 "kind": "contains", "resolution": "partial",
                 "metadata": {"sdk_registration_contract": {
                     "version": "1.70.0", "argument_shape": "explicit_registration_shape_supported",
                     "controls": {"requires_approval": {"explicit": True, "literal": False,
                                                       "expression": "literal"},
                                  "prepare": {"explicit": True, "expression": "unresolved"}},
                 }, "effective_authority": "unresolved"}},
                {"binding_id": "st", "source_id": "s", "target_id": "t",
                 "kind": "exposes_tool", "resolution": "partial", "metadata": {}},
            ],
        },
    }


def test_declared_approval_is_not_effective_authority():
    candidate = _candidate()
    original = deepcopy(candidate)
    result = assess_candidate_authority(candidate)
    assert candidate == original
    assert result["summary"]["assessments"] == 1
    assert result["summary"]["skipped_non_owner_bindings"] == {"exposes_tool": 1}
    row = result["rows"][0]
    assert row["approval_literal_declaration"] is False
    assert row["availability_condition_unresolved"]
    assert row["source_context"] == "test"
    assert row["dimensions"]["approval"] == "partially_resolved"
    assert row["dimensions"]["availability"] == "unknown"
    assert row["runtime_effectiveness"] == "not_verified"
    assert row["effective_authority"] == "unresolved"
    assert row["control_assurance"]["runtime_approval_enforcement"] == "not_verified"
    assert result["authority_claims"] == 0


def test_unqualified_contract_and_dynamic_approval_remain_unknown():
    candidate = _candidate()
    contract = candidate["semantic_discovery"]["bindings"][0]["metadata"]["sdk_registration_contract"]
    contract["argument_shape"] = "version_contract_unresolved"
    result = assess_candidate_authority(candidate)
    assert result["rows"][0]["approval_literal_declaration"] is None
    assert result["rows"][0]["dimensions"]["approval"] == "unknown"


def test_duplicate_dangling_and_promoted_edges_fail_closed():
    candidate = _candidate()
    bindings = candidate["semantic_discovery"]["bindings"]
    bindings.append(deepcopy(bindings[0]))
    with pytest.raises(ValueError, match="duplicate"):
        assess_candidate_authority(candidate)
    bindings.pop()
    bindings[0]["target_id"] = "unknown"
    with pytest.raises(ValueError, match="dangling"):
        assess_candidate_authority(candidate)
    bindings[0]["target_id"] = "t"
    bindings[0]["kind"] = "agent_can_call"
    with pytest.raises(ValueError, match="callability"):
        assess_candidate_authority(candidate)
