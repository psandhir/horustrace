"""B18: validate candidate path proposals without creating findings or paths.

Reuse the established path-proof classification, but never accept a proof
label in place of exact source, feasibility, availability and authority evidence.
"""
from __future__ import annotations

from typing import Any

from horustrace.attack_path_proof import proof_for_path_basis


def assess_candidate_path(
    candidate: dict[str, Any], authority: dict[str, Any],
    binding_ids: list[str], *, basis: str,
) -> dict[str, Any]:
    """Assess one proposed ordered chain; no graph search or finding promotion.

    The current candidate lane has no established authority or runtime
    availability. A structurally valid chain therefore remains diagnostic.
    Conditions are scoped to exact source predicates and caller contexts;
    missing polarity or context is not silently interpreted as satisfiable.
    """
    if not binding_ids or len(set(binding_ids)) != len(binding_ids):
        raise ValueError("expected nonempty unique binding sequence")
    if (candidate["production_projection"] or candidate["score_eligible"]
            or candidate["authority_claims"] or authority["authority_claims"]
            or authority["production_projection"] or authority["score_eligible"]):
        raise ValueError("expected quarantined inputs")
    graph = candidate["semantic_discovery"]
    nodes = {e["entity_id"]: e for e in graph["entities"]}
    edges = {e["binding_id"]: e for e in graph["bindings"]}
    assessments = {r["binding_id"]: r for r in authority["rows"]}
    if (len(nodes) != len(graph["entities"]) or len(edges) != len(graph["bindings"])
            or len(assessments) != len(authority["rows"])):
        raise ValueError("duplicate evidence identity")
    for edge in edges.values():
        if edge["source_id"] not in nodes or edge["target_id"] not in nodes:
            raise ValueError("dangling candidate edge")
    blockers: set[str] = set()
    predicates: dict[tuple[str, str], bool] = {}
    previous = None
    for bid in binding_ids:
        edge = edges.get(bid)
        if edge is None:
            raise ValueError("unknown path binding")
        if previous is not None and previous != edge["source_id"]:
            raise ValueError("discontinuous path")
        previous = edge["target_id"]
        meta = edge["metadata"]
        if edge["kind"] == "agent_can_call":
            raise ValueError("unqualified callability in candidate path")
        if meta.get("condition_status") == "literal_branch_excluded":
            blockers.add("excluded_branch")
        if meta.get("condition_status") == "conditional_unresolved":
            blockers.add("condition_unresolved")
        # Existing condition sites identify branches, not predicate polarity.
        # Accept only explicit same-context predicate constraints; they are
        # diagnostic and do not by themselves establish joint feasibility.
        constraints = meta.get("predicate_constraints", [])
        if meta.get("conditions") and not constraints:
            blockers.add("condition_polarity_unresolved")
        for condition in constraints:
            context, site, polarity = (condition.get("context_id"),
                                       condition.get("predicate_site"),
                                       condition.get("polarity"))
            if not context or not site or not isinstance(polarity, bool):
                blockers.add("condition_unresolved")
                continue
            key = (context, site)
            if key in predicates and predicates[key] is not polarity:
                blockers.add("contradictory_conditions")
            predicates[key] = polarity
        if not meta.get("source_sha256"):
            blockers.add("source_provenance_unresolved")
        if edge["resolution"] != "proven":
            blockers.add("source_relationship_partial")
        if edge["kind"] == "exposes_tool":
            blockers.add("provider_exposure_not_agent_callability")
        row = assessments.get(bid)
        if row is None:
            blockers.add("authority_assessment_missing")
        else:
            if (row["canonical_agent_id"] != edge["source_id"]
                    or row["target_id"] != edge["target_id"]):
                raise ValueError("authority assessment endpoint mismatch")
            if (row.get("source_sha256", {}) != meta.get("source_sha256", {})):
                raise ValueError("authority assessment provenance mismatch")
            if row.get("effective_authority") != "unresolved":
                raise ValueError("unexpected authority promotion")
            blockers.add("effective_authority_unresolved")
            if row["dimensions"].get("availability") != "resolved":
                blockers.add("availability_unresolved")
            if row["dimensions"].get("source_effects") != "resolved":
                blockers.add("effects_unresolved")
    # The label from the legacy proof classifier is an input classification,
    # not an established proof for this candidate sequence.
    legacy = proof_for_path_basis(basis)
    blockers.add("candidate_lane_not_promotable")
    return {
        "binding_ids": list(binding_ids), "proposed_basis": basis,
        "basis_category": legacy["category"],
        "disposition": "blocked_candidate",
        "condition_disposition": ("contradictory" if "contradictory_conditions" in blockers
                                  or "excluded_branch" in blockers else "not_established"),
        "blockers": sorted(blockers),
        "static_source_to_sink_established": False,
        "authority_reachability_established": False,
        "runtime_exploitability": "not_verified",
        "findings_claims": 0, "attack_path_claims": 0,
        "score_eligible": False, "production_projection": False,
    }
