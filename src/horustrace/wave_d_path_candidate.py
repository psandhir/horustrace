"""B18: validate candidate path proposals without creating findings or paths.

Reuse the established path-proof classification, but never accept a proof
label in place of exact source, feasibility, availability and authority evidence.
"""
from __future__ import annotations

from collections import Counter, defaultdict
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
        hashes = meta.get("source_sha256", {})
        if not hashes:
            blockers.add("source_provenance_unresolved")
        elif any(candidate.get("source_sha256", {}).get(p) != h for p, h in hashes.items()):
            raise ValueError("path source provenance mismatch")
        if meta.get("effective_authority") not in (None, "unresolved"):
            raise ValueError("unexpected authority promotion")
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
            owner = nodes[edge["source_id"]].get("metadata", {})
            if ("call_context" in row and row["call_context"] != owner.get("call_context", [])
                    or "source_context" in row and row["source_context"] != owner.get("source_context", "unknown")
                    or "owner_site" in row and row["owner_site"] != owner.get("constructor")):
                raise ValueError("authority assessment context mismatch")
            blockers.add("effective_authority_unresolved")
            if row.get("availability_condition_unresolved"):
                blockers.add("control_availability_unresolved")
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


# Bounded diagnostic proposals, not general graph traversal or security paths.
# Start from actual assessed owner bindings. Only expand the fixed typed MCP
# composition shape; never connect tools to other agents by a name or alias.
_MAX_PROPOSALS = 2000


def assess_candidate_paths(candidate: dict[str, Any], authority: dict[str, Any]) -> dict[str, Any]:
    graph = candidate["semantic_discovery"]
    nodes = {e["entity_id"]: e for e in graph["entities"]}
    edges = {b["binding_id"]: b for b in graph["bindings"]}
    if len(nodes) != len(graph["entities"]) or len(edges) != len(graph["bindings"]):
        raise ValueError("duplicate candidate identity")
    if any(b["source_id"] not in nodes or b["target_id"] not in nodes for b in edges.values()):
        raise ValueError("dangling candidate edge")
    if (candidate["production_projection"] or candidate["score_eligible"]
            or candidate["authority_claims"] or authority["authority_claims"]
            or authority["production_projection"] or authority["score_eligible"]):
        raise ValueError("expected quarantined inputs")
    outgoing = defaultdict(list)
    for edge in sorted(edges.values(), key=lambda b: b["binding_id"]):
        outgoing[(edge["source_id"], edge["kind"])].append(edge)
    rows = []
    truncated = False

    def emit(ids, owner, proposal_kind):
        nonlocal truncated
        if len(rows) >= _MAX_PROPOSALS:
            truncated = True
            return False
        result = assess_candidate_path(candidate, authority, ids, basis="source_candidate_composition")
        result.update(canonical_agent_id=owner["entity_id"],
                      source_context=owner["metadata"].get("source_context", "unknown"),
                      call_context=list(owner["metadata"].get("call_context", [])),
                      proposal_kind=proposal_kind)
        rows.append(result)
        return True

    def proposals():
        for row in sorted(authority["rows"], key=lambda r: r["binding_id"]):
            bid = row["binding_id"]
            edge = edges.get(bid)
            if edge is None or edge["source_id"] != row["canonical_agent_id"]:
                raise ValueError("unknown authority owner binding")
            owner = nodes[edge["source_id"]]
            if owner["kind"] != "agent":
                raise ValueError("non-agent authority owner")
            yield [bid], owner, "owner_binding"
            if edge["kind"] != "agent_binds_client" or nodes[edge["target_id"]]["kind"] != "mcp_client":
                continue
            for link in outgoing[(edge["target_id"], "client_connects_to_server")]:
                if nodes[link["target_id"]]["kind"] != "mcp_server":
                    continue
                for exposure in outgoing[(link["target_id"], "exposes_tool")]:
                    if nodes[exposure["target_id"]]["kind"] == "tool":
                        yield [bid, link["binding_id"], exposure["binding_id"]], owner, "mcp_source_composition"

    for ids, owner, kind in proposals():
        if not emit(ids, owner, kind):
            break
    return {
        "schema_version": 1, "rows": rows,
        "summary": {"proposals": len(rows), "budget": _MAX_PROPOSALS,
                    "budget_exhausted": truncated,
                    "proposal_kinds": dict(sorted(Counter(r["proposal_kind"] for r in rows).items())),
                    "source_roles": dict(sorted(Counter(r["source_context"] for r in rows).items())),
                    "blockers": dict(sorted(Counter(b for r in rows for b in r["blockers"]).items()))},
        "findings_claims": 0, "attack_path_claims": 0,
        "production_projection": False, "score_eligible": False,
    }
