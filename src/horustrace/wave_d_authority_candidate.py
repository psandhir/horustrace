"""B17: candidate authority assessment over existing SemanticDiscovery evidence.

This sidecar reuses the effective-authority control and resolution vocabulary.
It never projects a source registration or MCP exposure into effective authority.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from horustrace.effective_authority import _control_assurance, _resolution_status

_OWNER_RELATIONS = {
    "contains": "tool",
    "invokes": "tool",
    "agent_binds_client": "mcp_client",
    "binds_mcp": "mcp_server",
    "delegates_to": "agent",
}


def assess_candidate_authority(candidate: dict[str, Any]) -> dict[str, Any]:
    """Partition source-backed ownership, control declarations and unknown effects.

    Every row is an assessment of an existing binding, never an authority edge.
    Provider exposure alone is not an agent relationship. A literal approval
    declaration is preserved without inferring enforcement or availability.
    """
    if (candidate["production_projection"] or candidate["score_eligible"]
            or candidate["authority_claims"]):
        raise ValueError("expected quarantined candidate")
    graph = candidate["semantic_discovery"]
    entities = {e["entity_id"]: e for e in graph["entities"]}
    if len(entities) != len(graph["entities"]):
        raise ValueError("duplicate candidate entity")
    seen = set()
    rows = []
    skipped = Counter()
    for binding in sorted(graph["bindings"], key=lambda b: b["binding_id"]):
        bid = binding["binding_id"]
        if bid in seen:
            raise ValueError("duplicate candidate binding")
        seen.add(bid)
        source = entities.get(binding["source_id"])
        target = entities.get(binding["target_id"])
        if source is None or target is None:
            raise ValueError("dangling candidate binding")
        kind = binding["kind"]
        if kind == "agent_can_call":
            raise ValueError("source candidate cannot assert callability")
        if source["kind"] != "agent" or _OWNER_RELATIONS.get(kind) != target["kind"]:
            skipped[kind] += 1
            continue
        meta = binding["metadata"]
        if meta.get("effective_authority") not in (None, "unresolved"):
            raise ValueError("unexpected authority promotion")
        contract = meta.get("sdk_registration_contract") or {}
        controls = contract.get("controls") or {}
        approval = controls.get("requires_approval") or {}
        supported = (
            contract.get("argument_shape") == "explicit_registration_shape_supported"
            and bool(contract.get("version"))
        )
        literal = approval.get("literal")
        declared = (literal if supported and approval.get("explicit") is True
                    and approval.get("expression") == "literal"
                    and isinstance(literal, bool) else None)
        wrapper_options = set(meta.get("wrapper_options", []))
        control_names = sorted(set(controls) | wrapper_options)
        conditional = ("prepare" in control_names or "defer_loading" in control_names
                       or ("requires_approval" in control_names and declared is None))
        assurance = _control_assurance(
            approval=declared, guardrails=False,
            conditional_approval="requires_approval" in control_names and declared is None,
        )
        # The existing helper's False means no declaration supplied. Keep
        # the candidate interpretation explicit: absence is not no guardrail.
        dimensions = {
            "target": "resolved",
            "capabilities": "unknown",
            "identity": "unknown",
            "approval": "partially_resolved" if declared is not None else "unknown",
            "resources": "unknown",
            "destinations": "unknown",
            "availability": "unknown",
            "source_effects": "unknown",
            "reachability": "unknown",
        }
        unresolved = sorted(k for k, v in dimensions.items() if v != "resolved")
        rows.append({
            "binding_id": bid, "canonical_agent_id": source["entity_id"],
            "target_id": target["entity_id"], "target_kind": target["kind"],
            "source_context": source["metadata"].get("source_context", "unknown"),
            "binding_kind": kind, "source_resolution": binding["resolution"],
            "condition_status": meta.get("condition_status", "unresolved"),
            "condition_sites": list(meta.get("conditions", [])),
            "availability_condition_unresolved": conditional,
            "control_options": control_names,
            "approval_literal_declaration": declared,
            "control_assurance": assurance,
            "guardrail_evidence": "unresolved",
            "sdk_registration_version": contract.get("version") if supported else None,
            "dimensions": dimensions, "unresolved": unresolved,
            "resolution": _resolution_status(unresolved, dimensions),
            "source_sha256": dict(meta.get("source_sha256", {})),
            "effective_authority": "unresolved",
            "runtime_effectiveness": "not_verified",
        })
    return {
        "schema_version": 1, "rows": rows,
        "summary": {"assessments": len(rows), "skipped_non_owner_bindings": dict(sorted(skipped.items())),
                    "declared_approval_literals": sum(r["approval_literal_declaration"] is not None
                                                     for r in rows)},
        "authority_claims": 0, "production_projection": False, "score_eligible": False,
    }
