"""Opt-in comparison of repository observations and declared agent intent.

No manifest-derived object is merged into the graph used here. Names are a
provisional matching key, never a proof of source identity. Ambiguous matches
remain blocked until source-qualified matching is available.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from horustrace.authority_contract import evaluate_relationship
from horustrace.effective_authority import effective_authority_relationships
from horustrace.models import Agent, Graph, SourceLocation

# Explicit v1 inventory fields. Skills are constrained by policy, but there is
# no separate declared Skill inventory in v1.
_INVENTORY = (
    ("tools", "name"),
    ("mcp_servers", "name"),
    ("identities", "name"),
    ("data_sources", "name"),
    ("inputs", "name"),
    ("network", "target"),
)


def _location(location: SourceLocation | None, root: Path) -> dict | None:
    if location is None:
        return None
    path = location.path.resolve()
    try:
        relative = path.relative_to(root.resolve()).as_posix()
    except ValueError:
        # External evidence is not a repository-local source selector.
        return None
    return {"path": relative, "line": location.line, "column": location.column}


def _index(agents: list[Agent]) -> dict[str, list[Agent]]:
    indexed: dict[str, list[Agent]] = defaultdict(list)
    for agent in agents:
        indexed[agent.name].append(agent)
    return indexed


def build_manifest_conformance(
    observed: Graph, manifests: list[tuple[Path, Graph]], root: Path,
) -> dict[str, Any]:
    """Reconcile independently collected source and declaration graphs.

    A clean report means no discrepancies were detected in supported evidence;
    it is not a completeness or runtime compliance certification.
    """
    actual = _index(observed.agents)
    declared = _index([agent for _, graph in manifests for agent in graph.agents])
    issues: list[dict[str, Any]] = []
    matches: list[dict[str, Any]] = []
    contract_results: list[dict[str, Any]] = []
    relationships = effective_authority_relationships(observed)

    def issue(reason: str, **details: Any) -> None:
        issues.append({"reason": reason, **details})

    if not manifests:
        issue("manifest_missing")
    if manifests and not declared:
        issue("manifest_agent_inventory_empty")
    if observed.coverage.incomplete:
        issue("source_analysis_incomplete")
    for name in sorted(actual.keys() | declared.keys()):
        source = actual.get(name, [])
        intent = declared.get(name, [])
        if len(source) > 1 or len(intent) > 1:
            issue(
                "ambiguous_agent_match", agent=name,
                observed=[_location(a.location, root) for a in source],
                declared=[_location(a.location, root) for a in intent],
            )
            continue
        if not source:
            issue(
                "declared_agent_not_observed", agent=name,
                declared=_location(intent[0].location, root),
            )
            continue
        if not intent:
            issue(
                "agent_not_declared", agent=name,
                observed=_location(source[0].location, root),
            )
            continue
        a, d = source[0], intent[0]
        if _location(a.location, root) is None:
            issue("agent_source_unresolved", agent=name)
            continue
        matches.append({
            "agent": name, "match_basis": "unique_logical_name",
            "observed": _location(a.location, root),
            "declared": _location(d.location, root),
        })
        for field, key in _INVENTORY:
            left: dict[str, list] = defaultdict(list)
            right: dict[str, list] = defaultdict(list)
            for component in getattr(a, field):
                left[getattr(component, key)].append(component)
            for component in getattr(d, field):
                right[getattr(component, key)].append(component)
            for label in sorted(left.keys() | right.keys()):
                evidence = left.get(label, [])
                claims = right.get(label, [])
                details = {
                    "agent": name, "component_kind": field, "component": label,
                    "observed": [_location(x.location, root) for x in evidence],
                    "declared": [_location(x.location, root) for x in claims],
                }
                if len(evidence) > 1 or len(claims) > 1:
                    issue("ambiguous_component_match", **details)
                elif not claims:
                    issue("component_not_declared", **details)
                elif not evidence:
                    issue("declared_component_not_observed", **details)
                elif _location(evidence[0].location, root) is None:
                    issue("component_source_unresolved", **details)
        contract = d.policy.authority
        if contract is None:
            issue("authority_contract_missing", agent=name)
            continue
        if not (
            any(contract.allow.as_dict().values())
            or any(contract.deny.as_dict().values())
            or contract.require_approval_for
            or any(item.allowed_tools or item.denied_tools for item in contract.mcp_tools)
        ):
            issue("authority_contract_empty", agent=name)
        # Evaluate only observed relationships. Never copy the declared policy,
        # tool approval, roles or permissions into the source graph.
        agent_relationships = [r for r in relationships if r.agent == name]
        if not agent_relationships:
            issue("authority_relationships_not_observed", agent=name)
        for relationship in agent_relationships:
            for result in evaluate_relationship(relationship, contract):
                contract_results.append(result.as_dict())
                issue(
                    "authority_" + result.status, agent=name,
                    result_id=result.result_id,
                )

    return {
        "schema_version": 1,
        "status": "review_required" if issues else "no_detected_discrepancies",
        "runtime_effectiveness": "not_verified",
        "source_completeness_certified": False,
        "match_basis": "unique_logical_name_only",
        "manifest_files": sorted(
            path.resolve().relative_to(root.resolve()).as_posix()
            for path, _ in manifests
        ),
        "summary": {
            "observed_agents": len(observed.agents),
            "declared_agents": sum(len(items) for items in declared.values()),
            "provisional_agent_matches": len(matches),
            "issues": len(issues),
            "authority_violations": sum(
                item["status"] == "violation" for item in contract_results
            ),
            "authority_unresolved": sum(
                item["status"] == "unresolved" for item in contract_results
            ),
        },
        "agent_matches": matches,
        "issues": issues,
        "authority_results": contract_results,
    }
