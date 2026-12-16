"""Opt-in comparison of repository observations and declared agent intent.

No manifest-derived object is merged into the graph used here. Explicit source
selectors are matched one-to-one; unique logical names are only a provisional
legacy fallback. Ambiguous owners never share a contract.
"""
from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from horustrace.authority_contract import evaluate_relationship
from horustrace.effective_authority import (
    EffectiveAuthorityRelationship,
    _agent_instance_key,
    effective_authority_relationships,
)
from horustrace.manifest_repository_inventory import repository_inventory_report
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


def _selector_matches(agent: Agent, selector: dict, root: Path) -> bool:
    location = _location(agent.location, root)
    if location is None:
        return False
    if any(location.get(key) != value for key, value in selector.items()
           if key != "canonical_agent_id"):
        return False
    return (
        "canonical_agent_id" not in selector
        or agent.metadata.get("canonical_agent_id") == selector["canonical_agent_id"]
    )


def _relationship_location(relationship: EffectiveAuthorityRelationship, root: Path) -> dict | None:
    loc = relationship.location
    if not loc or not loc.get("path"):
        return None
    return _location(
        SourceLocation(Path(loc["path"]), loc.get("line", 1), loc.get("column", 1)),
        root,
    )


def _typed_relationships(
    relationships: list[EffectiveAuthorityRelationship], observed: Graph, root: Path,
) -> list[dict[str, Any]]:
    """Project only existing authority evidence; bindings are not runtime calls."""
    rows = []
    for rel in relationships:
        location = _relationship_location(rel, root)
        row = {
            "relationship_id": rel.relationship_id,
            "kind": rel.target_kind,
            "target": rel.target_name,
            "observed": location,
            "resolution": "resolved" if (
                location is not None and rel.dimensions.get("target") == "resolved"
            ) else "unresolved",
        }
        boundary = rel.semantics.get("delegation_boundary")
        if rel.target_kind == "skill_catalogue":
            row["resolution"] = "unresolved"
        if rel.target_kind != "delegation":
            rows.append(row)
        if rel.target_kind == "delegation" or isinstance(boundary, dict):
            boundary = boundary or {}
            key = boundary.get("agent_instance_key")
            targets = [
                a for a in observed.agents
                if key and _agent_instance_key(a) == key
            ]
            target = targets[0] if len(targets) == 1 else None
            target_location = _location(target.location, root) if target else None
            rows.append({
                **row,
                "kind": "delegation",
                "target": boundary.get("target_reference") or "<unresolved-delegation>",
                "target_source": target_location,
                "target_canonical_agent_id": (
                    target.metadata.get("canonical_agent_id") if target else None
                ),
                "resolution": "resolved" if (
                    location is not None and target_location is not None
                    and boundary.get("resolution") == "unique_agent"
                ) else "unresolved",
            })
    return rows


def _target_selector_matches(row: dict, selector: dict) -> bool:
    location = row.get("target_source") or {}
    return all(
        (row.get("target_canonical_agent_id") if key == "canonical_agent_id"
         else location.get(key)) == value
        for key, value in selector.items()
    )


def _relationship_checks(
    declared: Agent, rows: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Match typed target declarations bidirectionally, without greedy assignment."""
    claims = declared.metadata.get("manifest_relationships")
    if claims is None:
        return []
    hits = [
        [
            i for i, row in enumerate(rows)
            if row["kind"] == claim["kind"] and row["target"] == claim["target"]
            and (
                "source" not in claim or _target_selector_matches(row, claim["source"])
            )
        ]
        for claim in claims
    ]
    counts: dict[int, int] = defaultdict(int)
    for candidates in hits:
        for index in candidates:
            counts[index] += 1
    checks = []
    for claim, candidates in zip(claims, hits, strict=True):
        if not candidates:
            status = "declared_relationship_not_observed"
        elif len(candidates) != 1 or counts[candidates[0]] != 1:
            status = "ambiguous_relationship_match"
        elif rows[candidates[0]]["resolution"] != "resolved":
            status = "relationship_target_unresolved"
        else:
            status = "matched"
        checks.append({
            "status": status, "declared": claim,
            "observed": [rows[i] for i in candidates],
        })
    for i, row in enumerate(rows):
        if not counts[i]:
            checks.append({
                "status": "relationship_not_declared", "declared": None,
                "observed": [row],
            })
    return checks


def _tool_policy_checks(declared: Agent, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    policy = declared.metadata.get("manifest_tool_policy")
    if policy is None:
        return []
    checks = []
    for row in rows:
        if row["kind"] != "tool":
            continue
        name = row["target"]
        if name in policy.get("deny", []):
            status = "tool_explicitly_denied"
        elif "allow" in policy and name not in policy["allow"]:
            status = "tool_not_allowed"
        elif row["resolution"] != "resolved":
            status = "tool_policy_target_unresolved"
        else:
            status = "not_disallowed"
        checks.append({"status": status, "observed": row})
    return checks


def build_manifest_conformance(
    observed: Graph, manifests: list[tuple[Path, Graph]], root: Path,
    *, strict: bool = False,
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
    relationship_assessments: list[dict[str, Any]] = []
    relationships = effective_authority_relationships(observed)

    def issue(reason: str, **details: Any) -> None:
        issues.append({"reason": reason, **details})

    if not manifests:
        issue("manifest_missing")
    if manifests and not declared:
        issue("manifest_agent_inventory_empty")
    if observed.coverage.incomplete:
        issue("source_analysis_incomplete")
    pairs: list[tuple[Agent, Agent, str]] = []
    for name in sorted(actual.keys() | declared.keys()):
        source = actual.get(name, [])
        intent = declared.get(name, [])
        # Without any declarations there is no matching ambiguity: every
        # observed source instance is undeclared, including repeated names.
        if not intent:
            for a in source:
                issue(
                    "agent_not_declared", agent=name,
                    observed=_location(a.location, root),
                )
            continue
        selectors = [d.metadata.get("manifest_source_selector") for d in intent]
        qualified = all(isinstance(s, dict) for s in selectors)
        if not qualified:
            if len(source) > 1 or len(intent) > 1:
                issue(
                    "ambiguous_agent_match", agent=name,
                    observed=[_location(a.location, root) for a in source],
                    declared=[_location(a.location, root) for a in intent],
                )
            elif not source:
                issue(
                    "declared_agent_not_observed", agent=name,
                    declared=_location(intent[0].location, root),
                )
            else:
                pairs.append((source[0], intent[0], "unique_logical_name"))
            continue

        # Resolve each selector against the entire same-name source population.
        # Do not greedily assign declarations or permit overlapping selectors.
        hits = [
            [a for a in source if _selector_matches(a, selector, root)]
            for selector in selectors
        ]
        claim_counts: dict[int, int] = defaultdict(int)
        for candidates in hits:
            for a in candidates:
                claim_counts[id(a)] += 1
        for d, selector, candidates in zip(intent, selectors, hits, strict=True):
            details = {
                "agent": name, "source_selector": selector,
                "declared": _location(d.location, root),
                "observed": [_location(a.location, root) for a in candidates],
            }
            if not candidates:
                issue("declared_agent_not_observed", **details)
            elif len(candidates) != 1 or claim_counts[id(candidates[0])] != 1:
                issue("ambiguous_agent_match", **details)
            else:
                pairs.append((candidates[0], d, "source_qualified"))
        for a in source:
            if not claim_counts[id(a)]:
                issue(
                    "agent_not_declared", agent=name,
                    observed=_location(a.location, root),
                )

    owner_counts: dict[str, int] = defaultdict(int)
    canonical_counts: dict[str, int] = defaultdict(int)
    for a in observed.agents:
        owner_counts[_agent_instance_key(a)] += 1
        canonical = a.metadata.get("canonical_agent_id")
        if isinstance(canonical, str) and canonical:
            canonical_counts[canonical] += 1

    for a, d, basis in pairs:
        name = a.name
        location = _location(a.location, root)
        if location is None:
            issue("agent_source_unresolved", agent=name)
            continue
        owner = _agent_instance_key(a)
        canonical = a.metadata.get("canonical_agent_id")
        if owner_counts[owner] != 1 or (
            isinstance(canonical, str) and canonical and canonical_counts[canonical] != 1
        ):
            issue("ambiguous_authority_owner", agent=name, observed=location)
            continue
        matches.append({
            "agent": name, "match_basis": basis,
            "canonical_agent_id": canonical,
            "observed": location,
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
        # Reuse the owner join established by MC02. Do not match by display name.
        agent_relationships = [
            r for r in relationships
            if r.agent_instance_key == owner and r.agent == name
            and (not r.canonical_agent_id or r.canonical_agent_id == canonical)
        ]
        typed_rows = _typed_relationships(agent_relationships, observed, root)
        relationship_checks = _relationship_checks(d, typed_rows)
        tool_checks = _tool_policy_checks(d, typed_rows)
        relationship_assessments.append({
            "agent": name, "canonical_agent_id": canonical,
            "observed_agent": location,
            "relationship_scope": (
                "explicit" if "manifest_relationships" in d.metadata else "not_declared"
            ),
            "tool_policy_scope": (
                "explicit" if "manifest_tool_policy" in d.metadata else "not_declared"
            ),
            "observed_relationships": typed_rows,
            "relationship_checks": relationship_checks,
            "tool_policy_checks": tool_checks,
        })
        for check in relationship_checks + tool_checks:
            if check["status"] not in {"matched", "not_disallowed"}:
                issue(check["status"], agent=name, observed_agent=location, check=check)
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
        for r in relationships:
            if (
                r.agent_instance_key == owner and r.agent == name
                and r.canonical_agent_id and r.canonical_agent_id != canonical
            ):
                issue("authority_owner_unresolved", agent=name, observed=location)
        if not agent_relationships:
            issue("authority_relationships_not_observed", agent=name)
        for relationship in agent_relationships:
            for result in evaluate_relationship(relationship, contract):
                contract_results.append({
                    **result.as_dict(), "canonical_agent_id": canonical,
                    "observed_agent": location,
                })
                issue(
                    "authority_" + result.status, agent=name,
                    result_id=result.result_id, observed_agent=location,
                )

    repository_report = repository_inventory_report(observed, manifests, root)
    if strict:
        # Missing declarations must not silently narrow the assessed scope.
        for _, intent in manifests:
            for agent in intent.agents:
                details = {"agent": agent.name, "declared": _location(agent.location, root)}
                # The independent conformance evaluator must not silently
                # drop legacy overlay policy constraints in governed scans.
                legacy_policy = agent.policy
                unsupported = [
                    field for field in (
                        "required_capabilities", "denied_capabilities", "required_skills",
                        "allowed_skills", "denied_skills", "allowed_resources",
                        "allowed_destinations", "require_approval_for",
                        "max_privileged_capabilities",
                    )
                    if (getattr(legacy_policy, field) is not None
                        if field == "max_privileged_capabilities"
                        else bool(getattr(legacy_policy, field)))
                ]
                if unsupported:
                    issue("legacy_policy_constraints_not_assessed", fields=unsupported, **details)
                for field, reason in (
                    ("manifest_source_selector", "agent_source_selector_missing"),
                    ("manifest_relationships", "agent_relationship_inventory_missing"),
                    ("manifest_tool_policy", "agent_tool_policy_missing"),
                ):
                    if field not in agent.metadata:
                        issue(reason, **details)
        for field in ("component_scope", "mcp_link_scope", "adg_edge_scope"):
            if repository_report[field] != "explicit":
                issue("repository_inventory_scope_missing", scope=field)
        # The legacy identity name join does not replace a source-qualified
        # repository identity declaration with explicit IAM scope.
        for check in repository_report["checks"]:
            claim = check.get("declared")
            if (
                check["status"] == "matched" and isinstance(claim, dict)
                and claim.get("kind") == "global_identity"
            ):
                required = {"provider", "roles", "permissions", "oauth_scopes"}
                missing = sorted(required - set(claim.get("iam", {})))
                if missing:
                    issue("global_identity_iam_scope_missing", identity=claim["name"],
                          source=claim["source"], fields=missing)
        # A positive call-site witness is not a complete dynamic call inventory.
        if (
            (any(a.mcp_servers for a in observed.agents) or observed.unresolved_mcp_references)
            and not repository_report["mcp_agent_call_completeness_verified"]
        ):
            issue("mcp_agent_call_coverage_unresolved")

    for check in repository_report["checks"]:
        if check["status"] != "matched":
            issue(check["status"], check=check)

    return {
        "schema_version": 1,
        "coverage_profile": "strict" if strict else "declared_scopes_only",
        "status": "review_required" if issues else "no_detected_discrepancies",
        "runtime_effectiveness": "not_verified",
        "source_completeness_certified": False,
        "match_basis": "source_selector_or_unique_logical_name",
        "manifest_files": sorted(
            path.resolve().relative_to(root.resolve()).as_posix()
            for path, _ in manifests
        ),
        "summary": {
            "observed_agents": len(observed.agents),
            "declared_agents": sum(len(items) for items in declared.values()),
            "provisional_agent_matches": sum(
                m["match_basis"] == "unique_logical_name" for m in matches
            ),
            "source_qualified_agent_matches": sum(
                m["match_basis"] == "source_qualified" for m in matches
            ),
            "issues": len(issues),
            "authority_violations": sum(
                item["status"] == "violation" for item in contract_results
            ),
            "authority_unresolved": sum(
                item["status"] == "unresolved" for item in contract_results
            ),
        },
        "agent_matches": matches,
        "relationship_assessments": relationship_assessments,
        "relationship_scope": "effective_authority_bindings_not_runtime_calls",
        "repository_inventory": repository_report,
        "repository_scope_not_assessed": {} if (
            repository_report["component_scope"] == "explicit"
        ) else {
            "global_identities": len(observed.identities),
            "unbound_tools": len(observed.unbound_tools),
            "unbound_skills": len(observed.unbound_skills),
            "unbound_mcp_servers": len(observed.unbound_mcp_servers),
            "unresolved_mcp_references": len(observed.unresolved_mcp_references),
        },
        "issues": issues,
        "authority_results": contract_results,
    }
