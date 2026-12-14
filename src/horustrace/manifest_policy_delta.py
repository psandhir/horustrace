"""Revision-local manifest intent delta; never overlay declarations on source."""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from horustrace.authority_policy_delta import compare_contract_constraints
from horustrace.models import Agent, Graph


def _key(agent: Agent) -> tuple[str, str]:
    selector = agent.metadata.get("manifest_source_selector")
    return agent.name, json.dumps(selector, sort_keys=True, separators=(",", ":"))


def _agents(manifests: list[tuple[Path, Graph]]) -> dict[tuple[str, str], list[Agent]]:
    result = defaultdict(list)
    for _, graph in manifests:
        for agent in graph.agents:
            result[_key(agent)].append(agent)
    return result


def _contract(agent: Agent) -> dict | None:
    if agent.policy.authority is None:
        return None
    return {
        key: value for key, value in agent.policy.authority.as_dict().items()
        if key not in {"location", "clause_locations"}
    }


def _counts(rows: list) -> Counter:
    return Counter(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in rows)


def _repo_scopes(manifests: list[tuple[Path, Graph]]) -> dict[str, list]:
    result = {}
    for _, graph in manifests:
        for field, rows in (graph.manifest_repository_inventory or {}).items():
            result.setdefault(field, []).extend(rows)
    return result


def compare_manifest_intent(
    base: list[tuple[Path, Graph]], base_root: Path,
    head: list[tuple[Path, Graph]], head_root: Path,
) -> dict[str, Any]:
    """Compare exact source-qualified declarations; unknown changes require review.

    A moved selector is a removal/addition, never assumed to be the same
    identity. Reuse the existing contract comparator only on unique pairs.
    Pattern containment and omitted dimensions are not certified; any
    unclassified contract change remains review-required.
    """
    changes = []

    def change(reason: str, direction: str = "review_required", **detail: Any) -> None:
        changes.append({"reason": reason, "direction": direction, **detail})

    base_files = {p.resolve().relative_to(base_root.resolve()).as_posix() for p, _ in base}
    head_files = {p.resolve().relative_to(head_root.resolve()).as_posix() for p, _ in head}
    for path in sorted(base_files - head_files):
        change("manifest_file_removed", path=path)
    for path in sorted(head_files - base_files):
        change("manifest_file_added", path=path)
    # Catch changes to fields outside the typed comparator as well. A byte
    # change is a review signal, not proof of semantic policy weakening.
    for path in sorted(base_files & head_files):
        before_digest = hashlib.sha256((base_root / path).read_bytes()).hexdigest()
        after_digest = hashlib.sha256((head_root / path).read_bytes()).hexdigest()
        if before_digest != after_digest:
            change("manifest_content_changed", path=path,
                   before_digest=before_digest, after_digest=after_digest)

    left, right = _agents(base), _agents(head)
    for key in sorted(left.keys() | right.keys()):
        before, after = left.get(key, []), right.get(key, [])
        detail = {"agent": key[0], "source_selector": json.loads(key[1])}
        if len(before) > 1 or len(after) > 1:
            change("manifest_agent_identity_ambiguous", **detail)
            continue
        if not before:
            change("manifest_agent_added", **detail)
            continue
        if not after:
            change("manifest_agent_removed", **detail)
            continue
        a, b = before[0], after[0]
        if _contract(a) != _contract(b):
            delta = compare_contract_constraints(
                Graph(agents=[a]), base_root, Graph(agents=[b]), head_root,
            )
            for row in delta["changes"]:
                change("authority_contract_changed", row["direction"], **detail, contract=row)
            # The legacy comparator does not prove semantic equivalence
            # (e.g. glob containment or skills). Keep all changed contracts
            # visible for approval even when classified as strengthening.
            change("authority_contract_change_requires_review", **detail)

        pa = a.metadata.get("manifest_tool_policy", {})
        pb = b.metadata.get("manifest_tool_policy", {})
        allow_a, allow_b = set(pa.get("allow", [])), set(pb.get("allow", []))
        deny_a, deny_b = set(pa.get("deny", [])), set(pb.get("deny", []))
        if "allow" in pa and "allow" not in pb:
            change("ordinary_tool_allowlist_removed", "weakened", **detail)
        elif "allow" in pa and allow_b - allow_a:
            change("ordinary_tool_allowlist_widened", "weakened", **detail,
                   added=sorted(allow_b - allow_a))
        if deny_a - deny_b:
            change("ordinary_tool_denials_removed", "weakened", **detail,
                   removed=sorted(deny_a - deny_b))
        if ("allow" in pa, allow_a, deny_a) != ("allow" in pb, allow_b, deny_b):
            change("ordinary_tool_policy_changed", **detail)
        if _counts(a.metadata.get("manifest_relationships", [])) != _counts(
            b.metadata.get("manifest_relationships", [])
        ):
            change("declared_relationship_inventory_changed", **detail)
        if ("manifest_relationships" in a.metadata) != ("manifest_relationships" in b.metadata):
            change("declared_relationship_scope_changed", **detail)

    before_scopes, after_scopes = _repo_scopes(base), _repo_scopes(head)
    for scope in sorted(before_scopes.keys() | after_scopes.keys()):
        if scope not in after_scopes:
            change("repository_declaration_scope_removed", scope=scope)
        elif scope not in before_scopes:
            change("repository_declaration_scope_added", scope=scope)
        else:
            old, new = _counts(before_scopes[scope]), _counts(after_scopes[scope])
            if old != new:
                change("repository_declaration_scope_changed", scope=scope,
                       removed=sum((old - new).values()), added=sum((new - old).values()))
    return {
        "schema_version": 1,
        "identity_basis": "exact_declared_source_selector_or_unique_logical_name",
        "changes": changes,
        "summary": {
            "changes": len(changes),
            "weakenings": sum(row["direction"] == "weakened" for row in changes),
            "review_required": sum(row["direction"] == "review_required" for row in changes),
        },
        "semantic_equivalence_certified": False,
        "runtime_effectiveness": "not_verified",
    }
