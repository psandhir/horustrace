"""Repository-scope manifest reconciliation; no production graph promotion."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

from horustrace.manifest_mcp_call_sites import project_mcp_call_sites
from horustrace.manifest_schema import ADG_ATTRIBUTES
from horustrace.mcp_source_implementation_shadow import project_bound_source_mcp_implementations
from horustrace.models import Graph, Identity, SourceLocation


def _location(location: SourceLocation | None, root: Path) -> dict | None:
    if location is None or type(location.line) is not int or location.line < 1:
        return None
    try:
        relative = location.path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return None
    return {"path": relative, "line": location.line, "column": location.column}


def _endpoint(name: str, location: dict | None) -> dict:
    return {"name": name, "source": location}


def _endpoint_matches(observed: dict, declared: dict) -> bool:
    return observed["name"] == declared["name"] and all(
        (observed.get("source") or {}).get(key) == value
        for key, value in declared["source"].items()
    )


def _component_matches(observed: dict, declared: dict) -> bool:
    return observed["kind"] == declared["kind"] and _endpoint_matches(observed, declared)


def _link_matches(observed: dict, declared: dict) -> bool:
    return (
        observed["kind"] == declared["kind"]
        and all(_endpoint_matches(observed[key], declared[key]) for key in ("from", "to"))
        and all(
            (observed.get("observed") or {}).get(key) == value
            for key, value in declared.get("source", {}).items()
        )
    )


def _adg_edge_matches(observed: dict, declared: dict) -> bool:
    return (
        observed["kind"] == declared["kind"]
        and all(
            observed[key]["kind"] == declared[key]["kind"]
            and _endpoint_matches(observed[key], declared[key])
            for key in ("from", "to")
        )
        and all(
            (observed.get("observed") or {}).get(key) == value
            for key, value in declared.get("source", {}).items()
        )
    )


def _adg_location(location: dict | None, root: Path) -> dict | None:
    # ADG locations are portable paths; do not mistake an unknown/synthetic
    # endpoint for a source-qualified one. This is projection comparison only.
    if not location or not isinstance(location.get("path"), str):
        return None
    path = location["path"]
    if (
        Path(path).is_absolute() or "\\" in path
        or any(part in {"", ".", ".."} for part in path.split("/"))
        or type(location.get("line")) is not int or location["line"] < 1
    ):
        return None
    try:
        (root / path).resolve().relative_to(root.resolve())
    except ValueError:
        return None
    return {key: location.get(key) for key in ("path", "line", "column")}


def _adg_rows(graph: Graph, root: Path) -> tuple[list[dict], list[dict]]:
    if graph.adg is None:
        return [], [{"status": "adg_projection_unavailable"}]
    doc = graph.adg.as_dict()
    nodes = {row["id"]: row for row in doc["nodes"]}
    edge_ids = Counter(row["id"] for row in doc["edges"])
    if len(nodes) != len(doc["nodes"]) or any(n != 1 for n in edge_ids.values()):
        return [], [{"status": "adg_projection_identity_ambiguous"}]
    rows = []
    checks = []
    for edge in doc["edges"]:
        left, right = nodes.get(edge["source"]), nodes.get(edge["target"])
        if left is None or right is None:
            checks.append({"status": "adg_projection_dangling_edge", "evidence_id": edge["id"]})
            continue
        source = _adg_location(left.get("location"), root)
        target = _adg_location(right.get("location"), root)
        site = _adg_location(edge.get("location"), root)
        rows.append({
            "kind": edge["kind"],
            "from": {"kind": left["kind"], **_endpoint(left["name"], source)},
            "to": {"kind": right["kind"], **_endpoint(right["name"], target)},
            "observed": site,
            "resolution": "resolved" if source and target and site else "unresolved",
            "evidence_id": edge["id"],
            "basis": "canonical_adg_projection",
            "attributes": {key: edge["attributes"][key] for key in ADG_ATTRIBUTES
                           if key in edge["attributes"]},
            "runtime_verified": False,
        })
    return rows, checks


def _key(endpoint: dict) -> tuple:
    location = endpoint.get("source") or {}
    return (endpoint["name"], location.get("path"), location.get("line"))


def _iam_fields(identity: Identity) -> dict:
    return {
        "provider": identity.provider,
        "roles": sorted(identity.roles),
        "permissions": sorted(identity.permissions),
        "oauth_scopes": sorted(identity.oauth_scopes),
        "resource_scope": identity.resource_scope,
        "credential_source": identity.credential_source,
    }


def _field_checks(expected: dict, actual: dict, *, scope: str) -> list[dict]:
    checks = []
    for field, declared in expected.items():
        observed = actual.get(field)
        # Empty normalized IAM collections are not proof that the identity
        # has no effective permissions; the scanner has no completeness flag.
        if observed is None or (scope == "iam" and (
            observed == [] or (field == "provider" and observed == "generic")
        )):
            status = f"{scope}_attribute_unresolved"
        elif isinstance(declared, list):
            status = "matched" if (
                isinstance(observed, list)
                and all(isinstance(value, str) for value in observed)
                and sorted(declared) == sorted(observed)
            ) else f"{scope}_attribute_mismatch"
        else:
            status = "matched" if (
                type(declared) is type(observed) and declared == observed
            ) else f"{scope}_attribute_mismatch"
        checks.append({
            "status": status, "field": field,
            "declared_value": declared, "observed_value": observed,
        })
    return checks


def _legacy_iam_checks(graph: Graph, manifests: list[tuple[Path, Graph]], root: Path) -> list[dict]:
    claims = [
        (identity, intent.manifest_legacy_identity_fields[index]
         if index < len(intent.manifest_legacy_identity_fields) else None)
        for _, intent in manifests for index, identity in enumerate(intent.identities)
    ]
    counts = Counter(identity.name for identity, _ in claims)
    checks = []
    for claim, explicit in claims:
        candidates = [identity for identity in graph.identities if identity.name == claim.name]
        detail = {"identity": claim.name, "match_basis": "legacy_unique_name"}
        if not candidates:
            checks.append({"status": "legacy_iam_not_observed", **detail})
            continue
        if len(candidates) != 1 or counts[claim.name] != 1:
            checks.append({"status": "legacy_iam_ambiguous", **detail})
            continue
        observed = candidates[0]
        location = _location(observed.location, root)
        if location is None:
            checks.append({"status": "legacy_iam_source_unresolved", **detail})
            continue
        expected = _iam_fields(claim)
        # Parsed manifests retain field presence, including explicit empty sets.
        # Older programmatic graphs lack that metadata and remain provisional.
        expected = {
            key: value for key, value in expected.items()
            if (key in explicit if explicit is not None
                else value not in (None, [], "", "generic"))
        }
        if not expected:
            checks.append({"status": "legacy_iam_contract_empty", **detail})
        for check in _field_checks(expected, _iam_fields(observed), scope="iam"):
            checks.append({**check, **detail, "observed": location})
    return checks


def _components(graph: Graph, root: Path) -> list[dict]:
    rows = []
    for field, kind in (
        ("identities", "global_identity"),
        ("unbound_tools", "unbound_tool"),
        ("unbound_skills", "unbound_skill"),
        ("unbound_mcp_servers", "unbound_mcp_server"),
        ("unresolved_mcp_references", "unresolved_mcp_reference"),
    ):
        for item in getattr(graph, field):
            item_kind = kind
            if field == "unbound_tools" and item.kind == "mcp_exposed_tool":
                item_kind = "mcp_export_declaration"
            elif (
                field == "unbound_mcp_servers"
                and item.metadata.get("discovery_source") == "mcp_python"
            ):
                item_kind = "mcp_provider"
            location = _location(item.location, root)
            rows.append({
                "kind": item_kind,
                **_endpoint(item.name, location),
                "resolution": (
                    "resolved" if location is not None and field != "unresolved_mcp_references"
                    else "unresolved"
                ),
                "basis": "observed_repository_inventory",
                **({"iam": _iam_fields(item)} if field == "identities" else {}),
            })
    return rows


def _mcp_evidence(graph: Graph, root: Path, components: list[dict]) -> tuple[list[dict], list]:
    links = []
    provider_counts = Counter(
        _key(row) for row in components if row["kind"] == "mcp_provider"
    )
    export_counts = Counter(
        _key(row) for row in components if row["kind"] == "mcp_export_declaration"
    )
    # A production EXPOSES_TOOL edge requires both exact source witnesses.
    if graph.adg is not None:
        doc = graph.adg.as_dict()
        nodes = {node["id"]: node for node in doc["nodes"]}
        for edge in doc["edges"]:
            if (
                edge["kind"] != "EXPOSES_TOOL"
                or edge["attributes"].get("basis") != "source_proven_mcp_decorator"
            ):
                continue
            left, right = nodes.get(edge["source"]), nodes.get(edge["target"])
            if left is None or right is None:
                continue
            source = _endpoint(left["name"], left.get("location"))
            target = _endpoint(right["name"], right.get("location"))
            if provider_counts[_key(source)] != 1 or export_counts[_key(target)] != 1:
                continue
            links.append({
                "kind": "provider_export", "from": source, "to": target,
                "resolution": "resolved", "basis": "source_proven_mcp_decorator",
                "evidence_id": edge["id"], "runtime_call_verified": False,
            })

    # Existing read-only local stdio shadow restores implementation nodes
    # lost in client consolidation. Its observations remain candidate-only.
    shadow = project_bound_source_mcp_implementations(graph, root)
    nodes = {node["id"]: node for node in shadow["nodes"]}
    for node in nodes.values():
        if node["kind"] != "mcp_source_implementation":
            continue
        endpoint = _endpoint(node["name"], node["location"])
        if provider_counts[_key(endpoint)] == 0:
            components.append({
                "kind": "mcp_provider", **endpoint, "resolution": "candidate",
                "basis": "local_stdio_source_implementation_shadow",
            })
    canonical_links = {
        (row["kind"], _key(row["from"]), _key(row["to"])) for row in links
    }
    for edge in shadow["edges"]:
        kind = {
            "CONFIG_RESOLVES_TO_SOURCE_IMPLEMENTATION": "client_provider",
            "EXPOSES_TOOL": "provider_export",
        }.get(edge["kind"])
        if kind is None:
            continue
        left, right = nodes[edge["source"]], nodes[edge["target"]]
        source = _endpoint(left["name"], left["location"])
        target = _endpoint(right["name"], right["location"])
        if (kind, _key(source), _key(target)) in canonical_links:
            continue
        links.append({
            "kind": kind, "from": source, "to": target,
            "resolution": "candidate", "basis": edge["basis"],
            "evidence_id": edge["id"], "runtime_call_verified": False,
        })
    links.extend(project_mcp_call_sites(graph, root))
    return links, shadow["unresolved"]


def _reconcile(claims: list[dict], observed: list[dict], matches, *, scope: str) -> list[dict]:
    hits = [
        [i for i, row in enumerate(observed) if matches(row, claim)]
        for claim in claims
    ]
    counts = Counter(index for candidates in hits for index in candidates)
    checks = []
    for claim, candidates in zip(claims, hits, strict=True):
        if scope == "mcp_link" and claim["kind"] == "agent_call" and not candidates:
            # A registration or allowlist is never a call-site witness.
            status = "mcp_agent_call_unresolved"
        elif not candidates:
            status = f"declared_{scope}_not_observed"
        elif len(candidates) != 1 or counts[candidates[0]] != 1:
            status = f"ambiguous_{scope}_match"
        elif observed[candidates[0]]["resolution"] == "candidate":
            status = f"{scope}_source_candidate_only"
        elif observed[candidates[0]]["resolution"] != "resolved":
            status = f"{scope}_unresolved"
        else:
            status = "matched"
        checks.append({
            "status": status, "declared": claim,
            "observed": [observed[i] for i in candidates],
        })
    for index, row in enumerate(observed):
        if not counts[index]:
            checks.append({
                "status": f"{scope}_not_declared", "declared": None, "observed": [row],
            })
    return checks


def repository_inventory_report(
    graph: Graph, manifests: list[tuple[Path, Graph]], root: Path,
) -> dict[str, Any]:
    """Optional closed inventory over explicit repository declarations.

    Never treat a candidate, unresolved reference, export or allowed tool as
    proof of callability; never promote shadow evidence to the production ADG.
    """
    declarations = [
        intent.manifest_repository_inventory for _, intent in manifests
        if intent.manifest_repository_inventory is not None
    ]
    components = _components(graph, root)
    links, unresolved = _mcp_evidence(graph, root, components)
    component_scope = any("components" in item for item in declarations)
    link_scope = any("mcp_links" in item for item in declarations)
    component_claims = [
        row for item in declarations for row in item.get("components", [])
    ]
    link_claims = [
        row for item in declarations for row in item.get("mcp_links", [])
    ]
    adg_scope = any("adg_edges" in item for item in declarations)
    adg_claims = [
        row for item in declarations for row in item.get("adg_edges", [])
    ]
    adg_rows, adg_checks = _adg_rows(graph, root) if adg_scope else ([], [])
    checks = []
    if adg_scope:
        checks.extend(adg_checks)
        checks.extend(_reconcile(adg_claims, adg_rows, _adg_edge_matches, scope="adg_edge"))
    if component_scope:
        checks.extend(_reconcile(
            component_claims, components, _component_matches, scope="repository_component",
        ))
    if link_scope:
        checks.extend(_reconcile(link_claims, links, _link_matches, scope="mcp_link"))
        if graph.adg is None:
            checks.append({"status": "mcp_source_graph_unavailable"})
        for item in unresolved:
            checks.append({"status": "mcp_source_link_unresolved", "detail": item})
    attribute_checks = []
    for check in checks:
        if check["status"] != "matched":
            continue
        claim = check["declared"]
        row = check["observed"][0]
        for field, scope in (("iam", "iam"), ("attributes", "adg")):
            if field not in claim:
                continue
            for result in _field_checks(claim[field], row.get(field, {}), scope=scope):
                attribute_checks.append({**result, "claim": claim})
    legacy_checks = _legacy_iam_checks(graph, manifests, root)
    checks.extend(attribute_checks)
    checks.extend(legacy_checks)
    return {
        "component_scope": "explicit" if component_scope else "not_declared",
        "mcp_link_scope": "explicit" if link_scope else "not_declared",
        "adg_edge_scope": "explicit" if adg_scope else "not_declared",
        "observed_adg_edges": adg_rows,
        "adg_comparison_basis": "projection_only_not_independent_semantic_truth",
        "observed_components": components,
        "observed_mcp_links": links,
        "unresolved_mcp_source_links": unresolved,
        "checks": checks,
        "legacy_global_identity_declarations_not_assessed": 0,
        "legacy_iam_checks": legacy_checks,
        "attribute_checks": attribute_checks,
        "iam_runtime_effectiveness": "not_verified",
        "mcp_agent_call_evidence": "bounded_source_sites_only",
        "mcp_agent_call_completeness_verified": False,
        "runtime_call_verified": False,
        "source_completeness_certified": False,
    }
