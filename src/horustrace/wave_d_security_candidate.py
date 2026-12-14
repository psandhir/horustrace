"""Wave D B15/B16 candidate bridge into the existing SemanticDiscovery IR.

Reuse existing contextual witnesses and local MCP source-native proof. Never
create a second agent identity from a name or line match. No production graph,
effective authority, security findings, attack paths or accuracy promotion.
"""
from __future__ import annotations

import ast
import hashlib
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path
from typing import Any

from horustrace.models import EvidenceFact, SourceLocation
from horustrace.pydantic_collection_witnesses import constructor_collection_witnesses
from horustrace.pydantic_sdk_contracts import constructor_shape
from horustrace.python_program import FactoryInvocation, PythonSourceIndex, direct_global_call_sites
from horustrace.semantic_discovery import (
    SemanticBinding,
    SemanticBindingKind,
    SemanticDiscovery,
    SemanticEntity,
    SemanticEntityKind,
    SemanticObservation,
    SemanticResolution,
    stable_binding_id,
    stable_entity_id,
    stable_observation_id,
)
from horustrace.source_context import classify_source_context
from horustrace.source_native_mcp import inspect_local_pydantic_mcp

_AGENT = SemanticEntityKind.AGENT
_TOOL = SemanticEntityKind.TOOL
_CLIENT = SemanticEntityKind.MCP_CLIENT
_SERVER = SemanticEntityKind.MCP_SERVER
_RELATIONS = {
    SemanticBindingKind.AGENT_BINDS_CLIENT: (_AGENT, _CLIENT),
    SemanticBindingKind.CLIENT_CONNECTS_TO_SERVER: (_CLIENT, _SERVER),
    SemanticBindingKind.EXPOSES_TOOL: (_SERVER, _TOOL),
}


def _site(loc: SourceLocation) -> str:
    return f"{loc.path.as_posix()}:{loc.line}:{loc.column}"


def _location(site: str) -> SourceLocation:
    path, line, column = site.rsplit(":", 2)
    return SourceLocation(Path(path), int(line), int(column))


def build_wave_d_candidate(
    index: PythonSourceIndex, discovery: SemanticDiscovery, report: dict[str, Any],
    *, factory_contexts: list[FactoryInvocation] | None = None,
    dependency_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Extend a copy of the existing IR, leaving the prior candidate intact.

    Exact allocation + single caller context is required for factory variants;
    reuse the existing return-contract producer for missing candidate owners.
    Unresolved class dispatch is not joined. Native MCP edges are source
    declarations only and require exact indexed endpoints and a unique existing
    canonical agent. No name-only or line-only owner joins.
    """
    discovery.validate()
    result = deepcopy(discovery)
    entities = result.entity_map()
    bindings = {b.binding_id: b for b in result.bindings}
    original_ids = set(entities)
    by_owner: dict[tuple[str, tuple[str, ...]], list[SemanticEntity]] = defaultdict(list)
    for entity in discovery.entities:
        if entity.kind == _AGENT:
            by_owner[(entity.metadata["constructor"],
                      tuple(entity.metadata["call_context"]))].append(entities[entity.entity_id])
    units = {unit.path: unit for unit in index.modules.values()
             if not unit.unsafe and unit.module not in index.script_modules}
    calls: dict[tuple[str, int], list[Any]] = defaultdict(list)
    for call in direct_global_call_sites(index):
        if (call.site.path in units and call.expression is not None
                and call.binding_basis == "resolved_source_declaration"
                and call.target.kind == "external_import"):
            calls[(call.site.path, call.site.line)].append(call)
    digests: dict[str, str] = {}
    diagnostics: list[dict[str, Any]] = []

    def provenance(*locations: SourceLocation) -> dict[str, str]:
        for loc in locations:
            path = loc.path.as_posix()
            if path not in units:
                raise ValueError("candidate endpoint outside approved indexed source")
            if path not in digests:
                digests[path] = hashlib.sha256((index.root / path).read_bytes()).hexdigest()
        return {loc.path.as_posix(): digests[loc.path.as_posix()] for loc in locations}

    def tool_at(loc: SourceLocation, *, exact_column: bool) -> SemanticEntity | None:
        unit = units.get(loc.path.as_posix())
        if unit is None:
            return None
        matches = [node for node in ast.walk(unit.tree)
                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and node.lineno == loc.line
                   and (not exact_column or node.col_offset + 1 == loc.column)]
        if len(matches) != 1:
            return None
        node = matches[0]
        actual = SourceLocation(loc.path, node.lineno, node.col_offset + 1)
        ident = stable_entity_id(framework="pydantic-ai", kind=_TOOL,
                                 name=node.name, source_key=_site(actual), line=actual.line)
        return entities.get(ident) or SemanticEntity(
            ident, node.name, _TOOL, "pydantic-ai", location=actual,
            provenance=[EvidenceFact(ident, "source callable declaration", "observed", actual)],
            metadata={"candidate_only": True,
                      "source_context": classify_source_context(actual.path)},
        )

    def add_edge(source: SemanticEntity, target: SemanticEntity, kind: SemanticBindingKind,
                 basis: str, loc: SourceLocation, occurrence: str,
                 metadata: dict[str, Any]) -> None:
        if source.location is None or target.location is None:
            raise ValueError("missing candidate source anchor")
        hashes = provenance(source.location, target.location, loc)
        ident = stable_binding_id(source_id=source.entity_id, target_id=target.entity_id,
                                  kind=kind, basis=basis, source_key=occurrence)
        for endpoint in (source, target):
            entities.setdefault(endpoint.entity_id, endpoint)
        bindings[ident] = SemanticBinding(
            ident, source.entity_id, target.entity_id, kind, basis,
            SemanticResolution.PARTIAL, location=loc,
            provenance=[EvidenceFact(ident, basis, "observed", loc),
                        EvidenceFact(source.entity_id, "source endpoint", "observed", source.location),
                        EvidenceFact(target.entity_id, "target endpoint", "observed", target.location)],
            metadata={**metadata, "candidate_only": True,
                      "runtime_reachability": "not_verified",
                      "effective_authority": "unresolved",
                      "agent_callability": "not_adjudicated", "source_sha256": hashes},
        )

    # B15: source-return contexts that the module-assignment value resolver
    # cannot represent (notably awaited tuple returns). Use the same canonical
    # allocation/context ID recipe as the existing resolver. Never count
    # these as materialized or deployed instances; preserve source roles.
    factory_owners: set[str] = set()
    factory_keys = Counter(
        (item.allocation.site, item.caller.site) for item in factory_contexts or []
    )
    existing_contexts = defaultdict(list)
    for (constructor, context), owners in by_owner.items():
        if context:
            existing_contexts[(constructor, context[-1])].extend(owners)
    for invocation in factory_contexts or []:
        allocation, caller = invocation.allocation, invocation.caller
        owner_loc = SourceLocation(Path(allocation.site.path), allocation.site.line,
                                   allocation.site.column)
        caller_loc = SourceLocation(Path(caller.site.path), caller.site.line, caller.site.column)
        factory_loc = SourceLocation(Path(invocation.factory.span.path),
                                     invocation.factory.span.line, invocation.factory.span.column)
        return_loc = SourceLocation(Path(invocation.return_site.path),
                                    invocation.return_site.line, invocation.return_site.column)
        import_loc = SourceLocation(Path(allocation.target.span.path),
                                    allocation.target.span.line, allocation.target.span.column)
        owner_site, caller_site = _site(owner_loc), _site(caller_loc)
        key = (owner_site, (caller_site,))
        role = classify_source_context(caller_loc.path)
        shape = constructor_shape(allocation, dependency_evidence)
        reason = "factory_context_unresolved"
        # A longer already-resolved context ending at this call may denote
        # multiple outer invocations. Do not add a competing short identity.
        if len(by_owner.get(key, [])) == 1:
            reason = "existing_exact_context_reused"
        elif by_owner.get(key) or existing_contexts.get((owner_site, caller_site)):
            reason = "overlapping_context_identity_unresolved"
        elif (factory_keys[(allocation.site, caller.site)] != 1
              or allocation.binding_basis != "resolved_source_declaration"
              or caller.binding_basis != "resolved_source_declaration"
              or caller.target != invocation.factory
              or (allocation.target.module, allocation.target.name, allocation.target.kind)
              != ("pydantic_ai", "Agent", "external_import")
              or any(loc.path.as_posix() not in units
                     for loc in (owner_loc, caller_loc, factory_loc, return_loc, import_loc))):
            reason = "factory_source_anchor_or_binding_unresolved"
        elif shape != "explicit_argument_shape_supported":
            reason = "factory_constructor_contract_unresolved"
        else:
            source_key = f"{caller_site}|{owner_site}"
            ident = stable_entity_id(
                framework="pydantic-ai", kind=_AGENT, name="Agent",
                source_key=source_key, line=owner_loc.line,
            )
            if ident in entities:
                raise ValueError("factory context identity collision")
            hashes = provenance(owner_loc, caller_loc, factory_loc, return_loc, import_loc)
            entity = SemanticEntity(
                ident, invocation.factory.name, _AGENT, "pydantic-ai", location=caller_loc,
                provenance=[
                    EvidenceFact(ident, "factory allocation occurrence", "observed", owner_loc),
                    EvidenceFact(ident, "factory caller occurrence", "observed", caller_loc),
                    EvidenceFact(ident, "factory definition", "observed", factory_loc),
                    EvidenceFact(ident, "factory return witness", "observed", return_loc),
                    EvidenceFact(ident, "external Agent import", "observed", import_loc),
                ],
                metadata={
                    "candidate_only": True, "identity_kind": "source_factory_return_context",
                    "constructor": owner_site, "call_context": [caller_site],
                    "factory_definition_site": _site(factory_loc),
                    "return_site": _site(return_loc), "return_tuple_index": invocation.tuple_index,
                    "boolean_arguments": dict(invocation.boolean_arguments),
                    "sdk_argument_shape": shape, "source_context": role, "aliases": [],
                    "runtime_reachability": "not_verified", "runtime_instance_count": "unresolved",
                    "tool_registration": "unresolved", "effective_authority": "unresolved",
                    "source_sha256": hashes,
                },
            )
            entities[ident] = entity
            by_owner[key].append(entity)
            factory_owners.add(ident)
            observation_role = "factory_return_context_candidate"
            result.observations.append(SemanticObservation(
                stable_observation_id(entity_id=ident, role=observation_role, source_key=source_key),
                ident, observation_role, SemanticResolution.PARTIAL,
                "wave-d-factory-return-candidate-v1", source_key,
                "bounded source return contract; reachability and instance count unverified",
                caller_loc,
            ))
            reason = "factory_return_context_candidate"
        diagnostics.append({
            "kind": "factory_owner", "owner_site": owner_site, "caller_site": caller_site,
            "source_context": role, "constructor_shape": shape, "disposition": reason,
        })

    for row in report["variant_registration_witnesses"]:
        owner_site, caller_site = row["owner_site"], row["caller_site"]
        owners = by_owner[(owner_site, (caller_site,))]
        reason = "owner_context_unresolved"
        contract = row["sdk_registration_contract"]
        if row["condition_status"] == "literal_branch_excluded":
            reason = "branch_excluded"
        elif row["condition_status"] == "conditional_unresolved":
            reason = "branch_unresolved"
        elif len(owners) == 1:
            owner = owners[0]
            if (row["owner_binding_basis"] != "resolved_source_declaration"
                    or row["source_context"] != owner.metadata["source_context"]
                    or row["helper_call_site"] is not None or "." in row["receiver"]):
                reason = "owner_lifecycle_unresolved"
            elif contract["argument_shape"] != "explicit_registration_shape_supported":
                reason = "sdk_registration_shape_unresolved"
            elif not row["tool_definition_site"]:
                reason = "callable_definition_unresolved"
            else:
                tool = tool_at(_location(row["tool_definition_site"]), exact_column=True)
                loc = _location(row["registration_site"])
                if tool is None or loc.path.as_posix() not in units:
                    reason = "callable_or_registration_anchor_unresolved"
                else:
                    add_edge(owner, tool, SemanticBindingKind.CONTAINS,
                             "factory_context_registration_candidate", loc,
                             f"{caller_site}|{row['registration_site']}|{row['tool_definition_site']}",
                             {"owner_site": owner_site, "caller_site": caller_site,
                              "conditions": row["conditions"],
                              "condition_status": row["condition_status"],
                              "sdk_registration_contract": contract,
                              "source_context": row["source_context"],
                              "registration_availability": "unresolved"})
                    reason = "contextual_source_registration_candidate"
        diagnostics.append({"kind": "factory_registration", "owner_site": owner_site,
                            "caller_site": caller_site, "registration_site": row["registration_site"],
                            "disposition": reason})
    for row in report["class_collection_caller_witnesses"]:
        diagnostics.append({"kind": "class_collection", "caller_site": row["caller_site"],
                            "registration_site": row["registration_site"],
                            "disposition": "class_dispatch_unresolved"})

    # B16: reuse the established local stdio / FastMCP producer. Its line-only
    # entities must be reconciled to a unique exact indexed source anchor.
    native = inspect_local_pydantic_mcp(index.root)
    native.validate()
    mapped: dict[str, SemanticEntity] = {}
    for entity in native.entities:
        loc = entity.location
        if loc is None or loc.path.as_posix() not in units:
            continue
        if entity.kind == _TOOL:
            tool = tool_at(loc, exact_column=False)
            if tool is not None:
                mapped[entity.entity_id] = tool
            continue
        expected = {
            _AGENT: {("pydantic_ai", "Agent")},
            _CLIENT: {("pydantic_ai.mcp", "MCPServerStdio")},
            _SERVER: {("mcp.server.fastmcp", "FastMCP"), ("fastmcp", "FastMCP")},
        }.get(entity.kind, set())
        matches = [call for call in calls[(loc.path.as_posix(), loc.line)]
                   if (call.target.module, call.target.name) in expected]
        if len(matches) != 1:
            continue
        call = matches[0]
        exact = SourceLocation(Path(call.site.path), call.site.line, call.site.column)
        if entity.kind == _AGENT:
            owners = by_owner[(_site(exact), ())]
            alias = units[call.site.path].module + "." + entity.name
            if len(owners) == 1 and alias in owners[0].metadata["aliases"]:
                mapped[entity.entity_id] = owners[0]
        else:
            name = "MCPClient" if entity.kind == _CLIENT else "MCPServer"
            ident = stable_entity_id(framework="pydantic-ai", kind=entity.kind,
                                     name=name, source_key=_site(exact), line=exact.line)
            mapped[entity.entity_id] = entities.get(ident) or SemanticEntity(
                ident, entity.name, entity.kind, "pydantic-ai", location=exact,
                provenance=[EvidenceFact(ident, "source MCP constructor", "observed", exact)],
                metadata={"candidate_only": True,
                          "source_context": classify_source_context(exact.path)},
            )
    reachable = {key for key, entity in mapped.items() if entity.kind == _AGENT}
    for kind, (source_kind, target_kind) in _RELATIONS.items():
        for edge in sorted(native.bindings, key=lambda item: item.binding_id):
            if edge.kind != kind:
                continue
            source, target = mapped.get(edge.source_id), mapped.get(edge.target_id)
            reason = "exact_endpoint_or_upstream_link_unresolved"
            if (source is not None and target is not None and edge.source_id in reachable
                    and source.kind == source_kind and target.kind == target_kind
                    and edge.resolution == SemanticResolution.PROVEN
                    and edge.metadata.get("proves") == "source_registration_only"
                    and edge.location is not None and edge.location.path.as_posix() in units):
                # Preserve the existing native source witness, not its default
                # column as a fabricated exact registration coordinate.
                loc = target.location if kind != SemanticBindingKind.AGENT_BINDS_CLIENT else source.location
                assert loc is not None
                add_edge(source, target, kind, edge.basis, loc, edge.binding_id,
                         {"native_binding_id": edge.binding_id,
                          "native_source_location": {"path": edge.location.path.as_posix(),
                                                     "line": edge.location.line},
                          "native_resolution": edge.resolution.value,
                          "source_context": classify_source_context(loc.path),
                          "export_name": (native.entity_map()[edge.target_id].name
                                          if kind == SemanticBindingKind.EXPOSES_TOOL else None)})
                reachable.add(edge.target_id)
                reason = "typed_source_relationship_candidate"
            diagnostics.append({"kind": kind.value, "native_binding_id": edge.binding_id,
                                "disposition": reason})
    # B16 constructor composition: use exact source occurrences, never a
    # source-name join. A local owner not materialized by B15 stays unresolved.
    collection_rows = constructor_collection_witnesses(index)
    owner_contexts = defaultdict(list)
    for (owner_site, _context), candidates in by_owner.items():
        owner_contexts[owner_site].extend(candidates)
    for row in collection_rows:
        owners = owner_contexts.get(row["owner_site"], [])
        if not owners:
            diagnostics.append({"kind": "constructor_collection", "owner_site": row["owner_site"],
                                "field": row["field"], "disposition": "canonical_owner_unresolved"})
        for item in row["items"]:
            for owner in owners:
                disposition = "collection_item_unresolved"
                target = None
                kind = SemanticBindingKind.CONTAINS
                if item["status"] == "mcp_client_configuration_candidate":
                    loc = _location(item["constructor_site"])
                    # The existing native MCP producer uses line-level client
                    # anchors. Preserve its ambiguity boundary across both
                    # producers until occurrence-level reconciliation is reviewed.
                    same_line = [
                        call for call in calls[(loc.path.as_posix(), loc.line)]
                        if call.target.module == "pydantic_ai.mcp"
                        and call.target.name in {
                            "MCPServerStdio", "MCPServerSSE", "MCPServerStreamableHTTP",
                        }
                    ]
                    if len(same_line) != 1:
                        diagnostics.append({
                            "kind": "constructor_collection_item",
                            "owner_site": row["owner_site"], "field": row["field"],
                            "item_site": item["item_site"],
                            "disposition": "mcp_client_line_identity_ambiguous",
                        })
                        continue
                    ident = stable_entity_id(framework="pydantic-ai", kind=_CLIENT,
                                             name="MCPClient", source_key=_site(loc), line=loc.line)
                    target = entities.get(ident) or SemanticEntity(
                        ident, item["client_kind"], _CLIENT, "pydantic-ai", location=loc,
                        provenance=[EvidenceFact(ident, "source MCP client configuration",
                                                 "observed", loc)],
                        metadata={"candidate_only": True,
                                  "source_context": classify_source_context(loc.path)},
                    )
                    kind = SemanticBindingKind.AGENT_BINDS_CLIENT
                elif item["status"] == "wrapped_callable_candidate":
                    target = tool_at(_location(item["callable_site"]), exact_column=True)
                if target is not None:
                    loc = _location(item["constructor_site"])
                    if any(b.source_id == owner.entity_id and b.target_id == target.entity_id
                           and b.kind == kind for b in bindings.values()):
                        disposition = "existing_relationship_retained"
                    else:
                        # A context-dependent local expression is still only a
                        # source composition candidate, never availability.
                        add_edge(owner, target, kind, "constructor_collection_source_candidate", loc,
                                 f"{row['argument_site']}|{item['position']}|{item['constructor_site']}",
                                 {"field": row["field"], "collection_site": row["collection_site"],
                                  "item_site": item["item_site"],
                                  "owner_site": row["owner_site"],
                                  "call_context": list(owner.metadata["call_context"]),
                                  "source_context": owner.metadata["source_context"],
                                  "constructor_source_context": row["source_context"],
                                  "constructor_import_site": item["constructor_import_site"],
                                  "wrapper_options": item.get("wrapper_options", []),
                                  "registration_availability": "unresolved",
                                  "runtime_instance_identity": "unresolved"})
                        disposition = "typed_constructor_collection_candidate"
                diagnostics.append({"kind": "constructor_collection_item",
                                    "owner_site": row["owner_site"], "field": row["field"],
                                    "item_site": item["item_site"], "disposition": disposition})
        # Hash the entire bounded evidence population, even missing owner
        # rows, so diagnostics can be reviewed against the staged source.
        anchors = [row["owner_site"], row["owner_import_site"], row["argument_site"]]
        if row["collection_site"]:
            anchors.append(row["collection_site"])
        for item in row["items"]:
            anchors.extend(item[key] for key in (
                "item_site", "constructor_site", "constructor_import_site", "callable_site"
            ) if key in item)
        if any(_location(anchor).path.as_posix() not in units for anchor in anchors):
            raise ValueError("constructor collection evidence outside approved source")
        provenance(*(_location(anchor) for anchor in anchors))

    # No native MCP agent identity is added. Only qualified source-return
    # candidates may extend canonical agent identity. B17/B18 remain gated.
    added = [b for b in bindings.values() if b.binding_id not in
             {item.binding_id for item in discovery.bindings}]
    new_agent_ids = {e.entity_id for e in entities.values()
                     if e.kind == _AGENT and e.entity_id not in original_ids}
    if new_agent_ids != factory_owners:
        raise ValueError("candidate bridge invented an unqualified agent identity")
    if any(b.kind == SemanticBindingKind.AGENT_CAN_CALL or
           b.metadata.get("effective_authority") != "unresolved" for b in added):
        raise ValueError("candidate bridge promoted authority")
    result.entities = sorted(entities.values(), key=lambda item: item.entity_id)
    result.bindings = sorted(bindings.values(), key=lambda item: item.binding_id)
    result.observations.sort(key=lambda item: item.observation_id)
    result.validate()
    return {
        "semantic_discovery": result.as_dict(),
        "source_sha256": dict(sorted(digests.items())),
        "diagnostics": diagnostics,
        "constructor_collection_witnesses": collection_rows,
        "summary": {"added_entities": len(entities) - len(original_ids),
                    "factory_context_candidates": len(factory_owners),
                    "factory_context_source_roles": dict(sorted(Counter(
                        entities[ident].metadata["source_context"] for ident in factory_owners
                    ).items())),
                    "added_bindings": dict(sorted(Counter(b.kind.value for b in added).items())),
                    "constructor_collection_rows": len(collection_rows),
                    "constructor_collection_items": dict(sorted(Counter(
                        item["status"] for row in collection_rows for item in row["items"]
                    ).items())),
                    "dispositions": dict(sorted(Counter(d["disposition"] for d in diagnostics).items()))},
        "score_eligible": False, "production_projection": False,
        "authority_claims": 0, "findings_claims": 0, "attack_path_claims": 0,
        "security_boundary": "source_only_no_context_qualified_availability_or_effect_proof",
    }
