"""Pydantic source-constructor candidate projection into existing SemanticDiscovery.

This is not the production adapter. Unknown SDK version, registration,
reachability and effects remain separate from source expression resolution.
"""
import ast
from pathlib import Path
from typing import Any

from horustrace.models import EvidenceFact, SourceLocation
from horustrace.pydantic_sdk_contracts import constructor_shape, registration_contract
from horustrace.python_program import (
    PythonSourceIndex,
    SourceSpan,
    Symbol,
    class_collection_callers,
    class_collection_templates,
    direct_global_call_sites,
    factory_invocations,
    scoped_receiver_uses,
)
from horustrace.python_values import (
    Collection,
    ExternalCall,
    Literal,
    PythonValueResolver,
    Reference,
    Unknown,
)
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


def _loc(span: SourceSpan) -> SourceLocation:
    return SourceLocation(Path(span.path), span.line, span.column)


def _key(span: SourceSpan) -> str:
    return f"{span.path}:{span.line}:{span.column}"


def build_pydantic_program_candidate(
    index: PythonSourceIndex, *, diagnostics: list[dict[str, Any]] | None = None,
) -> SemanticDiscovery:
    """Project explicit module-assigned Agent calls and constructor tool candidates.

    Aliases to the same resolved allocation/call-context share an identity.
    Tool definitions are separate from registration observations. No effective
    authority is emitted; SDK version and runtime availability are unverified.
    """
    entities: dict[str, SemanticEntity] = {}
    bindings: dict[str, SemanticBinding] = {}
    observations: dict[str, SemanticObservation] = {}
    resolver = PythonValueResolver(index)

    def boundary(span: SourceSpan, name: str, reason: str, role: str) -> None:
        # Not an agent identity claim: arbitrary failed expressions are not
        # known framework components and do not belong in entity counts.
        if diagnostics is not None:
            diagnostics.append({
                "path": span.path, "line": span.line, "column": span.column,
                "binding": name, "reason": reason, "role": role,
                "resolution": "unresolved",
            })
    for module, unit in sorted(index.modules.items()):
        for name, symbol in sorted(unit.bindings.items()):
            if symbol.kind != "assignment":
                continue
            value = resolver.assignment(module, name)
            if isinstance(value, Unknown):
                boundary(symbol.span, f"{module}.{name}", value.reason, "assignment_attempt")
                continue
            if not isinstance(value, ExternalCall) or (
                value.target.module, value.target.name
            ) != ("pydantic_ai", "Agent"):
                continue
            source_key = "|".join(_key(span) for span in (*value.context, value.site))
            entity_id = stable_entity_id(
                framework="pydantic-ai", kind=SemanticEntityKind.AGENT,
                name="Agent", source_key=source_key, line=value.site.line,
            )
            origin = value.context[0] if value.context else value.site
            kwargs = dict(value.keywords)
            display = kwargs.get("name")
            label = display.value if isinstance(display, Literal) and isinstance(
                display.value, str
            ) else name
            agent = entities.get(entity_id)
            if agent is None:
                agent = SemanticEntity(
                    entity_id, label, SemanticEntityKind.AGENT, "pydantic-ai",
                    location=_loc(origin),
                    provenance=[
                        EvidenceFact(
                            entity_id, "imported Agent constructor candidate",
                            "observed", _loc(value.site),
                        ),
                        EvidenceFact(
                            entity_id, "external import declaration",
                            "observed", _loc(value.target.span),
                        ),
                        *(EvidenceFact(
                            entity_id, "source invocation context", "observed", _loc(span),
                        ) for span in value.context),
                    ],
                    metadata={
                        "candidate_only": True,
                        "sdk_version": "unknown",
                        "runtime_reachability": "not_verified",
                        "source_context": classify_source_context(Path(origin.path)),
                        "constructor": _key(value.site),
                        "call_context": [_key(span) for span in value.context],
                        "aliases": [],
                        "tool_registration": "unresolved",
                    },
                )
                entities[entity_id] = agent
                observation_id = stable_observation_id(
                    entity_id=entity_id, role="constructor_candidate", source_key=source_key,
                )
                observations[observation_id] = SemanticObservation(
                    observation_id, entity_id, "constructor_candidate",
                    SemanticResolution.PARTIAL, "pydantic-program-candidate-v1",
                    source_key, "external SDK signature and runtime reachability unverified",
                    _loc(value.site),
                )
            alias = f"{module}.{name}"
            if alias not in agent.metadata["aliases"]:
                agent.metadata["aliases"].append(alias)
            tools = kwargs.get("tools")
            if tools is None:
                agent.metadata["constructor_tools_status"] = "argument_not_supplied"
                continue
            if not isinstance(tools, Collection):
                agent.metadata["constructor_tools_status"] = "unresolved"
                reason = tools.reason if isinstance(tools, Unknown) else "unsupported_tool_value"
                boundary(value.site, alias, reason, "constructor_tools")
                continue
            unresolved = 0
            for position, tool in enumerate(tools.items):
                wrapper = None
                # The wrapper's source callable is distinct from its SDK
                # validity, prepare/approval behavior, and runtime identity.
                if (
                    isinstance(tool, ExternalCall)
                    and (tool.target.module, tool.target.name) == ("pydantic_ai", "Tool")
                    and len(tool.positional) == 1 and "function" not in dict(tool.keywords)
                ):
                    wrapper = tool
                    tool = tool.positional[0]
                if not isinstance(tool, Reference) or tool.symbol.kind != "function":
                    unresolved += 1
                    reason = tool.reason if isinstance(tool, Unknown) else "unsupported_tool_item"
                    boundary(value.site, alias, reason, f"constructor_tool_item:{position}")
                    continue
                definition = tool.symbol
                tool_id = stable_entity_id(
                    framework="pydantic-ai", kind=SemanticEntityKind.TOOL,
                    name=definition.name, source_key=_key(definition.span),
                    line=definition.span.line,
                )
                entities.setdefault(tool_id, SemanticEntity(
                    tool_id, definition.name, SemanticEntityKind.TOOL, "pydantic-ai",
                    location=_loc(definition.span),
                    provenance=[EvidenceFact(
                        tool_id, "source callable candidate", "observed", _loc(definition.span),
                    )],
                    metadata={"candidate_only": True},
                ))
                # Use a registration observation, not AGENT_CAN_CALL.
                basis = (
                    "constructor_tool_wrapper_candidate" if wrapper is not None
                    else "constructor_tools_argument_candidate"
                )
                wrapper_key = None
                if wrapper is not None:
                    wrapper_key = "|".join(
                        _key(span) for span in (*wrapper.context, wrapper.site)
                    ) + f"|position:{position}"
                binding_id = stable_binding_id(
                    source_id=entity_id, target_id=tool_id,
                    kind=SemanticBindingKind.CONTAINS, basis=basis,
                    source_key=wrapper_key,
                )
                bindings[binding_id] = SemanticBinding(
                    binding_id, entity_id, tool_id, SemanticBindingKind.CONTAINS,
                    basis, SemanticResolution.PARTIAL, location=_loc(value.site),
                    provenance=[
                        EvidenceFact(entity_id, basis, "observed", _loc(value.site)),
                        *([EvidenceFact(
                            entity_id, "external Tool wrapper source", "observed", _loc(wrapper.site),
                        )] if wrapper is not None else []),
                    ],
                    metadata={
                        "effective_authority": "unresolved",
                        **({
                            "wrapper_site": _key(wrapper.site),
                            "wrapper_context": [_key(span) for span in wrapper.context],
                            "collection_position": position,
                            "wrapper_options": sorted(key for key, _ in wrapper.keywords),
                            "wrapper_compatibility": "unresolved",
                        } if wrapper is not None else {}),
                    },
                )
            agent.metadata["constructor_tools_status"] = (
                "partial" if unresolved else "source_collection_enumerated"
            )
    # Resolve decorator receiver at its source position, using the same
    # allocation-context key as constructor membership. No name-only joins.
    for module, unit in sorted(index.modules.items()):
        for node in unit.tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if len(node.decorator_list) != 1:
                continue
            decorator = node.decorator_list[0]
            if not (
                isinstance(decorator, ast.Attribute)
                and decorator.attr in {"tool", "tool_plain"}
                and isinstance(decorator.value, ast.Name)
            ):
                continue
            value = resolver.assignment(module, decorator.value.id, before=decorator.lineno)
            if not isinstance(value, ExternalCall) or (
                value.target.module, value.target.name
            ) != ("pydantic_ai", "Agent"):
                continue
            source_key = "|".join(_key(span) for span in (*value.context, value.site))
            agent_id = stable_entity_id(
                framework="pydantic-ai", kind=SemanticEntityKind.AGENT,
                name="Agent", source_key=source_key, line=value.site.line,
            )
            if agent_id not in entities:
                continue
            span = SourceSpan(unit.path, node.lineno, node.col_offset + 1)
            registration = SourceSpan(
                unit.path, decorator.lineno, decorator.col_offset + 1,
            )
            tool_id = stable_entity_id(
                framework="pydantic-ai", kind=SemanticEntityKind.TOOL,
                name=node.name, source_key=_key(span), line=span.line,
            )
            entities.setdefault(tool_id, SemanticEntity(
                tool_id, node.name, SemanticEntityKind.TOOL, "pydantic-ai",
                location=_loc(span),
                provenance=[EvidenceFact(
                    tool_id, "source decorated callable candidate", "observed", _loc(span),
                )],
                metadata={"candidate_only": True},
            ))
            basis = "module_decorator_registration_candidate"
            binding_id = stable_binding_id(
                source_id=agent_id, target_id=tool_id,
                kind=SemanticBindingKind.CONTAINS, basis=basis,
            )
            bindings[binding_id] = SemanticBinding(
                binding_id, agent_id, tool_id, SemanticBindingKind.CONTAINS,
                basis, SemanticResolution.PARTIAL, location=_loc(registration),
                provenance=[EvidenceFact(
                    agent_id, f"source {decorator.attr} decorator",
                    "observed", _loc(registration),
                )],
                metadata={"effective_authority": "unresolved"},
            )

    result = SemanticDiscovery(
        entities=list(entities.values()), bindings=list(bindings.values()),
        observations=list(observations.values()), schema_version=2,
    )
    result.validate()
    return result


def _callable_decorator_sites(symbol: Symbol | None) -> list[str]:
    """Exact AST decorator starts belonging to this callable, not nearby lines.

    These are declaration-coordinate alternatives, not evidence that the
    decorator preserves the callable or supplies any Pydantic capability.
    """
    if symbol is None or not isinstance(symbol.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return []
    return [
        _key(SourceSpan(symbol.span.path, decorator.lineno, decorator.col_offset + 1))
        for decorator in symbol.node.decorator_list
    ]


def build_pydantic_program_report(
    index: PythonSourceIndex, *, dependency_evidence: dict[str, Any] | None = None,
    include_wave_d_candidate: bool = False,
) -> dict[str, Any]:
    """Candidate evidence plus diagnostic attempts; no accuracy or runtime claim."""
    diagnostics: list[dict[str, Any]] = []
    discovery = build_pydantic_program_candidate(index, diagnostics=diagnostics)
    calls = list(direct_global_call_sites(index))
    constructor_calls = [
        call for call in calls
        if call.target.kind == "external_import"
        and (call.target.module, call.target.name) == ("pydantic_ai", "Agent")
    ]
    registrations = [
        {
            "owner_site": _key(use.allocation.site),
            "owner_binding_basis": use.allocation.binding_basis,
            "lexical_scope": list(use.allocation.lexical_scope),
            "receiver": use.receiver,
            "source_context": classify_source_context(Path(use.use.path)),
            "helper_call_site": _key(use.helper_call) if use.helper_call else None,
            "registration_form": use.registration_form,
            "registration_site": _key(use.use),
            "member": use.member,
            "argument_site": _key(use.argument) if use.argument else None,
            "argument_name": use.argument_name,
            "tool_definition_site": (
                _key(use.callable_definition.span) if use.callable_definition else None
            ),
            "tool_decorator_sites": _callable_decorator_sites(use.callable_definition),
            "sdk_registration_contract": registration_contract(use, dependency_evidence),
            "conditions": [_key(span) for span in use.conditions],
            "resolution": "partial" if use.callable_definition else "unresolved",
            "boundary": use.boundary,
            "effective_authority": "unresolved",
        }
        for use in scoped_receiver_uses(
            index, constructor_calls, members=frozenset({"tool", "tool_plain"}),
        )
    ]
    invocations = []
    variant_registrations = []
    registrations_by_owner: dict[str, list[int]] = {}
    for i, registration in enumerate(registrations):
        registrations_by_owner.setdefault(registration["owner_site"], []).append(i)
    factory_contexts = list(factory_invocations(index, constructor_calls, calls))
    for invocation in factory_contexts:
        owner = _key(invocation.allocation.site)
        caller = _key(invocation.caller.site)
        invocation_id = len(invocations)
        invocations.append({
            "caller_site": caller,
            "template_site": owner,
            "factory_definition_site": _key(invocation.factory.span),
            "return_site": _key(invocation.return_site),
            "return_tuple_index": invocation.tuple_index,
            "source_context": classify_source_context(Path(invocation.caller.site.path)),
            "boolean_arguments": dict(invocation.boolean_arguments),
            "resolution": "partial",
            "runtime_reachability": "not_verified",
        })
        branch_values = {_key(span): value for span, value in invocation.branch_values}
        for i in registrations_by_owner.get(owner, []):
            registration = registrations[i]
            # Only same-function local registrations are in this return contract.
            if registration["helper_call_site"] or "." in registration["receiver"]:
                continue
            conditions = registration["conditions"]
            values = [branch_values.get(condition) for condition in conditions]
            if False in values:
                status = "literal_branch_excluded"
            elif None in values:
                status = "conditional_unresolved"
            elif conditions:
                status = "literal_branch_selected"
            else:
                status = "no_local_branch_anchor"
            variant_registrations.append({
                **registration,
                "invocation_index": invocation_id,
                "registration_index": i,
                "caller_site": caller,
                "source_context": classify_source_context(Path(invocation.caller.site.path)),
                "condition_status": status,
                "effective_authority": "unresolved",
            })
    templates = list(class_collection_templates(
        index, constructor_calls, members=frozenset({"tool", "tool_plain"}),
    ))
    class_callers = [
        {
            "caller_site": _key(item.caller.site),
            "caller_binding_basis": item.caller.binding_basis,
            "class_definition_site": _key(item.template.class_symbol.span),
            "initializer_site": _key(item.template.initializer),
            "constructor_site": _key(item.template.allocation.site),
            "constructor_binding_basis": item.template.allocation.binding_basis,
            "registration_site": _key(item.template.registration),
            "collection_site": _key(item.template.collection),
            "argument_site": _key(item.argument) if item.argument else None,
            "producer_site": _key(item.producer.site) if item.producer else None,
            "producer_definition_site": _key(item.producer.target.span) if item.producer else None,
            "membership_status": item.status,
            "alternatives": [
                {
                    "return_site": _key(arm.site),
                    "conditions": [
                        {"predicate_site": _key(site), "polarity": polarity}
                        for site, polarity in arm.conditions
                    ],
                    "items": [
                        {"item_site": _key(site), "definition_site": _key(symbol.span),
                         "name": symbol.name, "decorator_sites": _callable_decorator_sites(symbol)}
                        for site, symbol in arm.items
                    ],
                }
                for arm in item.alternatives
            ],
            "source_context": classify_source_context(Path(item.caller.site.path)),
            "class_dispatch_unresolved": True,
            "runtime_reachability": "not_verified",
            "effective_authority": "unresolved",
        }
        for item in class_collection_callers(index, templates, calls)
    ]
    report = {
        "scope": "bounded_module_assignment_candidates_not_complete_inventory",
        "score_eligible": False,
        "sdk_dependency_evidence": dependency_evidence,
        "index_diagnostics": dict(sorted(index.diagnostics.items())),
        "unresolved_attempts": diagnostics,
        # Distinct evidence population: sites may be shared factory templates
        # or test constructs. Never sum them with materialized candidates.
        "source_constructor_sites": [
            {
                "path": call.site.path, "line": call.site.line, "column": call.site.column,
                "lexical_scope": list(call.lexical_scope),
                "source_context": classify_source_context(Path(call.site.path)),
                "import_witness": _key(call.target.span),
                "binding_basis": call.binding_basis,
                "resolution": "partial",
                "identity_kind": "source_call_occurrence",
                "sdk_argument_shape": constructor_shape(call, dependency_evidence),
                "runtime_reachability": "not_verified",
            }
            for call in constructor_calls
        ],
        "class_collection_templates": [
            {
                "constructor_site": _key(template.allocation.site),
                "constructor_binding_basis": template.allocation.binding_basis,
                "initializer_site": _key(template.initializer),
                "collection_site": _key(template.collection),
                "loop_site": _key(template.loop),
                "registration_site": _key(template.registration),
                "parameter_site": _key(template.parameter) if template.parameter else None,
                "collection_source": template.source_kind,
                "collection_attribute": template.collection_attribute,
                "receiver_attribute": template.receiver_attribute,
                "member": template.member,
                "literal_item_witnesses": [
                    {"item_site": _key(site), "definition_site": _key(symbol.span)}
                    for site, symbol in template.literal_items
                ],
                "class_dispatch_unresolved": True,
                "class_has_explicit_dispatch_boundary": template.class_has_explicit_dispatch_boundary,
                "source_context": classify_source_context(Path(template.registration.path)),
                "identity_kind": "initializer_source_template",
                "resolution": "partial",
                "caller_collection_membership": "unresolved",
                "effective_authority": "unresolved",
            }
            for template in templates
        ],
        "class_collection_caller_witnesses": class_callers,
        "scoped_registration_witnesses": registrations,
        "factory_invocation_witnesses": invocations,
        "variant_registration_witnesses": variant_registrations,
        "semantic_discovery": discovery.as_dict(),
    }
    if include_wave_d_candidate:
        from horustrace.wave_d_security_candidate import build_wave_d_candidate

        report["wave_d_candidate"] = build_wave_d_candidate(
            index, discovery, report, factory_contexts=factory_contexts,
            dependency_evidence=dependency_evidence,
        )
    return report
