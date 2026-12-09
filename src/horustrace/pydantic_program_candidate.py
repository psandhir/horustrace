"""Pydantic source-constructor candidate projection into existing SemanticDiscovery.

This is not the production adapter. Unknown SDK version, registration,
reachability and effects remain separate from source expression resolution.
"""
from pathlib import Path

from horustrace.models import EvidenceFact, SourceLocation
from horustrace.python_program import PythonSourceIndex, SourceSpan
from horustrace.python_values import Collection, ExternalCall, Literal, PythonValueResolver
from horustrace.python_values import Reference
from horustrace.semantic_discovery import (
    SemanticBinding,
    SemanticBindingKind,
    SemanticDiscovery,
    SemanticEntity,
    SemanticEntityKind,
    SemanticResolution,
    stable_binding_id,
    stable_entity_id,
)
from horustrace.source_context import classify_source_context


def _loc(span: SourceSpan) -> SourceLocation:
    return SourceLocation(Path(span.path), span.line, span.column)


def _key(span: SourceSpan) -> str:
    return f"{span.path}:{span.line}:{span.column}"


def build_pydantic_program_candidate(index: PythonSourceIndex) -> SemanticDiscovery:
    """Project explicit module-assigned Agent calls and constructor tool candidates.

    Aliases to the same resolved allocation/call-context share an identity.
    Tool definitions are separate from registration observations. No effective
    authority is emitted; SDK version and runtime availability are unverified.
    """
    entities: dict[str, SemanticEntity] = {}
    bindings: dict[str, SemanticBinding] = {}
    resolver = PythonValueResolver(index)
    for module, unit in sorted(index.modules.items()):
        for name, symbol in sorted(unit.bindings.items()):
            if symbol.kind != "assignment":
                continue
            value = resolver.assignment(module, name)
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
                    provenance=[EvidenceFact(
                        entity_id, "imported Agent constructor candidate",
                        "observed", _loc(value.site),
                    )],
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
            alias = f"{module}.{name}"
            if alias not in agent.metadata["aliases"]:
                agent.metadata["aliases"].append(alias)
            tools = kwargs.get("tools")
            if not isinstance(tools, Collection):
                continue
            for tool in tools.items:
                if not isinstance(tool, Reference) or tool.symbol.kind != "function":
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
                basis = "constructor_tools_argument_candidate"
                binding_id = stable_binding_id(
                    source_id=entity_id, target_id=tool_id,
                    kind=SemanticBindingKind.CONTAINS, basis=basis,
                )
                bindings[binding_id] = SemanticBinding(
                    binding_id, entity_id, tool_id, SemanticBindingKind.CONTAINS,
                    basis, SemanticResolution.PARTIAL, location=_loc(value.site),
                    provenance=[EvidenceFact(
                        entity_id, basis, "observed", _loc(value.site),
                    )],
                    metadata={"effective_authority": "unresolved"},
                )
    result = SemanticDiscovery(
        entities=list(entities.values()), bindings=list(bindings.values()),
    )
    result.validate()
    return result
