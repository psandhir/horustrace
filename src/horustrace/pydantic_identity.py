"""Portable, source-only Pydantic logical agent identity.

The v1 identifier is scoped to a scan root and source revision. It is not a
runtime principal, a cross-repository identity, or a replacement for legacy
instance keys until downstream ownership consumers are migrated.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from horustrace.models import Agent, Graph


def _identity_source(agent: Agent, root: Path) -> dict[str, str | int] | None:
    location = agent.location
    scope = agent.metadata.get("source_binding_scope")
    binding = agent.metadata.get("source_alias")
    if (
        location is None
        or not isinstance(scope, str)
        or not scope
        or not isinstance(binding, str)
        or not binding
        or location.path.suffix != ".py"
        or not location.line
        or not location.column
    ):
        return None
    try:
        relative = location.path.resolve().relative_to(root).as_posix()
    except ValueError:
        return None
    source: dict[str, str | int] = {
        "framework": "pydantic-ai",
        "path": relative,
        "scope": scope,
        "binding": binding,
        "line": location.line,
        "column": location.column,
    }
    if agent.metadata.get("factory_return"):
        site = agent.metadata.get("factory_source_site")
        if not isinstance(site, dict):
            return None
        if site.get("kind") not in {"factory_assignment", "factory_definition"}:
            return None
        if not isinstance(site.get("factory"), str):
            return None
        for key in ("line", "column", "constructor_line", "constructor_column",
                    "factory_definition_line"):
            if type(site.get(key)) is not int or site[key] <= 0:
                return None
        if (site["constructor_line"], site["constructor_column"]) != (
            location.line, location.column,
        ):
            return None
        source.update({
            "binding_kind": site["kind"],
            "factory": site["factory"],
            "factory_definition_line": site["factory_definition_line"],
            "line": site["line"],
            "column": site["column"],
            "constructor_line": site["constructor_line"],
            "constructor_column": site["constructor_column"],
        })
    return source


def annotate_pydantic_source_identities(graph: Graph, root: Path) -> None:
    """Publish unique source IDs without changing authority joins.

    Fail closed if source evidence is incomplete or more than one inventory
    record claims the same source identity. Never disambiguate by scan order.
    """
    base = root.resolve()
    candidates: dict[str, list[Agent]] = {}
    for agent in graph.agents:
        if agent.metadata.get("framework") != "pydantic-ai":
            continue
        agent.metadata.pop("canonical_agent_id", None)
        agent.metadata.pop("canonical_agent_identity", None)
        agent.metadata["canonical_agent_identity_status"] = "unresolved_source"
        source = _identity_source(agent, base)
        if source is None:
            continue
        payload = json.dumps(source, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        key = f"pydantic-source-v1:{digest}"
        agent.metadata["canonical_agent_identity"] = source
        candidates.setdefault(key, []).append(agent)

    for key, agents in candidates.items():
        if len(agents) != 1:
            for agent in agents:
                agent.metadata["canonical_agent_identity_status"] = "ambiguous_source"
            continue
        agent = agents[0]
        agent.metadata["canonical_agent_id"] = key
        agent.metadata["canonical_agent_identity_status"] = "source_qualified"
