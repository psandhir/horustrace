"""Portable source identities are independent of checkout paths."""
from copy import deepcopy
from pathlib import Path

from horustrace.models import Agent, Graph, SourceLocation
from horustrace.pydantic_identity import annotate_pydantic_source_identities
from horustrace.scanner import scan


SOURCE = """from pydantic_ai import Agent
class First:
    def __init__(self):
        self.agent = Agent("openai:first")
class Second:
    def __init__(self):
        self.agent = Agent("openai:second")
"""


def _scan_checkout(root: Path) -> dict[str, Agent]:
    for folder in ("alpha", "beta"):
        path = root / folder / "agents.py"
        path.parent.mkdir(parents=True)
        path.write_text(SOURCE, encoding="utf-8")
    graph, _ = scan(root)
    return {
        item.metadata["canonical_agent_id"]: item
        for item in graph.agents
        if item.metadata.get("framework") == "pydantic-ai"
    }


def test_portable_ids_distinguish_scopes_and_paths(tmp_path: Path) -> None:
    first = _scan_checkout(tmp_path / "checkout-a")
    second = _scan_checkout(tmp_path / "checkout-b")
    assert len(first) == len(second) == 4
    assert first.keys() == second.keys()
    for key, agent in first.items():
        assert key.startswith("pydantic-source-v1:")
        assert agent.metadata["canonical_agent_identity_status"] == "source_qualified"
        source = agent.metadata["canonical_agent_identity"]
        assert source == second[key].metadata["canonical_agent_identity"]
        assert source["path"] in {"alpha/agents.py", "beta/agents.py"}
        assert source["scope"] in {"First", "Second"}
        assert source["binding"] == "self.agent"
        assert agent.metadata["instance_key"] != second[key].metadata["instance_key"]


def test_single_constructor_has_source_identity(tmp_path: Path) -> None:
    path = tmp_path / "agent.py"
    path.write_text(
        'from pydantic_ai import Agent\nagent = Agent("openai:model")\n',
        encoding="utf-8",
    )
    graph, _ = scan(path)
    agent = next(item for item in graph.agents if item.name == "agent")
    source = agent.metadata["canonical_agent_identity"]
    assert source["scope"] == "<module>"
    assert source["path"] == "agent.py"
    assert source["line"] == 2
    assert source["column"] == 9


def test_duplicate_source_records_are_not_assigned_arbitrary_ids(tmp_path: Path) -> None:
    agent = Agent(
        name="agent",
        location=SourceLocation(tmp_path / "agent.py", 2, 9),
        metadata={
            "framework": "pydantic-ai",
            "source_alias": "agent",
            "source_binding_scope": "<module>",
            "instance_key": "legacy-key",
        },
    )
    graph = Graph()
    graph.agents = [agent]
    annotate_pydantic_source_identities(graph, tmp_path)
    assert agent.metadata["canonical_agent_id"]
    graph.agents.append(deepcopy(agent))
    annotate_pydantic_source_identities(graph, tmp_path)
    assert all(
        item.metadata["canonical_agent_identity_status"] == "ambiguous_source"
        and "canonical_agent_id" not in item.metadata
        and item.metadata["instance_key"] == "legacy-key"
        for item in graph.agents
    )


def test_incomplete_or_outside_source_remains_unresolved(tmp_path: Path) -> None:
    graph = Graph()
    graph.agents = [
        Agent(name="missing", metadata={"framework": "pydantic-ai"}),
        Agent(
            name="outside",
            location=SourceLocation(tmp_path.parent / "outside.py", 2, 9),
            metadata={
                "framework": "pydantic-ai",
                "source_alias": "outside",
                "source_binding_scope": "<module>",
            },
        ),
        Agent(name="other", metadata={"framework": "google-adk"}),
    ]
    annotate_pydantic_source_identities(graph, tmp_path)
    assert all(
        item.metadata["canonical_agent_identity_status"] == "unresolved_source"
        and "canonical_agent_id" not in item.metadata
        for item in graph.agents[:2]
    )
    assert "canonical_agent_identity_status" not in graph.agents[2].metadata
