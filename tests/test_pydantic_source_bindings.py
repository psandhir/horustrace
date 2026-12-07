"""Batch coverage for portable factory identity and literal scoped MCP."""
from pathlib import Path

from horustrace.adapters.pydantic_ai import scan_python_file
from horustrace.effective_authority import effective_authority_relationships
from horustrace.scanner import scan

FACTORY_SOURCE = """from pydantic_ai import Agent

def create_agent():
    return Agent("openai:model")

research_agent = create_agent()
finance_agent = create_agent()
"""

MCP_SOURCE = """from pydantic_ai import Agent
from pydantic_ai.mcp import MCPServerSSE as Server

class First:
    def __init__(self):
        self.agent = Agent("openai:model", toolsets=[Server("https://first.example/sse")])

class Second:
    def __init__(self):
        self.agent = Agent("openai:model", toolsets=[Server("https://second.example/sse")])
"""


def test_factory_instantiation_sites_are_portable(tmp_path: Path) -> None:
    identities = []
    for name in ("a", "b"):
        root = tmp_path / name
        root.mkdir()
        (root / "agents.py").write_text(FACTORY_SOURCE, encoding="utf-8")
        graph, _ = scan(root)
        agents = {a.name: a for a in graph.agents if a.metadata.get("framework") == "pydantic-ai"}
        assert set(agents) == {"research_agent", "finance_agent"}
        ids = {name: a.metadata["canonical_agent_id"] for name, a in agents.items()}
        assert len(set(ids.values())) == 2
        assert {
            a.metadata["canonical_agent_identity"]["line"] for a in agents.values()
        } == {6, 7}
        assert all(
            a.metadata["canonical_agent_identity"]["constructor_line"] == 4
            for a in agents.values()
        )
        identities.append(ids)
    assert identities[0] == identities[1]


def test_factory_redefinition_is_not_certified(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        FACTORY_SOURCE + '\ndef create_agent():\n    return Agent("openai:other")\n',
        encoding="utf-8",
    )
    graph, _ = scan(path)
    assert all(
        "canonical_agent_id" not in a.metadata
        for a in graph.agents if a.metadata.get("factory_return")
    )


def test_scoped_mcp_binding_and_authority_owner(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(MCP_SOURCE, encoding="utf-8")
    graph, _ = scan(tmp_path)
    agents = {a.name: a for a in graph.agents if a.metadata.get("framework") == "pydantic-ai"}
    assert set(agents) == {"First::self.agent", "Second::self.agent"}
    assert [s.url for s in agents["First::self.agent"].mcp_servers] == [
        "https://first.example/sse",
    ]
    assert [s.url for s in agents["Second::self.agent"].mcp_servers] == [
        "https://second.example/sse",
    ]
    relationships = [
        r for r in effective_authority_relationships(graph) if r.target_kind == "mcp_server"
    ]
    assert len(relationships) == 2
    for relation in relationships:
        assert relation.as_dict()["canonical_agent_id"] == agents[relation.agent].metadata[
            "canonical_agent_id"
        ]


def test_shadowed_mcp_import_remains_unresolved(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(MCP_SOURCE + "\nServer = unknown\n", encoding="utf-8")
    graph = scan_python_file(path)
    assert len(graph.agents) == 2
    assert all(not a.mcp_servers for a in graph.agents)


def test_annotated_factory_invocation_with_docstring(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        '''from pydantic_ai import Agent

def create_agent():
    """Return a fresh source agent."""
    return Agent("openai:model")

first: Agent = create_agent()
second: Agent = create_agent()
''',
        encoding="utf-8",
    )
    graph, _ = scan(tmp_path)
    agents = {a.name: a for a in graph.agents if a.metadata.get("framework") == "pydantic-ai"}
    assert set(agents) == {"first", "second"}
    assert len({a.metadata["canonical_agent_id"] for a in agents.values()}) == 2
    assert {a.metadata["canonical_agent_identity"]["line"] for a in agents.values()} == {7, 8}
    assert all(
        a.metadata["canonical_agent_identity"]["constructor_line"] == 5
        for a in agents.values()
    )


def test_factory_annotation_with_unknown_invocation_remains_unresolved(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        FACTORY_SOURCE.replace(
            "research_agent = create_agent()", "research_agent: Agent = create_agent(unknown)"
        ),
        encoding="utf-8",
    )
    graph, _ = scan(tmp_path)
    agent = next(a for a in graph.agents if a.name == "research_agent")
    assert "canonical_agent_id" not in agent.metadata
