"""Scoped registrations retain exact local definitions and fail closed."""
from pathlib import Path

from horustrace.adapters.pydantic_ai import scan_python_file
from horustrace.scanner import scan

SOURCE = """from pydantic_ai import Agent

def lookup():
    return "global"

def first():
    agent = Agent("openai:first")
    def lookup():
        return "first"
    local_tool = lookup
    agent.tool_plain(local_tool, requires_approval=True)
    return agent

def second():
    agent = Agent("openai:second")
    def lookup():
        return "second"
    agent.tool_plain(lookup)
    return agent
"""


def test_local_function_and_alias_bind_by_definition_not_name(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(SOURCE, encoding="utf-8")
    graph = scan_python_file(path)
    agents = {agent.name: agent for agent in graph.agents}
    assert set(agents) == {"first::agent", "second::agent"}
    first, second = agents["first::agent"], agents["second::agent"]
    assert [tool.name for tool in first.tools] == ["lookup"]
    assert [tool.name for tool in second.tools] == ["lookup"]
    assert first.tools[0].approval is True
    assert second.tools[0].approval is None
    assert first.tools[0].metadata["definition_line"] == 8
    assert second.tools[0].metadata["definition_line"] == 16
    assert all(
        agent.tools[0].metadata["source_function_resolution"] == "lexical_local"
        for agent in (first, second)
    )


def test_repository_enrichment_does_not_guess_same_name_global(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        "import subprocess\n" + SOURCE.replace(
            'return "global"',
            'return subprocess.run(["echo", "global"])',
        ),
        encoding="utf-8",
    )
    graph, _ = scan(tmp_path)
    agents = [a for a in graph.agents if a.metadata.get("framework") == "pydantic-ai"]
    assert len(agents) == 2
    for agent in agents:
        assert len(agent.tools) == 1
        tool = agent.tools[0]
        assert "process.execute" not in tool.capabilities
        assert "source_function_key" not in tool.metadata
        assert not tool.metadata.get("repository_effect_resolved")
        assert tool.metadata["transitive_source_effects_unresolved"] is True


def test_agent_rebinding_or_unknown_callable_stops_resolution(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        """from pydantic_ai import Agent

def first():
    agent = Agent("openai:first")
    def local():
        return "first"
    agent = other()
    agent.tool_plain(local)

def second():
    agent = Agent("openai:second")
    agent.tool_plain(imported_tool)
""",
        encoding="utf-8",
    )
    graph = scan_python_file(path)
    assert len(graph.agents) == 2
    assert all(not agent.tools for agent in graph.agents)


def test_class_local_registration_does_not_cross_scopes(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        """from pydantic_ai import Agent

class First:
    def __init__(self):
        self.agent = Agent("openai:first")
        def first_tool():
            return "first"
        self.agent.tool_plain(first_tool)

class Second:
    def __init__(self):
        self.agent = Agent("openai:second")
        def second_tool():
            return "second"
        self.agent.tool_plain(second_tool)
""",
        encoding="utf-8",
    )
    graph = scan_python_file(path)
    assert {a.name: {t.name for t in a.tools} for a in graph.agents} == {
        "First::self.agent": {"first_tool"},
        "Second::self.agent": {"second_tool"},
    }


def test_keyword_registration_preserves_local_callable_and_approval(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        SOURCE.replace(
            "tool_plain(local_tool, requires_approval=True)",
            "tool_plain(func=local_tool, requires_approval=True)",
        ).replace("tool_plain(lookup)", "tool_plain(func=lookup)"),
        encoding="utf-8",
    )
    graph = scan_python_file(path)
    agents = {a.name: a for a in graph.agents}
    assert [t.name for t in agents["first::agent"].tools] == ["lookup"]
    assert agents["first::agent"].tools[0].approval is True
    assert [t.name for t in agents["second::agent"].tools] == ["lookup"]


def test_duplicate_callable_argument_is_not_resolved(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        SOURCE.replace("tool_plain(lookup)", "tool_plain(lookup, func=lookup)"),
        encoding="utf-8",
    )
    graph = scan_python_file(path)
    agents = {a.name: a for a in graph.agents}
    assert not agents["second::agent"].tools
