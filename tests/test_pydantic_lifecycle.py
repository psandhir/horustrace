"""Source-only Pydantic lifecycle witnesses: never execute target code."""
import ast
from pathlib import Path

from horustrace.adapters.pydantic_ai import (
    _is_pydantic_agent_call,
    _pydantic_agent_imports,
    _target_names,
)
from horustrace.pydantic_lifecycle import collect_pydantic_constructor_phases
from horustrace.scanner import scan


def _phases(source: str):
    tree = ast.parse(source)
    names, modules = _pydantic_agent_imports(tree)
    return collect_pydantic_constructor_phases(
        tree,
        is_constructor=lambda call: _is_pydantic_agent_call(call, names, modules),
        assignment_targets=_target_names,
    )


def test_reconstructed_self_agent_keeps_initial_source_constructor(
    tmp_path: Path,
) -> None:
    target = tmp_path / "mcp_agent.py"
    target.write_text(
        """from pydantic_ai import Agent as PydanticAgent, RunContext

class SSEMCPAgent:
    def __init__(self):
        self.agent = PydanticAgent("openai:first")

        @self.agent.tool
        async def date_tool(ctx: RunContext) -> str:
            return "today"

    def _update_system_prompt(self, available_tools):
        if available_tools:
            self.agent = PydanticAgent("openai:replacement")
            for tool in available_tools:
                self.agent.tool(tool)

class Agent:
    def __init__(self):
        self.agent = "not a Pydantic agent"

outer = Agent()
""",
        encoding="utf-8",
    )
    graph, _ = scan(tmp_path)
    pydantic = [
        item for item in graph.agents
        if item.metadata.get("framework") == "pydantic-ai"
    ]
    assert len(pydantic) == 1
    agent = pydantic[0]
    assert agent.name == "self.agent"
    assert agent.location is not None and agent.location.line == 5
    assert agent.metadata["source_binding_scope"] == "SSEMCPAgent"
    assert agent.metadata["lifecycle_reconstruction_source_only"] is True
    assert agent.metadata["lifecycle_effective_tool_authority"] == "unresolved"
    witnesses = agent.metadata["constructor_phases"]
    assert len(witnesses) == 2
    assert [phase["line"] for phase in witnesses] == [5, 13]
    assert [phase["phase"] for phase in witnesses] == [
        "initial_source_constructor", "source_reconstruction"
    ]
    assert witnesses[0]["conditional"] is False
    assert witnesses[1]["conditions"] == ["if (available_tools)"]
    assert all(phase["runtime_effectiveness"] == "not_verified" for phase in witnesses)
    assert any(tool.name == "date_tool" for tool in agent.tools)
    assert not any(item.name == "outer" for item in pydantic)


def test_same_attribute_in_different_classes_is_not_one_lifecycle() -> None:
    source = """from pydantic_ai import Agent

class First:
    def __init__(self):
        self.agent = Agent("openai:first")

class Second:
    def __init__(self):
        self.agent = Agent("openai:second")
"""
    phases = _phases(source)["self.agent"]
    assert len(phases) == 2
    assert {phase.scope for phase in phases} == {"First", "Second"}
    assert {phase.enclosing_function for phase in phases} == {"__init__"}


def test_distinct_class_collision_is_explicitly_diagnosed(tmp_path: Path) -> None:
    (tmp_path / "agent.py").write_text(
        """from pydantic_ai import Agent
class First:
    def __init__(self):
        self.agent = Agent("openai:first")
class Second:
    def __init__(self):
        self.agent = Agent("openai:second")
""",
        encoding="utf-8",
    )
    graph, _ = scan(tmp_path)
    assert any(
        "different lexical scopes" in diagnostic.message
        for diagnostic in graph.coverage.diagnostics
    )
    agents = [
        item for item in graph.agents
        if item.metadata.get("framework") == "pydantic-ai"
    ]
    assert len(agents) == 2
    assert {item.name for item in agents} == {
        "First::self.agent", "Second::self.agent"
    }
    assert len({item.metadata["instance_key"] for item in agents}) == 2
    assert all(item.metadata["source_ownership_unresolved"] for item in agents)
    assert all(len(item.metadata["constructor_phases"]) == 1 for item in agents)


def test_conditional_else_branches_are_source_only() -> None:
    source = """from pydantic_ai import Agent
class Wrapper:
    def configure(self, enabled):
        if enabled:
            self.agent = Agent("openai:enabled")
        else:
            self.agent = Agent("openai:disabled")
"""
    phases = _phases(source)["self.agent"]
    assert len(phases) == 2
    assert phases[0].scope == phases[1].scope == "Wrapper"
    assert phases[0].conditions == ("if (enabled)",)
    assert phases[1].conditions == ("else of (enabled)",)


def test_unrelated_local_agent_does_not_enter_constructor_lifecycle() -> None:
    assert _phases(
        """from pydantic_ai import Agent as PydanticAgent
class Agent:
    pass
bad = Agent()
good = PydanticAgent("openai:valid")
"""
    ).keys() == {"good"}


def test_early_return_guard_controls_reconstruction() -> None:
    source = """from pydantic_ai import Agent
class Wrapper:
    def __init__(self):
        self.agent = Agent("openai:initial")

    def refresh(self):
        if not self.available_tools:
            return
        prompt = self.build_prompt()
        self.agent = Agent("openai:replacement", system_prompt=prompt)
"""
    phases = _phases(source)["self.agent"]
    assert len(phases) == 2
    assert phases[0].conditions == ()
    assert phases[1].conditions == ("else of (not self.available_tools)",)
    assert phases[1].as_source_witness(initial=False)["conditional"] is True
    assert phases[1].as_source_witness(initial=False)["runtime_effectiveness"] == (
        "not_verified"
    )


def test_nonterminating_branch_is_not_a_guard() -> None:
    phases = _phases(
        """from pydantic_ai import Agent
def configure(enabled):
    if enabled:
        print("enabled")
    agent = Agent("openai:unconditional")
"""
    )["agent"]
    assert phases[0].conditions == ()


def test_partial_nested_return_is_not_a_guard() -> None:
    phases = _phases(
        """from pydantic_ai import Agent
def configure(enabled, stop):
    if enabled:
        if stop:
            return
    agent = Agent("openai:reachable_from_both_arms")
"""
    )["agent"]
    assert phases[0].conditions == ()


def test_terminating_else_branch_preserves_positive_guard() -> None:
    phases = _phases(
        """from pydantic_ai import Agent
def configure(enabled):
    if enabled:
        print("enabled")
    else:
        raise ValueError("disabled")
    agent = Agent("openai:guarded")
"""
    )["agent"]
    assert phases[0].conditions == ("if (enabled)",)


def test_nested_function_return_does_not_terminate_outer_branch() -> None:
    phases = _phases(
        """from pydantic_ai import Agent
def configure(enabled):
    if enabled:
        def helper():
            return
    agent = Agent("openai:reachable")
"""
    )["agent"]
    assert phases[0].conditions == ()


def test_independent_methods_do_not_inherit_early_return_guards() -> None:
    phases = _phases(
        """from pydantic_ai import Agent
class Wrapper:
    def refresh(self):
        if not self.ready:
            return
        self.agent = Agent("openai:refresh")

    def reset(self):
        self.agent = Agent("openai:reset")
"""
    )["self.agent"]
    assert phases[0].conditions == ("else of (not self.ready)",)
    assert phases[1].conditions == ()


def test_colliding_function_locals_do_not_share_authority(tmp_path: Path) -> None:
    (tmp_path / "agents.py").write_text(
        """from pydantic_ai import Agent

def first():
    agent = Agent("openai:first")
    @agent.tool_plain
    def read():
        return "first"
    return agent

def second():
    agent = Agent("openai:second")
    @agent.tool_plain
    def write():
        return "second"
    return agent
""",
        encoding="utf-8",
    )
    graph, _ = scan(tmp_path)
    agents = [
        item for item in graph.agents
        if item.metadata.get("framework") == "pydantic-ai"
    ]
    assert {item.name for item in agents} == {"first::agent", "second::agent"}
    assert len(agents) == 2
    assert all(item.metadata["source_ownership_unresolved"] for item in agents)
    assert all(not item.tools and not item.mcp_servers for item in agents)
    by_name = {item.name: item for item in agents}
    for name, expected in (("first::agent", "read"), ("second::agent", "write")):
        witnesses = by_name[name].metadata["scoped_tool_registration_witnesses"]
        assert len(witnesses) == 1
        assert witnesses[0]["tool_name"] == expected
        assert witnesses[0]["runtime_effectiveness"] == "not_verified"


def test_colliding_classes_keep_separate_reconstruction_witnesses(
    tmp_path: Path,
) -> None:
    (tmp_path / "agents.py").write_text(
        """from pydantic_ai import Agent

class First:
    def __init__(self):
        self.agent = Agent("openai:first")

    def refresh(self, enabled):
        if enabled:
            self.agent = Agent("openai:replacement")

class Second:
    def __init__(self):
        self.agent = Agent("openai:second")
""",
        encoding="utf-8",
    )
    graph, _ = scan(tmp_path)
    agents = {
        item.name: item for item in graph.agents
        if item.metadata.get("framework") == "pydantic-ai"
    }
    assert set(agents) == {"First::self.agent", "Second::self.agent"}
    first = agents["First::self.agent"].metadata["constructor_phases"]
    second = agents["Second::self.agent"].metadata["constructor_phases"]
    assert [phase["line"] for phase in first] == [5, 9]
    assert [phase["line"] for phase in second] == [13]
    assert first[1]["conditional"] is True
