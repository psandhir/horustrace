"""Source-local decorator ownership must not cross colliding bindings."""
from pathlib import Path

from horustrace.adapters.pydantic_ai import scan_python_file


def test_scoped_class_decorators_and_rebinding_boundary(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        """from pydantic_ai import Agent

class First:
    def __init__(self):
        self.agent = Agent("openai:first")
        @self.agent.tool_plain
        def search():
            return "first"
        self.agent = other()
        @self.agent.tool_plain
        def wrong():
            return "unknown"

class Second:
    def __init__(self):
        self.agent = Agent("openai:second")
        @self.agent.tool_plain
        def ledger():
            return "second"
""",
        encoding="utf-8",
    )
    graph = scan_python_file(path)
    agents = {a.name: a for a in graph.agents}
    assert set(agents) == {"First::self.agent", "Second::self.agent"}
    assert {a.name: {t.name for t in a.tools} for a in agents.values()} == {
        "First::self.agent": {"search"}, "Second::self.agent": {"ledger"},
    }
    assert all(
        t.metadata["binding_origin"] == "scoped_adjacent_decorator"
        for a in agents.values() for t in a.tools
    )
    assert all(a.metadata["source_ownership_unresolved"] for a in agents.values())


def test_conditional_constructor_and_intervening_call_are_unresolved(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        """from pydantic_ai import Agent

def first(enabled):
    if enabled:
        agent = Agent("openai:first")
    @agent.tool_plain
    def uncertain():
        return "first"

def second():
    agent = Agent("openai:second")
    configure(agent)
    @agent.tool_plain
    def uncertain():
        return "second"
""",
        encoding="utf-8",
    )
    graph = scan_python_file(path)
    assert len(graph.agents) == 2
    assert all(not a.tools for a in graph.agents)


def test_local_setup_and_unrelated_nested_nonlocal_preserve_decorator(
    tmp_path: Path,
) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        """from pydantic_ai import Agent

def first():
    captured = {}
    agent = Agent(model(captured))
    @agent.tool_plain
    def dig() -> str:
        return "dug"
    def callback():
        nonlocal captured
        captured = {}

def second():
    def model_fn():
        return "model"
    agent = Agent(model_fn())
    @agent.tool_plain
    async def hold() -> str:
        return "held"
""",
        encoding="utf-8",
    )
    graph = scan_python_file(path)
    assert {a.name: {t.name for t in a.tools} for a in graph.agents} == {
        "first::agent": {"dig"}, "second::agent": {"hold"},
    }


def test_receiver_nonlocal_remains_unresolved_after_setup(tmp_path: Path) -> None:
    path = tmp_path / "agents.py"
    path.write_text(
        """from pydantic_ai import Agent

def first():
    global agent
    agent = Agent("openai:model")
    @agent.tool_plain
    def wrong():
        return "unknown"

def second():
    agent = Agent("openai:model")
    @agent.tool_plain
    def correct():
        return "known"
""",
        encoding="utf-8",
    )
    graph = scan_python_file(path)
    assert {a.name: {t.name for t in a.tools} for a in graph.agents} == {
        "first::agent": set(), "second::agent": {"correct"},
    }
