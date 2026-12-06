"""Factory invocation identity is distinct from the shared constructor."""
import ast
from pathlib import Path

from horustrace.pydantic_symbols import ScopedSymbolIndex
from horustrace.scanner import scan


def _factory_agents(root: Path):
    root.mkdir()
    (root / "agents.py").write_text(
        """from pydantic_ai import Agent
def make_agent():
    return Agent("openai:model")

first = make_agent()
second = make_agent()
""",
        encoding="utf-8",
    )
    graph, _ = scan(root)
    return {
        item.name: item for item in graph.agents
        if item.metadata.get("framework") == "pydantic-ai"
    }


def test_factory_instances_have_portable_distinct_invocation_ids(tmp_path: Path) -> None:
    first = _factory_agents(tmp_path / "one")
    second = _factory_agents(tmp_path / "two")
    assert set(first) == set(second) == {"first", "second"}
    ids = {item.metadata["canonical_agent_id"] for item in first.values()}
    assert len(ids) == 2
    for name, line in (("first", 5), ("second", 6)):
        a, b = first[name], second[name]
        assert a.location.line == b.location.line == 3
        assert a.metadata["canonical_agent_id"] == b.metadata["canonical_agent_id"]
        source = a.metadata["canonical_agent_identity"]
        assert source["line"] == line
        assert source["binding_origin"] == "factory_assignment"
        witness = a.metadata["factory_source_witness"]
        assert witness["constructor_line"] == 3
        assert witness["invocation_line"] == line
        assert witness["runtime_effectiveness"] == "not_verified"


def _resolve(source: str):
    tree = ast.parse(source)
    index = ScopedSymbolIndex(tree)
    constructor = next(
        item for item in ast.walk(tree)
        if isinstance(item, ast.Call)
        and isinstance(item.func, ast.Name) and item.func.id == "Agent"
    )
    invocation = next(
        item for item in ast.walk(tree)
        if isinstance(item, ast.Call)
        and isinstance(item.func, ast.Name) and item.func.id == "make"
    )
    return index.factory_assignment(invocation, constructor, "agent")


def test_factory_shadowing_and_conditional_assignment_are_unresolved() -> None:
    assert _resolve("""def make():
    return Agent("one")
make = other
agent = make()
""") is None
    assert _resolve("""def make():
    return Agent("one")
if enabled:
    agent = make()
""") is None
    assert _resolve("""def make(Agent):
    return Agent("one")
agent = make()
""") is None


def test_indirect_and_decorated_factory_remain_unresolved() -> None:
    assert _resolve("""def make():
    prepare()
    return Agent("one")
agent = make()
""") is None
    assert _resolve("""@wrapper
def make():
    return Agent("one")
agent = make()
""") is None


def test_synthetic_factory_without_invocation_has_no_canonical_id(tmp_path: Path) -> None:
    (tmp_path / "agents.py").write_text(
        'from pydantic_ai import Agent\ndef make():\n    return Agent("openai:model")\n',
        encoding="utf-8",
    )
    graph, _ = scan(tmp_path)
    agent = next(item for item in graph.agents if item.name == "make")
    assert agent.metadata["canonical_agent_identity_status"] == "unresolved_source"
    assert "canonical_agent_id" not in agent.metadata
