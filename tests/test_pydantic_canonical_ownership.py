"""Canonical ownership is retained through authority and potential-risk paths."""
from pathlib import Path

from horustrace.analysis import build_attack_paths
from horustrace.effective_authority import effective_authority_relationships
from horustrace.models import Agent, Graph, InputSource, SourceLocation, Tool
from horustrace.rules.builtin import evaluate


def test_two_same_name_agents_keep_distinct_path_and_finding_owners(tmp_path: Path) -> None:
    graph = Graph()
    for index in (1, 2):
        location = SourceLocation(tmp_path / f"agent{index}.py", 1)
        agent = Agent(
            name="agent",
            location=location,
            metadata={
                "framework": "pydantic-ai",
                "instance_key": f"instance-{index}",
                "canonical_agent_id": f"source-{index}",
            },
            inputs=[InputSource(name="request", trust="untrusted", kind="user")],
            tools=[Tool(
                name="execute", kind="function",
                capabilities={"process.execute"}, location=location,
            )],
        )
        graph.agents.append(agent)
    graph.attack_paths = build_attack_paths(graph)
    paths = [path for path in graph.attack_paths if path.path_id == "PATH001"]
    assert {p.metadata["canonical_agent_id"] for p in paths} == {"source-1", "source-2"}
    assert len(paths) == 2
    relations = effective_authority_relationships(graph)
    assert {r.canonical_agent_id for r in relations} == {"source-1", "source-2"}
    findings = [f for f in evaluate(graph) if f.rule_id == "PATH001"]
    assert {f.as_dict()["canonical_agent_id"] for f in findings} == {"source-1", "source-2"}
