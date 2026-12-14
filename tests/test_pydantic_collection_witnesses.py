"""B16 source composition controls; no runtime catalogue inference."""
from pathlib import Path

from horustrace.pydantic_collection_witnesses import constructor_collection_witnesses
from horustrace.pydantic_program_candidate import build_pydantic_program_report
from horustrace.python_program import PythonSourceIndex


def _index(root: Path, source: str):
    (root / "app.py").write_text(source, encoding="utf-8")
    return PythonSourceIndex(root, [Path("app.py")])


def test_direct_toolsets_and_local_client_are_source_witnesses(tmp_path):
    index = _index(tmp_path, """from pydantic_ai import Agent, Tool
from pydantic_ai.mcp import MCPServerStdio
def delegate(): return 1
def prepare(): return True
async def make():
    client = MCPServerStdio('python', ['provider.py'])
    wrappers = [Tool(delegate, prepare=prepare)]
    agent = Agent('model', tools=wrappers, toolsets=[client])
    return agent
""")
    rows = constructor_collection_witnesses(index)
    by_field = {r["field"]: r for r in rows}
    assert set(by_field) == {"tools", "toolsets"}
    tool = by_field["tools"]["items"][0]
    client = by_field["toolsets"]["items"][0]
    assert tool["status"] == "wrapped_callable_candidate"
    assert tool["callable_site"] == "app.py:3:1"
    assert tool["wrapper_options"] == ["prepare"]
    assert client["status"] == "mcp_client_configuration_candidate"
    candidate = build_pydantic_program_report(index, include_wave_d_candidate=True)["wave_d_candidate"]
    assert candidate["summary"]["constructor_collection_rows"] == 2
    assert candidate["summary"]["added_bindings"] == {}
    assert candidate["summary"]["dispositions"]["canonical_owner_unresolved"] == 2
    assert set(candidate["source_sha256"]) == {"app.py"}


def test_module_client_toolsets_use_existing_canonical_owner(tmp_path):
    index = _index(tmp_path, """from pydantic_ai import Agent
from pydantic_ai.mcp import MCPServerStreamableHTTP
agent = Agent('model', toolsets=[MCPServerStreamableHTTP('https://example.invalid/mcp')])
""")
    report = build_pydantic_program_report(index, include_wave_d_candidate=True)
    candidate = report["wave_d_candidate"]
    assert candidate["summary"]["added_bindings"] == {"agent_binds_client": 1}
    edge = candidate["semantic_discovery"]["bindings"][0]
    assert edge["resolution"] == "partial"
    assert edge["metadata"]["effective_authority"] == "unresolved"
    assert candidate["authority_claims"] == 0
    assert not candidate["score_eligible"]


def test_dynamic_rebound_escaped_and_shadowed_values_abstain(tmp_path):
    index = _index(tmp_path, """from pydantic_ai import Agent, Tool
from pydantic_ai.mcp import MCPServerStdio
def run(dynamic, Tool):
    client = MCPServerStdio('python', ['provider.py'])
    client = dynamic
    escaped = [MCPServerStdio('python', ['other.py'])]
    consume(escaped)
    a = Agent('a', toolsets=[client])
    b = Agent('b', tools=[Tool(dynamic)])
    c = Agent('c', toolsets=dynamic or None)
    d = Agent('d', toolsets=escaped)
""")
    rows = constructor_collection_witnesses(index)
    assert len(rows) == 4
    assert sum(r["status"] == "collection_unresolved" for r in rows) == 2
    assert all(item["status"] == "item_unresolved" for r in rows for item in r["items"])


def test_same_line_client_composition_preserves_native_ambiguity_boundary(tmp_path):
    index = _index(tmp_path, """from pydantic_ai import Agent
from pydantic_ai.mcp import MCPServerStdio, MCPServerStreamableHTTP
clients = [MCPServerStdio('python', ['provider.py']), MCPServerStreamableHTTP('https://example.invalid/mcp')]
agent = Agent('model', toolsets=clients)
""")
    candidate = build_pydantic_program_report(index, include_wave_d_candidate=True)["wave_d_candidate"]
    assert candidate["summary"]["constructor_collection_items"] == {
        "mcp_client_configuration_candidate": 2,
    }
    assert candidate["summary"]["dispositions"]["mcp_client_line_identity_ambiguous"] == 2
    assert candidate["summary"]["added_bindings"] == {}
    assert all(e["kind"] != "mcp_client" for e in candidate["semantic_discovery"]["entities"])
    assert set(candidate["source_sha256"]) == {"app.py"}


def test_distinct_line_clients_remain_distinct_source_candidates(tmp_path):
    index = _index(tmp_path, """from pydantic_ai import Agent
from pydantic_ai.mcp import MCPServerStreamableHTTP
clients = [
    MCPServerStreamableHTTP('https://example.invalid/one'),
    MCPServerStreamableHTTP('https://example.invalid/two'),
]
agent = Agent('model', toolsets=clients)
""")
    candidate = build_pydantic_program_report(index, include_wave_d_candidate=True)["wave_d_candidate"]
    assert candidate["summary"]["added_bindings"] == {"agent_binds_client": 2}
    clients = [e for e in candidate["semantic_discovery"]["entities"] if e["kind"] == "mcp_client"]
    assert len({e["entity_id"] for e in clients}) == 2
    assert candidate["authority_claims"] == 0


def test_b15_factory_contexts_reuse_b16_composition_without_role_collapse(tmp_path):
    from horustrace.pydantic_sdk_contracts import _CONTRACTS

    (tmp_path / "factory.py").write_text("""from pydantic_ai import Agent, Tool
from pydantic_ai.mcp import MCPServerStreamableHTTP
def delegate(): return 1
async def make():
    agent = Agent("model", tools=[Tool(delegate)], toolsets=[MCPServerStreamableHTTP("https://example.invalid/mcp")])
    return agent, object()
""", encoding="utf-8")
    (tmp_path / "app.py").write_text("""from factory import make
async def run():
    agent, deps = await make()
""", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests/test_factory.py").write_text("""from factory import make
async def test_make():
    agent, deps = await make()
""", encoding="utf-8")
    index = PythonSourceIndex(tmp_path, sorted(tmp_path.rglob("*.py")))
    version = "1.70.0"
    dependency = {"declared_lock_version_candidate": version,
                  "contract": _CONTRACTS[version], "boundaries": []}
    candidate = build_pydantic_program_report(
        index, dependency_evidence=dependency, include_wave_d_candidate=True,
    )["wave_d_candidate"]
    graph = candidate["semantic_discovery"]
    owners = {e["entity_id"]: e for e in graph["entities"] if e["kind"] == "agent"}
    assert len(owners) == 2
    assert candidate["summary"]["factory_context_source_roles"] == {"runtime": 1, "test": 1}
    assert candidate["summary"]["added_bindings"] == {"agent_binds_client": 2, "contains": 2}
    for edge in graph["bindings"]:
        owner = owners[edge["source_id"]]
        metadata = edge["metadata"]
        assert metadata["call_context"] == owner["metadata"]["call_context"]
        assert metadata["source_context"] == owner["metadata"]["source_context"]
        assert metadata["constructor_source_context"] == "runtime"
        assert metadata["runtime_instance_identity"] == "unresolved"
        assert metadata["effective_authority"] == "unresolved"
        assert edge["resolution"] == "partial"
    assert candidate["authority_claims"] == candidate["findings_claims"] == candidate["attack_path_claims"] == 0
    assert not candidate["score_eligible"]
