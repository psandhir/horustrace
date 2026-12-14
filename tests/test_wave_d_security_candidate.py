"""Wave D candidate tranche: source relationships are not runtime authority."""
from pathlib import Path

from horustrace.pydantic_program_candidate import build_pydantic_program_report
from horustrace.pydantic_sdk_contracts import _CONTRACTS
from horustrace.python_program import PythonSourceIndex


def _report(root: Path, dependency=None):
    index = PythonSourceIndex(root, sorted(root.rglob("*.py")))
    return build_pydantic_program_report(
        index, dependency_evidence=dependency, include_wave_d_candidate=True,
    )


def _write(root: Path, *, ambiguous=False, provider=True):
    line = "servers = [MCPServerStdio('python', ['provider.py'])]"
    if ambiguous:
        line = ("servers = [MCPServerStdio('python', ['provider.py']), "
                "MCPServerStdio('python', ['provider.py'])]")
    (root / "app.py").write_text(
        "from pydantic_ai import Agent\n"
        "from pydantic_ai.mcp import MCPServerStdio\n"
        + line + "\n"
        "agent = Agent('test:model', mcp_servers=servers)\n"
        "alias = agent\n", encoding="utf-8")
    if provider:
        (root / "provider.py").write_text(
            "from mcp.server.fastmcp import FastMCP\n"
            "mcp = FastMCP('records')\n"
            "@mcp.tool(name='exported')\n"
            "def local_name(): return 1\n"
            "if __name__ == '__main__':\n"
            "    mcp.run()\n", encoding="utf-8")


def test_candidate_mcp_chain_reuses_canonical_agent(tmp_path):
    _write(tmp_path)
    report = _report(tmp_path)
    prior = report["semantic_discovery"]
    candidate = report["wave_d_candidate"]
    graph = candidate["semantic_discovery"]
    agents = [e for e in graph["entities"] if e["kind"] == "agent"]
    assert len(agents) == 1
    assert agents[0]["entity_id"] == next(e["entity_id"] for e in prior["entities"]
                                          if e["kind"] == "agent")
    assert set(candidate["summary"]["added_bindings"]) == {
        "agent_binds_client", "client_connects_to_server", "exposes_tool"}
    exposed = next(b for b in graph["bindings"] if b["kind"] == "exposes_tool")
    assert exposed["metadata"]["export_name"] == "exported"
    assert next(e for e in graph["entities"] if e["entity_id"] == exposed["target_id"])["name"] == "local_name"
    assert all(b["resolution"] == "partial" for b in graph["bindings"])
    assert all(b["metadata"]["effective_authority"] == "unresolved" for b in graph["bindings"])
    assert set(candidate["source_sha256"]) == {"app.py", "provider.py"}
    assert not candidate["score_eligible"]
    assert not candidate["production_projection"]
    assert candidate["authority_claims"] == candidate["findings_claims"] == candidate["attack_path_claims"] == 0
    assert candidate == _report(tmp_path)["wave_d_candidate"]


def test_same_line_clients_do_not_guess_identity(tmp_path):
    _write(tmp_path, ambiguous=True)
    candidate = _report(tmp_path)["wave_d_candidate"]
    assert candidate["summary"]["added_bindings"] == {}
    assert any(d["disposition"] == "exact_endpoint_or_upstream_link_unresolved"
               for d in candidate["diagnostics"])
    assert candidate["authority_claims"] == 0


def test_missing_provider_does_not_create_exposure_or_callability(tmp_path):
    _write(tmp_path, provider=False)
    candidate = _report(tmp_path)["wave_d_candidate"]
    assert candidate["summary"]["added_bindings"] == {"agent_binds_client": 1}
    assert all(b["kind"] != "agent_can_call"
               for b in candidate["semantic_discovery"]["bindings"])


def _qualified_dependency():
    version = "1.70.0"
    return {"declared_lock_version_candidate": version, "contract": _CONTRACTS[version],
            "boundaries": []}


def _factory(root: Path):
    (root / "factory.py").write_text(
        """from pydantic_ai import Agent
def common(): return 1
def conditional(): return 2
async def make(flag=True):
    agent = Agent("test:model")
    agent.tool_plain(common)
    if flag:
        agent.tool_plain(conditional)
    return agent, object()
""", encoding="utf-8")
    (root / "app.py").write_text(
        """from factory import make
async def run():
    a, deps = await make(False)
    b, deps = await make(True)
    c = make(True)
    d = await make(*args)
""", encoding="utf-8")
    (root / "tests").mkdir()
    (root / "tests/test_factory.py").write_text(
        """from factory import make
async def test_make():
    a, deps = await make(True)
""", encoding="utf-8")


def test_awaited_tuple_factory_contexts_partition_branches_and_roles(tmp_path):
    _factory(tmp_path)
    report = _report(tmp_path, _qualified_dependency())
    candidate = report["wave_d_candidate"]
    agents = [e for e in candidate["semantic_discovery"]["entities"] if e["kind"] == "agent"]
    assert len(agents) == 3
    assert len({e["entity_id"] for e in agents}) == 3
    assert candidate["summary"]["factory_context_source_roles"] == {"runtime": 2, "test": 1}
    assert all(e["metadata"]["return_tuple_index"] == 0 for e in agents)
    assert all(e["metadata"]["runtime_instance_count"] == "unresolved" for e in agents)
    assert all(e["metadata"]["identity_kind"] == "source_factory_return_context" for e in agents)
    by_id = {e["entity_id"]: e for e in candidate["semantic_discovery"]["entities"]}
    edges = candidate["semantic_discovery"]["bindings"]
    assert len(edges) == 5
    for owner in agents:
        names = {by_id[b["target_id"]]["name"] for b in edges
                 if b["source_id"] == owner["entity_id"]}
        expected = {"common", "conditional"} if owner["metadata"]["boolean_arguments"]["flag"] else {"common"}
        assert names == expected
    assert all(b["kind"] == "contains" and b["resolution"] == "partial" for b in edges)
    assert all(b["metadata"]["effective_authority"] == "unresolved" for b in edges)
    assert candidate["summary"]["dispositions"]["branch_excluded"] == 1
    assert set(candidate["source_sha256"]) == {"factory.py", "app.py", "tests/test_factory.py"}
    assert candidate["authority_claims"] == candidate["findings_claims"] == candidate["attack_path_claims"] == 0
    assert candidate == _report(tmp_path, _qualified_dependency())["wave_d_candidate"]


def test_factory_context_without_reviewed_constructor_contract_abstains(tmp_path):
    _factory(tmp_path)
    candidate = _report(tmp_path)["wave_d_candidate"]
    assert candidate["summary"]["factory_context_candidates"] == 0
    assert candidate["summary"]["dispositions"]["factory_constructor_contract_unresolved"] == 3
    assert not candidate["semantic_discovery"]["bindings"]


def test_existing_synchronous_factory_identity_not_duplicated(tmp_path):
    (tmp_path / "app.py").write_text(
        """from pydantic_ai import Agent
def make():
    a = Agent("test:model")
    return a
agent = make()
alias = agent
""", encoding="utf-8")
    report = _report(tmp_path, _qualified_dependency())
    prior = report["semantic_discovery"]
    candidate = report["wave_d_candidate"]
    assert len([e for e in prior["entities"] if e["kind"] == "agent"]) == 1
    assert prior["entities"] == candidate["semantic_discovery"]["entities"]
    assert candidate["summary"]["factory_context_candidates"] == 0
    assert candidate["summary"]["dispositions"]["existing_exact_context_reused"] == 1
