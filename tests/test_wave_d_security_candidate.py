"""Wave D candidate tranche: source relationships are not runtime authority."""
from pathlib import Path

from horustrace.pydantic_program_candidate import build_pydantic_program_report
from horustrace.python_program import PythonSourceIndex


def _report(root: Path):
    index = PythonSourceIndex(root, sorted(root.rglob("*.py")))
    return build_pydantic_program_report(index, include_wave_d_candidate=True)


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
