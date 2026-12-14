from pathlib import Path

import pytest

from horustrace.adapters.manifest import scan_manifest
from horustrace.manifest_conformance import build_manifest_conformance
from horustrace.manifest_mcp_call_sites import project_mcp_call_sites
from horustrace.manifest_repository_inventory import repository_inventory_report
from horustrace.models import Agent, Graph, MCPServer, SourceLocation, Tool
from horustrace.scanner import scan


_AGENT = """from pydantic_ai import Agent
from pydantic_ai.mcp import MCPServerStdio
client = MCPServerStdio("python", ["provider.py"])
worker = Agent("test", mcp_servers=[client])
@worker.tool_plain
async def wrapper(value: str):
    return await client.call_tool("lookup", {"value": value})
"""

_PROVIDER = """from fastmcp import FastMCP
server = FastMCP("server")
@server.tool()
def lookup(value: str):
    return value
server.run()
"""


def _fixture(root: Path, source: str = _AGENT, provider: str = _PROVIDER) -> Graph:
    app = root / "app.py"
    implementation = root / "provider.py"
    app.write_text(source, encoding="utf-8")
    implementation.write_text(provider, encoding="utf-8")
    return Graph(
        agents=[Agent(
            name="worker", location=SourceLocation(app, 4, 10),
            tools=[Tool(name="wrapper", kind="function", location=SourceLocation(app, 6, 1))],
            mcp_servers=[MCPServer(
                name="client", transport="stdio", command="python", args=["provider.py"],
                location=SourceLocation(app, 3, 10),
            )],
        )],
        unbound_tools=[
            Tool(name="lookup", kind="mcp_exposed_tool",
                 location=SourceLocation(implementation, 4, 1)),
        ],
    )


def _manifest(root: Path, *, site: int = 7) -> tuple[Path, Graph]:
    path = root / "horustrace.manifest.yaml"
    path.write_text(f"""version: 1
repository_inventory:
  mcp_links:
    - kind: agent_call
      from: {{name: worker, source: {{path: app.py, line: 4}}}}
      to: {{name: lookup, source: {{path: provider.py, line: 4}}}}
      source: {{path: app.py, line: {site}}}
""", encoding="utf-8")
    return path, scan_manifest(path)


def test_literal_await_in_registered_agent_tool_has_exact_source_witness(tmp_path: Path) -> None:
    graph = _fixture(tmp_path)
    rows = project_mcp_call_sites(graph, tmp_path)
    assert len(rows) == 1
    row = rows[0]
    assert row["kind"] == "agent_call"
    assert row["from"]["source"] == {"path": "app.py", "line": 4, "column": 10}
    assert row["to"]["source"]["path"] == "provider.py"
    assert row["observed"]["line"] == 7
    assert row["owner_tool"]["name"] == "wrapper"
    assert row["resolution"] == "resolved"
    assert row["runtime_call_verified"] is False
    assert row["authorization_verified"] is False
    assert row["sdk_version_verified"] is False
    assert project_mcp_call_sites(graph, tmp_path) == rows
    assert graph.adg is None


def test_manifest_call_matches_but_completeness_still_blocks_strict(tmp_path: Path) -> None:
    graph = _fixture(tmp_path)
    manifests = [_manifest(tmp_path)]
    report = repository_inventory_report(graph, manifests, tmp_path)
    checks = [c for c in report["checks"] if (c.get("declared") or {}).get("kind") == "agent_call"]
    assert len(checks) == 1 and checks[0]["status"] == "matched"
    assert not report["mcp_agent_call_completeness_verified"]
    full = build_manifest_conformance(graph, manifests, tmp_path, strict=True)
    assert "mcp_agent_call_coverage_unresolved" in {i["reason"] for i in full["issues"]}


def test_stale_call_site_selector_cannot_match(tmp_path: Path) -> None:
    graph = _fixture(tmp_path)
    report = repository_inventory_report(graph, [_manifest(tmp_path, site=9)], tmp_path)
    assert {c["status"] for c in report["checks"]} >= {
        "mcp_agent_call_unresolved", "mcp_link_not_declared",
    }


@pytest.mark.parametrize("source", [
    _AGENT.replace('"lookup", {"value": value}', 'value, {"value": value}'),
    _AGENT.replace('@worker.tool_plain', '@other.tool_plain'),
    _AGENT.replace('mcp_servers=[client]', 'mcp_servers=[]'),
    _AGENT.replace('async def wrapper(value: str):', 'async def wrapper(value: str, client=None):'),
    _AGENT.replace('return await client.call_tool', 'return client.call_tool'),
    _AGENT + '\nclient = object()\n',
    _AGENT + '\nother = client\n',
    _AGENT + '\nclient.call_tool = other\n',
    _AGENT.replace('from pydantic_ai.mcp import MCPServerStdio',
                   'from unrelated import MCPServerStdio'),
])
def test_unsupported_or_ambiguous_call_shapes_are_not_promoted(
    tmp_path: Path, source: str,
) -> None:
    assert not project_mcp_call_sites(_fixture(tmp_path, source=source), tmp_path)


@pytest.mark.parametrize("provider", [
    _PROVIDER.replace('server.run()', '# server not started'),
    _PROVIDER.replace('@server.tool()', '@server.tool(name="other")'),
    _PROVIDER + '\nserver = FastMCP("replacement")\n',
])
def test_provider_without_unique_source_export_cannot_prove_call(
    tmp_path: Path, provider: str,
) -> None:
    assert not project_mcp_call_sites(_fixture(tmp_path, provider=provider), tmp_path)


def test_missing_or_ambiguous_observed_tool_binding_blocks_call(tmp_path: Path) -> None:
    graph = _fixture(tmp_path)
    graph.agents[0].tools = []
    assert not project_mcp_call_sites(graph, tmp_path)
    graph = _fixture(tmp_path)
    graph.unbound_tools *= 2
    assert not project_mcp_call_sites(graph, tmp_path)


def test_no_manifest_directed_source_io(tmp_path: Path) -> None:
    graph = _fixture(tmp_path)
    graph.agents[0].mcp_servers.clear()
    assert not project_mcp_call_sites(graph, tmp_path)


def test_scanner_to_manifest_call_site_end_to_end(tmp_path: Path) -> None:
    _fixture(tmp_path)
    _manifest(tmp_path)
    manifests = []
    graph, _ = scan(tmp_path, manifest_observations=manifests)
    report = repository_inventory_report(graph, manifests, tmp_path)
    checks = [
        c for c in report["checks"]
        if (c.get("declared") or {}).get("kind") == "agent_call"
    ]
    assert len(checks) == 1
    assert checks[0]["status"] == "matched", checks
    assert checks[0]["observed"][0]["runtime_call_verified"] is False
    assert graph.manifest_repository_inventory is None
