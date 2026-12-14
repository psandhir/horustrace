from pathlib import Path

import pytest

from horustrace.adapters.manifest import ManifestError, scan_manifest
from horustrace.adg import ADGEdge, ADGNode, AgentDependencyGraph
from horustrace.cli import main
from horustrace.manifest_conformance import build_manifest_conformance
from horustrace.manifest_repository_inventory import repository_inventory_report
from horustrace.models import Agent, Graph, MCPServer, SourceLocation, Tool


def _manifest(root: Path, text: str) -> tuple[Path, Graph]:
    path = root / "horustrace.manifest.yaml"
    path.write_text("version: 1\n" + text, encoding="utf-8")
    return path, scan_manifest(path)


def _adg(root: Path) -> AgentDependencyGraph:
    left = {"path": "app.py", "line": 1, "column": 1}
    right = {"path": "app.py", "line": 3, "column": 1}
    return AgentDependencyGraph(
        nodes=[
            ADGNode("a", "agent", "worker", location=left),
            ADGNode("t", "tool", "worker:lookup", location=right),
        ],
        edges=[ADGEdge("e", "INVOKES", "a", "t", location=right)],
    )


_EDGE = """repository_inventory:
  adg_edges:
    - kind: INVOKES
      from: {kind: agent, name: worker, source: {path: app.py, line: 1}}
      to: {kind: tool, name: 'worker:lookup', source: {path: app.py, line: 3}}
"""


def test_adg_edge_matches_typed_endpoints_without_runtime_claim(tmp_path: Path) -> None:
    graph = Graph(adg=_adg(tmp_path))
    report = repository_inventory_report(graph, [_manifest(tmp_path, _EDGE)], tmp_path)
    assert report["adg_edge_scope"] == "explicit"
    assert report["checks"][0]["status"] == "matched"
    assert report["observed_adg_edges"][0]["runtime_verified"] is False
    assert report["adg_comparison_basis"] == "projection_only_not_independent_semantic_truth"


def test_adg_wrong_endpoint_kind_cannot_match(tmp_path: Path) -> None:
    graph = Graph(adg=_adg(tmp_path))
    intent = _manifest(tmp_path, _EDGE.replace("kind: tool,", "kind: mcp_server,"))
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert {c["status"] for c in report["checks"]} == {
        "declared_adg_edge_not_observed", "adg_edge_not_declared",
    }


def test_adg_explicit_empty_list_blocks_observed_edge(tmp_path: Path) -> None:
    graph = Graph(adg=_adg(tmp_path))
    report = repository_inventory_report(
        graph, [_manifest(tmp_path, "repository_inventory: {adg_edges: []}\n")], tmp_path,
    )
    assert report["checks"][0]["status"] == "adg_edge_not_declared"


def test_adg_missing_projection_not_empty_success(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, "repository_inventory: {adg_edges: []}\n")
    report = repository_inventory_report(Graph(), [intent], tmp_path)
    assert report["checks"] == [{"status": "adg_projection_unavailable"}]


def test_adg_missing_edge_provenance_blocks_match(tmp_path: Path) -> None:
    graph = Graph(adg=_adg(tmp_path))
    graph.adg.edges = [ADGEdge("e", "INVOKES", "a", "t")]
    report = repository_inventory_report(graph, [_manifest(tmp_path, _EDGE)], tmp_path)
    assert report["checks"][0]["status"] == "adg_edge_unresolved"


def test_adg_dangling_and_duplicate_edge_ids_block(tmp_path: Path) -> None:
    graph = Graph(adg=_adg(tmp_path))
    intent = _manifest(tmp_path, _EDGE)
    graph.adg.edges = [ADGEdge("e", "INVOKES", "a", "absent")]
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert report["checks"][0]["status"] == "adg_projection_dangling_edge"
    graph.adg.edges *= 2
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert report["checks"][0]["status"] == "adg_projection_identity_ambiguous"


def test_strict_scope_missing_is_not_silently_accepted(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, "agents: [{name: worker}]\n")
    graph = Graph(agents=[Agent(name="worker", location=SourceLocation(tmp_path / "app.py", 1))])
    report = build_manifest_conformance(graph, [intent], tmp_path, strict=True)
    reasons = {c["reason"] for c in report["issues"]}
    assert {
        "agent_source_selector_missing", "agent_relationship_inventory_missing",
        "agent_tool_policy_missing", "repository_inventory_scope_missing",
    } <= reasons
    assert report["coverage_profile"] == "strict"
    assert report["status"] == "review_required"


def test_strict_mcp_scope_cannot_be_certified_by_empty_calls(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """agents:
  - name: worker
    source: {path: app.py, line: 1}
    relationships: []
    tool_policy: {allow: []}
repository_inventory: {components: [], mcp_links: [], adg_edges: []}
""")
    graph = Graph(
        agents=[Agent(name="worker", location=SourceLocation(tmp_path / "app.py", 1),
                      mcp_servers=[MCPServer(name="server", transport="stdio")])],
        adg=AgentDependencyGraph(),
    )
    report = build_manifest_conformance(graph, [intent], tmp_path, strict=True)
    assert "mcp_agent_call_coverage_unresolved" in {i["reason"] for i in report["issues"]}


def test_strict_complete_non_mcp_fixture_can_pass(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """agents:
  - name: worker
    source: {path: app.py, line: 1}
    tools: [{name: lookup}]
    relationships: [{kind: tool, target: lookup}]
    tool_policy: {allow: [lookup]}
    policy: {authority: {deny: {capabilities: [process.execute]}}}
""" + _EDGE.replace("  adg_edges:", "  components: []\n  mcp_links: []\n  adg_edges:"))
    graph = Graph(
        agents=[Agent(name="worker", location=SourceLocation(tmp_path / "app.py", 1),
                      tools=[Tool(name="lookup", kind="function", capabilities={"data.read"},
                                  location=SourceLocation(tmp_path / "app.py", 3))])],
        adg=_adg(tmp_path),
    )
    report = build_manifest_conformance(graph, [intent], tmp_path, strict=True)
    assert not report["issues"], report["issues"]
    assert report["status"] == "no_detected_discrepancies"
    assert not report["source_completeness_certified"]


def test_cli_uses_strict_profile_in_both_modes(tmp_path: Path, capsys) -> None:
    import json

    _manifest(tmp_path, "agents: [{name: worker}]\n")
    assert main(["manifest-check", str(tmp_path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["coverage_profile"] == "strict"
    assert main(["manifest-check", str(tmp_path), "--enforce"]) == 2
    enforced = json.loads(capsys.readouterr().out)
    assert enforced == report


@pytest.mark.parametrize("entry", [
    "{kind: INVOKES}",
    "{kind: '', from: {kind: agent, name: a, source: {path: app.py, line: 1}}}",
    "{kind: INVOKES, from: {name: a, source: {path: app.py, line: 1}}}",
])
def test_malformed_adg_edge_declaration_rejected(tmp_path: Path, entry: str) -> None:
    with pytest.raises(ManifestError):
        _manifest(tmp_path, f"repository_inventory:\n  adg_edges: [{entry}]\n")


def test_adg_security_attributes_compare_without_changing_edge_identity(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, _EDGE + """      attributes:
        basis: source_registration
        access: [data.read]
        authority_verified: false
""")
    graph = Graph(adg=_adg(tmp_path))
    graph.adg.edges[0].attributes.update({
        "basis": "source_registration",
        "access": ["data.read", "data.write"],
        "authority_verified": False,
    })
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert report["checks"][0]["status"] == "matched"
    assert [c["status"] for c in report["attribute_checks"]] == [
        "matched", "adg_attribute_mismatch", "matched",
    ]


def test_adg_missing_attribute_is_unresolved(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, _EDGE + "      attributes: {authority_verified: false}\n")
    report = repository_inventory_report(Graph(adg=_adg(tmp_path)), [intent], tmp_path)
    assert report["attribute_checks"][0]["status"] == "adg_attribute_unresolved"


def test_adg_edge_source_selector_disambiguates_repeated_endpoints(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, _EDGE + "      source: {path: app.py, line: 3}\n")
    graph = Graph(adg=_adg(tmp_path))
    graph.adg.edges.append(ADGEdge(
        "e2", "INVOKES", "a", "t",
        location={"path": "app.py", "line": 9, "column": 1},
    ))
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert [c["status"] for c in report["checks"]] == [
        "matched", "adg_edge_not_declared",
    ]


@pytest.mark.parametrize("attributes", [
    "{}",
    "{authority_verified: 'false'}",
    "{basis: ''}",
    "{access: [read, read]}",
    "{unrecognized: true}",
])
def test_invalid_adg_attribute_contract(tmp_path: Path, attributes: str) -> None:
    with pytest.raises(ManifestError):
        _manifest(tmp_path, _EDGE + f"      attributes: {attributes}\n")
