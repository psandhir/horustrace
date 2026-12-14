from pathlib import Path

import pytest

from horustrace.adapters.manifest import ManifestError, scan_manifest
from horustrace.adg import ADGEdge, ADGNode, AgentDependencyGraph
from horustrace.manifest_conformance import build_manifest_conformance
from horustrace.manifest_repository_inventory import repository_inventory_report
from horustrace.models import Agent, Graph, Identity, MCPServer, Skill, SourceLocation, Tool
from horustrace.scanner import scan


def _manifest(root: Path, body: str) -> tuple[Path, Graph]:
    path = root / "horustrace.manifest.yaml"
    path.write_text("version: 1\n" + body, encoding="utf-8")
    return path, scan_manifest(path)


def _loc(root: Path, line: int) -> SourceLocation:
    return SourceLocation(root / "app.py", line)


def test_repository_components_are_source_qualified_and_bidirectional(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """repository_inventory:
  components:
    - {kind: global_identity, name: reader, source: {path: app.py, line: 1}}
    - {kind: unbound_tool, name: lookup, source: {path: app.py, line: 3}}
    - {kind: unbound_skill, name: missing, source: {path: app.py, line: 5}}
""")
    graph = Graph(
        identities=[Identity(name="reader", location=_loc(tmp_path, 1))],
        unbound_tools=[
            Tool(name="lookup", kind="function", location=_loc(tmp_path, 3)),
            Tool(name="lookup", kind="function", location=_loc(tmp_path, 4)),
        ],
    )
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert [c["status"] for c in report["checks"]] == [
        "matched", "matched", "declared_repository_component_not_observed",
        "repository_component_not_declared",
    ]
    assert len(graph.unbound_tools) == 2
    assert not graph.unbound_skills
    full = build_manifest_conformance(graph, [intent], tmp_path)
    assert "repository_component_not_declared" in {i["reason"] for i in full["issues"]}


def test_repository_unresolved_reference_never_matches_cleanly(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """repository_inventory:
  components:
    - {kind: unresolved_mcp_reference, name: remote, source: {path: app.py, line: 1}}
""")
    graph = Graph(unresolved_mcp_references=[
        MCPServer(name="remote", transport="unknown", location=_loc(tmp_path, 1)),
    ])
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert report["checks"][0]["status"] == "repository_component_unresolved"


def test_repository_explicit_empty_scope_and_duplicate_claims(tmp_path: Path) -> None:
    graph = Graph(unbound_skills=[Skill(name="read", location=_loc(tmp_path, 1))])
    empty = _manifest(tmp_path, "repository_inventory:\n  components: []\n")
    report = repository_inventory_report(graph, [empty], tmp_path)
    assert report["checks"][0]["status"] == "repository_component_not_declared"
    duplicate = _manifest(tmp_path, """repository_inventory:
  components:
    - {kind: unbound_skill, name: read, source: {path: app.py, line: 1}}
    - {kind: unbound_skill, name: read, source: {path: app.py, line: 1, column: 1}}
""")
    report = repository_inventory_report(graph, [duplicate], tmp_path)
    assert [c["status"] for c in report["checks"]] == ["ambiguous_repository_component_match"] * 2


def _source_export_graph(root: Path) -> Graph:
    provider = MCPServer(
        name="server", transport="stdio", location=_loc(root, 1),
        metadata={"discovery_source": "mcp_python"},
    )
    tool = Tool(name="lookup", kind="mcp_exposed_tool", location=_loc(root, 3))
    provider_location = {"path": "app.py", "line": 1, "column": 1}
    tool_location = {"path": "app.py", "line": 3, "column": 1}
    adg = AgentDependencyGraph(
        nodes=[
            ADGNode("server", "mcp_server", "server", location=provider_location),
            ADGNode("tool", "tool", "lookup", location=tool_location),
        ],
        edges=[
            ADGEdge("export", "EXPOSES_TOOL", "server", "tool",
                    attributes={"basis": "source_proven_mcp_decorator"}),
        ],
    )
    return Graph(unbound_mcp_servers=[provider], unbound_tools=[tool], adg=adg)


def test_export_is_source_evidence_not_agent_call(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """repository_inventory:
  mcp_links:
    - kind: provider_export
      from: {name: server, source: {path: app.py, line: 1}}
      to: {name: lookup, source: {path: app.py, line: 3}}
    - kind: agent_call
      from: {name: worker, source: {path: app.py, line: 5}}
      to: {name: lookup, source: {path: app.py, line: 3}}
""")
    graph = _source_export_graph(tmp_path)
    graph.agents = [Agent(name="worker", location=_loc(tmp_path, 5), mcp_servers=[
        MCPServer(name="server", transport="stdio", allowed_tools=["lookup"]),
    ])]
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert [c["status"] for c in report["checks"]] == ["matched", "mcp_agent_call_unresolved"]
    assert report["observed_mcp_links"][0]["runtime_call_verified"] is False
    assert report["mcp_agent_call_evidence"] == "bounded_source_sites_only"
    assert not report["mcp_agent_call_completeness_verified"]
    assert not report["runtime_call_verified"]


def test_export_requires_independent_source_witness(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """repository_inventory:
  mcp_links:
    - kind: provider_export
      from: {name: server, source: {path: app.py, line: 1}}
      to: {name: lookup, source: {path: app.py, line: 3}}
""")
    graph = _source_export_graph(tmp_path)
    graph.unbound_tools.clear()
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert not report["observed_mcp_links"]
    assert report["checks"][0]["status"] == "declared_mcp_link_not_observed"


def test_local_stdio_shadow_remains_candidate_only(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """repository_inventory:
  mcp_links:
    - kind: client_provider
      from: {name: client, source: {path: app.py, line: 5}}
      to: {name: server, source: {path: app.py, line: 1}}
    - kind: provider_export
      from: {name: server, source: {path: app.py, line: 1}}
      to: {name: lookup, source: {path: app.py, line: 3}}
""")
    tool = Tool(
        name="lookup", kind="mcp_exposed_tool", location=_loc(tmp_path, 3),
        metadata={"server": "server"},
    )
    client = MCPServer(
        name="client", transport="stdio", location=_loc(tmp_path, 5),
        metadata={
            "repository_resolved": True, "binding_origin": "local_stdio_script",
            "implementation_source": "FastMCP", "implementation_name": "server",
            "implementation_path": str(tmp_path / "app.py"), "implementation_line": 1,
            "discovered_tools": [
                {"name": "lookup", "location": {"path": str(tmp_path / "app.py"), "line": 3}},
            ],
        },
    )
    graph = Graph(
        agents=[Agent(name="worker", mcp_servers=[client])],
        unbound_tools=[tool], adg=AgentDependencyGraph(),
    )
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert [c["status"] for c in report["checks"]] == ["mcp_link_source_candidate_only"] * 2
    assert all(not row["runtime_call_verified"] for row in report["observed_mcp_links"])
    assert graph.adg.edges == []


@pytest.mark.parametrize("body", [
    "repository_inventory: {}",
    "repository_inventory: {components: [{kind: global_identity, name: reader}]}",
    "repository_inventory: {components: [{kind: tool, name: t, source: {path: a, line: 1}}]}",
    "repository_inventory: {components: [{kind: unbound_tool, name: t, source: {path: ../a, line: 1}}]}",
    "repository_inventory: {mcp_links: [{kind: agent_call}]}",
])
def test_malformed_repository_contract_rejected(tmp_path: Path, body: str) -> None:
    with pytest.raises(ManifestError):
        _manifest(tmp_path, body + "\n")


def test_legacy_scan_rejects_new_repository_inventory(tmp_path: Path) -> None:
    _manifest(tmp_path, "repository_inventory:\n  components: []\n")
    with pytest.raises(ManifestError, match="repository inventory requires manifest-check"):
        scan(tmp_path)
    manifests = []
    graph, _ = scan(tmp_path, manifest_observations=manifests)
    assert graph.manifest_repository_inventory is None
    assert manifests[0][1].manifest_repository_inventory == {"components": []}


def test_source_qualified_iam_detects_added_permission(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """repository_inventory:
  components:
    - kind: global_identity
      name: reader
      source: {path: app.py, line: 1}
      iam: {provider: aws, roles: [reader], permissions: [read]}
""")
    graph = Graph(identities=[
        Identity(name="reader", provider="aws", roles={"reader"},
                 permissions={"read", "write"}, location=_loc(tmp_path, 1)),
    ])
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert [c["status"] for c in report["attribute_checks"]] == [
        "matched", "matched", "iam_attribute_mismatch",
    ]
    assert graph.identities[0].permissions == {"read", "write"}


def test_empty_observed_iam_is_not_proof_of_no_grants(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """repository_inventory:
  components:
    - kind: global_identity
      name: reader
      source: {path: app.py, line: 1}
      iam: {permissions: []}
""")
    graph = Graph(identities=[Identity(name="reader", location=_loc(tmp_path, 1))])
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert report["attribute_checks"][0]["status"] == "iam_attribute_unresolved"


def test_legacy_iam_checks_unique_observed_identity(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """identities:
  - name: reader
    provider: aws
    permissions: [read]
""")
    identity = Identity(name="reader", provider="aws", permissions={"read", "write"},
                        location=_loc(tmp_path, 1))
    graph = Graph(identities=[identity])
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert [c["status"] for c in report["legacy_iam_checks"]] == [
        "matched", "iam_attribute_mismatch",
    ]
    graph.identities.append(Identity(name="reader", location=_loc(tmp_path, 2)))
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert report["legacy_iam_checks"][0]["status"] == "legacy_iam_ambiguous"


def test_strict_global_identity_requires_iam_scope(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, """repository_inventory:
  components:
    - {kind: global_identity, name: reader, source: {path: app.py, line: 1}}
  mcp_links: []
  adg_edges: []
""")
    graph = Graph(identities=[Identity(name="reader", location=_loc(tmp_path, 1))],
                  adg=AgentDependencyGraph())
    report = build_manifest_conformance(graph, [intent], tmp_path, strict=True)
    assert "global_identity_iam_scope_missing" in {i["reason"] for i in report["issues"]}


@pytest.mark.parametrize("clause", [
    "iam: {}",
    "iam: {roles: [reader, reader]}",
    "iam: {permissions: ['']}",
    "iam: {unknown_field: x}",
])
def test_invalid_iam_attribute_contract(tmp_path: Path, clause: str) -> None:
    with pytest.raises(ManifestError):
        _manifest(tmp_path, "repository_inventory:\n  components:\n"
                  "    - kind: global_identity\n      name: reader\n"
                  "      source: {path: app.py, line: 1}\n      " + clause + "\n")


def test_legacy_explicit_empty_grants_do_not_hide_observed_permissions(tmp_path: Path) -> None:
    intent = _manifest(tmp_path, "identities: [{name: reader, permissions: []}]\n")
    graph = Graph(identities=[
        Identity(name="reader", permissions={"write"}, location=_loc(tmp_path, 1)),
    ])
    report = repository_inventory_report(graph, [intent], tmp_path)
    assert report["legacy_iam_checks"][0]["status"] == "iam_attribute_mismatch"
    assert report["legacy_iam_checks"][0]["declared_value"] == []
