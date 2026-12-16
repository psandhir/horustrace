import json
from pathlib import Path

import pytest

from horustrace.adapters.manifest import ManifestError, scan_manifest
from horustrace.cli import main
from horustrace.manifest_conformance import build_manifest_conformance
from horustrace.models import Agent, Graph, SourceLocation, Tool
from horustrace.scanner import scan


def _manifest(root: Path, text: str) -> Path:
    path = root / "horustrace.manifest.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def _agent(root: Path, name: str, line: int = 1) -> Agent:
    return Agent(name=name, location=SourceLocation(root / "app.py", line))


def test_manifest_only_declarations_cannot_create_source_inventory(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: phantom
    tools:
      - name: pretend
        capabilities: [process.execute]
        approval: true
    policy:
      authority:
        allow:
          capabilities: [process.execute]
""")
    manifests = []
    observed, _ = scan(tmp_path, manifest_observations=manifests)
    legacy, _ = scan(tmp_path)
    assert not observed.agents
    assert any(agent.name == "phantom" for agent in legacy.agents)
    assert [p for p, _ in manifests] == [path]
    report = build_manifest_conformance(observed, manifests, tmp_path)
    assert report["summary"]["observed_agents"] == 0
    assert report["summary"]["declared_agents"] == 1
    reasons = {issue["reason"] for issue in report["issues"]}
    assert {"declared_agent_not_observed", "source_analysis_incomplete"} <= reasons
    assert report["status"] == "review_required"


def test_duplicate_agent_names_never_share_contract(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: agent
    policy:
      authority:
        deny:
          capabilities: [process.execute]
""")
    actual = Graph(agents=[_agent(tmp_path, "agent"), _agent(tmp_path, "agent", 8)])
    report = build_manifest_conformance(actual, [(path, scan_manifest(path))], tmp_path)
    assert report["agent_matches"] == []
    assert report["authority_results"] == []
    assert [issue["reason"] for issue in report["issues"]] == ["ambiguous_agent_match"]


@pytest.mark.parametrize("manifest_present", [True, False])
def test_undeclared_same_name_agents_are_reported_per_source_site(
    tmp_path: Path, manifest_present: bool,
) -> None:
    manifests = []
    if manifest_present:
        path = _manifest(tmp_path, "version: 1\nagents: []\n")
        manifests = [(path, scan_manifest(path))]
    graph = Graph(agents=[
        _agent(tmp_path, "worker", 2),
        Agent(name="worker", location=SourceLocation(tmp_path / "example.py", 7)),
    ])
    report = build_manifest_conformance(graph, manifests, tmp_path, strict=True)
    missing = [i for i in report["issues"] if i["reason"] == "agent_not_declared"]
    assert len(missing) == 2
    assert all(i["agent"] == "worker" for i in missing)
    assert {(i["observed"]["path"], i["observed"]["line"]) for i in missing} == {
        ("app.py", 2), ("example.py", 7),
    }
    assert not any(i["reason"] == "ambiguous_agent_match" for i in report["issues"])
    assert report["agent_matches"] == []
    assert report["authority_results"] == []
    assert report["status"] == "review_required"


def test_removing_last_qualified_declaration_reports_both_source_sites(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: worker
    source: {path: app.py, line: 2}
""")
    graph = Graph(agents=[_agent(tmp_path, "worker", 2), _agent(tmp_path, "worker", 7)])
    baseline = build_manifest_conformance(graph, [(path, scan_manifest(path))], tmp_path)
    assert len(baseline["agent_matches"]) == 1
    assert baseline["agent_matches"][0]["observed"]["line"] == 2
    assert [i["observed"]["line"] for i in baseline["issues"]
            if i["reason"] == "agent_not_declared"] == [7]
    path = _manifest(tmp_path, "version: 1\nagents: []\n")
    mutated = build_manifest_conformance(graph, [(path, scan_manifest(path))], tmp_path)
    assert {i["observed"]["line"] for i in mutated["issues"]
            if i["reason"] == "agent_not_declared"} == {2, 7}
    assert mutated["status"] == "review_required"


def test_inventory_diff_does_not_inject_declarations(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: worker
    tools:
      - name: pretend
        approval: true
""")
    actual_agent = _agent(tmp_path, "worker")
    actual_agent.tools = [
        Tool(name="real", kind="function", location=SourceLocation(tmp_path / "app.py", 3))
    ]
    actual = Graph(agents=[actual_agent, _agent(tmp_path, "other", 8)])
    report = build_manifest_conformance(actual, [(path, scan_manifest(path))], tmp_path)
    reasons = {issue["reason"] for issue in report["issues"]}
    assert {
        "agent_not_declared",
        "component_not_declared",
        "declared_component_not_observed",
        "authority_contract_missing",
    } <= reasons
    assert [tool.name for tool in actual_agent.tools] == ["real"]
    assert actual_agent.tools[0].approval is None
    assert actual_agent.policy.authority is None
    assert report["status"] == "review_required"
    assert not report["source_completeness_certified"]


def test_enforcement_is_opt_in_and_emits_report(tmp_path: Path, capsys) -> None:
    _manifest(tmp_path, "version: 1\nagents:\n  - name: phantom\n")
    assert main(["manifest-check", str(tmp_path)]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "review_required"
    assert main(["manifest-check", str(tmp_path), "--enforce"]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["issues"] >= 1


def test_missing_manifest_is_not_clean(tmp_path: Path) -> None:
    report = build_manifest_conformance(Graph(), [], tmp_path)
    assert report["issues"] == [{"reason": "manifest_missing"}]


def test_invalid_manifest_still_fails_closed(tmp_path: Path) -> None:
    _manifest(tmp_path, "version: 99\n")
    with pytest.raises(ManifestError):
        scan(tmp_path, manifest_observations=[])
    assert main(["manifest-check", str(tmp_path), "--enforce"]) == 1


def test_declared_approval_does_not_mask_source_authority(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: worker
    tools:
      - name: execute
        approval: true
    policy:
      authority:
        deny:
          capabilities: [process.execute]
        require_approval_for: [process.execute]
""")
    agent = _agent(tmp_path, "worker")
    agent.tools = [
        Tool(
            name="execute", kind="function", capabilities={"process.execute"},
            location=SourceLocation(tmp_path / "app.py", 3),
        ),
    ]
    report = build_manifest_conformance(
        Graph(agents=[agent]), [(path, scan_manifest(path))], tmp_path,
    )
    assert report["summary"]["authority_violations"] == 1
    assert report["summary"]["authority_unresolved"] == 1
    assert {item["reason"] for item in report["authority_results"]} == {
        "denied_capabilities_observed",
        "required_approval_not_proven",
    }
    assert agent.tools[0].approval is None


def test_qualified_same_name_agents_keep_authority_separate(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: agent
    source: {path: app.py, line: 1, canonical_agent_id: agent:first}
    tools:
      - name: run
    policy:
      authority:
        deny:
          capabilities: [process.execute]
  - name: agent
    source: {path: app.py, line: 8, canonical_agent_id: agent:second}
    tools:
      - name: run
    policy:
      authority:
        deny:
          capabilities: [data.read]
""")
    first = _agent(tmp_path, "agent", 1)
    second = _agent(tmp_path, "agent", 8)
    for agent, canonical in ((first, "agent:first"), (second, "agent:second")):
        agent.metadata["canonical_agent_id"] = canonical
        agent.tools = [
            Tool(
                name="run", kind="function", capabilities={"process.execute"},
                location=SourceLocation(tmp_path / "app.py", agent.location.line + 1),
            ),
        ]
    report = build_manifest_conformance(
        Graph(agents=[first, second]), [(path, scan_manifest(path))], tmp_path,
    )
    assert report["summary"]["source_qualified_agent_matches"] == 2
    assert report["summary"]["provisional_agent_matches"] == 0
    assert report["summary"]["authority_violations"] == 1
    assert report["authority_results"][0]["canonical_agent_id"] == "agent:first"
    assert report["authority_results"][0]["observed_agent"]["line"] == 1
    assert {m["canonical_agent_id"] for m in report["agent_matches"]} == {
        "agent:first", "agent:second",
    }
    assert first.policy.authority is None
    assert second.policy.authority is None


def test_stale_source_selector_does_not_fall_back_to_name(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: agent
    source: {path: app.py, line: 99}
""")
    report = build_manifest_conformance(
        Graph(agents=[_agent(tmp_path, "agent")]),
        [(path, scan_manifest(path))], tmp_path,
    )
    assert not report["agent_matches"]
    assert {issue["reason"] for issue in report["issues"]} == {
        "declared_agent_not_observed", "agent_not_declared",
    }


def test_overlapping_source_selectors_cannot_share_owner(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: agent
    source: {path: app.py, line: 1}
  - name: agent
    source: {path: app.py, line: 1, column: 1}
""")
    report = build_manifest_conformance(
        Graph(agents=[_agent(tmp_path, "agent")]),
        [(path, scan_manifest(path))], tmp_path,
    )
    assert not report["agent_matches"]
    assert [issue["reason"] for issue in report["issues"]] == [
        "ambiguous_agent_match", "ambiguous_agent_match",
    ]


def test_qualified_agent_with_colliding_authority_key_is_blocked(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: agent
    source: {path: app.py, line: 1}
  - name: agent
    source: {path: app.py, line: 8}
""")
    first, second = _agent(tmp_path, "agent"), _agent(tmp_path, "agent", 8)
    first.metadata["instance_key"] = second.metadata["instance_key"] = "collision"
    report = build_manifest_conformance(
        Graph(agents=[first, second]), [(path, scan_manifest(path))], tmp_path,
    )
    assert not report["agent_matches"]
    assert not report["authority_results"]
    assert [issue["reason"] for issue in report["issues"]] == [
        "ambiguous_authority_owner", "ambiguous_authority_owner",
    ]


@pytest.mark.parametrize("selector", [
    "{path: ../app.py, line: 1}",
    "{path: /app.py, line: 1}",
    "{path: app.py, line: 0}",
    "{path: app.py, line: true}",
    "{path: app.py, line: 1, column: 0}",
    "{path: app.py}",
    "{line: 1}",
    "{path: app.py, line: 1, canonical_agent_id: ''}",
])
def test_invalid_source_selectors_fail_closed(tmp_path: Path, selector: str) -> None:
    path = _manifest(tmp_path, f"version: 1\nagents:\n  - name: agent\n    source: {selector}\n")
    with pytest.raises(ManifestError):
        scan_manifest(path)


def test_legacy_scan_rejects_qualified_manifest_without_overlay(tmp_path: Path) -> None:
    _manifest(tmp_path, """version: 1
agents:
  - name: agent
    source: {path: app.py, line: 1}
""")
    with pytest.raises(ManifestError, match="source-qualified manifests require manifest-check"):
        scan(tmp_path)
    manifests = []
    observed, _ = scan(tmp_path, manifest_observations=manifests)
    assert not observed.agents
    assert manifests[0][1].agents[0].metadata["manifest_source_selector"] == {
        "path": "app.py", "line": 1,
    }


def test_typed_inventory_and_tool_policy_distinguish_target_kinds(tmp_path: Path) -> None:
    from horustrace.models import MCPServer, Skill

    path = _manifest(tmp_path, """version: 1
agents:
  - name: worker
    tools:
      - name: lookup
    mcp_servers:
      - name: lookup
    relationships:
      - {kind: tool, target: lookup}
      - {kind: mcp_server, target: lookup}
      - {kind: skill, target: missing}
    tool_policy:
      allow: [lookup]
      deny: [lookup]
""")
    agent = _agent(tmp_path, "worker")
    loc = SourceLocation(tmp_path / "app.py", 2)
    agent.tools = [Tool(name="lookup", kind="function", location=loc)]
    agent.mcp_servers = [MCPServer(name="lookup", transport="stdio", location=loc)]
    agent.skills = [Skill(name="actual", location=loc)]
    report = build_manifest_conformance(
        Graph(agents=[agent]), [(path, scan_manifest(path))], tmp_path,
    )
    assessment = report["relationship_assessments"][0]
    checks = assessment["relationship_checks"]
    assert [c["status"] for c in checks] == [
        "matched", "matched", "declared_relationship_not_observed",
        "relationship_not_declared",
    ]
    assert len(assessment["tool_policy_checks"]) == 1
    assert assessment["tool_policy_checks"][0]["status"] == "tool_explicitly_denied"
    assert report["status"] == "review_required"


def test_empty_explicit_tool_allowlist_and_relationship_inventory(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: worker
    relationships: []
    tool_policy:
      allow: []
""")
    agent = _agent(tmp_path, "worker")
    agent.tools = [
        Tool(name="lookup", kind="function", location=SourceLocation(tmp_path / "app.py", 2)),
    ]
    report = build_manifest_conformance(
        Graph(agents=[agent]), [(path, scan_manifest(path))], tmp_path,
    )
    reasons = {item["reason"] for item in report["issues"]}
    assert {"relationship_not_declared", "tool_not_allowed"} <= reasons


def test_relationship_declarations_do_not_inject_observed_edges(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: worker
    relationships:
      - {kind: tool, target: absent}
      - {kind: delegation, target: nonexistent}
""")
    agent = _agent(tmp_path, "worker")
    report = build_manifest_conformance(
        Graph(agents=[agent]), [(path, scan_manifest(path))], tmp_path,
    )
    assessment = report["relationship_assessments"][0]
    assert not assessment["observed_relationships"]
    assert [c["status"] for c in assessment["relationship_checks"]] == [
        "declared_relationship_not_observed", "declared_relationship_not_observed",
    ]
    assert not agent.tools


def test_delegation_endpoint_selector_and_ambiguous_target(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: worker
    relationships:
      - {kind: delegation, target: child, source: {path: app.py, line: 8}}
""")
    worker, child, other = (
        _agent(tmp_path, "worker"), _agent(tmp_path, "child", 8),
        _agent(tmp_path, "child", 12),
    )
    tool = Tool(
        name="delegate:child", kind="delegated_agent",
        location=SourceLocation(tmp_path / "app.py", 3),
        metadata={"authority_binding": "delegation_projection", "delegate_target": "child",
                  "delegate_target_source_line": 8},
    )
    worker.tools = [tool]
    graph = Graph(agents=[worker, child, other])
    manifests = [(path, scan_manifest(path))]
    report = build_manifest_conformance(graph, manifests, tmp_path)
    checks = report["relationship_assessments"][0]["relationship_checks"]
    assert len(checks) == 1
    assert checks[0]["status"] == "matched"
    assert checks[0]["observed"][0]["target_source"]["line"] == 8
    del tool.metadata["delegate_target_source_line"]
    report = build_manifest_conformance(graph, manifests, tmp_path)
    checks = report["relationship_assessments"][0]["relationship_checks"]
    assert {c["status"] for c in checks} == {
        "declared_relationship_not_observed", "relationship_not_declared",
    }
    assert checks[1]["observed"][0]["resolution"] == "unresolved"


def test_duplicate_relationship_claims_block_matching(tmp_path: Path) -> None:
    path = _manifest(tmp_path, """version: 1
agents:
  - name: worker
    relationships:
      - {kind: tool, target: lookup}
      - {kind: tool, target: lookup}
""")
    agent = _agent(tmp_path, "worker")
    agent.tools = [
        Tool(name="lookup", kind="function", location=SourceLocation(tmp_path / "app.py", 2)),
    ]
    report = build_manifest_conformance(
        Graph(agents=[agent]), [(path, scan_manifest(path))], tmp_path,
    )
    checks = report["relationship_assessments"][0]["relationship_checks"]
    assert [c["status"] for c in checks] == ["ambiguous_relationship_match"] * 2


@pytest.mark.parametrize("extra", [
    "relationships: [{kind: mcp_export, target: x}]",
    "relationships: [{kind: tool}]",
    "relationships: [{target: x}]",
    "relationships: [{kind: tool, target: ''}]",
    "relationships: [{kind: tool, target: x, source: {path: app.py, line: 1}}]",
    "tool_policy: {}",
    "tool_policy: {allow: [x, x]}",
    "tool_policy: {deny: ['']}",
])
def test_invalid_typed_manifest_fails_closed(tmp_path: Path, extra: str) -> None:
    path = _manifest(tmp_path, f"version: 1\nagents:\n  - name: worker\n    {extra}\n")
    with pytest.raises(ManifestError):
        scan_manifest(path)


def test_legacy_scan_rejects_new_relationship_contract(tmp_path: Path) -> None:
    _manifest(tmp_path, """version: 1
agents:
  - name: worker
    relationships: []
""")
    with pytest.raises(ManifestError, match="typed manifest relationships and tool policy"):
        scan(tmp_path)
