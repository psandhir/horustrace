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
