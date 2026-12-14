import json
from pathlib import Path

import pytest

from horustrace.cli import main


def _source(root: Path) -> None:
    (root / "app.py").write_text(
        'from pydantic_ai import Agent\nworker = Agent("test")\n'
        '@worker.tool_plain\ndef lookup() -> str:\n    return "ok"\n',
        encoding="utf-8",
    )


def _manifest(root: Path, text: str) -> None:
    (root / "horustrace.manifest.yaml").write_text("version: 1\n" + text, encoding="utf-8")


def _scan(root: Path, capsys, *flags: str) -> tuple[int, dict]:
    code = main(["scan", str(root), "--format", "json", "--fail-on", "none", *flags])
    return code, json.loads(capsys.readouterr().out)


def test_missing_manifest_is_reported_and_enforced(tmp_path: Path, capsys) -> None:
    _source(tmp_path)
    code, report = _scan(tmp_path, capsys, "--manifest-mode", "report")
    assert code == 0
    assert report["manifest_mode"] == "report"
    conformance = report["manifest_conformance"]
    assert conformance["coverage_profile"] == "strict"
    assert "manifest_missing" in {item["reason"] for item in conformance["issues"]}
    code, enforced = _scan(tmp_path, capsys, "--manifest-mode", "enforce")
    assert code == 2
    assert enforced["manifest_conformance"] == conformance


def test_native_and_standalone_conformance_agree(tmp_path: Path, capsys) -> None:
    _source(tmp_path)
    _manifest(tmp_path, """agents:
  - name: worker
    source: {path: app.py, line: 2}
    tools: [{name: lookup}, {name: declared_only}]
    relationships: [{kind: tool, target: lookup}]
    tool_policy: {allow: [lookup]}
    policy: {authority: {deny: {capabilities: [process.execute]}}}
repository_inventory: {components: [], mcp_links: [], adg_edges: []}
""")
    assert main(["manifest-check", str(tmp_path)]) == 0
    standalone = json.loads(capsys.readouterr().out)
    code, native = _scan(tmp_path, capsys, "--manifest-mode", "enforce")
    assert code == 2
    assert native["manifest_conformance"] == standalone
    assert standalone["summary"]["observed_agents"] == 1
    assert "declared_component_not_observed" in {i["reason"] for i in standalone["issues"]}


def test_native_mode_does_not_inject_manifest_only_agents(tmp_path: Path, capsys) -> None:
    _source(tmp_path)
    _manifest(tmp_path, "agents: [{name: fabricated}]\n")
    code, report = _scan(tmp_path, capsys, "--manifest-mode", "report")
    assert code == 0
    assert report["manifest_conformance"]["summary"]["observed_agents"] == 1
    assert report["manifest_conformance"]["summary"]["declared_agents"] == 1
    assert "agent_not_declared" in {
        i["reason"] for i in report["manifest_conformance"]["issues"]
    }
    code, legacy = _scan(tmp_path, capsys)
    assert code == 0
    assert "manifest_conformance" not in legacy


def test_legacy_constraints_cannot_be_silently_dropped(tmp_path: Path, capsys) -> None:
    _source(tmp_path)
    _manifest(tmp_path, """agents:
  - name: worker
    policy: {deny: [data.read], max_privileged_capabilities: 0}
""")
    code, report = _scan(
        tmp_path, capsys, "--manifest-mode", "report", "--fail-on-policy-violation",
    )
    assert code == 2
    issues = report["manifest_conformance"]["issues"]
    legacy = next(i for i in issues if i["reason"] == "legacy_policy_constraints_not_assessed")
    assert set(legacy["fields"]) == {"denied_capabilities", "max_privileged_capabilities"}


@pytest.mark.parametrize("format_", ["console", "sarif"])
def test_governed_outputs_explain_enforcement(tmp_path: Path, capsys, format_: str) -> None:
    _source(tmp_path)
    assert main([
        "scan", str(tmp_path), "--format", format_, "--manifest-mode", "enforce",
        "--fail-on", "none",
    ]) == 2
    output = capsys.readouterr().out
    if format_ == "console":
        assert "Manifest conformance" in output and "manifest_missing" in output
    else:
        props = json.loads(output)["runs"][0]["properties"]
        assert props["manifest_mode"] == "enforce"
        assert props["manifest_conformance"]["status"] == "review_required"


def test_governed_single_file_is_not_repository_coverage(tmp_path: Path, capsys) -> None:
    _source(tmp_path)
    assert main(["scan", str(tmp_path / "app.py"), "--manifest-mode", "enforce"]) == 1
    assert "repository directory" in capsys.readouterr().err


def test_governed_mode_rejects_llm_enrichment(tmp_path: Path, capsys) -> None:
    _source(tmp_path)
    assert main([
        "scan", str(tmp_path), "--manifest-mode", "enforce",
        "--semantic-llm-provider", "openai", "--semantic-llm-model", "test",
    ]) == 1
    assert "LLM enrichment is not supported" in capsys.readouterr().err
