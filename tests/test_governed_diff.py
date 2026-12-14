import json
import subprocess
from pathlib import Path

import pytest

from horustrace.change_analysis import build_git_diff
from horustrace.cli import main

_SOURCE = """from pydantic_ai import Agent
worker = Agent("test")
@worker.tool_plain
def lookup() -> str:
    return "ok"
"""

_MANIFEST = """version: 1
agents:
  - name: worker
    source: {path: app.py, line: 2}
    tools: [{name: lookup}]
    relationships: [{kind: tool, target: lookup}]
    tool_policy: {allow: [lookup], deny: [publish]}
    policy:
      authority:
        deny: {capabilities: [process.execute, data.write]}
repository_inventory: {components: [], mcp_links: [], adg_edges: []}
"""


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True,
    ).stdout.strip()


def _repo(root: Path, head: str | None) -> tuple[str, str]:
    _git(root, "init")
    _git(root, "config", "user.email", "horustrace@example.test")
    _git(root, "config", "user.name", "HorusTrace Tests")
    (root / "app.py").write_text(_SOURCE, encoding="utf-8")
    path = root / "horustrace.manifest.yaml"
    path.write_text(_MANIFEST, encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "base")
    base = _git(root, "rev-parse", "HEAD")
    if head is None:
        path.unlink()
    else:
        path.write_text(head, encoding="utf-8")
    _git(root, "add", "-A")
    _git(root, "commit", "--allow-empty", "-m", "head")
    return base, _git(root, "rev-parse", "HEAD")


def test_governed_diff_detects_contract_weakening_and_tool_policy(tmp_path: Path) -> None:
    head_text = _MANIFEST.replace(
        "process.execute, data.write", "process.execute",
    ).replace("allow: [lookup], deny: [publish]", "allow: [lookup, publish]")
    base, head = _repo(tmp_path, head_text)
    report = build_git_diff(tmp_path, base, head, manifest_mode="report")
    changes = report["manifest_intent_delta"]["changes"]
    reasons = {row["reason"] for row in changes}
    assert {
        "authority_contract_changed", "ordinary_tool_allowlist_widened",
        "ordinary_tool_denials_removed", "manifest_content_changed",
    } <= reasons
    assert report["manifest_intent_delta"]["summary"]["weakenings"] >= 3
    assert report["manifest_gate"]["review_required"]
    assert report["manifest_conformance"]["head"]["summary"]["observed_agents"] == 1
    assert not report["manifest_intent_delta"]["semantic_equivalence_certified"]


def test_governed_diff_detects_manifest_removal(tmp_path: Path) -> None:
    base, head = _repo(tmp_path, None)
    report = build_git_diff(tmp_path, base, head, manifest_mode="enforce")
    assert "manifest_file_removed" in {
        row["reason"] for row in report["manifest_intent_delta"]["changes"]
    }
    assert "manifest_missing" in {
        row["reason"] for row in report["manifest_conformance"]["head"]["issues"]
    }
    assert report["manifest_gate"]["review_required"]


def test_governed_diff_does_not_use_dirty_worktree(tmp_path: Path) -> None:
    base, head = _repo(tmp_path, _MANIFEST)
    (tmp_path / "horustrace.manifest.yaml").write_text("invalid: true", encoding="utf-8")
    report = build_git_diff(tmp_path, base, head, manifest_mode="report")
    assert report["manifest_intent_delta"]["changes"] == []
    assert report["base"]["commit"] == base and report["head"]["commit"] == head
    left, right = (report["manifest_conformance"][side] for side in ("base", "head"))
    assert left["summary"] == right["summary"]
    assert [i["reason"] for i in left["issues"]] == [i["reason"] for i in right["issues"]]


def test_source_selector_change_requires_identity_review(tmp_path: Path) -> None:
    base, head = _repo(tmp_path, _MANIFEST.replace("line: 2", "line: 3"))
    report = build_git_diff(tmp_path, base, head, manifest_mode="report")
    reasons = {row["reason"] for row in report["manifest_intent_delta"]["changes"]}
    assert {"manifest_agent_removed", "manifest_agent_added"} <= reasons


def test_repository_scope_removal_is_not_empty_scope(tmp_path: Path) -> None:
    base, head = _repo(tmp_path, _MANIFEST.replace("mcp_links: [], ", ""))
    report = build_git_diff(tmp_path, base, head, manifest_mode="report")
    assert any(
        row["reason"] == "repository_declaration_scope_removed" and row["scope"] == "mcp_links"
        for row in report["manifest_intent_delta"]["changes"]
    )


def test_comment_only_change_is_review_not_proven_weakening(tmp_path: Path) -> None:
    base, head = _repo(tmp_path, _MANIFEST + "# changed comment\n")
    report = build_git_diff(tmp_path, base, head, manifest_mode="report")
    delta = report["manifest_intent_delta"]
    assert delta["summary"]["weakenings"] == 0
    assert [row["reason"] for row in delta["changes"]] == ["manifest_content_changed"]


@pytest.mark.parametrize("format_", ["json", "console", "markdown"])
def test_governed_diff_cli_report_enforce_and_existing_policy_gate(
    tmp_path: Path, capsys, format_: str,
) -> None:
    base, head = _repo(tmp_path, _MANIFEST + "# requires review\n")
    args = ["diff", f"{base}..{head}", "--repo", str(tmp_path),
            "--format", format_, "--fail-on", "none"]
    assert main([*args, "--manifest-mode", "report"]) == 0
    output = capsys.readouterr().out
    if format_ == "json":
        assert json.loads(output)["manifest_gate"]["review_required"]
    else:
        assert "Manifest governance" in output and "manifest_content_changed" in output
    assert main([*args, "--manifest-mode", "enforce"]) == 2
    capsys.readouterr()
    assert main([*args, "--manifest-mode", "report", "--fail-on-policy-violation"]) == 2


def test_legacy_diff_output_unchanged(tmp_path: Path) -> None:
    # Legacy accepts only legacy schema clauses, not new source selectors.
    legacy = "version: 1\nagents: [{name: worker}]\n"
    base, head = _repo(tmp_path, legacy)
    report = build_git_diff(tmp_path, head, head)
    assert "manifest_conformance" not in report
    assert "manifest_gate" not in report
    assert base != head
