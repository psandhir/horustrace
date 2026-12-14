import json
import re
from pathlib import Path

import pytest

from horustrace.cli import main
from horustrace.models import Graph
from horustrace.visual_report import render_visual_report_html


def _payload(html: str) -> dict:
    match = re.search(r'<script id="horus-data" type="application/json">(.*?)</script>', html)
    assert match is not None
    return json.loads(match.group(1))


def _source(root: Path) -> None:
    (root / "app.py").write_text(
        'from pydantic_ai import Agent\nworker = Agent("test")\n',
        encoding="utf-8",
    )


def test_missing_manifest_is_visible_and_enforcement_retains_html(tmp_path: Path) -> None:
    _source(tmp_path)
    output = tmp_path / "report.html"
    args = ["report", str(tmp_path), "--output", str(output)]
    assert main([*args, "--manifest-mode", "report"]) == 0
    html = output.read_text(encoding="utf-8")
    data = _payload(html)
    assert data["manifest_conformance"]["status"] == "review_required"
    assert data["manifest_conformance"]["summary"]["observed_agents"] == 1
    assert "manifest_missing" in {i["reason"] for i in data["manifest_conformance"]["issues"]}
    assert 'data-view="manifest-governance"' in html
    assert 'id="manifest-governance"' in html
    assert main([*args, "--manifest-mode", "enforce"]) == 2
    assert _payload(output.read_text(encoding="utf-8"))["manifest_conformance"] == (
        data["manifest_conformance"]
    )


def test_report_matches_standalone_conformance_and_keeps_intent_separate(
    tmp_path: Path, capsys,
) -> None:
    _source(tmp_path)
    (tmp_path / "horustrace.manifest.yaml").write_text(
        "version: 1\nagents: [{name: fabricated}]\n", encoding="utf-8",
    )
    output = tmp_path / "report.html"
    assert main(["manifest-check", str(tmp_path)]) == 0
    standalone = json.loads(capsys.readouterr().out)
    assert main(["report", str(tmp_path), "--output", str(output),
                 "--manifest-mode", "report"]) == 0
    report = _payload(output.read_text(encoding="utf-8"))
    assert report["manifest_conformance"]["summary"] == standalone["summary"]
    assert report["manifest_conformance"]["agent_matches"] == standalone["agent_matches"]
    assert {a["name"] for a in report["agents"]} == {"worker"}
    assert report["manifest_conformance"]["summary"]["declared_agents"] == 1


def test_legacy_report_omits_governance_navigation_and_data(tmp_path: Path) -> None:
    _source(tmp_path)
    output = tmp_path / "report.html"
    assert main(["report", str(tmp_path), "--output", str(output)]) == 0
    html = output.read_text(encoding="utf-8")
    assert "manifest_conformance" not in _payload(html)
    assert 'data-view="manifest-governance"' not in html
    assert 'id="manifest-governance"' not in html


def test_governed_report_rejects_single_file(tmp_path: Path) -> None:
    _source(tmp_path)
    output = tmp_path / "report.html"
    assert main(["report", str(tmp_path / "app.py"), "--output", str(output),
                 "--manifest-mode", "enforce"]) == 1
    assert not output.exists()


@pytest.mark.parametrize("override", [
    {"coverage_profile": "partial"},
    {"runtime_effectiveness": "verified"},
    {"source_completeness_certified": True},
])
def test_html_rejects_overstated_manifest_assurance(tmp_path: Path, override: dict) -> None:
    report = {
        "coverage_profile": "strict",
        "runtime_effectiveness": "not_verified",
        "source_completeness_certified": False,
        **override,
    }
    with pytest.raises(ValueError, match="strict static evidence"):
        render_visual_report_html(Graph(), [], tmp_path, manifest_conformance=report)


def test_manifest_evidence_cannot_break_out_of_inert_json(tmp_path: Path) -> None:
    malicious = "</script><script>window.injected=true</script>"
    report = {
        "coverage_profile": "strict",
        "runtime_effectiveness": "not_verified",
        "source_completeness_certified": False,
        "issues": [{"reason": "test", "agent": malicious}],
    }
    html = render_visual_report_html(Graph(), [], tmp_path, manifest_conformance=report)
    assert malicious not in html
    assert _payload(html)["manifest_conformance"]["issues"][0]["agent"] == malicious
