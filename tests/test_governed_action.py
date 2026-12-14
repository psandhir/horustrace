"""Exercise the actual composite action shell steps, not a duplicate command builder."""
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

_ACTION = Path(__file__).resolve().parents[1] / "action.yml"


def _step(name: str) -> dict:
    doc = yaml.safe_load(_ACTION.read_text(encoding="utf-8"))
    return next(step for step in doc["runs"]["steps"] if step.get("name") == name)


def _run(tmp_path: Path, step: str, values: dict[str, str], *, status: int = 0):
    executable = tmp_path / "horustrace"
    executable.write_text(
        '#!/usr/bin/env python3\n'
        'import json, os, pathlib, sys\n'
        'args = sys.argv[1:]\n'
        'pathlib.Path(os.environ["ARGV_FILE"]).write_text(json.dumps(args))\n'
        'if "--output" in args:\n'
        '    pathlib.Path(args[args.index("--output") + 1]).write_text("Manifest governance\\n")\n'
        'sys.exit(int(os.environ["CLI_STATUS"]))\n',
        encoding="utf-8",
    )
    executable.chmod(0o755)
    env = {
        **os.environ,
        **dict.fromkeys(_step(step).get("env", {}), ""),
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "ARGV_FILE": str(tmp_path / "argv.json"),
        "CLI_STATUS": str(status),
        "GITHUB_OUTPUT": str(tmp_path / "outputs"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "RUNNER_TEMP": str(tmp_path),
        **values,
    }
    result = subprocess.run(
        ["bash", "-e", "-o", "pipefail", "-c", _step(step)["run"]],
        env=env, capture_output=True, text=True, check=False,
    )
    argv = tmp_path / "argv.json"
    return result, json.loads(argv.read_text()) if argv.exists() else []


@pytest.mark.parametrize(("mode", "expected"), [
    ("", 0), ("report", 0), ("enforce", 0), ("unexpected", 1),
    ("enforce; echo injected", 1),
])
def test_action_manifest_mode_validation(tmp_path: Path, mode: str, expected: int) -> None:
    result, argv = _run(tmp_path, "Validate action mode", {
        "ACTION_MODE": "scan", "MANIFEST_MODE": mode,
    })
    assert result.returncode == expected
    assert not argv


def test_reconcile_cannot_silently_ignore_manifest_governance(tmp_path: Path) -> None:
    result, _ = _run(tmp_path, "Validate action mode", {
        "ACTION_MODE": "reconcile", "MANIFEST_MODE": "enforce",
    })
    assert result.returncode == 1
    assert "only in scan and diff" in result.stderr


@pytest.mark.parametrize(("mode", "status"), [("", 0), ("report", 0), ("enforce", 2)])
def test_scan_passes_mode_and_propagates_status(tmp_path: Path, mode: str, status: int) -> None:
    result, argv = _run(tmp_path, "Scan agent project", {
        "SCAN_PATH": "project with spaces", "SCAN_FORMAT": "json",
        "SCAN_FAIL_ON": "high", "SCAN_STRICT": "true",
        "SCAN_FAIL_ON_POLICY_VIOLATION": "true", "SCAN_MANIFEST_MODE": mode,
    }, status=status)
    assert result.returncode == status
    expected = ["scan", "project with spaces", "--fail-on", "high", "--format", "json",
                "--strict", "--fail-on-policy-violation"]
    if mode:
        expected.extend(["--manifest-mode", mode])
    assert argv == expected


@pytest.mark.parametrize(("mode", "status"), [
    ("", 0), ("report", 0), ("enforce", 2), ("enforce", 1),
])
def test_diff_keeps_immutable_range_report_and_failure_status(
    tmp_path: Path, mode: str, status: int,
) -> None:
    revision_range = "a" * 40 + ".." + "b" * 40
    result, argv = _run(tmp_path, "Analyze PR security delta", {
        "DIFF_REPO_ROOT": str(tmp_path), "DIFF_REVISION_RANGE": revision_range,
        "DIFF_FAIL_ON": "high", "DIFF_STRICT": "true",
        "DIFF_FAIL_ON_POLICY_VIOLATION": "true", "DIFF_FAIL_ON_AUTHORITY_REGRESSION": "true",
        "DIFF_GITHUB_SUMMARY": "true", "DIFF_MANIFEST_MODE": mode,
    }, status=status)
    assert result.returncode == status
    assert argv[:4] == ["diff", revision_range, "--repo", str(tmp_path)]
    assert {"--strict", "--fail-on-policy-violation", "--fail-on-authority-regression"} <= set(argv)
    if mode:
        assert argv[-2:] == ["--manifest-mode", mode]
    else:
        assert "--manifest-mode" not in argv
    report = Path(argv[argv.index("--output") + 1])
    assert report.is_file()
    assert (tmp_path / "outputs").read_text() == f"report_path={report}\n"
    assert "Manifest governance" in (tmp_path / "summary").read_text()
