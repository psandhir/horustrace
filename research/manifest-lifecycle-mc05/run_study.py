"""Committed manifest lifecycle study. Never execute or install target code."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import yaml

from horustrace.git_snapshot import materialize_git_ref

HERE = Path(__file__).resolve().parent
UPSTREAM = "hope-tatenda-mutema/Pedantic-AI-Deep-Research-Agent"
UPSTREAM_SHA = "0369d0675851071e9f2da850951144e2bb022b3f"


def run(args: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=300,
                          env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, check=False)


def git(root: Path, *args: str) -> str:
    result = run(["git", "-C", str(root), "-c", "core.hooksPath=/dev/null", *args])
    result.check_returncode()
    return result.stdout.strip()


def dump(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def cli(output: Path, label: str, args: list[str], *, html: bool = False) -> tuple[int, dict]:
    destination = output / (label + (".html" if html else ".json"))
    result = run(["horustrace", *args, "--output", str(destination)])
    (output / (label + ".stderr")).write_text(result.stderr, encoding="utf-8")
    dump(output / (label + ".exit.json"), {"exit_code": result.returncode})
    if result.returncode not in {0, 2} or not destination.is_file():
        raise RuntimeError(f"{label}: unexpected CLI result {result.returncode}: {result.stderr}")
    return result.returncode, {} if html else json.loads(destination.read_text(encoding="utf-8"))


def init(root: Path) -> None:
    git(root, "init", "-q")
    git(root, "config", "user.name", "MC05 Research")
    git(root, "config", "user.email", "horustrace@example.test")


def commit(root: Path, label: str) -> str:
    git(root, "add", "-A")
    git(root, "commit", "--allow-empty", "-qm", label)
    return git(root, "rev-parse", "HEAD")


def reasons(report: dict) -> set[str]:
    return {i["reason"] for i in report["issues"]}


def has_issue(report: dict, reason: str, **fields: str) -> bool:
    return any(i["reason"] == reason and all(i.get(k) == v for k, v in fields.items())
               for i in report["issues"])


def prepare_real(root: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="mc05d-upstream-") as temp:
        repo = Path(temp)
        git(repo, "init", "-q")
        git(repo, "-c", "protocol.file.allow=never", "fetch", "--depth=1", "--no-tags",
            f"https://github.com/{UPSTREAM}.git", UPSTREAM_SHA)
        with materialize_git_ref(repo, UPSTREAM_SHA) as snapshot:
            if snapshot.commit != UPSTREAM_SHA:
                raise ValueError("upstream commit mismatch")
            if snapshot.skipped_non_regular_entries:
                raise ValueError("upstream contains non-regular entries")
            shutil.copytree(snapshot.root, root, dirs_exist_ok=True)
    source = (root / "agent.py").read_text(encoding="utf-8").splitlines()
    if source[104].strip() != "agent = Agent(":
        raise ValueError("upstream agent witness changed")
    for name, line in (("detect_query_type", 121), ("resolve_ticker", 133),
                       ("initial_discovery_search", 153), ("deep_dive_search", 182)):
        if not source[line - 1].startswith(f"def {name}("):
            raise ValueError("upstream tool witness changed")
    if any(root.rglob("horustrace.manifest.yaml")):
        raise ValueError("will not overwrite upstream intent")


def exercise(root: Path, output: Path, *, real: bool) -> dict:
    output.mkdir(parents=True, exist_ok=True)
    init(root)
    source_path = root / ("agent.py" if real else "app.py")
    manifest_path = root / "horustrace.manifest.yaml"
    raw_source = source_path.read_text(encoding="utf-8")
    raw_manifest = (HERE / ("deep-research-intent.yaml" if real else
                           "control/horustrace.manifest.yaml.fixture")).read_text(encoding="utf-8")
    agent_name = "agent" if real else "worker"
    original = commit(root, "source-only original")
    _, legacy = cli(output, "source-only", ["scan", str(root), "--format", "json",
                                           "--fail-on", "none"])
    manifest_path.write_text(raw_manifest, encoding="utf-8")
    base = commit(root, "study-authored manifest adopted")
    if git(root, "show", f"{base}:horustrace.manifest.yaml") != raw_manifest.strip():
        raise ValueError("manifest was not committed byte-for-byte (apart from trailing whitespace)")
    scan_args = ["scan", str(root), "--format", "json", "--fail-on", "none",
                 "--manifest-mode", "enforce"]
    base_exit, base_scan = cli(output, "base-scan", scan_args)
    base_report = base_scan["manifest_conformance"]
    base_html, _ = cli(output, "base-html", ["report", str(root), "--manifest-mode", "enforce"],
                       html=True)
    baseline_manifest_hash = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    # Each scenario starts from the same immutable base. Mutations are confined
    # to test copies; no upstream push or target runtime execution.
    results = []
    for scenario in ("benign_edit", "new_agent", "new_tool", "remove_manifest",
                     "code_and_policy_weakened"):
        git(root, "checkout", "--detach", "-q", base)
        source = raw_source
        manifest = raw_manifest
        if scenario == "benign_edit":
            source += "\n# MC05 harmless comment\n"
        elif scenario == "new_agent":
            source += '\nmc05_extra_agent = Agent("test")\n'
        elif scenario in {"new_tool", "code_and_policy_weakened"}:
            source += (f"\n@{agent_name}.tool_plain\ndef publish() -> str:\n"
                       '    return "synthetic additional capability"\n')
            if scenario == "code_and_policy_weakened":
                doc = yaml.safe_load(raw_manifest)
                entry = doc["agents"][0]
                entry["tools"].append({"name": "publish"})
                entry["relationships"].append({"kind": "tool", "target": "publish"})
                entry["tool_policy"]["allow"].append("publish")
                entry["tool_policy"]["deny"].remove("publish")
                manifest = yaml.safe_dump(doc, sort_keys=False)
        source_path.write_text(source, encoding="utf-8")
        if scenario == "remove_manifest":
            manifest_path.unlink()
        else:
            manifest_path.write_text(manifest, encoding="utf-8")
        head = commit(root, scenario)
        if scenario in {"benign_edit", "new_agent", "new_tool"} and (
            git(root, "show", f"{head}:horustrace.manifest.yaml")
            != git(root, "show", f"{base}:horustrace.manifest.yaml")
        ):
            raise ValueError("source-only mutation modified committed intent")
        folder = output / scenario
        folder.mkdir()
        scan_exit, scan = cli(folder, "scan", scan_args)
        report = scan["manifest_conformance"]
        diff_exit, diff = cli(folder, "diff", [
            "diff", f"{base}..{head}", "--repo", str(root), "--format", "json",
            "--fail-on", "none", "--manifest-mode", "enforce",
        ])
        html_exit, _ = cli(folder, "report", [
            "report", str(root), "--manifest-mode", "enforce",
        ], html=True)
        if diff["base"]["commit"] != base or diff["head"]["commit"] != head:
            raise ValueError("immutable revision binding failed")
        if scenario == "new_agent":
            detected = has_issue(report, "agent_not_declared", agent="mc05_extra_agent")
        elif scenario == "new_tool":
            detected = (has_issue(report, "component_not_declared", agent=agent_name,
                                  component="publish", component_kind="tools")
                        and has_issue(report, "tool_explicitly_denied", agent=agent_name))
        elif scenario == "remove_manifest":
            detected = "manifest_missing" in reasons(report)
        elif scenario == "code_and_policy_weakened":
            delta = {i["reason"] for i in diff["manifest_intent_delta"]["changes"]}
            detected = {"ordinary_tool_allowlist_widened", "ordinary_tool_denials_removed"} <= delta
        else:
            detected = (report["summary"] == base_report["summary"]
                        and reasons(report) == reasons(base_report)
                        and not diff["manifest_intent_delta"]["changes"])
        results.append({
            "scenario": scenario, "base": base, "head": head,
            "manifest_unchanged": manifest_path.exists() and
                hashlib.sha256(manifest_path.read_bytes()).hexdigest() == baseline_manifest_hash,
            "specific_expected_result": detected,
            "scan_exit": scan_exit, "diff_exit": diff_exit, "html_exit": html_exit,
            "scan_reasons": sorted(reasons(report)),
            "diff_gate": diff["manifest_gate"],
            "baseline_clean": base_exit == 0 and not base_report["issues"],
        })
    git(root, "checkout", "--detach", "-q", base)
    # Separate positive control: acceptance requires a clean baseline, and an
    # unchanged-authority source edit must remain accepted. A blocked baseline
    # does not make negative cases successful.
    return {
        "case": "deep-research" if real else "bounded-control",
        "source_only_commit": original, "baseline_commit": base,
        "upstream_sha": UPSTREAM_SHA if real else None,
        "baseline_exit": base_exit, "baseline_html_exit": base_html,
        "baseline_summary": base_report["summary"],
        "baseline_issues": base_report["issues"],
        "baseline_manifest_sha256": baseline_manifest_hash,
        "baseline_clean": base_exit == 0 and not base_report["issues"],
        "source_only_inventory_available": bool(legacy),
        "results": results,
        "score_eligible": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workspace", type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.workspace = args.workspace.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    args.workspace.mkdir(parents=True, exist_ok=True)
    rows = []
    for name, real in (("bounded-control", False), ("deep-research", True)):
        root = args.workspace / name
        root.mkdir()
        try:
            if real:
                prepare_real(root)
            else:
                shutil.copyfile(HERE / "control/app.py.fixture", root / "app.py")
            row = exercise(root, args.output / name, real=real)
            row["status"] = "completed"
        except Exception as exc:
            row = {"case": name, "status": "execution_error", "error": str(exc)}
        rows.append(row)
        dump(args.output / (name + ".json"), row)
    dump(args.output / "summary.json", {"scanner_commit": git(HERE, "rev-parse", "HEAD"),
                                       "score_eligible": False, "cases": rows})
    print(json.dumps(rows, indent=2))
    return int(any(row["status"] != "completed" for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
