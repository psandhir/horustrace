"""MC05 research pilot: independent source declaration and mutation evidence.

Never generate expected intent from scanner observations. The reference is a
candidate, not a certified truth universe; report per-case diagnostics only.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path

import yaml

from horustrace.adapters.manifest import scan_manifest
from horustrace.git_snapshot import materialize_git_ref
from horustrace.manifest_conformance import build_manifest_conformance
from horustrace.scanner import scan

REFERENCE_COMMIT = "3b5584fa1a0ff461e8d1e7010231be57ce4d90b6"
PILOTS = Path(__file__).with_name("pilot-cases.json")


def _git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True, capture_output=True, text=True, timeout=180,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    ).stdout.strip()


def _write(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n",
                    encoding="utf-8")


def _preflight(reference: Path) -> tuple[dict, list[dict]]:
    if _git(reference, "rev-parse", "HEAD") != REFERENCE_COMMIT:
        raise ValueError("reference checkout is not the pinned candidate")
    folder = reference / "research/pydantic-source-accuracy-v1"
    cohort_path = folder / "cohort.json"
    reference_path = folder / "pydantic-source-reference-v1.json"
    cohort = json.loads(cohort_path.read_text(encoding="utf-8"))["cases"]
    document = json.loads(reference_path.read_text(encoding="utf-8"))
    cases = {c["case_id"]: c for c in document["cases"]}
    if len(cohort) != 34 or len(cases) != 34:
        raise ValueError("expected 34 pinned reference cases")
    if len({c["case_id"] for c in cohort}) != 34:
        raise ValueError("duplicate cohort cases")
    for case in cohort:
        ref = cases[case["case_id"]]
        if (case["repo"], case["sha"]) != (ref["repository"], ref["source_sha"]):
            raise ValueError("cohort and reference revision differ")
    pilot_document = json.loads(PILOTS.read_text(encoding="utf-8"))
    if pilot_document["reference_commit"] != REFERENCE_COMMIT:
        raise ValueError("pilot reference revision differs")
    pilots = pilot_document["cases"]
    for pilot in pilots:
        ref = cases[pilot["case_id"]]
        if (pilot["repository"], pilot["source_sha"]) != (ref["repository"], ref["source_sha"]):
            raise ValueError("pilot source revision differs")
        for kind, expected in [("agent_definition", pilot["agent"])] + [
            ("local_tool", tool) for tool in pilot["tools"]
        ]:
            reference_start = expected.get("reference_line_start", expected["line"])
            if reference_start != expected["line"] and (
                kind != "local_tool"
                or reference_start != expected["line"] - 1
                or not expected.get("reference_start_anchor", "").startswith("@")
            ):
                raise ValueError("unsupported explicit reference coordinate mapping")
            hits = []
            for node in ref["nodes"]:
                if node["kind"] != kind:
                    continue
                if any(
                    ref["source_evidence"][eid]["path"] == pilot["path"]
                    and ref["source_evidence"][eid]["line_start"] == reference_start
                    and (
                        reference_start == expected["line"]
                        or ref["source_evidence"][eid]["line_end"] >= expected["line"]
                    )
                    and ref["source_evidence"][eid].get("cell") is None
                    for eid in node["evidence_ids"]
                ):
                    hits.append(node["id"])
            if len(hits) != 1:
                raise ValueError(f"ambiguous/missing reference site for {pilot['case_id']}: {expected}")
            if reference_start != expected["line"]:
                node = next(node for node in ref["nodes"] if node["id"] == hits[0])
                if node["name"] != expected["name"]:
                    raise ValueError("mapped reference name differs from source definition")
            expected["reference_id"] = hits[0]
    return {
        "reference_commit": REFERENCE_COMMIT,
        "reference_status": document["status"],
        "reference_sha256": hashlib.sha256(reference_path.read_bytes()).hexdigest(),
        "cohort_sha256": hashlib.sha256(cohort_path.read_bytes()).hexdigest(),
        "cohort_cases": len(cohort),
        "pilot_cases": len(pilots),
        "score_eligible": False,
        "certified_precision": None,
        "certified_recall": None,
        "reference_complete": document["reference_complete"],
    }, pilots


def _manifest(case: dict) -> dict:
    names = [tool["name"] for tool in case["tools"]]
    return {
        "version": 1,
        "agents": [{
            "name": case["agent"]["name"],
            "source": {"path": case["path"], "line": case["agent"]["line"]},
            "tools": [{"name": name} for name in names],
            "relationships": [{"kind": "tool", "target": name} for name in names],
            "tool_policy": {"allow": names},
            # Synthetic test restriction, not a claim of maintainer intent.
            "policy": {"authority": {"deny": {"capabilities": ["process.execute"]}}},
        }],
        # Unknown repository-wide scopes are deliberately omitted.
    }


def _variants(base: dict) -> dict[str, dict | None]:
    result = {"missing_manifest": None, "source_subset": base}
    for name in (
        "remove_agent", "stale_selector", "invent_agent", "remove_tool", "deny_tool",
        "remove_relationship", "invent_relationship",
    ):
        doc = copy.deepcopy(base)
        agent = doc["agents"][0]
        if name == "remove_agent":
            doc["agents"] = []
        elif name == "stale_selector":
            agent["source"]["line"] += 1
        elif name == "invent_agent":
            doc["agents"].append({"name": "mc05_invented_agent"})
        elif name == "remove_tool":
            agent["tools"].pop(0)
        elif name == "deny_tool":
            agent["tool_policy"]["deny"] = [agent["tools"][0]["name"]]
        elif name == "remove_relationship":
            agent["relationships"].pop(0)
        elif name == "invent_relationship":
            agent["relationships"].append({"kind": "tool", "target": "mc05_invented_tool_relation"})
        result[name] = doc
    return result


def _reason(report: dict, reason: str, **fields: str) -> bool:
    return any(
        row["reason"] == reason and all(row.get(key) == value for key, value in fields.items())
        for row in report["issues"]
    )


def _assess(case: dict, reports: dict) -> dict:
    base = reports["source_subset"]
    agent = case["agent"]["name"]
    tool = case["tools"][0]["name"]
    matched = any(
        row["agent"] == agent and row["match_basis"] == "source_qualified"
        and row["observed"]["path"] == case["path"]
        and row["observed"]["line"] == case["agent"]["line"]
        for row in base["agent_matches"]
    )
    def exact_site(row: dict, expected: dict) -> bool:
        loc = row.get("observed") or {}
        return (
            row.get("kind") == "tool" and row.get("target") == expected["name"]
            and loc.get("path") == case["path"] and loc.get("line") == expected["line"]
        )

    owner_rows = [
        rel for assessment in base["relationship_assessments"]
        if assessment["agent"] == agent
        and assessment["observed_agent"]["path"] == case["path"]
        and assessment["observed_agent"]["line"] == case["agent"]["line"]
        for rel in assessment["observed_relationships"]
    ]
    tool_sites = [
        {"tool": expected["name"], "reference_id": expected["reference_id"],
         "source_site_matched": matched and sum(exact_site(row, expected) for row in owner_rows) == 1}
        for expected in case["tools"]
    ]
    tool_observed = tool_sites[0]["source_site_matched"]
    matched_relationships = [
        check for assessment in base["relationship_assessments"]
        if assessment["agent"] == agent
        and assessment["observed_agent"]["path"] == case["path"]
        and assessment["observed_agent"]["line"] == case["agent"]["line"]
        for check in assessment["relationship_checks"]
        if check["status"] == "matched"
    ]
    for expected, site in zip(case["tools"], tool_sites, strict=True):
        site["typed_relationship_matched"] = matched and sum(
            check["declared"]["kind"] == "tool"
            and check["declared"]["target"] == expected["name"]
            and len(check["observed"]) == 1
            and exact_site(check["observed"][0], expected)
            for check in matched_relationships
        ) == 1

    def omitted_relationship(report: dict) -> bool:
        return any(
            issue["reason"] == "relationship_not_declared"
            and issue.get("agent") == agent
            and any(
                exact_site(row, case["tools"][0])
                for row in issue.get("check", {}).get("observed", [])
            )
            for issue in report["issues"]
        )

    def fabricated_relationship(report: dict) -> bool:
        return any(
            issue["reason"] == "declared_relationship_not_observed"
            and issue.get("agent") == agent
            and issue.get("check", {}).get("declared") == {
                "kind": "tool", "target": "mc05_invented_tool_relation",
            }
            and not issue.get("check", {}).get("observed")
            for issue in report["issues"]
        )

    def exact_denial(report: dict) -> bool:
        return any(
            issue["reason"] == "tool_explicitly_denied" and issue.get("agent") == agent
            and exact_site(issue.get("check", {}).get("observed", {}), case["tools"][0])
            for issue in report["issues"]
        )

    def exact_missing_agent(report: dict) -> bool:
        return any(
            issue["reason"] == "agent_not_declared"
            and issue.get("agent") == agent
            and isinstance(issue.get("observed"), dict)
            and issue["observed"].get("path") == case["path"]
            and issue["observed"].get("line") == case["agent"]["line"]
            for issue in report["issues"]
        )

    probes = [
        ("missing_manifest", True, _reason(reports["missing_manifest"], "manifest_missing")),
        ("remove_agent", matched, exact_missing_agent(reports["remove_agent"])
         and not exact_missing_agent(base)),
        ("stale_selector", matched, _reason(reports["stale_selector"],
                                             "declared_agent_not_observed", agent=agent)),
        ("invent_agent", True, _reason(reports["invent_agent"],
                                       "declared_agent_not_observed", agent="mc05_invented_agent")),
        ("remove_tool", tool_observed, any(
            issue["reason"] == "component_not_declared" and issue.get("agent") == agent
            and issue.get("component_kind") == "tools" and issue.get("component") == tool
            and any(
                loc and loc.get("path") == case["path"]
                and loc.get("line") == case["tools"][0]["line"]
                for loc in issue.get("observed", [])
            )
            for issue in reports["remove_tool"]["issues"]
        ) and not _reason(base, "component_not_declared", agent=agent, component=tool)),
        ("deny_tool", tool_observed, exact_denial(reports["deny_tool"]) and not exact_denial(base)),
        ("remove_relationship", tool_sites[0]["typed_relationship_matched"],
         omitted_relationship(reports["remove_relationship"]) and not omitted_relationship(base)),
        ("invent_relationship", matched, fabricated_relationship(reports["invent_relationship"])
         and not fabricated_relationship(base)),
    ]
    return {
        "source_agent_matched": matched,
        "first_tool_observation_prerequisite": tool_observed,
        "tool_site_correspondence": tool_sites,
        "base_summary": base["summary"],
        "base_issue_reasons": sorted({row["reason"] for row in base["issues"]}),
        "probes": [
            {"mutation": name, "prerequisite_met": eligible, "specific_issue_detected": detected,
             "status": ("detected" if detected else "missed") if eligible else "not_evaluable"}
            for name, eligible, detected in probes
        ],
        "clean_baseline_certified": False,
        "qualification": "Targeted reason detection only; baseline is intentionally partial.",
    }


def _run_case(case: dict, output: Path) -> dict:
    repo, sha = case["repository"], case["source_sha"]
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise ValueError("invalid pinned repository identity")
    with tempfile.TemporaryDirectory(prefix="mc05-repo-") as temp:
        checkout = Path(temp)
        _git(checkout, "init", "-q")
        _git(checkout, "-c", "protocol.file.allow=never", "fetch", "--depth=1", "--no-tags",
             f"https://github.com/{repo}.git", sha)
        with materialize_git_ref(checkout, sha) as snapshot:
            root = snapshot.root
            if snapshot.commit != sha:
                raise ValueError("source checkout revision differs")
            source = (root / case["path"]).read_text(encoding="utf-8").splitlines()
            if case["agent"]["anchor"] not in source[case["agent"]["line"] - 1]:
                raise ValueError("agent source anchor differs")
            for tool in case["tools"]:
                if f"def {tool['name']}(" not in source[tool["line"] - 1]:
                    raise ValueError("tool source anchor differs")
                if "reference_start_anchor" in tool and (
                    source[tool["reference_line_start"] - 1].strip()
                    != tool["reference_start_anchor"]
                ):
                    raise ValueError("explicit reference decorator witness differs")
            observed_manifests = []
            graph, _ = scan(root, manifest_observations=observed_manifests,
                            use_default_suppressions=False)
            if observed_manifests:
                raise ValueError("existing manifest detected; do not replace real intent")
            manifest_path = root / "horustrace.manifest.yaml"
            if manifest_path.exists():
                raise ValueError("existing manifest path cannot be overwritten")
            reports = {}
            for name, doc in _variants(_manifest(case)).items():
                manifests = []
                if doc is not None:
                    manifest_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
                    manifests.append((manifest_path, scan_manifest(manifest_path)))
                    _write(output / f"{name}-manifest.json", doc)
                reports[name] = build_manifest_conformance(graph, manifests, root, strict=True)
                _write(output / f"{name}-report.json", reports[name])
                manifest_path.unlink(missing_ok=True)
            return {
                **_assess(case, reports),
                "source_sha": sha,
                "repository": repo,
                "case_id": case["case_id"],
                "skipped_git_entries": snapshot.skipped_non_regular_entries,
                "analysis_incomplete": graph.coverage.incomplete,
                "source_path_sha256": hashlib.sha256((root / case["path"]).read_bytes()).hexdigest(),
                "status": "completed",
            }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    try:
        provenance, cases = _preflight(args.reference)
    except Exception as exc:
        _write(args.output / "preflight-error.json", {
            "status": "reference_preflight_failed",
            "reference_commit": REFERENCE_COMMIT,
            "error_type": type(exc).__name__,
            "error": str(exc),
            "score_eligible": False,
        })
        raise
    provenance["scanner_commit"] = _git(Path(__file__).resolve().parents[2], "rev-parse", "HEAD")
    _write(args.output / "study-provenance.json", provenance)
    _write(args.output / "pilot-witnesses.json", {"cases": cases})
    results = []
    for case in cases:
        folder = args.output / case["case_id"]
        folder.mkdir(exist_ok=True)
        try:
            row = _run_case(case, folder)
        except Exception as exc:
            row = {"case_id": case["case_id"], "status": "execution_error",
                   "error_type": type(exc).__name__, "error": str(exc)}
        _write(folder / "result.json", row)
        results.append(row)
    _write(args.output / "summary.json", {
        **provenance, "results": results,
        "completed": sum(row["status"] == "completed" for row in results),
    })
    print(json.dumps(results, indent=2))
    # Execution errors fail the research workflow. Detection misses are
    # retained as study results, not silently filtered or certified as passes.
    return 1 if any(row["status"] != "completed" for row in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
