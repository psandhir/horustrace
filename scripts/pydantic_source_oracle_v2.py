"""Non-mutating source inventory reconciliation against reviewed pinned cases.

This is a targeted regression sentinel, not a replacement for the frozen
historical scorer or an independently adjudicated production precision claim.
"""
from __future__ import annotations

import argparse
import json
import subprocess
from collections import Counter
from pathlib import Path

from horustrace.scanner import scan

ROOT = Path(__file__).resolve().parents[1]
STUDY = ROOT / "research" / "real-world-agent-security-2026"


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True,
    ).stdout.strip()


def source_key(row: dict) -> tuple:
    return (
        row["path"], row["scope"], row["binding"], row["line"],
        row["binding_kind"], tuple(row["constructor_sites"]),
    )


def compare_inventory(expected: list[dict], observed: list[dict]) -> dict:
    truth = Counter(source_key(row) for row in expected)
    predicted = Counter(
        source_key(row) for row in observed if row.get("status") == "source_qualified"
    )
    exact = {key for key, count in truth.items() if count == 1 and predicted[key] == 1}
    missing = [list(key) for key in sorted(truth) if key not in exact]
    unexpected = [list(key) for key in sorted(predicted) if key not in exact]
    unresolved = [row for row in observed if row.get("status") != "source_qualified"]
    return {
        "exact_matches": len(exact),
        "missing": missing,
        "unexpected": unexpected,
        "unresolved": unresolved,
        "reference_records": len(expected),
        "observed_records": len(observed),
        "passed": not missing and not unexpected and not unresolved
        and len(expected) == len(observed),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", required=True)
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    overlay = json.loads((STUDY / "pydantic-source-oracle-v2.json").read_text(encoding="utf-8"))
    case = next(item for item in overlay["cases"] if item["case_id"] == args.case)
    frozen = STUDY / "ground-truth" / f"{args.case}.json"
    if git(ROOT, "hash-object", str(frozen)) != case["frozen_truth_blob"]:
        raise SystemExit("Frozen truth blob changed; refusing overlay comparison")
    target = args.target.resolve()
    if git(target, "rev-parse", "HEAD") != case["sha"]:
        raise SystemExit("Pinned target revision mismatch")
    for row in case["agents"]:
        if git(target, "hash-object", row["path"]) != row["source_blob"]:
            raise SystemExit(f"Source blob mismatch: {row['path']}")

    graph, _ = scan(target)
    observed = []
    for agent in graph.agents:
        if agent.metadata.get("framework") != "pydantic-ai":
            continue
        source = agent.metadata.get("canonical_agent_identity")
        status = agent.metadata.get("canonical_agent_identity_status", "unresolved_source")
        if not isinstance(source, dict) or not agent.metadata.get("canonical_agent_id"):
            observed.append({"name": agent.name, "status": status})
            continue
        phases = agent.metadata.get("constructor_phases") or []
        observed.append({
            "name": agent.name,
            "status": status,
            "path": source["path"],
            "scope": source["scope"],
            "binding": source["binding"],
            "line": source["line"],
            "binding_kind": source.get("binding_kind", "direct"),
            "constructor_sites": [phase["line"] for phase in phases]
            or [source.get("constructor_line", source["line"])],
            "canonical_agent_id": agent.metadata["canonical_agent_id"],
        })
    result = compare_inventory(case["agents"], observed)
    result.update({
        "case_id": args.case,
        "scanner_sha": git(ROOT, "rev-parse", "HEAD"),
        "target_sha": case["sha"],
        "reference_schema_version": overlay["schema_version"],
        "review_status": overlay["review_status"],
        "runtime_effectiveness": "not_verified",
        "observed": observed,
    })
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
