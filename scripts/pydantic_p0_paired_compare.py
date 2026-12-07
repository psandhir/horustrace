"""Paired Pydantic-34 diagnostic study; never relabel frozen truth."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from real_world_agent_security_execute import aggregate

ROOT = Path("research/real-world-agent-security-2026")
VERSIONS = {
    "historical": "418db4e29798a7d25df686dd7bccfd9fefa225bd",
    "pre-p0": "67675546a0c0e45aba4a8e26af327f9d812de4aa",
    "post-p0": "1733454c0e2f0696a9a9684f460cf1e4bb81d301",
}
DIMENSIONS = ("agent_entities", "tools", "mcp_servers", "delegation_edges", "effective_authority")


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def compare(root: Path, out: Path) -> bool:
    cohort = load(ROOT / "cohort.json")
    expected = {
        c["case_id"]: c for c in cohort["cases"]
        if c["framework_stratum"] == "pydantic-ai"
    }
    assert len(expected) == 34
    assert set(expected) == {f"rw-{i}" for i in range(147, 181)}
    documents = {}
    failures = {}
    for label, sha in VERSIONS.items():
        path = root / f"pydantic-p0-{label}" / "result.json"
        if not path.is_file():
            failures[label] = [{"status": "missing_artifact"}]
            documents[label] = {}
            continue
        report = load(path)
        assert report["scanner_sha"] == sha, (label, report["scanner_sha"])
        cases = report["cases"]
        assert len(cases) == len(expected) and {r["case_id"] for r in cases} == set(expected)
        assert all(r["repo"] == expected[r["case_id"]]["repo"] for r in cases)
        documents[label] = {}
        failures[label] = []
        for row in cases:
            case = expected[row["case_id"]]
            if row["status"] != "success":
                failures[label].append(row)
                continue
            assert row["sha"] == case["sha"], (label, row["case_id"])
            documents[label][row["case_id"]] = row
    paired = sorted(set.intersection(*(set(rows) for rows in documents.values())))
    metrics = {
        label: aggregate(
            [rows[key] for key in paired], VERSIONS[label], cohort, execution_mode="postfix"
        ) for label, rows in documents.items()
    }
    rows = []
    for key in paired:
        row = {"case_id": key, "repo": expected[key]["repo"], "sha": expected[key]["sha"]}
        for label, by_id in documents.items():
            observed = by_id[key]
            row[label] = {
                "metrics": observed.get("comparisons", {}),
                "observed": observed.get("observed", {}),
            }
        rows.append(row)
    result = {
        "study": "pydantic-p0-paired-34",
        "scanner_versions": VERSIONS,
        "selected_cases": len(expected),
        "paired_successful_cases": len(paired),
        "execution_failures": failures,
        "unpaired_cases": sorted(set(expected) - set(paired)),
        "reference_status": "frozen historical automated reference; legacy matching is diagnostic only",
        "oracle_overlay_status": "separate repository-scope rw-163/rw-170 oracle; not mixed into application-scope metrics",
        "metrics": {k: {"summary": v["summary"], "metrics": v["metrics"], "attack_paths": v["attack_paths"]} for k, v in metrics.items()},
        "cases": rows,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "comparison.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    lines = [
        "# Pydantic P0 paired study", "",
        f"Paired successful cases: **{len(paired)}/34**.",
        "",
        "All three scanner revisions use the same current executor and source scopes.",
        "Historical-reference scores are diagnostic, not independently certified accuracy.",
        "Missing or failed cases are excluded from paired metrics and disclosed.",
        "",
        "| Metric | Historical | Pre-P0 | Post-P0 |",
        "|---|---:|---:|---:|",
    ]
    for dim in DIMENSIONS:
        for field in ("predicted", "tp", "fp", "fn", "precision", "recall", "precision_complete_cases", "unadjudicated_predicted"):
            vals = [metrics[k]["metrics"][dim][field] for k in VERSIONS]
            shown = [("n/a" if v is None else f"{v:.1%}" if field in {"precision", "recall"} else str(v)) for v in vals]
            lines.append(f"| {dim} {field} | " + " | ".join(shown) + " |")
    for field in ("findings", "attack_paths", "analysis_incomplete_cases"):
        lines.append(f"| {field} | " + " | ".join(str(metrics[k]["summary"][field]) for k in VERSIONS) + " |")
    lines.extend(["", "## Per-case changes (pre-P0 to post-P0)", "",
                  "| Case | Agents | Tools | MCP | Delegation | Authority | Findings | Paths |",
                  "|---|---:|---:|---:|---:|---:|---:|---:|"])
    for row in rows:
        old, new = row["pre-p0"], row["post-p0"]
        deltas = []
        for dim in DIMENSIONS:
            a, b = old["metrics"].get(dim), new["metrics"].get(dim)
            deltas.append(str(b["predicted"] - a["predicted"]) if a is not None and b is not None else "n/a")
        for field in ("findings", "attack_paths"):
            deltas.append(str(new["observed"][field] - old["observed"][field]))
        lines.append(f"| {row['case_id']} | " + " | ".join(deltas) + " |")
    lines.extend(["", "## Execution blockers", "", json.dumps(failures, indent=2), "",
                  "Counts do not establish correctness. Changed nodes, edges, findings and paths require source-backed review."])
    (out / "comparison.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(paired) == 34


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(0 if compare(args.input, args.output) else 1)
