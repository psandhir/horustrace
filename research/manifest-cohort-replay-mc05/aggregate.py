"""Aggregate all six replay shards without silently dropping failed cases."""
from pathlib import Path
import argparse
import json

from run_replay import summarize


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--artifacts", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    rows = []
    for path in sorted(args.artifacts.glob("*/shard-summary.json")):
        rows.extend(json.loads(path.read_text(encoding="utf-8"))["rows"])
    expected = {f"rw-{i}" for i in range(147, 181)}
    actual = {r["case_id"] for r in rows}
    duplicates = len(rows) != len(actual)
    commits = {r["scanner_commit"] for r in rows}
    result = {
        **summarize(rows), "expected_cases": 34,
        "missing_cases": sorted(expected - actual),
        "unexpected_cases": sorted(actual - expected),
        "duplicate_cases": duplicates, "scanner_commits": sorted(commits),
        "rows": sorted(rows, key=lambda r: r["case_id"]),
    }
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "rows"}, indent=2))
    return 1 if (actual != expected or duplicates or len(commits) != 1
                 or any(r["status"] == "execution_error" for r in rows)) else 0


if __name__ == "__main__":
    raise SystemExit(main())
