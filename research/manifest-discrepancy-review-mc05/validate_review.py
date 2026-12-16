"""Bind adjudication decisions to exact immutable research reports."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--original", type=Path, required=True)
    p.add_argument("--post", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    review = json.loads((ROOT / "review-index.json").read_text())
    witnesses = {w["id"]: w for w in review["witnesses"]}
    assert len(witnesses) == 70
    assert review["score_eligible"] is False
    output = []
    for run, folder, expected in zip(review["runs"], (args.original, args.post), (625, 654), strict=True):
        cases = run["cases"]
        assert {c["case_id"] for c in cases} == {f"rw-{i}" for i in range(147, 181)}
        assert len(cases) == 34
        records = []
        for case in cases:
            cid = case["case_id"]
            found = list(folder.glob(f"*/{cid}/governed.json"))
            assert len(found) == 1, (cid, found)
            raw = found[0].read_bytes()
            assert hashlib.sha256(raw).hexdigest() == case["governed_report_sha256"], cid
            result = json.loads(found[0].with_name("result.json").read_text())
            assert result["scanner_commit"] == run["scanner_commit"]
            assert result["source_sha"] == case["source_sha"]
            assert result["repository"] == case["repo"]
            issues = json.loads(raw)["manifest_conformance"]["issues"]
            assert len(issues) == len(case["rows"])
            for ordinal, (issue, row) in enumerate(zip(issues, case["rows"], strict=True)):
                assert row["ordinal"] == ordinal
                for wid in row["source_witness_ids"]:
                    witness = witnesses[wid]
                    assert witness["case_id"] == cid
                    assert witness["source_sha"] == case["source_sha"]
                issue_id = hashlib.sha256((cid + ":" + str(ordinal) + ":" +
                    json.dumps(issue, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()[:24]
                records.append({"case_id": cid, "issue_id": issue_id,
                    "source_sha": case["source_sha"], "repo": case["repo"],
                    "report_sha256": case["governed_report_sha256"], **row, "issue": issue})
        assert len(records) == expected == run["total"]
        assert len({r["issue_id"] for r in records}) == expected
        assert dict(Counter(r["disposition"] for r in records)) == run["dispositions"]
        assert sum(bool(r["source_witness_ids"]) for r in records) == run["rows_with_direct_witness"]
        output.append({"run_id": run["run_id"], "scanner_commit": run["scanner_commit"],
            "records": records, "classifications": dict(Counter(r["classification"] for r in records)),
            "dispositions": run["dispositions"], "score_eligible": False})
        print(f"Run {run['run_id']}: {expected} exact discrepancy records verified")
    args.output.write_text(json.dumps({"witnesses": list(witnesses.values()),
        "runs": output, "qualification": review["qualification"]}, indent=2) + "\n")


if __name__ == "__main__":
    main()
