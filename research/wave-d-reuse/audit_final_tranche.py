"""B19: offline audit of exact-head P2 archives; never score unfrozen truth.

Usage: python audit_final_tranche.py DIRECTORY LEDGER.json
Ledger: checkout, reference_sha, reference_digest, cohort_digest, artifacts
(each case_id, artifact_id, sha256). Obtain archive digests from GitHub.
No extraction or execution of scanned code; no release authorization.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

from p1_run import comparable

CASE_IDS = {f"rw-{i}" for i in range(147, 181)}
BACKENDS = ("baseline", "astroid", "pyright")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def validate_candidate(candidate, manifest):
    require(not candidate["score_eligible"] and not candidate["production_projection"],
            "candidate promotion")
    require(all(candidate[key] == 0 for key in (
        "authority_claims", "findings_claims", "attack_path_claims")), "security claim promotion")
    staged = {f["path"]: f["sha256"] for f in manifest["files"]}
    require(len(staged) == len(manifest["files"]), "duplicate staged path")
    require(all(staged.get(path) == digest for path, digest in candidate["source_sha256"].items()),
            "candidate source digest mismatch")
    graph = candidate["semantic_discovery"]
    ids = {e["entity_id"] for e in graph["entities"]}
    bids = {b["binding_id"] for b in graph["bindings"]}
    obs = {o["observation_id"] for o in graph.get("observations", [])}
    require(len(ids) == len(graph["entities"]), "duplicate entity")
    require(len(bids) == len(graph["bindings"]), "duplicate binding")
    require(len(obs) == len(graph.get("observations", [])), "duplicate observation")
    for row in graph.get("observations", []):
        require(row["entity_id"] in ids, "dangling observation")
    for edge in graph["bindings"]:
        require(edge["source_id"] in ids and edge["target_id"] in ids, "dangling binding")
        require(edge["kind"] != "agent_can_call", "unqualified callability")
        require(edge["metadata"].get("effective_authority") in (None, "unresolved"),
                "effective authority promotion")
        require(all(staged.get(path) == digest for path, digest in
                    edge["metadata"].get("source_sha256", {}).items()), "binding source digest mismatch")
    if "authority_assessment" in candidate:
        authority = candidate["authority_assessment"]
        require(authority["authority_claims"] == 0 and not authority["production_projection"]
                and not authority["score_eligible"], "authority assessment promotion")
        seen = set()
        by_id = {b["binding_id"]: b for b in graph["bindings"]}
        for row in authority["rows"]:
            bid = row["binding_id"]
            require(bid in by_id and bid not in seen, "invalid authority assessment binding")
            seen.add(bid)
            edge = by_id[bid]
            require(row["canonical_agent_id"] == edge["source_id"]
                    and row["target_id"] == edge["target_id"], "authority endpoint mismatch")
            require(row["effective_authority"] == "unresolved"
                    and row["runtime_effectiveness"] == "not_verified", "authority promotion")
    return {"entities": len(ids), "bindings": len(bids), "observations": len(obs)}


def audit(directory, ledger):
    cases, artifact_ids = set(), set()
    totals = Counter()
    wall, memory = defaultdict(list), defaultdict(list)
    for row in ledger["artifacts"]:
        cid, aid = row["case_id"], row["artifact_id"]
        require(cid in CASE_IDS and cid not in cases and aid not in artifact_ids,
                "duplicate or unexpected case/artifact")
        require(str(aid).isdigit(), "invalid artifact ID")
        cases.add(cid)
        artifact_ids.add(aid)
        archive_path = directory / f"github-actions-artifact-{aid}.zip"
        require(sha(archive_path.read_bytes()) == row["sha256"], "archive digest mismatch: " + cid)
        with zipfile.ZipFile(archive_path) as archive:
            require(len(archive.namelist()) == len(set(archive.namelist())), "duplicate ZIP member")
            def read(name):
                return json.loads(archive.read(name))
            manifest, status, comparison = (read(n) for n in
                                             ("manifest.json", "status.json", "comparison.json"))
            require(manifest["case_id"] == cid, "case mismatch")
            require(archive.read("checkout.txt").decode().strip() == ledger["checkout"],
                    "checkout mismatch")
            for key in ("reference_sha", "reference_digest", "cohort_digest"):
                require(manifest[key] == ledger[key], key + " mismatch")
            require(not manifest["score_eligible"] and not comparison["score_eligible"],
                    "diagnostic score promotion")
            require(not read("reference-audit.json")["errors"], "reference audit errors")
            require(comparison["summary"]["reference_scope_eligible"] == 0, "unexpected eligible scope")
            candidate = comparison["wave_d_candidate"]
            totals.update(validate_candidate(candidate, manifest))
            for backend in BACKENDS:
                s = status[backend]
                require(s["repeat_agreement"] and len(s["measurements"]) == 2, "repeat status")
                reports = []
                for i, measurement in enumerate(s["measurements"], 1):
                    raw = archive.read(f"{backend}-{i}.json")
                    require(sha(raw) == measurement["output_sha256"], "worker digest mismatch")
                    require(measurement["status"] == "success", "worker failure")
                    report = json.loads(raw)
                    require(report["backend"] == backend and not report["score_eligible"],
                            "worker identity/promotion")
                    reports.append(comparable(report))
                    wall[backend].append(measurement["wall_seconds"])
                    memory[backend].append(measurement["memory_peak_bytes"])
                    totals["worker_hashes"] += 1
                    if backend == "baseline":
                        require(report["backend_detail"]["wave_d_candidate"] == candidate,
                                "candidate differs from raw worker")
                require(reports[0] == reports[1], "semantic repeat mismatch")
                totals["repeat_pairs"] += 1
            totals["queries"] += comparison["summary"]["targeted_queries"]
    require(cases == CASE_IDS, "incomplete cohort")
    return {
        "cases": len(cases), "counts": dict(sorted(totals.items())),
        "cold_worker_median_seconds": {k: statistics.median(v) for k, v in wall.items()},
        "maximum_memory_peak_bytes": {k: max(v) for k, v in memory.items()},
        "equivalent_workload_warm_cold_comparison": "not_established",
        "release_blockers": ["frozen_eligible_reference", "unseen_holdouts",
                             "independent_review", "equivalent_workload_benchmark",
                             "operational_approval", "production_cutover_gate"],
        "score_eligible": False, "production_release_eligible": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("ledger", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.directory, json.loads(args.ledger.read_bytes())),
                     indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
