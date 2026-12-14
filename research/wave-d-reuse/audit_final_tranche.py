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
from itertools import islice

from p1_run import comparable

CASE_IDS = {f"rw-{i}" for i in range(147, 181)}
BACKENDS = ("baseline", "astroid", "pyright")
OWNER_RELATIONS = {"contains": "tool", "invokes": "tool", "agent_binds_client": "mcp_client",
                   "binds_mcp": "mcp_server", "delegates_to": "agent"}
REFERENCE_PINS = {
    "reference_sha": "c35ac1c93ae12c070355f393bbc4b77879078293",
    "reference_digest": "7d7b01bd5c9faeb466aa27f45ae71bc677802562fc33364c66c21dd6caea2490",
    "cohort_digest": "3efc0558fe5c1d420a340f824a86a10977b061016524e1928cec6c1f14a7d4bb"
}
PATH_BUDGET = 2000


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
    require("authority_assessment" in candidate and "path_assessment" in candidate,
            "missing B17/B18 sidecar")
    authority, paths = candidate["authority_assessment"], candidate["path_assessment"]
    require(authority["authority_claims"] == 0 and not authority["production_projection"]
            and not authority["score_eligible"], "authority assessment promotion")
    by_id = {b["binding_id"]: b for b in graph["bindings"]}
    entities = {e["entity_id"]: e for e in graph["entities"]}
    expected = {bid for bid, edge in by_id.items()
                if entities[edge["source_id"]]["kind"] == "agent"
                and OWNER_RELATIONS.get(edge["kind"]) == entities[edge["target_id"]]["kind"]}
    seen = set()
    for row in authority["rows"]:
        bid = row["binding_id"]
        require(bid in expected and bid not in seen, "invalid authority assessment binding")
        seen.add(bid)
        edge = by_id[bid]
        owner = entities[edge["source_id"]]["metadata"]
        require(row["canonical_agent_id"] == edge["source_id"]
                and row["target_id"] == edge["target_id"]
                and row["binding_kind"] == edge["kind"]
                and row["target_kind"] == entities[edge["target_id"]]["kind"]
                and row["source_resolution"] == edge["resolution"], "authority endpoint mismatch")
        require(row["call_context"] == owner.get("call_context", [])
                and row["source_context"] == owner.get("source_context", "unknown")
                and row["owner_site"] == owner.get("constructor"), "authority context mismatch")
        require(row["source_sha256"] == edge["metadata"].get("source_sha256", {})
                and all(staged.get(p) == h for p, h in row["source_sha256"].items()),
                "authority source digest mismatch")
        require(row["effective_authority"] == "unresolved"
                and row["runtime_effectiveness"] == "not_verified"
                and all(row["dimensions"].get(k) == "unknown" for k in
                        ("availability", "source_effects", "reachability", "identity",
                         "resources", "capabilities", "destinations")), "authority promotion")
    require(seen == expected and len(seen) == authority["summary"]["assessments"],
            "incomplete authority assessment")
    require(not paths["score_eligible"] and not paths["production_projection"]
            and paths["findings_claims"] == paths["attack_path_claims"] == 0, "path promotion")
    outgoing = defaultdict(list)
    for edge in sorted(by_id.values(), key=lambda b: b["binding_id"]):
        outgoing[(edge["source_id"], edge["kind"])].append(edge)

    def proposals():
        for bid in sorted(seen):
            edge = by_id[bid]
            yield (bid,), "owner_binding"
            if edge["kind"] != "agent_binds_client":
                continue
            for link in outgoing[(edge["target_id"], "client_connects_to_server")]:
                if entities[link["target_id"]]["kind"] != "mcp_server":
                    continue
                for exposure in outgoing[(link["target_id"], "exposes_tool")]:
                    if entities[exposure["target_id"]]["kind"] == "tool":
                        yield (bid, link["binding_id"], exposure["binding_id"]), "mcp_source_composition"

    # Reproduce only the bounded proposal contract, never infer new paths.
    expected_paths = list(islice(proposals(), PATH_BUDGET + 1))
    summary = paths["summary"]
    require(summary["budget"] == PATH_BUDGET
            and summary["budget_exhausted"] == (len(expected_paths) > PATH_BUDGET)
            and len(paths["rows"]) == summary["proposals"] == min(len(expected_paths), PATH_BUDGET),
            "path coverage or budget mismatch")
    for row, (ids, kind) in zip(paths["rows"], expected_paths):
        require(tuple(row["binding_ids"]) == ids and row["proposal_kind"] == kind,
                "path sequence mismatch")
        chain = [by_id[bid] for bid in ids]
        owner_id = chain[0]["source_id"]
        owner = entities[owner_id]["metadata"]
        require(row["canonical_agent_id"] == owner_id
                and row["call_context"] == owner.get("call_context", [])
                and row["source_context"] == owner.get("source_context", "unknown")
                and all(x["target_id"] == y["source_id"] for x, y in zip(chain, chain[1:])),
                "path context or continuity mismatch")
        require(row["disposition"] == "blocked_candidate" and not row["score_eligible"]
                and not row["production_projection"] and row["findings_claims"] == row["attack_path_claims"] == 0
                and not row["static_source_to_sink_established"]
                and not row["authority_reachability_established"]
                and row["runtime_exploitability"] == "not_verified"
                and "candidate_lane_not_promotable" in row["blockers"], "path promotion")
    require(summary["proposal_kinds"] == dict(Counter(r["proposal_kind"] for r in paths["rows"]))
            and summary["source_roles"] == dict(Counter(r["source_context"] for r in paths["rows"]))
            and summary["blockers"] == dict(Counter(b for r in paths["rows"] for b in r["blockers"])),
            "path summary mismatch")
    return {"entities": len(entities), "bindings": len(bids), "observations": len(obs),
            "authority_assessments": len(seen), "path_proposals": len(paths["rows"]),
            "path_budget_exhausted_cases": int(summary["budget_exhausted"])}



def audit(directory, ledger):
    require(all(ledger.get(k) == v for k, v in REFERENCE_PINS.items()), "reference pin mismatch")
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
        require(archive_path.stat().st_size <= 100_000_000, "oversized archive")
        require(sha(archive_path.read_bytes()) == row["sha256"], "archive digest mismatch: " + cid)
        with zipfile.ZipFile(archive_path) as archive:
            require(len(archive.namelist()) == len(set(archive.namelist())), "duplicate ZIP member")
            require(len(archive.infolist()) <= 100 and sum(i.file_size for i in archive.infolist()) <= 200_000_000,
                    "oversized archive contents")
            def read(name):
                return json.loads(archive.read(name))
            manifest, status, comparison = (read(n) for n in
                                             ("manifest.json", "status.json", "comparison.json"))
            require(manifest["case_id"] == cid, "case mismatch")
            require(manifest["repo"] == row["repo"] and manifest["source_sha"] == row["source_sha"],
                    "source revision mismatch")
            require(manifest["reference_status"] == "consolidated_candidate_reference_not_frozen",
                    "unexpected reference status")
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
        "cases": len(cases), "checkout": ledger["checkout"], "counts": dict(sorted(totals.items())),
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
