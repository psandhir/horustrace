"""Offline reproducibility check for the accepted #712 diagnostic evidence.

Usage: python audit_reuse_decision.py DIRECTORY
Archives must already be downloaded, named github-actions-artifact-<id>.zip.
Never extract or execute target files. Not an accuracy benchmark.
"""
import hashlib
import json
import statistics
import sys
import zipfile
from collections import Counter, defaultdict
from pathlib import Path


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def comparable(report):
    result = {k: report[k] for k in (
        "queries", "observations", "population", "sdk_projection", "dependency_evidence")}
    detail = report["backend_detail"]
    for k in (
        "source_constructor_sites", "scoped_registration_witnesses",
        "variant_registration_witnesses", "factory_invocation_witnesses",
        "class_collection_templates", "cohort_diagnostics", "sdk_source_contract_audit",
        "scoped_view_plan", "scoped_view_observations", "diagnostic_scope",
    ):
        if k in detail:
            result[k] = detail[k]
    return result


def audit(directory, spec):
    counts = Counter()
    timings, peaks = defaultdict(list), defaultdict(list)
    cases = set()
    for row in spec["artifacts"]:
        cid = row["case_id"]
        require(cid not in cases, "duplicate case: " + cid)
        cases.add(cid)
        path = directory / ("github-actions-artifact-%s.zip" % row["artifact_id"])
        require(sha(path.read_bytes()) == row["sha256"], "archive digest: " + cid)
        with zipfile.ZipFile(path) as archive:
            def read(name):
                return json.loads(archive.read(name))
            m, c, s = (read(n) for n in ("manifest.json", "comparison.json", "status.json"))
            require(m["case_id"] == cid, "case mismatch: " + cid)
            require(archive.read("checkout.txt").decode().strip() == spec["checkout"],
                    "checkout mismatch: " + cid)
            for key in ("reference_sha", "reference_digest", "cohort_digest"):
                require(m[key] == spec[key], key + ": " + cid)
            require(m["reference_status"] == "consolidated_candidate_reference_not_frozen",
                    "reference status: " + cid)
            require(not read("reference-audit.json")["errors"], "reference audit: " + cid)
            require(sha(json.dumps(c["sdk_source_contract_audit"], sort_keys=True).encode())
                    == spec["sdk_audit_sha256"], "SDK audit: " + cid)
            x = c["scoped_external_analysis"]
            summary = c["summary"]
            require(not c["score_eligible"] and not x["score_eligible"]
                    and not summary["reference_scope_eligible"]
                    and not summary["new_registration_claims"] and not x["new_registration_claims"],
                    "unexpected promotion: " + cid)
            counts["queries"] += summary["targeted_queries"]
            counts["global_projections"] += c["sdk_projection"]["status"] == "projected"
            counts["global_agreements"] += summary["hybrid_disposition"].get("sdk_anchor_agreement", 0)
            counts["scoped_views"] += len(x["views"])
            counts["scoped_observations"] += len(x["observations"])
            for obs in x["observations"]:
                require(obs["ownership"] == "unresolved" and not obs["new_registration_claim"],
                        "scope promotion: " + cid)
                require(obs["disposition"] in {
                    "scoped_sdk_class_anchor_agreement", "unconfirmed_scoped_sdk_evidence"},
                    "unexpected scoped disposition: " + cid)
                counts["scoped_agreements" if obs["disposition"] == "scoped_sdk_class_anchor_agreement"
                       else "scoped_unconfirmed"] += 1
            shapes = summary["scoped_sdk_shape_candidates"]
            counts["supported_constructor_shapes"] += shapes["constructor_shapes"].get(
                "explicit_argument_shape_supported", 0)
            counts["unresolved_constructor_shapes"] += shapes["constructor_shapes"].get(
                "version_contract_unresolved", 0)
            counts["supported_registration_shapes"] += shapes["registration_shapes"].get(
                "explicit_registration_shape_supported", 0)
            plans = []
            for backend in ("baseline", "astroid", "pyright"):
                status = s[backend]
                require(status["repeat_agreement"] and len(status["measurements"]) == 2,
                        "repeat status: " + cid)
                pair = []
                for i, measure in enumerate(status["measurements"], 1):
                    raw = archive.read(f"{backend}-{i}.json")
                    require(sha(raw) == measure["output_sha256"], "worker digest: " + cid)
                    require(measure["status"] == "success", "worker failure: " + cid)
                    counts["worker_hashes"] += 1
                    timings[backend].append(measure["wall_seconds"])
                    peaks[backend].append(measure["memory_peak_bytes"])
                    pair.append(comparable(json.loads(raw)))
                require(pair[0] == pair[1], "repeat disagreement: " + cid)
                counts["repeat_pairs"] += 1
                plans.append(pair[0]["scoped_view_plan"])
            require(plans[0] == plans[1] == plans[2], "scoped plan disagreement: " + cid)
    require(cases == {f"rw-{i}" for i in range(147, 181)}, "incomplete cohort")
    require(dict(counts) == spec["expected"], "unexpected aggregate: " + str(dict(counts)))
    return {"cases": len(cases), "counts": dict(counts), "score_eligible": False,
            "cold_worker_median_seconds": {k: statistics.median(v) for k, v in timings.items()},
            "maximum_memory_peak_bytes": {k: max(v) for k, v in peaks.items()}}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    spec = json.loads(Path(__file__).with_name("reuse-decision-evidence.json").read_bytes())
    print(json.dumps(audit(Path(sys.argv[1]), spec), indent=2, sort_keys=True))
