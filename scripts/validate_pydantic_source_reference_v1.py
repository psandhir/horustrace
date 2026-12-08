#!/usr/bin/env python3
"""Validate the consolidated source-reference candidate, without running HorusScan."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

DEFAULT = Path(__file__).resolve().parents[1] / "research/pydantic-source-accuracy-v1"

def read(path):
    return json.loads(path.read_text(encoding="utf-8"))

def git_blob(path):
    raw = path.read_bytes()
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def pointer(doc, value):
    if value == "":
        return doc
    if not value.startswith("/"):
        raise ValueError("invalid JSON pointer")
    for part in value[1:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        doc = doc[int(part)] if isinstance(doc, list) else doc[part]
    return doc

def validate(root):
    data = read(root / "pydantic-source-reference-v1.json")
    cohort = {c["case_id"]: c for c in read(root / "cohort.json")["cases"]}
    trees = {}
    for path in sorted(root.glob("trees-*.json")):
        for c in read(path)["cases"]:
            assert c["case_id"] not in trees, c["case_id"]
            trees[c["case_id"]] = {e["path"]: e["sha"] for e in c["entries"] if e["type"] == "blob"}
    errors = []
    cache = {}
    def check_origin(origin):
        name = origin["file"]
        path = root / name
        if path.parent != root or not path.is_file():
            errors.append(("origin_file", name))
            return
        if name not in cache:
            cache[name] = (git_blob(path), read(path))
        digest, doc = cache[name]
        if digest != origin["blob_sha"]:
            errors.append(("origin_blob", name, digest, origin["blob_sha"]))
        try:
            pointer(doc, origin["pointer"])
        except (KeyError, IndexError, ValueError, TypeError):
            errors.append(("origin_pointer", name, origin["pointer"]))
    seen = set()
    case_ids = set()
    counters = {key: Counter() for key in ("nodes", "relationships", "claims")}
    anchors = linked = edges = no_direct_anchor = 0
    for case in data["cases"]:
        cid = case["case_id"]
        if cid in case_ids:
            errors.append(("duplicate_case", cid))
        case_ids.add(cid)
        if cid not in cohort or case["source_sha"] != cohort[cid]["sha"] or case["repository"].lower() != cohort[cid]["repo"].lower():
            errors.append(("cohort_pin", cid))
        check_origin(case["origin"])
        nodes = {n["id"]: n for n in case["nodes"]}
        for group, counts in counters.items():
            for record in case[group]:
                rid = record["id"]
                if rid in seen:
                    errors.append(("duplicate_id", rid))
                seen.add(rid)
                counts[record["kind"]] += 1
                if not record["evidence_ids"]:
                    no_direct_anchor += 1
                    if group != "claims" or record["kind"] != "unresolved_boundary":
                        errors.append(("missing_direct_anchor", rid))
                for index in record["evidence_ids"]:
                    if not isinstance(index, int) or not 0 <= index < len(case["source_evidence"]):
                        errors.append(("evidence_index", rid, index))
                        continue
                    witness = case["source_evidence"][index]
                    anchors += 1
                    if trees.get(cid, {}).get(witness["path"]) != witness["blob_sha"]:
                        errors.append(("source_blob", rid, witness["path"]))
                    lo, hi = witness["line_start"], witness["line_end"]
                    if lo is not None and (not isinstance(lo, int) or not isinstance(hi, int) or not 1 <= lo <= hi):
                        errors.append(("source_range", rid, lo, hi))
                for origin in record.get("origins", [record.get("origin")]):
                    if origin:
                        check_origin(origin)
                    else:
                        errors.append(("missing_origin", rid))
                if group == "relationships":
                    a, b = record["from"], record["to"]
                    if (a is not None and a not in nodes) or (b is not None and b not in nodes):
                        errors.append(("dangling_endpoint", rid))
                    if a is not None and b is not None:
                        edges += 1
                    elif record["status"] != "unresolved_endpoint":
                        errors.append(("unresolved_endpoint_status", rid))
                if record["kind"] == "agent_identity_witness":
                    if record["attributes"]["canonical_component_id"] in nodes:
                        linked += 1
                    else:
                        errors.append(("unmapped_identity_witness", rid))
    if case_ids != set(cohort) or len(case_ids) != 34:
        errors.append(("cohort_coverage", sorted(case_ids ^ set(cohort))))
    for key, counter in counters.items():
        singular = {"nodes": "node", "relationships": "relationship", "claims": "claim"}[key]
        if dict(counter) != data["counts"][singular + "_kinds"] or sum(counter.values()) != data["counts"][key]:
            errors.append(("count_mismatch", key))
    if data["reference_complete"] or data["metrics"]["score_eligible"]:
        errors.append(("premature_freeze_or_scoring",))
    report = {"cases": len(case_ids), "records": len(seen), "anchor_occurrences": anchors, "resolved_edges": edges, "linked_identity_witnesses": linked, "unanchored_boundary_claims": no_direct_anchor, "origin_files_verified": len(cache), "errors": errors}
    return report

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT)
    args = parser.parse_args()
    result = validate(args.root.resolve())
    print(json.dumps(result, indent=2))
    sys.exit(bool(result["errors"]))
