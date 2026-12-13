"""Structural and staged-source eligibility audit for the unfrozen Pydantic reference.

A successful audit is NOT semantic completeness, independent adjudication or score
eligibility. Only reviewed staged .py bytes are checked here; excluded source remains
visible. No target import, execution or dependency resolution.
"""
from __future__ import annotations

import tokenize
from collections import Counter
from pathlib import Path

from p1_sdk import git_blob

CASE_IDS = frozenset(f"rw-{i}" for i in range(147, 181))


def validate_population(cohort, reference):
    cases = cohort["cases"]
    refs = reference["cases"]
    if len(cases) != 34 or len(refs) != 34:
        raise ValueError("expected exactly 34 reference and cohort rows")
    if {r["case_id"] for r in cases} != CASE_IDS or {r["case_id"] for r in refs} != CASE_IDS:
        raise ValueError("cohort/reference identity mismatch")
    pins = {c["case_id"]: (c["repo"], c["sha"]) for c in cases}
    for r in refs:
        if pins[r["case_id"]] != (r["repository"], r["source_sha"]):
            raise ValueError("reference/source pin mismatch")
    scopes = reference["scope_accountability"]["rows"]
    ids = [s["scope_id"] for s in scopes]
    if len(ids) != 510 or len(set(ids)) != 510:
        raise ValueError("unexpected or duplicate scope accountability rows")
    if Counter(s["case_id"] for s in scopes) != {cid: 15 for cid in CASE_IDS}:
        raise ValueError("incomplete per-case scope population")
    # This workflow is deliberately diagnostic against this specific unfrozen
    # reference. A later scoring workflow needs an explicit reviewed contract.
    if reference["reference_complete"] is not False or reference["metrics"]["score_eligible"] is not False:
        raise ValueError("reference eligibility changed; review scoring contract")
    if any(s["score_eligible"] is not False for s in scopes):
        raise ValueError("scope eligibility changed; review scoring contract")
    return {"cases": 34, "coarse_scopes": len(scopes), "score_eligible_scopes": 0,
            "scope_dispositions": dict(Counter(s["disposition"] for s in scopes)),
            "source_roles": dict(Counter(s["source_role"] for s in scopes)),
            "reference_status": reference["status"], "score_eligible": False}


def audit_case(ref, manifest, source: Path, scopes):
    nodes, relationships, claims = (ref[k] for k in ("nodes", "relationships", "claims"))
    evidence = ref["source_evidence"]
    records = [*nodes, *relationships, *claims]
    ids = [r["id"] for r in records]
    errors = []
    if len(set(ids)) != len(ids):
        errors.append({"reason": "duplicate_record_id"})
    node_ids = {n["id"] for n in nodes}
    for rel in relationships:
        if rel["from"] not in node_ids or rel["to"] not in node_ids:
            errors.append({"reason": "dangling_relationship_endpoint", "id": rel["id"]})
    files = {row["path"]: row for row in manifest["files"]}
    if len(files) != len(manifest["files"]):
        errors.append({"reason": "duplicate_staged_path"})
    # Validate every unique evidence entry once, then account for every record
    # anchor occurrence. Never read a reference-specified path unless staged.
    cache = {}
    dispositions = {}
    for i, anchor in enumerate(evidence):
        path = anchor["path"]
        if anchor.get("cell") is not None or not path.endswith(".py"):
            dispositions[i] = "outside_python_file_scope"
            continue
        if path not in files:
            dispositions[i] = "python_file_not_staged"
            continue
        if path not in cache:
            raw = (source / path).read_bytes()
            blob = git_blob(raw)
            if blob != files[path]["git_blob"]:
                errors.append({"reason": "staged_git_blob_mismatch", "path": path})
            try:
                with tokenize.open(source / path) as handle:
                    text = handle.read()
                    lines = text.count("\n") + int(bool(text) and not text.endswith("\n"))
            except (OSError, SyntaxError, UnicodeError):
                lines = None
            cache[path] = blob, lines
        blob, lines = cache[path]
        start, end = anchor["line_start"], anchor["line_end"]
        if anchor["blob_sha"] != blob:
            dispositions[i] = "reference_blob_mismatch"
            errors.append({"reason": "reference_blob_mismatch", "evidence": i, "path": path})
        elif start is None and end is None:
            # Canonical reference also retains whole-file skill/resource
            # evidence. Verify the blob without inventing a line anchor.
            dispositions[i] = "whole_file_blob_verified_no_line_anchor"
        elif type(start) is not int or type(end) is not int or not 1 <= start <= end:
            dispositions[i] = "invalid_line_range"
            errors.append({"reason": "invalid_line_range", "evidence": i, "path": path})
        elif lines is None:
            dispositions[i] = "source_decode_boundary"
        elif end > lines:
            dispositions[i] = "line_range_outside_source"
            errors.append({"reason": "line_range_outside_source", "evidence": i, "path": path,
                           "end": end, "source_lines": lines})
        else:
            dispositions[i] = "blob_and_line_bounds_verified"
    occurrences = Counter()
    record_rows = []
    for r in records:
        anchors = []
        if not r["evidence_ids"]:
            errors.append({"reason": "record_without_evidence", "id": r["id"]})
        for eid in r["evidence_ids"]:
            if type(eid) is not int or eid not in dispositions:
                errors.append({"reason": "invalid_evidence_index", "id": r["id"], "index": eid})
                continue
            state = dispositions[eid]
            occurrences[state] += 1
            anchors.append({"evidence_id": eid, "disposition": state})
        record_rows.append({"id": r["id"], "kind": r["kind"], "status": r.get("status"),
                            "anchors": anchors, "score_eligible": False})
    own_scopes = [s for s in scopes if s["case_id"] == ref["case_id"]]
    return {"case_id": ref["case_id"], "review_status": ref["review_status"],
            "scope": ref["scope"], "construct_status": ref.get("construct_status"),
            "construct_status_boundary": ("not_recorded_in_bounded_reference"
                                          if "construct_status" not in ref else None),
            "reference_complete": ref["complete"], "score_eligible": False,
            "records_by_kind": dict(Counter(r["kind"] for r in records)),
            "records": record_rows, "unique_evidence_dispositions": dict(Counter(dispositions.values())),
            "anchor_occurrence_dispositions": dict(occurrences),
            "scope_rows": own_scopes, "errors": errors,
            "qualification": "Structural and staged source byte/line bounds audit only; "
                             "semantic correctness, role scope and truth not certified."}
