"""Pinned draft adoption and differential diagnostic replay.

No target code is installed or executed. No draft is treated as approved
policy or independent ground truth. A discrepancy is a review candidate.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from horustrace.git_snapshot import materialize_git_ref

DRAFT_COMMIT = "1f914fcdd0b42fd67031f3e6e261025bfdee0ec6"
REFERENCE_COMMIT = "3b5584fa1a0ff461e8d1e7010231be57ce4d90b6"
ACTIVE = "horustrace.manifest.yaml"
ACTIVE_NAMES = {ACTIVE, "horustrace.manifest.yml"}
DRAFT_NAME = "horustrace.manifest.draft.yaml"
COUNTS = ("agents", "tools", "skills", "mcp_servers", "identities",
          "adg_nodes", "adg_edges", "findings", "attack_paths")


def run(args, *, data=None, timeout=300):
    env = {
        **os.environ, "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "MC05 Research", "GIT_AUTHOR_EMAIL": "horustrace@example.test",
        "GIT_COMMITTER_NAME": "MC05 Research", "GIT_COMMITTER_EMAIL": "horustrace@example.test",
        "GIT_AUTHOR_DATE": "2026-12-15T00:00:00Z",
        "GIT_COMMITTER_DATE": "2026-12-15T00:00:00Z",
    }
    return subprocess.run(args, input=data, capture_output=True, timeout=timeout,
                          env=env, check=False)


def git(root, *args, data=None, timeout=180):
    result = run(["git", "-C", str(root), "-c", "core.hooksPath=/dev/null",
                  "-c", "protocol.file.allow=never", "-c", "protocol.ext.allow=never",
                  *args], data=data, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"git {args[0]} failed: {result.returncode}")
    return result.stdout.decode("utf-8", errors="strict").strip("\n")


def dump(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def fingerprint(root, *, omit_manifest=False):
    result = hashlib.sha256()
    count = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if omit_manifest and relative == ACTIVE:
            continue
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        result.update(json.dumps([relative, digest], ensure_ascii=True).encode() + b"\n")
        count += 1
    return {"sha256": result.hexdigest(), "regular_files": count}


def scan_json(root, output, label, *, governed=False):
    destination = output / f"{label}.json"
    args = ["horustrace", "scan", str(root), "--format", "json", "--fail-on", "none",
            "--output", str(destination)]
    if governed:
        args += ["--manifest-mode", "enforce"]
    result = run(args)
    (output / f"{label}.stderr").write_bytes(result.stderr)
    dump(output / f"{label}.exit.json", {"exit_code": result.returncode})
    if result.returncode not in ({0, 2} if governed else {0}) or not destination.is_file():
        raise RuntimeError(f"{label}: unexpected scan exit {result.returncode}")
    report = json.loads(destination.read_text(encoding="utf-8"))
    if governed != ("manifest_conformance" in report):
        raise ValueError("unexpected manifest mode in report")
    if governed and report.get("manifest_mode") != "enforce":
        raise ValueError("governed scan did not use enforcement")
    return result.returncode, report


def exercise(case, drafts, output):
    cid, repository, sha = case["case_id"], case["repo"], case["sha"]
    row = {
        "case_id": cid, "repository": repository, "source_sha": sha,
        "draft_commit": DRAFT_COMMIT, "reference_commit": REFERENCE_COMMIT,
        "score_eligible": False, "approved_intent": False,
    }
    if not re.fullmatch(r"rw-\d{3}", cid):
        raise ValueError("invalid case id")
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repository) or not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise ValueError("invalid repository pin")
    if case["manifest"] != f"{cid}/{DRAFT_NAME}":
        raise ValueError("unexpected draft path")
    raw = (drafts / case["manifest"]).read_bytes()
    row["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
    (output / DRAFT_NAME).write_bytes(raw)
    with tempfile.TemporaryDirectory(prefix="mc05-replay-") as directory:
        repo = Path(directory)
        git(repo, "init", "-q")
        git(repo, "fetch", "--depth=1", "--no-tags", f"https://github.com/{repository}.git", sha)
        if git(repo, "rev-parse", "--verify", f"{sha}^{{commit}}") != sha:
            raise ValueError("upstream pin mismatch")
        paths = git(repo, "ls-tree", "-r", "--name-only", "-z", sha).split("\0")
        if any(Path(p).name in ACTIVE_NAMES for p in paths if p):
            return {**row, "status": "existing_upstream_manifest",
                    "qualification": "Original intent is never overwritten."}

        # Adopt the draft with Git plumbing: preserve every original tree entry,
        # including symlinks and gitlinks, without checkout, filters, or hooks.
        git(repo, "read-tree", sha)
        blob = git(repo, "hash-object", "-w", "--stdin", data=raw)
        git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},{ACTIVE}")
        tree = git(repo, "write-tree")
        adopted = git(repo, "commit-tree", tree, "-p", sha, "-m", "MC05 research draft adoption")
        delta = git(repo, "diff-tree", "--no-commit-id", "--name-status", "-r", sha, adopted)
        if delta != f"A\t{ACTIVE}":
            raise ValueError("adoption changed original source tree")
        row.update({"adopted_commit": adopted, "manifest_blob": blob,
                    "source_tree": git(repo, "rev-parse", f"{sha}^{{tree}}"),
                    "adopted_tree": tree, "adoption_delta": delta})

        with materialize_git_ref(repo, sha) as original:
            if original.commit != sha:
                raise ValueError("source snapshot pin mismatch")
            row["source_archive"] = fingerprint(original.root)
            row["source_skipped_non_regular"] = original.skipped_non_regular_entries
            source_exit, source = scan_json(original.root, output, "source-only")
        with materialize_git_ref(repo, adopted) as governed:
            if governed.commit != adopted or (governed.root / ACTIVE).read_bytes() != raw:
                raise ValueError("adopted snapshot does not contain exact draft")
            row["adopted_archive_without_manifest"] = fingerprint(governed.root, omit_manifest=True)
            row["adopted_skipped_non_regular"] = governed.skipped_non_regular_entries
            if (row["source_archive"] != row["adopted_archive_without_manifest"]
                or row["source_skipped_non_regular"] != row["adopted_skipped_non_regular"]):
                return {**row, "status": "archive_source_mismatch",
                        "qualification": "Archive substitution or extraction changed source; not comparable."}
            gate_exit, policy = scan_json(governed.root, output, "governed", governed=True)

        conformance = policy["manifest_conformance"]
        if conformance["coverage_profile"] != "strict":
            raise ValueError("expected strict conformance")
        if (gate_exit == 0) != (not conformance["issues"]):
            raise ValueError("enforcement exit disagrees with conformance issues")
        source_counts = {k: source["summary"][k] for k in COUNTS}
        policy_counts = {k: policy["summary"][k] for k in COUNTS}
        source_incomplete = bool(source["coverage"]["incomplete"])
        governed_incomplete = bool(policy["coverage"]["incomplete"])
        row.update({
            "status": "completed",
            "source_exit": source_exit, "enforce_exit": gate_exit,
            "source_counts": source_counts, "governed_counts": policy_counts,
            "count_delta": {k: policy_counts[k] - source_counts[k] for k in COUNTS},
            "source_adg_digest": source["adg"]["digest"],
            "governed_adg_digest": policy["adg"]["digest"],
            "source_incomplete": source_incomplete, "governed_incomplete": governed_incomplete,
            "manifest_summary": conformance["summary"],
            "issue_reasons": dict(sorted(Counter(i["reason"] for i in conformance["issues"]).items())),
            "no_detected_discrepancies": gate_exit == 0,
            "clean_baseline_certified": False,
            "qualification": "Draft replay only; acceptance, omissions, and counts require independent source review.",
        })
        return row


def summarize(rows):
    complete = [r for r in rows if r["status"] == "completed"]
    reasons = Counter()
    for r in complete:
        reasons.update(r["issue_reasons"])
    return {
        "cases": len(rows), "statuses": dict(Counter(r["status"] for r in rows)),
        "completed": len(complete),
        "no_detected_discrepancies": sum(r["no_detected_discrepancies"] for r in complete),
        "review_required": sum(r["enforce_exit"] == 2 for r in complete),
        "incomplete_source_or_governed": sum(
            r["source_incomplete"] or r["governed_incomplete"] for r in complete),
        "count_delta_cases": sum(any(r["count_delta"].values()) for r in complete),
        "issue_reasons": dict(reasons),
        "certified_clean_real_baselines": 0, "score_eligible": False,
        "precision": None, "recall": None, "false_acceptance_rate": None,
        "false_rejection_rate": None,
    }


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--draft-checkout", type=Path, required=True)
    p.add_argument("--reference-checkout", type=Path, required=True)
    p.add_argument("--shard", type=int, required=True)
    p.add_argument("--shards", type=int, default=6)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    if not 0 <= args.shard < args.shards:
        raise ValueError("invalid shard")
    if git(args.draft_checkout, "rev-parse", "HEAD") != DRAFT_COMMIT:
        raise ValueError("draft checkout pin mismatch")
    if git(args.reference_checkout, "rev-parse", "HEAD") != REFERENCE_COMMIT:
        raise ValueError("reference checkout pin mismatch")
    drafts = args.draft_checkout / "research/manifest-cohort-mc05"
    index = json.loads((drafts / "index.json").read_text(encoding="utf-8"))
    if index["reference_commit"] != REFERENCE_COMMIT:
        raise ValueError("draft reference pin mismatch")
    cases = sorted(index["cases"], key=lambda c: c["case_id"])
    if [c["case_id"] for c in cases] != [f"rw-{i}" for i in range(147, 181)]:
        raise ValueError("cohort identities mismatch")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    scanner_commit = git(Path(__file__).resolve().parents[2], "rev-parse", "HEAD")
    rows = []
    for case in cases[args.shard::args.shards]:
        cid = case["case_id"]
        folder = output / cid
        folder.mkdir()
        try:
            row = exercise(case, drafts, folder)
        except Exception as exc:
            row = {"case_id": cid, "repository": case["repo"], "source_sha": case["sha"],
                   "status": "execution_error", "error_type": type(exc).__name__,
                   "error": str(exc), "score_eligible": False}
        row["scanner_commit"] = scanner_commit
        dump(folder / "result.json", row)
        rows.append(row)
        print(json.dumps(row, sort_keys=True), flush=True)
    dump(output / "shard-summary.json", {"rows": rows, **summarize(rows)})
    return 1 if any(r["status"] == "execution_error" for r in rows) else 0


if __name__ == "__main__":
    raise SystemExit(main())
