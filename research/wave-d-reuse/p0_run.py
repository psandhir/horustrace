"""Stage exact pinned source blobs; run all adapters in a sealed research image."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

from p0_contract import Query, combine

PILOT = {"rw-147", "rw-149", "rw-151", "rw-154", "rw-155", "rw-158", "rw-163", "rw-174"}
REFERENCE = "c35ac1c93ae12c070355f393bbc4b77879078293"
REF_DIR = Path("research/pydantic-source-accuracy-v1")
MAX_FILE = 1_000_000
MAX_TREE = 64_000_000
MAX_FILES = 5000
BACKENDS = ("baseline", "astroid", "pyright")


def dump(path, payload):
    path.write_text(json.dumps(payload, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def git(root, *args, env=None, timeout=180):
    return subprocess.run(
        ["git", "-C", str(root), "-c", "protocol.file.allow=never",
         "-c", "protocol.ext.allow=never", "-c", "core.hooksPath=/dev/null",
         "-c", "credential.helper=", "-c", "fetch.recurseSubmodules=false", *args],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        env=env,
    ).stdout


def stage(case, temp, source):
    repo, commit = case["repo"], case["sha"]
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo) or not re.fullmatch(r"[a-f0-9]{40}", commit):
        raise ValueError("invalid source pin")
    # Fetch objects only. No checkout, smudge filters, target hooks, submodules,
    # target configuration, virtual environments, or dependency installation.
    home = temp / "git-home"
    home.mkdir()
    objects = temp / "objects"
    objects.mkdir()
    env = {**os.environ, "HOME": str(home), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
    git(objects, "init", "--bare", "-q", env=env)
    git(objects, "fetch", "--no-tags", "--depth=1", "https://github.com/" + repo + ".git",
        commit, env=env)
    if git(objects, "rev-parse", "FETCH_HEAD", env=env).decode().strip() != commit:
        raise ValueError("pin mismatch")
    manifest, exclusions = [], Counter()
    total = 0
    for record in git(objects, "ls-tree", "-r", "-l", "-z", commit, env=env).split(b"\0"):
        if not record:
            continue
        header, path_bytes = record.split(b"\t", 1)
        mode, kind, blob, size = header.decode("ascii").split()
        try:
            name = path_bytes.decode("utf-8")
        except UnicodeDecodeError:
            exclusions["non_utf8_path"] += 1
            continue
        if name.endswith(".ipynb"):
            exclusions["notebook_excluded"] += 1
        if name.endswith(".pyi"):
            exclusions["stub_excluded_same_prior_pilot"] += 1
        if not name.endswith(".py"):
            continue
        if mode not in {"100644", "100755"} or kind != "blob":
            exclusions["non_regular_python"] += 1
            continue
        if int(size) > MAX_FILE:
            exclusions["file_budget"] += 1
            continue
        p = PurePosixPath(name)
        if p.is_absolute() or any(x in {"..", ".", ".git"} for x in name.split("/")):
            raise ValueError("unsafe tracked path")
        if len(manifest) >= MAX_FILES or total + int(size) > MAX_TREE:
            raise ValueError("tree budget exceeded; no partial case scoring")
        body = git(objects, "cat-file", "blob", blob, env=env)
        if len(body) != int(size):
            raise ValueError("blob size mismatch")
        path = source.joinpath(*p.parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        path.chmod(0o644)
        total += len(body)
        manifest.append({"path": name, "git_blob": blob, "sha256": sha256(body),
                         "bytes": len(body)})
    return {"files": manifest, "bytes": total, "exclusions": dict(exclusions),
            "source_sha": commit, "repo": repo, "case_id": case["case_id"]}


def config(source):
    # Never copy target pyrightconfig, pyproject, startup or interpreter files.
    # The only extra file is this analyzer-authored configuration.
    dump(source / "pyrightconfig.json", {
        "include": ["."], "typeCheckingMode": "basic", "pythonVersion": "3.12",
        "useLibraryCodeForTypes": False, "autoSearchPaths": False,
        "executionEnvironments": [{"root": ".", "extraPaths": (
            ["src"] if (source / "src").is_dir() else []
        )}],
    })


def run(image, source, backend, output, label):
    name = "reuse-p0-" + uuid.uuid4().hex[:16]
    argv = ["docker", "run", "--rm", "--name", name, "--network", "none",
            "--read-only", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--memory", "2g",
            "--memory-swap", "2g", "--cpus", "2", "--pids-limit", "128",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777",
            "--mount", f"type=bind,src={source.resolve()},dst=/input,readonly",
            "--workdir", "/tmp", image, "python", "/opt/research/p0_worker.py",
            "--root", "/input", "--backend", backend]
    start = time.monotonic()
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=360, check=False)
        (output / (label + ".stderr")).write_bytes(proc.stderr)
        (output / (label + ".json")).write_bytes(proc.stdout)
        if proc.returncode:
            return {"status": "error", "returncode": proc.returncode,
                    "wall_seconds": time.monotonic() - start}
        report = json.loads(proc.stdout)
        if report["backend"] != backend or report["score_eligible"] is not False:
            raise ValueError("unexpected worker result")
        return {"status": "success", "wall_seconds": time.monotonic() - start,
                "memory": report.get("memory"), "output_sha256": sha256(proc.stdout)}
    except subprocess.TimeoutExpired as exc:
        (output / (label + ".stderr")).write_bytes(exc.stderr or b"")
        (output / (label + ".partial")).write_bytes(exc.stdout or b"")
        return {"status": "timeout", "wall_seconds": time.monotonic() - start}
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True,
                       timeout=30, check=False)


def comparable(report):
    # Pyright diagnostics include wall time; exclude nonsemantic runtime fields.
    # Baseline value repr and raw type/hover text are retained in full evidence.
    return {"queries": report["queries"], "observations": report["observations"],
            "population": report["population"]}


def reference_matches(ref, queries, rows):
    # Separate broad source-anchor diagnostic, no identity/equivalence score.
    by_line = defaultdict(list)
    for q in queries:
        by_line[(q.path, q.line)].append(q.id)
    query_rows = {r["query_id"]: r for r in rows}
    records = []
    for node in ref["nodes"]:
        if node["kind"] != "agent_definition":
            continue
        matches = set()
        for eid in node["evidence_ids"]:
            witness = ref["source_evidence"][eid]
            if witness.get("cell") is None and witness["path"].endswith(".py"):
                matches.update(by_line[(witness["path"], witness["line_start"])])
        records.append({
            "reference_identity_roles": node.get("attributes", {}).get("identity_witness_roles", []),
            "reference_status": node.get("status"),
            "reference_id": node["id"], "sampled_call_site_ids": sorted(matches),
            "observations": [query_rows[i] for i in sorted(matches)],
        })
    return records


def compare(reports, ref):
    first = reports["baseline"]
    queries = [Query(**q) for q in first["queries"]]
    if any(r["queries"] != first["queries"] or r["population"] != first["population"]
           for r in reports.values()):
        raise ValueError("incomparable query populations")
    by_backend = {b: {r["query_id"]: r for r in report["observations"]}
                  for b, report in reports.items()}
    if any(set(rows) != {q.id for q in queries} for rows in by_backend.values()):
        raise ValueError("missing or duplicate query evidence")
    hybrid = [combine(q, [by_backend[b][q.id] for b in BACKENDS]) for q in queries]
    summary, raw = {}, {}
    for b, rows in {**{b: r["observations"] for b, r in reports.items()},
                    "hybrid": hybrid}.items():
        matches = reference_matches(ref, queries, rows)
        raw[b] = matches
        summary[b] = {
            "statuses": dict(Counter(r["status"] for r in rows)),
            "reasons_hybrid_only": dict(Counter(r["reason"] for r in rows)) if b == "hybrid" else {},
            "reference_agent_records": len(matches),
            "reference_records_with_sampled_start_line": sum(bool(x["sampled_call_site_ids"]) for x in matches),
            "reference_records_with_local_declaration_evidence": sum(
                any(bool(row["anchors"]) for row in x["observations"]) for x in matches
            ),
        }
    pairwise = {}
    from itertools import combinations
    for left, right in combinations(BACKENDS, 2):
        counts = Counter()
        for q in queries:
            a = {json.dumps(x, sort_keys=True) for x in by_backend[left][q.id]["anchors"]}
            b = {json.dumps(x, sort_keys=True) for x in by_backend[right][q.id]["anchors"]}
            label = ("exact_single_anchor_agreement" if a == b and len(a) == 1 else
                     "equal_multiple_anchors" if a == b and a else
                     "different_nonempty_anchors" if a and b else
                     "left_only_local_evidence" if a else
                     "right_only_local_evidence" if b else "neither_local_evidence")
            counts[label] += 1
        pairwise[left + "_vs_" + right] = dict(counts)
    return {"pairwise": pairwise, "qualification": "Sampled source-call declarations and raw type/symbol evidence only; "
            "reference start-line overlap is not correctness, identity, or registration. "
            "External dependencies absent; no precision/recall or speedup claims.",
            "population": first["population"], "backends": summary,
            "hybrid_observations": hybrid, "reference_correspondence": raw,
            "score_eligible": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=sorted(PILOT), required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if git(args.reference, "rev-parse", "HEAD").decode().strip() != REFERENCE:
        raise ValueError("reference pin mismatch")
    cohort_path = args.reference / REF_DIR / "cohort.json"
    ref_path = args.reference / REF_DIR / "pydantic-source-reference-v1.json"
    cohort, refdoc = json.loads(cohort_path.read_bytes()), json.loads(ref_path.read_bytes())
    cases = [c for c in cohort["cases"] if c["case_id"] in PILOT]
    if len(cases) != len(PILOT) or {c["case_id"] for c in cases} != PILOT:
        raise ValueError("pilot population mismatch")
    case = next(c for c in cases if c["case_id"] == args.case)
    ref = next(c for c in refdoc["cases"] if c["case_id"] == args.case)
    if (ref["repository"], ref["source_sha"]) != (case["repo"], case["sha"]):
        raise ValueError("reference/source mismatch")
    with tempfile.TemporaryDirectory(prefix="reuse-source-") as directory:
        temp = Path(directory)
        source = temp / "approved"
        source.mkdir(mode=0o755)
        manifest = stage(case, temp, source)
        config(source)
        image_id = subprocess.check_output(
            ["docker", "image", "inspect", "--format", "{{.Id}}", args.image], text=True,
        ).strip()
        manifest.update(reference_sha=REFERENCE, reference_digest=sha256(ref_path.read_bytes()),
                        cohort_digest=sha256(cohort_path.read_bytes()),
                        reference_status=refdoc["status"], image_id=image_id,
                        config_sha256=sha256((source / "pyrightconfig.json").read_bytes()),
                        score_eligible=False)
        dump(output / "manifest.json", manifest)
        status, reports = {}, {}
        for backend in BACKENDS:
            measurements = []
            for attempt in (1, 2):
                label = f"{backend}-{attempt}"
                measurements.append(run(args.image, source, backend, output, label))
            status[backend] = {"measurements": measurements}
            if all(m["status"] == "success" for m in measurements):
                a, b = [json.loads((output / f"{backend}-{i}.json").read_bytes())
                        for i in (1, 2)]
                status[backend]["semantic_repeat_agreement"] = comparable(a) == comparable(b)
                reports[backend] = a
        dump(output / "status.json", status)
        if len(reports) != len(BACKENDS):
            raise SystemExit("one or more backends failed; evidence retained")
        result = compare(reports, ref)
        dump(output / "comparison.json", result)
        summary = {"case": args.case, "population": result["population"],
                   "backends": result["backends"], "pairwise": result["pairwise"], "status": status}
        print(json.dumps(summary, sort_keys=True, indent=2))
        if os.getenv("GITHUB_STEP_SUMMARY"):
            with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as handle:
                handle.write(f"## {args.case}: non-scoring source-call comparison\n\n")
                handle.write("| Backend | Status counts |\n|---|---|\n")
                for backend, row in result["backends"].items():
                    handle.write(f"| {backend} | {row['statuses']} |\n")
                handle.write("\nNo precision/recall, runtime ownership or authority claim.\n")
        if not all(s.get("semantic_repeat_agreement") for s in status.values()):
            raise SystemExit("semantic repeat disagreement; investigate before adoption")


if __name__ == "__main__":
    main()
