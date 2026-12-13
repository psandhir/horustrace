"""Non-scoring Wave D pilot. Never install, import, or execute target code."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from horustrace.pydantic_program_candidate import build_pydantic_program_report
from horustrace.pydantic_sdk_contracts import sdk_dependency_evidence
from horustrace.python_program import PythonSourceIndex

PILOT = {"rw-147", "rw-149", "rw-151", "rw-154", "rw-155", "rw-158", "rw-163", "rw-174"}
BASELINE = "1733454c0e2f0696a9a9684f460cf1e4bb81d301"
REFERENCE = "cd1bb850e22fbe590f16d6cf7df32c05ed5afe6f"
REFERENCE_DIR = "research/pydantic-source-accuracy-v1"
SCRIPT = Path(__file__).resolve()


def dump(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(root), *args],
        check=True, capture_output=True, text=True, timeout=240,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    ).stdout


def worker(root: Path) -> dict[str, Any]:
    # Only regular tracked Python files enter the candidate index.
    # Notebook cells remain outside this first pilot's supported scope.
    paths = []
    dependency_paths = []
    modes: Counter[str] = Counter()
    for record in git(root, "ls-files", "--stage", "-z").split("\0"):
        if not record:
            continue
        header, path = record.split("\t", 1)
        mode = header.split()[0]
        if path.endswith(".ipynb"):
            modes["notebook_excluded"] += 1
        name = Path(path).name
        if name in {
            "pyproject.toml", "uv.lock", "poetry.lock", "Pipfile", "Pipfile.lock",
            "setup.py", "setup.cfg", "pdm.lock",
        } or (name.startswith("requirements") and name.endswith(".txt")):
            if mode in {"100644", "100755"}:
                dependency_paths.append(Path(path))
            else:
                modes["non_regular_dependency_excluded"] += 1
        if not path.endswith(".py"):
            continue
        if mode not in {"100644", "100755"}:
            modes["non_regular_python_excluded"] += 1
            continue
        paths.append(Path(path))
    roots = (Path("src"),) if any(p.parts[0] == "src" for p in paths) else ()
    index = PythonSourceIndex(root, paths, source_roots=roots)
    dependency = sdk_dependency_evidence(root, dependency_paths)
    if modes["non_regular_dependency_excluded"]:
        dependency["boundaries"].append("non_regular_dependency_excluded")
        dependency["selection"] = "unresolved"
        dependency["declared_lock_version_candidate"] = None
        dependency["contract"] = None
    result = build_pydantic_program_report(index, dependency_evidence=dependency)
    result["scope_accounting"] = {
        "regular_tracked_python_paths": len(paths),
        "indexed_modules": len(index.modules),
        "blocked_modules": sorted(index.blocked),
        "unsafe_modules": sorted(name for name, unit in index.modules.items() if unit.unsafe),
        "source_roots": [str(path) for path in roots],
        "other_exclusions": dict(modes),
    }
    return result


def location(node: dict[str, Any], root: Path) -> tuple[str, int] | None:
    loc = node.get("location") or {}
    path, line = loc.get("path"), loc.get("line")
    if not isinstance(path, str) or not isinstance(line, int):
        return None
    p = Path(path)
    if p.is_absolute():
        try:
            p = p.relative_to(root)
        except ValueError:
            return None
    return p.as_posix(), line


def correspond(
    ref: dict[str, Any], nodes: list[dict[str, Any]], root: Path, *, candidate: bool,
) -> dict[str, Any]:
    """Exact start-line candidates, not semantic or identity equivalence."""
    indexed: dict[tuple[str, str, int], set[str]] = defaultdict(set)
    by_id = {}
    for n in nodes:
        nid = n["entity_id"] if candidate else n["id"]
        by_id[nid] = n
        loc = location(n, root)
        if loc is not None:
            indexed[(n["kind"], *loc)].add(nid)
        # A shared factory allocation anchor is diagnostic only; each call
        # context is retained and one-to-many hits remain ambiguous.
        if candidate and n["kind"] == "agent":
            constructor = n.get("metadata", {}).get("constructor")
            if isinstance(constructor, str):
                path, line, _column = constructor.rsplit(":", 2)
                indexed[("agent", path, int(line))].add(nid)
    mapping = {"agent_definition": "agent", "local_tool": "tool"}
    hits: dict[str, list[str]] = {}
    reverse: dict[str, set[str]] = defaultdict(set)
    excluded: Counter[str] = Counter()
    for node in ref["nodes"]:
        kind = mapping.get(node["kind"])
        if kind is None:
            excluded[node["kind"]] += 1
            continue
        anchors = [
            ref["source_evidence"][i] for i in node["evidence_ids"]
            if ref["source_evidence"][i].get("cell") is None
            and ref["source_evidence"][i]["path"].endswith(".py")
        ]
        if not anchors:
            excluded["non_python_or_notebook_" + node["kind"]] += 1
            continue
        matches = set()
        for witness in anchors:
            matches.update(indexed[(kind, witness["path"], witness["line_start"])])
        hits[node["id"]] = sorted(matches)
        for match in matches:
            reverse[match].add(node["id"])
    unique = {
        ref_id: matches[0] for ref_id, matches in hits.items()
        if len(matches) == 1 and len(reverse[matches[0]]) == 1
    }
    return {
        "qualification": "Broad kind and exact source start line; not TP/FP/FN or score.",
        "reference_anchor_population": len(hits),
        "reference_excluded_by_kind_or_scope": dict(excluded),
        "node_candidates": hits,
        "mutually_unique_site_candidates": unique,
        "ambiguous_reference_ids": [key for key, v in hits.items() if v and key not in unique],
        "reference_ids_without_site_candidate": [key for key, v in hits.items() if not v],
        "analysis_ids_without_site_candidate": sorted(set(by_id) - set(reverse)),
    }


def correspond_constructor_sites(
    ref: dict[str, Any], sites: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compare source occurrences separately from configured agent identities."""
    indexed = defaultdict(list)
    for site in sites:
        indexed[(site["path"], site["line"])].append(site)
    candidates = {}
    excluded = 0
    for node in ref["nodes"]:
        if node["kind"] != "agent_definition":
            continue
        anchors = {
            (ref["source_evidence"][i]["path"], ref["source_evidence"][i]["line_start"])
            for i in node["evidence_ids"]
            if ref["source_evidence"][i].get("cell") is None
            and ref["source_evidence"][i]["path"].endswith(".py")
        }
        if not anchors:
            excluded += 1
            continue
        candidates[node["id"]] = [
            site for anchor in sorted(anchors) for site in indexed[anchor]
        ]
    return {
        "qualification": "Source occurrence correspondence only; no runtime multiplicity or score.",
        "reference_definition_population": len(candidates),
        "excluded_non_python_definitions": excluded,
        "matched_definition_count": sum(bool(value) for value in candidates.values()),
        "candidates_by_reference_id": candidates,
        "source_occurrence_context_counts": dict(Counter(s["source_context"] for s in sites)),
        "source_occurrence_basis_counts": dict(Counter(s["binding_basis"] for s in sites)),
    }


def correspond_registration_witnesses(
    ref: dict[str, Any], witnesses: list[dict[str, Any]], *,
    allow_decorator_anchors: bool = False,
) -> dict[str, Any]:
    """Owner + callable + registration anchors, not verified semantic edges.

    Match only reference local_tool_binding edges whose endpoints and edge
    evidence all match source start lines. Shared template-to-variant edges,
    alternate evidence, and multiple matches remain explicit.
    """
    def anchor(key: str | None) -> tuple[str, int] | None:
        if key is None:
            return None
        path, line, _column = key.rsplit(":", 2)
        return path, int(line)

    def anchors(record: dict[str, Any]) -> set[tuple[str, int]]:
        return {
            (item["path"], item["line_start"])
            for i in record["evidence_ids"]
            if (item := ref["source_evidence"][i]).get("cell") is None
            and item["path"].endswith(".py")
        }

    nodes = {node["id"]: node for node in ref["nodes"]}
    candidates: dict[str, list[int]] = {}
    excluded: Counter[str] = Counter()
    for edge in ref["relationships"]:
        if edge["kind"] != "local_tool_binding":
            continue
        owner = nodes[edge["from"]]
        tool = nodes[edge["to"]]
        if owner["kind"] != "agent_definition" or tool["kind"] != "local_tool":
            excluded["endpoint_kind"] += 1
            continue
        owner_anchors, tool_anchors, edge_anchors = (
            anchors(owner), anchors(tool), anchors(edge),
        )
        if not all((owner_anchors, tool_anchors, edge_anchors)):
            excluded["non_python_or_missing_anchor"] += 1
            continue
        candidates[edge["id"]] = [
            i for i, witness in enumerate(witnesses)
            if anchor(witness["owner_site"]) in owner_anchors
            and (
                anchor(witness["tool_definition_site"]) in tool_anchors
                or allow_decorator_anchors and any(
                    anchor(site) in tool_anchors for site in witness.get("tool_decorator_sites", [])
                )
            )
            and anchor(witness["registration_site"]) in edge_anchors
        ]
    reverse: dict[int, set[str]] = defaultdict(set)
    for edge_id, matches in candidates.items():
        for i in matches:
            reverse[i].add(edge_id)
    unique = {
        edge_id: matches[0] for edge_id, matches in candidates.items()
        if len(matches) == 1 and len(reverse[matches[0]]) == 1
    }
    return {
        "qualification": "Three source anchors only; not TP/FP/FN, conditions or authority.",
        "allow_exact_callable_decorator_anchors": allow_decorator_anchors,
        "reference_edge_population": len(candidates),
        "excluded_reference_edges": dict(excluded),
        "candidate_indices_by_reference_edge": candidates,
        "mutually_unique_edge_candidates": unique,
        "ambiguous_reference_edges": [
            edge_id for edge_id, matches in candidates.items()
            if matches and edge_id not in unique
        ],
        "unmatched_witness_indices": sorted(set(range(len(witnesses))) - set(reverse)),
        "witness_context_counts": dict(Counter(w["source_context"] for w in witnesses)),
    }


def correspond_factory_variants(
    ref: dict[str, Any], invocations: list[dict[str, Any]],
    registrations: list[dict[str, Any]], *,
    allow_decorator_anchors: bool = False,
) -> dict[str, Any]:
    """Match caller/template anchors independently of tool edge correspondence.

    Only an explicit variant_of relation in the reference and an independently
    discovered source call/return witness can qualify a variant. Registration
    witnesses additionally require tool and registration anchors; an excluded
    literal branch cannot be a positive edge candidate. No authority inference.
    """
    def anchor(value: str | None) -> tuple[str, int] | None:
        if value is None:
            return None
        path, line, _column = value.rsplit(":", 2)
        return path, int(line)

    def anchors(record: dict[str, Any]) -> set[tuple[str, int]]:
        return {
            (item["path"], item["line_start"])
            for i in record["evidence_ids"]
            if (item := ref["source_evidence"][i]).get("cell") is None
            and item["path"].endswith(".py")
        }

    nodes = {node["id"]: node for node in ref["nodes"]}
    variant_matches: dict[str, list[int]] = {}
    excluded: Counter[str] = Counter()
    for edge in ref["relationships"]:
        if edge["kind"] != "variant_of":
            continue
        owner, template = nodes[edge["from"]], nodes[edge["to"]]
        if owner["kind"] != "agent_variant" or template["kind"] != "agent_definition":
            excluded["unsupported_variant_endpoint"] += 1
            continue
        caller_anchors, template_anchors = anchors(owner), anchors(template)
        if not caller_anchors or not template_anchors:
            excluded["missing_variant_anchor"] += 1
            continue
        hits = variant_matches.setdefault(owner["id"], [])
        for i, invocation in enumerate(invocations):
            if (
                anchor(invocation["caller_site"]) in caller_anchors
                and anchor(invocation["template_site"]) in template_anchors
                and anchor(invocation["caller_site"]) in anchors(edge)
                and i not in hits
            ):
                hits.append(i)

    edge_matches: dict[str, list[int]] = {}
    excluded_branch_matches: dict[str, list[int]] = {}
    reverse_invocations: dict[int, set[str]] = defaultdict(set)
    for variant_id, hits in variant_matches.items():
        for i in hits:
            reverse_invocations[i].add(variant_id)
    unique_variants = {
        key: hits[0] for key, hits in variant_matches.items()
        if len(hits) == 1 and len(reverse_invocations[hits[0]]) == 1
    }
    for edge in ref["relationships"]:
        if edge["kind"] != "local_tool_binding" or edge["from"] not in variant_matches:
            continue
        tool = nodes[edge["to"]]
        if tool["kind"] != "local_tool":
            excluded["unsupported_tool_endpoint"] += 1
            continue
        tool_anchors, edge_anchors = anchors(tool), anchors(edge)
        if not tool_anchors or not edge_anchors:
            excluded["missing_tool_anchor"] += 1
            continue
        matches, rejected = [], []
        owner_invocation = unique_variants.get(edge["from"])
        for i, registration in enumerate(registrations):
            if (
                owner_invocation is not None
                and registration["invocation_index"] == owner_invocation
                and (
                    anchor(registration["tool_definition_site"]) in tool_anchors
                    or allow_decorator_anchors and any(
                        anchor(site) in tool_anchors
                        for site in registration.get("tool_decorator_sites", [])
                    )
                )
                and anchor(registration["registration_site"]) in edge_anchors
            ):
                if registration["condition_status"] == "literal_branch_excluded":
                    rejected.append(i)
                else:
                    matches.append(i)
        edge_matches[edge["id"]] = matches
        if rejected:
            excluded_branch_matches[edge["id"]] = rejected
    reverse: dict[int, set[str]] = defaultdict(set)
    for edge_id, hits in edge_matches.items():
        for i in hits:
            reverse[i].add(edge_id)
    unique_edges = {
        edge_id: hits[0] for edge_id, hits in edge_matches.items()
        if len(hits) == 1 and len(reverse[hits[0]]) == 1
    }
    return {
        "qualification": "Source call/return and registration anchors, not semantic edges or score.",
        "allow_exact_callable_decorator_anchors": allow_decorator_anchors,
        "reference_variant_population": len(variant_matches),
        "variant_invocation_candidates": variant_matches,
        "mutually_unique_variant_candidates": unique_variants,
        "reference_variant_binding_population": len(edge_matches),
        "registration_candidates": edge_matches,
        "mutually_unique_variant_binding_candidates": unique_edges,
        "literal_excluded_reference_edge_candidates": excluded_branch_matches,
        "excluded": dict(excluded),
        "registration_condition_counts": dict(Counter(
            row["condition_status"] for row in registrations
        )),
    }


def measured(args: list[str], output: Path) -> dict[str, Any]:
    time_file = output.with_suffix(".time")
    process = subprocess.run(
        ["/usr/bin/time", "-f", "%e %M", "-o", str(time_file), *args],
        capture_output=True, text=True, timeout=600, check=False,
    )
    output.with_suffix(".stderr").write_text(process.stderr, encoding="utf-8")
    output.write_text(process.stdout, encoding="utf-8")
    process.check_returncode()
    seconds, rss = time_file.read_text(encoding="utf-8").split()
    return {"wall_seconds": float(seconds), "peak_rss_kib": int(rss)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path)
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--legacy", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.worker:
        print(json.dumps(worker(args.worker.resolve()), sort_keys=True))
        return 0
    if not all((args.candidate, args.baseline, args.reference, args.legacy, args.out)):
        parser.error("candidate, baseline, reference, legacy and out are required")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if git(args.baseline, "rev-parse", "HEAD").strip() != BASELINE:
        raise ValueError("baseline checkout differs from pin")
    if git(args.reference, "rev-parse", "HEAD").strip() != REFERENCE:
        raise ValueError("reference checkout differs from pin")
    candidate_sha = git(args.candidate, "rev-parse", "HEAD").strip()
    reference_dir = args.reference / REFERENCE_DIR
    cohort_file = reference_dir / "cohort.json"
    reference_file = reference_dir / "pydantic-source-reference-v1.json"
    cohort = json.loads(cohort_file.read_text(encoding="utf-8"))["cases"]
    refdoc = json.loads(reference_file.read_text(encoding="utf-8"))
    references = {c["case_id"]: c for c in refdoc["cases"]}
    cases = [c for c in cohort if c["case_id"] in PILOT]
    if len(cases) != len(PILOT) or {c["case_id"] for c in cases} != PILOT:
        raise ValueError("pilot cohort mismatch")
    manifest = {
        "candidate_sha": candidate_sha,
        "baseline_sha": BASELINE,
        "reference_sha": REFERENCE,
        "reference_digest": hashlib.sha256(reference_file.read_bytes()).hexdigest(),
        "cohort_digest": hashlib.sha256(cohort_file.read_bytes()).hexdigest(),
        "reference_status": refdoc["status"],
        "score_eligible": False,
        "qualification": (
            "Diagnostic pilot. Baseline production security graph versus bounded "
            "candidate-only source analysis; scopes and work differ. Timing/RSS "
            "are observations, not speedup claims. No precision/recall."
        ),
    }
    dump(out / "manifest.json", manifest)
    rows = []
    for c in cases:
        cid, repo, sha = c["case_id"], c["repo"], c["sha"]
        folder = out / cid
        folder.mkdir(exist_ok=True)
        row: dict[str, Any] = {"case_id": cid, "repository": repo, "source_sha": sha,
                               "status": "error"}
        try:
            ref = references[cid]
            if (ref["repository"], ref["source_sha"]) != (repo, sha):
                raise ValueError("reference source mismatch")
            if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
                raise ValueError("invalid repository")
            if not re.fullmatch(r"[a-f0-9]{40}", sha):
                raise ValueError("invalid source pin")
            with tempfile.TemporaryDirectory(prefix="wave-d-pilot-") as temporary:
                target = Path(temporary) / "target"
                target.mkdir()
                git(target, "init", "-q")
                git(target, "-c", "protocol.file.allow=never", "fetch", "--depth=1",
                    "--no-tags", "https://github.com/" + repo + ".git", sha)
                git(target, "-c", "core.hooksPath=/dev/null", "checkout", "--detach",
                    "FETCH_HEAD")
                if git(target, "rev-parse", "HEAD").strip() != sha:
                    raise ValueError("target checkout differs from pin")
                row["baseline_measurement"] = measured(
                    [str(args.legacy.resolve()), "security-graph", str(target)],
                    folder / "baseline.json",
                )
                row["candidate_measurement"] = measured(
                    [sys.executable, str(SCRIPT), "--worker", str(target)],
                    folder / "candidate.json",
                )
                baseline = json.loads((folder / "baseline.json").read_text(encoding="utf-8"))
                candidate = json.loads((folder / "candidate.json").read_text(encoding="utf-8"))
                if candidate["score_eligible"]:
                    raise ValueError("candidate unexpectedly score eligible")
                graph = candidate["semantic_discovery"]
                b = correspond(ref, baseline["topology"]["nodes"], target, candidate=False)
                n = correspond(ref, graph["entities"], target, candidate=True)
                sites = correspond_constructor_sites(ref, candidate["source_constructor_sites"])
                registration = correspond_registration_witnesses(
                    ref, candidate["scoped_registration_witnesses"],
                )
                variants = correspond_factory_variants(
                    ref, candidate["factory_invocation_witnesses"],
                    candidate["variant_registration_witnesses"],
                )
                reconciled_registration = correspond_registration_witnesses(
                    ref, candidate["scoped_registration_witnesses"], allow_decorator_anchors=True,
                )
                reconciled_variants = correspond_factory_variants(
                    ref, candidate["factory_invocation_witnesses"],
                    candidate["variant_registration_witnesses"], allow_decorator_anchors=True,
                )
                dump(folder / "correspondence.json", {
                    "baseline": b, "candidate": n, "constructor_occurrences": sites,
                    "scoped_registration": registration, "factory_variants": variants,
                    "scoped_registration_coordinate_reconciliation": reconciled_registration,
                    "factory_variant_coordinate_reconciliation": reconciled_variants,
                })
                row.update(
                    status="success",
                    baseline_nodes=dict(Counter(x["kind"] for x in baseline["topology"]["nodes"])),
                    candidate_nodes=dict(Counter(x["kind"] for x in graph["entities"])),
                    candidate_bindings=len(graph["bindings"]),
                    source_constructor_sites=len(candidate["source_constructor_sites"]),
                    sdk_dependency_selection=candidate["sdk_dependency_evidence"]["selection"],
                    sdk_lock_version_candidate=candidate["sdk_dependency_evidence"][
                        "declared_lock_version_candidate"
                    ],
                    sdk_contract_version=(
                        candidate["sdk_dependency_evidence"]["contract"] or {}
                    ).get("version"),
                    sdk_argument_shape_counts=dict(Counter(
                        row["sdk_argument_shape"] for row in candidate["source_constructor_sites"]
                    )),
                    source_site_definition_matches=sites["matched_definition_count"],
                    source_site_context_counts=sites["source_occurrence_context_counts"],
                    source_site_basis_counts=sites["source_occurrence_basis_counts"],
                    class_collection_templates=len(candidate["class_collection_templates"]),
                    class_collection_callers=len(candidate["class_collection_caller_witnesses"]),
                    class_collection_alternatives=sum(
                        len(item["alternatives"])
                        for item in candidate["class_collection_caller_witnesses"]
                    ),
                    class_collection_item_occurrences=sum(
                        len(arm["items"])
                        for item in candidate["class_collection_caller_witnesses"]
                        for arm in item["alternatives"]
                    ),
                    scoped_registration_witnesses=len(candidate["scoped_registration_witnesses"]),
                    registration_unique_edge_candidates=len(
                        registration["mutually_unique_edge_candidates"]
                    ),
                    registration_context_counts=registration["witness_context_counts"],
                    registration_reconciled_edge_candidates=len(
                        reconciled_registration["mutually_unique_edge_candidates"]
                    ),
                    variant_registration_reconciled_edge_candidates=len(
                        reconciled_variants["mutually_unique_variant_binding_candidates"]
                    ),
                    factory_invocation_witnesses=len(candidate["factory_invocation_witnesses"]),
                    variant_unique_candidates=len(variants["mutually_unique_variant_candidates"]),
                    variant_registration_unique_candidates=len(
                        variants["mutually_unique_variant_binding_candidates"]
                    ),
                    variant_registration_condition_counts=variants["registration_condition_counts"],
                    sdk_registration_shape_counts=dict(Counter(
                        row["sdk_registration_contract"]["argument_shape"]
                        for row in candidate["scoped_registration_witnesses"]
                    )),
                    scoped_registration_with_callable=sum(
                        item["tool_definition_site"] is not None
                        for item in candidate["scoped_registration_witnesses"]
                    ),
                    unresolved_attempts=len(candidate["unresolved_attempts"]),
                    scope_accounting=candidate["scope_accounting"],
                    reference_anchor_population=n["reference_anchor_population"],
                    baseline_unique_sites=len(b["mutually_unique_site_candidates"]),
                    candidate_unique_sites=len(n["mutually_unique_site_candidates"]),
                )
        except Exception as exc:
            row["error"] = f"{type(exc).__name__}: {exc}"
        dump(folder / "status.json", row)
        print(cid, row["status"], flush=True)
        rows.append(row)
    done = sum(row["status"] == "success" for row in rows)
    dump(out / "summary.json", {**manifest, "completed": done, "cases": rows})
    lines = [
        "# Wave D diagnostic pilot", "",
        f"Completed: {done}/{len(PILOT)}",
        "No certified accuracy or performance improvement claims.", "",
        "| Case | Status | Baseline unique sites | Candidate unique sites | Unresolved attempts |",
        "|---|---|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            f"| {row['case_id']} | {row['status']} | "
            f"{row.get('baseline_unique_sites', 'NA')} | "
            f"{row.get('candidate_unique_sites', 'NA')} | "
            f"{row.get('unresolved_attempts', 'NA')} |"
        )
    report = "\n".join(lines) + "\n"
    (out / "SUMMARY.md").write_text(report, encoding="utf-8")
    print(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as f:
            f.write(report)
    return 0 if done == len(PILOT) else 1


if __name__ == "__main__":
    raise SystemExit(main())
