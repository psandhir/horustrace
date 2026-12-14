"""Run targeted SDK and registration evidence comparison, not an accuracy study."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import tempfile
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from urllib.request import urlopen

from p0_run import BACKENDS, PILOT, REFERENCE, REF_DIR, dump, git, sha256, stage
from p1_sdk import git_blob, projection_pins, witnesses
from b14_context import annotate_lifecycle_bindings, annotate_wrapper_bindings

DEPENDENCY_NAMES = {"pyproject.toml", "uv.lock", "poetry.lock", "Pipfile",
                    "Pipfile.lock", "setup.py", "setup.cfg", "pdm.lock"}


def stage_data(case, temp, data, ref, *, expand_sdk_shapes=False):
    data.mkdir()
    deps = data / "dependencies"
    deps.mkdir()
    sdk = data / "sdk"
    sdk.mkdir()
    dump(data / "reference.json", ref)
    env = {**os.environ, "HOME": str(temp / "git-home"), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0"}
    objects = temp / "objects"
    exclusions, manifest = [], []
    size_total = 0
    for record in git(objects, "ls-tree", "-r", "-l", "-z", case["sha"],
                      env=env).split(b"\0"):
        if not record:
            continue
        header, rawpath = record.split(b"\t", 1)
        mode, kind, blob, size = header.decode("ascii").split()
        try:
            path = rawpath.decode("utf-8")
        except UnicodeDecodeError:
            exclusions.append({"reason": "non_utf8_tracked_path"})
            continue
        if any(path == prefix or path.startswith(prefix + "/")
               for prefix in ("pydantic_ai", "src/pydantic_ai",
                              "pydantic_ai.py", "src/pydantic_ai.py")):
            exclusions.append({"path": path, "reason": "tracked_sdk_name_collision"})
        name = PurePosixPath(path).name
        if name not in DEPENDENCY_NAMES and not (
            name.startswith("requirements") and name.endswith(".txt")
        ):
            continue
        if mode not in {"100644", "100755"} or kind != "blob":
            exclusions.append({"path": path, "reason": "non_regular_dependency"})
            continue
        if int(size) > 2_000_000:
            exclusions.append({"path": path, "reason": "dependency_file_budget"})
            continue
        p = PurePosixPath(path)
        if p.is_absolute() or any(x in {"..", ".", ".git"} for x in path.split("/")):
            raise ValueError("unsafe dependency path")
        size_total += int(size)
        if size_total > 16_000_000 or len(manifest) >= 500:
            raise ValueError("dependency staging budget")
        raw = git(objects, "cat-file", "blob", blob, env=env)
        if len(raw) != int(size) or git_blob(raw) != blob:
            raise ValueError("dependency blob mismatch")
        out = deps.joinpath(*p.parts)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(raw)
        manifest.append({"path": path, "blob": blob, "sha256": sha256(raw)})
    dump(data / "dependency_exclusions.json", exclusions)
    sdk_manifest = []
    # Trusted upstream URLs are immutable pins; never fetch arbitrary target
    # dependencies or follow target requirements. Verify Git blob bytes.
    for version, (commit, blob, sdk_path, _) in sorted(
            projection_pins(expand=expand_sdk_shapes).items()):
        url = f"https://raw.githubusercontent.com/pydantic/pydantic-ai/{commit}/{sdk_path}"
        with urlopen(url, timeout=60) as response:
            raw = response.read(2_000_001)
        if len(raw) > 2_000_000 or git_blob(raw) != blob:
            raise ValueError("upstream SDK blob mismatch")
        (sdk / (version + ".txt")).write_bytes(raw)
        sdk_manifest.append({"version": version, "commit": commit, "blob": blob,
                             "sha256": sha256(raw), "path": sdk_path})
    return {"dependencies": manifest, "dependency_exclusions": exclusions, "sdk": sdk_manifest}


def run(image, source, data, backend, out, attempt, *, cohort_diagnostics=False):
    name = "reuse-p1-" + uuid.uuid4().hex[:16]
    argv = ["docker", "run", "--rm", "--name", name, "--network", "none",
            "--read-only", "--user", "65534:65534", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true", "--memory", "2g",
            "--memory-swap", "2g", "--cpus", "2", "--pids-limit", "128",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=128m,mode=1777",
            "--mount", f"type=bind,src={source.resolve()},dst=/input,readonly",
            "--mount", f"type=bind,src={data.resolve()},dst=/study-data,readonly",
            "--workdir", "/tmp", image, "python", "/opt/research/p1_worker.py",
            "--root", "/input", "--data", "/study-data", "--backend", backend]
    if cohort_diagnostics:
        argv.append("--cohort-diagnostics")
    label = f"{backend}-{attempt}"
    start = time.monotonic()
    try:
        p = subprocess.run(argv, capture_output=True, timeout=360, check=False)
        (out / (label + ".stderr")).write_bytes(p.stderr)
        (out / (label + ".json")).write_bytes(p.stdout)
        if p.returncode:
            return None, {"status": "error", "returncode": p.returncode,
                          "wall_seconds": time.monotonic() - start}
        report = json.loads(p.stdout)
        if report["backend"] != backend or report["score_eligible"] is not False:
            raise ValueError("unexpected backend output")
        return report, {"status": "success", "wall_seconds": time.monotonic() - start,
                        "output_sha256": sha256(p.stdout),
                        "memory_peak_bytes": report["memory_peak_bytes"],
                        "rss_kib": report["rss_kib"]}
    except subprocess.TimeoutExpired as exc:
        (out / (label + ".stderr")).write_bytes(exc.stderr or b"")
        (out / (label + ".partial")).write_bytes(exc.stdout or b"")
        return None, {"status": "timeout", "wall_seconds": time.monotonic() - start}
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True,
                       timeout=30, check=False)


def audit_dependency_inputs(manifest, dependency):
    """Match every supported staged manifest to the parser's raw-byte evidence."""
    staged = manifest["dependencies"]
    supported = {
        row["path"]: row["sha256"] for row in staged
        if PurePosixPath(row["path"]).name in {"pyproject.toml", "uv.lock"}
        or (PurePosixPath(row["path"]).name.startswith("requirements")
            and PurePosixPath(row["path"]).name.endswith(".txt"))
    }
    raw = dependency["raw_file_evidence"]
    observed = {row["path"]: row["sha256"] for row in raw}
    if (len({row["path"] for row in staged}) != len(staged)
            or len(observed) != len(raw) or observed != supported):
        raise ValueError("dependency parser raw-byte provenance mismatch")
    valid_statuses = {"utf8_decoded", "utf8_decode_failed",
                      "utf16le_bom_decoded", "utf16le_bom_decode_failed"}
    for row in raw:
        status = row["decode_status"]
        name = PurePosixPath(row["path"]).name
        if status not in valid_statuses or (status.startswith("utf16le_") and not (
                name.startswith("requirements") and name.endswith(".txt"))):
            raise ValueError("unexpected dependency decode status")
    failed = [row["path"] for row in raw if row["decode_status"].endswith("_decode_failed")]
    if any(dependency["diagnostics"].get(path) != "UnicodeDecodeError" for path in failed):
        raise ValueError("dependency decode diagnostic mismatch")
    if failed and (dependency["selection"] != "unresolved"
                   or dependency["contract"] is not None
                   or dependency["declared_lock_version_candidate"] is not None):
        raise ValueError("decode failure must remain unqualified")
    return {
        "staged_files": len(staged), "supported_raw_hashes_verified": len(supported),
        "unsupported_staged_files": len(staged) - len(supported),
        "utf8_decode_failures": sum(row["decode_status"] == "utf8_decode_failed" for row in raw),
        "utf16le_bom_decoded": sum(row["decode_status"] == "utf16le_bom_decoded" for row in raw),
        "utf16le_bom_decode_failures": sum(
            row["decode_status"] == "utf16le_bom_decode_failed" for row in raw),
        "dependency_boundaries": sorted(dependency["boundaries"]),
    }


def comparison(reports, ref):
    baseline = reports["baseline"]
    queries = baseline["queries"]
    for report in reports.values():
        if report["queries"] != queries or report["population"] != baseline["population"]:
            raise ValueError("different query populations")
        if report["dependency_evidence"] != baseline["dependency_evidence"]:
            raise ValueError("different dependency evidence")
        if [r["query_id"] for r in report["observations"]] != [q["id"] for q in queries]:
            raise ValueError("invalid query IDs")
    by = {b: {r["query_id"]: r for r in report["observations"]}
          for b, report in reports.items()}
    sdk = reports["astroid"]["sdk_projection"]
    if sdk != reports["pyright"]["sdk_projection"]:
        raise ValueError("different SDK projection")
    combined = {}
    sites = defaultdict(list)
    for q in queries:
        qid = q["id"]
        rows = {b: by[b][qid] for b in BACKENDS}
        a, p = (rows[b]["sdk_evidence_kind"] for b in ("astroid", "pyright"))
        baseline_import = (
            rows["baseline"]["status"] == "symbol_only"
            and rows["baseline"]["symbols"] == ["pydantic_ai.Agent"]
            and rows["baseline"]["reason"] == "resolved_source_declaration"
        )
        if a == p and a.startswith("sdk_") and a not in {"sdk_version_or_projection_unresolved"}:
            verdict = "sdk_anchor_agreement"
        elif any(k.startswith("sdk_") and k != "sdk_version_or_projection_unresolved"
                 for k in (a, p)):
            verdict = "unconfirmed_or_conflicting_sdk_evidence"
        else:
            verdict = "no_sdk_anchor_agreement"
        # Even agreement does not imply a valid call or a particular receiver.
        combined[qid] = {"query_id": qid, "baseline_import_witness": baseline_import,
                         "astroid": a, "pyright": p, "disposition": verdict,
                         "ownership": "unresolved_by_external_backends"}
        for line in range(q["line"], q["end_line"] + 1):
            sites[(q["path"], line)].append(qid)
    by_start = defaultdict(list)
    for q in queries:
        by_start[f"{q['path']}:{q['line']}:{q['column']}"].append(q["id"])
    baseline_detail = baseline["backend_detail"]
    contexts = []
    for kind in ("scoped_registration_witnesses", "variant_registration_witnesses"):
        for row in baseline_detail[kind]:
            # The retained contextual resolver supplies owners, call contexts,
            # conditions and tool definition coordinates; backends only annotate.
            reg = row.get("registration_site")
            owner = row.get("owner_site")
            contexts.append({"kind": kind, "existing_context": row,
                             "registration_queries": [combined[i] for i in by_start[reg]],
                             "owner_queries": [combined[i] for i in by_start[owner]],
                             "new_registration_claim": False})
    aligned = []
    for r in witnesses(ref):
        ids = set()
        for a in r["anchors"]:
            if a["cell"] is None:
                ids.update(sites[(a["path"], a["line"])])
        aligned.append({"reference": r, "query_ids": sorted(ids),
                        "observations": [combined[i] for i in sorted(ids)]})
    return {"score_eligible": False, "sdk_projection": sdk,
            "population": baseline["population"],
            "query_evidence": list(combined.values()), "reference_correspondence": aligned,
            "existing_context_annotations": contexts,
            "summary": {
                "sdk_status": sdk["status"], "sdk_version": sdk.get("selected_version"),
                "sdk_contract_basis": sdk.get("contract_basis"),
                "targeted_queries": len(queries),
                "baseline_import_witnesses": sum(r["baseline_import_witness"] for r in combined.values()),
                "astroid_evidence": dict(Counter(r["astroid"] for r in combined.values())),
                "pyright_evidence": dict(Counter(r["pyright"] for r in combined.values())),
                "hybrid_disposition": dict(Counter(r["disposition"] for r in combined.values())),
                "reference_records": dict(Counter(r["reference"]["kind"] for r in aligned)),
                "reference_records_with_query_overlap": dict(Counter(
                    r["reference"]["kind"] for r in aligned if r["query_ids"])),
                "existing_context_rows": dict(Counter(r["kind"] for r in contexts)),
                "new_registration_claims": 0},
            "qualification": "Reference-start-line overlap and exact projection anchors, not "
            "agent identity, valid call, registration or effective authority. "
            "Projected signatures erase types/default values and preserve **kwargs where present; "
            "no type-compatibility or accuracy score."}


def compare_scoped_views(reports, manifest):
    """Cross-backend exact scope/query/projection agreement, never owner evidence."""
    baseline = reports["baseline"]
    plan = baseline["backend_detail"]["scoped_view_plan"]
    if plan["score_eligible"]:
        raise ValueError("scoped plan is not score eligible")
    staged = {row["path"]: row["sha256"] for row in manifest["files"]}
    context = baseline["backend_detail"]["cohort_diagnostics"]["project_dependency_evidence"]
    associations = {row["source_path"]: row["scope_candidate"]
                    for row in context["source_associations"]}
    by_backend = {}
    for backend in ("astroid", "pyright"):
        detail = reports[backend]["backend_detail"]
        if detail["scoped_view_plan"] != plan:
            raise ValueError("different scoped view plans")
        rows = detail["scoped_view_observations"]
        if [row["scope"] for row in rows] != [view["scope"] for view in plan["views"]]:
            raise ValueError("different scoped view population")
        by_backend[backend] = rows
    evidence = []
    queries = {row["id"]: row for row in baseline["queries"]}
    for view, a, p in zip(plan["views"], by_backend["astroid"], by_backend["pyright"], strict=True):
        scope = view["scope"]
        files = {row["path"]: row["sha256"] for row in view["source"]}
        if len(files) != len(view["source"]) or any(
                staged.get(path) != digest or associations.get(path) != scope
                for path, digest in files.items()):
            raise ValueError("scoped view source provenance mismatch")
        if any(queries[qid]["path"] not in files for qid in view["query_ids"]):
            raise ValueError("scoped query outside source view")
        sdk = a["sdk_projection"]
        contract = view["contract"]
        if (sdk != p["sdk_projection"] or sdk["selected_version"] != contract["version"]
                or sdk["commit"] != contract["source_commit"] or sdk["blob"] != contract["blob_sha"]
                or sdk["contract_basis"] != "reviewed_scoped_source_contract_only"):
            raise ValueError("scoped projection provenance mismatch")
        if any([row["query_id"] for row in worker["observations"]] != view["query_ids"]
               for worker in (a, p)):
            raise ValueError("scoped query population mismatch")
        for ar, pr in zip(a["observations"], p["observations"], strict=True):
            ak, pk = ar["sdk_evidence_kind"], pr["sdk_evidence_kind"]
            evidence.append({"scope": scope, "version": contract["version"], "query_id": ar["query_id"],
                             "astroid": ak, "pyright": pk, "disposition": (
                                 "scoped_sdk_class_anchor_agreement"
                                 if ak == pk == "sdk_agent_class" else "unconfirmed_scoped_sdk_evidence"),
                             "ownership": "unresolved", "new_registration_claim": False})
    return {"views": plan["views"], "constructor_dispositions": plan["constructor_dispositions"],
            "observations": evidence, "score_eligible": False, "new_registration_claims": 0}


def comparable(report):
    result = {k: report[k] for k in ("queries", "observations", "population",
                                     "sdk_projection", "dependency_evidence")}
    if report["backend"] == "baseline":
        for k in ("source_constructor_sites", "scoped_registration_witnesses",
                  "variant_registration_witnesses", "factory_invocation_witnesses",
                  "class_collection_templates", "class_collection_caller_witnesses",
                  "wrapper_bindings", "lifecycle_bindings", "wave_d_candidate"):
            result[k] = report["backend_detail"][k]
        if "script_project_associations" in report["backend_detail"]:
            result["script_project_associations"] = report["backend_detail"]["script_project_associations"]
    if "cohort_diagnostics" in report["backend_detail"]:
        result["cohort_diagnostics"] = report["backend_detail"]["cohort_diagnostics"]
        result["sdk_source_contract_audit"] = report["backend_detail"]["sdk_source_contract_audit"]
    if "scoped_view_plan" in report["backend_detail"]:
        result["scoped_view_plan"] = report["backend_detail"]["scoped_view_plan"]
        if "scoped_view_observations" in report["backend_detail"]:
            result["scoped_view_observations"] = report["backend_detail"]["scoped_view_observations"]
    if "diagnostic_scope" in report["backend_detail"]:
        result["diagnostic_scope"] = report["backend_detail"]["diagnostic_scope"]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", required=True)
    parser.add_argument("--population", choices=("pilot", "cohort"), default="pilot")
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if git(args.reference, "rev-parse", "HEAD").decode().strip() != REFERENCE:
        raise ValueError("reference pin mismatch")
    cohort_file = args.reference / REF_DIR / "cohort.json"
    ref_file = args.reference / REF_DIR / "pydantic-source-reference-v1.json"
    cohort = json.loads(cohort_file.read_bytes())
    refdoc = json.loads(ref_file.read_bytes())
    cohort_mode = args.population == "cohort"
    if cohort_mode:
        from p2_reference import CASE_IDS, validate_population, audit_case
        population = validate_population(cohort, refdoc)
        dump(out / "population.json", population)
        if args.case not in CASE_IDS:
            raise ValueError("case outside approved cohort")
    elif args.case not in PILOT:
        raise ValueError("case outside approved pilot")
    case = next(c for c in cohort["cases"] if c["case_id"] == args.case)
    ref = next(r for r in refdoc["cases"] if r["case_id"] == args.case)
    if (case["repo"], case["sha"]) != (ref["repository"], ref["source_sha"]):
        raise ValueError("target/reference pin mismatch")
    with tempfile.TemporaryDirectory(prefix="reuse-p1-") as directory:
        temp = Path(directory)
        source = temp / "source"
        source.mkdir()
        data = temp / "data"
        manifest = stage(case, temp, source)
        manifest.update(stage_data(case, temp, data, ref, expand_sdk_shapes=cohort_mode))
        manifest.update(reference_sha=REFERENCE, reference_digest=sha256(ref_file.read_bytes()),
                        cohort_digest=sha256(cohort_file.read_bytes()),
                        reference_status=refdoc["status"], score_eligible=False,
                        image_id=subprocess.check_output(["docker", "image", "inspect",
                            "--format", "{{.Id}}", args.image], text=True).strip())
        manifest["case_partition"] = "pilot" if args.case in PILOT else "known_regression"
        dump(out / "manifest.json", manifest)
        if cohort_mode:
            audit = audit_case(ref, manifest, source, refdoc["scope_accountability"]["rows"])
            dump(out / "reference-audit.json", audit)
            if audit["errors"]:
                raise ValueError("reference audit failed; review exact errors")
        reports, status = {}, {}
        for backend in BACKENDS:
            first, m1 = run(args.image, source, data, backend, out, 1, cohort_diagnostics=cohort_mode)
            second, m2 = run(args.image, source, data, backend, out, 2, cohort_diagnostics=cohort_mode)
            status[backend] = {"measurements": [m1, m2], "repeat_agreement": (
                first is not None and second is not None and comparable(first) == comparable(second))}
            if first is not None and second is not None:
                reports[backend] = first
        dump(out / "status.json", status)
        if len(reports) != len(BACKENDS):
            raise SystemExit("incomplete backend observations; inspect evidence")
        result = comparison(reports, ref)
        candidate = reports["baseline"]["backend_detail"]["wave_d_candidate"]
        staged = {row["path"]: row["sha256"] for row in manifest["files"]}
        if len(staged) != len(manifest["files"]) or any(
                staged.get(path) != digest for path, digest in candidate["source_sha256"].items()):
            raise ValueError("Wave D candidate source provenance mismatch")
        if (candidate["score_eligible"] or candidate["production_projection"]
                or any(candidate[k] for k in ("authority_claims", "findings_claims", "attack_path_claims"))):
            raise ValueError("Wave D candidate crossed security promotion boundary")
        authority = candidate["authority_assessment"]
        if (authority["authority_claims"] or authority["production_projection"]
                or authority["score_eligible"]):
            raise ValueError("Wave D authority crossed security promotion boundary")
        bindings = {b["binding_id"]: b for b in candidate["semantic_discovery"]["bindings"]}
        authority_ids = set()
        for row in authority["rows"]:
            bid = row["binding_id"]
            edge = bindings.get(bid)
            if (bid in authority_ids or edge is None
                    or row["canonical_agent_id"] != edge["source_id"]
                    or row["target_id"] != edge["target_id"]
                    or row["source_sha256"] != edge["metadata"].get("source_sha256", {})
                    or any(staged.get(p) != h for p, h in row["source_sha256"].items())
                    or row["effective_authority"] != "unresolved"):
                raise ValueError("Wave D authority evidence mismatch")
            authority_ids.add(bid)
        if len(authority_ids) != authority["summary"]["assessments"]:
            raise ValueError("Wave D authority assessment count mismatch")
        paths = candidate["path_assessment"]
        if (paths["findings_claims"] or paths["attack_path_claims"] or paths["production_projection"]
                or paths["score_eligible"] or len(paths["rows"]) != paths["summary"]["proposals"]
                or len(paths["rows"]) > paths["summary"]["budget"]):
            raise ValueError("Wave D path crossed security promotion boundary or budget")
        seen_paths = set()
        nodes = {n["entity_id"]: n for n in candidate["semantic_discovery"]["entities"]}
        for row in paths["rows"]:
            ids = tuple(row["binding_ids"])
            chain = [bindings.get(bid) for bid in ids]
            if (not ids or len(set(ids)) != len(ids) or ids in seen_paths or None in chain
                    or ids[0] not in authority_ids
                    or chain[0]["source_id"] != row["canonical_agent_id"]
                    or any(x["target_id"] != y["source_id"] for x, y in zip(chain, chain[1:]))
                    or row["disposition"] != "blocked_candidate" or row["findings_claims"]
                    or row["attack_path_claims"] or row["score_eligible"] or row["production_projection"]
                    or row["static_source_to_sink_established"] or row["authority_reachability_established"]):
                raise ValueError("Wave D path evidence mismatch")
            owner = nodes[row["canonical_agent_id"]]["metadata"]
            if (row["call_context"] != owner.get("call_context", [])
                    or row["source_context"] != owner.get("source_context", "unknown")):
                raise ValueError("Wave D path context mismatch")
            if (row["proposal_kind"] == "owner_binding" and len(chain) != 1
                    or row["proposal_kind"] == "mcp_source_composition" and
                    [e["kind"] for e in chain] != ["agent_binds_client", "client_connects_to_server", "exposes_tool"]
                    or row["proposal_kind"] not in {"owner_binding", "mcp_source_composition"}):
                raise ValueError("Wave D path shape mismatch")
            seen_paths.add(ids)
        result["summary"]["path_assessment"] = paths["summary"]
        result["wave_d_candidate"] = candidate
        result["summary"]["wave_d_candidate"] = candidate["summary"]
        result["summary"]["authority_assessment"] = authority["summary"]
        wrappers = annotate_wrapper_bindings(reports, manifest)
        result["wrapper_context_evidence"] = wrappers
        lifecycle = annotate_lifecycle_bindings(reports, manifest)
        result["lifecycle_context_evidence"] = lifecycle
        result["summary"]["lifecycle_context_evidence"] = {
            "rows": len(lifecycle["rows"]),
            "kinds": dict(Counter(r["source_binding"]["lifecycle_kind"] for r in lifecycle["rows"])),
            "branches": dict(Counter(r["source_binding"]["branch_disposition"] for r in lifecycle["rows"])),
            "argument_shapes": dict(Counter(r["source_binding"]["argument_shape"] for r in lifecycle["rows"])),
            "declarations": dict(Counter(r["disposition"] for r in lifecycle["rows"])),
            "script_rows": sum(r["source_binding"]["module"].startswith("script:")
                               for r in lifecycle["rows"]),
            "guard_argument_evidence": dict(Counter(
                r["source_binding"]["guard_argument_evidence"]["mapping"]
                for r in lifecycle["rows"] if r["source_binding"]["guard_argument_evidence"])),
            "new_registration_claims": 0,
        }
        result["summary"]["wrapper_context_evidence"] = {
            "callers": len(wrappers["rows"]),
            "dispositions": dict(Counter(row["disposition"] for row in wrappers["rows"])),
            "argument_shapes": dict(Counter(
                row["source_binding"]["argument_shape"] for row in wrappers["rows"])),
            "existing_collection_contexts": sum(
                len(row["existing_collection_contexts"]) for row in wrappers["rows"]),
            "new_registration_claims": 0,
        }
        if cohort_mode:
            context = reports["baseline"]["backend_detail"]["cohort_diagnostics"]
            result["cohort_diagnostics"] = context
            scoped_views = compare_scoped_views(reports, manifest)
            result["scoped_external_analysis"] = scoped_views
            result["summary"]["scoped_external_analysis"] = {
                "views": len(scoped_views["views"]),
                "constructor_dispositions": dict(Counter(
                    row["status"] for row in scoped_views["constructor_dispositions"])),
                "observations": dict(Counter(row["disposition"] for row in scoped_views["observations"])),
            }
            scoped = context["scoped_sdk_shape_evidence"]
            if scoped["score_eligible"] or scoped["new_registration_claims"]:
                raise ValueError("scoped SDK diagnostic must not promote claims")
            if any(row["new_registration_claim"] or row["authority"] != "unresolved"
                   for row in scoped["registrations"]):
                raise ValueError("scoped registration diagnostic promotion")
            result["summary"]["scoped_sdk_shape_candidates"] = {
                "constructors": dict(Counter(row["status"] for row in scoped["constructors"])),
                "constructor_shapes": dict(Counter(row["constructor_shape"] for row in scoped["constructors"])),
                "registrations": dict(Counter(row["status"] for row in scoped["registrations"])),
                "registration_shapes": dict(Counter(
                    row["contract"]["argument_shape"] for row in scoped["registrations"] if row["contract"])),
            }
            sdk_audit = reports["baseline"]["backend_detail"]["sdk_source_contract_audit"]
            expected_versions = set(projection_pins(expand=True))
            if (len(sdk_audit) != len(expected_versions)
                    or {row["version"] for row in sdk_audit} != expected_versions):
                raise ValueError("incomplete SDK source contract audit")
            result["sdk_source_contract_audit"] = sdk_audit
            result["summary"]["reviewed_sdk_source_contracts"] = len(sdk_audit)
            result["summary"]["dependency_input_audit"] = audit_dependency_inputs(
                manifest, reports["baseline"]["dependency_evidence"])
            result["summary"]["case_partition"] = manifest["case_partition"]
            result["summary"]["reference_anchor_audit"] = audit["anchor_occurrence_dispositions"]
            result["summary"]["reference_scope_eligible"] = 0
            diagnostic_scope = reports["pyright"]["backend_detail"]["diagnostic_scope"]
            expected_files = sorted({q["path"] for q in reports["pyright"]["queries"]})
            if (diagnostic_scope["mode"] != "query_files"
                    or diagnostic_scope["requested_files"] != expected_files
                    or diagnostic_scope["status"] != ("completed" if expected_files else "not_applicable_no_queries")):
                raise ValueError("incomplete or unexpected P2 diagnostic scope")
            result["summary"]["pyright_diagnostic_scope"] = {
                "mode": diagnostic_scope["mode"], "status": diagnostic_scope["status"],
                "requested_files": len(expected_files), "timeout_seconds": diagnostic_scope["timeout_seconds"],
            }
            result["summary"]["context_correspondence"] = {
                "unique_entity_site_candidates": len(context["entities"]["mutually_unique_site_candidates"]),
                "matched_constructor_definitions": context["constructor_sites"]["matched_definition_count"],
                "strict_scoped_candidates": len(context["scoped_strict"]["mutually_unique_edge_candidates"]),
                "reconciled_scoped_candidates": len(context["scoped_decorator_reconciled"]["mutually_unique_edge_candidates"]),
                "reconciled_variant_candidates": len(context["variants_decorator_reconciled"]["mutually_unique_variant_binding_candidates"]),
            }
        dump(out / "comparison.json", result)
        print(json.dumps({"case": args.case, "summary": result["summary"], "status": status},
                         indent=2, sort_keys=True))
        if not all(s["repeat_agreement"] for s in status.values()):
            raise SystemExit("semantic repeat disagreement")


if __name__ == "__main__":
    main()
