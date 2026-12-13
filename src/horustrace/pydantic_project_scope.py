"""Candidate-only project dependency evidence, never a runtime environment selector."""
from __future__ import annotations

import ast
from dataclasses import asdict
from pathlib import Path
from typing import Any

from horustrace.pydantic_sdk_contracts import (
    constructor_shape,
    registration_contract,
    sdk_dependency_evidence,
)
from horustrace.python_program import (
    PythonSourceIndex,
    direct_global_call_sites,
    scoped_receiver_uses,
)


def _requirements(path: Path) -> bool:
    return path.name.startswith("requirements") and path.name.endswith(".txt")


def _relative(path: Path) -> Path:
    if path.is_absolute() or not path.parts or ".." in path.parts or ".git" in path.parts:
        raise ValueError("unsafe project evidence path")
    return path


def _same_scope_requirements(
    full: dict[str, Any], pair: dict[str, Any], requirements: list[Path],
) -> str:
    """Compare explicit SDK pins only; never trust an export comment or infer deployment."""
    if not requirements:
        return "absent"
    version = pair["declared_lock_version_candidate"]
    if version is None:
        return "lock_pair_unresolved"
    if len(requirements) != 1:
        return "multiple_requirements_inputs_unresolved"
    if set(full["boundaries"]) - {
        "alternate_requirements_scope_unresolved",
        "no_matching_unconditional_root_declaration_and_lock",
    }:
        return "requirements_parse_or_scope_unresolved"
    rows = [row for row in full["declarations"] if row["group"] == "requirements"]
    distributions = {row["distribution"] for row in pair["lock_entries"]}
    if (
        len(rows) != len(distributions)
        or {row["distribution"] for row in rows} != distributions
        or any(row["exact_unconditional_version"] != version or row["extras"] for row in rows)
    ):
        return "requirements_sdk_pins_missing_or_conflicting"
    return "explicit_sdk_pins_match_lock_candidate"


def project_dependency_evidence(
    root: Path, approved_paths: list[Path], source_paths: list[Path], *,
    exclusions: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Partition approved manifests by directory; reuse the existing strict selector.

    Source association is lexical evidence only: exactly one ancestor manifest
    directory, with a co-located pyproject/uv.lock pair. Never pool lock entries,
    infer deployment, apply a scoped SDK projection or resolve workspace imports.
    All excluded inputs conservatively block source associations.
    """
    root = root.resolve()
    groups: dict[Path, list[Path]] = {}
    unsafe: list[str] = []
    for path in sorted(set(approved_paths), key=str):
        path = _relative(path)
        # Check every prefix, not just the leaf, before rebasing the parser root.
        if any((root / prefix).is_symlink() for prefix in (path, *path.parents)):
            unsafe.append(path.as_posix())
            continue
        if not (root / path).resolve().is_relative_to(root):
            unsafe.append(path.as_posix())
            continue
        groups.setdefault(path.parent, []).append(path)

    scopes = []
    for directory, paths in sorted(groups.items(), key=lambda item: str(item[0])):
        local = [path.relative_to(directory) for path in paths]
        scope_root = root / directory
        full = sdk_dependency_evidence(scope_root, local)
        requirements = [path for path in local if _requirements(path)]
        pair = (
            sdk_dependency_evidence(scope_root, [path for path in local if not _requirements(path)])
            if requirements else full
        )
        complete_pair = {Path("pyproject.toml"), Path("uv.lock")} <= set(local)
        scopes.append({
            "scope": directory.as_posix(),
            "manifest_paths": [path.as_posix() for path in paths],
            "has_colocated_project_and_lock": complete_pair,
            "strict_scope_candidate": full["declared_lock_version_candidate"],
            "strict_scope_boundaries": full["boundaries"],
            "lock_pair_candidate": pair["declared_lock_version_candidate"],
            "lock_pair_boundaries": pair["boundaries"],
            "lock_pair_has_reviewed_sdk_contract": pair["contract"] is not None,
            "lock_pair_contract": pair["contract"],
            "requirements_comparison": _same_scope_requirements(full, pair, requirements),
            "raw_file_evidence": [
                {**row, "path": (directory / row["path"]).as_posix()}
                for row in full["raw_file_evidence"]
            ],
            "runtime_environment": "not_verified",
        })

    associations = []
    for source in sorted(set(source_paths), key=str):
        source = _relative(source)
        ancestors = [
            row for row in scopes if Path(row["scope"]) in source.parents
        ]
        candidates = [row["scope"] for row in ancestors]
        association = None
        if exclusions or unsafe:
            status = "excluded_or_unsafe_manifest_inputs"
        elif not ancestors:
            status = "no_ancestor_manifest_scope"
        elif len(ancestors) != 1:
            status = "multiple_ancestor_manifest_scopes"
        elif not ancestors[0]["has_colocated_project_and_lock"]:
            status = "ancestor_project_lock_pair_absent"
        else:
            status = "unique_lexical_project_scope_candidate"
            association = candidates[0]
        associations.append({
            "source_path": source.as_posix(), "ancestor_manifest_scopes": candidates,
            "scope_candidate": association, "status": status,
            "runtime_environment": "not_verified",
        })
    return {
        "scopes": scopes, "source_associations": associations,
        "unsafe_manifest_paths": unsafe, "excluded_input_count": len(exclusions or []),
        "qualification": "diagnostic_only_no_sdk_selection_or_runtime_ownership",
        "score_eligible": False,
    }


def _scope_contract(scope: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    """Select a source-contract candidate only inside one evidenced project."""
    version = scope["lock_pair_candidate"]
    if not scope["has_colocated_project_and_lock"] or not version or scope["lock_pair_boundaries"]:
        return "project_lock_pair_unresolved", None
    if scope["requirements_comparison"] == "absent":
        if scope["strict_scope_candidate"] != version or scope["strict_scope_boundaries"]:
            return "strict_project_scope_unresolved", None
        basis = "strict_project_declaration_and_lock"
    elif scope["requirements_comparison"] == "explicit_sdk_pins_match_lock_candidate":
        # Matching SDK pins do not verify a complete export or installation.
        if set(scope["strict_scope_boundaries"]) - {"alternate_requirements_scope_unresolved"}:
            return "additional_project_scope_boundaries", None
        basis = "project_lock_and_matching_explicit_sdk_pins"
    else:
        return "requirements_evidence_unresolved", None
    contract = scope["lock_pair_contract"]
    if contract is None or not scope["lock_pair_has_reviewed_sdk_contract"]:
        return "reviewed_sdk_contract_absent", None
    if contract["version"] != version:
        return "inconsistent_scoped_contract_version", None
    # Adapter to the existing source-shape classifier, not the global selector.
    return basis, {
        "declared_lock_version_candidate": version,
        "contract": contract,
        "boundaries": [],
        "installed_version": "not_verified",
        "runtime_compatibility": "not_verified",
    }


def _sdk_name_collision(index: PythonSourceIndex) -> bool:
    """Conservatively abstain on any staged local SDK lookalike."""
    names = (*index.modules, *index.blocked)
    paths = [unit.path for unit in index.modules.values()] + list(index.diagnostics)
    return any("pydantic_ai" in name.split(".") for name in names) or any(
        "pydantic_ai" in Path(path).parts or Path(path).name == "pydantic_ai.py"
        for path in paths
    )


def scoped_sdk_shape_evidence(
    index: PythonSourceIndex, project: dict[str, Any],
) -> dict[str, Any]:
    """Join scoped dependency candidates to existing source constructor/use witnesses.

    No scoped SDK overlay, new owner resolution, graph edge, import-closure
    proof, runtime environment selection or effective authority is implied.
    Only direct same-file imports with a unique lexical scope participate.
    Existing receiver witnesses must keep all provenance inside that scope.
    """
    scopes = {row["scope"]: row for row in project["scopes"]}
    associations = {row["source_path"]: row for row in project["source_associations"]}
    units = {unit.path: unit for unit in index.modules.values()}
    collision = _sdk_name_collision(index)
    constructors = []
    qualified = {}
    allocations = []
    for call in direct_global_call_sites(index):
        if (call.target.kind != "external_import"
                or call.target.module not in {"pydantic_ai", "pydantic_ai.agent"}
                or call.target.name != "Agent"):
            continue
        site = asdict(call.site)
        row = {"site": site, "import_site": asdict(call.target.span),
               "binding_basis": call.binding_basis, "scope": None, "version": None,
               "constructor_shape": "version_contract_unresolved"}
        association = associations.get(call.site.path, {})
        scope = association.get("scope_candidate")
        receiver = call.expression.func
        if isinstance(receiver, ast.Attribute):
            receiver = receiver.value
        binding = units[call.site.path].bindings.get(receiver.id) if isinstance(receiver, ast.Name) else None
        if collision:
            status = "local_sdk_name_collision"
        elif call.binding_basis != "resolved_source_declaration":
            status = "lexical_import_or_mutation_unresolved"
        elif (call.target.span.path != call.site.path or binding is None
              or binding.kind != "import" or binding.node is not call.target.node):
            status = "indirect_or_cross_module_sdk_binding"
        elif scope is None or scope not in scopes:
            status = association.get("status", "source_scope_not_evidenced")
        else:
            row["scope"] = scope
            basis, dependency = _scope_contract(scopes[scope])
            status = basis
            if dependency is not None:
                row.update(version=dependency["declared_lock_version_candidate"],
                           constructor_shape=constructor_shape(call, dependency),
                           contract=dependency["contract"])
                allocations.append(call)
                qualified[call.site] = (scope, dependency)
        row["status"] = status
        constructors.append(row)

    registrations = []
    for use in scoped_receiver_uses(index, allocations, members=frozenset({"tool", "tool_plain"})):
        scope, dependency = qualified[use.allocation.site]
        spans = [use.use, use.allocation.site, use.allocation.target.span, *use.conditions]
        spans.extend(span for span in (use.argument, use.helper_call) if span is not None)
        if use.callable_definition is not None:
            spans.append(use.callable_definition.span)
        same_scope = all(associations.get(span.path, {}).get("scope_candidate") == scope
                         for span in spans)
        row = {"owner_site": asdict(use.allocation.site), "registration_site": asdict(use.use),
               "member": use.member, "scope": scope, "version": dependency["declared_lock_version_candidate"],
               "witness_spans": [asdict(span) for span in spans],
               "registration_form": use.registration_form, "boundary": use.boundary,
               "status": "same_scope_source_witness" if same_scope else "cross_scope_or_unknown_witness",
               "contract": registration_contract(use, dependency) if same_scope else None,
               "new_registration_claim": False, "authority": "unresolved"}
        registrations.append(row)
    return {"constructors": constructors, "registrations": registrations,
            "qualification": "scoped_source_shape_candidates_only",
            "runtime_environment": "not_verified", "new_registration_claims": 0,
            "score_eligible": False}
