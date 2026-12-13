"""Candidate-only project dependency evidence, never a runtime environment selector."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from horustrace.pydantic_sdk_contracts import sdk_dependency_evidence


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
