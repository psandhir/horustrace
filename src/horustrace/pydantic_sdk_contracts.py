"""Source-only dependency evidence and narrow version-qualified SDK contracts.

No target package import, dependency resolution, environment assumption, or
runtime compatibility proof. Lock entries and explicit declarations are
different evidence; only a matching, unambiguous root pin/lock is modeled.
"""
from __future__ import annotations

import ast
import hashlib
import re
import tomllib
from pathlib import Path
from typing import Any

from horustrace.python_program import DirectCallSite

_DISTRIBUTIONS = {"pydantic-ai", "pydantic-ai-slim"}
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(.*)$")
_EXACT = re.compile(r"^==\s*(\d+\.\d+\.\d+)\s*$")
_MAX_FILE_BYTES = 2_000_000
_REGISTRY = "https://pypi.org/simple"

# Upstream tag v1.70.0 resolves to this commit and blob. Only this exact SDK
# source contract is modeled; do not extrapolate to neighboring releases.
_CONTRACT_170 = {
    "version": "1.70.0",
    "repository": "pydantic/pydantic-ai",
    "source_commit": "1344df70b2503f47d5887c45c335a79aa6dabd3a",
    "path": "pydantic_ai_slim/pydantic_ai/agent/__init__.py",
    "blob_sha": "1fedd57136e0d13a7fcf51b770192e3b70791497",
    "constructor_signature": [240, 269],
    "constructor_deprecation_and_registration": [340, 404],
    "tool_signature": [1204, 1224],
    "tool_registration": [1281, 1304],
    "tool_plain_signature": [1329, 1349],
    "tool_plain_registration": [1411, 1430],
}
_KEYWORDS_170 = frozenset({
    "model", "output_type", "instructions", "system_prompt", "deps_type",
    "name", "description", "model_settings", "retries", "validation_context",
    "output_retries", "tools", "builtin_tools", "prepare_tools",
    "prepare_output_tools", "toolsets", "defer_model_check", "end_strategy",
    "instrument", "metadata", "history_processors", "event_stream_handler",
    "tool_timeout", "max_concurrency",
})


def _name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _requirement(value: str, path: str, group: str) -> dict[str, Any] | None:
    match = _REQUIREMENT.fullmatch(value)
    if match is None or _name(match[1]) not in _DISTRIBUTIONS:
        return None
    spec = match[2].strip()
    exact = _EXACT.fullmatch(spec)
    return {
        "distribution": _name(match[1]), "declaration": value, "path": path,
        "group": group, "exact_unconditional_version": exact[1] if exact else None,
    }


def sdk_dependency_evidence(root: Path, approved_paths: list[Path]) -> dict[str, Any]:
    """Read tracked dependency files only; keep project scopes and raw evidence.

    Deliberately narrow support: PEP 621 runtime/optional dependency lists,
    requirements*.txt and uv.lock. Other managers and requirement directives
    are surfaced as boundaries; never assume a lock reflects the environment.
    """
    root = root.resolve()
    files: list[dict[str, Any]] = []
    declarations: list[dict[str, Any]] = []
    locked: list[dict[str, Any]] = []
    blockers: list[str] = []
    diagnostics: dict[str, str] = {}
    scopes: set[str] = set()
    for rel in sorted(set(approved_paths), key=str):
        path = root / rel
        if not path.resolve().is_relative_to(root) or path.is_symlink():
            diagnostics[str(rel)] = "unapproved_dependency_path"
            blockers.append("unapproved_dependency_path")
            continue
        name = rel.name
        requirements = name.startswith("requirements") and name.endswith(".txt")
        if name not in {"pyproject.toml", "uv.lock"} and not requirements:
            blockers.append("unsupported_dependency_manager_or_format")
            continue
        scope = rel.parent.as_posix()
        scopes.add(scope)
        try:
            with path.open("rb") as file:
                raw = file.read(_MAX_FILE_BYTES + 1)
            if len(raw) > _MAX_FILE_BYTES:
                raise ValueError("dependency_file_budget_exhausted")
            data = raw.decode("utf-8")
            files.append({
                "path": rel.as_posix(), "scope": scope,
                "sha256": hashlib.sha256(raw).hexdigest(),
            })
            if requirements:
                for number, line in enumerate(data.splitlines(), 1):
                    value = line.split("#", 1)[0].strip()
                    if not value:
                        continue
                    if value.startswith("-") or "\\" in value:
                        blockers.append("requirements_directive_or_continuation")
                    item = _requirement(value, rel.as_posix(), "requirements")
                    if item:
                        declarations.append({**item, "line": number})
                continue
            parsed = tomllib.loads(data)
            if name == "pyproject.toml":
                project = parsed.get("project", {})
                uv = parsed.get("tool", {}).get("uv", {})
                if (
                    not isinstance(project, dict) or not isinstance(uv, dict)
                    or "dependencies" in project.get("dynamic", [])
                    or any(key in uv for key in (
                        "sources", "workspace", "override-dependencies",
                        "constraint-dependencies", "index", "default-index",
                    ))
                ):
                    blockers.append("dynamic_or_overridden_project_dependencies")
                groups = {"runtime": project.get("dependencies", [])}
                groups.update({
                    "optional:" + key: value
                    for key, value in project.get("optional-dependencies", {}).items()
                })
                for group, values in groups.items():
                    if not isinstance(values, list):
                        raise ValueError("unsupported_dependency_group")
                    for value in values:
                        if not isinstance(value, str):
                            raise ValueError("unsupported_dependency_declaration")
                        item = _requirement(value, rel.as_posix(), group)
                        if item:
                            declarations.append(item)
                if parsed.get("dependency-groups"):
                    blockers.append("additional_dependency_groups_unresolved")
                continue
            for entry in parsed.get("package", []):
                distribution = _name(entry.get("name", ""))
                if distribution in _DISTRIBUTIONS:
                    locked.append({
                        "distribution": distribution, "version": entry.get("version"),
                        "path": rel.as_posix(), "source": entry.get("source"),
                        "resolution_markers": entry.get("resolution-markers", []),
                    })
        except (OSError, UnicodeError, ValueError, TypeError, AttributeError) as exc:
            diagnostics[rel.as_posix()] = type(exc).__name__
            blockers.append("dependency_parse_or_budget_boundary")

    root_runtime = [
        row for row in declarations
        if row["path"] == "pyproject.toml" and row["group"] == "runtime"
    ]
    pins = {row["exact_unconditional_version"] for row in root_runtime}
    version = next(iter(pins)) if len(pins) == 1 and None not in pins else None
    lock_by_name = {
        name: [row for row in locked if row["distribution"] == name]
        for name in _DISTRIBUTIONS
    }
    required = {"pydantic-ai-slim"} | {row["distribution"] for row in root_runtime}
    consistent = bool(version) and all(
        len(lock_by_name[name]) == 1
        and lock_by_name[name][0]["version"] == version
        and lock_by_name[name][0]["path"] == "uv.lock"
        and lock_by_name[name][0]["source"] == {"registry": _REGISTRY}
        and not lock_by_name[name][0]["resolution_markers"]
        for name in required
    )
    # Conflicting optional/alternate package versions are never hidden.
    if any(
        row["version"] != version or row["source"] != {"registry": _REGISTRY}
        or row["resolution_markers"] or row["path"] != "uv.lock"
        for row in locked
    ):
        consistent = False
    if scopes - {"."}:
        blockers.append("multiple_project_scopes_unresolved")
    if any(row["group"] != "runtime" for row in declarations):
        blockers.append("alternate_dependency_groups_unresolved")
    if not consistent:
        blockers.append("no_matching_unconditional_root_pin_and_lock")
    selected = version if not blockers else None
    return {
        "files": files, "declarations": declarations, "lock_entries": locked,
        "diagnostics": diagnostics, "project_scopes": sorted(scopes),
        "boundaries": sorted(set(blockers)),
        "declared_lock_version_candidate": selected,
        "selection": "root_pin_and_lock_candidate" if selected else "unresolved",
        "contract": dict(_CONTRACT_170) if selected == "1.70.0" else None,
        "installed_version": "not_verified",
        "runtime_compatibility": "not_verified",
    }


def constructor_shape(
    call: DirectCallSite, dependency: dict[str, Any] | None,
) -> str:
    """Classify explicit source argument shape under one reviewed SDK contract."""
    if not dependency or dependency.get("contract") != _CONTRACT_170:
        return "version_contract_unresolved"
    if call.binding_basis != "resolved_source_declaration" or call.expression is None:
        return "receiver_or_expression_unresolved"
    expression = call.expression
    if any(isinstance(arg, ast.Starred) for arg in expression.args) or any(
        kw.arg is None for kw in expression.keywords
    ):
        return "expanded_arguments_unresolved"
    keys = [kw.arg for kw in expression.keywords]
    if len(expression.args) > 1 or len(keys) != len(set(keys)):
        return "explicit_argument_shape_incompatible"
    if expression.args and "model" in keys:
        return "explicit_argument_shape_incompatible"
    if "mcp_servers" in keys:
        return "deprecated_keyword_semantics_unresolved"
    if any(key not in _KEYWORDS_170 for key in keys):
        return "explicit_argument_shape_incompatible"
    return "explicit_argument_shape_supported"
