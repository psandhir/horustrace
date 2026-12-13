"""Source-only dependency evidence and narrow version-qualified SDK contracts.

No target package import, dependency resolution, environment assumption, or
runtime compatibility proof. Lock entries and explicit declarations are
different evidence; only a compatible, unambiguous root declaration/lock is modeled.
"""
from __future__ import annotations

import ast
import hashlib
import re
import tomllib
from pathlib import Path
from typing import Any

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version

from horustrace.python_program import DirectCallSite, ScopedReceiverUse

_DISTRIBUTIONS = {"pydantic-ai", "pydantic-ai-slim"}
_EXACT = re.compile(r"^==\s*(\d+\.\d+\.\d+)\s*$")
_MAX_FILE_BYTES = 2_000_000
_REGISTRY = "https://pypi.org/simple"

# Upstream tag v1.70.0 resolves to this commit and blob; other exact versions
# are separately source-reviewed below.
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
    "tool_plain_registration": [1407, 1428],
}
_KEYWORDS_170 = frozenset({
    "model", "output_type", "instructions", "system_prompt", "deps_type",
    "name", "description", "model_settings", "retries", "validation_context",
    "output_retries", "tools", "builtin_tools", "prepare_tools",
    "prepare_output_tools", "toolsets", "defer_model_check", "end_strategy",
    "instrument", "metadata", "history_processors", "event_stream_handler",
    "tool_timeout", "max_concurrency",
})


# Each contract was checked against its own upstream source, not inferred
# from a neighboring release or the version range in a project manifest.
_CONTRACT_159 = {
    **_CONTRACT_170,
    "version": "1.59.0",
    "source_commit": "282e68d1489b84759c6f6a3732db4ca3f14c86a4",
    "blob_sha": "7ebfe7601fa1946ea52b629e983adc4c92ee3079",
    "constructor_signature": [236, 264],
    "constructor_deprecation_and_registration": [349, 392],
    "tool_signature": [1180, 1198],
    "tool_registration": [1251, 1272],
    "tool_plain_signature": [1296, 1314],
    "tool_plain_registration": [1365, 1386],
}
_CONTRACT_194 = {
    **_CONTRACT_170,
    "version": "1.94.0",
    "source_commit": "db68badd8234c1bf48bcb347d1f3b5269a9f22d4",
    "blob_sha": "3ddb005854c1b351ca2e36451ebe54fb5bc437a3",
    "constructor_signature": [297, 329],
    "constructor_deprecation_and_registration": [449, 523],
    "tool_signature": [2204, 2224],
    "tool_registration": [2288, 2312],
    "tool_plain_signature": [2339, 2359],
    "tool_plain_registration": [2422, 2446],
}
# Implementation signatures and registration bodies reviewed at exact upstream
# commits. These are narrow declaration/argument-shape contracts, not proof of
# successful runtime registration, tool availability, or effective authority.
def _contract(version, commit, blob, path, constructor, setup, tool, registration,
              plain, plain_registration):
    return {
        "version": version, "repository": "pydantic/pydantic-ai",
        "source_commit": commit, "blob_sha": blob, "path": path,
        "constructor_signature": constructor,
        "constructor_deprecation_and_registration": setup,
        "tool_signature": tool, "tool_registration": registration,
        "tool_plain_signature": plain, "tool_plain_registration": plain_registration,
    }


_LEGACY_PATH = "pydantic_ai_slim/pydantic_ai/agent.py"
_MODERN_PATH = _CONTRACT_170["path"]
_CONTRACTS = {
    "0.0.12": _contract("0.0.12", "98681d7a8ae82a92a28c9bad343adc96ce410ad1",
        "30199ae4af3827dda8c38ccb92cf4add96b3dcbf", _LEGACY_PATH,
        [92, 106], [133, 157], [513, 520], [558, 571], [585, 592], [630, 640]),
    "0.0.18": _contract("0.0.18", "6d210c2dc167c4ff0afa3874e8e13872eacd5ad7",
        "6966a655213d9ba9c4c00afa90e8e8f5861bca37", _LEGACY_PATH,
        [120, 136], [166, 192], [779, 786], [824, 837], [851, 858], [896, 906]),
    "1.31.0": _contract("1.31.0", "ad6e79957a99de859cb793398b73631d4bae980b",
        "19edb4a6193e3f15e03c78af2f94fd0e442f073c", _MODERN_PATH,
        [212, 236], [290, 342], [1037, 1053], [1107, 1125], [1148, 1164], [1216, 1234]),
    "1.55.0": _contract("1.55.0", "282b30ea07cdd60103d53598ff50ff48340fe9a8",
        "5bf780dfdddf444021ffa6d200ecab8b2ea1edb6", _MODERN_PATH,
        [236, 263], [335, 392], [1171, 1188], [1244, 1263], [1287, 1304], [1358, 1377]),
    "1.69.0": {**_CONTRACT_170, "version": "1.69.0",
        "source_commit": "529c049534d7e7e9fa9715bfbc61c14c549c093e"},
    "1.77.0": _contract("1.77.0", "a282bcade2c2a75847806bbba9cf511dd0623019",
        "18c1651dac6844e0df9a554009146d689d70d392", _MODERN_PATH,
        [280, 309], [389, 468], [1981, 2000], [2064, 2085], [2111, 2130], [2193, 2214]),
    "2.0.0": _contract("2.0.0", "e19e18065a13be0490483ad3c5601d232af8185b",
        "39b13a070860b00254739d51db84dfd00673fe2c", _MODERN_PATH,
        [322, 343], [459, 485], [2064, 2084], [2152, 2173], [2200, 2220], [2287, 2308]),
    "2.7.0": _contract("2.7.0", "e6ff64409f74124de581068be644a3dbf8999e7d",
        "4287998186d856b773a0084b3c57b303453666f1", _MODERN_PATH,
        [323, 344], [460, 487], [2100, 2120], [2188, 2209], [2236, 2256], [2323, 2344]),
    "2.5.0": _contract("2.5.0", "7ab3bff5e09ae950992a714f00b49c7a8e700054",
        "5580a769a188610567ced3e07914560c94f8833e", _MODERN_PATH,
        [322, 343], [411, 485], [2065, 2085], [2152, 2174], [2201, 2221], [2287, 2309]),
    "2.5.1": _contract("2.5.1", "8fb1144e529cdb10caca121b68c9de687eab77be",
        "5580a769a188610567ced3e07914560c94f8833e", _MODERN_PATH,
        [322, 343], [411, 485], [2065, 2085], [2152, 2174], [2201, 2221], [2287, 2309]),
    "1.59.0": _CONTRACT_159, "1.70.0": _CONTRACT_170, "1.94.0": _CONTRACT_194,
}
_LEGACY_KEYWORDS = frozenset({
    "model", "result_type", "system_prompt", "deps_type", "name", "retries",
    "result_tool_name", "result_tool_description", "result_retries", "tools",
    "defer_model_check",
})
_KEYWORDS_25 = frozenset({
    "model", "output_type", "instructions", "system_prompt", "deps_type", "name",
    "description", "model_settings", "retries", "validation_context", "tools",
    "toolsets", "defer_model_check", "end_strategy", "metadata", "tool_timeout",
    "max_concurrency", "capabilities",
})
_CONSTRUCTOR_KEYWORDS = {
    "0.0.12": _LEGACY_KEYWORDS,
    "0.0.18": _LEGACY_KEYWORDS | {"model_settings", "end_strategy"},
    "1.31.0": _KEYWORDS_170 - {"description", "metadata", "tool_timeout", "max_concurrency"},
    "1.55.0": _KEYWORDS_170 - {"description"},
    "1.69.0": _KEYWORDS_170,
    "1.77.0": _KEYWORDS_170 | {"capabilities"},
    "2.0.0": _KEYWORDS_25,
    "2.7.0": _KEYWORDS_25,
    "2.5.0": _KEYWORDS_25,
    "2.5.1": _KEYWORDS_25,
    "1.59.0": _KEYWORDS_170 - {"description"},
    "1.70.0": _KEYWORDS_170,
    "1.94.0": _KEYWORDS_170 | {"tool_retries", "capabilities"},
}
_TOOL_COMMON = frozenset({
    "name", "description", "retries", "prepare", "docstring_format",
    "require_parameter_descriptions", "schema_generator", "strict", "sequential",
    "requires_approval", "metadata", "timeout",
})
_TOOL_KEYWORDS = {
    "0.0.12": frozenset({"retries", "prepare"}),
    "0.0.18": frozenset({"retries", "prepare"}),
    "1.31.0": _TOOL_COMMON - {"timeout"},
    "1.55.0": _TOOL_COMMON,
    "1.69.0": _TOOL_COMMON | {"args_validator"},
    "1.77.0": _TOOL_COMMON | {"args_validator", "defer_loading"},
    "2.0.0": _TOOL_COMMON | {"args_validator", "defer_loading", "include_return_schema"},
    "2.7.0": _TOOL_COMMON | {"args_validator", "defer_loading", "include_return_schema"},
    "2.5.0": _TOOL_COMMON | {"args_validator", "defer_loading", "include_return_schema"},
    "2.5.1": _TOOL_COMMON | {"args_validator", "defer_loading", "include_return_schema"},
    "1.59.0": _TOOL_COMMON,
    "1.70.0": _TOOL_COMMON | {"args_validator"},
    "1.94.0": _TOOL_COMMON | {"args_validator", "defer_loading", "include_return_schema"},
}


def _name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _requirement(value: str, path: str, group: str) -> dict[str, Any] | None:
    requirement = Requirement(value)
    distribution = _name(requirement.name)
    if distribution not in _DISTRIBUTIONS:
        return None
    spec = str(requirement.specifier)
    exact = _EXACT.fullmatch(spec)
    return {
        "distribution": distribution, "declaration": value, "path": path,
        "group": group, "specifier": spec, "extras": sorted(requirement.extras),
        "marker": str(requirement.marker) if requirement.marker else None,
        "url": requirement.url,
        "exact_unconditional_version": (
            exact[1] if exact and not requirement.marker and not requirement.url else None
        ),
    }


def sdk_dependency_evidence(root: Path, approved_paths: list[Path]) -> dict[str, Any]:
    """Read tracked dependency files only; keep project scopes and raw evidence.

    Deliberately narrow support: PEP 621 runtime/optional dependency lists,
    direct PEP 735 dependency groups, requirements*.txt and uv.lock.
    Other managers and requirement directives
    are surfaced as boundaries; never assume a lock reflects the environment.
    """
    root = root.resolve()
    files: list[dict[str, Any]] = []
    raw_file_evidence: list[dict[str, Any]] = []
    declarations: list[dict[str, Any]] = []
    locked: list[dict[str, Any]] = []
    blockers: list[str] = []
    diagnostics: dict[str, str] = {}
    scopes: set[str] = set()
    root_name = None
    root_lock_entries: list[dict[str, Any]] = []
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
            digest = hashlib.sha256(raw).hexdigest()
            # The pinned corpus contains BOM-qualified UTF-16 LE requirements.
            # Keep TOML/lock decoding strict UTF-8; never guess an encoding.
            # Exclude the overlapping UTF-32 LE BOM before decoding.
            utf16le = (requirements and raw.startswith(b"\xff\xfe")
                       and not raw.startswith(b"\xff\xfe\x00\x00"))
            encoding = "utf16le_bom" if utf16le else "utf8"
            raw_record = {
                "path": rel.as_posix(), "sha256": digest, "bytes": len(raw),
                "decode_status": encoding + "_decoded",
            }
            raw_file_evidence.append(raw_record)
            try:
                # Decode the complete byte sequence so exception offsets remain
                # raw-file coordinates; remove exactly the leading BOM.
                data = raw.decode("utf-16-le")[1:] if utf16le else raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raw_record.update(
                    decode_status=encoding + "_decode_failed",
                    error_start=exc.start, error_end=exc.end,
                    error_reason=exc.reason,
                )
                raise
            files.append({
                "path": rel.as_posix(), "scope": scope, "sha256": digest,
            })
            if requirements:
                for number, line in enumerate(data.splitlines(), 1):
                    value = line.split("#", 1)[0].strip()
                    if not value:
                        continue
                    if value.startswith("-") or "\\" in value:
                        blockers.append("requirements_directive_or_continuation")
                        continue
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
                        "environments", "conflicts", "dependency-metadata",
                    ))
                ):
                    blockers.append("dynamic_or_overridden_project_dependencies")
                if rel.as_posix() == "pyproject.toml":
                    root_name = _name(project.get("name", ""))
                groups = {"runtime": project.get("dependencies", [])}
                groups.update({
                    "optional:" + key: value
                    for key, value in project.get("optional-dependencies", {}).items()
                })
                groups.update({
                    "dependency-group:" + key: value
                    for key, value in parsed.get("dependency-groups", {}).items()
                })
                for group, values in groups.items():
                    if not isinstance(values, list):
                        raise TypeError("unsupported_dependency_group")
                    for value in values:
                        if not isinstance(value, str):
                            raise TypeError("unsupported_dependency_declaration")
                        item = _requirement(value, rel.as_posix(), group)
                        if item:
                            declarations.append(item)
                continue
            for entry in parsed.get("package", []):
                if rel.as_posix() == "uv.lock" and entry.get("source") in (
                    {"editable": "."}, {"virtual": "."},
                ):
                    root_lock_entries.append(entry)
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
    versions = {row["version"] for row in locked if isinstance(row["version"], str)}
    version = next(iter(versions)) if len(versions) == 1 else None
    lock_by_name = {
        name: [row for row in locked if row["distribution"] == name]
        for name in _DISTRIBUTIONS
    }
    required = {"pydantic-ai-slim"} | {row["distribution"] for row in declarations}
    consistent = bool(version and root_runtime) and all(
        len(lock_by_name[name]) == 1 for name in required
    ) and all(len(rows) <= 1 for rows in lock_by_name.values())
    if any(
        row["version"] != version or row["source"] != {"registry": _REGISTRY}
        or row["resolution_markers"] or row["path"] != "uv.lock"
        for row in locked
    ):
        consistent = False
    # Parse and compare with PEP 508/440; never resolve a dependency or
    # evaluate environment markers against the scanner's own environment.
    try:
        if version is not None and any(
            row["url"] or row["marker"] or not row["specifier"]
            or not SpecifierSet(row["specifier"]).contains(Version(version))
            for row in declarations
        ):
            consistent = False
        if not _root_lock_agrees(root_name, root_lock_entries, root_runtime):
            blockers.append("root_lock_metadata_unresolved")
    except (ValueError, TypeError, AttributeError, KeyError):
        blockers.append("dependency_consistency_parse_boundary")
    if scopes - {"."}:
        blockers.append("multiple_project_scopes_unresolved")
    if any(row["group"] == "requirements" for row in declarations):
        blockers.append("alternate_requirements_scope_unresolved")
    if not consistent:
        blockers.append("no_matching_unconditional_root_declaration_and_lock")
    selected = version if not blockers else None
    return {
        "files": files, "raw_file_evidence": raw_file_evidence,
        "declarations": declarations, "lock_entries": locked,
        "diagnostics": diagnostics, "project_scopes": sorted(scopes),
        "boundaries": sorted(set(blockers)),
        "declared_lock_version_candidate": selected,
        "selection": "root_declaration_and_lock_candidate" if selected else "unresolved",
        "contract": dict(_CONTRACTS[selected]) if selected in _CONTRACTS else None,
        "installed_version": "not_verified",
        "runtime_compatibility": "not_verified",
    }


def _root_lock_agrees(
    root_name: str | None, entries: list[dict[str, Any]], runtime: list[dict[str, Any]],
) -> bool:
    """Reject detached/stale root SDK metadata, even if package versions agree."""
    if not root_name or len(entries) != 1 or _name(entries[0]["name"]) != root_name:
        return False
    root = entries[0]
    declared = {
        (row["distribution"], frozenset(_name(extra) for extra in row["extras"]),
         SpecifierSet(row["specifier"]))
        for row in runtime
    }
    metadata = root.get("metadata", {}).get("requires-dist", [])
    locked = {
        (_name(row["name"]), frozenset(_name(extra) for extra in row.get("extras", [])),
         SpecifierSet(row.get("specifier", "")))
        for row in metadata
        if _name(row["name"]) in _DISTRIBUTIONS
        and not row.get("marker") and not row.get("url")
    }
    direct = {
        _name(row["name"]) for row in root.get("dependencies", [])
        if not row.get("marker")
    }
    return bool(declared) and declared == locked and all(
        name in direct for name, _, _ in declared
    )


def _reviewed_version(dependency: dict[str, Any] | None) -> str | None:
    if not dependency:
        return None
    version = dependency.get("declared_lock_version_candidate")
    if (
        isinstance(version, str) and version in _CONTRACTS
        and dependency.get("contract") == _CONTRACTS[version]
        and not dependency.get("boundaries")
    ):
        return version
    return None


def constructor_shape(
    call: DirectCallSite, dependency: dict[str, Any] | None,
) -> str:
    """Classify explicit source argument shape under one reviewed SDK contract."""
    version = _reviewed_version(dependency)
    if version is None:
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
    if "mcp_servers" in keys and version.startswith("1."):
        return "deprecated_keyword_semantics_unresolved"
    if any(key not in _CONSTRUCTOR_KEYWORDS[version] for key in keys):
        return "explicit_argument_shape_incompatible"
    return "explicit_argument_shape_supported"


def registration_contract(
    use: ScopedReceiverUse, dependency: dict[str, Any] | None,
) -> dict[str, Any]:
    """Recognize explicit registration shapes, never infer effective authority."""
    version = _reviewed_version(dependency)
    result: dict[str, Any] = {
        "version": version, "argument_shape": "version_contract_unresolved",
        "controls": {}, "callable_semantics": "unresolved",
        "availability": "unresolved", "authority": "unresolved",
    }
    if version is None:
        return result
    if constructor_shape(use.allocation, dependency) != "explicit_argument_shape_supported":
        result["argument_shape"] = "owner_constructor_shape_unresolved"
        return result
    expression = use.registration_expression
    if use.member not in {"tool", "tool_plain"} or expression is None:
        result["argument_shape"] = "registration_expression_unresolved"
        return result
    result["takes_context"] = use.member == "tool"
    result["source_lines"] = _CONTRACTS[version][use.member + "_registration"]
    if use.registration_form == "bare_decorator" and isinstance(expression, ast.Attribute):
        result["argument_shape"] = "explicit_registration_shape_supported"
    elif isinstance(expression, ast.Call):
        keys = [keyword.arg for keyword in expression.keywords]
        if any(isinstance(arg, ast.Starred) for arg in expression.args) or None in keys:
            result["argument_shape"] = "expanded_registration_arguments_unresolved"
            return result
        if len(keys) != len(set(keys)) or any(key not in _TOOL_KEYWORDS[version] for key in keys):
            result["argument_shape"] = "explicit_registration_shape_incompatible"
            return result
        if len(expression.args) != 1:
            result["argument_shape"] = "decorator_application_or_callable_unresolved"
            return result
        if isinstance(expression.args[0], ast.Constant) and expression.args[0].value is None:
            result["argument_shape"] = "decorator_factory_not_registration"
            return result
        result["argument_shape"] = "explicit_registration_shape_supported"
        for keyword in expression.keywords:
            if keyword.arg not in {
                "requires_approval", "prepare", "args_validator", "defer_loading", "sequential",
            }:
                continue
            value = keyword.value
            result["controls"][keyword.arg] = {
                "explicit": True,
                "literal": value.value if isinstance(value, ast.Constant)
                and (value.value is None or isinstance(value.value, bool)) else None,
                "expression": "literal" if isinstance(value, ast.Constant)
                and (value.value is None or isinstance(value.value, bool)) else "unresolved",
            }
    symbol = use.callable_definition
    if symbol is not None and isinstance(symbol.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        decorators = symbol.node.decorator_list
        result["callable_semantics"] = (
            "decorator_effects_unresolved"
            if any(decorator is not expression for decorator in decorators)
            else "source_callable_declaration_only"
        )
    return result
