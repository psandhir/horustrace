from __future__ import annotations

import ast
import json
import tempfile
import tomllib
from copy import deepcopy
from pathlib import Path

import yaml

from horustrace.adapters.adk_config import scan_adk_config, scan_adk_env
from horustrace.adapters.amazon_agentic import (
    AMAZON_AGENTIC_CONFIG_FILENAMES,
    scan_amazon_agentic_config_file,
    scan_amazon_agentic_python_file,
    scan_amazon_agentic_terraform_file,
    scan_amazon_cloudformation_file,
)
from horustrace.adapters.amazon_strands_typescript import (
    is_amazon_strands_typescript_file,
    scan_amazon_strands_typescript_file,
)
from horustrace.adapters.anthropic_managed_agents import (
    scan_anthropic_managed_agents_file,
)
from horustrace.adapters.anthropic_managed_agents_typescript import (
    is_anthropic_managed_agents_typescript_file,
    scan_anthropic_managed_agents_typescript_file,
)
from horustrace.adapters.claude_agent_sdk_typescript import (
    is_claude_agent_sdk_typescript_file,
    scan_claude_agent_sdk_typescript_file,
)
from horustrace.adapters.fast_agent_config import (
    FAST_AGENT_CONFIG_FILENAMES,
    scan_fast_agent_config,
)
from horustrace.adapters.github_copilot_sdk import scan_github_copilot_sdk_file
from horustrace.adapters.iac_identity import scan_terraform
from horustrace.adapters.manifest import MANIFEST_FILENAMES, ManifestError, scan_manifest
from horustrace.adapters.mcp_config import MCP_FILENAMES, scan_mcp_config
from horustrace.adapters.microsoft_365_agents_dotnet import (
    scan_microsoft_365_agents_dotnet_file,
)
from horustrace.adapters.microsoft_agent365 import (
    AGENT365_CONFIG_FILENAMES,
    scan_agent365_config,
)
from horustrace.adapters.microsoft_agent_framework_dotnet import scan_dotnet_file
from horustrace.adapters.microsoft_foundry import scan_foundry_config
from horustrace.adapters.registry import detect_python_frameworks, scan_python_file
from horustrace.adapters.repository_adk import enrich_repository_graph
from horustrace.adg import build_adg
from horustrace.adk_registry_mcp_config import correlate_adk_registry_mcp_config
from horustrace.adk_skill_semantics import enrich_adk_skill_authority
from horustrace.amazon_repository_authority import enrich_amazon_repository_authority
from horustrace.analysis import build_attack_paths
from horustrace.authority_source import (
    AuthoritySourceError,
    enrich_from_terraform_authority_source,
)
from horustrace.config import ScanConfig
from horustrace.config import apply as apply_config
from horustrace.coverage import add_diagnostic, diagnose_dynamic_constructs, diagnose_python
from horustrace.custom_mcp_lineage import enrich_custom_profile_mcp_bindings
from horustrace.destination_provenance import normalize_destination_resource_provenance
from horustrace.effective_authority import _agent_instance_key
from horustrace.entrypoint_provenance import annotate_flow_entrypoints
from horustrace.flow import analyze_repository_flows
from horustrace.heuristics import PRIVILEGED_CAPABILITIES
from horustrace.limits import (
    MAX_FILE_SIZE_BYTES,
    MAX_FILES_VISITED,
    MAX_NOTEBOOK_FILE_SIZE_BYTES,
    MAX_REPOSITORY_ENTRIES_VISITED,
    ScanLimitError,
    validate_json_safety,
    validate_yaml_safety,
)
from horustrace.llm_semantics import LLMSemanticConfig, enrich_llm_semantics
from horustrace.mcp_authority import reconstruct_mcp_authority
from horustrace.mcp_context import (
    reconstruct_mcp_context,
    resolve_fast_agent_mcp_references,
    resolve_imported_mcp_placeholders,
    resolve_local_stdio_implementations,
)
from horustrace.mcp_resolution import unresolved_mcp_summary
from horustrace.microsoft_repository_authority import (
    enrich_microsoft_repository_authority,
    parse_microsoft_authority_json,
)
from horustrace.models import (
    Agent,
    AgentReachability,
    EvidenceFact,
    FlowExecutionContext,
    FlowPath,
    Graph,
    Identity,
    InputSource,
    NetworkDestination,
    ResourceScope,
    ScanDiagnostic,
    SourceLocation,
    Tool,
)
from horustrace.notebook_identity import remap_notebook_instance_metadata
from horustrace.path_safety import canonical_root, is_within_root
from horustrace.pipeline_contract import PipelineCheckpoints
from horustrace.provenance import annotate, attach_findings, context
from horustrace.pydantic_identity import annotate_pydantic_source_identities
from horustrace.pydantic_repository import enrich_pydantic_repository_graph
from horustrace.rag_semantics import enrich_streamlit_rag_directory_semantics
from horustrace.realtime_session_semantics import enrich_public_realtime_mcp_authority
from horustrace.registry_config import (
    enrich_config_registry_agents,
    is_registry_config_filename,
)
from horustrace.repository_csharp_effect_semantics import (
    enrich_csharp_repository_tool_effects,
)
from horustrace.repository_effect_semantics import enrich_repository_tool_effects
from horustrace.repository_tool_semantics import enrich_indirect_tool_content_semantics
from horustrace.rules.builtin import evaluate
from horustrace.runtime_ingress import enrich_runtime_ingress_inputs
from horustrace.runtime_viability import annotate_runtime_viability
from horustrace.semantic_contract import set_source_context, tool_control_enforcing
from horustrace.semantic_trace import SemanticTrace
from horustrace.semantics import annotate_risk_semantics
from horustrace.skill_llm_semantics import enrich_skill_llm_semantics
from horustrace.skills import SKILL_FILENAME, bind_discovered_skills, scan_skill_file
from horustrace.source_context import classify_source_context, path_parts_match
from horustrace.source_provenance import annotate_tool_source_provenance
from horustrace.strands_repository import enrich_strands_repository_graph
from horustrace.suppressions import SUPPRESSION_FILENAMES, SuppressionError
from horustrace.suppressions import apply as apply_suppressions


class ScannerError(ValueError):
    """A scan could not continue safely."""

DEFAULT_IGNORES = {
    ".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__",
}
IGNORE_MARKERS = {".horustrace-ignore"}
SOURCE_FRAGMENT_DIRS = {"snippets", "snippets_py", "code_snippets"}

_FLOW_CLI_DIRS = {"cli", "command", "commands"}
_FLOW_SUPPORT_DIRS = {
    "ci",
    "cicd",
    "deploy",
    "deployment",
    "infra",
    "infrastructure",
    "migration",
    "migrations",
    "script",
    "scripts",
    "setup",
}
_NON_AGENT_FLOW_CONTEXTS = {
    FlowExecutionContext.CLI,
    FlowExecutionContext.TEST,
    FlowExecutionContext.EXAMPLE,
    FlowExecutionContext.TUTORIAL,
    FlowExecutionContext.NOTEBOOK,
    FlowExecutionContext.TEMPLATE_GENERATED,
    FlowExecutionContext.APPLICATION_SUPPORT,
}


def _annotate_authority_source_contexts(graph: Graph, root: Path) -> None:
    """Attach scan-root-relative context to agents and MCP inventory entries."""
    for agent in graph.agents:
        path = agent.location.path if agent.location is not None else None
        set_source_context(agent.metadata, classify_source_context(path, root=root))
    for server in [*graph.all_mcp_servers(), *graph.unresolved_mcp_references]:
        path = server.location.path if server.location is not None else None
        set_source_context(server.metadata, classify_source_context(path, root=root))


def _finding_source_context(graph: Graph, finding: object, root: Path) -> str:
    """Prefer the authority-bearing agent context over an incidental evidence path."""
    location = getattr(finding, "location", None)
    location_path = (
        location.path.resolve()
        if location is not None
        else None
    )
    agent_name = getattr(finding, "agent", None)
    candidates = [
        agent
        for agent in graph.agents
        if agent.name == agent_name
    ]

    if len(candidates) > 1 and location_path is not None:
        matched = []
        for agent in candidates:
            related_locations = [
                agent.location,
                *(tool.location for tool in agent.tools),
                *(server.location for server in agent.mcp_servers),
            ]
            if any(
                item is not None
                and item.path.resolve() == location_path
                for item in related_locations
            ):
                matched.append(agent)
        if len(matched) == 1:
            candidates = matched

    contexts = {
        str(agent.metadata.get("source_context") or "unknown")
        for agent in candidates
    }
    if len(contexts) == 1:
        return next(iter(contexts))

    return classify_source_context(
        location.path if location is not None else None,
        root=root,
    )


def _flow_function_paths(flow: FlowPath, root: Path) -> list[Path]:
    paths: list[Path] = []
    for step in flow.steps:
        if step.kind != "function" or step.location is None:
            continue
        path = step.location.path
        try:
            path = path.resolve().relative_to(root.resolve())
        except ValueError:
            pass
        paths.append(path)
    return paths


def _module_name_for_path(path: Path, root: Path) -> str:
    try:
        relative = path.resolve().relative_to(root.resolve()).with_suffix("")
    except ValueError:
        relative = Path(path.stem)
    parts = list(relative.parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]

    def _name(value: ast.AST) -> bool:
        return isinstance(value, ast.Name) and value.id == "__name__"

    def _main(value: ast.AST) -> bool:
        return isinstance(value, ast.Constant) and value.value == "__main__"

    return (_name(left) and _main(right)) or (_main(left) and _name(right))


def _collect_main_guard_entrypoints(root: Path, python_paths: list[Path]) -> set[str]:
    entrypoints: set[str] = set()
    for path in python_paths:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        local_functions = {
            node.name
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        if not local_functions:
            continue
        module = _module_name_for_path(path, root)
        for node in tree.body:
            if not isinstance(node, ast.If) or not _is_main_guard(node):
                continue
            for descendant in ast.walk(node):
                if (
                    isinstance(descendant, ast.Call)
                    and isinstance(descendant.func, ast.Name)
                    and descendant.func.id in local_functions
                ):
                    name = descendant.func.id
                    entrypoints.add(f"{module}.{name}" if module else name)
    return entrypoints


def _collect_project_script_entrypoints(
    root: Path,
    candidates: list[Path],
) -> set[tuple[str, str]]:
    entrypoints: set[tuple[str, str]] = set()
    for path in candidates:
        if path.name != "pyproject.toml":
            continue
        try:
            if not is_within_root(path, canonical_root(root)):
                continue
            if path.stat().st_size > MAX_FILE_SIZE_BYTES:
                continue
            document = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            continue
        project = document.get("project")
        if not isinstance(project, dict):
            continue
        for section in ("scripts", "gui-scripts"):
            scripts = project.get(section)
            if not isinstance(scripts, dict):
                continue
            for target in scripts.values():
                if not isinstance(target, str) or ":" not in target:
                    continue
                module, function = (part.strip() for part in target.split(":", 1))
                function = function.split()[0]
                if (
                    module
                    and function
                    and all(part.isidentifier() for part in module.split("."))
                    and function.isidentifier()
                ):
                    entrypoints.add((module, function))
    return entrypoints


def _matches_project_script_entrypoint(
    function_key: str,
    entrypoints: set[tuple[str, str]],
) -> bool:
    for module, function in entrypoints:
        exact = f"{module}.{function}"
        if function_key == exact or function_key.endswith(f".{exact}"):
            return True
        # A package-level script target may lazily re-export a CLI-named function
        # from a submodule. Keep this fallback deliberately narrow to avoid treating
        # generic main functions anywhere in the package as proven CLI entrypoints.
        if (
            "." not in module
            and "cli" in function.lower()
            and function_key.endswith(f".{function}")
            and f".{module}." in f".{function_key}"
        ):
            return True
    return False


def _looks_like_test_path(path: Path) -> bool:
    name = path.name.lower()
    return (
        classify_source_context(path) == "test"
        or name in {"smoketest.py", "smoke_test.py", "integration_test.py"}
        or name.endswith("_test.py")
    )


def _classify_flow_execution_context(
    flow: FlowPath,
    root: Path,
    main_guard_entrypoints: set[str],
    project_script_entrypoints: set[tuple[str, str]],
) -> FlowExecutionContext:
    if flow.agent is not None:
        binding = flow.metadata.get("agent_binding")
        source_context = (
            binding.get("agent_source_context")
            if isinstance(binding, dict)
            else None
        )
        bound_contexts = {
            "test": FlowExecutionContext.TEST,
            "example": FlowExecutionContext.EXAMPLE,
            "tutorial": FlowExecutionContext.TUTORIAL,
            "notebook": FlowExecutionContext.NOTEBOOK,
            "template-generated": FlowExecutionContext.TEMPLATE_GENERATED,
        }
        if source_context in bound_contexts:
            flow.metadata["execution_context_basis"] = (
                "bound_agent_source_context"
            )
            return bound_contexts[source_context]
        return FlowExecutionContext.AGENT_TOOL

    paths = _flow_function_paths(flow, root)
    if not paths:
        return FlowExecutionContext.UNKNOWN

    if any(_looks_like_test_path(path) for path in paths):
        return FlowExecutionContext.TEST

    source_contexts = {classify_source_context(path) for path in paths}
    source_mapping = {
        "example": FlowExecutionContext.EXAMPLE,
        "tutorial": FlowExecutionContext.TUTORIAL,
        "notebook": FlowExecutionContext.NOTEBOOK,
        "template-generated": FlowExecutionContext.TEMPLATE_GENERATED,
    }
    for source_context, execution_context in source_mapping.items():
        if source_context in source_contexts:
            return execution_context

    call_chain = flow.metadata.get("call_chain")
    if isinstance(call_chain, list):
        for function_key in call_chain:
            if not isinstance(function_key, str):
                continue
            if function_key in main_guard_entrypoints:
                flow.metadata["execution_context_basis"] = "python_main_guard"
                return FlowExecutionContext.CLI
            if _matches_project_script_entrypoint(
                function_key,
                project_script_entrypoints,
            ):
                flow.metadata["execution_context_basis"] = "project_script_entrypoint"
                return FlowExecutionContext.CLI

    for path in paths:
        lowered_parts = {part.lower() for part in path.parts}
        name = path.name.lower()
        if (
            path_parts_match(lowered_parts, _FLOW_CLI_DIRS)
            or name == "__main__.py"
            or name == "cli.py"
            or name.endswith("_cli.py")
        ):
            return FlowExecutionContext.CLI

    for path in paths:
        lowered_parts = {part.lower() for part in path.parts}
        if path_parts_match(lowered_parts, _FLOW_SUPPORT_DIRS):
            return FlowExecutionContext.APPLICATION_SUPPORT

    return FlowExecutionContext.RUNTIME


def _classify_flow_agent_reachability(
    flow: FlowPath,
    graph: Graph,
) -> AgentReachability:
    if flow.agent is not None:
        binding = flow.metadata.get("agent_binding")
        basis = binding.get("basis") if isinstance(binding, dict) else None
        flow.metadata["agent_reachability_basis"] = (
            basis or "explicit_agent_binding"
        )
        return AgentReachability.PROVEN_AGENT_REACHABLE

    binding = flow.metadata.get("agent_binding")
    if isinstance(binding, dict) and str(binding.get("basis", "")).startswith(
        "ambiguous"
    ):
        flow.metadata["agent_reachability_basis"] = "ambiguous_agent_binding"
        return AgentReachability.UNKNOWN

    if (
        flow.execution_context in _NON_AGENT_FLOW_CONTEXTS
        and binding is None
    ):
        flow.metadata["agent_reachability_basis"] = (
            "non_agent_execution_context_without_tool_binding"
        )
        return AgentReachability.PROVEN_NON_AGENT

    flow.metadata["agent_reachability_basis"] = "no_agent_tool_binding_evidence"
    return AgentReachability.UNKNOWN


def _flow_has_attribution_gap(flow: FlowPath) -> bool:
    if flow.agent is not None:
        return False
    binding = flow.metadata.get("agent_binding")
    return (
        isinstance(binding, dict)
        and str(binding.get("basis", "")).startswith("ambiguous")
    )


def _annotate_flow_semantics(
    graph: Graph,
    root: Path,
    main_guard_entrypoints: set[str],
    project_script_entrypoints: set[tuple[str, str]],
) -> None:
    for flow in graph.flow_paths:
        flow.execution_context = _classify_flow_execution_context(
            flow,
            root,
            main_guard_entrypoints,
            project_script_entrypoints,
        )
        flow.agent_reachability = _classify_flow_agent_reachability(flow, graph)




def _enrich_web_ingress_inputs(
    graph: Graph,
    root: Path,
    python_paths: list[Path],
) -> None:
    """Attach source-proven untrusted web ingress to factory-built agents."""
    agents_by_factory: dict[tuple[str, str], list[Agent]] = {}
    for agent in graph.agents:
        factory = agent.metadata.get("factory_function")
        if not isinstance(factory, str) or not factory or agent.location is None:
            continue
        agents_by_factory.setdefault((agent.location.path.stem, factory), []).append(agent)

    if not agents_by_factory:
        return

    for path in python_paths:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue

        web_module = False
        imported_factories: dict[str, tuple[str, str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module == "fastapi" or module.startswith("fastapi."):
                    web_module = True
                module_leaf = module.split(".")[-1] if module else ""
                for alias in node.names:
                    key = (module_leaf, alias.name)
                    if key in agents_by_factory:
                        imported_factories[alias.asname or alias.name] = key
            elif isinstance(node, ast.Import) and any(
                alias.name == "fastapi" or alias.name.startswith("fastapi.")
                for alias in node.names
            ):
                web_module = True

        if not web_module or not imported_factories:
            continue

        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            params = {
                arg.arg
                for arg in (
                    list(fn.args.posonlyargs)
                    + list(fn.args.args)
                    + list(fn.args.kwonlyargs)
                )
            }
            created: dict[str, tuple[str, str]] = {}
            request_params: set[str] = set()
            invoked_vars: set[str] = set()

            for node in ast.walk(fn):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
                    call_name = node.value.func.id if isinstance(node.value.func, ast.Name) else None
                    if call_name in imported_factories:
                        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                        for target in targets:
                            if isinstance(target, ast.Name):
                                created[target.id] = imported_factories[call_name]

                if not isinstance(node, ast.Call):
                    continue

                call_leaf = (
                    node.func.id
                    if isinstance(node.func, ast.Name)
                    else node.func.attr
                    if isinstance(node.func, ast.Attribute)
                    else None
                )
                if call_leaf == "HumanMessage":
                    content_node = next(
                        (
                            keyword.value
                            for keyword in node.keywords
                            if keyword.arg == "content"
                        ),
                        node.args[0] if node.args else None,
                    )
                    if isinstance(content_node, ast.Name) and content_node.id in params:
                        request_params.add(content_node.id)

                if (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"invoke", "ainvoke", "stream", "astream"}
                    and isinstance(node.func.value, ast.Name)
                ):
                    invoked_vars.add(node.func.value.id)

            if not request_params:
                continue

            for variable in sorted(invoked_vars & set(created)):
                key = created[variable]
                candidates = agents_by_factory.get(key, [])
                if len(candidates) != 1:
                    continue
                agent = candidates[0]
                existing = {(item.name, item.kind, item.trust) for item in agent.inputs}
                for param in sorted(request_params):
                    input_name = f"{path.stem}.{fn.name}:{param}"
                    signature = (input_name, "web", "untrusted")
                    if signature in existing:
                        continue
                    agent.inputs.append(
                        InputSource(
                            name=input_name,
                            trust="untrusted",
                            kind="web",
                            location=SourceLocation(path, fn.lineno, fn.col_offset + 1),
                            metadata={
                                "basis": "web_factory_message_invoke",
                                "factory_function": key[1],
                                "factory_module": key[0],
                            },
                        )
                    )



_PYDANTIC_RUNTIME_METHODS = {
    "run",
    "run_sync",
    "run_stream",
    "run_stream_sync",
    "run_stream_events",
    "iter",
}


def _ast_dotted_name(node: ast.AST | None) -> str | None:
    if node is None:
        return None
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    return None


def _resolved_import_module(
    current_module: str,
    current_path: Path,
    node: ast.ImportFrom,
) -> str | None:
    if node.level == 0:
        return node.module or ""

    package_parts = current_module.split(".") if current_module else []
    if current_path.stem != "__init__" and package_parts:
        package_parts = package_parts[:-1]

    parents = node.level - 1
    if parents > len(package_parts):
        return None
    base = package_parts[: len(package_parts) - parents]
    if node.module:
        base.extend(part for part in node.module.split(".") if part)
    return ".".join(base)


def _enrich_cli_agent_run_inputs(
    graph: Graph,
    root: Path,
    python_paths: list[Path],
) -> None:
    """Attach CLI input only when repository source proves it reaches an imported Pydantic AI run call."""
    root_package = root.name if (root / "__init__.py").exists() else None

    def module_aliases(path: Path) -> tuple[str, ...]:
        module = _module_name_for_path(path, root)
        aliases: list[str] = []
        if module:
            aliases.append(module)
        if root_package:
            package_module = (
                root_package
                if not module
                else f"{root_package}.{module}"
            )
            if package_module not in aliases:
                aliases.append(package_module)
        return tuple(aliases)

    def preferred_module(path: Path) -> str:
        aliases = module_aliases(path)
        if root_package:
            package_prefix = f"{root_package}."
            package_alias = next(
                (
                    alias
                    for alias in aliases
                    if alias == root_package
                    or alias.startswith(package_prefix)
                ),
                None,
            )
            if package_alias:
                return package_alias
        return aliases[0] if aliases else ""

    module_paths: dict[str, Path] = {}
    for path in python_paths:
        for module in module_aliases(path):
            module_paths[module] = path

    agents_by_symbol: dict[tuple[str, str], list[Agent]] = {}
    for agent in graph.agents:
        if agent.metadata.get("framework") != "pydantic-ai" or agent.location is None:
            continue
        for module in module_aliases(agent.location.path):
            agents_by_symbol.setdefault((module, agent.name), []).append(agent)

    if not agents_by_symbol:
        return

    tree_cache: dict[Path, ast.AST | None] = {}

    def tree_for(path: Path) -> ast.AST | None:
        if path not in tree_cache:
            try:
                tree_cache[path] = ast.parse(
                    path.read_text(encoding="utf-8"),
                    filename=str(path),
                )
            except (OSError, UnicodeDecodeError, SyntaxError):
                tree_cache[path] = None
        return tree_cache[path]

    def resolve_symbol(
        module: str,
        symbol: str,
        seen: set[tuple[str, str]] | None = None,
    ) -> Agent | None:
        key = (module, symbol)
        seen = set() if seen is None else set(seen)
        if key in seen:
            return None
        seen.add(key)

        direct = agents_by_symbol.get(key, [])
        if len(direct) == 1:
            return direct[0]
        if len(direct) > 1:
            return None

        source_path = module_paths.get(module)
        if source_path is None:
            return None
        tree = tree_for(source_path)
        if tree is None:
            return None

        resolved: list[Agent] = []
        for node in getattr(tree, "body", []):
            if not isinstance(node, ast.ImportFrom):
                continue
            source_module = _resolved_import_module(module, source_path, node)
            if not source_module:
                continue
            for alias in node.names:
                local_name = alias.asname or alias.name
                if local_name != symbol:
                    continue
                candidate = resolve_symbol(
                    source_module,
                    alias.name,
                    seen,
                )
                if candidate is not None and all(
                    candidate is not existing for existing in resolved
                ):
                    resolved.append(candidate)
        return resolved[0] if len(resolved) == 1 else None

    for path in python_paths:
        tree = tree_for(path)
        if tree is None:
            continue
        current_module = preferred_module(path)

        imported_agents: dict[str, Agent] = {}
        click_modules: set[str] = set()
        click_prompts: set[str] = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "click":
                        click_modules.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom):
                source_module = _resolved_import_module(
                    current_module,
                    path,
                    node,
                )
                if source_module == "click":
                    for alias in node.names:
                        if alias.name == "prompt":
                            click_prompts.add(alias.asname or alias.name)
                if not source_module:
                    continue
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    candidate = resolve_symbol(source_module, alias.name)
                    if candidate is not None:
                        imported_agents[local_name] = candidate

        if not imported_agents:
            continue

        def expr_has_cli_input(
            node: ast.AST | None,
            tainted: set[str],
            click_prompt_names: frozenset[str] = frozenset(click_prompts),
            click_module_names: frozenset[str] = frozenset(click_modules),
        ) -> bool:
            if node is None:
                return False
            for child in ast.walk(node):
                if isinstance(child, ast.Name) and child.id in tainted:
                    return True
                if not isinstance(child, ast.Call):
                    continue
                if (
                    isinstance(child.func, ast.Name)
                    and (
                        child.func.id == "input"
                        or child.func.id in click_prompt_names
                    )
                ):
                    return True
                if isinstance(child.func, ast.Attribute):
                    receiver = _ast_dotted_name(child.func.value)
                    if (
                        receiver in click_module_names
                        and child.func.attr == "prompt"
                    ):
                        return True
            return False

        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue

            assignments = [
                node
                for node in ast.walk(fn)
                if isinstance(node, (ast.Assign, ast.AnnAssign))
                and node.value is not None
            ]
            tainted: set[str] = set()
            changed = True
            while changed:
                changed = False
                for assignment in assignments:
                    if not expr_has_cli_input(assignment.value, tainted):
                        continue
                    targets = (
                        assignment.targets
                        if isinstance(assignment, ast.Assign)
                        else [assignment.target]
                    )
                    for target in targets:
                        if isinstance(target, ast.Name) and target.id not in tainted:
                            tainted.add(target.id)
                            changed = True

            for call in (
                node for node in ast.walk(fn) if isinstance(node, ast.Call)
            ):
                if not isinstance(call.func, ast.Attribute):
                    continue
                if call.func.attr not in _PYDANTIC_RUNTIME_METHODS:
                    continue
                owner = _ast_dotted_name(call.func.value)
                if not owner or "." in owner:
                    continue
                agent = imported_agents.get(owner)
                if agent is None:
                    continue
                prompt = call.args[0] if call.args else next(
                    (
                        keyword.value
                        for keyword in call.keywords
                        if keyword.arg in {"user_prompt", "prompt", "input"}
                    ),
                    None,
                )
                if not expr_has_cli_input(prompt, tainted):
                    continue

                input_name = f"{path.stem}.{fn.name}:cli-input"
                if any(
                    item.name == input_name
                    and item.metadata.get("basis")
                    == "repository_pydantic_cli_input_to_run"
                    for item in agent.inputs
                ):
                    continue
                agent.inputs.append(
                    InputSource(
                        name=input_name,
                        trust="untrusted",
                        kind="user",
                        location=SourceLocation(
                            path,
                            getattr(call, "lineno", 1) or 1,
                            (getattr(call, "col_offset", 0) or 0) + 1,
                        ),
                        metadata={
                            "basis": "repository_pydantic_cli_input_to_run",
                            "runtime_invocation_proven": True,
                            "runtime_method": call.func.attr,
                            "source_module": current_module,
                        },
                    )
                )


def _enrich_streamlit_agent_run_inputs(
    graph: Graph,
    root: Path,
    python_paths: list[Path],
) -> None:
    """Attach Streamlit chat input when source proves it reaches an imported Pydantic AI run call.

    The proof may cross repository-local helper functions, but it remains bounded
    to explicit positional/keyword argument passing and assignments. Merely
    importing Streamlit or an agent is not enough.
    """
    root_package = root.name if (root / "__init__.py").exists() else None

    def module_aliases(path: Path) -> tuple[str, ...]:
        module = _module_name_for_path(path, root)
        aliases: list[str] = []
        if module:
            aliases.append(module)
        if root_package:
            package_module = root_package if not module else f"{root_package}.{module}"
            if package_module not in aliases:
                aliases.append(package_module)
        return tuple(aliases)

    def preferred_module(path: Path) -> str:
        aliases = module_aliases(path)
        if root_package:
            prefix = f"{root_package}."
            package_alias = next(
                (
                    alias
                    for alias in aliases
                    if alias == root_package or alias.startswith(prefix)
                ),
                None,
            )
            if package_alias:
                return package_alias
        return aliases[0] if aliases else ""

    module_paths: dict[str, Path] = {}
    for path in python_paths:
        for module in module_aliases(path):
            module_paths[module] = path

    agents_by_symbol: dict[tuple[str, str], list[Agent]] = {}
    for agent in graph.agents:
        if agent.metadata.get("framework") != "pydantic-ai" or agent.location is None:
            continue
        for module in module_aliases(agent.location.path):
            agents_by_symbol.setdefault((module, agent.name), []).append(agent)
    if not agents_by_symbol:
        return

    tree_cache: dict[Path, ast.AST | None] = {}

    def tree_for(path: Path) -> ast.AST | None:
        if path not in tree_cache:
            try:
                tree_cache[path] = ast.parse(
                    path.read_text(encoding="utf-8"),
                    filename=str(path),
                )
            except (OSError, UnicodeDecodeError, SyntaxError):
                tree_cache[path] = None
        return tree_cache[path]

    def resolve_symbol(
        module: str,
        symbol: str,
        seen: set[tuple[str, str]] | None = None,
    ) -> Agent | None:
        key = (module, symbol)
        seen = set() if seen is None else set(seen)
        if key in seen:
            return None
        seen.add(key)

        direct = agents_by_symbol.get(key, [])
        if len(direct) == 1:
            return direct[0]
        if len(direct) > 1:
            return None

        source_path = module_paths.get(module)
        tree = tree_for(source_path) if source_path is not None else None
        if source_path is None or tree is None:
            return None

        resolved: list[Agent] = []
        for node in getattr(tree, "body", []):
            if not isinstance(node, ast.ImportFrom):
                continue
            source_module = _resolved_import_module(module, source_path, node)
            if not source_module:
                continue
            for alias in node.names:
                if (alias.asname or alias.name) != symbol:
                    continue
                candidate = resolve_symbol(source_module, alias.name, seen)
                if candidate is not None and all(
                    candidate is not existing for existing in resolved
                ):
                    resolved.append(candidate)
        return resolved[0] if len(resolved) == 1 else None

    for path in python_paths:
        tree = tree_for(path)
        if tree is None:
            continue
        current_module = preferred_module(path)

        imported_agents: dict[str, Agent] = {}
        streamlit_modules: set[str] = set()
        streamlit_chat_inputs: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "streamlit":
                        streamlit_modules.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom):
                source_module = _resolved_import_module(current_module, path, node)
                if source_module == "streamlit":
                    for alias in node.names:
                        if alias.name == "chat_input":
                            streamlit_chat_inputs.add(alias.asname or alias.name)
                if not source_module:
                    continue
                for alias in node.names:
                    local_name = alias.asname or alias.name
                    candidate = resolve_symbol(source_module, alias.name)
                    if candidate is not None:
                        imported_agents[local_name] = candidate

        if not imported_agents or not (streamlit_modules or streamlit_chat_inputs):
            continue

        functions = {
            node.name: node
            for node in getattr(tree, "body", [])
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        if not functions:
            continue

        params: dict[str, list[str]] = {
            name: [
                arg.arg
                for arg in [
                    *fn.args.posonlyargs,
                    *fn.args.args,
                    *fn.args.kwonlyargs,
                ]
            ]
            for name, fn in functions.items()
        }
        tainted: dict[str, set[str]] = {name: set() for name in functions}

        def expr_has_streamlit_input(
            node: ast.AST | None,
            names: set[str],
            streamlit_chat_input_names: frozenset[str] = frozenset(
                streamlit_chat_inputs
            ),
            streamlit_module_names: frozenset[str] = frozenset(
                streamlit_modules
            ),
        ) -> bool:
            if node is None:
                return False
            for child in ast.walk(node):
                if isinstance(child, ast.Name) and child.id in names:
                    return True
                if not isinstance(child, ast.Call):
                    continue
                if (
                    isinstance(child.func, ast.Name)
                    and child.func.id in streamlit_chat_input_names
                ):
                    return True
                if isinstance(child.func, ast.Attribute):
                    receiver = _ast_dotted_name(child.func.value)
                    if (
                        receiver in streamlit_module_names
                        and child.func.attr == "chat_input"
                    ):
                        return True
            return False

        # Fixed point over assignments and explicit local helper calls.
        for _ in range(12):
            changed = False
            for fn_name, fn_node in functions.items():
                names = tainted[fn_name]

                for node in ast.walk(fn_node):
                    value: ast.AST | None = None
                    targets: list[ast.AST] = []
                    if isinstance(node, ast.Assign):
                        value = node.value
                        targets = list(node.targets)
                    elif (
                        isinstance(node, ast.AnnAssign)
                        and node.value is not None
                    ) or isinstance(node, ast.NamedExpr):
                        value = node.value
                        targets = [node.target]
                    if value is not None and expr_has_streamlit_input(value, names):
                        for target in targets:
                            if isinstance(target, ast.Name) and target.id not in names:
                                names.add(target.id)
                                changed = True

                for call in (
                    node for node in ast.walk(fn_node) if isinstance(node, ast.Call)
                ):
                    if not isinstance(call.func, ast.Name):
                        continue
                    target_fn = functions.get(call.func.id)
                    if target_fn is None:
                        continue
                    target_params = params[call.func.id]
                    for index, argument in enumerate(call.args):
                        if index >= len(target_params):
                            break
                        if (
                            expr_has_streamlit_input(argument, names)
                            and target_params[index] not in tainted[call.func.id]
                        ):
                            tainted[call.func.id].add(target_params[index])
                            changed = True
                    keyword_params = {
                        keyword.arg: keyword.value
                        for keyword in call.keywords
                        if keyword.arg
                    }
                    for param in target_params:
                        argument = keyword_params.get(param)
                        if (
                            argument is not None
                            and expr_has_streamlit_input(argument, names)
                            and param not in tainted[call.func.id]
                        ):
                            tainted[call.func.id].add(param)
                            changed = True
            if not changed:
                break

        for fn_name, fn_node in functions.items():
            names = tainted[fn_name]
            if not names:
                continue
            for call in (
                node for node in ast.walk(fn_node) if isinstance(node, ast.Call)
            ):
                if not isinstance(call.func, ast.Attribute):
                    continue
                if call.func.attr not in _PYDANTIC_RUNTIME_METHODS:
                    continue
                owner = _ast_dotted_name(call.func.value)
                if not owner or "." in owner:
                    continue
                agent = imported_agents.get(owner)
                if agent is None:
                    continue
                prompt = call.args[0] if call.args else next(
                    (
                        keyword.value
                        for keyword in call.keywords
                        if keyword.arg in {"user_prompt", "prompt", "input"}
                    ),
                    None,
                )
                if not expr_has_streamlit_input(prompt, names):
                    continue

                input_name = f"{path.stem}.{fn_name}:streamlit-input"
                basis = "repository_pydantic_streamlit_input_to_run"
                if any(
                    item.name == input_name
                    and item.metadata.get("basis") == basis
                    for item in agent.inputs
                ):
                    continue
                agent.inputs.append(
                    InputSource(
                        name=input_name,
                        trust="untrusted",
                        kind="web",
                        location=SourceLocation(
                            path,
                            getattr(call, "lineno", 1) or 1,
                            (getattr(call, "col_offset", 0) or 0) + 1,
                        ),
                        metadata={
                            "basis": basis,
                            "runtime_invocation_proven": True,
                            "runtime_method": call.func.attr,
                            "source_module": current_module,
                            "ingress_framework": "streamlit",
                        },
                    )
                )

def _is_source_fragment(path: Path) -> bool:
    return any(part.lower() in SOURCE_FRAGMENT_DIRS for part in path.parts)


def _is_microsoft_authority_json(path: Path) -> bool:
    return (
        path.name == "ToolingManifest.json"
        or path.name == "appsettings.json"
        or (
            path.name.startswith("appsettings.")
            and path.suffix.lower() == ".json"
        )
    )


def _is_supported_scan_candidate(path: Path) -> bool:
    return (
        path.suffix.lower() in {".py", ".ipynb", ".cs", ".tf", ".yaml", ".yml"}
        or path.name == SKILL_FILENAME
        or is_amazon_strands_typescript_file(path)
        or is_claude_agent_sdk_typescript_file(path)
        or is_anthropic_managed_agents_typescript_file(path)
        or path.name
        in (
            MCP_FILENAMES
            | MANIFEST_FILENAMES
            | SUPPRESSION_FILENAMES
            | FAST_AGENT_CONFIG_FILENAMES
            | AGENT365_CONFIG_FILENAMES
            | AMAZON_AGENTIC_CONFIG_FILENAMES
        )
        or _is_microsoft_authority_json(path)
        or path.name == ".env"
        or path.name.startswith(".env.")
    )


def _is_repository_candidate(path: Path) -> bool:
    # pyproject.toml is retained for console-script entrypoint provenance even
    # though it is not parsed as a primary security-analysis input.
    return (
        _is_supported_scan_candidate(path)
        or path.name == "pyproject.toml"
        or path.suffix.lower() == ".csproj"
        or is_registry_config_filename(path.name)
    )


def _ignored(path: Path, root: Path) -> bool:
    relative = path.relative_to(root)
    if any(part in DEFAULT_IGNORES for part in relative.parts):
        return True
    current = path.parent
    while current != root and root in current.parents:
        if any((current / marker).exists() for marker in IGNORE_MARKERS):
            return True
        current = current.parent
    return False


def _unreadable_path_diagnostic(
    graph: Graph,
    *,
    root: Path,
    path: Path,
    operation: str,
    exc: OSError | RuntimeError,
) -> None:
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError:
        relative = path.name
    graph.coverage.files_failed += 1
    add_diagnostic(
        graph.coverage,
        ScanDiagnostic(
            "unreadable_path",
            "Repository path could not be read; analysis continued with incomplete coverage.",
            SourceLocation(path),
            details={
                "path": relative or ".",
                "operation": operation,
                "exception_type": type(exc).__name__,
            },
        ),
    )


def _repository_candidates(root: Path, graph: Graph) -> list[Path]:
    """Walk a repository without letting irrelevant payload exhaust scan limits."""
    candidates: list[Path] = []
    stack = [root]
    containment_root = canonical_root(root)
    entries_visited = 0

    def add_candidate(candidate: Path) -> None:
        if not _is_repository_candidate(candidate):
            # Preserve historical coverage accounting even though irrelevant
            # payload no longer consumes the analysis-candidate safety budget.
            graph.coverage.files_considered += 1
            graph.coverage.files_skipped += 1
            return
        if len(candidates) >= MAX_FILES_VISITED:
            raise ScannerError(
                f"{root}: repository analysis exceeds the "
                f"{MAX_FILES_VISITED}-candidate safety limit"
            )
        candidates.append(candidate)

    while stack:
        directory = stack.pop()
        try:
            entries = sorted(directory.iterdir(), key=lambda item: item.name)
        except OSError as exc:
            _unreadable_path_diagnostic(
                graph,
                root=root,
                path=directory,
                operation="list_directory",
                exc=exc,
            )
            continue

        for candidate in entries:
            entries_visited += 1
            if entries_visited > MAX_REPOSITORY_ENTRIES_VISITED:
                raise ScannerError(
                    f"{root}: repository traversal exceeds the "
                    f"{MAX_REPOSITORY_ENTRIES_VISITED}-entry safety limit"
                )
            try:
                if candidate.is_symlink():
                    target = candidate.resolve(strict=True)
                    if not is_within_root(target, containment_root):
                        graph.coverage.files_skipped += 1
                        add_diagnostic(
                            graph.coverage,
                            ScanDiagnostic(
                                "unsupported_security_construct",
                                "Symlink resolves outside the scan root; analysis was skipped.",
                                SourceLocation(candidate),
                                incomplete=False,
                            ),
                        )
                        continue
                    if target.is_dir():
                        graph.coverage.files_skipped += 1
                        continue
                    if target.is_file() and not _ignored(candidate, root):
                        add_candidate(candidate)
                    continue

                if candidate.is_dir():
                    if not _ignored(candidate, root):
                        stack.append(candidate)
                    continue
                if candidate.is_file() and not _ignored(candidate, root):
                    add_candidate(candidate)
            except (OSError, RuntimeError) as exc:
                _unreadable_path_diagnostic(
                    graph,
                    root=root,
                    path=candidate,
                    operation="inspect_path",
                    exc=exc,
                )
    return candidates


def _merge(target: Graph, source: Graph, path: Path) -> None:
    annotate(source, path)
    # Manifest overlays must not alter another agent sharing the same source tool.
    for agent in source.agents:
        agent.tools = deepcopy(agent.tools)
    target.agents.extend(source.agents)
    target.workflow_nodes.extend(source.workflow_nodes)
    target.unbound_tools.extend(source.unbound_tools)
    target.unbound_skills.extend(source.unbound_skills)
    target.unbound_mcp_servers.extend(source.unbound_mcp_servers)
    target.identities.extend(source.identities)
    for diagnostic in source.coverage.diagnostics:
        add_diagnostic(target.coverage, diagnostic)


def _merge_tool(existing: Tool, incoming: Tool) -> None:
    existing.provenance.extend(f for f in incoming.provenance if f not in existing.provenance)
    existing.capabilities.update(incoming.capabilities)
    if existing.approval is not False:
        if incoming.approval is False:
            existing.approval = False
        elif incoming.approval is True:
            existing.approval = True
    existing.guardrails = existing.guardrails or incoming.guardrails
    if existing.kind == "generic" and incoming.kind != "generic":
        existing.kind = incoming.kind
        existing.location = incoming.location or existing.location
    if incoming.identity:
        existing.identity = incoming.identity
    existing.resources.extend(r for r in incoming.resources if r not in existing.resources)
    existing.destinations.extend(d for d in incoming.destinations if d not in existing.destinations)
    existing.metadata.update(incoming.metadata)


def _merge_identity(existing: Identity, incoming: Identity) -> None:
    existing.provenance.extend(f for f in incoming.provenance if f not in existing.provenance)
    existing.roles.update(incoming.roles)
    existing.permissions.update(incoming.permissions)
    existing.oauth_scopes.update(incoming.oauth_scopes)
    existing.resource_scope = incoming.resource_scope or existing.resource_scope
    existing.credential_source = incoming.credential_source or existing.credential_source
    existing.metadata.update(incoming.metadata)


def _consolidate_global_identities(graph: Graph) -> None:
    by_key: dict[tuple[str, str], Identity] = {}
    for identity in graph.identities:
        key = (identity.name, identity.provider)
        if key not in by_key:
            by_key[key] = identity
        else:
            _merge_identity(by_key[key], identity)
    graph.identities = list(by_key.values())


def _merge_agent(existing: Agent, incoming: Agent) -> None:
    # Keep a framework source location when policy was discovered first;
    # delegation aliases depend on the actual module/config filename.
    if (
        existing.location
        and existing.location.path.name in MANIFEST_FILENAMES
        and incoming.location
        and incoming.location.path.name not in MANIFEST_FILENAMES
    ):
        existing.location = incoming.location

    tool_by_name = {tool.name: tool for tool in existing.tools}
    for tool in incoming.tools:
        current = tool_by_name.get(tool.name)
        if current is None:
            existing.tools.append(tool)
            tool_by_name[tool.name] = tool
        else:
            _merge_tool(current, tool)

    skill_keys = {
        (
            skill.name,
            str(skill.location.path.resolve()) if skill.location else "",
        )
        for skill in existing.skills
    }
    for skill in incoming.skills:
        key = (
            skill.name,
            str(skill.location.path.resolve()) if skill.location else "",
        )
        if key not in skill_keys:
            existing.skills.append(skill)
            skill_keys.add(key)

    source_keys = {
        (s.name, s.classification, s.capability, s.selector)
        for s in existing.data_sources
    }
    for source in incoming.data_sources:
        key = (source.name, source.classification, source.capability, source.selector)
        if key not in source_keys:
            existing.data_sources.append(source)
            source_keys.add(key)

    input_keys = {(i.name, i.trust, i.kind) for i in existing.inputs}
    for item in incoming.inputs:
        key = (item.name, item.trust, item.kind)
        if key not in input_keys:
            existing.inputs.append(item)
            input_keys.add(key)

    server_names = {server.name for server in existing.mcp_servers}
    for server in incoming.mcp_servers:
        if server.name not in server_names:
            existing.mcp_servers.append(server)
            server_names.add(server.name)

    identity_by_name = {identity.name: identity for identity in existing.identities}
    for identity in incoming.identities:
        if identity.name in identity_by_name:
            _merge_identity(identity_by_name[identity.name], identity)
        else:
            existing.identities.append(identity)
            identity_by_name[identity.name] = identity

    existing.network.extend(d for d in incoming.network if d not in existing.network)
    # A manifest policy is authoritative when it declares any constraints.
    p = incoming.policy
    if (
        p.required_capabilities
        or p.denied_capabilities
        or p.required_skills
        or p.allowed_skills
        or p.denied_skills
        or p.allowed_resources
        or p.allowed_destinations
        or p.require_approval_for
        or p.max_privileged_capabilities is not None
        or p.authority is not None
    ):
        existing.policy = p
    existing.provenance.extend(
        fact for fact in incoming.provenance if fact not in existing.provenance
    )
    existing.metadata.update(incoming.metadata)


def _dedupe_strands_source_tool_projections(agent: Agent) -> None:
    """Join two parser views of the *same* Strands @tool source declaration.

    A framework adapter may emit kind=function, then the repository linker
    additionally emits kind=strands_tool_wrapper for the same decorated
    callable. Neither kind nor name alone is sufficient to prove identity.
    Require the same source-qualified function symbol, file and declaration
    line before combining observations. Keep different functions distinct.
    """
    if agent.metadata.get("framework") != "strands-agents":
        return

    def source_claim(tool: Tool) -> tuple[str, str, int] | None:
        metadata = tool.metadata
        if metadata.get("framework") != "strands-agents":
            return None
        symbol = metadata.get("source_function_key")
        path = metadata.get("source_path")
        line = metadata.get("source_line")
        if (
            not isinstance(symbol, str) or not symbol
            or not isinstance(path, str) or not path
            or type(line) is not int or line < 1
        ):
            return None
        if tool.location is not None and (
            str(tool.location.path) != path
            or tool.location.line != line
        ):
            return None
        return (symbol, path, line)

    distinct: list[Tool] = []
    for incoming in agent.tools:
        identity = source_claim(incoming)
        existing = next(
            (
                tool for tool in distinct
                if identity is not None
                and tool.name == incoming.name
                and source_claim(tool) == identity
                and {tool.kind, incoming.kind}
                == {"function", "strands_tool_wrapper"}
            ),
            None,
        )
        if existing is None:
            distinct.append(incoming)
            continue
        wrapper = (
            incoming if incoming.kind == "strands_tool_wrapper" else existing
        )
        wrapper_metadata = dict(wrapper.metadata)
        _merge_tool(existing, incoming)
        existing.kind = "strands_tool_wrapper"
        existing.metadata.update(wrapper_metadata)
        if existing.location is None:
            existing.location = incoming.location
    agent.tools = distinct


def _consolidate_agents(graph: Graph) -> None:
    """Merge declarations without conflating source-scoped agent instances.

    Repository manifests are logical-name overlays rather than source instances.
    Apply an unscoped manifest declaration to every matching source-scoped agent
    while keeping those source instances distinct.
    """
    by_key: dict[tuple[str, str | None], Agent] = {}
    overlays: list[Agent] = []

    for incoming in graph.agents:
        instance_key = incoming.metadata.get("instance_key")
        is_manifest_overlay = bool(
            not instance_key
            and incoming.location
            and incoming.location.path.name in MANIFEST_FILENAMES
        )
        if is_manifest_overlay:
            overlays.append(incoming)
            continue

        # Strands names such as "agent" are local variable labels, not
        # repository-global identities. A wrapper can construct a distinct
        # Strands Agent at each source location. Without this fallback, all
        # such agents with absent instance_key collapse into one object.
        #
        # This source key is internal to consolidation (not persisted in
        # exported metadata), so checkout-local absolute paths cannot leak
        # into portable semantic IDs. Same-source duplicates remain ambiguous.
        source_identity: str | None = None
        if (
            not instance_key
            and incoming.metadata.get("framework") == "strands-agents"
            and incoming.location is not None
            and incoming.location.line > 0
        ):
            source_identity = (
                f"source:{incoming.location.path.resolve().as_posix()}"
                f":{incoming.location.line}"
            )
        key = (
            incoming.name,
            str(instance_key) if instance_key else source_identity,
        )
        existing = by_key.get(key)
        if existing is None:
            by_key[key] = incoming
        else:
            _merge_agent(existing, incoming)

    for overlay in overlays:
        matches = [
            existing
            for (name, _instance_key), existing in by_key.items()
            if name == overlay.name
        ]
        if not matches:
            by_key[(overlay.name, None)] = overlay
            continue
        for existing in matches:
            _merge_agent(existing, deepcopy(overlay))

    graph.agents = list(by_key.values())
    for agent in graph.agents:
        _dedupe_strands_source_tool_projections(agent)


def _propagate_adk_delegation(graph: Graph) -> None:
    """Project source-backed ADK reachability without crossing agent instances.

    Names are not identities. Repeated agent names across entrypoints must not
    influence child capability/resource projection or graph traversal.
    """
    names: dict[str, list[Agent]] = {}
    aliases: dict[str, list[Agent]] = {}

    def register(index: dict[str, list[Agent]], label: str, agent: Agent) -> None:
        if label and all(item is not agent for item in index.get(label, [])):
            index.setdefault(label, []).append(agent)

    for agent in graph.agents:
        register(names, agent.name, agent)
        # An imported ADK AgentTool can reference the Python constructor alias
        # rather than the runtime Agent.name. Preserve that exact source alias
        # without guessing from a shared runtime name or module stem.
        if agent.metadata.get("framework") == "google-adk":
            source_alias = agent.metadata.get("source_alias")
            if isinstance(source_alias, str):
                register(aliases, source_alias, agent)
        if agent.location:
            source = agent.location.path
            labels = {source.stem, source.parent.name, str(source.resolve())}
            labels.update(
                f"{label}_agent" for label in list(labels) if label and label != "."
            )
            for label in labels:
                register(aliases, label, agent)

    children: dict[int, list[Agent]] = {id(agent): [] for agent in graph.agents}
    for parent in graph.agents:
        for raw in parent.metadata.get("delegates_to") or []:
            target = str(raw)
            scoped_tools = [
                tool for tool in parent.tools
                if tool.metadata.get("delegate_target") == target
                and type(tool.metadata.get("delegate_target_source_line")) is int
                and tool.location is not None
            ]
            matched: list[Agent] = []
            if scoped_tools:
                for tool in scoped_tools:
                    line = tool.metadata["delegate_target_source_line"]
                    candidates = [
                        agent for agent in names.get(target, [])
                        if agent.location is not None
                        and agent.location.path.resolve() == tool.location.path.resolve()
                        and agent.location.line == line
                    ]
                    if len(candidates) == 1:
                        matched.extend(candidates)
                    else:
                        add_diagnostic(graph.coverage, ScanDiagnostic(
                            "unresolved_delegation",
                            "Source-bound delegated agent constructor is ambiguous or absent.",
                            tool.location,
                        ))
            else:
                candidates = names.get(target, [])
                if not candidates:
                    candidates = aliases.get(target, [])
                if not candidates:
                    base = target.removesuffix("_agent")
                    candidates = aliases.get(base, []) or aliases.get(f"{base}_agent", [])
                if len(candidates) != 1:
                    # Several ADK constructors can share a runtime Agent.name:
                    # a local A2A server Agent plus an imported RemoteA2aAgent
                    # proxy is a common example. The parent's exact AgentTool
                    # argument still supplies the Python source alias. Bind
                    # only if that alias selects exactly one same-name child.
                    explicit_tool_aliases = {
                        raw_alias
                        for tool in parent.tools
                        if tool.kind == "adk_agent_tool"
                        and isinstance(
                            raw_alias := tool.metadata.get("delegate_target"), str
                        )
                        and raw_alias
                    }
                    source_bound = [
                        child for child in candidates
                        if child.metadata.get("source_alias") in explicit_tool_aliases
                    ]
                    if len(source_bound) == 1:
                        candidates = source_bound
                if len(candidates) == 1:
                    matched.extend(candidates)
                else:
                    add_diagnostic(graph.coverage, ScanDiagnostic(
                        "unresolved_delegation",
                        "Delegated agent cannot be resolved to a unique source instance.",
                        parent.location,
                    ))
            for child in matched:
                if child is not parent and all(
                    existing is not child for existing in children[id(parent)]
                ):
                    children[id(parent)].append(child)

    authority = {
        id(agent): (
            set(agent.capabilities),
            agent.effective_resources,
            agent.effective_destinations,
            context(agent),
            list(agent.tools),
        )
        for agent in graph.agents
    }
    for parent in graph.agents:
        for child in children[id(parent)]:
            provenance = [
                EvidenceFact(parent.name, f"delegates_to={child.name}", "inferred", parent.location)
            ]
            capabilities = {"agent.delegate"}
            resources: list[ResourceScope] = []
            destinations: list[NetworkDestination] = []
            privileged_tools: list[Tool] = []
            network_outbound_tools: list[Tool] = []
            pending = [child]
            visited = {id(parent)}
            while pending:
                reachable = pending.pop()
                key = id(reachable)
                if key in visited:
                    continue
                visited.add(key)
                caps, scopes, targets, original_facts, original_tools = authority[key]
                for original_tool in original_tools:
                    if (
                        original_tool.capabilities & PRIVILEGED_CAPABILITIES
                        and original_tool not in privileged_tools
                    ):
                        privileged_tools.append(original_tool)
                    if (
                        "network.external" in original_tool.capabilities
                        and original_tool not in network_outbound_tools
                    ):
                        network_outbound_tools.append(original_tool)
                provenance.extend(
                    fact for fact in original_facts if fact not in provenance
                )
                capabilities.update(caps)
                if children[key]:
                    capabilities.add("agent.delegate")
                for scope in scopes:
                    copied = ResourceScope(
                        kind=scope.kind,
                        selector=scope.selector,
                        access=set(scope.access),
                        classification=scope.classification,
                        location=scope.location,
                        metadata={**scope.metadata, "via_agent": reachable.name},
                        provenance=list(scope.provenance),
                    )
                    if copied not in resources:
                        resources.append(copied)
                for destination in targets:
                    copied = NetworkDestination(
                        target=destination.target,
                        direction=destination.direction,
                        restricted=destination.restricted,
                        location=destination.location,
                        metadata={**destination.metadata, "via_agent": reachable.name},
                        provenance=list(destination.provenance),
                    )
                    if copied not in destinations:
                        destinations.append(copied)
                pending.extend(children[key])
            delegated_approval = (
                True
                if privileged_tools
                and all(tool.approval is True for tool in privileged_tools)
                else None
            )
            constrained_scopes = {
                "fixed_managed_service",
                "fixed_provider_network",
                "operator_configured_destination",
                "explicit_destination",
            }
            network_scopes = {
                str(tool.metadata.get("network_scope") or "")
                for tool in network_outbound_tools
            }
            network_bounded = bool(network_outbound_tools) and all(
                scope in constrained_scopes for scope in network_scopes
            )
            network_scope = "inherited"
            if network_bounded:
                network_scope = (
                    next(iter(network_scopes))
                    if len(network_scopes) == 1 else "explicit_destination"
                )
            parent.tools.append(Tool(
                name=f"delegate:{child.name}",
                kind="delegated_agent",
                capabilities=capabilities,
                approval=delegated_approval,
                guardrails=tool_control_enforcing(child.metadata),
                resources=resources,
                destinations=destinations,
                location=parent.location,
                provenance=provenance,
                metadata={
                    "framework": parent.metadata.get("framework", "generic"),
                    "delegate_target": child.name,
                    "delegate_target_instance_key": _agent_instance_key(child),
                    "authority_binding": "delegation_projection",
                    "authority_binding_basis": "adk_delegates_to",
                    "transitive": True,
                    "approval_inherited": delegated_approval is True,
                    "network_scope": network_scope,
                },
            ))


def _propagate_pydantic_delegation(graph: Graph) -> None:
    """Project source-proven Pydantic Agent.run delegation onto the wrapper tool.

    A wrapper remains the model-callable authority boundary, but its effective
    resources and destinations must include the child agent it invokes. Only
    exact normalized Pydantic agent names are resolved; unrelated object.run()
    calls remain ordinary function calls.
    """
    pydantic_agents = [
        agent
        for agent in graph.agents
        if agent.metadata.get("framework") == "pydantic-ai"
    ]
    if not pydantic_agents:
        return

    agents_by_name: dict[str, list[Agent]] = {}
    for agent in pydantic_agents:
        agents_by_name.setdefault(agent.name, []).append(agent)

    constrained_scopes = {
        "fixed_managed_service",
        "fixed_provider_network",
        "operator_configured_destination",
        "explicit_destination",
        "fixed_literal_destination",
    }

    # A short fixed point supports shallow agent chains without conflating
    # cycles or inventing authority for unresolved candidates.
    for _ in range(8):
        changed = False
        for parent in pydantic_agents:
            for tool in parent.tools:
                raw_targets = tool.metadata.get("delegate_targets") or []
                if not raw_targets and tool.metadata.get("delegate_target"):
                    raw_targets = [tool.metadata["delegate_target"]]

                resolved_agents: list[Agent] = []
                for raw_target in raw_targets:
                    if not isinstance(raw_target, str):
                        continue
                    candidates = [
                        candidate
                        for candidate in agents_by_name.get(raw_target, [])
                        if candidate is not parent
                    ]
                    exact_key = tool.metadata.get("delegate_target_instance_key")
                    if isinstance(exact_key, str) and exact_key:
                        candidates = [
                            candidate for candidate in candidates
                            if _agent_instance_key(candidate) == exact_key
                        ]
                    # A name-only Agent.run() reference cannot safely choose
                    # between multiple source-scoped instances. Preserve the
                    # delegation hint but do not manufacture effective authority
                    # until repository provenance disambiguates the target.
                    if len(candidates) == 1 and candidates[0] not in resolved_agents:
                        resolved_agents.append(candidates[0])
                if not resolved_agents:
                    continue

                resolved = sorted({target.name for target in resolved_agents})
                prior_caps = set(tool.capabilities)
                prior_resources = len(tool.resources)
                prior_destinations = len(tool.destinations)

                tool.capabilities.add("agent.delegate")
                for child in resolved_agents:
                    target = child.name
                    tool.capabilities.update(child.capabilities)

                    resource_keys = {
                        (
                            item.kind,
                            item.selector,
                            tuple(sorted(item.access)),
                            item.classification,
                        )
                        for item in tool.resources
                    }
                    for item in child.effective_resources:
                        key = (
                            item.kind,
                            item.selector,
                            tuple(sorted(item.access)),
                            item.classification,
                        )
                        if key in resource_keys:
                            continue
                        tool.resources.append(
                            ResourceScope(
                                kind=item.kind,
                                selector=item.selector,
                                access=set(item.access),
                                classification=item.classification,
                                location=item.location,
                                metadata={**item.metadata, "via_agent": target},
                                provenance=list(item.provenance),
                            )
                        )
                        resource_keys.add(key)

                    destination_keys = {
                        (
                            item.target,
                            item.direction,
                            bool(item.restricted),
                            str(item.metadata.get("network_scope") or ""),
                        )
                        for item in tool.destinations
                    }
                    for item in child.effective_destinations:
                        key = (
                            item.target,
                            item.direction,
                            bool(item.restricted),
                            str(item.metadata.get("network_scope") or ""),
                        )
                        if key in destination_keys:
                            continue
                        tool.destinations.append(
                            NetworkDestination(
                                target=item.target,
                                direction=item.direction,
                                restricted=item.restricted,
                                location=item.location,
                                metadata={**item.metadata, "via_agent": target},
                                provenance=list(item.provenance),
                            )
                        )
                        destination_keys.add(key)

                tool.metadata["delegated_agent_targets"] = resolved
                tool.metadata["authority_binding_basis"] = "pydantic_agent_run"

                outbound = [
                    item
                    for item in tool.destinations
                    if item.direction == "outbound"
                ]
                if "network.external" in tool.capabilities and outbound:
                    scopes = {
                        str(item.metadata.get("network_scope") or "")
                        for item in outbound
                    }
                    if all(
                        item.restricted and scope in constrained_scopes
                        for item, scope in (
                            (
                                destination,
                                str(
                                    destination.metadata.get("network_scope")
                                    or ""
                                ),
                            )
                            for destination in outbound
                        )
                    ):
                        tool.metadata["network_scope"] = (
                            next(iter(scopes))
                            if len(scopes) == 1
                            else "explicit_destination"
                        )

                if (
                    prior_caps != tool.capabilities
                    or prior_resources != len(tool.resources)
                    or prior_destinations != len(tool.destinations)
                ):
                    changed = True
        if not changed:
            break


def _notebook_python_source(raw_text: str) -> tuple[str, list[dict[str, object]]]:
    """Extract parseable Python code cells without executing notebook content."""
    raw = json.loads(raw_text)
    if not isinstance(raw, dict) or not isinstance(raw.get("cells"), list):
        raise TypeError("invalid Jupyter notebook structure")
    chunks: list[str] = []
    skipped: list[dict[str, object]] = []
    non_python_magics = {
        "%%html", "%%bash", "%%javascript", "%%js", "%%shell",
        "%%script", "%%svg", "%%latex",
    }
    shell_prefixes = (
        "pip install ", "pip3 install ", "python -m pip install ",
        "apt install ", "apt-get ", "git clone ", "wget ", "curl ",
    )
    for index, cell in enumerate(raw["cells"]):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        source = cell.get("source", "")
        if isinstance(source, list):
            source = "".join(str(part) for part in source)
        if not isinstance(source, str):
            continue
        lines = source.splitlines()
        first = next((line.strip() for line in lines if line.strip()), "")
        if any(first.startswith(magic) for magic in non_python_magics):
            skipped.append({
                "cell": index,
                "reason": first.split()[0] if first else "cell_magic",
            })
            continue
        cleaned: list[str] = []
        for line in lines:
            stripped = line.lstrip()
            indent = line[: len(line) - len(stripped)]
            lower = stripped.lower()
            if stripped.startswith(("%", "!")) or lower.startswith(shell_prefixes):
                cleaned.append(f"{indent}pass  # notebook magic/shell command omitted")
            else:
                cleaned.append(line)
        cell_source = "\n".join(cleaned) + "\n"
        try:
            ast.parse(cell_source)
        except SyntaxError as exc:
            skipped.append({
                "cell": index,
                "reason": f"non_python_or_invalid_syntax: {exc.msg}",
                "line": exc.lineno,
            })
            continue
        chunks.append(f"# notebook-cell-{index}\n" + cell_source)
    return "\n".join(chunks) + "\n", skipped


def _looks_templated_source(text: str) -> bool:
    return any(marker in text for marker in ("{%", "{%-", "{#"))

def _remap_source_locations(graph: Graph, old_path: Path, new_path: Path) -> None:
    def remap(location: SourceLocation | None) -> None:
        if location is not None and location.path == old_path:
            location.path = new_path

    def remap_tool(tool: Tool) -> None:
        remap(tool.location)
        for resource in tool.resources:
            remap(resource.location)
        for destination in tool.destinations:
            remap(destination.location)
        for fact in tool.provenance:
            remap(fact.location)

    for agent in graph.agents:
        remap(agent.location)
        for tool in agent.tools:
            remap_tool(tool)
        for skill in agent.skills:
            remap(skill.location)
            for resource in skill.resources:
                remap(resource.location)
            for destination in skill.destinations:
                remap(destination.location)
            for fact in skill.provenance:
                remap(fact.location)
        for server in agent.mcp_servers:
            remap(server.location)
            for fact in server.provenance:
                remap(fact.location)
        for source in agent.data_sources:
            remap(source.location)
            for fact in source.provenance:
                remap(fact.location)
        for source in agent.inputs:
            remap(source.location)
            for fact in source.provenance:
                remap(fact.location)
        for identity in agent.identities:
            remap(identity.location)
            for fact in identity.provenance:
                remap(fact.location)
        for destination in agent.network:
            remap(destination.location)
        for fact in agent.provenance:
            remap(fact.location)
    for tool in graph.unbound_tools:
        remap_tool(tool)
    for skill in graph.unbound_skills:
        remap(skill.location)
        for resource in skill.resources:
            remap(resource.location)
        for destination in skill.destinations:
            remap(destination.location)
        for fact in skill.provenance:
            remap(fact.location)
    for server in graph.unbound_mcp_servers:
        remap(server.location)
    for identity in graph.identities:
        remap(identity.location)
    for diagnostic in graph.coverage.diagnostics:
        remap(diagnostic.location)


def _remap_flow_locations(graph: Graph, path_map: dict[Path, Path]) -> None:
    for flow in graph.flow_paths:
        for step in flow.steps:
            if step.location and step.location.path in path_map:
                step.location.path = path_map[step.location.path]
    for diagnostic in graph.coverage.diagnostics:
        if diagnostic.location and diagnostic.location.path in path_map:
            diagnostic.location.path = path_map[diagnostic.location.path]


def _resolve_imported_tool_placeholders(graph: Graph) -> None:
    """Resolve imported tool references/factories against repository evidence."""
    concrete: dict[str, list[Tool]] = {}
    concrete_factories: dict[str, list[Tool]] = {}
    for tool in graph.all_tools():
        if tool.metadata.get("placeholder"):
            continue
        concrete.setdefault(tool.name, []).append(tool)
        source_factory = tool.metadata.get("source_factory")
        if isinstance(source_factory, str):
            concrete_factories.setdefault(source_factory, []).append(tool)

    for agent in graph.agents:
        unresolved: list[str] = []
        for tool in agent.tools:
            if not tool.metadata.get("placeholder"):
                continue
            factory_symbol = tool.metadata.get("factory_symbol")
            matches = (
                concrete_factories.get(factory_symbol, [])
                if isinstance(factory_symbol, str)
                else concrete.get(tool.name, [])
            )
            if len(matches) == 1:
                source = matches[0]
                if isinstance(factory_symbol, str):
                    tool.name = source.name
                tool.kind = source.kind
                tool.location = source.location or tool.location
                tool.capabilities = set(source.capabilities)
                tool.approval = source.approval
                tool.guardrails = source.guardrails
                tool.resources = list(source.resources)
                tool.destinations = list(source.destinations)
                tool.identity = source.identity
                binding_metadata = {
                    key: value
                    for key, value in tool.metadata.items()
                    if key
                    in {
                        "authority_binding",
                        "authority_binding_basis",
                        "tool_node",
                        "import_module",
                        "factory_symbol",
                    }
                }
                tool.metadata = {
                    **source.metadata,
                    **binding_metadata,
                    "repository_resolved": True,
                }
            else:
                unresolved.append(tool.name)
        if unresolved:
            existing = set(agent.metadata.get("unresolved_helpers") or [])
            existing.update(unresolved)
            agent.metadata["unresolved_helpers"] = sorted(existing)
            agent.metadata["external_helper_semantics_unresolved"] = True


def _link_global_identities(graph: Graph) -> None:
    """Enrich agent/tool identity references with matching IaC-discovered identities."""
    by_name = {identity.name: identity for identity in graph.identities}
    for agent in graph.agents:
        existing = {identity.name for identity in agent.identities}
        for identity in agent.identities:
            discovered = by_name.get(identity.name)
            if discovered is not None and discovered.provider in {identity.provider, "generic"}:
                _merge_identity(identity, discovered)
            elif discovered is not None and identity.provider == "generic":
                identity.provider = discovered.provider
                _merge_identity(identity, discovered)
        referenced = {tool.identity for tool in agent.tools if tool.identity}
        referenced.update(server.identity for server in agent.mcp_servers if server.identity)
        for name in referenced:
            if name and name in by_name and name not in existing:
                agent.identities.append(by_name[name])


def _enrich_streamlit_pydantic_wrapper_inputs(
    graph: Graph,
    root: Path,
    python_paths: list[Path],
) -> None:
    """Attach Streamlit chat input through repository-local Pydantic wrapper objects."""
    root_package = root.name if (root / "__init__.py").exists() else None

    def module_aliases(path: Path) -> tuple[str, ...]:
        module = _module_name_for_path(path, root)
        aliases: list[str] = []
        if module:
            aliases.append(module)
        if root_package:
            package_module = root_package if not module else f"{root_package}.{module}"
            if package_module not in aliases:
                aliases.append(package_module)
        return tuple(aliases)

    def call_leaf(node: ast.AST | None) -> str | None:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            return node.attr
        return None

    module_paths: dict[str, Path] = {}
    for path in python_paths:
        for module in module_aliases(path):
            module_paths[module] = path

    tree_cache: dict[Path, ast.AST | None] = {}

    def tree_for(path: Path) -> ast.AST | None:
        if path not in tree_cache:
            try:
                tree_cache[path] = ast.parse(
                    path.read_text(encoding="utf-8"),
                    filename=str(path),
                )
            except (OSError, UnicodeDecodeError, SyntaxError):
                tree_cache[path] = None
        return tree_cache[path]

    wrapper_factories: dict[tuple[str, str], list[tuple[Agent, set[str]]]] = {}

    for agent in graph.agents:
        if (
            agent.metadata.get("framework") != "pydantic-ai"
            or agent.location is None
            or not agent.name.startswith("self.")
        ):
            continue
        source_path = agent.location.path
        tree = tree_for(source_path)
        if tree is None:
            continue
        line = agent.location.line
        classes = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.ClassDef)
            and (getattr(node, "lineno", 0) or 0)
            <= line
            <= (getattr(node, "end_lineno", 0) or 0)
        ]
        if not classes:
            continue
        owner_class = max(
            classes,
            key=lambda node: getattr(node, "lineno", 0) or 0,
        )
        agent_attr = agent.name.split(".", 1)[1]
        wrapper_methods: set[str] = set()
        for method in owner_class.body:
            if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for call in (
                node for node in ast.walk(method) if isinstance(node, ast.Call)
            ):
                if not isinstance(call.func, ast.Attribute):
                    continue
                if call.func.attr not in _PYDANTIC_RUNTIME_METHODS:
                    continue
                if _ast_dotted_name(call.func.value) == f"self.{agent_attr}":
                    wrapper_methods.add(method.name)
        if not wrapper_methods:
            continue

        for module in module_aliases(source_path):
            for node in getattr(tree, "body", []):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                returns_owner = any(
                    isinstance(ret, ast.Return)
                    and isinstance(ret.value, ast.Call)
                    and call_leaf(ret.value.func) == owner_class.name
                    for ret in ast.walk(node)
                )
                if returns_owner:
                    wrapper_factories.setdefault(
                        (module, node.name),
                        [],
                    ).append((agent, set(wrapper_methods)))

    if not wrapper_factories:
        return

    def target_names(node: ast.AST) -> set[str]:
        if isinstance(node, ast.Name):
            return {node.id}
        dotted = _ast_dotted_name(node)
        return {dotted} if dotted else set()

    for path in python_paths:
        tree = tree_for(path)
        if tree is None:
            continue
        current_module = _module_name_for_path(path, root)
        streamlit_modules: set[str] = set()
        imported_factories: dict[str, tuple[Agent, set[str]]] = {}

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "streamlit":
                        streamlit_modules.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom):
                source_module = _resolved_import_module(current_module, path, node)
                if not source_module:
                    continue
                for alias in node.names:
                    candidates = wrapper_factories.get(
                        (source_module, alias.name),
                        [],
                    )
                    if len(candidates) == 1:
                        imported_factories[alias.asname or alias.name] = candidates[0]

        if not streamlit_modules or not imported_factories:
            continue

        wrapper_bindings: dict[str, tuple[Agent, set[str]]] = {}
        tainted: set[str] = set()

        for node in ast.walk(tree):
            value: ast.AST | None = None
            targets: list[ast.AST] = []
            if isinstance(node, ast.NamedExpr):
                value = node.value
                targets = [node.target]
            elif isinstance(node, ast.Assign):
                value = node.value
                targets = list(node.targets)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                value = node.value
                targets = [node.target]
            if value is None:
                continue

            if isinstance(value, ast.Call):
                called = call_leaf(value.func)
                if called in imported_factories:
                    for target in targets:
                        for name in target_names(target):
                            wrapper_bindings[name] = imported_factories[called]

                if isinstance(value.func, ast.Attribute):
                    receiver = _ast_dotted_name(value.func.value)
                    if (
                        receiver in streamlit_modules
                        and value.func.attr == "chat_input"
                    ):
                        for target in targets:
                            if isinstance(target, ast.Name):
                                tainted.add(target.id)

        if not wrapper_bindings or not tainted:
            continue

        for outer in (
            node for node in ast.walk(tree) if isinstance(node, ast.Call)
        ):
            inner = outer.func if isinstance(outer.func, ast.Call) else None
            if (
                inner is None
                or not isinstance(inner.func, ast.Attribute)
                or not outer.args
            ):
                continue
            owner = _ast_dotted_name(inner.func.value)
            if owner not in wrapper_bindings:
                continue
            agent, wrapper_methods = wrapper_bindings[owner]
            if inner.func.attr not in wrapper_methods:
                continue
            if not any(
                isinstance(child, ast.Name) and child.id in tainted
                for child in ast.walk(outer.args[0])
            ):
                continue

            basis = "repository_pydantic_streamlit_wrapper_to_run"
            input_name = f"{path.stem}:streamlit-wrapper-input"
            if any(
                item.name == input_name
                and item.metadata.get("basis") == basis
                for item in agent.inputs
            ):
                continue
            agent.inputs.append(
                InputSource(
                    name=input_name,
                    trust="untrusted",
                    kind="web",
                    location=SourceLocation(
                        path,
                        getattr(outer, "lineno", 1) or 1,
                        (getattr(outer, "col_offset", 0) or 0) + 1,
                    ),
                    metadata={
                        "basis": basis,
                        "runtime_invocation_proven": True,
                        "wrapper_method": inner.func.attr,
                        "source_module": current_module,
                        "ingress_framework": "streamlit",
                    },
                )
            )



def scan(
    path: Path,
    suppressions_path: Path | None = None,
    use_default_suppressions: bool = True,
    config: ScanConfig | None = None,
    authority_source: Path | None = None,
    llm_semantic_config: LLMSemanticConfig | None = None,
    trace: SemanticTrace | None = None,
    manifest_observations: list[tuple[Path, Graph]] | None = None,
) -> tuple[Graph, list]:
    with tempfile.TemporaryDirectory(prefix="horustrace-notebooks-") as notebook_tempdir:
        return _scan(
            path,
            suppressions_path=suppressions_path,
            use_default_suppressions=use_default_suppressions,
            config=config,
            authority_source=authority_source,
            llm_semantic_config=llm_semantic_config,
            trace=trace,
            notebook_tempdir=Path(notebook_tempdir),
            manifest_observations=manifest_observations,
        )


def _scan(
    path: Path,
    suppressions_path: Path | None = None,
    use_default_suppressions: bool = True,
    config: ScanConfig | None = None,
    authority_source: Path | None = None,
    llm_semantic_config: LLMSemanticConfig | None = None,
    trace: SemanticTrace | None = None,
    manifest_observations: list[tuple[Path, Graph]] | None = None,
    *,
    notebook_tempdir: Path,
) -> tuple[Graph, list]:
    root = path.resolve()
    containment_root = canonical_root(root)
    graph = Graph()
    pipeline = PipelineCheckpoints()
    llm_semantic_stats: dict[str, object] | None = None
    skill_llm_semantic_stats: dict[str, object] | None = None

    if root.is_file():
        candidates = [root]
    else:
        candidates = _repository_candidates(root, graph)

    seen_real_paths: set[Path] = set()
    approved_python_paths: list[Path] = []
    approved_csharp_paths: list[Path] = []
    framework_evidence: dict[str, list[SourceLocation]] = {}
    notebook_path_map: dict[Path, Path] = {}
    for candidate in sorted(candidates):
        graph.coverage.files_considered += 1
        try:
            real_candidate = candidate.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            _unreadable_path_diagnostic(
                graph,
                root=root if root.is_dir() else root.parent,
                path=candidate,
                operation="resolve_path",
                exc=exc,
            )
            continue
        if not is_within_root(candidate, containment_root):
            graph.coverage.files_skipped += 1
            add_diagnostic(graph.coverage, ScanDiagnostic(
                "unsupported_security_construct",
                "Path resolves outside the scan root; analysis was skipped.",
                SourceLocation(candidate),
            ))
            continue
        if real_candidate in seen_real_paths:
            graph.coverage.files_skipped += 1
            continue
        supported = _is_supported_scan_candidate(candidate)
        if not supported:
            graph.coverage.files_skipped += 1
            continue
        security_config = (
            candidate.name
            in (
                MANIFEST_FILENAMES
                | MCP_FILENAMES
                | SUPPRESSION_FILENAMES
                | FAST_AGENT_CONFIG_FILENAMES
                | AGENT365_CONFIG_FILENAMES
                | AMAZON_AGENTIC_CONFIG_FILENAMES
            )
            or _is_microsoft_authority_json(candidate)
        )
        seen_real_paths.add(real_candidate)
        try:
            size_limit = (
                MAX_NOTEBOOK_FILE_SIZE_BYTES
                if candidate.suffix.lower() == ".ipynb"
                else MAX_FILE_SIZE_BYTES
            )
            if candidate.stat().st_size > size_limit:
                raise ScanLimitError("file exceeds the configured size limit")
            text = candidate.read_text(encoding="utf-8")
            if candidate.suffix == ".py" and _looks_templated_source(text):
                graph.coverage.files_skipped += 1
                add_diagnostic(
                    graph.coverage,
                    ScanDiagnostic(
                        "templated_source",
                        "Templated Python source was not parsed as executable Python.",
                        SourceLocation(candidate),
                        incomplete=False,
                        details={"template_syntax": "jinja"},
                    ),
                )
                continue
            if _is_microsoft_authority_json(candidate):
                parse_microsoft_authority_json(
                    text,
                    allow_comments=candidate.name.startswith("appsettings"),
                )
            elif (
                candidate.name in (MCP_FILENAMES | AGENT365_CONFIG_FILENAMES)
                or candidate.name == "agentcore.json"
            ):
                validate_json_safety(text)
                raw = json.loads(text)
                if not isinstance(raw, dict):
                    raise ValueError("invalid JSON security configuration")
            elif candidate.suffix.lower() in {".yaml", ".yml"}:
                validate_yaml_safety(text)
                yaml.safe_load(text)
            elif candidate.suffix == ".py":
                ast.parse(text)
            elif candidate.suffix.lower() == ".ipynb":
                notebook_source, _ = _notebook_python_source(text)
                ast.parse(notebook_source)
        except (OSError, UnicodeDecodeError, SyntaxError, TypeError, ValueError, yaml.YAMLError) as exc:
            if isinstance(exc, SyntaxError) and candidate.suffix == ".py" and _is_source_fragment(candidate):
                graph.coverage.files_skipped += 1
                add_diagnostic(
                    graph.coverage,
                    ScanDiagnostic(
                        "source_fragment",
                        "Non-executable Python source fragment was not parsed as a module.",
                        SourceLocation(candidate, line=getattr(exc, "lineno", 1) or 1),
                        incomplete=False,
                        details={
                            "exception_type": type(exc).__name__,
                            "reason": str(exc),
                        },
                    ),
                )
                continue
            if candidate.name in MANIFEST_FILENAMES and not isinstance(exc, ScanLimitError):
                # Keep the manifest adapter's established fail-closed diagnostics,
                # including its secret-safe YAML and encoding error messages.
                pass
            elif security_config:
                raise ScannerError(f"{candidate}: cannot safely analyze security configuration ({exc})") from exc
            else:
                graph.coverage.files_failed += 1
                diagnostic_kind = (
                    "unsupported_security_construct"
                    if isinstance(exc, ScanLimitError)
                    else "parse_error"
                )
                add_diagnostic(graph.coverage, ScanDiagnostic(
                    diagnostic_kind,
                    (
                        "File exceeded a scanner safety limit; analysis was skipped."
                        if isinstance(exc, ScanLimitError)
                        else f"File could not be parsed; analysis was skipped: {type(exc).__name__}: {exc}"
                    ),
                    SourceLocation(candidate, line=getattr(exc, "lineno", 1) or 1),
                    details={
                        "exception_type": type(exc).__name__,
                        "reason": str(exc),
                        "file_type": candidate.suffix.lower() or candidate.name,
                    },
                ))
                continue
        graph.coverage.files_scanned += 1
        if candidate.name in SUPPRESSION_FILENAMES:
            continue
        if candidate.suffix == ".py":
            approved_python_paths.append(candidate)
            frameworks = detect_python_frameworks(candidate)
            for framework in frameworks:
                framework_evidence.setdefault(framework, []).append(SourceLocation(candidate))
            _merge(graph, scan_python_file(candidate), candidate)
            _merge(graph, scan_anthropic_managed_agents_file(candidate), candidate)
            _merge(graph, scan_amazon_agentic_python_file(candidate), candidate)
            _merge(graph, scan_github_copilot_sdk_file(candidate), candidate)
            diagnose_python(candidate, graph)
        elif (
            is_amazon_strands_typescript_file(candidate)
            or is_claude_agent_sdk_typescript_file(candidate)
            or is_anthropic_managed_agents_typescript_file(candidate)
        ):
            if is_amazon_strands_typescript_file(candidate):
                _merge(graph, scan_amazon_strands_typescript_file(candidate), candidate)
            if is_claude_agent_sdk_typescript_file(candidate):
                _merge(graph, scan_claude_agent_sdk_typescript_file(candidate), candidate)
            if is_anthropic_managed_agents_typescript_file(candidate):
                _merge(
                    graph,
                    scan_anthropic_managed_agents_typescript_file(candidate),
                    candidate,
                )
        elif candidate.suffix.lower() == ".ipynb":
            notebook_source, notebook_skips = _notebook_python_source(text)
            for item in notebook_skips:
                add_diagnostic(
                    graph.coverage,
                    ScanDiagnostic(
                        "notebook_non_python_cell",
                        "Notebook cell was omitted because it is not parseable Python source.",
                        SourceLocation(candidate),
                        incomplete=False,
                        details=item,
                    ),
                )
            temp_path = notebook_tempdir / (
                candidate.name.replace(".ipynb", "") + f"-{len(notebook_path_map)}.py"
            )
            temp_path.write_text(notebook_source, encoding="utf-8")
            notebook_path_map[temp_path] = candidate
            approved_python_paths.append(temp_path)
            frameworks = detect_python_frameworks(temp_path)
            for framework in frameworks:
                framework_evidence.setdefault(framework, []).append(SourceLocation(candidate))
            notebook_graph = scan_python_file(temp_path)
            diagnose_python(temp_path, notebook_graph)
            remap_notebook_instance_metadata(
                notebook_graph,
                temp_path,
                candidate,
                root if root.is_dir() else root.parent,
            )
            _remap_source_locations(notebook_graph, temp_path, candidate)
            _merge(graph, notebook_graph, candidate)
        elif candidate.suffix.lower() == ".cs":
            approved_csharp_paths.append(candidate)
            _merge(graph, scan_dotnet_file(candidate), candidate)
            _merge(
                graph,
                scan_microsoft_365_agents_dotnet_file(candidate),
                candidate,
            )
            _merge(graph, scan_github_copilot_sdk_file(candidate), candidate)
        elif candidate.suffix == ".tf":
            _merge(graph, scan_terraform(candidate), candidate)
            _merge(graph, scan_amazon_agentic_terraform_file(candidate), candidate)
        elif candidate.name in AMAZON_AGENTIC_CONFIG_FILENAMES:
            _merge(graph, scan_amazon_agentic_config_file(candidate), candidate)
        elif candidate.name in MCP_FILENAMES:
            _merge(graph, scan_mcp_config(candidate), candidate)
        elif candidate.name in FAST_AGENT_CONFIG_FILENAMES:
            _merge(graph, scan_fast_agent_config(candidate), candidate)
        elif candidate.name in AGENT365_CONFIG_FILENAMES:
            _merge(graph, scan_agent365_config(candidate), candidate)
        elif candidate.name in MANIFEST_FILENAMES:
            declared = scan_manifest(candidate)
            if manifest_observations is None:
                if declared.manifest_repository_inventory is not None:
                    raise ManifestError(
                        f"{candidate}: repository inventory requires manifest-check "
                        "until native integration is available"
                    )
                if any(
                    "manifest_source_selector" in agent.metadata
                    for agent in declared.agents
                ):
                    raise ManifestError(
                        f"{candidate}: source-qualified manifests require manifest-check "
                        "until native scan/diff integration is available"
                    )
                if any(
                    "manifest_relationships" in agent.metadata
                    or "manifest_tool_policy" in agent.metadata
                    for agent in declared.agents
                ):
                    raise ManifestError(
                        f"{candidate}: typed manifest relationships and tool policy "
                        "require manifest-check until native integration is available"
                    )
                _merge(graph, declared, candidate)
            else:
                # Preserve approved-path validation, but never inject intended
                # authority into the source graph used for conformance.
                manifest_observations.append((candidate, declared))
        elif candidate.name == SKILL_FILENAME:
            _merge(graph, scan_skill_file(candidate), candidate)
        elif candidate.suffix.lower() in {".yaml", ".yml"}:
            _merge(graph, scan_amazon_cloudformation_file(candidate), candidate)
            _merge(graph, scan_foundry_config(candidate), candidate)
            _merge(graph, scan_adk_config(candidate), candidate)
        elif candidate.name == ".env" or candidate.name.startswith(".env."):
            _merge(graph, scan_adk_env(candidate), candidate)

    pipeline.record("discovered", graph)
    if trace is not None:
        trace.capture("discovered", graph)
    _consolidate_global_identities(graph)
    enrich_strands_repository_graph(
        graph,
        root if root.is_dir() else root.parent,
        python_paths=approved_python_paths,
    )
    _consolidate_agents(graph)
    if trace is not None:
        trace.capture("initial_instances_consolidated", graph)
    enrich_microsoft_repository_authority(
        graph,
        root if root.is_dir() else root.parent,
        candidates,
    )
    enrich_csharp_repository_tool_effects(
        graph,
        root if root.is_dir() else root.parent,
        approved_csharp_paths,
    )
    enrich_repository_graph(
        graph,
        root if root.is_dir() else root.parent,
        python_paths=approved_python_paths,
    )
    _consolidate_agents(graph)
    enrich_amazon_repository_authority(
        graph,
        root if root.is_dir() else root.parent,
        candidates,
    )
    resolve_imported_mcp_placeholders(
        graph,
        root if root.is_dir() else root.parent,
    )
    resolve_fast_agent_mcp_references(graph)
    enrich_custom_profile_mcp_bindings(
        graph,
        root if root.is_dir() else root.parent,
        approved_python_paths,
    )
    reconstruct_mcp_authority(graph, approved_python_paths)
    resolve_local_stdio_implementations(
        graph,
        root if root.is_dir() else root.parent,
    )
    reconstruct_mcp_context(graph)
    if trace is not None:
        trace.capture("mcp_context_resolved", graph)
    authority_enrichment = None
    if authority_source is not None:
        try:
            authority_enrichment = enrich_from_terraform_authority_source(
                graph,
                authority_source,
            )
        except AuthoritySourceError as exc:
            raise ScannerError(str(exc)) from exc
    _link_global_identities(graph)
    _resolve_imported_tool_placeholders(graph)
    enrich_pydantic_repository_graph(
        graph,
        root if root.is_dir() else root.parent,
        python_paths=approved_python_paths,
    )
    enrich_repository_tool_effects(
        graph,
        root if root.is_dir() else root.parent,
        approved_python_paths,
    )
    enrich_config_registry_agents(
        graph,
        root if root.is_dir() else root.parent,
        python_paths=approved_python_paths,
        config_paths=[
            candidate
            for candidate in candidates
            if is_registry_config_filename(candidate.name)
        ],
    )
    _consolidate_agents(graph)
    annotate_tool_source_provenance(
        graph,
        root if root.is_dir() else root.parent,
        approved_python_paths,
    )
    # Canonical source_function_key is assigned here, after the last generic
    # agent-consolidation pass. Reconcile exact-source Strands @tool aliases
    # before authority, findings and attack-path relationships are produced.
    for agent in graph.agents:
        _dedupe_strands_source_tool_projections(agent)
    enrich_indirect_tool_content_semantics(
        graph,
        root if root.is_dir() else root.parent,
        approved_python_paths,
    )
    correlate_adk_registry_mcp_config(
        graph,
        root if root.is_dir() else root.parent,
        [item for item in candidates if item.suffix.lower() in {".yaml", ".yml"}],
    )
    normalize_destination_resource_provenance(graph)
    if trace is not None:
        trace.capture("source_semantics_resolved", graph)
    if llm_semantic_config is not None:
        llm_semantic_stats = enrich_llm_semantics(
            graph,
            root if root.is_dir() else root.parent,
            approved_python_paths,
            llm_semantic_config,
        )
    # Delegation projection must run after imported tool provenance and source
    # semantics are resolved. Otherwise parent agents inherit stale generic
    # network/write capabilities and lose child destination/control constraints.
    _propagate_pydantic_delegation(graph)
    _propagate_adk_delegation(graph)
    if trace is not None:
        trace.capture("delegation_projected", graph)
    enrich_public_realtime_mcp_authority(
        graph,
        root if root.is_dir() else root.parent,
        approved_python_paths,
    )
    bind_discovered_skills(graph, root if root.is_dir() else root.parent)
    enrich_adk_skill_authority(graph)
    if trace is not None:
        trace.capture("skills_bound", graph)
    if llm_semantic_config is not None:
        skill_llm_semantic_stats = enrich_skill_llm_semantics(
            graph,
            root if root.is_dir() else root.parent,
            llm_semantic_config,
        )
    diagnose_dynamic_constructs(graph)
    annotate_pydantic_source_identities(graph, root if root.is_dir() else root.parent)
    pipeline.record("normalized", graph)
    if trace is not None:
        trace.capture("normalized", graph)
    for agent in graph.agents:
        if agent.metadata.get("dynamic_control_flow"):
            add_diagnostic(
                graph.coverage,
                ScanDiagnostic(
                    "unresolved_handoff",
                    "Dynamic graph/handoff control flow could not be fully resolved.",
                    agent.location,
                ),
            )
    normalized_frameworks = {
        str(agent.metadata.get("framework"))
        for agent in graph.agents
        if agent.metadata.get("framework")
    }
    for framework in (
        "google-adk",
        "openai-agents",
        "microsoft-agent-framework",
        "fast-agent",
    ):
        if framework in framework_evidence and framework not in normalized_frameworks:
            location = framework_evidence[framework][0]
            add_diagnostic(
                graph.coverage,
                ScanDiagnostic(
                    "framework_not_normalized",
                    f"Detected {framework} source constructs but no agent could be normalized.",
                    location,
                    details={
                        "framework": framework,
                        "evidence_files": len(framework_evidence[framework]),
                    },
                ),
            )

    if not (
        graph.agents
        or graph.all_tools()
        or graph.all_skills()
        or graph.all_mcp_servers()
        or graph.identities
    ):
        add_diagnostic(graph.coverage, ScanDiagnostic(
            "no_targets",
            "No supported agent, skill, tool, MCP server, or identity was discovered.",
        ))
    unresolved_tools = sum(
        diagnostic.kind == "unresolved_tool"
        for diagnostic in graph.coverage.diagnostics
    )
    resolved_tools = len(graph.all_tools()) + len(graph.all_mcp_servers())
    unresolved_delegations = sum(
        diagnostic.kind == "unresolved_delegation"
        for diagnostic in graph.coverage.diagnostics
    )
    resolved_delegations = sum(
        tool.kind == "delegated_agent"
        for tool in graph.all_tools()
    )
    analysis_root = root if root.is_dir() else root.parent
    _enrich_web_ingress_inputs(graph, analysis_root, approved_python_paths)
    enrich_runtime_ingress_inputs(graph, analysis_root, approved_python_paths)
    _enrich_cli_agent_run_inputs(graph, analysis_root, approved_python_paths)
    _enrich_streamlit_agent_run_inputs(graph, analysis_root, approved_python_paths)
    _enrich_streamlit_pydantic_wrapper_inputs(
        graph,
        analysis_root,
        approved_python_paths,
    )
    annotate_runtime_viability(
        graph,
        analysis_root,
        approved_python_paths,
    )
    enrich_streamlit_rag_directory_semantics(
        graph,
        analysis_root,
        approved_python_paths,
    )
    graph.flow_paths = analyze_repository_flows(analysis_root, approved_python_paths, graph)
    _remap_flow_locations(graph, notebook_path_map)
    main_guard_entrypoints = _collect_main_guard_entrypoints(
        analysis_root,
        approved_python_paths,
    )
    project_script_entrypoints = _collect_project_script_entrypoints(
        analysis_root,
        candidates,
    )
    _annotate_flow_semantics(
        graph,
        analysis_root,
        main_guard_entrypoints,
        project_script_entrypoints,
    )
    unknown_flows = [
        flow
        for flow in graph.flow_paths
        if flow.agent_reachability is AgentReachability.UNKNOWN
    ]
    if unknown_flows:
        annotate_flow_entrypoints(
            analysis_root,
            approved_python_paths,
            unknown_flows,
        )
    flow_execution_contexts = {
        context.value: sum(
            flow.execution_context == context for flow in graph.flow_paths
        )
        for context in FlowExecutionContext
    }
    flow_agent_reachability = {
        reachability.value: sum(
            flow.agent_reachability == reachability for flow in graph.flow_paths
        )
        for reachability in AgentReachability
    }

    _annotate_authority_source_contexts(graph, analysis_root)
    mcp_unresolved = unresolved_mcp_summary(graph, root=analysis_root)["summary"]

    graph.coverage.resolution = {
        "tools": {
            "resolved_entities": resolved_tools,
            "unresolved_references": unresolved_tools,
            "ratio": (
                resolved_tools / (resolved_tools + unresolved_tools)
                if resolved_tools + unresolved_tools
                else 1.0
            ),
        },
        "delegations": {
            "resolved": resolved_delegations,
            "unresolved": unresolved_delegations,
            "ratio": (
                resolved_delegations / (resolved_delegations + unresolved_delegations)
                if resolved_delegations + unresolved_delegations
                else 1.0
            ),
        },
        "skills": {
            "bound": sum(len(agent.skills) for agent in graph.agents),
            "unbound": len(graph.unbound_skills),
            "unresolved_references": sum(
                diagnostic.kind == "unresolved_skill"
                for diagnostic in graph.coverage.diagnostics
            ),
        },
        "identities": {"discovered": len(graph.all_identities())},
        "external_helpers_unresolved": sum(
            diagnostic.kind == "external_helper_semantics_unresolved"
            for diagnostic in graph.coverage.diagnostics
        ),
        "flows": {
            "supported_paths": len(graph.flow_paths),
            "agent_mapped": sum(flow.agent is not None for flow in graph.flow_paths),
            "agent_attribution_gaps": sum(
                _flow_has_attribution_gap(flow) for flow in graph.flow_paths
            ),
            "execution_contexts": flow_execution_contexts,
            "agent_reachability": flow_agent_reachability,
            "unknown_reachability_by_basis": {
                basis: sum(
                    flow.agent_reachability == AgentReachability.UNKNOWN
                    and flow.metadata.get("agent_reachability_basis") == basis
                    for flow in graph.flow_paths
                )
                for basis in sorted(
                    {
                        str(flow.metadata.get("agent_reachability_basis"))
                        for flow in graph.flow_paths
                        if flow.agent_reachability == AgentReachability.UNKNOWN
                    }
                )
            },
        },
        "mcp": {
            "bound": sum(len(agent.mcp_servers) for agent in graph.agents),
            "unbound": len(graph.unbound_mcp_servers),
            "unresolved_references": mcp_unresolved["unresolved_references"],
            "unresolved_agent_references": mcp_unresolved["agent_references"],
            "unbound_by_reason": mcp_unresolved[
                "declaration_by_reason"
            ],
            "unresolved_by_reason": mcp_unresolved["by_reason"],
            "unresolved_by_resolution_class": mcp_unresolved[
                "by_resolution_class"
            ],
        },
    }
    if authority_enrichment is not None:
        graph.coverage.resolution["authority_source"] = authority_enrichment.as_dict()
    if llm_semantic_stats is not None:
        graph.coverage.resolution["semantic_llm"] = llm_semantic_stats
    if skill_llm_semantic_stats is not None:
        graph.coverage.resolution["skill_semantic_llm"] = skill_llm_semantic_stats

    pipeline.record("flows_resolved", graph)
    if trace is not None:
        trace.capture("flows_resolved", graph)
    annotate_risk_semantics(graph)
    graph.attack_paths = build_attack_paths(graph)
    for attack_path in graph.attack_paths:
        same_name_agents = [
            agent for agent in graph.agents if agent.name == attack_path.agent
        ]
        candidates = [
            agent
            for agent in same_name_agents
            if agent.metadata.get("runtime_viability") == "blocked_by_source_error"
            and (
                len(same_name_agents) == 1
                or attack_path.location is None
                or agent.location is None
                or attack_path.location.path.resolve() == agent.location.path.resolve()
            )
        ]
        if len(candidates) == 1:
            attack_path.metadata["runtime_viability"] = "blocked_by_source_error"
            attack_path.metadata["runtime_blockers"] = list(
                candidates[0].metadata.get("runtime_blockers") or []
            )
            attack_path.metadata.setdefault(
                "runtime_limitation",
                "Declared static authority is source-proven, but live runtime reachability is blocked by the pinned source error.",
            )
    pipeline.record("attack_paths", graph)
    if trace is not None:
        trace.capture("attack_paths", graph)
    graph.adg = build_adg(graph, analysis_root)
    pipeline.record("adg", graph)
    if trace is not None:
        trace.capture("adg", graph)
    findings = evaluate(graph)
    for finding in findings:
        same_name_agents = [
            agent for agent in graph.agents if agent.name == finding.agent
        ]
        candidates = [
            agent
            for agent in same_name_agents
            if agent.metadata.get("runtime_viability") == "blocked_by_source_error"
            and (
                len(same_name_agents) == 1
                or finding.location is None
                or agent.location is None
                or finding.location.path.resolve() == agent.location.path.resolve()
            )
        ]
        if len(candidates) != 1:
            continue
        blockers = list(candidates[0].metadata.get("runtime_blockers") or [])
        if "runtime_viability=blocked_by_source_error" not in finding.evidence:
            finding.evidence.append("runtime_viability=blocked_by_source_error")
        limitation = (
            "Declared static authority is retained, but the pinned source has an "
            "initialization/import blocker; live runtime reachability is not proven."
        )
        if limitation not in finding.limitations:
            finding.limitations.append(limitation)
        if blockers:
            finding.evidence.append(
                "runtime_blockers="
                + ",".join(
                    str(item.get("kind") or "source_error")
                    for item in blockers
                    if isinstance(item, dict)
                )
            )
    for finding in findings:
        finding.source_context = _finding_source_context(
            graph,
            finding,
            analysis_root,
        )
    attach_findings(graph, findings)
    findings, disabled_rules = apply_config(config or ScanConfig(), findings)
    graph.configuration_audit = {"disabled_rules": disabled_rules}
    suppression_file = suppressions_path
    if suppression_file is None and use_default_suppressions:
        base = root if root.is_dir() else root.parent
        defaults = [base / name for name in sorted(SUPPRESSION_FILENAMES)
                    if (base / name).exists()]
        if len(defaults) > 1:
            raise SuppressionError(f"{base}: multiple default suppression files found")
        suppression_file = defaults[0] if defaults else None
    elif suppression_file is not None and not suppression_file.exists():
        raise SuppressionError(f"{suppression_file}: suppression file does not exist")
    if suppression_file is not None and not is_within_root(suppression_file, containment_root):
        raise ScannerError(f"{suppression_file}: suppression file resolves outside the scan root")
    findings, graph.suppressed_findings, graph.suppression_diagnostics = apply_suppressions(
        findings, root if root.is_dir() else root.parent, suppression_file,
    )
    pipeline.record("findings", graph, finding_count=len(findings))
    if trace is not None:
        trace.capture("findings", graph)
    return graph, findings
