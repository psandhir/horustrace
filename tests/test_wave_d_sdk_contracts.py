from pathlib import Path

from horustrace.pydantic_program_candidate import build_pydantic_program_report
from horustrace.pydantic_sdk_contracts import sdk_dependency_evidence
from horustrace.python_program import PythonSourceIndex


def manifests(root: Path, *, spec="pydantic-ai==1.70.0", version="1.70.0"):
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "app"\ndependencies = ["{spec}"]\n', encoding="utf-8",
    )
    specifier = spec.split("pydantic-ai", 1)[1]
    (root / "uv.lock").write_text(
        f"""[[package]]
name = "app"
source = {{editable = "."}}
dependencies = [{{name = "pydantic-ai"}}]
[package.metadata]
requires-dist = [{{name = "pydantic-ai", specifier = "{specifier}"}}]
[[package]]
name = "pydantic-ai"
version = "{version}"
source = {{registry = "https://pypi.org/simple"}}
[[package]]
name = "pydantic-ai-slim"
version = "{version}"
source = {{registry = "https://pypi.org/simple"}}
""", encoding="utf-8",
    )
    return [Path("pyproject.toml"), Path("uv.lock")]


def test_exact_pin_and_lock_select_only_reviewed_contract(tmp_path):
    files = manifests(tmp_path)
    evidence = sdk_dependency_evidence(tmp_path, files)
    assert evidence["declared_lock_version_candidate"] == "1.70.0"
    assert evidence["contract"]["source_commit"] == "1344df70b2503f47d5887c45c335a79aa6dabd3a"
    assert evidence["installed_version"] == "not_verified"
    assert len(evidence["files"]) == 2
    assert all(len(row["sha256"]) == 64 for row in evidence["files"])


def test_lock_mismatch_and_compatible_range_selection(tmp_path):
    files = manifests(tmp_path, version="1.59.0")
    assert sdk_dependency_evidence(tmp_path, files)["contract"] is None
    files = manifests(tmp_path, spec="pydantic-ai>=1.0")
    evidence = sdk_dependency_evidence(tmp_path, files)
    assert evidence["contract"]["version"] == "1.70.0"
    assert len(evidence["lock_entries"]) == 2


def test_unreviewed_version_does_not_reuse_contract(tmp_path):
    files = manifests(tmp_path, spec="pydantic-ai==1.95.0", version="1.95.0")
    evidence = sdk_dependency_evidence(tmp_path, files)
    assert evidence["declared_lock_version_candidate"] == "1.95.0"
    assert evidence["contract"] is None


def test_nested_scope_and_override_fail_closed(tmp_path):
    files = manifests(tmp_path)
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "requirements.txt").write_text("pydantic-ai==1.59.0\n", encoding="utf-8")
    evidence = sdk_dependency_evidence(tmp_path, [*files, Path("nested/requirements.txt")])
    assert evidence["contract"] is None
    assert "multiple_project_scopes_unresolved" in evidence["boundaries"]
    with (tmp_path / "pyproject.toml").open("a", encoding="utf-8") as stream:
        stream.write('\n[tool.uv.sources]\npydantic-ai = {path = "local"}\n')
    evidence = sdk_dependency_evidence(tmp_path, files)
    assert evidence["contract"] is None


def test_constructor_shape_does_not_claim_runtime(tmp_path):
    files = manifests(tmp_path)
    evidence = sdk_dependency_evidence(tmp_path, files)
    source = tmp_path / "app.py"
    source.write_text("""from pydantic_ai import Agent
a = Agent(model, tools=tools)
b = Agent(model, second)
c = Agent(model, model=other)
d = Agent(unknown=thing)
e = Agent(**kwargs)
f = Agent(mcp_servers=servers)
""", encoding="utf-8")
    index = PythonSourceIndex(tmp_path, [source])
    data = build_pydantic_program_report(index, dependency_evidence=evidence)
    assert [row["sdk_argument_shape"] for row in data["source_constructor_sites"]] == [
        "explicit_argument_shape_supported",
        "explicit_argument_shape_incompatible",
        "explicit_argument_shape_incompatible",
        "explicit_argument_shape_incompatible",
        "expanded_arguments_unresolved",
        "deprecated_keyword_semantics_unresolved",
    ]
    assert not data["score_eligible"]
    assert all(row["runtime_reachability"] == "not_verified"
               for row in data["source_constructor_sites"])
    unknown = build_pydantic_program_report(index)
    assert {row["sdk_argument_shape"] for row in unknown["source_constructor_sites"]} == {
        "version_contract_unresolved",
    }


def test_compatible_groups_and_conflicting_requirements(tmp_path):
    files = manifests(tmp_path, spec="pydantic-ai>=1.0")
    project = tmp_path / "pyproject.toml"
    with project.open("a", encoding="utf-8") as stream:
        stream.write('\n[dependency-groups]\ndev = ["pytest>=8", "pydantic-ai<2"]\n')
    assert sdk_dependency_evidence(tmp_path, files)["contract"]["version"] == "1.70.0"
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("pydantic-ai==1.59.0\n", encoding="utf-8")
    assert sdk_dependency_evidence(tmp_path, [*files, Path("requirements.txt")])["contract"] is None


def test_stale_root_metadata_and_malformed_groups_fail_closed(tmp_path):
    files = manifests(tmp_path)
    lock = tmp_path / "uv.lock"
    lock.write_text(lock.read_text(encoding="utf-8").replace("==1.70.0", ">=1.0"),
                    encoding="utf-8")
    assert sdk_dependency_evidence(tmp_path, files)["contract"] is None
    files = manifests(tmp_path)
    with (tmp_path / "pyproject.toml").open("a", encoding="utf-8") as stream:
        stream.write('\n[dependency-groups]\ndev = [{include-group = "other"}]\n')
    assert sdk_dependency_evidence(tmp_path, files)["contract"] is None


def test_version_specific_constructor_and_tool_control_shapes(tmp_path):
    source = tmp_path / "app.py"
    source.write_text("""from pydantic_ai import Agent
def read(ctx):
    pass
def build(model):
    a = Agent(model)
    a.tool(read, requires_approval=True, prepare=prepare)
    a.tool(read, defer_loading=True)
    a.tool(read, args_validator=validator)
    a.tool(None)
    return a
b = Agent(description='x')
c = Agent(capabilities=[])
""", encoding="utf-8")
    for version, expected in [
        ("1.59.0", [False, False, False]),
        ("1.70.0", [False, True, True]),
        ("1.94.0", [True, True, True]),
    ]:
        files = manifests(tmp_path, spec="pydantic-ai>=1.0", version=version)
        evidence = sdk_dependency_evidence(tmp_path, files)
        data = build_pydantic_program_report(
            PythonSourceIndex(tmp_path, [source]), dependency_evidence=evidence,
        )
        assert evidence["contract"]["version"] == version
        sites = data["source_constructor_sites"]
        assert (sites[1]["sdk_argument_shape"] == "explicit_argument_shape_supported") == expected[2]
        assert (sites[2]["sdk_argument_shape"] == "explicit_argument_shape_supported") == expected[0]
        rows = [row["sdk_registration_contract"] for row in data["scoped_registration_witnesses"]]
        assert rows[0]["controls"]["requires_approval"]["literal"] is True
        assert rows[0]["controls"]["prepare"]["expression"] == "unresolved"
        assert (rows[1]["argument_shape"] == "explicit_registration_shape_supported") == expected[0]
        assert (rows[2]["argument_shape"] == "explicit_registration_shape_supported") == expected[1]
        assert rows[3]["argument_shape"] == "decorator_factory_not_registration"
        assert all(row["authority"] == "unresolved" for row in rows)


def test_stacked_bare_decorator_retains_callable_uncertainty():
    import ast
    from types import SimpleNamespace

    from horustrace.pydantic_sdk_contracts import _CONTRACTS, registration_contract

    node = ast.parse("@a.tool\n@opaque\ndef read(ctx):\n    pass\n").body[0]
    expression = node.decorator_list[0]
    use = SimpleNamespace(
        allocation=SimpleNamespace(binding_basis="resolved_source_declaration",
                                   expression=ast.parse("Agent()", mode="eval").body),
        registration_expression=expression, member="tool",
        registration_form="bare_decorator", callable_definition=SimpleNamespace(node=node),
    )
    dependency = {"declared_lock_version_candidate": "1.70.0",
                  "contract": _CONTRACTS["1.70.0"], "boundaries": []}
    result = registration_contract(use, dependency)
    assert result["argument_shape"] == "explicit_registration_shape_supported"
    assert result["callable_semantics"] == "decorator_effects_unresolved"
    assert result["authority"] == "unresolved"
    node.decorator_list = [expression]
    assert registration_contract(use, dependency)["callable_semantics"] == (
        "source_callable_declaration_only"
    )
