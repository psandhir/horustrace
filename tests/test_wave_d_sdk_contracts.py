from pathlib import Path

from horustrace.pydantic_program_candidate import build_pydantic_program_report
from horustrace.pydantic_sdk_contracts import sdk_dependency_evidence
from horustrace.python_program import PythonSourceIndex


def manifests(root: Path, *, spec="pydantic-ai==1.70.0", version="1.70.0"):
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "app"\ndependencies = ["{spec}"]\n', encoding="utf-8",
    )
    (root / "uv.lock").write_text(
        f"""[[package]]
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


def test_lock_mismatch_and_range_are_not_version_selection(tmp_path):
    files = manifests(tmp_path, version="1.59.0")
    assert sdk_dependency_evidence(tmp_path, files)["contract"] is None
    files = manifests(tmp_path, spec="pydantic-ai>=1.0")
    evidence = sdk_dependency_evidence(tmp_path, files)
    assert evidence["contract"] is None
    assert len(evidence["lock_entries"]) == 2


def test_unreviewed_version_does_not_reuse_contract(tmp_path):
    files = manifests(tmp_path, spec="pydantic-ai==1.94.0", version="1.94.0")
    evidence = sdk_dependency_evidence(tmp_path, files)
    assert evidence["declared_lock_version_candidate"] == "1.94.0"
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
