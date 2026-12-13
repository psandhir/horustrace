from pathlib import Path

import pytest

from horustrace.pydantic_project_scope import project_dependency_evidence, scoped_sdk_shape_evidence
from horustrace.pydantic_sdk_contracts import sdk_dependency_evidence
from horustrace.python_program import PythonSourceIndex


def project(root, scope, version, *, spec=None):
    directory = root / scope
    directory.mkdir(parents=True, exist_ok=True)
    spec = spec or f"=={version}"
    (directory / "pyproject.toml").write_text(
        f'[project]\nname = "app"\ndependencies = ["pydantic-ai{spec}"]\n', encoding="utf-8",
    )
    (directory / "uv.lock").write_text(
        f'''[[package]]
name = "app"
source = {{virtual = "."}}
dependencies = [{{name = "pydantic-ai"}}]
[package.metadata]
requires-dist = [{{name = "pydantic-ai", specifier = "{spec}"}}]
[[package]]
name = "pydantic-ai"
version = "{version}"
source = {{registry = "https://pypi.org/simple"}}
[[package]]
name = "pydantic-ai-slim"
version = "{version}"
source = {{registry = "https://pypi.org/simple"}}
''', encoding="utf-8",
    )
    return [Path(scope) / "pyproject.toml", Path(scope) / "uv.lock"]


def test_independent_nested_project_candidates_do_not_pool_versions(tmp_path):
    paths = project(tmp_path, "backend", "2.7.0") + project(tmp_path, "worker", "1.70.0")
    sources = [Path("backend/app/agent.py"), Path("worker/agent.py"), Path("other.py")]
    result = project_dependency_evidence(tmp_path, paths, sources)
    scopes = {row["scope"]: row for row in result["scopes"]}
    assert scopes["backend"]["strict_scope_candidate"] == "2.7.0"
    assert scopes["backend"]["lock_pair_has_reviewed_sdk_contract"]
    assert scopes["worker"]["strict_scope_candidate"] == "1.70.0"
    assert scopes["worker"]["lock_pair_has_reviewed_sdk_contract"]
    assert all(row["path"].startswith("backend/") for row in scopes["backend"]["raw_file_evidence"])
    rows = {row["source_path"]: row for row in result["source_associations"]}
    assert rows["backend/app/agent.py"]["scope_candidate"] == "backend"
    assert rows["worker/agent.py"]["scope_candidate"] == "worker"
    assert rows["other.py"]["status"] == "no_ancestor_manifest_scope"
    assert all(row["runtime_environment"] == "not_verified" for row in rows.values())
    assert sdk_dependency_evidence(tmp_path, paths)["contract"] is None
    assert not result["score_eligible"]


def test_ancestor_ambiguity_and_missing_lock_do_not_choose_nearest(tmp_path):
    paths = project(tmp_path, ".", "1.70.0") + project(tmp_path, "backend", "2.7.0")
    orphan = tmp_path / "standalone"
    orphan.mkdir()
    (orphan / "requirements.txt").write_text("pydantic-ai==1.70.0\n", encoding="utf-8")
    result = project_dependency_evidence(
        tmp_path, paths + [Path("standalone/requirements.txt")],
        [Path("backend/app.py"), Path("root.py"), Path("standalone/a.py")],
    )
    rows = {row["source_path"]: row for row in result["source_associations"]}
    assert rows["backend/app.py"]["status"] == "multiple_ancestor_manifest_scopes"
    assert rows["backend/app.py"]["scope_candidate"] is None
    assert rows["root.py"]["scope_candidate"] == "."
    assert rows["standalone/a.py"]["scope_candidate"] is None
    result = project_dependency_evidence(
        tmp_path, [Path("standalone/requirements.txt")], [Path("standalone/a.py")],
    )
    assert result["source_associations"][0]["status"] == "ancestor_project_lock_pair_absent"


def test_requirements_pin_comparison_does_not_promote_lock_pair(tmp_path):
    paths = project(tmp_path, ".", "2.0.0", spec=">=2.0.0")
    req = Path("requirements.txt")
    paths.append(req)
    def compare(text):
        (tmp_path / req).write_text(text, encoding="utf-8")
        return project_dependency_evidence(tmp_path, paths, [Path("src/agent.py")])["scopes"][0]
    row = compare("# uv export\npydantic-ai==2.0.0\npydantic-ai-slim==2.0.0\n")
    assert row["requirements_comparison"] == "explicit_sdk_pins_match_lock_candidate"
    assert row["lock_pair_candidate"] == "2.0.0"
    assert row["strict_scope_candidate"] is None
    assert row["lock_pair_has_reviewed_sdk_contract"]
    for text in (
        "pydantic-ai==2.0.0\n",
        "pydantic-ai==2.0.0\npydantic-ai-slim==2.7.0\n",
        "pydantic-ai==2.0.0\npydantic-ai==2.0.0\npydantic-ai-slim==2.0.0\n",
        'pydantic-ai==2.0.0; python_version > "3.11"\npydantic-ai-slim==2.0.0\n',
    ):
        assert compare(text)["requirements_comparison"] == "requirements_sdk_pins_missing_or_conflicting"
    assert compare("-r external.txt\n")["requirements_comparison"] == "requirements_parse_or_scope_unresolved"
    other = Path("requirements-dev.txt")
    (tmp_path / other).write_text("pydantic-ai==2.0.0\n", encoding="utf-8")
    assert project_dependency_evidence(tmp_path, [*paths, other], [])["scopes"][0][
        "requirements_comparison"
    ] == "multiple_requirements_inputs_unresolved"
    assert sdk_dependency_evidence(tmp_path, paths)["contract"] is None


def test_exclusions_and_symlink_ancestors_are_not_silently_ignored(tmp_path):
    paths = project(tmp_path, "backend", "1.70.0")
    source = [Path("backend/app.py")]
    result = project_dependency_evidence(tmp_path, paths, source, exclusions=[{"reason": "unreadable"}])
    assert result["source_associations"][0]["status"] == "excluded_or_unsafe_manifest_inputs"
    (tmp_path / "alias").symlink_to(tmp_path / "backend", target_is_directory=True)
    result = project_dependency_evidence(tmp_path, [*paths, Path("alias/uv.lock")], source)
    assert result["unsafe_manifest_paths"] == ["alias/uv.lock"]
    assert result["source_associations"][0]["scope_candidate"] is None
    with pytest.raises(ValueError, match="unsafe project evidence path"):
        project_dependency_evidence(tmp_path, [Path("../uv.lock")], source)
    with pytest.raises(ValueError, match="unsafe project evidence path"):
        project_dependency_evidence(tmp_path, paths, [Path("/agent.py")])


def test_invalid_or_unsupported_inputs_keep_pair_unresolved(tmp_path):
    paths = project(tmp_path, "backend", "1.70.0")
    req = Path("backend/requirements.txt")
    (tmp_path / req).write_text("pydantic-ai==1.70.0\n", encoding="utf-8")
    unsupported = Path("backend/poetry.lock")
    (tmp_path / unsupported).write_text("", encoding="utf-8")
    result = project_dependency_evidence(tmp_path, [*paths, req, unsupported], [])
    assert result["scopes"][0]["lock_pair_candidate"] is None
    assert result["scopes"][0]["requirements_comparison"] == "lock_pair_unresolved"


def scoped_shapes(root, paths, sources, *, exclusions=None):
    for path, text in sources.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    source_paths = [Path(path) for path in sources]
    index = PythonSourceIndex(root, source_paths)
    project_evidence = project_dependency_evidence(root, paths, source_paths, exclusions=exclusions)
    return scoped_sdk_shape_evidence(index, project_evidence)


def test_scoped_shapes_preserve_distinct_versions_and_existing_receiver_witnesses(tmp_path):
    paths = project(tmp_path, "backend", "2.7.0") + project(tmp_path, "worker", "0.0.18")
    code = (
        "from pydantic_ai import Agent\n"
        "def read(): return 'ok'\n"
        "def build():\n"
        "    agent = Agent(capabilities=[])\n"
        "    agent.tool_plain(read, requires_approval=True)\n"
    )
    result = scoped_shapes(tmp_path, paths, {"backend/app.py": code, "worker/app.py": code})
    rows = {row["scope"]: row for row in result["constructors"]}
    assert rows["backend"]["version"] == "2.7.0"
    assert rows["backend"]["constructor_shape"] == "explicit_argument_shape_supported"
    assert rows["worker"]["version"] == "0.0.18"
    assert rows["worker"]["constructor_shape"] == "explicit_argument_shape_incompatible"
    registrations = {row["scope"]: row for row in result["registrations"]}
    assert registrations["backend"]["contract"]["argument_shape"] == "explicit_registration_shape_supported"
    assert registrations["backend"]["contract"]["controls"]["requires_approval"]["literal"] is True
    assert registrations["worker"]["contract"]["argument_shape"] == "owner_constructor_shape_unresolved"
    assert all(row["authority"] == "unresolved" for row in registrations.values())
    assert not result["score_eligible"] and result["new_registration_claims"] == 0


def test_matching_requirements_are_candidate_only_and_conflicts_abstain(tmp_path):
    paths = project(tmp_path, ".", "2.0.0")
    req = Path("requirements.txt")
    paths.append(req)
    sources = {"app.py": "import pydantic_ai as pai\nagent = pai.Agent()\n"}
    (tmp_path / req).write_text("pydantic-ai==2.0.0\npydantic-ai-slim==2.0.0\n", encoding="utf-8")
    row = scoped_shapes(tmp_path, paths, sources)["constructors"][0]
    assert row["status"] == "project_lock_and_matching_explicit_sdk_pins"
    assert row["version"] == "2.0.0"
    assert sdk_dependency_evidence(tmp_path, paths)["contract"] is None
    (tmp_path / req).write_text("pydantic-ai==2.0.0\npydantic-ai-slim==2.7.0\n", encoding="utf-8")
    row = scoped_shapes(tmp_path, paths, sources)["constructors"][0]
    assert row["status"] == "requirements_evidence_unresolved"
    assert row["version"] is None


def test_cross_project_reexports_and_callable_witnesses_do_not_join(tmp_path):
    paths = project(tmp_path, "backend", "2.7.0") + project(tmp_path, "worker", "1.70.0")
    sources = {
        "worker/exports.py": "from pydantic_ai import Agent\ndef read(): return 'ok'\n",
        "backend/indirect.py": "from worker.exports import Agent\nagent = Agent()\n",
        "backend/direct.py": (
            "from pydantic_ai import Agent\nfrom worker.exports import read\n"
            "def build():\n    agent = Agent()\n    agent.tool_plain(read)\n"
        ),
    }
    result = scoped_shapes(tmp_path, paths, sources)
    rows = {row["site"]["path"]: row for row in result["constructors"]}
    assert rows["backend/indirect.py"]["status"] == "indirect_or_cross_module_sdk_binding"
    assert rows["backend/indirect.py"]["version"] is None
    assert rows["backend/direct.py"]["version"] == "2.7.0"
    reg = result["registrations"][0]
    assert reg["status"] == "cross_scope_or_unknown_witness"
    assert reg["contract"] is None


def test_scoped_shape_abstains_on_ambiguous_excluded_and_shadow_inputs(tmp_path):
    paths = project(tmp_path, ".", "2.0.0") + project(tmp_path, "backend", "2.7.0")
    sources = {"backend/app.py": "from pydantic_ai import Agent\nagent = Agent()\n"}
    result = scoped_shapes(tmp_path, paths, sources)
    assert result["constructors"][0]["status"] == "multiple_ancestor_manifest_scopes"
    result = scoped_shapes(tmp_path, paths, sources, exclusions=[{"reason": "budget"}])
    assert result["constructors"][0]["status"] == "excluded_or_unsafe_manifest_inputs"
    sources["backend/pydantic_ai.py"] = "class Agent: pass\n"
    result = scoped_shapes(tmp_path, paths, sources)
    assert all(row["version"] is None for row in result["constructors"])
    assert all(row["status"] == "local_sdk_name_collision" for row in result["constructors"])


def test_unknown_sdk_and_lexical_only_binding_remain_unqualified(tmp_path):
    paths = project(tmp_path, ".", "9.9.9")
    sources = {"app.py": "from pydantic_ai import Agent\nagent = Agent()\n"}
    row = scoped_shapes(tmp_path, paths, sources)["constructors"][0]
    assert row["status"] == "reviewed_sdk_contract_absent"
    assert row["version"] is None
    paths = project(tmp_path, ".", "2.7.0")
    sources["app.py"] = "from pydantic_ai import Agent\nagent = Agent()\nvars(agent)\n"
    row = scoped_shapes(tmp_path, paths, sources)["constructors"][0]
    assert row["status"] == "lexical_import_or_mutation_unresolved"
    assert row["version"] is None
