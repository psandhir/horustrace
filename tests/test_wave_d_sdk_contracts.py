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



def test_expanded_version_constructor_and_registration_matrix(tmp_path):
    import ast
    from types import SimpleNamespace

    from horustrace.pydantic_sdk_contracts import constructor_shape, registration_contract

    # Independent expected API boundaries: legacy result_type, later output_type,
    # controls introduced in later releases, and removed 2.x constructor keys.
    matrix = [
        ("0.0.12", {"result_type", "tools"}, {"output_type", "model_settings", "mcp_servers"},
         {"retries", "prepare"}, {"requires_approval", "args_validator", "defer_loading"}),
        ("0.0.18", {"result_type", "model_settings", "end_strategy"}, {"output_type", "mcp_servers"},
         {"retries", "prepare"}, {"requires_approval", "args_validator"}),
        ("1.31.0", {"output_type", "toolsets"}, {"result_type", "description", "tool_timeout"},
         {"requires_approval", "prepare"}, {"timeout", "args_validator", "defer_loading"}),
        ("1.55.0", {"tool_timeout", "metadata"}, {"description", "capabilities"},
         {"timeout", "requires_approval"}, {"args_validator", "defer_loading"}),
        ("1.69.0", {"description", "toolsets"}, {"capabilities", "result_type"},
         {"args_validator", "requires_approval"}, {"defer_loading", "include_return_schema"}),
        ("1.77.0", {"capabilities", "output_retries"}, {"result_type", "tool_retries"},
         {"defer_loading", "args_validator"}, {"include_return_schema"}),
        ("2.0.0", {"capabilities", "validation_context"}, {"builtin_tools", "output_retries", "mcp_servers"},
         {"include_return_schema", "requires_approval"}, {"unknown_option"}),
        ("2.7.0", {"capabilities", "toolsets"}, {"history_processors", "instrument", "mcp_servers"},
         {"defer_loading", "args_validator"}, {"unknown_option"}),
        ("2.5.0", {"capabilities", "output_type"}, {"output_retries", "builtin_tools", "mcp_servers"},
         {"include_return_schema", "defer_loading"}, {"unknown_option"}),
        ("2.5.1", {"capabilities", "output_type"}, {"instrument", "history_processors", "mcp_servers"},
         {"include_return_schema", "args_validator"}, {"unknown_option"}),
    ]

    def allocation(expr):
        return SimpleNamespace(binding_basis="resolved_source_declaration",
                               expression=ast.parse(expr, mode="eval").body)

    for version, good, bad, good_tool, bad_tool in matrix:
        files = manifests(tmp_path, spec=f"pydantic-ai=={version}", version=version)
        dependency = sdk_dependency_evidence(tmp_path, files)
        contract = dependency["contract"]
        assert contract["version"] == version
        assert dependency["installed_version"] == "not_verified"
        assert dependency["runtime_compatibility"] == "not_verified"
        for keyword in good:
            assert constructor_shape(allocation(f"Agent({keyword}=None)"), dependency) == (
                "explicit_argument_shape_supported"
            ), (version, keyword)
        for keyword in bad:
            assert constructor_shape(allocation(f"Agent({keyword}=None)"), dependency) == (
                "explicit_argument_shape_incompatible"
            ), (version, keyword)
        for expr, expected in [
            ("Agent(*args)", "expanded_arguments_unresolved"),
            ("Agent(**kwargs)", "expanded_arguments_unresolved"),
            ("Agent(model, model=other)", "explicit_argument_shape_incompatible"),
            ("Agent(model, other)", "explicit_argument_shape_incompatible"),
        ]:
            assert constructor_shape(allocation(expr), dependency) == expected
        if version.startswith("1."):
            assert constructor_shape(allocation("Agent(mcp_servers=servers)"), dependency) == (
                "deprecated_keyword_semantics_unresolved"
            )
        for member in ("tool", "tool_plain"):
            def classify(expression, owner="Agent()", form="direct_call", *,
                         member=member, dependency=dependency):
                use = SimpleNamespace(
                    allocation=allocation(owner), member=member,
                    registration_expression=ast.parse(expression, mode="eval").body,
                    registration_form=form, callable_definition=None,
                )
                result = registration_contract(use, dependency)
                assert result["authority"] == result["availability"] == "unresolved"
                assert result["callable_semantics"] == "unresolved"
                return result

            for keyword in good_tool:
                result = classify(f"a.{member}(read, {keyword}=True)")
                assert result["argument_shape"] == "explicit_registration_shape_supported", (version, member, keyword)
                assert result["takes_context"] == (member == "tool")
                assert result["source_lines"] == contract[member + "_registration"]
            for keyword in bad_tool:
                assert classify(f"a.{member}(read, {keyword}=True)")["argument_shape"] == (
                    "explicit_registration_shape_incompatible"
                ), (version, member, keyword)
            assert classify(f"a.{member}", form="bare_decorator")["argument_shape"] == (
                "explicit_registration_shape_supported"
            )
            assert classify(f"a.{member}(None)")["argument_shape"] == "decorator_factory_not_registration"
            assert classify(f"a.{member}(read, **kw)")["argument_shape"] == (
                "expanded_registration_arguments_unresolved"
            )
            assert classify(f"a.{member}(read)", owner="Agent(**kw)")["argument_shape"] == (
                "owner_constructor_shape_unresolved"
            )

        # Exact supported version does not override contradictory manifests.
        mismatch = manifests(tmp_path, spec=f"pydantic-ai=={version}", version="9.9.9")
        assert sdk_dependency_evidence(tmp_path, mismatch)["contract"] is None


def test_failed_dependency_decode_retains_exact_raw_provenance(tmp_path):
    import hashlib

    files = manifests(tmp_path)
    raw = b"pydantic-ai==1.70.0\n\xff"
    (tmp_path / "requirements.txt").write_bytes(raw)
    evidence = sdk_dependency_evidence(tmp_path, [*files, Path("requirements.txt")])
    record = next(row for row in evidence["raw_file_evidence"]
                  if row["path"] == "requirements.txt")
    assert record == {
        "path": "requirements.txt", "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw), "decode_status": "utf8_decode_failed",
        "error_start": len(raw) - 1, "error_end": len(raw),
        "error_reason": "invalid start byte",
    }
    assert not any(row["path"] == "requirements.txt" for row in evidence["files"])
    assert evidence["diagnostics"]["requirements.txt"] == "UnicodeDecodeError"
    assert "dependency_parse_or_budget_boundary" in evidence["boundaries"]
    assert evidence["contract"] is None
    assert evidence["declared_lock_version_candidate"] is None
    assert evidence["installed_version"] == "not_verified"


def test_bom_utf16le_requirements_retain_raw_hash_and_line_anchors(tmp_path):
    import hashlib

    raw = b"\xff\xfe" + (
        "# manifest\r\npydantic-ai==0.3.2\r\npydantic-ai-slim==0.3.2\r\n"
    ).encode("utf-16-le")
    path = Path("requirements.txt")
    (tmp_path / path).write_bytes(raw)
    evidence = sdk_dependency_evidence(tmp_path, [path])
    assert evidence["raw_file_evidence"] == [{
        "path": str(path), "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw), "decode_status": "utf16le_bom_decoded",
    }]
    assert [(row["distribution"], row["exact_unconditional_version"], row["line"])
            for row in evidence["declarations"]] == [
        ("pydantic-ai", "0.3.2", 2), ("pydantic-ai-slim", "0.3.2", 3),
    ]
    assert not evidence["diagnostics"]
    assert evidence["contract"] is None
    assert evidence["declared_lock_version_candidate"] is None
    assert evidence["installed_version"] == "not_verified"
    assert "no_matching_unconditional_root_declaration_and_lock" in evidence["boundaries"]


def test_utf16le_requirements_do_not_override_root_lock_or_accept_bad_encodings(tmp_path):
    files = manifests(tmp_path)
    path = Path("requirements.txt")
    text = "pydantic-ai==1.70.0\n"
    (tmp_path / path).write_bytes(b"\xff\xfe" + text.encode("utf-16-le"))
    evidence = sdk_dependency_evidence(tmp_path, [*files, path])
    assert "alternate_requirements_scope_unresolved" in evidence["boundaries"]
    assert evidence["contract"] is None
    for raw, expected in (
        (b"\xff\xfe" + text.encode("utf-16-le") + b"\x01", "utf16le_bom_decode_failed"),
        (b"\xfe\xff" + text.encode("utf-16-be"), "utf8_decode_failed"),
        (b"\xff\xfe\x00\x00" + text.encode("utf-32-le"), "utf8_decode_failed"),
    ):
        (tmp_path / path).write_bytes(raw)
        evidence = sdk_dependency_evidence(tmp_path, [*files, path])
        record = next(row for row in evidence["raw_file_evidence"] if row["path"] == str(path))
        assert record["decode_status"] == expected
        assert 0 <= record["error_start"] < record["error_end"] <= len(raw)
        assert evidence["contract"] is None
        assert evidence["declared_lock_version_candidate"] is None
    (tmp_path / path).write_bytes(text.encode("utf-16-le"))
    evidence = sdk_dependency_evidence(tmp_path, [*files, path])
    assert evidence["contract"] is None
    assert "dependency_parse_or_budget_boundary" in evidence["boundaries"]
    project = tmp_path / "pyproject.toml"
    project.write_bytes(b"\xff\xfe" + project.read_text().encode("utf-16-le"))
    evidence = sdk_dependency_evidence(tmp_path, files)
    assert evidence["diagnostics"]["pyproject.toml"] == "UnicodeDecodeError"
    assert evidence["contract"] is None
