from pathlib import Path

import pytest

from horustrace.pydantic_program_candidate import (
    build_pydantic_program_candidate,
    build_pydantic_program_report,
)
from horustrace.python_program import PythonSourceIndex
from horustrace.python_values import Collection, ExternalCall, Literal, PythonValueResolver, Unknown
from horustrace.semantic_discovery import SemanticBindingKind, SemanticEntityKind


def make_index(tmp_path: Path, files: dict[str, str]) -> PythonSourceIndex:
    paths = []
    for name, source in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source, encoding="utf-8")
        paths.append(path)
    return PythonSourceIndex(tmp_path, paths)


FACTORY = """from pydantic_ai import Agent

def search():
    pass

def write():
    pass

def build(name, privileged=False):
    if privileged:
        tools = [search, write]
    else:
        tools = [search]
    return Agent(name=name, tools=tools)
"""


def test_cross_module_factory_and_conditional_ownership(tmp_path):
    index = make_index(tmp_path, {
        "factory.py": FACTORY,
        "app.py": "from factory import build\n"
                  "reader = build('reader')\n"
                  "writer = build('writer', privileged=True)\n"
                  "alias = reader\n",
    })
    result = build_pydantic_program_candidate(index)
    agents = {a.name: a for a in result.entities if a.kind is SemanticEntityKind.AGENT}
    tools = {t.entity_id: t.name for t in result.entities if t.kind is SemanticEntityKind.TOOL}
    assert set(agents) == {"reader", "writer"}
    assert set(tools.values()) == {"search", "write"}
    assert set(agents["reader"].metadata["aliases"]) == {"app.alias", "app.reader"}
    assert {
        name: {tools[b.target_id] for b in result.bindings if b.source_id == agent.entity_id}
        for name, agent in agents.items()
    } == {"reader": {"search"}, "writer": {"search", "write"}}
    assert len(result.bindings) == 3
    assert all(b.kind is SemanticBindingKind.CONTAINS for b in result.bindings)
    assert all(b.resolution.value == "partial" for b in result.bindings)


def test_unknown_condition_not_flattened(tmp_path):
    index = make_index(tmp_path, {
        "factory.py": FACTORY,
        "app.py": "from factory import build\nagent = build('a', privilege)\n",
    })
    assert isinstance(PythonValueResolver(index).assignment("app", "agent"), Unknown)
    assert not build_pydantic_program_candidate(index).entities


def test_alias_and_direct_constructor(tmp_path):
    index = make_index(tmp_path, {
        "app.py": "from pydantic_ai import Agent as A\n"
                  "first = A(name='one')\nsecond = A(name='two')\nalias = first\n",
    })
    graph = build_pydantic_program_candidate(index)
    assert len(graph.entities) == 2
    assert len({e.entity_id for e in graph.entities}) == 2
    assert not graph.bindings


def test_local_constructor_shadowing(tmp_path):
    index = make_index(tmp_path, {"app.py": "from pydantic_ai import Agent\n"
        "def build():\n    result = Agent()\n    Agent = other\n    return result\n"
        "a = build()\n"})
    assert not build_pydantic_program_candidate(index).entities


def test_local_fake_agent_not_framework(tmp_path):
    index = make_index(tmp_path, {"app.py": "def Agent():\n    return None\na = Agent()\n"})
    assert not build_pydantic_program_candidate(index).entities


@pytest.mark.parametrize(("source", "reason"), [
    ("def f():\n    return f()\na = f()\n", "call_target_unresolved"),
    ("def f():\n    while True:\n        pass\n    return 1\na = f()\n",
     "unsupported_statement"),
    ("def f(x):\n    return x\na = f()\n", "signature_unresolved"),
    ("@decorate\ndef f():\n    return 1\na = f()\n", "unsupported_callable"),
    ("def f():\n    return [x for x in xs]\na = f()\n", "unsupported_function_scope"),
    ("a = [1, 2, 3]\n", "collection_budget_exhausted"),
    ("a = [1] + (2,)\n", "collection_type_unresolved"),
    ("a = 1 + 2\n", "unsupported_addition"),
    ("a = 1 if predicate else 2\n", "conditional_value_unresolved"),
    ("from pydantic_ai import Agent\na = Agent(*args)\n", "expanded_call_arguments"),
    ("from pydantic_ai import Agent\na = Agent(**kwargs)\n",
     "expanded_or_duplicate_keywords"),
])
def test_unsupported_constructs(tmp_path, source, reason):
    index = make_index(tmp_path, {"app.py": source})
    assert PythonValueResolver(index, max_collection=2).assignment("app", "a") == Unknown(
        reason
    )


def test_explicit_value_and_context(tmp_path):
    index = make_index(tmp_path, {
        "app.py": "from pydantic_ai import Agent\n"
                  "def build(name='default'):\n    return Agent(name=name, tools=[1] + [2])\n"
                  "a = build()\n",
    })
    value = PythonValueResolver(index).assignment("app", "a")
    assert isinstance(value, ExternalCall)
    assert value.context[0].line == 4
    assert value.site.line == 3
    assert dict(value.keywords) == {
        "name": Literal("default"), "tools": Collection((Literal(1), Literal(2))),
    }
    assert isinstance(PythonValueResolver(index, max_steps=1).assignment("app", "a"), Unknown)


def test_default_context_is_definition_not_caller(tmp_path):
    index = make_index(tmp_path, {
        "factory.py": "from pydantic_ai import Agent\nNAME = 'factory'\n"
                      "def build(name=NAME):\n    return Agent(name=name)\n",
        "app.py": "from factory import build\nNAME = 'caller'\na = build()\n",
    })
    graph = build_pydantic_program_candidate(index)
    assert [entity.name for entity in graph.entities] == ["factory"]


def test_budget_validation(tmp_path):
    index = make_index(tmp_path, {})
    with pytest.raises(ValueError):
        PythonValueResolver(index, max_depth=0)


@pytest.mark.parametrize("tail", [
    "from fake import Agent",
    "try:\n        pass\n    except Exception as Agent:\n        pass",
    "match value:\n        case {'x': Agent}:\n            pass",
    "Agent: object",
])
def test_compiler_local_bindings_after_return(tmp_path, tail):
    source = (
        "from pydantic_ai import Agent\n"
        "def build():\n    return Agent()\n    " + tail + "\na = build()\n"
    )
    index = make_index(tmp_path, {"app.py": source})
    assert not build_pydantic_program_candidate(index).entities
    assert PythonValueResolver(index).assignment("app", "a") == Unknown(
        "call_target_unresolved"
    )


def test_report_retains_unresolved_attempt_not_agent(tmp_path):
    index = make_index(tmp_path, {
        "factory.py": FACTORY,
        "app.py": "from factory import build\na = build('a', unknown)\n",
    })
    report = build_pydantic_program_report(index)
    assert not report["score_eligible"]
    assert not report["semantic_discovery"]["entities"]
    assert report["unresolved_attempts"] == [{
        "path": "app.py", "line": 2, "column": 1, "binding": "app.a",
        "reason": "argument_value_unresolved", "role": "assignment_attempt",
        "resolution": "unresolved",
    }]


def test_partial_tool_collection_reports_boundary(tmp_path):
    index = make_index(tmp_path, {
        "app.py": "from pydantic_ai import Agent\ndef tool():\n    pass\n"
                  "a = Agent(tools=[tool, missing])\n",
    })
    report = build_pydantic_program_report(index)
    graph = report["semantic_discovery"]
    assert graph["schema_version"] == 2
    agent = next(item for item in graph["entities"] if item["kind"] == "agent")
    assert agent["metadata"]["constructor_tools_status"] == "partial"
    assert len(graph["bindings"]) == 1
    assert graph["observations"][0]["resolution"] == "partial"
    assert report["unresolved_attempts"][0]["role"] == "constructor_tool_item:1"
    assert report["unresolved_attempts"][0]["binding"] == "app.a"


def test_missing_tool_argument_not_complete_registration(tmp_path):
    index = make_index(tmp_path, {"app.py": "from pydantic_ai import Agent\na = Agent()\n"})
    entity = build_pydantic_program_candidate(index).entities[0]
    assert entity.metadata["constructor_tools_status"] == "argument_not_supplied"
    assert entity.metadata["tool_registration"] == "unresolved"


def test_fresh_list_mutations_and_literal_loop_across_modules(tmp_path):
    index = make_index(tmp_path, {
        "factory.py": """from pydantic_ai import Agent, Tool
def read():
    pass
def write():
    pass
def extra():
    pass
def build(privileged=False):
    tools = []
    for f in [read, extra]:
        tools.append(f)
    if privileged:
        tools.extend([Tool(write, requires_approval=True)])
    return Agent(**{"tools": tools})
""",
        "app.py": "from factory import build\nreader = build()\nwriter = build(True)\n",
    })
    # Expansion with a mutable local collection is deliberately a boundary:
    # ownership cannot follow the intermediate mapping yet.
    assert not build_pydantic_program_candidate(index).entities


def test_owned_list_append_extend_and_wrapper_source(tmp_path):
    index = make_index(tmp_path, {
        "factory.py": """from pydantic_ai import Agent, Tool
def read():
    pass
def write():
    pass
def extra():
    pass
def build(privileged=False):
    tools = []
    for f in [read, extra]:
        tools.append(f)
    if privileged:
        tools.extend([Tool(write, requires_approval=True)])
    return Agent(tools=tools)
""",
        "app.py": "from factory import build\nreader = build()\nwriter = build(True)\n",
    })
    result = build_pydantic_program_candidate(index)
    agents = {a.name: a for a in result.entities if a.kind is SemanticEntityKind.AGENT}
    tools = {t.entity_id: t.name for t in result.entities if t.kind is SemanticEntityKind.TOOL}
    assert {
        name: {tools[b.target_id] for b in result.bindings if b.source_id == agent.entity_id}
        for name, agent in agents.items()
    } == {"reader": {"read", "extra"}, "writer": {"read", "extra", "write"}}
    wrappers = [b for b in result.bindings if "wrapper_site" in b.metadata]
    assert len(wrappers) == 1
    assert wrappers[0].metadata["wrapper_options"] == ["requires_approval"]
    assert wrappers[0].metadata["effective_authority"] == "unresolved"


@pytest.mark.parametrize("body", [
    "tools = []\n    alias = tools\n    tools.append(read)",
    "tools = []\n    escape(tools)\n    tools.append(read)",
    "tools = initial\n    tools.append(read)",
    "tools = []\n    for f in dynamic:\n        tools.append(f)",
    "tools = []\n    tools.extend(dynamic)",
    "tools = []\n    if flag:\n        tools.append(read)",
])
def test_collection_mutation_boundaries(tmp_path, body):
    source = (
        "from pydantic_ai import Agent\ndef read():\n    pass\n"
        "def build():\n    " + body + "\n    return Agent(tools=tools)\n"
        "a = build()\n"
    )
    index = make_index(tmp_path, {"app.py": source})
    assert isinstance(PythonValueResolver(index).assignment("app", "a"), Unknown)
    assert not build_pydantic_program_candidate(index).entities


def test_explicit_literal_mapping_expansion_and_duplicate_boundary(tmp_path):
    index = make_index(tmp_path, {"app.py": """from pydantic_ai import Agent
def read():
    pass
a = Agent(**{"tools": [read], "name": "a"})
b = Agent(name="b", **{"name": "other"})
c = Agent(**{"tools": [read], **unknown})
"""})
    result = build_pydantic_program_candidate(index)
    assert len(result.bindings) == 1
    assert [e.name for e in result.entities if e.kind is SemanticEntityKind.AGENT] == ["a"]
    resolver = PythonValueResolver(index)
    for name in ("b", "c"):
        assert resolver.assignment("app", name) == Unknown("expanded_or_duplicate_keywords")


def test_loop_and_collection_budgets(tmp_path):
    index = make_index(tmp_path, {"app.py": """def f():
    result = []
    for value in [1, 2]:
        result.extend([value, value])
    return result
a = f()
"""})
    assert PythonValueResolver(index, max_collection=3).assignment("app", "a") == Unknown(
        "collection_budget_exhausted"
    )
    assert isinstance(PythonValueResolver(index, max_steps=4).assignment("app", "a"), Unknown)


@pytest.mark.parametrize("declaration", [
    "global tools",
    "if False:\n        global tools",
])
def test_fresh_list_global_scope_is_not_owned(tmp_path, declaration):
    index = make_index(tmp_path, {"app.py": (
        "from pydantic_ai import Agent\ndef read():\n    pass\n"
        "tools = []\ndef build():\n    " + declaration
        + "\n    tools = []\n    tools.append(read)\n    return Agent(tools=tools)\n"
        "a = build()\n"
    )})
    assert PythonValueResolver(index).assignment("app", "a") == Unknown(
        "unsupported_module_mutation"
    )
    assert not build_pydantic_program_candidate(index).entities


def test_nonlocal_collection_factory_is_unresolved(tmp_path):
    index = make_index(tmp_path, {"app.py": """from pydantic_ai import Agent
def read():
    pass
def outer():
    tools = []
    def build():
        nonlocal tools
        tools = []
        tools.append(read)
        return Agent(tools=tools)
    return build()
a = outer()
"""})
    assert PythonValueResolver(index).assignment("app", "a") == Unknown(
        "unsupported_function_scope"
    )
    assert not build_pydantic_program_candidate(index).entities


def test_distinct_wrapper_source_occurrences_and_alias_deduplication(tmp_path):
    index = make_index(tmp_path, {"app.py": """from pydantic_ai import Agent, Tool
def read():
    pass
a = Agent(tools=[Tool(read, requires_approval=True),
                 Tool(read, requires_approval=False)])
alias = a
"""})
    graph = build_pydantic_program_candidate(index)
    wrappers = [b for b in graph.bindings if "wrapper_site" in b.metadata]
    assert len(wrappers) == 2
    assert len({b.binding_id for b in wrappers}) == 2
    assert len({b.metadata["wrapper_site"] for b in wrappers}) == 2
    assert {b.metadata["collection_position"] for b in wrappers} == {0, 1}
    assert len({b.target_id for b in wrappers}) == 1
    assert all(b.metadata["effective_authority"] == "unresolved" for b in wrappers)
    graph.validate()
    assert graph.as_dict() == build_pydantic_program_candidate(index).as_dict()


def test_repeated_wrapper_site_preserves_collection_positions(tmp_path):
    index = make_index(tmp_path, {"app.py": """from pydantic_ai import Agent, Tool
def read():
    pass
def build():
    tools = []
    for flag in [True, False]:
        tools.append(Tool(read, requires_approval=flag))
    return Agent(tools=tools)
a = build()
alias = a
"""})
    graph = build_pydantic_program_candidate(index)
    wrappers = [b for b in graph.bindings if "wrapper_site" in b.metadata]
    assert len(wrappers) == 2
    assert len({b.binding_id for b in wrappers}) == 2
    assert len({b.metadata["wrapper_site"] for b in wrappers}) == 1
    assert {b.metadata["collection_position"] for b in wrappers} == {0, 1}
    assert len({b.target_id for b in wrappers}) == 1
    graph.validate()


@pytest.mark.parametrize("copy_body", [
    "for f in supplied:\n        tools.append(f)",
    "tools.extend(supplied)",
])
def test_finite_caller_collection_into_owned_list(tmp_path, copy_body):
    index = make_index(tmp_path, {
        "factory.py": (
            "from pydantic_ai import Agent\n"
            "def build(supplied):\n    tools = []\n    " + copy_body
            + "\n    return Agent(tools=tools)\n"
        ),
        "app.py": """from factory import build
def read():
    pass
def write():
    pass
a = build([read])
b = build((read, write))
alias = b
""",
    })
    graph = build_pydantic_program_candidate(index)
    agents = {
        alias: a.entity_id for a in graph.entities if a.kind is SemanticEntityKind.AGENT
        for alias in a.metadata["aliases"]
    }
    tools = {t.entity_id: t.name for t in graph.entities if t.kind is SemanticEntityKind.TOOL}
    assert {
        name: {tools[b.target_id] for b in graph.bindings if b.source_id == agent}
        for name, agent in agents.items()
    } == {"app.a": {"read"}, "app.b": {"read", "write"}, "app.alias": {"read", "write"}}
    assert len(graph.bindings) == 3


@pytest.mark.parametrize(("prefix", "argument", "body"), [
    ("", "[read]", "supplied.append(read)\n    tools.extend(supplied)"),
    ("", "[read]", "alias = supplied\n    tools.extend(supplied)"),
    ("", "[read]", "supplied = []\n    tools.extend(supplied)"),
    ("", "[read]", "for supplied in supplied:\n        tools.append(supplied)"),
    ("shared = [read]\n", "shared", "tools.extend(supplied)"),
    ("", "[[read]]", "tools.extend(supplied)"),
    ("", "[unknown]", "tools.extend(supplied)"),
])
def test_finite_caller_collection_boundaries(tmp_path, prefix, argument, body):
    source = (
        "from pydantic_ai import Agent\ndef read():\n    pass\n"
        + prefix + "def build(supplied):\n    tools = []\n    " + body
        + "\n    return Agent(tools=tools)\na = build(" + argument + ")\n"
    )
    index = make_index(tmp_path, {"app.py": source})
    assert isinstance(PythonValueResolver(index).assignment("app", "a"), Unknown)
    assert not build_pydantic_program_candidate(index).entities


def test_finite_caller_collection_budget_and_default_boundary(tmp_path):
    index = make_index(tmp_path, {"app.py": """def f(supplied=(1, 2)):
    result = []
    result.extend(supplied)
    return result
a = f((1, 2, 3))
b = f()
"""})
    resolver = PythonValueResolver(index, max_collection=2)
    assert isinstance(resolver.assignment("app", "a"), Unknown)
    assert resolver.assignment("app", "b") == Unknown("extend_collection_unresolved")


CLASS_COLLECTION = """from pydantic_ai import Agent
from typing import Generic, TypeVar
T = TypeVar("T")
def read():
    pass
def write():
    pass
class Builder(Generic[T]):
    def __init__(self, supplied=None):
        self.tools = supplied or []
        self.agent = Agent()
        for tool in self.tools:
            self.agent.tool(tool)
"""


def test_inherited_class_collection_parameter_template(tmp_path):
    index = make_index(tmp_path, {"app.py": CLASS_COLLECTION})
    report = build_pydantic_program_report(index)
    templates = report["class_collection_templates"]
    assert len(templates) == 1
    template = templates[0]
    assert template["collection_source"] == "parameter_or_empty_list"
    assert template["parameter_site"].startswith("app.py:9:")
    assert template["collection_site"].startswith("app.py:10:")
    assert template["registration_site"].startswith("app.py:13:")
    assert template["class_dispatch_unresolved"]
    assert template["class_has_explicit_dispatch_boundary"]
    assert template["caller_collection_membership"] == "unresolved"
    assert template["effective_authority"] == "unresolved"
    assert not template["literal_item_witnesses"]
    assert not report["scoped_registration_witnesses"]
    assert not report["semantic_discovery"]["entities"]
    assert not report["score_eligible"]


def test_class_collection_literal_member_source_anchors(tmp_path):
    source = CLASS_COLLECTION.replace("supplied or []", "[read, write]")
    report = build_pydantic_program_report(make_index(tmp_path, {"app.py": source}))
    template = report["class_collection_templates"][0]
    assert template["collection_source"] == "literal_collection"
    assert template["parameter_site"] is None
    assert [item["definition_site"].split(":")[1] for item in
            template["literal_item_witnesses"]] == ["4", "6"]
    assert template["caller_collection_membership"] == "unresolved"
    assert not report["scoped_registration_witnesses"]


@pytest.mark.parametrize("change", [
    ("supplied or []", "unknown or []"),
    ("self.agent = Agent()", "self.agent = Agent()\n        self.tools.append(read)"),
    ("self.agent = Agent()", "self.agent = Agent()\n        alias = self.tools"),
    ("self.agent = Agent()", "self.agent = Agent()\n        escape(self)"),
    ("self.agent = Agent()", "self.agent = Agent()\n        supplied = []"),
    ("self.agent = Agent()", "self.agent = Agent()\n        self.tools = []"),
    ("self.agent.tool(tool)", "self.agent.tool(read)"),
    ("self.agent.tool(tool)", "tool = read\n            self.agent.tool(tool)"),
])
def test_class_collection_template_boundaries(tmp_path, change):
    source = CLASS_COLLECTION.replace(*change)
    report = build_pydantic_program_report(make_index(tmp_path, {"app.py": source}))
    assert not report["class_collection_templates"]


def test_plain_class_collection_does_not_claim_dispatch(tmp_path):
    source = CLASS_COLLECTION.replace("Builder(Generic[T])", "Builder")
    report = build_pydantic_program_report(make_index(tmp_path, {"app.py": source}))
    template = report["class_collection_templates"][0]
    assert template["class_dispatch_unresolved"]
    assert not template["class_has_explicit_dispatch_boundary"]
    assert template["caller_collection_membership"] == "unresolved"


def test_class_collection_lexical_import_only_boundary(tmp_path):
    source = CLASS_COLLECTION + "\ndef inspect_object(obj):\n    return vars(obj)\n"
    report = build_pydantic_program_report(make_index(tmp_path, {"app.py": source}))
    template = report["class_collection_templates"][0]
    assert template["constructor_binding_basis"] == "lexical_import_only_mutation_unresolved"
    assert template["effective_authority"] == "unresolved"
    assert not template["literal_item_witnesses"]
    assert not report["semantic_discovery"]["bindings"]
    literal = source.replace("supplied or []", "[read]")
    assert not build_pydantic_program_report(
        make_index(tmp_path, {"app.py": literal})
    )["class_collection_templates"]
    unsafe = source + "\nexec(code)\n"
    assert not build_pydantic_program_report(
        make_index(tmp_path, {"app.py": unsafe})
    )["class_collection_templates"]
