"""Pilot-driven source site and decorator registration boundaries."""
from pathlib import Path

from horustrace.pydantic_program_candidate import build_pydantic_program_report
from horustrace.python_program import PythonSourceIndex


def report(tmp_path: Path, source: str) -> dict:
    path = tmp_path / "app.py"
    path.write_text(source, encoding="utf-8")
    return build_pydantic_program_report(PythonSourceIndex(tmp_path, [path]))


def test_scoped_constructor_occurrences_are_not_materialized_agents(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Base:
    def __init__(self, kwargs):
        self.agent = Agent(**kwargs)
async def main(model):
    a = Agent(model)
def build():
    try:
        return Agent('model')
    except Exception:
        return None
def bad(Agent):
    return Agent()
def shadowed():
    return Agent()
    from other import Agent
""")
    assert not data["semantic_discovery"]["entities"]
    assert [(s["line"], s["lexical_scope"]) for s in data["source_constructor_sites"]] == [
        (4, ["Base", "__init__"]), (6, ["main"]), (9, ["build"]),
    ]
    assert all(s["resolution"] == "partial" for s in data["source_constructor_sites"])


def test_decorator_receivers_use_allocation_identity(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
a = Agent(name='reader')
b = Agent(name='writer')
alias = a
@alias.tool
def read(ctx):
    pass
@b.tool_plain
async def write():
    pass
""")
    graph = data["semantic_discovery"]
    names = {n["entity_id"]: n["name"] for n in graph["entities"]}
    assert {(names[e["source_id"]], names[e["target_id"]]) for e in graph["bindings"]} == {
        ("reader", "read"), ("writer", "write"),
    }
    assert all(e["resolution"] == "partial" for e in graph["bindings"])
    assert all(e["metadata"]["effective_authority"] == "unresolved" for e in graph["bindings"])


def test_future_or_rebound_receiver_is_not_resolved(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
@future.tool
def no():
    pass
future = Agent()
other = Agent()
other = unknown
@other.tool
def also_no():
    pass
""")
    assert not data["semantic_discovery"]["bindings"]


def test_non_agent_and_stacked_decorators_do_not_bind(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
a = Agent()
b = object()
@b.tool
def nope():
    pass
@a.tool
@wrap
def uncertain():
    pass
""")
    assert not data["semantic_discovery"]["bindings"]


def test_module_qualified_constructor_and_shadowed_parameter(tmp_path):
    data = report(tmp_path, """import pydantic_ai as ai
a = ai.Agent(name='a')
def build():
    return ai.Agent()
def bad(ai):
    return ai.Agent()
""")
    assert len(data["semantic_discovery"]["entities"]) == 1
    assert [(s["line"], s["lexical_scope"]) for s in data["source_constructor_sites"]] == [
        (2, []), (4, ["build"]),
    ]


def test_local_package_is_not_external_sdk(tmp_path):
    app = tmp_path / "app.py"
    app.write_text("import pydantic_ai as ai\na = ai.Agent()\n", encoding="utf-8")
    fake = tmp_path / "pydantic_ai.py"
    fake.write_text("def Agent():\n    return None\n", encoding="utf-8")
    data = build_pydantic_program_report(PythonSourceIndex(tmp_path, [app, fake]))
    assert not data["source_constructor_sites"]
    assert not data["semantic_discovery"]["entities"]


def test_vars_fallback_retains_only_lexical_witness(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, kwargs):
        self.agent = Agent(**kwargs)
    def inspect(self, obj):
        return vars(obj)
a = Agent()
""")
    assert not data["semantic_discovery"]["entities"]
    assert [s["line"] for s in data["source_constructor_sites"]] == [4, 7]
    assert {s["binding_basis"] for s in data["source_constructor_sites"]} == {
        "lexical_import_only_mutation_unresolved",
    }


def test_dynamic_namespace_calls_still_veto_witness(tmp_path):
    data = report(tmp_path, "from pydantic_ai import Agent\nexec(code)\na = Agent()\n")
    assert not data["source_constructor_sites"]
    assert not data["semantic_discovery"]["entities"]


def test_scoped_local_owner_registration_and_conditional_witness(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def read():
    pass
def write():
    pass
def build(model, privileged):
    agent = Agent(model)
    alias = agent
    alias.tool(read)
    if privileged:
        agent.tool_plain(write)
    return agent
""")
    assert not data["semantic_discovery"]["entities"]
    assert not data["semantic_discovery"]["bindings"]
    rows = data["scoped_registration_witnesses"]
    assert [row["argument_name"] for row in rows] == ["read", "write"]
    assert rows[0]["owner_site"] == "app.py:7:13"
    assert rows[0]["tool_definition_site"] == "app.py:2:1"
    assert rows[1]["owner_site"] == rows[0]["owner_site"]
    assert rows[0]["conditions"] == []
    assert rows[1]["conditions"] == ["app.py:11:9"]
    assert all(row["effective_authority"] == "unresolved" for row in rows)


def test_rebound_receiver_and_shadowed_callable_are_not_joined(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def tool():
    pass
def build(model, tool):
    a = Agent(model)
    a = other
    a.tool(tool)
    b = Agent(model)
    b.tool(tool)
    return b
""")
    rows = data["scoped_registration_witnesses"]
    assert len(rows) == 1
    assert rows[0]["receiver"] == "b"
    assert rows[0]["tool_definition_site"] is None
    assert rows[0]["resolution"] == "unresolved"


def test_scoped_owners_do_not_leak_between_functions(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def read():
    pass
def first(model):
    agent = Agent(model)
    agent.tool(read)
def second(agent):
    agent.tool(read)
""")
    rows = data["scoped_registration_witnesses"]
    assert len(rows) == 1
    assert rows[0]["lexical_scope"] == ["first"]


def test_free_callable_not_joined_to_global_same_name(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def tool():
    pass
def outer(tool):
    def inner(model):
        a = Agent(model)
        a.tool(tool)
    return inner
""")
    rows = data["scoped_registration_witnesses"]
    assert len(rows) == 1
    assert rows[0]["tool_definition_site"] is None
    assert rows[0]["resolution"] == "unresolved"


def test_branch_after_return_not_registered(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def tool():
    pass
def build(model, flag):
    a = Agent(model)
    if flag:
        return a
        a.tool(tool)
    return a
""")
    assert not data["scoped_registration_witnesses"]


def test_same_class_helper_decorator_registration(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, model):
        self.agent = Agent(model)
        self.register()
    def register(owner):
        @owner.agent.tool
        def read(ctx):
            pass
        @owner.agent.tool_plain
        async def write():
            pass
""")
    rows = data["scoped_registration_witnesses"]
    assert len(rows) == 2
    assert {r["owner_site"] for r in rows} == {"app.py:4:22"}
    assert {r["helper_call_site"] for r in rows} == {"app.py:5:9"}
    assert {r["tool_definition_site"] for r in rows} == {"app.py:8:9", "app.py:11:9"}
    assert {r["registration_form"] for r in rows} == {"bare_decorator"}
    assert all(r["effective_authority"] == "unresolved" for r in rows)
    assert not data["semantic_discovery"]["entities"]


def test_class_helper_without_initialization_call_is_not_joined(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, model):
        self.agent = Agent(model)
    def register(self):
        @self.agent.tool
        def read(ctx):
            pass
""")
    assert not data["scoped_registration_witnesses"]


def test_class_receiver_reassigned_is_not_joined(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, model):
        self.agent = Agent(model)
        self.register()
    def reset(self):
        self.agent = other
    def register(self):
        @self.agent.tool
        def read(ctx):
            pass
""")
    assert not data["scoped_registration_witnesses"]


def test_class_loop_preserves_unresolved_tool_not_global_same_name(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def tool():
    pass
class Wrapper:
    def __init__(self, model, tools):
        self.agent = Agent(model)
        for tool in tools:
            self.agent.tool(tool)
""")
    rows = data["scoped_registration_witnesses"]
    assert len(rows) == 1
    assert rows[0]["conditions"] == ["app.py:7:9"]
    assert rows[0]["tool_definition_site"] is None
    assert rows[0]["resolution"] == "unresolved"


def test_class_helper_before_allocation_is_not_joined(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, model):
        self.register()
        self.agent = Agent(model)
    def register(self):
        @self.agent.tool
        def read(ctx):
            pass
""")
    assert not data["scoped_registration_witnesses"]


def test_class_custom_dispatch_is_not_joined(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, model):
        self.agent = Agent(model)
        self.register()
    def __getattribute__(self, name):
        return other
    def register(self):
        @self.agent.tool
        def read(ctx):
            pass
""")
    assert not data["scoped_registration_witnesses"]


def test_replaced_helper_method_is_not_joined(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, model):
        self.agent = Agent(model)
        self.register = other
        self.register()
    def register(self):
        @self.agent.tool
        def read(ctx):
            pass
""")
    assert not data["scoped_registration_witnesses"]


def test_class_descriptor_blocks_receiver_join(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper:
    @property
    def agent(self):
        return other
    @agent.setter
    def agent(self, value):
        pass
    def __init__(self, model):
        self.agent = Agent(model)
        self.agent.tool(read)
""")
    assert not data["scoped_registration_witnesses"]


def test_inherited_descriptor_boundary(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper(Base):
    def __init__(self, model):
        self.agent = Agent(model)
        self.agent.tool(read)
""")
    assert not data["scoped_registration_witnesses"]


def test_dynamic_attribute_mutation_blocks_receiver_join(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, model):
        self.agent = Agent(model)
        setattr(self, "agent", other)
        self.agent.tool(read)
""")
    assert not data["scoped_registration_witnesses"]


def test_awaited_factory_tuple_and_literal_branch_specialization(tmp_path):
    factory = tmp_path / "factory.py"
    factory.write_text("""from pydantic_ai import Agent
def read():
    pass
def write():
    pass
async def build(model, enabled=True):
    agent = Agent(model)
    agent.tool(read)
    if enabled:
        agent.tool(write)
    return agent, model
""", encoding="utf-8")
    app = tmp_path / "app.py"
    app.write_text("""from factory import build
async def variants(model):
    reader, deps = await build(model, enabled=False)
    writer, deps2 = await build(model)
    not_awaited = build(model)
""", encoding="utf-8")
    data = build_pydantic_program_report(PythonSourceIndex(tmp_path, [factory, app]))
    invocations = data["factory_invocation_witnesses"]
    assert [row["caller_site"] for row in invocations] == ["app.py:3:26", "app.py:4:27"]
    assert all(row["return_tuple_index"] == 0 for row in invocations)
    assert [row["boolean_arguments"] for row in invocations] == [
        {"enabled": False}, {"enabled": True},
    ]
    rows = data["variant_registration_witnesses"]
    assert [row["condition_status"] for row in rows] == [
        "no_local_branch_anchor", "literal_branch_excluded",
        "no_local_branch_anchor", "literal_branch_selected",
    ]
    assert not data["semantic_discovery"]["entities"]
    assert all(row["effective_authority"] == "unresolved" for row in rows)


def test_factory_reassigned_return_and_invalid_call_not_joined(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def build(model):
    a = Agent(model)
    a = other
    return a
def good(model):
    a = Agent(model)
    return a
x = build('model')
y = good()
""")
    assert not data["factory_invocation_witnesses"]


def test_factory_parameter_mutation_does_not_specialize_branch(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def read():
    pass
def build(model, enabled):
    a = Agent(model)
    enabled = other
    if enabled:
        a.tool(read)
    return a
a = build('model', False)
""")
    rows = data["variant_registration_witnesses"]
    assert len(rows) == 1
    assert rows[0]["condition_status"] == "conditional_unresolved"


def test_coroutine_call_nested_inside_await_is_not_direct_await(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
async def build(model):
    a = Agent(model)
    return a
async def run():
    await build('model')()
""")
    assert not data["factory_invocation_witnesses"]


def test_nonlocal_parameter_mutation_retains_unknown_branch(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def tool():
    pass
def build(model, enabled):
    a = Agent(model)
    def change():
        nonlocal enabled
        enabled = True
    change()
    if enabled:
        a.tool(tool)
    return a
a = build('model', False)
""")
    assert data["variant_registration_witnesses"][0]["condition_status"] == "conditional_unresolved"


def test_callable_decorator_anchors_are_exact_and_keep_definition(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
@metadata(
    name='read',
)
@other
def read():
    pass
def build(model):
    a = Agent(model)
    a.tool(read)
    return a
""")
    row = data["scoped_registration_witnesses"][0]
    assert row["tool_definition_site"] == "app.py:6:1"
    assert row["tool_decorator_sites"] == ["app.py:2:2", "app.py:5:2"]
    assert row["effective_authority"] == "unresolved"


def test_nonlocal_owner_rebinding_blocks_registration_and_factory_join(tmp_path):
    data = report(tmp_path, """from pydantic_ai import Agent
def tool():
    pass
def build(model):
    a = Agent(model)
    def change():
        nonlocal a
        a = other
    change()
    a.tool(tool)
    return a
a = build('model')
""")
    assert not data["scoped_registration_witnesses"]
    assert not data["factory_invocation_witnesses"]
