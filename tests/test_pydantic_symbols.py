"""Exact registration witnesses must not cross lexical agent bindings."""
import ast

from horustrace.pydantic_symbols import ScopedSymbolIndex


def _witnesses(source: str) -> list[list[dict[str, object]]]:
    tree = ast.parse(source)
    index = ScopedSymbolIndex(tree)
    results = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Call):
            continue
        if not isinstance(node.value.func, ast.Name) or node.value.func.id != "Agent":
            continue
        target = node.targets[0]
        results.append(index.registrations(node.value, ast.unparse(target)))
    return results


def test_sibling_functions_with_same_tool_name_have_distinct_witnesses() -> None:
    result = _witnesses("""def first():
    agent = Agent("one")
    @agent.tool_plain
    def lookup():
        return "one"

def second():
    agent = Agent("two")
    def lookup():
        return "two"
    agent.tool_plain(lookup)
""")
    assert len(result) == 2
    first, second = result[0][0], result[1][0]
    assert first["tool_name"] == second["tool_name"] == "lookup"
    assert first["tool_definition_line"] == 4
    assert second["tool_definition_line"] == 9
    assert first["binding_origin"] == "decorator"
    assert second["binding_origin"] == "explicit_registration"
    assert first["runtime_effectiveness"] == second["runtime_effectiveness"] == "not_verified"


def test_self_attribute_registration_resolves_only_in_same_method() -> None:
    result = _witnesses("""class First:
    def __init__(self):
        self.agent = Agent("one")
        @self.agent.tool
        def first_tool():
            return "one"

    def refresh(self):
        @self.agent.tool
        def other_tool():
            return "other"

class Second:
    def __init__(self):
        self.agent = Agent("two")
        @self.agent.tool_plain
        def second_tool():
            return "two"
""")
    assert [{item["tool_name"] for item in rows} for rows in result] == [
        {"first_tool"}, {"second_tool"}
    ]


def test_rebinding_and_nonlocal_receivers_remain_unresolved() -> None:
    assert _witnesses("""def configure():
    agent = Agent("one")
    agent = other
    @agent.tool_plain
    def lookup():
        return "wrong"
""") == [[]]
    assert _witnesses("""def configure():
    global agent
    agent = Agent("one")
    @agent.tool_plain
    def lookup():
        return "wrong"
""") == [[]]


def test_registration_after_control_boundary_or_ambiguous_function_is_unresolved() -> None:
    assert _witnesses("""def configure(enabled):
    agent = Agent("one")
    if enabled:
        return
    @agent.tool_plain
    def lookup():
        return "maybe"
""") == [[]]
    assert _witnesses("""def configure():
    agent = Agent("one")
    def lookup():
        return "one"
    def lookup():
        return "two"
    agent.tool_plain(lookup)
""") == [[]]


def test_other_scope_function_reference_does_not_resolve_by_name() -> None:
    assert _witnesses("""def sibling():
    def lookup():
        return "wrong"

def configure():
    agent = Agent("one")
    agent.tool_plain(lookup)
""") == [[]]
