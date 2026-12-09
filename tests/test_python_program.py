import ast
from pathlib import Path

import pytest

from horustrace.python_program import PythonSourceIndex, bind_call_arguments


def write(root: Path, path: str, content: str) -> Path:
    result = root / path
    result.parent.mkdir(parents=True, exist_ok=True)
    result.write_text(content, encoding="utf-8")
    return result


def test_cross_module_reexport_and_alias(tmp_path):
    paths = [
        write(tmp_path, "src/pkg/factory.py", "def build(name):\n    return name\n"),
        write(tmp_path, "src/pkg/__init__.py", "from .factory import build as create\n"),
        write(tmp_path, "app.py", "from pkg import create\nagent_factory = create\n"),
    ]
    index = PythonSourceIndex(tmp_path, paths, source_roots=(Path("src"),))
    result = index.resolve("app", "agent_factory", before=3)
    assert result.symbol is not None
    assert result.symbol.module == "pkg.factory"
    assert result.symbol.name == "build"
    assert [item.path for item in result.witnesses] == [
        "app.py", "app.py", "src/pkg/__init__.py", "src/pkg/factory.py",
    ]
    assert index.modules["pkg.factory"].scope.lookup("build").is_local()
    assert index.resolve("app", "agent_factory", before=2).reason == "binding_not_prior"


def test_nested_locals_do_not_collide_with_module(tmp_path):
    path = write(tmp_path, "app.py", "def factory():\n    return 1\ndef f():\n    factory = 2\n")
    index = PythonSourceIndex(tmp_path, [path])
    assert index.resolve("app", "factory").symbol.kind == "function"


@pytest.mark.parametrize("source", [
    "from pydantic_ai import Agent\nAgent = other\n",
    "from pydantic_ai import Agent\nif unknown:\n    Agent = other\n",
    "from pydantic_ai import Agent\ntry:\n    pass\nexcept Exception as Agent:\n    pass\n",
    "from pydantic_ai import Agent\nmatch value:\n    case {'a': Agent}:\n        pass\n",
    "from pydantic_ai import Agent\nmatch value:\n    case [*Agent]:\n        pass\n",
    "from pydantic_ai import Agent\nmatch value:\n    case {**Agent}:\n        pass\n",
    "from pydantic_ai import Agent\nfrom other import *\n",
    "from pydantic_ai import Agent\ndef f():\n    global Agent\n",
    "from pydantic_ai import Agent\nexec(code)\n",
    "from pydantic_ai import Agent\nif (x := 1):\n    pass\n",
])
def test_uncertain_import_is_not_resolved(tmp_path, source):
    path = write(tmp_path, "app.py", source)
    assert PythonSourceIndex(tmp_path, [path]).resolve("app", "Agent").symbol is None


def test_external_imports_are_only_declarations(tmp_path):
    path = write(tmp_path, "app.py", "from pydantic_ai import Agent as A\nimport pydantic_ai as p\n")
    index = PythonSourceIndex(tmp_path, [path])
    symbol = index.resolve("app", "A").symbol
    assert (symbol.module, symbol.name, symbol.kind) == ("pydantic_ai", "Agent", "external_import")
    assert index.resolve("app", "p").symbol.kind == "module_import"
    assert index.resolve("app", "missing").symbol is None


def test_cycles_and_budgets(tmp_path):
    a = write(tmp_path, "a.py", "from b import x\n")
    b = write(tmp_path, "b.py", "from a import x\n")
    assert PythonSourceIndex(tmp_path, [a, b]).resolve("a", "x").reason == "resolution_cycle"
    index = PythonSourceIndex(tmp_path, [a, b], max_hops=1)
    assert index.resolve("a", "x").reason == "resolution_budget_exhausted"


def test_duplicate_module_and_invalid_source(tmp_path):
    a = write(tmp_path, "a.py", "x = 1\n")
    b = write(tmp_path, "src/a.py", "x = 2\n")
    invalid = write(tmp_path, "broken.py", "def broken(\n")
    caller = write(tmp_path, "caller.py", "from broken import x\n")
    index = PythonSourceIndex(tmp_path, [a, b, invalid, caller], source_roots=(Path("src"),))
    assert index.resolve("a", "x").symbol is None
    assert index.resolve("caller", "x").symbol is None
    assert set(index.diagnostics.values()) == {
        "ambiguous_module", "unreadable_or_invalid_source",
    }


def test_paths_and_byte_budget(tmp_path):
    path = write(tmp_path, "app.py", "x = 123456789\n")
    index = PythonSourceIndex(tmp_path, [path, path, Path("../outside.py")], max_source_bytes=4)
    assert set(index.diagnostics.values()) == {"unapproved_path", "source_budget_exhausted"}
    assert index.resolve("app", "x").symbol is None
    with pytest.raises(ValueError):
        PythonSourceIndex(tmp_path, [path], source_roots=(Path(".."),))
    with pytest.raises(ValueError):
        PythonSourceIndex(tmp_path, [path], max_hops=0)


def test_relative_boundary_and_alias_order(tmp_path):
    paths = [
        write(tmp_path, "app.py", "from . import x\n"),
        write(tmp_path, "other.py", "a = b\nb = 2\n"),
        write(tmp_path, "pkg/nested.py", "from .missing import y\n"),
    ]
    index = PythonSourceIndex(tmp_path, paths)
    assert index.resolve("app", "x").reason == "invalid_relative_import"
    assert index.resolve("other", "a").reason == "binding_not_prior"
    assert index.resolve("pkg.nested", "y").reason == "unresolved_local_import"
    assert index.resolve("other", "b").reason == "source_assignment"


def test_argument_binding_retains_default_origin():
    function = ast.parse("def build(a, /, b=2, *, c, d=4):\n    return a\n").body[0]
    call = ast.parse("build(1, c=3)", mode="eval").body
    result = bind_call_arguments(function, call)
    assert {name: (arg.expression.value, arg.origin) for name, arg in result.items()} == {
        "a": (1, "caller"), "b": (2, "definition"),
        "c": (3, "caller"), "d": (4, "definition"),
    }


@pytest.mark.parametrize("source", [
    "build(a=1, c=3)", "build(1)", "build(1, 2, 3, c=4)",
    "build(*values, c=3)", "build(1, **values)", "build(1, c=3, c=4)",
    "build(1, c=3, extra=4)", "build(1, 2, b=3, c=4)",
])
def test_invalid_or_expanded_arguments_are_unresolved(source):
    function = ast.parse("def build(a, /, b=2, *, c):\n    return a\n").body[0]
    assert bind_call_arguments(function, ast.parse(source, mode="eval").body) is None


def test_variadic_definition_is_unresolved():
    function = ast.parse("def build(*args):\n    return args\n").body[0]
    assert bind_call_arguments(function, ast.parse("build(1)", mode="eval").body) is None
