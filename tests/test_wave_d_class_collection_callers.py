from pathlib import Path

import pytest

from horustrace.pydantic_program_candidate import build_pydantic_program_report
from horustrace.python_program import PythonSourceIndex


def build(tmp_path: Path, files: dict[str, str]):
    paths = []
    for path, content in files.items():
        file = tmp_path / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content, encoding="utf-8")
        paths.append(file)
    return build_pydantic_program_report(PythonSourceIndex(tmp_path, paths))


WRAPPER = """from pydantic_ai import Agent
class Wrapper:
    def __init__(self, model, *, tools=None):
        self.tools = tools or []
        self.agent = Agent(model)
        for tool in self.tools:
            self.agent.tool(tool)
    def inspect(self, obj):
        return vars(obj)
"""

PRODUCER = """def read():
    pass
def write():
    pass
def select(level):
    if level == 1:
        return []
    elif level == 2:
        return [read]
    else:
        return [read, write]
"""

def test_conditional_collection_forwarded_to_lexical_class(tmp_path):
    data = build(tmp_path, {
        "pkg/wrapper.py": WRAPPER,
        "pkg/tools.py": PRODUCER,
        "pkg/app.py": """from .wrapper import Wrapper
from .tools import select
class Service:
    def __init__(self, level, model):
        tools = select(level)
        self.wrapper = Wrapper(model, tools=tools)
""",
    })
    rows = data["class_collection_caller_witnesses"]
    assert len(rows) == 1
    row = rows[0]
    assert row["caller_binding_basis"] == "lexical_local_class_dispatch_unresolved"
    assert row["membership_status"] == "conditional_return_membership_candidate"
    assert [[tool["name"] for tool in arm["items"]] for arm in row["alternatives"]] == [
        [], ["read"], ["read", "write"],
    ]
    assert [[p["polarity"] for p in arm["conditions"]] for arm in row["alternatives"]] == [
        [True], [False, True], [False, False],
    ]
    assert row["class_dispatch_unresolved"]
    assert row["effective_authority"] == "unresolved"
    assert not data["score_eligible"]


def test_literal_level_specializes_without_union(tmp_path):
    data = build(tmp_path, {
        "wrapper.py": WRAPPER, "tools.py": PRODUCER,
        "app.py": "from wrapper import Wrapper\nfrom tools import select\na = Wrapper('m', tools=select(2))\n",
    })
    arms = data["class_collection_caller_witnesses"][0]["alternatives"]
    assert len(arms) == 1
    assert [item["name"] for item in arms[0]["items"]] == ["read"]


@pytest.mark.parametrize("middle", [
    "tools = other",
    "escape(tools)",
    "alias = tools",
])
def test_rebinding_and_escape_prevent_caller_membership(tmp_path, middle):
    data = build(tmp_path, {
        "wrapper.py": WRAPPER, "tools.py": PRODUCER,
        "app.py": (
            "from wrapper import Wrapper\nfrom tools import select\n"
            "def make(level):\n    tools = select(level)\n    " + middle
            + "\n    return Wrapper('m', tools=tools)\n"
        ),
    })
    assert not data["class_collection_caller_witnesses"][0]["alternatives"]


def test_exec_veto_and_invalid_signature(tmp_path):
    data = build(tmp_path, {
        "wrapper.py": WRAPPER + "\nexec(source)\n",
        "app.py": "from wrapper import Wrapper\na = Wrapper('m')\n",
    })
    assert not data["class_collection_caller_witnesses"]
    data = build(tmp_path, {
        "wrapper.py": WRAPPER,
        "app.py": "from wrapper import Wrapper\na = Wrapper('m', 'extra')\n",
    })
    assert not data["class_collection_caller_witnesses"]


def test_opaque_producer_not_enumerated(tmp_path):
    data = build(tmp_path, {
        "wrapper.py": WRAPPER,
        "tools.py": "def read():\n    pass\ndef select(level):\n    mutate()\n    return [read]\n",
        "app.py": "from wrapper import Wrapper\nfrom tools import select\na = Wrapper('m', tools=select(2))\n",
    })
    assert not data["class_collection_caller_witnesses"][0]["alternatives"]
