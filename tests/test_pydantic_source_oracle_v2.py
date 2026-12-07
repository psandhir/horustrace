"""Reject ambiguous same-name and wrong-source matches without fuzzy fallback."""
from scripts.pydantic_source_oracle_v2 import compare_inventory


def _row(path: str, scope: str = "First", line: int = 10) -> dict:
    return {
        "path": path, "scope": scope, "binding": "self.agent", "line": line,
        "binding_kind": "direct", "constructor_sites": [line],
        "status": "source_qualified",
    }


def test_exact_source_scope_and_path_match() -> None:
    truth = [_row("a.py"), _row("b.py"), _row("a.py", "Second")]
    assert compare_inventory(truth, list(reversed(truth)))["passed"]
    result = compare_inventory(truth, [_row("a.py"), _row("b.py"), _row("c.py")])
    assert result["exact_matches"] == 2
    assert not result["passed"]


def test_duplicates_and_close_line_numbers_do_not_pass() -> None:
    truth = [_row("a.py")]
    assert not compare_inventory(truth, [_row("a.py"), _row("a.py")])["passed"]
    assert not compare_inventory(truth, [_row("a.py", line=11)])["passed"]
    assert not compare_inventory(truth, [{"status": "unresolved_source"}])["passed"]
