"""Validate v1 YAML shape and pinned reference accounting, not semantic conformance."""
import json
from pathlib import Path
import yaml
from horustrace.manifest_schema import validate

ROOT = Path(__file__).resolve().parent

def fail(field, message):
    raise ValueError(f"{field}: {message}")

def main():
    index = json.loads((ROOT / "index.json").read_text())
    cases = index["cases"]
    assert len(cases) == len({c["case_id"] for c in cases}) == 34
    assert len({(c["repo"], c["sha"]) for c in cases}) == 34
    for c in cases:
        doc = yaml.safe_load((ROOT / c["manifest"]).read_text())
        validate(doc, fail)
        ledger = json.loads((ROOT / c["ledger"]).read_text())
        assert ledger["case_id"] == c["case_id"] and ledger["source_sha"] == c["sha"]
        assert ledger["reference_commit"] == index["reference_commit"]
        assert len(doc["agents"]) == c["draft_definitions"]
        assert len(ledger["nodes"]) == c["nodes"] and len(ledger["relationships"]) == c["edges"]
        assert len(ledger["claims"]) == c["claims"]
        ids = {n["id"] for n in ledger["nodes"]}
        assert len(ids) == c["nodes"]
        assert all(e["from"] in ids and e["to"] in ids for e in ledger["relationships"])
        assert len({(a["source"]["path"], a["source"]["line"]) for a in doc["agents"]}) == len(doc["agents"])
        assert all(a["tools"] == [{"name": n} for n in a["tool_policy"]["allow"]] for a in doc["agents"] if "tool_policy" in a)
        assert c["draft_definitions"] + c["notebook_definitions"] == c["source_definitions"]
    for key, value in index["totals"].items():
        assert sum(c[key] for c in cases) == value
    print(json.dumps({"schema_validated": len(cases), "totals": index["totals"], "strict_conformance_validated": False, "score_eligible": False}, indent=2))

if __name__ == "__main__":
    main()
