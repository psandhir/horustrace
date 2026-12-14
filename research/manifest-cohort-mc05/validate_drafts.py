"""Validate v1 YAML and exact reference accounting, not semantic conformance."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import yaml

from horustrace.manifest_schema import validate

ROOT = Path(__file__).resolve().parent
DRAFT_FILENAME = "horustrace.manifest.draft.yaml"
ACTIVE_FILENAMES = {"horustrace.manifest.yaml", "horustrace.manifest.yml"}


def fail(field, message):
    raise ValueError(f"{field}: {message}")


def git_blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference-root", required=True, type=Path)
    args = parser.parse_args()
    index = json.loads((ROOT / "index.json").read_text())
    reference_bytes = (
        args.reference_root / "pydantic-source-reference-v1.json"
    ).read_bytes()
    cohort_bytes = (args.reference_root / "cohort.json").read_bytes()
    assert git_blob(reference_bytes) == index["reference_blob"]
    assert git_blob(cohort_bytes) == index["source_cohort_blob"]
    reference = json.loads(reference_bytes)
    cohort = json.loads(cohort_bytes)
    assert reference["status"] == "consolidated_candidate_reference_not_frozen"
    refs = {c["case_id"]: c for c in reference["cases"]}
    pins = {c["case_id"]: (c["repo"], c["sha"]) for c in cohort["cases"]}
    cases = index["cases"]
    assert len(cases) == len({c["case_id"] for c in cases}) == 34
    assert {c["case_id"] for c in cases} == set(refs) == set(pins)
    assert len({(c["repo"], c["sha"]) for c in cases}) == 34

    # Do not allow research data to become active policy of the scanner repo.
    assert not any(p.name in ACTIVE_FILENAMES for p in ROOT.rglob("*") if p.is_file())
    assert {p.relative_to(ROOT).as_posix() for p in ROOT.rglob(DRAFT_FILENAME)} == {
        c["manifest"] for c in cases
    }

    for c in cases:
        cid = c["case_id"]
        assert c["manifest"] == f"{cid}/{DRAFT_FILENAME}"
        ref = refs[cid]
        doc = yaml.safe_load((ROOT / c["manifest"]).read_text())
        validate(doc, fail)
        ledger = json.loads((ROOT / c["ledger"]).read_text())
        assert ledger["case_id"] == cid and ledger["source_sha"] == c["sha"]
        assert (ledger["repository"], c["sha"]) == pins[cid]
        assert (ref["repository"], ref["source_sha"]) == pins[cid]
        assert ledger["reference_commit"] == index["reference_commit"]
        assert ledger["reference_blob"] == index["reference_blob"]
        assert len(doc["agents"]) == c["draft_definitions"]
        assert len(ledger["nodes"]) == c["nodes"]
        assert len(ledger["relationships"]) == c["edges"]
        assert len(ledger["claims"]) == c["claims"]

        for field in ("nodes", "relationships", "claims"):
            original = {r["id"]: r for r in ref[field]}
            projected = {r["id"]: r for r in ledger[field]}
            assert len(original) == len(ref[field])
            assert len(projected) == len(ledger[field])
            assert set(original) == set(projected), (cid, field)
            for key, value in projected.items():
                orig = original[key]
                for k in ("kind", "status", "evidence_ids"):
                    assert value.get(k) == orig.get(k), (cid, key, k)
                if field == "relationships":
                    assert (value["from"], value["to"]) == (orig["from"], orig["to"])
                if field != "claims":
                    assert value["source_anchors"] == [
                        ref["source_evidence"][i] for i in orig["evidence_ids"]
                    ]
        ids = {n["id"] for n in ledger["nodes"]}
        assert all(
            e["from"] in ids and e["to"] in ids for e in ledger["relationships"]
        )
        assert len({
            (a["source"]["path"], a["source"]["line"]) for a in doc["agents"]
        }) == len(doc["agents"])
        for a, record in zip(doc["agents"], ledger["agent_declarations"], strict=True):
            assert a["name"] == record["name"] and a["source"] == record["source"]
            assert a.get("tools", []) == [{"name": n} for n in record["tools"]]
            assert a.get("mcp_servers", []) == record["mcp"]
            assert a.get("relationships", []) == record["bindings"]
            if "tool_policy" in a:
                assert a["tool_policy"]["allow"] == record["suggested_tool_allowlist"]
            assert record["reference_id"] in ids
        assert c["draft_definitions"] + c["notebook_definitions"] == c["source_definitions"]
        assert c["source_definitions"] == sum(
            n["kind"] == "agent_definition" for n in ref["nodes"]
        )
        assert c["tool_bindings"] == sum(len(a.get("tools", [])) for a in doc["agents"])
        assert c["mcp_client_bindings"] == sum(
            len(a.get("mcp_servers", [])) for a in doc["agents"]
        )
        components = doc.get("repository_inventory", {}).get("components", [])
        links = doc.get("repository_inventory", {}).get("mcp_links", [])
        assert len(components) == c["components"]
        assert len(links) == c["provider_export_links"]
        assert components == [
            {k: p[k] for k in ("kind", "name", "source")}
            for p in ledger["repository_components"]
        ]
        assert links == [
            {
                "kind": link["kind"],
                "from": {k: link["from"][k] for k in ("name", "source")},
                "to": {k: link["to"][k] for k in ("name", "source")},
            }
            for link in ledger["mcp_links"]
        ]
        print(f"{cid}: schema and pinned reference accounting passed")

    for key, value in index["totals"].items():
        assert sum(c[key] for c in cases) == value
    print(json.dumps({
        "schema_validated": len(cases),
        "totals": index["totals"],
        "strict_conformance_validated": False,
        "score_eligible": False,
    }, indent=2))


if __name__ == "__main__":
    main()
