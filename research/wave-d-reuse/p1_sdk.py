"""Construct a deliberately shape-only SDK projection from exact reviewed Git blobs."""
from __future__ import annotations

import ast
import copy
import hashlib
from pathlib import Path

# Same reviewed contracts as horustrace.pydantic_sdk_contracts. Verification
# uses the immutable source blob, not a package installed in this environment.
PINS = {
    "1.59.0": ("282e68d1489b84759c6f6a3732db4ca3f14c86a4", "7ebfe7601fa1946ea52b629e983adc4c92ee3079", (236, 1180, 1296)),
    "1.70.0": ("1344df70b2503f47d5887c45c335a79aa6dabd3a", "1fedd57136e0d13a7fcf51b770192e3b70791497", (240, 1204, 1329)),
    "1.94.0": ("db68badd8234c1bf48bcb347d1f3b5269a9f22d4", "3ddb005854c1b351ca2e36451ebe54fb5bc437a3", (297, 2204, 2339)),
}
SDK_PATH = "pydantic_ai_slim/pydantic_ai/agent/__init__.py"
METHODS = ("__init__", "tool", "tool_plain")


def git_blob(raw: bytes) -> str:
    # Git object identity, not a security signature. SHA256 retained separately.
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw,
                        usedforsecurity=False).hexdigest()


def projection(raw: bytes, version: str) -> tuple[str, dict]:
    commit, blob, starts = PINS[version]
    if git_blob(raw) != blob:
        raise ValueError("SDK blob mismatch")
    tree = ast.parse(raw, filename=SDK_PATH)
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Agent"]
    if len(classes) != 1:
        raise ValueError("ambiguous SDK Agent declaration")
    cls = classes[0]
    output = ["from typing import Any", "", "class Agent:"]
    provenance = {"version": version, "commit": commit, "blob": blob,
                  "sha256": hashlib.sha256(raw).hexdigest(), "upstream_path": SDK_PATH,
                  "methods": {}, "qualification": "shape-only signature projection"}
    for name, line in zip(METHODS, starts, strict=True):
        candidates = [n for n in cls.body if isinstance(n, ast.FunctionDef)
                      and n.name == name and n.lineno == line]
        if len(candidates) != 1:
            raise ValueError(f"reviewed method anchor absent: {name}:{line}")
        args = copy.deepcopy(candidates[0].args)
        for item in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                     *([args.vararg] if args.vararg else []),
                     *([args.kwarg] if args.kwarg else [])):
            item.annotation = None if item.arg == "self" else ast.Name(id="Any", ctx=ast.Load())
            item.type_comment = None
        # Preserve default presence, positional/keyword rules, and **kwargs.
        # Default values and original type semantics are deliberately not modeled.
        args.defaults = [ast.Constant(None) for _ in args.defaults]
        args.kw_defaults = [None if d is None else ast.Constant(None) for d in args.kw_defaults]
        ret = "None" if name == "__init__" else "Any"
        projected_line = len(output) + 1
        output.append(f"    def {name}({ast.unparse(args)}) -> {ret}: ...")
        provenance["methods"][name] = {"upstream_line": line, "projection_line": projected_line}
    provenance["class"] = {"upstream_line": cls.lineno, "projection_line": 3}
    result = "\n".join(output) + "\n"
    ast.parse(result)
    provenance["projection_sha256"] = hashlib.sha256(result.encode()).hexdigest()
    return result, provenance


def install_projection(root: Path, index, dependency: dict, sdk_dir: Path) -> dict:
    selected = dependency.get("declared_lock_version_candidate")
    if selected not in PINS or not dependency.get("contract") or dependency.get("boundaries"):
        return {"status": "unresolved_version_contract", "selected_version": selected}
    contract = dependency["contract"]
    if (contract["source_commit"], contract["blob_sha"]) != PINS[selected][:2]:
        raise ValueError("SDK pin differs from existing reviewed contract")
    # Never overwrite or shadow a target-local SDK lookalike, even an excluded
    # or unsupported module. Reject a name collision in any staged source root.
    if any(m == "pydantic_ai" or m.startswith("pydantic_ai.")
           for m in (*index.modules, *index.blocked)) or any(
        p.exists() for p in (root / "pydantic_ai", root / "pydantic_ai.py",
                             root / "src/pydantic_ai", root / "src/pydantic_ai.py")
    ):
        return {"status": "local_sdk_collision", "selected_version": selected}
    source, provenance = projection((sdk_dir / (selected + ".txt")).read_bytes(), selected)
    target = root / "pydantic_ai"
    target.mkdir()
    (target / "__init__.py").write_text(source, encoding="utf-8")
    return {"status": "projected", "selected_version": selected,
            "projection_path": "pydantic_ai/__init__.py", **provenance}


def witnesses(ref):
    result = []
    # V1 uses relationships, not edges. Fail closed on a missing population.
    for group in ("nodes", "relationships", "claims"):
        for record in ref[group]:
            kind = record["kind"]
            if kind not in {"agent_definition", "local_tool", "local_tool_binding",
                            "agent_identity_witness", "negative_claim"}:
                continue
            anchors = []
            for eid in record["evidence_ids"]:
                row = ref["source_evidence"][eid]
                anchors.append({"path": row["path"], "line": row["line_start"],
                                "cell": row.get("cell")})
            result.append({"id": record["id"], "kind": kind, "status": record.get("status"),
                           "attributes": record.get("attributes", {}),
                           "from": record.get("from"), "to": record.get("to"), "anchors": anchors})
    return result

