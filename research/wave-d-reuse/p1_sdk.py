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

# Source-reviewed implementation signatures, not production semantic contracts.
# Each tag was resolved to an immutable commit and its exact Agent source blob.
# Older releases have a flat agent.py module. These pins are enabled only in
# the expanded cohort experiment, never in the original eight-case P1 run.
RESEARCH_PINS = {
    "0.0.12": ("98681d7a8ae82a92a28c9bad343adc96ce410ad1", "30199ae4af3827dda8c38ccb92cf4add96b3dcbf", "pydantic_ai_slim/pydantic_ai/agent.py", (92, 513, 585)),
    "0.0.18": ("6d210c2dc167c4ff0afa3874e8e13872eacd5ad7", "6966a655213d9ba9c4c00afa90e8e8f5861bca37", "pydantic_ai_slim/pydantic_ai/agent.py", (120, 779, 851)),
    "1.31.0": ("ad6e79957a99de859cb793398b73631d4bae980b", "19edb4a6193e3f15e03c78af2f94fd0e442f073c", SDK_PATH, (212, 1037, 1148)),
    "1.55.0": ("282b30ea07cdd60103d53598ff50ff48340fe9a8", "5bf780dfdddf444021ffa6d200ecab8b2ea1edb6", SDK_PATH, (236, 1171, 1287)),
    "1.69.0": ("529c049534d7e7e9fa9715bfbc61c14c549c093e", "1fedd57136e0d13a7fcf51b770192e3b70791497", SDK_PATH, (240, 1204, 1329)),
    "1.77.0": ("a282bcade2c2a75847806bbba9cf511dd0623019", "18c1651dac6844e0df9a554009146d689d70d392", SDK_PATH, (280, 1981, 2111)),
    "2.0.0": ("e19e18065a13be0490483ad3c5601d232af8185b", "39b13a070860b00254739d51db84dfd00673fe2c", SDK_PATH, (322, 2064, 2200)),
    "2.7.0": ("e6ff64409f74124de581068be644a3dbf8999e7d", "4287998186d856b773a0084b3c57b303453666f1", SDK_PATH, (323, 2100, 2236)),
    "2.5.0": ("7ab3bff5e09ae950992a714f00b49c7a8e700054", "5580a769a188610567ced3e07914560c94f8833e", SDK_PATH, (322, 2065, 2201)),
    "2.5.1": ("8fb1144e529cdb10caca121b68c9de687eab77be", "5580a769a188610567ced3e07914560c94f8833e", SDK_PATH, (322, 2065, 2201)),
}


def projection_pins(*, expand=False):
    pins = {v: (commit, blob, SDK_PATH, starts)
            for v, (commit, blob, starts) in PINS.items()}
    if expand:
        if set(pins) & set(RESEARCH_PINS):
            raise ValueError("duplicate projection version")
        pins.update(RESEARCH_PINS)
    return pins


def git_blob(raw: bytes) -> str:
    # Git object identity, not a security signature. SHA256 retained separately.
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw,
                        usedforsecurity=False).hexdigest()


def projection(raw: bytes, version: str, *, expand=False) -> tuple[str, dict]:
    commit, blob, upstream_path, starts = projection_pins(expand=expand)[version]
    if git_blob(raw) != blob:
        raise ValueError("SDK blob mismatch")
    tree = ast.parse(raw, filename=upstream_path)
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "Agent"]
    if len(classes) != 1:
        raise ValueError("ambiguous SDK Agent declaration")
    cls = classes[0]
    output = ["from typing import Any", "", "class Agent:"]
    provenance = {"version": version, "commit": commit, "blob": blob,
                  "sha256": hashlib.sha256(raw).hexdigest(), "upstream_path": upstream_path,
                  "methods": {}, "qualification": "shape-only signature projection"}
    for name, line in zip(METHODS, starts, strict=True):
        candidates = [n for n in cls.body if isinstance(n, ast.FunctionDef)
                      and n.name == name and n.lineno == line]
        if len(candidates) != 1:
            raise ValueError(f"reviewed method anchor absent: {name}:{line}")
        method = candidates[0]
        if any((isinstance(d, ast.Name) and d.id == "overload")
               or (isinstance(d, ast.Attribute) and d.attr == "overload")
               for d in method.decorator_list):
            raise ValueError("projection must use implementation signature, not overload")
        args = copy.deepcopy(method.args)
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


def install_projection(root: Path, index, dependency: dict, sdk_dir: Path, *,
                       expand=False) -> dict:
    selected = dependency.get("declared_lock_version_candidate")
    pins = projection_pins(expand=expand)
    if selected not in pins or dependency.get("boundaries"):
        return {"status": "unresolved_version_contract", "selected_version": selected}
    contract = dependency.get("contract")
    if selected in PINS:
        if not contract:
            return {"status": "unresolved_version_contract", "selected_version": selected}
        if (contract["source_commit"], contract["blob_sha"]) != PINS[selected][:2]:
            raise ValueError("SDK pin differs from existing reviewed contract")
        basis = "existing_reviewed_semantic_contract"
    else:
        # Only the existing strict root declaration/lock selector can enable
        # a research-only signature; never use a version range, guessed
        # installed version, unresolved project scope, or target import.
        if (not expand
                or dependency.get("selection") != "root_declaration_and_lock_candidate"
                or dependency.get("boundaries") != []
                or dependency.get("installed_version") != "not_verified"
                or dependency.get("runtime_compatibility") != "not_verified"):
            return {"status": "unresolved_version_contract", "selected_version": selected}
        if contract is not None:
            commit, blob, path, starts = pins[selected]
            if (contract.get("version") != selected or contract.get("source_commit") != commit
                    or contract.get("blob_sha") != blob or contract.get("path") != path
                    or tuple(contract.get(k, [None])[0] for k in
                             ("constructor_signature", "tool_signature", "tool_plain_signature")) != starts):
                raise ValueError("expanded semantic contract differs from reviewed projection pin")
            basis = "existing_reviewed_semantic_contract"
        else:
            basis = "research_signature_only_no_production_semantic_contract"
    # Never overwrite or shadow a target-local SDK lookalike, even an excluded
    # or unsupported module. Reject a name collision in any staged source root.
    if any(m == "pydantic_ai" or m.startswith("pydantic_ai.")
           for m in (*index.modules, *index.blocked)) or any(
        p.exists() for p in (root / "pydantic_ai", root / "pydantic_ai.py",
                             root / "src/pydantic_ai", root / "src/pydantic_ai.py")
    ):
        return {"status": "local_sdk_collision", "selected_version": selected}
    source, provenance = projection((sdk_dir / (selected + ".txt")).read_bytes(), selected,
                                    expand=expand)
    target = root / "pydantic_ai"
    target.mkdir()
    (target / "__init__.py").write_text(source, encoding="utf-8")
    return {"status": "projected", "selected_version": selected,
            "projection_path": "pydantic_ai/__init__.py", "contract_basis": basis, **provenance}


def install_scoped_projection(root: Path, index, contract: dict, sdk_dir: Path) -> dict:
    """Exact reviewed contract in a disposable scope; never fake root selection."""
    version = contract["version"]
    from horustrace.pydantic_sdk_contracts import _CONTRACTS

    if contract != _CONTRACTS.get(version):
        raise ValueError("scoped SDK contract not reviewed")
    commit, blob, path, starts = projection_pins(expand=True)[version]
    if (contract["source_commit"], contract["blob_sha"], contract["path"],
            tuple(contract[key][0] for key in (
                "constructor_signature", "tool_signature", "tool_plain_signature"))) != (
            commit, blob, path, starts):
        raise ValueError("scoped SDK contract differs from pin")
    if any("pydantic_ai" in name.split(".") for name in (*index.modules, *index.blocked)):
        raise ValueError("scoped SDK collision")
    if any("pydantic_ai" in item.parts or item.name == "pydantic_ai.py"
           for item in (p.relative_to(root) for p in root.rglob("*"))):
        raise ValueError("scoped SDK collision")
    source, provenance = projection((sdk_dir / (version + ".txt")).read_bytes(), version, expand=True)
    target = root / "pydantic_ai"
    target.mkdir()
    (target / "__init__.py").write_text(source, encoding="utf-8")
    return {"status": "projected", "selected_version": version,
            "projection_path": "pydantic_ai/__init__.py",
            "contract_basis": "reviewed_scoped_source_contract_only", **provenance}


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

