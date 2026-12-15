"""Study-only receiver provenance evidence: source parse, never target import/execution.

Redacts literal values. Evidence candidates are not runtime reachability or truth labels.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile
from pydantic_source_inventory_v1 import MANIFEST, git, units, role

IDS = {151,154,155,167,174,176,177,178}
METHODS = {"get","post","put","patch","delete","execute","commit","write","read","replace","remove",
           "run","open","read_text","write_text","read_bytes","write_bytes","mkdir","unlink","rename",
           "model_validate","model_validate_json","validate_python","validate_json","request_approval"}

class Redact(ast.NodeTransformer):
    def visit_Constant(self, node):
        return ast.copy_location(ast.Constant(value="<literal:" + type(node.value).__name__ + ">"), node)
    def visit_JoinedStr(self, node):
        return ast.copy_location(ast.Constant(value="<formatted_string>"), node)

def shape(node):
    if node is None:
        return None
    try:
        return ast.unparse(Redact().visit(copy.deepcopy(node)))[:240]
    except (ValueError, TypeError, RecursionError):
        return type(node).__name__

def name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        root = name(node.value)
        return root + "." + node.attr if root else "." + node.attr
    if isinstance(node, ast.Subscript):
        return name(node.value)
    return ""

def evidence(source, cell):
    tree = ast.parse(source)
    parents = {c:p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
    def scope(n):
        names = []
        while n in parents:
            n = parents[n]
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(n.name)
        return ".".join(reversed(names)) or "<module>"
    def loc(n):
        return {"line": n.lineno, "end_line": n.end_lineno, "column": n.col_offset,
                "end_column": n.end_col_offset, "scope": scope(n), "cell": cell}
    bindings = []
    imports = []
    returns = []
    def binding(n, target, value, kind, annotation=None, own_scope=None):
        if isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                binding(n, elt, value, kind + "_unpack", annotation, own_scope)
            return
        t = name(target)
        if t:
            b = {**loc(n),"target":t,"kind":kind,"value":shape(value),"annotation":shape(annotation)}
            if own_scope is not None:
                b["scope"] = own_scope
            if isinstance(value, ast.Dict):
                b["literal_kind"] = "dict"
            elif isinstance(value, (ast.List,ast.Set,ast.Tuple)):
                b["literal_kind"] = type(value).__name__.lower()
            elif isinstance(value, (ast.Constant,ast.JoinedStr)):
                b["literal_kind"] = "str" if isinstance(value,ast.JoinedStr) or isinstance(value.value,str) else type(value.value).__name__
            bindings.append(b)
    for n in ast.walk(tree):
        if isinstance(n, (ast.Import,ast.ImportFrom)):
            for a in n.names:
                imports.append({**loc(n),"local":a.asname or a.name.split(".")[0],
                                "qualified":".".join(x for x in (getattr(n,"module",None),a.name) if x),
                                "relative_level":getattr(n,"level",0)})
        elif isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
            q = n.name if scope(n)=="<module>" else scope(n)+"."+n.name
            returns.append({**loc(n),"qualified":q,"annotation":shape(n.returns)})
            for a in n.args.posonlyargs+n.args.args+n.args.kwonlyargs:
                binding(a,ast.Name(id=a.arg,ctx=ast.Store()),None,"parameter",a.annotation,q)
        elif isinstance(n,ast.Assign):
            for t in n.targets:
                binding(n,t,n.value,"assignment")
        elif isinstance(n,ast.AnnAssign):
            binding(n,n.target,n.value,"annotated_assignment",n.annotation)
        elif isinstance(n,ast.NamedExpr):
            binding(n,n.target,n.value,"named_expression")
        elif isinstance(n,(ast.For,ast.AsyncFor,ast.comprehension)):
            owner = n if hasattr(n,"lineno") else n.target
            binding(owner,n.target,n.iter,"iteration")
        elif isinstance(n,(ast.With,ast.AsyncWith)):
            for item in n.items:
                if item.optional_vars:
                    binding(n,item.optional_vars,item.context_expr,"context_manager")
        elif isinstance(n,ast.AugAssign):
            binding(n,n.target,n.value,"augmented_assignment")
    index = {}
    for b in bindings:
        index.setdefault(b["target"],[]).append(b)
    out = []
    for n in ast.walk(tree):
        if not isinstance(n,ast.Call):
            continue
        symbol = name(n.func)
        if not isinstance(n.func,ast.Attribute) or n.func.attr not in METHODS:
            continue
        receiver = name(n.func.value)
        q = scope(n)
        # Preserve alternatives rather than asserting last assignment dominates control flow.
        origins = [b for b in index.get(receiver,[]) if
                   (b["scope"] in ("<module>",q) and b["line"] <= n.lineno)
                   or (receiver.startswith("self.") and q.rsplit(".",1)[0]+".__init__" == b["scope"])]
        contexts = []
        p=n
        while p in parents:
            p=parents[p]
            if isinstance(p,(ast.If,ast.While,ast.IfExp)):
                contexts.append({"line":p.lineno,"condition":shape(p.test)})
            elif isinstance(p,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                break
        out.append({**loc(n),"symbol":symbol,"receiver":receiver,"receiver_expression":shape(n.func.value),
                    "origins":origins,"condition_candidates":contexts,
                    "qualified_import_candidates":[x for x in imports if receiver and receiver.split(".")[0]==x["local"]],
                    "return_annotation_candidates":[r for r in returns if any((b.get("value") or "").startswith(r["qualified"].split(".")[-1]+"(") for b in origins)],
                    "runtime_target_verified":False})
    return {"cell":cell,"calls":out,"binding_count":len(bindings)}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--shard",type=int,choices=range(4),required=True)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    cases=json.loads(MANIFEST.read_text())["cases"]
    selected=[c for c in cases[args.shard::4] if int(c["case_id"].split("-")[-1]) in IDS]
    summaries=[]
    for case in selected:
        cid=case["case_id"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",case["repo"]) or not re.fullmatch(r"[0-9a-f]{40}",case["sha"]):
            raise ValueError("invalid pinned case")
        records=[]
        with tempfile.TemporaryDirectory() as tmp:
            git(tmp,"init","-q")
            git(tmp,"remote","add","origin","https://github.com/"+case["repo"]+".git")
            git(tmp,"fetch","--quiet","--depth=1","origin",case["sha"])
            assert git(tmp,"rev-parse","FETCH_HEAD").decode().strip()==case["sha"]
            for row in git(tmp,"ls-tree","-rz","--full-tree",case["sha"]).split(b"\0"):
                if not row: continue
                meta,pth=row.split(b"\t",1)
                mode,kind,blob=meta.decode().split()
                path=pth.decode("utf-8",errors="surrogateescape")
                if kind!="blob" or not path.lower().endswith((".py",".pyi",".ipynb")): continue
                rec={"path":path,"blob_sha":blob,"role_hint":role(path),"units":[],"errors":[]}
                records.append(rec)
                if role(path)=="bundled_dependency_candidate" or (cid=="rw-177" and path.startswith("opentitan/")):
                    rec["status"]="separate_embedded_role_not_semantic_review"
                    continue
                if mode=="120000":
                    rec["errors"].append({"kind":"symlink_not_followed"});continue
                try:
                    raw=git(tmp,"cat-file","blob",blob)
                    assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob
                    for cell,src in units(raw,path):
                        try: rec["units"].append(evidence(src,cell))
                        except (SyntaxError,ValueError,RecursionError) as exc:
                            rec["errors"].append({"cell":cell,"kind":type(exc).__name__})
                except Exception as exc:
                    rec["errors"].append({"kind":type(exc).__name__})
                rec["status"]="partial" if rec["errors"] else "receiver_evidence_collected"
        result={"case":case,"files":records,"source_reference_complete":False,"runtime_verified":False}
        (args.output/(cid+".json")).write_text(json.dumps(result,ensure_ascii=True,separators=(",",":"))+"\n")
        summaries.append({"case_id":cid,"files":len(records),"calls":sum(len(u["calls"]) for f in records for u in f["units"]),"errors":sum(len(f["errors"]) for f in records)})
    (args.output/"summary.json").write_text(json.dumps(summaries,indent=2)+"\n")
    print(json.dumps(summaries))
if __name__=="__main__":
    main()
