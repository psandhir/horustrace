"""Isolated source-only backend process. JSON output is diagnostic evidence."""
from __future__ import annotations

import argparse
import json
import resource
import importlib.metadata
import sys
from dataclasses import asdict
from pathlib import Path

from p0_backends import astroid_backend, baseline, make_index, pyright_backend
from p0_contract import query_population


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("baseline", "astroid", "pyright"), required=True)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    index = make_index(args.root.resolve())
    queries, declarations, total = query_population(index)
    fn = {"baseline": baseline, "astroid": astroid_backend, "pyright": pyright_backend}
    rows, detail = fn[args.backend](index, queries, declarations)
    if [row["query_id"] for row in rows] != [query.id for query in queries]:
        raise ValueError("backend query population mismatch")
    peak_path = Path("/sys/fs/cgroup/memory.peak")
    try:
        peak = int(peak_path.read_text().strip())
    except (OSError, ValueError):
        peak = None
    memory = {"cgroup_peak_bytes": peak,
              "self_peak_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
              "child_peak_rss_kib": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss}
    versions = {"astroid": importlib.metadata.version("astroid"),
                "pyright": json.loads(Path("/opt/reuse-node/node_modules/pyright/package.json")
                                      .read_text())["version"]}
    print(json.dumps({
        "backend": args.backend, "python": sys.version, "score_eligible": False,
        "memory": memory, "tool_versions": versions,
        "queries": [asdict(q) for q in queries], "observations": rows,
        "population": {"simple_call_sites": total, "selected": len(queries),
                       "unqueried": total - len(queries), "modules": len(index.modules),
                       "index_diagnostics": index.diagnostics,
                       "blocked_modules": sorted(index.blocked)},
        "backend_detail": detail,
    }, sort_keys=True))


if __name__ == "__main__":
    main()
