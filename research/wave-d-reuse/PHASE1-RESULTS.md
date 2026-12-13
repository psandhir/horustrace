# Phase 1 — run 48741323760, 11 December 2026

Tested PR head: 3febfd75e4807d6926b22d98de37f49ab9258def. Python 3.12.16. Source-only synthetic experiment, no target repository execution. Results reviewed from exact job logs; listed artifact digests are GitHub-reported, not independently recomputed. 36/48 fixture/backend invocations emitted observations (Astroid, Pyright, baseline 12 each). Scalpel failed installation before any fixture. Observed is not correct.

| Pattern | Astroid 4.4.1 | Pyright 1.1.413 CLI | Current PythonValueResolver |
|---|---|---|---|
| alias | sdk.Agent declaration | Agent type | unsupported callable |
| shadow | 42 | Literal[42] | ambiguous binding |
| factory | sdk.Agent declaration | Agent type | unsupported callable |
| tuple return | sdk.Agent declaration | Agent type | ambiguous binding |
| wrapper | sdk.Agent declaration | Agent type | unsupported expression |
| caller-specific collection | both [read,write] and [read] despite False | generic callable-list type | exact [read] |
| owned append/loop | initial [] | list[Unknown] | exact ordered [read,write] |
| escaped collection | initial [read], not mutation-aware | callable-list type, unresolved import | [read], potential stale membership |
| opaque registry | unknown | Unknown, unresolved import | external call witness, not resolved value |
| nonlocal rebinding | sdk.Agent, incorrect if treated as value | Agent, incorrect if treated as value | unsupported function scope |
| local lookalike | probe.Agent | Agent type plus diagnostic distinguishing sdk/probe | unresolved target |
| invalid signature | sdk.Agent, no compatibility proof | argument-count error plus Agent type | unsupported callable |

Interpretation: Astroid is promising for exact declaration/class/attribute candidates; Pyright is promising for type and signature diagnostics. Neither proves runtime allocation identity or caller-specific membership; both fail the nonlocal value case. Retain bounded collection and branch reasoning, SDK signature qualification and mutation/escape guards. Do not treat type or inferred class as registration. The baseline was supplied sdk.py as a **local** source stub; its external SDK-specialized analysis is not exercised in several rows. Consequently no relative accuracy rate or claim of superiority; test external import witness separately. The escaped-list case exposes a possible generic baseline false-positive if the collection observation is promoted into membership; reproduce against candidate projection and add hard-negative fixture before any fix. No production finding claimed.

Scalpel job 149834020035: binary-only installation fails: no matching distribution for typed-ast on Python 3.12. Its latest PyPI release 1.0b0 is dated 2022-12-25. typed-ast is archived/end-of-life and cannot parse Python >=3.8 syntax using its legacy parser (https://pypi.org/project/typed-ast/1.5.5/, https://github.com/python/typed_ast). Preliminary NO-GO for adopting this published distribution as a production dependency. Do not relax installation safety or downgrade the supported scanner Python to force green. Selective source-level CFG reuse or alternative maintained tooling requires separate review. The failed job is valid compatibility evidence, not a hidden pass; retain original logs and failure.

Artifacts: https://github.com/psandhir/horustrace/actions/runs/48741323760
- Astroid job 149834020099, artifact 16499601184, sha256 bfe566827669ff2cf75b9cfc10139f6c1929f7cb7256f1546dcc6624cc568a59.
- Pyright job 149834019738, artifact 16499006988, sha256 ed5ef5004bf5c4de17ebbfc0ee4d379e33633e7904f26f9ae0d923d742b0deed.
- Baseline job 149834020089, artifact 16498443226, sha256 205c819732e569e153614b1243926642f944d15883f96d33238f10dda1f910fa.
- Scalpel job 149834020035, artifact 16499670874, sha256 b7c0e43c14907e0f324d04ef8d408311348f9a951d076d8ec2b72cc6dafa6688.

Next: verify raw archives, pin full dependency graph and isolate analyzer subprocesses, test Pyright TSP/LSP exact anchors and two-call context cases, align the baseline external/source declaration populations, run the eight real repositories without executing/importing them, and review adoption/migration. Timings in logs reflect different work; no comparable speed claim. #700 and #701 remain open, B14/B15 blocked.
