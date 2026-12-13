# P1B evidence-based capability decision and P2 diagnostic expansion

## Reviewed evidence

P0 #702 (run 49036677968): 6,224/42,527 generic call sites, single local declaration candidates baseline 1,113, Astroid 1,328, Pyright 1,900, conservative hybrid 1,311. Eight nonempty anchor conflicts in rw-158 were reviewed; the hybrid abstained. Candidate coverage is not accuracy.

P1A #703 corrected head fb9729cada7929dd3f2a584432f095634d1890bc, run 49040348168, merge fdaa496b5ac254fac08010fb73cb815d071b6dd2: all 8 ZIP digests and 48 worker output hashes independently recomputed; 24 repeat agreements. 406 targeted queries, 163 local_tool_binding reference rows, 124 query overlaps, 29/41 agent-definition overlaps. Only three SDK version projections (BaseAgent 1.59.0, Shotgun 1.70.0, Collab 1.94.0); five repositories unqualified. 217 SDK exact-anchor agreements (184 class + 33 methods), 181/184 class candidates already have strict baseline import witnesses. Three incremental class candidates: BaseAgent agent/base_agent.py:131 (expanded kwargs, initializer; not verified instance); Collab tests/test_utils.py:410,418 (function-local SDK imports in test fixtures). Sixteen Collab decorator category disagreements are tests using Collab-specific methods, not Agent ownership. 31 scoped and 124 variant context rows retained; zero new registration claims. No equivalent-workload accuracy or speedup claim.

Observed cold worker wall-time median across 16 runs per backend: baseline 0.81 s, Astroid 1.96 s, Pyright 5.86 s. Maximum container peak memory baseline 148 MiB, Astroid 390 MiB, Pyright 1,087 MiB. Different workloads; no causal speedup claim. The Pyright diagnostic path additionally starts a language server and CLI; warm/incremental cost not measured.

## Capability disposition (engineering decision, not final release approval)

| Capability | Disposition | Evidence / retirement gate |
|---|---|---|
| Python parsing, source index and lexical scope | Retain stdlib AST/symtable and current source provenance | Source-only, cheap, common query contract; do not replace deterministic anchors |
| General local declaration/type lookup | Adapt Pyright as optional evidence candidate | Strong P0 coverage but incremental cost and false-unique import/definition risks; require source-verified unresolved-query benefit |
| Factory/attribute inference | Adapt Astroid as optional evidence candidate | Synthetic gains; P1 class agreement mostly overlaps baseline; bounded source-only import policy mandatory |
| SDK compatibility | Retain version contracts; optional Pyright shape diagnostics | Projections erase types/default values and retain deprecated kwargs; actual SDK semantics remain necessary |
| Contextual owner/allocation, collection membership, branch and mutation | Retain HorusScan | No demonstrated equivalent replacement; inferred types cannot create registrations |
| SemanticDiscovery and graph/security layers | Retain | Framework-specific semantic and security evidence; no competing graph |
| Scalpel 1.0b0 | Reject tested distribution | Reproduced typed-ast binary incompatibility |
| Mandatory Astroid/Pyright runtime dependencies | Defer | No meaningful demonstrated application-level registration uplift yet |
| Custom resolver retirement | Defer | No validated equivalence or complete source-backed denominator; do not delete working code just for LOC |

Astroid 4.4.1 package metadata declares LGPL-2.1-or-later (https://pypi.org/project/astroid/4.4.1/); Pyright npm package declares MIT (https://www.npmjs.com/package/pyright). Research packages remain pinned and isolated, not redistributed in the product. For a distributed build review exact license files, third-party notices, dependency SBOM, LGPL source/relink/replacement obligations as applicable to packaging, and Node/Python image notices. No legal approval or independent sandbox/security assessment claimed. Pyright and Astroid are maintained upstream; exact release pins remain unchanged. Keep network-disabled, non-root read-only containers, no target package execution/import/config; current defense-in-depth is not independently audited.

## P2 expanded diagnostic workflow

Run the same source-only P1 comparison on all 34 pinned Pydantic cases, explicitly partition the eight exposed pilots and 26 known regression cases. Reuse existing contextual correspondence functions (not another owner resolver); report source entity sites, constructor sites, scoped and factory-variant owner/callable/registration anchors. This is diagnostic, not independent validation. All 510 coarse scope rows must remain explicit. Recheck staged .py anchors against Git blobs and source line bounds; report notebook/non-Python, unstaged and decode boundaries. Reference status is unfrozen and all scope rows score-ineligible; abort if eligibility changes without a reviewed scoring contract. No TP/FP/FN, precision/recall or certified claims. Cases with failed staging, anchor mismatches or resource bounds must remain visible.

## Outstanding P1C/P2 gates

Source-adjudicate incremental findings and relationship/context gaps; verify licensing and operational acceptance for any optional production provider. Only refactor or retire custom behavior with demonstrated equivalent or better source-backed results and hard negatives, before graph cutover. Continue independent #680 reference semantic and authority adjudication; establish reviewed role-specific eligible scopes, freeze reference, execute genuine unseen holdouts and supported cross-framework regressions excluding LangGraph, and compare same-scope pre/post migration. P2 expansion is not proof of a completed migration. #700 stays open and B14/B15 remain gated. No production dependency or quality-gate changes.
