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

## P2 execution correction — 13 December

Run 49076796504: five existing workflows green; P2 failed. rw-166 registry layer transfer reset; rw-176 both Pyright CLI diagnostics timed out at the existing 90-second budget. Artifact 16660524293 independently verified SHA256 fe8f162486af66d8a31328b2dbf7cc527927967bbec79722cc13aabe7773785e. rw-176 staged 1,304 Python files (15,152,176 bytes) but selected only nine queries in ai_service.py. Whole-project supplementary CLI diagnostics were not the target population and ran while the LSP process remained resident.

P2 now explicitly limits supplementary CLI diagnostics to the exact deduplicated query-file set, keeps the complete approved source tree available for import/declaration resolution, checks the analyzed-file count, records requested paths and diagnostic scope, and closes the LSP before the CLI starts. Zero queries have an explicit not-applicable disposition, not a whole-project fallback. No timeout, container memory, CPU, query limit, source population or required correctness gate is relaxed; P0/P1 CLI scope remains whole-project. Added real CLI test for local dependency type resolution and unrelated-file exclusion plus empty/unsafe path controls. CLI behavior documented at https://github.com/microsoft/pyright/blob/main/docs/command-line.md (explicit files override config file list). P2 CLI timing/diagnostics are a different workload from the previous full-project CLI; do not pool measurements or claim full-project type-check coverage. P2 base images are pinned to exact digests from the verified artifact, with three bounded registry pull attempts; a persistent failure still fails the job. Full 34-case latest-head review is mandatory. Connector first-page job listing is limited to 30; account for all 34 per-case artifacts and workflow conclusion.

## Expanded cohort acceptance and next qualification experiment

PR #704 merged at e014a6a13e1c41b937475108848d4282c6c4f182. Exact head 58ca4beab60134cb7110060814ade7ee194c1764, run 49097149965: 34 archives and 204 worker output SHA256 digests independently verified, 102 normalized repeat pairs, no staged-source audit errors, common reference/cohort and base-image digests. 581 queries, 217 SDK agreements (184 class, 33 method), 62/77 definition overlaps, 219/262 binding overlaps, 13 scoped and 60 variant reconciled coordinate candidates; zero new registration claims. 4,860 anchor occurrences blob/line verified, 8 whole-file blob verified, 215 outside Python file scope. Median cold times 0.436s baseline, 0.680s Astroid, 2.182s Pyright; max peak container memory 148.4, 387.4, 554.8 MiB. Different workloads, not speedup or correctness claims.

The expansion did not add any qualified SDK projections: 31 of 34 cases were unqualified, including all 26 known-regression cases. Eight of those 26 have existing strict, boundary-free root declaration/lock version candidates but no corresponding reviewed production semantic contract. The next experiment adds **research-only implementation-signature projections** for those exact versions, with the existing source-only dependency selector unchanged.

| Candidate version | Immutable upstream commit | Agent implementation lines (__init__, tool, tool_plain) |
|---|---|---|
| 0.0.12 | 98681d7a8ae82a92a28c9bad343adc96ce410ad1 | 92, 513, 585 |
| 0.0.18 | 6d210c2dc167c4ff0afa3874e8e13872eacd5ad7 | 120, 779, 851 |
| 1.31.0 | ad6e79957a99de859cb793398b73631d4bae980b | 212, 1037, 1148 |
| 1.55.0 | 282b30ea07cdd60103d53598ff50ff48340fe9a8 | 236, 1171, 1287 |
| 1.69.0 | 529c049534d7e7e9fa9715bfbc61c14c549c093e | 240, 1204, 1329 |
| 1.77.0 | a282bcade2c2a75847806bbba9cf511dd0623019 | 280, 1981, 2111 |
| 2.5.0 | 7ab3bff5e09ae950992a714f00b49c7a8e700054 | 322, 2065, 2201 |
| 2.5.1 | 8fb1144e529cdb10caca121b68c9de687eab77be | 322, 2065, 2201 |

Upstream v0.0.x uses agent.py instead of agent/__init__.py. Exact Git blob pins and paths are in p1_sdk.py, with source signature coordinates checked on each immutable commit. The 1.69.0/1.70.0 Agent files share a blob, as do 2.5.0/2.5.1; their commits remain separately recorded. Implementation signatures must not point at overload declarations. These projections intentionally erase annotations and concrete defaults and preserve only argument shape, including **kwargs if present. No target imports, installation, network-enabled analyzer or SDK execution. No changes to production pydantic_sdk_contracts.py, owner resolution, score eligibility or graph.

Expanded mode is available only in P2 cohort diagnostics. P1 retains the original three semantic-contract-qualified projections. The maximum newly qualified repository population is eight, for a potential 11/34 total; actual availability and benefit must be validated in the fresh cohort run. Other 23 cases remain unresolved by design. Distinguish research-only signature provenance from production semantic contracts. Reconcile incremental evidence against existing source witnesses and hard negatives; no unreviewed type/registration promotion or resolver deletion. Licensing/distribution and production integration remain gated.

## Narrow SDK semantic contract expansion

#705 merged at 15a581897de904b37fdf0b780817ec894ff98447. P2 49111791782 qualified 11/34 repositories, with eight additional SDK versions and 33 incremental agreement anchors (10 class anchors already supported by baseline strict imports, 23 method anchors). The 23 sites were source-reviewed, but declaration identity is not contextual registration ownership. No new verified registrations or eligible accuracy scopes.

This follow-up expands the existing version-qualified contract catalog from three to eleven, rather than building another resolver. Each additional SDK's exact constructor implementation and tool/tool_plain bodies were reviewed at the commits and Git blobs in the preceding table. Legacy 0.0.x has result_type and a small tool API; 1.31/1.55 have different keyword boundaries; 1.69 shares the 1.70 source blob; 1.77 adds capabilities and defer_loading; 2.5.x removes older constructor options. Correct the 1.69/1.70 tool_plain source range to include its complete add_function call. Unsupported keywords, expanded arguments, incompatible positional calls, conflicting dependency metadata and unresolved receiver identity must not become supported shapes. Deprecated mcp_servers remains unresolved only in the reviewed 1.x contracts; it is incompatible with the reviewed legacy/2.x signatures.

Regression fixtures test all eight new exact-version contracts, owner constructor shape, argument expansion, factory-not-registration, tool/tool_plain context distinction and unresolved availability/authority. The full P2 workflow additionally parses all eleven exact SDK blobs as inert source to verify keyword sets, positional/default shape, source pins and registration-call anchors (including literal takes_ctx). Retain those audit results and enforce repeat equality. No SDK import or execution; no proof of actual function effects, runtime acceptance, installed package or effective authority. The original P1 projection population remains unchanged. Dependency selection, candidate ownership and graph projection guards remain unchanged; 23 unresolved dependency cases are not force-qualified. This is a narrow source-contract implementation, not approval to replace the contextual engine. Fresh CI and full cohort evidence are required before acceptance. Reconcile actual contextual registration and variant witnesses with the pinned reference next; keep #700 open.


## Dependency qualification gap triage — #706 exact-head P2

Run 49122408998 (head c1a5153e3b1b1132bfb306f3acb435fc3ab5a394) produced 34 per-case archives. Inspection of baseline-1.json and comparison.json shows 11 reviewed SDK projections and 23 unresolved cases. The boundaries overlap; do not add counts to infer case population.

| Dependency boundary | Cases |
|---|---:|
| no_matching_unconditional_root_declaration_and_lock | 20 |
| root_lock_metadata_unresolved | 19 |
| alternate_requirements_scope_unresolved | 10 |
| multiple_project_scopes_unresolved | 6 |
| unsupported_dependency_manager_or_format | 5 |
| dynamic_or_overridden_project_dependencies | 3 |
| dependency_parse_or_budget_boundary | 3 |

Three cases report UnicodeDecodeError: rw-156 requirements.txt, rw-166 requirements.txt, rw-179 graphiti-agent/requirements.txt. The path-level connector returned UTF-8 BOM-bearing byte representations for the same reported blob IDs, but those representations did not match the staged SHA256 digests in the original artifacts. Do not infer the underlying encoding or change decoding based on the connector representations. This follow-up records the actual bounded raw-byte digest, byte count and exact UTF-8 failure offsets/reason before decoding, without logging source contents. P2 must reconcile every supported staged manifest hash with parser-observed raw evidence and reject missing, duplicate or mismatched paths/hashes or promotion after a decode failure. Unsupported staged formats remain separately counted. No dependency parser acceptance or SDK qualification rule is relaxed.

Prioritise distinct follow-ups after exact-head evidence: (1) resolve raw-byte decoding discrepancies; (2) independently adjudicate rw-150 (root UV lock with alternative requirements scope) and rw-161 (nested backend declaration/lock) with source-to-project ownership, never global scope merging; (3) review other managers/dynamic/overridden project metadata; (4) preserve declaration-only pins as weaker evidence where no lock exists. No automatic lock synthesis, inferred installed versions, arbitrary dependency execution, graph promotion or accuracy certification. #700 remains open.

## BOM-qualified requirements decoding — source digest reconciliation

The three exact pinned requirements representations previously returned as normalized UTF-8 BOM text can be reconstructed as UTF-16 LE with BOM. Re-encoding the entire text, retaining original CRLF and BOM, reproduced the original staged SHA256 and byte count exactly in all three cases. UTF-16 BE did not match any digest. This resolves the connector representation discrepancy without treating its re-encoded bytes as original source.

| Case | Original Git blob | Raw bytes | Staged and reconstructed SHA256 | Declared SDK |
|---|---|---:|---|---|
| rw-156 | c7a1105f62c323379c124de817b28b68714ed5ee | 3462 | f7ab95574f0ab15520dd9784377c25ecc64f9d52ee68c48dd245a4300ca1623c | 0.3.2 |
| rw-166 | cec07f611128830ce7b97e1d01743afa83e8add6 | 8026 | 1f64236843ba0f7fd51c5af0fd86da4030433cb912accb5d9eedf36c80a26459 | 0.1.8 |
| rw-179 | bfaf6216847024a6adf20da227807a2634ed8566 | 3852 | 9723c578792358d8163cb7601809dbe6ee31985d9ce7710d0b9a35d008eccded | 0.2.9 |

Support only explicit UTF-16 LE BOM in requirements*.txt; reject UTF-32 overlap, do not guess BOM-less encodings or accept UTF-16 TOML/lock files. Strict decode, raw offsets and original bytes/digests remain authoritative. PEP 508 parsing and source-to-lock selection are unchanged; recovered requirements declarations do not constitute a qualified contract, installed version or graph claim. P2 separates successful BOM decoding from both failure modes. Expected 3 recovered manifests, no automatic new qualified versions, no score eligibility change; confirm on actual latest-head full cohort run. This is a dependent follow-up to #707, not permission to merge before #707 acceptance.

## Expand source contracts to SDK 2.0.0 and 2.7.0

Following #708 and #709, the exact tag-resolved Agent sources have been individually reviewed. Both use an explicit constructor with model as the sole optional positional argument, _AgentFunctionToolset(tools, ...) and direct toolsets/capability-derived toolsets; tool and tool_plain use _function_toolset.add_function with takes_ctx True/False respectively. Their explicit keyword sets match the previously reviewed 2.5.x shape, but this conclusion is from each independent source review, not semver inference. Capability contribution, dynamic toolsets, prepare/approval, tool reachability and runtime registration remain unresolved.

| Version | Immutable source commit | Agent source blob | Implementation starts | Registration calls |
|---|---|---|---|---|
| 2.0.0 | e19e18065a13be0490483ad3c5601d232af8185b | 39b13a070860b00254739d51db84dfd00673fe2c | 322/2064/2200 | 467/2152/2287 |
| 2.7.0 | e6ff64409f74124de581068be644a3dbf8999e7d | 4287998186d856b773a0084b3c57b303453666f1 | 323/2100/2236 | 469/2188/2323 |

Path for both: pydantic_ai_slim/pydantic_ai/agent/__init__.py. Expand the isolated full-cohort source audit to 13 exact versions and require exact equality of the audited version set with the pinned population. Keep original P1 three-version comparison unchanged. Scope candidates rw-150 and rw-161 can now indicate the corresponding reviewed contract is present, but the repository-wide selector, scoped projection, canonical owner joins and graph claims remain unchanged. No new runtime or accuracy claim. Full exact-head gates and cohort review required before acceptance; #700 remains open.
