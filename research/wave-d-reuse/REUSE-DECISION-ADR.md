# ADR — Wave D Python analysis technology reuse

Status: proposed for architecture acceptance (#700). Candidate-only integration decision, not production release or approval to remove a resolver. Baseline main d051e583bcbd56b9639f30b696a35c2e12f885bf. References #682, #694, #680, #700, #702–706, #708–712.

## Decision

Adapt Pyright 1.1.413 for bounded optional declaration/type evidence and Astroid 4.4.1 for bounded optional inference evidence. Retain the standard-library AST/symtable index, HorusScan's abstract values, contextual allocation, identity, collection/condition/mutation tracking and SDK contracts. Neither external engine owns the agent graph or determines registration, reachability or authority. No mandatory dual-backend analysis. Reject Scalpel 1.0b0 as tested (typed-ast binary incompatibility). Defer Jedi/LibCST adoption without a demonstrated additional capability. No new generic parser or competing IR. Keep the existing source-only resolver as the baseline/fallback until a capability-specific equivalence gate permits retirement.

## Verified decision evidence

P0 and P1 results are in P1B-P2-DECISION.md. P2 #712 head f85dd0e8e40918998f46a8444d7480463753d0e7, base 3e5e2250581514144529c9e923819ae1a7a8c24f, checkout f9815de0c8320f9729438c3dd8a11c76768f081f, run 49144768428. All 34 archive SHA256s independently recomputed against provider digests, all 204 worker output SHA256s checked, all 102 semantic repeat pairs independently compared; all common scoped plans agree. No reference audit errors. The companion JSON records exact artifact IDs and SHA256s and expected aggregates; the offline standard-library verification script reproduces the audit without extracting target files.

| Observation | Result |
|---|---:|
| Common targeted query population | 581 |
| Repository-wide SDK projections | 11/34 |
| Repository-wide SDK anchor agreements | 250 |
| Additional scoped views / queries | 2 / 2 |
| Additional scoped exact class agreement | 1 |
| Additional scoped unconfirmed observation | 1 |
| Scoped constructor shape supported / unresolved | 192 / 41 |
| Scoped registration shape supported | 27 |
| New registration claims / eligible reference scopes | 0 / 0 |

rw-161 backend 2.7.0 assistant.py:56:9:63:2: both backends agree on pinned class. rw-150 root 2.0.0 src/agent.py:360:9:364:2: Pyright exact class, Astroid no normalized declaration, retained unconfirmed. All 27 registration-shape candidates are rw-155 Shotgun existing source witnesses, not new verified registrations. Constructor sites include tests/examples; not instance counts. P0 conflict abstentions and P1 overlap with baseline import evidence remain material.

Median cold worker wall seconds (68 observations per backend): baseline 0.596, Astroid 0.854, Pyright 2.131. Maximum measured container memory peak MiB: 150.7, 388.0, 552.0. Workloads differ; no speedup, warm latency, or equivalent-workload cost claim. Full target cohort is exposed, reference unfrozen, independent truth and blind holdouts outstanding. No TP/FP/FN or precision/recall certification.

## Ownership and migration contract

| Capability | Disposition | Retirement/acceptance condition |
|---|---|---|
| Approved-path ingestion, syntax, source anchor index | Retain AST/symtable | One source identity and index; no source coordinate drift |
| Unique declaration lookup/type evidence | Adapt Pyright | Candidate only; exact source anchors and scope; no additional unresolved locations hidden |
| Factory/attribute inference | Adapt Astroid | Bounded inference; exact declaration anchors; no target execution or guessed owner |
| Argument/return/collection/context/mutation | Retain HorusScan | Only retire an individual primitive after same-scope exact witness equivalence and hard negatives |
| SDK semantics | Retain 13 reviewed contracts | Exact immutable source/lock evidence, unsupported versions abstain |
| SemanticDiscovery IR, MCP/delegation, security | Retain | Single canonical graph; separate source context and authority |

Use one evidence adapter contract (source path/span, module, backend/version, query kind, scope, declaration anchors, provenance, disposition and reason). Evidence from unavailable, conflicting, over-budget or cross-scope providers remains explicit unknown. Existing contextual proofs cannot be replaced by names or inferred types. No fallback that treats a backend error as absence of a tool. No duplicate identity or parallel production graph. Keep optional providers behind an explicit research/candidate boundary; only invoke on relevant unresolved queries. Preserve source-role partition and all existing gates.

## Implementation sequence after candidate architecture acceptance

1. **B14a:** Normalize existing adapter declaration evidence at the contextual consumer boundary, without a new resolver. Start with direct wrapper/base constructor source anchors and argument mapping. Fixture families: two differently configured callers, invalid argument shapes, shadow/rebind, subclass/method dispatch, excluded and cross-project imports. Candidate only, no production package changes. Require exact same-head P2 and pinned pilot evidence.
2. **B14b:** Reconcile actual wrapper/factory and lifecycle witnesses in Phoenix, BaseAgent and Collab, including incompatible positional attempts, context-specific tool sets, ambiguous dispatch, escape and mutation. Prove owner/callable joins separately; compare against source and negatives; no hardcoded repository identities. Existing custom semantics remain until demonstrably replaceable. No new generic expansion beyond justified gaps.
3. **B15:** Extend the existing SemanticDiscovery IR, using stable allocation/context identity, source roles, typed registration and conditions; never create a competing graph. Verify no double count or loss of source provenance, distinguish definition/attempt/registration/availability/reachability, reconcile exact same-scope evidence, and keep the projection behind existing candidate boundary. Stop/go against #682 and #694.
4. **B16–B19:** Continue typed MCP/workflow/delegation, authority, findings/attack paths and frozen reference/holdout evaluation. Production cutover and retirement only after release gates, reviewed eligible truth, independent validation and operational approval.

B14/B15 must not begin merely because this document exists or CI is green. Accept this engineering decision first; any remaining #700/D00 review obligations are explicit. Do not mark D00–D03 complete on this evidence. No production dependencies, new runtime controls, or gate changes in this decision.

## Licensing and operational acceptance

Astroid v4.4.1 resolves to f192c63f854bd03a7b04d098e15b2f123c7e87da; LICENSE blob 182e0fbee1eb56b02def2270ecaab5571f264f09 is LGPL 2.1 text, pyproject blob 56c8cc7f2e47b4c7703e4ca310798fd443245544 declares LGPL-2.1-or-later and Python >=3.11. Pyright 1.1.413 resolves to 789d8275fef25f347ffef7b847305fefd8a3e363; LICENSE.txt blob 0c537977906fbe6f3fb260109f579bc4d9cad402 is MIT. Exact research wheel and npm integrity pins already in requirements-p1.txt and package-lock.json. These are source license checks, not legal clearance or a binary-to-source attestation. Before distribution obtain legal/packaging review of exact artifacts, notices, SBOM, transitive/base image obligations and applicable LGPL source/replacement rights. Do not make claims about license compliance based only on this document.

Retain isolated non-root read-only, network-disabled worker, capability drop, target configuration/plugin/extension exclusion, input/file/inference/time/memory budgets. Review sandbox independently before shipping. Pin API/tool versions and re-evaluate maintenance/security for production; no warm/incremental or end-to-end deployment benchmark yet. Production provider feature flag, availability/failure telemetry and rollback path must be tested. No release gate relaxation.

## Outstanding acceptance

- Candidate technology direction: review and approve this ADR and the reproducible evidence ledger.
- D00 remaining: complete equivalent-workload warm/cold cost assessment, explicitly reconcile remaining fixture and source-truth gaps, confirm independent review/holdout and reference eligibility separately (#680).
- Production: licensing, maintenance/security, sandbox review, operational budgets, end-to-end source-backed accuracy, and migration/retirement evidence remain open. #700 should not be represented as fully closed until applicable obligations are resolved or explicitly re-scoped by reviewed decision.
