# Wave D final build tranche — B15 prerequisite and B16–B19

Parent #682 / #694 / #700. Start after #716 candidate acceptance (main 98ba55e0ba55ffec98f1d92f2ffdf1df45ea8e11). No production cutover or score until gates pass.

## Dependency-ordered implementation and acceptance

| Package | Implementation / reuse | Mandatory stop/go evidence |
| --- | --- | --- |
| B14b close-out | Reconcile two outstanding Collab guard arguments, 12 semantic keyword obligations, class dispatch, owner and callable joins; retain Phoenix dynamic registry uncertainty | Exact pinned sources, role-separated positives/negatives, no unsupported registration |
| B15 | Extend existing SemanticDiscovery v2 with contextual registration candidates; stable allocation + exact caller identity, source roles, conditions and separate callable declaration | No duplicate agent IDs; compare 73 prior coordinate matches against source semantics, all existing witness sets and candidate provenance |
| B16 | Reuse existing source-native MCP, toolset and workflow/delegation producers; canonical typed client/provider/exposure/call relationships | Unique exact source endpoints, wrong provider/client negative, missing/dynamic registry, shared tools, branch exclusivity; no exposure-to-callability promotion |
| B17 | Reuse effective_authority, authority_contract and effect_semantics; context-qualified resource/effect/control evidence | Preserve approval/prepare/unknown, independently verify owner/callable joins and conditions, distinguish available vs reachable vs executed |
| B18 | Reuse security_graph and attack_path_proof, existing finding/path engine | Joint condition feasibility, per-edge provenance and effect/authority proof; no unsupported findings or invented paths |
| B19 | Same-head P1/P2, Fresh16, Full Framework60, frozen source reference and unseen eligible holdouts, warm/cold equivalent workload and resource budgets | Independent review, accuracy by eligible source scope, deterministic hashes, regression bounds, operational/licensing/sandbox approval; reversible release/cutover only after parent gates |

## First vertical slice in this PR

Candidate-only extension of the existing IR (prior view retained for comparison). Exact existing agent allocation and single caller context join for factory registration witnesses; do not materialize class-dispatch-uncertain objects. Reuse source-native local stdio/FastMCP producer, reconcile its line-only endpoints against unique exact indexed constructor/callable anchors and canonical owner aliases. Reject ambiguous same-line clients, missing source or upstream endpoints; typed agent-client, client-server, server-exposure edges preserve original native source evidence as partial candidates. No AGENT_CAN_CALL, effective authority, finding or attack-path claim. Original candidate agent IDs and existing evidence unchanged. Host checks source hashes against staged manifest, repeats compare entire candidate document. This is not B16 completion, B17/B18 security implementation or B19 score. No gate relaxation. Remaining B14b gaps and broader typed source linkage must be reviewed before any security promotion.


## Second vertical slice — factory-return owner identity

#717 exact P2 outcome: 1,034 targeted queries; 28 existing candidate agents;
zero additional entities or relationships. The 119 owner-context-unresolved
registration witnesses and five excluded branches all occur in rw-155
(shotgun-sh/shotgun, pinned 4d344d5a46aafc815de441ff670d4131187f33e6).
Source review: common.py:187–351, agent allocation 308:13; router/router.py:49–166,
allocation 135:47; export.py:49 and plan.py:49 await create_base_agent and
unpack the first tuple slot. The existing return-contract producer emits
12 caller contexts (six runtime, one CLI, five test); module-assignment
resolution cannot represent these async/local returns. Reuse those exact
FactoryInvocation witnesses, not a new parser, and the existing canonical
allocation-plus-context ID recipe. Accept only exact resolved imports/callers,
reviewed constructor argument shape, unique source anchors and disjoint
context; reuse existing IDs; abstain on overlap with a longer context.
Attach distinct source-return observations, role, tuple slot, literal
boolean argument conditions and source hashes. Keep registration candidates
partial; branch exclusions, unresolved callables and controls remain explicit.
No deployment, reachability, instance count, authority or score assertion.
Review actual cohort output against #717, including role-separated candidate
owners, callable/registration witness correspondence and no double counting.
B14b class/registry and broader B16 toolset/delegation coverage still open.

## Parallel B16 slice — constructor-supplied tools and MCP clients

Build independently against #717 main while #718 validates; reconcile the
two branches before merge. Reuse exact SDK call witnesses and the existing
SemanticDiscovery candidate bridge. Pinned source review: rw-158 agent.py
local MCPServerStdio followed by Agent(mcp_servers=[mcp_server]); rw-155
router/router.py literal Tool(delegate, prepare=...) collection and
Agent(tools=delegation_tools, toolsets=mcp_servers or None); rw-174
pydantic_collab/_types.py forwards a toolsets parameter, not a static catalogue.
Recognize explicit source composition, direct or unique prior single-use
local collection/client assignments, and exact unshadowed global callable
definitions. Dynamic and escaped values abstain. Source-only client config
is not a provider connection; wrapper callable is not a delegation target
or an available tool. Attach typed partial edges only to canonical existing
owner contexts, deduplicate existing relations and preserve control option
names without evaluating them. Missing owners remain diagnostic; every
retained source anchor must be staged and hashed. P1/P2 existing full
candidate repeat and source provenance gates apply. No AGENT_CAN_CALL,
authority, findings, attack paths, runtime or accuracy promotion.

## B15/B16 reconciliation

Reconciled with #718 merge 8b18b4a3a07f43f822e584ea3c0a0aeebdee6bff. Both branches had identical workflow trigger changes; preserve B15 canonical context identity and role partitioning. Constructor composition edges identify the exact owner context, preserve constructor source role separately from caller role, and explicitly leave runtime instance identity unresolved. A combined regression control exercises awaited tuple factory owners and shared source-level tool/client declarations across runtime and test callers. Full same-head P1/P2 and Fresh16/Full60 gates required; no accuracy or authority promotion.

## B17 — contextual authority assessment

Reconciled against B16 merge 04f52a817f1e47c4895dccde3a52e5c6ccf1fe11. Reuse existing effective-authority declaration/resolution helpers on canonical B15/B16 owner bindings. Preserve exact owner allocation, caller context, caller/constructor roles and source digests; reject inconsistent endpoints/context/provenance and authority promotion even on non-owner bindings. Wrapper option names are not approval literals or enforcement evidence. Provider exposure is not agent callability; resource, identity, effects, availability and reachability remain unknown. P1/P2 repeat the entire sidecar and the host checks its binding/provenance joins against staged source. Source-only candidate assessments, no production authority/finding/path/score claims. Future B18 proof must consume these exact identities; dynamic registries and missing owner evidence remain unresolved.

## B18 — bounded path assessment integration

Reconciled against B17 merge 331c93322b4a4098d5c87770b03929736bdaf44a. Reuse the existing path-proof classification and canonical graph plus authority sidecar. Assess actual owner bindings and only fixed typed agent-client-server-tool composition sequences (maximum 2,000 proposals per repository, explicit truncation); no generic path enumeration, no claim of source-to-sink flow or effective reachability. Preserve owner context, exact endpoint and digest joins, control uncertainty, condition polarity/contradiction and provider exposure boundary. Host verifies continuity, owner/context identity, permitted shapes and non-promotion; P1/P2 repeats include the whole sidecar. Tests cover real producer integration, wrong context, provenance tampering, and budget exhaustion. No production findings, paths or score; resource/effect and joint feasibility proof remain outstanding.

## B19 — integrated cohort audit

Reconciled with B18 merge 90db0bd1d8ace9e8babeaf7f3a422673534f75ac. Require B17/B18 sidecars, exact owner/binding/role/context/digest joins, complete authority assessment set and deterministic bounded path proposal population; reject missing/tampered evidence and promotion. Audit all 34 exact pinned P2 ZIPs, raw worker hashes and semantic repeats using the existing comparable contract. B18 archive ledger records API digests and pinned source revisions for run 49240280134; this is prior-head evidence, not B19 validation. Rerun P1/P2 for this audit tranche and audit the final exact-head P2 archives before acceptance. Frozen eligible reference, unseen holdouts, independent review, equivalent workload benchmarking and operational cutover remain release blockers; no production score.
