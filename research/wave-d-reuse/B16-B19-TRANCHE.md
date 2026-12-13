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
