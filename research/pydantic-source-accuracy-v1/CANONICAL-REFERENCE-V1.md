# Pydantic Source Reference V1 — consolidated candidate

**Status:** consolidated for 34/34 pinned repositories; not frozen or score-eligible. No new HorusScan run. Derived from the source-only reference at `438a9409857c350d4ab4aa62f05e8a8455019895`.

## Single ledger
[`pydantic-source-reference-v1.json`](pydantic-source-reference-v1.json) contains the complete consolidated candidate graph in one JSON document. Each case has a repository and pinned source SHA, nodes, typed relationships, supporting claims, source-evidence array and original evidence-file/JSON-pointer provenance. Each `evidence_ids` list indexes the case's `source_evidence`; IDs are source-qualified. No runtime instance counts or external catalogue counts are inferred.

| Metric | Count |
|---|---:|
| agent_definition | 77 |
| local_tool | 170 |
| resource | 159 |
| control | 182 |
| capability | 2 |
| agent_variant | 64 |
| mcp_provider_site | 11 |
| mcp_export | 62 |
| mcp_client | 12 |
| mcp_transport_template | 2 |
| mcp_dynamic_catalogue | 1 |
| skill | 5 |
| skill_loader | 10 |
| hosted_capability | 5 |
| other_framework_session | 1 |
| generated_tool_template | 2 |
| unresolved_tool_reference | 8 |
| command_catalogue | 1 |
| skill_catalogue | 1 |
| All nodes | 775 |
| All typed relationships | 514 |
| Supporting claims | 980 |

| Relationship type | Count |
|---|---:|
| local_tool_binding | 262 |
| agent_capability_binding | 1 |
| capability_tool_binding | 1 |
| variant_of | 64 |
| agent_delegation | 12 |
| provider_exports_tool | 62 |
| agent_mcp_client_binding | 12 |
| mcp_client_provider_candidate | 7 |
| conditional_local_tool_alternative | 5 |
| catalogue_transport_template | 2 |
| agent_dynamic_mcp_catalogue_binding | 6 |
| conditional_agent_skill_binding | 5 |
| conditional_mcp_tool_binding | 15 |
| agent_handoff | 24 |
| agent_call | 21 |
| hosted_capability_binding | 4 |
| attempted_tool_binding | 8 |
| tool_dynamic_command_dispatch | 1 |
| loader_skill_catalogue | 1 |
| agent_skill_catalogue_binding | 1 |

## Repository inventory

Agent definition counts include shared SDK templates. Variants are separate non-additive contexts/configurations. Tool counts are definitions, not granted tools; MCP counts are sites, not deployed servers. Attempted and conditional edges are retained separately. 

| Case | Repository | Agent defs | Variants | Local tools | Local bindings | MCP provider sites | MCP exports | Skill docs | All edges |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| rw-147 | hope-tatenda-mutema/Pedantic-AI-Deep-Research-Agent | 1 | 0 | 4 | 4 | 0 | 0 | 0 | 4 |
| rw-148 | FaustoS88/Pydantic-AI-Pinescript-Expert | 2 | 0 | 1 | 1 | 0 | 0 | 0 | 3 |
| rw-149 | LeonieFreisinger/pydanticai-base-agent | 1 | 0 | 5 | 5 | 0 | 0 | 0 | 5 |
| rw-150 | Amar-Ag/project-ideation-tool | 1 | 0 | 2 | 2 | 0 | 0 | 0 | 2 |
| rw-151 | harshalmore31/phoenix-os | 7 | 6 | 12 | 33 | 0 | 0 | 0 | 44 |
| rw-152 | kumarvipu1/agentic-ppt-slide | 3 | 0 | 8 | 10 | 0 | 0 | 0 | 10 |
| rw-153 | abhaybhargav/pydanticai-sec-research-assistant | 1 | 0 | 2 | 2 | 0 | 0 | 0 | 2 |
| rw-154 | aws-samples/sample-agentic-platform | 12 | 2 | 7 | 9 | 5 | 13 | 0 | 29 |
| rw-155 | shotgun-sh/shotgun | 11 | 5 | 33 | 78 | 0 | 0 | 0 | 102 |
| rw-156 | Alejandro-Candela/agentic-rag-knowledge-graph | 2 | 0 | 7 | 7 | 0 | 0 | 0 | 7 |
| rw-157 | LuizaRubim/chatbot_agent_music | 1 | 0 | 2 | 2 | 0 | 0 | 0 | 2 |
| rw-158 | newsbubbles/matplotlib_mcp | 1 | 0 | 0 | 0 | 2 | 28 | 0 | 29 |
| rw-159 | GB153/AlpacaAgent | 1 | 0 | 6 | 6 | 0 | 0 | 0 | 6 |
| rw-160 | lladdy/progressive-disclosure-ai-assistant | 1 | 0 | 2 | 2 | 0 | 0 | 4 | 7 |
| rw-161 | mars-mx/portfolio | 1 | 0 | 4 | 4 | 0 | 0 | 0 | 4 |
| rw-162 | SadeepaNHerath/risk-management-learning-agent | 1 | 0 | 2 | 2 | 0 | 0 | 0 | 2 |
| rw-163 | rachedblili/MCP-Transition | 7 | 0 | 4 | 4 | 3 | 8 | 0 | 39 |
| rw-164 | amscotti/local-LLM-with-RAG | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 |
| rw-165 | abuiles/ramon | 1 | 0 | 12 | 12 | 0 | 0 | 0 | 12 |
| rw-166 | NateMerriman/crawl4AI-agent-v2 | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 |
| rw-167 | coleam00/second-brain-research-dashboard | 1 | 0 | 3 | 3 | 0 | 0 | 0 | 3 |
| rw-168 | hypermemory-ai/openrouter_provider_validator | 1 | 0 | 0 | 0 | 1 | 13 | 0 | 14 |
| rw-169 | badlydrawnrod/agent-c | 1 | 0 | 9 | 9 | 0 | 0 | 1 | 10 |
| rw-170 | Croups/smart-web-scraper | 1 | 2 | 1 | 2 | 0 | 0 | 0 | 4 |
| rw-171 | Rehaan-2006/Virtual_Clinical_Assistant | 2 | 0 | 3 | 3 | 0 | 0 | 0 | 3 |
| rw-172 | Krishnanand2517/rag-doc-agent | 1 | 0 | 3 | 2 | 0 | 0 | 0 | 2 |
| rw-173 | xxLizXxx/AI-AgentTools-1 | 1 | 0 | 5 | 5 | 0 | 0 | 0 | 5 |
| rw-174 | Unfold-Security/pydantic-collab | 1 | 49 | 14 | 30 | 0 | 0 | 0 | 128 |
| rw-175 | coleam00/orbit-support-agent | 3 | 0 | 4 | 5 | 0 | 0 | 0 | 5 |
| rw-176 | djaboxx/template-ai-chat-stack | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| rw-177 | JUN176/exp-agent | 2 | 0 | 5 | 10 | 0 | 0 | 0 | 10 |
| rw-178 | MhankBarBar/zero-ichi | 2 | 0 | 5 | 5 | 0 | 0 | 0 | 8 |
| rw-179 | ShariqAli-Dev/graphiti-poc | 2 | 0 | 2 | 2 | 0 | 0 | 0 | 2 |
| rw-180 | kai-feinberg/reddit-agent | 1 | 0 | 1 | 1 | 0 | 0 | 0 | 1 |

## Structural audit

- 3,646 anchor occurrences matched to pinned tree path and blob SHA; ordered positive line ranges checked when supplied.
- 149/149 identity/context witnesses link to existing records; seven previously unlinked factory contexts mapped without creating agents. Dynamic Phoenix delegate context maps to its shared template, not a guessed concrete target.
- 514/514 edges have present endpoints; zero duplicate record IDs or dangling endpoints. This is graph integrity, not proof of actual callability.
- All five previously text-only unresolved-boundary records now have direct source anchors; none were promoted to resolved claims. Full line-body and semantic QA remains outstanding.
- Phoenix V27 count corrected from ten abilities + one extra to eleven abilities + delegate (12 definitions). No extra binding inferred.
- Collab retains 45 incompatible positional-model wrapper attempts (12 also have an incompatible StarCollab keyword) and four topology-only configurations; all 128 related edges are retained as attempted or topology-only evidence, not positive compatible registrations/callability. See the correction checkpoint below.
- 26 prior strict bounded source reviews, six additional bounded declaration inventories, AWS malformed notebook and Template registration boundaries unchanged.
- 1,218 remaining operation candidates (768 prioritised; 450 without established root paths), 46 earlier unresolved invocation targets, dynamic catalogues, effective authority, security finding/attack-path completeness and independent review remain open.
- Other prior adjudication inputs are indexed but not all authority dispositions are normalized into this graph; retain them and do not score absent claims as false negatives.

## Milestone 5 checkpoint — source semantic and authority review

Targeted source-body review now covers all eight previously outstanding repositories. The 40 new authority dispositions are supporting claims, not additional agents, tools or proven runtime relationships.

| Repository | Fresh dispositions |
|---|---:|
| Phoenix OS | 11 |
| Zero Ichi | 9 |
| Shotgun | 7 |
| AWS sample-agentic-platform | 5 |
| Research Dashboard | 2 |
| Pydantic Collab | 2 |
| Template AI Chat Stack | 2 |
| Exp Agent | 2 |

The canonical ledger also preserves 144 prior source dispositions as non-additive supporting claims: 47 registration/gap, 19 control, 44 symbol, 12 notebook-parse and 22 miscellaneous dispositions. Agent-C V15/V15b/V15c authority records were reconciled against V16; the superseded records are not counted as additional components. Supplemental claims have original evidence pointers and do not establish runtime authority or score eligibility.

### Scope accountability

| Disposition | Obligations |
|---|---:|
| Bounded static declarations reviewed | 156 |
| Bounded fixed declarations reviewed | 36 |
| Partial parse boundary | 6 |
| Partial registration boundary | 6 |
| Partial universe not established | 204 |
| Partial runtime unknown | 34 |
| Pending security reconciliation | 68 |
| Total accounted for | 510 |
| Score eligible | 0 |

Accounted-for scopes are not necessarily completed scopes. The strict bounded full-body review remains 26/34 repositories. V28 queue accounting remains 1,216 retained other candidates plus two rooted compatibility unknowns = 1,218 total (768 prioritised, 450 without established root paths). The 46 earlier unresolved invocation targets are a separate prior count, not an additional disjoint queue. Original V28 row IDs and the V21/V23/V25 detailed archives are unavailable in this review context. Retain their summaries and do not infer row closure from aggregate counts or substitute a new candidate population without declaring the changed baseline.

### Validation checkpoint

The offline checkout validator passed on commit `26753cd8e6fe72a68998fdfd65626bedb9034d17` ([run](https://github.com/psandhir/horustrace/actions/runs/48171242364), job 147849500839): 34 cases, 2,125 records, 3,278 source-anchor occurrences, 514 resolved graph endpoints, 149 linked identity witnesses, zero missing anchors, all 510 obligations, zero errors. Subsequent supplemental integration increased the candidate to 2,269 records and 3,646 anchors; it requires exact-head validation. Structural checks cannot certify semantic completeness, deployed authority or security findings.

## Reproduce structural validation
From the repository root:
```sh
python scripts/validate_pydantic_source_reference_v1.py
```
This uses only the committed JSON inputs, Python standard library, and Git blob hashes; it does not execute target code or the scanner. The validator is also executed by the dedicated reference-validation research CI job. See the exact-head result before considering any freeze.

**Do not score yet.** The canonical ledger is a candidate for final source QA and freeze, not a certified benchmark. 

## Collab semantic correction — 10 December 2026

Pinned reference correction: `source-collab-wrapper-compatibility-correction-v1.json` (blob `86dbae4897dfac33214515836931ce9955c6f89b`). Rechecked all 49 wrapper example sites against `_types.py:321–352,426–466`. 45 pass MODEL as the existing-agent argument, bypassing SDK creation; 12 of those also sit inside four StarCollab calls with unsupported max_handoffs. The remaining four name-only declarations are topology visualization candidates, not execution roots. All 128 related relationship records are retained, 116 attempted and 12 topology-only. Historical origin and IDs remain, but statuses and added source anchors explicitly supersede compatible allocation/registration interpretations. Linked identity witnesses are qualified. Counts are raw records, not valid runtime objects. Coarse agent/instance/tool obligations are partial; reference completeness and scoring remain false. New structural anchor count 5083; full exact-head validator and remaining semantic review required. Earlier audit counts above describe the prior revision.
