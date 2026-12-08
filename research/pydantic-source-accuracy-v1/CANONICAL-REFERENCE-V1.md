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
| Supporting claims | 816 |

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

- 3141 anchor occurrences matched to pinned tree path and blob SHA; ordered positive line ranges checked when supplied.
- 149/149 identity/context witnesses link to existing records; seven previously unlinked factory contexts mapped without creating agents. Dynamic Phoenix delegate context maps to its shared template, not a guessed concrete target.
- 514/514 edges have present endpoints; zero duplicate record IDs or dangling endpoints. This is graph integrity, not proof of actual callability.
- 5 textual unresolved-boundary claims retain only prior record provenance; no direct source anchor. Full line-body and semantic QA remains outstanding.
- Phoenix V27 count corrected from ten abilities + one extra to eleven abilities + delegate (12 definitions). No extra binding inferred.
- Collab retains 33 conditional configurations, 12 attempted invalid constructor configurations, and four topology-only configurations. They are not 49 deployed agents.
- 26 prior strict bounded source reviews, six additional bounded declaration inventories, AWS malformed notebook and Template registration boundaries unchanged.
- 1,218 remaining operation candidates (768 prioritised; 450 without established root paths), 46 earlier unresolved invocation targets, dynamic catalogues, effective authority, security finding/attack-path completeness and independent review remain open.
- Other prior adjudication inputs are indexed but not all authority dispositions are normalized into this graph; retain them and do not score absent claims as false negatives.

## Milestone 5 checkpoint — source semantic and authority review

- Phoenix OS (rw-151): 11 additional source authority dispositions across 9 pinned source blobs, 32 anchor occurrences. Registry and lifecycle attachment, optional hooks, delegate context boundary, tool-local approval modes, memory category checks, document upload, and file/shell control differences.
- Zero Ichi (rw-178): 9 additional source authority dispositions across 8 pinned source blobs, 28 anchor occurrences. Command discovery and dispatch gates, direct reply and feature tools, ingress separation, skill ingestion and persistence, and model data flow. Group-info receiver compatibility remains explicitly unresolved.
- The 20 dispositions are integrated in the single canonical JSON as `authority_source_disposition` claims linked to existing component IDs and exact original evidence pointers. No new nodes, relationships, deployed authority or complete-scope claims inferred.
- Connector verification: 20/20 origin pointers and 60/60 anchor occurrences reconciled; 36 component references checked; all 34 case node/edge/claim IDs unique and relationship endpoints present. New total anchor occurrences: 3,201. This is not an execution of the offline validator or independent semantic certification.
- V28 queue accounting remains 1,216 retained other candidates plus two rooted compatibility unknowns = 1,218 total. The detailed V28 row archive is not available in the present review context; do not decrement aggregate counts based on source-body dispositions without original row IDs. Strict bounded source scopes remain 26/34. No freeze or scoring.

## Reproduce structural validation
From the repository root:
```sh
python scripts/validate_pydantic_source_reference_v1.py
```
This uses only the committed JSON inputs, Python standard library, and Git blob hashes; it does not execute target code or the scanner. The connector-side structural audit above was executed; the added offline validator is provided for repeatable checkout verification.

**Do not score yet.** The canonical ledger is a candidate for final source QA and freeze, not a certified benchmark. 
