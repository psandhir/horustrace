# Pydantic source accuracy v1 (research; issue #679)

## Primary correctness metric
Score the scanner against source-adjudicated truth, never against historical scanner output or historical match labels. Frozen-180 and #654 remain unchanged regression evidence. Restrict new study to the 34 PydanticAI cases, no cross-framework studies in this protocol. Existing mandatory CI gates are not weakened. Source-adjudicated research results are not independent release certification (#646, #558).

## Population and scope
- `cohort.json`: the 34 exact repo/source SHA pairs and application entry points extracted from the archived cohort, omitting all legacy ground-truth references. Repository-wide inventory is the intended review universe; the named application is an entry point, not proof that other files are out of scope.
- `expected-scopes.json`: 510 coarse case/construct review obligations (34 × 15 C02 constructs), initially role=unknown; before scoring, version the manifest and explicitly partition application, CLI, example, notebook, test, provider-only and other source roles. Never delete an incomplete scope to improve a percentage.
- `source-reference-initial.json`: C02a-format model-reviewed source claims for six cases. All scopes are explicitly incomplete and unblinded. The review is independent of executing HorusScan, not independent reviewer certification. This previously exposed cohort is not D01.
- The six cases were selected for initial entry-point diversity (direct decorators, graph orchestration, tool constructor lists, local MCP); not a random sample.

## Initial source evidence (7 Dec 2026)
Eight pinned source blobs fetched via GitHub at exact source commit; all 136 labels rechecked for repository/commit/path, returned Git blob SHA, in-range line spans and unique scope/claim IDs. No errors in those checks. This is connector-level source anchor verification, not the full local Git checkout C02b verifier or exhaustive independent semantic review.

| Case | Source agent definitions | Local tool implementations | Source registration edges | Other evidence |
|---|---:|---:|---:|---|
| rw-147 | 1 | 4 | 4 | Domain model negative |
| rw-152 | 3 | 8 | 10 | 1 workflow, 2 graph transitions; BaseNode and prompt callback negatives |
| rw-153 | 1 | 2 | 2 | Domain model negative |
| rw-156 | 1 | 7 | 7 | Dependency class negative |
| rw-157 | 1 | 2 | 2 | Non-agent function negative |
| rw-158 | 1 | 0 | 0 | 1 stdio config, 2 server constructor sites (first superseded), 28 MCP exports, 2 config/connection source relations; deployed callability unknown |
| Total | 8 | 23 | 25 | 28 distinct MCP tool definitions |

128 positive claims, 7 selected negatives, 1 unknown = 136 labels in 28 partially reviewed scopes of 510. The 8 source agent bindings and 8 constructor labels refer to the same 8 definitions, not 16 agents. MCP exports are not granted effective authority; local relative command resolution depends on working directory and runtime. Workflow transitions are not automatically agent delegation.

**No precision/recall or production GO.** 0 of 34 repository-wide source references complete; 6 started, 28 not started. No fresh scanner run in this slice. No production scanner edits, no target dependency install, no target execution, no legacy labels used to derive these claims. Prior conversation exposed some historical case output, so mark scanner_blind=false even though this pass did not use scanner output to build labels.

## Execution protocol and gates
1. Capture complete pinned Git file/tree inventory; enumerate reachable source roles and external dependency/config unknowns; separately enumerate hard negatives (wrappers, aliases, model clients, graph nodes, duplicate labels, unbound tools, rebindings, conditional construction, remote catalogues). No target code execution. Resolve factory call sites to underlying construction, distinguish implementations from registrations, lifecycle phases from separate instances.
2. Construct source-only C02 references per role and construct. Use independent AST analysis (not scanner adapter) and LLM review in isolated source-only packets where possible. Track reviewer provenance and contradictions. Attest exact Git HEAD/blob/line evidence using existing C02b witness verifier and C02f coverage matrix, see docs/accuracy/wave-c-c02f-source-oracle-coverage.md. Conditional predicates must be encoded in claim identity/reason with relevant witnesses, never promoted to unconditional effective authority.
3. Freeze version/digest before latest-main scanner comparison, pin scanner SHA, collect raw inventory, identities, typed relationships, finding/path evidence and unresolved status, on identical source scope. Do not feed scanner results into initial label creation. Preserve source truth corrections as new versions and review every disagreement. Keep source role and scope symmetric.
4. For completely adjudicated positive and hard-negative scopes, publish provisional source accuracy TP/FP/FN and precision/recall only if every prediction is reconciled to source-qualified claims. Explicitly expose unknown, unresolved, partial and missing scopes, plus eligible denominators, micro/macro results. Zero denominator = not assessed. Existing strict C02 scorer deliberately withholds certified aggregate metrics absent independent blind review; do not bypass it or imply certified scores. A separate explicitly provisional research score path requires review and tests before use.
5. Prioritise agent/identity/lifecycle then tools/registrations, MCP, skills, delegation, authority/controls/ingress, findings and paths. No changes to scanner or policy gates in study PR; regression repair PRs separate, validate using source reference and hard negatives. No expansion beyond Pydantic without subsequent approval.

## Proposed research targets (not measured)
Agent P99/R95; tool/MCP P98/R95; identity P99/R98; relationships/authority P98/R95; findings/paths P95/R90. Independently adjudicated release criteria and existing mandatory accuracy gates retained.
