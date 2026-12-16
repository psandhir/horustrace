# MC05.12 — Discrepancy adjudication index (initial review)

All 625 original issue records (run 49667013323) and all 654 post-fix records (run 49736409338) are classified by exact governed report SHA-256 and zero-based issue ordinal. Original artifacts are immutable inputs; do not apply decisions to a different report digest. The two runs are separate, not 1,279 independent defects. Source witnesses are bounded direct pinned file reads by ChatGPT, not a new independent full source review. Candidate reference and research drafts remain unchanged and score-ineligible.

| Disposition | Original | Post-fix |
|---|---:|---:|
| Confirmed gap (not fixed) | 418 | 434 |
| Open source/analysis/authority review | 113 | 118 |
| Open scope decision | 94 | 102 |

The post-fix replay's src tree, pyproject and action blob are identical to merged scanner commit 62a51fb89f000d03d5e5b7a3f05d6de1bcf6d856. The replay branch additionally contains research files; final research integration and exact-main replay still require gates. Both runs complete 34 cases, with 14 incomplete source analyses and zero clean baselines.

## Key conclusions and next work

- 162 explicit declaration scope omissions (91 repository scopes, 20 authority contracts, 22 relationship inventories, 29 tool policies). Confirmed omission means absence of declaration, not proof of absent authority.
- 82 post-fix constructor identity records: many paired missing/extra records reflect the same source expression, different binding/role name or block-start/call line. Use stable semantic IDs, not an unconditional rewrite to scanner names. rw-149 line 120 vs 131; rw-158 prompt label at 70 vs actual Agent at 76; rw-168 method at 148 vs constructor at 171.
- 168 MCP identity/anchor records: paired source-backed provider/export declarations on rw-154, rw-158, rw-163 and rw-168. Example Matplotlib's 28 provider-export pairs have one provider identity mismatch; OpenRouter uses decorator vs function coordinates. Do not interpret these as 168 missing runtime permissions. Low-level Server.list_tools dispatch and client/provider distinction remain open.
- Collab: 101 post-fix test-only agent records are outside the application-focused candidate reference population. Sampled source confirms repeated test factory calls. Keep test inventory as a separate role, do not exclude security-sensitive test code or classify these wholesale as false discoveries. The single shared constructor remains separate from attempted/topology configurations.
- AWS notebook case: 12 Pydantic notebook source definitions cannot be represented using v1 file-only selectors. Other framework inventory must be partitioned before adjudicating the remaining mixed rows. Smart scraper: one factory constructor and two configured calls need a definition/variant model.
- 13 source-supported input records (some overlapping entrypoint/CLI abstractions and bounded witness limitations), one local configured MCP link and four conditional hosted WebSearch records require policy/representation review. No inferred runtime authority.
- Remaining open: 14 analysis-incomplete reports, 5 dynamic/runtime authority gaps, 23 low-level MCP or client/provider questions, 70 mixed notebook/framework questions, conditional API debug expression, and other individually indexed unresolved rows. Source reference is not a frozen truth universe.

Exit criterion: every remaining open record is independently reviewed or explicitly accepted as unresolved/non-scoreable with rationale; fix and revalidate confirmed gaps under MC05.13–.17. Never treat confirmed gaps as resolved or a green workflow as evidence of compliance. No accuracy or false acceptance/rejection rate is certified.
