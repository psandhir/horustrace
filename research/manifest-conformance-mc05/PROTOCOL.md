# MC05 — Source manifest conformance validation

## Research status

This is a sixteen-repository expanded pilot, not a certified accuracy benchmark or release gate. The corrected Pydantic candidate reference at `3b5584fa1a0ff461e8d1e7010231be57ce4d90b6` is **not frozen**. All 34 cohort identities/revisions are checked for consistency, but only the 16 repositories listed in `pilot-cases.json` are exercised in this slice (53 selected tool declaration witnesses). The eight-repository MC05b run at `e493e8f1f7001798ab898f3acd7248e657a84799` detected 48/48 targeted mutations and 26/26 exact owner-qualified tool sites; MC05c replays those cases and adds eight repositories, including constructor-list registrations and selected agents in multi-agent repositories. The first two repositories were executed on the original pilot head `925df81aeeef88d11681e7519fbfbb584735e13d`; the expanded batch replays them using a stricter oracle. Other agents in multi-agent repositories are deliberately not claimed by a selected-agent subset. This is a known development cohort, not a blind holdout.

The manually reviewed declaration witnesses are committed in `pilot-cases.json`: source binding names, constructor lines and explicit registered tool function sites. The source tree and named registration sites were examined before running the scanner. Candidate reference record names may be descriptive; do not replace source names with scanner-generated names. The runner validates reference/site correspondence, fetches exact source commits into temporary repositories, uses the existing bounded Git snapshot materializer, scans source once without overlaying declared objects, and then compares independently authored test declarations. No target dependency install or target code execution. The scanner revision, reference and cohort digests, source digest, skipped entries, and reports are retained. The pilot does not overwrite real manifests.

### Coordinate reconciliation

The first MC05c attempt at `1bd392f` stopped before scanner execution: six candidate reference tool spans begin at their decorators, one line before the independently reviewed function definitions (rw-167, rw-172, rw-180). Explicit reference-start coordinates and exact decorator text are recorded for those six witnesses. The preflight requires unique reference node, matching name, enclosing span and exact pinned source decorator witness. The function definition coordinate remains unchanged for the scanner comparison. No general line-distance matching, candidate-reference edit or probe removal is permitted. Global preflight errors are now archived even when scanning cannot begin.

## Hypotheses and expected mutation outcomes

| Scenario | Expected reason | Prerequisite |
|---|---|---|
| Missing manifest | manifest_missing | no original manifest |
| Source subset | source-qualified agent correspondence | independent source anchor |
| Remove declared agent | agent_not_declared | baseline matched agent |
| Stale source selector | declared_agent_not_observed | baseline matched agent |
| Invent agent | declared_agent_not_observed | deliberately fabricated name |
| Remove declared tool | component_not_declared | baseline matched owner/tool |
| Explicitly deny existing tool | tool_explicitly_denied | baseline matched owner/tool |
| Omit declared tool relationship | relationship_not_declared | baseline uniquely matched typed relationship and source site |
| Fabricate tool relationship | declared_relationship_not_observed | baseline matched agent; fabricated target absent |

A targeted probe only counts as detected when its specific expected issue is present; tool probes additionally require a unique exact owner-qualified tool definition site, and mutation-specific matching source location. All selected tool sites and matched typed relationship checks are reported, not only the first mutated tool. There are eight targeted probes per repository (128 planned probes); a source-site match alone is not a matched typed relationship. Constructor-list registration and conditional alternatives are kept distinct; conditional or other unselected declarations are not claimed absent. an unrelated strict blocker is not success. A prerequisite failure is recorded as not evaluable, not silently excluded or counted as a successful mutation. Execution errors fail the research workflow. Reports are retained even for misses.

The pilot manifests intentionally omit unknown repository-wide scopes, and the authority deny clause is a synthetic test restriction, not maintainer policy. A partial baseline may and should fail strict coverage; there is no certified clean baseline here. This design cannot establish false-rejection or false-assurance rates, full relationship accuracy, effective IAM/runtime correctness, or cohort-wide precision/recall. A scanner observation is not reference truth.

## Remaining MC05 work

1. Review expanded pilot results and source/name/ontology mismatches; fix genuine defects using independent evidence and rerun the same pins.
2. Resolve outstanding reference authority, source-role and typed-relationship scope adjudication; freeze a version/digest with explicit positive and negative eligibility.
3. Author full source-backed manifests for every repository using only independent evidence, separate synthetic test policies from maintainers' actual intent, and define applicability for unsupported scopes.
4. Establish clean positive controls and targeted negatives, including missing agents, tools, MCP provider/client/export links, IAM, delegation, ADG, stale identity and policy weakening. Compare matched pairs against independently adjudicated expected outcomes; record all unsupported and unresolved cases.
5. Run governed and ungoverned discovery on identical commits. Measure inventory and relationship TP/FP/FN only in certified scopes; report detection recall, false acceptance/false rejection, non-evaluable coverage, and gate outcomes separately. Do not use aggregate strict failures as proof of mutation detection.
6. Extend to an untouched holdout before making production accuracy claims. No quality gate reduction, automatic reference promotion or runtime assurance claim.

Workflow: `.github/workflows/mc05-source-manifest-pilot.yml`. Results are archived as `mc05-pilot-evidence`. This research branch is not a production behavior change.

## Same-name omission regression (MC05.2)

Original #735 run 49397706102 reported 127/128 targeted signals on 16 intentionally partial baselines; rw-179 remove_agent was missed. With no declaration left, the matching logic reported ambiguity for repeated names rather than individual omissions. The follow-up emits one undeclared-agent issue per observed source site when no declaration exists, preserving fail-closed ambiguity when competing declarations actually exist. The removal probe now requires the exact pinned path and line and absence of that issue at the selected site in the original baseline. This prevents an already-undeclared same-name sibling from counting as detection. Keep original results distinct from the follow-up run; neither certifies accuracy or clean real-repository acceptance.
