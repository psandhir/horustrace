# MC05d — Manifest-enabled lifecycle study

This study supersedes further expansion of the preliminary partial-manifest mutation study #735. That study completed with 16/16 selected agents, 52/53 selected tools and relationships, and 127/128 targeted mutations detected; it did not establish repository-wide accuracy or clean acceptance.

## Scope

- Bounded control: authored source and full explicit test manifest, including source-qualified agent, tool binding, test security policy, and expected ADG edges. Expected clean baseline is a hypothesis to test with the real native scanner, not a fabricated observed graph.
- Deep Research Agent (rw-147): exact upstream SHA `0369d0675851071e9f2da850951144e2bb022b3f`. Study-authored intent based on directly reviewed source constructor and all four explicit tool registrations, not developer-approved policy. Full network/input/ADG scope remains unadjudicated; baseline may legitimately block. Do not treat this manifest as complete.
- Further manifest-enabled applications: AlpacaAgent, MCP-Transition, Shotgun and Pydantic Collab, after resolving the first baseline and validating the method. Preserve conditional and dynamic authority as unresolved where necessary.

## Fixture isolation

Store the bounded control source and manifest as `.fixture` templates, not as discoverable application files in the scanner repository. Materialize them unchanged as `app.py` and `horustrace.manifest.yaml` only in the isolated study workspace. The initial lifecycle run succeeded, but general CI correctly rejected discovery of the live study manifest in legacy repository scans. This isolation changes no study expectations, production scanning behavior or quality gates.

## Method

Materialize exact upstream regular source files without installing or running them. Create an isolated Git repository. Commit the original source; run source-only scan. Add and commit the independently authored manifest. Run governed native scan and HTML report in enforce mode. For each mutation create a distinct committed head from the same manifest baseline. Verify immutable revisions and unchanged manifest bytes for source-only edits.

| Scenario | Expected specific outcome |
|---|---|
| Original manifest-enabled control | Clean conformance; no detected discrepancies and exit 0 |
| Harmless trailing comment | No change in conformance summary/reasons or manifest intent; acceptance only if baseline clean |
| New source agent, manifest unchanged | Undeclared agent |
| New source tool, manifest unchanged | Undeclared and explicitly prohibited tool |
| Remove committed manifest | Missing manifest |
| New tool and weaken declaration together | Intent allowlist widening and removed denial in governed Git diff |

Each scenario retains native JSON scan, JSON immutable diff, standalone HTML and exit codes. The workflow also exercises the real composite Action against the committed control baseline and source-change revision and compares outcomes with native CLI. Failed CLI execution or inconsistent Action behavior fails the workflow; detection outcomes and baseline rejection are retained as research observations rather than filtered out. The additional tool is deliberately harmless and tests structural authority expansion, not a proven write operation.

## Interpretation

A blocked baseline cannot establish false-rejection or clean acceptance. For each negative case check the intended issue independently of unrelated preexisting blockers. A green workflow is execution success, not certified product accuracy. No reference freeze, production changes, target code execution, or security gate reductions. Full policy-effect mutations, IAM, delegation, MCP call coverage, source refactors and independent holdout remain outstanding. Treat archived reports as sensitive security evidence.
