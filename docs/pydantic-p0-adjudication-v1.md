# Pydantic P0 paired study: targeted source adjudication v1

Run [47824079499](https://github.com/psandhir/horustrace/actions/runs/47824079499).
Post-P0 scanner 1733454c0e2f0696a9a9684f460cf1e4bb81d301.
All 34 pre/post scans succeeded. Historical scanner failed on rw-177; the
three-way comparison is restricted to 33. Frozen truth remains unchanged.

The accompanying JSON ledger reconciles all legacy agent/tool/MCP/authority
FP/FN counts by error cluster, with pinned repository SHA, blob/line
witnesses, observed records, and bounded expected source semantics.
This is a targeted LLM-assisted review of principal discrepancies, not a
complete or independent source oracle. No replacement cohort precision
or recall is asserted.

## Findings

- rw-151: two scoped agent bindings recovered; both lost source model
  relationships. Restore model configuration without global alias guessing.
- rw-155: ten tool bindings absent from reference; five lack conditional
  delegation semantics. Dynamic MCP configuration can be stdio or HTTP;
  do not assert one concrete remote server or unconditional network access.
- rw-163: seven real source agent bindings (12 constructor phases), two
  erroneous wrapper roots in legacy truth. Ten reported MCP nodes are three
  real server declarations, five client/configuration witnesses and two
  uvicorn hosting objects. Five dynamic registration families are not a
  concrete tool catalogue. Agent-client/session ownership is missing.
- rw-170: two factory calls and two tool registrations for one definition.
- rw-173: duplicate truth entries for five local decorated functions and
  their five actual registrations; os.rename mutation effect missing.
- rw-165: add_comment_to_jira_issue registration absent in scanner; root
  cause pending adapter investigation.
- rw-148: conditional constructor binding in diagnostic source is missed.
- rw-169: two imported factory invocation sites absent; nine factory tools
  and four approval declarations detected. Do not duplicate authority.
- rw-161: conditional WebSearch declaration missing from truth; runtime
  availability not represented by scanner.
- rw-174: eleven swarm orchestration containers misclassified as agents in
  truth. Six declared wrapper roles, five intended handoffs and thirteen
  registration statements in example 12 are missing in the primary graph.
  Crucial caveat: the pinned wrapper implementation takes agent as its first
  positional argument and only constructs an underlying Agent when agent is
  None, while example passes MODEL positionally. Report declared wrapper
  intent and unresolved binding, not six proven constructed Agents.
- rw-154: source retrieval blocker; three Tier C identity misses and notebook
  delegation remain unadjudicated.

## Next actions

1. Introduce distinct semantic units: source callable, registration, agent
   binding, factory definition/invocation, orchestration, MCP service,
   client/configuration, dynamic collection, and authority claim. Keep
   legacy scoring intact; use a versioned source-qualified reference.
2. Restore scoped model edges; fix confirmed registered-tool omission and
   rename mutation capability; regression tests at exact pinned source sites.
3. Resolve wrapper/factory call provenance and conditional constructors.
4. Classify MCP transport and server records, bind clients to agent lifecycle
   and dynamic registrations, keep unresolved catalogue explicit.
5. Resolve conditional availability and delegation targets through imports.
6. Review remaining unadjudicated source claims, then all 71 findings and
   13 attack paths. Re-run paired study with independent reference review
   before precision/recall certification.

Decisions: do not change the frozen reference or production scanner in
this research review; do not equate legacy apparent errors with certified
false positives; do not treat static source intent as runtime enforcement.
