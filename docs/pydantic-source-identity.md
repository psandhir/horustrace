# P0-A2b: Portable Pydantic source identity

The additive `canonical_agent_id` has version prefix `pydantic-source-v1:`
and a SHA-256 digest of canonical JSON containing framework, scan-root-relative
POSIX path, lexical scope, source binding, constructor line and column.
It identifies a logical source definition at a source revision, not a deployed
runtime principal. Equivalent checkouts scanned at the same relative root
produce the same IDs. Moving source or changing its coordinates may change IDs.

The evidence is exported in `canonical_agent_identity` and resolution state in
`canonical_agent_identity_status`. Incomplete, notebook and repository-subclass scopes remain unresolved.
Bounded source-supported factory identities use distinct definition and invocation sites. Duplicate
identity claims remain ambiguous; no arbitrary ordinal is used. Existing
`instance_key` joins are unchanged until downstream ownership migration.
No frozen study or production authority semantics are intentionally altered.

## Batch extensions

Direct module-level factories with simple local expressions and literal arguments have distinct source invocation and constructor coordinates. The identity remains source-only. Scope-specific literal MCP transport constructors require unique framework imports. Exact canonical ownership is published for unique authority joins, ADG nodes and source-owned attack paths; linked findings retain that owner. Missing or ambiguous joins are not resolved by choosing an arbitrary agent name.

Remaining limitations include general Python name resolution, dynamic and cross-module factory evaluation, runtime MCP enumeration, conditional lifecycle authority, and findings without a source-owned relationship or path.
