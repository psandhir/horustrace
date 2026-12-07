# P0-A2b: Portable Pydantic source identity

The additive `canonical_agent_id` has version prefix `pydantic-source-v1:`
and a SHA-256 digest of canonical JSON containing framework, scan-root-relative
POSIX path, lexical scope, source binding, constructor line and column.
It identifies a logical source definition at a source revision, not a deployed
runtime principal. Equivalent checkouts scanned at the same relative root
produce the same IDs. Moving source or changing its coordinates may change IDs.

The evidence is exported in `canonical_agent_identity` and resolution state in
`canonical_agent_identity_status`. Incomplete, notebook, factory and
repository-subclass scopes remain unresolved in this first slice. Duplicate
identity claims remain ambiguous; no arbitrary ordinal is used. Existing
`instance_key` joins are unchanged until downstream ownership migration.
No frozen study or production authority semantics are intentionally altered.
