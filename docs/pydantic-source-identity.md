# P0-A2b: Portable Pydantic source identity

The additive `canonical_agent_id` has version prefix `pydantic-source-v1:`
and a SHA-256 digest of canonical JSON containing framework, scan-root-relative
POSIX path, lexical scope, source binding, constructor line and column.
It identifies a logical source definition at a source revision, not a deployed
runtime principal. Equivalent checkouts scanned at the same relative root
produce the same IDs. Moving source or changing its coordinates may change IDs.

The evidence is exported in `canonical_agent_identity` and resolution state in
`canonical_agent_identity_status`. Incomplete, notebook, unresolved factory and repository-subclass scopes
remain unresolved. Duplicate
identity claims remain ambiguous; no arbitrary ordinal is used. Existing
`instance_key` joins are unchanged until downstream ownership migration.
No frozen study or production authority semantics are intentionally altered.

## Factory source identity (P0-A2c2)

A uniquely resolved module-level factory call assigned to a simple name can
now receive a v1 identity anchored to the invocation line and column, with
`binding_origin: factory_assignment` as a discriminator. The return constructor
and factory definition remain separately inspectable in `factory_source_witness`.
Only a preceding unique, undecorated synchronous function with one direct
constructor return (and optional docstring) is supported. Rebound symbols,
conditional or indirect factories, imported factories and synthetic factory
records remain unresolved. Existing direct-constructor IDs and legacy authority
joins are unchanged. This is static source identity, not proof of execution.
