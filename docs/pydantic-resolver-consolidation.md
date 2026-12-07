# Consolidated Pydantic source-resolution implementation

PRs #674 and #675 were parallel experimental source-witness implementations.
The production path uses the bounded resolver merged in #677 and the
factory/MCP/ownership batch in #678, rather than a second symbol index.

This reconciliation preserves the useful additional syntax coverage:
literal keyword callable registrations, annotated simple factory assignments,
and a leading factory docstring. Duplicate callable arguments, unknown
arguments, decorated factories and uncertain ownership remain unresolved.
The earlier experimental witness-only metadata format is intentionally not
introduced as another identity contract. Source-only factory definitions
retain their explicit definition kind; they are not deployed instances.

The prior resolver's acceptance of arbitrary intervening statements or
unverified registration keyword expressions is not adopted as effective
authority. Full scoped helper, closure and cross-module factory analysis
remains a separate problem.
