# Frozen truth workflow separation

The historical source-only truth builder must not regenerate and publish the
locked 180-case reference in a scanner pull request. A failed source fetch
must never become an apparently empty reference case in published truth.

For PRs targeting main, validate the existing locked study, verify all 180
reference files through the existing study validator, and compare the complete
frozen reference, cohort, summary, candidate selection, protocol and schema
with the exact PR base. Reject changes to these artifacts; versioned overlays
are the route for new source adjudications. PR validation has read-only
permissions and no persisted checkout credentials.

Changes to the generator itself still require a fresh source-only build in
an isolated candidate directory, complete source retrieval and validation;
the candidate is retained for review, not promoted into frozen truth.
Only the explicit research-branch push workflow may publish regenerated
references, and it must first verify that no source fetch failed. Publishing
uses a normal fast-forward push; no force push or merge-gate bypass.

This separates reference integrity from network-dependent regeneration.
The exact pinned-case source oracle and all scanner accuracy and security
checks remain independent and unchanged.
