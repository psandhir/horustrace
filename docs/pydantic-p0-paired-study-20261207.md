# Pydantic 34 — P0 paired evaluation, 2026-12-07

A research-only branch triggers the paired study without a workflow dispatch
connector. The historical, pre-P0 (#657), and post-P0 (#678) scanner commits
are pinned independently of the harness. All three use the identical
current postfix executor, case IDs rw-147 through rw-180, original source
revisions and source-scope logic. This reruns the historical scanner with
the current executor, not the archived baseline methodology; do not replace
the archived result.

Each matrix job preserves primary and expanded scan/graph JSON and source
coordinates for adjudication. The comparator checks exact target revisions,
reports failures and compares only cases successful across all three runs.
Incomplete paired coverage fails the study while preserving results.
The frozen cohort and original reference are not edited. Repository-scope
rw-163 and rw-170 corrected overlays are separate from application-scope
historical metrics. The study provides diagnostics, not independently
adjudicated precision or runtime effectiveness. Review #674/#675 residual
feature gaps and changed source ownership separately before certification.
