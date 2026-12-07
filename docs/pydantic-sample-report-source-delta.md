# Pydantic sample report source delta (2026-12-07)

Archived baseline run 41031425312 (#657) compared by exact path, line and column
with run 47781795100 (#678), using identical target SHAs. Every prior source
site remains present. The 31 added sites were checked against the pinned
source files and explicit Pydantic Agent imports. Deepagents adds 21 test
definitions and one application definition; subagents adds nine test
definitions. These are source records, not deployed instances.

The archived subagents report incorrectly assigned dig and hold to the
test constructor at line 1041, which has no such decorators. The pinned
source explicitly registers dig at lines 897/898 and 1025/1026 and hold
at 946/947, under constructors at 895, 1023 and 944 respectively.
The bounded resolver previously required the first executable statement
and rejected unrelated nested nonlocal declarations. Local constructor
assignments followed immediately by decorators now retain these bindings;
instance receivers and explicit registration retain the prior restriction.
The old incorrect owner must remain free of these tools.

The updated report gate requires the exact source-coordinate multiset,
exact owner/target/definition-line multiset, unchanged source blobs for
the reviewed additions, unique labels and IDs, and no authority fanout.
The backend case and all frozen study oracles are unchanged.
The historical artifact is not an independent complete truth set;
the retained baseline records were compared, not independently re-adjudicated.
