# Wave D — program analysis and semantic supply chain

Tracking: #682. Baseline: scanner 1733454c0e2f0696a9a9684f460cf1e4bb81d301, exploratory study #681 run 48173168598; reference #680 is not frozen or score eligible.

## Architecture contract

Source ingestion -> repository index <-> bounded program resolution and versioned framework contracts -> existing SemanticDiscovery IR -> existing graph/security engines. Scope, import and object ownership belong to the shared resolver; framework API meaning belongs to framework models. Identity precedes relationships. Conditions, registration, availability, reachability and runtime execution are distinct. Do not execute/import target code, infer deployment from paths, or turn a declaration into authority. Preserve ambiguity and budget boundaries. Canonical ownership, not display names, is the eventual join key. No permanent parallel graph schema.

## Batch 1: D00/D01 candidate foundation

The new module provides an allowlisted repository index, explicit source roots, unique module declarations, import/re-export resolution and static function argument binding. It uses CPython AST and symtable; no new dependency. It is intentionally not a Python interpreter. Only unconditional module-level bindings are accepted, with conservative rejection of competing writes, wildcard imports, global mutation, dynamic aliases, module collisions, import cycles and bounded traversal. External imports are declaration witnesses, not installed SDK verification. It does not yet establish lexical receiver ownership in nested scopes, branch feasibility, invocation-time global mutation or object lifecycle. The index must not be used as an effective-authority proof.

The first batch is additive and candidate-only. No production adapter, graph, security findings or gate changes. Subsequent slice must compare the candidate against source-verified factory and registration cases, reuse existing SemanticDiscovery and reconcile exact ownership before cutover.

## Gate and pilot

Pilot rw-147,149,151,154,155,158,163,174; remaining 26 regression; separate unseen holdout. Correct Collab incompatible positional arguments; align tests/examples and templates with reference units. Freeze individually completed declaration scopes, keep incomplete authority outside certified denominators. Compare AST/symtable against a selective existing analysis tool prototype before choosing dependencies. Baseline time and peak memory, per-case identity/binding precision and recall, unresolved coverage and source evidence. Stop/go after first end-to-end slice across multiple patterns with no unexplained regressions. All existing CI and accuracy gates stay enabled. No D00-D08 completion claim until evidence is verified.

## Batches 2–3: bounded candidate values and source-scope boundaries

Batch 2 introduces finite value and function summaries and projects module-assigned Agent candidates into the existing IR. Batch 3 replaces AST-only local-name inference with the compiler's exact function symbol table and preserves diagnostic attempts separately from entity counts. The report retains partial tool collection boundaries and source observations in SemanticDiscovery v2. Unknown assignments are generic analysis attempts, not evidence of agents or false negatives. No SDK signature or actual registration is proven; constructor argument omission is not evidence of absent tools. Mutable object state, nested receiver resolution, actual invocation-time effects and version qualification remain open. No production projection or accuracy scoring until independent source reconciliation.


## Batch 11: dependency provenance and first SDK contract

D03 begins with read-only tracked dependency evidence. PEP 621 declarations and uv lock entries are distinct; unsupported managers, dynamic declarations, extra project scopes, conflicting pins and alternate groups remain boundaries. Only matching exact root runtime pins and unambiguous PyPI lock entries can select a source contract. No installation, dependency solver, runtime environment claim, or extrapolation from a version range. The first contract is PydanticAI 1.70.0, upstream tag v1.70.0 at commit 1344df70b2503f47d5887c45c335a79aa6dabd3a, Agent source blob 1fedd57136e0d13a7fcf51b770192e3b70791497. It records explicit constructor argument shape only, including deprecated and expanded-argument boundaries. Tool method source anchors are retained for later typed registration contracts. A supported argument shape does not validate values, decorators, dependencies, availability, execution, or authority. The seven-pilot history remains diagnostic. Candidate IR is unchanged; production promotion remains blocked. Other SDK versions need reviewed source contracts and scoped dependency resolution.


## Batch 12: version and registration contracts

The scanner uses the standard packaging library for PEP 508/440 parsing rather than implementing a dependency solver. It requires compatible declarations and a unique registry lock version, including matching root SDK metadata and dependency links. Direct dependency groups and optional constraints are parsed; conflicting, marked, URL-based, indirect group includes and unsupported scopes remain boundaries. Lock selection describes a source candidate, not an installed environment. Reviewed exact upstream SDK versions 1.59.0, 1.70.0 and 1.94.0 differ in constructor and tool registration keyword support. Registration source witnesses retain explicit approval/prepare/validator/deferred-loading options without asserting availability or authority. Arbitrary decorators and expanded arguments remain unresolved; configured decorators, transitive dependency resolution and object effects are not yet modeled. No production adapter change.


## Batch 13a: owned collection mutation and bounded expansion

The existing value resolver now models direct append/extend on fresh unaliased local lists and finite literal list/tuple loops under its existing step and collection budgets. Escaped lists, aliases, dynamic loops, unsupported mutations and unknown conditions remain unresolved; literal mapping keyword expansion is restricted to unique string keys and does not establish arbitrary mapping ownership. Source Tool wrappers preserve the underlying callable and wrapper anchor/options as partial candidate observations, not callable validity or effective authority. No registry/config lookup, arbitrary list parameters, class receiver collections, generalized effect analysis or production cutover is claimed. This is a bounded first B13 slice, not full B13 acceptance.

Global/nonlocal declarations (including unreachable declarations) and nested function scopes are rejected by the existing resolver; dedicated regression fixtures preserve this boundary. Wrapper candidate bindings now distinguish source call context and collection position while sharing the underlying callable entity. This preserves repeated source observations even at a common loop site and deduplicates aliases of the same allocation. It does not establish distinct runtime registrations, validate option values or imply effective authority; ordinary aggregate binding IDs remain unchanged.

## Batch 13b (first slice): finite caller collections

Allow explicit flat list/tuple caller literals containing resolved source references or primitive literals to be read through a directly bound parameter in a finite loop or copied into a proven fresh local list with extend. Reject parameter rebinding, aliasing, mutation and escape, mutable/implicit defaults, module-owned collection arguments, nested/dynamic items and unsupported scopes. Existing step and collection caps apply. This is not general class ownership, wrapper lifecycle, transitive parameter collection propagation or runtime effect analysis; those remain separate work. Real-pilot evidence is required before integration.

## Batch 13c: class initializer collection templates

A separate candidate-only source template population traces an explicit initializer parameter (including a syntactic `parameter or []` alternative) or finite literal callable collection through a uniquely written receiver attribute, a direct finite-shaped registration loop, and the exact direct constructor source site. It retains original anchors even for inherited class templates, with dispatch unresolved; it never creates a configured owner, enumerates unknown caller items, adds to scoped registration counts or proves authority. Multiple writes, receiver/parameter escape, mutation/aliasing, unknown literal items and nontrivial loop bodies are outside the bounded template. Caller-to-constructor mapping and branch-sensitive membership remain the next dependency. No target execution.


## B13d: caller-specific class collection source alternatives

Join existing initializer templates to direct class call sites using the shared index and explicit receiver-skipping signature binding. A narrow lexical direct local class import witness is retained separately when the target module has only the existing vars-only mutation boundary. No ordinary abstract value resolution is relaxed. Explicit literal collections and one unique prior direct local assignment from a bounded side-effect-free if/return collection producer preserve separate return arms, exact predicate polarity, item and callable declaration anchors. Dynamic values and dispatch remain unresolved. These witnesses are not materialized agents, positive runtime registrations or effective authority; no score or production promotion. The pilot reports their separate populations rather than adding them to prior registration counts.
