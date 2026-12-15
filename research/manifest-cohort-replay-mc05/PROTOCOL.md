# MC05 full-cohort draft diagnostic replay

This is an intermediate research run, **not an accuracy benchmark, acceptance test or owner-approved inventory**. Use the exact 34 research drafts from #737 commit 1f914fcdd0b42fd67031f3e6e261025bfdee0ec6 and its independently assembled but unfrozen candidate reference at 3b5584fa1a0ff461e8d1e7010231be57ce4d90b6. Do not update manifest expectations from scanner observations. The scanner revision is the actual workflow head; #743's production fix is included only after integration and replay on a head containing it.

## Method

- Six shards cover rw-147–rw-180; each case uses the exact upstream Git commit. Do not execute target code, run target build/install steps, or push any target changes.
- Create a local manifest-enabled commit by Git tree plumbing, retaining every original Git entry and requiring the diff to consist solely of one added root manifest. Never overwrite any existing upstream intent. Use safe Git archives to scan regular files only; compare archived file content digests excluding the manifest, record skipped non-regular entries and exclude archive mismatches from comparisons.
- Compare a source-only native scan and an independent native governed scan in enforce mode, retaining raw JSON, stderr, exit status, source/manifest/adoption identities, coverage, counts and exact discrepancy reasons. The source-only lane is not an inventory oracle. Count and graph digest differences are diagnostic, not correctness evidence.
- Record errors, excluded cases, missing shards, and incomplete coverage; do not quietly drop them. Retain individual and aggregate artifacts. Successful completion means the protocol ran, not that the applications conform.
- A blocked draft baseline is not a false rejection. A discrepancy-free draft is not a certified compliant application. Do not compute accuracy, precision/recall, false-acceptance or false-rejection rates until independent source and intended-policy closure is available. The notebook-only draft is a diagnostic negative control for missing representation, never an approved baseline.
- Follow up by independently adjudicating the source and policy gaps, first on the bounded real-world controls; retain source/manifest mutation tests separately. Do not fill unknown repository scopes with empty lists to force acceptance.

## Source review started: rw-147

Direct review of the pinned ordinary-file source (agent.py blob d1de1785ee6697f5aed20bca5ff3831c0e910ac8; app.py blob 482e3ddfb31b7ec4231b5ced7e2dd7a244b17dee):

- agent.py:105–117 constructs the single research agent with openai:gpt-5-mini; registrations at 120–121, 132–133, 152–153, 181–182 are independently supported.
- app.py:7–16 receives a Gradio chat message and invokes run_agent(message). agent.py:249–252 forwards the prompt into run_research_agent; 208–245 incorporates it into model input. The current draft omits this input contract.
- agent.py:56–78 invokes DuckDuckGo via a third-party package; 81–101 fetches a supplied URL using requests.get; 191–203 derives URLs from untrusted search results. Egress is dynamic and the library's actual endpoints, runtime IAM and approval are not proved by source. Do not assert a closed destination allowlist or effective read-only authority.
- requirements.txt gives lower bounds rather than a locked provider version. Source-based tool intent and runtime permissions are separate claims. The 4.53 MB docs.md was not reread in full; the pinned tree has two Python files, documentation and requirements, no upstream manifest.
- Review status: partial source re-adjudication of ordinary application files, not full authority closure; no new accepted production manifest.

The first replay is useful for prioritising semantic reviews. A later independently reviewed positive-control study must still prove clean real-world baselines and controlled source/policy drift.
