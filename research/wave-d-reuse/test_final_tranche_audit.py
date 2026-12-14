"""Offline B19 controls; no scanner imports or target execution."""
import unittest
from copy import deepcopy

from audit_final_tranche import validate_candidate


class FinalTrancheAuditControls(unittest.TestCase):
    def setUp(self):
        self.manifest = {"files": [{"path": "app.py", "sha256": "a" * 64}]}
        self.candidate = {
            "score_eligible": False, "production_projection": False, "authority_claims": 0,
            "findings_claims": 0, "attack_path_claims": 0, "source_sha256": {"app.py": "a" * 64},
            "semantic_discovery": {
                "entities": [{"entity_id": "a", "kind": "agent", "metadata": {}},
                             {"entity_id": "t", "kind": "tool", "metadata": {}}],
                "bindings": [{"binding_id": "b", "source_id": "a", "target_id": "t",
                              "kind": "contains", "resolution": "partial", "metadata": {"effective_authority": "unresolved"}}],
                "observations": [{"observation_id": "o", "entity_id": "a"}],
            },
        }

        self.candidate["authority_assessment"] = {
            "authority_claims": 0, "production_projection": False, "score_eligible": False,
            "summary": {"assessments": 1}, "rows": [{
                "binding_id": "b", "canonical_agent_id": "a", "target_id": "t",
                "binding_kind": "contains", "target_kind": "tool", "source_resolution": "partial",
                "call_context": [], "source_context": "unknown", "owner_site": None,
                "source_sha256": {}, "effective_authority": "unresolved",
                "runtime_effectiveness": "not_verified", "dimensions": {k: "unknown" for k in
                    ("availability", "source_effects", "reachability", "identity", "resources", "capabilities", "destinations")},
            }],
        }
        self.candidate["path_assessment"] = {
            "score_eligible": False, "production_projection": False, "findings_claims": 0, "attack_path_claims": 0,
            "summary": {"budget": 2000, "budget_exhausted": False, "proposals": 1,
                        "proposal_kinds": {"owner_binding": 1}, "source_roles": {"unknown": 1},
                        "blockers": {"candidate_lane_not_promotable": 1}},
            "rows": [{"binding_ids": ["b"], "proposal_kind": "owner_binding", "canonical_agent_id": "a",
                      "call_context": [], "source_context": "unknown", "disposition": "blocked_candidate",
                      "score_eligible": False, "production_projection": False, "findings_claims": 0,
                      "attack_path_claims": 0, "static_source_to_sink_established": False,
                      "authority_reachability_established": False, "runtime_exploitability": "not_verified",
                      "blockers": ["candidate_lane_not_promotable"]}],
        }

    def test_valid_candidate(self):
        self.assertEqual(validate_candidate(self.candidate, self.manifest),
                         {"entities": 2, "bindings": 1, "observations": 1,
                          "authority_assessments": 1, "path_proposals": 1, "path_budget_exhausted_cases": 0})

    def test_tampered_digest_and_promoted_claim(self):
        for key in ("authority_claims", "findings_claims", "attack_path_claims"):
            candidate = deepcopy(self.candidate)
            candidate[key] = 1
            with self.assertRaisesRegex(ValueError, "promotion"):
                validate_candidate(candidate, self.manifest)
        self.candidate["source_sha256"]["app.py"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            validate_candidate(self.candidate, self.manifest)

    def test_dangling_duplicate_and_callability(self):
        graph = self.candidate["semantic_discovery"]
        graph["bindings"].append(deepcopy(graph["bindings"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate binding"):
            validate_candidate(self.candidate, self.manifest)
        graph["bindings"].pop()
        graph["bindings"][0]["target_id"] = "missing"
        with self.assertRaisesRegex(ValueError, "dangling binding"):
            validate_candidate(self.candidate, self.manifest)
        graph["bindings"][0]["target_id"] = "t"
        graph["bindings"][0]["kind"] = "agent_can_call"
        with self.assertRaisesRegex(ValueError, "callability"):
            validate_candidate(self.candidate, self.manifest)


    def test_missing_sidecars_and_incomplete_assessments(self):
        for key in ("authority_assessment", "path_assessment"):
            candidate = deepcopy(self.candidate)
            del candidate[key]
            with self.assertRaisesRegex(ValueError, "missing B17/B18"):
                validate_candidate(candidate, self.manifest)
        candidate = deepcopy(self.candidate)
        candidate["authority_assessment"]["rows"] = []
        with self.assertRaisesRegex(ValueError, "incomplete authority"):
            validate_candidate(candidate, self.manifest)
        candidate = deepcopy(self.candidate)
        candidate["path_assessment"]["rows"] = []
        with self.assertRaisesRegex(ValueError, "path coverage"):
            validate_candidate(candidate, self.manifest)

    def test_sidecar_context_digest_and_promotion(self):
        for key, value, reason in (("call_context", ["wrong.py:1:1"], "context mismatch"),
                                   ("source_sha256", {"app.py": "b" * 64}, "digest mismatch")):
            candidate = deepcopy(self.candidate)
            candidate["authority_assessment"]["rows"][0][key] = value
            with self.assertRaisesRegex(ValueError, reason):
                validate_candidate(candidate, self.manifest)
        candidate = deepcopy(self.candidate)
        candidate["path_assessment"]["rows"][0]["authority_reachability_established"] = True
        with self.assertRaisesRegex(ValueError, "path promotion"):
            validate_candidate(candidate, self.manifest)
        candidate = deepcopy(self.candidate)
        candidate["path_assessment"]["rows"][0]["binding_ids"] = ["wrong"]
        with self.assertRaisesRegex(ValueError, "path sequence"):
            validate_candidate(candidate, self.manifest)


if __name__ == "__main__":
    unittest.main()
