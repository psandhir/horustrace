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
                "entities": [{"entity_id": "a"}, {"entity_id": "t"}],
                "bindings": [{"binding_id": "b", "source_id": "a", "target_id": "t",
                              "kind": "contains", "metadata": {"effective_authority": "unresolved"}}],
                "observations": [{"observation_id": "o", "entity_id": "a"}],
            },
        }

    def test_valid_candidate(self):
        self.assertEqual(validate_candidate(self.candidate, self.manifest),
                         {"entities": 2, "bindings": 1, "observations": 1})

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


if __name__ == "__main__":
    unittest.main()
