"""Bounded hard-negative checks for the independent candidate collector."""
import ast
import json
import unittest

from pydantic_supply_chain_candidates import collect, config_facts


def facts(src):
    tree = ast.parse(src)
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    return collect(tree, parents, lambda n: {"line": n.lineno, "end_line": n.end_lineno, "scope": "fixture", "cell": None})


class CandidateTests(unittest.TestCase):
    def test_same_line_and_alias(self):
        rows = facts("from pydantic_ai import Agent as A\nfirst = A('m'); second = A('m')")
        agents = [r for r in rows if "agent_or_factory" in r["categories"]]
        self.assertEqual(len(agents), 2)
        self.assertNotEqual(agents[0]["column"], agents[1]["column"])
        self.assertEqual(agents[0]["import_hints"], ["pydantic_ai.Agent"])

    def test_registration_and_conditions(self):
        rows = facts("if enabled:\n @a.tool(requires_approval=True)\n def f(): pass\nelse:\n @server.resource('private')\n def r(): pass")
        decs = [r for r in rows if r["kind"] == "decorator"]
        self.assertEqual(len(decs), 2)
        self.assertIn("registration_receiver", decs[0]["categories"])
        self.assertIn("security_control", decs[0]["categories"])
        self.assertEqual(decs[0]["owner"], "f")
        self.assertEqual(decs[0]["conditions"][0]["branch"], "body")
        self.assertIn("mcp_non_tool_resource_or_prompt", decs[1]["categories"])
        self.assertNotIn("registration_receiver", decs[1]["categories"])
        self.assertEqual(decs[1]["conditions"][0]["branch"], "orelse")

    def test_provider_catalogue_not_authority(self):
        rows = facts("from mcp.server.fastmcp import FastMCP\nserver = FastMCP('x')\n@server.tool()\ndef f(): pass\nsession.list_tools()")
        self.assertTrue(any("mcp_client_server_or_catalogue" in r["categories"] for r in rows))
        self.assertTrue(all(r["resolution"] == "candidate_unadjudicated" for r in rows))
        self.assertFalse(any("AGENT_CAN_CALL" in json.dumps(r) for r in rows))

    def test_secret_values_not_emitted(self):
        rows = facts("from pydantic_ai import Agent\nx = Agent('secret_model', api_key='secret_key', tools=[f])")
        encoded = json.dumps(rows)
        self.assertNotIn("secret_key", encoded)
        self.assertNotIn("secret_model", encoded)
        self.assertIn("constructor_binding", encoded)
        self.assertIn('"symbol": "f"', encoded)
        self.assertNotIn("secret_value", json.dumps(config_facts("api_key: secret_value", "x.yaml")))

    def test_no_inference_from_class_name(self):
        rows = facts("class Agent:\n pass\nx = Agent()")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["import_hints"], [])
        self.assertEqual(rows[0]["resolution"], "candidate_unadjudicated")

    def test_skills_and_binding(self):
        rows = facts("from pydantic_ai import Agent\nfrom pydantic_ai.capabilities import Thinking\nx = Agent(capabilities=[Thinking()], toolsets=[servers])")
        self.assertTrue(any("skill_or_capability" in r["categories"] for r in rows))
        self.assertTrue(any("constructor_binding" in r["categories"] for r in rows))
        self.assertEqual(config_facts("# Example", "skills/x/SKILL.md")[0]["kind"], "skill_definition_candidate")


if __name__ == "__main__":
    unittest.main()
