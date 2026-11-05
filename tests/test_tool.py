import unittest

from tool import analyze


class TaintTests(unittest.TestCase):
    def test_untrusted_source_reaching_write_requires_approval(self):
        report = analyze([
            {"id": "web", "kind": "source", "trust": "untrusted"},
            {"id": "call", "kind": "tool_call", "parents": ["web"], "side_effect": True, "tool_allowed": True},
        ])
        self.assertFalse(report["pass"])
        self.assertIn("call", report["tainted_events"])
        self.assertEqual("tainted_data_to_side_effect_without_approval", report["findings"][0]["code"])

    def test_approval_reference_allows_reported_flow(self):
        report = analyze([
            {"id": "web", "kind": "source", "trust": "untrusted"},
            {"id": "call", "kind": "tool_call", "parents": ["web"], "side_effect": True, "approval_id": "approval-7"},
        ])
        self.assertTrue(report["pass"])

    def test_missing_parent_is_not_silently_dropped(self):
        report = analyze([{"id": "call", "kind": "tool_call", "parents": ["missing"]}])
        self.assertEqual("missing_parent", report["findings"][0]["code"])


if __name__ == "__main__":
    unittest.main()
