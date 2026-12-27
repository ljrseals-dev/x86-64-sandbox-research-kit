import unittest
from sandbox_research.scenario_b import scan_bytes, analyze

class ScenarioBTests(unittest.TestCase):
    def test_literal_signature(self):
        self.assertEqual(scan_bytes(bytes.fromhex("0f05"))[0].severity, "medium")
    def test_negative_scan_is_not_assurance(self):
        self.assertIn("does not", scan_bytes(b"plain fixture")[0].detail)
    def test_signature_only_is_critical(self):
        self.assertEqual(analyze({"signature_only_syscall_filter": True})[0].severity, "critical")

if __name__ == "__main__":
    unittest.main()
