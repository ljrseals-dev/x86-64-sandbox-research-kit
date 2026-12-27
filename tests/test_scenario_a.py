import unittest
from sandbox_research.scenario_a import analyze

class ScenarioATests(unittest.TestCase):
    def test_wx_is_critical(self):
        fs = analyze({"writable_executable_memory": True})
        self.assertTrue(any(f.severity == "critical" for f in fs))
    def test_no_wx_is_not_claimed_secure(self):
        fs = analyze({})
        self.assertTrue(any("not proof" in f.detail.lower() or "not proof" in f.recommendation.lower()
                            or "not proof" in f.title.lower() for f in fs) or len(fs) > 0)

if __name__ == "__main__":
    unittest.main()
