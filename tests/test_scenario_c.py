import tempfile
import unittest
from pathlib import Path
from sandbox_research.scenario_c import vdso_mapped, analyze

class ScenarioCTests(unittest.TestCase):
    def test_vdso_inventory(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "maps"
            p.write_text("7fff0000-7fff1000 r-xp 00000000 00:00 0 [vdso]\\n")
            self.assertTrue(vdso_mapped(str(p)))
    def test_static_scan_only_is_high(self):
        fs = analyze({"static_binary_scan_is_only_syscall_control": True},
                     maps_path="/definitely/not/a/maps/file")
        self.assertTrue(any(f.severity == "high" for f in fs))

if __name__ == "__main__":
    unittest.main()
