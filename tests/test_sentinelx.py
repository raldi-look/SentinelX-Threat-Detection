import unittest
from pathlib import Path
from sentinelx import analyze,parse_line
class Tests(unittest.TestCase):
    def test_sample(self):
        r=analyze(Path("examples/auth.log").read_text().splitlines(),3,300)
        self.assertEqual(r["events"],4)
        self.assertEqual(len(r["alerts"]),1)
        self.assertEqual(r["alerts"][0]["ip"],"192.0.2.10")
    def test_invalid(self):
        self.assertIsNone(parse_line("unrecognized"))
    def test_short_window(self):
        self.assertFalse(analyze(Path("examples/auth.log").read_text().splitlines(),3,10)["alerts"])
