import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))
import contextmax as cx

SAMPLE = Path(__file__).parent.parent / "sample_app"

class TestPack(unittest.TestCase):
    def test_pack_line_numbers_and_manifest(self):
        files = cx.collect(SAMPLE)
        prompt, manifest = cx.pack(files)
        self.assertEqual(len(manifest), 4)
        self.assertIn("FILE: routes.py", prompt)
        self.assertIn("14|     if settings.DEBUG", prompt)

    def test_token_estimate(self):
        self.assertGreater(cx.est_tokens("x" * 4000), 900)

class TestCitationGate(unittest.TestCase):
    def test_mock_findings_two_kept_one_dropped(self):
        files = cx.collect(SAMPLE)
        kept, dropped = cx.verify_citations(cx.MOCK_FINDINGS["findings"], files)
        self.assertEqual(len(kept), 2)
        self.assertEqual(dropped, 1)
        self.assertEqual(kept[0]["severity"], "critical")

    def test_wrong_quote_dropped(self):
        files = cx.collect(SAMPLE)
        bad = [{"title": "x", "severity": "high", "evidence": [
            {"file": "db.py", "line_start": 9, "line_end": 9,
             "quote": "parameterised safe query"}]}]
        kept, dropped = cx.verify_citations(bad, files)
        self.assertEqual((len(kept), dropped), (0, 1))

class TestParse(unittest.TestCase):
    def test_parse_json_in_prose(self):
        self.assertEqual(len(cx.parse_findings('pre {"findings":[1,2]} post')), 2)

if __name__ == "__main__":
    unittest.main()
