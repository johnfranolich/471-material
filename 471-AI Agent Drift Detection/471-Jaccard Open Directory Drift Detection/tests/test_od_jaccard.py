import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))
import od_jaccard as o  # noqa: E402


class MathTests(unittest.TestCase):
    def test_jaccard(self):
        self.assertAlmostEqual(o.jaccard({"a", "b", "c"}, {"b", "c", "d"}), 2 / 4)
        self.assertEqual(o.jaccard(set(), set()), 1.0)
        self.assertEqual(o.jaccard({"a"}, {"b"}), 0.0)

    def test_containment(self):
        self.assertEqual(o.containment({"a", "b"}, {"a", "b", "c", "d"}), 1.0)
        self.assertEqual(o.containment(set(), {"a"}), 0.0)

    def test_weighted_jaccard_discounts_common_tools(self):
        w = o.Weights(o.DEFAULT_COMMON)
        a, b = {"nmap", "chisel", "rare_tool"}, {"nmap", "chisel", "other_rare"}
        self.assertAlmostEqual(o.jaccard(a, b), 2 / 4)
        self.assertAlmostEqual(o.weighted_jaccard(a, b, w), 0.4 / 2.4)

    def test_normalise(self):
        self.assertEqual(o.normalise("chisel_linux_amd64_1.9.1"), "chisel_linux_amd64")
        self.assertEqual(o.normalise("deepseek_proxy_v2.py"), "deepseek_proxy.py")
        self.assertEqual(o.normalise("backup_2026_12_01.sql"), "backup.sql")
        self.assertEqual(o.normalise("./CLAUDE.md"), "claude.md")
        self.assertEqual(o.normalise("x86_64"), "x86_64")
        self.assertEqual(o.normalise("shells\\wso.php"), "shells/wso.php")


class SampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        listings = o.load_listings(BASE / "samples" / "listings.csv")
        res = o.analyse(listings, o.load_references(o.DEFAULT_REFS), o.Weights(o.DEFAULT_COMMON), o.Rules(o.DEFAULT_RULES))
        cls.d = {r["dir_id"]: r for r in res["directories"]}

    def test_verdicts(self):
        self.assertEqual({k: v["verdict"] for k, v in self.d.items()}, {
            "od-101": "INVESTIGATE", "od-102": "NO-BASELINE", "od-103": "INVESTIGATE",
            "od-104": "NO-BASELINE", "od-105": "REBASELINE"})

    def test_od101_adds_llm_proxy_and_keys(self):
        last = self.d["od-101"]["drift"][-1]
        tags = {n["tag"] for n in last["new"]}
        self.assertEqual(tags, {"llm-proxy", "stolen-credentials"})
        self.assertEqual((last["intersection"], last["union"]), (9, 13))

    def test_od102_matches_claude_deepseek(self):
        m = self.d["od-102"]["matches"][0]
        self.assertEqual(m["match"], "toolkit:claude-deepseek")
        self.assertEqual(m["confidence"], "Medium")

    def test_od103_same_count_low_j(self):
        s = self.d["od-103"]["drift"][0]
        self.assertEqual(s["count_from"], s["count_to"])
        self.assertAlmostEqual(s["jaccard"], 0.25)
        self.assertIn("count-based alert", s["note"])

    def test_od104_common_tools_inflate_plain_j(self):
        m = self.d["od-104"]["matches"][0]
        self.assertEqual(m["match"], "toolkit:artex-jump")
        self.assertGreater(m["jaccard"], o.LEAD_LOW)
        self.assertLess(m["weighted_jaccard"], o.LEAD_LOW)
        self.assertEqual(m["confidence"], "")

    def test_od105_rebuilt_keeps_old_lead(self):
        self.assertEqual(self.d["od-105"]["previous_matches"][0]["match"], "toolkit:php2shell")

    def test_never_high_confidence(self):
        for d in self.d.values():
            for m in d["matches"] + d["previous_matches"]:
                self.assertIn(m["confidence"], ("", "Low", "Medium"))


if __name__ == "__main__":
    unittest.main()
