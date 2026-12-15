"""Unit and end-to-end tests for ewma_drift.py (standard library unittest)."""

import math
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import ewma_drift as w  # noqa: E402

S = ROOT / "samples"
SIGHTINGS = w.dc.load_sightings(None, w.DEFAULT_SIGHTINGS_JSON)


def run(events, **kw):
    cfg = w.Config(**kw)
    return {a["agent_id"]: a for a in w.run_analysis(events, cfg, SIGHTINGS)["agents"]}


class TestCore(unittest.TestCase):
    def test_slide33_recursion(self):
        z = w.ewma([40, 50, 60], 0.3, 34)
        self.assertAlmostEqual(z[0], 0.3 * 40 + 0.7 * 34)
        self.assertAlmostEqual(z[2], 0.3 * 60 + 0.7 * (0.3 * 50 + 0.7 * z[0]))

    def test_control_limits(self):
        self.assertAlmostEqual(w.control_half_width(10, 0.3, 3, 1), 3 * 10 * 0.3)  # sqrt(α/(2−α)·(1−(1−α)²)) = α
        steady = 3 * 10 * math.sqrt(0.3 / 1.7)
        self.assertAlmostEqual(w.control_half_width(10, 0.3, 3, 500), steady)

    def test_runs(self):
        self.assertEqual(w.runs([False, True, True, False, True]), [(1, 2), (4, 4)])

    def test_brief_burst_is_not_drift(self):
        cfg = w.Config(baseline_mean=34, baseline_sigma=10, persist=5)
        st = w.baseline_stats([34.0], cfg)
        z = w.ewma([34, 34, 120, 34, 34, 34, 34], cfg.alpha, st["mean"])
        hw = w.control_half_width(10, 0.3, 3, 500)
        longest = max((e - s + 1 for s, e in w.runs([v > 34 + hw for v in z])), default=0)
        self.assertLess(longest, 5)

    def test_ucl_derived_sigma(self):
        st = w.baseline_stats([], w.Config(baseline_mean=34, ucl=78))
        self.assertAlmostEqual(34 + 3 * st["sigma"] * math.sqrt(0.3 / 1.7), 78)


class TestScenarios(unittest.TestCase):
    def test_slide40_spec(self):
        ev = w.dc.load_generic_events([S / "slide40_query_bursts.csv"])
        r = run(ev, split=w.parse_ts("2026-07-15T16:00:00Z"), baseline_mean=34, ucl=78)
        a = r["gpt-5.6-sol"]["alert"]
        self.assertEqual(a["first_detected"], "2026-07-15T17:42:00Z")
        self.assertEqual(a["duration_minutes"], 37.0)
        self.assertTrue(a["ongoing"])
        self.assertEqual(r["gpt-5.6-sol"]["verdict"], "INVESTIGATE")
        self.assertTrue(all(x["confidence"] == "Low" for x in r["gpt-5.6-sol"]["possible_threat_actors"]))
        self.assertEqual(r["gpt-5.6-ctl"]["verdict"], "OK")

    def test_slide40_learned_detects_earlier(self):
        ev = w.dc.load_generic_events([S / "slide40_query_bursts.csv"])
        r = run(ev, split=w.parse_ts("2026-07-15T16:00:00Z"))
        self.assertLess(r["gpt-5.6-sol"]["alert"]["first_detected"], "2026-07-15T17:42:00Z")
        self.assertTrue(any("brief crossing" in n for n in r["gpt-5.6-ctl"]["notes"]))

    def test_signins_artex(self):
        ev = w.dc.load_generic_events([S / "azure_signins.csv"])
        r = run(ev, interval=300, baseline_start=w.parse_ts("2026-07-14T08:00:00Z"),
                baseline_end=w.parse_ts("2026-07-14T20:00:00Z"), current_start=w.parse_ts("2026-07-15T08:00:00Z"))
        a = r["agent-ops-triage@lab.example"]
        self.assertEqual(a["verdict"], "ESCALATE")
        self.assertEqual(a["alert"]["first_detected"], "2026-07-15T10:00:00Z")
        self.assertEqual(a["possible_threat_actors"][0]["tool"], "ARTEX")
        self.assertEqual(r["svc-teams-bot@lab.example"]["verdict"], "OK")

    def test_numbat_hermes(self):
        ev = w.dc.load_numbat_events([S / "numbat_cadence.ndjson"])
        r = run(ev, split=w.parse_ts("2026-07-16T10:00:00Z"))
        a = r["claude-code@ci-runner-05"]
        self.assertEqual(a["verdict"], "ESCALATE")
        self.assertEqual(a["possible_threat_actors"][0]["actor"], "knaithe")
        self.assertIn("burst", a["behaviour_tags"])
        self.assertEqual(r["claude-code@ci-runner-06"]["verdict"], "OK")

    def test_cli_reports(self):
        with tempfile.TemporaryDirectory() as d:
            out, md, ht = (Path(d) / n for n in ("r.json", "r.md", "r.html"))
            rc = w.main(["--numbat", str(S / "numbat_cadence.ndjson"), "--split", "2026-07-16T10:00:00Z",
                         "--output", str(out), "--markdown", str(md), "--html", str(ht), "--fail-on", "escalate"])
            self.assertEqual(rc, 2)
            self.assertIn("knaithe", md.read_text())
            self.assertIn("<svg", ht.read_text())


if __name__ == "__main__":
    unittest.main()
