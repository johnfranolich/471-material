"""Unit and end-to-end tests for markov_drift.py (standard library unittest)."""

import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import markov_drift as m  # noqa: E402
import drift_common as dc  # noqa: E402

S = ROOT / "samples"
SPLIT = m.parse_ts("2026-07-13T00:00:00Z")


def run(events, **kw):
    cfg = m.Config(state_techniques=m.load_state_techniques(None), **kw)
    return {a["agent_id"]: a for a in m.run_analysis(events, cfg, m.dc.load_sightings(None, m.DEFAULT_SIGHTINGS_JSON))["agents"]}


class TestCore(unittest.TestCase):
    def test_slide29_function(self):
        T = {"Auth": {"Query": 0.78}, "Query": {"Read": 0.72}}
        self.assertAlmostEqual(m.markov_log_likelihood(["Auth", "Query", "Read"], T), math.log(0.78) + math.log(0.72))
        self.assertAlmostEqual(m.markov_log_likelihood(["Auth", "Send"], T), math.log(1e-6))

    def test_slide28_same_tools_wrong_order(self):
        spec = m.load_spec_model(S / "slide28_matrix.json")
        good = m.markov_log_likelihood(["Auth", "Query", "Read", "Write", "Send"], spec["T"])
        bad = m.markov_log_likelihood(["Auth", "Query", "Read", "Send"], spec["T"])
        self.assertAlmostEqual(good, -1.0621, places=4)
        self.assertAlmostEqual(bad, -6.7916, places=4)
        self.assertLess(bad, good)

    def test_fit_rows_sum_to_one(self):
        T, counts = m.fit_transitions([["START", "A", "B", "END"], ["START", "A", "A", "B", "END"]])
        for row in T.values():
            self.assertAlmostEqual(sum(row.values()), 1.0)
        self.assertEqual(counts["A"], {"A": 1, "B": 2})

    def test_robust_threshold_never_flags_baseline(self):
        vals = [-0.1] * 8 + [-0.4, -0.4]
        thr = m.robust_threshold(vals)
        self.assertLess(thr["threshold"], min(vals))

    def test_slide41_chain_arithmetic(self):
        # The slide prints 0.93 and 0.004; the product of its printed steps is 0.922 and ~5.8e-13.
        self.assertAlmostEqual(0.98 * 0.97 * 0.99 * 0.98, 0.9223, places=4)
        self.assertLess(0.012 * 0.008 * 0.003 * 0.002 * 0.001, 1e-12)


class TestEndToEnd(unittest.TestCase):
    def test_slide27_drift(self):
        a = run(dc.load_generic_events([S / "slide27_workflows.csv"]), split=SPLIT)["copilot@m365-reporting"]
        self.assertEqual(a["verdict"], "INVESTIGATE")
        flagged = [s["session_id"] for s in a["sessions"] if s["flag"] != "normal"]
        self.assertEqual(sorted(flagged), ["rpt-x0", "rpt-x1"])
        self.assertIn("T1555", a["observed_techniques"])
        self.assertTrue(all(x["confidence"] == "Low" for x in a["possible_threat_actors"]))

    def test_slide28_spec(self):
        a = run(dc.load_generic_events([S / "slide28_sequences.csv"]), spec=m.load_spec_model(S / "slide28_matrix.json"))
        a = a["slide28-agent"]
        self.assertEqual(a["worst_session"], "wrong-order")
        self.assertEqual(a["sessions"][0]["rare_steps"][0], {"from": "Read", "to": "Send", "p": 0.002, "novel": False})

    def test_numbat_escalates_with_artex_ioc(self):
        r = run(dc.load_numbat_events([S / "numbat_workflows.ndjson"]), split=SPLIT)
        a = r["claude-code@build-runner-03"]
        self.assertEqual(a["verdict"], "ESCALATE")
        self.assertEqual(a["worst_session"], "build-runner-03-x01")
        self.assertEqual(a["possible_threat_actors"][0]["tool"], "ARTEX")
        self.assertEqual(a["possible_threat_actors"][0]["confidence"], "Medium")
        self.assertEqual(len(a["possible_threat_actors"]), 3)
        self.assertEqual(r["claude-code@docs-runner-01"]["verdict"], "OK")

    def test_mcprecon_orders_by_offset(self):
        ev = dc.load_mcprecon_events([S / "eval_runner_07_mcprecon.jsonl"], "x")
        sessions = m.build_sessions(ev)
        for evs in sessions.values():
            self.assertEqual([e.order for e in evs], sorted(e.order for e in evs))

    def test_model_roundtrip(self):
        ev = dc.load_generic_events([S / "slide27_workflows.csv"])
        cfg = m.Config(split=SPLIT)
        models = m.save_models(ev, cfg)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "model.json"
            p.write_text(json.dumps(models))
            cfg2 = m.Config(models={x["agent_id"]: x for x in json.loads(p.read_text())["models"]},
                            current_start=SPLIT)
            a = m.run_analysis(ev, cfg2, {"tools": []})["agents"][0]
        self.assertEqual(a["model_source"], "stored-model")
        self.assertEqual(a["flagged_sessions"], 2)

    def test_cli_writes_reports(self):
        with tempfile.TemporaryDirectory() as d:
            rc = m.main(["--events", str(S / "slide41_eval_sessions.csv"), "--split", "2026-07-15T00:00:00Z",
                         "--output", f"{d}/r.json", "--markdown", f"{d}/r.md", "--html", f"{d}/r.html"])
            self.assertEqual(rc, 0)
            r = json.loads(Path(d, "r.json").read_text())
            self.assertEqual(r["agents"][0]["worst_session"], "sess_8f3a2c91")
            self.assertIn("Possible threat actors", Path(d, "r.md").read_text())
            self.assertIn("<table>", Path(d, "r.html").read_text())


class TestSharedCommon(unittest.TestCase):
    def test_actor_split_and_sources(self):
        s = dc.load_sightings(None, m.DEFAULT_SIGHTINGS_JSON)
        artex = next(t for t in s["tools"] if t["key"] == "artex")
        names = {a["actor"] for a in artex["actors"]}
        self.assertTrue({"Storm-0940", "Storm-3358", "Salt Typhoon", "VAPOR PANDA", "UNC7228"} <= names)
        self.assertTrue(all(a["source_url"].startswith("http") for a in artex["actors"]))

    def test_high_ioc_gives_high_confidence(self):
        s = dc.load_sightings(None, m.DEFAULT_SIGHTINGS_JSON)
        hits = dc.match_sightings({"x": "AppId 506e08f9-6e9a-4da4-942b-a099a03644ae ARTEX"}, s)
        top = dc.rank_threat_actors(hits, [], s)[0]
        self.assertEqual(top["confidence"], "High")
        self.assertEqual(top["confidence_score"], 0.8)


if __name__ == "__main__":
    unittest.main()
