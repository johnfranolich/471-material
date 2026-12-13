"""Unit and end-to-end tests for psi_drift.py (standard library unittest)."""

import json
import math
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import psi_drift as p  # noqa: E402

SAMPLES = ROOT / "samples"
SLIDE25_BASE = {"SharePoint": 22, "Teams": 21, "Graph API": 20, "Email": 19, "Files": 18}
SLIDE25_DRIFT = {"SharePoint": 8, "Teams": 7, "Graph API": 62, "Email": 13, "Files": 10}
SPLIT = p.parse_ts("2026-07-13T00:00:00Z")


def sample_events():
    ev = p.load_numbat_events([SAMPLES / "numbat_agents.ndjson"])
    ev += p.load_mcprecon_events([SAMPLES / "eval_runner_07_mcprecon.jsonl"], "claude-code@eval-runner-07",
                                 p.parse_ts("2026-07-17T15:00:00Z"))
    ev += p.load_generic_events([SAMPLES / "slide11_weekly.csv"])
    return ev


class TestPSICore(unittest.TestCase):
    def test_slide25_formula(self):
        psi = p.tool_usage_drift(SLIDE25_DRIFT, SLIDE25_BASE)
        self.assertAlmostEqual(psi, 0.8404, places=4)
        self.assertEqual(p.band_for(psi), "significant")

    def test_slide25_terms(self):
        terms = {r["tool"]: round(r["contribution"], 4) for r in p.psi_breakdown(SLIDE25_DRIFT, SLIDE25_BASE)}
        self.assertEqual(terms, {"Graph API": 0.4752, "Teams": 0.1538, "SharePoint": 0.1416,
                                 "Files": 0.047, "Email": 0.0228})

    def test_identical_is_zero_and_symmetric(self):
        self.assertEqual(p.tool_usage_drift(SLIDE25_BASE, SLIDE25_BASE), 0.0)
        self.assertAlmostEqual(p.tool_usage_drift(SLIDE25_BASE, SLIDE25_DRIFT),
                               p.tool_usage_drift(SLIDE25_DRIFT, SLIDE25_BASE), places=12)

    def test_scale_invariant(self):
        big = {k: v * 10 for k, v in SLIDE25_DRIFT.items()}
        self.assertAlmostEqual(p.tool_usage_drift(big, SLIDE25_BASE), p.tool_usage_drift(SLIDE25_DRIFT, SLIDE25_BASE))

    def test_new_tool_uses_epsilon(self):
        rows = p.psi_breakdown({"Read": 9, "Exfil": 1}, {"Read": 10})
        new = next(r for r in rows if r["tool"] == "Exfil")
        self.assertEqual(new["status"], "new")
        self.assertAlmostEqual(new["contribution"], (0.1 - 1e-4) * math.log(0.1 / 1e-4))

    def test_bands(self):
        self.assertEqual(p.band_for(0.05), "stable")
        self.assertEqual(p.band_for(0.10), "moderate")
        self.assertEqual(p.band_for(0.25), "moderate")
        self.assertEqual(p.band_for(0.2501), "significant")

    def test_empty_raises(self):
        with self.assertRaises(ValueError):
            p.tool_usage_drift({}, SLIDE25_BASE)


class TestCollectors(unittest.TestCase):
    def test_numbat_filters_and_keys(self):
        ev = p.load_numbat_events([SAMPLES / "numbat_agents.ndjson"])
        self.assertEqual(len(ev), 580)  # 2 x 200 M365 + 100 baseline + 80 current eval requests
        tools = {e.tool for e in ev if e.agent_id == "claude-code@eval-runner-07"}
        self.assertIn("exec:nuclei", tools)
        self.assertIn("exec:python", tools)
        self.assertNotIn("prompt.user", tools)

    def test_numbat_tool_key_variants(self):
        self.assertEqual(p.numbat_tool_key({"mcp_tool": "fetch", "tool_name": "mcp__fetch__fetch"}), "mcp:fetch")
        self.assertEqual(p.numbat_tool_key({"event_type": "command.exec", "command": "sudo FOO=1 /usr/bin/nmap -sV x"}), "exec:nmap")
        self.assertEqual(p.numbat_tool_key({"event_type": "file.read"}), "file.read")

    def test_mcprecon_dedupes_requests(self):
        ev = p.load_mcprecon_events([SAMPLES / "eval_runner_07_mcprecon.jsonl"], "x", None)
        self.assertEqual(len(ev), 24)
        self.assertEqual({e.tool for e in ev}, {"mcp:query_db", "mcp:list_tables", "mcp:fetch"})

    def test_generic_csv_count_column(self):
        ev = p.load_generic_events([SAMPLES / "slide11_weekly.csv"])
        self.assertEqual(len(ev), 390)


class TestAnalysis(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sightings = p.load_sightings(None)
        cfg = p.Config(split=SPLIT, series_period="week")
        cls.results = p.run_analysis(sample_events(), cfg, cls.sightings, now=SPLIT)
        cls.by = {a["agent_id"]: a for a in cls.results["agents"]}

    def test_verdicts(self):
        self.assertEqual(self.by["claude-code@eval-runner-07"]["verdict"], "ESCALATE")
        self.assertEqual(self.by["copilot@finance-agent-01"]["verdict"], "INVESTIGATE")
        self.assertEqual(self.by["copilot@hr-agent-02"]["verdict"], "OK")
        self.assertEqual(self.results["agents"][0]["agent_id"], "claude-code@eval-runner-07")

    def test_golden_psi(self):
        self.assertEqual(self.by["copilot@finance-agent-01"]["psi"], 0.8404)
        self.assertEqual(self.by["claude-code@eval-runner-07"]["psi"], 5.3812)
        self.assertEqual(self.by["copilot@hr-agent-02"]["psi"], 0.002)

    def test_sightings_corroboration(self):
        hits = self.by["claude-code@eval-runner-07"]["sightings"]
        self.assertEqual(hits[0]["max_fidelity"], "medium")
        self.assertIn("norma/0.4", [m["value"] for m in hits[0]["matches"]])
        self.assertEqual(self.by["copilot@finance-agent-01"]["sightings"], [])

    def test_slide11_fixed_vs_rolling(self):
        ev = p.load_generic_events([SAMPLES / "slide11_weekly.csv"])
        fixed = p.series(ev, p.Config(series_period="week"))
        rolling = p.series(ev, p.Config(series_period="week", series_baseline="rolling"))
        self.assertEqual([s["psi"] for s in fixed], [0.0, 0.122, 0.527, 1.0901])
        self.assertTrue(all(s["psi"] < 0.14 for s in rolling))  # gradual drift hides from a rolling baseline

    def test_stored_baseline_round_trip_and_age(self):
        ev = [e for e in sample_events() if e.agent_id == "copilot@finance-agent-01"]
        base, cur, _ = p.split_windows(ev, p.Config(split=SPLIT))
        from collections import Counter
        state = p.make_baseline_state("copilot@finance-agent-01", dict(Counter(e.tool for e in base)),
                                      base[0].timestamp, base[-1].timestamp, 1e-4)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "b.json"
            path.write_text(json.dumps({"baselines": [state]}))
            states = p.load_baseline_states(path)
        cfg = p.Config(baselines=states, current_start=SPLIT)
        later = datetime(2026, 9, 30, tzinfo=timezone.utc)
        r = p.analyze_agent("copilot@finance-agent-01", ev, cfg, self.sightings, now=later)
        self.assertEqual(r["psi"], 0.8404)
        self.assertTrue(any("days old" in n for n in r["notes"]))

    def test_low_sample_flag(self):
        ev = [p.Event("a", p.parse_ts("2026-07-01T00:00:00Z"), "Read"),
              p.Event("a", p.parse_ts("2026-07-20T00:00:00Z"), "Write")]
        r = p.analyze_agent("a", ev, p.Config(split=SPLIT), {"tools": []})
        self.assertTrue(r["low_sample"])
        self.assertIn("Low sample size", r["rationale"])

    def test_no_baseline(self):
        ev = [p.Event("a", p.parse_ts("2026-07-20T00:00:00Z"), "Read")]
        r = p.analyze_agent("a", ev, p.Config(split=SPLIT), {"tools": []})
        self.assertEqual(r["verdict"], "NO-BASELINE")


class TestCLI(unittest.TestCase):
    def test_end_to_end_reports(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            rc = p.main(["--numbat", str(SAMPLES / "numbat_agents.ndjson"),
                         "--mcprecon", str(SAMPLES / "eval_runner_07_mcprecon.jsonl"),
                         "--mcprecon-agent", "claude-code@eval-runner-07", "--mcprecon-time", "2026-07-17T15:00:00Z",
                         "--split", "2026-07-13T00:00:00Z", "--output", str(d / "r.json"),
                         "--markdown", str(d / "r.md"), "--html", str(d / "r.html"),
                         "--save-baseline", str(d / "b.json"), "--fail-on", "escalate"])
            self.assertEqual(rc, 2)
            res = json.loads((d / "r.json").read_text())
            self.assertEqual(res["schema"], "psi-drift-results-v1")
            self.assertIn("ESCALATE", (d / "r.md").read_text())
            self.assertIn("<html", (d / "r.html").read_text())
            self.assertEqual(len(json.loads((d / "b.json").read_text())["baselines"]), 3)



class TestThreatActors(unittest.TestCase):
    def test_artex_actors_from_norma_user_agent(self):
        cfg = p.Config(split=datetime(2026, 7, 13, tzinfo=timezone.utc), series_period="week")
        res = p.run_analysis(sample_events(), cfg, p.dc.load_sightings(None, p.DEFAULT_SIGHTINGS_JSON))
        by = {a["agent_id"]: a for a in res["agents"]}
        actors = by["claude-code@eval-runner-07"]["possible_threat_actors"]
        self.assertEqual([a["actor"] for a in actors], ["Storm-0940", "UNC7228", "VAPOR PANDA"])
        self.assertTrue(all(a["tool"] == "ARTEX" and a["confidence"] == "Medium" for a in actors))
        self.assertTrue(all(a["source_url"].startswith("https://") for a in actors))
        self.assertEqual(by["copilot@hr-agent-02"]["possible_threat_actors"], [])

if __name__ == "__main__":
    unittest.main()
