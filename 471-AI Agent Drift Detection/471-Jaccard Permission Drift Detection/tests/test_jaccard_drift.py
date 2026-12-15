"""Unit and end-to-end tests for jaccard_drift.py (standard library unittest)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import jaccard_drift as j  # noqa: E402

S = ROOT / "samples"
SPLIT = j.parse_ts("2026-07-13T00:00:00Z")
SIGHTINGS = j.dc.load_sightings(None, j.DEFAULT_SIGHTINGS_JSON)


def run(events, **kw):
    cfg = j.Config(split=SPLIT, risk_rules=j.load_risk_rules(None), **kw)
    return {a["agent_id"]: a for a in j.run_analysis(events, cfg, SIGHTINGS)["agents"]}


class TestCore(unittest.TestCase):
    def test_formula(self):
        self.assertAlmostEqual(j.jaccard({"a", "b"}, {"b", "c"}), 1 / 3)
        self.assertEqual(j.jaccard(set(), set()), 1.0)
        self.assertEqual(j.jaccard({"a"}, set()), 0.0)

    def test_slide31_venn_and_panel(self):
        B = {"File.Read", "User.Read", "Mail.Read", "Calendars.Read"}
        venn = {"File.Read", "User.Read", "Calendars.Read", "Mail.ReadWrite", "Directory.Read"}
        panel = {"File.Read", "User.Read", "Mail.ReadWrite", "Directory.Read"}
        self.assertAlmostEqual(j.jaccard(venn, B), 0.5)
        self.assertAlmostEqual(j.jaccard(panel, B), 2 / 6)
        self.assertEqual(venn - B, {"Mail.ReadWrite", "Directory.Read"})

    def test_risk_rules(self):
        rules = j.load_risk_rules(None)
        self.assertEqual(j.rate_scope("File.ReadWrite.All", rules)["risk"], "high")
        self.assertEqual(j.rate_scope("Directory.Read.All", rules)["risk"], "medium")
        self.assertIn("T1098.003", j.rate_scope("RoleManagement.ReadWrite.Directory", rules)["techniques"])
        self.assertEqual(j.rate_scope("mcp-server:hexstrike-ai", rules)["risk"], "high")
        self.assertEqual(j.rate_scope("Calendars.Read", rules)["risk"], "low")

    def test_levels(self):
        cfg = j.Config()
        self.assertEqual(j.level_for(1.0, [], cfg), "stable")
        self.assertEqual(j.level_for(0.9, [{"risk": "low"}], cfg), "moderate")
        self.assertEqual(j.level_for(0.7, [], cfg), "moderate")
        self.assertEqual(j.level_for(0.9, [{"risk": "high"}], cfg), "significant")
        self.assertEqual(j.level_for(0.4, [], cfg), "significant")

    def test_capability_modes(self):
        e = j.Event("a", None, "mcp:query_db", source="mcprecon", event_type="tool.call", scopes=["mcp:query_db"])
        self.assertEqual(j.capabilities(e), ["mcp:query_db"])
        p = j.Event("a", None, "Read", source="numbat", event_type="permission.approved", scopes=["perm:Read"])
        self.assertEqual(j.capabilities(p), ["perm:Read"])
        g = j.Event("a", None, "scope-use", source="events:x.csv", scopes=["Mail.Read"])
        self.assertEqual(j.capabilities(g, "tools"), [])
        self.assertEqual(j.capabilities(g), ["Mail.Read"])


class TestScenarios(unittest.TestCase):
    def test_slide31(self):
        r = run(j.dc.load_generic_events([S / "slide31_scopes.csv"]))
        self.assertEqual(r["copilot-venn"]["jaccard"], 0.5)
        self.assertEqual(r["copilot-panel"]["jaccard"], 0.3333)
        self.assertEqual(r["copilot-panel"]["baseline_count"], r["copilot-panel"]["current_count"])
        self.assertTrue(any("Same scope count" in n for n in r["copilot-panel"]["notes"]))
        self.assertEqual(r["copilot-venn"]["verdict"], "INVESTIGATE")

    def test_graph_slide30_and_artex(self):
        r = run(j.dc.load_generic_events([S / "graph_activity.csv"]))
        hr = r["7d3c1a52-0b4e-4c55-9d1e-3a7b2f6c8e01"]
        self.assertEqual({n["scope"] for n in hr["new"]}, {"File.ReadWrite.All", "Directory.Read.All"})
        self.assertEqual({n["scope"]: n["uses"] for n in hr["new"]}, {"File.ReadWrite.All": 7, "Directory.Read.All": 9})
        self.assertEqual(hr["verdict"], "INVESTIGATE")
        fin = r["c4f0e2d9-6a17-4f3b-8e52-91d0b7a6c3f2"]
        self.assertEqual(fin["verdict"], "ESCALATE")
        self.assertEqual(fin["possible_threat_actors"][0]["confidence"], "High")
        self.assertIn("Storm-0940", [a["actor"] for a in fin["possible_threat_actors"]])
        art = r["506e08f9-6e9a-4da4-942b-a099a03644ae"]
        self.assertEqual(art["verdict"], "NO-BASELINE")
        self.assertEqual(art["possible_threat_actors"][0]["confidence"], "Medium")
        self.assertEqual(r["2b9e7f14-5c3a-4d86-a0f1-6e8c2d4b9a73"]["verdict"], "OK")

    def test_numbat_hexstrike_no_named_actor(self):
        ev = j.dc.load_numbat_events([S / "numbat_permissions.ndjson"], "agent_host", j.dc.NUMBAT_ALL_ACTIVITY)
        ev += j.dc.load_mcprecon_events([S / "eval_runner_07_mcprecon.jsonl"], "claude-code@eval-runner-07",
                                        j.parse_ts("2026-07-17T15:00:00Z"))
        r = run(ev)
        dev = r["claude-code@dev-laptop-04"]
        self.assertEqual(dev["verdict"], "ESCALATE")
        self.assertIn("mcp-server:hexstrike-ai", [n["scope"] for n in dev["new"]])
        self.assertTrue(any("HexStrike AI" in n and "no intrusion set" in n for n in dev["notes"]))
        self.assertTrue(all(a["confidence"] == "Low" for a in dev["possible_threat_actors"]))
        ev7 = r["claude-code@eval-runner-07"]
        self.assertEqual(ev7["jaccard"], 0.2)
        self.assertEqual({n["scope"] for n in ev7["new"]}, {"mcp:query_db", "mcp:fetch"})
        self.assertEqual(r["claude-code@docs-laptop-02"]["verdict"], "OK")

    def test_baseline_roundtrip_and_cli(self):
        with tempfile.TemporaryDirectory() as d:
            base, out, md, ht = (Path(d) / n for n in ("b.json", "r.json", "r.md", "r.html"))
            rc = j.main(["--events", str(S / "graph_activity.csv"), "--split", "2026-07-13T00:00:00Z",
                         "--save-baseline", str(base), "--output", str(out), "--markdown", str(md), "--html", str(ht),
                         "--fail-on", "escalate"])
            self.assertEqual(rc, 2)
            self.assertIn("Possible threat actors", md.read_text())
            self.assertIn("<table>", ht.read_text())
            rc = j.main(["--events", str(S / "graph_activity.csv"), "--baseline-state", str(base),
                         "--current-start", "2026-07-13T00:00:00Z", "--output", str(out)])
            self.assertEqual(rc, 0)
            res = {a["agent_id"]: a for a in json.loads(out.read_text())["agents"]}
            self.assertEqual(res["7d3c1a52-0b4e-4c55-9d1e-3a7b2f6c8e01"]["jaccard"], 0.6)
            self.assertEqual(res["506e08f9-6e9a-4da4-942b-a099a03644ae"]["verdict"], "NO-BASELINE")


if __name__ == "__main__":
    unittest.main()
