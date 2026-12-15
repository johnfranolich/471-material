package main

import (
	"math"
	"testing"
)

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func TestSlide31(t *testing.T) {
	B := set("File.Read", "User.Read", "Mail.Read", "Calendars.Read")
	venn := set("File.Read", "User.Read", "Calendars.Read", "Mail.ReadWrite", "Directory.Read")
	panel := set("File.Read", "User.Read", "Mail.ReadWrite", "Directory.Read")
	if Jaccard(venn, B) != 0.5 || math.Abs(Jaccard(panel, B)-1.0/3) > 1e-12 {
		t.Fatalf("venn %v panel %v", Jaccard(venn, B), Jaccard(panel, B))
	}
	if Jaccard(set(), set()) != 1.0 {
		t.Fatal("empty sets should be identical")
	}
}

func TestRiskRules(t *testing.T) {
	r := LoadRiskRules("")
	if RateScope("File.ReadWrite.All", 1, r).Risk != "high" || RateScope("Directory.Read.All", 1, r).Risk != "medium" ||
		RateScope("Calendars.Read", 1, r).Risk != "low" || RateScope("mcp-server:hexstrike-ai", 1, r).Risk != "high" {
		t.Fatal("risk rules")
	}
}

func TestGraphScenario(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Split, cfg.RiskRules = ParseTS("2026-07-13T00:00:00Z"), LoadRiskRules("")
	res := RunAnalysis(LoadGenericEvents([]string{"../samples/graph_activity.csv"}), cfg, LoadSightings("", false), ParseTS("2026-07-20T00:00:00Z").UTC())
	got := map[string]AgentResult{}
	for _, a := range res.Agents {
		got[a.AgentID] = a
	}
	fin := got["c4f0e2d9-6a17-4f3b-8e52-91d0b7a6c3f2"]
	if fin.Verdict != "ESCALATE" || len(fin.ThreatActors) == 0 || fin.ThreatActors[0].Confidence != "High" {
		t.Fatalf("finance agent %+v", fin.Verdict)
	}
	if got["7d3c1a52-0b4e-4c55-9d1e-3a7b2f6c8e01"].Verdict != "INVESTIGATE" || got["506e08f9-6e9a-4da4-942b-a099a03644ae"].Verdict != "NO-BASELINE" {
		t.Fatal("slide 30 / ARTEX app-id verdicts")
	}
}
