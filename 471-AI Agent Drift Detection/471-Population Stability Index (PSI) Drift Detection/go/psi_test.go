package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	slide25Base  = map[string]int{"SharePoint": 22, "Teams": 21, "Graph API": 20, "Email": 19, "Files": 18}
	slide25Drift = map[string]int{"SharePoint": 8, "Teams": 7, "Graph API": 62, "Email": 13, "Files": 10}
	split        = ParseTS("2026-07-13T00:00:00Z")
)

const samples = "../samples"

func near(t *testing.T, got, want float64, msg string) {
	t.Helper()
	if math.Abs(got-want) > 5e-5 {
		t.Fatalf("%s: got %.6f want %.4f", msg, got, want)
	}
}

func sampleEvents() []Event {
	ev := LoadNumbatEvents([]string{filepath.Join(samples, "numbat_agents.ndjson")}, "agent_host")
	ev = append(ev, LoadMCPReconEvents([]string{filepath.Join(samples, "eval_runner_07_mcprecon.jsonl")},
		"claude-code@eval-runner-07", ParseTS("2026-07-17T15:00:00Z"))...)
	return append(ev, LoadGenericEvents([]string{filepath.Join(samples, "slide11_weekly.csv")})...)
}

func TestSlide25(t *testing.T) {
	psi, err := ToolUsageDrift(slide25Drift, slide25Base, DefaultEpsilon)
	if err != nil {
		t.Fatal(err)
	}
	near(t, psi, 0.8404, "slide 25 PSI")
	if BandFor(psi, DefaultModerate, DefaultSignif) != "significant" {
		t.Fatal("expected significant")
	}
	want := map[string]float64{"Graph API": 0.4752, "Teams": 0.1538, "SharePoint": 0.1416, "Files": 0.0470, "Email": 0.0228}
	bins := PSIBreakdown(slide25Drift, slide25Base, DefaultEpsilon)
	if bins[0].Tool != "Graph API" {
		t.Fatalf("largest term should be Graph API, got %s", bins[0].Tool)
	}
	for _, b := range bins {
		near(t, b.Contribution, want[b.Tool], b.Tool)
	}
}

func TestIdentitySymmetryScale(t *testing.T) {
	z, _ := ToolUsageDrift(slide25Base, slide25Base, DefaultEpsilon)
	if z != 0 {
		t.Fatalf("identical distributions should score 0, got %v", z)
	}
	a, _ := ToolUsageDrift(slide25Drift, slide25Base, DefaultEpsilon)
	b, _ := ToolUsageDrift(slide25Base, slide25Drift, DefaultEpsilon)
	near(t, a, b, "symmetry")
	big := map[string]int{}
	for k, v := range slide25Drift {
		big[k] = v * 10
	}
	c, _ := ToolUsageDrift(big, slide25Base, DefaultEpsilon)
	near(t, c, a, "scale invariance")
}

func TestNewToolEpsilonAndBands(t *testing.T) {
	bins := PSIBreakdown(map[string]int{"Read": 9, "Exfil": 1}, map[string]int{"Read": 10}, DefaultEpsilon)
	for _, b := range bins {
		if b.Tool == "Exfil" {
			if b.Status != "new" {
				t.Fatal("Exfil should be new")
			}
			near(t, b.Contribution, (0.1-1e-4)*math.Log(0.1/1e-4), "epsilon term")
		}
	}
	cases := map[float64]string{0.05: "stable", 0.10: "moderate", 0.25: "moderate", 0.2501: "significant"}
	for v, want := range cases {
		if got := BandFor(v, DefaultModerate, DefaultSignif); got != want {
			t.Fatalf("BandFor(%v)=%s want %s", v, got, want)
		}
	}
	if _, err := ToolUsageDrift(map[string]int{}, slide25Base, DefaultEpsilon); err == nil {
		t.Fatal("empty current counts should error")
	}
}

func TestCollectors(t *testing.T) {
	ev := LoadNumbatEvents([]string{filepath.Join(samples, "numbat_agents.ndjson")}, "agent_host")
	if len(ev) != 580 {
		t.Fatalf("numbat events: got %d want 580", len(ev))
	}
	if NumbatToolKey(map[string]any{"event_type": "command.exec", "command": "sudo FOO=1 /usr/bin/nmap -sV x"}) != "exec:nmap" {
		t.Fatal("argv0 parsing")
	}
	if NumbatToolKey(map[string]any{"mcp_tool": "fetch", "tool_name": "mcp__fetch__fetch"}) != "mcp:fetch" {
		t.Fatal("mcp key")
	}
	m := LoadMCPReconEvents([]string{filepath.Join(samples, "eval_runner_07_mcprecon.jsonl")}, "x", nil)
	if len(m) != 24 {
		t.Fatalf("mcprecon events: got %d want 24", len(m))
	}
	if g := LoadGenericEvents([]string{filepath.Join(samples, "slide11_weekly.csv")}); len(g) != 390 {
		t.Fatalf("csv events: got %d want 390", len(g))
	}
}

func TestAnalysisGolden(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Split, cfg.SeriesPeriod = split, "week"
	s := LoadSightings("../data/ai_offensive_tool_sightings.json", false)
	if len(s.Tools) == 0 {
		t.Fatal("sightings snapshot did not load")
	}
	res := RunAnalysis(sampleEvents(), cfg, s, *split)
	by := map[string]AgentResult{}
	for _, a := range res.Agents {
		by[a.AgentID] = a
	}
	checks := map[string][2]any{
		"claude-code@eval-runner-07": {5.3812, "ESCALATE"},
		"copilot@finance-agent-01":   {0.8404, "INVESTIGATE"},
		"m365-agent-slide11":         {0.5046, "INVESTIGATE"},
		"copilot@hr-agent-02":        {0.0020, "OK"},
	}
	for id, want := range checks {
		a := by[id]
		near(t, *a.PSI, want[0].(float64), id)
		if a.Verdict != want[1].(string) {
			t.Fatalf("%s verdict %s want %s", id, a.Verdict, want[1])
		}
	}
	if res.Agents[0].AgentID != "claude-code@eval-runner-07" {
		t.Fatal("escalations should sort first")
	}
	hits := by["claude-code@eval-runner-07"].Sightings
	if len(hits) != 5 || hits[0].MaxFidelity != "medium" || hits[0].Matches[0].Value != "norma/0.4" {
		t.Fatalf("unexpected sightings hits: %+v", hits)
	}
}

func TestSlide11FixedVsRolling(t *testing.T) {
	ev := LoadGenericEvents([]string{filepath.Join(samples, "slide11_weekly.csv")})
	cfg := DefaultConfig()
	cfg.SeriesPeriod = "week"
	fixed := Series(ev, cfg, nil)
	want := []float64{0, 0.122, 0.527, 1.0901}
	for i, p := range fixed {
		near(t, p.PSI, want[i], p.Period)
	}
	cfg.SeriesBaseline = "rolling"
	for _, p := range Series(ev, cfg, nil) {
		if p.PSI >= 0.14 {
			t.Fatalf("rolling baseline should hide gradual drift, %s=%v", p.Period, p.PSI)
		}
	}
}

func TestStoredBaselineAge(t *testing.T) {
	var ev []Event
	for _, e := range sampleEvents() {
		if e.AgentID == "copilot@finance-agent-01" {
			ev = append(ev, e)
		}
	}
	cfg := DefaultConfig()
	cfg.Split = split
	base, _, _ := SplitWindows(ev, cfg)
	st := MakeBaselineState("copilot@finance-agent-01", countTools(base), base[0].Timestamp, base[len(base)-1].Timestamp, DefaultEpsilon)
	dir := t.TempDir()
	b, _ := json.Marshal(map[string]any{"baselines": []BaselineState{st}})
	path := filepath.Join(dir, "b.json")
	os.WriteFile(path, b, 0o644)
	states, err := LoadBaselineStates(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg2 := DefaultConfig()
	cfg2.Baselines, cfg2.CurrentStart = states, split
	later := time.Date(2026, 9, 30, 0, 0, 0, 0, time.UTC)
	r := AnalyzeAgent("copilot@finance-agent-01", ev, cfg2, Sightings{}, later)
	near(t, *r.PSI, 0.8404, "stored baseline PSI")
	found := false
	for _, n := range r.Notes {
		found = found || strings.Contains(n, "days old")
	}
	if !found {
		t.Fatal("expected stale-baseline note")
	}
}

func TestLowSampleAndNoBaseline(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Split = split
	ev := []Event{{AgentID: "a", Timestamp: ParseTS("2026-07-01T00:00:00Z"), Tool: "Read"},
		{AgentID: "a", Timestamp: ParseTS("2026-07-20T00:00:00Z"), Tool: "Write"}}
	r := AnalyzeAgent("a", ev, cfg, Sightings{}, *split)
	if !r.LowSample || !strings.Contains(r.Rationale, "Low sample size") {
		t.Fatal("expected low-sample flag")
	}
	r = AnalyzeAgent("a", ev[1:], cfg, Sightings{}, *split)
	if r.Verdict != "NO-BASELINE" {
		t.Fatalf("got %s", r.Verdict)
	}
}

func TestCLIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	rc := run([]string{"-numbat", filepath.Join(samples, "numbat_agents.ndjson"),
		"-mcprecon", filepath.Join(samples, "eval_runner_07_mcprecon.jsonl"),
		"-mcprecon-agent", "claude-code@eval-runner-07", "-mcprecon-time", "2026-07-17T15:00:00Z",
		"-sightings", "../data/ai_offensive_tool_sightings.json",
		"-split", "2026-07-13T00:00:00Z", "-output", filepath.Join(dir, "r.json"),
		"-markdown", filepath.Join(dir, "r.md"), "-html", filepath.Join(dir, "r.html"),
		"-save-baseline", filepath.Join(dir, "b.json"), "-fail-on", "escalate"})
	if rc != 2 {
		t.Fatalf("fail-on escalate should exit 2, got %d", rc)
	}
	md, _ := os.ReadFile(filepath.Join(dir, "r.md"))
	if !strings.Contains(string(md), "ESCALATE") {
		t.Fatal("markdown missing ESCALATE")
	}
	var bs struct{ Baselines []BaselineState }
	raw, _ := os.ReadFile(filepath.Join(dir, "b.json"))
	json.Unmarshal(raw, &bs)
	if len(bs.Baselines) != 3 {
		t.Fatalf("baselines: %d", len(bs.Baselines))
	}
}

func TestPossibleThreatActors(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Split, cfg.SeriesPeriod = split, "week"
	res := RunAnalysis(sampleEvents(), cfg, LoadSightings("../data/ai_offensive_tool_sightings.json", false), *split)
	for _, a := range res.Agents {
		switch a.AgentID {
		case "claude-code@eval-runner-07":
			if len(a.ThreatActors) != 3 || a.ThreatActors[0].Actor != "Storm-0940" || a.ThreatActors[0].Tool != "ARTEX" || a.ThreatActors[0].Confidence != "Medium" {
				t.Fatalf("unexpected actors: %+v", a.ThreatActors)
			}
		case "copilot@hr-agent-02", "copilot@finance-agent-01":
			if len(a.ThreatActors) != 0 {
				t.Fatalf("%s should have no actor leads", a.AgentID)
			}
		}
	}
}
