package main

import (
	"math"
	"testing"
)

func TestRecursionAndLimits(t *testing.T) {
	z := EWMA([]float64{40, 50}, 0.3, 34)
	if math.Abs(z[0]-(0.3*40+0.7*34)) > 1e-12 {
		t.Fatalf("ewma %v", z)
	}
	if math.Abs(ControlHalfWidth(10, 0.3, 3, 1)-9) > 1e-9 {
		t.Fatal("first-interval half width should be L·σ·α")
	}
}

func TestSlide40Spec(t *testing.T) {
	cfg := DefaultConfig()
	mu, ucl := 34.0, 78.0
	cfg.Split, cfg.BaselineMean, cfg.UCL = ParseTS("2026-07-15T16:00:00Z"), &mu, &ucl
	res := RunAnalysis(LoadGenericEvents([]string{"../samples/slide40_query_bursts.csv"}), cfg, LoadSightings("", false), ParseTS("2026-07-20T00:00:00Z").UTC())
	for _, a := range res.Agents {
		if a.AgentID == "gpt-5.6-sol" {
			if a.Alert == nil || a.Alert.FirstDetected != "2026-07-15T17:42:00Z" || a.Alert.DurationMinutes != 37 {
				t.Fatalf("alert %+v", a.Alert)
			}
			return
		}
	}
	t.Fatal("agent missing")
}

func TestNumbatHermes(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Split = ParseTS("2026-07-16T10:00:00Z")
	res := RunAnalysis(LoadNumbatEvents([]string{"../samples/numbat_cadence.ndjson"}, "agent_host"), cfg, LoadSightings("", false), ParseTS("2026-07-20T00:00:00Z").UTC())
	if res.Agents[0].AgentID != "claude-code@ci-runner-05" || res.Agents[0].Verdict != "ESCALATE" || res.Agents[0].ThreatActors[0].Actor != "knaithe" {
		t.Fatalf("%s %s", res.Agents[0].AgentID, res.Agents[0].Verdict)
	}
}
