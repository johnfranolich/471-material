package main

import (
	"math"
	"testing"
)

func TestSlide29Function(t *testing.T) {
	T := Matrix{"Auth": {"Query": 0.78}, "Query": {"Read": 0.72}}
	if got := MarkovLogLikelihood([]string{"Auth", "Query", "Read"}, T, DefaultSmoothing); math.Abs(got-(math.Log(0.78)+math.Log(0.72))) > 1e-12 {
		t.Fatalf("got %v", got)
	}
	if got := MarkovLogLikelihood([]string{"Auth", "Send"}, T, DefaultSmoothing); math.Abs(got-math.Log(1e-6)) > 1e-12 {
		t.Fatalf("unseen transition should use smoothing, got %v", got)
	}
}

func TestSlide28WrongOrder(t *testing.T) {
	T := Matrix{"Auth": {"Query": 0.78}, "Query": {"Read": 0.72}, "Read": {"Write": 0.81, "Send": 0.002}, "Write": {"Send": 0.76}}
	good := MarkovLogLikelihood([]string{"Auth", "Query", "Read", "Write", "Send"}, T, DefaultSmoothing)
	bad := MarkovLogLikelihood([]string{"Auth", "Query", "Read", "Send"}, T, DefaultSmoothing)
	if roundTo(good, 4) != -1.0621 || roundTo(bad, 4) != -6.7916 {
		t.Fatalf("good %v bad %v", good, bad)
	}
}

func TestFitRowsSumToOne(t *testing.T) {
	T, c := FitTransitions([][]string{{"START", "A", "B", "END"}, {"START", "A", "A", "B", "END"}})
	for _, row := range T {
		s := 0.0
		for _, p := range row {
			s += p
		}
		if math.Abs(s-1) > 1e-12 {
			t.Fatalf("row sums to %v", s)
		}
	}
	if c["A"]["B"] != 2 || c["A"]["A"] != 1 {
		t.Fatalf("counts %v", c)
	}
}

func TestThresholdBelowBaseline(t *testing.T) {
	v := []float64{-0.1, -0.1, -0.1, -0.1, -0.1, -0.1, -0.1, -0.1, -0.4, -0.4}
	if th := RobustThreshold(v, DefaultMADK, DefaultMADFloor); th.Threshold >= -0.4 {
		t.Fatalf("threshold %v should sit below the worst baseline session", th.Threshold)
	}
}

func TestNumbatSampleEscalates(t *testing.T) {
	ev := LoadNumbatEvents([]string{"../samples/numbat_workflows.ndjson"}, "agent_host")
	cfg := DefaultConfig()
	cfg.Split = ParseTS("2026-07-13T00:00:00Z")
	cfg.StateTechniques = LoadStateTechniques("../data/state_techniques.json")
	r := RunAnalysis(ev, cfg, LoadSightings("../data/ai_offensive_tool_sightings.json", false), *cfg.Split)
	a := r.Agents[0]
	if a.AgentID != "claude-code@build-runner-03" || a.Verdict != "ESCALATE" || a.WorstSession != "build-runner-03-x01" {
		t.Fatalf("unexpected %s %s %s", a.AgentID, a.Verdict, a.WorstSession)
	}
	if len(a.ThreatActors) != 3 || a.ThreatActors[0].Tool != "ARTEX" || a.ThreatActors[0].Confidence != "Medium" {
		t.Fatalf("actors %+v", a.ThreatActors)
	}
}

func TestHighIOCHighConfidence(t *testing.T) {
	s := LoadSightings("../data/ai_offensive_tool_sightings.json", false)
	hits := MatchSightings(map[string]string{"x": "AppId 506e08f9-6e9a-4da4-942b-a099a03644ae ARTEX"}, s, nil)
	top := RankThreatActors(hits, nil, s, 3)[0]
	if top.Confidence != "High" || top.ConfidenceScore != 0.8 {
		t.Fatalf("top %+v", top)
	}
}
