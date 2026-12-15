package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("markovdrift", flag.ContinueOnError)
	var numbat, mcprecon, events, agents listFlag
	fs.Var(&numbat, "numbat", "Numbat NDJSON files or directories (repeatable)")
	agentKey := fs.String("numbat-agent-key", "agent_host", "agent_host | source_agent | host | sub_agent")
	fs.Var(&mcprecon, "mcprecon", "MCPRecon JSONL output (repeatable)")
	mcAgent := fs.String("mcprecon-agent", "", "agent_id for MCPRecon frames")
	mcTime := fs.String("mcprecon-time", "", "capture time for carved frames")
	fs.Var(&events, "events", "generic CSV/JSONL (repeatable)")
	split := fs.String("split", "", "baseline/current split timestamp")
	bStart := fs.String("baseline-start", "", "")
	bEnd := fs.String("baseline-end", "", "")
	cStart := fs.String("current-start", "", "")
	cEnd := fs.String("current-end", "", "")
	stateBy := fs.String("state-by", "tool", "tool | event_type")
	stateMap := fs.String("state-map", "", "JSON regex rules that collapse tools into workflow states")
	stateTech := fs.String("state-techniques", "", "state -> ATT&CK rules (default data/state_techniques.json)")
	specPath := fs.String("spec-matrix", "", "declared transition matrix JSON (slide 21 spec baseline)")
	modelState := fs.String("model-state", "", "load stored per-agent transition models")
	saveModel := fs.String("save-model", "", "save learned per-agent transition models")
	smoothing := fs.Float64("smoothing", DefaultSmoothing, "probability for unseen transitions")
	rareP := fs.Float64("rare-p", DefaultRareP, "rare step threshold")
	madK := fs.Float64("mad-k", DefaultMADK, "robust threshold multiplier")
	madFloor := fs.Float64("mad-floor", DefaultMADFloor, "minimum robust scale (nats/step)")
	minSessions := fs.Int("min-sessions", DefaultMinSession, "low-sample flag below this many baseline sessions")
	fs.Var(&agents, "agent", "only analyze these agent_ids")
	sightingsPath := fs.String("sightings", "", "Sightings snapshot (compact v2 or full.json)")
	fetch := fs.Bool("fetch-sightings", false, "pull the live Sightings feed")
	output := fs.String("output", "", "JSON results path")
	md := fs.String("markdown", "", "Markdown report path")
	htmlOut := fs.String("html", "", "HTML report path")
	failOn := fs.String("fail-on", "", "drift | escalate")
	ver := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *ver {
		fmt.Println(Version)
		return 0
	}
	var evs []Event
	if len(numbat) > 0 {
		evs = append(evs, LoadNumbatEvents(numbat, *agentKey)...)
	}
	if len(mcprecon) > 0 {
		evs = append(evs, LoadMCPReconEvents(mcprecon, *mcAgent, tsFlag(*mcTime, "mcprecon-time"))...)
	}
	if len(events) > 0 {
		evs = append(evs, LoadGenericEvents(events)...)
	}
	if len(agents) > 0 {
		keep := map[string]bool{}
		for _, a := range agents {
			keep[a] = true
		}
		var f []Event
		for _, e := range evs {
			if keep[e.AgentID] {
				f = append(f, e)
			}
		}
		evs = f
	}
	if len(evs) == 0 {
		fmt.Fprintln(os.Stderr, "error: no events collected; pass -numbat, -mcprecon, or -events")
		return 1
	}
	cfg := DefaultConfig()
	cfg.Split, cfg.BaselineStart, cfg.BaselineEnd = tsFlag(*split, "split"), tsFlag(*bStart, "baseline-start"), tsFlag(*bEnd, "baseline-end")
	cfg.CurrentStart, cfg.CurrentEnd = tsFlag(*cStart, "current-start"), tsFlag(*cEnd, "current-end")
	cfg.StateBy, cfg.Smoothing, cfg.RareP, cfg.MADK, cfg.MADFloor, cfg.MinSessions = *stateBy, *smoothing, *rareP, *madK, *madFloor, *minSessions
	var err error
	if cfg.StateMap, err = LoadStateMap(*stateMap); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	cfg.StateTechniques = LoadStateTechniques(*stateTech)
	if *specPath != "" {
		raw, err := os.ReadFile(*specPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		var sp Spec
		if err := json.Unmarshal(raw, &sp); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		cfg.Spec = &sp
	}
	if *modelState != "" {
		raw, err := os.ReadFile(*modelState)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		var doc map[string][]Model
		if err := json.Unmarshal(raw, &doc); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		for _, m := range doc["models"] {
			cfg.Models[m.AgentID] = m
		}
	}
	s := LoadSightings(*sightingsPath, *fetch)
	results := RunAnalysis(evs, cfg, s, time.Now().UTC())
	if *saveModel != "" {
		b, _ := json.MarshalIndent(SaveModels(evs, cfg), "", "  ")
		writeFile(*saveModel, string(b)+"\n")
	}
	b, _ := json.MarshalIndent(results, "", "  ")
	if *output != "" {
		writeFile(*output, string(b)+"\n")
	} else {
		fmt.Println(string(b))
	}
	if *md != "" {
		writeFile(*md, RenderMarkdown(results))
	}
	if *htmlOut != "" {
		writeFile(*htmlOut, RenderHTML(results))
	}
	code := 0
	for _, a := range results.Agents {
		top := "-"
		if len(a.ThreatActors) > 0 {
			top = a.ThreatActors[0].Actor
		}
		fmt.Fprintf(os.Stderr, "[%-11s] %s  worst avg log p=%s  flagged=%d  actor=%s\n", a.Verdict, a.AgentID, worstText(a), a.FlaggedSessions, top)
		if (*failOn == "escalate" && a.Verdict == "ESCALATE") || (*failOn == "drift" && (a.Verdict == "ESCALATE" || a.Verdict == "INVESTIGATE")) {
			code = 2
		}
	}
	return code
}
