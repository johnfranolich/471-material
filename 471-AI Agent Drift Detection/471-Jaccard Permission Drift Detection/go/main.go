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
	fs := flag.NewFlagSet("jaccarddrift", flag.ContinueOnError)
	var numbat, mcprecon, events, agents listFlag
	fs.Var(&numbat, "numbat", "Numbat NDJSON files or directories (repeatable)")
	agentKey := fs.String("numbat-agent-key", "agent_host", "agent_host | source_agent | host | sub_agent")
	fs.Var(&mcprecon, "mcprecon", "MCPRecon JSONL output (repeatable)")
	mcAgent := fs.String("mcprecon-agent", "", "agent_id for MCPRecon frames")
	mcTime := fs.String("mcprecon-time", "", "capture time for carved frames")
	fs.Var(&events, "events", "CSV/JSONL with Scopes (Graph activity logs) or a scopes column (repeatable)")
	split := fs.String("split", "", "baseline/current split timestamp")
	bStart := fs.String("baseline-start", "", "")
	bEnd := fs.String("baseline-end", "", "")
	cStart := fs.String("current-start", "", "")
	cEnd := fs.String("current-end", "", "")
	mode := fs.String("capabilities", "auto", "auto | scopes | tools | both")
	moderate := fs.Float64("moderate", DefaultModerate, "J below this (or any new scope) -> moderate")
	significant := fs.Float64("significant", DefaultSignificant, "J below this (or a new high-risk scope) -> significant")
	minEvents := fs.Int("min-events", 5, "low-sample flag below this many events per window")
	riskPath := fs.String("scope-risk", "", "risk rules JSON (default data/scope_risk.json)")
	baseState := fs.String("baseline-state", "", "load stored per-agent scope baselines")
	saveBase := fs.String("save-baseline", "", "save per-agent scope baselines")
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
		evs = append(evs, LoadNumbatEventTypes(numbat, *agentKey, NumbatAllActivity)...)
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
	cfg.Mode, cfg.Moderate, cfg.Significant, cfg.MinEvents = *mode, *moderate, *significant, *minEvents
	cfg.RiskRules = LoadRiskRules(*riskPath)
	if *baseState != "" {
		raw, err := os.ReadFile(*baseState)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		var doc map[string][]StoredBaseline
		if err := json.Unmarshal(raw, &doc); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		for _, b := range doc["baselines"] {
			cfg.Baselines[b.AgentID] = b
		}
	}
	s := LoadSightings(*sightingsPath, *fetch)
	results := RunAnalysis(evs, cfg, s, time.Now().UTC())
	if *saveBase != "" {
		b, _ := json.MarshalIndent(SaveBaselines(evs, cfg), "", "  ")
		writeFile(*saveBase, string(b)+"\n")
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
		fmt.Fprintf(os.Stderr, "[%-11s] %s  J=%s  new=%d  actor=%s\n", a.Verdict, a.AgentID, jText(a), len(a.New), topActor(a))
		if (*failOn == "escalate" && a.Verdict == "ESCALATE") || (*failOn == "drift" && (a.Verdict == "ESCALATE" || a.Verdict == "INVESTIGATE")) {
			code = 2
		}
	}
	return code
}
