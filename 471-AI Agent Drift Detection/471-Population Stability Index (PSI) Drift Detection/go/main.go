package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// listFlag collects repeatable or comma-separated values.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

func tsFlag(v, name string) *time.Time {
	if v == "" {
		return nil
	}
	t := ParseTS(v)
	if t == nil {
		fmt.Fprintf(os.Stderr, "error: -%s is not a valid ISO 8601 timestamp: %s\n", name, v)
		os.Exit(1)
	}
	return t
}

func writeFile(path, data string) {
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("psidrift", flag.ContinueOnError)
	var numbat, mcprecon, events, agents listFlag
	fs.Var(&numbat, "numbat", "Numbat NDJSON file or directory (repeatable or comma-separated)")
	agentKey := fs.String("numbat-agent-key", "agent_host", "agent_host | source_agent | host | sub_agent")
	fs.Var(&mcprecon, "mcprecon", "MCPRecon JSONL output file (repeatable)")
	mcpAgent := fs.String("mcprecon-agent", "", "agent_id for MCPRecon frames (default mcprecon:<file stem>)")
	mcpTime := fs.String("mcprecon-time", "", "memory snapshot capture time (ISO 8601)")
	fs.Var(&events, "events", "generic CSV/JSONL: agent_id,timestamp,tool_name[,count] (repeatable)")
	split := fs.String("split", "", "ISO timestamp: before = baseline, at/after = current")
	bStart := fs.String("baseline-start", "", "")
	bEnd := fs.String("baseline-end", "", "")
	cStart := fs.String("current-start", "", "")
	cEnd := fs.String("current-end", "", "")
	baselineState := fs.String("baseline-state", "", "load stored baseline distribution(s)")
	saveBaseline := fs.String("save-baseline", "", "write computed baseline distribution(s)")
	maxAge := fs.Float64("max-baseline-age-days", 30, "")
	eps := fs.Float64("epsilon", DefaultEpsilon, "floor for empty bins")
	moderate := fs.Float64("moderate", DefaultModerate, "")
	significant := fs.Float64("significant", DefaultSignif, "")
	minEvents := fs.Int("min-events", DefaultMinEvents, "")
	series := fs.String("series", "", "day | week: also score every period")
	seriesBaseline := fs.String("series-baseline", "fixed", "fixed | rolling")
	fs.Var(&agents, "agent", "only analyze these agent_id values (repeatable)")
	sightingsPath := fs.String("sightings", "", "Sightings snapshot (compact or full.json)")
	fetch := fs.Bool("fetch-sightings", false, "pull the live Sightings feed")
	writeSnap := fs.String("write-sightings-snapshot", "", "save loaded Sightings data in compact form")
	output := fs.String("output", "", "write JSON results here (default stdout)")
	md := fs.String("markdown", "", "write Markdown report")
	htmlOut := fs.String("html", "", "write HTML report")
	failOn := fs.String("fail-on", "", "moderate | significant | escalate: exit 2 when reached")
	version := fs.Bool("version", false, "print version")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *version {
		fmt.Println(Version)
		return 0
	}

	var evs []Event
	if len(numbat) > 0 {
		evs = append(evs, LoadNumbatEvents(numbat, *agentKey)...)
	}
	evs = append(evs, LoadMCPReconEvents(mcprecon, *mcpAgent, tsFlag(*mcpTime, "mcprecon-time"))...)
	evs = append(evs, LoadGenericEvents(events)...)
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
	sightings := LoadSightings(*sightingsPath, *fetch)
	if *writeSnap != "" {
		b, _ := json.MarshalIndent(sightings, "", "  ")
		writeFile(*writeSnap, string(b)+"\n")
	}
	if len(evs) == 0 {
		fmt.Fprintln(os.Stderr, "error: no tool-usage events collected; pass -numbat, -mcprecon, or -events")
		return 1
	}
	cfg := DefaultConfig()
	cfg.Split, cfg.BaselineStart, cfg.BaselineEnd = tsFlag(*split, "split"), tsFlag(*bStart, "baseline-start"), tsFlag(*bEnd, "baseline-end")
	cfg.CurrentStart, cfg.CurrentEnd = tsFlag(*cStart, "current-start"), tsFlag(*cEnd, "current-end")
	cfg.Epsilon, cfg.Moderate, cfg.Significant, cfg.MinEvents = *eps, *moderate, *significant, *minEvents
	cfg.MaxBaselineAgeDays, cfg.SeriesPeriod, cfg.SeriesBaseline = *maxAge, *series, *seriesBaseline
	if *baselineState != "" {
		st, err := LoadBaselineStates(*baselineState)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		cfg.Baselines = st
	}
	now := time.Now().UTC()
	results := RunAnalysis(evs, cfg, sightings, now)

	if *saveBaseline != "" {
		byAgent := map[string][]Event{}
		for _, e := range evs {
			byAgent[e.AgentID] = append(byAgent[e.AgentID], e)
		}
		names := make([]string, 0, len(byAgent))
		for k := range byAgent {
			names = append(names, k)
		}
		sort.Strings(names)
		states := []BaselineState{}
		for _, a := range names {
			base, _, _ := SplitWindows(byAgent[a], cfg)
			if len(base) == 0 {
				continue
			}
			var lo, hi *time.Time
			for _, e := range base {
				if e.Timestamp == nil {
					continue
				}
				if lo == nil || e.Timestamp.Before(*lo) {
					lo = e.Timestamp
				}
				if hi == nil || e.Timestamp.After(*hi) {
					hi = e.Timestamp
				}
			}
			states = append(states, MakeBaselineState(a, countTools(base), lo, hi, cfg.Epsilon))
		}
		b, _ := json.MarshalIndent(map[string]any{"baselines": states}, "", "  ")
		writeFile(*saveBaseline, string(b)+"\n")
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
	for _, a := range results.Agents {
		fmt.Fprintf(os.Stderr, "[%-11s] %s  PSI=%s (%s)\n", a.Verdict, a.AgentID, psiText(a.PSI), a.Band)
	}
	if *failOn != "" {
		for _, a := range results.Agents {
			switch *failOn {
			case "escalate":
				if a.Verdict == "ESCALATE" {
					return 2
				}
			case "moderate":
				if a.Band == "moderate" || a.Band == "significant" {
					return 2
				}
			case "significant":
				if a.Band == "significant" {
					return 2
				}
			}
		}
	}
	return 0
}
