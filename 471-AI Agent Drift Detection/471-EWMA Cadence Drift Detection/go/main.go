package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

func main() { os.Exit(run(os.Args[1:])) }

type optFloat struct{ v *float64 }

func (o *optFloat) String() string {
	if o.v == nil {
		return ""
	}
	return fmt.Sprint(*o.v)
}
func (o *optFloat) Set(s string) error {
	var f float64
	if _, err := fmt.Sscan(s, &f); err != nil {
		return err
	}
	o.v = &f
	return nil
}

func run(args []string) int {
	fs := flag.NewFlagSet("ewmadrift", flag.ContinueOnError)
	var numbat, mcprecon, events, agents listFlag
	var bMean, bSigma, ucl, lcl optFloat
	fs.Var(&numbat, "numbat", "Numbat NDJSON files or directories (repeatable)")
	agentKey := fs.String("numbat-agent-key", "agent_host", "agent_host | source_agent | host | sub_agent")
	fs.Var(&mcprecon, "mcprecon", "MCPRecon JSONL output (repeatable)")
	mcAgent := fs.String("mcprecon-agent", "", "agent_id for MCPRecon frames")
	mcTime := fs.String("mcprecon-time", "", "capture time for carved frames")
	fs.Var(&events, "events", "CSV/JSONL (Azure sign-in fields, query logs, count column) (repeatable)")
	split := fs.String("split", "", "baseline/current split timestamp")
	bStart := fs.String("baseline-start", "", "")
	bEnd := fs.String("baseline-end", "", "")
	cStart := fs.String("current-start", "", "")
	cEnd := fs.String("current-end", "", "")
	metric := fs.String("metric", "events", "events | sessions | errors | denied")
	interval := fs.Int("interval", DefaultInterval, "bucket size in seconds")
	alpha := fs.Float64("alpha", DefaultAlpha, "EWMA smoothing factor (0 < α <= 1)")
	L := fs.Float64("L", DefaultL, "control limit width in sigmas")
	persist := fs.Int("persist", DefaultPersist, "consecutive intervals outside the band before alerting")
	robust := fs.Bool("robust", false, "median and 1.4826*MAD instead of mean and stdev")
	floor := fs.Float64("sigma-floor", DefaultSigmaFloor, "minimum baseline sigma")
	minBase := fs.Int("min-baseline", DefaultMinBaseline, "low-sample flag below this many baseline intervals")
	fs.Var(&bMean, "baseline-mean", "fixed baseline mean (spec baseline)")
	fs.Var(&bSigma, "baseline-sigma", "fixed baseline sigma")
	fs.Var(&ucl, "ucl", "fixed upper control limit (slide 40: 78)")
	fs.Var(&lcl, "lcl", "fixed lower control limit")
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
	if *interval <= 0 || *alpha <= 0 || *alpha > 1 || *persist < 1 {
		fmt.Fprintln(os.Stderr, "error: -interval > 0, 0 < -alpha <= 1, and -persist >= 1 are required")
		return 1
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
	cfg.Metric, cfg.Interval, cfg.Alpha, cfg.L, cfg.Persist = *metric, *interval, *alpha, *L, *persist
	cfg.Robust, cfg.SigmaFloor, cfg.MinBaseline = *robust, *floor, *minBase
	cfg.BaselineMean, cfg.BaselineSigma, cfg.UCL, cfg.LCL = bMean.v, bSigma.v, ucl.v, lcl.v
	s := LoadSightings(*sightingsPath, *fetch)
	results := RunAnalysis(evs, cfg, s, time.Now().UTC())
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
		first, mins := "-", "-"
		if a.Alert != nil {
			first, mins = a.Alert.FirstDetected, num(a.Alert.DurationMinutes)
		}
		fmt.Fprintf(os.Stderr, "[%-11s] %s  first=%s  minutes=%s  actor=%s\n", a.Verdict, a.AgentID, first, mins, topActor(a))
		if (*failOn == "escalate" && a.Verdict == "ESCALATE") || (*failOn == "drift" && (a.Verdict == "ESCALATE" || a.Verdict == "INVESTIGATE")) {
			code = 2
		}
	}
	return code
}
