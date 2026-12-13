package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// BaselineState is the stored tool distribution b for one agent.
type BaselineState struct {
	Schema      string             `json:"schema"`
	AgentID     string             `json:"agent_id"`
	Version     int                `json:"version"`
	CreatedAt   string             `json:"created_at"`
	Window      map[string]string  `json:"window"`
	EventCount  int                `json:"event_count"`
	Epsilon     float64            `json:"epsilon"`
	Counts      map[string]int     `json:"counts"`
	Proportions map[string]float64 `json:"proportions"`
	Note        string             `json:"note"`
}

type Config struct {
	Split, BaselineStart, BaselineEnd, CurrentStart, CurrentEnd *time.Time
	Epsilon, Moderate, Significant, MaxBaselineAgeDays          float64
	MinEvents                                                   int
	SeriesPeriod, SeriesBaseline                                string
	Baselines                                                   map[string]BaselineState
}

func DefaultConfig() Config {
	return Config{Epsilon: DefaultEpsilon, Moderate: DefaultModerate, Significant: DefaultSignif,
		MinEvents: DefaultMinEvents, MaxBaselineAgeDays: 30, SeriesBaseline: "fixed", Baselines: map[string]BaselineState{}}
}

type SeriesPoint struct {
	Period string             `json:"period"`
	Events int                `json:"events"`
	PSI    float64            `json:"psi"`
	Band   string             `json:"band"`
	Mix    map[string]float64 `json:"mix"`
}

type AgentResult struct {
	AgentID         string         `json:"agent_id"`
	Sources         []string       `json:"sources"`
	Window          map[string]any `json:"window"`
	BaselineEvents  int            `json:"baseline_events"`
	CurrentEvents   int            `json:"current_events"`
	SessionsCurrent int            `json:"sessions_current"`
	PSI             *float64       `json:"psi"`
	Band            string         `json:"band"`
	Verdict         string         `json:"verdict"`
	Rationale       string         `json:"rationale"`
	LowSample       bool           `json:"low_sample"`
	Bins            []Bin          `json:"bins"`
	Sightings       []Hit          `json:"sightings"`
	ThreatActors    []ThreatActor  `json:"possible_threat_actors"`
	Notes           []string       `json:"notes"`
	Series          []SeriesPoint  `json:"series,omitempty"`
}

type Results struct {
	Schema      string            `json:"schema"`
	Tool        string            `json:"tool"`
	Version     string            `json:"version"`
	GeneratedAt string            `json:"generated_at"`
	Formula     string            `json:"formula"`
	Thresholds  map[string]string `json:"thresholds"`
	Epsilon     float64           `json:"epsilon"`
	EventCount  int               `json:"event_count"`
	AgentCount  int               `json:"agent_count"`
	Summary     map[string]int    `json:"summary"`
	Agents      []AgentResult     `json:"agents"`
	Credits     []Credit          `json:"credits"`
}

func inWindow(t *time.Time, start, end *time.Time) bool {
	if t == nil {
		return false
	}
	return (start == nil || !t.Before(*start)) && (end == nil || t.Before(*end))
}

// SplitWindows returns baseline events, current events, and a window description.
// Undated events (MCPRecon without -mcprecon-time) are always current.
func SplitWindows(events []Event, cfg Config) ([]Event, []Event, map[string]any) {
	var dated, undated, base, cur []Event
	for _, e := range events {
		if e.Timestamp != nil {
			dated = append(dated, e)
		} else {
			undated = append(undated, e)
		}
	}
	if cfg.BaselineStart != nil || cfg.BaselineEnd != nil || cfg.CurrentStart != nil || cfg.CurrentEnd != nil {
		for _, e := range dated {
			if inWindow(e.Timestamp, cfg.BaselineStart, cfg.BaselineEnd) {
				base = append(base, e)
			}
			if inWindow(e.Timestamp, cfg.CurrentStart, cfg.CurrentEnd) {
				cur = append(cur, e)
			}
		}
		cur = append(cur, undated...)
		return base, cur, map[string]any{"mode": "explicit",
			"baseline": []string{ISO(cfg.BaselineStart), ISO(cfg.BaselineEnd)},
			"current":  []string{ISO(cfg.CurrentStart), ISO(cfg.CurrentEnd)}}
	}
	split, mode := cfg.Split, "split"
	if split == nil && len(dated) > 0 {
		lo, hi := *dated[0].Timestamp, *dated[0].Timestamp
		for _, e := range dated {
			if e.Timestamp.Before(lo) {
				lo = *e.Timestamp
			}
			if e.Timestamp.After(hi) {
				hi = *e.Timestamp
			}
		}
		mid := lo.Add(hi.Sub(lo) / 2)
		split, mode = &mid, "midpoint"
	}
	for _, e := range dated {
		if split == nil {
			continue
		}
		if e.Timestamp.Before(*split) {
			base = append(base, e)
		} else {
			cur = append(cur, e)
		}
	}
	cur = append(cur, undated...)
	return base, cur, map[string]any{"mode": mode, "split": ISO(split)}
}

func countTools(events []Event) map[string]int {
	c := map[string]int{}
	for _, e := range events {
		c[e.Tool]++
	}
	return c
}

func sum(c map[string]int) int {
	n := 0
	for _, v := range c {
		n += v
	}
	return n
}

// Verdict combines the PSI band with Sightings corroboration (slide 19).
func Verdict(band string, hits []Hit, lowSample bool) (string, string) {
	strong := false
	for _, h := range hits {
		if h.MaxFidelity == "high" || h.MaxFidelity == "medium" {
			strong = true
		}
	}
	var v, why string
	switch {
	case band == "significant" && strong:
		v, why = "ESCALATE", "PSI shift corroborated by AI Offensive Tool Sightings indicators on the same agent and window."
	case band == "significant":
		v, why = "INVESTIGATE", "Significant PSI shift from one engine only; corroborate with sequence, permission, or cadence drift."
	case band == "moderate":
		v, why = "WATCH", "Moderate shift; track for persistence across the next windows before acting."
	case len(hits) > 0:
		v, why = "REVIEW", "Tool mix is stable but current activity matches Sightings indicators."
	default:
		v, why = "OK", "Tool mix is consistent with the baseline."
	}
	if lowSample {
		why += " Low sample size: treat PSI as indicative only."
	}
	return v, why
}

func periodKey(t time.Time, period string) string {
	if period == "day" {
		return t.Format("2006-01-02")
	}
	y, w := t.ISOWeek()
	return fmt.Sprintf("%d-W%02d", y, w)
}

// Series scores each day/week against a fixed (first or stored) or rolling baseline.
func Series(events []Event, cfg Config, stored map[string]int) []SeriesPoint {
	period := cfg.SeriesPeriod
	if period == "" {
		period = "week"
	}
	buckets := map[string]map[string]int{}
	for _, e := range events {
		if e.Timestamp == nil {
			continue
		}
		k := periodKey(*e.Timestamp, period)
		if buckets[k] == nil {
			buckets[k] = map[string]int{}
		}
		buckets[k][e.Tool]++
	}
	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []SeriesPoint
	if len(keys) == 0 {
		return out
	}
	anchor := buckets[keys[0]]
	if stored != nil {
		anchor = stored
	}
	for i, k := range keys {
		ref := anchor
		if cfg.SeriesBaseline == "rolling" && i > 0 {
			ref = buckets[keys[i-1]]
		}
		p, _ := ToolUsageDrift(buckets[k], ref, cfg.Epsilon)
		mix := map[string]float64{}
		for t, v := range Proportions(buckets[k]) {
			mix[t] = round(v, 4)
		}
		out = append(out, SeriesPoint{Period: k, Events: sum(buckets[k]), PSI: round(p, 4),
			Band: BandFor(p, cfg.Moderate, cfg.Significant), Mix: mix})
	}
	return out
}

// AnalyzeAgent scores one agent's tool-usage drift.
func AnalyzeAgent(agentID string, events []Event, cfg Config, s Sightings, now time.Time) AgentResult {
	baseEvents, curEvents, window := SplitWindows(events, cfg)
	notes := []string{}
	var baselineCounts map[string]int
	state, hasState := cfg.Baselines[agentID]
	if hasState {
		baselineCounts = state.Counts
		if window["mode"] == "midpoint" {
			curEvents = events
			window = map[string]any{"mode": "all-current"}
		}
		window["baseline_source"] = "stored-state"
		window["baseline_window"] = state.Window
		if end := ParseTS(state.Window["end"]); end != nil {
			age := now.Sub(*end).Hours() / 24
			if age > cfg.MaxBaselineAgeDays {
				notes = append(notes, fmt.Sprintf("Stored baseline is %.0f days old (> %.0f); re-baseline through a gated review before trusting comparisons.", age, cfg.MaxBaselineAgeDays))
			}
		}
	} else {
		baselineCounts = countTools(baseEvents)
	}
	currentCounts := countTools(curEvents)
	srcSet := map[string]bool{}
	for _, e := range events {
		srcSet[e.Source] = true
	}
	sessions := map[string]bool{}
	for _, e := range curEvents {
		if e.SessionID != "" {
			sessions[e.SessionID] = true
		}
	}
	r := AgentResult{AgentID: agentID, Sources: sortedKeys(srcSet), Window: window,
		BaselineEvents: sum(baselineCounts), CurrentEvents: sum(currentCounts), SessionsCurrent: len(sessions),
		Bins: []Bin{}, Notes: notes}
	if len(baselineCounts) == 0 || len(currentCounts) == 0 {
		r.Band = "insufficient-data"
		r.Verdict = "NO-CURRENT"
		if len(baselineCounts) == 0 {
			r.Verdict = "NO-BASELINE"
		}
		r.Rationale = "Need events in both the baseline and current windows."
		r.Sightings = matchToolSightings(curEvents, s)
		r.ThreatActors = []ThreatActor{}
		if len(r.Sightings) > 0 {
			r.ThreatActors = possibleThreatActors(curEvents, r.Sightings, s)
		}
		return r
	}
	bins := PSIBreakdown(currentCounts, baselineCounts, cfg.Epsilon)
	total := 0.0
	var newTools []string
	for i := range bins {
		total += bins[i].Contribution
		if bins[i].Status == "new" {
			newTools = append(newTools, bins[i].Tool)
		}
	}
	band := BandFor(total, cfg.Moderate, cfg.Significant)
	low := r.BaselineEvents < cfg.MinEvents || r.CurrentEvents < cfg.MinEvents
	hits := matchToolSightings(curEvents, s)
	v, why := Verdict(band, hits, low)
	if len(newTools) > 0 {
		r.Notes = append(r.Notes, "New tools absent from baseline: "+strings.Join(newTools, ", "))
	}
	for i := range bins {
		bins[i].Contribution = round(bins[i].Contribution, 4)
	}
	p := round(total, 4)
	r.PSI, r.Band, r.Verdict, r.Rationale, r.LowSample, r.Bins, r.Sightings = &p, band, v, why, low, bins, hits
	// Actors are only ranked when there is something to explain: drift or an intel hit.
	r.ThreatActors = []ThreatActor{}
	if len(hits) > 0 || band == "significant" {
		r.ThreatActors = possibleThreatActors(curEvents, hits, s)
	}
	if cfg.SeriesPeriod != "" {
		var stored map[string]int
		if hasState {
			stored = baselineCounts
		}
		r.Series = Series(events, cfg, stored)
	}
	return r
}

var verdictOrder = map[string]int{"ESCALATE": 0, "INVESTIGATE": 1, "REVIEW": 2, "WATCH": 3, "OK": 4, "NO-BASELINE": 5, "NO-CURRENT": 6}

// RunAnalysis partitions events by agent_id and scores every agent.
func RunAnalysis(events []Event, cfg Config, s Sightings, now time.Time) Results {
	byAgent := map[string][]Event{}
	for _, e := range events {
		byAgent[e.AgentID] = append(byAgent[e.AgentID], e)
	}
	names := make([]string, 0, len(byAgent))
	for k := range byAgent {
		names = append(names, k)
	}
	sort.Strings(names)
	var agents []AgentResult
	for _, a := range names {
		evs := byAgent[a]
		sort.SliceStable(evs, func(i, j int) bool {
			ti, tj := evs[i].Timestamp, evs[j].Timestamp
			if ti == nil || tj == nil {
				return ti != nil && tj == nil
			}
			return ti.Before(*tj)
		})
		agents = append(agents, AnalyzeAgent(a, evs, cfg, s, now))
	}
	psiOf := func(r AgentResult) float64 {
		if r.PSI == nil {
			return 0
		}
		return *r.PSI
	}
	sort.SliceStable(agents, func(i, j int) bool {
		oi, oj := verdictOrder[agents[i].Verdict], verdictOrder[agents[j].Verdict]
		if oi != oj {
			return oi < oj
		}
		if psiOf(agents[i]) != psiOf(agents[j]) {
			return psiOf(agents[i]) > psiOf(agents[j])
		}
		return agents[i].AgentID < agents[j].AgentID
	})
	summary := map[string]int{}
	for _, a := range agents {
		summary[a.Verdict]++
	}
	return Results{
		Schema: ResultsSchema, Tool: "471 PSI Drift Detection (go)", Version: Version, GeneratedAt: ISO(&now),
		Formula: "PSI = sum_i (a_i - b_i) * ln(a_i / b_i)",
		Thresholds: map[string]string{
			"stable":      fmt.Sprintf("< %g", cfg.Moderate),
			"moderate":    fmt.Sprintf("%g - %g", cfg.Moderate, cfg.Significant),
			"significant": fmt.Sprintf("> %g", cfg.Significant),
		},
		Epsilon: cfg.Epsilon, EventCount: len(events), AgentCount: len(agents), Summary: summary,
		Agents: agents, Credits: Credits,
	}
}

// MakeBaselineState builds the persisted baseline distribution for one agent.
func MakeBaselineState(agentID string, counts map[string]int, start, end *time.Time, epsilon float64) BaselineState {
	now := time.Now().UTC()
	props := map[string]float64{}
	for k, v := range Proportions(counts) {
		props[k] = round(v, 6)
	}
	return BaselineState{Schema: BaselineSchema, AgentID: agentID, Version: 1, CreatedAt: ISO(&now),
		Window: map[string]string{"start": ISO(start), "end": ISO(end)}, EventCount: sum(counts),
		Epsilon: epsilon, Counts: counts, Proportions: props}
}

// LoadBaselineStates reads {"baselines": [...]} or a single state object.
func LoadBaselineStates(path string) (map[string]BaselineState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var wrapper struct {
		Baselines []BaselineState `json:"baselines"`
	}
	out := map[string]BaselineState{}
	if json.Unmarshal(raw, &wrapper) == nil && wrapper.Baselines != nil {
		for _, b := range wrapper.Baselines {
			if b.Schema != BaselineSchema {
				return nil, fmt.Errorf("%s: not a %s file", path, BaselineSchema)
			}
			out[b.AgentID] = b
		}
		return out, nil
	}
	var single BaselineState
	if err := json.Unmarshal(raw, &single); err != nil || single.Schema != BaselineSchema {
		return nil, fmt.Errorf("%s: not a %s file", path, BaselineSchema)
	}
	out[single.AgentID] = single
	return out, nil
}

// matchToolSightings groups current-window evidence by tool bin and matches it to Sightings.
func matchToolSightings(events []Event, s Sightings) []Hit {
	corpus := map[string]string{}
	for _, e := range events {
		corpus[e.Tool] += " " + e.Tool + " " + e.Detail
	}
	hits := MatchSightings(corpus, s, nil)
	for i := range hits {
		hits[i].AgentTool = hits[i].Evidence
	}
	return hits
}

// possibleThreatActors ranks the top 3 Sightings intrusion sets for the current window.
func possibleThreatActors(events []Event, hits []Hit, s Sightings) []ThreatActor {
	var b strings.Builder
	for _, e := range events {
		b.WriteString(e.Tool + " " + e.Detail + " ")
	}
	return RankThreatActors(hits, TechniquesFromText(b.String()), s, 3)
}
