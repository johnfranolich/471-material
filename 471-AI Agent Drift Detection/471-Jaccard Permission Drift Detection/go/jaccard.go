// Jaccard permission / capability drift (slides 30-31): J(A,B) = |A ∩ B| / |A ∪ B|, New = A \ B.
// Go port of jaccard_drift.py; tools/parity_check.py compares the two.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	Version            = "1.0.0"
	ResultsSchema      = "jaccard-drift-results-v1"
	BaselineSchema     = "jaccard-scope-baseline-v1"
	DefaultModerate    = 0.80
	DefaultSignificant = 0.50
)

var riskOrder = map[string]int{"high": 0, "medium": 1, "low": 2}

// Jaccard returns |A∩B| / |A∪B|; two empty sets are identical (1.0).
func Jaccard(a, b map[string]bool) float64 {
	union := map[string]bool{}
	inter := 0
	for k := range a {
		union[k] = true
		if b[k] {
			inter++
		}
	}
	for k := range b {
		union[k] = true
	}
	if len(union) == 0 {
		return 1.0
	}
	return float64(inter) / float64(len(union))
}

// ToolLabel mirrors tool_label(): mcp:/exec: keys as-is, others prefixed tool:.
func ToolLabel(e Event) []string {
	if e.Tool == "" || e.Tool == "scope-use" {
		return nil
	}
	if e.Source == "numbat" && !NumbatRequestTypes[e.EventType] {
		return nil
	}
	if strings.HasPrefix(e.Tool, "mcp:") || strings.HasPrefix(e.Tool, "exec:") {
		return []string{e.Tool}
	}
	return []string{"tool:" + e.Tool}
}

// Capabilities mirrors capabilities() for the auto / scopes / tools / both modes.
func Capabilities(e Event, mode string) []string {
	switch {
	case mode == "scopes":
		return append([]string{}, e.Scopes...)
	case mode == "tools":
		return ToolLabel(e)
	case mode == "both" || e.Source == "numbat" || e.Source == "mcprecon":
		var out []string
		seen := map[string]bool{}
		for _, s := range append(append([]string{}, e.Scopes...), ToolLabel(e)...) {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
		return out
	}
	return append([]string{}, e.Scopes...)
}

type RiskRule struct {
	Pattern    string   `json:"pattern"`
	Risk       string   `json:"risk"`
	Techniques []string `json:"techniques"`
	Tags       []string `json:"tags"`
	Reason     string   `json:"reason"`
	rx         *regexp.Regexp
}

func LoadRiskRules(path string) []RiskRule {
	if path == "" {
		path = defaultDataPath("scope_risk.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Rules []RiskRule `json:"rules"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	for i := range doc.Rules {
		doc.Rules[i].rx = regexp.MustCompile("(?i)" + doc.Rules[i].Pattern)
	}
	return doc.Rules
}

type NewScope struct {
	Scope      string   `json:"scope"`
	Uses       int      `json:"uses"`
	Risk       string   `json:"risk"`
	Techniques []string `json:"techniques"`
	Tags       []string `json:"tags"`
	Reason     string   `json:"reason"`
}

func RateScope(scope string, uses int, rules []RiskRule) NewScope {
	for _, r := range rules {
		if r.rx.MatchString(scope) {
			return NewScope{scope, uses, r.Risk, nonNil(r.Techniques), nonNil(r.Tags), r.Reason}
		}
	}
	return NewScope{scope, uses, "low", []string{}, []string{}, "no risk rule matched"}
}

func nonNil(x []string) []string {
	if x == nil {
		return []string{}
	}
	return x
}

type Config struct {
	Split, BaselineStart, BaselineEnd, CurrentStart, CurrentEnd *time.Time
	Mode                                                        string
	Moderate, Significant                                       float64
	MinEvents                                                   int
	RiskRules                                                   []RiskRule
	Baselines                                                   map[string]StoredBaseline
}

func DefaultConfig() Config {
	return Config{Mode: "auto", Moderate: DefaultModerate, Significant: DefaultSignificant, MinEvents: 5,
		Baselines: map[string]StoredBaseline{}}
}

type StoredBaseline struct {
	Schema     string         `json:"schema"`
	AgentID    string         `json:"agent_id"`
	CreatedAt  string         `json:"created_at"`
	Window     map[string]any `json:"window"`
	EventCount int            `json:"event_count"`
	Counts     map[string]int `json:"counts"`
	Note       string         `json:"note"`
}

type AgentResult struct {
	AgentID            string                    `json:"agent_id"`
	Sources            []string                  `json:"sources"`
	Window             map[string]any            `json:"window"`
	BaselineEvents     int                       `json:"baseline_events"`
	CurrentEvents      int                       `json:"current_events"`
	BaselineCount      int                       `json:"baseline_count"`
	CurrentCount       int                       `json:"current_count"`
	Notes              []string                  `json:"notes"`
	Jaccard            *float64                  `json:"jaccard"`
	Level              string                    `json:"level"`
	Verdict            string                    `json:"verdict"`
	Rationale          string                    `json:"rationale"`
	LowSample          bool                      `json:"low_sample"`
	BaselineScopes     []string                  `json:"baseline_scopes"`
	CurrentScopes      []string                  `json:"current_scopes"`
	Shared             []string                  `json:"shared"`
	New                []NewScope                `json:"new"`
	Dropped            []string                  `json:"dropped"`
	ScopeUses          map[string]map[string]int `json:"scope_uses,omitempty"`
	ObservedTechniques []string                  `json:"observed_techniques"`
	Sightings          []Hit                     `json:"sightings"`
	ThreatActors       []ThreatActor             `json:"possible_threat_actors"`
}

type Results struct {
	Schema      string         `json:"schema"`
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	GeneratedAt string         `json:"generated_at"`
	Formula     string         `json:"formula"`
	Thresholds  map[string]any `json:"thresholds"`
	EventCount  int            `json:"event_count"`
	AgentCount  int            `json:"agent_count"`
	Summary     map[string]int `json:"summary"`
	Agents      []AgentResult  `json:"agents"`
	Credits     []Credit       `json:"credits"`
}

func ScopeCounts(events []Event, mode string) map[string]int {
	c := map[string]int{}
	for _, e := range events {
		for _, s := range Capabilities(e, mode) {
			c[s]++
		}
	}
	return c
}

func LevelFor(j float64, news []NewScope, cfg Config) string {
	high := false
	for _, n := range news {
		if n.Risk == "high" {
			high = true
		}
	}
	switch {
	case j < cfg.Significant || high:
		return "significant"
	case j < cfg.Moderate || len(news) > 0:
		return "moderate"
	}
	return "stable"
}

func keysOf(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func setOf(m map[string]int) map[string]bool {
	s := map[string]bool{}
	for k := range m {
		s[k] = true
	}
	return s
}

func sortNew(news []NewScope) {
	sort.Slice(news, func(i, j int) bool {
		if riskOrder[news[i].Risk] != riskOrder[news[j].Risk] {
			return riskOrder[news[i].Risk] < riskOrder[news[j].Risk]
		}
		return news[i].Scope < news[j].Scope
	})
}

func agentCorpus(agentID string, cur []Event) string {
	parts := []string{agentID}
	for _, e := range cur {
		parts = append(parts, e.Tool+" "+e.Detail)
	}
	return strings.Join(parts, " ")
}

func observedTechniques(news []NewScope, text string) []string {
	set := map[string]bool{}
	for _, n := range news {
		for _, t := range n.Techniques {
			set[t] = true
		}
	}
	for _, t := range TechniquesFromText(text) {
		set[t] = true
	}
	return sortedKeys(set)
}

// UnattributedNotes: strong hits on a Sightings tool with no linked intrusion set.
func UnattributedNotes(hits []Hit, s Sightings) []string {
	actors := map[string]int{}
	for _, t := range s.Tools {
		actors[t.Key] = len(t.Actors)
	}
	type nk struct{ name, key string }
	seen := map[nk]bool{}
	var list []nk
	for _, h := range hits {
		if h.MaxFidelity == "high" || h.MaxFidelity == "medium" {
			k := nk{h.SightingsTool, h.SightingsKey}
			if !seen[k] {
				seen[k] = true
				list = append(list, k)
			}
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].name != list[j].name {
			return list[i].name < list[j].name
		}
		return list[i].key < list[j].key
	})
	var out []string
	for _, k := range list {
		if actors[k.key] == 0 {
			out = append(out, fmt.Sprintf("Strong %s indicator, but Sightings links no intrusion set to %s: report the tool, "+
				"not an actor. Any actor rows come from shared tradecraft only.", k.name, k.name))
		}
	}
	return out
}

func AnalyzeAgent(agentID string, events []Event, cfg Config, s Sightings) AgentResult {
	baseEv, curEv, window := SplitByTime(events, cfg.Split, cfg.BaselineStart, cfg.BaselineEnd, cfg.CurrentStart, cfg.CurrentEnd)
	var baseCounts map[string]int
	baseN := len(baseEv)
	if st, ok := cfg.Baselines[agentID]; ok {
		baseCounts, baseN = st.Counts, st.EventCount
		if window["mode"] == "midpoint" {
			curEv, window = events, map[string]any{"mode": "all-current"}
		}
		window["baseline_source"] = "stored-state"
	} else if len(cfg.Baselines) > 0 {
		baseEv, baseCounts, baseN = nil, map[string]int{}, 0
		if window["mode"] == "midpoint" {
			curEv, window = events, map[string]any{"mode": "all-current"}
		}
		window["baseline_source"] = "stored-state (agent absent)"
	} else {
		baseCounts = ScopeCounts(baseEv, cfg.Mode)
	}
	curCounts := ScopeCounts(curEv, cfg.Mode)
	B, A := setOf(baseCounts), setOf(curCounts)
	srcs := map[string]bool{}
	for _, e := range events {
		srcs[e.Source] = true
	}
	corpus := map[string]string{"agent": agentCorpus(agentID, curEv)}
	r := AgentResult{AgentID: agentID, Sources: sortedKeys(srcs), Window: window, BaselineEvents: baseN,
		CurrentEvents: len(curEv), BaselineCount: len(B), CurrentCount: len(A), Notes: []string{},
		BaselineScopes: keysOf(baseCounts), CurrentScopes: keysOf(curCounts), Shared: []string{}, New: []NewScope{},
		Dropped: []string{}, ObservedTechniques: []string{}, Sightings: []Hit{}, ThreatActors: []ThreatActor{}}
	if len(B) == 0 || len(A) == 0 {
		for _, sc := range keysOf(curCounts) {
			r.New = append(r.New, RateScope(sc, curCounts[sc], cfg.RiskRules))
		}
		sortNew(r.New)
		hits := MatchSightings(corpus, s, nil)
		r.Sightings = nonNilHits(hits)
		r.ObservedTechniques = observedTechniques(r.New, corpus["agent"])
		r.Level, r.Rationale = "insufficient-data", "Need exercised scopes in both the baseline and current windows."
		if len(B) == 0 {
			r.Verdict = "NO-BASELINE"
		} else {
			r.Verdict = "NO-CURRENT"
			r.Dropped = keysOf(baseCounts)
		}
		if len(hits) > 0 {
			r.ThreatActors = nonNilActors(RankThreatActors(hits, r.ObservedTechniques, s, 3))
		}
		r.Notes = append(r.Notes, UnattributedNotes(hits, s)...)
		if len(r.New) > 0 {
			r.Notes = append(r.Notes, "No baseline: every current scope is new. Treat a first-seen app or agent as its own lead.")
		}
		return r
	}
	j := Jaccard(A, B)
	jr := roundTo(j, 4)
	r.Jaccard = &jr
	for _, sc := range keysOf(curCounts) {
		if B[sc] {
			r.Shared = append(r.Shared, sc)
		} else {
			r.New = append(r.New, RateScope(sc, curCounts[sc], cfg.RiskRules))
		}
	}
	for _, sc := range keysOf(baseCounts) {
		if !A[sc] {
			r.Dropped = append(r.Dropped, sc)
		}
	}
	sortNew(r.New)
	r.Level = LevelFor(j, r.New, cfg)
	tagSet := map[string]bool{}
	for _, n := range r.New {
		var parts []string
		parts = append(parts, n.Scope)
		for _, e := range curEv {
			for _, c := range Capabilities(e, cfg.Mode) {
				if c == n.Scope {
					parts = append(parts, e.Tool+" "+e.Detail)
					break
				}
			}
		}
		corpus["scope:"+n.Scope] = strings.Join(parts, " ")
		for _, t := range n.Tags {
			tagSet[t] = true
		}
	}
	hits := MatchSightings(corpus, s, sortedKeys(tagSet))
	r.Sightings = nonNilHits(hits)
	r.LowSample = min2(baseN, len(curEv)) < cfg.MinEvents
	r.Verdict, r.Rationale = GenericVerdict(r.Level, hits, r.LowSample, "Jaccard permission")
	r.ObservedTechniques = observedTechniques(r.New, corpus["agent"])
	if r.Level != "stable" || len(hits) > 0 {
		r.ThreatActors = nonNilActors(RankThreatActors(hits, r.ObservedTechniques, s, 3))
	}
	r.Notes = append(r.Notes, UnattributedNotes(hits, s)...)
	if len(A) == len(B) && len(r.New) > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("Same scope count (%d) in both windows, but the identities changed: "+
			"a count-based alert would miss this (slide 31).", len(A)))
	}
	r.ScopeUses = map[string]map[string]int{"baseline": baseCounts, "current": curCounts}
	return r
}

func min2(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func nonNilHits(h []Hit) []Hit {
	if h == nil {
		return []Hit{}
	}
	return h
}

func nonNilActors(a []ThreatActor) []ThreatActor {
	if a == nil {
		return []ThreatActor{}
	}
	return a
}

func groupByAgent(events []Event) (map[string][]Event, []string) {
	by := map[string][]Event{}
	for _, e := range events {
		by[e.AgentID] = append(by[e.AgentID], e)
	}
	ids := make([]string, 0, len(by))
	for k := range by {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	return by, ids
}

func RunAnalysis(events []Event, cfg Config, s Sightings, now time.Time) Results {
	by, ids := groupByAgent(events)
	var agents []AgentResult
	for _, id := range ids {
		agents = append(agents, AnalyzeAgent(id, by[id], cfg, s))
	}
	jv := func(a AgentResult) float64 {
		if a.Jaccard == nil {
			return 2.0
		}
		return *a.Jaccard
	}
	sort.SliceStable(agents, func(i, j int) bool {
		oi, oj := verdictRank(agents[i].Verdict), verdictRank(agents[j].Verdict)
		if oi != oj {
			return oi < oj
		}
		if jv(agents[i]) != jv(agents[j]) {
			return jv(agents[i]) < jv(agents[j])
		}
		return agents[i].AgentID < agents[j].AgentID
	})
	summary := map[string]int{}
	for _, a := range agents {
		summary[a.Verdict]++
	}
	return Results{Schema: ResultsSchema, Tool: "471 Jaccard Permission Drift Detection (go)", Version: Version,
		GeneratedAt: now.UTC().Format("2006-01-02T15:04:05Z"), Formula: "J(A,B) = |A ∩ B| / |A ∪ B|; New = A \\ B",
		Thresholds: map[string]any{"moderate": cfg.Moderate, "significant": cfg.Significant, "capability_mode": cfg.Mode},
		EventCount: len(events), AgentCount: len(agents), Summary: summary, Agents: agents, Credits: Credits}
}

func verdictRank(v string) int {
	if o, ok := VerdictOrder[v]; ok {
		return o
	}
	return 9
}

func SaveBaselines(events []Event, cfg Config) map[string][]StoredBaseline {
	by, ids := groupByAgent(events)
	out := []StoredBaseline{}
	for _, id := range ids {
		base, _, window := SplitByTime(by[id], cfg.Split, cfg.BaselineStart, cfg.BaselineEnd, cfg.CurrentStart, cfg.CurrentEnd)
		c := ScopeCounts(base, cfg.Mode)
		if len(c) > 0 {
			out = append(out, StoredBaseline{BaselineSchema, id, time.Now().UTC().Format("2006-01-02T15:04:05Z"), window,
				len(base), c, "Approve scope baseline changes like a deploy (slide 21)."})
		}
	}
	return map[string][]StoredBaseline{"baselines": out}
}
