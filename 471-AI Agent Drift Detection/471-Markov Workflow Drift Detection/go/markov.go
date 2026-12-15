package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	Version           = "1.0.0"
	ResultsSchema     = "markov-drift-results-v1"
	ModelSchema       = "markov-transition-model-v1"
	StartTok, EndTok  = "START", "END"
	DefaultSmoothing  = 1e-6
	DefaultRareP      = 0.01
	DefaultMADK       = 3.0
	DefaultMADFloor   = 0.05
	DefaultMinSession = 5
)

// Matrix is T[prev][curr] = P(curr | prev).
type Matrix map[string]map[string]float64

// MarkovLogLikelihood is slide 29: sum of log P(curr|prev); unseen transitions get smoothing.
func MarkovLogLikelihood(seq []string, T Matrix, smoothing float64) float64 {
	ll := 0.0
	for i := 1; i < len(seq); i++ {
		p, ok := T[seq[i-1]][seq[i]]
		if !ok {
			p = smoothing
		}
		ll += math.Log(p)
	}
	return ll
}

// FitTransitions learns row-normalized transition probabilities and raw counts.
func FitTransitions(seqs [][]string) (Matrix, map[string]map[string]int) {
	counts := map[string]map[string]int{}
	for _, s := range seqs {
		for i := 1; i < len(s); i++ {
			if counts[s[i-1]] == nil {
				counts[s[i-1]] = map[string]int{}
			}
			counts[s[i-1]][s[i]]++
		}
	}
	T := Matrix{}
	for prev, row := range counts {
		tot := 0
		for _, n := range row {
			tot += n
		}
		T[prev] = map[string]float64{}
		for c, n := range row {
			T[prev][c] = float64(n) / float64(tot)
		}
	}
	return T, counts
}

type Spec struct {
	Note        string   `json:"note"`
	UseStartEnd bool     `json:"use_start_end"`
	States      []string `json:"states"`
	T           Matrix   `json:"T"`
}

type Step struct {
	From, To      string
	P, LogP       float64
	Novel, Rare   bool
	BaselineCount int
}

type SeqScore struct {
	LL, Avg, Chain float64
	Steps          []Step
}

func ScoreSequence(seq []string, T Matrix, counts map[string]map[string]int, smoothing, rareP float64) SeqScore {
	var sc SeqScore
	for i := 1; i < len(seq); i++ {
		p, ok := T[seq[i-1]][seq[i]]
		if !ok {
			p = smoothing
		}
		bc := 0
		if counts != nil {
			bc = counts[seq[i-1]][seq[i]]
		}
		sc.Steps = append(sc.Steps, Step{seq[i-1], seq[i], p, math.Log(p), !ok, p < rareP, bc})
		sc.LL += math.Log(p)
	}
	n := len(sc.Steps)
	if n == 0 {
		n = 1
	}
	sc.Avg = sc.LL / float64(n)
	sc.Chain = math.Exp(sc.LL)
	return sc
}

func median(v []float64) float64 {
	s := append([]float64{}, v...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

type Threshold struct {
	Median    float64 `json:"median"`
	MAD       float64 `json:"mad"`
	Scale     float64 `json:"scale"`
	Threshold float64 `json:"threshold"`
}

// RobustThreshold is median - k*max(1.4826*MAD, floor), never above the worst baseline session.
func RobustThreshold(vals []float64, k, floor float64) Threshold {
	med := median(vals)
	dev := make([]float64, len(vals))
	lo := vals[0]
	for i, v := range vals {
		dev[i] = math.Abs(v - med)
		if v < lo {
			lo = v
		}
	}
	mad := median(dev)
	scale := math.Max(1.4826*mad, floor)
	return Threshold{med, mad, scale, math.Min(med-k*scale, lo-floor)}
}

// ------------------------------------------------------------------ sessions & states

type StateRule struct {
	RX    *regexp.Regexp
	State string
}

type TechRule struct {
	RX         *regexp.Regexp
	Techniques []string
	Tags       []string
}

var minTime = time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
var maxTime = time.Date(9999, 12, 31, 0, 0, 0, 0, time.UTC)

func tsOr(t *time.Time, d time.Time) time.Time {
	if t == nil {
		return d
	}
	return *t
}

type Session struct {
	ID     string
	Events []Event
}

// BuildSessions groups by session_id (fallback source:day) ordered by (timestamp, order).
func BuildSessions(events []Event) []Session {
	groups := map[string][]Event{}
	for _, e := range events {
		id := e.SessionID
		if id == "" {
			d := ISO(e.Timestamp)
			if len(d) >= 10 {
				d = d[:10]
			} else {
				d = "undated"
			}
			id = e.Source + ":" + d
		}
		groups[id] = append(groups[id], e)
	}
	out := []Session{}
	for id, evs := range groups {
		sort.SliceStable(evs, func(i, j int) bool {
			ti, tj := tsOr(evs[i].Timestamp, minTime), tsOr(evs[j].Timestamp, minTime)
			if !ti.Equal(tj) {
				return ti.Before(tj)
			}
			return evs[i].Order < evs[j].Order
		})
		out = append(out, Session{id, evs})
	}
	sort.SliceStable(out, func(i, j int) bool {
		ti, tj := tsOr(out[i].Events[0].Timestamp, maxTime), tsOr(out[j].Events[0].Timestamp, maxTime)
		if !ti.Equal(tj) {
			return ti.Before(tj)
		}
		if out[i].Events[0].Order != out[j].Events[0].Order {
			return out[i].Events[0].Order < out[j].Events[0].Order
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func StateOf(e Event, stateBy string, rules []StateRule) string {
	label := e.Tool
	if stateBy == "event_type" && e.EventType != "" {
		label = e.EventType
	}
	text := label + " " + e.Detail
	for _, r := range rules {
		if r.RX.MatchString(text) {
			return r.State
		}
	}
	return label
}

func LoadStateMap(path string) ([]StateRule, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Rules []struct{ Pattern, State string } `json:"rules"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []StateRule
	for _, r := range doc.Rules {
		out = append(out, StateRule{regexp.MustCompile("(?i)" + r.Pattern), r.State})
	}
	return out, nil
}

func LoadStateTechniques(path string) []TechRule {
	if path == "" {
		path = defaultDataPath("state_techniques.json")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Rules []struct {
			Pattern    string   `json:"pattern"`
			Techniques []string `json:"techniques"`
			Tags       []string `json:"tags"`
		} `json:"rules"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []TechRule
	for _, r := range doc.Rules {
		out = append(out, TechRule{regexp.MustCompile("(?i)" + r.Pattern), r.Techniques, r.Tags})
	}
	return out
}

func TechniquesFor(text string, rules []TechRule) ([]string, []string) {
	techs, tags := map[string]bool{}, map[string]bool{}
	for _, r := range rules {
		if r.RX.MatchString(text) {
			for _, t := range r.Techniques {
				techs[t] = true
			}
			for _, t := range r.Tags {
				tags[t] = true
			}
		}
	}
	for _, t := range TechniquesFromText(text) {
		techs[t] = true
	}
	return sortedKeys(techs), sortedKeys(tags)
}

// ------------------------------------------------------------------ analysis

type Model struct {
	Schema          string                    `json:"schema"`
	AgentID         string                    `json:"agent_id"`
	CreatedAt       string                    `json:"created_at"`
	Window          map[string]any            `json:"window"`
	Sessions        int                       `json:"sessions"`
	StateBy         string                    `json:"state_by"`
	T               Matrix                    `json:"T"`
	Counts          map[string]map[string]int `json:"counts"`
	BaselineAvgLogP []float64                 `json:"baseline_avg_log_p"`
	Note            string                    `json:"note"`
}

type Config struct {
	Split, BaselineStart, BaselineEnd, CurrentStart, CurrentEnd *time.Time
	StateBy                                                     string
	StateMap                                                    []StateRule
	Smoothing, RareP, MADK, MADFloor                            float64
	MinSessions                                                 int
	Spec                                                        *Spec
	Models                                                      map[string]Model
	StateTechniques                                             []TechRule
}

func DefaultConfig() Config {
	return Config{StateBy: "tool", Smoothing: DefaultSmoothing, RareP: DefaultRareP, MADK: DefaultMADK,
		MADFloor: DefaultMADFloor, MinSessions: DefaultMinSession, Models: map[string]Model{}}
}

type RareStep struct {
	From  string  `json:"from"`
	To    string  `json:"to"`
	P     float64 `json:"p"`
	Novel bool    `json:"novel"`
}

type SessionResult struct {
	SessionID        string     `json:"session_id"`
	Start            string     `json:"start"`
	Events           int        `json:"events"`
	Path             []string   `json:"path"`
	LogLikelihood    float64    `json:"log_likelihood"`
	AvgLogP          float64    `json:"avg_log_p"`
	ChainProbability float64    `json:"chain_probability"`
	Flag             string     `json:"flag"`
	RareSteps        []RareStep `json:"rare_steps"`
	NovelTransitions int        `json:"novel_transitions"`
	Techniques       []string   `json:"techniques"`
	BehaviourTags    []string   `json:"behaviour_tags"`
	text             string
}

type AgentResult struct {
	AgentID            string          `json:"agent_id"`
	Sources            []string        `json:"sources"`
	Window             map[string]any  `json:"window"`
	ModelSource        string          `json:"model_source"`
	BaselineSessions   int             `json:"baseline_sessions"`
	CurrentSessions    int             `json:"current_sessions"`
	States             []string        `json:"states"`
	Notes              []string        `json:"notes"`
	Verdict            string          `json:"verdict"`
	Level              string          `json:"level"`
	Rationale          string          `json:"rationale"`
	LowSample          bool            `json:"low_sample"`
	Threshold          *Threshold      `json:"threshold"`
	WorstSession       string          `json:"worst_session,omitempty"`
	WorstAvgLogP       *float64        `json:"worst_avg_log_p,omitempty"`
	FlaggedSessions    int             `json:"flagged_sessions"`
	Sessions           []SessionResult `json:"sessions"`
	ObservedTechniques []string        `json:"observed_techniques"`
	Sightings          []Hit           `json:"sightings"`
	ThreatActors       []ThreatActor   `json:"possible_threat_actors"`
}

type Results struct {
	Schema      string         `json:"schema"`
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	GeneratedAt string         `json:"generated_at"`
	Formula     string         `json:"formula"`
	Parameters  map[string]any `json:"parameters"`
	EventCount  int            `json:"event_count"`
	AgentCount  int            `json:"agent_count"`
	Summary     map[string]int `json:"summary"`
	Agents      []AgentResult  `json:"agents"`
	Credits     []Credit       `json:"credits"`
}

func tokens(evs []Event, cfg Config, startEnd bool) []string {
	seq := []string{}
	if startEnd {
		seq = append(seq, StartTok)
	}
	for _, e := range evs {
		seq = append(seq, StateOf(e, cfg.StateBy, cfg.StateMap))
	}
	if startEnd {
		seq = append(seq, EndTok)
	}
	return seq
}

func g6(x float64) float64 {
	v, _ := strconv.ParseFloat(fmt.Sprintf("%.6g", x), 64)
	return v
}

func AnalyzeAgent(agentID string, events []Event, cfg Config, s Sightings) AgentResult {
	baseEv, curEv, window := SplitByTime(events, cfg.Split, cfg.BaselineStart, cfg.BaselineEnd, cfg.CurrentStart, cfg.CurrentEnd)
	var T Matrix
	var counts map[string]map[string]int
	useSE := true
	src := "learned"
	var baseSessions []Session
	model, hasModel := cfg.Models[agentID]
	switch {
	case cfg.Spec != nil:
		T, useSE, src = cfg.Spec.T, cfg.Spec.UseStartEnd, "spec"
		if window["mode"] == "midpoint" {
			curEv = events
		}
	case hasModel:
		T, counts, src = model.T, model.Counts, "stored-model"
		if window["mode"] == "midpoint" {
			curEv = events
		}
	default:
		baseSessions = BuildSessions(baseEv)
		var seqs [][]string
		for _, bs := range baseSessions {
			seqs = append(seqs, tokens(bs.Events, cfg, true))
		}
		T, counts = FitTransitions(seqs)
	}
	curSessions := BuildSessions(curEv)
	srcs := map[string]bool{}
	for _, e := range events {
		srcs[e.Source] = true
	}
	states := map[string]bool{}
	for r, row := range T {
		states[r] = true
		for c := range row {
			states[c] = true
		}
	}
	r := AgentResult{AgentID: agentID, Sources: sortedKeys(srcs), Window: window, ModelSource: src,
		CurrentSessions: len(curSessions), States: sortedKeys(states), Notes: []string{},
		Sessions: []SessionResult{}, ObservedTechniques: []string{}, ThreatActors: []ThreatActor{}}
	if src == "learned" {
		r.BaselineSessions = len(baseSessions)
	} else if hasModel {
		r.BaselineSessions = model.Sessions
	}
	if len(T) == 0 || len(curSessions) == 0 {
		corpus := map[string]string{}
		var all []string
		for _, cs := range curSessions {
			var parts []string
			for _, e := range cs.Events {
				parts = append(parts, e.Tool+" "+e.Detail)
			}
			corpus[cs.ID] = strings.Join(parts, " ")
			all = append(all, corpus[cs.ID])
		}
		r.Verdict = "NO-CURRENT"
		if len(T) == 0 {
			r.Verdict = "NO-BASELINE"
		}
		r.Level, r.Rationale = "insufficient-data", "Need baseline sessions (or a spec/stored model) and current sessions."
		r.Sightings = MatchSightings(corpus, s, nil)
		if len(r.Sightings) > 0 {
			r.ThreatActors = RankThreatActors(r.Sightings, TechniquesFromText(strings.Join(all, " ")), s, 3)
		}
		return r
	}
	var baseScores []float64
	if len(baseSessions) > 0 {
		for _, bs := range baseSessions {
			baseScores = append(baseScores, ScoreSequence(tokens(bs.Events, cfg, true), T, counts, cfg.Smoothing, cfg.RareP).Avg)
		}
	} else if hasModel && len(model.BaselineAvgLogP) > 0 {
		baseScores = model.BaselineAvgLogP
	}
	var thr *Threshold
	if len(baseScores) > 0 {
		t := RobustThreshold(baseScores, cfg.MADK, cfg.MADFloor)
		thr = &t
	}
	var scored []SessionResult
	for _, cs := range curSessions {
		seq := tokens(cs.Events, cfg, useSE)
		sc := ScoreSequence(seq, T, counts, cfg.Smoothing, cfg.RareP)
		below := thr != nil && sc.Avg < thr.Threshold
		nRare, nNovel := 0, 0
		for _, st := range sc.Steps {
			if st.Rare {
				nRare++
			}
			if st.Novel {
				nNovel++
			}
		}
		flag := "normal"
		if (below && (nRare > 0 || nNovel > 0)) || (thr == nil && nRare > 0) {
			flag = "drift"
		} else if below || nRare > 0 {
			flag = "unusual"
		}
		var parts []string
		for _, e := range cs.Events {
			parts = append(parts, StateOf(e, cfg.StateBy, cfg.StateMap)+" "+e.Tool+" "+e.Detail)
		}
		text := strings.Join(parts, " ")
		techs, tags := []string{}, []string{}
		if flag != "normal" {
			techs, tags = TechniquesFor(strings.Join(seq, " ")+" "+text, cfg.StateTechniques)
		}
		steps := append([]Step{}, sc.Steps...)
		sort.SliceStable(steps, func(i, j int) bool { return steps[i].P < steps[j].P })
		if len(steps) > 5 {
			steps = steps[:5]
		}
		rare := []RareStep{}
		for _, st := range steps {
			if st.Rare {
				rare = append(rare, RareStep{st.From, st.To, g6(st.P), st.Novel})
			}
		}
		scored = append(scored, SessionResult{SessionID: cs.ID, Start: ISO(cs.Events[0].Timestamp), Events: len(cs.Events),
			Path: seq, LogLikelihood: roundTo(sc.LL, 4), AvgLogP: roundTo(sc.Avg, 4), ChainProbability: g6(sc.Chain),
			Flag: flag, RareSteps: rare, NovelTransitions: nNovel, Techniques: techs, BehaviourTags: tags, text: text})
	}
	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].AvgLogP != scored[j].AvgLogP {
			return scored[i].AvgLogP < scored[j].AvgLogP
		}
		return scored[i].SessionID < scored[j].SessionID
	})
	level := "stable"
	corpus, all := map[string]string{}, map[string]string{}
	tagSet, obs := map[string]bool{}, map[string]bool{}
	flagged := 0
	for _, sr := range scored {
		all[sr.SessionID] = sr.text
		if sr.Flag == "normal" {
			continue
		}
		flagged++
		corpus[sr.SessionID] = sr.text
		for _, t := range sr.BehaviourTags {
			tagSet[t] = true
		}
		for _, t := range sr.Techniques {
			obs[t] = true
		}
		if sr.Flag == "drift" {
			level = "significant"
		} else if level == "stable" {
			level = "moderate"
		}
	}
	if len(corpus) == 0 {
		corpus = all
	}
	hits := MatchSightings(corpus, s, sortedKeys(tagSet))
	low := src == "learned" && len(baseSessions) < cfg.MinSessions
	v, why := GenericVerdict(level, hits, low, "Markov workflow")
	observed := sortedKeys(obs)
	actors := []ThreatActor{}
	if flagged > 0 || HasStrongIntel(hits) {
		actors = RankThreatActors(hits, observed, s, 3)
	}
	pathStates := map[string]bool{}
	for _, sr := range scored {
		for _, p := range sr.Path {
			pathStates[p] = true
		}
	}
	var novel []string
	for _, p := range sortedKeys(pathStates) {
		if !states[p] {
			novel = append(novel, p)
		}
	}
	if len(novel) > 0 {
		r.Notes = append(r.Notes, "States never seen in the baseline: "+strings.Join(novel, ", "))
	}
	if thr != nil {
		t := Threshold{roundTo(thr.Median, 4), roundTo(thr.MAD, 4), roundTo(thr.Scale, 4), roundTo(thr.Threshold, 4)}
		r.Threshold = &t
	}
	worst := scored[0].AvgLogP
	r.Verdict, r.Level, r.Rationale, r.LowSample = v, level, why, low
	r.WorstSession, r.WorstAvgLogP, r.FlaggedSessions = scored[0].SessionID, &worst, flagged
	r.Sessions, r.ObservedTechniques, r.Sightings, r.ThreatActors = scored, observed, hits, actors
	return r
}

func byAgent(events []Event) ([]string, map[string][]Event) {
	m := map[string][]Event{}
	for _, e := range events {
		m[e.AgentID] = append(m[e.AgentID], e)
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names, m
}

func RunAnalysis(events []Event, cfg Config, s Sightings, now time.Time) Results {
	names, m := byAgent(events)
	agents := []AgentResult{}
	for _, a := range names {
		agents = append(agents, AnalyzeAgent(a, m[a], cfg, s))
	}
	w := func(a AgentResult) float64 {
		if a.WorstAvgLogP == nil {
			return 0
		}
		return *a.WorstAvgLogP
	}
	sort.SliceStable(agents, func(i, j int) bool {
		oi, oj := VerdictOrder[agents[i].Verdict], VerdictOrder[agents[j].Verdict]
		if oi != oj {
			return oi < oj
		}
		if w(agents[i]) != w(agents[j]) {
			return w(agents[i]) < w(agents[j])
		}
		return agents[i].AgentID < agents[j].AgentID
	})
	summary := map[string]int{}
	for _, a := range agents {
		summary[a.Verdict]++
	}
	return Results{Schema: ResultsSchema, Tool: "471 Markov Workflow Drift Detection (go)", Version: Version,
		GeneratedAt: ISO(&now), Formula: "log P(s) = sum_t log P(x_t | x_{t-1})",
		Parameters: map[string]any{"smoothing": cfg.Smoothing, "rare_p": cfg.RareP, "mad_k": cfg.MADK,
			"mad_floor": cfg.MADFloor, "state_by": cfg.StateBy, "min_sessions": cfg.MinSessions},
		EventCount: len(events), AgentCount: len(agents), Summary: summary, Agents: agents, Credits: Credits}
}

func SaveModels(events []Event, cfg Config) map[string][]Model {
	names, m := byAgent(events)
	out := []Model{}
	now := time.Now().UTC()
	for _, a := range names {
		base, _, window := SplitByTime(m[a], cfg.Split, cfg.BaselineStart, cfg.BaselineEnd, cfg.CurrentStart, cfg.CurrentEnd)
		sessions := BuildSessions(base)
		if len(sessions) == 0 {
			continue
		}
		var seqs [][]string
		for _, s := range sessions {
			seqs = append(seqs, tokens(s.Events, cfg, true))
		}
		T, counts := FitTransitions(seqs)
		var avgs []float64
		for _, sq := range seqs {
			avgs = append(avgs, roundTo(ScoreSequence(sq, T, counts, cfg.Smoothing, cfg.RareP).Avg, 6))
		}
		out = append(out, Model{Schema: ModelSchema, AgentID: a, CreatedAt: ISO(&now), Window: window, Sessions: len(seqs),
			StateBy: cfg.StateBy, T: T, Counts: counts, BaselineAvgLogP: avgs,
			Note: "Approve and version baseline changes like a deploy (slide 21)."})
	}
	return map[string][]Model{"models": out}
}
