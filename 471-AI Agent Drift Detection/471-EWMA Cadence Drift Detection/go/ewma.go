// EWMA cadence drift (slides 32-33, 40). Go port of ewma_drift.py; tools/parity_check.py
// compares the two implementations.
package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

const (
	Version            = "1.0.0"
	ResultsSchema      = "ewma-drift-results-v1"
	DefaultAlpha       = 0.3
	DefaultL           = 3.0
	DefaultPersist     = 5
	DefaultInterval    = 60
	DefaultSigmaFloor  = 1.0
	DefaultMinBaseline = 30
)

func r4(x float64) float64 { return math.Floor(x*10000+0.5+1e-9) / 10000 }

func Mean(xs []float64) float64 {
	s := 0.0
	for _, x := range xs {
		s += x
	}
	return s / float64(len(xs))
}

func Stdev(xs []float64) float64 {
	if len(xs) < 2 {
		return 0
	}
	m, s := Mean(xs), 0.0
	for _, x := range xs {
		s += (x - m) * (x - m)
	}
	return math.Sqrt(s / float64(len(xs)-1))
}

func Median(xs []float64) float64 {
	s := append([]float64{}, xs...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

// EWMA: EWMA_t = α·X_t + (1 − α)·EWMA_{t−1}, seeded with the baseline mean.
func EWMA(values []float64, alpha, start float64) []float64 {
	out, prev := make([]float64, len(values)), start
	for i, x := range values {
		prev = alpha*x + (1-alpha)*prev
		out[i] = prev
	}
	return out
}

func ControlHalfWidth(sigma, alpha, L float64, t int) float64 {
	return L * sigma * math.Sqrt(alpha/(2-alpha)*(1-math.Pow(1-alpha, float64(2*t))))
}

func Runs(flags []bool) [][2]int {
	var out [][2]int
	start := -1
	for i := 0; i <= len(flags); i++ {
		f := i < len(flags) && flags[i]
		if f && start < 0 {
			start = i
		} else if !f && start >= 0 {
			out = append(out, [2]int{start, i - 1})
			start = -1
		}
	}
	return out
}

func bucketOf(t time.Time, iv int) int64 { return t.Unix() / int64(iv) * int64(iv) }

func fmtTS(epoch int64) string { return time.Unix(epoch, 0).UTC().Format("2006-01-02T15:04:05Z") }

func Series(events []Event, metric string, iv int, start, end int64) []float64 {
	if end <= start {
		return []float64{}
	}
	vals := map[int64]float64{}
	sess := map[int64]map[string]bool{}
	for _, e := range events {
		if e.Timestamp == nil {
			continue
		}
		b := bucketOf(*e.Timestamp, iv)
		if b < start || b >= end {
			continue
		}
		switch metric {
		case "events":
			vals[b]++
		case "sessions":
			if sess[b] == nil {
				sess[b] = map[string]bool{}
			}
			id := e.SessionID
			if id == "" {
				id = fmt.Sprintf("%s:%d", e.AgentID, b)
			}
			sess[b][id] = true
		case "errors":
			if e.Status == "error" {
				vals[b]++
			}
		case "denied":
			if e.Status == "denied" {
				vals[b]++
			}
		}
	}
	var out []float64
	for b := start; b < end; b += int64(iv) {
		if metric == "sessions" {
			out = append(out, float64(len(sess[b])))
		} else {
			out = append(out, vals[b])
		}
	}
	return out
}

type Config struct {
	Split, BaselineStart, BaselineEnd, CurrentStart, CurrentEnd *time.Time
	Metric                                                      string
	Interval, Persist, MinBaseline                              int
	Alpha, L, SigmaFloor                                        float64
	Robust                                                      bool
	BaselineMean, BaselineSigma, UCL, LCL                       *float64
}

func DefaultConfig() Config {
	return Config{Metric: "events", Interval: DefaultInterval, Persist: DefaultPersist, MinBaseline: DefaultMinBaseline,
		Alpha: DefaultAlpha, L: DefaultL, SigmaFloor: DefaultSigmaFloor}
}

func windowBounds(base, cur []Event, cfg Config) (int64, int64, int64, int64) {
	iv := cfg.Interval
	var bd, cd []int64
	for _, e := range base {
		if e.Timestamp != nil {
			bd = append(bd, bucketOf(*e.Timestamp, iv))
		}
	}
	for _, e := range cur {
		if e.Timestamp != nil {
			cd = append(cd, bucketOf(*e.Timestamp, iv))
		}
	}
	minmax := func(xs []int64) (int64, int64) {
		lo, hi := xs[0], xs[0]
		for _, x := range xs {
			if x < lo {
				lo = x
			}
			if x > hi {
				hi = x
			}
		}
		return lo, hi
	}
	var splitB *int64
	if cfg.Split != nil {
		v := bucketOf(*cfg.Split, iv)
		splitB = &v
	}
	var b0, b1, c0, c1 int64
	switch {
	case cfg.BaselineStart != nil:
		b0 = bucketOf(*cfg.BaselineStart, iv)
	case len(bd) > 0:
		b0, _ = minmax(bd)
	}
	switch {
	case cfg.BaselineEnd != nil:
		b1 = bucketOf(*cfg.BaselineEnd, iv)
	case splitB != nil:
		b1 = *splitB
	case len(bd) > 0:
		_, hi := minmax(bd)
		b1 = hi + int64(iv)
	}
	switch {
	case cfg.CurrentStart != nil:
		c0 = bucketOf(*cfg.CurrentStart, iv)
	case splitB != nil:
		c0 = *splitB
	case len(cd) > 0:
		c0, _ = minmax(cd)
	}
	switch {
	case cfg.CurrentEnd != nil:
		c1 = bucketOf(*cfg.CurrentEnd, iv)
	case len(cd) > 0:
		_, hi := minmax(cd)
		c1 = hi + int64(iv)
	default:
		c1 = c0
	}
	if len(bd) == 0 && cfg.BaselineStart == nil {
		b0, b1 = 0, 0
	}
	return b0, b1, c0, c1
}

type Baseline struct {
	Mean        float64 `json:"mean"`
	Sigma       float64 `json:"sigma"`
	SigmaSource string  `json:"sigma_source"`
	MeanSource  string  `json:"mean_source"`
	SteadyUCL   float64 `json:"steady_ucl"`
	SteadyLCL   float64 `json:"steady_lcl"`
	sigmaRaw    float64
	floored     bool
}

func baselineStats(xs []float64, cfg Config) Baseline {
	var b Baseline
	switch {
	case cfg.BaselineMean != nil:
		b.Mean, b.MeanSource = *cfg.BaselineMean, "fixed"
	case cfg.Robust:
		b.Mean, b.MeanSource = Median(xs), "median"
	default:
		b.Mean, b.MeanSource = Mean(xs), "mean"
	}
	var sigma float64
	switch {
	case cfg.BaselineSigma != nil:
		sigma, b.SigmaSource = *cfg.BaselineSigma, "fixed"
	case cfg.UCL != nil:
		sigma, b.SigmaSource = (*cfg.UCL-b.Mean)/(cfg.L*math.Sqrt(cfg.Alpha/(2-cfg.Alpha))), "derived-from-ucl"
	case cfg.Robust:
		med := Median(xs)
		dev := make([]float64, len(xs))
		for i, x := range xs {
			dev[i] = math.Abs(x - med)
		}
		sigma, b.SigmaSource = 1.4826*Median(dev), "1.4826*MAD"
	default:
		sigma, b.SigmaSource = Stdev(xs), "sample-stdev"
	}
	b.sigmaRaw = sigma
	b.floored = sigma < cfg.SigmaFloor && cfg.BaselineSigma == nil && cfg.UCL == nil
	b.Sigma = sigma
	if b.floored {
		b.Sigma = cfg.SigmaFloor
	}
	return b
}

type Point struct {
	T    string  `json:"t"`
	X    float64 `json:"x"`
	EWMA float64 `json:"ewma"`
	UCL  float64 `json:"ucl"`
	LCL  float64 `json:"lcl"`
}

type Run struct {
	Kind      string  `json:"kind"`
	Start     string  `json:"start"`
	End       string  `json:"end"`
	Intervals int     `json:"intervals"`
	Minutes   float64 `json:"minutes"`
	Sustained bool    `json:"sustained"`
	AlertAt   *string `json:"alert_at"`
	Ongoing   bool    `json:"ongoing"`
	PeakEWMA  float64 `json:"peak_ewma"`
	s, e      int
}

type Alert struct {
	Run
	FirstDetected      string   `json:"first_detected"`
	DurationMinutes    float64  `json:"duration_minutes"`
	EWMAAtEnd          float64  `json:"ewma_at_end"`
	UCLAtEnd           float64  `json:"ucl_at_end"`
	XAtEnd             float64  `json:"x_at_end"`
	Deviation          float64  `json:"deviation"`
	BeyondLimitBy      float64  `json:"beyond_limit_by"`
	DeviationSigma     *float64 `json:"deviation_sigma"`
	DeviationSigmaEWMA *float64 `json:"deviation_sigma_ewma"`
	EventsInWindow     int      `json:"events_in_window"`
}

type AgentResult struct {
	AgentID            string         `json:"agent_id"`
	Sources            []string       `json:"sources"`
	Window             map[string]any `json:"window"`
	Metric             string         `json:"metric"`
	IntervalSeconds    int            `json:"interval_seconds"`
	BaselineIntervals  int            `json:"baseline_intervals"`
	CurrentIntervals   int            `json:"current_intervals"`
	BaselineEvents     int            `json:"baseline_events"`
	CurrentEvents      int            `json:"current_events"`
	Notes              []string       `json:"notes"`
	Level              string         `json:"level"`
	Verdict            string         `json:"verdict"`
	Rationale          string         `json:"rationale"`
	LowSample          bool           `json:"low_sample"`
	Baseline           *Baseline      `json:"baseline"`
	CurrentMean        float64        `json:"current_mean"`
	PeakX              float64        `json:"peak_x"`
	Series             []Point        `json:"series"`
	Runs               []Run          `json:"runs"`
	Alert              *Alert         `json:"alert"`
	BehaviourTags      []string       `json:"behaviour_tags"`
	ObservedTechniques []string       `json:"observed_techniques"`
	Sightings          []Hit          `json:"sightings"`
	ThreatActors       []ThreatActor  `json:"possible_threat_actors"`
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

func AgentText(agentID string, events []Event) string {
	seen := map[string]bool{}
	parts := []string{agentID}
	for _, e := range events {
		s := e.Tool + " " + e.Detail
		if !seen[s] {
			seen[s] = true
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " ")
}

func orEmptyHits(h []Hit) []Hit {
	if h == nil {
		return []Hit{}
	}
	return h
}

func orEmptyActors(a []ThreatActor) []ThreatActor {
	if a == nil {
		return []ThreatActor{}
	}
	return a
}

func AnalyzeAgent(agentID string, events []Event, cfg Config, s Sightings) AgentResult {
	baseEv, curEv, window := SplitByTime(events, cfg.Split, cfg.BaselineStart, cfg.BaselineEnd, cfg.CurrentStart, cfg.CurrentEnd)
	b0, b1, c0, c1 := windowBounds(baseEv, curEv, cfg)
	xb := Series(baseEv, cfg.Metric, cfg.Interval, b0, b1)
	xc := Series(curEv, cfg.Metric, cfg.Interval, c0, c1)
	srcs := map[string]bool{}
	for _, e := range events {
		srcs[e.Source] = true
	}
	r := AgentResult{AgentID: agentID, Sources: sortedKeys(srcs), Window: window, Metric: cfg.Metric, IntervalSeconds: cfg.Interval,
		BaselineIntervals: len(xb), CurrentIntervals: len(xc), BaselineEvents: len(baseEv), CurrentEvents: len(curEv),
		Notes: []string{}, Series: []Point{}, Runs: []Run{}, BehaviourTags: []string{}, ObservedTechniques: []string{},
		Sightings: []Hit{}, ThreatActors: []ThreatActor{}}
	undated := 0
	for _, e := range curEv {
		if e.Timestamp == nil {
			undated++
		}
	}
	if undated > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d undated event(s) (for example MCPRecon frames without --mcprecon-time) "+
			"cannot be placed on the timeline and were not counted.", undated))
	}
	haveFixed := cfg.BaselineMean != nil && (cfg.BaselineSigma != nil || cfg.UCL != nil)
	if (len(xb) < 2 && !haveFixed) || len(xc) == 0 {
		hits := MatchSightings(map[string]string{"agent": AgentText(agentID, curEv)}, s, nil)
		r.Level, r.Rationale = "insufficient-data", "Need at least two baseline intervals (or --baseline-mean with --baseline-sigma/--ucl) and one current interval."
		r.Verdict = "NO-BASELINE"
		if len(xc) == 0 && len(xb) > 0 {
			r.Verdict = "NO-CURRENT"
		}
		r.Sightings = orEmptyHits(hits)
		if len(hits) > 0 {
			r.ThreatActors = orEmptyActors(RankThreatActors(hits, []string{}, s, 3))
		}
		return r
	}
	var st Baseline
	if len(xb) > 0 {
		st = baselineStats(xb, cfg)
	} else {
		st = baselineStats([]float64{*cfg.BaselineMean}, cfg)
	}
	mu, sigma := st.Mean, st.Sigma
	z := EWMA(xc, cfg.Alpha, mu)
	ucl, lcl := make([]float64, len(xc)), make([]float64, len(xc))
	for t := 1; t <= len(xc); t++ {
		hw := ControlHalfWidth(sigma, cfg.Alpha, cfg.L, t)
		if cfg.UCL != nil {
			ucl[t-1] = *cfg.UCL
		} else {
			ucl[t-1] = mu + hw
		}
		if cfg.LCL != nil {
			lcl[t-1] = *cfg.LCL
		} else {
			lcl[t-1] = math.Max(0, mu-hw)
		}
	}
	pts := make([]Point, len(xc))
	for i, x := range xc {
		pts[i] = Point{fmtTS(c0 + int64(i*cfg.Interval)), r4(x), r4(z[i]), r4(ucl[i]), r4(lcl[i])}
	}
	r.Series = pts
	var all []Run
	for _, kind := range []string{"high", "low"} {
		flags := make([]bool, len(z))
		for i := range z {
			if kind == "high" {
				flags[i] = z[i] > ucl[i]
			} else {
				flags[i] = z[i] < lcl[i]
			}
		}
		for _, se := range Runs(flags) {
			s0, e0 := se[0], se[1]
			n := e0 - s0 + 1
			peak := z[s0]
			for _, v := range z[s0 : e0+1] {
				if (kind == "high" && v > peak) || (kind == "low" && v < peak) {
					peak = v
				}
			}
			run := Run{Kind: kind, Start: pts[s0].T, End: pts[e0].T, Intervals: n, Minutes: r4(float64(n*cfg.Interval) / 60),
				Sustained: n >= cfg.Persist, Ongoing: e0 == len(z)-1, PeakEWMA: r4(peak), s: s0, e: e0}
			if n >= cfg.Persist {
				a := pts[s0+cfg.Persist-1].T
				run.AlertAt = &a
			}
			all = append(all, run)
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].s != all[j].s {
			return all[i].s < all[j].s
		}
		return all[i].Kind < all[j].Kind
	})
	var high, low []Run
	for _, x := range all {
		if x.Sustained && x.Kind == "high" {
			high = append(high, x)
		}
		if x.Sustained && x.Kind == "low" {
			low = append(low, x)
		}
	}
	level := "stable"
	var primary *Run
	if len(high) > 0 {
		level, primary = "significant", &high[0]
	} else if len(low) > 0 {
		level, primary = "moderate", &low[0]
	}
	winEv := curEv
	if primary != nil {
		lo, hi := ParseTS(primary.Start), ParseTS(primary.End).Add(time.Duration(cfg.Interval)*time.Second)
		winEv = nil
		for _, e := range curEv {
			if e.Timestamp != nil && !e.Timestamp.Before(*lo) && e.Timestamp.Before(hi) {
				winEv = append(winEv, e)
			}
		}
	}
	text := AgentText(agentID, winEv)
	tags := []string{}
	if level != "stable" {
		if len(high) > 0 {
			tags = append(tags, "burst")
		}
		for _, t := range BehaviourTags(text) {
			if t != "burst" {
				tags = append(tags, t)
			}
		}
	}
	hits := MatchSightings(map[string]string{"agent": text}, s, tags)
	observed := TechniquesFromText(text)
	r.LowSample = len(xb) < cfg.MinBaseline && !haveFixed
	r.Verdict, r.Rationale = GenericVerdict(level, hits, r.LowSample, "EWMA cadence")
	briefHigh := 0
	for _, x := range all {
		if x.Kind == "high" {
			briefHigh++
		}
	}
	if level == "stable" && briefHigh > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("%d brief crossing(s) above the UCL shorter than %d intervals: treated as normal variation (slide 32).", briefHigh, cfg.Persist))
	}
	if st.floored {
		r.Notes = append(r.Notes, fmt.Sprintf("Baseline sigma %s was raised to the floor %v.", pyFloat(r4(st.sigmaRaw)), pyFloat(cfg.SigmaFloor)))
	}
	if primary != nil {
		e := primary.e
		limit := ucl[e]
		if primary.Kind != "high" {
			limit = lcl[e]
		}
		al := &Alert{Run: *primary, FirstDetected: primary.Start, DurationMinutes: primary.Minutes, EWMAAtEnd: r4(z[e]),
			UCLAtEnd: r4(ucl[e]), XAtEnd: r4(xc[e]), Deviation: r4(z[e] - mu), BeyondLimitBy: r4(z[e] - limit), EventsInWindow: len(winEv)}
		if sigma > 0 {
			d := r4((z[e] - mu) / sigma)
			de := r4((z[e] - mu) / (sigma * math.Sqrt(cfg.Alpha/(2-cfg.Alpha))))
			al.DeviationSigma, al.DeviationSigmaEWMA = &d, &de
		}
		r.Alert = al
	}
	steady := cfg.L * sigma * math.Sqrt(cfg.Alpha/(2-cfg.Alpha))
	st.SteadyUCL, st.SteadyLCL = r4(mu+steady), r4(math.Max(0, mu-steady))
	if cfg.UCL != nil {
		st.SteadyUCL = r4(*cfg.UCL)
	}
	if cfg.LCL != nil {
		st.SteadyLCL = r4(*cfg.LCL)
	}
	st.Mean, st.Sigma = r4(mu), r4(sigma)
	r.Level, r.Baseline = level, &st
	r.CurrentMean = r4(Mean(xc))
	peak := xc[0]
	for _, x := range xc {
		if x > peak {
			peak = x
		}
	}
	r.PeakX = r4(peak)
	if all != nil {
		r.Runs = all
	}
	r.BehaviourTags, r.ObservedTechniques, r.Sightings = tags, observed, orEmptyHits(hits)
	if level != "stable" || len(hits) > 0 {
		r.ThreatActors = orEmptyActors(RankThreatActors(hits, observed, s, 3))
	}
	return r
}

// pyFloat prints a float the way Python's str() does for simple values (1.0, not 1).
func pyFloat(f float64) string {
	if f == math.Trunc(f) {
		return fmt.Sprintf("%.1f", f)
	}
	return fmt.Sprintf("%v", f)
}

func RunAnalysis(events []Event, cfg Config, s Sightings, now time.Time) Results {
	by := map[string][]Event{}
	for _, e := range events {
		by[e.AgentID] = append(by[e.AgentID], e)
	}
	ids := make([]string, 0, len(by))
	for k := range by {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	var agents []AgentResult
	for _, id := range ids {
		agents = append(agents, AnalyzeAgent(id, by[id], cfg, s))
	}
	iv := func(a AgentResult) int {
		if a.Alert == nil {
			return 0
		}
		return a.Alert.Intervals
	}
	rank := func(v string) int {
		if o, ok := VerdictOrder[v]; ok {
			return o
		}
		return 9
	}
	sort.SliceStable(agents, func(i, j int) bool {
		if rank(agents[i].Verdict) != rank(agents[j].Verdict) {
			return rank(agents[i].Verdict) < rank(agents[j].Verdict)
		}
		if iv(agents[i]) != iv(agents[j]) {
			return iv(agents[i]) > iv(agents[j])
		}
		return agents[i].AgentID < agents[j].AgentID
	})
	summary := map[string]int{}
	for _, a := range agents {
		summary[a.Verdict]++
	}
	return Results{Schema: ResultsSchema, Tool: "471 EWMA Cadence Drift Detection (go)", Version: Version,
		GeneratedAt: now.UTC().Format("2006-01-02T15:04:05Z"),
		Formula:     "EWMA_t = α·X_t + (1−α)·EWMA_{t−1}; UCL_t = μ0 + L·σ·sqrt(α/(2−α)·(1−(1−α)^(2t)))",
		Parameters: map[string]any{"alpha": cfg.Alpha, "L": cfg.L, "persist": cfg.Persist, "interval_seconds": cfg.Interval,
			"metric": cfg.Metric, "robust": cfg.Robust, "sigma_floor": cfg.SigmaFloor},
		EventCount: len(events), AgentCount: len(agents), Summary: summary, Agents: agents, Credits: Credits}
}
