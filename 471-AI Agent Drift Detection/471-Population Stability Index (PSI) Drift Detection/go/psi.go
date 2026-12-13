// Package main implements PSI tool-usage drift detection for AI agents.
//
// PSI = sum_i (a_i - b_i) * ln(a_i / b_i), where a_i is the current proportion
// and b_i the baseline proportion of tool i (Thomas Prigg, "Agent UEBA: Applying
// Data Science to AI Security", Antisyphon Training, 2026-07-29, slides 25-26).
//
// Credits: Numbat by Perplexity AI (https://github.com/perplexityai/numbat),
// MCPRecon by BiTLab / Baggili Truth Lab, DFRWS USA 2026
// (https://github.com/BiTLab-BaggiliTruthLab/MCPRecon), and AI Offensive Tool
// Sightings (https://intel.aidefenseindepth.com/#/).
package main

import (
	"errors"
	"math"
	"sort"
)

const (
	Version          = "1.0.0"
	BaselineSchema   = "psi-tool-baseline-v1"
	ResultsSchema    = "psi-drift-results-v1"
	DefaultEpsilon   = 1e-4
	DefaultModerate  = 0.10
	DefaultSignif    = 0.25
	DefaultMinEvents = 30
)

// Bin is one tool's share of the baseline and current windows and its PSI term.
type Bin struct {
	Tool          string  `json:"tool"`
	BaselineCount int     `json:"baseline_count"`
	CurrentCount  int     `json:"current_count"`
	BaselinePct   float64 `json:"baseline_pct"`
	CurrentPct    float64 `json:"current_pct"`
	DeltaPct      float64 `json:"delta_pct"`
	Contribution  float64 `json:"contribution"`
	Status        string  `json:"status"`
}

func round(x float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return math.Round(x*p) / p
}

// Proportions converts counts to shares of the total.
func Proportions(counts map[string]int) map[string]float64 {
	total := 0
	for _, v := range counts {
		total += v
	}
	out := make(map[string]float64, len(counts))
	for k, v := range counts {
		if total > 0 {
			out[k] = float64(v) / float64(total)
		} else {
			out[k] = 0
		}
	}
	return out
}

// PSIBreakdown returns per-tool PSI terms over the union of tools, with empty
// bins floored at epsilon, sorted by contribution (largest first).
func PSIBreakdown(current, baseline map[string]int, epsilon float64) []Bin {
	aRaw, bRaw := Proportions(current), Proportions(baseline)
	tools := map[string]bool{}
	for k := range aRaw {
		tools[k] = true
	}
	for k := range bRaw {
		tools[k] = true
	}
	names := make([]string, 0, len(tools))
	for k := range tools {
		names = append(names, k)
	}
	sort.Strings(names)
	bins := make([]Bin, 0, len(names))
	for _, t := range names {
		a, b := math.Max(aRaw[t], epsilon), math.Max(bRaw[t], epsilon)
		status := "seen"
		if bRaw[t] == 0 {
			status = "new"
		} else if aRaw[t] == 0 {
			status = "vanished"
		}
		bins = append(bins, Bin{
			Tool: t, BaselineCount: baseline[t], CurrentCount: current[t],
			BaselinePct: round(bRaw[t]*100, 2), CurrentPct: round(aRaw[t]*100, 2),
			DeltaPct:     round((aRaw[t]-bRaw[t])*100, 2),
			Contribution: (a - b) * math.Log(a/b), Status: status,
		})
	}
	sort.SliceStable(bins, func(i, j int) bool {
		if bins[i].Contribution != bins[j].Contribution {
			return bins[i].Contribution > bins[j].Contribution
		}
		return bins[i].Tool < bins[j].Tool
	})
	return bins
}

// ToolUsageDrift is the slide 26 signature: current and baseline counts in, PSI out.
func ToolUsageDrift(current, baseline map[string]int, epsilon float64) (float64, error) {
	if len(current) == 0 || len(baseline) == 0 {
		return 0, errors.New("both current and baseline counts must be non-empty")
	}
	sum := 0.0
	for _, b := range PSIBreakdown(current, baseline, epsilon) {
		sum += b.Contribution
	}
	return sum, nil
}

// BandFor maps a PSI value to stable / moderate / significant.
func BandFor(psi, moderate, significant float64) string {
	switch {
	case psi > significant:
		return "significant"
	case psi >= moderate:
		return "moderate"
	default:
		return "stable"
	}
}
