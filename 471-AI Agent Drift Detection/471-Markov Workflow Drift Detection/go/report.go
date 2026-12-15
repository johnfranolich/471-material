package main

import (
	"fmt"
	"html"
	"strings"
)

func topActor(a AgentResult) string {
	if len(a.ThreatActors) == 0 {
		return "-"
	}
	return a.ThreatActors[0].Actor + " (" + a.ThreatActors[0].Confidence + ")"
}

func worstText(a AgentResult) string {
	if a.WorstAvgLogP == nil {
		return "n/a"
	}
	return fmt.Sprint(*a.WorstAvgLogP)
}

// RenderMarkdown mirrors markov_drift.render_markdown.
func RenderMarkdown(r Results) string {
	L := []string{"# Markov Workflow Drift Report", "",
		fmt.Sprintf("Generated %s by %s %s. %d events across %d agent(s).", r.GeneratedAt, r.Tool, r.Version, r.EventCount, r.AgentCount), "",
		fmt.Sprintf("Formula: `%s`. Smoothing %g; rare step p < %g; threshold median - %g x 1.4826 x MAD of baseline per-step log-likelihood.",
			r.Formula, r.Parameters["smoothing"], r.Parameters["rare_p"], r.Parameters["mad_k"]), "",
		"| Agent | Verdict | Model | Baseline sessions | Current sessions | Flagged | Worst avg log p | Top possible actor |",
		"| --- | --- | --- | ---: | ---: | ---: | ---: | --- |"}
	for _, a := range r.Agents {
		L = append(L, fmt.Sprintf("| `%s` | **%s** | %s | %d | %d | %d | %s | %s |", a.AgentID, a.Verdict, a.ModelSource,
			a.BaselineSessions, a.CurrentSessions, a.FlaggedSessions, worstText(a), topActor(a)))
	}
	for _, a := range r.Agents {
		L = append(L, "", "## "+a.AgentID, "", fmt.Sprintf("**%s**: %s", a.Verdict, a.Rationale), "")
		if a.Threshold != nil {
			L = append(L, fmt.Sprintf("Baseline per-step log p: median %v, MAD %v, alert below %v.", a.Threshold.Median, a.Threshold.MAD, a.Threshold.Threshold))
		}
		if len(a.Sessions) > 0 {
			L = append(L, "", "| Session | Start | Steps | log P(s) | Avg log p | Chain P | Flag | Path |",
				"| --- | --- | ---: | ---: | ---: | ---: | --- | --- |")
			for i, s := range a.Sessions {
				if i == 8 {
					break
				}
				L = append(L, fmt.Sprintf("| `%s` | %s | %d | %.4f | %.4f | %.3g | %s | %s |", s.SessionID, s.Start, len(s.Path)-1,
					s.LogLikelihood, s.AvgLogP, s.ChainProbability, s.Flag, strings.Join(s.Path, " → ")))
			}
			w := a.Sessions[0]
			if len(w.RareSteps) > 0 {
				L = append(L, "", fmt.Sprintf("Rarest steps in `%s`:", w.SessionID), "")
				for _, x := range w.RareSteps {
					n := ""
					if x.Novel {
						n = " (never seen in baseline)"
					}
					L = append(L, fmt.Sprintf("- %s → %s: p = %.3g%s", x.From, x.To, x.P, n))
				}
			}
			if len(a.ObservedTechniques) > 0 {
				L = append(L, "\nATT&CK techniques implied by flagged sessions: "+strings.Join(a.ObservedTechniques, ", ")+".")
			}
		}
		L = append(L, MarkdownIntel(a.Sightings, a.ThreatActors)...)
		for _, n := range a.Notes {
			L = append(L, "- Note: "+n)
		}
	}
	L = append(L, MarkdownCredits()...)
	return strings.Join(L, "\n") + "\n"
}

// RenderHTML mirrors markov_drift.render_html.
func RenderHTML(r Results) string {
	e := html.EscapeString
	P := []string{HTMLHead("Markov Workflow Drift Report"), "<h1>Markov Workflow Drift Report</h1>",
		fmt.Sprintf("<p class='muted'>Generated %s by %s %s. %d events, %d agent(s). Formula <code>%s</code>.</p>",
			e(r.GeneratedAt), e(r.Tool), e(r.Version), r.EventCount, r.AgentCount, e(r.Formula)),
		"<table><tr><th>Agent</th><th>Verdict</th><th>Model</th><th>Baseline sessions</th><th>Current sessions</th><th>Flagged</th><th>Worst avg log p</th><th>Top possible actor</th></tr>"}
	for _, a := range r.Agents {
		c := VerdictColors[a.Verdict]
		if c == "" {
			c = "#334155"
		}
		P = append(P, fmt.Sprintf("<tr><td><code>%s</code></td><td><span class='v' style='background:%s'>%s</span></td><td>%s</td><td class='n'>%d</td><td class='n'>%d</td><td class='n'>%d</td><td class='n'>%s</td><td>%s</td></tr>",
			e(a.AgentID), c, e(a.Verdict), e(a.ModelSource), a.BaselineSessions, a.CurrentSessions, a.FlaggedSessions, worstText(a), e(topActor(a))))
	}
	P = append(P, "</table>")
	for _, a := range r.Agents {
		P = append(P, fmt.Sprintf("<h2>%s</h2><p><strong>%s</strong>: %s</p>", e(a.AgentID), e(a.Verdict), e(a.Rationale)))
		if a.Threshold != nil {
			P = append(P, fmt.Sprintf("<p class='muted'>Baseline per-step log p: median %v, MAD %v, alert below %v.</p>", a.Threshold.Median, a.Threshold.MAD, a.Threshold.Threshold))
		}
		if len(a.Sessions) > 0 {
			P = append(P, "<table><tr><th>Session</th><th>Steps</th><th>log P(s)</th><th>Avg log p</th><th>Chain P</th><th>Flag</th><th>Path</th></tr>")
			for i, s := range a.Sessions {
				if i == 8 {
					break
				}
				P = append(P, fmt.Sprintf("<tr><td><code>%s</code></td><td class='n'>%d</td><td class='n'>%.4f</td><td class='n'>%.4f</td><td class='n'>%.3g</td><td>%s</td><td>%s</td></tr>",
					e(s.SessionID), len(s.Path)-1, s.LogLikelihood, s.AvgLogP, s.ChainProbability, e(s.Flag), e(strings.Join(s.Path, " → "))))
			}
			P = append(P, "</table>")
			w := a.Sessions[0]
			if len(w.RareSteps) > 0 {
				P = append(P, fmt.Sprintf("<p>Rarest steps in <code>%s</code>:</p><ul>", e(w.SessionID)))
				for _, x := range w.RareSteps {
					n := ""
					if x.Novel {
						n = " (never seen in baseline)"
					}
					P = append(P, fmt.Sprintf("<li>%s → %s: p = %.3g%s</li>", e(x.From), e(x.To), x.P, n))
				}
				P = append(P, "</ul>")
			}
		}
		P = append(P, HTMLIntel(a.Sightings, a.ThreatActors)...)
		if len(a.Notes) > 0 {
			var b strings.Builder
			for _, n := range a.Notes {
				b.WriteString("<li>" + e(n) + "</li>")
			}
			P = append(P, "<ul>"+b.String()+"</ul>")
		}
	}
	P = append(P, HTMLCredits())
	return strings.Join(P, "\n") + "\n"
}
