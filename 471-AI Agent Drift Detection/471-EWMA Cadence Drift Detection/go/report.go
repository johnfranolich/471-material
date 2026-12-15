package main

import (
	"fmt"
	"html"
	"math"
	"strings"
)

func unitLabel(r Results) string {
	iv := r.Parameters["interval_seconds"].(int)
	per := map[int]string{60: "min", 300: "5 min", 3600: "hour", 86400: "day"}[iv]
	if per == "" {
		per = fmt.Sprintf("%ds", iv)
	}
	return fmt.Sprintf("%v/%s", r.Parameters["metric"], per)
}

func topActor(a AgentResult) string {
	if len(a.ThreatActors) == 0 {
		return "-"
	}
	return a.ThreatActors[0].Actor + " (" + a.ThreatActors[0].Confidence + ")"
}

func num(f float64) string {
	if f == math.Trunc(f) {
		return fmt.Sprintf("%.1f", f)
	}
	return fmt.Sprintf("%v", f)
}

func optF(p *float64) string {
	if p == nil {
		return "None"
	}
	return num(*p)
}

func signed(f float64) string {
	if f >= 0 {
		return "+" + num(f)
	}
	return num(f)
}

func summaryCells(a AgentResult) (string, string, string, string, string) {
	mu, ucl, ew, first, dur := "-", "-", "-", "-", "-"
	if a.Baseline != nil {
		mu, ucl = num(a.Baseline.Mean), num(a.Baseline.SteadyUCL)
	}
	if a.Alert != nil {
		ew, first, dur = num(a.Alert.EWMAAtEnd), a.Alert.FirstDetected, num(a.Alert.DurationMinutes)
	}
	return mu, ucl, ew, first, dur
}

func RenderMarkdown(r Results) string {
	p := r.Parameters
	L := []string{"# EWMA Cadence Drift Report", "",
		fmt.Sprintf("Generated %s by %s %s. %d events across %d agent(s). Metric: %s.", r.GeneratedAt, r.Tool, r.Version, r.EventCount, r.AgentCount, unitLabel(r)), "",
		fmt.Sprintf("Formula: `%s` with α = %v, L = %s; alert when the EWMA stays outside the band for at least %v consecutive intervals.",
			r.Formula, p["alpha"], num(p["L"].(float64)), p["persist"]), "",
		"| Agent | Verdict | Baseline μ0 | UCL | EWMA at end | First detected | Duration (min) | Top possible actor |",
		"| --- | --- | ---: | ---: | ---: | --- | ---: | --- |"}
	for _, a := range r.Agents {
		mu, ucl, ew, first, dur := summaryCells(a)
		L = append(L, fmt.Sprintf("| `%s` | **%s** | %s | %s | %s | %s | %s | %s |", a.AgentID, a.Verdict, mu, ucl, ew, first, dur, topActor(a)))
	}
	for _, a := range r.Agents {
		L = append(L, "", "## "+a.AgentID, "", fmt.Sprintf("**%s**: %s", a.Verdict, a.Rationale), "")
		if b := a.Baseline; b != nil {
			L = append(L, fmt.Sprintf("Baseline μ0 %s (%s), σ %s (%s), steady-state UCL %s / LCL %s. %d baseline and %d current intervals; current mean %s, peak %s.",
				num(b.Mean), b.MeanSource, num(b.Sigma), b.SigmaSource, num(b.SteadyUCL), num(b.SteadyLCL), a.BaselineIntervals, a.CurrentIntervals, num(a.CurrentMean), num(a.PeakX)))
		}
		if al := a.Alert; al != nil {
			ongoing := ""
			if al.Ongoing {
				ongoing = " (ongoing)"
			}
			limit := "LCL"
			if al.Kind == "high" {
				limit = num(al.UCLAtEnd)
			}
			L = append(L, "", fmt.Sprintf("- Alert (%s): first above the band %s, alert raised %s after %v intervals, %s minutes%s.",
				al.Kind, al.FirstDetected, *al.AlertAt, p["persist"], num(al.DurationMinutes), ongoing),
				fmt.Sprintf("- EWMA at the end of the run %s vs limit %s: %s beyond the limit, %s from μ0 (%sσ of X, %sσ of the EWMA).",
					num(al.EWMAAtEnd), limit, signed(al.BeyondLimitBy), signed(al.Deviation), optF(al.DeviationSigma), optF(al.DeviationSigmaEWMA)))
		}
		if len(a.Runs) > 0 {
			L = append(L, "", "| Run | Start | End | Intervals | Sustained | Peak EWMA |", "| --- | --- | --- | ---: | --- | ---: |")
			for i, x := range a.Runs {
				if i == 10 {
					break
				}
				s := "brief"
				if x.Sustained {
					s = "yes"
				}
				L = append(L, fmt.Sprintf("| %s | %s | %s | %d | %s | %s |", x.Kind, x.Start, x.End, x.Intervals, s, num(x.PeakEWMA)))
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

func svgChart(a AgentResult) string {
	pts := a.Series
	if len(pts) < 2 {
		return ""
	}
	w, h := 900.0, 240.0
	top := 0.0
	for _, p := range pts {
		top = math.Max(top, math.Max(p.X, math.Max(p.EWMA, p.UCL)))
	}
	top *= 1.1
	if top == 0 {
		top = 1
	}
	n := float64(len(pts) - 1)
	line := func(get func(Point) float64, color, dash string) string {
		var c []string
		for i, p := range pts {
			c = append(c, fmt.Sprintf("%.1f,%.1f", 40+float64(i)*(w-50)/n, h-20-get(p)/top*(h-30)))
		}
		d := ""
		if dash != "" {
			d = fmt.Sprintf(" stroke-dasharray='%s'", dash)
		}
		return fmt.Sprintf("<polyline fill='none' stroke='%s' stroke-width='1.5'%s points='%s'/>", color, d, strings.Join(c, " "))
	}
	band := ""
	if a.Alert != nil {
		idx := map[string]int{}
		for i, p := range pts {
			idx[p.T] = i
		}
		x0 := 40 + float64(idx[a.Alert.Start])*(w-50)/n
		x1 := 40 + float64(idx[a.Alert.End])*(w-50)/n
		band = fmt.Sprintf("<rect x='%.1f' y='10' width='%.1f' height='%.0f' fill='#fee2e2'/>", x0, math.Max(x1-x0, 1), h-30)
	}
	return fmt.Sprintf("<svg viewBox='0 0 %.0f %.0f' width='100%%' role='img' aria-label='EWMA chart for %s'><rect width='%.0f' height='%.0f' fill='#ffffff'/>%s"+
		"<line x1='40' y1='%.0f' x2='%.0f' y2='%.0f' stroke='#94a3b8'/>%s%s%s%s"+
		"<text x='40' y='%.0f' font-size='11' fill='#475569'>%s</text><text x='%.0f' y='%.0f' font-size='11' fill='#475569' text-anchor='end'>%s</text>"+
		"<text x='4' y='16' font-size='11' fill='#475569'>%.0f</text></svg>"+
		"<p class='muted'>Grey dashed: raw X<sub>t</sub>. Navy: EWMA. Red dashed: UCL. Blue dashed: LCL. Shaded: primary alert run.</p>",
		w, h, html.EscapeString(a.AgentID), w, h, band, h-20, w-10, h-20,
		line(func(p Point) float64 { return p.X }, "#94a3b8", "3,3"), line(func(p Point) float64 { return p.UCL }, "#dc2626", "6,4"),
		line(func(p Point) float64 { return p.LCL }, "#2563eb", "6,4"), line(func(p Point) float64 { return p.EWMA }, "#1e3a8a", ""),
		h-4, html.EscapeString(pts[0].T), w-10, h-4, html.EscapeString(pts[len(pts)-1].T), top)
}

func RenderHTML(r Results) string {
	esc := html.EscapeString
	p := r.Parameters
	var b strings.Builder
	b.WriteString(HTMLHead("EWMA Cadence Drift Report") + "\n<h1>EWMA Cadence Drift Report</h1>\n")
	b.WriteString(fmt.Sprintf("<p class='muted'>Generated %s by %s %s. %d events, %d agent(s). Metric %s. Formula <code>%s</code>, α = %v, L = %s, persistence %v intervals.</p>\n",
		esc(r.GeneratedAt), esc(r.Tool), esc(r.Version), r.EventCount, r.AgentCount, esc(unitLabel(r)), esc(r.Formula), p["alpha"], num(p["L"].(float64)), p["persist"]))
	b.WriteString("<table><tr><th>Agent</th><th>Verdict</th><th>Baseline μ0</th><th>UCL</th><th>EWMA at end</th><th>First detected</th><th>Duration (min)</th><th>Top possible actor</th></tr>\n")
	for _, a := range r.Agents {
		mu, ucl, ew, first, dur := summaryCells(a)
		c := VerdictColors[a.Verdict]
		if c == "" {
			c = "#334155"
		}
		b.WriteString(fmt.Sprintf("<tr><td><code>%s</code></td><td><span class='v' style='background:%s'>%s</span></td><td class='n'>%s</td><td class='n'>%s</td>"+
			"<td class='n'>%s</td><td>%s</td><td class='n'>%s</td><td>%s</td></tr>\n", esc(a.AgentID), c, esc(a.Verdict), mu, ucl, ew, esc(first), dur, esc(topActor(a))))
	}
	b.WriteString("</table>\n")
	for _, a := range r.Agents {
		b.WriteString(fmt.Sprintf("<h2>%s</h2><p><strong>%s</strong>: %s</p>\n", esc(a.AgentID), esc(a.Verdict), esc(a.Rationale)))
		if bl := a.Baseline; bl != nil {
			b.WriteString(fmt.Sprintf("<p class='muted'>Baseline μ0 %s (%s), σ %s (%s), steady-state UCL %s / LCL %s.</p>\n",
				num(bl.Mean), esc(bl.MeanSource), num(bl.Sigma), esc(bl.SigmaSource), num(bl.SteadyUCL), num(bl.SteadyLCL)))
		}
		b.WriteString(svgChart(a) + "\n")
		if al := a.Alert; al != nil {
			ongoing := ""
			if al.Ongoing {
				ongoing = " (ongoing)"
			}
			b.WriteString(fmt.Sprintf("<p>Alert (%s): first above the band %s, raised %s, %s minutes%s. EWMA at end of run %s (%s from μ0, %sσ of X).</p>\n",
				esc(al.Kind), esc(al.FirstDetected), esc(*al.AlertAt), num(al.DurationMinutes), ongoing, num(al.EWMAAtEnd), signed(al.Deviation), optF(al.DeviationSigma)))
		}
		for _, x := range HTMLIntel(a.Sightings, a.ThreatActors) {
			b.WriteString(x + "\n")
		}
		if len(a.Notes) > 0 {
			b.WriteString("<ul>")
			for _, n := range a.Notes {
				b.WriteString("<li>" + esc(n) + "</li>")
			}
			b.WriteString("</ul>\n")
		}
	}
	b.WriteString(HTMLCredits() + "\n")
	return b.String()
}
