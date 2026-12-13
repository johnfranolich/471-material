package main

import (
	"encoding/json"
	"fmt"
	"html"
	"strings"
)

func psiText(p *float64) string {
	if p == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.4f", *p)
}

func windowJSON(w map[string]any) string {
	b, _ := json.Marshal(w)
	return string(b)
}

// RenderMarkdown produces the same report layout as the Python tool.
func RenderMarkdown(r Results) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("# PSI Tool-Usage Drift Report\n")
	w("Generated %s by %s %s. %d events across %d agent(s).\n", r.GeneratedAt, r.Tool, r.Version, r.EventCount, r.AgentCount)
	w("Formula: `%s`. Bands: stable %s, moderate %s, significant %s.\n", r.Formula,
		r.Thresholds["stable"], r.Thresholds["moderate"], r.Thresholds["significant"])
	w("| Agent | PSI | Band | Verdict | Baseline n | Current n | Sightings hits |")
	w("| --- | ---: | --- | --- | ---: | ---: | ---: |")
	for _, a := range r.Agents {
		w("| `%s` | %s | %s | **%s** | %d | %d | %d |", a.AgentID, psiText(a.PSI), a.Band, a.Verdict,
			a.BaselineEvents, a.CurrentEvents, len(a.Sightings))
	}
	for _, a := range r.Agents {
		w("\n## %s\n", a.AgentID)
		w("**%s**: %s\n", a.Verdict, a.Rationale)
		w("Window: `%s`. Sources: %s.\n", windowJSON(a.Window), strings.Join(a.Sources, ", "))
		if len(a.Bins) > 0 {
			w("| Tool | Baseline %% | Current %% | Delta pts | PSI term | Status |")
			w("| --- | ---: | ---: | ---: | ---: | --- |")
			for _, x := range a.Bins {
				w("| `%s` | %.1f | %.1f | %+.1f | %.4f | %s |", x.Tool, x.BaselinePct, x.CurrentPct, x.DeltaPct, x.Contribution, x.Status)
			}
			w("| **Total** | | | | **%s** | |", psiText(a.PSI))
		}
		if len(a.Series) > 0 {
			w("\n| Period | Events | PSI | Band |\n| --- | ---: | ---: | --- |")
			for _, s := range a.Series {
				w("| %s | %d | %.4f | %s |", s.Period, s.Events, s.PSI, s.Band)
			}
		}
		if len(a.Sightings) > 0 {
			w("\nAI Offensive Tool Sightings matches:\n")
			for _, h := range a.Sightings {
				var vals []string
				for _, m := range h.Matches {
					vals = append(vals, fmt.Sprintf("%s=`%s` (%s)", m.Type, m.Value, m.Fidelity))
				}
				w("- `%s` matches [%s](%s): %s", h.AgentTool, h.SightingsTool, h.DashboardURL, strings.Join(vals, ", "))
			}
		}
		for _, n := range a.Notes {
			w("- Note: %s", n)
		}
	}
	w("\n## Credits\n")
	for _, c := range r.Credits {
		w("- [%s](%s)", c.Name, c.URL)
	}
	return b.String()
}

// RenderHTML produces a self-contained HTML report.
func RenderHTML(r Results) string {
	e := html.EscapeString
	colors := map[string]string{"ESCALATE": "#b91c1c", "INVESTIGATE": "#c2410c", "REVIEW": "#a16207", "WATCH": "#1d4ed8", "OK": "#15803d"}
	var b strings.Builder
	w := func(s string) { b.WriteString(s + "\n") }
	w("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
	w("<meta name='viewport' content='width=device-width, initial-scale=1'>")
	w("<title>PSI Tool-Usage Drift Report</title><style>")
	w("body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;max-width:1000px;color:#0f172a;padding:0 1rem}")
	w("h1{color:#1e3a8a}h2{color:#1e40af;border-bottom:1px solid #cbd5e1;padding-bottom:.25rem;margin-top:2rem}")
	w("table{border-collapse:collapse;width:100%;margin:.75rem 0;font-size:.9rem}")
	w("th,td{border:1px solid #cbd5e1;padding:.35rem .5rem;text-align:left}th{background:#eff6ff}")
	w("td.n{text-align:right;font-variant-numeric:tabular-nums}.v{color:#fff;padding:.1rem .45rem;border-radius:4px;font-weight:600}")
	w(".bar{display:inline-block;height:.6rem;background:#2563eb;vertical-align:middle}.bar.c{background:#dc2626}")
	w("code{background:#f1f5f9;padding:0 .2rem;border-radius:3px}.muted{color:#475569}</style></head><body>")
	w("<h1>PSI Tool-Usage Drift Report</h1>")
	w(fmt.Sprintf("<p class='muted'>Generated %s by %s %s. %d events, %d agent(s). Formula <code>%s</code>. Bands: stable %s, moderate %s, significant %s.</p>",
		e(r.GeneratedAt), e(r.Tool), e(r.Version), r.EventCount, r.AgentCount, e(r.Formula),
		e(r.Thresholds["stable"]), e(r.Thresholds["moderate"]), e(r.Thresholds["significant"])))
	w("<table><tr><th>Agent</th><th>PSI</th><th>Band</th><th>Verdict</th><th>Baseline n</th><th>Current n</th><th>Sightings</th></tr>")
	for _, a := range r.Agents {
		c := colors[a.Verdict]
		if c == "" {
			c = "#334155"
		}
		w(fmt.Sprintf("<tr><td><code>%s</code></td><td class='n'>%s</td><td>%s</td><td><span class='v' style='background:%s'>%s</span></td><td class='n'>%d</td><td class='n'>%d</td><td class='n'>%d</td></tr>",
			e(a.AgentID), psiText(a.PSI), e(a.Band), c, e(a.Verdict), a.BaselineEvents, a.CurrentEvents, len(a.Sightings)))
	}
	w("</table>")
	for _, a := range r.Agents {
		w(fmt.Sprintf("<h2>%s</h2><p><strong>%s</strong>: %s</p>", e(a.AgentID), e(a.Verdict), e(a.Rationale)))
		w(fmt.Sprintf("<p class='muted'>Window %s. Sources: %s.</p>", e(windowJSON(a.Window)), e(strings.Join(a.Sources, ", "))))
		if len(a.Bins) > 0 {
			w("<table><tr><th>Tool</th><th>Baseline</th><th>Current</th><th>Delta pts</th><th>PSI term</th><th>Status</th></tr>")
			for _, x := range a.Bins {
				w(fmt.Sprintf("<tr><td><code>%s</code></td><td><span class='bar' style='width:%.0fpx'></span> %.1f%%</td><td><span class='bar c' style='width:%.0fpx'></span> %.1f%%</td><td class='n'>%+.1f</td><td class='n'>%.4f</td><td>%s</td></tr>",
					e(x.Tool), x.BaselinePct*1.5, x.BaselinePct, x.CurrentPct*1.5, x.CurrentPct, x.DeltaPct, x.Contribution, e(x.Status)))
			}
			w(fmt.Sprintf("<tr><th>Total</th><td></td><td></td><td></td><th class='n'>%s</th><td></td></tr></table>", psiText(a.PSI)))
		}
		if len(a.Series) > 0 {
			w("<table><tr><th>Period</th><th>Events</th><th>PSI</th><th>Band</th></tr>")
			for _, s := range a.Series {
				w(fmt.Sprintf("<tr><td>%s</td><td class='n'>%d</td><td class='n'>%.4f</td><td>%s</td></tr>", e(s.Period), s.Events, s.PSI, e(s.Band)))
			}
			w("</table>")
		}
		if len(a.Sightings) > 0 {
			w("<p>AI Offensive Tool Sightings matches:</p><ul>")
			for _, h := range a.Sightings {
				var vals []string
				for _, m := range h.Matches {
					vals = append(vals, fmt.Sprintf("%s=<code>%s</code> (%s)", e(m.Type), e(m.Value), e(m.Fidelity)))
				}
				w(fmt.Sprintf("<li><code>%s</code> matches <a href='%s'>%s</a>: %s</li>", e(h.AgentTool), e(h.DashboardURL), e(h.SightingsTool), strings.Join(vals, ", ")))
			}
			w("</ul>")
		}
		if len(a.Notes) > 0 {
			var items []string
			for _, n := range a.Notes {
				items = append(items, "<li>"+e(n)+"</li>")
			}
			w("<ul>" + strings.Join(items, "") + "</ul>")
		}
	}
	w("<h2>Credits</h2><ul>")
	for _, c := range r.Credits {
		w(fmt.Sprintf("<li><a href='%s'>%s</a></li>", e(c.URL), e(c.Name)))
	}
	w("</ul></body></html>")
	return b.String()
}
