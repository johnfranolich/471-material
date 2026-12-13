package main

import (
	"fmt"
	"html"
	"strings"
)

func jText(a AgentResult) string {
	if a.Jaccard == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.4f", *a.Jaccard)
}

func topActor(a AgentResult) string {
	if len(a.ThreatActors) == 0 {
		return "-"
	}
	return a.ThreatActors[0].Actor + " (" + a.ThreatActors[0].Confidence + ")"
}

func highNew(a AgentResult) int {
	n := 0
	for _, s := range a.New {
		if s.Risk == "high" {
			n++
		}
	}
	return n
}

func codeList(xs []string) string {
	if len(xs) == 0 {
		return "none"
	}
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = "`" + x + "`"
	}
	return strings.Join(out, ", ")
}

func orDash(xs []string) string {
	if len(xs) == 0 {
		return "-"
	}
	return strings.Join(xs, ", ")
}

func RenderMarkdown(r Results) string {
	L := []string{"# Jaccard Permission Drift Report", "",
		fmt.Sprintf("Generated %s by %s %s. %d events across %d agent(s).", r.GeneratedAt, r.Tool, r.Version, r.EventCount, r.AgentCount), "",
		fmt.Sprintf("Formula: `%s`. Significant when J < %v or a new high-risk scope appears; moderate when J < %v or any new scope appears.",
			r.Formula, r.Thresholds["significant"], r.Thresholds["moderate"]), "",
		"| Agent | J | Verdict | Baseline scopes | Current scopes | New | High-risk new | Top possible actor |",
		"| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |"}
	for _, a := range r.Agents {
		L = append(L, fmt.Sprintf("| `%s` | %s | **%s** | %d | %d | %d | %d | %s |", a.AgentID, jText(a), a.Verdict,
			a.BaselineCount, a.CurrentCount, len(a.New), highNew(a), topActor(a)))
	}
	for _, a := range r.Agents {
		L = append(L, "", "## "+a.AgentID, "", fmt.Sprintf("**%s**: %s", a.Verdict, a.Rationale), "",
			fmt.Sprintf("- Baseline B (%d): %s", a.BaselineCount, codeList(a.BaselineScopes)),
			fmt.Sprintf("- Current A (%d): %s", a.CurrentCount, codeList(a.CurrentScopes)),
			"- Shared A ∩ B: "+codeList(a.Shared), "- Dropped B \\ A: "+codeList(a.Dropped))
		if len(a.New) > 0 {
			L = append(L, "", "| New scope (A \\ B) | Uses | Risk | ATT&CK | Why |", "| --- | ---: | --- | --- | --- |")
			for _, n := range a.New {
				L = append(L, fmt.Sprintf("| `%s` | %d | %s | %s | %s |", n.Scope, n.Uses, n.Risk, orDash(n.Techniques), n.Reason))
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

func RenderHTML(r Results) string {
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString(HTMLHead("Jaccard Permission Drift Report") + "\n<h1>Jaccard Permission Drift Report</h1>\n")
	b.WriteString(fmt.Sprintf("<p class='muted'>Generated %s by %s %s. %d events, %d agent(s). Formula <code>%s</code>.</p>\n",
		esc(r.GeneratedAt), esc(r.Tool), esc(r.Version), r.EventCount, r.AgentCount, esc(r.Formula)))
	b.WriteString("<table><tr><th>Agent</th><th>J</th><th>Verdict</th><th>Baseline scopes</th><th>Current scopes</th><th>New</th><th>High-risk new</th><th>Top possible actor</th></tr>\n")
	for _, a := range r.Agents {
		c := VerdictColors[a.Verdict]
		if c == "" {
			c = "#334155"
		}
		b.WriteString(fmt.Sprintf("<tr><td><code>%s</code></td><td class='n'>%s</td><td><span class='v' style='background:%s'>%s</span></td>"+
			"<td class='n'>%d</td><td class='n'>%d</td><td class='n'>%d</td><td class='n'>%d</td><td>%s</td></tr>\n",
			esc(a.AgentID), jText(a), c, esc(a.Verdict), a.BaselineCount, a.CurrentCount, len(a.New), highNew(a), esc(topActor(a))))
	}
	b.WriteString("</table>\n")
	for _, a := range r.Agents {
		b.WriteString(fmt.Sprintf("<h2>%s</h2><p><strong>%s</strong>: %s</p>\n<ul>", esc(a.AgentID), esc(a.Verdict), esc(a.Rationale)))
		for _, row := range []struct {
			l string
			v []string
		}{{fmt.Sprintf("Baseline B (%d)", a.BaselineCount), a.BaselineScopes}, {fmt.Sprintf("Current A (%d)", a.CurrentCount), a.CurrentScopes},
			{"Shared A ∩ B", a.Shared}, {"Dropped B \\ A", a.Dropped}} {
			v := strings.Join(row.v, ", ")
			if v == "" {
				v = "none"
			}
			b.WriteString(fmt.Sprintf("<li>%s: %s</li>", esc(row.l), esc(v)))
		}
		b.WriteString("</ul>\n")
		if len(a.New) > 0 {
			b.WriteString("<table><tr><th>New scope (A \\ B)</th><th>Uses</th><th>Risk</th><th>ATT&amp;CK</th><th>Why</th></tr>\n")
			for _, n := range a.New {
				b.WriteString(fmt.Sprintf("<tr><td><code>%s</code></td><td class='n'>%d</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
					esc(n.Scope), n.Uses, esc(n.Risk), esc(orDash(n.Techniques)), esc(n.Reason)))
			}
			b.WriteString("</table>\n")
		}
		for _, p := range HTMLIntel(a.Sightings, a.ThreatActors) {
			b.WriteString(p + "\n")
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
