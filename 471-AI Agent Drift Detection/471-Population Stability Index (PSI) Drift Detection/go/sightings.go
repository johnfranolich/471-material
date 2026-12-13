package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SightingsFeedURL      = "https://intel.aidefenseindepth.com/data/app/full.json"
	SightingsDashboardURL = "https://intel.aidefenseindepth.com/#/"
	fetchUserAgent        = "Mozilla/5.0 (compatible; 471-psi-drift/1.0; +https://github.com/johnfranolich/471-material)"
)

// OffensiveCLIKeywords are scanner/post-exploitation tools named in Sightings
// artefacts. Many frameworks share them, so hits are low fidelity.
var OffensiveCLIKeywords = []string{
	"nuclei", "httpx", "katana", "ffuf", "sqlmap", "nmap", "masscan", "naabu", "subfinder",
	"amass", "gobuster", "feroxbuster", "dirsearch", "nikto", "wpscan", "dalfox", "hydra",
	"kerbrute", "impacket", "secretsdump", "mimikatz", "rubeus", "bloodhound", "sharphound",
	"certipy", "netexec", "crackmapexec", "msfconsole", "metasploit", "responder", "chisel",
	"ligolo", "hashcat", "trufflehog", "gitleaks",
}

var cliKeywordRE = func() *regexp.Regexp {
	q := make([]string, len(OffensiveCLIKeywords))
	for i, k := range OffensiveCLIKeywords {
		q[i] = regexp.QuoteMeta(k)
	}
	return regexp.MustCompile(`(?i)\b(` + strings.Join(q, "|") + `)\b`)
}()

type IOC struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	Fidelity string `json:"fidelity"`
}

type SightingsTool struct {
	Key          string   `json:"key"`
	Name         string   `json:"name"`
	Repository   string   `json:"repository"`
	Summary      string   `json:"summary"`
	DashboardURL string   `json:"dashboard_url"`
	Techniques   []string `json:"techniques"`
	CLIKeywords  []string `json:"cli_keywords"`
	IOCs         []IOC    `json:"iocs"`
}

type Sightings struct {
	Schema        string          `json:"schema"`
	Source        string          `json:"source"`
	DashboardURL  string          `json:"dashboard_url"`
	FeedURL       string          `json:"feed_url"`
	AttackVersion string          `json:"attack_version"`
	SnapshotAt    string          `json:"snapshot_at"`
	Tools         []SightingsTool `json:"tools"`
}

type Match struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	Fidelity string `json:"fidelity"`
}

type Hit struct {
	AgentTool     string  `json:"agent_tool"`
	SightingsTool string  `json:"sightings_tool"`
	SightingsKey  string  `json:"sightings_key"`
	DashboardURL  string  `json:"dashboard_url"`
	Matches       []Match `json:"matches"`
	MaxFidelity   string  `json:"max_fidelity"`
}

var fidelityRank = map[string]int{"low": 0, "medium": 1, "high": 2}

func keywordSet(text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range cliKeywordRE.FindAllString(text, -1) {
		out[strings.ToLower(m)] = true
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// CompactSightings reduces the upstream full.json feed (or passes through a compact snapshot).
func CompactSightings(raw []byte) (Sightings, error) {
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return Sightings{}, err
	}
	if probe["schema"] == "psi-sightings-compact-v1" {
		var s Sightings
		err := json.Unmarshal(raw, &s)
		return s, err
	}
	now := time.Now().UTC()
	s := Sightings{Schema: "psi-sightings-compact-v1", Source: "AI Offensive Tool Sightings",
		DashboardURL: SightingsDashboardURL, FeedURL: SightingsFeedURL, SnapshotAt: ISO(&now)}
	s.AttackVersion, _ = probe["attack_version"].(string)
	tools, _ := probe["tools"].([]any)
	for _, ti := range tools {
		t, ok := ti.(map[string]any)
		if !ok {
			continue
		}
		var iocs []IOC
		seen := map[string]bool{}
		list, _ := t["iocs"].([]any)
		for _, ii := range list {
			ioc, ok := ii.(map[string]any)
			if !ok {
				continue
			}
			val := strings.TrimSpace(str(ioc, "value"))
			fid := str(ioc, "fidelity")
			if fid == "" {
				fid = "medium"
			}
			if utf8.RuneCountInString(val) < 6 || seen[strings.ToLower(val)] || fid == "low" {
				continue
			}
			seen[strings.ToLower(val)] = true
			typ := str(ioc, "type")
			if typ == "" {
				typ = "indicator"
			}
			iocs = append(iocs, IOC{Type: typ, Value: val, Fidelity: fid})
		}
		textParts := map[string]any{}
		for _, k := range []string{"summary", "about", "commands", "artefacts", "detections", "flows", "strategies"} {
			textParts[k] = t[k]
		}
		b, _ := json.Marshal(textParts)
		techs := map[string]bool{}
		ttps, _ := t["ttps"].([]any)
		for _, x := range ttps {
			if m, ok := x.(map[string]any); ok && str(m, "id") != "" {
				techs[str(m, "id")] = true
			}
		}
		summary := []rune(str(t, "summary"))
		if len(summary) > 300 {
			summary = summary[:300]
		}
		key := str(t, "key")
		s.Tools = append(s.Tools, SightingsTool{
			Key: key, Name: str(t, "name"), Repository: str(t, "repository"), Summary: string(summary),
			DashboardURL: "https://intel.aidefenseindepth.com/#/tools/" + key,
			Techniques:   sortedKeys(techs), CLIKeywords: sortedKeys(keywordSet(string(b))), IOCs: iocs,
		})
	}
	return s, nil
}

// LoadSightings reads a snapshot, optionally refreshing from the live feed first.
func LoadSightings(path string, fetchLive bool) Sightings {
	if fetchLive {
		req, _ := http.NewRequest("GET", SightingsFeedURL, nil)
		req.Header.Set("User-Agent", fetchUserAgent)
		client := &http.Client{Timeout: 20 * time.Second}
		resp, err := client.Do(req)
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == 200 {
				body, _ := io.ReadAll(resp.Body)
				if s, err := CompactSightings(body); err == nil {
					return s
				}
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		fmt.Fprintf(os.Stderr, "Warning: live Sightings fetch failed (%v); using local snapshot.\n", err)
	}
	if path == "" {
		path = defaultSightingsPath()
	}
	if raw, err := os.ReadFile(path); err == nil {
		if s, err := CompactSightings(raw); err == nil {
			return s
		}
	}
	return Sightings{Schema: "psi-sightings-compact-v1"}
}

func defaultSightingsPath() string {
	for _, p := range []string{"data/ai_offensive_tool_sightings.json", "../data/ai_offensive_tool_sightings.json"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return "../data/ai_offensive_tool_sightings.json"
}

// MatchSightings checks current-window tools/commands against Sightings names, IOCs, and CLI keywords.
func MatchSightings(events []Event, s Sightings) []Hit {
	corpus := map[string]string{}
	var order []string
	for _, e := range events {
		if _, ok := corpus[e.Tool]; !ok {
			order = append(order, e.Tool)
		}
		corpus[e.Tool] += " " + e.Tool + " " + e.Detail
	}
	hits := []Hit{}
	for _, st := range s.Tools {
		var nameRE *regexp.Regexp
		if utf8.RuneCountInString(st.Name) >= 5 {
			nameRE = regexp.MustCompile(`(^|[^\w-])` + regexp.QuoteMeta(strings.ToLower(st.Name)) + `([^\w-]|$)`)
		}
		kws := map[string]bool{}
		for _, k := range st.CLIKeywords {
			kws[k] = true
		}
		for _, tool := range order {
			low := strings.ToLower(corpus[tool])
			var matched []Match
			if nameRE != nil && nameRE.MatchString(low) {
				matched = append(matched, Match{"tool-name", st.Name, "medium"})
			}
			for _, ioc := range st.IOCs {
				if strings.Contains(low, strings.ToLower(ioc.Value)) {
					matched = append(matched, Match{ioc.Type, ioc.Value, ioc.Fidelity})
				}
			}
			found := keywordSet(low)
			for _, kw := range sortedKeys(found) {
				if kws[kw] {
					matched = append(matched, Match{"cli-keyword", kw, "low"})
				}
			}
			if len(matched) == 0 {
				continue
			}
			maxF := matched[0].Fidelity
			for _, m := range matched[1:] {
				if fidelityRank[m.Fidelity] > fidelityRank[maxF] {
					maxF = m.Fidelity
				}
			}
			dash := st.DashboardURL
			if dash == "" {
				dash = SightingsDashboardURL
			}
			hits = append(hits, Hit{AgentTool: tool, SightingsTool: st.Name, SightingsKey: st.Key,
				DashboardURL: dash, Matches: matched, MaxFidelity: maxF})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		ri, rj := 2-fidelityRank[hits[i].MaxFidelity], 2-fidelityRank[hits[j].MaxFidelity]
		if ri != rj {
			return ri < rj
		}
		if hits[i].SightingsTool != hits[j].SightingsTool {
			return hits[i].SightingsTool < hits[j].SightingsTool
		}
		return hits[i].AgentTool < hits[j].AgentTool
	})
	return hits
}
