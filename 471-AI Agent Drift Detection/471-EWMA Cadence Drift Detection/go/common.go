// common.go is shared by the 471 AI Agent Drift Detection labs (PSI, Markov, Jaccard,
// EWMA). It is identical in every lab's go/ folder so each lab builds on its own.
// It holds the collectors (Numbat, MCPRecon, generic CSV/JSONL), the AI Offensive Tool
// Sightings snapshot loader and matcher, and the possible-threat-actor ranking.
//
// Credits: Thomas Prigg (Antisyphon Training) for the detection design; Numbat by
// Perplexity AI; MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026); AI Offensive
// Tool Sightings (https://intel.aidefenseindepth.com/#/).
package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	CommonVersion         = "2.0.0"
	SightingsSchema       = "drift-sightings-compact-v2"
	SightingsFeedURL      = "https://intel.aidefenseindepth.com/data/app/full.json"
	SightingsDashboardURL = "https://intel.aidefenseindepth.com/#/"
	fetchUserAgent        = "Mozilla/5.0 (compatible; 471-drift-labs/2.0; +https://github.com/johnfranolich/471-material)"
)

type Credit struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

var Credits = []Credit{
	{"Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)",
		"https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf"},
	{"Numbat by Perplexity AI", "https://github.com/perplexityai/numbat"},
	{"MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)", "https://github.com/BiTLab-BaggiliTruthLab/MCPRecon"},
	{"AI Offensive Tool Sightings", "https://intel.aidefenseindepth.com/#/"},
}

// ------------------------------------------------------------------ events

// Event is one normalized agent observation.
type Event struct {
	AgentID   string
	Timestamp *time.Time
	Tool      string
	SessionID string
	Source    string
	Detail    string
	EventType string
	Status    string // success | error | denied | ""
	Order     int    // source order (file line or MCPRecon offset)
	Scopes    []string
}

var NumbatRequestTypes = map[string]bool{
	"tool.call": true, "command.exec": true, "file.read": true,
	"file.write": true, "file.delete": true, "network.indicator": true,
}

// NumbatAllActivity adds results, permissions, config, and session markers.
var NumbatAllActivity = func() map[string]bool {
	m := map[string]bool{}
	for k := range NumbatRequestTypes {
		m[k] = true
	}
	for _, k := range []string{"tool.result", "command.result", "permission.requested", "permission.approved",
		"permission.denied", "config.agent", "config.mcp", "session.start", "session.end"} {
		m[k] = true
	}
	return m
}()

var subMicro = regexp.MustCompile(`(\.\d{6})\d+`)

// ParseTS accepts RFC 3339 / ISO 8601 timestamps (with or without zone) and dates.
func ParseTS(v string) *time.Time {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	v = subMicro.ReplaceAllString(v, "$1")
	layouts := []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999", "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02"}
	for _, l := range layouts {
		if t, err := time.Parse(l, v); err == nil {
			u := t.UTC()
			return &u
		}
	}
	return nil
}

// ISO formats a time as YYYY-MM-DDTHH:MM:SSZ (empty for nil).
func ISO(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

func roundTo(x float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return math.Round(x*p) / p
}

func iterFiles(paths []string, suffixes map[string]bool) []string {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Warning: input not found: %s\n", p)
			continue
		}
		if info.IsDir() {
			var found []string
			_ = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
				if err == nil && !d.IsDir() && suffixes[strings.ToLower(filepath.Ext(path))] {
					found = append(found, path)
				}
				return nil
			})
			sort.Strings(found)
			files = append(files, found...)
		} else {
			files = append(files, p)
		}
	}
	return files
}

func readJSONL(path string) []map[string]any {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []map[string]any
	r := bufio.NewReaderSize(f, 1<<20)
	for {
		line, err := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			var obj map[string]any
			if json.Unmarshal([]byte(line), &obj) == nil && obj != nil {
				out = append(out, obj)
			}
		}
		if err == io.EOF || err != nil {
			break
		}
	}
	return out
}

func str(m map[string]any, k string) string {
	if v, ok := m[k]; ok && v != nil {
		switch x := v.(type) {
		case string:
			return x
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64)
		case bool:
			if x {
				return "true"
			}
			return "false"
		default:
			b, _ := json.Marshal(x)
			return string(b)
		}
	}
	return ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Argv0 returns the basename of the first real token of a shell command.
func Argv0(command string) string {
	skip := map[string]bool{"sudo": true, "env": true, "nohup": true, "time": true, "exec": true}
	for _, tok := range strings.Fields(command) {
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "/") && !strings.HasPrefix(tok, ".") {
			continue
		}
		if skip[tok] {
			continue
		}
		parts := strings.Split(tok, "/")
		base := strings.Trim(parts[len(parts)-1], `'"`)
		if base == "" {
			return "unknown"
		}
		return base
	}
	return "unknown"
}

// NumbatToolKey is the bin label for a Numbat event record.
func NumbatToolKey(rec map[string]any) string {
	if t := str(rec, "mcp_tool"); t != "" {
		return "mcp:" + t
	}
	if str(rec, "event_type") == "command.exec" && str(rec, "command") != "" {
		return "exec:" + Argv0(str(rec, "command"))
	}
	if t := str(rec, "tool_name"); t != "" {
		return t
	}
	if t := str(rec, "event_type"); t != "" {
		return t
	}
	return "unknown"
}

// NumbatAgentID derives the agent partition key.
func NumbatAgentID(rec map[string]any, mode string) string {
	host := "unknown-host"
	if ep, ok := rec["endpoint"].(map[string]any); ok && str(ep, "hostname") != "" {
		host = str(ep, "hostname")
	}
	agent := str(rec, "source_agent")
	if agent == "" {
		agent = "unknown-agent"
	}
	switch mode {
	case "source_agent":
		return agent
	case "host":
		return host
	case "sub_agent":
		sub := str(rec, "sub_agent_id")
		if sub == "" {
			sub = str(rec, "sub_agent")
		}
		if sub != "" {
			return agent + "@" + host + "/" + sub
		}
	}
	return agent + "@" + host
}

func numbatStatus(rec map[string]any) string {
	et := str(rec, "event_type")
	if et == "permission.denied" {
		return "denied"
	}
	if c, ok := rec["exit_code"].(float64); ok {
		if c == 0 {
			return "success"
		}
		return "error"
	}
	if et == "permission.approved" {
		return "success"
	}
	return ""
}

// LoadNumbatEvents normalizes Numbat request-side event records.
func LoadNumbatEvents(paths []string, agentKey string) []Event {
	return LoadNumbatEventTypes(paths, agentKey, NumbatRequestTypes)
}

// LoadNumbatEventTypes normalizes Numbat records whose event_type is in wanted.
func LoadNumbatEventTypes(paths []string, agentKey string, wanted map[string]bool) []Event {
	seen := map[string]bool{}
	var events []Event
	order := 0
	for _, path := range iterFiles(paths, map[string]bool{".ndjson": true, ".jsonl": true, ".json": true}) {
		for _, rec := range readJSONL(path) {
			order++
			rt := str(rec, "record_type")
			if rt == "" {
				rt = "event"
			}
			if rt != "event" || !wanted[str(rec, "event_type")] {
				continue
			}
			key := str(rec, "event_id")
			if key == "" {
				b, _ := json.Marshal(rec)
				key = string(b)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			var parts []string
			for _, f := range []string{"command", "url", "file_path", "tool_name", "content_preview"} {
				if v := str(rec, f); v != "" {
					parts = append(parts, v)
				}
			}
			detail := strings.Join(parts, " ")
			if ti, ok := rec["tool_input"]; ok && ti != nil {
				b, _ := json.Marshal(ti)
				detail += " " + string(b)
			}
			scopes := []string{}
			if str(rec, "event_type") == "permission.approved" && str(rec, "tool_name") != "" {
				scopes = append(scopes, "perm:"+str(rec, "tool_name"))
			}
			if s := str(rec, "mcp_server"); s != "" {
				scopes = append(scopes, "mcp-server:"+s)
			}
			events = append(events, Event{
				AgentID: NumbatAgentID(rec, agentKey), Timestamp: ParseTS(str(rec, "timestamp")),
				Tool: NumbatToolKey(rec), SessionID: str(rec, "session_id"), Source: "numbat", Detail: detail,
				EventType: str(rec, "event_type"), Status: numbatStatus(rec), Order: order, Scopes: scopes,
			})
		}
	}
	return events
}

// LoadMCPReconEvents normalizes MCPRecon tools/call requests. Carved frames have
// no wall-clock time, so all inherit the snapshot capture time; Order keeps the offset.
func LoadMCPReconEvents(paths []string, agentID string, capturedAt *time.Time) []Event {
	var events []Event
	for _, path := range iterFiles(paths, map[string]bool{".jsonl": true, ".ndjson": true, ".json": true}) {
		agent := agentID
		if agent == "" {
			agent = "mcprecon:" + strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		}
		seen := map[string]bool{}
		for _, rec := range readJSONL(path) {
			if str(rec, "method") != "tools/call" || str(rec, "tool") == "" {
				continue
			}
			argsJSON := "null"
			if body, ok := rec["json"].(map[string]any); ok {
				if params, ok := body["params"].(map[string]any); ok {
					if a, ok := params["arguments"]; ok {
						b, _ := json.Marshal(a) // map keys marshal sorted
						argsJSON = string(b)
					}
				}
			}
			session := str(rec, "session")
			if session == "" {
				session = "0"
			}
			key := session + "|" + str(rec, "id") + "|" + str(rec, "tool") + "|" + argsJSON
			if seen[key] {
				continue
			}
			seen[key] = true
			off, _ := strconv.Atoi(str(rec, "offset"))
			events = append(events, Event{
				AgentID: agent, Timestamp: capturedAt, Tool: "mcp:" + str(rec, "tool"),
				SessionID: "mcprecon-" + session, Source: "mcprecon", Detail: str(rec, "tool") + " " + argsJSON,
				EventType: "tool.call", Order: off, Scopes: []string{"mcp:" + str(rec, "tool")},
			})
		}
	}
	return events
}

// GenericAliases lists accepted column names (Azure / Entra / Graph activity logs included).
var GenericAliases = map[string][]string{
	"agent_id":   {"agent_id", "AgentId", "AppId", "ServicePrincipalId", "UserPrincipalName", "agent"},
	"timestamp":  {"timestamp", "TimeGenerated", "EventTimestamp", "time", "CreatedDateTime"},
	"tool":       {"tool_name", "tool", "action", "query_type", "AppDisplayName", "OperationName"},
	"session_id": {"session_id", "SessionId", "trace_id", "TraceId", "CorrelationId", "SignInActivityId"},
	"status":     {"status", "ResultType", "ResponseStatusCode", "SignInSuccess", "result"},
	"scopes":     {"scopes", "Scopes", "scope", "scp", "Roles", "permissions"},
	"detail":     {"detail", "UserAgent", "resource", "RequestUri", "IPAddress", "IpAddress", "command", "url"},
}

func pick(row map[string]any, key string) string {
	for _, a := range GenericAliases[key] {
		if v := str(row, a); v != "" {
			return v
		}
	}
	return ""
}

var status2xx = regexp.MustCompile(`^2\d\d$`)

// NormalizeStatus maps result codes to success | error | denied | "".
func NormalizeStatus(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case v == "":
		return ""
	case v == "success" || v == "succeeded" || v == "ok" || v == "0" || v == "true" || v == "allowed" || v == "approved" || status2xx.MatchString(v):
		return "success"
	case v == "denied" || v == "blocked" || v == "forbidden" || v == "403":
		return "denied"
	}
	return "error"
}

var scopeSplit = regexp.MustCompile(`[\s,;]+`)

// SplitScopes splits space-, comma-, or semicolon-separated scope claims.
func SplitScopes(v string) []string {
	out := []string{}
	for _, s := range scopeSplit.Split(strings.TrimSpace(v), -1) {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// LoadGenericEvents reads CSV or JSONL rows (see GenericAliases) with an optional count column.
func LoadGenericEvents(paths []string) []Event {
	var events []Event
	order := 0
	for _, path := range iterFiles(paths, map[string]bool{".csv": true, ".jsonl": true, ".ndjson": true}) {
		var rows []map[string]any
		if strings.ToLower(filepath.Ext(path)) == ".csv" {
			f, err := os.Open(path)
			if err != nil {
				continue
			}
			recs, err := csv.NewReader(f).ReadAll()
			f.Close()
			if err != nil || len(recs) == 0 {
				continue
			}
			header := recs[0]
			for _, r := range recs[1:] {
				row := map[string]any{}
				for i, h := range header {
					if i < len(r) {
						row[strings.TrimSpace(h)] = r[i]
					}
				}
				rows = append(rows, row)
			}
		} else {
			rows = readJSONL(path)
		}
		for _, row := range rows {
			order++
			tool := pick(row, "tool")
			scopes := SplitScopes(pick(row, "scopes"))
			if tool == "" && len(scopes) == 0 {
				continue
			}
			if tool == "" {
				tool = "scope-use"
			}
			var dparts []string
			for _, a := range GenericAliases["detail"] {
				if v := str(row, a); v != "" {
					dparts = append(dparts, v)
				}
			}
			agent := pick(row, "agent_id")
			if agent == "" {
				agent = "unknown-agent"
			}
			count := 1
			if c := str(row, "count"); c != "" {
				if n, err := strconv.Atoi(c); err == nil {
					count = n
				}
			}
			ev := Event{AgentID: agent, Timestamp: ParseTS(pick(row, "timestamp")), Tool: tool,
				SessionID: pick(row, "session_id"), Source: "events:" + filepath.Base(path),
				Detail: strings.Join(dparts, " "), EventType: str(row, "event_type"),
				Status: NormalizeStatus(pick(row, "status")), Order: order, Scopes: scopes}
			for i := 0; i < count; i++ {
				events = append(events, ev)
			}
		}
	}
	return events
}

// ------------------------------------------------------------------ windows

func inWin(t, lo, hi *time.Time) bool {
	return t != nil && (lo == nil || !t.Before(*lo)) && (hi == nil || t.Before(*hi))
}

// SplitByTime returns baseline, current, and window info. Undated events are current.
func SplitByTime(events []Event, split, bStart, bEnd, cStart, cEnd *time.Time) ([]Event, []Event, map[string]any) {
	var dated, undated []Event
	for _, e := range events {
		if e.Timestamp != nil {
			dated = append(dated, e)
		} else {
			undated = append(undated, e)
		}
	}
	var base, cur []Event
	if bStart != nil || bEnd != nil || cStart != nil || cEnd != nil {
		for _, e := range dated {
			if inWin(e.Timestamp, bStart, bEnd) {
				base = append(base, e)
			}
			if inWin(e.Timestamp, cStart, cEnd) {
				cur = append(cur, e)
			}
		}
		return base, append(cur, undated...), map[string]any{"mode": "explicit",
			"baseline": []string{ISO(bStart), ISO(bEnd)}, "current": []string{ISO(cStart), ISO(cEnd)}}
	}
	mode := "split"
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
		if split != nil && e.Timestamp.Before(*split) {
			base = append(base, e)
		} else if split != nil {
			cur = append(cur, e)
		}
	}
	return base, append(cur, undated...), map[string]any{"mode": mode, "split": ISO(split)}
}

// ------------------------------------------------------------------ sightings

// CLITechniques maps offensive CLI tooling named in Sightings artefacts to ATT&CK.
var CLITechniques = map[string][]string{
	"nuclei": {"T1595.002"}, "httpx": {"T1595"}, "katana": {"T1595.003"}, "ffuf": {"T1595.003"},
	"sqlmap": {"T1190"}, "nmap": {"T1046"}, "masscan": {"T1046"}, "naabu": {"T1046"},
	"subfinder": {"T1596"}, "amass": {"T1596"}, "gobuster": {"T1595.003"}, "feroxbuster": {"T1595.003"},
	"dirsearch": {"T1595.003"}, "nikto": {"T1595.002"}, "wpscan": {"T1595.002"}, "dalfox": {"T1190"},
	"hydra": {"T1110"}, "kerbrute": {"T1110.003"}, "impacket": {"T1021"}, "secretsdump": {"T1003"},
	"mimikatz": {"T1003"}, "rubeus": {"T1558"}, "bloodhound": {"T1087"}, "sharphound": {"T1087"},
	"certipy": {"T1649"}, "netexec": {"T1021"}, "crackmapexec": {"T1021"}, "msfconsole": {"T1203"},
	"metasploit": {"T1203"}, "responder": {"T1557"}, "chisel": {"T1572"}, "ligolo": {"T1572"},
	"hashcat": {"T1110.002"}, "trufflehog": {"T1552"}, "gitleaks": {"T1552"},
}

// cliOrder mirrors the Python dict order so regex alternation behaves identically.
var cliOrder = []string{"nuclei", "httpx", "katana", "ffuf", "sqlmap", "nmap", "masscan", "naabu", "subfinder",
	"amass", "gobuster", "feroxbuster", "dirsearch", "nikto", "wpscan", "dalfox", "hydra", "kerbrute", "impacket",
	"secretsdump", "mimikatz", "rubeus", "bloodhound", "sharphound", "certipy", "netexec", "crackmapexec",
	"msfconsole", "metasploit", "responder", "chisel", "ligolo", "hashcat", "trufflehog", "gitleaks"}

var cliKeywordRE = func() *regexp.Regexp {
	q := make([]string, len(cliOrder))
	for i, k := range cliOrder {
		q[i] = regexp.QuoteMeta(k)
	}
	return regexp.MustCompile(`(?i)\b(` + strings.Join(q, "|") + `)\b`)
}()

var behaviourOrder = []string{"burst", "parallel", "credential-files", "scanning", "cloud-identity", "exfiltration"}
var behaviourRE = map[string]*regexp.Regexp{
	"burst":            regexp.MustCompile(`(?i)\bbursts?\b|rapid|high[- ]rate|high[- ]volume|requests? (?:about )?a second|per second`),
	"parallel":         regexp.MustCompile(`(?i)parallel|fan-?out|many sessions|concurren|short-lived sandbox`),
	"credential-files": regexp.MustCompile(`(?i)/etc/shadow|\.env\b|private keys?|credential files?|key ?vault|secrets? (?:store|manager)`),
	"scanning":         regexp.MustCompile(`(?i)scann|enumerat|fingerprint|recon`),
	"cloud-identity":   regexp.MustCompile(`(?i)oauth|app registration|service principal|consent|graph api|entra|app-?id`),
	"exfiltration":     regexp.MustCompile(`(?i)exfiltrat|share(?:d)? externally|upload(?:ed)? to|data theft`),
}

// BehaviourTags returns the sorted behaviour tags whose patterns match text.
func BehaviourTags(text string) []string {
	out := []string{}
	for _, t := range behaviourOrder {
		if behaviourRE[t].MatchString(text) {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

type IOC struct {
	Type     string `json:"type"`
	Value    string `json:"value"`
	Fidelity string `json:"fidelity"`
}

type Actor struct {
	Actor           string   `json:"actor"`
	Status          string   `json:"status"`
	Aliases         []string `json:"aliases"`
	Summary         string   `json:"summary"`
	SourcePublisher string   `json:"source_publisher"`
	SourceTitle     string   `json:"source_title"`
	SourceURL       string   `json:"source_url"`
	ReportURL       string   `json:"report_url"`
}

type SightingsTool struct {
	Key                   string   `json:"key"`
	Name                  string   `json:"name"`
	Repository            string   `json:"repository"`
	Summary               string   `json:"summary"`
	DashboardURL          string   `json:"dashboard_url"`
	Techniques            []string `json:"techniques"`
	CLIKeywords           []string `json:"cli_keywords"`
	BehaviourTags         []string `json:"behaviour_tags"`
	IOCs                  []IOC    `json:"iocs"`
	Actors                []Actor  `json:"actors"`
	UnattributedSightings int      `json:"unattributed_sightings"`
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
	Evidence      string  `json:"evidence"`
	AgentTool     string  `json:"agent_tool,omitempty"`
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

func truncRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		r = r[:n]
	}
	return string(r)
}

// CompactSightings reduces the upstream full.json feed (or passes through a v2 snapshot).
func CompactSightings(raw []byte) (Sightings, error) {
	var probe map[string]any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return Sightings{}, err
	}
	if probe["schema"] == SightingsSchema {
		var s Sightings
		err := json.Unmarshal(raw, &s)
		return s, err
	}
	now := time.Now().UTC()
	s := Sightings{Schema: SightingsSchema, Source: "AI Offensive Tool Sightings",
		DashboardURL: SightingsDashboardURL, FeedURL: SightingsFeedURL, SnapshotAt: ISO(&now)}
	s.AttackVersion, _ = probe["attack_version"].(string)
	sources, _ := probe["sources"].(map[string]any)
	tools, _ := probe["tools"].([]any)
	for _, ti := range tools {
		t, ok := ti.(map[string]any)
		if !ok {
			continue
		}
		iocs := []IOC{}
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
		var bparts []string
		arts, _ := t["artefacts"].([]any)
		for _, a := range arts {
			if m, ok := a.(map[string]any); ok {
				bparts = append(bparts, str(m, "value"))
			}
		}
		techs := map[string]bool{}
		ttps, _ := t["ttps"].([]any)
		for _, x := range ttps {
			if m, ok := x.(map[string]any); ok && str(m, "id") != "" {
				techs[str(m, "id")] = true
			}
		}
		actors := []Actor{}
		seenActor := map[string]bool{}
		unattributed := 0
		intel, _ := t["intel"].([]any)
		for _, ei := range intel {
			e, ok := ei.(map[string]any)
			if !ok {
				continue
			}
			if str(e, "who_type") != "intrusion-set" {
				if str(e, "who_type") == "unattributed" {
					unattributed++
				}
				continue
			}
			srcKey := str(e, "source")
			src, _ := sources[srcKey].(map[string]any)
			report := SightingsDashboardURL
			if srcKey != "" {
				report = "https://intel.aidefenseindepth.com/#/reports/" + srcKey
			}
			status := str(e, "status")
			if status == "" {
				status = "reported-use"
			}
			srcURL := str(src, "url")
			if srcURL == "" {
				srcURL = SightingsDashboardURL
			}
			aliases := []string{}
			if al, ok := e["aliases"].([]any); ok {
				for _, a := range al {
					aliases = append(aliases, fmt.Sprint(a))
				}
			}
			for _, name := range strings.Split(str(e, "who"), ",") {
				name = strings.TrimSpace(name)
				if name == "" || seenActor[name] {
					continue
				}
				seenActor[name] = true
				actors = append(actors, Actor{Actor: name, Status: status, Aliases: aliases,
					Summary: truncRunes(str(e, "summary"), 300), SourcePublisher: str(src, "publisher"),
					SourceTitle: str(src, "title"), SourceURL: srcURL, ReportURL: report})
			}
		}
		key := str(t, "key")
		s.Tools = append(s.Tools, SightingsTool{
			Key: key, Name: str(t, "name"), Repository: str(t, "repository"), Summary: truncRunes(str(t, "summary"), 300),
			DashboardURL: "https://intel.aidefenseindepth.com/#/tools/" + key,
			Techniques:   sortedKeys(techs), CLIKeywords: sortedKeys(keywordSet(string(b))),
			BehaviourTags: BehaviourTags(strings.Join(bparts, " ")), IOCs: iocs, Actors: actors,
			UnattributedSightings: unattributed,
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
		path = defaultDataPath("ai_offensive_tool_sightings.json")
	}
	if raw, err := os.ReadFile(path); err == nil {
		if s, err := CompactSightings(raw); err == nil {
			return s
		}
	}
	return Sightings{Schema: SightingsSchema}
}

// defaultDataPath finds a file in data/ whether run from the lab root or go/.
func defaultDataPath(name string) string {
	for _, p := range []string{filepath.Join("data", name), filepath.Join("..", "data", name)} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return filepath.Join("..", "data", name)
}

// MatchSightings checks labelled evidence text against Sightings tool names, IOCs, CLI
// keywords, and (optionally) behaviour tags derived from the lab's findings.
func MatchSightings(corpus map[string]string, s Sightings, tags []string) []Hit {
	keys := make([]string, 0, len(corpus))
	for k := range corpus {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	tagSet := map[string]bool{}
	for _, t := range tags {
		tagSet[t] = true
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
		dash := st.DashboardURL
		if dash == "" {
			dash = SightingsDashboardURL
		}
		for _, key := range keys {
			low := strings.ToLower(corpus[key])
			var matched []Match
			if nameRE != nil && nameRE.MatchString(low) {
				matched = append(matched, Match{"tool-name", st.Name, "medium"})
			}
			for _, ioc := range st.IOCs {
				if strings.Contains(low, strings.ToLower(ioc.Value)) {
					matched = append(matched, Match{ioc.Type, ioc.Value, ioc.Fidelity})
				}
			}
			for _, kw := range sortedKeys(keywordSet(low)) {
				if kws[kw] {
					matched = append(matched, Match{"cli-keyword", kw, "low"})
				}
			}
			if len(matched) > 0 {
				hits = append(hits, newHit(key, st, dash, matched))
			}
		}
		var overlap []Match
		for _, t := range st.BehaviourTags {
			if tagSet[t] {
				overlap = append(overlap, Match{"behaviour", t, "low"})
			}
		}
		if len(overlap) > 0 {
			hits = append(hits, newHit("behaviour", st, dash, overlap))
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
		return hits[i].Evidence < hits[j].Evidence
	})
	return hits
}

func newHit(key string, st SightingsTool, dash string, matched []Match) Hit {
	maxF := matched[0].Fidelity
	for _, m := range matched[1:] {
		if fidelityRank[m.Fidelity] > fidelityRank[maxF] {
			maxF = m.Fidelity
		}
	}
	return Hit{Evidence: key, SightingsTool: st.Name, SightingsKey: st.Key, DashboardURL: dash,
		Matches: matched, MaxFidelity: maxF}
}

// TechniquesFromText maps offensive CLI keywords in text to ATT&CK technique IDs.
func TechniquesFromText(text string) []string {
	out := map[string]bool{}
	for k := range keywordSet(text) {
		for _, t := range CLITechniques[k] {
			out[t] = true
		}
	}
	return sortedKeys(out)
}

func parentTech(t string) string { return strings.SplitN(t, ".", 2)[0] }

// ThreatActor is one ranked possible actor (a lead, not attribution).
type ThreatActor struct {
	Rank              int      `json:"rank"`
	Actor             string   `json:"actor"`
	Tool              string   `json:"tool"`
	ToolKey           string   `json:"tool_key"`
	Status            string   `json:"status"`
	Confidence        string   `json:"confidence"`
	ConfidenceScore   float64  `json:"confidence_score"`
	MatchedIndicators []string `json:"matched_indicators"`
	MatchedTechniques []string `json:"matched_techniques"`
	Rationale         string   `json:"rationale"`
	SourcePublisher   string   `json:"source_publisher"`
	SourceTitle       string   `json:"source_title"`
	SourceURL         string   `json:"source_url"`
	ReportURL         string   `json:"report_url"`
}

func firstN(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

// RankThreatActors scores Sightings intrusion sets against one agent's findings. See
// drift_common.rank_threat_actors for the scoring table; both must stay in step.
func RankThreatActors(hits []Hit, observed []string, s Sightings, limit int) []ThreatActor {
	obs := map[string]bool{}
	for _, t := range observed {
		obs[parentTech(t)] = true
	}
	byTool := map[string][]Match{}
	for _, h := range hits {
		byTool[h.SightingsKey] = append(byTool[h.SightingsKey], h.Matches...)
	}
	var cands []ThreatActor
	for _, st := range s.Tools {
		matches := byTool[st.Key]
		toolParents := map[string]bool{}
		for _, t := range st.Techniques {
			toolParents[parentTech(t)] = true
		}
		shared := []string{}
		for t := range obs {
			if toolParents[t] {
				shared = append(shared, t)
			}
		}
		sort.Strings(shared)
		if len(matches) == 0 && len(shared) == 0 {
			continue
		}
		direct, nameHit, cli, beh, high := false, false, false, false, false
		indicators := []string{}
		seenInd := map[string]bool{}
		for _, m := range matches {
			switch m.Type {
			case "tool-name":
				nameHit = true
			case "cli-keyword":
				cli = true
			case "behaviour":
				beh = true
			default:
				direct = true
				if m.Fidelity == "high" {
					high = true
				}
			}
			if !seenInd[m.Value] {
				seenInd[m.Value] = true
				indicators = append(indicators, m.Value)
			}
		}
		base := 0.0
		if high {
			base += 0.50
		} else if direct {
			base += 0.35
		}
		if nameHit {
			base += 0.25
		}
		if cli {
			base += 0.10
		}
		if beh {
			base += 0.10
		}
		if len(obs) > 0 && len(shared) > 0 {
			base += 0.20 * float64(len(shared)) / float64(len(obs))
		}
		for _, a := range st.Actors {
			score := base
			switch a.Status {
			case "in-the-wild":
				score += 0.05
			case "reported-use":
				score += 0.02
			}
			score = math.Floor(math.Min(score, 0.95)*100+0.5+1e-9) / 100
			conf := "Low"
			if score >= 0.75 && (direct || nameHit) {
				conf = "High"
			} else if score >= 0.45 && (direct || nameHit) {
				conf = "Medium"
			}
			var why string
			if direct || nameHit {
				why = fmt.Sprintf("%d %s indicator(s) matched (%s) and %d shared ATT&CK technique(s); Sightings links %s to %s (%s).",
					len(indicators), st.Name, strings.Join(firstN(indicators, 3), ", "), len(shared), a.Actor, st.Name, a.Status)
			} else {
				ev := append(append([]string{}, firstN(indicators, 3)...), firstN(shared, 3)...)
				evs := strings.Join(ev, ", ")
				if evs == "" {
					evs = "none"
				}
				why = fmt.Sprintf("Low: only shared tradecraft (%s); no %s-specific IOC was observed.", evs, st.Name)
			}
			cands = append(cands, ThreatActor{Actor: a.Actor, Tool: st.Name, ToolKey: st.Key, Status: a.Status,
				Confidence: conf, ConfidenceScore: score, MatchedIndicators: firstN(indicators, 5),
				MatchedTechniques: firstN(shared, 5), Rationale: why, SourcePublisher: a.SourcePublisher,
				SourceTitle: a.SourceTitle, SourceURL: a.SourceURL, ReportURL: a.ReportURL})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].ConfidenceScore != cands[j].ConfidenceScore {
			return cands[i].ConfidenceScore > cands[j].ConfidenceScore
		}
		if cands[i].Tool != cands[j].Tool {
			return cands[i].Tool < cands[j].Tool
		}
		return cands[i].Actor < cands[j].Actor
	})
	top := []ThreatActor{}
	seen := map[string]bool{}
	for _, c := range cands {
		if seen[c.Actor] {
			continue
		}
		seen[c.Actor] = true
		c.Rank = len(top) + 1
		top = append(top, c)
		if len(top) == limit {
			break
		}
	}
	return top
}

// HasStrongIntel reports whether any hit is medium or high fidelity.
func HasStrongIntel(hits []Hit) bool {
	for _, h := range hits {
		if h.MaxFidelity == "high" || h.MaxFidelity == "medium" {
			return true
		}
	}
	return false
}

// GenericVerdict combines a drift level (significant | moderate | stable) with intel.
func GenericVerdict(level string, hits []Hit, lowSample bool, engine string) (string, string) {
	var v, why string
	switch {
	case level == "significant" && HasStrongIntel(hits):
		v, why = "ESCALATE", engine+" drift corroborated by AI Offensive Tool Sightings indicators on the same agent and window."
	case level == "significant":
		v, why = "INVESTIGATE", "Significant "+engine+" drift from one engine only; corroborate with another engine before escalating."
	case level == "moderate":
		v, why = "WATCH", "Moderate drift; track for persistence across the next windows before acting."
	case len(hits) > 0:
		v, why = "REVIEW", "Behaviour is within baseline but current activity matches Sightings indicators."
	default:
		v, why = "OK", "Behaviour is consistent with the baseline."
	}
	if lowSample {
		why += " Low sample size: treat the score as indicative only."
	}
	return v, why
}

var VerdictOrder = map[string]int{"ESCALATE": 0, "INVESTIGATE": 1, "REVIEW": 2, "WATCH": 3, "OK": 4, "NO-BASELINE": 5, "NO-CURRENT": 6}
var VerdictColors = map[string]string{"ESCALATE": "#b91c1c", "INVESTIGATE": "#c2410c", "REVIEW": "#a16207", "WATCH": "#1d4ed8", "OK": "#15803d"}

// ------------------------------------------------------------------ report helpers

// MarkdownIntel renders Sightings hits and possible threat actors.
func MarkdownIntel(hits []Hit, actors []ThreatActor) []string {
	var L []string
	if len(hits) > 0 {
		L = append(L, "", "AI Offensive Tool Sightings matches:", "")
		for _, h := range hits {
			var vals []string
			for _, m := range h.Matches {
				vals = append(vals, fmt.Sprintf("%s=`%s` (%s)", m.Type, m.Value, m.Fidelity))
			}
			L = append(L, fmt.Sprintf("- `%s` matches [%s](%s): %s", h.Evidence, h.SightingsTool, h.DashboardURL, strings.Join(vals, ", ")))
		}
	}
	if len(actors) > 0 {
		L = append(L, "", "Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):", "",
			"| Rank | Actor | Tool | Confidence | Score | Reporting |", "| ---: | --- | --- | --- | ---: | --- |")
		for _, a := range actors {
			pub, u := a.SourcePublisher, a.SourceURL
			if pub == "" {
				pub = "report"
			}
			if u == "" {
				u = a.ReportURL
			}
			L = append(L, fmt.Sprintf("| %d | %s | %s | %s | %.2f | [%s](%s) |", a.Rank, a.Actor, a.Tool, a.Confidence, a.ConfidenceScore, pub, u))
		}
		L = append(L, "")
		for _, a := range actors {
			L = append(L, fmt.Sprintf("- %s: %s", a.Actor, a.Rationale))
		}
	}
	return L
}

// HTMLIntel renders Sightings hits and possible threat actors as HTML fragments.
func HTMLIntel(hits []Hit, actors []ThreatActor) []string {
	e := html.EscapeString
	var P []string
	if len(hits) > 0 {
		P = append(P, "<p>AI Offensive Tool Sightings matches:</p><ul>")
		for _, h := range hits {
			var vals []string
			for _, m := range h.Matches {
				vals = append(vals, fmt.Sprintf("%s=<code>%s</code> (%s)", e(m.Type), e(m.Value), e(m.Fidelity)))
			}
			P = append(P, fmt.Sprintf("<li><code>%s</code> matches <a href='%s'>%s</a>: %s</li>", e(h.Evidence), e(h.DashboardURL), e(h.SightingsTool), strings.Join(vals, ", ")))
		}
		P = append(P, "</ul>")
	}
	if len(actors) > 0 {
		P = append(P, "<p>Possible threat actors using AI agents (leads, not attribution):</p>",
			"<table><tr><th>Rank</th><th>Actor</th><th>Tool</th><th>Confidence</th><th>Score</th><th>Reporting</th><th>Rationale</th></tr>")
		for _, a := range actors {
			pub, u := a.SourcePublisher, a.SourceURL
			if pub == "" {
				pub = "report"
			}
			if u == "" {
				u = a.ReportURL
			}
			P = append(P, fmt.Sprintf("<tr><td class='n'>%d</td><td>%s</td><td>%s</td><td>%s</td><td class='n'>%.2f</td><td><a href='%s'>%s</a></td><td>%s</td></tr>",
				a.Rank, e(a.Actor), e(a.Tool), e(a.Confidence), a.ConfidenceScore, e(u), e(pub), e(a.Rationale)))
		}
		P = append(P, "</table>")
	}
	return P
}

// HTMLHead returns the shared report stylesheet and opening tags.
func HTMLHead(title string) string {
	return "<!doctype html><html lang='en'><head><meta charset='utf-8'>" +
		"<meta name='viewport' content='width=device-width, initial-scale=1'><title>" + html.EscapeString(title) + "</title><style>" +
		"body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;max-width:1000px;color:#0f172a;padding:0 1rem}" +
		"h1{color:#1e3a8a}h2{color:#1e40af;border-bottom:1px solid #cbd5e1;padding-bottom:.25rem;margin-top:2rem}" +
		"table{border-collapse:collapse;width:100%;margin:.75rem 0;font-size:.9rem}" +
		"th,td{border:1px solid #cbd5e1;padding:.35rem .5rem;text-align:left;vertical-align:top}th{background:#eff6ff}" +
		"td.n{text-align:right;font-variant-numeric:tabular-nums}.v{color:#fff;padding:.1rem .45rem;border-radius:4px;font-weight:600}" +
		".bar{display:inline-block;height:.6rem;background:#2563eb;vertical-align:middle}.bar.c{background:#dc2626}" +
		"code{background:#f1f5f9;padding:0 .2rem;border-radius:3px}.muted{color:#475569}</style></head><body>"
}

// HTMLCredits closes a report with the credits list.
func HTMLCredits() string {
	var b strings.Builder
	b.WriteString("<h2>Credits</h2><ul>")
	for _, c := range Credits {
		b.WriteString(fmt.Sprintf("<li><a href='%s'>%s</a></li>", html.EscapeString(c.URL), html.EscapeString(c.Name)))
	}
	b.WriteString("</ul></body></html>")
	return b.String()
}

// MarkdownCredits returns the credits section.
func MarkdownCredits() []string {
	L := []string{"", "## Credits", ""}
	for _, c := range Credits {
		L = append(L, fmt.Sprintf("- [%s](%s)", c.Name, c.URL))
	}
	return L
}

// listFlag collects repeated or comma-separated flag values.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// tsFlag parses an optional timestamp flag, exiting on bad input.
func tsFlag(v, name string) *time.Time {
	if v == "" {
		return nil
	}
	t := ParseTS(v)
	if t == nil {
		fmt.Fprintf(os.Stderr, "error: --%s: cannot parse timestamp %q\n", name, v)
		os.Exit(1)
	}
	return t
}

func writeFile(path, data string) {
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: write %s: %v\n", path, err)
	}
}
