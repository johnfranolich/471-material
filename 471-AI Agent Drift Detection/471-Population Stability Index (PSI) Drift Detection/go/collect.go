package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Event is one normalized tool-usage observation.
type Event struct {
	AgentID   string
	Timestamp *time.Time
	Tool      string
	SessionID string
	Source    string
	Detail    string
}

var numbatRequestTypes = map[string]bool{
	"tool.call": true, "command.exec": true, "file.read": true,
	"file.write": true, "file.delete": true, "network.indicator": true,
}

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
		if err == io.EOF {
			break
		} else if err != nil {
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
		default:
			b, _ := json.Marshal(x)
			return string(b)
		}
	}
	return ""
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

// LoadNumbatEvents normalizes Numbat request-side event records.
func LoadNumbatEvents(paths []string, agentKey string) []Event {
	seen := map[string]bool{}
	var events []Event
	for _, path := range iterFiles(paths, map[string]bool{".ndjson": true, ".jsonl": true, ".json": true}) {
		for _, rec := range readJSONL(path) {
			rt := str(rec, "record_type")
			if rt == "" {
				rt = "event"
			}
			if rt != "event" || !numbatRequestTypes[str(rec, "event_type")] {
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
			events = append(events, Event{
				AgentID: NumbatAgentID(rec, agentKey), Timestamp: ParseTS(str(rec, "timestamp")),
				Tool: NumbatToolKey(rec), SessionID: str(rec, "session_id"), Source: "numbat", Detail: detail,
			})
		}
	}
	return events
}

// LoadMCPReconEvents normalizes MCPRecon tools/call requests. Carved frames have
// no wall-clock time, so all inherit the snapshot capture time.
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
			events = append(events, Event{
				AgentID: agent, Timestamp: capturedAt, Tool: "mcp:" + str(rec, "tool"),
				SessionID: "mcprecon-" + session, Source: "mcprecon", Detail: str(rec, "tool") + " " + argsJSON,
			})
		}
	}
	return events
}

// LoadGenericEvents reads CSV or JSONL with agent_id, timestamp, tool_name[, count].
func LoadGenericEvents(paths []string) []Event {
	var events []Event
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
			tool := str(row, "tool_name")
			if tool == "" {
				tool = str(row, "tool")
			}
			if tool == "" {
				continue
			}
			count := 1
			if c := str(row, "count"); c != "" {
				if n, err := strconv.Atoi(c); err == nil {
					count = n
				}
			}
			agent := str(row, "agent_id")
			if agent == "" {
				agent = "unknown-agent"
			}
			ev := Event{AgentID: agent, Timestamp: ParseTS(str(row, "timestamp")), Tool: tool,
				SessionID: str(row, "session_id"), Source: "events:" + filepath.Base(path), Detail: str(row, "detail")}
			for i := 0; i < count; i++ {
				events = append(events, ev)
			}
		}
	}
	return events
}
