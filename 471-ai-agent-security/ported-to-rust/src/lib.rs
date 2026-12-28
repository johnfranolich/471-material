//! Zero-dependency Rust port of `collect_agent_artifacts.py`.
//!
//! Credits:
//! - Numbat by Perplexity AI: https://github.com/perplexityai/numbat
//! - MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026):
//!   https://github.com/BiTLab-BaggiliTruthLab/MCPRecon
//! - AI Offensive Tool Sightings: https://intel.aidefenseindepth.com/#/

pub mod json;

use json::{parse_json, JsonValue};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SIGHTINGS_DASHBOARD_URL: &str = "https://intel.aidefenseindepth.com/#/";

const KEYWORDS: &[&str] = &[
    ".claude/file-history",
    "claude.md",
    "--continue",
    "jsonrpc",
    "tools/call",
    "http://",
    "https://",
];

/// Run an external command, returning stdout or empty string if the binary is not found.
pub fn run_cmd(program: &str, args: &[String]) -> String {
    match Command::new(program).args(args).output() {
        Ok(output) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Err(err) => {
            eprintln!("Warning: command failed ({}): {}", program, err);
            String::new()
        }
    }
}

/// Parse newline-delimited JSON objects, ignoring blank or malformed lines.
pub fn parse_jsonl(raw: &str) -> Vec<JsonValue> {
    let mut records = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val @ JsonValue::Object(_)) = parse_json(trimmed) {
            records.push(val);
        }
    }
    records
}

fn numbat_record_key(rec: &JsonValue) -> String {
    for field in ["event_id", "finding_id", "decision_id", "indicator_id"] {
        if let Some(val) = rec.get_str(field) {
            if !val.is_empty() {
                return format!("{}:{}", field, val);
            }
        }
    }
    format!("raw:{}", rec.to_json_compact())
}

fn record_timestamp(rec: &JsonValue) -> String {
    rec.get_str("timestamp")
        .or_else(|| rec.get_str("detected_at"))
        .unwrap_or("")
        .to_string()
}

fn collect_ndjson_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        paths.sort();
        for p in paths {
            if p.is_dir() {
                collect_ndjson_files(&p, out);
            } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                let lower = ext.to_ascii_lowercase();
                if lower == "ndjson" || lower == "jsonl" {
                    out.push(p);
                }
            }
        }
    }
}

/// Collect, deduplicate, and chronologically sort Numbat NDJSON records.
pub fn collect_numbat_records(
    input_paths: &[PathBuf],
    agent: Option<&str>,
    run_live: bool,
) -> Vec<JsonValue> {
    let mut raw_records = Vec::new();

    if !input_paths.is_empty() {
        let mut files = Vec::new();
        for path in input_paths {
            if path.is_dir() {
                collect_ndjson_files(path, &mut files);
            } else if path.is_file() {
                files.push(path.clone());
            } else {
                eprintln!("Warning: numbat input not found: {}", path.display());
            }
        }
        for file_path in files {
            if let Ok(bytes) = fs::read(&file_path) {
                let text = String::from_utf8_lossy(&bytes);
                raw_records.extend(parse_jsonl(&text));
            }
        }
    } else if run_live {
        let mut args = vec!["scan".to_string(), "--emit".to_string(), "all".to_string()];
        if let Some(a) = agent {
            args.push("--agent".to_string());
            args.push(a.to_string());
        }
        raw_records.extend(parse_jsonl(&run_cmd("numbat", &args)));
    }

    let mut seen = BTreeSet::new();
    let mut deduped = Vec::new();
    for rec in raw_records {
        let key = numbat_record_key(&rec);
        if seen.insert(key) {
            deduped.push(rec);
        }
    }
    deduped.sort_by_key(record_timestamp);
    deduped
}

/// Extract HTTP/HTTPS URLs from arbitrary text without external regex dependencies.
pub fn extract_urls_from_text(text: &str) -> BTreeSet<String> {
    let mut urls = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &text[i..];
        let lower_prefix = rest.get(..8).unwrap_or(rest).to_ascii_lowercase();
        let is_url = lower_prefix.starts_with("http://") || lower_prefix.starts_with("https://");
        if is_url {
            let mut end = i;
            while end < bytes.len() {
                let b = bytes[end];
                if b.is_ascii_whitespace()
                    || matches!(b, b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'}' | b'\\')
                {
                    break;
                }
                end += 1;
            }
            if end > i + 8 {
                urls.insert(text[i..end].to_string());
            }
            i = end;
        } else {
            i += 1;
        }
    }
    urls
}

/// Aggregate Numbat NDJSON records by type, agent, session, tools, URLs, and findings.
pub fn aggregate_numbat_records(records: &[JsonValue]) -> JsonValue {
    let mut by_record_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut by_agent: BTreeMap<String, usize> = BTreeMap::new();
    let mut observed_tools: BTreeSet<String> = BTreeSet::new();
    let mut observed_urls: BTreeSet<String> = BTreeSet::new();
    let mut findings: Vec<JsonValue> = Vec::new();
    let mut earliest = String::new();
    let mut latest = String::new();

    struct SessionAgg {
        record_count: usize,
        agents: BTreeSet<String>,
        event_types: BTreeSet<String>,
        tools: BTreeSet<String>,
        rule_ids: BTreeSet<String>,
        urls: BTreeSet<String>,
        first_seen: String,
        last_seen: String,
    }
    let mut sessions: BTreeMap<String, SessionAgg> = BTreeMap::new();

    for rec in records {
        let rec_type = rec.get_str("record_type").unwrap_or("unknown").to_string();
        *by_record_type.entry(rec_type.clone()).or_insert(0) += 1;

        let src_agent = rec.get_str("source_agent").unwrap_or("unknown").to_string();
        *by_agent.entry(src_agent.clone()).or_insert(0) += 1;

        let ts = record_timestamp(rec);
        if !ts.is_empty() {
            if earliest.is_empty() || ts < earliest {
                earliest = ts.clone();
            }
            if latest.is_empty() || ts > latest {
                latest = ts.clone();
            }
        }

        let tool = rec.get_str("tool_name").map(|s| s.to_string());
        if let Some(ref t) = tool {
            observed_tools.insert(t.clone());
        }

        let mut rec_urls = BTreeSet::new();
        if let Some(u) = rec.get_str("url") {
            if !u.is_empty() {
                rec_urls.insert(u.to_string());
            }
        }
        for field in ["observed_command", "content_preview"] {
            if let Some(val) = rec.get_str(field) {
                rec_urls.extend(extract_urls_from_text(val));
            }
        }
        observed_urls.extend(rec_urls.iter().cloned());

        let sess_id = rec.get_str("session_id").unwrap_or("unscoped").to_string();
        let sess = sessions.entry(sess_id.clone()).or_insert_with(|| SessionAgg {
            record_count: 0,
            agents: BTreeSet::new(),
            event_types: BTreeSet::new(),
            tools: BTreeSet::new(),
            rule_ids: BTreeSet::new(),
            urls: BTreeSet::new(),
            first_seen: String::new(),
            last_seen: String::new(),
        });
        sess.record_count += 1;
        sess.agents.insert(src_agent);
        if let Some(et) = rec.get_str("event_type") {
            sess.event_types.insert(et.to_string());
        }
        if let Some(ref t) = tool {
            sess.tools.insert(t.clone());
        }
        if let Some(rid) = rec.get_str("rule_id") {
            sess.rule_ids.insert(rid.to_string());
        }
        if let Some(arr) = rec.get("rule_ids").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    sess.rule_ids.insert(s.to_string());
                }
            }
        }
        sess.urls.extend(rec_urls);
        if !ts.is_empty() {
            if sess.first_seen.is_empty() || ts < sess.first_seen {
                sess.first_seen = ts.clone();
            }
            if sess.last_seen.is_empty() || ts > sess.last_seen {
                sess.last_seen = ts.clone();
            }
        }

        if rec_type == "finding" {
            let mut f = BTreeMap::new();
            f.insert(
                "finding_id".into(),
                rec.get("finding_id").cloned().unwrap_or(JsonValue::Null),
            );
            f.insert(
                "rule_id".into(),
                rec.get("rule_id").cloned().unwrap_or(JsonValue::Null),
            );
            f.insert(
                "severity".into(),
                rec.get("severity").cloned().unwrap_or(JsonValue::Null),
            );
            f.insert(
                "title".into(),
                rec.get("title").cloned().unwrap_or(JsonValue::Null),
            );
            f.insert("session_id".into(), JsonValue::String(sess_id));
            f.insert("timestamp".into(), JsonValue::String(ts));
            f.insert(
                "observed_command".into(),
                rec.get("observed_command").cloned().unwrap_or(JsonValue::Null),
            );
            findings.push(JsonValue::Object(f));
        }
    }

    let mut by_session_map = BTreeMap::new();
    for (sid, info) in sessions {
        let mut s_obj = BTreeMap::new();
        s_obj.insert("record_count".into(), JsonValue::Number(info.record_count as f64));
        s_obj.insert("agents".into(), str_set_to_json(&info.agents));
        s_obj.insert("event_types".into(), str_set_to_json(&info.event_types));
        s_obj.insert("tools".into(), str_set_to_json(&info.tools));
        s_obj.insert("rule_ids".into(), str_set_to_json(&info.rule_ids));
        s_obj.insert("urls".into(), str_set_to_json(&info.urls));
        s_obj.insert("first_seen".into(), JsonValue::String(info.first_seen));
        s_obj.insert("last_seen".into(), JsonValue::String(info.last_seen));
        by_session_map.insert(sid, JsonValue::Object(s_obj));
    }

    let mut time_range = BTreeMap::new();
    time_range.insert("earliest".into(), JsonValue::String(earliest));
    time_range.insert("latest".into(), JsonValue::String(latest));

    let mut out = BTreeMap::new();
    out.insert("total_records".into(), JsonValue::Number(records.len() as f64));
    out.insert("by_record_type".into(), counts_to_json(&by_record_type));
    out.insert("by_agent".into(), counts_to_json(&by_agent));
    out.insert("by_session".into(), JsonValue::Object(by_session_map));
    out.insert("observed_tools".into(), str_set_to_json(&observed_tools));
    out.insert("observed_urls".into(), str_set_to_json(&observed_urls));
    out.insert("findings".into(), JsonValue::Array(findings));
    out.insert("time_range".into(), JsonValue::Object(time_range));
    JsonValue::Object(out)
}

fn counts_to_json(counts: &BTreeMap<String, usize>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in counts {
        map.insert(k.clone(), JsonValue::Number(*v as f64));
    }
    JsonValue::Object(map)
}

fn str_set_to_json(set: &BTreeSet<String>) -> JsonValue {
    JsonValue::Array(set.iter().map(|s| JsonValue::String(s.clone())).collect())
}

/// Parse `yara -s` stdout into structured match objects.
pub fn parse_yara_output(raw: &str) -> Vec<JsonValue> {
    let mut results: Vec<(String, String, Vec<JsonValue>)> = Vec::new();
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with("0x") && line.contains(':') {
            if let Some(curr) = results.last_mut() {
                let mut parts = line.splitn(3, ':');
                if let (Some(off), Some(ident), Some(data)) = (parts.next(), parts.next(), parts.next()) {
                    let mut m = BTreeMap::new();
                    m.insert("offset".into(), JsonValue::String(off.trim().to_string()));
                    m.insert("identifier".into(), JsonValue::String(ident.trim().to_string()));
                    m.insert("data".into(), JsonValue::String(data.trim().to_string()));
                    curr.2.push(JsonValue::Object(m));
                }
            }
        } else {
            let mut parts = line.splitn(2, char::is_whitespace);
            let rule = parts.next().unwrap_or("").trim().to_string();
            let target = parts.next().unwrap_or("").trim().to_string();
            results.push((rule, target, Vec::new()));
        }
    }

    results
        .into_iter()
        .map(|(rule, target, matches)| {
            let mut obj = BTreeMap::new();
            obj.insert("rule".into(), JsonValue::String(rule));
            obj.insert("target".into(), JsonValue::String(target));
            obj.insert("matches".into(), JsonValue::Array(matches));
            JsonValue::Object(obj)
        })
        .collect()
}

pub fn run_yara(rules_path: Option<&Path>, mem_path: &Path) -> Vec<JsonValue> {
    let Some(rules) = rules_path else {
        return Vec::new();
    };
    if !rules.is_file() {
        return Vec::new();
    }
    let args = vec![
        "-s".to_string(),
        rules.to_string_lossy().into_owned(),
        mem_path.to_string_lossy().into_owned(),
    ];
    parse_yara_output(&run_cmd("yara", &args))
}

fn contains_keyword(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}

/// Extract keyword-filtered ASCII strings (>= 8 chars) natively in Rust (no external `strings` required).
pub fn extract_strings(mem_path: &Path, max_hits: usize) -> Vec<String> {
    let Ok(bytes) = fs::read(mem_path) else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    let mut buf = Vec::new();
    for &b in &bytes {
        if (0x20..=0x7e).contains(&b) {
            buf.push(b);
        } else {
            if buf.len() >= 8 {
                if let Ok(s) = std::str::from_utf8(&buf) {
                    if contains_keyword(s) {
                        hits.push(s.to_string());
                        if hits.len() >= max_hits {
                            return hits;
                        }
                    }
                }
            }
            buf.clear();
        }
    }
    if buf.len() >= 8 && hits.len() < max_hits {
        if let Ok(s) = std::str::from_utf8(&buf) {
            if contains_keyword(s) {
                hits.push(s.to_string());
            }
        }
    }
    hits
}

/// Compare URLs observed on disk (Numbat) against URLs recovered from volatile memory.
pub fn build_correlation_summary(
    numbat_summary: &JsonValue,
    mcprecon_records: &[JsonValue],
    string_hits: &[String],
) -> JsonValue {
    let mut disk_urls = BTreeSet::new();
    if let Some(arr) = numbat_summary.get("observed_urls").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                disk_urls.insert(s.to_string());
            }
        }
    }

    let mut mem_urls = BTreeSet::new();
    for rec in mcprecon_records {
        mem_urls.extend(extract_urls_from_text(&rec.to_json_compact()));
    }
    for hit in string_hits {
        mem_urls.extend(extract_urls_from_text(hit));
    }

    let numbat_only: BTreeSet<String> = disk_urls.difference(&mem_urls).cloned().collect();
    let mem_only: BTreeSet<String> = mem_urls.difference(&disk_urls).cloned().collect();
    let both: BTreeSet<String> = disk_urls.intersection(&mem_urls).cloned().collect();

    let mut out = BTreeMap::new();
    out.insert("urls_in_numbat_only".into(), str_set_to_json(&numbat_only));
    out.insert("urls_in_memory_only".into(), str_set_to_json(&mem_only));
    out.insert("urls_in_both".into(), str_set_to_json(&both));
    JsonValue::Object(out)
}

pub fn load_sightings_data(path: Option<&Path>) -> JsonValue {
    if let Some(p) = path {
        if let Ok(text) = fs::read_to_string(p) {
            if let Ok(val) = parse_json(&text) {
                return val;
            }
        }
    }
    let mut empty = BTreeMap::new();
    empty.insert("source".into(), JsonValue::String("AI Offensive Tool Sightings".into()));
    empty.insert("dashboard_url".into(), JsonValue::String(SIGHTINGS_DASHBOARD_URL.into()));
    empty.insert("tools".into(), JsonValue::Array(Vec::new()));
    JsonValue::Object(empty)
}

fn contains_word_ascii(haystack_lower: &str, needle_lower: &str) -> bool {
    let h = haystack_lower.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || n.len() > h.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        if &h[i..i + n.len()] == n {
            let left_ok = i == 0 || !h[i - 1].is_ascii_alphanumeric();
            let right_ok = i + n.len() == h.len() || !h[i + n.len()].is_ascii_alphanumeric();
            if left_ok && right_ok {
                return true;
            }
        }
    }
    false
}

/// Map collected artifacts against AI Offensive Tool Sightings and rank top 3 possible threat actors.
pub fn map_artifacts_to_sightings(
    numbat_summary: &JsonValue,
    mcprecon_records: &[JsonValue],
    yara_matches: &[JsonValue],
    string_hits: &[String],
    correlation: &JsonValue,
    sightings_data: &JsonValue,
) -> JsonValue {
    let mem_only_len = correlation
        .get("urls_in_memory_only")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let both_len = correlation
        .get("urls_in_both")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let disk_urls_len = numbat_summary
        .get("observed_urls")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let tools_len = numbat_summary
        .get("observed_tools")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);

    let mut observed_ttps: Vec<(String, String)> = Vec::new();
    if mem_only_len > 0 || both_len > 0 || disk_urls_len > 0 {
        observed_ttps.push((
            "Command and Control".into(),
            "Outbound URL indicators observed in volatile memory or session logs.".into(),
        ));
    }
    if !mcprecon_records.is_empty() || tools_len > 0 {
        observed_ttps.push((
            "Execution".into(),
            "Automated agent tool calls or MCP JSON-RPC execution frames recovered.".into(),
        ));
    }
    if mem_only_len > 0 {
        observed_ttps.push((
            "Defense Evasion".into(),
            "Activity present in process memory is absent from on-disk session logs.".into(),
        ));
    } else {
        let has_cred_yara = yara_matches.iter().any(|rule| {
            rule.get("matches")
                .and_then(|m| m.as_array())
                .map(|arr| {
                    arr.iter()
                        .any(|hit| hit.get_str("identifier").unwrap_or("").starts_with("$k"))
                })
                .unwrap_or(false)
        });
        if has_cred_yara {
            observed_ttps.push((
                "Credential Access".into(),
                "API key or credential markers surfaced by YARA memory scanning.".into(),
            ));
        }
    }
    observed_ttps.truncate(3);
    let observed_tactic_names: BTreeSet<String> =
        observed_ttps.iter().map(|(t, _)| t.clone()).collect();

    // Build searchable lowercase corpus
    let mut corpus_map = BTreeMap::new();
    corpus_map.insert("numbat_summary".into(), numbat_summary.clone());
    corpus_map.insert("mcprecon_records".into(), JsonValue::Array(mcprecon_records.to_vec()));
    corpus_map.insert("yara_matches".into(), JsonValue::Array(yara_matches.to_vec()));
    corpus_map.insert(
        "memory_string_hits".into(),
        JsonValue::Array(string_hits.iter().map(|s| JsonValue::String(s.clone())).collect()),
    );
    let corpus_lower = JsonValue::Object(corpus_map).to_json_compact().to_ascii_lowercase();

    let mut matched_indicators: Vec<JsonValue> = Vec::new();

    struct Candidate {
        actor: String,
        tool: String,
        tool_key: String,
        status: String,
        confidence: String,
        score: f64,
        matched_indicators: Vec<String>,
        matched_ttps: Vec<String>,
        rationale: String,
        source_publisher: String,
        source_title: String,
        source_url: String,
        dashboard_url: String,
    }
    let mut candidates: Vec<Candidate> = Vec::new();

    if let Some(tools) = sightings_data.get("tools").and_then(|v| v.as_array()) {
        for tool in tools {
            let tool_name = tool.get_str("name").unwrap_or("").to_string();
            let tool_key = tool.get_str("key").unwrap_or("").to_string();
            let tool_tactics: BTreeSet<String> = tool
                .get("tactics")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let mut tool_iocs: Vec<(String, String, String)> = Vec::new(); // (type, value, fidelity)
            let mut name_hit = false;
            if tool_name.len() >= 5 && contains_word_ascii(&corpus_lower, &tool_name.to_ascii_lowercase()) {
                name_hit = true;
                tool_iocs.push(("tool-name".into(), tool_name.clone(), "medium".into()));
                let mut m = BTreeMap::new();
                m.insert("tool".into(), JsonValue::String(tool_name.clone()));
                m.insert("type".into(), JsonValue::String("tool-name".into()));
                m.insert("value".into(), JsonValue::String(tool_name.clone()));
                m.insert("fidelity".into(), JsonValue::String("medium".into()));
                matched_indicators.push(JsonValue::Object(m));
            }

            let mut seen_vals = BTreeSet::new();
            if let Some(iocs) = tool.get("iocs").and_then(|v| v.as_array()) {
                for ioc in iocs {
                    let val = ioc.get_str("value").unwrap_or("").trim().to_string();
                    if val.len() < 6 || !seen_vals.insert(val.to_ascii_lowercase()) {
                        continue;
                    }
                    if corpus_lower.contains(&val.to_ascii_lowercase()) {
                        let itype = ioc.get_str("type").unwrap_or("indicator").to_string();
                        let fid = ioc.get_str("fidelity").unwrap_or("medium").to_string();
                        tool_iocs.push((itype.clone(), val.clone(), fid.clone()));
                        let mut m = BTreeMap::new();
                        m.insert("tool".into(), JsonValue::String(tool_name.clone()));
                        m.insert("type".into(), JsonValue::String(itype));
                        m.insert("value".into(), JsonValue::String(val));
                        m.insert("fidelity".into(), JsonValue::String(fid));
                        matched_indicators.push(JsonValue::Object(m));
                    }
                }
            }

            let overlap: Vec<String> = observed_tactic_names
                .intersection(&tool_tactics)
                .cloned()
                .collect();

            if let Some(actors) = tool.get("actors").and_then(|v| v.as_array()) {
                for actor_entry in actors {
                    let actor_name = actor_entry.get_str("actor").unwrap_or("").to_string();
                    if actor_name.is_empty() {
                        continue;
                    }
                    let has_direct_ioc = tool_iocs.iter().any(|(t, _, _)| t != "tool-name");
                    let high_fid_ioc = tool_iocs.iter().any(|(_, _, f)| f == "high");

                    let mut score = 0.0_f64;
                    if high_fid_ioc {
                        score += 0.50;
                    } else if has_direct_ioc {
                        score += 0.35;
                    }
                    if name_hit {
                        score += 0.25;
                    }
                    if !observed_tactic_names.is_empty() && !overlap.is_empty() {
                        score += 0.20 * (overlap.len() as f64 / observed_tactic_names.len() as f64);
                    }
                    let status = actor_entry.get_str("status").unwrap_or("reported-use").to_string();
                    if status == "in-the-wild" {
                        score += 0.05;
                    } else if status == "reported-use" {
                        score += 0.02;
                    }
                    score = (score.min(0.95) * 100.0).round() / 100.0;

                    let confidence = if score >= 0.75 && (has_direct_ioc || name_hit) {
                        "High"
                    } else if score >= 0.45 && (has_direct_ioc || name_hit) {
                        "Medium"
                    } else {
                        "Low"
                    }
                    .to_string();

                    let rationale = if !tool_iocs.is_empty() {
                        format!(
                            "Matched {} {} indicator(s) and {} parent TTP theme(s); sightings link {} to {} ({}).",
                            tool_iocs.len(),
                            tool_name,
                            overlap.len(),
                            actor_name,
                            tool_name,
                            status
                        )
                    } else {
                        let t_list = if overlap.is_empty() {
                            "generic agent activity".to_string()
                        } else {
                            overlap.join(", ")
                        };
                        format!(
                            "Low confidence: behavioral TTP overlap only ({}); no {}-specific IOCs observed in the captured artifacts.",
                            t_list, tool_name
                        )
                    };

                    candidates.push(Candidate {
                        actor: actor_name,
                        tool: tool_name.clone(),
                        tool_key: tool_key.clone(),
                        status,
                        confidence,
                        score,
                        matched_indicators: tool_iocs.iter().take(5).map(|(_, v, _)| v.clone()).collect(),
                        matched_ttps: overlap.iter().take(3).cloned().collect(),
                        rationale,
                        source_publisher: actor_entry.get_str("source_publisher").unwrap_or("").to_string(),
                        source_title: actor_entry.get_str("source_title").unwrap_or("").to_string(),
                        source_url: actor_entry
                            .get_str("source_url")
                            .unwrap_or(SIGHTINGS_DASHBOARD_URL)
                            .to_string(),
                        dashboard_url: actor_entry
                            .get_str("dashboard_url")
                            .unwrap_or(SIGHTINGS_DASHBOARD_URL)
                            .to_string(),
                    });
                }
            }
        }
    }

    candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.tool.cmp(&b.tool))
            .then_with(|| a.actor.cmp(&b.actor))
    });

    let mut top_3 = Vec::new();
    let mut seen_actors = BTreeSet::new();
    for cand in candidates {
        if !seen_actors.insert(cand.actor.clone()) {
            continue;
        }
        let rank = top_3.len() + 1;
        let mut obj = BTreeMap::new();
        obj.insert("rank".into(), JsonValue::Number(rank as f64));
        obj.insert("actor".into(), JsonValue::String(cand.actor));
        obj.insert("tool".into(), JsonValue::String(cand.tool));
        obj.insert("tool_key".into(), JsonValue::String(cand.tool_key));
        obj.insert("status".into(), JsonValue::String(cand.status));
        obj.insert("confidence".into(), JsonValue::String(cand.confidence));
        obj.insert("confidence_score".into(), JsonValue::Number(cand.score));
        obj.insert(
            "matched_indicators".into(),
            JsonValue::Array(cand.matched_indicators.into_iter().map(JsonValue::String).collect()),
        );
        obj.insert(
            "matched_ttps".into(),
            JsonValue::Array(cand.matched_ttps.into_iter().map(JsonValue::String).collect()),
        );
        obj.insert("rationale".into(), JsonValue::String(cand.rationale));
        obj.insert("source_publisher".into(), JsonValue::String(cand.source_publisher));
        obj.insert("source_title".into(), JsonValue::String(cand.source_title));
        obj.insert("source_url".into(), JsonValue::String(cand.source_url));
        obj.insert("dashboard_url".into(), JsonValue::String(cand.dashboard_url));
        top_3.push(JsonValue::Object(obj));
        if top_3.len() == 3 {
            break;
        }
    }

    matched_indicators.truncate(25);
    let ttp_json: Vec<JsonValue> = observed_ttps
        .into_iter()
        .map(|(tactic, rationale)| {
            let mut m = BTreeMap::new();
            m.insert("tactic".into(), JsonValue::String(tactic));
            m.insert("rationale".into(), JsonValue::String(rationale));
            JsonValue::Object(m)
        })
        .collect();

    let mut out = BTreeMap::new();
    out.insert("reference".into(), JsonValue::String("AI Offensive Tool Sightings".into()));
    out.insert(
        "dashboard_url".into(),
        JsonValue::String(
            sightings_data
                .get_str("dashboard_url")
                .unwrap_or(SIGHTINGS_DASHBOARD_URL)
                .to_string(),
        ),
    );
    out.insert("observed_ttps".into(), JsonValue::Array(ttp_json));
    out.insert("matched_indicators".into(), JsonValue::Array(matched_indicators));
    out.insert("top_3_threat_actors".into(), JsonValue::Array(top_3));
    JsonValue::Object(out)
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

/// Render a self-contained white-and-blue HTML forensic triage report.
pub fn render_html_report(bundle: &JsonValue) -> String {
    let numbat = bundle.get("numbat_summary");
    let corr = bundle.get("correlation_summary");
    let sources = bundle.get("sources");
    let mapping = bundle.get("threat_intel_mapping");

    let total_numbat = numbat
        .and_then(|v| v.get("total_records"))
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as usize;
    let mcp_count = sources
        .and_then(|v| v.get("mcprecon_records"))
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let yara_count = sources
        .and_then(|v| v.get("yara_matches"))
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let mem_only_urls: Vec<String> = corr
        .and_then(|v| v.get("urls_in_memory_only"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let both_urls: Vec<String> = corr
        .and_then(|v| v.get("urls_in_both"))
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();

    let mut actor_rows = String::new();
    if let Some(actors) = mapping
        .and_then(|v| v.get("top_3_threat_actors"))
        .and_then(|v| v.as_array())
    {
        for a in actors {
            let rank = a.get("rank").and_then(|v| v.as_f64()).unwrap_or(0.0) as usize;
            let name = a.get_str("actor").unwrap_or("");
            let tool = a.get_str("tool").unwrap_or("");
            let conf = a.get_str("confidence").unwrap_or("Low");
            let score = a.get("confidence_score").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let cls = match conf {
                "High" => "badge-high",
                "Medium" => "badge-med",
                _ => "badge-low",
            };
            let inds: Vec<&str> = a
                .get("matched_indicators")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            let ind_str = if inds.is_empty() {
                "None (behavioral overlap only)".to_string()
            } else {
                inds.join(", ")
            };
            let ttps: Vec<&str> = a
                .get("matched_ttps")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect())
                .unwrap_or_default();
            let ttp_str = if ttps.is_empty() { "None".to_string() } else { ttps.join(", ") };
            let rationale = a.get_str("rationale").unwrap_or("");
            let pub_name = a.get_str("source_publisher").filter(|s| !s.is_empty()).unwrap_or("AI Offensive Tool Sightings");
            let dash_url = a.get_str("dashboard_url").unwrap_or(SIGHTINGS_DASHBOARD_URL);

            actor_rows.push_str(&format!(
                "<tr><td><strong>#{} {}</strong></td><td>{}</td><td><span class=\"badge {}\">{}</span> <span class=\"muted\">({:.2})</span></td><td><code>{}</code></td><td>{}</td><td>{} <a href=\"{}\" target=\"_blank\" rel=\"noopener\">{}</a></td></tr>\n",
                rank,
                html_escape(name),
                html_escape(tool),
                cls,
                html_escape(conf),
                score,
                html_escape(&ind_str),
                html_escape(&ttp_str),
                html_escape(rationale),
                html_escape(dash_url),
                html_escape(pub_name)
            ));
        }
    }
    if actor_rows.is_empty() {
        actor_rows.push_str("<tr><td colspan=\"6\">No threat actor mappings available.</td></tr>");
    }

    let format_urls = |items: &[String]| -> String {
        if items.is_empty() {
            "<span class=\"muted\">None</span>".to_string()
        } else {
            let li: String = items
                .iter()
                .map(|u| format!("<li><code>{}</code></li>", html_escape(u)))
                .collect();
            format!("<ul>{}</ul>", li)
        }
    };

    let dash = mapping
        .and_then(|v| v.get_str("dashboard_url"))
        .unwrap_or(SIGHTINGS_DASHBOARD_URL);

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Agent Memory Forensics Report (Rust)</title>
<style>
  :root {{ --navy: #1E3A8A; --blue: #2563EB; --light: #EFF6FF; --border: #CBD5E1; --text: #0F172A; --muted: #475569; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: var(--text); background: #FFFFFF; margin: 0; padding: 28px; line-height: 1.5; }}
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  header {{ border-bottom: 3px solid var(--navy); padding-bottom: 14px; margin-bottom: 22px; }}
  h1 {{ margin: 0 0 6px 0; color: var(--navy); font-size: 24px; }}
  h2 {{ color: var(--navy); font-size: 17px; border-bottom: 1px solid var(--border); padding-bottom: 6px; margin-top: 26px; }}
  .meta {{ color: var(--muted); font-size: 13px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; margin: 18px 0; }}
  .card {{ background: var(--light); border: 1px solid #BFDBFE; border-radius: 8px; padding: 14px; }}
  .card .num {{ font-size: 26px; font-weight: 700; color: var(--navy); }}
  .card .lbl {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13.5px; }}
  th {{ background: var(--navy); color: #FFFFFF; text-align: left; padding: 9px 10px; font-weight: 600; }}
  td {{ border-bottom: 1px solid var(--border); padding: 9px 10px; vertical-align: top; }}
  tr:nth-child(even) td {{ background: #F8FAFC; }}
  code {{ background: #F1F5F9; padding: 2px 5px; border-radius: 4px; font-size: 12.5px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 12px; font-weight: 700; }}
  .badge-high {{ background: #1E3A8A; color: #FFFFFF; }}
  .badge-med {{ background: #BFDBFE; color: #1E3A8A; }}
  .badge-low {{ background: #E2E8F0; color: #334155; }}
  .muted {{ color: var(--muted); font-size: 12.5px; }}
  .two-col {{ display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }}
  .panel {{ border: 1px solid var(--border); border-radius: 8px; padding: 14px; background: #FFFFFF; }}
  a {{ color: var(--blue); text-decoration: none; }}
  footer {{ margin-top: 30px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>AI Agent Memory Forensics &amp; Threat Sightings Report</h1>
    <div class="meta">Collector: Rust port &middot; Schema: {schema} &middot; Sightings reference: <a href="{dash}" target="_blank" rel="noopener">AI Offensive Tool Sightings</a></div>
  </header>
  <div class="grid">
    <div class="card"><div class="num">{total_numbat}</div><div class="lbl">Numbat Disk Records</div></div>
    <div class="card"><div class="num">{mcp_count}</div><div class="lbl">MCPRecon RAM Frames</div></div>
    <div class="card"><div class="num">{yara_count}</div><div class="lbl">YARA Rule Hits</div></div>
    <div class="card"><div class="num">{mem_only_cnt}</div><div class="lbl">Memory-Only URLs</div></div>
  </div>
  <h2>Top 3 Possible Threat Actors (AI Offensive Tool Sightings)</h2>
  <p class="muted">Confidence reflects direct indicator alignment versus behavioral TTP overlap alone. Low confidence indicates no tool-specific IOCs were observed.</p>
  <table>
    <thead><tr><th>Candidate Actor</th><th>Tool</th><th>Confidence</th><th>Matched Indicators</th><th>Parent TTPs</th><th>Assessment &amp; Source</th></tr></thead>
    <tbody>{actor_rows}</tbody>
  </table>
  <h2>Disk vs. Volatile Memory Correlation</h2>
  <div class="two-col">
    <div class="panel"><strong>URLs in Volatile Memory Only (Visibility Gap)</strong>{mem_only_html}</div>
    <div class="panel"><strong>URLs in Both Disk Logs &amp; Memory</strong>{both_html}</div>
  </div>
  <footer>
    Credits: <a href="https://github.com/perplexityai/numbat" target="_blank" rel="noopener">Numbat (Perplexity AI)</a> &middot;
    <a href="https://github.com/BiTLab-BaggiliTruthLab/MCPRecon" target="_blank" rel="noopener">MCPRecon (BiTLab / DFRWS USA 2026)</a> &middot;
    <a href="https://intel.aidefenseindepth.com/#/" target="_blank" rel="noopener">AI Offensive Tool Sightings</a>
  </footer>
</div>
</body>
</html>
"#,
        schema = html_escape(bundle.get_str("schema").unwrap_or("agent-forensics-bundle-v1")),
        dash = html_escape(dash),
        total_numbat = total_numbat,
        mcp_count = mcp_count,
        yara_count = yara_count,
        mem_only_cnt = mem_only_urls.len(),
        actor_rows = actor_rows,
        mem_only_html = format_urls(&mem_only_urls),
        both_html = format_urls(&both_urls),
    )
}
