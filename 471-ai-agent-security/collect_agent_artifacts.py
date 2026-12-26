#!/usr/bin/env python3
"""Collect and aggregate Numbat, MCPRecon, YARA, and memory strings into an LLM-readable
JSON bundle, map TTPs/indicators against AI Offensive Tool Sightings, and emit an HTML report.

Credits:
- Numbat by Perplexity AI: https://github.com/perplexityai/numbat
- MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026):
  https://github.com/BiTLab-BaggiliTruthLab/MCPRecon
- AI Offensive Tool Sightings: https://intel.aidefenseindepth.com/#/
"""

import argparse
import html
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_YARA_RULES = BASE_DIR / "rules" / "agent_runtime_artifacts.yar"
DEFAULT_SIGHTINGS_JSON = BASE_DIR / "data" / "ai_offensive_tool_sightings.json"
SIGHTINGS_FEED_URL = "https://intel.aidefenseindepth.com/data/app/full.json"
SIGHTINGS_DASHBOARD_URL = "https://intel.aidefenseindepth.com/#/"

KEYWORDS = re.compile(
    r"(\.claude/file-history|CLAUDE\.md|--continue|jsonrpc|tools/call|http://|https://)",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+", re.IGNORECASE)

TACTIC_PREFIX_MAP = {
    "T1595": "Reconnaissance", "T1592": "Reconnaissance", "T1590": "Reconnaissance",
    "T1588": "Resource Development", "T1583": "Resource Development",
    "T1190": "Initial Access", "T1078": "Initial Access", "T1133": "Initial Access",
    "T1059": "Execution", "T1203": "Execution",
    "T1505": "Persistence", "T1098": "Persistence", "T1136": "Persistence",
    "T1068": "Privilege Escalation", "T1548": "Privilege Escalation",
    "T1070": "Defense Evasion", "T1027": "Defense Evasion", "T1036": "Defense Evasion",
    "T1558": "Credential Access", "T1003": "Credential Access", "T1110": "Credential Access", "T1552": "Credential Access",
    "T1046": "Discovery", "T1082": "Discovery", "T1087": "Discovery", "T1580": "Discovery", "T1083": "Discovery",
    "T1021": "Lateral Movement",
    "T1530": "Collection", "T1005": "Collection",
    "T1071": "Command and Control", "T1105": "Command and Control", "T1090": "Command and Control", "T1102": "Command and Control",
    "T1041": "Exfiltration", "T1567": "Exfiltration", "T1048": "Exfiltration",
}


def run_cmd(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return proc.stdout
    except FileNotFoundError:
        print(f"Warning: command not found: {cmd[0]}", file=sys.stderr)
        return ""


def parse_jsonl(raw: str) -> list[dict]:
    records = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                records.append(obj)
        except json.JSONDecodeError:
            continue
    return records


def _numbat_record_key(rec: dict) -> str:
    for field in ("event_id", "finding_id", "decision_id", "indicator_id"):
        val = rec.get(field)
        if val:
            return f"{field}:{val}"
    return "raw:" + json.dumps(rec, sort_keys=True, separators=(",", ":"))


def _record_timestamp(rec: dict) -> str:
    return str(rec.get("timestamp") or rec.get("detected_at") or "")


def collect_numbat_records(
    input_paths: list[Path] | None = None,
    agent: str | None = None,
    run_live: bool = True,
) -> list[dict]:
    """Collect, deduplicate, and chronologically sort Numbat NDJSON records."""
    raw_records: list[dict] = []

    if input_paths:
        files: list[Path] = []
        for path in input_paths:
            if path.is_dir():
                files.extend(sorted(p for p in path.rglob("*") if p.suffix.lower() in {".ndjson", ".jsonl"}))
            elif path.is_file():
                files.append(path)
            else:
                print(f"Warning: numbat input not found: {path}", file=sys.stderr)
        for file_path in files:
            raw_records.extend(parse_jsonl(file_path.read_text(encoding="utf-8", errors="replace")))
    elif run_live:
        cmd = ["numbat", "scan", "--emit", "all"]
        if agent:
            cmd.extend(["--agent", agent])
        raw_records.extend(parse_jsonl(run_cmd(cmd)))

    deduped: dict[str, dict] = {}
    for rec in raw_records:
        deduped.setdefault(_numbat_record_key(rec), rec)

    return sorted(deduped.values(), key=_record_timestamp)


def extract_urls_from_obj(obj: object) -> set[str]:
    return set(URL_RE.findall(json.dumps(obj, ensure_ascii=False)))


def aggregate_numbat_records(records: list[dict]) -> dict:
    """Aggregate Numbat NDJSON records by type, agent, session, tools, URLs, and findings."""
    by_record_type: Counter[str] = Counter()
    by_agent: Counter[str] = Counter()
    sessions: dict[str, dict] = {}
    observed_tools: set[str] = set()
    observed_urls: set[str] = set()
    findings: list[dict] = []
    timestamps: list[str] = []

    for rec in records:
        rec_type = str(rec.get("record_type") or "unknown")
        by_record_type[rec_type] += 1

        src_agent = str(rec.get("source_agent") or "unknown")
        by_agent[src_agent] += 1

        ts = _record_timestamp(rec)
        if ts:
            timestamps.append(ts)

        tool = rec.get("tool_name")
        if tool:
            observed_tools.add(str(tool))

        rec_urls: set[str] = set()
        if isinstance(rec.get("url"), str) and rec["url"]:
            rec_urls.add(rec["url"])
        for field in ("observed_command", "content_preview"):
            val = rec.get(field)
            if isinstance(val, str):
                rec_urls.update(URL_RE.findall(val))
        observed_urls.update(rec_urls)

        sess_id = str(rec.get("session_id") or "unscoped")
        sess = sessions.setdefault(
            sess_id,
            {
                "record_count": 0,
                "agents": set(),
                "event_types": set(),
                "tools": set(),
                "rule_ids": set(),
                "urls": set(),
                "first_seen": "",
                "last_seen": "",
            },
        )
        sess["record_count"] += 1
        sess["agents"].add(src_agent)
        if rec.get("event_type"):
            sess["event_types"].add(str(rec["event_type"]))
        if tool:
            sess["tools"].add(str(tool))
        if rec.get("rule_id"):
            sess["rule_ids"].add(str(rec["rule_id"]))
        for rid in rec.get("rule_ids") or []:
            sess["rule_ids"].add(str(rid))
        sess["urls"].update(rec_urls)
        if ts:
            if not sess["first_seen"] or ts < sess["first_seen"]:
                sess["first_seen"] = ts
            if not sess["last_seen"] or ts > sess["last_seen"]:
                sess["last_seen"] = ts

        if rec_type == "finding":
            findings.append(
                {
                    "finding_id": rec.get("finding_id"),
                    "rule_id": rec.get("rule_id"),
                    "severity": rec.get("severity"),
                    "title": rec.get("title"),
                    "session_id": sess_id,
                    "timestamp": ts,
                    "observed_command": rec.get("observed_command"),
                }
            )

    serialized_sessions = {
        sid: {
            "record_count": info["record_count"],
            "agents": sorted(info["agents"]),
            "event_types": sorted(info["event_types"]),
            "tools": sorted(info["tools"]),
            "rule_ids": sorted(info["rule_ids"]),
            "urls": sorted(info["urls"]),
            "first_seen": info["first_seen"],
            "last_seen": info["last_seen"],
        }
        for sid, info in sorted(sessions.items())
    }

    return {
        "total_records": len(records),
        "by_record_type": dict(sorted(by_record_type.items())),
        "by_agent": dict(sorted(by_agent.items())),
        "by_session": serialized_sessions,
        "observed_tools": sorted(observed_tools),
        "observed_urls": sorted(observed_urls),
        "findings": findings,
        "time_range": {
            "earliest": min(timestamps) if timestamps else "",
            "latest": max(timestamps) if timestamps else "",
        },
    }


def parse_yara_output(raw: str) -> list[dict]:
    """Parse `yara -s` output into structured rule match objects."""
    results: list[dict] = []
    current: dict | None = None
    for line in raw.splitlines():
        if not line.strip():
            continue
        if line.startswith("0x") and ":" in line and current is not None:
            parts = line.split(":", 2)
            if len(parts) == 3:
                current["matches"].append({
                    "offset": parts[0].strip(),
                    "identifier": parts[1].strip(),
                    "data": parts[2].strip(),
                })
        else:
            tokens = line.split(None, 1)
            rule_name = tokens[0]
            target = tokens[1] if len(tokens) > 1 else ""
            current = {"rule": rule_name, "target": target, "matches": []}
            results.append(current)
    return results


def run_yara(rules_path: Path | None, mem_path: Path) -> list[dict]:
    if rules_path is None or not rules_path.is_file():
        return []
    raw = run_cmd(["yara", "-s", str(rules_path), str(mem_path)])
    return parse_yara_output(raw)


def extract_strings(mem_path: Path, max_hits: int) -> list[str]:
    raw = run_cmd(["strings", "-a", "-n", "8", str(mem_path)])
    hits = [line for line in raw.splitlines() if KEYWORDS.search(line)]
    return hits[:max_hits]


def build_correlation_summary(
    numbat_summary: dict,
    mcprecon_records: list[dict],
    string_hits: list[str],
) -> dict:
    """Compare URLs observed on disk (Numbat) against URLs recovered from volatile memory."""
    disk_urls = set(numbat_summary.get("observed_urls", []))
    mem_urls = extract_urls_from_obj(mcprecon_records) | extract_urls_from_obj(string_hits)
    return {
        "urls_in_numbat_only": sorted(disk_urls - mem_urls),
        "urls_in_memory_only": sorted(mem_urls - disk_urls),
        "urls_in_both": sorted(disk_urls & mem_urls),
    }


def _normalize_raw_sightings(raw_data: dict) -> dict:
    """Normalize either the compact snapshot or upstream full.json into a common structure."""
    if raw_data.get("tools") and "actors" in raw_data["tools"][0]:
        return raw_data

    sources = raw_data.get("sources", {})
    tools = []
    for t in raw_data.get("tools", []):
        tactics = sorted({
            TACTIC_PREFIX_MAP.get(ttp.get("id", "").split(".")[0], "Execution")
            for ttp in t.get("ttps", [])
            if isinstance(ttp, dict) and ttp.get("id")
        })
        iocs = [
            {
                "type": ioc.get("type", "indicator"),
                "value": str(ioc["value"]),
                "fidelity": ioc.get("fidelity", "medium"),
            }
            for ioc in t.get("iocs", [])
            if isinstance(ioc, dict) and ioc.get("value")
        ]
        actors = []
        seen = set()
        for entry in t.get("intel", []):
            if not isinstance(entry, dict) or entry.get("who_type") != "intrusion-set":
                continue
            who = entry.get("who", "").strip()
            src_key = entry.get("source", "")
            src_obj = sources.get(src_key, {})
            for name in ([n.strip() for n in who.split(",")] if "," in who else [who]):
                if not name or name in seen:
                    continue
                seen.add(name)
                actors.append({
                    "actor": name,
                    "status": entry.get("status", "reported-use"),
                    "summary": entry.get("summary", ""),
                    "sectors": entry.get("sectors", []),
                    "source_publisher": src_obj.get("publisher", ""),
                    "source_title": src_obj.get("title", ""),
                    "source_url": src_obj.get("url", SIGHTINGS_DASHBOARD_URL),
                    "dashboard_url": (
                        f"https://intel.aidefenseindepth.com/#/reports/{src_key}"
                        if src_key else SIGHTINGS_DASHBOARD_URL
                    ),
                })
        tools.append({
            "key": t.get("key"),
            "name": t.get("name"),
            "summary": t.get("summary", ""),
            "repository": t.get("repository", ""),
            "tactics": tactics[:6],
            "iocs": iocs,
            "actors": actors,
        })
    return {
        "source": "AI Offensive Tool Sightings",
        "dashboard_url": SIGHTINGS_DASHBOARD_URL,
        "feed_url": SIGHTINGS_FEED_URL,
        "tools": tools,
    }


def load_sightings_data(
    sightings_path: Path | None = None,
    fetch_live: bool = False,
) -> dict:
    """Load AI Offensive Tool Sightings from live feed or local JSON snapshot."""
    if fetch_live:
        try:
            with urllib.request.urlopen(SIGHTINGS_FEED_URL, timeout=10) as resp:
                raw = json.loads(resp.read().decode("utf-8"))
                return _normalize_raw_sightings(raw)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            print(f"Warning: live sightings fetch failed ({exc}); using local snapshot.", file=sys.stderr)

    target = sightings_path or DEFAULT_SIGHTINGS_JSON
    if target and target.is_file():
        return _normalize_raw_sightings(json.loads(target.read_text(encoding="utf-8")))
    return {"source": "AI Offensive Tool Sightings", "dashboard_url": SIGHTINGS_DASHBOARD_URL, "tools": []}


def map_artifacts_to_sightings(
    numbat_summary: dict,
    mcprecon_records: list[dict],
    yara_matches: list[dict],
    string_hits: list[str],
    correlation: dict,
    sightings_data: dict,
) -> dict:
    """Map collected artifacts to parent TTP themes, IOCs, and top 3 possible threat actors."""
    # 1. Identify up to 3 high-level parent TTP themes from observed evidence
    observed_ttps: list[dict] = []
    if correlation.get("urls_in_memory_only") or correlation.get("urls_in_both") or numbat_summary.get("observed_urls"):
        observed_ttps.append({
            "tactic": "Command and Control",
            "rationale": "Outbound URL indicators observed in volatile memory or session logs.",
        })
    if mcprecon_records or numbat_summary.get("observed_tools"):
        observed_ttps.append({
            "tactic": "Execution",
            "rationale": "Automated agent tool calls or MCP JSON-RPC execution frames recovered.",
        })
    if correlation.get("urls_in_memory_only"):
        observed_ttps.append({
            "tactic": "Defense Evasion",
            "rationale": "Activity present in process memory is absent from on-disk session logs.",
        })
    elif any(
        m.get("identifier", "").startswith("$k")
        for rule in yara_matches
        for m in rule.get("matches", [])
    ):
        observed_ttps.append({
            "tactic": "Credential Access",
            "rationale": "API key or credential markers surfaced by YARA memory scanning.",
        })
    observed_ttps = observed_ttps[:3]
    observed_tactic_names = {item["tactic"] for item in observed_ttps}

    # 2. Build searchable evidence corpus
    corpus = json.dumps(
        {
            "numbat_summary": numbat_summary,
            "mcprecon_records": mcprecon_records,
            "yara_matches": yara_matches,
            "memory_string_hits": string_hits,
        },
        ensure_ascii=False,
    ).lower()

    # 3. Match indicators and score candidate (actor, tool) entries
    matched_indicators: list[dict] = []
    candidates: list[dict] = []

    for tool in sightings_data.get("tools", []):
        tool_name = str(tool.get("name") or "")
        tool_key = str(tool.get("key") or "")
        tool_tactics = set(tool.get("tactics", []))
        tool_matched_iocs: list[dict] = []

        # Check explicit tool-name presence (avoid short generic names like "cai")
        name_hit = False
        if len(tool_name) >= 5 and re.search(rf"\b{re.escape(tool_name.lower())}\b", corpus):
            name_hit = True
            hit_obj = {"tool": tool_name, "type": "tool-name", "value": tool_name, "fidelity": "medium"}
            tool_matched_iocs.append(hit_obj)
            matched_indicators.append(hit_obj)

        # Check exact IOC values from sightings dataset
        seen_ioc_vals: set[str] = set()
        for ioc in tool.get("iocs", []):
            val = str(ioc.get("value") or "").strip()
            if len(val) < 6 or val.lower() in seen_ioc_vals:
                continue
            if val.lower() in corpus:
                seen_ioc_vals.add(val.lower())
                hit_obj = {
                    "tool": tool_name,
                    "type": ioc.get("type", "indicator"),
                    "value": val,
                    "fidelity": ioc.get("fidelity", "medium"),
                }
                tool_matched_iocs.append(hit_obj)
                matched_indicators.append(hit_obj)

        tactic_overlap = sorted(observed_tactic_names & tool_tactics)

        for actor_entry in tool.get("actors", []):
            score = 0.0
            has_direct_ioc = any(i["type"] != "tool-name" for i in tool_matched_iocs)
            high_fidelity_ioc = any(i.get("fidelity") == "high" for i in tool_matched_iocs)

            if high_fidelity_ioc:
                score += 0.50
            elif has_direct_ioc:
                score += 0.35
            if name_hit:
                score += 0.25

            if observed_tactic_names and tactic_overlap:
                score += 0.20 * (len(tactic_overlap) / max(len(observed_tactic_names), 1))

            status = actor_entry.get("status", "reported-use")
            if status == "in-the-wild":
                score += 0.05
            elif status == "reported-use":
                score += 0.02

            score = round(min(score, 0.95), 2)

            if score >= 0.75 and (has_direct_ioc or name_hit):
                confidence = "High"
            elif score >= 0.45 and (has_direct_ioc or name_hit):
                confidence = "Medium"
            else:
                confidence = "Low"

            if tool_matched_iocs:
                rationale = (
                    f"Matched {len(tool_matched_iocs)} {tool_name} indicator(s) and "
                    f"{len(tactic_overlap)} parent TTP theme(s); sightings link {actor_entry['actor']} "
                    f"to {tool_name} ({status})."
                )
            else:
                rationale = (
                    f"Low confidence: behavioral TTP overlap only ({', '.join(tactic_overlap) or 'generic agent activity'}); "
                    f"no {tool_name}-specific IOCs observed in the captured artifacts."
                )

            candidates.append({
                "actor": actor_entry["actor"],
                "tool": tool_name,
                "tool_key": tool_key,
                "status": status,
                "confidence": confidence,
                "confidence_score": score,
                "matched_indicators": [i["value"] for i in tool_matched_iocs[:5]],
                "matched_ttps": tactic_overlap[:3],
                "rationale": rationale,
                "source_publisher": actor_entry.get("source_publisher", ""),
                "source_title": actor_entry.get("source_title", ""),
                "source_url": actor_entry.get("source_url", SIGHTINGS_DASHBOARD_URL),
                "dashboard_url": actor_entry.get("dashboard_url", SIGHTINGS_DASHBOARD_URL),
            })

    # Rank by confidence_score desc, preferring distinct actors, and return top 3
    candidates.sort(key=lambda c: (-c["confidence_score"], c["tool"], c["actor"]))
    top_3: list[dict] = []
    seen_actor_names: set[str] = set()
    for cand in candidates:
        if cand["actor"] in seen_actor_names:
            continue
        seen_actor_names.add(cand["actor"])
        cand["rank"] = len(top_3) + 1
        top_3.append(cand)
        if len(top_3) == 3:
            break

    return {
        "reference": "AI Offensive Tool Sightings",
        "dashboard_url": sightings_data.get("dashboard_url", SIGHTINGS_DASHBOARD_URL),
        "observed_ttps": observed_ttps,
        "matched_indicators": matched_indicators[:25],
        "top_3_threat_actors": top_3,
    }


def _esc(val: object) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def render_html_report(bundle: dict) -> str:
    """Render a self-contained white-and-blue HTML forensic triage report."""
    numbat = bundle.get("numbat_summary", {})
    corr = bundle.get("correlation_summary", {})
    sources = bundle.get("sources", {})
    mapping = bundle.get("threat_intel_mapping", {})
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def pill(conf: str) -> str:
        cls = {"High": "badge-high", "Medium": "badge-med", "Low": "badge-low"}.get(conf, "badge-low")
        return f'<span class="badge {cls}">{_esc(conf)}</span>'

    actor_rows = []
    for a in mapping.get("top_3_threat_actors", []):
        inds = ", ".join(a.get("matched_indicators", [])) or "None (behavioral overlap only)"
        ttps = ", ".join(a.get("matched_ttps", [])) or "None"
        src_label = a.get("source_publisher") or "AI Offensive Tool Sightings"
        actor_rows.append(
            f"<tr>"
            f"<td><strong>#{_esc(a.get('rank'))} {_esc(a.get('actor'))}</strong></td>"
            f"<td>{_esc(a.get('tool'))}</td>"
            f"<td>{pill(a.get('confidence', 'Low'))} <span class=\"muted\">({_esc(a.get('confidence_score'))})</span></td>"
            f"<td><code>{_esc(inds)}</code></td>"
            f"<td>{_esc(ttps)}</td>"
            f"<td>{_esc(a.get('rationale'))} "
            f"<a href=\"{_esc(a.get('dashboard_url'))}\" target=\"_blank\" rel=\"noopener\">{_esc(src_label)}</a></td>"
            f"</tr>"
        )
    actors_html = "\n".join(actor_rows) or '<tr><td colspan="6">No threat actor mappings available.</td></tr>'

    ttp_items = "\n".join(
        f"<li><strong>{_esc(t.get('tactic'))}:</strong> {_esc(t.get('rationale'))}</li>"
        for t in mapping.get("observed_ttps", [])
    ) or "<li>No parent TTP themes triggered.</li>"

    ioc_items = "\n".join(
        f"<li><code>{_esc(i.get('value'))}</code> ({_esc(i.get('tool'))} &middot; {_esc(i.get('type'))}, fidelity: {_esc(i.get('fidelity'))})</li>"
        for i in mapping.get("matched_indicators", [])
    ) or "<li>No tool-specific IOCs matched from AI Offensive Tool Sightings.</li>"

    def url_list(items: list[str]) -> str:
        if not items:
            return '<span class="muted">None</span>'
        return "<ul>" + "".join(f"<li><code>{_esc(u)}</code></li>" for u in items) + "</ul>"

    sess_rows = []
    for sid, info in numbat.get("by_session", {}).items():
        sess_rows.append(
            f"<tr><td><code>{_esc(sid)}</code></td>"
            f"<td>{_esc(', '.join(info.get('agents', [])))}</td>"
            f"<td>{_esc(info.get('record_count', 0))}</td>"
            f"<td>{_esc(', '.join(info.get('tools', [])) or '—')}</td>"
            f"<td>{_esc(info.get('first_seen') or '—')}</td></tr>"
        )
    sess_html = "\n".join(sess_rows) or '<tr><td colspan="5">No Numbat sessions recorded.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AI Agent Memory Forensics Report</title>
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
  a:hover {{ text-decoration: underline; }}
  footer {{ margin-top: 30px; padding-top: 12px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>AI Agent Memory Forensics &amp; Threat Sightings Report</h1>
    <div class="meta">Generated: {_esc(generated)} &middot; Schema: {_esc(bundle.get('schema'))} &middot; Sightings reference: <a href="{_esc(mapping.get('dashboard_url', SIGHTINGS_DASHBOARD_URL))}" target="_blank" rel="noopener">AI Offensive Tool Sightings</a></div>
  </header>

  <div class="grid">
    <div class="card"><div class="num">{_esc(numbat.get('total_records', 0))}</div><div class="lbl">Numbat Disk Records</div></div>
    <div class="card"><div class="num">{_esc(len(sources.get('mcprecon_records', [])))}</div><div class="lbl">MCPRecon RAM Frames</div></div>
    <div class="card"><div class="num">{_esc(len(sources.get('yara_matches', [])))}</div><div class="lbl">YARA Rule Hits</div></div>
    <div class="card"><div class="num">{_esc(len(corr.get('urls_in_memory_only', [])))}</div><div class="lbl">Memory-Only URLs</div></div>
  </div>

  <h2>Top 3 Possible Threat Actors (AI Offensive Tool Sightings)</h2>
  <p class="muted">Confidence reflects direct indicator alignment versus behavioral TTP overlap alone. Low confidence indicates no tool-specific IOCs were observed.</p>
  <table>
    <thead>
      <tr><th>Candidate Actor</th><th>Tool</th><th>Confidence</th><th>Matched Indicators</th><th>Parent TTPs</th><th>Assessment &amp; Source</th></tr>
    </thead>
    <tbody>
      {actors_html}
    </tbody>
  </table>

  <h2>Mapped TTP Themes &amp; Matched Indicators</h2>
  <div class="two-col">
    <div class="panel"><strong>Observed Parent TTP Themes</strong><ul>{ttp_items}</ul></div>
    <div class="panel"><strong>Sightings Indicator Matches</strong><ul>{ioc_items}</ul></div>
  </div>

  <h2>Disk vs. Volatile Memory Correlation</h2>
  <div class="two-col">
    <div class="panel"><strong>URLs in Volatile Memory Only (Visibility Gap)</strong>{url_list(corr.get('urls_in_memory_only', []))}</div>
    <div class="panel"><strong>URLs in Both Disk Logs &amp; Memory</strong>{url_list(corr.get('urls_in_both', []))}</div>
  </div>

  <h2>Numbat Session Aggregation</h2>
  <table>
    <thead><tr><th>Session ID</th><th>Agents</th><th>Records</th><th>Tools Observed</th><th>First Seen</th></tr></thead>
    <tbody>{sess_html}</tbody>
  </table>

  <footer>
    Credits: <a href="https://github.com/perplexityai/numbat" target="_blank" rel="noopener">Numbat (Perplexity AI)</a> &middot;
    <a href="https://github.com/BiTLab-BaggiliTruthLab/MCPRecon" target="_blank" rel="noopener">MCPRecon (BiTLab / DFRWS USA 2026)</a> &middot;
    <a href="https://intel.aidefenseindepth.com/#/" target="_blank" rel="noopener">AI Offensive Tool Sightings</a>
  </footer>
</div>
</body>
</html>
"""


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Collect, aggregate, map against AI Offensive Tool Sightings, and report AI agent artifacts."
    )
    parser.add_argument("--memory", required=True, type=Path, help="Path to .vmem/.raw image")
    parser.add_argument("--mcprecon", required=True, type=Path, help="Path to mcprecon.py")
    parser.add_argument(
        "--agent",
        default=None,
        help="Optional agent filter for live `numbat scan` (omitting scans all discovered agents)",
    )
    parser.add_argument(
        "--numbat-input",
        action="append",
        type=Path,
        default=None,
        help="Path to an existing Numbat NDJSON file or directory (repeatable; skips live numbat scan)",
    )
    parser.add_argument(
        "--yara-rules",
        default=DEFAULT_YARA_RULES if DEFAULT_YARA_RULES.is_file() else None,
        type=Path,
        help="Path to YARA rules file (defaults to rules/agent_runtime_artifacts.yar)",
    )
    parser.add_argument(
        "--sightings-json",
        default=DEFAULT_SIGHTINGS_JSON if DEFAULT_SIGHTINGS_JSON.is_file() else None,
        type=Path,
        help="Path to AI Offensive Tool Sightings JSON snapshot",
    )
    parser.add_argument(
        "--fetch-sightings",
        action="store_true",
        help="Attempt to fetch the latest sightings feed from intel.aidefenseindepth.com",
    )
    parser.add_argument("--output", default=Path("agent_forensics_bundle.json"), type=Path)
    parser.add_argument(
        "--html-report",
        default=None,
        type=Path,
        help="Optional path to write a self-contained HTML report",
    )
    parser.add_argument("--max-strings", default=200, type=int)
    args = parser.parse_args()

    numbat_records = collect_numbat_records(input_paths=args.numbat_input, agent=args.agent)
    numbat_summary = aggregate_numbat_records(numbat_records)

    mcprecon_out = run_cmd([
        "python3", str(args.mcprecon), str(args.memory), "--mcp-only", "--emit-raw"
    ])
    mcprecon_records = parse_jsonl(mcprecon_out)
    yara_matches = run_yara(args.yara_rules, args.memory)
    string_hits = extract_strings(args.memory, args.max_strings)
    correlation = build_correlation_summary(numbat_summary, mcprecon_records, string_hits)

    sightings_data = load_sightings_data(args.sightings_json, fetch_live=args.fetch_sightings)
    threat_intel_mapping = map_artifacts_to_sightings(
        numbat_summary, mcprecon_records, yara_matches, string_hits, correlation, sightings_data
    )

    bundle = {
        "schema": "agent-forensics-bundle-v1",
        "numbat_summary": numbat_summary,
        "correlation_summary": correlation,
        "threat_intel_mapping": threat_intel_mapping,
        "sources": {
            "numbat_records": numbat_records,
            "mcprecon_records": mcprecon_records,
            "yara_matches": yara_matches,
            "memory_string_hits": string_hits,
        },
        "llm_prompt_hint": (
            "Review numbat_summary, correlation_summary, and threat_intel_mapping. "
            "Compare disk logs against volatile memory artifacts and verify why each "
            "candidate threat actor received its stated confidence level."
        ),
    }

    args.output.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(f"Wrote {args.output}")

    if args.html_report:
        args.html_report.write_text(render_html_report(bundle), encoding="utf-8")
        print(f"Wrote {args.html_report}")


if __name__ == "__main__":
    main()
