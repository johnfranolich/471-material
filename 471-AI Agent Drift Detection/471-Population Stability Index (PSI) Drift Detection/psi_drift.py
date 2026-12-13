#!/usr/bin/env python3
"""Population Stability Index (PSI) tool-usage drift detection for AI agents.

Collects agent tool activity from Numbat NDJSON records, MCPRecon carved MCP
JSON-RPC frames, and generic CSV/JSONL event logs, builds a per-agent tool-usage
distribution for a baseline window and a current window, and scores drift with:

    PSI = sum_i (a_i - b_i) * ln(a_i / b_i)

where a_i is the current proportion and b_i the baseline proportion for tool i
(Thomas Prigg, "Agent UEBA: Applying Data Science to AI Security", Antisyphon
Training, 2026-07-29, slides 25-26). Tools and commands seen in the current
window are cross-checked against AI Offensive Tool Sightings so a PSI shift can
be corroborated by a second, independent signal (slide 19: "one engine is a
hypothesis").

Standard library only. Python 3.10+.

Credits:
- Detection design: Thomas Prigg, Antisyphon Training
  https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf
- Numbat by Perplexity AI: https://github.com/perplexityai/numbat
- MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026):
  https://github.com/BiTLab-BaggiliTruthLab/MCPRecon
- AI Offensive Tool Sightings: https://intel.aidefenseindepth.com/#/
"""

from __future__ import annotations

import argparse
import csv
import html
import json
import math
import re
import sys
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

VERSION = "1.0.0"
BASELINE_SCHEMA = "psi-tool-baseline-v1"
RESULTS_SCHEMA = "psi-drift-results-v1"

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SIGHTINGS_JSON = BASE_DIR / "data" / "ai_offensive_tool_sightings.json"
SIGHTINGS_FEED_URL = "https://intel.aidefenseindepth.com/data/app/full.json"
SIGHTINGS_DASHBOARD_URL = "https://intel.aidefenseindepth.com/#/"
# The feed sits behind a bot filter that rejects default library User-Agents.
FETCH_USER_AGENT = "Mozilla/5.0 (compatible; 471-psi-drift/1.0; +https://github.com/johnfranolich/471-material)"

DEFAULT_EPSILON = 1e-4
DEFAULT_MODERATE = 0.10
DEFAULT_SIGNIFICANT = 0.25
DEFAULT_MIN_EVENTS = 30

# Numbat request-side event types. Results, prompts, and messages are not tool usage.
NUMBAT_REQUEST_TYPES = {
    "tool.call", "command.exec", "file.read", "file.write", "file.delete", "network.indicator",
}

# Offensive CLI tooling named in Sightings artefacts. Shared by many frameworks, so
# keyword hits are reported as low fidelity.
OFFENSIVE_CLI_KEYWORDS = [
    "nuclei", "httpx", "katana", "ffuf", "sqlmap", "nmap", "masscan", "naabu", "subfinder",
    "amass", "gobuster", "feroxbuster", "dirsearch", "nikto", "wpscan", "dalfox", "hydra",
    "kerbrute", "impacket", "secretsdump", "mimikatz", "rubeus", "bloodhound", "sharphound",
    "certipy", "netexec", "crackmapexec", "msfconsole", "metasploit", "responder", "chisel",
    "ligolo", "hashcat", "trufflehog", "gitleaks",
]
CLI_KEYWORD_RE = re.compile(r"\b(" + "|".join(map(re.escape, OFFENSIVE_CLI_KEYWORDS)) + r")\b", re.I)


# --------------------------------------------------------------------------- events


@dataclass
class Event:
    agent_id: str
    timestamp: datetime | None
    tool: str
    session_id: str = ""
    source: str = ""
    detail: str = ""


def parse_ts(value: object) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Trim sub-microsecond precision (Numbat may emit nanoseconds).
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def iso(dt: datetime | None) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""


def _iter_files(paths: list[Path], suffixes: set[str]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*") if p.suffix.lower() in suffixes))
        elif path.is_file():
            files.append(path)
        else:
            print(f"Warning: input not found: {path}", file=sys.stderr)
    return files


def _read_jsonl(path: Path) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _argv0(command: str) -> str:
    """Return the basename of the first non-assignment token of a shell command."""
    for tok in command.strip().split():
        if "=" in tok and not tok.startswith(("/", ".")):
            continue  # env assignment like FOO=bar
        if tok in {"sudo", "env", "nohup", "time", "exec"}:
            continue
        return tok.rsplit("/", 1)[-1].strip("'\"") or "unknown"
    return "unknown"


def numbat_tool_key(rec: dict) -> str:
    """Bin label for one Numbat event record.

    mcp_tool -> "mcp:<tool>" (matches MCPRecon), command.exec -> "exec:<argv0>",
    otherwise tool_name, otherwise the normalized event_type.
    """
    if rec.get("mcp_tool"):
        return f"mcp:{rec['mcp_tool']}"
    if rec.get("event_type") == "command.exec" and rec.get("command"):
        return f"exec:{_argv0(str(rec['command']))}"
    if rec.get("tool_name"):
        return str(rec["tool_name"])
    return str(rec.get("event_type") or "unknown")


def numbat_agent_id(rec: dict, mode: str) -> str:
    host = str((rec.get("endpoint") or {}).get("hostname") or "unknown-host")
    agent = str(rec.get("source_agent") or "unknown-agent")
    if mode == "source_agent":
        return agent
    if mode == "host":
        return host
    if mode == "sub_agent":
        sub = rec.get("sub_agent_id") or rec.get("sub_agent")
        return f"{agent}@{host}/{sub}" if sub else f"{agent}@{host}"
    return f"{agent}@{host}"


def load_numbat_events(paths: list[Path], agent_key: str = "agent_host") -> list[Event]:
    """Normalize Numbat event records (record_type == "event") into tool-usage events."""
    seen: set[str] = set()
    events: list[Event] = []
    for path in _iter_files(paths, {".ndjson", ".jsonl", ".json"}):
        for rec in _read_jsonl(path):
            if rec.get("record_type", "event") != "event":
                continue
            if rec.get("event_type") not in NUMBAT_REQUEST_TYPES:
                continue
            key = str(rec.get("event_id") or json.dumps(rec, sort_keys=True))
            if key in seen:
                continue
            seen.add(key)
            detail = " ".join(
                str(rec[f]) for f in ("command", "url", "file_path", "tool_name", "content_preview")
                if rec.get(f)
            )
            if rec.get("tool_input") is not None:
                detail += " " + json.dumps(rec["tool_input"], ensure_ascii=False)
            events.append(Event(
                agent_id=numbat_agent_id(rec, agent_key),
                timestamp=parse_ts(rec.get("timestamp")),
                tool=numbat_tool_key(rec),
                session_id=str(rec.get("session_id") or ""),
                source="numbat",
                detail=detail,
            ))
    return events


def load_mcprecon_events(
    paths: list[Path], agent_id: str | None = None, captured_at: datetime | None = None,
) -> list[Event]:
    """Normalize MCPRecon JSONL into events (tools/call requests only).

    Carved frames have no wall-clock time; every frame inherits the snapshot
    capture time (``captured_at``) so it lands in the window the snapshot covers.
    """
    events: list[Event] = []
    for path in _iter_files(paths, {".jsonl", ".ndjson", ".json"}):
        agent = agent_id or f"mcprecon:{path.stem}"
        seen: set[tuple] = set()
        for rec in _read_jsonl(path):
            if rec.get("method") != "tools/call" or not rec.get("tool"):
                continue
            body = rec.get("json") if isinstance(rec.get("json"), dict) else {}
            # The same frame is often resident at several offsets; dedupe on id+tool+args.
            args = json.dumps((body.get("params") or {}).get("arguments"), sort_keys=True)
            key = (rec.get("session"), rec.get("id"), rec.get("tool"), args)
            if key in seen:
                continue
            seen.add(key)
            events.append(Event(
                agent_id=agent,
                timestamp=captured_at,
                tool=f"mcp:{rec['tool']}",
                session_id=f"mcprecon-{rec.get('session', 0)}",
                source="mcprecon",
                detail=f"{rec['tool']} {args}",
            ))
    return events


def load_generic_events(paths: list[Path]) -> list[Event]:
    """CSV or JSONL with agent_id, timestamp, tool_name [, session_id, detail, count]."""
    events: list[Event] = []
    for path in _iter_files(paths, {".csv", ".jsonl", ".ndjson"}):
        if path.suffix.lower() == ".csv":
            with path.open(newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        else:
            rows = _read_jsonl(path)
        for row in rows:
            tool = row.get("tool_name") or row.get("tool")
            if not tool:
                continue
            count = int(row.get("count") or 1)
            ev = Event(
                agent_id=str(row.get("agent_id") or "unknown-agent"),
                timestamp=parse_ts(row.get("timestamp")),
                tool=str(tool),
                session_id=str(row.get("session_id") or ""),
                source=f"events:{path.name}",
                detail=str(row.get("detail") or ""),
            )
            events.extend([ev] * count)
    return events


# --------------------------------------------------------------------------- PSI core


def band_for(psi: float, moderate: float = DEFAULT_MODERATE, significant: float = DEFAULT_SIGNIFICANT) -> str:
    if psi > significant:
        return "significant"
    if psi >= moderate:
        return "moderate"
    return "stable"


def proportions(counts: dict[str, float]) -> dict[str, float]:
    total = float(sum(counts.values()))
    return {k: (v / total if total else 0.0) for k, v in counts.items()}


def psi_breakdown(
    current_counts: dict[str, float],
    baseline_counts: dict[str, float],
    epsilon: float = DEFAULT_EPSILON,
) -> list[dict]:
    """Per-bin PSI terms over the union of tools, epsilon-floored for empty bins."""
    a_raw = proportions(current_counts)
    b_raw = proportions(baseline_counts)
    rows = []
    for tool in sorted(set(a_raw) | set(b_raw)):
        a = max(a_raw.get(tool, 0.0), epsilon)
        b = max(b_raw.get(tool, 0.0), epsilon)
        status = "seen"
        if b_raw.get(tool, 0.0) == 0.0:
            status = "new"
        elif a_raw.get(tool, 0.0) == 0.0:
            status = "vanished"
        rows.append({
            "tool": tool,
            "baseline_count": baseline_counts.get(tool, 0),
            "current_count": current_counts.get(tool, 0),
            "baseline_pct": round(b_raw.get(tool, 0.0) * 100, 2),
            "current_pct": round(a_raw.get(tool, 0.0) * 100, 2),
            "delta_pct": round((a_raw.get(tool, 0.0) - b_raw.get(tool, 0.0)) * 100, 2),
            "contribution": (a - b) * math.log(a / b),
            "status": status,
        })
    rows.sort(key=lambda r: (-r["contribution"], r["tool"]))
    return rows


def tool_usage_drift(
    current_counts: dict[str, float],
    baseline_counts: dict[str, float],
    epsilon: float = DEFAULT_EPSILON,
) -> float:
    """Slide 26 signature: tool_usage_drift(current_counts, baseline_counts) -> PSI score."""
    if not current_counts or not baseline_counts:
        raise ValueError("both current and baseline counts must be non-empty")
    return float(sum(r["contribution"] for r in psi_breakdown(current_counts, baseline_counts, epsilon)))


# --------------------------------------------------------------------------- baseline state


def make_baseline_state(agent_id: str, counts: dict[str, int], start: datetime | None,
                        end: datetime | None, epsilon: float, note: str = "") -> dict:
    return {
        "schema": BASELINE_SCHEMA,
        "agent_id": agent_id,
        "version": 1,
        "created_at": iso(datetime.now(timezone.utc)),
        "window": {"start": iso(start), "end": iso(end)},
        "event_count": int(sum(counts.values())),
        "epsilon": epsilon,
        "counts": dict(sorted(counts.items())),
        "proportions": {k: round(v, 6) for k, v in sorted(proportions(counts).items())},
        "note": note,
    }


def load_baseline_states(path: Path) -> dict[str, dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data.get("baselines", [data]) if isinstance(data, dict) else data
    out = {}
    for item in items:
        if item.get("schema") != BASELINE_SCHEMA:
            raise ValueError(f"{path}: not a {BASELINE_SCHEMA} file")
        out[item["agent_id"]] = item
    return out


def baseline_age_days(state: dict, now: datetime) -> float | None:
    end = parse_ts((state.get("window") or {}).get("end"))
    return (now - end).total_seconds() / 86400 if end else None


# --------------------------------------------------------------------------- sightings


def compact_sightings(raw: dict) -> dict:
    """Reduce the upstream full.json feed to what drift enrichment needs."""
    if raw.get("schema") == "psi-sightings-compact-v1":
        return raw
    tools = []
    for t in raw.get("tools", []):
        iocs, seen = [], set()
        for ioc in t.get("iocs", []):
            val = str(ioc.get("value") or "").strip()
            if len(val) < 6 or val.lower() in seen or ioc.get("fidelity") == "low":
                continue
            seen.add(val.lower())
            iocs.append({"type": ioc.get("type", "indicator"), "value": val,
                         "fidelity": ioc.get("fidelity", "medium")})
        text = json.dumps({k: t.get(k) for k in
                           ("summary", "about", "commands", "artefacts", "detections", "flows", "strategies")})
        keywords = sorted({m.lower() for m in CLI_KEYWORD_RE.findall(text)})
        techniques = sorted({str(x.get("id")) for x in t.get("ttps", []) if x.get("id")})
        tools.append({
            "key": t.get("key"), "name": t.get("name"),
            "repository": t.get("repository", ""),
            "summary": (t.get("summary") or "")[:300],
            "dashboard_url": f"https://intel.aidefenseindepth.com/#/tools/{t.get('key')}",
            "techniques": techniques, "cli_keywords": keywords, "iocs": iocs,
        })
    return {
        "schema": "psi-sightings-compact-v1",
        "source": "AI Offensive Tool Sightings",
        "dashboard_url": SIGHTINGS_DASHBOARD_URL,
        "feed_url": SIGHTINGS_FEED_URL,
        "attack_version": raw.get("attack_version", ""),
        "snapshot_at": iso(datetime.now(timezone.utc)),
        "tools": tools,
    }


def load_sightings(path: Path | None, fetch_live: bool = False) -> dict:
    if fetch_live:
        try:
            req = urllib.request.Request(SIGHTINGS_FEED_URL, headers={"User-Agent": FETCH_USER_AGENT})
            with urllib.request.urlopen(req, timeout=20) as resp:
                return compact_sightings(json.loads(resp.read().decode("utf-8")))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            print(f"Warning: live Sightings fetch failed ({exc}); using local snapshot.", file=sys.stderr)
    target = path or DEFAULT_SIGHTINGS_JSON
    if target.is_file():
        return compact_sightings(json.loads(target.read_text(encoding="utf-8")))
    return {"schema": "psi-sightings-compact-v1", "tools": []}


def match_sightings(events: list[Event], sightings: dict) -> list[dict]:
    """Match current-window tools/commands to Sightings tool names, IOCs, and CLI keywords."""
    corpus_by_tool: dict[str, str] = defaultdict(str)
    for ev in events:
        corpus_by_tool[ev.tool] += " " + ev.tool + " " + ev.detail
    hits: list[dict] = []
    for st in sightings.get("tools", []):
        name = str(st.get("name") or "")
        name_re = re.compile(rf"(?<![\w-]){re.escape(name.lower())}(?![\w-])") if len(name) >= 5 else None
        iocs = [(i, i["value"].lower()) for i in st.get("iocs", [])]
        kws = set(st.get("cli_keywords", []))
        for tool, corpus in corpus_by_tool.items():
            low = corpus.lower()
            matched = []
            if name_re and name_re.search(low):
                matched.append({"type": "tool-name", "value": name, "fidelity": "medium"})
            for ioc, val in iocs:
                if val in low:
                    matched.append({"type": ioc["type"], "value": ioc["value"], "fidelity": ioc["fidelity"]})
            for kw in sorted(kws & {m.lower() for m in CLI_KEYWORD_RE.findall(low)}):
                matched.append({"type": "cli-keyword", "value": kw, "fidelity": "low"})
            if matched:
                hits.append({
                    "agent_tool": tool, "sightings_tool": name, "sightings_key": st.get("key"),
                    "dashboard_url": st.get("dashboard_url", SIGHTINGS_DASHBOARD_URL),
                    "matches": matched,
                    "max_fidelity": max((m["fidelity"] for m in matched),
                                        key=lambda f: {"low": 0, "medium": 1, "high": 2}.get(f, 0)),
                })
    hits.sort(key=lambda h: ({"high": 0, "medium": 1, "low": 2}[h["max_fidelity"]], h["sightings_tool"], h["agent_tool"]))
    return hits


# --------------------------------------------------------------------------- analysis


@dataclass
class Config:
    split: datetime | None = None
    baseline_start: datetime | None = None
    baseline_end: datetime | None = None
    current_start: datetime | None = None
    current_end: datetime | None = None
    epsilon: float = DEFAULT_EPSILON
    moderate: float = DEFAULT_MODERATE
    significant: float = DEFAULT_SIGNIFICANT
    min_events: int = DEFAULT_MIN_EVENTS
    max_baseline_age_days: float = 30.0
    series_period: str | None = None  # "day" | "week"
    series_baseline: str = "fixed"    # "fixed" | "rolling"
    baselines: dict[str, dict] = field(default_factory=dict)


def _in(ts: datetime | None, start: datetime | None, end: datetime | None) -> bool:
    if ts is None:
        return False
    return (start is None or ts >= start) and (end is None or ts < end)


def split_windows(events: list[Event], cfg: Config) -> tuple[list[Event], list[Event], dict]:
    """Return (baseline, current, window-info) for one agent's events.

    Undated events (e.g. MCPRecon without --mcprecon-time) are always current.
    """
    dated = [e for e in events if e.timestamp]
    undated = [e for e in events if not e.timestamp]
    if cfg.baseline_start or cfg.baseline_end or cfg.current_start or cfg.current_end:
        base = [e for e in dated if _in(e.timestamp, cfg.baseline_start, cfg.baseline_end)]
        cur = [e for e in dated if _in(e.timestamp, cfg.current_start, cfg.current_end)] + undated
        info = {"mode": "explicit", "baseline": [iso(cfg.baseline_start), iso(cfg.baseline_end)],
                "current": [iso(cfg.current_start), iso(cfg.current_end)]}
        return base, cur, info
    if cfg.split is None and dated:
        lo, hi = min(e.timestamp for e in dated), max(e.timestamp for e in dated)
        split, mode = lo + (hi - lo) / 2, "midpoint"
    else:
        split, mode = cfg.split, "split"
    base = [e for e in dated if split and e.timestamp < split]
    cur = [e for e in dated if split and e.timestamp >= split] + undated
    return base, cur, {"mode": mode, "split": iso(split)}


def _period_key(ts: datetime, period: str) -> str:
    if period == "day":
        return ts.strftime("%Y-%m-%d")
    y, w, _ = ts.isocalendar()
    return f"{y}-W{w:02d}"


def verdict(band: str, hits: list[dict], low_sample: bool) -> tuple[str, str]:
    strong_intel = any(h["max_fidelity"] in {"high", "medium"} for h in hits)
    if band == "significant" and strong_intel:
        v, why = "ESCALATE", "PSI shift corroborated by AI Offensive Tool Sightings indicators on the same agent and window."
    elif band == "significant":
        v, why = "INVESTIGATE", "Significant PSI shift from one engine only; corroborate with sequence, permission, or cadence drift."
    elif band == "moderate":
        v, why = "WATCH", "Moderate shift; track for persistence across the next windows before acting."
    elif hits:
        v, why = "REVIEW", "Tool mix is stable but current activity matches Sightings indicators."
    else:
        v, why = "OK", "Tool mix is consistent with the baseline."
    if low_sample:
        why += " Low sample size: treat PSI as indicative only."
    return v, why


def analyze_agent(agent_id: str, events: list[Event], cfg: Config, sightings: dict,
                  now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    base_events, cur_events, window = split_windows(events, cfg)
    notes: list[str] = []
    state = cfg.baselines.get(agent_id)
    if state:
        baseline_counts = {k: int(v) for k, v in state["counts"].items()}
        if window["mode"] == "midpoint":
            # No window flags: with a stored baseline, every collected event is "current".
            cur_events = list(events)
            window = {"mode": "all-current"}
        window = {**window, "baseline_source": "stored-state", "baseline_window": state.get("window")}
        age = baseline_age_days(state, now)
        if age is not None and age > cfg.max_baseline_age_days:
            notes.append(f"Stored baseline is {age:.0f} days old (> {cfg.max_baseline_age_days:.0f}); "
                         "re-baseline through a gated review before trusting comparisons.")
    else:
        baseline_counts = dict(Counter(e.tool for e in base_events))
    current_counts = dict(Counter(e.tool for e in cur_events))

    result: dict = {
        "agent_id": agent_id,
        "sources": sorted({e.source for e in events}),
        "window": window,
        "baseline_events": int(sum(baseline_counts.values())),
        "current_events": int(sum(current_counts.values())),
        "sessions_current": len({e.session_id for e in cur_events if e.session_id}),
    }
    if not baseline_counts or not current_counts:
        result.update({"psi": None, "band": "insufficient-data", "verdict": "NO-BASELINE" if not baseline_counts else "NO-CURRENT",
                       "rationale": "Need events in both the baseline and current windows.", "bins": [],
                       "sightings": match_sightings(cur_events, sightings), "notes": notes})
        return result

    bins = psi_breakdown(current_counts, baseline_counts, cfg.epsilon)
    psi = sum(b["contribution"] for b in bins)
    band = band_for(psi, cfg.moderate, cfg.significant)
    low_sample = min(result["baseline_events"], result["current_events"]) < cfg.min_events
    hits = match_sightings(cur_events, sightings)
    v, why = verdict(band, hits, low_sample)
    new_tools = [b["tool"] for b in bins if b["status"] == "new"]
    if new_tools:
        notes.append("New tools absent from baseline: " + ", ".join(new_tools))
    for b in bins:
        b["contribution"] = round(b["contribution"], 4)
    result.update({
        "psi": round(psi, 4), "band": band, "verdict": v, "rationale": why,
        "low_sample": low_sample, "bins": bins, "sightings": hits, "notes": notes,
    })
    if cfg.series_period:
        result["series"] = series(events, cfg, baseline_counts if state else None)
    return result


def series(events: list[Event], cfg: Config, stored: dict[str, int] | None = None) -> list[dict]:
    """PSI per period against a fixed first-period (or stored) baseline or the prior period."""
    buckets: dict[str, Counter] = defaultdict(Counter)
    for e in events:
        if e.timestamp:
            buckets[_period_key(e.timestamp, cfg.series_period or "week")][e.tool] += 1
    keys = sorted(buckets)
    out = []
    if not keys:
        return out
    anchor = dict(stored) if stored else dict(buckets[keys[0]])
    for i, k in enumerate(keys):
        cur = dict(buckets[k])
        ref = anchor if cfg.series_baseline == "fixed" or i == 0 else dict(buckets[keys[i - 1]])
        p = tool_usage_drift(cur, ref, cfg.epsilon)
        out.append({"period": k, "events": int(sum(cur.values())), "psi": round(p, 4),
                    "band": band_for(p, cfg.moderate, cfg.significant),
                    "mix": {t: round(v, 4) for t, v in sorted(proportions(cur).items())}})
    return out


def run_analysis(events: list[Event], cfg: Config, sightings: dict, now: datetime | None = None) -> dict:
    by_agent: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_agent[e.agent_id].append(e)
    agents = [analyze_agent(a, sorted(evs, key=lambda e: e.timestamp or datetime.max.replace(tzinfo=timezone.utc)),
                            cfg, sightings, now) for a, evs in sorted(by_agent.items())]
    order = {"ESCALATE": 0, "INVESTIGATE": 1, "REVIEW": 2, "WATCH": 3, "OK": 4, "NO-BASELINE": 5, "NO-CURRENT": 6}
    agents.sort(key=lambda r: (order.get(r["verdict"], 9), -(r["psi"] or 0), r["agent_id"]))
    return {
        "schema": RESULTS_SCHEMA,
        "tool": "471 PSI Drift Detection (python)",
        "version": VERSION,
        "generated_at": iso(now or datetime.now(timezone.utc)),
        "formula": "PSI = sum_i (a_i - b_i) * ln(a_i / b_i)",
        "thresholds": {"stable": f"< {cfg.moderate}", "moderate": f"{cfg.moderate} - {cfg.significant}",
                       "significant": f"> {cfg.significant}"},
        "epsilon": cfg.epsilon,
        "event_count": len(events),
        "agent_count": len(agents),
        "summary": dict(Counter(a["verdict"] for a in agents)),
        "agents": agents,
        "credits": CREDITS,
    }


CREDITS = [
    {"name": "Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)",
     "url": "https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf"},
    {"name": "Numbat by Perplexity AI", "url": "https://github.com/perplexityai/numbat"},
    {"name": "MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)",
     "url": "https://github.com/BiTLab-BaggiliTruthLab/MCPRecon"},
    {"name": "AI Offensive Tool Sightings", "url": "https://intel.aidefenseindepth.com/#/"},
]


# --------------------------------------------------------------------------- reports


def render_markdown(results: dict) -> str:
    L = ["# PSI Tool-Usage Drift Report", "",
         f"Generated {results['generated_at']} by {results['tool']} {results['version']}. "
         f"{results['event_count']} events across {results['agent_count']} agent(s).", "",
         f"Formula: `{results['formula']}`. Bands: stable {results['thresholds']['stable']}, "
         f"moderate {results['thresholds']['moderate']}, significant {results['thresholds']['significant']}.", "",
         "| Agent | PSI | Band | Verdict | Baseline n | Current n | Sightings hits |",
         "| --- | ---: | --- | --- | ---: | ---: | ---: |"]
    for a in results["agents"]:
        psi = "n/a" if a["psi"] is None else f"{a['psi']:.4f}"
        L.append(f"| `{a['agent_id']}` | {psi} | {a['band']} | **{a['verdict']}** | {a['baseline_events']} | "
                 f"{a['current_events']} | {len(a['sightings'])} |")
    for a in results["agents"]:
        L += ["", f"## {a['agent_id']}", "", f"**{a['verdict']}**: {a['rationale']}", "",
              f"Window: `{json.dumps(a['window'])}`. Sources: {', '.join(a['sources'])}.", ""]
        if a["bins"]:
            L += ["| Tool | Baseline % | Current % | Delta pts | PSI term | Status |",
                  "| --- | ---: | ---: | ---: | ---: | --- |"]
            for b in a["bins"]:
                L.append(f"| `{b['tool']}` | {b['baseline_pct']:.1f} | {b['current_pct']:.1f} | "
                         f"{b['delta_pct']:+.1f} | {b['contribution']:.4f} | {b['status']} |")
            L.append(f"| **Total** | | | | **{a['psi']:.4f}** | |")
        if a.get("series"):
            L += ["", "| Period | Events | PSI | Band |", "| --- | ---: | ---: | --- |"]
            L += [f"| {s['period']} | {s['events']} | {s['psi']:.4f} | {s['band']} |" for s in a["series"]]
        if a["sightings"]:
            L += ["", "AI Offensive Tool Sightings matches:", ""]
            for h in a["sightings"]:
                vals = ", ".join(f"{m['type']}=`{m['value']}` ({m['fidelity']})" for m in h["matches"])
                L.append(f"- `{h['agent_tool']}` matches [{h['sightings_tool']}]({h['dashboard_url']}): {vals}")
        for n in a["notes"]:
            L.append(f"- Note: {n}")
    L += ["", "## Credits", ""] + [f"- [{c['name']}]({c['url']})" for c in results["credits"]]
    return "\n".join(L) + "\n"


def render_html(results: dict) -> str:
    esc = html.escape
    color = {"ESCALATE": "#b91c1c", "INVESTIGATE": "#c2410c", "REVIEW": "#a16207", "WATCH": "#1d4ed8", "OK": "#15803d"}
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        "<title>PSI Tool-Usage Drift Report</title><style>",
        "body{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;max-width:1000px;color:#0f172a;padding:0 1rem}",
        "h1{color:#1e3a8a}h2{color:#1e40af;border-bottom:1px solid #cbd5e1;padding-bottom:.25rem;margin-top:2rem}",
        "table{border-collapse:collapse;width:100%;margin:.75rem 0;font-size:.9rem}",
        "th,td{border:1px solid #cbd5e1;padding:.35rem .5rem;text-align:left}th{background:#eff6ff}",
        "td.n{text-align:right;font-variant-numeric:tabular-nums}.v{color:#fff;padding:.1rem .45rem;border-radius:4px;font-weight:600}",
        ".bar{display:inline-block;height:.6rem;background:#2563eb;vertical-align:middle}.bar.c{background:#dc2626}",
        "code{background:#f1f5f9;padding:0 .2rem;border-radius:3px}.muted{color:#475569}</style></head><body>",
        "<h1>PSI Tool-Usage Drift Report</h1>",
        f"<p class='muted'>Generated {esc(results['generated_at'])} by {esc(results['tool'])} {esc(results['version'])}. "
        f"{results['event_count']} events, {results['agent_count']} agent(s). Formula <code>{esc(results['formula'])}</code>. "
        f"Bands: stable {esc(results['thresholds']['stable'])}, moderate {esc(results['thresholds']['moderate'])}, "
        f"significant {esc(results['thresholds']['significant'])}.</p>",
        "<table><tr><th>Agent</th><th>PSI</th><th>Band</th><th>Verdict</th><th>Baseline n</th><th>Current n</th><th>Sightings</th></tr>",
    ]
    for a in results["agents"]:
        psi = "n/a" if a["psi"] is None else f"{a['psi']:.4f}"
        c = color.get(a["verdict"], "#334155")
        parts.append(f"<tr><td><code>{esc(a['agent_id'])}</code></td><td class='n'>{psi}</td><td>{esc(a['band'])}</td>"
                     f"<td><span class='v' style='background:{c}'>{esc(a['verdict'])}</span></td>"
                     f"<td class='n'>{a['baseline_events']}</td><td class='n'>{a['current_events']}</td>"
                     f"<td class='n'>{len(a['sightings'])}</td></tr>")
    parts.append("</table>")
    for a in results["agents"]:
        parts.append(f"<h2>{esc(a['agent_id'])}</h2><p><strong>{esc(a['verdict'])}</strong>: {esc(a['rationale'])}</p>")
        parts.append(f"<p class='muted'>Window {esc(json.dumps(a['window']))}. Sources: {esc(', '.join(a['sources']))}.</p>")
        if a["bins"]:
            parts.append("<table><tr><th>Tool</th><th>Baseline</th><th>Current</th><th>Delta pts</th><th>PSI term</th><th>Status</th></tr>")
            for b in a["bins"]:
                parts.append(
                    f"<tr><td><code>{esc(b['tool'])}</code></td>"
                    f"<td><span class='bar' style='width:{b['baseline_pct'] * 1.5:.0f}px'></span> {b['baseline_pct']:.1f}%</td>"
                    f"<td><span class='bar c' style='width:{b['current_pct'] * 1.5:.0f}px'></span> {b['current_pct']:.1f}%</td>"
                    f"<td class='n'>{b['delta_pct']:+.1f}</td><td class='n'>{b['contribution']:.4f}</td><td>{esc(b['status'])}</td></tr>")
            parts.append(f"<tr><th>Total</th><td></td><td></td><td></td><th class='n'>{a['psi']:.4f}</th><td></td></tr></table>")
        if a.get("series"):
            parts.append("<table><tr><th>Period</th><th>Events</th><th>PSI</th><th>Band</th></tr>")
            parts += [f"<tr><td>{esc(s['period'])}</td><td class='n'>{s['events']}</td><td class='n'>{s['psi']:.4f}</td>"
                      f"<td>{esc(s['band'])}</td></tr>" for s in a["series"]]
            parts.append("</table>")
        if a["sightings"]:
            parts.append("<p>AI Offensive Tool Sightings matches:</p><ul>")
            for h in a["sightings"]:
                vals = ", ".join(f"{esc(m['type'])}=<code>{esc(m['value'])}</code> ({esc(m['fidelity'])})" for m in h["matches"])
                parts.append(f"<li><code>{esc(h['agent_tool'])}</code> matches "
                             f"<a href='{esc(h['dashboard_url'])}'>{esc(h['sightings_tool'])}</a>: {vals}</li>")
            parts.append("</ul>")
        if a["notes"]:
            parts.append("<ul>" + "".join(f"<li>{esc(n)}</li>" for n in a["notes"]) + "</ul>")
    parts.append("<h2>Credits</h2><ul>")
    parts += [f"<li><a href='{esc(c['url'])}'>{esc(c['name'])}</a></li>" for c in results["credits"]]
    parts.append("</ul></body></html>")
    return "\n".join(parts) + "\n"


# --------------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="PSI tool-usage drift detection for AI agents (Numbat, MCPRecon, Sightings).")
    p.add_argument("--numbat", nargs="*", type=Path, default=[], help="Numbat NDJSON files or directories")
    p.add_argument("--numbat-agent-key", choices=["agent_host", "source_agent", "host", "sub_agent"],
                   default="agent_host", help="How to derive agent_id from Numbat records (default source_agent@hostname)")
    p.add_argument("--mcprecon", nargs="*", type=Path, default=[], help="MCPRecon JSONL output files")
    p.add_argument("--mcprecon-agent", help="agent_id to assign MCPRecon frames (default mcprecon:<file stem>)")
    p.add_argument("--mcprecon-time", help="Memory snapshot capture time (ISO 8601) applied to carved frames")
    p.add_argument("--events", nargs="*", type=Path, default=[], help="Generic CSV/JSONL: agent_id,timestamp,tool_name[,count]")
    p.add_argument("--split", help="ISO timestamp: events before are baseline, at/after are current")
    p.add_argument("--baseline-start"), p.add_argument("--baseline-end")
    p.add_argument("--current-start"), p.add_argument("--current-end")
    p.add_argument("--baseline-state", type=Path, help="Load stored baseline distribution(s) instead of a baseline window")
    p.add_argument("--save-baseline", type=Path, help="Write the computed baseline distribution(s) to this file")
    p.add_argument("--max-baseline-age-days", type=float, default=30.0)
    p.add_argument("--epsilon", type=float, default=DEFAULT_EPSILON, help="Floor for empty bins (default 1e-4)")
    p.add_argument("--moderate", type=float, default=DEFAULT_MODERATE)
    p.add_argument("--significant", type=float, default=DEFAULT_SIGNIFICANT)
    p.add_argument("--min-events", type=int, default=DEFAULT_MIN_EVENTS)
    p.add_argument("--series", choices=["day", "week"], help="Also score every day/week against the baseline")
    p.add_argument("--series-baseline", choices=["fixed", "rolling"], default="fixed")
    p.add_argument("--agent", action="append", help="Only analyze these agent_id values")
    p.add_argument("--sightings", type=Path, help="Sightings snapshot (compact or full.json)")
    p.add_argument("--fetch-sightings", action="store_true", help="Pull the live Sightings feed")
    p.add_argument("--write-sightings-snapshot", type=Path, help="Save the loaded Sightings data in compact form")
    p.add_argument("--output", type=Path, help="Write JSON results here (default stdout)")
    p.add_argument("--markdown", type=Path), p.add_argument("--html", type=Path)
    p.add_argument("--fail-on", choices=["moderate", "significant", "escalate"],
                   help="Exit 2 when any agent reaches this level (for CI or SIEM jobs)")
    p.add_argument("--version", action="version", version=VERSION)
    return p


def _ts_arg(val: str | None, name: str) -> datetime | None:
    if val is None:
        return None
    dt = parse_ts(val)
    if dt is None:
        raise SystemExit(f"error: {name} is not a valid ISO 8601 timestamp: {val}")
    return dt


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    events = load_numbat_events(args.numbat, args.numbat_agent_key) if args.numbat else []
    events += load_mcprecon_events(args.mcprecon, args.mcprecon_agent, _ts_arg(args.mcprecon_time, "--mcprecon-time"))
    events += load_generic_events(args.events)
    if args.agent:
        events = [e for e in events if e.agent_id in set(args.agent)]
    sightings = load_sightings(args.sightings, args.fetch_sightings)
    if args.write_sightings_snapshot:
        args.write_sightings_snapshot.write_text(json.dumps(sightings, indent=2) + "\n", encoding="utf-8")
    if not events:
        print("error: no tool-usage events collected; pass --numbat, --mcprecon, or --events", file=sys.stderr)
        return 1
    cfg = Config(
        split=_ts_arg(args.split, "--split"),
        baseline_start=_ts_arg(args.baseline_start, "--baseline-start"),
        baseline_end=_ts_arg(args.baseline_end, "--baseline-end"),
        current_start=_ts_arg(args.current_start, "--current-start"),
        current_end=_ts_arg(args.current_end, "--current-end"),
        epsilon=args.epsilon, moderate=args.moderate, significant=args.significant,
        min_events=args.min_events, max_baseline_age_days=args.max_baseline_age_days,
        series_period=args.series, series_baseline=args.series_baseline,
        baselines=load_baseline_states(args.baseline_state) if args.baseline_state else {},
    )
    results = run_analysis(events, cfg, sightings)

    if args.save_baseline:
        by_agent: dict[str, list[Event]] = defaultdict(list)
        for e in events:
            by_agent[e.agent_id].append(e)
        states = []
        for agent, evs in sorted(by_agent.items()):
            base, _, _ = split_windows(evs, cfg)
            if base:
                ts = [e.timestamp for e in base if e.timestamp]
                states.append(make_baseline_state(agent, dict(Counter(e.tool for e in base)),
                                                  min(ts) if ts else None, max(ts) if ts else None, cfg.epsilon))
        args.save_baseline.write_text(json.dumps({"baselines": states}, indent=2) + "\n", encoding="utf-8")

    out = json.dumps(results, indent=2) + "\n"
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    if args.markdown:
        args.markdown.write_text(render_markdown(results), encoding="utf-8")
    if args.html:
        args.html.write_text(render_html(results), encoding="utf-8")
    for a in results["agents"]:
        psi = "n/a" if a["psi"] is None else f"{a['psi']:.4f}"
        print(f"[{a['verdict']:<11}] {a['agent_id']}  PSI={psi} ({a['band']})", file=sys.stderr)

    if args.fail_on:
        levels = {"moderate": {"moderate", "significant"}, "significant": {"significant"}}
        for a in results["agents"]:
            if args.fail_on == "escalate" and a["verdict"] == "ESCALATE":
                return 2
            if args.fail_on in levels and a["band"] in levels[args.fail_on]:
                return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
