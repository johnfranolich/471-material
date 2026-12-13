"""Shared collectors, AI Offensive Tool Sightings matching, and possible-threat-actor
ranking for the 471 AI Agent Drift Detection labs (PSI, Markov, Jaccard, EWMA).

This file is identical in every lab folder so each lab stays self-contained.
Standard library only. Python 3.10+.

Credits:
- Detection design: Thomas Prigg, "Agent UEBA: Applying Data Science to AI Security",
  Antisyphon Training, 2026-07-29
  https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf
- Numbat by Perplexity AI: https://github.com/perplexityai/numbat
- MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026):
  https://github.com/BiTLab-BaggiliTruthLab/MCPRecon
- AI Offensive Tool Sightings: https://intel.aidefenseindepth.com/#/
"""

from __future__ import annotations

import csv
import json
import math
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

COMMON_VERSION = "2.0.0"
SIGHTINGS_SCHEMA = "drift-sightings-compact-v2"
SIGHTINGS_FEED_URL = "https://intel.aidefenseindepth.com/data/app/full.json"
SIGHTINGS_DASHBOARD_URL = "https://intel.aidefenseindepth.com/#/"
# The feed sits behind a bot filter that rejects default library User-Agents.
FETCH_USER_AGENT = "Mozilla/5.0 (compatible; 471-drift-labs/2.0; +https://github.com/johnfranolich/471-material)"

CREDITS = [
    {"name": "Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)",
     "url": "https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf"},
    {"name": "Numbat by Perplexity AI", "url": "https://github.com/perplexityai/numbat"},
    {"name": "MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)",
     "url": "https://github.com/BiTLab-BaggiliTruthLab/MCPRecon"},
    {"name": "AI Offensive Tool Sightings", "url": "https://intel.aidefenseindepth.com/#/"},
]

# Numbat request-side event types (tool usage). Results/prompts/messages are context.
NUMBAT_REQUEST_TYPES = {
    "tool.call", "command.exec", "file.read", "file.write", "file.delete", "network.indicator",
}
NUMBAT_ALL_ACTIVITY = NUMBAT_REQUEST_TYPES | {
    "tool.result", "command.result", "permission.requested", "permission.approved",
    "permission.denied", "config.agent", "config.mcp", "session.start", "session.end",
}

# Offensive CLI tooling named in Sightings artefacts and the ATT&CK technique each implies.
# Keyword hits are low fidelity because many frameworks share these tools.
CLI_TECHNIQUES = {
    "nuclei": ["T1595.002"], "httpx": ["T1595"], "katana": ["T1595.003"], "ffuf": ["T1595.003"],
    "sqlmap": ["T1190"], "nmap": ["T1046"], "masscan": ["T1046"], "naabu": ["T1046"],
    "subfinder": ["T1596"], "amass": ["T1596"], "gobuster": ["T1595.003"], "feroxbuster": ["T1595.003"],
    "dirsearch": ["T1595.003"], "nikto": ["T1595.002"], "wpscan": ["T1595.002"], "dalfox": ["T1190"],
    "hydra": ["T1110"], "kerbrute": ["T1110.003"], "impacket": ["T1021"], "secretsdump": ["T1003"],
    "mimikatz": ["T1003"], "rubeus": ["T1558"], "bloodhound": ["T1087"], "sharphound": ["T1087"],
    "certipy": ["T1649"], "netexec": ["T1021"], "crackmapexec": ["T1021"], "msfconsole": ["T1203"],
    "metasploit": ["T1203"], "responder": ["T1557"], "chisel": ["T1572"], "ligolo": ["T1572"],
    "hashcat": ["T1110.002"], "trufflehog": ["T1552"], "gitleaks": ["T1552"],
}
CLI_KEYWORD_RE = re.compile(r"\b(" + "|".join(map(re.escape, CLI_TECHNIQUES)) + r")\b", re.I)

# Behaviour tags shared by Sightings artefacts and lab findings (low fidelity).
BEHAVIOUR_PATTERNS = {
    "burst": r"\bbursts?\b|rapid|high[- ]rate|high[- ]volume|requests? (?:about )?a second|per second",
    "parallel": r"parallel|fan-?out|many sessions|concurren|short-lived sandbox",
    "credential-files": r"/etc/shadow|\.env\b|private keys?|credential files?|key ?vault|secrets? (?:store|manager)",
    "scanning": r"scann|enumerat|fingerprint|recon",
    "cloud-identity": r"oauth|app registration|service principal|consent|graph api|entra|app-?id",
    "exfiltration": r"exfiltrat|share(?:d)? externally|upload(?:ed)? to|data theft",
}
BEHAVIOUR_RES = {k: re.compile(v, re.I) for k, v in BEHAVIOUR_PATTERNS.items()}


# --------------------------------------------------------------------------- events


@dataclass
class Event:
    agent_id: str
    timestamp: datetime | None
    tool: str
    session_id: str = ""
    source: str = ""
    detail: str = ""
    event_type: str = ""
    status: str = ""          # success | error | denied | "" (unknown)
    order: int = 0            # source order (file line or MCPRecon offset)
    scopes: list[str] = field(default_factory=list)


def parse_ts(value: object) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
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


def iter_files(paths: list[Path], suffixes: set[str]) -> list[Path]:
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*") if p.suffix.lower() in suffixes))
        elif path.is_file():
            files.append(path)
        else:
            print(f"Warning: input not found: {path}", file=sys.stderr)
    return files


def read_jsonl(path: Path) -> list[dict]:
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


def argv0(command: str) -> str:
    """Basename of the first non-assignment, non-wrapper token of a shell command."""
    for tok in command.strip().split():
        if "=" in tok and not tok.startswith(("/", ".")):
            continue
        if tok in {"sudo", "env", "nohup", "time", "exec"}:
            continue
        return tok.rsplit("/", 1)[-1].strip("'\"") or "unknown"
    return "unknown"


def numbat_tool_key(rec: dict) -> str:
    """mcp_tool -> mcp:<tool>; command.exec -> exec:<argv0>; else tool_name; else event_type."""
    if rec.get("mcp_tool"):
        return f"mcp:{rec['mcp_tool']}"
    if rec.get("event_type") == "command.exec" and rec.get("command"):
        return f"exec:{argv0(str(rec['command']))}"
    if rec.get("tool_name"):
        return str(rec["tool_name"])
    return str(rec.get("event_type") or "unknown")


def numbat_agent_id(rec: dict, mode: str = "agent_host") -> str:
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


def _numbat_status(rec: dict) -> str:
    et = rec.get("event_type")
    if et == "permission.denied":
        return "denied"
    code = rec.get("exit_code")
    if isinstance(code, (int, float)):
        return "success" if code == 0 else "error"
    if et in {"permission.approved"}:
        return "success"
    return ""


def load_numbat_events(paths: list[Path], agent_key: str = "agent_host",
                       event_types: set[str] | None = None) -> list[Event]:
    """Normalize Numbat event records. Defaults to request-side tool usage only."""
    wanted = event_types or NUMBAT_REQUEST_TYPES
    seen: set[str] = set()
    events: list[Event] = []
    order = 0
    for path in iter_files(paths, {".ndjson", ".jsonl", ".json"}):
        for rec in read_jsonl(path):
            order += 1
            if rec.get("record_type", "event") != "event" or rec.get("event_type") not in wanted:
                continue
            key = str(rec.get("event_id") or json.dumps(rec, sort_keys=True))
            if key in seen:
                continue
            seen.add(key)
            detail = " ".join(str(rec[f]) for f in ("command", "url", "file_path", "tool_name", "content_preview")
                              if rec.get(f))
            if rec.get("tool_input") is not None:
                detail += " " + json.dumps(rec["tool_input"], ensure_ascii=False)
            scopes = []
            if rec.get("event_type") == "permission.approved" and rec.get("tool_name"):
                scopes.append(f"perm:{rec['tool_name']}")
            if rec.get("mcp_server"):
                scopes.append(f"mcp-server:{rec['mcp_server']}")
            events.append(Event(
                agent_id=numbat_agent_id(rec, agent_key), timestamp=parse_ts(rec.get("timestamp")),
                tool=numbat_tool_key(rec), session_id=str(rec.get("session_id") or ""), source="numbat",
                detail=detail, event_type=str(rec.get("event_type") or ""), status=_numbat_status(rec),
                order=order, scopes=scopes,
            ))
    return events


def load_mcprecon_events(paths: list[Path], agent_id: str | None = None,
                         captured_at: datetime | None = None) -> list[Event]:
    """Normalize MCPRecon JSONL tools/call requests (deduplicated per session, id, tool, arguments).

    Carved frames carry no wall-clock time; all inherit the snapshot capture time and
    keep the carve offset in ``order`` so sequences can still be rebuilt.
    """
    events: list[Event] = []
    for path in iter_files(paths, {".jsonl", ".ndjson", ".json"}):
        agent = agent_id or f"mcprecon:{path.stem}"
        seen: set[tuple] = set()
        for rec in read_jsonl(path):
            if rec.get("method") != "tools/call" or not rec.get("tool"):
                continue
            body = rec.get("json") if isinstance(rec.get("json"), dict) else {}
            args = json.dumps((body.get("params") or {}).get("arguments"), sort_keys=True)
            session = rec.get("session", 0)
            session = 0 if session is None else session
            key = (session, rec.get("id"), rec.get("tool"), args)
            if key in seen:
                continue
            seen.add(key)
            events.append(Event(
                agent_id=agent, timestamp=captured_at, tool=f"mcp:{rec['tool']}",
                session_id=f"mcprecon-{session}", source="mcprecon", detail=f"{rec['tool']} {args}",
                event_type="tool.call", order=int(rec.get("offset") or 0), scopes=[f"mcp:{rec['tool']}"],
            ))
    return events


# Column aliases accepted by the generic loader (Azure / Entra / Graph activity logs included).
GENERIC_ALIASES = {
    "agent_id": ["agent_id", "AgentId", "AppId", "ServicePrincipalId", "UserPrincipalName", "agent"],
    "timestamp": ["timestamp", "TimeGenerated", "EventTimestamp", "time", "CreatedDateTime"],
    "tool": ["tool_name", "tool", "action", "query_type", "AppDisplayName", "OperationName"],
    "session_id": ["session_id", "SessionId", "trace_id", "TraceId", "CorrelationId", "SignInActivityId"],
    "status": ["status", "ResultType", "ResponseStatusCode", "SignInSuccess", "result"],
    "scopes": ["scopes", "Scopes", "scope", "scp", "Roles", "permissions"],
    "detail": ["detail", "UserAgent", "resource", "RequestUri", "IPAddress", "IpAddress", "command", "url"],
}


def _pick(row: dict, key: str) -> str:
    for alias in GENERIC_ALIASES[key]:
        val = row.get(alias)
        if val not in (None, ""):
            return str(val)
    return ""


def normalize_status(value: str) -> str:
    v = value.strip().lower()
    if v == "":
        return ""
    if v in {"success", "succeeded", "ok", "0", "true", "allowed", "approved"} or re.fullmatch(r"2\d\d", v):
        return "success"
    if v in {"denied", "blocked", "forbidden", "403"}:
        return "denied"
    return "error"


def split_scopes(value: str) -> list[str]:
    return [s for s in re.split(r"[\s,;]+", value.strip()) if s]


def load_generic_events(paths: list[Path]) -> list[Event]:
    """CSV/JSONL rows with agent_id, timestamp, tool_name[, session_id, status, scopes, detail, count]."""
    events: list[Event] = []
    order = 0
    for path in iter_files(paths, {".csv", ".jsonl", ".ndjson"}):
        if path.suffix.lower() == ".csv":
            with path.open(newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
        else:
            rows = read_jsonl(path)
        for row in rows:
            order += 1
            tool = _pick(row, "tool")
            scopes = split_scopes(_pick(row, "scopes"))
            if not tool and not scopes:
                continue
            detail = " ".join(str(row[a]) for a in GENERIC_ALIASES["detail"] if row.get(a) not in (None, ""))
            ev = Event(
                agent_id=_pick(row, "agent_id") or "unknown-agent", timestamp=parse_ts(_pick(row, "timestamp")),
                tool=tool or "scope-use", session_id=_pick(row, "session_id"), source=f"events:{path.name}",
                detail=detail, event_type=str(row.get("event_type") or ""),
                status=normalize_status(_pick(row, "status")), order=order, scopes=scopes,
            )
            count = int(row.get("count") or 1)
            events.extend([ev] * count)
    return events


# --------------------------------------------------------------------------- windows


def split_by_time(events: list[Event], split: datetime | None = None,
                  baseline: tuple[datetime | None, datetime | None] | None = None,
                  current: tuple[datetime | None, datetime | None] | None = None,
                  ) -> tuple[list[Event], list[Event], dict]:
    """Return (baseline, current, window-info). Undated events are always current."""
    def within(ts, rng):
        lo, hi = rng
        return ts is not None and (lo is None or ts >= lo) and (hi is None or ts < hi)

    dated = [e for e in events if e.timestamp]
    undated = [e for e in events if not e.timestamp]
    if (baseline and any(baseline)) or (current and any(current)):
        b = baseline or (None, None)
        c = current or (None, None)
        return ([e for e in dated if within(e.timestamp, b)],
                [e for e in dated if within(e.timestamp, c)] + undated,
                {"mode": "explicit", "baseline": [iso(b[0]), iso(b[1])], "current": [iso(c[0]), iso(c[1])]})
    mode = "split"
    if split is None and dated:
        lo, hi = min(e.timestamp for e in dated), max(e.timestamp for e in dated)
        split, mode = lo + (hi - lo) / 2, "midpoint"
    base = [e for e in dated if split and e.timestamp < split]
    cur = [e for e in dated if split and e.timestamp >= split] + undated
    return base, cur, {"mode": mode, "split": iso(split)}


# --------------------------------------------------------------------------- sightings


def behaviour_tags(text: str) -> list[str]:
    return sorted(tag for tag, rx in BEHAVIOUR_RES.items() if rx.search(text))


def compact_sightings(raw: dict) -> dict:
    """Reduce the upstream full.json feed to what drift enrichment and actor ranking need."""
    if raw.get("schema") == SIGHTINGS_SCHEMA:
        return raw
    sources = raw.get("sources", {})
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
        behaviour_text = " ".join(str(a.get("value", "")) for a in t.get("artefacts", []))
        techniques = sorted({str(x.get("id")) for x in t.get("ttps", []) if x.get("id")})
        actors, seen_actor = [], set()
        unattributed = 0
        for entry in t.get("intel", []):
            if entry.get("who_type") != "intrusion-set":
                if entry.get("who_type") == "unattributed":
                    unattributed += 1
                continue
            src_key = str(entry.get("source") or "")
            src = sources.get(src_key, {})
            for name in [n.strip() for n in str(entry.get("who") or "").split(",")]:
                if not name or name in seen_actor:
                    continue
                seen_actor.add(name)
                actors.append({
                    "actor": name, "status": entry.get("status", "reported-use"),
                    "aliases": entry.get("aliases", []),
                    "summary": (entry.get("summary") or "")[:300],
                    "source_publisher": src.get("publisher", ""), "source_title": src.get("title", ""),
                    "source_url": src.get("url", SIGHTINGS_DASHBOARD_URL),
                    "report_url": f"https://intel.aidefenseindepth.com/#/reports/{src_key}" if src_key
                    else SIGHTINGS_DASHBOARD_URL,
                })
        tools.append({
            "key": t.get("key"), "name": t.get("name"), "repository": t.get("repository", ""),
            "summary": (t.get("summary") or "")[:300],
            "dashboard_url": f"https://intel.aidefenseindepth.com/#/tools/{t.get('key')}",
            "techniques": techniques,
            "cli_keywords": sorted({m.lower() for m in CLI_KEYWORD_RE.findall(text)}),
            "behaviour_tags": behaviour_tags(behaviour_text),
            "iocs": iocs, "actors": actors, "unattributed_sightings": unattributed,
        })
    return {
        "schema": SIGHTINGS_SCHEMA, "source": "AI Offensive Tool Sightings",
        "dashboard_url": SIGHTINGS_DASHBOARD_URL, "feed_url": SIGHTINGS_FEED_URL,
        "attack_version": raw.get("attack_version", ""), "snapshot_at": iso(datetime.now(timezone.utc)),
        "tools": tools,
    }


def load_sightings(path: Path | None, default_path: Path, fetch_live: bool = False) -> dict:
    if fetch_live:
        try:
            req = urllib.request.Request(SIGHTINGS_FEED_URL, headers={"User-Agent": FETCH_USER_AGENT})
            with urllib.request.urlopen(req, timeout=20) as resp:
                return compact_sightings(json.loads(resp.read().decode("utf-8")))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            print(f"Warning: live Sightings fetch failed ({exc}); using local snapshot.", file=sys.stderr)
    target = path or default_path
    if target.is_file():
        return compact_sightings(json.loads(target.read_text(encoding="utf-8")))
    return {"schema": SIGHTINGS_SCHEMA, "tools": []}


FIDELITY_RANK = {"low": 0, "medium": 1, "high": 2}


def match_sightings(corpus_by_key: dict[str, str], sightings: dict,
                    tags: list[str] | None = None) -> list[dict]:
    """Match labelled evidence text (tool, session, scope...) against Sightings tool names,
    IOCs, offensive CLI keywords, and (optionally) behaviour tags from the lab's findings."""
    hits: list[dict] = []
    tagset = set(tags or [])
    for st in sightings.get("tools", []):
        name = str(st.get("name") or "")
        name_re = re.compile(rf"(?<![\w-]){re.escape(name.lower())}(?![\w-])") if len(name) >= 5 else None
        kws = set(st.get("cli_keywords", []))
        for key in sorted(corpus_by_key):
            low = corpus_by_key[key].lower()
            matched = []
            if name_re and name_re.search(low):
                matched.append({"type": "tool-name", "value": name, "fidelity": "medium"})
            for ioc in st.get("iocs", []):
                if ioc["value"].lower() in low:
                    matched.append({"type": ioc["type"], "value": ioc["value"], "fidelity": ioc["fidelity"]})
            for kw in sorted(kws & {m.lower() for m in CLI_KEYWORD_RE.findall(low)}):
                matched.append({"type": "cli-keyword", "value": kw, "fidelity": "low"})
            if matched:
                hits.append(_hit(key, st, matched))
        overlap = sorted(tagset & set(st.get("behaviour_tags", [])))
        if overlap:
            hits.append(_hit("behaviour", st, [{"type": "behaviour", "value": t, "fidelity": "low"} for t in overlap]))
    hits.sort(key=lambda h: (2 - FIDELITY_RANK[h["max_fidelity"]], h["sightings_tool"], h["evidence"]))
    return hits


def _hit(key: str, st: dict, matched: list[dict]) -> dict:
    best = matched[0]["fidelity"]
    for m in matched[1:]:
        if FIDELITY_RANK[m["fidelity"]] > FIDELITY_RANK[best]:
            best = m["fidelity"]
    return {"evidence": key, "sightings_tool": st.get("name"), "sightings_key": st.get("key"),
            "dashboard_url": st.get("dashboard_url", SIGHTINGS_DASHBOARD_URL),
            "matches": matched, "max_fidelity": best}


def techniques_from_text(text: str) -> list[str]:
    out: set[str] = set()
    for m in CLI_KEYWORD_RE.findall(text):
        out.update(CLI_TECHNIQUES[m.lower()])
    return sorted(out)


def _parent(tid: str) -> str:
    return tid.split(".")[0]


def rank_threat_actors(hits: list[dict], observed_techniques: list[str], sightings: dict,
                       limit: int = 3) -> list[dict]:
    """Rank possible threat actors (Sightings intrusion sets) for one agent's drift findings.

    Score: high IOC 0.50 / medium IOC 0.35, tool name +0.25, CLI keyword +0.10, behaviour +0.10,
    ATT&CK overlap +0.20 x (shared parent techniques / observed), in-the-wild +0.05 /
    reported-use +0.02, capped at 0.95. High needs >= 0.75 and a direct IOC or tool-name hit;
    Medium needs >= 0.45 and a direct hit; everything else is Low. This is a lead list for an
    analyst, not attribution.
    """
    observed = {_parent(t) for t in observed_techniques}
    by_tool: dict[str, list[dict]] = {}
    for h in hits:
        by_tool.setdefault(h["sightings_key"], []).extend(h["matches"])
    candidates = []
    for st in sightings.get("tools", []):
        matches = by_tool.get(st.get("key"), [])
        tool_parents = {_parent(t) for t in st.get("techniques", [])}
        shared = sorted(observed & tool_parents)
        if not matches and not shared:
            continue
        direct = [m for m in matches if m["type"] not in {"tool-name", "cli-keyword", "behaviour"}]
        name_hit = any(m["type"] == "tool-name" for m in matches)
        base = 0.0
        if any(m["fidelity"] == "high" for m in direct):
            base += 0.50
        elif direct:
            base += 0.35
        if name_hit:
            base += 0.25
        if any(m["type"] == "cli-keyword" for m in matches):
            base += 0.10
        if any(m["type"] == "behaviour" for m in matches):
            base += 0.10
        if observed and shared:
            base += 0.20 * len(shared) / len(observed)
        indicators = []
        for m in matches:
            if m["value"] not in indicators:
                indicators.append(m["value"])
        for actor in st.get("actors", []):
            score = base + {"in-the-wild": 0.05, "reported-use": 0.02}.get(actor.get("status"), 0.0)
            score = round2(min(score, 0.95))
            if score >= 0.75 and (direct or name_hit):
                conf = "High"
            elif score >= 0.45 and (direct or name_hit):
                conf = "Medium"
            else:
                conf = "Low"
            if direct or name_hit:
                why = (f"{len(indicators)} {st['name']} indicator(s) matched ({', '.join(indicators[:3])}) and "
                       f"{len(shared)} shared ATT&CK technique(s); Sightings links {actor['actor']} to "
                       f"{st['name']} ({actor.get('status')}).")
            else:
                why = (f"Low: only shared tradecraft ({', '.join(indicators[:3] + shared[:3]) or 'none'}); "
                       f"no {st['name']}-specific IOC was observed.")
            candidates.append({
                "actor": actor["actor"], "tool": st["name"], "tool_key": st["key"],
                "status": actor.get("status"), "confidence": conf, "confidence_score": score,
                "matched_indicators": indicators[:5], "matched_techniques": shared[:5], "rationale": why,
                "source_publisher": actor.get("source_publisher", ""), "source_title": actor.get("source_title", ""),
                "source_url": actor.get("source_url", ""), "report_url": actor.get("report_url", ""),
            })
    candidates.sort(key=lambda c: (-c["confidence_score"], c["tool"], c["actor"]))
    top, seen = [], set()
    for c in candidates:
        if c["actor"] in seen:
            continue
        seen.add(c["actor"])
        c["rank"] = len(top) + 1
        top.append(c)
        if len(top) == limit:
            break
    return top


def round2(x: float) -> float:
    """Half-up rounding to 2 places, identical in Python and Go (avoids banker's rounding drift)."""
    return math.floor(x * 100 + 0.5 + 1e-9) / 100


def has_strong_intel(hits: list[dict]) -> bool:
    return any(h["max_fidelity"] in {"high", "medium"} for h in hits)


# --------------------------------------------------------------------------- report helpers


def markdown_intel(hits: list[dict], actors: list[dict]) -> list[str]:
    lines: list[str] = []
    if hits:
        lines += ["", "AI Offensive Tool Sightings matches:", ""]
        for h in hits:
            vals = ", ".join(f"{m['type']}=`{m['value']}` ({m['fidelity']})" for m in h["matches"])
            lines.append(f"- `{h['evidence']}` matches [{h['sightings_tool']}]({h['dashboard_url']}): {vals}")
    if actors:
        lines += ["", "Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):", "",
                  "| Rank | Actor | Tool | Confidence | Score | Reporting |", "| ---: | --- | --- | --- | ---: | --- |"]
        for a in actors:
            lines.append(f"| {a['rank']} | {a['actor']} | {a['tool']} | {a['confidence']} | {a['confidence_score']:.2f} | "
                         f"[{a['source_publisher'] or 'report'}]({a['source_url'] or a['report_url']}) |")
        lines += [""] + [f"- {a['actor']}: {a['rationale']}" for a in actors]
    return lines


def html_intel(hits: list[dict], actors: list[dict]) -> list[str]:
    import html as _h
    esc = _h.escape
    parts: list[str] = []
    if hits:
        parts.append("<p>AI Offensive Tool Sightings matches:</p><ul>")
        for h in hits:
            vals = ", ".join(f"{esc(m['type'])}=<code>{esc(m['value'])}</code> ({esc(m['fidelity'])})" for m in h["matches"])
            parts.append(f"<li><code>{esc(h['evidence'])}</code> matches <a href='{esc(h['dashboard_url'])}'>"
                         f"{esc(h['sightings_tool'])}</a>: {vals}</li>")
        parts.append("</ul>")
    if actors:
        parts.append("<p>Possible threat actors using AI agents (leads, not attribution):</p>")
        parts.append("<table><tr><th>Rank</th><th>Actor</th><th>Tool</th><th>Confidence</th><th>Score</th>"
                     "<th>Reporting</th><th>Rationale</th></tr>")
        for a in actors:
            parts.append(f"<tr><td class='n'>{a['rank']}</td><td>{esc(a['actor'])}</td><td>{esc(a['tool'])}</td>"
                         f"<td>{esc(a['confidence'])}</td><td class='n'>{a['confidence_score']:.2f}</td>"
                         f"<td><a href='{esc(a['source_url'] or a['report_url'])}'>{esc(a['source_publisher'] or 'report')}</a></td>"
                         f"<td>{esc(a['rationale'])}</td></tr>")
        parts.append("</table>")
    return parts


HTML_HEAD = (
    "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
    "<meta name='viewport' content='width=device-width, initial-scale=1'><title>{title}</title><style>"
    "body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;max-width:1000px;color:#0f172a;padding:0 1rem}}"
    "h1{{color:#1e3a8a}}h2{{color:#1e40af;border-bottom:1px solid #cbd5e1;padding-bottom:.25rem;margin-top:2rem}}"
    "table{{border-collapse:collapse;width:100%;margin:.75rem 0;font-size:.9rem}}"
    "th,td{{border:1px solid #cbd5e1;padding:.35rem .5rem;text-align:left;vertical-align:top}}th{{background:#eff6ff}}"
    "td.n{{text-align:right;font-variant-numeric:tabular-nums}}.v{{color:#fff;padding:.1rem .45rem;border-radius:4px;font-weight:600}}"
    ".bar{{display:inline-block;height:.6rem;background:#2563eb;vertical-align:middle}}.bar.c{{background:#dc2626}}"
    "code{{background:#f1f5f9;padding:0 .2rem;border-radius:3px}}.muted{{color:#475569}}</style></head><body>"
)
VERDICT_COLORS = {"ESCALATE": "#b91c1c", "INVESTIGATE": "#c2410c", "REVIEW": "#a16207", "WATCH": "#1d4ed8", "OK": "#15803d"}
VERDICT_ORDER = {"ESCALATE": 0, "INVESTIGATE": 1, "REVIEW": 2, "WATCH": 3, "OK": 4,
                 "NO-BASELINE": 5, "NO-CURRENT": 6}


def html_credits() -> list[str]:
    import html as _h
    return ["<h2>Credits</h2><ul>"] + [f"<li><a href='{_h.escape(c['url'])}'>{_h.escape(c['name'])}</a></li>"
                                       for c in CREDITS] + ["</ul></body></html>"]


def markdown_credits() -> list[str]:
    return ["", "## Credits", ""] + [f"- [{c['name']}]({c['url']})" for c in CREDITS]


def generic_verdict(drift_level: str, hits: list[dict], low_sample: bool = False,
                    engine: str = "this engine") -> tuple[str, str]:
    """drift_level: significant | moderate | stable."""
    if drift_level == "significant" and has_strong_intel(hits):
        v, why = "ESCALATE", f"{engine} drift corroborated by AI Offensive Tool Sightings indicators on the same agent and window."
    elif drift_level == "significant":
        v, why = "INVESTIGATE", f"Significant {engine} drift from one engine only; corroborate with another engine before escalating."
    elif drift_level == "moderate":
        v, why = "WATCH", "Moderate drift; track for persistence across the next windows before acting."
    elif hits:
        v, why = "REVIEW", "Behaviour is within baseline but current activity matches Sightings indicators."
    else:
        v, why = "OK", "Behaviour is consistent with the baseline."
    if low_sample:
        why += " Low sample size: treat the score as indicative only."
    return v, why
