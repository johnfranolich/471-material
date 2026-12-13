#!/usr/bin/env python3
"""Jaccard permission / capability drift detection for AI agents (471 AI Agent Drift Detection lab).

Slides 30-31 of Thomas Prigg's "Agent UEBA" deck: compare the set of scopes (capabilities)
an agent actually exercises now (A) with its baseline set (B):

    J(A, B) = |A ∩ B| / |A ∪ B|        New = A \\ B

"It's not how many scopes - it's which new ones appeared." The count can stay the same
while the identity of the capabilities changes; J and the set difference catch that.

Collectors: Microsoft Graph activity / Entra sign-in style CSV or JSONL (Scopes, AppId,
ServicePrincipalId, UserAgent, IPAddress), Numbat permission.approved / config.mcp /
tool events, and MCPRecon carved tools/call frames. New scopes are rated with editable
risk rules, matched against AI Offensive Tool Sightings, and ranked against the intrusion
sets Sightings links to each AI offensive tool (possible threat actors, not attribution).

Standard library only. Python 3.10+. See README.md for credits.
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import drift_common as dc  # noqa: E402
from drift_common import Event, iso, parse_ts  # noqa: E402,F401

VERSION = "1.0.0"
RESULTS_SCHEMA = "jaccard-drift-results-v1"
BASELINE_SCHEMA = "jaccard-scope-baseline-v1"
BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SIGHTINGS_JSON = BASE_DIR / "data" / "ai_offensive_tool_sightings.json"
DEFAULT_SCOPE_RISK = BASE_DIR / "data" / "scope_risk.json"
DEFAULT_MODERATE = 0.80     # J below this, or any new scope -> moderate
DEFAULT_SIGNIFICANT = 0.50  # J below this, or any new high-risk scope -> significant
RISK_ORDER = {"high": 0, "medium": 1, "low": 2}


# --------------------------------------------------------------------------- core


def jaccard(a: set[str], b: set[str]) -> float:
    """J(A,B) = |A∩B| / |A∪B|; two empty sets are identical (1.0)."""
    union = a | b
    return 1.0 if not union else len(a & b) / len(union)


def tool_label(e: Event) -> list[str]:
    """Capability label for a tool use. Numbat mcp:/exec: keys are kept as-is so they line up
    with MCPRecon's mcp:<tool>; other tool names get a tool: prefix. Context records
    (permission prompts, config, results) carry their capability in scopes instead."""
    if not e.tool or e.tool == "scope-use":
        return []
    if e.source == "numbat" and e.event_type not in dc.NUMBAT_REQUEST_TYPES:
        return []
    return [e.tool if e.tool.startswith(("mcp:", "exec:")) else f"tool:{e.tool}"]


def capabilities(e: Event, mode: str = "auto") -> list[str]:
    """auto: Graph/Entra rows contribute exercised scopes; agent telemetry (Numbat, MCPRecon)
    contributes scopes (perm:, mcp-server:, mcp:) plus tool labels. scopes / tools / both
    force one behaviour for every source."""
    if mode == "scopes":
        return list(e.scopes)
    if mode == "tools":
        return tool_label(e)
    if mode == "both" or e.source in {"numbat", "mcprecon"}:
        return list(dict.fromkeys(list(e.scopes) + tool_label(e)))
    return list(e.scopes)


def load_risk_rules(path: Path | None) -> list[dict]:
    target = path or DEFAULT_SCOPE_RISK
    if not target.is_file():
        return []
    return [{**r, "rx": re.compile(r["pattern"], re.I)} for r in json.loads(target.read_text(encoding="utf-8"))["rules"]]


def rate_scope(scope: str, rules: list[dict]) -> dict:
    for r in rules:
        if r["rx"].search(scope):
            return {"risk": r["risk"], "techniques": r.get("techniques", []), "tags": r.get("tags", []),
                    "reason": r.get("reason", "")}
    return {"risk": "low", "techniques": [], "tags": [], "reason": "no risk rule matched"}


# --------------------------------------------------------------------------- analysis


@dataclass
class Config:
    split: datetime | None = None
    baseline_start: datetime | None = None
    baseline_end: datetime | None = None
    current_start: datetime | None = None
    current_end: datetime | None = None
    mode: str = "auto"
    moderate: float = DEFAULT_MODERATE
    significant: float = DEFAULT_SIGNIFICANT
    min_events: int = 5
    risk_rules: list[dict] = field(default_factory=list)
    baselines: dict[str, dict] = field(default_factory=dict)


def scope_counts(events: list[Event], mode: str) -> Counter:
    c: Counter = Counter()
    for e in events:
        c.update(capabilities(e, mode))
    return c


def level_for(j: float, new_rated: list[dict], cfg: Config) -> str:
    if j < cfg.significant or any(n["risk"] == "high" for n in new_rated):
        return "significant"
    if j < cfg.moderate or new_rated:
        return "moderate"
    return "stable"


def analyze_agent(agent_id: str, events: list[Event], cfg: Config, sightings: dict) -> dict:
    base_ev, cur_ev, window = dc.split_by_time(
        events, cfg.split, (cfg.baseline_start, cfg.baseline_end), (cfg.current_start, cfg.current_end))
    state = cfg.baselines.get(agent_id)
    if state:
        base_counts = Counter(state["counts"])
        if window["mode"] == "midpoint":
            cur_ev, window = list(events), {"mode": "all-current"}
        window = {**window, "baseline_source": "stored-state"}
    elif cfg.baselines:
        # A stored baseline set is in use but this agent is not in it: first-seen agent.
        base_ev, base_counts = [], Counter()
        if window["mode"] == "midpoint":
            cur_ev, window = list(events), {"mode": "all-current"}
        window = {**window, "baseline_source": "stored-state (agent absent)"}
    else:
        base_counts = scope_counts(base_ev, cfg.mode)
    cur_counts = scope_counts(cur_ev, cfg.mode)
    B, A = set(base_counts), set(cur_counts)
    corpus = {"agent": agent_id + " " + " ".join(f"{e.tool} {e.detail}" for e in cur_ev)}
    result: dict = {"agent_id": agent_id, "sources": sorted({e.source for e in events}), "window": window,
                    "baseline_events": len(base_ev) if not state else state.get("event_count", 0),
                    "current_events": len(cur_ev), "baseline_count": len(B), "current_count": len(A), "notes": []}
    if not B or not A:
        new = [{"scope": sc, "uses": cur_counts[sc], **rate_scope(sc, cfg.risk_rules)} for sc in sorted(A)] if A else []
        new.sort(key=lambda n: (RISK_ORDER[n["risk"]], n["scope"]))
        hits = dc.match_sightings(corpus, sightings)
        observed = sorted({t for n in new for t in n["techniques"]} | set(dc.techniques_from_text(corpus["agent"])))
        result.update({"jaccard": None, "level": "insufficient-data",
                       "verdict": "NO-BASELINE" if not B else "NO-CURRENT",
                       "rationale": "Need exercised scopes in both the baseline and current windows.",
                       "baseline_scopes": sorted(B), "current_scopes": sorted(A), "shared": [], "new": new,
                       "dropped": sorted(B) if not A else [], "sightings": hits, "observed_techniques": observed,
                       "possible_threat_actors": dc.rank_threat_actors(hits, observed, sightings) if hits else []})
        result["notes"] += unattributed_notes(hits, sightings)
        if new:
            result["notes"].append("No baseline: every current scope is new. Treat a first-seen app or agent as its own lead.")
        return result
    j = jaccard(A, B)
    new = sorted(({"scope": s, "uses": cur_counts[s], **rate_scope(s, cfg.risk_rules)} for s in A - B),
                 key=lambda n: (RISK_ORDER[n["risk"]], n["scope"]))
    level = level_for(j, new, cfg)
    for n in new:
        uses = [e for e in cur_ev if n["scope"] in capabilities(e, cfg.mode)]
        corpus[f"scope:{n['scope']}"] = n["scope"] + " " + " ".join(f"{e.tool} {e.detail}" for e in uses)
    tags = sorted({t for n in new for t in n["tags"]})
    hits = dc.match_sightings(corpus, sightings, tags)
    low = min(result["baseline_events"], result["current_events"]) < cfg.min_events
    v, why = dc.generic_verdict(level, hits, low, "Jaccard permission")
    observed = sorted({t for n in new for t in n["techniques"]} | set(dc.techniques_from_text(corpus["agent"])))
    actors = dc.rank_threat_actors(hits, observed, sightings) if (level != "stable" or hits) else []
    result["notes"] += unattributed_notes(hits, sightings)
    if len(A) == len(B) and A != B:
        result["notes"].append(f"Same scope count ({len(A)}) in both windows, but the identities changed: "
                               "a count-based alert would miss this (slide 31).")
    result.update({
        "jaccard": round(j, 4), "level": level, "verdict": v, "rationale": why, "low_sample": low,
        "baseline_scopes": sorted(B), "current_scopes": sorted(A), "shared": sorted(A & B), "new": new,
        "dropped": sorted(B - A), "scope_uses": {"baseline": dict(sorted(base_counts.items())),
                                                 "current": dict(sorted(cur_counts.items()))},
        "observed_techniques": observed, "sightings": hits, "possible_threat_actors": actors,
    })
    return result


def unattributed_notes(hits: list[dict], sightings: dict) -> list[str]:
    """Strong hits on a Sightings tool with no linked intrusion set: name the tool, not an actor."""
    actors = {t["key"]: t.get("actors", []) for t in sightings.get("tools", [])}
    out = []
    for name, key in sorted({(h["sightings_tool"], h["sightings_key"]) for h in hits if h["max_fidelity"] in {"high", "medium"}}):
        if not actors.get(key):
            out.append(f"Strong {name} indicator, but Sightings links no intrusion set to {name}: report the tool, "
                       "not an actor. Any actor rows come from shared tradecraft only.")
    return out


def run_analysis(events: list[Event], cfg: Config, sightings: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    by_agent: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_agent[e.agent_id].append(e)
    agents = [analyze_agent(a, by_agent[a], cfg, sightings) for a in sorted(by_agent)]
    agents.sort(key=lambda r: (dc.VERDICT_ORDER.get(r["verdict"], 9),
                               r["jaccard"] if r["jaccard"] is not None else 2.0, r["agent_id"]))
    return {
        "schema": RESULTS_SCHEMA, "tool": "471 Jaccard Permission Drift Detection (python)", "version": VERSION,
        "generated_at": iso(now), "formula": "J(A,B) = |A ∩ B| / |A ∪ B|; New = A \\ B",
        "thresholds": {"moderate": cfg.moderate, "significant": cfg.significant, "capability_mode": cfg.mode},
        "event_count": len(events), "agent_count": len(agents),
        "summary": dict(Counter(a["verdict"] for a in agents)), "agents": agents, "credits": dc.CREDITS,
    }


def save_baselines(events: list[Event], cfg: Config) -> dict:
    by_agent: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_agent[e.agent_id].append(e)
    out = []
    for a in sorted(by_agent):
        base, _, window = dc.split_by_time(by_agent[a], cfg.split, (cfg.baseline_start, cfg.baseline_end),
                                           (cfg.current_start, cfg.current_end))
        counts = scope_counts(base, cfg.mode)
        if counts:
            out.append({"schema": BASELINE_SCHEMA, "agent_id": a, "created_at": iso(datetime.now(timezone.utc)),
                        "window": window, "event_count": len(base), "counts": dict(sorted(counts.items())),
                        "note": "Approve scope baseline changes like a deploy (slide 21)."})
    return {"baselines": out}


# --------------------------------------------------------------------------- reports


def _j(a: dict) -> str:
    return "n/a" if a["jaccard"] is None else f"{a['jaccard']:.4f}"


def render_markdown(r: dict) -> str:
    L = ["# Jaccard Permission Drift Report", "",
         f"Generated {r['generated_at']} by {r['tool']} {r['version']}. {r['event_count']} events across "
         f"{r['agent_count']} agent(s).", "",
         f"Formula: `{r['formula']}`. Significant when J < {r['thresholds']['significant']} or a new high-risk scope "
         f"appears; moderate when J < {r['thresholds']['moderate']} or any new scope appears.", "",
         "| Agent | J | Verdict | Baseline scopes | Current scopes | New | High-risk new | Top possible actor |",
         "| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |"]
    for a in r["agents"]:
        top = a["possible_threat_actors"][0] if a.get("possible_threat_actors") else None
        L.append(f"| `{a['agent_id']}` | {_j(a)} | **{a['verdict']}** | {a['baseline_count']} | {a['current_count']} | "
                 f"{len(a['new'])} | {sum(n['risk'] == 'high' for n in a['new'])} | "
                 f"{(top['actor'] + ' (' + top['confidence'] + ')') if top else '-'} |")
    for a in r["agents"]:
        L += ["", f"## {a['agent_id']}", "", f"**{a['verdict']}**: {a['rationale']}", "",
              f"- Baseline B ({a['baseline_count']}): {', '.join(f'`{s}`' for s in a['baseline_scopes']) or 'none'}",
              f"- Current A ({a['current_count']}): {', '.join(f'`{s}`' for s in a['current_scopes']) or 'none'}",
              f"- Shared A ∩ B: {', '.join(f'`{s}`' for s in a['shared']) or 'none'}",
              f"- Dropped B \\ A: {', '.join(f'`{s}`' for s in a['dropped']) or 'none'}"]
        if a["new"]:
            L += ["", "| New scope (A \\ B) | Uses | Risk | ATT&CK | Why |", "| --- | ---: | --- | --- | --- |"]
            L += [f"| `{n['scope']}` | {n['uses']} | {n['risk']} | {', '.join(n['techniques']) or '-'} | {n['reason']} |"
                  for n in a["new"]]
        L += dc.markdown_intel(a["sightings"], a.get("possible_threat_actors", []))
        L += [f"- Note: {n}" for n in a["notes"]]
    L += dc.markdown_credits()
    return "\n".join(L) + "\n"


def render_html(r: dict) -> str:
    esc = html.escape
    P = [dc.HTML_HEAD.format(title="Jaccard Permission Drift Report"), "<h1>Jaccard Permission Drift Report</h1>",
         f"<p class='muted'>Generated {esc(r['generated_at'])} by {esc(r['tool'])} {esc(r['version'])}. "
         f"{r['event_count']} events, {r['agent_count']} agent(s). Formula <code>{esc(r['formula'])}</code>.</p>",
         "<table><tr><th>Agent</th><th>J</th><th>Verdict</th><th>Baseline scopes</th><th>Current scopes</th>"
         "<th>New</th><th>High-risk new</th><th>Top possible actor</th></tr>"]
    for a in r["agents"]:
        c = dc.VERDICT_COLORS.get(a["verdict"], "#334155")
        top = a["possible_threat_actors"][0] if a.get("possible_threat_actors") else None
        P.append(f"<tr><td><code>{esc(a['agent_id'])}</code></td><td class='n'>{_j(a)}</td>"
                 f"<td><span class='v' style='background:{c}'>{esc(a['verdict'])}</span></td>"
                 f"<td class='n'>{a['baseline_count']}</td><td class='n'>{a['current_count']}</td>"
                 f"<td class='n'>{len(a['new'])}</td><td class='n'>{sum(n['risk'] == 'high' for n in a['new'])}</td>"
                 f"<td>{esc(top['actor'] + ' (' + top['confidence'] + ')') if top else '-'}</td></tr>")
    P.append("</table>")
    for a in r["agents"]:
        P.append(f"<h2>{esc(a['agent_id'])}</h2><p><strong>{esc(a['verdict'])}</strong>: {esc(a['rationale'])}</p>")
        P.append("<ul>" + "".join(f"<li>{esc(label)}: {esc(', '.join(vals) or 'none')}</li>" for label, vals in (
            (f"Baseline B ({a['baseline_count']})", a["baseline_scopes"]), (f"Current A ({a['current_count']})", a["current_scopes"]),
            ("Shared A ∩ B", a["shared"]), ("Dropped B \\ A", a["dropped"]))) + "</ul>")
        if a["new"]:
            P.append("<table><tr><th>New scope (A \\ B)</th><th>Uses</th><th>Risk</th><th>ATT&amp;CK</th><th>Why</th></tr>")
            P += [f"<tr><td><code>{esc(n['scope'])}</code></td><td class='n'>{n['uses']}</td><td>{esc(n['risk'])}</td>"
                  f"<td>{esc(', '.join(n['techniques']) or '-')}</td><td>{esc(n['reason'])}</td></tr>" for n in a["new"]]
            P.append("</table>")
        P += dc.html_intel(a["sightings"], a.get("possible_threat_actors", []))
        if a["notes"]:
            P.append("<ul>" + "".join(f"<li>{esc(n)}</li>" for n in a["notes"]) + "</ul>")
    P += dc.html_credits()
    return "\n".join(P) + "\n"


# --------------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Jaccard permission drift detection for AI agents (Graph/Entra logs, Numbat, MCPRecon, Sightings).")
    p.add_argument("--numbat", nargs="*", type=Path, default=[], help="Numbat NDJSON files or directories")
    p.add_argument("--numbat-agent-key", default="agent_host", choices=["agent_host", "source_agent", "host", "sub_agent"])
    p.add_argument("--mcprecon", nargs="*", type=Path, default=[], help="MCPRecon JSONL output")
    p.add_argument("--mcprecon-agent")
    p.add_argument("--mcprecon-time")
    p.add_argument("--events", nargs="*", type=Path, default=[], help="CSV/JSONL with Scopes (Graph activity logs) or scopes column")
    p.add_argument("--split")
    p.add_argument("--baseline-start")
    p.add_argument("--baseline-end")
    p.add_argument("--current-start")
    p.add_argument("--current-end")
    p.add_argument("--capabilities", choices=["auto", "scopes", "tools", "both"], default="auto")
    p.add_argument("--moderate", type=float, default=DEFAULT_MODERATE)
    p.add_argument("--significant", type=float, default=DEFAULT_SIGNIFICANT)
    p.add_argument("--min-events", type=int, default=5)
    p.add_argument("--scope-risk", type=Path, help=f"risk rules JSON (default {DEFAULT_SCOPE_RISK.name})")
    p.add_argument("--baseline-state", type=Path)
    p.add_argument("--save-baseline", type=Path)
    p.add_argument("--agent", action="append")
    p.add_argument("--sightings", type=Path)
    p.add_argument("--fetch-sightings", action="store_true")
    p.add_argument("--output", type=Path)
    p.add_argument("--markdown", type=Path)
    p.add_argument("--html", type=Path)
    p.add_argument("--fail-on", choices=["drift", "escalate"])
    p.add_argument("--version", action="version", version=VERSION)
    return p


def _ts(v: str | None, name: str) -> datetime | None:
    if not v:
        return None
    t = parse_ts(v)
    if t is None:
        raise SystemExit(f"error: --{name}: cannot parse timestamp {v!r}")
    return t


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    events = dc.load_numbat_events(a.numbat, a.numbat_agent_key, dc.NUMBAT_ALL_ACTIVITY) if a.numbat else []
    if a.mcprecon:
        events += dc.load_mcprecon_events(a.mcprecon, a.mcprecon_agent, _ts(a.mcprecon_time, "mcprecon-time"))
    if a.events:
        events += dc.load_generic_events(a.events)
    if a.agent:
        events = [e for e in events if e.agent_id in set(a.agent)]
    if not events:
        print("error: no events collected; pass --numbat, --mcprecon, or --events", file=sys.stderr)
        return 1
    cfg = Config(split=_ts(a.split, "split"), baseline_start=_ts(a.baseline_start, "baseline-start"),
                 baseline_end=_ts(a.baseline_end, "baseline-end"), current_start=_ts(a.current_start, "current-start"),
                 current_end=_ts(a.current_end, "current-end"), mode=a.capabilities, moderate=a.moderate,
                 significant=a.significant, min_events=a.min_events, risk_rules=load_risk_rules(a.scope_risk))
    if a.baseline_state:
        cfg.baselines = {b["agent_id"]: b for b in json.loads(a.baseline_state.read_text(encoding="utf-8"))["baselines"]}
    sightings = dc.load_sightings(a.sightings, DEFAULT_SIGHTINGS_JSON, a.fetch_sightings)
    results = run_analysis(events, cfg, sightings)
    if a.save_baseline:
        a.save_baseline.write_text(json.dumps(save_baselines(events, cfg), indent=2) + "\n", encoding="utf-8")
    text = json.dumps(results, indent=2, ensure_ascii=False)
    if a.output:
        a.output.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    if a.markdown:
        a.markdown.write_text(render_markdown(results), encoding="utf-8")
    if a.html:
        a.html.write_text(render_html(results), encoding="utf-8")
    for r in results["agents"]:
        top = r["possible_threat_actors"][0]["actor"] if r.get("possible_threat_actors") else "-"
        print(f"[{r['verdict']:<11}] {r['agent_id']}  J={_j(r)}  new={len(r['new'])}  actor={top}", file=sys.stderr)
    if a.fail_on == "escalate" and any(r["verdict"] == "ESCALATE" for r in results["agents"]):
        return 2
    if a.fail_on == "drift" and any(r["verdict"] in {"ESCALATE", "INVESTIGATE"} for r in results["agents"]):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
