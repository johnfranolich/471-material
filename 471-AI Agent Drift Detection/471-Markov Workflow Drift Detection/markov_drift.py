#!/usr/bin/env python3
"""Markov chain workflow drift detection for AI agents (471 AI Agent Drift Detection lab).

Slides 27-29 and 41 of Thomas Prigg's "Agent UEBA" deck: learn first-order transition
probabilities P(x_t | x_{t-1}) from an agent's baseline sessions, then score each current
session with

    log P(s) = sum_t log P(x_t | x_{t-1})

Lower log-likelihood means the agent ran its tools in an order it rarely or never used:
"same tools, wrong order" (slide 28), which PSI cannot see.

Collectors: Numbat event records (sessions by session_id, ordered by timestamp), MCPRecon
carved tools/call frames (ordered by memory offset), and generic CSV/JSONL. Flagged sessions
are matched against AI Offensive Tool Sightings and ranked against the intrusion sets
Sightings links to each AI offensive tool (possible threat actors, not attribution).

Standard library only. Python 3.10+. See README.md for credits.
"""

from __future__ import annotations

import argparse
import html
import json
import math
import re
import statistics
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import drift_common as dc  # noqa: E402
from drift_common import Event, iso, parse_ts  # noqa: E402,F401

VERSION = "1.0.0"
RESULTS_SCHEMA = "markov-drift-results-v1"
MODEL_SCHEMA = "markov-transition-model-v1"
BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SIGHTINGS_JSON = BASE_DIR / "data" / "ai_offensive_tool_sightings.json"
DEFAULT_STATE_TECHNIQUES = BASE_DIR / "data" / "state_techniques.json"
START, END = "START", "END"

DEFAULT_SMOOTHING = 1e-6   # slide 29: T.get(prev, {}).get(curr, smoothing)
DEFAULT_RARE_P = 0.01      # a step below 1% is "rare"
DEFAULT_MAD_K = 3.0        # slide 19: median - 3 * 1.4826 * MAD
DEFAULT_MAD_FLOOR = 0.05   # nats/step; keeps perfectly repetitive baselines from alerting on noise
DEFAULT_MIN_SESSIONS = 5


# --------------------------------------------------------------------------- model


def markov_log_likelihood(seq: list[str], T: dict[str, dict[str, float]], smoothing: float = DEFAULT_SMOOTHING) -> float:
    """Slide 29, verbatim logic: sum of log P(curr | prev); unseen transitions get `smoothing`."""
    ll = 0.0
    for prev, curr in zip(seq, seq[1:]):
        p = T.get(prev, {}).get(curr, smoothing)
        ll += math.log(p)
    return ll


def fit_transitions(sequences: list[list[str]]) -> tuple[dict[str, dict[str, float]], dict[str, dict[str, int]]]:
    counts: dict[str, Counter] = defaultdict(Counter)
    for seq in sequences:
        for prev, curr in zip(seq, seq[1:]):
            counts[prev][curr] += 1
    T = {prev: {curr: n / sum(row.values()) for curr, n in sorted(row.items())} for prev, row in sorted(counts.items())}
    return T, {p: dict(sorted(r.items())) for p, r in sorted(counts.items())}


def load_spec_model(path: Path) -> dict:
    """Declared (spec) baseline, slide 21: {"states": [...], "T": {prev: {curr: p}}}."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {"T": raw["T"], "states": raw.get("states") or sorted(set(raw["T"]) | {c for r in raw["T"].values() for c in r}),
            "note": raw.get("note", ""), "use_start_end": bool(raw.get("use_start_end", False))}


def score_sequence(seq: list[str], T: dict, counts: dict | None, smoothing: float, rare_p: float) -> dict:
    steps = []
    for prev, curr in zip(seq, seq[1:]):
        p = T.get(prev, {}).get(curr)
        novel = p is None
        p = smoothing if p is None else p
        steps.append({"from": prev, "to": curr, "p": p, "log_p": math.log(p), "novel": novel, "rare": p < rare_p,
                      "baseline_count": (counts or {}).get(prev, {}).get(curr, 0)})
    ll = sum(s["log_p"] for s in steps)
    n = max(len(steps), 1)
    return {"log_likelihood": ll, "steps": len(steps), "avg_log_p": ll / n, "chain_probability": math.exp(ll),
            "transitions": steps}


def robust_threshold(values: list[float], k: float = DEFAULT_MAD_K, floor: float = DEFAULT_MAD_FLOOR) -> dict:
    med = statistics.median(values)
    mad = statistics.median([abs(v - med) for v in values])
    scale = max(1.4826 * mad, floor)
    # A path the baseline already contains is never anomalous, so the threshold also sits
    # below the worst baseline session (matters when MAD is 0 for very repetitive agents).
    thr = min(med - k * scale, min(values) - floor)
    return {"median": med, "mad": mad, "scale": scale, "threshold": thr}


# --------------------------------------------------------------------------- sessions


def build_sessions(events: list[Event]) -> dict[str, list[Event]]:
    """Group events into sessions ordered by (timestamp, source order). Events without a
    session_id fall back to one session per source and day."""
    groups: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        groups[e.session_id or f"{e.source}:{iso(e.timestamp)[:10] or 'undated'}"].append(e)
    for evs in groups.values():
        evs.sort(key=lambda e: (e.timestamp or datetime.min.replace(tzinfo=timezone.utc), e.order))
    return dict(sorted(groups.items(), key=lambda kv: (kv[1][0].timestamp or datetime.max.replace(tzinfo=timezone.utc),
                                                       kv[1][0].order, kv[0])))


def state_of(e: Event, state_by: str, state_map: list[tuple[re.Pattern, str]] | None) -> str:
    label = e.event_type if state_by == "event_type" and e.event_type else e.tool
    if state_map:
        text = f"{label} {e.detail}"
        for rx, state in state_map:
            if rx.search(text):
                return state
    return label


def load_state_map(path: Path | None) -> list[tuple[re.Pattern, str]] | None:
    if not path:
        return None
    rules = json.loads(path.read_text(encoding="utf-8"))
    return [(re.compile(r["pattern"], re.I), r["state"]) for r in rules.get("rules", rules)]


def load_state_techniques(path: Path | None) -> list[dict]:
    target = path or DEFAULT_STATE_TECHNIQUES
    if not target.is_file():
        return []
    rules = json.loads(target.read_text(encoding="utf-8"))["rules"]
    return [{**r, "rx": re.compile(r["pattern"], re.I)} for r in rules]


def techniques_for(text: str, rules: list[dict]) -> tuple[list[str], list[str]]:
    techs, tags = set(), set()
    for r in rules:
        if r["rx"].search(text):
            techs.update(r.get("techniques", []))
            tags.update(r.get("tags", []))
    techs.update(dc.techniques_from_text(text))
    return sorted(techs), sorted(tags)


# --------------------------------------------------------------------------- analysis


@dataclass
class Config:
    split: datetime | None = None
    baseline_start: datetime | None = None
    baseline_end: datetime | None = None
    current_start: datetime | None = None
    current_end: datetime | None = None
    state_by: str = "tool"
    state_map: list | None = None
    smoothing: float = DEFAULT_SMOOTHING
    rare_p: float = DEFAULT_RARE_P
    mad_k: float = DEFAULT_MAD_K
    mad_floor: float = DEFAULT_MAD_FLOOR
    min_sessions: int = DEFAULT_MIN_SESSIONS
    spec: dict | None = None
    models: dict[str, dict] = field(default_factory=dict)
    state_techniques: list[dict] = field(default_factory=list)


def tokens(evs: list[Event], cfg: Config, use_start_end: bool) -> list[str]:
    seq = [state_of(e, cfg.state_by, cfg.state_map) for e in evs]
    return [START] + seq + [END] if use_start_end else seq


def analyze_agent(agent_id: str, events: list[Event], cfg: Config, sightings: dict) -> dict:
    base_ev, cur_ev, window = dc.split_by_time(
        events, cfg.split, (cfg.baseline_start, cfg.baseline_end), (cfg.current_start, cfg.current_end))
    model = cfg.models.get(agent_id)
    use_se = True
    if cfg.spec:
        T, counts, use_se = cfg.spec["T"], None, cfg.spec["use_start_end"]
        model_src = "spec"
        cur_ev = list(events) if window["mode"] == "midpoint" else cur_ev
        base_sessions = {}
    elif model:
        T, counts, model_src = model["T"], model.get("counts"), "stored-model"
        cur_ev = list(events) if window["mode"] == "midpoint" else cur_ev
        base_sessions = {}
    else:
        base_sessions = build_sessions(base_ev)
        T, counts = fit_transitions([tokens(v, cfg, True) for v in base_sessions.values()])
        model_src = "learned"
    cur_sessions = build_sessions(cur_ev)
    result: dict = {"agent_id": agent_id, "sources": sorted({e.source for e in events}), "window": window,
                    "model_source": model_src, "baseline_sessions": len(base_sessions) if model_src == "learned"
                    else (model or {}).get("sessions", 0), "current_sessions": len(cur_sessions),
                    "states": sorted({s for r in T for s in [r, *T[r]]}), "notes": []}
    if not T or not cur_sessions:
        corpus = {sid: " ".join(f"{e.tool} {e.detail}" for e in evs) for sid, evs in cur_sessions.items()}
        hits = dc.match_sightings(corpus, sightings)
        observed = dc.techniques_from_text(" ".join(corpus.values()))
        result.update({"verdict": "NO-BASELINE" if not T else "NO-CURRENT", "level": "insufficient-data",
                       "rationale": "Need baseline sessions (or a spec/stored model) and current sessions.",
                       "sessions": [], "sightings": hits,
                       "possible_threat_actors": dc.rank_threat_actors(hits, observed, sightings) if hits else []})
        return result

    # Threshold from baseline sessions' per-step log-likelihood (or spec self-score).
    if base_sessions:
        base_scores = [score_sequence(tokens(v, cfg, True), T, counts, cfg.smoothing, cfg.rare_p)["avg_log_p"]
                       for v in base_sessions.values()]
    elif model and model.get("baseline_avg_log_p"):
        base_scores = model["baseline_avg_log_p"]
    else:
        base_scores = []
    thr = robust_threshold(base_scores, cfg.mad_k, cfg.mad_floor) if base_scores else None

    scored = []
    for sid, evs in cur_sessions.items():
        seq = tokens(evs, cfg, use_se)
        sc = score_sequence(seq, T, counts, cfg.smoothing, cfg.rare_p)
        below = thr is not None and sc["avg_log_p"] < thr["threshold"]
        rare = [t for t in sc["transitions"] if t["rare"]]
        novel = [t for t in sc["transitions"] if t["novel"]]
        if (below and (rare or novel)) or (thr is None and rare):
            flag = "drift"
        elif below or rare:
            flag = "unusual"
        else:
            flag = "normal"
        text = " ".join(f"{state_of(e, cfg.state_by, cfg.state_map)} {e.tool} {e.detail}" for e in evs)
        techs, tags = techniques_for(" ".join(seq) + " " + text, cfg.state_techniques) if flag != "normal" else ([], [])
        scored.append({
            "session_id": sid, "start": iso(evs[0].timestamp), "events": len(evs), "path": seq,
            "log_likelihood": round(sc["log_likelihood"], 4), "avg_log_p": round(sc["avg_log_p"], 4),
            "chain_probability": float(f"{sc['chain_probability']:.6g}"), "flag": flag,
            "rare_steps": [{"from": t["from"], "to": t["to"], "p": float(f"{t['p']:.6g}"), "novel": t["novel"]}
                           for t in sorted(sc["transitions"], key=lambda t: t["p"])[:5] if t["rare"]],
            "novel_transitions": len(novel), "techniques": techs, "behaviour_tags": tags, "_text": text,
        })
    scored.sort(key=lambda s: (s["avg_log_p"], s["session_id"]))
    flagged = [s for s in scored if s["flag"] != "normal"]
    level = "significant" if any(s["flag"] == "drift" for s in scored) else ("moderate" if flagged else "stable")
    corpus = {s["session_id"]: s["_text"] for s in flagged} or {s["session_id"]: s["_text"] for s in scored}
    tags = sorted({t for s in flagged for t in s["behaviour_tags"]})
    hits = dc.match_sightings(corpus, sightings, tags)
    low_sample = model_src == "learned" and len(base_sessions) < cfg.min_sessions
    v, why = dc.generic_verdict(level, hits, low_sample, "Markov workflow")
    observed = sorted({t for s in flagged for t in s["techniques"]})
    actors = dc.rank_threat_actors(hits, observed, sightings) if (flagged or dc.has_strong_intel(hits)) else []
    for s in scored:
        s.pop("_text", None)
    novel_states = sorted({t for s in scored for t in s["path"]} - set(result["states"]))
    if novel_states:
        result["notes"].append("States never seen in the baseline: " + ", ".join(novel_states))
    result.update({
        "verdict": v, "level": level, "rationale": why, "low_sample": low_sample,
        "threshold": {k: round(x, 4) for k, x in thr.items()} if thr else None,
        "worst_session": scored[0]["session_id"], "worst_avg_log_p": scored[0]["avg_log_p"],
        "flagged_sessions": len(flagged), "sessions": scored, "observed_techniques": observed,
        "sightings": hits, "possible_threat_actors": actors,
    })
    return result


def run_analysis(events: list[Event], cfg: Config, sightings: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    by_agent: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_agent[e.agent_id].append(e)
    agents = [analyze_agent(a, by_agent[a], cfg, sightings) for a in sorted(by_agent)]
    agents.sort(key=lambda r: (dc.VERDICT_ORDER.get(r["verdict"], 9), r.get("worst_avg_log_p", 0.0), r["agent_id"]))
    return {
        "schema": RESULTS_SCHEMA, "tool": "471 Markov Workflow Drift Detection (python)", "version": VERSION,
        "generated_at": iso(now), "formula": "log P(s) = sum_t log P(x_t | x_{t-1})",
        "parameters": {"smoothing": cfg.smoothing, "rare_p": cfg.rare_p, "mad_k": cfg.mad_k, "mad_floor": cfg.mad_floor,
                       "state_by": cfg.state_by, "min_sessions": cfg.min_sessions},
        "event_count": len(events), "agent_count": len(agents),
        "summary": dict(Counter(a["verdict"] for a in agents)), "agents": agents, "credits": dc.CREDITS,
    }


def save_models(events: list[Event], cfg: Config) -> dict:
    by_agent: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_agent[e.agent_id].append(e)
    out = []
    for a in sorted(by_agent):
        base, _, window = dc.split_by_time(by_agent[a], cfg.split, (cfg.baseline_start, cfg.baseline_end),
                                           (cfg.current_start, cfg.current_end))
        sessions = build_sessions(base)
        if not sessions:
            continue
        seqs = [tokens(v, cfg, True) for v in sessions.values()]
        T, counts = fit_transitions(seqs)
        out.append({"schema": MODEL_SCHEMA, "agent_id": a, "created_at": iso(datetime.now(timezone.utc)),
                    "window": window, "sessions": len(seqs), "state_by": cfg.state_by, "T": T, "counts": counts,
                    "baseline_avg_log_p": [round(score_sequence(s, T, counts, cfg.smoothing, cfg.rare_p)["avg_log_p"], 6)
                                           for s in seqs],
                    "note": "Approve and version baseline changes like a deploy (slide 21)."})
    return {"models": out}


# --------------------------------------------------------------------------- reports


def render_markdown(r: dict) -> str:
    L = ["# Markov Workflow Drift Report", "",
         f"Generated {r['generated_at']} by {r['tool']} {r['version']}. {r['event_count']} events across "
         f"{r['agent_count']} agent(s).", "",
         f"Formula: `{r['formula']}`. Smoothing {r['parameters']['smoothing']:g}; rare step p < {r['parameters']['rare_p']:g}; "
         f"threshold median - {r['parameters']['mad_k']:g} x 1.4826 x MAD of baseline per-step log-likelihood.", "",
         "| Agent | Verdict | Model | Baseline sessions | Current sessions | Flagged | Worst avg log p | Top possible actor |",
         "| --- | --- | --- | ---: | ---: | ---: | ---: | --- |"]
    for a in r["agents"]:
        top = a["possible_threat_actors"][0] if a.get("possible_threat_actors") else None
        L.append(f"| `{a['agent_id']}` | **{a['verdict']}** | {a['model_source']} | {a['baseline_sessions']} | "
                 f"{a['current_sessions']} | {a.get('flagged_sessions', 0)} | {a.get('worst_avg_log_p', 'n/a')} | "
                 f"{(top['actor'] + ' (' + top['confidence'] + ')') if top else '-'} |")
    for a in r["agents"]:
        L += ["", f"## {a['agent_id']}", "", f"**{a['verdict']}**: {a['rationale']}", ""]
        if a.get("threshold"):
            t = a["threshold"]
            L.append(f"Baseline per-step log p: median {t['median']}, MAD {t['mad']}, alert below {t['threshold']}.")
        if a.get("sessions"):
            L += ["", "| Session | Start | Steps | log P(s) | Avg log p | Chain P | Flag | Path |",
                  "| --- | --- | ---: | ---: | ---: | ---: | --- | --- |"]
            for s in a["sessions"][:8]:
                L.append(f"| `{s['session_id']}` | {s['start']} | {len(s['path']) - 1} | {s['log_likelihood']:.4f} | "
                         f"{s['avg_log_p']:.4f} | {s['chain_probability']:.3g} | {s['flag']} | {' → '.join(s['path'])} |")
            worst = a["sessions"][0]
            if worst["rare_steps"]:
                L += ["", f"Rarest steps in `{worst['session_id']}`:", ""]
                L += [f"- {x['from']} → {x['to']}: p = {x['p']:.3g}{' (never seen in baseline)' if x['novel'] else ''}"
                      for x in worst["rare_steps"]]
            if a.get("observed_techniques"):
                L.append(f"\nATT&CK techniques implied by flagged sessions: {', '.join(a['observed_techniques'])}.")
        L += dc.markdown_intel(a["sightings"], a.get("possible_threat_actors", []))
        L += [f"- Note: {n}" for n in a["notes"]]
    L += dc.markdown_credits()
    return "\n".join(L) + "\n"


def render_html(r: dict) -> str:
    esc = html.escape
    P = [dc.HTML_HEAD.format(title="Markov Workflow Drift Report"), "<h1>Markov Workflow Drift Report</h1>",
         f"<p class='muted'>Generated {esc(r['generated_at'])} by {esc(r['tool'])} {esc(r['version'])}. "
         f"{r['event_count']} events, {r['agent_count']} agent(s). Formula <code>{esc(r['formula'])}</code>.</p>",
         "<table><tr><th>Agent</th><th>Verdict</th><th>Model</th><th>Baseline sessions</th><th>Current sessions</th>"
         "<th>Flagged</th><th>Worst avg log p</th><th>Top possible actor</th></tr>"]
    for a in r["agents"]:
        c = dc.VERDICT_COLORS.get(a["verdict"], "#334155")
        top = a["possible_threat_actors"][0] if a.get("possible_threat_actors") else None
        P.append(f"<tr><td><code>{esc(a['agent_id'])}</code></td><td><span class='v' style='background:{c}'>"
                 f"{esc(a['verdict'])}</span></td><td>{esc(a['model_source'])}</td><td class='n'>{a['baseline_sessions']}</td>"
                 f"<td class='n'>{a['current_sessions']}</td><td class='n'>{a.get('flagged_sessions', 0)}</td>"
                 f"<td class='n'>{a.get('worst_avg_log_p', 'n/a')}</td>"
                 f"<td>{esc(top['actor'] + ' (' + top['confidence'] + ')') if top else '-'}</td></tr>")
    P.append("</table>")
    for a in r["agents"]:
        P.append(f"<h2>{esc(a['agent_id'])}</h2><p><strong>{esc(a['verdict'])}</strong>: {esc(a['rationale'])}</p>")
        if a.get("threshold"):
            t = a["threshold"]
            P.append(f"<p class='muted'>Baseline per-step log p: median {t['median']}, MAD {t['mad']}, alert below {t['threshold']}.</p>")
        if a.get("sessions"):
            P.append("<table><tr><th>Session</th><th>Steps</th><th>log P(s)</th><th>Avg log p</th><th>Chain P</th>"
                     "<th>Flag</th><th>Path</th></tr>")
            for s in a["sessions"][:8]:
                P.append(f"<tr><td><code>{esc(s['session_id'])}</code></td><td class='n'>{len(s['path']) - 1}</td>"
                         f"<td class='n'>{s['log_likelihood']:.4f}</td><td class='n'>{s['avg_log_p']:.4f}</td>"
                         f"<td class='n'>{s['chain_probability']:.3g}</td><td>{esc(s['flag'])}</td>"
                         f"<td>{esc(' → '.join(s['path']))}</td></tr>")
            P.append("</table>")
            worst = a["sessions"][0]
            if worst["rare_steps"]:
                P.append(f"<p>Rarest steps in <code>{esc(worst['session_id'])}</code>:</p><ul>")
                P += [f"<li>{esc(x['from'])} → {esc(x['to'])}: p = {x['p']:.3g}"
                      f"{' (never seen in baseline)' if x['novel'] else ''}</li>" for x in worst["rare_steps"]]
                P.append("</ul>")
        P += dc.html_intel(a["sightings"], a.get("possible_threat_actors", []))
        if a["notes"]:
            P.append("<ul>" + "".join(f"<li>{esc(n)}</li>" for n in a["notes"]) + "</ul>")
    P += dc.html_credits()
    return "\n".join(P) + "\n"


# --------------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Markov workflow drift detection for AI agents (Numbat, MCPRecon, Sightings).")
    p.add_argument("--numbat", nargs="*", type=Path, default=[], help="Numbat NDJSON files or directories")
    p.add_argument("--numbat-agent-key", default="agent_host", choices=["agent_host", "source_agent", "host", "sub_agent"])
    p.add_argument("--mcprecon", nargs="*", type=Path, default=[], help="MCPRecon JSONL output")
    p.add_argument("--mcprecon-agent", help="agent_id for MCPRecon frames (default mcprecon:<file stem>)")
    p.add_argument("--mcprecon-time", help="capture time for carved frames (otherwise they are current-window only)")
    p.add_argument("--events", nargs="*", type=Path, default=[], help="generic CSV/JSONL: agent_id, session_id, timestamp, tool_name")
    p.add_argument("--split")
    p.add_argument("--baseline-start")
    p.add_argument("--baseline-end")
    p.add_argument("--current-start")
    p.add_argument("--current-end")
    p.add_argument("--state-by", choices=["tool", "event_type"], default="tool")
    p.add_argument("--state-map", type=Path, help="JSON regex rules that collapse tools into workflow states")
    p.add_argument("--state-techniques", type=Path, help=f"state -> ATT&CK rules (default {DEFAULT_STATE_TECHNIQUES.name})")
    p.add_argument("--spec-matrix", type=Path, help="declared transition matrix JSON (slide 21 spec baseline)")
    p.add_argument("--model-state", type=Path, help="load stored per-agent transition models")
    p.add_argument("--save-model", type=Path, help="save learned per-agent transition models")
    p.add_argument("--smoothing", type=float, default=DEFAULT_SMOOTHING)
    p.add_argument("--rare-p", type=float, default=DEFAULT_RARE_P)
    p.add_argument("--mad-k", type=float, default=DEFAULT_MAD_K)
    p.add_argument("--mad-floor", type=float, default=DEFAULT_MAD_FLOOR)
    p.add_argument("--min-sessions", type=int, default=DEFAULT_MIN_SESSIONS)
    p.add_argument("--agent", action="append", help="only analyze these agent_ids")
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
    events = dc.load_numbat_events(a.numbat, a.numbat_agent_key) if a.numbat else []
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
                 current_end=_ts(a.current_end, "current-end"), state_by=a.state_by, state_map=load_state_map(a.state_map),
                 smoothing=a.smoothing, rare_p=a.rare_p, mad_k=a.mad_k, mad_floor=a.mad_floor,
                 min_sessions=a.min_sessions, spec=load_spec_model(a.spec_matrix) if a.spec_matrix else None,
                 state_techniques=load_state_techniques(a.state_techniques))
    if a.model_state:
        cfg.models = {m["agent_id"]: m for m in json.loads(a.model_state.read_text(encoding="utf-8"))["models"]}
    sightings = dc.load_sightings(a.sightings, DEFAULT_SIGHTINGS_JSON, a.fetch_sightings)
    results = run_analysis(events, cfg, sightings)
    if a.save_model:
        a.save_model.write_text(json.dumps(save_models(events, cfg), indent=2) + "\n", encoding="utf-8")
    text = json.dumps(results, indent=2)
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
        print(f"[{r['verdict']:<11}] {r['agent_id']}  worst avg log p={r.get('worst_avg_log_p', 'n/a')}  "
              f"flagged={r.get('flagged_sessions', 0)}  actor={top}", file=sys.stderr)
    if a.fail_on == "escalate" and any(r["verdict"] == "ESCALATE" for r in results["agents"]):
        return 2
    if a.fail_on == "drift" and any(r["verdict"] in {"ESCALATE", "INVESTIGATE"} for r in results["agents"]):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
