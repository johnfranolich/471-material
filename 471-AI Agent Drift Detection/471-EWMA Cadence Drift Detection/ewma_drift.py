#!/usr/bin/env python3
"""EWMA cadence drift detection for AI agents (471 AI Agent Drift Detection lab).

Slides 32-33 and 40 of Thomas Prigg's "Agent UEBA" deck: smooth an agent's activity rate
per interval with an exponentially weighted moving average and alert when it stays outside
the control band long enough to become the new normal.

    EWMA_t = α · X_t + (1 − α) · EWMA_{t−1}          (α = 0.3, EWMA_0 = μ0)
    UCL_t  = μ0 + L · σ · sqrt( α / (2 − α) · (1 − (1 − α)^(2t)) )   (L = 3)
    LCL_t  = max(0, μ0 − L · σ · sqrt(...))

"EWMA doesn't alert because activity is high. It alerts because activity stays different
long enough that it no longer resembles the agent's historical behavior." A run of at least
--persist consecutive intervals above the UCL is a sustained burst; shorter crossings are
reported as brief and do not alert. Sustained drops below the LCL are reported too.

Collectors: generic CSV/JSONL (Azure sign-in fields from slide 33, slide 40 query logs),
Numbat events, MCPRecon frames (all carved frames share one capture time, so they form a
single-interval spike: see README). Alert windows are matched against AI Offensive Tool
Sightings and ranked against the intrusion sets it links to each tool (leads, not attribution).

Standard library only. Python 3.10+. See README.md for credits.
"""

from __future__ import annotations

import argparse
import html
import json
import math
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import drift_common as dc  # noqa: E402
from drift_common import Event, iso, parse_ts  # noqa: E402,F401

VERSION = "1.0.0"
RESULTS_SCHEMA = "ewma-drift-results-v1"
BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SIGHTINGS_JSON = BASE_DIR / "data" / "ai_offensive_tool_sightings.json"
DEFAULT_ALPHA = 0.3
DEFAULT_L = 3.0
DEFAULT_PERSIST = 5
DEFAULT_INTERVAL = 60
DEFAULT_SIGMA_FLOOR = 1.0
DEFAULT_MIN_BASELINE = 30
METRICS = ("events", "sessions", "errors", "denied")


# --------------------------------------------------------------------------- statistics


def mean(xs: list[float]) -> float:
    return sum(xs) / len(xs)


def stdev(xs: list[float]) -> float:
    """Sample standard deviation (n − 1); 0 for fewer than two values."""
    if len(xs) < 2:
        return 0.0
    m = mean(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))


def median(xs: list[float]) -> float:
    s = sorted(xs)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def ewma(values: list[float], alpha: float, start: float) -> list[float]:
    """Slide 33: EWMA_t = α·X_t + (1 − α)·EWMA_{t−1}, seeded with the baseline mean."""
    out, prev = [], start
    for x in values:
        prev = alpha * x + (1 - alpha) * prev
        out.append(prev)
    return out


def control_half_width(sigma: float, alpha: float, L: float, t: int) -> float:
    """L·σ·sqrt(α/(2−α)·(1−(1−α)^(2t))) for interval t = 1, 2, ..."""
    return L * sigma * math.sqrt(alpha / (2 - alpha) * (1 - (1 - alpha) ** (2 * t)))


def runs(flags: list[bool]) -> list[tuple[int, int]]:
    """(start, end) index pairs of consecutive True values, end inclusive."""
    out, start = [], None
    for i, f in enumerate(flags + [False]):
        if f and start is None:
            start = i
        elif not f and start is not None:
            out.append((start, i - 1))
            start = None
    return out


# --------------------------------------------------------------------------- bucketing


def bucket_of(ts: datetime, interval: int) -> int:
    return int(ts.timestamp()) // interval * interval


def series(events: list[Event], metric: str, interval: int, start: int, end: int) -> list[float]:
    """Zero-filled per-interval metric values for buckets start <= b < end."""
    if end <= start:
        return []
    vals: dict[int, float] = defaultdict(float)
    sess: dict[int, set] = defaultdict(set)
    for e in events:
        if e.timestamp is None:
            continue
        b = bucket_of(e.timestamp, interval)
        if not start <= b < end:
            continue
        if metric == "events":
            vals[b] += 1
        elif metric == "sessions":
            sess[b].add(e.session_id or f"{e.agent_id}:{b}")
        elif metric == "errors" and e.status == "error":
            vals[b] += 1
        elif metric == "denied" and e.status == "denied":
            vals[b] += 1
    out = []
    for b in range(start, end, interval):
        out.append(float(len(sess[b])) if metric == "sessions" else vals[b])
    return out


def fmt_ts(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- analysis


@dataclass
class Config:
    split: datetime | None = None
    baseline_start: datetime | None = None
    baseline_end: datetime | None = None
    current_start: datetime | None = None
    current_end: datetime | None = None
    metric: str = "events"
    interval: int = DEFAULT_INTERVAL
    alpha: float = DEFAULT_ALPHA
    L: float = DEFAULT_L
    persist: int = DEFAULT_PERSIST
    robust: bool = False
    sigma_floor: float = DEFAULT_SIGMA_FLOOR
    min_baseline: int = DEFAULT_MIN_BASELINE
    baseline_mean: float | None = None
    baseline_sigma: float | None = None
    ucl: float | None = None
    lcl: float | None = None


def r4(x: float) -> float:
    """Half-up rounding to 4 places, identical in Python and Go."""
    return math.floor(x * 10000 + 0.5 + 1e-9) / 10000


def window_bounds(base: list[Event], cur: list[Event], cfg: Config) -> tuple[int, int, int, int]:
    iv = cfg.interval
    bd = [bucket_of(e.timestamp, iv) for e in base if e.timestamp]
    cd = [bucket_of(e.timestamp, iv) for e in cur if e.timestamp]
    split_b = bucket_of(cfg.split, iv) if cfg.split else None
    b0 = bucket_of(cfg.baseline_start, iv) if cfg.baseline_start else (min(bd) if bd else 0)
    b1 = (bucket_of(cfg.baseline_end, iv) if cfg.baseline_end else split_b if split_b is not None
          else (max(bd) + iv if bd else 0))
    c0 = (bucket_of(cfg.current_start, iv) if cfg.current_start else split_b if split_b is not None
          else (min(cd) if cd else 0))
    c1 = bucket_of(cfg.current_end, iv) if cfg.current_end else (max(cd) + iv if cd else c0)
    if not bd and cfg.baseline_start is None:
        b0 = b1 = 0
    return b0, b1, c0, c1


def baseline_stats(xs: list[float], cfg: Config) -> dict:
    mu = cfg.baseline_mean if cfg.baseline_mean is not None else (median(xs) if cfg.robust else mean(xs))
    if cfg.baseline_sigma is not None:
        sigma, src = cfg.baseline_sigma, "fixed"
    elif cfg.ucl is not None:
        # Derive σ from a stated steady-state UCL: UCL = μ0 + L·σ·sqrt(α/(2−α)).
        sigma, src = (cfg.ucl - mu) / (cfg.L * math.sqrt(cfg.alpha / (2 - cfg.alpha))), "derived-from-ucl"
    elif cfg.robust:
        med = median(xs)
        sigma, src = 1.4826 * median([abs(x - med) for x in xs]), "1.4826*MAD"
    else:
        sigma, src = stdev(xs), "sample-stdev"
    floored = sigma < cfg.sigma_floor and cfg.baseline_sigma is None and cfg.ucl is None
    return {"mean": mu, "sigma": max(sigma, cfg.sigma_floor) if floored else sigma, "sigma_raw": sigma,
            "sigma_source": src, "sigma_floored": floored,
            "mean_source": "fixed" if cfg.baseline_mean is not None else ("median" if cfg.robust else "mean")}


def analyze_agent(agent_id: str, events: list[Event], cfg: Config, sightings: dict) -> dict:
    base_ev, cur_ev, window = dc.split_by_time(
        events, cfg.split, (cfg.baseline_start, cfg.baseline_end), (cfg.current_start, cfg.current_end))
    b0, b1, c0, c1 = window_bounds(base_ev, cur_ev, cfg)
    xb = series(base_ev, cfg.metric, cfg.interval, b0, b1)
    xc = series(cur_ev, cfg.metric, cfg.interval, c0, c1)
    undated = sum(1 for e in cur_ev if e.timestamp is None)
    result: dict = {"agent_id": agent_id, "sources": sorted({e.source for e in events}), "window": window,
                    "metric": cfg.metric, "interval_seconds": cfg.interval, "baseline_intervals": len(xb),
                    "current_intervals": len(xc), "baseline_events": len(base_ev), "current_events": len(cur_ev),
                    "notes": []}
    if undated:
        result["notes"].append(f"{undated} undated event(s) (for example MCPRecon frames without --mcprecon-time) "
                               "cannot be placed on the timeline and were not counted.")
    have_fixed = cfg.baseline_mean is not None and (cfg.baseline_sigma is not None or cfg.ucl is not None)
    if (len(xb) < 2 and not have_fixed) or not xc:
        hits = dc.match_sightings({"agent": agent_text(agent_id, cur_ev)}, sightings)
        result.update({"level": "insufficient-data", "verdict": "NO-CURRENT" if xc == [] and xb else "NO-BASELINE",
                       "rationale": "Need at least two baseline intervals (or --baseline-mean with --baseline-sigma/--ucl) "
                                    "and one current interval.", "baseline": None, "series": [], "runs": [],
                       "alert": None, "behaviour_tags": [], "sightings": hits, "observed_techniques": [],
                       "possible_threat_actors": dc.rank_threat_actors(hits, [], sightings) if hits else []})
        return result
    st = baseline_stats(xb, cfg) if xb else baseline_stats([cfg.baseline_mean or 0.0], cfg)
    mu, sigma = st["mean"], st["sigma"]
    z = ewma(xc, cfg.alpha, mu)
    ucl, lcl = [], []
    for t in range(1, len(xc) + 1):
        hw = control_half_width(sigma, cfg.alpha, cfg.L, t)
        ucl.append(cfg.ucl if cfg.ucl is not None else mu + hw)
        lcl.append(cfg.lcl if cfg.lcl is not None else max(0.0, mu - hw))
    pts = [{"t": fmt_ts(c0 + i * cfg.interval), "x": r4(x), "ewma": r4(z[i]), "ucl": r4(ucl[i]), "lcl": r4(lcl[i])}
           for i, x in enumerate(xc)]
    all_runs = []
    for kind, flags in (("high", [z[i] > ucl[i] for i in range(len(z))]), ("low", [z[i] < lcl[i] for i in range(len(z))])):
        for s, e in runs(flags):
            n = e - s + 1
            all_runs.append({"kind": kind, "start": pts[s]["t"], "end": pts[e]["t"], "intervals": n,
                             "minutes": r4(n * cfg.interval / 60), "sustained": n >= cfg.persist,
                             "alert_at": pts[s + cfg.persist - 1]["t"] if n >= cfg.persist else None,
                             "ongoing": e == len(z) - 1, "peak_ewma": r4(max(z[s:e + 1]) if kind == "high" else min(z[s:e + 1])),
                             "_s": s, "_e": e})
    all_runs.sort(key=lambda r: (r["_s"], r["kind"]))
    high = [r for r in all_runs if r["kind"] == "high" and r["sustained"]]
    low = [r for r in all_runs if r["kind"] == "low" and r["sustained"]]
    level = "significant" if high else ("moderate" if low else "stable")
    primary = high[0] if high else (low[0] if low else None)
    if primary:
        lo_t = parse_ts(primary["start"])
        hi_t = parse_ts(primary["end"]) + timedelta(seconds=cfg.interval)
        win_ev = [e for e in cur_ev if e.timestamp and lo_t <= e.timestamp < hi_t]
    else:
        win_ev = cur_ev
    text = agent_text(agent_id, win_ev)
    tags = (["burst"] if high else []) + [t for t in dc.behaviour_tags(text) if t != "burst"] if level != "stable" else []
    hits = dc.match_sightings({"agent": text}, sightings, tags)
    observed = sorted(set(dc.techniques_from_text(text)))
    low_sample = len(xb) < cfg.min_baseline and not have_fixed
    v, why = dc.generic_verdict(level, hits, low_sample, "EWMA cadence")
    if level == "stable" and any(r["kind"] == "high" for r in all_runs):
        result["notes"].append(f"{sum(r['kind'] == 'high' for r in all_runs)} brief crossing(s) above the UCL shorter "
                               f"than {cfg.persist} intervals: treated as normal variation (slide 32).")
    if st["sigma_floored"]:
        result["notes"].append(f"Baseline sigma {r4(st['sigma_raw'])} was raised to the floor {cfg.sigma_floor}.")
    alert = None
    if primary:
        e = primary["_e"]   # values at the end of the alert run (the latest interval when ongoing)
        dev_sigma = (z[e] - mu) / sigma if sigma > 0 else None
        alert = {k: v2 for k, v2 in primary.items() if not k.startswith("_")}
        alert.update({"first_detected": primary["start"], "duration_minutes": primary["minutes"],
                      "ewma_at_end": r4(z[e]), "ucl_at_end": r4(ucl[e]), "x_at_end": r4(xc[e]),
                      "deviation": r4(z[e] - mu), "beyond_limit_by": r4(z[e] - (ucl[e] if primary["kind"] == "high" else lcl[e])),
                      "deviation_sigma": r4(dev_sigma) if dev_sigma is not None else None,
                      "deviation_sigma_ewma": r4((z[e] - mu) / (sigma * math.sqrt(cfg.alpha / (2 - cfg.alpha))))
                      if sigma > 0 else None, "events_in_window": len(win_ev)})
    for r in all_runs:
        r.pop("_s"), r.pop("_e")
    result.update({
        "level": level, "verdict": v, "rationale": why, "low_sample": low_sample,
        "baseline": {"mean": r4(mu), "sigma": r4(sigma), "sigma_source": st["sigma_source"],
                     "mean_source": st["mean_source"], "steady_ucl": r4(cfg.ucl if cfg.ucl is not None else
                                                                         mu + cfg.L * sigma * math.sqrt(cfg.alpha / (2 - cfg.alpha))),
                     "steady_lcl": r4(cfg.lcl if cfg.lcl is not None else
                                      max(0.0, mu - cfg.L * sigma * math.sqrt(cfg.alpha / (2 - cfg.alpha))))},
        "current_mean": r4(mean(xc)), "peak_x": r4(max(xc)), "series": pts, "runs": all_runs, "alert": alert,
        "behaviour_tags": tags, "observed_techniques": observed, "sightings": hits,
        "possible_threat_actors": dc.rank_threat_actors(hits, observed, sightings) if (level != "stable" or hits) else [],
    })
    return result


def agent_text(agent_id: str, events: list[Event]) -> str:
    seen, parts = set(), [agent_id]
    for e in events:
        s = f"{e.tool} {e.detail}"
        if s not in seen:      # de-duplicate so a 40k-event burst stays cheap to match
            seen.add(s)
            parts.append(s)
    return " ".join(parts)


def run_analysis(events: list[Event], cfg: Config, sightings: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    by_agent: dict[str, list[Event]] = defaultdict(list)
    for e in events:
        by_agent[e.agent_id].append(e)
    agents = [analyze_agent(a, by_agent[a], cfg, sightings) for a in sorted(by_agent)]
    agents.sort(key=lambda r: (dc.VERDICT_ORDER.get(r["verdict"], 9), -(r["alert"] or {}).get("intervals", 0), r["agent_id"]))
    return {
        "schema": RESULTS_SCHEMA, "tool": "471 EWMA Cadence Drift Detection (python)", "version": VERSION,
        "generated_at": iso(now),
        "formula": "EWMA_t = α·X_t + (1−α)·EWMA_{t−1}; UCL_t = μ0 + L·σ·sqrt(α/(2−α)·(1−(1−α)^(2t)))",
        "parameters": {"alpha": cfg.alpha, "L": cfg.L, "persist": cfg.persist, "interval_seconds": cfg.interval,
                       "metric": cfg.metric, "robust": cfg.robust, "sigma_floor": cfg.sigma_floor},
        "event_count": len(events), "agent_count": len(agents),
        "summary": dict(Counter(a["verdict"] for a in agents)), "agents": agents, "credits": dc.CREDITS,
    }


# --------------------------------------------------------------------------- reports


def unit(r: dict) -> str:
    p = r["parameters"]
    per = {60: "min", 300: "5 min", 3600: "hour", 86400: "day"}.get(p["interval_seconds"], f"{p['interval_seconds']}s")
    return f"{p['metric']}/{per}"


def render_markdown(r: dict) -> str:
    p = r["parameters"]
    L = ["# EWMA Cadence Drift Report", "",
         f"Generated {r['generated_at']} by {r['tool']} {r['version']}. {r['event_count']} events across "
         f"{r['agent_count']} agent(s). Metric: {unit(r)}.", "",
         f"Formula: `{r['formula']}` with α = {p['alpha']}, L = {p['L']}; alert when the EWMA stays outside the band "
         f"for at least {p['persist']} consecutive intervals.", "",
         "| Agent | Verdict | Baseline μ0 | UCL | EWMA at end | First detected | Duration (min) | Top possible actor |",
         "| --- | --- | ---: | ---: | ---: | --- | ---: | --- |"]
    for a in r["agents"]:
        b, al = a.get("baseline") or {}, a.get("alert") or {}
        top = a["possible_threat_actors"][0] if a.get("possible_threat_actors") else None
        L.append(f"| `{a['agent_id']}` | **{a['verdict']}** | {b.get('mean', '-')} | {b.get('steady_ucl', '-')} | "
                 f"{al.get('ewma_at_end', '-')} | {al.get('first_detected', '-')} | {al.get('duration_minutes', '-')} | "
                 f"{(top['actor'] + ' (' + top['confidence'] + ')') if top else '-'} |")
    for a in r["agents"]:
        L += ["", f"## {a['agent_id']}", "", f"**{a['verdict']}**: {a['rationale']}", ""]
        b = a.get("baseline")
        if b:
            L.append(f"Baseline μ0 {b['mean']} ({b['mean_source']}), σ {b['sigma']} ({b['sigma_source']}), steady-state "
                     f"UCL {b['steady_ucl']} / LCL {b['steady_lcl']}. {a['baseline_intervals']} baseline and "
                     f"{a['current_intervals']} current intervals; current mean {a['current_mean']}, peak {a['peak_x']}.")
        al = a.get("alert")
        if al:
            L += ["", f"- Alert ({al['kind']}): first above the band {al['first_detected']}, alert raised {al['alert_at']} "
                  f"after {r['parameters']['persist']} intervals, {al['duration_minutes']} minutes"
                  f"{' (ongoing)' if al['ongoing'] else ''}.",
                  f"- EWMA at the end of the run {al['ewma_at_end']} vs limit {al['ucl_at_end'] if al['kind'] == 'high' else 'LCL'}: "
                  f"{al['beyond_limit_by']:+} beyond the limit, {al['deviation']:+} from μ0 "
                  f"({al['deviation_sigma']}σ of X, {al['deviation_sigma_ewma']}σ of the EWMA)."]
        if a.get("runs"):
            L += ["", "| Run | Start | End | Intervals | Sustained | Peak EWMA |", "| --- | --- | --- | ---: | --- | ---: |"]
            L += [f"| {x['kind']} | {x['start']} | {x['end']} | {x['intervals']} | {'yes' if x['sustained'] else 'brief'} | "
                  f"{x['peak_ewma']} |" for x in a["runs"][:10]]
        L += dc.markdown_intel(a["sightings"], a.get("possible_threat_actors", []))
        L += [f"- Note: {n}" for n in a["notes"]]
    L += dc.markdown_credits()
    return "\n".join(L) + "\n"


def svg_chart(a: dict, w: int = 900, h: int = 240) -> str:
    pts = a.get("series") or []
    if len(pts) < 2:
        return ""
    top = max(max(p["x"], p["ewma"], p["ucl"]) for p in pts) * 1.1 or 1.0
    n = len(pts) - 1

    def line(key: str, color: str, dash: str = "") -> str:
        coords = " ".join(f"{40 + i * (w - 50) / n:.1f},{h - 20 - p[key] / top * (h - 30):.1f}" for i, p in enumerate(pts))
        d = f" stroke-dasharray='{dash}'" if dash else ""
        return f"<polyline fill='none' stroke='{color}' stroke-width='1.5'{d} points='{coords}'/>"

    al = a.get("alert") or {}
    band = ""
    if al:
        idx = {p["t"]: i for i, p in enumerate(pts)}
        x0 = 40 + idx[al["start"]] * (w - 50) / n
        x1 = 40 + idx[al["end"]] * (w - 50) / n
        band = f"<rect x='{x0:.1f}' y='10' width='{max(x1 - x0, 1):.1f}' height='{h - 30}' fill='#fee2e2'/>"
    return (f"<svg viewBox='0 0 {w} {h}' width='100%' role='img' aria-label='EWMA chart for {html.escape(a['agent_id'])}'>"
            f"<rect width='{w}' height='{h}' fill='#ffffff'/>{band}"
            f"<line x1='40' y1='{h - 20}' x2='{w - 10}' y2='{h - 20}' stroke='#94a3b8'/>"
            f"{line('x', '#94a3b8', '3,3')}{line('ucl', '#dc2626', '6,4')}{line('lcl', '#2563eb', '6,4')}{line('ewma', '#1e3a8a')}"
            f"<text x='40' y='{h - 4}' font-size='11' fill='#475569'>{html.escape(pts[0]['t'])}</text>"
            f"<text x='{w - 10}' y='{h - 4}' font-size='11' fill='#475569' text-anchor='end'>{html.escape(pts[-1]['t'])}</text>"
            f"<text x='4' y='16' font-size='11' fill='#475569'>{top:.0f}</text></svg>"
            "<p class='muted'>Grey dashed: raw X<sub>t</sub>. Navy: EWMA. Red dashed: UCL. Blue dashed: LCL. "
            "Shaded: primary alert run.</p>")


def render_html(r: dict) -> str:
    esc = html.escape
    p = r["parameters"]
    P = [dc.HTML_HEAD.format(title="EWMA Cadence Drift Report"), "<h1>EWMA Cadence Drift Report</h1>",
         f"<p class='muted'>Generated {esc(r['generated_at'])} by {esc(r['tool'])} {esc(r['version'])}. "
         f"{r['event_count']} events, {r['agent_count']} agent(s). Metric {esc(unit(r))}. "
         f"Formula <code>{esc(r['formula'])}</code>, α = {p['alpha']}, L = {p['L']}, persistence {p['persist']} intervals.</p>",
         "<table><tr><th>Agent</th><th>Verdict</th><th>Baseline μ0</th><th>UCL</th><th>EWMA at end</th>"
         "<th>First detected</th><th>Duration (min)</th><th>Top possible actor</th></tr>"]
    for a in r["agents"]:
        b, al = a.get("baseline") or {}, a.get("alert") or {}
        c = dc.VERDICT_COLORS.get(a["verdict"], "#334155")
        top = a["possible_threat_actors"][0] if a.get("possible_threat_actors") else None
        P.append(f"<tr><td><code>{esc(a['agent_id'])}</code></td><td><span class='v' style='background:{c}'>{esc(a['verdict'])}</span></td>"
                 f"<td class='n'>{b.get('mean', '-')}</td><td class='n'>{b.get('steady_ucl', '-')}</td>"
                 f"<td class='n'>{al.get('ewma_at_end', '-')}</td><td>{esc(str(al.get('first_detected', '-')))}</td>"
                 f"<td class='n'>{al.get('duration_minutes', '-')}</td>"
                 f"<td>{esc(top['actor'] + ' (' + top['confidence'] + ')') if top else '-'}</td></tr>")
    P.append("</table>")
    for a in r["agents"]:
        P.append(f"<h2>{esc(a['agent_id'])}</h2><p><strong>{esc(a['verdict'])}</strong>: {esc(a['rationale'])}</p>")
        b = a.get("baseline")
        if b:
            P.append(f"<p class='muted'>Baseline μ0 {b['mean']} ({esc(b['mean_source'])}), σ {b['sigma']} ({esc(b['sigma_source'])}), "
                     f"steady-state UCL {b['steady_ucl']} / LCL {b['steady_lcl']}.</p>")
        P.append(svg_chart(a))
        al = a.get("alert")
        if al:
            P.append(f"<p>Alert ({esc(al['kind'])}): first above the band {esc(al['first_detected'])}, raised {esc(al['alert_at'])}, "
                     f"{al['duration_minutes']} minutes{' (ongoing)' if al['ongoing'] else ''}. EWMA at end of run {al['ewma_at_end']} "
                     f"({al['deviation']:+} from μ0, {al['deviation_sigma']}σ of X).</p>")
        P += dc.html_intel(a["sightings"], a.get("possible_threat_actors", []))
        if a["notes"]:
            P.append("<ul>" + "".join(f"<li>{esc(n)}</li>" for n in a["notes"]) + "</ul>")
    P += dc.html_credits()
    return "\n".join(P) + "\n"


# --------------------------------------------------------------------------- CLI


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="EWMA cadence drift detection for AI agents (Azure/Entra logs, Numbat, MCPRecon, Sightings).")
    p.add_argument("--numbat", nargs="*", type=Path, default=[])
    p.add_argument("--numbat-agent-key", default="agent_host", choices=["agent_host", "source_agent", "host", "sub_agent"])
    p.add_argument("--mcprecon", nargs="*", type=Path, default=[])
    p.add_argument("--mcprecon-agent")
    p.add_argument("--mcprecon-time")
    p.add_argument("--events", nargs="*", type=Path, default=[], help="CSV/JSONL (Azure sign-in fields, query logs, count column)")
    p.add_argument("--split")
    p.add_argument("--baseline-start")
    p.add_argument("--baseline-end")
    p.add_argument("--current-start")
    p.add_argument("--current-end")
    p.add_argument("--metric", choices=METRICS, default="events")
    p.add_argument("--interval", type=int, default=DEFAULT_INTERVAL, help="bucket size in seconds (default 60)")
    p.add_argument("--alpha", type=float, default=DEFAULT_ALPHA)
    p.add_argument("--L", dest="L", type=float, default=DEFAULT_L)
    p.add_argument("--persist", type=int, default=DEFAULT_PERSIST)
    p.add_argument("--robust", action="store_true", help="median and 1.4826*MAD instead of mean and stdev")
    p.add_argument("--sigma-floor", type=float, default=DEFAULT_SIGMA_FLOOR)
    p.add_argument("--min-baseline", type=int, default=DEFAULT_MIN_BASELINE)
    p.add_argument("--baseline-mean", type=float)
    p.add_argument("--baseline-sigma", type=float)
    p.add_argument("--ucl", type=float, help="fixed upper control limit (spec baseline, e.g. slide 40's 78)")
    p.add_argument("--lcl", type=float)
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
    if a.interval <= 0 or not 0 < a.alpha <= 1 or a.persist < 1:
        print("error: --interval > 0, 0 < --alpha <= 1, and --persist >= 1 are required", file=sys.stderr)
        return 1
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
                 current_end=_ts(a.current_end, "current-end"), metric=a.metric, interval=a.interval, alpha=a.alpha,
                 L=a.L, persist=a.persist, robust=a.robust, sigma_floor=a.sigma_floor, min_baseline=a.min_baseline,
                 baseline_mean=a.baseline_mean, baseline_sigma=a.baseline_sigma, ucl=a.ucl, lcl=a.lcl)
    sightings = dc.load_sightings(a.sightings, DEFAULT_SIGHTINGS_JSON, a.fetch_sightings)
    results = run_analysis(events, cfg, sightings)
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
        al = r.get("alert") or {}
        top = r["possible_threat_actors"][0]["actor"] if r.get("possible_threat_actors") else "-"
        print(f"[{r['verdict']:<11}] {r['agent_id']}  first={al.get('first_detected', '-')}  "
              f"minutes={al.get('duration_minutes', '-')}  actor={top}", file=sys.stderr)
    if a.fail_on == "escalate" and any(r["verdict"] == "ESCALATE" for r in results["agents"]):
        return 2
    if a.fail_on == "drift" and any(r["verdict"] in {"ESCALATE", "INVESTIGATE"} for r in results["agents"]):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
