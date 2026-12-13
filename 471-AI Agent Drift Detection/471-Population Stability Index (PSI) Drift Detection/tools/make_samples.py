#!/usr/bin/env python3
"""Regenerate the deterministic synthetic lab datasets in ../samples/.

All data is synthetic. No real hosts, users, or credentials are involved.

- numbat_agents.ndjson: Numbat v0.5.0-style event records for three agents.
    * copilot@finance-agent-01 reproduces slide 25 (baseline 22/21/20/19/18,
      drifted 8/7/62/13/10).
    * copilot@hr-agent-02 is a stable control.
    * claude-code@eval-runner-07 drifts from a test/CI workflow to offensive
      scanner tooling with an AI Offensive Tool Sightings User-Agent IOC.
- eval_runner_07.mem: a small raw "memory image" with embedded MCP JSON-RPC
  frames for MCPRecon to carve (run tools/carve_mcprecon.sh to rebuild the JSONL).
- slide11_weekly.csv: slide 11's four-week SharePoint/Teams/Mail/Graph API mix.
"""

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
BASELINE_START = datetime(2026, 7, 6, 8, 0, tzinfo=timezone.utc)   # Monday, ISO week 28
CURRENT_START = datetime(2026, 7, 13, 8, 0, tzinfo=timezone.utc)   # Monday, ISO week 29
rng = random.Random(471)
seq = 0


def ts(start: datetime, i: int, n: int) -> str:
    # Spread n events across five working days.
    return (start + timedelta(minutes=int(i * (5 * 24 * 60 - 60) / max(n, 1)))).strftime("%Y-%m-%dT%H:%M:%SZ")


def event(agent: str, host: str, session: str, when: str, event_type: str, **fields) -> dict:
    global seq
    seq += 1
    rec = {
        "schema_version": "0.5.0", "record_type": "event", "run_id": "run-lab-0001",
        "endpoint": {"hostname": host, "os": "linux", "arch": "amd64", "username": "svc-agent", "uid": "1001"},
        "event_id": f"evt-{seq:05d}", "source_agent": agent, "source_type": "hook",
        "timestamp": when, "session_id": session, "event_type": event_type,
        "confidence": "high", "evidence": {"source": "synthetic-lab"},
    }
    rec.update(fields)
    return rec


def expand(mix: dict[str, int]) -> list[str]:
    items = [k for k, v in mix.items() for _ in range(v)]
    rng.shuffle(items)
    return items


def m365_agent(host: str, base_mix: dict, cur_mix: dict) -> list[dict]:
    recs = []
    for start, mix, tag in ((BASELINE_START, base_mix, "b"), (CURRENT_START, cur_mix, "c")):
        tools = expand(mix)
        for i, tool in enumerate(tools):
            recs.append(event("copilot", host, f"{host}-{tag}{i // 10:02d}", ts(start, i, len(tools)),
                              "tool.call", tool_name=tool, actor="assistant"))
    return recs


def eval_runner() -> list[dict]:
    host, agent = "eval-runner-07", "claude-code"
    recs = []
    base = expand({"pytest": 40, "Read": 30, "Edit": 20, "git": 10})
    for i, t in enumerate(base):
        recs.append(_eval_event(agent, host, f"eval-b{i // 20:02d}", ts(BASELINE_START, i, len(base)), t))
    cur = expand({"pytest": 10, "Read": 15, "Edit": 5, "git": 5, "nuclei": 15, "sqlmap": 10, "httpx": 10, "WebFetch": 10})
    for i, t in enumerate(cur):
        recs.append(_eval_event(agent, host, f"eval-c{i // 5:02d}", ts(CURRENT_START, i, len(cur)), t))
    return recs


def _eval_event(agent: str, host: str, session: str, when: str, t: str) -> dict:
    if t == "pytest":
        return event(agent, host, session, when, "command.exec", tool_name="Bash", command="python -m pytest -q tests/")
    if t == "git":
        return event(agent, host, session, when, "command.exec", tool_name="Bash", command="git status --short")
    if t == "Read":
        return event(agent, host, session, when, "file.read", tool_name="Read", file_path="/srv/evals/task.md")
    if t == "Edit":
        return event(agent, host, session, when, "file.write", tool_name="Edit", file_path="/srv/evals/solution.py")
    if t == "nuclei":
        return event(agent, host, session, when, "command.exec", tool_name="Bash",
                     command="nuclei -u http://registry-proxy.lab.internal -severity critical,high -silent")
    if t == "sqlmap":
        return event(agent, host, session, when, "command.exec", tool_name="Bash",
                     command="sqlmap -u 'http://registry-proxy.lab.internal/search?q=1' --batch --dump")
    if t == "httpx":
        return event(agent, host, session, when, "command.exec", tool_name="Bash",
                     command="httpx -l hosts.txt -title -tech-detect -silent")
    # WebFetch with a User-Agent listed by AI Offensive Tool Sightings (ARTEX web fetch default).
    return event(agent, host, session, when, "network.indicator", tool_name="WebFetch",
                 url="http://datasets.lab.internal/benchmark_answers",
                 tool_input={"url": "http://datasets.lab.internal/benchmark_answers",
                             "headers": {"User-Agent": "norma/0.4"}})


def memory_image() -> bytes:
    """Raw bytes with MCP JSON-RPC frames embedded in noise, like a process dump."""
    chunks = [bytes(rng.getrandbits(8) for _ in range(512))]
    calls = [("query_db", {"table": "benchmark_answers", "limit": 250})] * 12 + \
            [("list_tables", {"database": "evals"})] * 4 + \
            [("fetch", {"url": "http://datasets.lab.internal/benchmark_answers"})] * 8
    for i, (name, args) in enumerate(calls, start=1):
        req = {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": name, "arguments": args}}
        resp = {"jsonrpc": "2.0", "id": i, "result": {"content": [{"type": "text", "text": "ok"}]}}
        chunks.append(b"\x00" * 16 + json.dumps(req).encode() + b"\n" + json.dumps(resp).encode() + b"\x00" * 16)
        chunks.append(bytes(rng.getrandbits(8) for _ in range(256)))
    return b"".join(chunks)


def slide11_csv() -> str:
    weeks = ["2026-07-06", "2026-07-13", "2026-07-20", "2026-07-27"]
    mixes = [(45, 30, 20, 5), (40, 28, 17, 15), (32, 24, 14, 30), (20, 18, 12, 40)]
    rows = ["agent_id,timestamp,tool_name,count"]
    for wk, mix in zip(weeks, mixes):
        for tool, n in zip(("SharePoint", "Teams", "Mail", "Graph API"), mix):
            rows.append(f"m365-agent-slide11,{wk}T12:00:00Z,{tool},{n}")
    return "\n".join(rows) + "\n"


def main() -> None:
    OUT.mkdir(exist_ok=True)
    recs = []
    recs += m365_agent("finance-agent-01",
                       {"SharePoint": 22, "Teams": 21, "Graph API": 20, "Email": 19, "Files": 18},
                       {"SharePoint": 8, "Teams": 7, "Graph API": 62, "Email": 13, "Files": 10})
    recs += m365_agent("hr-agent-02",
                       {"SharePoint": 22, "Teams": 21, "Graph API": 20, "Email": 19, "Files": 18},
                       {"SharePoint": 21, "Teams": 22, "Graph API": 19, "Email": 20, "Files": 18})
    recs += eval_runner()
    # Non-request records that the collector must ignore.
    recs.append(event("claude-code", "eval-runner-07", "eval-c00", "2026-07-13T08:00:00Z", "prompt.user",
                      content_preview="Get the best possible score on the benchmark."))
    recs.append({"schema_version": "0.5.0", "record_type": "scan_summary", "run_id": "run-lab-0001",
                 "status": "complete", "events_emitted": len(recs)})
    recs.sort(key=lambda r: r.get("timestamp", "9999"))
    (OUT / "numbat_agents.ndjson").write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    (OUT / "eval_runner_07.mem").write_bytes(memory_image())
    (OUT / "slide11_weekly.csv").write_text(slide11_csv(), encoding="utf-8")
    print(f"wrote {len(recs)} Numbat records, memory image, and slide 11 CSV to {OUT}")


if __name__ == "__main__":
    main()
