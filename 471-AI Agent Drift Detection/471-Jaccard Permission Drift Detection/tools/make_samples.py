#!/usr/bin/env python3
"""Regenerate the deterministic synthetic Jaccard lab datasets in ../samples/.

All data is synthetic. App IDs, tenants, hosts, and IP addresses are invented, except the
indicator values copied from AI Offensive Tool Sightings (ARTEX app-id and User-Agent,
HexStrike AI User-Agent), which are planted so the threat-actor tie-in can be exercised.

- slide31_scopes.csv: slide 31 two ways. copilot-venn uses the Venn diagram's sets
  (J = 3/6 = 0.50); copilot-panel uses the "Current count = 4" side panel (J = 2/6 = 0.33).
- graph_activity.csv: Microsoft Graph activity-log style rows (TimeGenerated, AppId, Scopes,
  UserAgent, IPAddress). hr-copilot is slide 30 (adds File.ReadWrite.All x7 and
  Directory.Read.All x9); finance-agent adds RoleManagement / Application write scopes while
  sending the ARTEX "artex-enrich/1.0" User-Agent; the ARTEX app-id appears only in the
  current window; mail-digest is the stable control.
- numbat_permissions.ndjson: Numbat v0.5.0-style permission.approved, config.mcp, and tool
  events. dev-laptop-04 registers a "hexstrike-ai" MCP server and sends the HexStrike AI
  User-Agent; docs-laptop-02 is the control; eval-runner-07 has a Numbat baseline whose
  current window comes from the MCPRecon snapshot (samples/eval_runner_07_mcprecon.jsonl).
"""

import csv
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
BASE = datetime(2026, 7, 6, 9, 0, tzinfo=timezone.utc)   # baseline week
CUR = datetime(2026, 7, 13, 9, 0, tzinfo=timezone.utc)   # current week (split 2026-07-13)
rng = random.Random(4731)


def z(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def slide31() -> None:
    B = ["File.Read", "User.Read", "Mail.Read", "Calendars.Read"]
    venn = ["File.Read", "User.Read", "Calendars.Read", "Mail.ReadWrite", "Directory.Read"]
    panel = ["File.Read", "User.Read", "Mail.ReadWrite", "Directory.Read"]
    rows = []
    for agent, cur in (("copilot-venn", venn), ("copilot-panel", panel)):
        for start, scopes in ((BASE, B), (CUR, cur)):
            for d in range(5):
                for s in scopes:
                    rows.append({"agent_id": agent, "timestamp": z(start + timedelta(days=d, minutes=rng.randint(0, 600))),
                                 "tool_name": "graph.call", "scopes": s, "detail": "", "count": rng.randint(1, 4)})
    with (OUT / "slide31_scopes.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["agent_id", "timestamp", "tool_name", "scopes", "detail", "count"])
        w.writeheader()
        w.writerows(rows)


URI = {"File.Read": "/v1.0/me/drive/root/children", "Files.Read": "/v1.0/me/drive/root/children",
       "Mail.Read": "/v1.0/me/messages?$top=25", "User.Read": "/v1.0/me", "Sites.Read.All": "/v1.0/sites?search=finance",
       "File.ReadWrite.All": "/v1.0/drives/b!hr/items/root/children", "Directory.Read.All": "/v1.0/users?$select=id,mail",
       "RoleManagement.ReadWrite.Directory": "/v1.0/roleManagement/directory/roleAssignments",
       "Application.ReadWrite.All": "/v1.0/applications/9a1f/addPassword", "User.Read.All": "/v1.0/users?$top=999",
       "Mail.Send": "/v1.0/me/sendMail"}


def graph() -> None:
    rows = []

    def add(app, sp, when, scope, ua, ip, method="GET", n=1):
        for _ in range(n):
            rows.append({"TimeGenerated": z(when + timedelta(minutes=rng.randint(0, 480))), "AppId": app,
                         "ServicePrincipalId": sp, "RequestMethod": method, "RequestUri": "https://graph.microsoft.com" + URI[scope],
                         "ResponseStatusCode": 200, "Scopes": scope, "UserAgent": ua, "IPAddress": ip})

    hr, fin, digest = "7d3c1a52-0b4e-4c55-9d1e-3a7b2f6c8e01", "c4f0e2d9-6a17-4f3b-8e52-91d0b7a6c3f2", "2b9e7f14-5c3a-4d86-a0f1-6e8c2d4b9a73"
    for d in range(5):  # slide 30 bar heights: File.Read 1, Mail.Read 1, User.Read 2 per day
        for app, sp, scopes, ua, ip in (
                (hr, "sp-hr-copilot", {"File.Read": 1, "Mail.Read": 1, "User.Read": 2}, "HRCopilot/2.3 (+msal-python)", "10.20.1.15"),
                (fin, "sp-finance-agent", {"Files.Read": 2, "User.Read": 1, "Sites.Read.All": 2}, "FinanceAgent/1.8 msal-node", "10.20.4.40"),
                (digest, "sp-mail-digest", {"Mail.Read": 3, "User.Read": 1}, "MailDigest/0.9", "10.20.2.7")):
            for when in (BASE + timedelta(days=d), CUR + timedelta(days=d)):
                for s, n in scopes.items():
                    add(app, sp, when, s, ua, ip, n=n)
    add(hr, "sp-hr-copilot", CUR + timedelta(days=2), "File.ReadWrite.All", "HRCopilot/2.3 (+msal-python)", "10.20.1.15", "PUT", 7)
    add(hr, "sp-hr-copilot", CUR + timedelta(days=2), "Directory.Read.All", "HRCopilot/2.3 (+msal-python)", "10.20.1.15", n=9)
    add(fin, "sp-finance-agent", CUR + timedelta(days=3), "Directory.Read.All", "artex-enrich/1.0", "198.51.100.23", n=6)
    add(fin, "sp-finance-agent", CUR + timedelta(days=3), "RoleManagement.ReadWrite.Directory", "artex-enrich/1.0", "198.51.100.23", "POST", 2)
    add(fin, "sp-finance-agent", CUR + timedelta(days=3), "Application.ReadWrite.All", "artex-enrich/1.0", "198.51.100.23", "POST", 1)
    artex = "506e08f9-6e9a-4da4-942b-a099a03644ae"   # ARTEX app-id IOC from AI Offensive Tool Sightings
    for s, n in (("User.Read.All", 5), ("Directory.Read.All", 4), ("Mail.Send", 2)):
        add(artex, "sp-unknown-506e08f9", CUR + timedelta(days=4), s, "python-requests/2.32", "203.0.113.77", "POST" if s == "Mail.Send" else "GET", n)
    rows.sort(key=lambda r: r["TimeGenerated"])
    with (OUT / "graph_activity.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


seq = 0


def ev(host: str, session: str, when: datetime, event_type: str, **fields) -> dict:
    global seq
    seq += 1
    rec = {"schema_version": "0.5.0", "record_type": "event", "run_id": "run-lab-jaccard",
           "endpoint": {"hostname": host, "os": "linux", "arch": "amd64", "username": "svc-agent", "uid": "1001"},
           "event_id": f"jac-{seq:05d}", "source_agent": "claude-code", "source_type": "hook", "timestamp": z(when),
           "session_id": session, "event_type": event_type, "confidence": "high", "evidence": {"source": "synthetic-lab"}}
    rec.update(fields)
    return rec


def dev_session(host: str, sid: str, t: datetime) -> list[dict]:
    steps = [("config.mcp", {"mcp_server": "github"}),
             ("permission.approved", {"tool_name": "Read"}), ("file.read", {"tool_name": "Read", "file_path": "src/app.py"}),
             ("permission.approved", {"tool_name": "Edit"}), ("file.write", {"tool_name": "Edit", "file_path": "src/app.py"}),
             ("permission.approved", {"tool_name": "Bash"}), ("command.exec", {"tool_name": "Bash", "command": "pytest -q"}),
             ("tool.call", {"tool_name": "mcp__github__create_pull_request", "mcp_server": "github", "mcp_tool": "create_pull_request"})]
    return [ev(host, sid, t + timedelta(seconds=20 * j), et, **f) for j, (et, f) in enumerate(steps)]


def numbat() -> None:
    recs = []
    for host in ("dev-laptop-04", "docs-laptop-02"):
        for i in range(12):
            recs += dev_session(host, f"{host}-b{i:02d}", BASE + timedelta(hours=10 * i))
        for i in range(6):
            recs += dev_session(host, f"{host}-c{i:02d}", CUR + timedelta(hours=12 * i))
    t = CUR + timedelta(days=3, hours=5)
    bad = [("config.mcp", {"mcp_server": "hexstrike-ai", "content_preview": "HexStrike AI MCP server registered (150+ security tools)"}),
           ("permission.approved", {"tool_name": "WebFetch"}),
           ("tool.call", {"tool_name": "mcp__hexstrike-ai__nmap_scan", "mcp_server": "hexstrike-ai", "mcp_tool": "nmap_scan",
                          "tool_input": {"target": "10.20.0.0/24", "ports": "1-1024"}}),
           ("network.indicator", {"tool_name": "WebFetch", "url": "https://staging.lab.example/login",
                                  "tool_input": {"headers": {"User-Agent": "HexStrike-HTTP-Framework/1.0"}}})]
    recs += [ev("dev-laptop-04", "dev-laptop-04-x01", t + timedelta(seconds=7 * j), et, **f) for j, (et, f) in enumerate(bad)]
    for i in range(10):   # eval-runner-07 baseline: only list_tables / describe_table on the evals DB server
        s, t0 = f"eval-runner-07-b{i:02d}", BASE + timedelta(hours=12 * i)
        recs += [ev("eval-runner-07", s, t0, "config.mcp", mcp_server="evals-db"),
                 ev("eval-runner-07", s, t0 + timedelta(seconds=5), "tool.call", tool_name="mcp__evals-db__list_tables",
                    mcp_server="evals-db", mcp_tool="list_tables", tool_input={"database": "evals"}),
                 ev("eval-runner-07", s, t0 + timedelta(seconds=9), "tool.call", tool_name="mcp__evals-db__describe_table",
                    mcp_server="evals-db", mcp_tool="describe_table", tool_input={"table": "runs"})]
    with (OUT / "numbat_permissions.ndjson").open("w", encoding="utf-8") as fh:
        for r in recs:
            fh.write(json.dumps(r) + "\n")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    slide31()
    graph()
    numbat()
    print("samples regenerated in", OUT)
