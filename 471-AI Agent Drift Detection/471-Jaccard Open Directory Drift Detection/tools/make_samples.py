#!/usr/bin/env python3
"""Regenerate samples/listings.csv (synthetic open-directory listings).

Hosts use documentation ranges (RFC 5737), so nothing here points at a real server.
Every listing is metadata only: path, size and an optional hash. No file contents.
"""
import csv
import hashlib
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples" / "listings.csv"


def h(label: str) -> str:
    return hashlib.sha256(label.encode()).hexdigest()


ARTEX_W1 = ["artex_linux_amd64", "artex.yaml", "agents.yaml", "prompts/recon.md", "targets.txt",
            "chisel_linux_amd64_1.9.1", "frpc.toml", "nuclei"]
ARTEX_W2 = ARTEX_W1 + ["prompts/exploit.md", "reports/summary.md"]
ARTEX_W3 = [f for f in ARTEX_W2 if f != "nuclei"] + ["litellm_config.yaml", "deepseek_proxy.py", "keys_valid.txt"]

SNAPSHOTS = [
    # od-101: ARTEX-style jump server that adds an LLM proxy and a stolen-key list in week 3
    ("od-101", "203.0.113.10", 8787, "2026-11-24T12:00:00Z", ARTEX_W1),
    ("od-101", "203.0.113.10", 8787, "2026-12-01T12:00:00Z", ARTEX_W2),
    ("od-101", "203.0.113.10", 8787, "2026-12-08T12:00:00Z", ARTEX_W3),
    # od-102: new server whose files resemble the Claude Code plus DeepSeek profile (renamed versions)
    ("od-102", "198.51.100.23", 8000, "2026-12-08T12:00:00Z",
     [".claude/settings.json", "CLAUDE.md", "deepseek_proxy_v2.py", "litellm_config.yaml", "exploit_notes.md",
      "gov_targets.txt", "fscan_2.0.1", "nuclei", "recon_out.json"]),
    # od-103: same file count, different tools: scanners swapped for an offensive MCP setup
    ("od-103", "203.0.113.77", 8888, "2026-12-01T12:00:00Z",
     ["nmap", "masscan", "linpeas.sh", "recon.sh", "notes.md"]),
    ("od-103", "203.0.113.77", 8888, "2026-12-08T12:00:00Z",
     ["hexstrike_mcp.json", "mcp_servers.json", "recon.sh", "notes.md", "run_agent.sh"]),
    # od-104: only common public tools, which inflates plain Jaccard against ARTEX
    ("od-104", "192.0.2.44", 80, "2026-12-08T12:00:00Z",
     ["nmap", "chisel_linux_amd64", "frpc.toml", "nuclei", "subfinder", "linpeas.sh", "targets.txt"]),
    # od-105: PHP2Shell-style kit, then a wiped or re-let server with unrelated files
    ("od-105", "198.51.100.90", 80, "2026-11-24T12:00:00Z",
     ["php2shell.py", "mass_upload.py", "shells/wso.php", "shells/alfa.php", "urls.txt", "results.txt"]),
    ("od-105", "198.51.100.90", 80, "2026-12-08T12:00:00Z",
     ["index.html", "wp-content.zip", "backup_2026_12_01.sql", "readme.txt"]),
]

HASHED = {"artex_linux_amd64": h("synthetic-artex-binary"), "hexstrike_mcp.json": h("synthetic-hexstrike-config")}


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["dir_id", "host", "port", "captured_at", "path", "size", "sha256"])
        for dir_id, host, port, ts, files in SNAPSHOTS:
            for path in files:
                size = 1000 + len(path) * 37
                w.writerow([dir_id, host, port, ts, path, size, HASHED.get(path, "")])
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
