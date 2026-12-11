#!/usr/bin/env python3
"""Collect Numbat, MCPRecon, and memory strings into one LLM-readable JSON bundle.

Credits:
- Numbat by Perplexity AI: https://github.com/perplexityai/numbat
- MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026):
  https://github.com/BiTLab-BaggiliTruthLab/MCPRecon
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

KEYWORDS = re.compile(
    r"(\.claude/file-history|CLAUDE\.md|--continue|jsonrpc|tools/call|http://|https://)",
    re.IGNORECASE,
)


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
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records


def extract_strings(mem_path: Path, max_hits: int) -> list[str]:
    raw = run_cmd(["strings", "-a", "-n", "8", str(mem_path)])
    hits = [line for line in raw.splitlines() if KEYWORDS.search(line)]
    return hits[:max_hits]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--memory", required=True, type=Path, help="Path to .vmem/.raw image")
    parser.add_argument("--mcprecon", required=True, type=Path, help="Path to mcprecon.py")
    parser.add_argument("--agent", default="codex", help="Agent name for numbat scan")
    parser.add_argument("--output", default=Path("agent_forensics_bundle.json"), type=Path)
    parser.add_argument("--max-strings", default=200, type=int)
    args = parser.parse_args()

    numbat_out = run_cmd(["numbat", "scan", "--agent", args.agent, "--emit", "all"])
    mcprecon_out = run_cmd([
        "python3", str(args.mcprecon), str(args.memory), "--mcp-only", "--emit-raw"
    ])
    string_hits = extract_strings(args.memory, args.max_strings)

    bundle = {
        "schema": "agent-forensics-bundle-v1",
        "sources": {
            "numbat_records": parse_jsonl(numbat_out),
            "mcprecon_records": parse_jsonl(mcprecon_out),
            "memory_string_hits": string_hits,
        },
        "llm_prompt_hint": (
            "Compare numbat_records against mcprecon_records and memory_string_hits. "
            "Highlight outbound URLs or tool calls present in RAM but missing from disk logs."
        ),
    }

    args.output.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
