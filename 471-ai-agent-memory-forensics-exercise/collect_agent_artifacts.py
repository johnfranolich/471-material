#!/usr/bin/env python3
"""Collect Numbat, MCPRecon, YARA, and memory strings into one LLM-readable JSON bundle.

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

DEFAULT_YARA_RULES = Path(__file__).resolve().parent / "rules" / "agent_runtime_artifacts.yar"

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


def parse_yara_output(raw: str) -> list[dict]:
    """Parse `yara -s` output into structured rule match objects."""
    results: list[dict] = []
    current: dict | None = None
    for line in raw.splitlines():
        if not line.strip():
            continue
        if line.startswith("0x") and ":" in line and current is not None:
            parts = line.split(":", 2)
            if len(parts) == 3:
                current["matches"].append({
                    "offset": parts[0].strip(),
                    "identifier": parts[1].strip(),
                    "data": parts[2].strip(),
                })
        else:
            tokens = line.split(None, 1)
            rule_name = tokens[0]
            target = tokens[1] if len(tokens) > 1 else ""
            current = {"rule": rule_name, "target": target, "matches": []}
            results.append(current)
    return results


def run_yara(rules_path: Path | None, mem_path: Path) -> list[dict]:
    if rules_path is None or not rules_path.is_file():
        return []
    raw = run_cmd(["yara", "-s", str(rules_path), str(mem_path)])
    return parse_yara_output(raw)


def extract_strings(mem_path: Path, max_hits: int) -> list[str]:
    raw = run_cmd(["strings", "-a", "-n", "8", str(mem_path)])
    hits = [line for line in raw.splitlines() if KEYWORDS.search(line)]
    return hits[:max_hits]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--memory", required=True, type=Path, help="Path to .vmem/.raw image")
    parser.add_argument("--mcprecon", required=True, type=Path, help="Path to mcprecon.py")
    parser.add_argument("--agent", default="codex", help="Agent name for numbat scan")
    parser.add_argument(
        "--yara-rules",
        default=DEFAULT_YARA_RULES if DEFAULT_YARA_RULES.is_file() else None,
        type=Path,
        help="Path to YARA rules file (defaults to rules/agent_runtime_artifacts.yar)",
    )
    parser.add_argument("--output", default=Path("agent_forensics_bundle.json"), type=Path)
    parser.add_argument("--max-strings", default=200, type=int)
    args = parser.parse_args()

    numbat_out = run_cmd(["numbat", "scan", "--agent", args.agent, "--emit", "all"])
    mcprecon_out = run_cmd([
        "python3", str(args.mcprecon), str(args.memory), "--mcp-only", "--emit-raw"
    ])
    yara_matches = run_yara(args.yara_rules, args.memory)
    string_hits = extract_strings(args.memory, args.max_strings)

    bundle = {
        "schema": "agent-forensics-bundle-v1",
        "sources": {
            "numbat_records": parse_jsonl(numbat_out),
            "mcprecon_records": parse_jsonl(mcprecon_out),
            "yara_matches": yara_matches,
            "memory_string_hits": string_hits,
        },
        "llm_prompt_hint": (
            "Compare numbat_records against mcprecon_records, yara_matches, and "
            "memory_string_hits. Highlight outbound URLs or tool calls present in "
            "RAM but missing from disk logs."
        ),
    }

    args.output.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
