#!/usr/bin/env python3
"""Collect and aggregate Numbat, MCPRecon, YARA, and memory strings into one LLM-readable JSON bundle.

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
from collections import Counter
from pathlib import Path

DEFAULT_YARA_RULES = Path(__file__).resolve().parent / "rules" / "agent_runtime_artifacts.yar"

KEYWORDS = re.compile(
    r"(\.claude/file-history|CLAUDE\.md|--continue|jsonrpc|tools/call|http://|https://)",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+", re.IGNORECASE)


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
            obj = json.loads(line)
            if isinstance(obj, dict):
                records.append(obj)
        except json.JSONDecodeError:
            continue
    return records


def _numbat_record_key(rec: dict) -> str:
    for field in ("event_id", "finding_id", "decision_id", "indicator_id"):
        val = rec.get(field)
        if val:
            return f"{field}:{val}"
    return "raw:" + json.dumps(rec, sort_keys=True, separators=(",", ":"))


def _record_timestamp(rec: dict) -> str:
    return str(rec.get("timestamp") or rec.get("detected_at") or "")


def collect_numbat_records(
    input_paths: list[Path] | None = None,
    agent: str | None = None,
    run_live: bool = True,
) -> list[dict]:
    """Collect, deduplicate, and chronologically sort Numbat NDJSON records.

    Reads from one or more NDJSON/JSONL files or directories (for example
    `~/.numbat/records.ndjson` copied from a VM or saved `numbat scan` output).
    When no input paths are provided and `run_live` is True, runs `numbat scan`.
    """
    raw_records: list[dict] = []

    if input_paths:
        files: list[Path] = []
        for path in input_paths:
            if path.is_dir():
                files.extend(sorted(p for p in path.rglob("*") if p.suffix.lower() in {".ndjson", ".jsonl"}))
            elif path.is_file():
                files.append(path)
            else:
                print(f"Warning: numbat input not found: {path}", file=sys.stderr)
        for file_path in files:
            raw_records.extend(parse_jsonl(file_path.read_text(encoding="utf-8", errors="replace")))
    elif run_live:
        cmd = ["numbat", "scan", "--emit", "all"]
        if agent:
            cmd.extend(["--agent", agent])
        raw_records.extend(parse_jsonl(run_cmd(cmd)))

    deduped: dict[str, dict] = {}
    for rec in raw_records:
        deduped.setdefault(_numbat_record_key(rec), rec)

    return sorted(deduped.values(), key=_record_timestamp)


def extract_urls_from_obj(obj: object) -> set[str]:
    return set(URL_RE.findall(json.dumps(obj, ensure_ascii=False)))


def aggregate_numbat_records(records: list[dict]) -> dict:
    """Aggregate Numbat NDJSON records by type, agent, session, tools, URLs, and findings."""
    by_record_type: Counter[str] = Counter()
    by_agent: Counter[str] = Counter()
    sessions: dict[str, dict] = {}
    observed_tools: set[str] = set()
    observed_urls: set[str] = set()
    findings: list[dict] = []
    timestamps: list[str] = []

    for rec in records:
        rec_type = str(rec.get("record_type") or "unknown")
        by_record_type[rec_type] += 1

        src_agent = str(rec.get("source_agent") or "unknown")
        by_agent[src_agent] += 1

        ts = _record_timestamp(rec)
        if ts:
            timestamps.append(ts)

        tool = rec.get("tool_name")
        if tool:
            observed_tools.add(str(tool))

        rec_urls: set[str] = set()
        if isinstance(rec.get("url"), str) and rec["url"]:
            rec_urls.add(rec["url"])
        for field in ("observed_command", "content_preview"):
            val = rec.get(field)
            if isinstance(val, str):
                rec_urls.update(URL_RE.findall(val))
        observed_urls.update(rec_urls)

        sess_id = str(rec.get("session_id") or "unscoped")
        sess = sessions.setdefault(
            sess_id,
            {
                "record_count": 0,
                "agents": set(),
                "event_types": set(),
                "tools": set(),
                "rule_ids": set(),
                "urls": set(),
                "first_seen": "",
                "last_seen": "",
            },
        )
        sess["record_count"] += 1
        sess["agents"].add(src_agent)
        if rec.get("event_type"):
            sess["event_types"].add(str(rec["event_type"]))
        if tool:
            sess["tools"].add(str(tool))
        if rec.get("rule_id"):
            sess["rule_ids"].add(str(rec["rule_id"]))
        for rid in rec.get("rule_ids") or []:
            sess["rule_ids"].add(str(rid))
        sess["urls"].update(rec_urls)
        if ts:
            if not sess["first_seen"] or ts < sess["first_seen"]:
                sess["first_seen"] = ts
            if not sess["last_seen"] or ts > sess["last_seen"]:
                sess["last_seen"] = ts

        if rec_type == "finding":
            findings.append(
                {
                    "finding_id": rec.get("finding_id"),
                    "rule_id": rec.get("rule_id"),
                    "severity": rec.get("severity"),
                    "title": rec.get("title"),
                    "session_id": sess_id,
                    "timestamp": ts,
                    "observed_command": rec.get("observed_command"),
                }
            )

    serialized_sessions = {
        sid: {
            "record_count": info["record_count"],
            "agents": sorted(info["agents"]),
            "event_types": sorted(info["event_types"]),
            "tools": sorted(info["tools"]),
            "rule_ids": sorted(info["rule_ids"]),
            "urls": sorted(info["urls"]),
            "first_seen": info["first_seen"],
            "last_seen": info["last_seen"],
        }
        for sid, info in sorted(sessions.items())
    }

    return {
        "total_records": len(records),
        "by_record_type": dict(sorted(by_record_type.items())),
        "by_agent": dict(sorted(by_agent.items())),
        "by_session": serialized_sessions,
        "observed_tools": sorted(observed_tools),
        "observed_urls": sorted(observed_urls),
        "findings": findings,
        "time_range": {
            "earliest": min(timestamps) if timestamps else "",
            "latest": max(timestamps) if timestamps else "",
        },
    }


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


def build_correlation_summary(
    numbat_summary: dict,
    mcprecon_records: list[dict],
    string_hits: list[str],
) -> dict:
    """Compare URLs observed on disk (Numbat) against URLs recovered from volatile memory."""
    disk_urls = set(numbat_summary.get("observed_urls", []))
    mem_urls = extract_urls_from_obj(mcprecon_records) | extract_urls_from_obj(string_hits)
    return {
        "urls_in_numbat_only": sorted(disk_urls - mem_urls),
        "urls_in_memory_only": sorted(mem_urls - disk_urls),
        "urls_in_both": sorted(disk_urls & mem_urls),
    }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Collect and aggregate Numbat, MCPRecon, YARA, and memory string artifacts."
    )
    parser.add_argument("--memory", required=True, type=Path, help="Path to .vmem/.raw image")
    parser.add_argument("--mcprecon", required=True, type=Path, help="Path to mcprecon.py")
    parser.add_argument(
        "--agent",
        default=None,
        help="Optional agent filter for live `numbat scan` (omitting scans all discovered agents)",
    )
    parser.add_argument(
        "--numbat-input",
        action="append",
        type=Path,
        default=None,
        help="Path to an existing Numbat NDJSON file or directory (repeatable; skips live numbat scan)",
    )
    parser.add_argument(
        "--yara-rules",
        default=DEFAULT_YARA_RULES if DEFAULT_YARA_RULES.is_file() else None,
        type=Path,
        help="Path to YARA rules file (defaults to rules/agent_runtime_artifacts.yar)",
    )
    parser.add_argument("--output", default=Path("agent_forensics_bundle.json"), type=Path)
    parser.add_argument("--max-strings", default=200, type=int)
    args = parser.parse_args()

    numbat_records = collect_numbat_records(input_paths=args.numbat_input, agent=args.agent)
    numbat_summary = aggregate_numbat_records(numbat_records)

    mcprecon_out = run_cmd([
        "python3", str(args.mcprecon), str(args.memory), "--mcp-only", "--emit-raw"
    ])
    mcprecon_records = parse_jsonl(mcprecon_out)
    yara_matches = run_yara(args.yara_rules, args.memory)
    string_hits = extract_strings(args.memory, args.max_strings)
    correlation = build_correlation_summary(numbat_summary, mcprecon_records, string_hits)

    bundle = {
        "schema": "agent-forensics-bundle-v1",
        "numbat_summary": numbat_summary,
        "correlation_summary": correlation,
        "sources": {
            "numbat_records": numbat_records,
            "mcprecon_records": mcprecon_records,
            "yara_matches": yara_matches,
            "memory_string_hits": string_hits,
        },
        "llm_prompt_hint": (
            "Review numbat_summary and correlation_summary, then compare numbat_records "
            "against mcprecon_records, yara_matches, and memory_string_hits. Highlight "
            "outbound URLs or tool calls present in RAM but missing from disk logs."
        ),
    }

    args.output.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    print(f"Wrote {args.output}")


if __name__ == "__main__":
    main()
