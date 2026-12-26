#!/usr/bin/env python3
"""Ingest an `agent-forensics-bundle-v1` JSON file into a Neo4j knowledge graph.

Supports two modes:
1. Offline Cypher export (`--cypher-out ingest.cypher`) with zero third-party dependencies.
2. Live Bolt ingestion (`--uri bolt://localhost:7687 --user neo4j --password ...` or NEO4J_PASSWORD),
   requiring the optional `neo4j` Python driver (`pip install neo4j`).
"""

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+", re.IGNORECASE)

CONSTRAINTS = [
    "CREATE CONSTRAINT host_id IF NOT EXISTS FOR (h:Host) REQUIRE h.hostname IS UNIQUE",
    "CREATE CONSTRAINT snapshot_id IF NOT EXISTS FOR (s:MemorySnapshot) REQUIRE s.sha256 IS UNIQUE",
    "CREATE CONSTRAINT session_id IF NOT EXISTS FOR (s:AgentSession) REQUIRE s.session_id IS UNIQUE",
    "CREATE CONSTRAINT event_id IF NOT EXISTS FOR (e:DiskEvent) REQUIRE e.event_id IS UNIQUE",
    "CREATE CONSTRAINT finding_id IF NOT EXISTS FOR (f:NumbatFinding) REQUIRE f.finding_id IS UNIQUE",
    "CREATE CONSTRAINT mcp_id IF NOT EXISTS FOR (m:McpFrame) REQUIRE m.frame_id IS UNIQUE",
    "CREATE CONSTRAINT yara_id IF NOT EXISTS FOR (y:YaraMatch) REQUIRE y.match_id IS UNIQUE",
    "CREATE CONSTRAINT url_val IF NOT EXISTS FOR (u:Url) REQUIRE u.value IS UNIQUE",
    "CREATE CONSTRAINT tool_name IF NOT EXISTS FOR (t:Tool) REQUIRE t.name IS UNIQUE",
    "CREATE CONSTRAINT ttp_name IF NOT EXISTS FOR (p:TtpTheme) REQUIRE p.tactic IS UNIQUE",
    "CREATE CONSTRAINT actor_name IF NOT EXISTS FOR (a:ThreatActor) REQUIRE a.name IS UNIQUE",
]


def _cypher_literal(val: object) -> str:
    """Serialize a Python primitive or list into a safe Cypher literal."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, list):
        return "[" + ", ".join(_cypher_literal(v) for v in val) + "]"
    s = str(val).replace("\\", "\\\\").replace("'", "\\'").replace("\n", "\\n").replace("\r", "\\r")
    return f"'{s}'"


def _inline_params(query: str, params: dict) -> str:
    """Render a parameterized Cypher statement into standalone Cypher for `--cypher-out`."""
    rendered = query
    for key in sorted(params.keys(), key=len, reverse=True):
        rendered = rendered.replace(f"${key}", _cypher_literal(params[key]))
    return rendered


def build_ingestion_statements(
    bundle: dict,
    hostname: str = "lab-workstation",
    snapshot_name: str = "snapshot.vmem",
    snapshot_sha256: str | None = None,
) -> list[tuple[str, dict]]:
    """Build parameterized `(cypher, params)` statements for an `agent-forensics-bundle-v1`."""
    stmts: list[tuple[str, dict]] = [(c, {}) for c in CONSTRAINTS]

    sha = snapshot_sha256 or hashlib.sha256(
        json.dumps(bundle, sort_keys=True).encode("utf-8")
    ).hexdigest()

    stmts.append((
        "MERGE (h:Host {hostname: $hostname}) "
        "MERGE (s:MemorySnapshot {sha256: $sha256}) "
        "SET s.filename = $filename "
        "MERGE (h)-[:CAPTURED]->(s)",
        {"hostname": hostname, "sha256": sha, "filename": snapshot_name},
    ))

    numbat_summary = bundle.get("numbat_summary", {})
    sources = bundle.get("sources", {})
    corr = bundle.get("correlation_summary", {})
    mapping = bundle.get("threat_intel_mapping", {})

    # 1. Agent sessions from Numbat summary
    for sess_id, info in numbat_summary.get("by_session", {}).items():
        agents = info.get("agents", [])
        stmts.append((
            "MATCH (h:Host {hostname: $hostname}) "
            "MERGE (s:AgentSession {session_id: $session_id}) "
            "SET s.source_agent = $source_agent, s.first_seen = $first_seen, "
            "s.last_seen = $last_seen, s.record_count = $record_count "
            "MERGE (h)-[:RAN_SESSION]->(s)",
            {
                "hostname": hostname,
                "session_id": sess_id,
                "source_agent": agents[0] if agents else "unknown",
                "first_seen": info.get("first_seen", ""),
                "last_seen": info.get("last_seen", ""),
                "record_count": info.get("record_count", 0),
            },
        ))

    # 2. Numbat disk events & findings
    for idx, rec in enumerate(sources.get("numbat_records", [])):
        rec_type = rec.get("record_type", "event")
        sess_id = str(rec.get("session_id") or "unscoped")
        ts = str(rec.get("timestamp") or rec.get("detected_at") or "")

        if rec_type == "finding":
            fid = str(rec.get("finding_id") or f"finding-{idx}")
            stmts.append((
                "MERGE (s:AgentSession {session_id: $session_id}) "
                "MERGE (f:NumbatFinding {finding_id: $finding_id}) "
                "SET f.rule_id = $rule_id, f.severity = $severity, "
                "f.title = $title, f.timestamp = $timestamp "
                "MERGE (s)-[:TRIGGERED_FINDING]->(f)",
                {
                    "session_id": sess_id,
                    "finding_id": fid,
                    "rule_id": str(rec.get("rule_id") or ""),
                    "severity": str(rec.get("severity") or ""),
                    "title": str(rec.get("title") or ""),
                    "timestamp": ts,
                },
            ))
        else:
            eid = str(rec.get("event_id") or f"event-{idx}")
            stmts.append((
                "MERGE (s:AgentSession {session_id: $session_id}) "
                "MERGE (e:DiskEvent {event_id: $event_id}) "
                "SET e.event_type = $event_type, e.timestamp = $timestamp, "
                "e.source_type = $source_type "
                "MERGE (s)-[:LOGGED_EVENT]->(e)",
                {
                    "session_id": sess_id,
                    "event_id": eid,
                    "event_type": str(rec.get("event_type") or ""),
                    "timestamp": ts,
                    "source_type": str(rec.get("source_type") or "disk"),
                },
            ))
            if rec.get("tool_name"):
                stmts.append((
                    "MATCH (e:DiskEvent {event_id: $event_id}) "
                    "MERGE (t:Tool {name: $tool_name}) "
                    "ON CREATE SET t.kind = 'agent_tool' "
                    "MERGE (e)-[:INVOKED_TOOL]->(t)",
                    {"event_id": eid, "tool_name": str(rec["tool_name"])},
                ))
            urls = set()
            if isinstance(rec.get("url"), str) and rec["url"]:
                urls.add(rec["url"])
            for field in ("observed_command", "content_preview"):
                if isinstance(rec.get(field), str):
                    urls.update(URL_RE.findall(rec[field]))
            for u in sorted(urls):
                stmts.append((
                    "MATCH (e:DiskEvent {event_id: $event_id}) "
                    "MERGE (u:Url {value: $url}) "
                    "SET u.in_disk = true "
                    "MERGE (e)-[:CONTACTED_URL]->(u)",
                    {"event_id": eid, "url": u},
                ))

    # 3. MCPRecon carved RAM frames
    for idx, frame in enumerate(sources.get("mcprecon_records", [])):
        fid = f"{sha[:12]}-mcp-{frame.get('offset', idx)}"
        stmts.append((
            "MATCH (s:MemorySnapshot {sha256: $sha256}) "
            "MERGE (m:McpFrame {frame_id: $frame_id}) "
            "SET m.offset = $offset, m.method = $method, m.jsonrpc_id = $jsonrpc_id "
            "MERGE (s)-[:CARVED_MCP]->(m)",
            {
                "sha256": sha,
                "frame_id": fid,
                "offset": int(frame.get("offset", 0) or 0),
                "method": str(frame.get("method") or ""),
                "jsonrpc_id": str(frame.get("id") or ""),
            },
        ))
        for u in sorted(set(URL_RE.findall(json.dumps(frame, ensure_ascii=False)))):
            stmts.append((
                "MATCH (s:MemorySnapshot {sha256: $sha256}), (m:McpFrame {frame_id: $frame_id}) "
                "MERGE (u:Url {value: $url}) "
                "SET u.in_memory = true "
                "MERGE (m)-[:CONTACTED_URL]->(u) "
                "MERGE (s)-[:CONTAINS_URL {source: 'mcprecon'}]->(u)",
                {"sha256": sha, "frame_id": fid, "url": u},
            ))

    # 4. YARA matches
    for r_idx, rule_obj in enumerate(sources.get("yara_matches", [])):
        rule_name = str(rule_obj.get("rule") or f"rule-{r_idx}")
        for m_idx, match in enumerate(rule_obj.get("matches", [])):
            mid = f"{sha[:12]}-yara-{r_idx}-{m_idx}"
            stmts.append((
                "MATCH (s:MemorySnapshot {sha256: $sha256}) "
                "MERGE (y:YaraMatch {match_id: $match_id}) "
                "SET y.rule = $rule, y.identifier = $identifier, "
                "y.offset = $offset, y.data = $data "
                "MERGE (s)-[:MATCHED_YARA]->(y)",
                {
                    "sha256": sha,
                    "match_id": mid,
                    "rule": rule_name,
                    "identifier": str(match.get("identifier") or ""),
                    "offset": str(match.get("offset") or ""),
                    "data": str(match.get("data") or ""),
                },
            ))

    # 5. Memory-only and correlated URLs from strings
    for u in corr.get("urls_in_memory_only", []):
        stmts.append((
            "MATCH (s:MemorySnapshot {sha256: $sha256}) "
            "MERGE (u:Url {value: $url}) "
            "SET u.in_memory = true, u.in_disk = false "
            "MERGE (s)-[:CONTAINS_URL {source: 'strings'}]->(u)",
            {"sha256": sha, "url": u},
        ))
    for u in corr.get("urls_in_both", []):
        stmts.append((
            "MATCH (s:MemorySnapshot {sha256: $sha256}) "
            "MERGE (u:Url {value: $url}) "
            "SET u.in_memory = true, u.in_disk = true "
            "MERGE (s)-[:CONTAINS_URL {source: 'strings'}]->(u)",
            {"sha256": sha, "url": u},
        ))

    # 6. TTP themes and Top 3 Threat Actors from AI Offensive Tool Sightings
    for ttp in mapping.get("observed_ttps", []):
        stmts.append((
            "MATCH (s:MemorySnapshot {sha256: $sha256}) "
            "MERGE (p:TtpTheme {tactic: $tactic}) "
            "SET p.rationale = $rationale "
            "MERGE (s)-[:EXHIBITS_TTP]->(p)",
            {
                "sha256": sha,
                "tactic": str(ttp.get("tactic") or ""),
                "rationale": str(ttp.get("rationale") or ""),
            },
        ))

    for actor in mapping.get("top_3_threat_actors", []):
        stmts.append((
            "MATCH (s:MemorySnapshot {sha256: $sha256}) "
            "MERGE (a:ThreatActor {name: $actor}) "
            "SET a.status = $status, a.dashboard_url = $dashboard_url "
            "MERGE (t:Tool {name: $tool}) "
            "SET t.kind = 'offensive_framework' "
            "MERGE (a)-[:USES_TOOL {status: $status, source_publisher: $publisher, source_url: $source_url}]->(t) "
            "MERGE (s)-[:CANDIDATE_ACTOR {confidence: $confidence, score: $score, matched_iocs: $matched_iocs}]->(a)",
            {
                "sha256": sha,
                "actor": str(actor.get("actor") or ""),
                "status": str(actor.get("status") or ""),
                "dashboard_url": str(actor.get("dashboard_url") or ""),
                "tool": str(actor.get("tool") or ""),
                "publisher": str(actor.get("source_publisher") or ""),
                "source_url": str(actor.get("source_url") or ""),
                "confidence": str(actor.get("confidence") or "Low"),
                "score": float(actor.get("confidence_score") or 0.0),
                "matched_iocs": list(actor.get("matched_indicators") or []),
            },
        ))
        for tactic in actor.get("matched_ttps", []):
            stmts.append((
                "MERGE (t:Tool {name: $tool}) "
                "MERGE (p:TtpTheme {tactic: $tactic}) "
                "MERGE (t)-[:ASSOCIATED_WITH_TTP]->(p)",
                {"tool": str(actor.get("tool") or ""), "tactic": str(tactic)},
            ))

    return stmts


def render_cypher_script(stmts: list[tuple[str, dict]]) -> str:
    return "\n".join(_inline_params(q, p) + ";" for q, p in stmts) + "\n"


def execute_live_neo4j(
    stmts: list[tuple[str, dict]],
    uri: str,
    user: str,
    password: str,
    database: str | None = None,
) -> int:
    try:
        from neo4j import GraphDatabase  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "The optional `neo4j` Python driver is not installed. "
            "Install it with `pip install neo4j`, or use `--cypher-out` for offline Cypher export."
        ) from exc

    driver = GraphDatabase.driver(uri, auth=(user, password))
    try:
        with driver.session(database=database) as session:
            for query, params in stmts:
                session.run(query, **params)
    finally:
        driver.close()
    return len(stmts)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Load an agent-forensics-bundle-v1 JSON file into Neo4j or export standalone Cypher."
    )
    parser.add_argument("--bundle", required=True, type=Path, help="Path to case_bundle.json")
    parser.add_argument("--hostname", default="lab-workstation", help="Source host identifier")
    parser.add_argument("--snapshot-name", default="snapshot.vmem", help="Memory snapshot filename")
    parser.add_argument("--snapshot-sha256", default=None, help="Optional explicit SHA-256 of memory dump")
    parser.add_argument("--cypher-out", default=None, type=Path, help="Write standalone Cypher script to file")
    parser.add_argument("--uri", default=None, help="Neo4j Bolt URI (e.g., bolt://localhost:7687)")
    parser.add_argument("--user", default="neo4j", help="Neo4j username (default: neo4j)")
    parser.add_argument(
        "--password",
        default=os.environ.get("NEO4J_PASSWORD"),
        help="Neo4j password (or set NEO4J_PASSWORD env var)",
    )
    parser.add_argument("--database", default=None, help="Optional Neo4j database name")
    args = parser.parse_args()

    bundle = json.loads(args.bundle.read_text(encoding="utf-8"))
    stmts = build_ingestion_statements(
        bundle,
        hostname=args.hostname,
        snapshot_name=args.snapshot_name,
        snapshot_sha256=args.snapshot_sha256,
    )

    if args.cypher_out:
        args.cypher_out.write_text(render_cypher_script(stmts), encoding="utf-8")
        print(f"Wrote {len(stmts)} Cypher statements to {args.cypher_out}")

    if args.uri:
        if not args.password:
            print("Error: --password or NEO4J_PASSWORD is required when using --uri", file=sys.stderr)
            sys.exit(2)
        count = execute_live_neo4j(stmts, args.uri, args.user, args.password, args.database)
        print(f"Executed {count} Cypher statements against {args.uri}")

    if not args.cypher_out and not args.uri:
        print(render_cypher_script(stmts))


if __name__ == "__main__":
    main()
