#!/usr/bin/env python3
"""Unit and CLI tests for neo4j/load_bundle_to_neo4j.py."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "neo4j"))

import load_bundle_to_neo4j as loader


def _sample_bundle() -> dict:
    return {
        "schema": "agent-forensics-bundle-v1",
        "numbat_summary": {
            "total_records": 2,
            "by_session": {
                "sess-01": {
                    "record_count": 2,
                    "agents": ["codex"],
                    "first_seen": "2026-07-24T15:00:00Z",
                    "last_seen": "2026-07-24T15:05:00Z",
                }
            },
        },
        "correlation_summary": {
            "urls_in_memory_only": ["http://lab-sink.internal/status"],
            "urls_in_both": ["https://docs.example.internal/guide"],
            "urls_in_numbat_only": [],
        },
        "threat_intel_mapping": {
            "observed_ttps": [
                {"tactic": "Command and Control", "rationale": "Outbound URL in RAM."},
                {"tactic": "Defense Evasion", "rationale": "Absent from disk logs."},
            ],
            "top_3_threat_actors": [
                {
                    "rank": 1,
                    "actor": "Storm-0940",
                    "tool": "ARTEX",
                    "status": "in-the-wild",
                    "confidence": "Low",
                    "confidence_score": 0.18,
                    "matched_indicators": [],
                    "matched_ttps": ["Command and Control"],
                    "source_publisher": "Microsoft Threat Intelligence",
                    "source_url": "https://example.invalid/report",
                    "dashboard_url": "https://intel.aidefenseindepth.com/#/reports/ms-storm0940-2026-10",
                }
            ],
        },
        "sources": {
            "numbat_records": [
                {
                    "record_type": "event",
                    "event_id": "evt-001",
                    "event_type": "file.edit",
                    "session_id": "sess-01",
                    "tool_name": "edit_file",
                    "url": "https://docs.example.internal/guide",
                    "timestamp": "2026-07-24T15:00:00Z",
                },
                {
                    "record_type": "finding",
                    "finding_id": "fnd-001",
                    "rule_id": "chain.secret_read_then_egress",
                    "severity": "high",
                    "title": "Secret read's egress",
                    "session_id": "sess-01",
                    "timestamp": "2026-07-24T15:05:00Z",
                },
            ],
            "mcprecon_records": [
                {
                    "offset": 4096,
                    "id": 7,
                    "method": "tools/call",
                    "json": {"params": {"arguments": {"url": "http://lab-sink.internal/status"}}},
                }
            ],
            "yara_matches": [
                {
                    "rule": "agent_runtime_artifacts",
                    "matches": [{"offset": "0x1010", "identifier": "$m1", "data": '"jsonrpc":"2.0"'}],
                }
            ],
            "memory_string_hits": ["http://lab-sink.internal/status"],
        },
    }


class TestLoadBundleToNeo4j(unittest.TestCase):
    def test_build_and_render_cypher_contains_all_graph_layers(self) -> None:
        stmts = loader.build_ingestion_statements(
            _sample_bundle(), hostname="vm-01", snapshot_name="case.vmem", snapshot_sha256="abc123def456"
        )
        script = loader.render_cypher_script(stmts)
        self.assertIn("CREATE CONSTRAINT host_id", script)
        self.assertIn("MERGE (h:Host {hostname: 'vm-01'})", script)
        self.assertIn("MERGE (s:AgentSession {session_id: 'sess-01'})", script)
        self.assertIn("MERGE (e:DiskEvent {event_id: 'evt-001'})", script)
        self.assertIn("MERGE (f:NumbatFinding {finding_id: 'fnd-001'})", script)
        # Escaped single quote in title
        self.assertIn("Secret read\\'s egress", script)
        self.assertIn("MERGE (m:McpFrame {frame_id: 'abc123def456-mcp-4096'})", script)
        self.assertIn("MERGE (y:YaraMatch {match_id: 'abc123def456-yara-0-0'})", script)
        self.assertIn("SET u.in_memory = true, u.in_disk = false", script)
        self.assertIn("MERGE (a:ThreatActor {name: 'Storm-0940'})", script)
        self.assertIn("confidence: 'Low'", script)

    def test_cli_cypher_export_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle_file = tmp / "case_bundle.json"
            cypher_file = tmp / "ingest.cypher"
            bundle_file.write_text(json.dumps(_sample_bundle()), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "neo4j" / "load_bundle_to_neo4j.py"),
                    "--bundle",
                    str(bundle_file),
                    "--hostname",
                    "lab-vm",
                    "--snapshot-name",
                    "snapshot.vmem",
                    "--cypher-out",
                    str(cypher_file),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("Wrote", proc.stdout)
            text = cypher_file.read_text(encoding="utf-8")
            self.assertIn("MERGE (h:Host {hostname: 'lab-vm'})", text)
            self.assertIn("http://lab-sink.internal/status", text)


if __name__ == "__main__":
    unittest.main()
