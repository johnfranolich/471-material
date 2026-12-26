# AI Agent Memory Forensics Exercise

Classroom lab exercise for correlating on-disk AI agent transcripts with volatile memory artifacts to investigate an unauthorized outbound connection.

## Contents

- `AI_Agent_Memory_Forensics_Exercise.docx` — Full student exercise, VM and local Ollama setup steps, student tasks, and conceptual guidance.
- `collect_agent_artifacts.py` — Standalone unified Python script that collects and aggregates Numbat NDJSON records (live via `numbat scan --emit all` or offline from saved files/directories via `--numbat-input`), MCPRecon output, YARA matches, and keyword-filtered `strings`, maps TTPs and indicators against [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/) (ranking the top 3 possible threat actors with stated confidence levels), and emits both a JSON bundle and a self-contained HTML report (`--html-report`).
- `ported-to-rust/` — Zero-dependency Rust port of `collect_agent_artifacts.py` (`Cargo.toml`, `src/`, `tests/`, and `README.md`) with full offline compilation and feature parity while keeping the Python scripts standalone.
- `neo4j/` — Neo4j knowledge graph schema (`schema.cypher`) and loader (`load_bundle_to_neo4j.py`) that ingests `agent-forensics-bundle-v1` JSON bundles either offline as standalone Cypher (`--cypher-out`) or directly via Bolt (`--uri`).
- `data/ai_offensive_tool_sightings.json` — Compact offline snapshot of the [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/) dataset (refreshable live with `--fetch-sightings`).
- `reports/sample_case_report.html` — Example HTML report generated from the synthetic memory fixture.
- `rules/agent_runtime_artifacts.yar` — Starter YARA rule for detecting coding agent runtime strings, MCP JSON-RPC traffic, and credential markers in process memory.
- `tests/test_collect_agent_artifacts.py` — Unit and end-to-end test suite for `collect_agent_artifacts.py`.
- `tests/fixtures/sample_agent_mem.raw` — Compact synthetic raw memory capture fixture containing embedded MCP JSON-RPC frames and agent strings.

## Usage

Run against exported Numbat NDJSON files or directories (such as `~/.numbat/records.ndjson` copied from a target VM or saved `numbat scan --emit all` output):

```bash
python3 collect_agent_artifacts.py \
  --memory ./snapshot.vmem \
  --mcprecon ./MCPRecon/tool/mcprecon.py \
  --numbat-input ./numbat_exports/ \
  --yara-rules ./rules/agent_runtime_artifacts.yar \
  --output ./case_bundle.json \
  --html-report ./case_report.html
```

Omit `--numbat-input` (and optionally pass `--agent codex`) to run `numbat scan --emit all` live on the current host. Pass `--fetch-sightings` to pull the latest feed from `https://intel.aidefenseindepth.com/data/app/full.json` instead of using the bundled offline snapshot.

## Neo4j Knowledge Graph Loader

Export standalone Cypher (no extra packages required) or load directly into Neo4j via Bolt (`pip install neo4j`):

```bash
python3 neo4j/load_bundle_to_neo4j.py \
  --bundle ./case_bundle.json \
  --hostname lab-workstation \
  --snapshot-name snapshot.vmem \
  --cypher-out ./ingest.cypher
```

## Running Tests

Python (standalone):

```bash
python3 -m unittest discover -s tests -v
```

Rust port (`ported-to-rust/`):

```bash
cd ported-to-rust && cargo test
```

## Scrubbed Document Metadata

`AI_Agent_Memory_Forensics_Exercise.docx` was cleaned for public distribution:

- **Core properties (`docProps/core.xml`):** cleared author/creator, description, last-modified-by, and created/modified timestamps.
- **Extended properties (`docProps/app.xml`):** removed application name, version, template name, manager, and company fields.
- **Hidden template parts:** removed `docProps/thumbnail.jpeg` and `customXml/` (`item1.xml`, `itemProps1.xml`, and `_rels/item1.xml.rels`) along with their XML relationships and content-type entries.

## Sharing and Lab Safety Notes

- Run the target VM on an isolated host-only network with no public internet egress.
- Use a benign local HTTP logging sink to simulate outbound traffic rather than real command-and-control software.
- Treat any captured memory dumps and extracted strings as sensitive, as process memory may contain local environment variables or API keys.
- Re-scrub document metadata before redistributing if you edit `AI_Agent_Memory_Forensics_Exercise.docx` in Microsoft Word or LibreOffice.

## Credits and Attribution

This exercise builds on open-source tooling and research from the following teams:

- **Numbat by Perplexity AI** — Endpoint visibility, on-device detection, and forensic reconstruction for AI agents: [https://github.com/perplexityai/numbat](https://github.com/perplexityai/numbat)
- **MCPRecon by BiTLab (Baggili Truth Lab)** — Protocol-aware volatile memory reconstruction for Model Context Protocol (MCP) activity, developed by Abdus Satter, Makei Salmon, Lara Muhanna, Trevor Spinosa, Taha Gharaibeh, and Ibrahim Baggili:
  - Repository: [https://github.com/BiTLab-BaggiliTruthLab/MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
  - Paper (DFRWS USA 2026): [With or Without Logs: Memory Forensic Reconstruction of Model Context Protocol Activity from Volatile Memory](https://dfrws.org/presentation/with-or-without-logs-reconstructing-model-context-protocol-activity-from-volatile-memory/)
- **AI Offensive Tool Sightings** — Open threat-intelligence dashboard mapping AI offensive tools, ATT&CK techniques, indicators, and threat-actor sightings: [https://intel.aidefenseindepth.com/#/](https://intel.aidefenseindepth.com/#/)

## Future Revisions

- Add an automated test/correlation harness backed by a Neo4j knowledge graph to model relationships across sessions, memory artifacts, URLs, TTPs, and threat-actor sightings.
