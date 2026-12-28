# Ported to Rust (`collect_agent_artifacts`)

Zero-dependency Rust port of `../collect_agent_artifacts.py`. It compiles completely offline using only the Rust standard library (`edition = "2021"`, no crates.io dependencies) while leaving the original standalone Python script and test suite untouched.

## Features

- Collects, deduplicates, and chronologically sorts [Numbat](https://github.com/perplexityai/numbat) NDJSON records (live via `numbat scan --emit all` or offline from saved files/directories via `--numbat-input`).
- Invokes [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) and YARA (`yara -s`) when available.
- Extracts keyword-filtered ASCII strings (>= 8 characters) natively in Rust without requiring an external `strings` binary.
- Maps observed parent TTP themes and indicators against the bundled [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/) snapshot (`../data/ai_offensive_tool_sightings.json`), ranking the top 3 possible threat actors with calibrated Low, Medium, or High confidence ratings.
- Emits both the `agent-forensics-bundle-v1` JSON bundle and an optional self-contained HTML report (`--html-report`).

## Build and Run

```bash
cd ported-to-rust
cargo build --release

./target/release/collect_agent_artifacts \
  --memory ../tests/fixtures/sample_agent_mem.raw \
  --mcprecon /path/to/MCPRecon/tool/mcprecon.py \
  --numbat-input ./numbat_exports/ \
  --yara-rules ../rules/agent_runtime_artifacts.yar \
  --sightings-json ../data/ai_offensive_tool_sightings.json \
  --output ./case_bundle.json \
  --html-report ./case_report.html
```

## Run Tests

```bash
cd ported-to-rust
cargo test
```

## Credits

- **Numbat (Perplexity AI):** [https://github.com/perplexityai/numbat](https://github.com/perplexityai/numbat)
- **MCPRecon (BiTLab / DFRWS USA 2026):** [https://github.com/BiTLab-BaggiliTruthLab/MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- **AI Offensive Tool Sightings:** [https://intel.aidefenseindepth.com/#/](https://intel.aidefenseindepth.com/#/)
