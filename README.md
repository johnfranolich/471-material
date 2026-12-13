# 471 Material

Course labs and forensic exercises.

## Exercises

- [471-ai-agent-memory-forensics-exercise](./471-ai-agent-memory-forensics-exercise/) — Correlating on-disk AI agent transcripts (Numbat) with volatile memory artifacts (MCPRecon, YARA, and filtered process strings), mapping TTPs against [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/), and generating HTML reports. Includes both the standalone Python collector and a zero-dependency Rust port in [`ported-to-rust/`](./471-ai-agent-memory-forensics-exercise/ported-to-rust/).
- [471-trendwatch](./471-trendwatch/) — Daily security watch over [Trendshift](https://trendshift.io) trending GitHub repos, in Python and PowerShell. Tags security-relevant repos and runs static warning-sign checks (obfuscated build configs, VS Code folder-open tasks, install hooks, star bursts, new owner accounts) through the GitHub API without cloning or running anything.
- [471-AI Agent Drift Detection](<./471-AI Agent Drift Detection/>) — Behavioral drift detection for AI agents, based on Thomas Prigg's Agent UEBA deck (Antisyphon Training). First lab: [471-Population Stability Index (PSI) Drift Detection](<./471-AI Agent Drift Detection/471-Population Stability Index (PSI) Drift Detection/>) scores tool-usage drift with PSI in Python and Go, collecting from Numbat and MCPRecon and corroborating with AI Offensive Tool Sightings.

## Running Tests

From `471-ai-agent-memory-forensics-exercise/`:

- **Python (standalone):** `python3 -m unittest discover -s tests -v`
- **Rust port:** `cd ported-to-rust && cargo test`

From `471-AI Agent Drift Detection/471-Population Stability Index (PSI) Drift Detection/`:

- **Python:** `python3 -m unittest discover -s tests -v`
- **Go:** `cd go && go test ./...`
- **Python/Go parity:** `python3 tools/parity_check.py`

## Credits

- **Numbat (Perplexity AI):** [https://github.com/perplexityai/numbat](https://github.com/perplexityai/numbat)
- **MCPRecon (BiTLab / DFRWS USA 2026):** [https://github.com/BiTLab-BaggiliTruthLab/MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- **AI Offensive Tool Sightings:** [https://intel.aidefenseindepth.com/#/](https://intel.aidefenseindepth.com/#/)
- **Thomas Prigg, Antisyphon Training (Agent UEBA deck):** [https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- **Trendshift:** [https://trendshift.io](https://trendshift.io)
