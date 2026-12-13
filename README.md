# 471 Material

Course labs and forensic exercises.

## Exercises

- [471-ai-agent-memory-forensics-exercise](./471-ai-agent-memory-forensics-exercise/) — Correlating on-disk AI agent transcripts (Numbat) with volatile memory artifacts (MCPRecon, YARA, and filtered process strings), mapping TTPs against [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/), and generating HTML reports. Includes both the standalone Python collector and a zero-dependency Rust port in [`ported-to-rust/`](./471-ai-agent-memory-forensics-exercise/ported-to-rust/).
- [471-trendwatch](./471-trendwatch/) — Daily security watch over [Trendshift](https://trendshift.io) trending GitHub repos, in Python and PowerShell. Tags security-relevant repos and runs static warning-sign checks (obfuscated build configs, VS Code folder-open tasks, install hooks, star bursts, new owner accounts) through the GitHub API without cloning or running anything.

## Running Tests

From `471-ai-agent-memory-forensics-exercise/`:

- **Python (standalone):** `python3 -m unittest discover -s tests -v`
- **Rust port:** `cd ported-to-rust && cargo test`

## Credits

- **Numbat (Perplexity AI):** [https://github.com/perplexityai/numbat](https://github.com/perplexityai/numbat)
- **MCPRecon (BiTLab / DFRWS USA 2026):** [https://github.com/BiTLab-BaggiliTruthLab/MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- **AI Offensive Tool Sightings:** [https://intel.aidefenseindepth.com/#/](https://intel.aidefenseindepth.com/#/)
- **Trendshift:** [https://trendshift.io](https://trendshift.io)
