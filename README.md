# 471 Material

Course labs and forensic exercises.

## Exercises

- [471-ai-agent-security](./471-ai-agent-security/) — Correlating on-disk AI agent transcripts (Numbat) with volatile memory artifacts (MCPRecon, YARA, and filtered process strings), mapping TTPs against [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/), and generating HTML reports. Includes both the standalone Python collector and a zero-dependency Rust port in [`ported-to-rust/`](./471-ai-agent-security/ported-to-rust/).
- [471-trendwatch](./471-trendwatch/) — Daily security watch over [Trendshift](https://trendshift.io) trending GitHub repos, in Python and PowerShell. Tags security-relevant repos and runs static warning-sign checks (obfuscated build configs, VS Code folder-open tasks, install hooks, star bursts, new owner accounts) through the GitHub API without cloning or running anything.
- [471-powershell-deobfuscation](./471-powershell-deobfuscation/) — Decoding ten harmless obfuscated PowerShell scripts by hand, then comparing minusone, CyberChef and a local LLM on the same scripts. Runs in Docker, with a step-by-step [Student Guide](./471-powershell-deobfuscation/STUDENT_GUIDE.md).
- [471-AI Agent Drift Detection](<./471-AI Agent Drift Detection/>) — Behavioral drift detection for AI agents, based on Thomas Prigg's Agent UEBA deck (Antisyphon Training). Four agent labs in Python and Go, plus an open-directory lab in Python, collecting from Numbat and MCPRecon and tying findings to possible threat actors from AI Offensive Tool Sightings:
  - [471-Population Stability Index (PSI) Drift Detection](<./471-AI Agent Drift Detection/471-Population Stability Index (PSI) Drift Detection/>): tool-usage drift (slides 25–26).
  - [471-Markov Workflow Drift Detection](<./471-AI Agent Drift Detection/471-Markov Workflow Drift Detection/>): workflow-order drift (slides 27–29, 41).
  - [471-Jaccard Permission Drift Detection](<./471-AI Agent Drift Detection/471-Jaccard Permission Drift Detection/>): new permission scopes (slides 30–31).
  - [471-EWMA Cadence Drift Detection](<./471-AI Agent Drift Detection/471-EWMA Cadence Drift Detection/>): cadence bursts (slides 32–33, 40).
  - [471-Jaccard Open Directory Drift Detection](<./471-AI Agent Drift Detection/471-Jaccard Open Directory Drift Detection/>): attacker open-directory toolkit drift and matching (Python only).

## Running Tests

From `471-ai-agent-security/`:

- **Python (standalone):** `python3 -m unittest discover -s tests -v`
- **Rust port:** `cd ported-to-rust && cargo test`

From `471-powershell-deobfuscation/`:

- **Docker:** `docker compose build lab`, then `docker compose run --rm lab -m unittest discover -s tests`

From each lab folder under `471-AI Agent Drift Detection/` (PSI, Markov, Jaccard Permission and EWMA; the Open Directory lab has Python tests only):

- **Python:** `python3 -m unittest discover -s tests -v`
- **Go:** `cd go && go test ./...`
- **Python/Go parity:** `python3 tools/parity_check.py`

## Credits

- **Numbat (Perplexity AI):** [https://github.com/perplexityai/numbat](https://github.com/perplexityai/numbat)
- **MCPRecon (BiTLab / DFRWS USA 2026):** [https://github.com/BiTLab-BaggiliTruthLab/MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- **AI Offensive Tool Sightings:** [https://intel.aidefenseindepth.com/#/](https://intel.aidefenseindepth.com/#/)
- **Thomas Prigg, Antisyphon Training (Agent UEBA deck):** [https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- **Hunt.io (open-directory research):** [https://hunt.io](https://hunt.io)
- **Trendshift:** [https://trendshift.io](https://trendshift.io)
- **minusone (Airbus CERT):** [https://github.com/airbus-cert/minusone](https://github.com/airbus-cert/minusone)
- **CyberChef-MCP (doublegate), built on GCHQ CyberChef:** [https://github.com/doublegate/CyberChef-MCP](https://github.com/doublegate/CyberChef-MCP)
- **Invoke-Obfuscation (Daniel Bohannon):** [https://github.com/danielbohannon/Invoke-Obfuscation](https://github.com/danielbohannon/Invoke-Obfuscation)
