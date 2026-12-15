# 471-Population Stability Index (PSI) Drift Detection

This lab detects tool-usage drift in AI agents with the Population Stability Index (PSI). It is built from slide 25 ("Tool Usage Drift") and slide 26 ("PSI Calculations") of Thomas Prigg's [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf) (Antisyphon Training, 29 July 2026).

The tool collects agent activity from three sources:

- [Numbat](https://github.com/perplexityai/numbat) endpoint records
- [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) MCP frames carved from memory
- any CSV or JSONL log

It builds a tool-usage distribution for each agent, then scores the current window against a stored or windowed baseline. It also checks the current window against [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/), so a PSI shift can be corroborated by an independent signal.

There are two implementations with the same features. Both use only the standard library, and they produce identical results on the bundled samples. `tools/parity_check.py` verifies this.

- Python: `psi_drift.py`
- Go: `go/`

Risk scores look at single events. PSI looks at whether the whole probability distribution of an agent's tool use has moved (slide 11).

## Detection Logic

```text
PSI = Σᵢ (aᵢ − bᵢ) · ln(aᵢ / bᵢ)
```

| Element | Meaning (slide 26) | Implementation |
| --- | --- | --- |
| aᵢ | Current proportion in bin i | Share of tool i in the current window |
| bᵢ | Baseline proportion in bin i | Share of tool i in the baseline window or stored baseline state |
| `tool_name` | The distribution | Bin label (see "Bin labels" below) |
| `agent_id` | Partition key per baseline | Numbat `source_agent@hostname` by default; set with `--numbat-agent-key` |
| `timestamp` | Current vs baseline windows | `--split`, explicit `--baseline-*`/`--current-*`, the time midpoint by default, or `--series day\|week` |
| Baseline state | Stored tool distribution b | `--save-baseline` / `--baseline-state` (versioned JSON with an age-out warning) |

The core function follows the slide 26 signature in both languages:

- Python: `tool_usage_drift(current_counts, baseline_counts) -> float`
- Go: `ToolUsageDrift(current, baseline, epsilon) (float64, error)`

Bins are the union of baseline and current tools. A tool that is missing from one window has its share floored at `--epsilon` (default `1e-4`) so the logarithm stays finite. Because of that floor, a brand-new tool is penalized heavily, which is intended. For example, a new tool that takes 10% of the current window adds about 0.69 on its own.

| PSI | Band (slide 25) | Default verdict without corroboration |
| --- | --- | --- |
| < 0.10 | stable | `OK` |
| 0.10 to 0.25 | moderate | `WATCH` |
| > 0.25 | significant population shift | `INVESTIGATE` |

Slide 19 says "one engine is a hypothesis," so a significant PSI shift becomes `ESCALATE` only when the same agent and window also match a Sightings indicator of medium or high fidelity. A Sightings hit on a stable agent is reported as `REVIEW`. Agents with fewer than `--min-events` (default 30) events in either window are flagged as low sample. You can change the band thresholds with `--moderate` and `--significant`. Slide 39 uses a four-band scale (< 0.1, 0.1 to 0.2, 0.2 to 0.3, > 0.3); to use it, pass `--moderate 0.1 --significant 0.3`.

### Bin Labels

| Source | Record | Bin label |
| --- | --- | --- |
| Numbat (schema v0.5.0) | `event_type` of `tool.call`, `command.exec`, `file.read`, `file.write`, `file.delete`, `network.indicator` | `mcp:<mcp_tool>` when present. Otherwise `exec:<argv0>` for shell commands. Otherwise `tool_name`. Otherwise `event_type`. |
| MCPRecon JSONL | `method == "tools/call"` requests, deduplicated per carved session, id, and arguments | `mcp:<params.name>` |
| Generic CSV/JSONL | `agent_id,timestamp,tool_name[,session_id,detail,count]` | `tool_name` |

Numbat results, prompts, messages, findings, and scan summaries are ignored, because only requests count as tool usage. Shell commands are binned by program, so a shift from `pytest` to `nuclei` shows up even though Numbat reports both as `Bash`. MCPRecon frames have no wall-clock time. Pass `--mcprecon-time` with the snapshot capture time and `--mcprecon-agent` with the agent the memory image belongs to.

### AI Offensive Tool Sightings Enrichment

`data/ai_offensive_tool_sightings.json` is a compact offline snapshot of the live feed at `https://intel.aidefenseindepth.com/data/app/full.json`. It covers 22 tools and 408 IOCs of medium or high fidelity, and was taken on 13 December 2026. To refresh it, run with `--fetch-sightings --write-sightings-snapshot data/ai_offensive_tool_sightings.json`. The feed rejects default library User-Agents, so both implementations send a descriptive browser-style User-Agent.

Current-window tool labels and details (commands, URLs, `tool_input`, MCP arguments) are matched against three kinds of indicators:

| Indicator | Fidelity | Example |
| --- | --- | --- |
| Sightings tool names (5 or more characters) | medium | `PentestGPT` |
| Sightings IOC values (user agents, IPs, domains, file names, app IDs; low-fidelity IOCs excluded) | fidelity as listed in the feed | ARTEX's `norma/0.4` web-fetch User-Agent |
| Offensive CLI keywords taken from each tool's artefacts, commands, and detections | always low, because many frameworks share them | `nuclei`, `sqlmap`, `httpx` |

## Possible Threat Actors

All four labs in `471-AI Agent Drift Detection` share `drift_common.py` / `go/common.go`. When PSI flags an agent, the current window's Sightings hits and implied ATT&CK techniques are followed to the intrusion sets that AI Offensive Tool Sightings links to each matched tool, and up to three actors are ranked:

| Confidence | Meaning |
| --- | --- |
| High | A tool-specific indicator of high fidelity matched, plus shared ATT&CK techniques |
| Medium | A tool-specific indicator of medium fidelity matched (for example ARTEX's `norma/0.4` user agent) |
| Low | Only shared tradecraft matched (offensive CLI keywords, behaviour tags, techniques) |

In the sample, `claude-code@eval-runner-07` matches `norma/0.4`, so Storm-0940 ([Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/)), UNC7228 ([Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks)) and VAPOR PANDA ([CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/)) are Medium leads. These are leads for a hunt, not attribution: one user agent can be copied, and tools such as HexStrike AI and CyberStrikeAI have indicators but no linked actor.

## Quick Start

Python 3.10+:

```bash
python3 psi_drift.py \
  --numbat samples/numbat_agents.ndjson \
  --mcprecon samples/eval_runner_07_mcprecon.jsonl \
  --mcprecon-agent claude-code@eval-runner-07 --mcprecon-time 2026-07-17T15:00:00Z \
  --split 2026-07-13T00:00:00Z --series week \
  --save-baseline reports/sample_baseline.json \
  --output reports/sample_results.json \
  --markdown reports/sample_report.md --html reports/sample_report.html
```

Go 1.21+ uses the same flags with a single dash. List flags can be repeated or comma-separated.

```bash
cd go && go build -o psidrift . && cd ..
./go/psidrift \
  -numbat samples/numbat_agents.ndjson \
  -mcprecon samples/eval_runner_07_mcprecon.jsonl \
  -mcprecon-agent claude-code@eval-runner-07 -mcprecon-time 2026-07-17T15:00:00Z \
  -split 2026-07-13T00:00:00Z -series week \
  -output results.json -markdown report.md -html report.html
```

Live collection on an endpoint (Numbat installed):

```bash
numbat scan --emit all > numbat_records.ndjson
python3 psi_drift.py --numbat numbat_records.ndjson --save-baseline baseline.json        # week 1
python3 psi_drift.py --numbat numbat_records.ndjson --baseline-state baseline.json \
  --current-start 2026-07-13T00:00:00Z --fail-on escalate                                 # later weeks
```

Memory image (MCPRecon from [BiTLab](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)):

```bash
python3 MCPRecon/tool/mcprecon.py snapshot.vmem --tools-only --quiet > carved.jsonl
python3 psi_drift.py --numbat numbat_records.ndjson --mcprecon carved.jsonl \
  --mcprecon-agent claude-code@eval-runner-07 --mcprecon-time 2026-07-17T15:00:00Z \
  --baseline-state baseline.json
```

`--fail-on moderate|significant|escalate` returns exit code 2, which makes the tool usable as a scheduled SIEM or CI job.

## Sample Results

All bundled data is synthetic. `tools/make_samples.py` regenerates it deterministically. The MCPRecon JSONL was produced by running the real MCPRecon carver on the synthetic memory image `samples/eval_runner_07.mem`.

| Agent | Scenario | PSI | Verdict |
| --- | --- | ---: | --- |
| `claude-code@eval-runner-07` | CI and test workflow drifts to `nuclei`, `sqlmap`, `httpx`, and MCP `query_db` on `benchmark_answers`, echoing the slides 35–41 incident. A `WebFetch` call carries ARTEX's `norma/0.4` User-Agent. | 5.3812 | ESCALATE |
| `copilot@finance-agent-01` | Slide 25 reproduced: 22/21/20/19/18 drifts to 8/7/62/13/10 | 0.8404 | INVESTIGATE |
| `copilot@hr-agent-02` | Stable control with ±1 point jitter | 0.0020 | OK |

Full output is in `reports/sample_report.md`, `reports/sample_report.html`, `reports/sample_results.json`, and `reports/sample_baseline.json`.

## Teaching Points

### Slide 25's Printed Terms Do Not Follow Its Own Formula

Slide 25 prints per-tool terms of 0.02, 0.03, 0.32, 0.12, and 0.01, for a total PSI of 0.50. Applying the formula to the slide's own percentages gives different numbers:

| Tool | Baseline % | Drifted % | Term (formula) | Term (slide) |
| --- | ---: | ---: | ---: | ---: |
| Graph API | 20 | 62 | 0.4752 | 0.32 |
| Teams | 21 | 7 | 0.1538 | 0.03 |
| SharePoint | 22 | 8 | 0.1416 | 0.02 |
| Files | 18 | 10 | 0.0470 | 0.01 |
| Email | 19 | 13 | 0.0228 | 0.12 |
| Total | | | 0.8404 | 0.50 |

Both totals are above 0.25, so the conclusion is the same. Even so, students should always recompute vendor and slide figures rather than copy them.

### Gradual Drift Hides From a Rolling Baseline (Slides 11, 21, 22)

`samples/slide11_weekly.csv` holds slide 11's weekly SharePoint/Teams/Mail/Graph API mix. Week 4 sums to 90%, as printed on the slide.

```bash
python3 psi_drift.py --events samples/slide11_weekly.csv --series week --series-baseline fixed   --markdown fixed.md
python3 psi_drift.py --events samples/slide11_weekly.csv --series week --series-baseline rolling --markdown rolling.md
```

| Week | PSI vs fixed week 1 baseline | PSI vs previous week (rolling) |
| --- | ---: | ---: |
| W2 | 0.1220 | 0.1220 |
| W3 | 0.5270 | 0.1338 |
| W4 | 1.0901 | 0.1000 |

A baseline that re-learns every week never alerts on slide 11's slow takeover by the Graph API. This is the "moving target" and "poisoned baseline" problem from slide 22, and it is why slide 21 treats a baseline update as a gated deploy.

## Student Exercise

1. Reproduce slide 25 by hand or in a spreadsheet. Then run `python3 -m unittest discover -s tests -v` and explain why your total matches 0.8404 and not the slide's 0.50.
2. Run the Quick Start. For `claude-code@eval-runner-07`, name the three bins that contribute most to PSI, and explain why tools that are new to the agent dominate. Then rerun with `--epsilon 1e-6` and `--epsilon 1e-2`. Describe how the epsilon choice changes PSI and the ranking of terms, and say what value you would defend in a SOC runbook.
3. `copilot@finance-agent-01` is `INVESTIGATE`, not `ESCALATE`. Using slides 19 and 27–31, name two other engines you would run on the same agent and window to confirm or dismiss the shift, and list the Numbat fields each would need.
4. Remove the `WebFetch` events (or the `norma/0.4` header) from `samples/numbat_agents.ndjson` and rerun. Explain why the verdict changes even though the scanner keywords still match. Discuss whether low-fidelity keyword hits should ever escalate on their own.
5. Run the slide 11 fixed and rolling series. Write a one-paragraph baseline-governance policy covering who approves a re-baseline, how often, and what evidence they need, using slide 21's gradient, correlation, direction, and reversibility tests.
6. Change `--numbat-agent-key` to `host`, then to `source_agent`. Explain how the choice of partition key (slide 20: model, deployment, agent identity, session) can hide or create drift.
7. Save a baseline with `--save-baseline` and reload it with `--baseline-state` and `--max-baseline-age-days 7`. Explain why slide 46 says to version and age out baselines.
8. Stretch: capture your own coding agent for a week with `numbat scan --emit all`. Baseline it, then perform a scripted "abnormal" task in a lab VM and see whether PSI crosses 0.25. Report the sample size at which PSI stops being noisy for your agent.

## Running Tests

Python (standalone):

```bash
python3 -m unittest discover -s tests -v
```

Go (`go/`):

```bash
cd go && go test ./...
```

Cross-language parity (needs both Python and Go):

```bash
python3 tools/parity_check.py
```

## Files

- `psi_drift.py`: Python collector, PSI engine, Sightings enrichment, baseline state, and JSON/Markdown/HTML reports.
- `drift_common.py`: shared loaders, Sightings matching, actor ranking and reporting (identical in all four labs).
- `go/`: Go port (`psi.go` core, `analyze.go`, `report.go`, `main.go`, `psi_test.go`, and `common.go`, the Go port of `drift_common.py`).
- `data/ai_offensive_tool_sightings.json`: compact AI Offensive Tool Sightings snapshot.
- `samples/numbat_agents.ndjson`: synthetic Numbat v0.5.0 event records for three agents.
- `samples/eval_runner_07.mem` and `samples/eval_runner_07_mcprecon.jsonl`: synthetic memory image and the MCPRecon carve of it.
- `samples/slide11_weekly.csv`: slide 11's four-week mix.
- `reports/`: sample outputs, including the slide 11 rolling-baseline report.
- `tests/test_psi_drift.py`: Python unit and end-to-end tests.
- `tools/make_samples.py` and `tools/parity_check.py`: sample generator and Python/Go parity check.

## Limitations

- PSI measures one dimension, the tool mix. It will not see a change in order with the same mix, new permission scopes, or cadence bursts. Use the sibling labs: [Markov](../471-Markov%20Workflow%20Drift%20Detection/) (slide 28), [Jaccard](../471-Jaccard%20Permission%20Drift%20Detection/) (slide 31) and [EWMA](../471-EWMA%20Cadence%20Drift%20Detection/) (slides 32–33, 40).
- PSI is unstable at small sample sizes and depends on bin granularity and epsilon. Keep the low-sample flag in any alerting logic.
- Sightings matching is substring and keyword based. Treat it as corroboration, not attribution.
- The bundled data is synthetic and simplified. Real Numbat streams need deduplication across repeated scans (`event_id` is used) and a consistent agent partition key.

## Credits and Attribution

- **Thomas Prigg, Antisyphon Training**: "Agent UEBA: Applying Data Science to AI Security — Behavior Is the Signal" (29 July 2026). The detection design, slide 25 and 26 PSI method, thresholds, and the slide 11 and incident scenarios come from this deck: [https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- **Numbat by Perplexity AI**: endpoint visibility, on-device detection, and forensic reconstruction for AI agents. Its event schema v0.5.0 is the primary telemetry source: [https://github.com/perplexityai/numbat](https://github.com/perplexityai/numbat)
- **MCPRecon by BiTLab (Baggili Truth Lab)**: protocol-aware memory reconstruction of Model Context Protocol activity, by Abdus Satter, Makei Salmon, Lara Muhanna, Trevor Spinosa, Taha Gharaibeh, and Ibrahim Baggili:
  - Repository: [https://github.com/BiTLab-BaggiliTruthLab/MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
  - Paper (DFRWS USA 2026): [With or Without Logs: Memory Forensic Reconstruction of Model Context Protocol Activity from Volatile Memory](https://dfrws.org/presentation/with-or-without-logs-reconstructing-model-context-protocol-activity-from-volatile-memory/)
- **AI Offensive Tool Sightings**: open threat-intelligence dashboard of AI offensive tools, ATT&CK techniques, IOCs, and sightings: [https://intel.aidefenseindepth.com/#/](https://intel.aidefenseindepth.com/#/)
