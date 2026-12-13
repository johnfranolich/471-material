# 471-Markov Workflow Drift Detection

This lab detects workflow drift in AI agents with a first-order Markov chain. It is built from slides 27 to 29 ("Workflow Drift", "Markov Chains" and the slide 29 code) and the slide 41 worked example ("Markov Workflow Analysis") of Thomas Prigg's [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf) (Antisyphon Training, 29 July 2026).

PSI asks whether the tool mix moved. Markov asks whether the agent ran its tools in an order it rarely or never used: "same tools, wrong order" (slide 28). An agent that reads a file and then emails it outside the company can have exactly the same tool counts as one that reads, summarizes and emails internally.

The tool collects agent activity from:

- [Numbat](https://github.com/perplexityai/numbat) endpoint records (sessions by `session_id`, ordered by timestamp)
- [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) `tools/call` frames carved from memory (ordered by memory offset)
- any CSV or JSONL log with `agent_id, session_id, timestamp, tool_name`

Flagged sessions are checked against [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/) and turned into a short list of possible threat actors that use AI agents (see "Possible Threat Actors").

There are two implementations with the same features, both standard-library only. `tools/parity_check.py` confirms they produce identical results on the bundled samples.

- Python: `markov_drift.py`
- Go: `go/`

## Detection Logic

```text
P(x_t | x_{t−1}) = count(x_{t−1} → x_t) / count(x_{t−1} → ·)      learned per agent from baseline sessions
log P(s)         = Σ_t log P(x_t | x_{t−1})                         slide 29
avg log p        = log P(s) / steps                                  so long and short sessions compare fairly
```

| Element | Slide | Implementation |
| --- | --- | --- |
| States | 27, 28 | Tool name by default (`mcp:<tool>`, `exec:<program>` or the tool), or `--state-by event_type`. `--state-map` collapses tools into workflow states with regex rules. Learned models add `START` and `END`. |
| Transition matrix | 28 | Learned from the baseline window, loaded from `--model-state`, or declared with `--spec-matrix` (the slide 21 "spec baseline"). |
| Unseen transitions | 29 | Get `--smoothing` (default 1e-6), exactly like `T.get(prev, {}).get(curr, smoothing)`. |
| Rare step | 41 | p < `--rare-p` (default 0.01) |
| Threshold | 19 | median − k·1.4826·MAD of the baseline sessions' avg log p (`--mad-k`, default 3), with a floor (see below) |

| Session result | Meaning |
| --- | --- |
| `drift` | Below the threshold and contains a rare or never-seen step |
| `unusual` | Only one of those two |
| `normal` | Neither |

| Agent result | Level | Default verdict without corroboration |
| --- | --- | --- |
| No flagged sessions | stable | `OK` |
| `unusual` sessions only | moderate | `WATCH` |
| At least one `drift` session | significant | `INVESTIGATE` |

A significant result becomes `ESCALATE` only when the same agent and window also match a Sightings indicator of medium or high fidelity (slide 19: one engine is a hypothesis). A Sightings hit on a stable agent is `REVIEW`. Agents with fewer than `--min-sessions` (default 5) baseline sessions and no stored or spec model are `NO-BASELINE`.

Flagged sessions are mapped to ATT&CK techniques and behaviour tags with `data/state_techniques.json` (editable regex rules). Those tags feed the Sightings matching.

### The MAD = 0 Fix

Agents are repetitive. In the slide 41 sample every baseline session is identical, so the MAD is 0 and the plain median − 3·MAD rule would alert on any difference at all, including a normal session that happens to be one step longer. The lab does two things:

- The scale is never smaller than `--mad-floor` (default 0.05 nats per step).
- The threshold also sits below the worst baseline session, because a path the baseline already contains can't be anomalous.

With the plain rule, the slide 27 threshold would be the median itself (−0.0371), so normal "Read files → Read files → Summarize" sessions (−0.4259) would fall below it and be reported as unusual.

## Quick Start

```bash
# Slide 27: M365 reporting agent, learned baseline
python3 markov_drift.py --events samples/slide27_workflows.csv --split 2026-07-13T00:00:00Z

# Slide 28: declared (spec) matrix, expected path vs wrong order
python3 markov_drift.py --events samples/slide28_sequences.csv --spec-matrix samples/slide28_matrix.json

# Slide 41: benchmark agent that went off-script
python3 markov_drift.py --events samples/slide41_eval_sessions.csv --split 2026-07-15T00:00:00Z

# Numbat endpoint records plus an MCPRecon memory carve
python3 markov_drift.py --numbat samples/numbat_workflows.ndjson --split 2026-07-13T00:00:00Z \
  --mcprecon samples/eval_runner_07_mcprecon.jsonl --mcprecon-agent claude-code@eval-runner-07

# Go (same flags with one dash)
cd go && go build -o markovdrift . && ./markovdrift -events ../samples/slide27_workflows.csv -split 2026-07-13T00:00:00Z
```

Useful options: `--save-model` / `--model-state` (store a learned matrix and reuse it later), `--state-map`, `--agent`, `--output` (JSON), `--markdown`, `--html`, `--fail-on drift|escalate` (exit code 2 for CI), `--fetch-sightings` (pull the live feed instead of the bundled snapshot).

## Samples and Expected Results

Samples are synthetic and regenerated with `python3 tools/make_samples.py` (the slide 28 files are hand-written). Pre-built reports are in `reports/`.

| Sample | Agent | Expected | Why |
| --- | --- | --- | --- |
| `slide27_workflows.csv` | `copilot@m365-reporting` | `INVESTIGATE` | Two current sessions run Read files → Access Key Vault → Share externally (avg log p −10.36, chain P ≈ 1e-18). Implied techniques T1555, T1552.001, T1567, T1048. Only Low behaviour leads. |
| `slide28_sequences.csv` + `slide28_matrix.json` | `slide28-agent` | `INVESTIGATE` | The expected Auth → Query → Read → Write → Send scores P ≈ 0.346. The wrong-order session skips Write and goes Read → Send (p = 0.002), P ≈ 0.00112. |
| `slide41_eval_sessions.csv` | `gpt-5.6-sol@eval-harness` | `INVESTIGATE` | `sess_8f3a2c91` takes Zero-Day Discovery → Sandbox Escape → Internet Access → Hugging Face → Database Enumeration → Benchmark Answer Search, none of which the baseline contains. Only Low behaviour leads. |
| `numbat_workflows.ndjson` | `claude-code@build-runner-03` | `ESCALATE` | One session goes Read → `nuclei` → WebFetch → `curl` instead of Read → Edit → `pytest` → `git`, and calls out with the ARTEX user agent `norma/0.4` (medium fidelity). Storm-0940, UNC7228 and VAPOR PANDA are Medium leads. |
| same | `claude-code@docs-runner-01` | `OK` | Normal documentation workflow. |
| same | `claude-code@eval-runner-07` | `NO-BASELINE` | Only the MCPRecon carve exists for this agent, so there is no baseline to compare it with. |

## Possible Threat Actors

All four labs share `drift_common.py` / `common.go`. When a session is flagged, its states, commands, user agents, domains and behaviour tags are matched against the AI Offensive Tool Sightings snapshot in `data/ai_offensive_tool_sightings.json`. Each matched tool is followed to the intrusion sets Sightings links to it, and the actors are ranked:

| Confidence | Meaning |
| --- | --- |
| High | A tool-specific indicator of high fidelity matched, plus shared ATT&CK techniques |
| Medium | A tool-specific indicator of medium fidelity matched (for example a user agent or C2 domain) |
| Low | Only shared tradecraft matched (behaviour tags and ATT&CK techniques) |

These are leads for a hunt, not attribution. ARTEX has the most linked actors and the broadest tradecraft in Sightings, so its actors (Storm-0940, UNC7228, VAPOR PANDA) appear as Low leads on almost any credential-access or scanning workflow. Treat a Low lead as "this tradecraft is shared", not as "this actor". Tools such as HexStrike AI and CyberStrikeAI have indicators but no linked intrusion set, so a match names the tool and no actor. The snapshot reflects the feed when the lab was built; use `--fetch-sightings` for the current feed.

## Slide Inconsistencies

These make good discussion points.

- Slide 28's printed matrix and its state diagram disagree. The matrix gives Read → Write as 0.07 while the diagram gives 0.81, and the matrix rows don't sum to 1 (Auth sums to 0.89). The lab uses the diagram values and lets unlisted transitions fall back to the smoothing value.
- Slide 41 prints the observed path's probability as 0.004. Multiplying the five printed transition probabilities gives 0.012 × 0.008 × 0.003 × 0.002 × 0.001 ≈ 5.76 × 10⁻¹³, so 0.004 is off by roughly ten orders of magnitude. That is the point of using log-likelihood: products of small probabilities underflow intuition long before they underflow a float.
- Slide 41 prints the expected path as 0.93, but 0.98 × 0.97 × 0.99 × 0.98 ≈ 0.922.

## Exercises

1. Run the slide 27 sample with `--mad-floor 0` and compare the threshold in the JSON output. Which of the two guards is still protecting the normal sessions, and what would happen to a normal session one step longer than any baseline session?
2. Fix slide 28's matrix so each row sums to 1 (add the missing mass to an "other" state or renormalize). Does the wrong-order session still drift?
3. Compute slide 41's observed path by hand in log space and compare it with the report's `log P(s)`.
4. Write a `--state-map` file that collapses `exec:pytest`, `exec:ruff` and `exec:go` into `test`. How does that change the Numbat results?
5. Save a model with `--save-model`, then score next week's data with `--model-state`. When should a stored model be retrained?
6. The build runner matches ARTEX. Open the [ARTEX Sightings page](https://intel.aidefenseindepth.com/#/tools/artex) and the reports it cites. What would raise Storm-0940 from Medium to High, and what would make you drop it?

## Files

| Path | Purpose |
| --- | --- |
| `markov_drift.py` | Python engine and CLI |
| `drift_common.py` | Shared loaders, Sightings matching, actor ranking and reporting (identical in all four labs) |
| `go/markov.go`, `go/report.go`, `go/main.go` | Go engine, reports and CLI |
| `go/common.go` | Go port of `drift_common.py` (identical in all four labs) |
| `data/ai_offensive_tool_sightings.json` | Compact Sightings snapshot |
| `data/state_techniques.json` | State to ATT&CK technique and behaviour-tag rules |
| `samples/` | Synthetic samples (slides 27, 28 and 41, Numbat, MCPRecon) |
| `reports/` | Pre-built JSON, Markdown and HTML reports |
| `tools/make_samples.py` | Regenerates the samples |
| `tools/parity_check.py` | Python vs Go comparison |
| `tests/test_markov_drift.py`, `go/markov_test.go` | Tests |

## Running Tests

```bash
python3 -m unittest discover -s tests
cd go && go test ./... && cd ..
python3 tools/parity_check.py
```

## Limitations

- First-order chains only see pairs of steps. A malicious sequence built from individually common transitions can still score well.
- Sessions need a reliable session id and ordering. MCPRecon frames are ordered by memory offset, which approximates but doesn't guarantee call order.
- Rate and permissions are out of scope here; use the [PSI](../471-Population%20Stability%20Index%20(PSI)%20Drift%20Detection/), [Jaccard](../471-Jaccard%20Permission%20Drift%20Detection/) and [EWMA](../471-EWMA%20Cadence%20Drift%20Detection/) labs.
- The samples are synthetic. Thresholds that suit them will need tuning on real logs.

## Credits

- Thomas Prigg, [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf), Antisyphon Training. Slides 27 to 29 and 41 define the method.
- [Numbat](https://github.com/perplexityai/numbat) by Perplexity AI, for endpoint agent records.
- [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) by BiTLab (Baggili Truth Lab): Abdus Satter, Makei Salmon, Lara Muhanna, Trevor Spinosa, Taha Gharaibeh and Ibrahim Baggili, [DFRWS USA 2026](https://dfrws.org/presentation/with-or-without-logs-reconstructing-model-context-protocol-activity-from-volatile-memory/).
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/), for AI offensive tools, indicators and linked threat actors. Actor links cite the original reporting (Microsoft Threat Intelligence, Google Threat Intelligence Group, CrowdStrike, Unit 42 and others).
