# 471-EWMA Cadence Drift Detection

This lab detects cadence bursts in AI agents with an Exponentially Weighted Moving Average (EWMA) control chart. It is built from slides 32 and 33 ("Cadence Drift" and "EWMA") and the slide 40 worked example ("EWMA Burst Detection") of Thomas Prigg's [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf) (Antisyphon Training, 29 July 2026).

PSI asks whether the tool mix moved, Markov asks whether the order of steps moved, and Jaccard asks whether the set of permissions moved. EWMA asks whether the agent is suddenly working much faster (or slower) than usual, and whether that has lasted long enough to matter.

The tool collects agent activity from:

- [Numbat](https://github.com/perplexityai/numbat) endpoint records (every event type counts toward cadence)
- [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) MCP frames carved from memory
- Azure / Entra ID sign-in logs, query logs, or any CSV/JSONL log (a `count` column is supported for pre-aggregated rows)

Every alert window is checked against [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/) and turned into a short list of possible threat actors that use AI agents (see "Possible Threat Actors").

There are two implementations with the same features, both standard-library only. `tools/parity_check.py` confirms they produce identical results on six scenarios.

- Python: `ewma_drift.py`
- Go: `go/`

## Detection Logic

```text
EWMA_t = α·X_t + (1−α)·EWMA_{t−1}          EWMA_0 = μ0
UCL_t  = μ0 + L·σ·sqrt( α/(2−α) · (1 − (1−α)^(2t)) )
LCL_t  = μ0 − L·σ·sqrt( α/(2−α) · (1 − (1−α)^(2t)) )
```

| Element | Slide | Implementation |
| --- | --- | --- |
| X_t | 33 | Count per interval: `events` (default), distinct `sessions`, `errors` (sign-in failures, tool errors) or `denied` (permission denials). `--interval` sets the bucket in seconds (default 60). Empty intervals are zero-filled. |
| α | 33 | `--alpha`, default 0.3 |
| L | 33 | `--L`, default 3 (3σ) |
| μ0, σ | 33, 40 | Learned from the baseline window (mean and sample stdev, or median and 1.4826·MAD with `--robust`), or fixed with `--baseline-mean`, `--baseline-sigma`, `--ucl`, `--lcl`. A fixed UCL derives σ from the steady-state formula. |
| Persistence | 32 | `--persist`, default 5 intervals. A crossing shorter than this is reported as a note, not drift. |

| Result | Level | Default verdict without corroboration |
| --- | --- | --- |
| No sustained run | stable | `OK` |
| Sustained run below the LCL (agent went quiet) | moderate | `WATCH` |
| Sustained run above the UCL (burst) | significant | `INVESTIGATE` |

As in the other labs, one engine is a hypothesis (slide 19). A significant burst becomes `ESCALATE` only when the same agent and window also match a Sightings indicator of medium or high fidelity. A Sightings hit on a stable agent is `REVIEW`. Agents with fewer than `--min-baseline` (default 30) baseline intervals are `NO-BASELINE` unless you pass a fixed μ0.

The alert reports the first interval above the band, the interval where the alert was raised (after `--persist`), the duration, and the EWMA, limit and raw count at the end of the run. It gives the deviation three ways: above the limit, from μ0, in σ of X, and in σ of the EWMA. Slide 40 mixes these up, so the lab prints all of them.

## Quick Start

```bash
# Slide 40 with the slide's own baseline (μ0 = 34, UCL = 78)
python3 ewma_drift.py --events samples/slide40_query_bursts.csv --split 2026-07-15T16:00:00Z \
  --baseline-mean 34 --ucl 78 --html reports/slide40_spec_report.html

# Same data with a learned baseline
python3 ewma_drift.py --events samples/slide40_query_bursts.csv --split 2026-07-15T16:00:00Z

# Entra sign-ins in 5-minute buckets, daytime baseline vs next day
python3 ewma_drift.py --events samples/azure_signins.csv --interval 300 \
  --baseline-start 2026-07-14T08:00:00Z --baseline-end 2026-07-14T20:00:00Z \
  --current-start 2026-07-15T08:00:00Z

# Numbat endpoint records
python3 ewma_drift.py --numbat samples/numbat_cadence.ndjson --split 2026-07-16T10:00:00Z

# Go (same flags with one dash)
cd go && go build -o ewmadrift . && ./ewmadrift -numbat ../samples/numbat_cadence.ndjson -split 2026-07-16T10:00:00Z
```

Useful options: `--metric sessions|errors|denied`, `--robust`, `--sigma-floor` (default 1.0), `--agent`, `--output` (JSON), `--markdown`, `--html` (includes an SVG control chart), `--fail-on drift|escalate` (exit code 2 for CI), `--fetch-sightings` (pull the live feed instead of the bundled snapshot).

## Samples and Expected Results

Samples are synthetic and regenerated with `python3 tools/make_samples.py`. Pre-built reports are in `reports/`.

| Sample | Agent | Expected | Why |
| --- | --- | --- | --- |
| `slide40_query_bursts.csv` (spec run) | `gpt-5.6-sol` | `INVESTIGATE` | First above UCL 78 at 17:42, alert raised 17:46, 37 minutes and ongoing, EWMA ≈150 at the end. This reproduces the slide's 17:42 and 37 minutes. Only Low behaviour leads (burst), so no escalation. |
| same | `gpt-5.6-ctl` | `OK` | Control model. One brief crossing at 16:30 is noted and ignored. |
| same (learned run) | `gpt-5.6-sol` | `INVESTIGATE` | Learned μ0 ≈33.95, σ ≈3.29, UCL ≈38.09. Detected at 17:25 for 54 minutes, 17 minutes earlier than the spec baseline. |
| `azure_signins.csv` | `agent-ops-triage@lab.example` | `ESCALATE` | Sign-in burst from 10:00 for 95 minutes. The current window also carries ARTEX user agent `norma/0.4` (medium fidelity), so Storm-0940, UNC7228 and VAPOR PANDA are Medium leads. |
| same | `svc-teams-bot@lab.example` | `OK` | Steady service account. |
| `numbat_cadence.ndjson` | `claude-code@ci-runner-05` | `ESCALATE` | Burst from 11:00 for 34 minutes. The burst contacts `vps.xs1.ccwu.cc` and runs `nuclei`, both Hermes indicators, so knaithe (Unit 42) is a Medium lead (0.70). |
| same | `claude-code@ci-runner-06` | `OK` | Steady CI runner. |

## Possible Threat Actors

All four labs share `drift_common.py` / `common.go`. When a lab flags drift, the text of the alert window (user agents, commands, domains, MCP tool names, and behaviour tags such as `burst`) is matched against the AI Offensive Tool Sightings snapshot in `data/ai_offensive_tool_sightings.json`. Each matched tool is followed to the intrusion sets Sightings links to it, and the actors are ranked:

| Confidence | Meaning |
| --- | --- |
| High | A tool-specific indicator of high fidelity matched, plus shared ATT&CK techniques |
| Medium | A tool-specific indicator of medium fidelity matched (for example a user agent or C2 domain) |
| Low | Only shared tradecraft matched (for example "burst" behaviour) |

These are leads for a hunt, not attribution. A burst on its own matches every tool whose Sightings entry mentions rapid automated activity, which is why ARTEX's actors show up as Low leads on almost any burst. Tools such as HexStrike AI and CyberStrikeAI have indicators but no linked intrusion set, so a match names the tool and no actor. The snapshot reflects the feed when the lab was built; use `--fetch-sightings` for the current feed.

## Slide 40 Inconsistencies

The lab reproduces the slide's timing, but some printed numbers can't all be true at once. These make good discussion points.

- UCL 78 with μ0 34, α 0.3 and L 3 implies σ ≈34.9 (σ of the EWMA ≈14.7). The chart, however, shows a narrow, quiet baseline. With a learned baseline the UCL is about 38, and detection happens 17 minutes earlier.
- "+78 (2.8σ)" can't be reconciled. 156 − 78 = 78 is the distance above the UCL, not from μ0. 156 − 34 = 122 from μ0 is about 3.5σ of X or about 8.3σ of the EWMA under the implied σ. The lab's spec run ends at ≈150, which is 3.33σ of X.
- The chart crosses the band near 16:00 and shades a multi-hour region, while the text says "first detected 17:42" and "37 minutes".
- The metric is labelled sessions per minute, but the axis says "Sessions".

## Teaching Points

- Baseline choice matters as much as the formula. On `azure_signins.csv`, `--split 2026-07-15T00:00:00Z` puts the overnight zeros into the current window, so `svc-teams-bot` gets a false 460-minute "low" run (`WATCH`). Comparing daytime to daytime removes it.
- Low counts produce tiny σ. The sigma floor (`--sigma-floor`, default 1.0) stops a few extra events from becoming "20σ". Reports note when the floor was applied.
- MCPRecon frames carry no wall-clock time, and every frame from one snapshot gets the same `--mcprecon-time`. They form a single-interval spike, which never meets the persistence rule. Use MCPRecon to explain a burst, not to detect one. Without `--mcprecon-time` the frames are counted as undated and skipped.
- `--robust` (median and MAD) resists a contaminated baseline but can collapse to σ = 0 on very regular series, which is where the floor kicks in.

## Exercises

1. Run the slide 40 sample with and without `--baseline-mean 34 --ucl 78`. Which baseline would you deploy, and why does the slide's UCL hide 17 minutes of the burst?
2. Change `--alpha` to 0.1 and 0.5. How do the first-detected time and the number of brief crossings on the control model change?
3. Re-run the sign-in sample with `--split 2026-07-15T00:00:00Z` and explain the `WATCH` on the Teams bot.
4. Run the sign-in sample with `--metric errors`. Does the failure rate tell a different story from the sign-in rate?
5. The burst on `ci-runner-05` matches Hermes. Open the [Hermes Sightings page](https://intel.aidefenseindepth.com/#/tools/hermes) and the Unit 42 report it cites. What would you need to see before raising knaithe from Medium to High?
6. Combine labs: run the PSI, Markov and Jaccard labs on the same Numbat file. Which engines agree, and does that change your verdict?

## Files

| Path | Purpose |
| --- | --- |
| `ewma_drift.py` | Python engine and CLI |
| `drift_common.py` | Shared loaders, Sightings matching, actor ranking and reporting (identical in all four labs) |
| `go/ewma.go`, `go/report.go`, `go/main.go` | Go engine, reports and CLI |
| `go/common.go` | Go port of `drift_common.py` (identical in all four labs) |
| `data/ai_offensive_tool_sightings.json` | Compact Sightings snapshot |
| `samples/` | Synthetic samples (slide 40 queries, Entra sign-ins, Numbat, MCPRecon) |
| `reports/` | Pre-built JSON, Markdown and HTML reports |
| `tools/make_samples.py` | Regenerates the samples |
| `tools/parity_check.py` | Python vs Go comparison |
| `tests/test_ewma_drift.py`, `go/ewma_test.go` | Tests |

## Running Tests

```bash
python3 -m unittest discover -s tests
cd go && go test ./... && cd ..
python3 tools/parity_check.py
```

## Limitations

- EWMA sees only rate. A slow, careful attacker inside normal cadence is invisible here; use the [PSI](../471-Population%20Stability%20Index%20(PSI)%20Drift%20Detection/), [Markov](../471-Markov%20Workflow%20Drift%20Detection/) and [Jaccard](../471-Jaccard%20Permission%20Drift%20Detection/) labs for mix, order and permissions.
- Strong daily or weekly seasonality needs a matched baseline window (same hours, same weekday).
- The samples are synthetic. Thresholds that suit them will need tuning on real logs.

## Credits

- Thomas Prigg, [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf), Antisyphon Training. Slides 32, 33 and 40 define the method.
- [Numbat](https://github.com/perplexityai/numbat) by Perplexity AI, for endpoint agent records.
- [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) by BiTLab (Baggili Truth Lab): Abdus Satter, Makei Salmon, Lara Muhanna, Trevor Spinosa, Taha Gharaibeh and Ibrahim Baggili, [DFRWS USA 2026](https://dfrws.org/presentation/with-or-without-logs-reconstructing-model-context-protocol-activity-from-volatile-memory/).
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/), for AI offensive tools, indicators and linked threat actors. Actor links cite the original reporting (Microsoft Threat Intelligence, Google Threat Intelligence Group, CrowdStrike, Unit 42 and others).
