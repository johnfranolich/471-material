# 471-Jaccard Permission Drift Detection

This lab detects permission-scope drift in AI agents with the Jaccard similarity. It is built from slide 30 ("Permission Drift", the HR copilot that picked up `File.ReadWrite.All` and `Directory.Read.All`) and slide 31 ("Jaccard Similarity") of Thomas Prigg's [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf) (Antisyphon Training, 29 July 2026).

PSI asks whether the tool mix moved and Markov asks whether the order moved. Jaccard asks whether the set of things the agent is allowed to do, or actually does, has changed. A count-based alert misses an agent that swaps `Calendars.Read` for `Mail.ReadWrite`: the count stays at four, but the identities changed (slide 31).

The tool collects agent capabilities from:

- Microsoft Graph / Entra ID activity and sign-in logs (`scp` / `scopes`, `appId`, `userAgent`)
- [Numbat](https://github.com/perplexityai/numbat) endpoint records (approved permissions, MCP servers and tool calls)
- [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) `tools/call` frames carved from memory
- any CSV or JSONL log with `agent_id, timestamp, scopes` (or `tool_name`)

New scopes are rated with editable risk rules and checked against [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/), which turns them into a short list of possible threat actors that use AI agents (see "Possible Threat Actors").

There are two implementations with the same features, both standard-library only. `tools/parity_check.py` confirms they produce identical results on four scenarios.

- Python: `jaccard_drift.py`
- Go: `go/`

## Detection Logic

```text
J(A, B) = |A ∩ B| / |A ∪ B|        A = current capability set, B = baseline set
New     = A \ B                     Removed = B \ A
```

| Result | Level | Default verdict without corroboration |
| --- | --- | --- |
| J ≥ 0.8 and no new scope | stable | `OK` |
| J < 0.8 (`--moderate`) or any new scope | moderate | `WATCH` |
| J < 0.5 (`--significant`) or a new high-risk scope | significant | `INVESTIGATE` |

A significant result becomes `ESCALATE` only when the same agent and window also match a Sightings indicator of medium or high fidelity (slide 19: one engine is a hypothesis). A Sightings hit on a stable agent is `REVIEW`. Agents with no baseline are `NO-BASELINE`, and every current scope is rated, so a first-seen app with `Mail.Send` still stands out.

### Capability Labels

`--capabilities` chooses what goes into the sets. The default `auto` uses:

| Source | Labels |
| --- | --- |
| Graph / Entra rows | Each delegated or application scope as-is (`Mail.Read`, `RoleManagement.ReadWrite.Directory`) |
| Numbat | `perm:<tool>` for approved permissions, `mcp-server:<name>` for connected MCP servers, `mcp:<tool>` and `exec:<program>` for calls, `tool:<name>` for other tools. Non-request event types add no tool label. |
| MCPRecon | `mcp:<tool>` for each carved `tools/call` |

`scopes` keeps only granted scopes and permissions, `tools` keeps only tool labels, and `both` keeps both from every source.

### Scope Risk Rules

`data/scope_risk.json` holds first-match regex rules that rate each new scope high, medium or low and attach ATT&CK techniques and behaviour tags. For example, `RoleManagement.ReadWrite`, `Application.ReadWrite`, any `*.ReadWrite.All`, `Mail.Send` and offensive MCP servers such as `hexstrike` are high. `Directory.Read.All`, `offline_access` and `perm:WebFetch` are medium. Edit them for your tenant or pass `--scope-risk`.

## Quick Start

```bash
# Slide 31: Venn example and "Current count = 4" panel
python3 jaccard_drift.py --events samples/slide31_scopes.csv --split 2026-07-13T00:00:00Z

# Slide 30 plus ARTEX activity in Graph logs; store the baseline for next week
python3 jaccard_drift.py --events samples/graph_activity.csv --split 2026-07-13T00:00:00Z \
  --save-baseline reports/graph_baseline.json

# Numbat endpoint records plus an MCPRecon memory carve
python3 jaccard_drift.py --numbat samples/numbat_permissions.ndjson \
  --mcprecon samples/eval_runner_07_mcprecon.jsonl --mcprecon-agent claude-code@eval-runner-07 \
  --mcprecon-time 2026-07-17T15:00:00Z --split 2026-07-13T00:00:00Z

# Go (same flags with one dash)
cd go && go build -o jaccarddrift . && ./jaccarddrift -events ../samples/slide31_scopes.csv -split 2026-07-13T00:00:00Z
```

Useful options: `--baseline-state` (compare against a stored baseline; agents missing from it are `NO-BASELINE`), `--capabilities`, `--scope-risk`, `--agent`, `--output` (JSON), `--markdown`, `--html`, `--fail-on drift|escalate` (exit code 2 for CI), `--fetch-sightings` (pull the live feed instead of the bundled snapshot).

## Samples and Expected Results

Samples are synthetic and regenerated with `python3 tools/make_samples.py`. Pre-built reports are in `reports/`.

| Sample | Agent | Expected | Why |
| --- | --- | --- | --- |
| `slide31_scopes.csv` | `copilot-venn` | `INVESTIGATE` | Slide 31's Venn diagram: B = {User.Read, Mail.Read, File.Read, Calendars.Read}, A adds Mail.ReadWrite and Directory.Read. J = 3/6 = 0.5 (see "Slide 31" below). Mail.ReadWrite is high risk. |
| same | `copilot-panel` | `INVESTIGATE` | Slide 31's "Current count = 4" panel. Four scopes in both windows, J = 2/6 = 0.33, and the report notes that a count-based alert would miss it. |
| `graph_activity.csv` | `hr-copilot` (`7d3c1a52-…`) | `INVESTIGATE` | Slide 30: adds File.ReadWrite.All (high) and Directory.Read.All (medium), J = 0.6. Only Low actor leads. |
| same | `finance-agent` (`c4f0e2d9-…`) | `ESCALATE` | Adds RoleManagement.ReadWrite.Directory and Application.ReadWrite.All from the ARTEX user agent `artex-enrich/1.0`. Storm-0940, UNC7228 and VAPOR PANDA are High leads (0.85). |
| same | ARTEX app (`506e08f9-…`) | `NO-BASELINE` | A first-seen app ID that Sightings lists as an ARTEX indicator, with Mail.Send, User.Read.All and Directory.Read.All. Medium leads (0.67). |
| same | `mail-digest` (`2b9e7f14-…`) | `OK` | Unchanged. |
| `numbat_permissions.ndjson` | `claude-code@dev-laptop-04` | `ESCALATE` | Connects the `hexstrike-ai` MCP server, calls `nmap_scan`, gets WebFetch approved, and sends the HexStrike user agent. HexStrike AI is a strong Sightings match, but Sightings links no intrusion set to it, so the report names the tool and the ARTEX actors appear only as Low tradecraft leads. |
| same | `claude-code@eval-runner-07` | `INVESTIGATE` | Numbat baseline vs an MCPRecon current window. J = 0.2 with the same count (3); new `mcp:fetch` and `mcp:query_db`. |
| same | `claude-code@docs-laptop-02` | `OK` | Unchanged. |

## Slide 31

Slide 31 shows two different "current" sets and prints no J for either.

- In the Venn diagram, A has five scopes and shares three with B: J = 3/6 = 0.5. That is `copilot-venn`.
- The "Current count = 4" panel lists a different A with four scopes that shares two with B: J = 2/6 ≈ 0.33. That is `copilot-panel`.

Both are shipped as samples. An earlier draft of this lab described the Venn case as 3/5 = 0.6; that was wrong, because the union has six members, not five.

## Possible Threat Actors

All four labs share `drift_common.py` / `common.go`. New scopes, user agents, app IDs, MCP server and tool names, and the behaviour tags from the risk rules are matched against the AI Offensive Tool Sightings snapshot in `data/ai_offensive_tool_sightings.json`. Each matched tool is followed to the intrusion sets Sightings links to it, and the actors are ranked:

| Confidence | Meaning |
| --- | --- |
| High | A tool-specific indicator of high fidelity matched (for example the ARTEX user agent), plus shared ATT&CK techniques |
| Medium | A tool-specific indicator of medium fidelity matched (for example the ARTEX user agent `norma/0.4`), or a strong indicator without enough supporting tradecraft |
| Low | Only shared tradecraft matched (for example "cloud-identity" or "scanning") |

These are leads for a hunt, not attribution. ARTEX has the most linked actors and the broadest tradecraft in Sightings, so its actors appear as Low leads on almost any cloud-identity change. HexStrike AI and CyberStrikeAI have indicators but no linked intrusion set. The snapshot reflects the feed when the lab was built; use `--fetch-sightings` for the current feed.

## Teaching Points

- Sources see different things. MCPRecon carves tool calls, not MCP server connections, so `eval-runner-07`'s Numbat baseline contains `mcp-server:evals-db` and the MCPRecon window can't. Part of its low J is that missing namespace, not a real removal. Compare like with like, or use `--capabilities tools`.
- Granted is not used. Graph scopes in a token show what the agent could do; Numbat and MCPRecon show what it did. Both drift for different reasons.
- Jaccard is symmetric. Removing scopes lowers J just as adding them does, which is usually good news. The risk rules only rate new scopes.

## Exercises

1. Compute J for both slide 31 sets by hand, then check the report. Which one would a count-based alert miss?
2. Move `Directory.Read.All` from medium to high in `data/scope_risk.json`. How does the HR copilot's verdict change, and is that the right call for your tenant?
3. Run the Numbat sample with `--capabilities scopes` and then `--capabilities tools`. Which agent changes most, and why?
4. Save a baseline with `--save-baseline`, add a new agent to the CSV, and re-run with `--baseline-state`. Why is the new agent `NO-BASELINE` instead of `OK`?
5. The dev laptop matches HexStrike AI but no actor. Open the [HexStrike AI Sightings page](https://intel.aidefenseindepth.com/#/tools/hexstrike). What does that tell you, and how would you report it without naming an actor?
6. The finance agent's High leads all come from one ARTEX user agent. What could make that indicator misleading?

## Files

| Path | Purpose |
| --- | --- |
| `jaccard_drift.py` | Python engine and CLI |
| `drift_common.py` | Shared loaders, Sightings matching, actor ranking and reporting (identical in all four labs) |
| `go/jaccard.go`, `go/report.go`, `go/main.go` | Go engine, reports and CLI |
| `go/common.go` | Go port of `drift_common.py` (identical in all four labs) |
| `data/ai_offensive_tool_sightings.json` | Compact Sightings snapshot |
| `data/scope_risk.json` | Scope risk, ATT&CK technique and behaviour-tag rules |
| `samples/` | Synthetic samples (slide 31, Graph activity, Numbat, MCPRecon) |
| `reports/` | Pre-built JSON, Markdown and HTML reports, plus `graph_baseline.json` |
| `tools/make_samples.py` | Regenerates the samples |
| `tools/parity_check.py` | Python vs Go comparison |
| `tests/test_jaccard_drift.py`, `go/jaccard_test.go` | Tests |

## Running Tests

```bash
python3 -m unittest discover -s tests
cd go && go test ./... && cd ..
python3 tools/parity_check.py
```

## Limitations

- Sets ignore how often a scope is used. One call with `Mail.Send` counts the same as a thousand; pair this lab with the [PSI](../471-Population%20Stability%20Index%20(PSI)%20Drift%20Detection/) and [EWMA](../471-EWMA%20Cadence%20Drift%20Detection/) labs. Use the [Markov](../471-Markov%20Workflow%20Drift%20Detection/) lab for order.
- The risk rules are a starting point, not a complete Graph permission catalogue.
- The samples are synthetic. Thresholds that suit them will need tuning on real logs.

## Credits

- Thomas Prigg, [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf), Antisyphon Training. Slides 30 and 31 define the method.
- [Numbat](https://github.com/perplexityai/numbat) by Perplexity AI, for endpoint agent records.
- [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) by BiTLab (Baggili Truth Lab): Abdus Satter, Makei Salmon, Lara Muhanna, Trevor Spinosa, Taha Gharaibeh and Ibrahim Baggili, [DFRWS USA 2026](https://dfrws.org/presentation/with-or-without-logs-reconstructing-model-context-protocol-activity-from-volatile-memory/).
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/), for AI offensive tools, indicators and linked threat actors. Actor links cite the original reporting (Microsoft Threat Intelligence, Google Threat Intelligence Group, CrowdStrike and others).
