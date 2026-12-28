# 471-AI Agent Drift Detection

This project holds labs that detect when an AI agent no longer behaves like itself. Each lab measures drift as a deviation from an established baseline. The labs are based on Thomas Prigg's [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf) (Antisyphon Training, 29 July 2026).

The labs collect agent telemetry with three tools:

- [Numbat](https://github.com/perplexityai/numbat) by Perplexity AI
- [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) by BiTLab (Baggili Truth Lab)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)

## Labs

| Lab | Drift | Engine | Slides |
| --- | --- | --- | --- |
| [471-Population Stability Index (PSI) Drift Detection](<./471-Population Stability Index (PSI) Drift Detection/>) | Tool-usage mix | PSI | 11, 25–26 |
| [471-Markov Workflow Drift Detection](<./471-Markov Workflow Drift Detection/>) | Order of steps ("same tools, wrong order") | First-order Markov log-likelihood | 27–29, 41 |
| [471-Jaccard Permission Drift Detection](<./471-Jaccard Permission Drift Detection/>) | New permission scopes and capabilities | Jaccard similarity and set difference | 30–31 |
| [471-EWMA Cadence Drift Detection](<./471-EWMA Cadence Drift Detection/>) | Cadence bursts and error rate | EWMA control chart | 32–33, 40 |
| [471-Jaccard Open Directory Drift Detection](<./471-Jaccard Open Directory Drift Detection/>) | Attacker open-directory toolkits over time and against known kits | Jaccard, weighted Jaccard and containment | 30–31 (applied to attacker infrastructure) |

The four agent labs (PSI, Markov, Jaccard Permission and EWMA) have Python and Go implementations with identical results (checked by `tools/parity_check.py`), Numbat and MCPRecon collectors plus a generic CSV/JSONL loader, synthetic samples that reproduce the slide examples, pre-built JSON, Markdown and HTML reports, exercises, and tests in both languages.

The Jaccard Open Directory lab is Python only and stands apart from the shared module. It compares attacker open-directory listings (metadata only) between snapshots and against synthetic toolkit profiles modelled on Hunt.io reports. It also explains why Jaccard suits this data better than other data-science methods.

### Shared Module

`drift_common.py` (Python) and `go/common.go` (Go) are identical copies in every lab, so each lab folder runs on its own. They hold the Numbat, MCPRecon and generic loaders, window splitting, AI Offensive Tool Sightings matching, threat-actor ranking and the report helpers. If you change one copy, copy it to the other three labs.

### Possible Threat Actors

Each lab ties its findings to [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/). Drifting agents' indicators (user agents, app IDs, domains, commands, MCP tools) and behaviour tags are matched to AI offensive tools, and each tool is followed to the intrusion sets Sightings links to it. Up to three possible threat actors are ranked High, Medium or Low, with the original reporting linked.

Read these as hunting leads, not attribution:

- ARTEX has the most linked actors (Storm-0940, UNC7228, VAPOR PANDA and others) and the broadest tradecraft, so its actors appear as Low leads on almost any burst, scan or cloud-identity change.
- A single copied indicator, such as a user agent, can produce a Medium or High lead on its own.
- Some tools, such as HexStrike AI and CyberStrikeAI, have indicators but no linked intrusion set, so the labs name the tool and no actor.
- The bundled Sightings snapshot dates from 13 December 2026. Run with `--fetch-sightings` for the current feed.

## Engine Map from the Deck

The deck pairs each kind of drift with a detection engine and the log field it uses:

| Drift | Engine | Log field | Lab |
| --- | --- | --- | --- |
| Tool usage | PSI (slides 25–26) | `tool_name` | PSI |
| Session lifetime | PSI (slide 39) | session duration | Planned |
| Workflow | Markov log-likelihood (slides 27–29, 41) | ordered actions per `trace_id` | Markov |
| Permission | Jaccard and set difference (slides 30–31) | granted scopes | Jaccard |
| Cadence and error rate | EWMA control chart (slides 32–33, 40) | actions per minute, status | EWMA |
| Peer and cohort | Mahalanobis distance (slides 34, 42) | combined feature vector | Planned |

As slide 19 puts it, "One engine is a hypothesis." An alert should escalate only when independent engines converge on the same agent and the same window. In these labs a significant result becomes `ESCALATE` only when a medium- or high-fidelity Sightings indicator matches the same agent and window; otherwise it stays `INVESTIGATE`. Running two or more labs on the same data is the next step toward that convergence.

## Credits

- **Thomas Prigg, Antisyphon Training:** [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- **Numbat by Perplexity AI:** [https://github.com/perplexityai/numbat](https://github.com/perplexityai/numbat)
- **MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026), by Abdus Satter, Makei Salmon, Lara Muhanna, Trevor Spinosa, Taha Gharaibeh and Ibrahim Baggili:** [https://github.com/BiTLab-BaggiliTruthLab/MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- **AI Offensive Tool Sightings:** [https://intel.aidefenseindepth.com/#/](https://intel.aidefenseindepth.com/#/)
