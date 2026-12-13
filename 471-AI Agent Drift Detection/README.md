# 471-AI Agent Drift Detection

This project holds labs that detect when an AI agent no longer behaves like itself. Each lab measures drift as a deviation from an established baseline. The labs are based on Thomas Prigg's [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf) (Antisyphon Training, 29 July 2026).

The labs collect agent telemetry with three tools:

- [Numbat](https://github.com/perplexityai/numbat) by Perplexity AI
- [MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon) by BiTLab (Baggili Truth Lab)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)

## Labs

- [471-Population Stability Index (PSI) Drift Detection](<./471-Population Stability Index (PSI) Drift Detection/>): tool-usage drift scored with PSI, based on slides 25–26. Python and Go implementations, Numbat and MCPRecon collectors, Sightings corroboration, stored baselines, synthetic datasets that reproduce slides 11 and 25, and tests in both languages.

## Engine Map from the Deck

The deck pairs each kind of drift with a detection engine and the log field it uses:

| Drift | Engine | Log field | Lab |
| --- | --- | --- | --- |
| Tool usage | PSI (slides 25–26) | `tool_name` | PSI Drift Detection |
| Session lifetime | PSI (slide 39) | session duration | Planned |
| Workflow | Markov log-likelihood (slides 27–29, 41) | ordered actions per `trace_id` | Planned |
| Permission | Jaccard and set difference (slides 30–31) | granted scopes | Planned |
| Cadence and error rate | EWMA control chart (slides 32–33, 40) | actions per minute, status | Planned |
| Peer and cohort | Mahalanobis distance (slides 34, 42) | combined feature vector | Planned |

As slide 19 puts it, "One engine is a hypothesis." An alert should escalate only when independent engines converge on the same agent and the same window.

## Credits

- **Thomas Prigg, Antisyphon Training:** [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- **Numbat by Perplexity AI:** [https://github.com/perplexityai/numbat](https://github.com/perplexityai/numbat)
- **MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026):** [https://github.com/BiTLab-BaggiliTruthLab/MCPRecon](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- **AI Offensive Tool Sightings:** [https://intel.aidefenseindepth.com/#/](https://intel.aidefenseindepth.com/#/)
