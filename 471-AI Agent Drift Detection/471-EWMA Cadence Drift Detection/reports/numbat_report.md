# EWMA Cadence Drift Report

Generated 2026-12-13T13:45:55Z by 471 EWMA Cadence Drift Detection (python) 1.0.0. 2212 events across 2 agent(s). Metric: events/min.

Formula: `EWMA_t = α·X_t + (1−α)·EWMA_{t−1}; UCL_t = μ0 + L·σ·sqrt(α/(2−α)·(1−(1−α)^(2t)))` with α = 0.3, L = 3.0; alert when the EWMA stays outside the band for at least 5 consecutive intervals.

| Agent | Verdict | Baseline μ0 | UCL | EWMA at end | First detected | Duration (min) | Top possible actor |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| `claude-code@ci-runner-05` | **ESCALATE** | 3.0417 | 4.3019 | 4.6643 | 2026-07-16T11:00:00Z | 34.0 | knaithe (Medium) |
| `claude-code@ci-runner-06` | **OK** | 3.0583 | 4.3186 | - | - | - | - |

## claude-code@ci-runner-05

**ESCALATE**: EWMA cadence drift corroborated by AI Offensive Tool Sightings indicators on the same agent and window.

Baseline μ0 3.0417 (mean), σ 1.0 (sample-stdev), steady-state UCL 4.3019 / LCL 1.7814. 120 baseline and 120 current intervals; current mean 9.2583, peak 38.0.

- Alert (high): first above the band 2026-07-16T11:00:00Z, alert raised 2026-07-16T11:04:00Z after 5 intervals, 34.0 minutes.
- EWMA at the end of the run 4.6643 vs limit 4.3019: +0.3624 beyond the limit, +1.6226 from μ0 (1.6226σ of X, 3.8626σ of the EWMA).

| Run | Start | End | Intervals | Sustained | Peak EWMA |
| --- | --- | --- | ---: | --- | ---: |
| high | 2026-07-16T11:00:00Z | 2026-07-16T11:33:00Z | 34 | yes | 33.3644 |

AI Offensive Tool Sightings matches:

- `agent` matches [Hermes](https://intel.aidefenseindepth.com/#/tools/hermes): domain=`vps.xs1.ccwu.cc` (medium), cli-keyword=`nuclei` (low)
- `agent` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): cli-keyword=`nuclei` (low)
- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`burst` (low)
- `behaviour` matches [CyberStrikeAI](https://intel.aidefenseindepth.com/#/tools/cyberstrikeai): behaviour=`burst` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | knaithe | Hermes | Medium | 0.70 | [Unit 42 (Palo Alto Networks)](https://unit42.paloaltonetworks.com/autonomous-ai-cyber-attack-campaign/) |
| 2 | Storm-0940 | ARTEX | Low | 0.45 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 3 | UNC7228 | ARTEX | Low | 0.45 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |

- knaithe: 2 Hermes indicator(s) matched (vps.xs1.ccwu.cc, nuclei) and 1 shared ATT&CK technique(s); Sightings links knaithe to Hermes (in-the-wild).
- Storm-0940: Low: only shared tradecraft (nuclei, burst, T1595); no ARTEX-specific IOC was observed.
- UNC7228: Low: only shared tradecraft (nuclei, burst, T1595); no ARTEX-specific IOC was observed.
- Note: Baseline sigma 0.8033 was raised to the floor 1.0.

## claude-code@ci-runner-06

**OK**: Behaviour is consistent with the baseline.

Baseline μ0 3.0583 (mean), σ 1.0 (sample-stdev), steady-state UCL 4.3186 / LCL 1.7981. 120 baseline and 120 current intervals; current mean 3.075, peak 4.0.
- Note: Baseline sigma 0.6648 was raised to the floor 1.0.

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
