# EWMA Cadence Drift Report

Generated 2026-12-13T13:45:55Z by 471 EWMA Cadence Drift Detection (python) 1.0.0. 79375 events across 2 agent(s). Metric: events/min.

Formula: `EWMA_t = α·X_t + (1−α)·EWMA_{t−1}; UCL_t = μ0 + L·σ·sqrt(α/(2−α)·(1−(1−α)^(2t)))` with α = 0.3, L = 3.0; alert when the EWMA stays outside the band for at least 5 consecutive intervals.

| Agent | Verdict | Baseline μ0 | UCL | EWMA at end | First detected | Duration (min) | Top possible actor |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| `gpt-5.6-sol` | **INVESTIGATE** | 33.9458 | 38.0874 | 150.1261 | 2026-07-15T17:25:00Z | 54.0 | Storm-0940 (Low) |
| `gpt-5.6-ctl` | **OK** | 34.2083 | 43.8626 | - | - | - | - |

## gpt-5.6-sol

**INVESTIGATE**: Significant EWMA cadence drift from one engine only; corroborate with another engine before escalating.

Baseline μ0 33.9458 (mean), σ 3.2863 (sample-stdev), steady-state UCL 38.0874 / LCL 29.8042. 960 baseline and 139 current intervals; current mean 64.4317, peak 159.0.

- Alert (high): first above the band 2026-07-15T17:25:00Z, alert raised 2026-07-15T17:29:00Z after 5 intervals, 54.0 minutes (ongoing).
- EWMA at the end of the run 150.1261 vs limit 38.0874: +112.0386 beyond the limit, +116.1803 from μ0 (35.3526σ of X, 84.1559σ of the EWMA).

| Run | Start | End | Intervals | Sustained | Peak EWMA |
| --- | --- | --- | ---: | --- | ---: |
| high | 2026-07-15T17:25:00Z | 2026-07-15T18:18:00Z | 54 | yes | 153.5425 |

AI Offensive Tool Sightings matches:

- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`burst` (low)
- `behaviour` matches [CyberStrikeAI](https://intel.aidefenseindepth.com/#/tools/cyberstrikeai): behaviour=`burst` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Low | 0.15 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Low | 0.15 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Low | 0.15 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: Low: only shared tradecraft (burst); no ARTEX-specific IOC was observed.
- UNC7228: Low: only shared tradecraft (burst); no ARTEX-specific IOC was observed.
- VAPOR PANDA: Low: only shared tradecraft (burst); no ARTEX-specific IOC was observed.

## gpt-5.6-ctl

**OK**: Behaviour is consistent with the baseline.

Baseline μ0 34.2083 (mean), σ 7.6606 (sample-stdev), steady-state UCL 43.8626 / LCL 24.5541. 960 baseline and 139 current intervals; current mean 35.9065, peak 95.0.

| Run | Start | End | Intervals | Sustained | Peak EWMA |
| --- | --- | --- | ---: | --- | ---: |
| high | 2026-07-15T16:30:00Z | 2026-07-15T16:30:00Z | 1 | brief | 52.7019 |
- Note: 1 brief crossing(s) above the UCL shorter than 5 intervals: treated as normal variation (slide 32).

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
