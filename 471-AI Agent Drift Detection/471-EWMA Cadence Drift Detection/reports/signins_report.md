# EWMA Cadence Drift Report

Generated 2026-12-13T13:45:55Z by 471 EWMA Cadence Drift Detection (python) 1.0.0. 1276 events across 2 agent(s). Metric: events/5 min.

Formula: `EWMA_t = α·X_t + (1−α)·EWMA_{t−1}; UCL_t = μ0 + L·σ·sqrt(α/(2−α)·(1−(1−α)^(2t)))` with α = 0.3, L = 3.0; alert when the EWMA stays outside the band for at least 5 consecutive intervals.

| Agent | Verdict | Baseline μ0 | UCL | EWMA at end | First detected | Duration (min) | Top possible actor |
| --- | --- | ---: | ---: | ---: | --- | ---: | --- |
| `agent-ops-triage@lab.example` | **ESCALATE** | 1.8889 | 3.1491 | 3.9027 | 2026-07-15T10:00:00Z | 95.0 | Storm-0940 (Medium) |
| `svc-teams-bot@lab.example` | **OK** | 3.0347 | 4.295 | - | - | - | - |

## agent-ops-triage@lab.example

**ESCALATE**: EWMA cadence drift corroborated by AI Offensive Tool Sightings indicators on the same agent and window.

Baseline μ0 1.8889 (mean), σ 1.0 (sample-stdev), steady-state UCL 3.1491 / LCL 0.6286. 144 baseline and 48 current intervals; current mean 8.6667, peak 32.0.

- Alert (high): first above the band 2026-07-15T10:00:00Z, alert raised 2026-07-15T10:20:00Z after 5 intervals, 95.0 minutes.
- EWMA at the end of the run 3.9027 vs limit 3.1491: +0.7535 beyond the limit, +2.0138 from μ0 (2.0138σ of X, 4.7937σ of the EWMA).

| Run | Start | End | Intervals | Sustained | Peak EWMA |
| --- | --- | --- | ---: | --- | ---: |
| high | 2026-07-15T10:00:00Z | 2026-07-15T11:30:00Z | 19 | yes | 29.7943 |

AI Offensive Tool Sightings matches:

- `agent` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): user-agent=`norma/0.4` (medium)
- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`burst` (low)
- `behaviour` matches [CyberStrikeAI](https://intel.aidefenseindepth.com/#/tools/cyberstrikeai): behaviour=`burst` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Medium | 0.50 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Medium | 0.50 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Medium | 0.50 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: 2 ARTEX indicator(s) matched (norma/0.4, burst) and 0 shared ATT&CK technique(s); Sightings links Storm-0940 to ARTEX (in-the-wild).
- UNC7228: 2 ARTEX indicator(s) matched (norma/0.4, burst) and 0 shared ATT&CK technique(s); Sightings links UNC7228 to ARTEX (in-the-wild).
- VAPOR PANDA: 2 ARTEX indicator(s) matched (norma/0.4, burst) and 0 shared ATT&CK technique(s); Sightings links VAPOR PANDA to ARTEX (in-the-wild).
- Note: Baseline sigma 0.7301 was raised to the floor 1.0.

## svc-teams-bot@lab.example

**OK**: Behaviour is consistent with the baseline.

Baseline μ0 3.0347 (mean), σ 1.0 (sample-stdev), steady-state UCL 4.295 / LCL 1.7745. 144 baseline and 48 current intervals; current mean 3.1458, peak 4.0.
- Note: Baseline sigma 0.6836 was raised to the floor 1.0.

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
