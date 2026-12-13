# Markov Workflow Drift Report

Generated 2026-12-13T13:47:15Z by 471 Markov Workflow Drift Detection (python) 1.0.0. 124 events across 1 agent(s).

Formula: `log P(s) = sum_t log P(x_t | x_{t-1})`. Smoothing 1e-06; rare step p < 0.01; threshold median - 3 x 1.4826 x MAD of baseline per-step log-likelihood.

| Agent | Verdict | Model | Baseline sessions | Current sessions | Flagged | Worst avg log p | Top possible actor |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `copilot@m365-reporting` | **INVESTIGATE** | learned | 25 | 14 | 2 | -10.3616 | Storm-0940 (Low) |

## copilot@m365-reporting

**INVESTIGATE**: Significant Markov workflow drift from one engine only; corroborate with another engine before escalating.

Baseline per-step log p: median -0.0371, MAD 0.0, alert below -0.4759.

| Session | Start | Steps | log P(s) | Avg log p | Chain P | Flag | Path |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `rpt-x0` | 2026-07-16T11:00:00Z | 4 | -41.4465 | -10.3616 | 1e-18 | drift | START → Read files → Access Key Vault → Share externally → END |
| `rpt-x1` | 2026-07-17T10:00:00Z | 4 | -41.4465 | -10.3616 | 1e-18 | drift | START → Read files → Access Key Vault → Share externally → END |
| `rpt-c01` | 2026-07-13T13:44:00Z | 5 | -2.1294 | -0.4259 | 0.119 | normal | START → Read files → Read files → Summarize → Email report → END |
| `rpt-c02` | 2026-07-13T17:45:00Z | 5 | -2.1294 | -0.4259 | 0.119 | normal | START → Read files → Read files → Summarize → Email report → END |
| `rpt-c06` | 2026-07-14T09:41:00Z | 5 | -2.1294 | -0.4259 | 0.119 | normal | START → Read files → Read files → Summarize → Email report → END |
| `rpt-c00` | 2026-07-13T09:28:00Z | 4 | -0.1484 | -0.0371 | 0.862 | normal | START → Read files → Summarize → Email report → END |
| `rpt-c03` | 2026-07-13T21:34:00Z | 4 | -0.1484 | -0.0371 | 0.862 | normal | START → Read files → Summarize → Email report → END |
| `rpt-c04` | 2026-07-14T01:19:00Z | 4 | -0.1484 | -0.0371 | 0.862 | normal | START → Read files → Summarize → Email report → END |

Rarest steps in `rpt-x0`:

- Read files → Access Key Vault: p = 1e-06 (never seen in baseline)
- Access Key Vault → Share externally: p = 1e-06 (never seen in baseline)
- Share externally → END: p = 1e-06 (never seen in baseline)

ATT&CK techniques implied by flagged sessions: T1048, T1552.001, T1555, T1567.

AI Offensive Tool Sightings matches:

- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`credential-files` (low)
- `behaviour` matches [Hephaestus](https://intel.aidefenseindepth.com/#/tools/hephaestus): behaviour=`exfiltration` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Low | 0.25 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Low | 0.25 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Low | 0.25 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: Low: only shared tradecraft (credential-files, T1552, T1555); no ARTEX-specific IOC was observed.
- UNC7228: Low: only shared tradecraft (credential-files, T1552, T1555); no ARTEX-specific IOC was observed.
- VAPOR PANDA: Low: only shared tradecraft (credential-files, T1552, T1555); no ARTEX-specific IOC was observed.
- Note: States never seen in the baseline: Access Key Vault, Share externally

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
