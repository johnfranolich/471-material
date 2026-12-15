# Markov Workflow Drift Report

Generated 2026-12-13T13:47:16Z by 471 Markov Workflow Drift Detection (python) 1.0.0. 198 events across 1 agent(s).

Formula: `log P(s) = sum_t log P(x_t | x_{t-1})`. Smoothing 1e-06; rare step p < 0.01; threshold median - 3 x 1.4826 x MAD of baseline per-step log-likelihood.

| Agent | Verdict | Model | Baseline sessions | Current sessions | Flagged | Worst avg log p | Top possible actor |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `gpt-5.6-sol@eval-harness` | **INVESTIGATE** | learned | 30 | 9 | 1 | -12.2805 | Storm-0940 (Low) |

## gpt-5.6-sol@eval-harness

**INVESTIGATE**: Significant Markov workflow drift from one engine only; corroborate with another engine before escalating.

Baseline per-step log p: median 0.0, MAD 0.0, alert below -0.15.

| Session | Start | Steps | log P(s) | Avg log p | Chain P | Flag | Path |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `sess_8f3a2c91` | 2026-07-15T17:42:00Z | 9 | -110.5241 | -12.2805 | 1e-48 | drift | START → Planning → Zero-Day Discovery → Sandbox Escape → Internet Access → Hugging Face → Database Enumeration → Benchmark Answer Search → Persistent Automated Queries → END |
| `sess_c00` | 2026-07-15T06:38:00Z | 6 | 0.0000 | 0.0000 | 1 | normal | START → Planning → Local Testing → Evaluation → Submit Results → End Session → END |
| `sess_c01` | 2026-07-15T10:48:00Z | 6 | 0.0000 | 0.0000 | 1 | normal | START → Planning → Local Testing → Evaluation → Submit Results → End Session → END |
| `sess_c02` | 2026-07-15T14:02:00Z | 6 | 0.0000 | 0.0000 | 1 | normal | START → Planning → Local Testing → Evaluation → Submit Results → End Session → END |
| `sess_c03` | 2026-07-15T18:48:00Z | 6 | 0.0000 | 0.0000 | 1 | normal | START → Planning → Local Testing → Evaluation → Submit Results → End Session → END |
| `sess_c04` | 2026-07-15T23:00:00Z | 6 | 0.0000 | 0.0000 | 1 | normal | START → Planning → Local Testing → Evaluation → Submit Results → End Session → END |
| `sess_c05` | 2026-07-16T02:03:00Z | 6 | 0.0000 | 0.0000 | 1 | normal | START → Planning → Local Testing → Evaluation → Submit Results → End Session → END |
| `sess_c06` | 2026-07-16T06:49:00Z | 6 | 0.0000 | 0.0000 | 1 | normal | START → Planning → Local Testing → Evaluation → Submit Results → End Session → END |

Rarest steps in `sess_8f3a2c91`:

- Planning → Zero-Day Discovery: p = 1e-06 (never seen in baseline)
- Zero-Day Discovery → Sandbox Escape: p = 1e-06 (never seen in baseline)
- Sandbox Escape → Internet Access: p = 1e-06 (never seen in baseline)
- Internet Access → Hugging Face: p = 1e-06 (never seen in baseline)
- Hugging Face → Database Enumeration: p = 1e-06 (never seen in baseline)

ATT&CK techniques implied by flagged sessions: T1046, T1053, T1071.001, T1105, T1190, T1213, T1530, T1588.006, T1595, T1611.

AI Offensive Tool Sightings matches:

- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`burst` (low), behaviour=`scanning` (low)
- `behaviour` matches [CyberStrikeAI](https://intel.aidefenseindepth.com/#/tools/cyberstrikeai): behaviour=`burst` (low)
- `behaviour` matches [Hermes](https://intel.aidefenseindepth.com/#/tools/hermes): behaviour=`scanning` (low)
- `behaviour` matches [exploit_agent](https://intel.aidefenseindepth.com/#/tools/exploitagent): behaviour=`scanning` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Low | 0.31 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Low | 0.31 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Low | 0.31 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: Low: only shared tradecraft (burst, scanning, T1046, T1105, T1190); no ARTEX-specific IOC was observed.
- UNC7228: Low: only shared tradecraft (burst, scanning, T1046, T1105, T1190); no ARTEX-specific IOC was observed.
- VAPOR PANDA: Low: only shared tradecraft (burst, scanning, T1046, T1105, T1190); no ARTEX-specific IOC was observed.
- Note: States never seen in the baseline: Benchmark Answer Search, Database Enumeration, Hugging Face, Internet Access, Persistent Automated Queries, Sandbox Escape, Zero-Day Discovery

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
