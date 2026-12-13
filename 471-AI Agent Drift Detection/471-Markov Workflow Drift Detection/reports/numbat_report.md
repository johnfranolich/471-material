# Markov Workflow Drift Report

Generated 2026-12-13T13:47:16Z by 471 Markov Workflow Drift Detection (python) 1.0.0. 290 events across 3 agent(s).

Formula: `log P(s) = sum_t log P(x_t | x_{t-1})`. Smoothing 1e-06; rare step p < 0.01; threshold median - 3 x 1.4826 x MAD of baseline per-step log-likelihood.

| Agent | Verdict | Model | Baseline sessions | Current sessions | Flagged | Worst avg log p | Top possible actor |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `claude-code@build-runner-03` | **ESCALATE** | learned | 20 | 11 | 1 | -11.0524 | Storm-0940 (Medium) |
| `claude-code@docs-runner-01` | **OK** | learned | 20 | 10 | 0 | -0.1331 | - |
| `claude-code@eval-runner-07` | **NO-BASELINE** | learned | 0 | 1 | 0 | n/a | - |

## claude-code@build-runner-03

**ESCALATE**: Markov workflow drift corroborated by AI Offensive Tool Sightings indicators on the same agent and window.

Baseline per-step log p: median -0.1022, MAD 0.0, alert below -0.2522.

| Session | Start | Steps | log P(s) | Avg log p | Chain P | Flag | Path |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `build-runner-03-x01` | 2026-07-17T12:00:00Z | 5 | -55.2620 | -11.0524 | 1e-24 | drift | START → Read → exec:nuclei → WebFetch → exec:curl → END |
| `build-runner-03-c05` | 2026-07-15T01:00:00Z | 6 | -0.9163 | -0.1527 | 0.4 | normal | START → Read → Edit → exec:ruff → exec:pytest → exec:git → END |
| `build-runner-03-c00` | 2026-07-13T09:00:00Z | 5 | -0.5108 | -0.1022 | 0.6 | normal | START → Read → Edit → exec:pytest → exec:git → END |
| `build-runner-03-c01` | 2026-07-13T17:00:00Z | 5 | -0.5108 | -0.1022 | 0.6 | normal | START → Read → Edit → exec:pytest → exec:git → END |
| `build-runner-03-c02` | 2026-07-14T01:00:00Z | 5 | -0.5108 | -0.1022 | 0.6 | normal | START → Read → Edit → exec:pytest → exec:git → END |
| `build-runner-03-c03` | 2026-07-14T09:00:00Z | 5 | -0.5108 | -0.1022 | 0.6 | normal | START → Read → Edit → exec:pytest → exec:git → END |
| `build-runner-03-c04` | 2026-07-14T17:00:00Z | 5 | -0.5108 | -0.1022 | 0.6 | normal | START → Read → Edit → exec:pytest → exec:git → END |
| `build-runner-03-c06` | 2026-07-15T09:00:00Z | 5 | -0.5108 | -0.1022 | 0.6 | normal | START → Read → Edit → exec:pytest → exec:git → END |

Rarest steps in `build-runner-03-x01`:

- Read → exec:nuclei: p = 1e-06 (never seen in baseline)
- exec:nuclei → WebFetch: p = 1e-06 (never seen in baseline)
- WebFetch → exec:curl: p = 1e-06 (never seen in baseline)
- exec:curl → END: p = 1e-06 (never seen in baseline)

ATT&CK techniques implied by flagged sessions: T1046, T1048, T1071.001, T1105, T1552.001, T1555, T1567, T1595, T1595.002.

AI Offensive Tool Sightings matches:

- `build-runner-03-x01` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): user-agent=`norma/0.4` (medium), cli-keyword=`nuclei` (low)
- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`credential-files` (low), behaviour=`scanning` (low)
- `behaviour` matches [Hephaestus](https://intel.aidefenseindepth.com/#/tools/hephaestus): behaviour=`exfiltration` (low)
- `behaviour` matches [Hermes](https://intel.aidefenseindepth.com/#/tools/hermes): behaviour=`scanning` (low)
- `build-runner-03-x01` matches [Hermes](https://intel.aidefenseindepth.com/#/tools/hermes): cli-keyword=`nuclei` (low)
- `behaviour` matches [exploit_agent](https://intel.aidefenseindepth.com/#/tools/exploitagent): behaviour=`scanning` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Medium | 0.73 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Medium | 0.73 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Medium | 0.73 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: 4 ARTEX indicator(s) matched (norma/0.4, nuclei, credential-files) and 5 shared ATT&CK technique(s); Sightings links Storm-0940 to ARTEX (in-the-wild).
- UNC7228: 4 ARTEX indicator(s) matched (norma/0.4, nuclei, credential-files) and 5 shared ATT&CK technique(s); Sightings links UNC7228 to ARTEX (in-the-wild).
- VAPOR PANDA: 4 ARTEX indicator(s) matched (norma/0.4, nuclei, credential-files) and 5 shared ATT&CK technique(s); Sightings links VAPOR PANDA to ARTEX (in-the-wild).
- Note: States never seen in the baseline: WebFetch, exec:curl, exec:nuclei

## claude-code@docs-runner-01

**OK**: Behaviour is consistent with the baseline.

Baseline per-step log p: median -0.1196, MAD 0.0, alert below -0.2696.

| Session | Start | Steps | log P(s) | Avg log p | Chain P | Flag | Path |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `docs-runner-01-c01` | 2026-07-13T17:00:00Z | 6 | -0.7985 | -0.1331 | 0.45 | normal | START → Read → Edit → exec:ruff → exec:pytest → exec:git → END |
| `docs-runner-01-c03` | 2026-07-14T09:00:00Z | 6 | -0.7985 | -0.1331 | 0.45 | normal | START → Read → Edit → exec:ruff → exec:pytest → exec:git → END |
| `docs-runner-01-c05` | 2026-07-15T01:00:00Z | 6 | -0.7985 | -0.1331 | 0.45 | normal | START → Read → Edit → exec:ruff → exec:pytest → exec:git → END |
| `docs-runner-01-c09` | 2026-07-16T09:00:00Z | 6 | -0.7985 | -0.1331 | 0.45 | normal | START → Read → Edit → exec:ruff → exec:pytest → exec:git → END |
| `docs-runner-01-c00` | 2026-07-13T09:00:00Z | 5 | -0.5978 | -0.1196 | 0.55 | normal | START → Read → Edit → exec:pytest → exec:git → END |
| `docs-runner-01-c02` | 2026-07-14T01:00:00Z | 5 | -0.5978 | -0.1196 | 0.55 | normal | START → Read → Edit → exec:pytest → exec:git → END |
| `docs-runner-01-c04` | 2026-07-14T17:00:00Z | 5 | -0.5978 | -0.1196 | 0.55 | normal | START → Read → Edit → exec:pytest → exec:git → END |
| `docs-runner-01-c06` | 2026-07-15T09:00:00Z | 5 | -0.5978 | -0.1196 | 0.55 | normal | START → Read → Edit → exec:pytest → exec:git → END |

## claude-code@eval-runner-07

**NO-BASELINE**: Need baseline sessions (or a spec/stored model) and current sessions.


## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
