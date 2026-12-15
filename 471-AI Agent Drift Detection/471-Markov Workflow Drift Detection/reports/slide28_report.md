# Markov Workflow Drift Report

Generated 2026-12-13T13:47:15Z by 471 Markov Workflow Drift Detection (python) 1.0.0. 9 events across 1 agent(s).

Formula: `log P(s) = sum_t log P(x_t | x_{t-1})`. Smoothing 1e-06; rare step p < 0.01; threshold median - 3 x 1.4826 x MAD of baseline per-step log-likelihood.

| Agent | Verdict | Model | Baseline sessions | Current sessions | Flagged | Worst avg log p | Top possible actor |
| --- | --- | --- | ---: | ---: | ---: | ---: | --- |
| `slide28-agent` | **INVESTIGATE** | spec | 0 | 2 | 1 | -2.2639 | - |

## slide28-agent

**INVESTIGATE**: Significant Markov workflow drift from one engine only; corroborate with another engine before escalating.


| Session | Start | Steps | log P(s) | Avg log p | Chain P | Flag | Path |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| `wrong-order` | 2026-07-15T10:00:00Z | 3 | -6.7916 | -2.2639 | 0.00112 | drift | Auth → Query → Read → Send |
| `expected` | 2026-07-15T09:00:00Z | 4 | -1.0621 | -0.2655 | 0.346 | normal | Auth → Query → Read → Write → Send |

Rarest steps in `wrong-order`:

- Read → Send: p = 0.002

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
