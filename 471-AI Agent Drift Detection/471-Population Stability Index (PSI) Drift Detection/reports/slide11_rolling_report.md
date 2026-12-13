# PSI Tool-Usage Drift Report

Generated 2026-12-13T10:10:15Z by 471 PSI Drift Detection (python) 1.0.0. 390 events across 1 agent(s).

Formula: `PSI = sum_i (a_i - b_i) * ln(a_i / b_i)`. Bands: stable < 0.1, moderate 0.1 - 0.25, significant > 0.25.

| Agent | PSI | Band | Verdict | Baseline n | Current n | Sightings hits |
| --- | ---: | --- | --- | ---: | ---: | ---: |
| `m365-agent-slide11` | 0.5046 | significant | **INVESTIGATE** | 100 | 290 | 0 |

## m365-agent-slide11

**INVESTIGATE**: Significant PSI shift from one engine only; corroborate with sequence, permission, or cadence drift.

Window: `{"mode": "split", "split": "2026-07-13T00:00:00Z"}`. Sources: events:slide11_weekly.csv.

| Tool | Baseline % | Current % | Delta pts | PSI term | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| `Graph API` | 5.0 | 29.3 | +24.3 | 0.4299 | seen |
| `SharePoint` | 45.0 | 31.7 | -13.3 | 0.0464 | seen |
| `Mail` | 20.0 | 14.8 | -5.2 | 0.0155 | seen |
| `Teams` | 30.0 | 24.1 | -5.9 | 0.0127 | seen |
| **Total** | | | | **0.5046** | |

| Period | Events | PSI | Band |
| --- | ---: | ---: | --- |
| 2026-W28 | 100 | 0.0000 | stable |
| 2026-W29 | 100 | 0.1220 | moderate |
| 2026-W30 | 100 | 0.1338 | moderate |
| 2026-W31 | 90 | 0.1000 | moderate |

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
