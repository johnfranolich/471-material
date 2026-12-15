# PSI Tool-Usage Drift Report

Generated 2026-12-13T13:49:31Z by 471 PSI Drift Detection (python) 1.1.0. 390 events across 1 agent(s).

Formula: `PSI = sum_i (a_i - b_i) * ln(a_i / b_i)`. Bands: stable < 0.1, moderate 0.1 - 0.25, significant > 0.25.

| Agent | PSI | Band | Verdict | Baseline n | Current n | Sightings hits |
| --- | ---: | --- | --- | ---: | ---: | ---: |
| `m365-agent-slide11` | 0.4499 | significant | **INVESTIGATE** | 200 | 190 | 0 |

## m365-agent-slide11

**INVESTIGATE**: Significant PSI shift from one engine only; corroborate with sequence, permission, or cadence drift.

Window: `{"mode": "midpoint", "split": "2026-07-17T00:00:00Z"}`. Sources: events:slide11_weekly.csv.

| Tool | Baseline % | Current % | Delta pts | PSI term | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| `Graph API` | 10.0 | 36.8 | +26.8 | 0.3500 | seen |
| `SharePoint` | 42.5 | 27.4 | -15.1 | 0.0666 | seen |
| `Teams` | 29.0 | 22.1 | -6.9 | 0.0187 | seen |
| `Mail` | 18.5 | 13.7 | -4.8 | 0.0145 | seen |
| **Total** | | | | **0.4499** | |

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
