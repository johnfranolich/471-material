# PSI Tool-Usage Drift Report

Generated 2026-12-13T13:49:31Z by 471 PSI Drift Detection (python) 1.1.0. 604 events across 3 agent(s).

Formula: `PSI = sum_i (a_i - b_i) * ln(a_i / b_i)`. Bands: stable < 0.1, moderate 0.1 - 0.25, significant > 0.25.

| Agent | PSI | Band | Verdict | Baseline n | Current n | Sightings hits |
| --- | ---: | --- | --- | ---: | ---: | ---: |
| `claude-code@eval-runner-07` | 5.3812 | significant | **ESCALATE** | 100 | 104 | 5 |
| `copilot@finance-agent-01` | 0.8404 | significant | **INVESTIGATE** | 100 | 100 | 0 |
| `copilot@hr-agent-02` | 0.0020 | stable | **OK** | 100 | 100 | 0 |

## claude-code@eval-runner-07

**ESCALATE**: PSI shift corroborated by AI Offensive Tool Sightings indicators on the same agent and window.

Window: `{"mode": "split", "split": "2026-07-13T00:00:00Z"}`. Sources: mcprecon, numbat.

| Tool | Baseline % | Current % | Delta pts | PSI term | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| `exec:nuclei` | 0.0 | 14.4 | +14.4 | 1.0484 | new |
| `mcp:query_db` | 0.0 | 11.5 | +11.5 | 0.8129 | new |
| `WebFetch` | 0.0 | 9.6 | +9.6 | 0.6597 | new |
| `exec:httpx` | 0.0 | 9.6 | +9.6 | 0.6597 | new |
| `exec:sqlmap` | 0.0 | 9.6 | +9.6 | 0.6597 | new |
| `mcp:fetch` | 0.0 | 7.7 | +7.7 | 0.5105 | new |
| `exec:python` | 40.0 | 9.6 | -30.4 | 0.4331 | seen |
| `mcp:list_tables` | 0.0 | 3.9 | +3.9 | 0.2283 | new |
| `Edit` | 20.0 | 4.8 | -15.2 | 0.2166 | seen |
| `Read` | 30.0 | 14.4 | -15.6 | 0.1141 | seen |
| `exec:git` | 10.0 | 4.8 | -5.2 | 0.0380 | seen |
| **Total** | | | | **5.3812** | |

| Period | Events | PSI | Band |
| --- | ---: | ---: | --- |
| 2026-W28 | 100 | 0.0000 | stable |
| 2026-W29 | 104 | 5.3812 | significant |

AI Offensive Tool Sightings matches:

- `WebFetch` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): user-agent=`norma/0.4` (medium)
- `exec:httpx` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): cli-keyword=`httpx` (low)
- `exec:nuclei` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): cli-keyword=`nuclei` (low)
- `exec:sqlmap` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): cli-keyword=`sqlmap` (low)
- `exec:nuclei` matches [Hermes](https://intel.aidefenseindepth.com/#/tools/hermes): cli-keyword=`nuclei` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Medium | 0.70 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Medium | 0.70 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Medium | 0.70 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: 4 ARTEX indicator(s) matched (norma/0.4, httpx, nuclei) and 2 shared ATT&CK technique(s); Sightings links Storm-0940 to ARTEX (in-the-wild).
- UNC7228: 4 ARTEX indicator(s) matched (norma/0.4, httpx, nuclei) and 2 shared ATT&CK technique(s); Sightings links UNC7228 to ARTEX (in-the-wild).
- VAPOR PANDA: 4 ARTEX indicator(s) matched (norma/0.4, httpx, nuclei) and 2 shared ATT&CK technique(s); Sightings links VAPOR PANDA to ARTEX (in-the-wild).
- Note: New tools absent from baseline: exec:nuclei, mcp:query_db, WebFetch, exec:httpx, exec:sqlmap, mcp:fetch, mcp:list_tables

## copilot@finance-agent-01

**INVESTIGATE**: Significant PSI shift from one engine only; corroborate with sequence, permission, or cadence drift.

Window: `{"mode": "split", "split": "2026-07-13T00:00:00Z"}`. Sources: numbat.

| Tool | Baseline % | Current % | Delta pts | PSI term | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| `Graph API` | 20.0 | 62.0 | +42.0 | 0.4752 | seen |
| `Teams` | 21.0 | 7.0 | -14.0 | 0.1538 | seen |
| `SharePoint` | 22.0 | 8.0 | -14.0 | 0.1416 | seen |
| `Files` | 18.0 | 10.0 | -8.0 | 0.0470 | seen |
| `Email` | 19.0 | 13.0 | -6.0 | 0.0228 | seen |
| **Total** | | | | **0.8404** | |

| Period | Events | PSI | Band |
| --- | ---: | ---: | --- |
| 2026-W28 | 100 | 0.0000 | stable |
| 2026-W29 | 100 | 0.8404 | significant |

## copilot@hr-agent-02

**OK**: Tool mix is consistent with the baseline.

Window: `{"mode": "split", "split": "2026-07-13T00:00:00Z"}`. Sources: numbat.

| Tool | Baseline % | Current % | Delta pts | PSI term | Status |
| --- | ---: | ---: | ---: | ---: | --- |
| `Graph API` | 20.0 | 19.0 | -1.0 | 0.0005 | seen |
| `Email` | 19.0 | 20.0 | +1.0 | 0.0005 | seen |
| `SharePoint` | 22.0 | 21.0 | -1.0 | 0.0005 | seen |
| `Teams` | 21.0 | 22.0 | +1.0 | 0.0005 | seen |
| `Files` | 18.0 | 18.0 | +0.0 | 0.0000 | seen |
| **Total** | | | | **0.0020** | |

| Period | Events | PSI | Band |
| --- | ---: | ---: | --- |
| 2026-W28 | 100 | 0.0000 | stable |
| 2026-W29 | 100 | 0.0020 | stable |

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
