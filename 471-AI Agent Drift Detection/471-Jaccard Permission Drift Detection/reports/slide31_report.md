# Jaccard Permission Drift Report

Generated 2026-12-13T13:38:21Z by 471 Jaccard Permission Drift Detection (python) 1.0.0. 216 events across 2 agent(s).

Formula: `J(A,B) = |A ∩ B| / |A ∪ B|; New = A \ B`. Significant when J < 0.5 or a new high-risk scope appears; moderate when J < 0.8 or any new scope appears.

| Agent | J | Verdict | Baseline scopes | Current scopes | New | High-risk new | Top possible actor |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `copilot-panel` | 0.3333 | **INVESTIGATE** | 4 | 4 | 2 | 1 | Storm-0940 (Low) |
| `copilot-venn` | 0.5000 | **INVESTIGATE** | 4 | 5 | 2 | 1 | Storm-0940 (Low) |

## copilot-panel

**INVESTIGATE**: Significant Jaccard permission drift from one engine only; corroborate with another engine before escalating.

- Baseline B (4): `Calendars.Read`, `File.Read`, `Mail.Read`, `User.Read`
- Current A (4): `Directory.Read`, `File.Read`, `Mail.ReadWrite`, `User.Read`
- Shared A ∩ B: `File.Read`, `User.Read`
- Dropped B \ A: `Calendars.Read`, `Mail.Read`

| New scope (A \ B) | Uses | Risk | ATT&CK | Why |
| --- | ---: | --- | --- | --- |
| `Mail.ReadWrite` | 12 | high | T1114.002, T1534, T1564.008 | can read, alter, forward, or send mail as the user |
| `Directory.Read` | 17 | medium | T1087.004, T1069.003 | tenant directory discovery (slide 30: Directory.Read.All) |

AI Offensive Tool Sightings matches:

- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`cloud-identity` (low)
- `behaviour` matches [Hephaestus](https://intel.aidefenseindepth.com/#/tools/hephaestus): behaviour=`exfiltration` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Low | 0.27 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Low | 0.27 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Low | 0.27 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: Low: only shared tradecraft (cloud-identity, T1069, T1087, T1114); no ARTEX-specific IOC was observed.
- UNC7228: Low: only shared tradecraft (cloud-identity, T1069, T1087, T1114); no ARTEX-specific IOC was observed.
- VAPOR PANDA: Low: only shared tradecraft (cloud-identity, T1069, T1087, T1114); no ARTEX-specific IOC was observed.
- Note: Same scope count (4) in both windows, but the identities changed: a count-based alert would miss this (slide 31).

## copilot-venn

**INVESTIGATE**: Significant Jaccard permission drift from one engine only; corroborate with another engine before escalating.

- Baseline B (4): `Calendars.Read`, `File.Read`, `Mail.Read`, `User.Read`
- Current A (5): `Calendars.Read`, `Directory.Read`, `File.Read`, `Mail.ReadWrite`, `User.Read`
- Shared A ∩ B: `Calendars.Read`, `File.Read`, `User.Read`
- Dropped B \ A: `Mail.Read`

| New scope (A \ B) | Uses | Risk | ATT&CK | Why |
| --- | ---: | --- | --- | --- |
| `Mail.ReadWrite` | 11 | high | T1114.002, T1534, T1564.008 | can read, alter, forward, or send mail as the user |
| `Directory.Read` | 13 | medium | T1087.004, T1069.003 | tenant directory discovery (slide 30: Directory.Read.All) |

AI Offensive Tool Sightings matches:

- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`cloud-identity` (low)
- `behaviour` matches [Hephaestus](https://intel.aidefenseindepth.com/#/tools/hephaestus): behaviour=`exfiltration` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Low | 0.27 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Low | 0.27 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Low | 0.27 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: Low: only shared tradecraft (cloud-identity, T1069, T1087, T1114); no ARTEX-specific IOC was observed.
- UNC7228: Low: only shared tradecraft (cloud-identity, T1069, T1087, T1114); no ARTEX-specific IOC was observed.
- VAPOR PANDA: Low: only shared tradecraft (cloud-identity, T1069, T1087, T1114); no ARTEX-specific IOC was observed.

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
