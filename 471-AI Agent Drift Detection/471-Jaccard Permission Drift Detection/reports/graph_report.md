# Jaccard Permission Drift Report

Generated 2026-12-13T13:38:21Z by 471 Jaccard Permission Drift Detection (python) 1.0.0. 166 events across 4 agent(s).

Formula: `J(A,B) = |A ∩ B| / |A ∪ B|; New = A \ B`. Significant when J < 0.5 or a new high-risk scope appears; moderate when J < 0.8 or any new scope appears.

| Agent | J | Verdict | Baseline scopes | Current scopes | New | High-risk new | Top possible actor |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `c4f0e2d9-6a17-4f3b-8e52-91d0b7a6c3f2` | 0.5000 | **ESCALATE** | 3 | 6 | 3 | 2 | Storm-0940 (High) |
| `7d3c1a52-0b4e-4c55-9d1e-3a7b2f6c8e01` | 0.6000 | **INVESTIGATE** | 3 | 5 | 2 | 1 | Storm-0940 (Low) |
| `2b9e7f14-5c3a-4d86-a0f1-6e8c2d4b9a73` | 1.0000 | **OK** | 2 | 2 | 0 | 0 | - |
| `506e08f9-6e9a-4da4-942b-a099a03644ae` | n/a | **NO-BASELINE** | 0 | 3 | 3 | 1 | Storm-0940 (Medium) |

## c4f0e2d9-6a17-4f3b-8e52-91d0b7a6c3f2

**ESCALATE**: Jaccard permission drift corroborated by AI Offensive Tool Sightings indicators on the same agent and window.

- Baseline B (3): `Files.Read`, `Sites.Read.All`, `User.Read`
- Current A (6): `Application.ReadWrite.All`, `Directory.Read.All`, `Files.Read`, `RoleManagement.ReadWrite.Directory`, `Sites.Read.All`, `User.Read`
- Shared A ∩ B: `Files.Read`, `Sites.Read.All`, `User.Read`
- Dropped B \ A: none

| New scope (A \ B) | Uses | Risk | ATT&CK | Why |
| --- | ---: | --- | --- | --- |
| `Application.ReadWrite.All` | 1 | high | T1098.003, T1098.001 | can grant itself roles, app credentials, or consent (privilege escalation / persistence) |
| `RoleManagement.ReadWrite.Directory` | 2 | high | T1098.003, T1098.001 | can grant itself roles, app credentials, or consent (privilege escalation / persistence) |
| `Directory.Read.All` | 6 | medium | T1087.004, T1069.003 | tenant directory discovery (slide 30: Directory.Read.All) |

AI Offensive Tool Sightings matches:

- `agent` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): user-agent=`artex-enrich/1.0` (high)
- `scope:Application.ReadWrite.All` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): user-agent=`artex-enrich/1.0` (high)
- `scope:Directory.Read.All` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): user-agent=`artex-enrich/1.0` (high)
- `scope:RoleManagement.ReadWrite.Directory` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): user-agent=`artex-enrich/1.0` (high)
- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`cloud-identity` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | High | 0.85 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | High | 0.85 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | High | 0.85 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: 2 ARTEX indicator(s) matched (artex-enrich/1.0, cloud-identity) and 3 shared ATT&CK technique(s); Sightings links Storm-0940 to ARTEX (in-the-wild).
- UNC7228: 2 ARTEX indicator(s) matched (artex-enrich/1.0, cloud-identity) and 3 shared ATT&CK technique(s); Sightings links UNC7228 to ARTEX (in-the-wild).
- VAPOR PANDA: 2 ARTEX indicator(s) matched (artex-enrich/1.0, cloud-identity) and 3 shared ATT&CK technique(s); Sightings links VAPOR PANDA to ARTEX (in-the-wild).

## 7d3c1a52-0b4e-4c55-9d1e-3a7b2f6c8e01

**INVESTIGATE**: Significant Jaccard permission drift from one engine only; corroborate with another engine before escalating.

- Baseline B (3): `File.Read`, `Mail.Read`, `User.Read`
- Current A (5): `Directory.Read.All`, `File.Read`, `File.ReadWrite.All`, `Mail.Read`, `User.Read`
- Shared A ∩ B: `File.Read`, `Mail.Read`, `User.Read`
- Dropped B \ A: none

| New scope (A \ B) | Uses | Risk | ATT&CK | Why |
| --- | ---: | --- | --- | --- |
| `File.ReadWrite.All` | 7 | high | T1530, T1098 | tenant-wide write access (slide 30: File.ReadWrite.All) |
| `Directory.Read.All` | 9 | medium | T1087.004, T1069.003 | tenant directory discovery (slide 30: Directory.Read.All) |

AI Offensive Tool Sightings matches:

- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`cloud-identity` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Low | 0.35 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Low | 0.35 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Low | 0.35 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: Low: only shared tradecraft (cloud-identity, T1069, T1087, T1098); no ARTEX-specific IOC was observed.
- UNC7228: Low: only shared tradecraft (cloud-identity, T1069, T1087, T1098); no ARTEX-specific IOC was observed.
- VAPOR PANDA: Low: only shared tradecraft (cloud-identity, T1069, T1087, T1098); no ARTEX-specific IOC was observed.

## 2b9e7f14-5c3a-4d86-a0f1-6e8c2d4b9a73

**OK**: Behaviour is consistent with the baseline.

- Baseline B (2): `Mail.Read`, `User.Read`
- Current A (2): `Mail.Read`, `User.Read`
- Shared A ∩ B: `Mail.Read`, `User.Read`
- Dropped B \ A: none

## 506e08f9-6e9a-4da4-942b-a099a03644ae

**NO-BASELINE**: Need exercised scopes in both the baseline and current windows.

- Baseline B (0): none
- Current A (3): `Directory.Read.All`, `Mail.Send`, `User.Read.All`
- Shared A ∩ B: none
- Dropped B \ A: none

| New scope (A \ B) | Uses | Risk | ATT&CK | Why |
| --- | ---: | --- | --- | --- |
| `Mail.Send` | 2 | high | T1114.002, T1534, T1564.008 | can read, alter, forward, or send mail as the user |
| `Directory.Read.All` | 4 | medium | T1087.004, T1069.003 | tenant directory discovery (slide 30: Directory.Read.All) |
| `User.Read.All` | 5 | medium | T1087.004, T1069.003 | tenant directory discovery (slide 30: Directory.Read.All) |

AI Offensive Tool Sightings matches:

- `agent` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): app-id=`506e08f9-6e9a-4da4-942b-a099a03644ae` (high)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Medium | 0.67 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Medium | 0.67 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Medium | 0.67 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: 1 ARTEX indicator(s) matched (506e08f9-6e9a-4da4-942b-a099a03644ae) and 3 shared ATT&CK technique(s); Sightings links Storm-0940 to ARTEX (in-the-wild).
- UNC7228: 1 ARTEX indicator(s) matched (506e08f9-6e9a-4da4-942b-a099a03644ae) and 3 shared ATT&CK technique(s); Sightings links UNC7228 to ARTEX (in-the-wild).
- VAPOR PANDA: 1 ARTEX indicator(s) matched (506e08f9-6e9a-4da4-942b-a099a03644ae) and 3 shared ATT&CK technique(s); Sightings links VAPOR PANDA to ARTEX (in-the-wild).
- Note: No baseline: every current scope is new. Treat a first-seen app or agent as its own lead.

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
