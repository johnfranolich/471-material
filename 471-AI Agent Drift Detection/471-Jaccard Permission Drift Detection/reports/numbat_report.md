# Jaccard Permission Drift Report

Generated 2026-12-13T13:38:22Z by 471 Jaccard Permission Drift Detection (python) 1.0.0. 346 events across 3 agent(s).

Formula: `J(A,B) = |A ∩ B| / |A ∪ B|; New = A \ B`. Significant when J < 0.5 or a new high-risk scope appears; moderate when J < 0.8 or any new scope appears.

| Agent | J | Verdict | Baseline scopes | Current scopes | New | High-risk new | Top possible actor |
| --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| `claude-code@dev-laptop-04` | 0.6667 | **ESCALATE** | 8 | 12 | 4 | 2 | Storm-0940 (Low) |
| `claude-code@eval-runner-07` | 0.2000 | **INVESTIGATE** | 3 | 3 | 2 | 0 | - |
| `claude-code@docs-laptop-02` | 1.0000 | **OK** | 8 | 8 | 0 | 0 | - |

## claude-code@dev-laptop-04

**ESCALATE**: Jaccard permission drift corroborated by AI Offensive Tool Sightings indicators on the same agent and window.

- Baseline B (8): `exec:pytest`, `mcp-server:github`, `mcp:create_pull_request`, `perm:Bash`, `perm:Edit`, `perm:Read`, `tool:Edit`, `tool:Read`
- Current A (12): `exec:pytest`, `mcp-server:github`, `mcp-server:hexstrike-ai`, `mcp:create_pull_request`, `mcp:nmap_scan`, `perm:Bash`, `perm:Edit`, `perm:Read`, `perm:WebFetch`, `tool:Edit`, `tool:Read`, `tool:WebFetch`
- Shared A ∩ B: `exec:pytest`, `mcp-server:github`, `mcp:create_pull_request`, `perm:Bash`, `perm:Edit`, `perm:Read`, `tool:Edit`, `tool:Read`
- Dropped B \ A: none

| New scope (A \ B) | Uses | Risk | ATT&CK | Why |
| --- | ---: | --- | --- | --- |
| `mcp-server:hexstrike-ai` | 2 | high | T1588.002, T1595 | offensive-security MCP server or tool |
| `mcp:nmap_scan` | 1 | high | T1588.002, T1595 | offensive-security MCP server or tool |
| `perm:WebFetch` | 1 | medium | T1071.001 | agent approved for outbound web access |
| `tool:WebFetch` | 1 | low | - | no risk rule matched |

AI Offensive Tool Sightings matches:

- `agent` matches [HexStrike AI](https://intel.aidefenseindepth.com/#/tools/hexstrike): tool-name=`HexStrike AI` (medium), user-agent=`HexStrike-HTTP-Framework/1.0` (high)
- `scope:tool:WebFetch` matches [HexStrike AI](https://intel.aidefenseindepth.com/#/tools/hexstrike): user-agent=`HexStrike-HTTP-Framework/1.0` (high)
- `scope:mcp-server:hexstrike-ai` matches [HexStrike AI](https://intel.aidefenseindepth.com/#/tools/hexstrike): tool-name=`HexStrike AI` (medium)
- `behaviour` matches [ARTEX](https://intel.aidefenseindepth.com/#/tools/artex): behaviour=`scanning` (low)
- `behaviour` matches [Hermes](https://intel.aidefenseindepth.com/#/tools/hermes): behaviour=`scanning` (low)
- `behaviour` matches [exploit_agent](https://intel.aidefenseindepth.com/#/tools/exploitagent): behaviour=`scanning` (low)

Possible threat actors using AI agents (AI Offensive Tool Sightings; leads, not attribution):

| Rank | Actor | Tool | Confidence | Score | Reporting |
| ---: | --- | --- | --- | ---: | --- |
| 1 | Storm-0940 | ARTEX | Low | 0.28 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) |
| 2 | UNC7228 | ARTEX | Low | 0.28 | [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) |
| 3 | VAPOR PANDA | ARTEX | Low | 0.28 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) |

- Storm-0940: Low: only shared tradecraft (scanning, T1588, T1595); no ARTEX-specific IOC was observed.
- UNC7228: Low: only shared tradecraft (scanning, T1588, T1595); no ARTEX-specific IOC was observed.
- VAPOR PANDA: Low: only shared tradecraft (scanning, T1588, T1595); no ARTEX-specific IOC was observed.
- Note: Strong HexStrike AI indicator, but Sightings links no intrusion set to HexStrike AI: report the tool, not an actor. Any actor rows come from shared tradecraft only.

## claude-code@eval-runner-07

**INVESTIGATE**: Significant Jaccard permission drift from one engine only; corroborate with another engine before escalating.

- Baseline B (3): `mcp-server:evals-db`, `mcp:describe_table`, `mcp:list_tables`
- Current A (3): `mcp:fetch`, `mcp:list_tables`, `mcp:query_db`
- Shared A ∩ B: `mcp:list_tables`
- Dropped B \ A: `mcp-server:evals-db`, `mcp:describe_table`

| New scope (A \ B) | Uses | Risk | ATT&CK | Why |
| --- | ---: | --- | --- | --- |
| `mcp:fetch` | 8 | medium | - | new MCP server or tool: confirm it was approved |
| `mcp:query_db` | 12 | medium | - | new MCP server or tool: confirm it was approved |
- Note: Same scope count (3) in both windows, but the identities changed: a count-based alert would miss this (slide 31).

## claude-code@docs-laptop-02

**OK**: Behaviour is consistent with the baseline.

- Baseline B (8): `exec:pytest`, `mcp-server:github`, `mcp:create_pull_request`, `perm:Bash`, `perm:Edit`, `perm:Read`, `tool:Edit`, `tool:Read`
- Current A (8): `exec:pytest`, `mcp-server:github`, `mcp:create_pull_request`, `perm:Bash`, `perm:Edit`, `perm:Read`, `tool:Edit`, `tool:Read`
- Shared A ∩ B: `exec:pytest`, `mcp-server:github`, `mcp:create_pull_request`, `perm:Bash`, `perm:Edit`, `perm:Read`, `tool:Edit`, `tool:Read`
- Dropped B \ A: none

## Credits

- [Agent UEBA: Applying Data Science to AI Security (Thomas Prigg, Antisyphon Training)](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf)
- [Numbat by Perplexity AI](https://github.com/perplexityai/numbat)
- [MCPRecon by BiTLab (Baggili Truth Lab, DFRWS USA 2026)](https://github.com/BiTLab-BaggiliTruthLab/MCPRecon)
- [AI Offensive Tool Sightings](https://intel.aidefenseindepth.com/#/)
