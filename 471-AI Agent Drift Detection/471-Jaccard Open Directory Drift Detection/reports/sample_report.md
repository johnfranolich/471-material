# Open Directory Jaccard Drift Report

Synthetic sample data. Matches are clustering leads (low-med confidence), not attribution.

| Directory | Host | Snapshots | Files | Verdict | Last J | Top match (Jw) |
| --- | --- | --- | --- | --- | --- | --- |
| od-101 | 203.0.113.10:8787 | 3 | 12 | `INVESTIGATE` | 0.69 | toolkit:artex-jump (0.69, Medium) |
| od-102 | 198.51.100.23:8000 | 1 | 9 | `NO-BASELINE` | - | toolkit:claude-deepseek (0.66, Medium) |
| od-103 | 203.0.113.77:8888 | 2 | 5 | `INVESTIGATE` | 0.25 | - |
| od-104 | 192.0.2.44:80 | 1 | 7 | `NO-BASELINE` | - | toolkit:artex-jump (0.22, no lead) |
| od-105 | 198.51.100.90:80 | 2 | 4 | `REBASELINE` | 0.00 | - |

## od-101 (203.0.113.10:8787)

### 2026-11-24 to 2026-12-01: `WATCH` (moderate)

J = 8/10 = 0.80, weighted Jw = 0.74, files 8 to 10.

New files:
- `prompts/exploit.md`: low (other). No rule matched
- `reports/summary.md`: low (other). No rule matched

### 2026-12-01 to 2026-12-08: `INVESTIGATE` (significant)

J = 9/13 = 0.69, weighted Jw = 0.70, files 10 to 12.

New files:
- `deepseek_proxy.py`: high (llm-proxy) T1090, T1588.007. Proxy shim that routes tooling to a hosted model, often with someone else's key
- `keys_valid.txt`: high (stolen-credentials) T1552.001, T1078.004. Key lists or key checkers, the core of LLMjacking
- `litellm_config.yaml`: high (llm-proxy) T1090, T1588.007. Proxy shim that routes tooling to a hosted model, often with someone else's key

Removed: `nuclei`


Closest toolkits and directories:

| Match | J | Jw | Containment | Shared rare files | Lead |
| --- | --- | --- | --- | --- | --- |
| [ARTEX jump server (synthetic profile)](https://hunt.io/malware-families/artex) | 0.64 | 0.69 | 0.82 | `agents.yaml`, `artex.yaml`, `artex_linux_amd64`, `prompts/exploit.md`, `prompts/recon.md`, `reports/summary.md`, `targets.txt` | Medium |
| Open directory od-102 (198.51.100.23:8000, 2026-12-08) | 0.10 | 0.13 | 0.22 | `deepseek_proxy.py`, `litellm_config.yaml` | none |
| Open directory od-104 (192.0.2.44:80, 2026-12-08) | 0.19 | 0.12 | 0.43 | `targets.txt` | none |

## od-102 (198.51.100.23:8000)

Single snapshot, so there is no baseline yet. Files rated on first sight:

- `deepseek_proxy.py`: high (llm-proxy) T1090, T1588.007
- `litellm_config.yaml`: high (llm-proxy) T1090, T1588.007
- `.claude/settings.json`: medium (hosted-llm) T1588.007
- `claude.md`: medium (hosted-llm) T1588.007
- `gov_targets.txt`: medium (target-list) T1595, T1589

Closest toolkits and directories:

| Match | J | Jw | Containment | Shared rare files | Lead |
| --- | --- | --- | --- | --- | --- |
| [Claude Code plus DeepSeek operator (synthetic profile)](https://hunt.io/blog/chinese-operators-claude-deepseek-government-intrusion) | 0.64 | 0.66 | 0.78 | `.claude/settings.json`, `claude.md`, `deepseek_proxy.py`, `exploit_notes.md`, `gov_targets.txt`, `litellm_config.yaml` | Medium |
| Open directory od-101 (203.0.113.10:8787, 2026-12-08) | 0.10 | 0.13 | 0.22 | `deepseek_proxy.py`, `litellm_config.yaml` | none |
| Open directory od-104 (192.0.2.44:80, 2026-12-08) | 0.07 | 0.02 | 0.14 | only common tools | none |

## od-103 (203.0.113.77:8888)

### 2026-12-01 to 2026-12-08: `INVESTIGATE` (significant)

J = 2/8 = 0.25, weighted Jw = 0.36, files 5 to 5.

Same file count (5) in both snapshots. A count-based alert would miss this change.

New files:
- `hexstrike_mcp.json`: high (offensive-mcp) T1059, T1588.007. Offensive MCP server config: an agent was given attack tools
- `mcp_servers.json`: high (offensive-mcp) T1059, T1588.007. Offensive MCP server config: an agent was given attack tools
- `run_agent.sh`: low (other). No rule matched

Removed: `linpeas.sh`, `masscan`, `nmap`


## od-104 (192.0.2.44:80)

Single snapshot, so there is no baseline yet. Files rated on first sight:

- `targets.txt`: medium (target-list) T1595, T1589

Closest toolkits and directories:

| Match | J | Jw | Containment | Shared rare files | Lead |
| --- | --- | --- | --- | --- | --- |
| [ARTEX jump server (synthetic profile)](https://hunt.io/malware-families/artex) | 0.39 | 0.22 | 0.71 | `targets.txt` | none |
| Open directory od-101 (203.0.113.10:8787, 2026-12-08) | 0.19 | 0.12 | 0.43 | `targets.txt` | none |
| Open directory od-102 (198.51.100.23:8000, 2026-12-08) | 0.07 | 0.02 | 0.14 | only common tools | none |

## od-105 (198.51.100.90:80)

### 2026-11-24 to 2026-12-08: `REBASELINE` (rebuilt)

J = 0/10 = 0.00, weighted Jw = 0.00, files 6 to 4.

No files in common: the server was wiped, re-let or handed to a new tenant. Start a new baseline and check whether the old kit moved elsewhere.

New files:
- `backup.sql`: medium (collected-data) T1005, T1560. Possible stolen data staged for exfiltration
- `index.html`: low (other). No rule matched
- `readme.txt`: low (other). No rule matched
- `wp-content.zip`: low (other). No rule matched

Removed: `mass_upload.py`, `php2shell.py`, `results.txt`, `shells/alfa.php`, `shells/wso.php`, `urls.txt`


Before the rebuild, the old kit matched:

| Match | J | Jw | Containment | Shared rare files | Lead |
| --- | --- | --- | --- | --- | --- |
| [PHP2Shell arsenal (synthetic profile)](https://hunt.io/blog/inside-the-php2shell-arsenal) | 0.75 | 0.75 | 1.00 | `mass_upload.py`, `php2shell.py`, `results.txt`, `shells/alfa.php`, `shells/wso.php`, `urls.txt` | Medium |

Reference toolkits are synthetic teaching profiles modelled on the linked public reports.
