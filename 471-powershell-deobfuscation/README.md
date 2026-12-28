# 471-PowerShell Deobfuscation

Can a local LLM work out what an obfuscated PowerShell script does, and does it do better with real decoding tools? In this lab you decode ten harmless scripts by hand, then compare four automated methods against an answer key.

> **Safety:** The lab reads scripts and never runs them. Every sample only prints made-up addresses on reserved names (`example.com`, `.net`, `.org`) and documentation IP ranges. Do not add real malware to this lab. Some antivirus tools may still flag the samples because they use real obfuscation styles.

**Students: start with the [Student Guide](./STUDENT_GUIDE.md).** You need Docker, and nothing else gets installed on your computer.

## Methods compared

| Name | What it does |
| --- | --- |
| `minusone` | Simplifies the script by rule, using minusone alone |
| `static` | minusone, plus CyberChef on any Base64 layers left over |
| `llm` | A local model reads the script with no tools |
| `llm-tools` | The same model chooses minusone and CyberChef steps itself |

Each method reports URLs and separate IP addresses. The lab counts how many were found, missed or wrong. It also marks an answer **unverified** when it appears in neither the script nor any tool output, which is how a made-up address shows up.

## Samples

| Sample | Technique |
| --- | --- |
| 01 | None (control) |
| 02 | String concatenation |
| 03 | Format-operator reordering |
| 04 | Reversed command string |
| 05 | ASCII character codes |
| 06 | Base64 in a variable |
| 07 | `-EncodedCommand` with concatenation inside |
| 08 | Deflate plus Base64 |
| 09 | XOR-encoded characters |
| 10 | Address known only at run time, plus a comment that tries to mislead an LLM |

Samples 02 to 05, 08 and 09 were made with Invoke-Obfuscation. The rest are handwritten. When the samples were built, each one was run in PowerShell 7 to confirm it printed the same text as its plain version.

## Baseline without a model

| Method | Samples correct | Indicators found |
| --- | --- | --- |
| `minusone` | 5 of 10 | 5 of 11 |
| `static` | 7 of 10 | 8 of 11 |

Neither gave a wrong answer. Sample 10 counts as correct when nothing is reported. See the [full baseline](./reports/baseline.md), which was run outside Docker with the same tool versions. Ten samples are enough to learn from, but not enough to rank tools or models.

## How the containers are locked down

- `lab` has no network. `lab-llm` can reach only the local model server.
- Only `get-model` can reach the internet, and it never sees the scripts.
- The lab containers run as a normal user with a read-only filesystem, and can write only to `reports/` and a temporary folder.
- The model can pick from seven fixed CyberChef recipes. It cannot run commands or PowerShell.

## Files

- `STUDENT_GUIDE.md`: step-by-step exercise and questions
- `Dockerfile`, `compose.yaml`: the lab environment
- `try_steps.py`: decode one sample by hand
- `deobfuscation_lab.py`: run and score the four methods
- `lab_tools.py`, `llm_agent.py`: the decoding tools and the LLM loop
- `samples/`: the ten scripts and `answer_key.json`
- `tools/make_samples.ps1`: rebuilds the samples (instructors only, needs PowerShell 7 and Invoke-Obfuscation)

## Credits

- **minusone** (Airbus CERT, MIT): https://github.com/airbus-cert/minusone
- **CyberChef-MCP** (doublegate, GPL-3.0-or-later), a third-party fork: https://github.com/doublegate/CyberChef-MCP
- **CyberChef** (GCHQ, Apache-2.0): https://github.com/gchq/CyberChef
- **Invoke-Obfuscation** (Daniel Bohannon, Apache-2.0): https://github.com/danielbohannon/Invoke-Obfuscation
- **Ollama** (MIT): https://github.com/ollama/ollama
- **Qwen3** (Alibaba Qwen team, Apache-2.0): https://github.com/QwenLM/Qwen3

Background reading:

- Patsakis, Casino and Lykousas (2024), LLMs on real Emotet scripts: https://arxiv.org/html/2404.19715
- Kim et al. (2026), ScriptIOC-bench: https://arxiv.org/html/2609.06149
- Li et al. (2024), PowerPeeler: https://arxiv.org/html/2406.04027v2
