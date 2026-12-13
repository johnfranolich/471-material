# trendwatch

A daily security watch over the [Trendshift](https://trendshift.io) trending GitHub list, in Python (`trendwatch.py`) and PowerShell (`trendwatch.ps1`). Both produce the same Markdown report.

For each trending repo it:

1. Tags it if it looks security-relevant (pentest, C2, exploit, offensive AI frameworks, AI harnesses seen on attacker hosts, RF/wireless and so on).
2. Runs static warning-sign checks through the GitHub API. Nothing is cloned, installed or executed.
3. Sorts it into **Suspicious**, **Worth watching** or **Other trending**.

## Warning-sign checks

| Check | Weight |
|---|---|
| Obfuscated build config (`postcss`/`tailwind`/`vite`/`next`... config with `eval`, `Function()`, base64, very long lines, or code hidden after long whitespace) | 4 |
| `.vscode/tasks.json` with `"runOn": "folderOpen"` (4 if it also downloads or runs a shell) | 3–4 |
| npm `preinstall`/`install`/`postinstall` that downloads or executes | 3 |
| README offering a password-protected zip/rar/7z | 3 |
| Owner account under 30 days old | 2 |
| Star burst (over 300 stars/day on a repo under 30 days old, owner under 20 followers) | 2 |
| `setup.py` running code at install | 2 |
| Script files inside `.vscode/` | 2 |
| Near-empty repo pointing at a release download | 2 |
| Committed executables or scripts near the top level | 1–2 |
| Plain npm install hook | 1 |
| Trending fork | 1 |

A score of 3 or more counts as Suspicious (change it with `--threshold` / `-Threshold`). The config and VS Code checks target loaders such as PolinRider. Tested against three known PolinRider-infected repos, they scored 12, 6 and 4. A clean result is not proof that a repo is safe.

## Usage

Python 3.8+, standard library only:

```bash
export GITHUB_TOKEN=ghp_...          # optional; read-only token, public repos
python3 trendwatch.py                                    # daily list to stdout
python3 trendwatch.py --range weekly -o weekly.md --json weekly.json
python3 trendwatch.py --state seen.json -o today.md      # mark repos new since last run
python3 trendwatch.py --repo owner/name --repo owner/other   # check specific repos
python3 trendwatch.py --use-gh                           # use the authenticated gh CLI
```

PowerShell 5.1 or 7+:

```powershell
$env:GITHUB_TOKEN = 'ghp_...'        # optional
.\trendwatch.ps1
.\trendwatch.ps1 -Range weekly -Output weekly.md -Json weekly.json
.\trendwatch.ps1 -State seen.json -Output today.md
.\trendwatch.ps1 -Repo owner/name,owner/other
.\trendwatch.ps1 -UseGh
```

| Option (py / ps1) | Purpose |
|---|---|
| `--range` / `-Range` | `daily`, `weekly` or `monthly` |
| `-o` / `-Output` | Write the Markdown report to a file |
| `--json` / `-Json` | Write full results, including every finding, as JSON |
| `--state` / `-State` | Remember seen repos and mark new ones **NEW** |
| `--threshold` / `-Threshold` | Score that counts as Suspicious (default 3) |
| `--max-files` / `-MaxFiles` | Max files read per repo (default 12) |
| `--limit` / `-Limit` | Only check the first N repos |
| `--security-only` / `-SecurityOnly` | Run file checks only on security-tagged repos |
| `--repo` / `-Repo` | Check given repos instead of the trending list |
| `--use-gh` / `-UseGh` | Make API calls through `gh api` |

The exit code is `1` if anything is Suspicious and `0` otherwise, which is handy for schedulers and CI.

**Rate limits:** A full daily run uses about 75 GitHub API calls (3 per repo). Without a token GitHub allows 60 per hour, so set `GITHUB_TOKEN` or use `--use-gh`. If the limit runs out mid-run, the report still writes and lists the unchecked repos.

## Scheduling

Linux/macOS cron, daily at 07:00:

```cron
0 7 * * * cd ~/trendwatch && GITHUB_TOKEN=... python3 trendwatch.py --state seen.json -o reports/$(date +\%F).md
```

Windows Task Scheduler:

```powershell
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\trendwatch\trendwatch.ps1 -State C:\trendwatch\seen.json -Output C:\trendwatch\today.md' -WorkingDirectory 'C:\trendwatch'
Register-ScheduledTask -TaskName 'trendwatch' -Action $a -Trigger (New-ScheduledTaskTrigger -Daily -At 7am)
```

## Credits

- Trending data: [Trendshift](https://trendshift.io). The scripts read the schema.org `ItemList` embedded in its public pages.
- Repo metadata and files: the [GitHub REST API](https://docs.github.com/en/rest).
- The harness list behind the "AI harness (seen on attacker hosts)" tag comes from Ryan Murphy and Matthew O'Leary, ["AI attackers have an OPSEC problem"](https://blog.ry4n.org/ai-attackers-have-an-opsec-problem-c31463bb8895).
- The PolinRider test samples were identified by [OpenSourceMalware](https://opensourcemalware.com/).
