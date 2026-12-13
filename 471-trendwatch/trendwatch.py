#!/usr/bin/env python3
"""
trendwatch.py - Daily security watch over Trendshift trending GitHub repos.

Pulls the Trendshift trending list (daily, weekly or monthly), tags repos that
look security-relevant, and runs static warning-sign checks against every repo
using the GitHub API. Nothing is cloned, installed or executed: files are read
as text through the API and raw.githubusercontent.com.

Report sections:
  1. Suspicious     - repos that tripped warning-sign checks (score >= threshold)
  2. Worth watching - security-relevant repos with no warning signs
  3. Other trending - everything else, one line each

Data sources:
  - Trendshift (https://trendshift.io) trending lists, read from the page's
    embedded schema.org ItemList. Credit: Trendshift.
  - GitHub REST API.

Usage:
  python3 trendwatch.py                       # daily list, Markdown to stdout
  python3 trendwatch.py --range weekly -o report.md --json report.json
  python3 trendwatch.py --state seen.json     # mark repos new since last run

Set GITHUB_TOKEN (any read-only token) to avoid the 60 requests/hour
unauthenticated limit. A full run uses roughly 3 API calls per repo.

Python 3.8+, standard library only.
"""

import argparse
import base64
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "trendwatch/1.0 (+security research)"
TRENDSHIFT = {
    "daily": "https://trendshift.io/",
    "weekly": "https://trendshift.io/weekly",
    "monthly": "https://trendshift.io/monthly",
}

# --------------------------------------------------------------------------
# Security relevance keywords: (regex, tag). Matched against
# name + description + GitHub topics, case-insensitive.
# --------------------------------------------------------------------------
KEYWORDS = [
    (r"pen ?test|penetration", "pentest"),
    (r"red[ -]?team|offensive|adversary emulation", "red team"),
    (r"\bexploit|\bpoc\b|\bcve-\d{4}", "exploit"),
    (r"\bc2\b|command[ -]and[ -]control|\bbeacon\b|\bimplant\b|sliver|cobalt ?strike|havoc|mythic", "C2"),
    (r"malware|stealer|keylogger|\brat\b|rootkit|ransomware|shellcode loader|dropper", "malware"),
    (r"phish", "phishing"),
    (r"\brecon\b|reconnaissance|osint|subdomain|asset discovery", "recon"),
    (r"vulnerab|\bvuln\b|scanner|nuclei|fuzz", "vuln scanning"),
    (r"\bedr\b|antivirus|\bav\b evasion|evasion|bypass|obfuscat", "evasion"),
    (r"privilege escalation|privesc|kerberos|active directory|bloodhound|mimikatz|credential", "AD / creds"),
    (r"tunnel|\bsocks\b|reverse proxy|\bfrp\b|chisel|ligolo|pivot", "tunnelling"),
    (r"jailbreak|prompt injection|abliterat|uncensored|guardrail", "AI misuse"),
    (r"\bartex\b|pentagi|\bcairn\b|\bstrix\b|hexstrike|cyberstrike|red-run|pentestcode", "offensive AI"),
    (r"deepseek[ -]harness|\bdsh\b|hermes[ -]agent|opencode|claude[ -]code|\bcodex\b|gemini[ -]cli|antigravity|\baider\b", "AI harness (seen on attacker hosts)"),
    (r"coding[ -]agents?|agent[ -]harness|agent[ -]skills?|\bmcp\b", "agent tooling"),
    (r"forensic|dfir|incident response|threat[ -](intel|hunt)|\bsiem\b|sigma rule|\byara\b|detection (rule|engineering)", "defense"),
    (r"honeypot|deception", "deception"),
    (r"bluetooth|\bble\b|remote ?id|drone|\bsdr\b|wi-?fi|deauth|rfid|nfc|flipper", "RF / wireless"),
    (r"reverse engineer|disassembl|decompil|\bctf\b", "RE / CTF"),
    (r"security|infosec|cyber|hacking|\bhack", "security"),
]
KEYWORDS = [(re.compile(p, re.I), t) for p, t in KEYWORDS]

# --------------------------------------------------------------------------
# Warning-sign checks. Each finding: (weight, label, detail).
# --------------------------------------------------------------------------
DANGEROUS_CMD = re.compile(
    r"curl\s|wget\s|Invoke-WebRequest|iwr\s|powershell|node\s+-e|python\s+-c|"
    r"base64\s+-d|\|\s*(ba)?sh\b|https?://|eval\(|bash\s+-c", re.I)
OBFUSCATION = [
    (re.compile(r"\beval\s*\("), "eval("),
    (re.compile(r"\bnew\s+Function\s*\(|\bFunction\s*\(\s*['\"]"), "Function()"),
    (re.compile(r"String\.fromCharCode\s*\("), "String.fromCharCode"),
    (re.compile(r"\batob\s*\(|Buffer\.from\([^)]{0,200}['\"]base64['\"]"), "base64 decode"),
    (re.compile(r"(\\x[0-9a-fA-F]{2}){20,}"), "hex-escaped string"),
    (re.compile(r"_0x[0-9a-f]{4,}"), "obfuscator.io identifiers"),
    (re.compile(r"child_process|require\(['\"]https?['\"]\)"), "process/network in config"),
]
CONFIG_JS = re.compile(
    r"(^|/)(postcss|tailwind|vite|webpack|next|babel|eslint|jest|rollup|"
    r"svelte|nuxt|astro|metro|tsup|vitest)\.config\.(c|m)?(j|t)s$|"
    r"(^|/)\.eslintrc\.(c)?js$", re.I)
BINARY_EXT = re.compile(r"\.(exe|dll|scr|msi|bat|cmd|ps1|vbs|hta|jar|lnk)$", re.I)
ARCHIVE_LURE = re.compile(
    r"(password|pass|pwd)\s*[:=]\s*\S+.{0,200}\.(zip|rar|7z)|"
    r"\.(zip|rar|7z).{0,200}(password|pass|pwd)\s*[:=]", re.I | re.S)
SETUP_PY_BAD = re.compile(
    r"cmdclass|os\.system|subprocess|urllib\.request|requests\.get|"
    r"exec\(|eval\(|base64\.b64decode|socket\.", re.I)


def log(msg):
    print(msg, file=sys.stderr)


class RateLimited(Exception):
    pass


class Http:
    def __init__(self, token=None, delay=0.0, use_gh=False):
        self.token = token
        self.delay = delay
        self.use_gh = use_gh
        self.api_calls = 0

    def get(self, url, accept=None, api=False):
        headers = {"User-Agent": UA}
        if accept:
            headers["Accept"] = accept
        if api and self.token:
            headers["Authorization"] = "Bearer " + self.token
        req = urllib.request.Request(url, headers=headers)
        if api:
            self.api_calls += 1
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    data = r.read()
                if self.delay:
                    time.sleep(self.delay)
                return data
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                if e.code == 401 and api and self.token:
                    log("  ! GITHUB_TOKEN rejected (401); continuing unauthenticated")
                    self.token = None
                    del req.headers["Authorization"]
                    continue
                if e.code in (403, 429) and api:
                    reset = e.headers.get("X-RateLimit-Reset")
                    remaining = e.headers.get("X-RateLimit-Remaining")
                    if remaining == "0":
                        raise RateLimited(
                            "GitHub API rate limit reached; set GITHUB_TOKEN or use --use-gh"
                            + (f" (resets {dt.datetime.fromtimestamp(int(reset))})" if reset else ""))
                if attempt == 2:
                    log(f"  ! HTTP {e.code} for {url}")
                    return None
            except (urllib.error.URLError, TimeoutError) as e:
                if attempt == 2:
                    log(f"  ! {e} for {url}")
                    return None
            time.sleep(2 * (attempt + 1))
        return None

    def json(self, url):
        if self.use_gh:
            return self._gh(url)
        data = self.get(url, accept="application/vnd.github+json", api=True)
        return json.loads(data) if data else None

    def _gh(self, url):
        """Call the GitHub API through an authenticated `gh` CLI."""
        path = url.replace("https://api.github.com/", "")
        self.api_calls += 1
        p = subprocess.run(["gh", "api", path], capture_output=True, text=True)
        if p.returncode == 0:
            return json.loads(p.stdout) if p.stdout.strip() else None
        err = (p.stderr or "") + (p.stdout or "")
        if "rate limit" in err.lower():
            raise RateLimited("GitHub API rate limit reached (gh)")
        if "404" in err or "Not Found" in err:
            return None
        log(f"  ! gh api {path}: {err.strip()[:200]}")
        return None


# --------------------------------------------------------------------------
# Trendshift
# --------------------------------------------------------------------------
def fetch_trending(http, range_name):
    html = http.get(TRENDSHIFT[range_name], accept="text/html")
    if not html:
        raise SystemExit("Could not load Trendshift.")
    html = html.decode("utf-8", "replace")
    for block in re.findall(
            r'<script[^>]*type="application/ld\+json"[^>]*>(.*?)</script>', html, re.S):
        try:
            data = json.loads(block)
        except json.JSONDecodeError:
            continue
        for d in data if isinstance(data, list) else [data]:
            if isinstance(d, dict) and d.get("@type") == "ItemList":
                repos = []
                for el in d.get("itemListElement", []):
                    item = el.get("item", {})
                    m = re.match(r"https://github\.com/([^/]+/[^/#?]+)",
                                 item.get("codeRepository") or item.get("url") or "")
                    if not m:
                        continue
                    repos.append({
                        "position": el.get("position"),
                        "full_name": m.group(1),
                        "trendshift_url": el.get("url"),
                        "description": item.get("description") or "",
                        "language": item.get("programmingLanguage") or "",
                    })
                if repos:
                    return repos
    raise SystemExit("Trendshift page layout changed: no ItemList found.")


# --------------------------------------------------------------------------
# GitHub checks
# --------------------------------------------------------------------------
def days_since(iso):
    if not iso:
        return None
    t = dt.datetime.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    return max((dt.datetime.now(dt.timezone.utc) - t).total_seconds() / 86400, 0.01)


def raw_file(http, full_name, branch, path, max_bytes=400_000):
    url = "https://raw.githubusercontent.com/{}/{}/{}".format(
        full_name, urllib.parse.quote(branch), urllib.parse.quote(path))
    data = http.get(url)
    if data is None:
        return None
    return data[:max_bytes].decode("utf-8", "replace")


def relevance(repo, meta):
    text = " ".join([repo["full_name"], repo["description"],
                     (meta or {}).get("description") or "",
                     " ".join((meta or {}).get("topics") or [])])
    return sorted({tag for rx, tag in KEYWORDS if rx.search(text)}, key=str.lower)


def check_repo(http, repo, max_files):
    findings = []
    meta = http.json(f"https://api.github.com/repos/{repo['full_name']}")
    if not meta:
        return None, [(0, "unavailable", "repo not found via API (deleted, renamed or private)")]

    branch = meta.get("default_branch") or "main"
    owner_login = meta["owner"]["login"]
    owner = http.json(f"https://api.github.com/users/{owner_login}") or {}

    # Owner and star-velocity signals
    owner_age = days_since(owner.get("created_at"))
    repo_age = days_since(meta.get("created_at"))
    stars = meta.get("stargazers_count", 0)
    if owner.get("type") == "User" and owner_age is not None and owner_age < 30:
        findings.append((2, "new owner account",
                         f"@{owner_login} created {owner_age:.0f} days ago"))
    if repo_age is not None and repo_age < 30:
        per_day = stars / repo_age
        followers = owner.get("followers", 0)
        if per_day > 300 and followers < 20 and owner.get("type") == "User":
            findings.append((2, "star burst from low-profile owner",
                             f"{stars:,} stars in {repo_age:.0f} days, owner has {followers} followers"))
    if meta.get("fork"):
        parent = (meta.get("parent") or {}).get("full_name", "?")
        findings.append((1, "trending fork", f"fork of {parent}"))

    # File tree
    tree = http.json(
        f"https://api.github.com/repos/{repo['full_name']}/git/trees/{urllib.parse.quote(branch)}?recursive=1")
    paths = [t["path"] for t in (tree or {}).get("tree", []) if t.get("type") == "blob"]
    sizes = {t["path"]: t.get("size", 0) for t in (tree or {}).get("tree", []) if t.get("type") == "blob"}
    if tree and tree.get("truncated"):
        findings.append((0, "note", "file tree truncated by GitHub (large repo); checks are partial"))

    budget = max_files

    def read(p):
        nonlocal budget
        if budget <= 0 or sizes.get(p, 0) > 2_000_000:
            return None
        budget -= 1
        return raw_file(http, repo["full_name"], branch, p)

    # 1. VS Code tasks that run on folder open (PolinRider-style)
    for p in [p for p in paths if p.endswith(".vscode/tasks.json")][:3]:
        body = read(p) or ""
        if re.search(r'"runOn"\s*:\s*"folderOpen"', body):
            cmd = DANGEROUS_CMD.search(body)
            findings.append((4 if cmd else 3, "VS Code task runs on folder open",
                             f"{p}" + (f" (contains '{cmd.group(0).strip()}')" if cmd else "")))
    vscode_scripts = [p for p in paths if re.search(r"(^|/)\.vscode/[^/]+\.(sh|cmd|bat|ps1|js)$|(^|/)\.vscode/[^/.]+$", p)]
    if vscode_scripts:
        findings.append((2, "scripts inside .vscode/", ", ".join(vscode_scripts[:5])))

    # 2. npm install hooks
    for p in [p for p in paths if p.endswith("package.json") and "node_modules/" not in p][:5]:
        body = read(p)
        if not body:
            continue
        try:
            scripts = (json.loads(body).get("scripts") or {})
        except (json.JSONDecodeError, AttributeError):
            continue
        for hook in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook)
            if not cmd:
                continue
            bad = DANGEROUS_CMD.search(cmd)
            findings.append((3 if bad else 1, f"npm {hook} hook",
                             f"{p}: {cmd[:160]}"))

    # 3. Python setup.py doing network/exec at install
    for p in [p for p in paths if p.endswith("setup.py")][:2]:
        body = read(p) or ""
        hits = sorted({m.group(0) for m in SETUP_PY_BAD.finditer(body)})
        if hits:
            findings.append((2, "setup.py runs code at install", f"{p}: {', '.join(hits[:6])}"))

    # 4. Obfuscated or code-running build config files
    for p in [p for p in paths if CONFIG_JS.search(p)][:6]:
        body = read(p) or ""
        long_line = max((len(line) for line in body.splitlines()), default=0)
        hits = [label for rx, label in OBFUSCATION if rx.search(body)]
        trailing = re.search(r"[;}]\s{80,}\S", body)  # code pushed far right off-screen
        if long_line > 1500 or trailing or len(hits) >= 2:
            why = hits[:]
            if long_line > 1500:
                why.append(f"{long_line:,}-char line")
            if trailing:
                why.append("code hidden after long whitespace")
            findings.append((4, "obfuscated build config", f"{p}: {', '.join(why)}"))

    # 5. Committed executables / scripts at top levels
    bins = [p for p in paths if BINARY_EXT.search(p) and p.count("/") <= 2
            and not re.search(r"(^|/)(test|tests|examples?|docs?|scripts?|tools?)/", p, re.I)]
    if bins:
        findings.append((1 if len(bins) < 3 else 2, "committed executables/scripts",
                         ", ".join(bins[:6]) + (" ..." if len(bins) > 6 else "")))

    # 6. README lure: password-protected archive download
    readme = next((p for p in paths if re.fullmatch(r"readme(\.\w+)?", p, re.I)), None)
    if readme:
        body = read(readme) or ""
        if ARCHIVE_LURE.search(body):
            findings.append((3, "password-protected archive in README",
                             "classic lure for malware disguised as a tool"))
        if re.search(r"releases/download/[^)\s]+\.(zip|rar|7z|exe)", body, re.I) and \
                meta.get("size", 0) < 50:
            findings.append((2, "near-empty repo pointing at a release download",
                             f"repo size {meta.get('size')} KB"))

    meta["_owner"] = owner
    return meta, findings


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------
def md_escape(s):
    return (s or "").replace("|", "\\|").replace("\n", " ").strip()


def build_report(results, range_name, threshold, api_calls, limited=None, title=None):
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    suspicious = [r for r in results if r["score"] >= threshold]
    watching = [r for r in results if r["score"] < threshold and r["tags"]]
    other = [r for r in results if r["score"] < threshold and not r["tags"]]

    out = [f"# {title or 'Trendshift security watch (' + range_name + ')'}, {now}", ""]
    out.append(f"{len(results)} repos checked: {len(suspicious)} suspicious, "
               f"{len(watching)} security-relevant, {len(other)} other. "
               f"Static checks only; nothing was cloned or run.")
    out.append("")
    out.append("Source: [Trendshift](https://trendshift.io) trending list; repo data from the GitHub API.")
    out.append("")
    if limited:
        unchecked = sum(1 for r in results if any(l == "note" and d.startswith("not checked") for _, l, d in r["findings"]))
        out.append(f"> Partial run: {unchecked} repos were not checked. {limited}.")
        out.append("")

    def line_for(r):
        new = " **NEW**" if r.get("new") else ""
        stars = f"{r['stars']:,}" if r.get("stars") is not None else "?"
        return (f"**#{r['position']} [{r['full_name']}](https://github.com/{r['full_name']})**{new} "
                f"· {stars} stars · {r['language'] or 'n/a'}")

    out.append("## Suspicious")
    out.append("")
    if not suspicious:
        out.append("No repos tripped the warning-sign checks.")
    for r in sorted(suspicious, key=lambda x: -x["score"]):
        out.append(f"- {line_for(r)} · score {r['score']}")
        if r["description"]:
            out.append(f"  - {md_escape(r['description'])[:240]}")
        for w, label, detail in sorted(r["findings"], key=lambda f: -f[0]):
            if w > 0:
                out.append(f"  - [{w}] {label}: `{md_escape(detail)[:220]}`")
    out.append("")

    out.append("## Worth watching")
    out.append("")
    if not watching:
        out.append("No security-relevant repos in this list.")
    for r in sorted(watching, key=lambda x: x["position"] or 99):
        out.append(f"- {line_for(r)} · tags: {', '.join(r['tags'])}")
        if r["description"]:
            out.append(f"  - {md_escape(r['description'])[:240]}")
        minor = [f"{label} ({detail})" for w, label, detail in r["findings"] if w > 0]
        if minor:
            out.append(f"  - minor signals: {md_escape('; '.join(minor))[:240]}")
    out.append("")

    out.append("## Other trending")
    out.append("")
    for r in sorted(other, key=lambda x: x["position"] or 99):
        out.append(f"- #{r['position']} [{r['full_name']}](https://github.com/{r['full_name']}): "
                   f"{md_escape(r['description'])[:140]}")
    out.append("")
    out.append("## Scoring")
    out.append("")
    out.append(f"Suspicious = score {threshold} or more. Weights: obfuscated build config 4, "
               "VS Code folder-open task 3-4, npm install hook with download/exec 3, "
               "password-protected archive lure 3, new owner account 2, star burst from "
               "low-profile owner 2, setup.py install code 2, scripts in .vscode 2, "
               "committed executables 1-2, plain install hook 1, fork 1. "
               "A clean result is not proof a repo is safe.")
    out.append("")
    out.append(f"<sub>GitHub API calls this run: {api_calls}</sub>")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Security watch over Trendshift trending repos.")
    ap.add_argument("--range", choices=TRENDSHIFT, default="daily")
    ap.add_argument("-o", "--output", help="write Markdown report to this file")
    ap.add_argument("--json", help="write full results as JSON to this file")
    ap.add_argument("--state", help="JSON file of previously seen repos; marks new ones")
    ap.add_argument("--threshold", type=int, default=3, help="score that counts as suspicious")
    ap.add_argument("--max-files", type=int, default=12, help="max files read per repo")
    ap.add_argument("--limit", type=int, default=0, help="only check the first N repos")
    ap.add_argument("--repo", action="append", metavar="OWNER/NAME",
                    help="check these repos instead of the Trendshift list (repeatable)")
    ap.add_argument("--use-gh", action="store_true",
                    help="make GitHub API calls through the authenticated gh CLI")
    ap.add_argument("--security-only", action="store_true",
                    help="run file checks only on security-relevant repos (fewer API calls)")
    args = ap.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if args.use_gh and not shutil.which("gh"):
        raise SystemExit("--use-gh given but the gh CLI is not on PATH.")
    if not token and not args.use_gh:
        log("No GITHUB_TOKEN set: limited to 60 GitHub API calls/hour (about 20 repos).")
    http = Http(token, use_gh=args.use_gh)

    if args.repo:
        repos = [{"position": i + 1, "full_name": r.strip("/"), "trendshift_url": None,
                  "description": "", "language": ""} for i, r in enumerate(args.repo)]
    else:
        repos = fetch_trending(http, args.range)
    if args.limit:
        repos = repos[:args.limit]
    log(f"{'Repos given' if args.repo else 'Trendshift ' + args.range}: {len(repos)} repos")

    seen = {}
    if args.state and os.path.exists(args.state):
        with open(args.state, encoding="utf-8") as f:
            seen = json.load(f)

    results = []
    limited = None
    for repo in repos:
        log(f"- #{repo['position']} {repo['full_name']}")
        pre_tags = relevance(repo, None)
        if limited or (args.security_only and not pre_tags):
            meta = None
            findings = [(0, "note", "not checked: " + limited)] if limited else []
        else:
            try:
                meta, findings = check_repo(http, repo, args.max_files)
            except RateLimited as e:
                limited = str(e)
                log("  ! " + limited + "; remaining repos listed without checks")
                meta, findings = None, [(0, "note", "not checked: " + limited)]
        tags = relevance(repo, meta)
        results.append({
            **repo,
            "tags": tags,
            "description": repo["description"] or (meta or {}).get("description") or "",
            "language": repo["language"] or (meta or {}).get("language") or "",
            "stars": (meta or {}).get("stargazers_count"),
            "created_at": (meta or {}).get("created_at"),
            "owner_created_at": ((meta or {}).get("_owner") or {}).get("created_at"),
            "score": sum(w for w, _, _ in findings),
            "findings": findings,
            "new": bool(args.state) and repo["full_name"] not in seen,
        })

    report = build_report(results, args.range, args.threshold, http.api_calls, limited,
                          title="Repo security check" if args.repo else None)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report + "\n")
        log(f"Report written to {args.output}")
    else:
        print(report)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
    if args.state:
        today = dt.date.today().isoformat()
        for r in results:
            seen.setdefault(r["full_name"], today)
        with open(args.state, "w", encoding="utf-8") as f:
            json.dump(seen, f, indent=2, sort_keys=True)

    return 1 if any(r["score"] >= args.threshold for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
