<#
.SYNOPSIS
    Daily security watch over Trendshift trending GitHub repos (PowerShell port of trendwatch.py).

.DESCRIPTION
    Pulls the Trendshift trending list (daily, weekly or monthly), tags repos that look
    security-relevant, and runs static warning-sign checks against every repo using the
    GitHub API. Nothing is cloned, installed or executed: files are read as text through
    the API and raw.githubusercontent.com.

    Report sections:
      1. Suspicious     - repos that tripped warning-sign checks (score >= Threshold)
      2. Worth watching - security-relevant repos with no warning signs
      3. Other trending - everything else, one line each

    Data sources: Trendshift (https://trendshift.io) trending lists, read from the page's
    embedded schema.org ItemList (credit: Trendshift); GitHub REST API.

    Set $env:GITHUB_TOKEN (any read-only token) to avoid the 60 requests/hour
    unauthenticated limit, or use -UseGh with an authenticated gh CLI.
    Works on Windows PowerShell 5.1 and PowerShell 7+.

.EXAMPLE
    .\trendwatch.ps1
.EXAMPLE
    .\trendwatch.ps1 -Range weekly -Output report.md -Json report.json -State seen.json
.EXAMPLE
    .\trendwatch.ps1 -Repo owner/name, owner2/name2 -UseGh
#>
[CmdletBinding()]
param(
    [ValidateSet('daily', 'weekly', 'monthly')][string]$Range = 'daily',
    [string]$Output,
    [string]$Json,
    [string]$State,
    [int]$Threshold = 3,
    [int]$MaxFiles = 12,
    [int]$Limit = 0,
    [string[]]$Repo,
    [switch]$UseGh,
    [switch]$SecurityOnly
)

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

$UA = 'trendwatch/1.0 (+security research)'
$Trendshift = @{
    daily   = 'https://trendshift.io/'
    weekly  = 'https://trendshift.io/weekly'
    monthly = 'https://trendshift.io/monthly'
}

# ---------------------------------------------------------------------------
# Security relevance keywords: pattern -> tag (case-insensitive)
# ---------------------------------------------------------------------------
$Keywords = @(
    @('pen ?test|penetration', 'pentest'),
    @('red[ -]?team|offensive|adversary emulation', 'red team'),
    @('\bexploit|\bpoc\b|\bcve-\d{4}', 'exploit'),
    @('\bc2\b|command[ -]and[ -]control|\bbeacon\b|\bimplant\b|sliver|cobalt ?strike|havoc|mythic', 'C2'),
    @('malware|stealer|keylogger|\brat\b|rootkit|ransomware|shellcode loader|dropper', 'malware'),
    @('phish', 'phishing'),
    @('\brecon\b|reconnaissance|osint|subdomain|asset discovery', 'recon'),
    @('vulnerab|\bvuln\b|scanner|nuclei|fuzz', 'vuln scanning'),
    @('\bedr\b|antivirus|\bav\b evasion|evasion|bypass|obfuscat', 'evasion'),
    @('privilege escalation|privesc|kerberos|active directory|bloodhound|mimikatz|credential', 'AD / creds'),
    @('tunnel|\bsocks\b|reverse proxy|\bfrp\b|chisel|ligolo|pivot', 'tunnelling'),
    @('jailbreak|prompt injection|abliterat|uncensored|guardrail', 'AI misuse'),
    @('\bartex\b|pentagi|\bcairn\b|\bstrix\b|hexstrike|cyberstrike|red-run|pentestcode', 'offensive AI'),
    @('deepseek[ -]harness|\bdsh\b|hermes[ -]agent|opencode|claude[ -]code|\bcodex\b|gemini[ -]cli|antigravity|\baider\b', 'AI harness (seen on attacker hosts)'),
    @('coding[ -]agents?|agent[ -]harness|agent[ -]skills?|\bmcp\b', 'agent tooling'),
    @('forensic|dfir|incident response|threat[ -](intel|hunt)|\bsiem\b|sigma rule|\byara\b|detection (rule|engineering)', 'defense'),
    @('honeypot|deception', 'deception'),
    @('bluetooth|\bble\b|remote ?id|drone|\bsdr\b|wi-?fi|deauth|rfid|nfc|flipper', 'RF / wireless'),
    @('reverse engineer|disassembl|decompil|\bctf\b', 'RE / CTF'),
    @('security|infosec|cyber|hacking|\bhack', 'security')
)

$DangerousCmd = '(?i)curl\s|wget\s|Invoke-WebRequest|iwr\s|powershell|node\s+-e|python\s+-c|base64\s+-d|\|\s*(ba)?sh\b|https?://|eval\(|bash\s+-c'
$Obfuscation = @(
    @('\beval\s*\(', 'eval('),
    @('\bnew\s+Function\s*\(|\bFunction\s*\(\s*[''"]', 'Function()'),
    @('String\.fromCharCode\s*\(', 'String.fromCharCode'),
    @('\batob\s*\(|Buffer\.from\([^)]{0,200}[''"]base64[''"]', 'base64 decode'),
    @('(\\x[0-9a-fA-F]{2}){20,}', 'hex-escaped string'),
    @('_0x[0-9a-f]{4,}', 'obfuscator.io identifiers'),
    @('child_process|require\([''"]https?[''"]\)', 'process/network in config')
)
$ConfigJs = '(?i)(^|/)(postcss|tailwind|vite|webpack|next|babel|eslint|jest|rollup|svelte|nuxt|astro|metro|tsup|vitest)\.config\.(c|m)?(j|t)s$|(^|/)\.eslintrc\.(c)?js$'
$BinaryExt = '(?i)\.(exe|dll|scr|msi|bat|cmd|ps1|vbs|hta|jar|lnk)$'
$ArchiveLure = '(?is)(password|pass|pwd)\s*[:=]\s*\S+.{0,200}\.(zip|rar|7z)|\.(zip|rar|7z).{0,200}(password|pass|pwd)\s*[:=]'
$SetupPyBad = '(?i)cmdclass|os\.system|subprocess|urllib\.request|requests\.get|exec\(|eval\(|base64\.b64decode|socket\.'

$script:Token = if ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } elseif ($env:GH_TOKEN) { $env:GH_TOKEN } else { $null }
$script:ApiCalls = 0

function Write-Log([string]$Msg) { [Console]::Error.WriteLine($Msg) }

class RateLimitedException : System.Exception {
    RateLimitedException([string]$m) : base($m) { }
}

function Get-StatusCode($err) {
    try { return [int]$err.Exception.Response.StatusCode } catch { return 0 }
}

function Get-Http([string]$Url, [string]$Accept, [switch]$Api) {
    for ($attempt = 0; $attempt -lt 3; $attempt++) {
        $headers = @{ 'User-Agent' = $UA }
        if ($Accept) { $headers['Accept'] = $Accept }
        if ($Api -and $script:Token) { $headers['Authorization'] = "Bearer $($script:Token)" }
        if ($Api) { $script:ApiCalls++ }
        try {
            $r = Invoke-WebRequest -Uri $Url -Headers $headers -UseBasicParsing -TimeoutSec 30
            $c = $r.Content
            if ($c -is [byte[]]) { $c = [Text.Encoding]::UTF8.GetString($c) }
            return [string]$c
        }
        catch {
            $code = Get-StatusCode $_
            if ($code -eq 404) { return $null }
            if ($code -eq 401 -and $Api -and $script:Token) {
                Write-Log '  ! GITHUB_TOKEN rejected (401); continuing unauthenticated'
                $script:Token = $null
                continue
            }
            if (($code -eq 403 -or $code -eq 429) -and $Api) {
                $remaining = $null
                try { $remaining = $_.Exception.Response.Headers['X-RateLimit-Remaining'] } catch { }
                if (-not $remaining) {
                    try { $remaining = ($_.Exception.Response.Headers.GetValues('X-RateLimit-Remaining') | Select-Object -First 1) } catch { }
                }
                if ("$remaining" -eq '0') {
                    throw [RateLimitedException]::new('GitHub API rate limit reached; set GITHUB_TOKEN or use -UseGh')
                }
            }
            if ($attempt -eq 2) { Write-Log "  ! HTTP $code for $Url"; return $null }
            Start-Sleep -Seconds (2 * ($attempt + 1))
        }
    }
    return $null
}

function Get-GitHubJson([string]$Url) {
    if ($UseGh) {
        $path = $Url -replace '^https://api\.github\.com/', ''
        $script:ApiCalls++
        $out = & gh api $path 2>&1
        $text = ($out | ForEach-Object { "$_" }) -join "`n"
        if ($LASTEXITCODE -eq 0) {
            if ($text.Trim()) { return ($text | ConvertFrom-Json) } else { return $null }
        }
        if ($text -match '(?i)rate limit') { throw [RateLimitedException]::new('GitHub API rate limit reached (gh)') }
        if ($text -match '404|Not Found') { return $null }
        Write-Log "  ! gh api ${path}: $($text.Substring(0, [Math]::Min(200, $text.Length)))"
        return $null
    }
    $data = Get-Http -Url $Url -Accept 'application/vnd.github+json' -Api
    if ($data) { return ($data | ConvertFrom-Json) }
    return $null
}

# ---------------------------------------------------------------------------
# Trendshift
# ---------------------------------------------------------------------------
function Get-Trending([string]$RangeName) {
    $html = Get-Http -Url $Trendshift[$RangeName] -Accept 'text/html'
    if (-not $html) { throw 'Could not load Trendshift.' }
    $blocks = [regex]::Matches($html, '(?s)<script[^>]*type="application/ld\+json"[^>]*>(.*?)</script>')
    foreach ($b in $blocks) {
        try { $data = $b.Groups[1].Value | ConvertFrom-Json } catch { continue }
        foreach ($d in @($data)) {
            if ($d.'@type' -ne 'ItemList') { continue }
            $repos = @()
            foreach ($el in $d.itemListElement) {
                $item = $el.item
                $src = if ($item.codeRepository) { $item.codeRepository } else { $item.url }
                $m = [regex]::Match("$src", '^https://github\.com/([^/]+/[^/#?]+)')
                if (-not $m.Success) { continue }
                $repos += [pscustomobject]@{
                    position       = [int]$el.position
                    full_name      = $m.Groups[1].Value
                    trendshift_url = $el.url
                    description    = "$($item.description)"
                    language       = "$($item.programmingLanguage)"
                }
            }
            if ($repos.Count) { return $repos }
        }
    }
    throw 'Trendshift page layout changed: no ItemList found.'
}

# ---------------------------------------------------------------------------
# GitHub checks
# ---------------------------------------------------------------------------
function Get-DaysSince($iso) {
    if (-not $iso) { return $null }
    $t = if ($iso -is [datetime]) { $iso.ToUniversalTime() } else {
        [datetime]::Parse("$iso", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal)
    }
    return [Math]::Max(([datetime]::UtcNow - $t).TotalDays, 0.01)
}

function Get-RawFile([string]$FullName, [string]$Branch, [string]$Path) {
    $p = ($Path -split '/' | ForEach-Object { [uri]::EscapeDataString($_) }) -join '/'
    $text = Get-Http -Url "https://raw.githubusercontent.com/$FullName/$([uri]::EscapeDataString($Branch))/$p"
    if ($null -eq $text) { return $null }
    if ($text.Length -gt 400000) { $text = $text.Substring(0, 400000) }
    return $text
}

function Get-Relevance($RepoObj, $Meta) {
    $parts = @($RepoObj.full_name, $RepoObj.description)
    if ($Meta) { $parts += "$($Meta.description)"; $parts += (@($Meta.topics) -join ' ') }
    $text = $parts -join ' '
    $tags = foreach ($k in $Keywords) { if ($text -match "(?i)$($k[0])") { $k[1] } }
    return @($tags | Sort-Object -Unique)
}

function New-Finding([int]$W, [string]$Label, [string]$Detail) {
    [pscustomobject]@{ weight = $W; label = $Label; detail = $Detail }
}

function Test-Repo($RepoObj, [int]$Max) {
    $findings = New-Object System.Collections.ArrayList
    $fn = $RepoObj.full_name
    $meta = Get-GitHubJson "https://api.github.com/repos/$fn"
    if (-not $meta) {
        [void]$findings.Add((New-Finding 0 'unavailable' 'repo not found via API (deleted, renamed or private)'))
        return @{ meta = $null; owner = $null; findings = $findings }
    }
    $branch = if ($meta.default_branch) { $meta.default_branch } else { 'main' }
    $ownerLogin = $meta.owner.login
    $owner = Get-GitHubJson "https://api.github.com/users/$ownerLogin"
    if (-not $owner) { $owner = [pscustomobject]@{} }

    # Owner and star-velocity signals
    $ownerAge = Get-DaysSince $owner.created_at
    $repoAge = Get-DaysSince $meta.created_at
    $stars = [int]$meta.stargazers_count
    if ($owner.type -eq 'User' -and $null -ne $ownerAge -and $ownerAge -lt 30) {
        [void]$findings.Add((New-Finding 2 'new owner account' ("@$ownerLogin created {0:N0} days ago" -f $ownerAge)))
    }
    if ($null -ne $repoAge -and $repoAge -lt 30) {
        $perDay = $stars / $repoAge
        $followers = [int]$owner.followers
        if ($perDay -gt 300 -and $followers -lt 20 -and $owner.type -eq 'User') {
            [void]$findings.Add((New-Finding 2 'star burst from low-profile owner' ("{0:N0} stars in {1:N0} days, owner has $followers followers" -f $stars, $repoAge)))
        }
    }
    if ($meta.fork) {
        $parent = if ($meta.parent) { $meta.parent.full_name } else { '?' }
        [void]$findings.Add((New-Finding 1 'trending fork' "fork of $parent"))
    }

    # File tree
    $tree = Get-GitHubJson "https://api.github.com/repos/$fn/git/trees/$([uri]::EscapeDataString($branch))?recursive=1"
    $blobs = @()
    if ($tree) { $blobs = @($tree.tree | Where-Object { $_.type -eq 'blob' }) }
    $paths = @($blobs | ForEach-Object { $_.path })
    $sizes = @{}
    foreach ($b in $blobs) { $sizes[$b.path] = [long]$b.size }
    if ($tree -and $tree.truncated) {
        [void]$findings.Add((New-Finding 0 'note' 'file tree truncated by GitHub (large repo); checks are partial'))
    }

    $script:Budget = $Max
    $read = {
        param($p)
        if ($script:Budget -le 0 -or $sizes[$p] -gt 2000000) { return $null }
        $script:Budget--
        return (Get-RawFile $fn $branch $p)
    }

    # 1. VS Code tasks that run on folder open (PolinRider-style)
    foreach ($p in @($paths | Where-Object { $_ -like '*.vscode/tasks.json' } | Select-Object -First 3)) {
        $body = "$(& $read $p)"
        if ($body -match '"runOn"\s*:\s*"folderOpen"') {
            $cmd = [regex]::Match($body, $DangerousCmd)
            $detail = if ($cmd.Success) { "$p (contains '$($cmd.Value.Trim())')" } else { $p }
            [void]$findings.Add((New-Finding ($(if ($cmd.Success) { 4 } else { 3 })) 'VS Code task runs on folder open' $detail))
        }
    }
    $vsScripts = @($paths | Where-Object { $_ -match '(^|/)\.vscode/[^/]+\.(sh|cmd|bat|ps1|js)$|(^|/)\.vscode/[^/.]+$' })
    if ($vsScripts.Count) {
        [void]$findings.Add((New-Finding 2 'scripts inside .vscode/' (($vsScripts | Select-Object -First 5) -join ', ')))
    }

    # 2. npm install hooks
    foreach ($p in @($paths | Where-Object { $_ -match '(^|/)package\.json$' -and $_ -notmatch 'node_modules/' } | Select-Object -First 5)) {
        $body = & $read $p
        if (-not $body) { continue }
        try { $pkg = $body | ConvertFrom-Json } catch { continue }
        if (-not $pkg.scripts) { continue }
        foreach ($hook in 'preinstall', 'install', 'postinstall') {
            $cmd = $pkg.scripts.$hook
            if (-not $cmd) { continue }
            $bad = "$cmd" -match $DangerousCmd
            $short = if ("$cmd".Length -gt 160) { "$cmd".Substring(0, 160) } else { "$cmd" }
            [void]$findings.Add((New-Finding ($(if ($bad) { 3 } else { 1 })) "npm $hook hook" "${p}: $short"))
        }
    }

    # 3. Python setup.py doing network/exec at install
    foreach ($p in @($paths | Where-Object { $_ -match '(^|/)setup\.py$' } | Select-Object -First 2)) {
        $body = "$(& $read $p)"
        $hits = @([regex]::Matches($body, $SetupPyBad) | ForEach-Object { $_.Value } | Sort-Object -Unique)
        if ($hits.Count) {
            [void]$findings.Add((New-Finding 2 'setup.py runs code at install' ("${p}: " + (($hits | Select-Object -First 6) -join ', '))))
        }
    }

    # 4. Obfuscated or code-running build config files
    foreach ($p in @($paths | Where-Object { $_ -match $ConfigJs } | Select-Object -First 6)) {
        $body = "$(& $read $p)"
        $longLine = 0
        foreach ($line in ($body -split "`n")) { if ($line.Length -gt $longLine) { $longLine = $line.Length } }
        $hits = @(foreach ($o in $Obfuscation) { if ($body -cmatch $o[0]) { $o[1] } })
        $trailing = $body -match '[;}]\s{80,}\S'
        if ($longLine -gt 1500 -or $trailing -or $hits.Count -ge 2) {
            $why = New-Object System.Collections.ArrayList
            foreach ($h in $hits) { [void]$why.Add($h) }
            if ($longLine -gt 1500) { [void]$why.Add(('{0:N0}-char line' -f $longLine)) }
            if ($trailing) { [void]$why.Add('code hidden after long whitespace') }
            [void]$findings.Add((New-Finding 4 'obfuscated build config' ("${p}: " + ($why -join ', '))))
        }
    }

    # 5. Committed executables / scripts near the top level
    $bins = @($paths | Where-Object {
            $_ -match $BinaryExt -and ($_.Split('/').Count - 1) -le 2 -and
            $_ -notmatch '(?i)(^|/)(test|tests|examples?|docs?|scripts?|tools?)/'
        })
    if ($bins.Count) {
        $list = ($bins | Select-Object -First 6) -join ', '
        if ($bins.Count -gt 6) { $list += ' ...' }
        [void]$findings.Add((New-Finding ($(if ($bins.Count -lt 3) { 1 } else { 2 })) 'committed executables/scripts' $list))
    }

    # 6. README lure: password-protected archive download
    $readme = $paths | Where-Object { $_ -match '(?i)^readme(\.\w+)?$' } | Select-Object -First 1
    if ($readme) {
        $body = "$(& $read $readme)"
        if ($body -match $ArchiveLure) {
            [void]$findings.Add((New-Finding 3 'password-protected archive in README' 'classic lure for malware disguised as a tool'))
        }
        if ($body -match '(?i)releases/download/[^)\s]+\.(zip|rar|7z|exe)' -and [int]$meta.size -lt 50) {
            [void]$findings.Add((New-Finding 2 'near-empty repo pointing at a release download' "repo size $($meta.size) KB"))
        }
    }

    return @{ meta = $meta; owner = $owner; findings = $findings }
}

# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
function Format-Md([string]$s, [int]$Max = 240) {
    $t = ("$s" -replace '\|', '\|' -replace "[\r\n]+", ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }
    return $t
}

function Build-Report($Results, [string]$RangeName, [int]$Thr, [int]$Calls, [string]$Limited, [string]$Title) {
    $now = Get-Date -Format 'yyyy-MM-dd HH:mm'
    $susp = @($Results | Where-Object { $_.score -ge $Thr })
    $watch = @($Results | Where-Object { $_.score -lt $Thr -and $_.tags.Count })
    $other = @($Results | Where-Object { $_.score -lt $Thr -and -not $_.tags.Count })
    if (-not $Title) { $Title = "Trendshift security watch ($RangeName)" }

    $o = New-Object System.Collections.Generic.List[string]
    $o.Add("# $Title, $now"); $o.Add('')
    $o.Add("$($Results.Count) repos checked: $($susp.Count) suspicious, $($watch.Count) security-relevant, $($other.Count) other. Static checks only; nothing was cloned or run.")
    $o.Add('')
    $o.Add('Source: [Trendshift](https://trendshift.io) trending list; repo data from the GitHub API.')
    $o.Add('')
    if ($Limited) {
        $unchecked = @($Results | Where-Object { $_.findings | Where-Object { $_.label -eq 'note' -and $_.detail -like 'not checked*' } }).Count
        $o.Add("> Partial run: $unchecked repos were not checked. $Limited."); $o.Add('')
    }

    $lineFor = {
        param($r)
        $new = if ($r.new) { ' **NEW**' } else { '' }
        $st = if ($null -ne $r.stars) { '{0:N0}' -f [int]$r.stars } else { '?' }
        $lang = if ($r.language) { $r.language } else { 'n/a' }
        "**#$($r.position) [$($r.full_name)](https://github.com/$($r.full_name))**$new · $st stars · $lang"
    }

    $o.Add('## Suspicious'); $o.Add('')
    if (-not $susp.Count) { $o.Add('No repos tripped the warning-sign checks.') }
    foreach ($r in ($susp | Sort-Object -Property score -Descending)) {
        $o.Add("- $(& $lineFor $r) · score $($r.score)")
        if ($r.description) { $o.Add("  - $(Format-Md $r.description)") }
        foreach ($f in ($r.findings | Sort-Object -Property weight -Descending)) {
            if ($f.weight -gt 0) { $o.Add("  - [$($f.weight)] $($f.label): ``$(Format-Md $f.detail 220)``") }
        }
    }
    $o.Add('')

    $o.Add('## Worth watching'); $o.Add('')
    if (-not $watch.Count) { $o.Add('No security-relevant repos in this list.') }
    foreach ($r in ($watch | Sort-Object -Property position)) {
        $o.Add("- $(& $lineFor $r) · tags: $($r.tags -join ', ')")
        if ($r.description) { $o.Add("  - $(Format-Md $r.description)") }
        $minor = @($r.findings | Where-Object { $_.weight -gt 0 } | ForEach-Object { "$($_.label) ($($_.detail))" })
        if ($minor.Count) { $o.Add("  - minor signals: $(Format-Md ($minor -join '; '))") }
    }
    $o.Add('')

    $o.Add('## Other trending'); $o.Add('')
    foreach ($r in ($other | Sort-Object -Property position)) {
        $o.Add("- #$($r.position) [$($r.full_name)](https://github.com/$($r.full_name)): $(Format-Md $r.description 140)")
    }
    $o.Add('')
    $o.Add('## Scoring'); $o.Add('')
    $o.Add("Suspicious = score $Thr or more. Weights: obfuscated build config 4, VS Code folder-open task 3-4, npm install hook with download/exec 3, password-protected archive lure 3, new owner account 2, star burst from low-profile owner 2, setup.py install code 2, scripts in .vscode 2, committed executables 1-2, plain install hook 1, fork 1. A clean result is not proof a repo is safe.")
    $o.Add('')
    $o.Add("<sub>GitHub API calls this run: $Calls</sub>")
    return ($o -join "`n")
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
if ($UseGh -and -not (Get-Command gh -ErrorAction SilentlyContinue)) { throw '-UseGh given but the gh CLI is not on PATH.' }
if (-not $script:Token -and -not $UseGh) { Write-Log 'No GITHUB_TOKEN set: limited to 60 GitHub API calls/hour (about 20 repos).' }

if ($Repo) {
    $i = 0
    $names = @($Repo | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ })
    $repos = @(foreach ($r in $names) { $i++; [pscustomobject]@{ position = $i; full_name = $r.Trim('/'); trendshift_url = $null; description = ''; language = '' } })
    Write-Log "Repos given: $($repos.Count) repos"
}
else {
    $repos = @(Get-Trending $Range)
    Write-Log "Trendshift ${Range}: $($repos.Count) repos"
}
if ($Limit -gt 0) { $repos = @($repos | Select-Object -First $Limit) }

$seen = @{}
if ($State -and (Test-Path $State)) {
    $obj = Get-Content -Raw -Encoding UTF8 $State | ConvertFrom-Json
    foreach ($prop in $obj.PSObject.Properties) { $seen[$prop.Name] = $prop.Value }
}

$results = New-Object System.Collections.ArrayList
$limited = $null
foreach ($r in $repos) {
    Write-Log "- #$($r.position) $($r.full_name)"
    $pre = Get-Relevance $r $null
    $res = @{ meta = $null; owner = $null; findings = @() }
    if ($limited) {
        $res.findings = @(New-Finding 0 'note' "not checked: $limited")
    }
    elseif (-not ($SecurityOnly -and -not $pre.Count)) {
        try { $res = Test-Repo $r $MaxFiles }
        catch [RateLimitedException] {
            $limited = $_.Exception.Message
            Write-Log "  ! $limited; remaining repos listed without checks"
            $res.findings = @(New-Finding 0 'note' "not checked: $limited")
        }
    }
    $meta = $res.meta
    $findings = @($res.findings)
    $score = 0; foreach ($f in $findings) { $score += $f.weight }
    [void]$results.Add([pscustomobject]@{
            position         = $r.position
            full_name        = $r.full_name
            trendshift_url   = $r.trendshift_url
            description      = $(if ($r.description) { $r.description } elseif ($meta) { "$($meta.description)" } else { '' })
            language         = $(if ($r.language) { $r.language } elseif ($meta) { "$($meta.language)" } else { '' })
            tags             = @(Get-Relevance $r $meta)
            stars            = $(if ($meta) { $meta.stargazers_count } else { $null })
            created_at       = $(if ($meta) { $meta.created_at } else { $null })
            owner_created_at = $(if ($res.owner) { $res.owner.created_at } else { $null })
            score            = $score
            findings         = $findings
            new              = [bool]($State -and -not $seen.ContainsKey($r.full_name))
        })
}

$title = if ($Repo) { 'Repo security check' } else { $null }
$report = Build-Report $results $Range $Threshold $script:ApiCalls $limited $title
if ($Output) {
    [IO.File]::WriteAllText(([IO.Path]::Combine((Get-Location).Path, $Output)), $report + "`n", (New-Object Text.UTF8Encoding $false))
    Write-Log "Report written to $Output"
}
else { Write-Output $report }

if ($Json) {
    [IO.File]::WriteAllText(([IO.Path]::Combine((Get-Location).Path, $Json)), ($results | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding $false))
}
if ($State) {
    $today = (Get-Date).ToString('yyyy-MM-dd')
    foreach ($r in $results) { if (-not $seen.ContainsKey($r.full_name)) { $seen[$r.full_name] = $today } }
    $sorted = [ordered]@{}
    foreach ($k in ($seen.Keys | Sort-Object)) { $sorted[$k] = $seen[$k] }
    [IO.File]::WriteAllText(([IO.Path]::Combine((Get-Location).Path, $State)), ($sorted | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
}

if (@($results | Where-Object { $_.score -ge $Threshold }).Count) { exit 1 } else { exit 0 }
