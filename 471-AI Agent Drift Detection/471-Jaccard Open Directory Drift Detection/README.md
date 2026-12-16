# 471-Jaccard Open Directory Drift Detection

This lab applies Jaccard similarity to attacker open directories. An open directory is a web server that lists its own files, and operators often leave one exposed with their toolkit, target lists and notes. Public reporting shows how much these listings reveal, for example the [US hospital, manufacturer and law firm crew](https://hunt.io/blog/open-directory-us-hospital-manufacturer-law-firms) and the [Claude Code plus DeepSeek operator](https://hunt.io/blog/chinese-operators-claude-deepseek-government-intrusion).

A listing is a set of file names. This lab asks two questions of that set:

1. **Drift.** The same directory captured over time. What appeared, what disappeared, and does the change give the operator a new capability?
2. **Matching.** A directory compared against reference toolkits and against the other directories on your hunt list. Does this kit look like one we have seen before?

It is the same math as the [Jaccard Permission Drift lab](<../471-Jaccard Permission Drift Detection/>), applied to attacker infrastructure instead of agent permission scopes.

> **Safety rule for this lab:** work from listing metadata only (path, size, and a hash if the listing shows one). Do not download files from an attacker's server. The samples use documentation IP ranges (RFC 5737) and contain no file contents.

## The Math

```text
J(A, B)  = |A ∩ B| / |A ∪ B|                       plain Jaccard, 0 (nothing shared) to 1 (identical)
Jw(A, B) = Σ w(f) over A ∩ B  /  Σ w(f) over A ∪ B  weighted Jaccard
C(A, B)  = |A ∩ B| / min(|A|, |B|)                 containment (overlap coefficient)
New      = A \ B        Removed = B \ A
```

- `A` is the current listing and `B` is the baseline (the previous snapshot or a reference toolkit).
- `w(f)` is 0.2 for common public tools in `data/common_tools.json` (nmap, chisel, frp, linpeas, nuclei and so on) and 1.0 for everything else. A shared copy of nmap says little. A shared `deepseek_proxy.py` says much more.
- Containment answers a different question: is the smaller kit sitting inside the larger one? It catches an operator who copied part of a known kit to a new server.

A worked example from the samples: `od-104` holds only common tools plus `targets.txt`. Against the ARTEX profile it shares 5 of 13 distinct files, so J = 5/13 = 0.38, which would look like a lead. Weighted, the shared files are four common tools (0.2 each) and `targets.txt` (1.0), so the shared weight is 1.8. The union weight is 8.2, so Jw = 1.8 / 8.2 = 0.22, which is below the lead cutoff. The weighting is doing its job.

## Why Jaccard for This Problem

Choose a method by the shape of your data. An open directory listing is:

- **A set.** A file is either present or absent. Order means nothing, and there is usually only one copy of each file.
- **Small.** Typically tens of files, not millions.
- **Unlabelled.** You rarely have a training set of known-actor directories.
- **Evidence for a report.** An analyst has to explain why two servers look related.

Jaccard is built for exactly that shape: it compares two sets and nothing else. Other methods are good tools, but each assumes something about the data that a listing doesn't provide.

### Methods Compared

| Method | What it measures | Pros for open directories | Cons for open directories |
| --- | --- | --- | --- |
| **Jaccard (this lab)** | Shared files divided by all files | Fits set data directly. Needs no training data and works on a single pair. The set difference tells you exactly which files are new, which is the threat-intel finding. Easy to compute by hand and explain in a report. | Common tools inflate the score unless you weight them. Renamed files break the match. Ignores file size and content. A small kit against a large one scores low even when the small one is a full copy; use containment for that case. |
| **Cosine similarity on TF-IDF vectors** | Angle between two vectors of file-name tokens, with rare tokens weighted up | Down-weights common tools automatically. Token-level matching tolerates partial renames (`deepseek_proxy` and `deepseek_api` share `deepseek`). Scales to large collections. | Needs a corpus to compute the IDF weights, and the scores shift as the corpus grows. Splitting file names into tokens is a design choice that changes the results. The score is harder to explain, and it doesn't hand you a clean "these three files are new" list. |
| **MinHash with locality-sensitive hashing (LSH)** (Andrei Broder, 1997) | An estimate of Jaccard from short signatures | Same meaning as Jaccard, but it can compare one listing against millions in near-constant time. Good for a large capture platform. | It's an approximation of the exact Jaccard this lab computes, so it adds error and gives nothing extra for a hunt list of tens or hundreds of directories. The signature hides which files matched. |
| **Fuzzy hashing of the files** ([ssdeep](https://github.com/ssdeep-project/ssdeep) by Jesse Kornblum, [TLSH](https://github.com/trendmicro/tlsh) by Trend Micro) | Similarity of file contents | Survives renames, because it compares content rather than names. Strong evidence when a binary or script really is shared. | You need the files, which breaks the list-only safety rule and handles possible malware. Doesn't tell you what the kit as a whole looks like. |
| **Clustering (hierarchical, DBSCAN, k-means)** | Groups of directories that sit close together | Finds groups you didn't know to look for across a large hunt list. | Still needs a distance between listings first, and that distance is usually 1 − J, so clustering sits on top of Jaccard rather than replacing it. k-means assumes numeric vectors and a chosen number of clusters. Results are sensitive to parameters and hard to defend in a report. |
| **PSI or KL divergence on file-type mix** (as in the PSI lab) | Change in the proportion of file types (scripts, binaries, configs, data) | Spots a shift in what a server is for, such as tooling turning into staged data. | Throws away file identity. Swapping nmap for a HexStrike MCP config keeps the mix almost the same. Unstable with tens of files, because the bin proportions swing on one file. |
| **Edit distance on names (Levenshtein)** | Characters changed to turn one name into another | Catches small renames (`php2shell.py` to `php2she11.py`). | Pairwise on names, not sets, so it isn't a directory-level score on its own. Can link unrelated files with similar names (`config.yaml`). Best used as a pre-step that merges near-duplicate names before Jaccard. |

The methods work best together. This lab already borrows two ideas from the table: IDF-style weighting (as `Jw`) and version and date normalisation (a cheap form of rename handling). Extending it with edit distance or MinHash is an exercise below.

### Why Jaccard Produces Threat-Intel Insight

A similarity score alone is just a number. What makes Jaccard useful to an analyst is the set algebra behind it:

- **`A \ B` is the finding.** In `od-101` the score only fell from 0.80 to 0.69. The new files were `litellm_config.yaml`, `deepseek_proxy.py` and `keys_valid.txt`, which means the operator added a model proxy and a stolen-key list. That is a capability change with ATT&CK techniques attached (T1090, T1588.007, T1552.001), and it shows up on the server before the activity does.
- **Identity, not volume.** In `od-103` the file count stayed at five while J dropped to 0.25. The scanners were swapped for an offensive MCP setup. Any alert based on counts or sizes misses this.
- **Shared rare files link infrastructure.** `od-102` shares six rare files with the Claude Code plus DeepSeek profile (Jw = 0.66). The report lists them, so another analyst can check the reasoning. That's a clustering lead (low-med confidence), not attribution.
- **A score of zero is also a finding.** `od-105` went to J = 0, meaning the server was wiped or re-let. The lab keeps the old kit's match (PHP2Shell, containment 1.00), so you know what to look for on the next server.
- **It works with one example.** Threat intel rarely has labelled training data. Jaccard needs only two listings.

### Confidence Ceiling

File names are cheap to copy, rename and fake, and the common tools are shared across many crews. That's why the lab never reports more than a **Medium** lead from names alone (Jw ≥ 0.50 is Medium, 0.30 to 0.50 is Low). To go higher you need independent evidence such as matching hashes, shared certificates or JARM fingerprints, the same hosting pattern, or overlap in victims.

## Quick Start

```bash
python3 od_jaccard.py --listings samples/listings.csv
python3 od_jaccard.py --listings samples/listings.csv --markdown reports/sample_report.md --output reports/sample_results.json
python3 od_jaccard.py --listings samples/listings.csv --dir od-103 --features both
```

Options:

| Option | Purpose |
| --- | --- |
| `--features names\|hashes\|both` | What goes into the drift sets. Matching always uses names, because the reference profiles have no hashes. |
| `--references`, `--common-tools`, `--rules` | Swap in your own data files |
| `--top N` | Number of matches per directory |
| `--fail-on drift\|investigate` | Exit code 2, for scheduled jobs |

Input is CSV or JSONL with `dir_id, host, port, captured_at, path`, plus optional `size` and `sha256`. Each `(dir_id, captured_at)` pair is one snapshot.

## Verdicts

| Verdict | Drift rule |
| --- | --- |
| `OK` | J ≥ 0.80 and no new files |
| `WATCH` | J < 0.80, or any new file |
| `INVESTIGATE` | J < 0.50, or any new high-interest file (LLM proxy, key list, offensive MCP config, local or uncensored model) |
| `REBASELINE` | No files in common, so the server was rebuilt or re-let |
| `NO-BASELINE` | Only one snapshot. Every file is rated on first sight. |

New files are rated by `data/file_rules.json`, which holds first-match regex rules with an interest level, a tag and ATT&CK techniques. Common tools are always rated low.

## Samples and Expected Results

The samples are synthetic and regenerated with `python3 tools/make_samples.py`. Pre-built reports are in `reports/`.

| Directory | Expected | What it teaches |
| --- | --- | --- |
| `od-101` (3 weekly snapshots) | `INVESTIGATE` | An ARTEX-style kit adds an LLM proxy and a stolen-key list in week 3. Medium lead to the ARTEX profile. |
| `od-102` (1 snapshot) | `NO-BASELINE` | A new server that matches the Claude Code plus DeepSeek profile, even though two files were renamed with version numbers. |
| `od-103` (2 snapshots) | `INVESTIGATE` | Same count, J = 0.25. Scanners swapped for HexStrike MCP configs. |
| `od-104` (1 snapshot) | `NO-BASELINE` | Common tools only. Plain J = 0.38 against ARTEX, but weighted Jw = 0.22, so it is not a lead. |
| `od-105` (2 snapshots) | `REBASELINE` | A PHP2Shell-style kit replaced by unrelated files. The old kit's match is kept. |

## Building a Real Hunt List

You can build a hunt list with a free [Censys Platform](https://platform.censys.io) account. Free accounts can search the `OPEN_DIRECTORY` label and the HTML of a server's root page, which is where the listing appears ([Censys data tiers](https://docs.censys.com/docs/data-access-tiers-entitlements)).

### Starter Queries (Censys Query Language)

```text
# All hosts Censys has labelled as open directories
host.services.labels.value = "OPEN_DIRECTORY"

# Open directories with an LLM proxy config in the listing
host.services.labels.value = "OPEN_DIRECTORY" and host.services.endpoints.http.body: "litellm_config"

# Stolen-key lists or offensive MCP configs
host.services.labels.value = "OPEN_DIRECTORY" and (host.services.endpoints.http.body: "keys_valid" or host.services.endpoints.http.body: "mcp_servers")

# Pivot: a rare file name from a listing you already have
host.services.labels.value = "OPEN_DIRECTORY" and host.services.endpoints.http.body: "artex.yaml"
```

The last query is the pivot this lab is built around. Take a rare file name from one listing and look for it on other servers. Researchers tracked the LapDogs relay network to new servers in a similar way. A new server reused the file naming conventions of servers that had already been burned, and IP addresses in its scripts led to more servers ([Confetti Magic, arXiv preprint, not peer reviewed](https://arxiv.org/html/2611.39226v1)). For more query ideas, see Embee Research's [guide to hunting open directories](https://censys.com/blog/a-beginners-guide-to-hunting-open-directories) on the Censys blog.

### Workflow

1. Run the queries and open each matching host record.
2. Copy the file names from the listing in the record's HTTP body into `samples/listings.csv` format: `dir_id, host, port, captured_at, path`, plus `size` and `sha256` if the listing shows them. Record the listing, not the files.
3. Save the hosts you are tracking in a Censys Collection.
4. Re-run the queries and re-capture each directory on a schedule (weekly works well), then append the rows to the same CSV.
5. Replace the synthetic profiles in `data/reference_toolkits.json` with real listings you have captured, and keep the source URL with each one.
6. Defang hosts in anything you share, and treat target lists as possible victim data to be handled and notified responsibly.

### Free-Tier Limits

| Limit | Effect on this lab |
| --- | --- |
| Searches and lookups spend credits. Results stop at one page of 100. | Keep queries narrow, for example by pairing the label with a rare file name. |
| No regex search and no CSV export | Copy file names from the record by hand or with your own parser. |
| Structured file fields (`open_directory.files.name`, `size`, `last_modified`) and the Suspicious Directory threat label need the paid Adversary Investigation module ([Censys docs](https://docs.censys.com/docs/platform-open-directory-data-threats)) | Search the root page HTML instead of the file fields. |
| Only the root listing is indexed, not every subfolder ([Censys report](https://go.censys.com/rs/120-HWT-117/images/ODIRreport.pdf)) | Subfolder files such as `shells/wso.php` may be missing, which lowers J. Compare like with like. |
| One Collection of up to 100 assets | Enough for a small hunt list. |

These queries follow Censys's documented syntax. Check the current tier limits before you plan a weekly job, because Censys can change them.

## Exercises

1. Compute J for `od-103` by hand from the two listings. Why does the file count hide the change?
2. Run the samples and compare plain J and weighted Jw for `od-104` against ARTEX. Remove `"^nuclei$"` from `data/common_tools.json` and re-run. What changes, and is nuclei really rare enough to count?
3. `od-101` and `od-102` share `deepseek_proxy.py` and `litellm_config.yaml`, but Jw is only 0.13. Is that a link between the two servers? What extra evidence would you want?
4. Rename `deepseek_proxy_v2.py` to `ds_proxy.py` in `tools/make_samples.py`, regenerate the samples and re-run. How much does `od-102`'s lead drop? Sketch how edit distance could recover it.
5. `od-105` scored J = 0. Write two sentences for a report that explain what that means and what to hunt for next.
6. Stretch: add a MinHash estimate next to the exact J and compare them for each pair. How many hash functions does it take to get within 0.05?

## Files

| Path | Purpose |
| --- | --- |
| `od_jaccard.py` | Engine and CLI (Python standard library only, 3.10+) |
| `data/reference_toolkits.json` | Synthetic toolkit profiles with links to the reports they are modelled on |
| `data/common_tools.json` | Common public tools and their low weight |
| `data/file_rules.json` | Interest, tag and ATT&CK rules for new files |
| `samples/listings.csv` | Synthetic listings (RFC 5737 addresses, metadata only) |
| `reports/` | Pre-built Markdown and JSON reports |
| `tools/make_samples.py` | Regenerates the samples |
| `tests/test_od_jaccard.py` | Tests (`python3 -m unittest discover -s tests`) |

## Limitations

- The reference toolkits are synthetic. They are modelled on the kinds of files the linked reports describe, not copied from the real listings.
- Name normalisation handles version numbers and dates only. Other renames will break a match.
- Many listings don't show hashes, so `--features hashes` often has nothing to work with.
- A match is a lead for a hunt. It is not attribution.

## Credits

- **Open-directory research:** Hunt.io reporting used for the synthetic profiles: [ARTEX](https://hunt.io/malware-families/artex), [Claude Code plus DeepSeek](https://hunt.io/blog/chinese-operators-claude-deepseek-government-intrusion), [SecFlow](https://hunt.io/blog/chinese-operator-secflow-claude-qwen-deepseek-asia), [PHP2Shell](https://hunt.io/blog/inside-the-php2shell-arsenal), [AI credential theft](https://hunt.io/blog/us-bank-irs-ssa-logins-stolen-russian-speaking-operator)
- **Kit reuse (LapDogs):** Adam Dorian Wong and Cody Welu, Dakota State University, [Confetti Magic: A Case Study of a China-Nexus Operational Relay Box (ORB) Network](https://arxiv.org/html/2611.39226v1) (arXiv preprint, 29 November 2026)
- **Open-directory search:** [Censys](https://censys.com) and [Embee Research](https://censys.com/blog/a-beginners-guide-to-hunting-open-directories)
- **ARTEX analysis:** [jark.me](https://jark.me/blog/artex-already-jumped-from-ecrime-to-espionage/)
- **LLMjacking:** [Google Threat Intelligence Group](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models)
- **Jaccard drift approach:** Thomas Prigg, [Agent UEBA: Applying Data Science to AI Security](https://www.antisyphontraining.com/wp-content/uploads/2026/07/Antisyponn-Thomas-Prigg-7-29-26.pdf) (Antisyphon Training)
- **Jaccard index:** Paul Jaccard (1901). **MinHash:** Andrei Broder (1997). **ssdeep:** Jesse Kornblum. **TLSH:** Trend Micro.
