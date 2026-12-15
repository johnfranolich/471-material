#!/usr/bin/env python3
"""Jaccard drift and toolkit matching for attacker open directories (471 lab).

An open directory listing is a set of files. Two questions, one formula:

    J(A, B)  = |A ∩ B| / |A ∪ B|                 plain Jaccard
    Jw(A, B) = Σ w(f), f in A ∩ B / Σ w(f), f in A ∪ B   weighted Jaccard (common tools weigh less)
    C(A, B)  = |A ∩ B| / min(|A|, |B|)           containment (is one a subset of the other?)
    New = A \\ B   Removed = B \\ A

1. Drift: the same directory over time. Which files appeared or disappeared, and does
   that change what the operator can do?
2. Matching: a directory against reference toolkits and against other directories.
   A high score is a clustering lead (low-med confidence), never attribution.

Input is listing metadata only (path, size, optional sha256). Never download files from
an attacker's server for this lab. Standard library only, Python 3.10+.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "1.0.0"
BASE_DIR = Path(__file__).resolve().parent
DEFAULT_REFS = BASE_DIR / "data" / "reference_toolkits.json"
DEFAULT_COMMON = BASE_DIR / "data" / "common_tools.json"
DEFAULT_RULES = BASE_DIR / "data" / "file_rules.json"
MODERATE = 0.80      # drift: J below this, or any new file -> moderate
SIGNIFICANT = 0.50   # drift: J below this, or a new high-interest file -> significant
LEAD_LOW = 0.30      # matching: Jw at or above this -> Low lead
LEAD_MEDIUM = 0.50   # matching: Jw at or above this -> Medium lead (the ceiling for file names alone)
INTEREST_ORDER = {"high": 0, "medium": 1, "low": 2}

VERSION_RE = re.compile(r"[-_.]v?\d+(?:\.\d+)+(?=[._-]|$)|[-_]v\d+(?=[._-]|$)")
DATE_RE = re.compile(r"[-_]?\d{4}[-_]\d{2}[-_]\d{2}")


# --------------------------------------------------------------------------- math


def jaccard(a: set[str], b: set[str]) -> float:
    """|A∩B| / |A∪B|. Two empty sets are treated as identical (1.0)."""
    union = a | b
    return 1.0 if not union else len(a & b) / len(union)


def weighted_jaccard(a: set[str], b: set[str], weight) -> float:
    """Σw(A∩B) / Σw(A∪B), so a shared rare file counts more than a shared copy of nmap."""
    union = a | b
    if not union:
        return 1.0
    den = sum(weight(f) for f in union)
    return sum(weight(f) for f in a & b) / den if den else 0.0


def containment(a: set[str], b: set[str]) -> float:
    """|A∩B| / min(|A|,|B|): 1.0 when the smaller set sits entirely inside the larger one."""
    if not a or not b:
        return 0.0
    return len(a & b) / min(len(a), len(b))


# --------------------------------------------------------------------------- features


def normalise(path: str) -> str:
    """Lower-case, forward slashes, and strip version numbers and dates so that
    chisel_linux_amd64_1.9.1 and chisel_linux_amd64 count as the same tool."""
    p = path.strip().replace("\\", "/").lower()
    while p.startswith("./"):
        p = p[2:]
    parts = []
    for part in p.split("/"):
        cleaned = VERSION_RE.sub("", DATE_RE.sub("", part))
        parts.append(cleaned or part)
    return "/".join(x for x in parts if x)


def basename(feature: str) -> str:
    return feature.split(":", 1)[-1].rsplit("/", 1)[-1]


@dataclass
class Snapshot:
    dir_id: str
    host: str
    port: str
    captured_at: str
    files: dict[str, dict] = field(default_factory=dict)  # normalised name -> {path, size, sha256}

    def features(self, mode: str = "names") -> set[str]:
        out: set[str] = set()
        for name, meta in self.files.items():
            if mode in ("names", "both"):
                out.add(name)
            if mode in ("hashes", "both") and meta.get("sha256"):
                out.add(f"sha256:{meta['sha256'].lower()}")
        return out


def load_listings(path: Path) -> dict[str, list[Snapshot]]:
    """CSV or JSONL with dir_id, host, port, captured_at, path[, size, sha256]."""
    rows: list[dict] = []
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
    else:
        with path.open(newline="") as fh:
            rows = list(csv.DictReader(fh))
    snaps: dict[tuple, Snapshot] = {}
    for r in rows:
        key = (r["dir_id"], r["captured_at"])
        s = snaps.setdefault(key, Snapshot(r["dir_id"], r.get("host", ""), str(r.get("port", "")), r["captured_at"]))
        s.files[normalise(r["path"])] = {"path": r["path"], "size": r.get("size", ""), "sha256": r.get("sha256", "") or ""}
    by_dir: dict[str, list[Snapshot]] = defaultdict(list)
    for s in snaps.values():
        by_dir[s.dir_id].append(s)
    for v in by_dir.values():
        v.sort(key=lambda s: s.captured_at)
    return dict(sorted(by_dir.items()))


# --------------------------------------------------------------------------- reference data


class Weights:
    def __init__(self, common_path: Path):
        data = json.loads(common_path.read_text())
        self.low = float(data.get("weight", 0.2))
        self.patterns = [re.compile(p, re.I) for p in data["patterns"]]

    def is_common(self, feature: str) -> bool:
        if feature.startswith("sha256:"):
            return False
        b = basename(feature)
        return any(p.search(b) for p in self.patterns)

    def __call__(self, feature: str) -> float:
        return self.low if self.is_common(feature) else 1.0


class Rules:
    def __init__(self, rules_path: Path):
        self.rules = json.loads(rules_path.read_text())["rules"]
        for r in self.rules:
            r["_re"] = re.compile(r["pattern"], re.I)

    def rate(self, feature: str, weights: Weights) -> dict:
        if weights.is_common(feature):
            return {"interest": "low", "tag": "common-tool", "techniques": [], "why": "Common public tool"}
        for r in self.rules:
            if r["_re"].search(feature):
                return {k: r[k] for k in ("interest", "tag", "techniques", "why")}
        return {"interest": "low", "tag": "other", "techniques": [], "why": "No rule matched"}


def load_references(path: Path) -> list[dict]:
    data = json.loads(path.read_text())
    for t in data["toolkits"]:
        t["set"] = {normalise(f) for f in t["files"]}
    return data["toolkits"]


# --------------------------------------------------------------------------- analysis


def drift_level(j: float, new_rated: list[dict]) -> tuple[str, str]:
    if any(n["interest"] == "high" for n in new_rated) or j < SIGNIFICANT:
        return "significant", "INVESTIGATE"
    if new_rated or j < MODERATE:
        return "moderate", "WATCH"
    return "stable", "OK"


def analyse_drift(snaps: list[Snapshot], weights: Weights, rules: Rules, mode: str) -> list[dict]:
    out = []
    for prev, cur in zip(snaps, snaps[1:]):
        a, b = cur.features(mode), prev.features(mode)
        new = sorted(a - b)
        removed = sorted(b - a)
        rated = [{"file": f, **rules.rate(f, weights)} for f in new]
        rated.sort(key=lambda r: (INTEREST_ORDER[r["interest"]], r["file"]))
        j = jaccard(a, b)
        level, verdict = drift_level(j, rated)
        note = ""
        if a and b and not (a & b):
            level, verdict = "rebuilt", "REBASELINE"
            note = "No files in common: the server was wiped, re-let or handed to a new tenant. Start a new baseline and check whether the old kit moved elsewhere."
        elif len(a) == len(b) and a != b:
            note = f"Same file count ({len(a)}) in both snapshots. A count-based alert would miss this change."
        out.append({
            "from": prev.captured_at, "to": cur.captured_at,
            "count_from": len(b), "count_to": len(a),
            "intersection": len(a & b), "union": len(a | b),
            "jaccard": round(j, 3), "weighted_jaccard": round(weighted_jaccard(a, b, weights), 3),
            "level": level, "verdict": verdict, "new": rated, "removed": removed, "note": note,
        })
    return out


def lead_confidence(jw: float) -> str:
    if jw >= LEAD_MEDIUM:
        return "Medium"
    if jw >= LEAD_LOW:
        return "Low"
    return ""


def analyse_matches(snap: Snapshot, refs: list[dict], others: dict[str, Snapshot], weights: Weights, top: int) -> list[dict]:
    a = snap.features("names")
    cands = [(f"toolkit:{t['key']}", t["name"], t["set"], t.get("report_url", "")) for t in refs]
    cands += [(f"dir:{d}", f"Open directory {d} ({s.host}:{s.port}, {s.captured_at[:10]})", s.features("names"), "")
              for d, s in others.items() if d != snap.dir_id]
    rows = []
    for key, name, b, url in cands:
        shared = a & b
        if not shared:
            continue
        jw = weighted_jaccard(a, b, weights)
        rows.append({
            "match": key, "name": name, "report_url": url,
            "jaccard": round(jaccard(a, b), 3), "weighted_jaccard": round(jw, 3),
            "containment": round(containment(a, b), 3),
            "shared": sorted(shared), "shared_rare": sorted(f for f in shared if not weights.is_common(f)),
            "confidence": lead_confidence(jw),
        })
    rows.sort(key=lambda r: (-r["weighted_jaccard"], -r["jaccard"], r["match"]))
    return rows[:top]


def analyse(listings: dict[str, list[Snapshot]], refs: list[dict], weights: Weights, rules: Rules,
            mode: str = "names", top: int = 3) -> dict:
    latest = {d: s[-1] for d, s in listings.items()}
    results = []
    for d, snaps in listings.items():
        cur = latest[d]
        drift = analyse_drift(snaps, weights, rules, mode)
        verdict = drift[-1]["verdict"] if drift else "NO-BASELINE"
        first_seen = []
        if not drift:
            first_seen = sorted(({"file": f, **rules.rate(f, weights)} for f in cur.features("names")),
                                key=lambda r: (INTEREST_ORDER[r["interest"]], r["file"]))
        results.append({
            "dir_id": d, "host": cur.host, "port": cur.port, "snapshots": len(snaps),
            "latest": cur.captured_at, "file_count": len(cur.files), "verdict": verdict,
            "drift": drift, "first_seen": first_seen,
            "matches": analyse_matches(cur, refs, latest, weights, top),
            # When a server is rebuilt, match the old kit too, so the lead is not lost with it.
            "previous_matches": analyse_matches(snaps[-2], refs, latest, weights, top) if verdict == "REBASELINE" else [],
        })
    return {"schema": "od-jaccard-results-v1", "version": VERSION, "feature_mode": mode,
            "thresholds": {"moderate": MODERATE, "significant": SIGNIFICANT, "lead_low": LEAD_LOW, "lead_medium": LEAD_MEDIUM},
            "directories": results}


# --------------------------------------------------------------------------- report


def markdown(res: dict) -> str:
    L = ["# Open Directory Jaccard Drift Report", "",
         "Synthetic sample data. Matches are clustering leads (low-med confidence), not attribution.", "",
         "| Directory | Host | Snapshots | Files | Verdict | Last J | Top match (Jw) |",
         "| --- | --- | --- | --- | --- | --- | --- |"]
    for d in res["directories"]:
        last_j = f"{d['drift'][-1]['jaccard']:.2f}" if d["drift"] else "-"
        m = d["matches"][0] if d["matches"] else None
        top = f"{m['match']} ({m['weighted_jaccard']:.2f}, {m['confidence'] or 'no lead'})" if m else "-"
        L.append(f"| {d['dir_id']} | {d['host']}:{d['port']} | {d['snapshots']} | {d['file_count']} | `{d['verdict']}` | {last_j} | {top} |")
    for d in res["directories"]:
        L += ["", f"## {d['dir_id']} ({d['host']}:{d['port']})", ""]
        if not d["drift"]:
            L.append("Single snapshot, so there is no baseline yet. Files rated on first sight:")
            L.append("")
            for f in d["first_seen"]:
                if f["interest"] != "low":
                    L.append(f"- `{f['file']}`: {f['interest']} ({f['tag']}) {', '.join(f['techniques'])}")
        for s in d["drift"]:
            L += [f"### {s['from'][:10]} to {s['to'][:10]}: `{s['verdict']}` ({s['level']})", "",
                  f"J = {s['intersection']}/{s['union']} = {s['jaccard']:.2f}, weighted Jw = {s['weighted_jaccard']:.2f}, "
                  f"files {s['count_from']} to {s['count_to']}.", ""]
            if s["note"]:
                L += [s["note"], ""]
            if s["new"]:
                L.append("New files:")
                for n in s["new"]:
                    tech = f" {', '.join(n['techniques'])}" if n["techniques"] else ""
                    L.append(f"- `{n['file']}`: {n['interest']} ({n['tag']}){tech}. {n['why']}")
                L.append("")
            if s["removed"]:
                L += ["Removed: " + ", ".join(f"`{r}`" for r in s["removed"]), ""]
        for title, ms in (("Closest toolkits and directories:", d["matches"]),
                          ("Before the rebuild, the old kit matched:", d["previous_matches"])):
            if not ms:
                continue
            L += ["", title, "",
                  "| Match | J | Jw | Containment | Shared rare files | Lead |", "| --- | --- | --- | --- | --- | --- |"]
            for m in ms:
                rare = ", ".join(f"`{x}`" for x in m["shared_rare"]) or "only common tools"
                name = f"[{m['name']}]({m['report_url']})" if m["report_url"] else m["name"]
                L.append(f"| {name} | {m['jaccard']:.2f} | {m['weighted_jaccard']:.2f} | {m['containment']:.2f} | {rare} | {m['confidence'] or 'none'} |")
    L += ["", "Reference toolkits are synthetic teaching profiles modelled on the linked public reports.", ""]
    return "\n".join(L)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Jaccard drift and toolkit matching for open directory listings")
    ap.add_argument("--listings", required=True, type=Path, help="CSV or JSONL listing snapshots")
    ap.add_argument("--references", type=Path, default=DEFAULT_REFS)
    ap.add_argument("--common-tools", type=Path, default=DEFAULT_COMMON)
    ap.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    ap.add_argument("--features", choices=["names", "hashes", "both"], default="names",
                    help="What goes into the drift sets (matching always uses names)")
    ap.add_argument("--top", type=int, default=3)
    ap.add_argument("--dir", dest="only", help="Only report this dir_id")
    ap.add_argument("--output", type=Path, help="Write JSON results")
    ap.add_argument("--markdown", type=Path, help="Write a Markdown report")
    ap.add_argument("--fail-on", choices=["drift", "investigate"], help="Exit 2 for CI on WATCH+ or INVESTIGATE")
    args = ap.parse_args(argv)

    listings = load_listings(args.listings)
    if args.only:
        listings = {k: v for k, v in listings.items() if k == args.only}
    res = analyse(listings, load_references(args.references), Weights(args.common_tools), Rules(args.rules),
                  args.features, args.top)
    md = markdown(res)
    if args.output:
        args.output.write_text(json.dumps(res, indent=1) + "\n")
    if args.markdown:
        args.markdown.write_text(md)
    print(md)
    verdicts = {d["verdict"] for d in res["directories"]}
    if args.fail_on == "investigate" and "INVESTIGATE" in verdicts:
        return 2
    if args.fail_on == "drift" and verdicts & {"WATCH", "INVESTIGATE", "REBASELINE"}:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
