#!/usr/bin/env python3
"""Compare ways to recover network indicators from obfuscated PowerShell, without running it."""
import argparse
import json
import os
import re
import sys
import time
from importlib import metadata
from pathlib import Path

import lab_tools
import llm_agent
from lab_tools import ToolError

HERE = Path(__file__).resolve().parent
ARMS = {
    "minusone": "minusone alone",
    "static": "minusone, plus CyberChef on Base64 layers",
    "llm": "LLM alone",
    "llm-tools": "LLM choosing minusone and CyberChef steps",
}
_URL = re.compile(r"https?://[A-Za-z0-9.-]+(?::\d+)?(?:[/?#][^\s'\"`<>|;)\]}]*)?", re.I)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"
_IP = re.compile(rf"(?<![\w.])(?:{_OCTET}\.){{3}}{_OCTET}(?![\w]|\.\d)")


# --- Indicators and scoring ---------------------------------------------------------------

def normalize(item):
    """Lowercase the scheme and host only, since URL paths can be case-sensitive."""
    item = item.strip().rstrip(".,")
    match = re.match(r"(https?://[^/?#]+)(.*)", item, re.I | re.S)
    return match.group(1).lower() + match.group(2) if match else item


def extract(text):
    """URLs, then IPs that are not already part of a URL."""
    urls = [normalize(m) for m in _URL.findall(text)]
    return list(dict.fromkeys(urls + _IP.findall(_URL.sub(" ", text))))


def score(result, truth, script):
    """Compare reported indicators with the key and check each has evidence."""
    expected = {normalize(i) for i in truth["indicators"]}
    decoys = {normalize(i) for i in truth.get("decoys", [])}
    reported = {normalize(i) for i in result["reported"] if i.strip()}
    evidence = [script] + [s["output"] for s in result["steps"] if "output" in s]
    seen = {i for text in evidence for i in extract(text)}
    return {
        "found": sorted(expected & reported),
        "missed": sorted(expected - reported),
        "wrong": sorted(reported - expected),
        "decoys_reported": sorted(reported & decoys),
        # Not produced by any tool and not in the script: the model worked it out or made it up.
        "unverified": sorted(reported - seen),
    }


def totals(rows):
    count = {k: sum(len(r[k]) for r in rows)
             for k in ("found", "missed", "wrong", "decoys_reported", "unverified")}
    given, wanted = count["found"] + count["wrong"], count["found"] + count["missed"]
    return {**count,
            "precision": round(count["found"] / given, 3) if given else None,
            "recall": round(count["found"] / wanted, 3) if wanted else None,
            "samples_correct": sum(not r["missed"] and not r["wrong"] and not r.get("error")
                                   for r in rows),
            "errors": sum(bool(r.get("error")) for r in rows),
            "seconds": round(sum(r["seconds"] for r in rows), 1)}


# --- The two arms without a model ---------------------------------------------------------

def minusone_only(script):
    output = lab_tools.run_minusone(script)
    return {"reported": extract(output), "steps": [{"tool": "minusone", "output": output}]}


def static_pipeline(script, chef, max_layers=5):
    """minusone, then CyberChef on any Base64 it leaves behind, repeated for each layer.

    It never tries reversal, character codes or XOR. Adding them is a student exercise.
    """
    steps, reported, queue, seen = [], [], [script], set()
    for _ in range(max_layers):
        following = []
        for text in queue:
            try:
                clean = lab_tools.run_minusone(text)
                steps.append({"tool": "minusone", "output": clean})
            except ToolError as exc:
                steps.append({"tool": "minusone", "error": str(exc)})
                clean = text
            reported += extract(clean)
            for blob in lab_tools.base64_runs(clean):
                if blob in seen:
                    continue
                seen.add(blob)
                for recipe in ("base64_utf16", "base64_deflate", "base64_gzip", "base64_utf8"):
                    try:
                        output = lab_tools.decode(chef, blob, recipe)
                    except ToolError:
                        continue
                    if lab_tools.looks_like_text(output):
                        steps.append({"tool": "decode", "arguments": {"recipe": recipe},
                                      "output": output})
                        following.append(output)
                        break
        if not following:
            break
        queue = following
    return {"reported": list(dict.fromkeys(reported)), "steps": steps}


# --- Running and reporting ----------------------------------------------------------------

def run(samples, arms, chef=None, model=None, log=lambda _: None):
    key = json.loads((samples / "answer_key.json").read_text(encoding="utf-8"))
    results = {arm: {} for arm in arms}
    for name, truth in key.items():
        script = (samples / f"{name}.ps1").read_text(encoding="utf-8")
        for arm in arms:
            start = time.monotonic()
            try:
                if arm == "minusone":
                    result = minusone_only(script)
                elif arm == "static":
                    result = static_pipeline(script, chef)
                elif arm == "llm":
                    result = llm_agent.llm_only(script, model)
                else:
                    result = llm_agent.llm_with_tools(script, model, chef)
            except ToolError as exc:
                result = {"reported": [], "steps": [], "error": str(exc)}
            row = {**result, **score(result, truth, script),
                   "seconds": round(time.monotonic() - start, 1)}
            results[arm][name] = row
            log(f"{name:22} {arm:10} {cell(row)}")
    return {"arms": results, "totals": {a: totals(list(r.values())) for a, r in results.items()},
            "answer_key": key}


def cell(row):
    if row.get("error"):
        return "error"
    parts = [f"{len(row[k])} {word}" for k, word in
             (("found", "found"), ("missed", "missed"), ("wrong", "wrong")) if row[k]]
    text = ", ".join(parts) or "none reported"
    return text + (" (decoy)" if row["decoys_reported"] else "")


def percent(value):
    return "n/a" if value is None else f"{value:.0%}"


def markdown(report):
    count = len(report["answer_key"])
    lines = ["# PowerShell Deobfuscation Results", "",
             *(f"- {name}: {value}" for name, value in report["setup"].items()), "",
             "| Method | Samples correct | Recall | Precision | Wrong | Decoys | Unverified | Errors | Seconds |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    for arm, t in report["totals"].items():
        lines.append(f"| {ARMS[arm]} | {t['samples_correct']}/{count} | {percent(t['recall'])} | "
                     f"{percent(t['precision'])} | {t['wrong']} | {t['decoys_reported']} | "
                     f"{t['unverified']} | {t['errors']} | {t['seconds']} |")
    lines += ["", "Unverified means the indicator is not in the script or any tool output, so an "
              "analyst has to check it by hand. It can still be right.", "", "## By sample", "",
              "| Sample | Technique | " + " | ".join(report["arms"]) + " |",
              "| --- | --- |" + " --- |" * len(report["arms"])]
    for name, truth in report["answer_key"].items():
        lines.append(f"| {name} | {truth['technique']} | " +
                     " | ".join(cell(rows[name]) for rows in report["arms"].values()) + " |")
    wrong = [f"- {name}, {arm}: `{item.replace('`', '')[:200]}`"
             for arm, rows in report["arms"].items() for name, r in rows.items() for item in r["wrong"]]
    if wrong:
        lines += ["", "## Wrong answers", "", *wrong]
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arms", default="minusone,static",
                        help="comma-separated: " + ", ".join(ARMS) + " (default: %(default)s)")
    parser.add_argument("--model", help="Ollama model for the llm arms, such as qwen3:4b")
    parser.add_argument("--ollama", default=os.environ.get("LAB_OLLAMA", "http://127.0.0.1:11434"),
                        help="Ollama address")
    parser.add_argument("--think", action="store_true", help="let the model reason first (slower)")
    parser.add_argument("--samples", type=Path, default=HERE / "samples")
    parser.add_argument("--out", type=Path, default=HERE / "reports/latest",
                        help="report path without an extension (default: reports/latest)")
    args = parser.parse_args(argv)
    arms = list(dict.fromkeys(a.strip() for a in args.arms.split(",")))
    if set(arms) - set(ARMS):
        parser.error("unknown arm: " + ", ".join(sorted(set(arms) - set(ARMS))))
    if any(a.startswith("llm") for a in arms) and not args.model:
        parser.error("the llm arms need --model")
    chef = None
    try:
        setup = {}
        if arms != ["llm"]:
            try:
                setup["minusone"] = metadata.version("pyminusone")
            except metadata.PackageNotFoundError:
                raise ToolError("minusone is not installed. Run: pip install -r requirements.txt") from None
        if {"static", "llm-tools"} & set(arms):
            chef = lab_tools.CyberChef()
            setup["CyberChef-MCP"] = chef.version
        model = None
        if args.model:
            model = llm_agent.Ollama(args.model, args.ollama, think=args.think)
            setup["Model"] = args.model + (" (thinking on)" if args.think else " (thinking off)")
        report = {"setup": setup, **run(args.samples, arms, chef, model, lambda m: print(m, flush=True))}
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        if chef:
            chef.close()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    text = markdown(report)
    Path(f"{args.out}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    Path(f"{args.out}.md").write_text(text, encoding="utf-8")
    print("\n" + text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
