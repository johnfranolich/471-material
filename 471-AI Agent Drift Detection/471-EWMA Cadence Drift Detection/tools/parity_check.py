#!/usr/bin/env python3
"""Run the Python and Go implementations on every sample scenario and compare results.

Requires Go 1.21+ on PATH. Exits non-zero if any agent's verdict, level, baseline, series,
runs, alert, Sightings hits, notes, or ranked possible threat actors differ.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = {
    "slide40-spec": ["events=samples/slide40_query_bursts.csv", "split=2026-07-15T16:00:00Z", "baseline-mean=34", "ucl=78"],
    "slide40-learned": ["events=samples/slide40_query_bursts.csv", "split=2026-07-15T16:00:00Z"],
    "slide40-robust": ["events=samples/slide40_query_bursts.csv", "split=2026-07-15T16:00:00Z", "robust=", "metric=sessions"],
    "signins": ["events=samples/azure_signins.csv", "interval=300", "baseline-start=2026-07-14T08:00:00Z",
                "baseline-end=2026-07-14T20:00:00Z", "current-start=2026-07-15T08:00:00Z"],
    "signin-errors": ["events=samples/azure_signins.csv", "interval=300", "metric=errors", "baseline-start=2026-07-14T08:00:00Z",
                      "baseline-end=2026-07-14T20:00:00Z", "current-start=2026-07-15T08:00:00Z"],
    "numbat": ["numbat=samples/numbat_cadence.ndjson", "split=2026-07-16T10:00:00Z",
               "mcprecon=samples/eval_runner_07_mcprecon.jsonl", "mcprecon-agent=claude-code@eval-runner-07"],
}


def flags(prefix: str, args: list[str]) -> list[str]:
    out = []
    for a in args:
        k, v = a.split("=", 1)
        out += [prefix + k] + ([v] if v else [])
    return out


def key(res: dict) -> list:
    return [(a["agent_id"], a["verdict"], a["level"], a.get("baseline"), a.get("series"), a.get("runs"), a.get("alert"),
             a.get("behaviour_tags"), a["observed_techniques"], a["notes"],
             [(h["evidence"], h["sightings_key"], h["max_fidelity"]) for h in a["sightings"]],
             [(t["actor"], t["confidence"], t["confidence_score"]) for t in a["possible_threat_actors"]])
            for a in res["agents"]]


with tempfile.TemporaryDirectory() as d:
    binary = Path(d) / "ewmadrift"
    subprocess.run(["go", "-C", "go", "build", "-o", str(binary), "."], cwd=ROOT, check=True)
    failed = False
    for name, args in SCENARIOS.items():
        py, go = Path(d) / f"{name}.py.json", Path(d) / f"{name}.go.json"
        subprocess.run([sys.executable, "ewma_drift.py", *flags("--", args), "--output", str(py)], cwd=ROOT,
                       check=True, stderr=subprocess.DEVNULL)
        subprocess.run([str(binary), *flags("-", args), "-output", str(go)], cwd=ROOT, check=True,
                       stderr=subprocess.DEVNULL)
        a, b = key(json.loads(py.read_text())), key(json.loads(go.read_text()))
        if a != b:
            failed = True
            print(f"MISMATCH in {name}")
            for x, y in zip(a, b):
                if x != y:
                    for i, (u, v) in enumerate(zip(x, y)):
                        if u != v:
                            print(f"  {x[0]} field {i}:\n   python: {str(u)[:400]}\n   go:     {str(v)[:400]}")
        else:
            print(f"Parity OK: {name} ({len(a)} agents)")
    sys.exit(1 if failed else 0)
