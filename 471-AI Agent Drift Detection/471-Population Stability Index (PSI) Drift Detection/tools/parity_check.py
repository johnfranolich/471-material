#!/usr/bin/env python3
"""Run the Python and Go implementations on the same samples and compare results.

Requires Go 1.21+ on PATH. Exits non-zero if any agent's PSI, band, verdict,
per-tool terms, series, Sightings hit count, or ranked threat actors differ.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ARGS = ["numbat=samples/numbat_agents.ndjson", "mcprecon=samples/eval_runner_07_mcprecon.jsonl",
        "mcprecon-agent=claude-code@eval-runner-07", "mcprecon-time=2026-07-17T15:00:00Z",
        "events=samples/slide11_weekly.csv", "split=2026-07-13T00:00:00Z", "series=week"]


def flags(prefix: str) -> list[str]:
    out = []
    for a in ARGS:
        k, v = a.split("=", 1)
        out += [prefix + k, v]
    return out


def key(res: dict) -> list:
    return [(a["agent_id"], a["psi"], a["band"], a["verdict"], len(a["sightings"]),
             [(b["tool"], b["contribution"]) for b in a["bins"]],
             [(s["period"], s["psi"]) for s in a.get("series") or []],
             [(t["actor"], t["confidence"], t["confidence_score"]) for t in a.get("possible_threat_actors") or []])
            for a in res["agents"]]


with tempfile.TemporaryDirectory() as d:
    py, go = Path(d) / "py.json", Path(d) / "go.json"
    subprocess.run([sys.executable, "psi_drift.py", *flags("--"), "--output", str(py)], cwd=ROOT, check=True,
                   stderr=subprocess.DEVNULL)
    binary = Path(d) / "psidrift"
    subprocess.run(["go", "-C", "go", "build", "-o", str(binary), "."], cwd=ROOT, check=True)
    subprocess.run([str(binary), *flags("-"), "-sightings", "data/ai_offensive_tool_sightings.json",
                    "-output", str(go)], cwd=ROOT, check=True, stderr=subprocess.DEVNULL)
    a, b = key(json.loads(py.read_text())), key(json.loads(go.read_text()))
    if a != b:
        print("MISMATCH between Python and Go results")
        for x, y in zip(a, b):
            if x != y:
                print(" python:", x, "\n go:    ", y)
        sys.exit(1)
    print(f"Parity OK: {len(a)} agents, identical PSI, bands, verdicts, terms, series, Sightings hits, and possible threat actors.")
