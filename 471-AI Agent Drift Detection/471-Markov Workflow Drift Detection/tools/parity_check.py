#!/usr/bin/env python3
"""Run the Python and Go implementations on every sample scenario and compare results.

Requires Go 1.21+ on PATH. Exits non-zero if any agent's verdict, level, session scores,
flags, rare steps, Sightings hits, or ranked possible threat actors differ.
"""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = {
    "slide27": ["events=samples/slide27_workflows.csv", "split=2026-07-13T00:00:00Z"],
    "slide28": ["events=samples/slide28_sequences.csv", "spec-matrix=samples/slide28_matrix.json"],
    "slide41": ["events=samples/slide41_eval_sessions.csv", "split=2026-07-15T00:00:00Z"],
    "numbat": ["numbat=samples/numbat_workflows.ndjson", "split=2026-07-13T00:00:00Z",
               "mcprecon=samples/eval_runner_07_mcprecon.jsonl", "mcprecon-agent=claude-code@eval-runner-07"],
}


def flags(prefix: str, args: list[str]) -> list[str]:
    out = []
    for a in args:
        k, v = a.split("=", 1)
        out += [prefix + k, v]
    return out


def key(res: dict) -> list:
    return [(a["agent_id"], a["verdict"], a["level"], a.get("flagged_sessions", 0), a.get("threshold"),
             [(s["session_id"], s["log_likelihood"], s["avg_log_p"], s["chain_probability"], s["flag"],
               s["rare_steps"], s["techniques"]) for s in a["sessions"]],
             [(h["evidence"], h["sightings_key"], h["max_fidelity"]) for h in a["sightings"]],
             [(t["actor"], t["confidence"], t["confidence_score"]) for t in a["possible_threat_actors"]])
            for a in res["agents"]]


with tempfile.TemporaryDirectory() as d:
    binary = Path(d) / "markovdrift"
    subprocess.run(["go", "-C", "go", "build", "-o", str(binary), "."], cwd=ROOT, check=True)
    failed = False
    for name, args in SCENARIOS.items():
        py, go = Path(d) / f"{name}.py.json", Path(d) / f"{name}.go.json"
        subprocess.run([sys.executable, "markov_drift.py", *flags("--", args), "--output", str(py)], cwd=ROOT,
                       check=True, stderr=subprocess.DEVNULL)
        subprocess.run([str(binary), *flags("-", args), "-output", str(go)], cwd=ROOT, check=True,
                       stderr=subprocess.DEVNULL)
        a, b = key(json.loads(py.read_text())), key(json.loads(go.read_text()))
        if a != b:
            failed = True
            print(f"MISMATCH in {name}")
            for x, y in zip(a, b):
                if x != y:
                    print(" python:", x, "\n go:    ", y)
        else:
            print(f"Parity OK: {name} ({len(a)} agents)")
    sys.exit(1 if failed else 0)
