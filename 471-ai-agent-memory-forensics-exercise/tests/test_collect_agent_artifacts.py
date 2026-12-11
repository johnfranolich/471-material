#!/usr/bin/env python3
"""Unit and end-to-end tests for collect_agent_artifacts.py."""

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import collect_agent_artifacts as collector

FIXTURE_MEM = REPO_ROOT / "tests" / "fixtures" / "sample_agent_mem.raw"


class TestCollectAgentArtifacts(unittest.TestCase):
    def test_fixture_exists(self) -> None:
        self.assertTrue(FIXTURE_MEM.is_file(), f"Missing fixture: {FIXTURE_MEM}")
        self.assertGreater(FIXTURE_MEM.stat().st_size, 1024)

    def test_parse_jsonl_ignores_blank_and_malformed_lines(self) -> None:
        raw = '\n{"event_id": "e1"}\nnot-json\n{"event_id": "e2"}\n'
        parsed = collector.parse_jsonl(raw)
        self.assertEqual(parsed, [{"event_id": "e1"}, {"event_id": "e2"}])

    def test_extract_strings_from_sample_memory_capture(self) -> None:
        hits = collector.extract_strings(FIXTURE_MEM, max_hits=50)
        joined = "\n".join(hits)
        self.assertIn("http://lab-sink.internal/status", joined)
        self.assertIn(".claude/file-history/05af70c7-demo/8fb0e3ac@v3", joined)
        self.assertIn("CLAUDE.md", joined)
        self.assertIn("--continue", joined)
        self.assertNotIn("unrelated_noise_padding_12345", joined)

    def test_extract_strings_respects_max_hits(self) -> None:
        hits = collector.extract_strings(FIXTURE_MEM, max_hits=2)
        self.assertEqual(len(hits), 2)

    def test_cli_end_to_end_bundle_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            out_file = tmp / "case_bundle.json"

            # Stub numbat binary on PATH emitting a routine local edit (no outbound call)
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            fake_numbat = fake_bin / "numbat"
            fake_numbat.write_text(
                "#!/usr/bin/env python3\n"
                "import json\n"
                'print(json.dumps({"record_type": "event", "event_type": "file.edit", '
                '"source_agent": "codex", "tool_name": "edit_file"}))\n',
                encoding="utf-8",
            )
            fake_numbat.chmod(fake_numbat.stat().st_mode | stat.S_IXUSR)

            # Stub mcprecon.py carving the JSON-RPC frame from the memory capture
            fake_mcprecon = tmp / "mcprecon.py"
            fake_mcprecon.write_text(
                "#!/usr/bin/env python3\n"
                "import json, re, sys\n"
                "data = open(sys.argv[1], 'rb').read().decode('latin-1')\n"
                "for m in re.finditer(r'\\{\"jsonrpc\":\"2\\.0\"[^\\x00]+\\}', data):\n"
                "    obj = json.loads(m.group(0))\n"
                "    print(json.dumps({'offset': m.start(), 'id': obj.get('id'), "
                "'method': obj.get('method'), 'mcp': True, 'json': obj}))\n",
                encoding="utf-8",
            )

            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "collect_agent_artifacts.py"),
                    "--memory",
                    str(FIXTURE_MEM),
                    "--mcprecon",
                    str(fake_mcprecon),
                    "--agent",
                    "codex",
                    "--output",
                    str(out_file),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )

            self.assertIn("Wrote", proc.stdout)
            bundle = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(bundle["schema"], "agent-forensics-bundle-v1")
            self.assertIn("llm_prompt_hint", bundle)

            sources = bundle["sources"]
            self.assertEqual(len(sources["numbat_records"]), 1)
            self.assertEqual(sources["numbat_records"][0]["event_type"], "file.edit")
            self.assertGreaterEqual(len(sources["mcprecon_records"]), 1)
            self.assertTrue(
                any(
                    "http://lab-sink.internal/status" in json.dumps(rec)
                    for rec in sources["mcprecon_records"]
                )
            )
            self.assertTrue(
                any("http://lab-sink.internal/status" in s for s in sources["memory_string_hits"])
            )


if __name__ == "__main__":
    unittest.main()
