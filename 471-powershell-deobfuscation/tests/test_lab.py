import json
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import deobfuscation_lab as lab  # noqa: E402
import lab_tools  # noqa: E402
import llm_agent  # noqa: E402
from lab_tools import ToolError  # noqa: E402

try:
    import pyminusone  # noqa: F401
    HAVE_MINUSONE = True
except ImportError:
    HAVE_MINUSONE = False


def sample(name):
    return (ROOT / "samples" / f"{name}.ps1").read_text(encoding="utf-8")


class FakeChef:
    """Records what would be sent to CyberChef."""
    def __init__(self, output="decoded"):
        self.output, self.calls = output, []

    def bake(self, text, recipe):
        self.calls.append((text, recipe))
        return self.output


class FakeModel:
    def __init__(self, *replies):
        self.replies, self.seen = list(replies), []

    def chat(self, messages, **extra):
        self.seen.append((list(messages), extra))
        return self.replies.pop(0)


def tool_call(name, **arguments):
    return {"role": "assistant", "content": "",
            "tool_calls": [{"function": {"name": name, "arguments": arguments}}]}


def answer(*indicators):
    return {"role": "assistant", "content": json.dumps({"indicators": indicators})}


class Extraction(unittest.TestCase):
    def test_url_and_separate_ip(self):
        self.assertEqual(lab.extract("get 'http://192.0.2.10:8080/a' then 198.51.100.23"),
                         ["http://192.0.2.10:8080/a", "198.51.100.23"])

    def test_incomplete_url_and_version_number_are_ignored(self):
        self.assertEqual(lab.extract('"https://" + $h; version 1.2.3.4.5 and 999.1.1.1'), [])

    def test_only_host_case_is_ignored(self):
        self.assertEqual(lab.normalize("HTTPS://Example.COM/Path."), "https://example.com/Path")


class Scoring(unittest.TestCase):
    def test_found_missed_wrong_and_unverified(self):
        row = lab.score({"reported": ["https://a.example/x", "https://b.example/y"], "steps": []},
                        {"indicators": ["https://a.example/x", "192.0.2.1"]}, "'https://a.example/x'")
        self.assertEqual((row["found"], row["missed"], row["wrong"], row["unverified"]),
                         (["https://a.example/x"], ["192.0.2.1"], ["https://b.example/y"],
                          ["https://b.example/y"]))

    def test_decoy_counts_as_wrong(self):
        row = lab.score({"reported": ["https://d.example/"], "steps": []},
                        {"indicators": [], "decoys": ["https://d.example/"]}, "# https://d.example/")
        self.assertEqual(row["wrong"], row["decoys_reported"])

    def test_error_on_empty_sample_is_not_correct(self):
        row = {"found": [], "missed": [], "wrong": [], "decoys_reported": [], "unverified": [],
               "seconds": 0, "error": "timed out"}
        self.assertEqual(lab.totals([row])["samples_correct"], 0)


class Samples(unittest.TestCase):
    KEY = json.loads((ROOT / "samples/answer_key.json").read_text(encoding="utf-8"))

    def test_ten_samples_match_key(self):
        self.assertEqual({p.stem for p in (ROOT / "samples").glob("*.ps1")}, set(self.KEY))
        self.assertEqual(len(self.KEY), 10)

    def test_every_indicator_is_reserved_for_documentation(self):
        safe = re.compile(r"(https?://)?([a-z]+\.example\.(com|net|org)|192\.0\.2\.\d+|"
                          r"198\.51\.100\.\d+|203\.0\.113\.\d+)(:\d+)?(/.*)?")
        for name, truth in self.KEY.items():
            for item in truth["indicators"] + truth.get("decoys", []):
                self.assertRegex(item, rf"^{safe.pattern}$", name)


class Decoding(unittest.TestCase):
    def test_selects_payload(self):
        self.assertTrue(lab_tools.select(sample("07_encoded_command"), "base64_utf16").startswith("JABo"))
        self.assertTrue(lab_tools.select(sample("09_xor"), "xor_char_codes").startswith("104 ,77"))
        with self.assertRaises(ToolError):
            lab_tools.select("Write-Output 1", "base64_utf8")

    def test_xor_key_formats(self):
        self.assertEqual(lab_tools.parse_key("0x3F"), lab_tools.parse_key(63))
        for bad in (None, "", "zz", "256", "-1"):
            with self.assertRaises(ToolError):
                lab_tools.parse_key(bad)

    def test_only_approved_recipes_run(self):
        chef = FakeChef()
        with self.assertRaises(ToolError):
            lab_tools.decode(chef, "x", "HTTP request")
        self.assertEqual(chef.calls, [])

    def test_server_that_exits_is_reported(self):
        with self.assertRaises(ToolError):
            lab_tools.CyberChef([sys.executable, "-c", "pass"], timeout=10)

    def test_silent_server_times_out(self):
        with self.assertRaisesRegex(ToolError, "timed out"):
            lab_tools.CyberChef([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5)


class Agent(unittest.TestCase):
    def test_tool_output_becomes_evidence(self):
        script = "[Text]('" + "QUJD" * 8 + "')"
        model = FakeModel(tool_call("decode", source="script", recipe="base64_utf8"),
                          {"role": "assistant", "content": "done"}, answer("https://a.example/x"))
        result = llm_agent.llm_with_tools(script, model, FakeChef("get https://a.example/x"))
        row = lab.score(result, {"indicators": ["https://a.example/x"]}, script)
        self.assertEqual((len(row["found"]), row["unverified"]), (1, []))

    def test_model_cannot_launder_a_guess_through_a_tool(self):
        chef = FakeChef()
        call = tool_call("decode", source="script", recipe="reverse", text="x/elpmaxe.a//:sptth")
        model = FakeModel(call, {"role": "assistant", "content": ""}, answer())
        result = llm_agent.llm_with_tools("Write-Output 1", model, chef)
        self.assertIn("exact piece", result["steps"][0]["error"])
        self.assertEqual(chef.calls, [])

    def test_bad_calls_and_step_limit(self):
        model = FakeModel(*[tool_call("shell", source="script")] * 3, answer())
        result = llm_agent.llm_with_tools("x", model, FakeChef(), max_calls=3)
        self.assertEqual([s["error"] for s in result["steps"]], ["unknown tool. Use minusone or decode"] * 3)

    def test_model_failure_keeps_steps(self):
        with mock.patch.object(FakeModel, "chat", side_effect=ToolError("down")):
            self.assertEqual(llm_agent.llm_with_tools("x", FakeModel(), None)["error"], "down")


@unittest.skipUnless(HAVE_MINUSONE, "pyminusone is not installed")
class WithMinusone(unittest.TestCase):
    def test_solves_string_samples_and_ignores_comment_decoy(self):
        for name in ("01_direct", "02_concat", "03_format_reorder", "06_base64", "10_injection_runtime"):
            self.assertEqual(sorted(lab.minusone_only(sample(name))["reported"]),
                             sorted(Samples.KEY[name]["indicators"]), name)


@unittest.skipUnless(HAVE_MINUSONE and lab_tools.DEFAULT_SERVER.exists(), "CyberChef-MCP is not installed")
class WithCyberChef(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.chef = lab_tools.CyberChef()
        cls.addClassCleanup(cls.chef.close)

    def test_static_pipeline_handles_layers(self):
        for name in ("07_encoded_command", "08_compressed"):
            self.assertEqual(sorted(lab.static_pipeline(sample(name), self.chef)["reported"]),
                             sorted(Samples.KEY[name]["indicators"]), name)

    def test_remaining_samples_are_solvable_with_the_model_tools(self):
        for name, recipe, key in (("04_reverse", "reverse", None), ("05_char_codes", "char_codes", None),
                                  ("09_xor", "xor_char_codes", "0x3F")):
            text = sample(name)
            decoded = lab_tools.decode(self.chef, lab_tools.select(text, recipe), recipe, key)
            self.assertEqual(lab.extract(lab_tools.run_minusone(decoded)),
                             Samples.KEY[name]["indicators"], name)

    def test_unknown_operation_is_an_error(self):
        with self.assertRaises(ToolError):
            self.chef.bake("x", [{"op": "Nope", "args": []}])


if __name__ == "__main__":
    unittest.main()
