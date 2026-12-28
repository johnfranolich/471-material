"""The two decoding tools behind the lab: minusone and CyberChef-MCP.

Nothing here runs a sample. minusone rewrites the script by rule, and CyberChef only
transforms text. Both are limited by time and size.
"""
import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAX_CHARS = 200_000
DEFAULT_SERVER = HERE / "node_modules/cyberchef-mcp/src/node/mcp-server.mjs"

# minusone runs in its own process so a crash or hang in the parser cannot stop the lab.
_MINUSONE = """
import sys, pyminusone
src = sys.stdin.buffer.read().decode("utf-8")
old = getattr(pyminusone, "deobfuscate_powershell", None)
out = old(src) if old else pyminusone.deobfuscate("powershell", src)
sys.stdout.buffer.write(out.encode("utf-8"))
"""


class ToolError(Exception):
    """A tool could not produce a result. The message is safe to show the model."""


def run_minusone(text, timeout=30):
    if len(text) > MAX_CHARS:
        raise ToolError("input is too large")
    try:
        done = subprocess.run([sys.executable, "-c", _MINUSONE], input=text.encode("utf-8"),
                              capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ToolError("minusone timed out") from None
    if done.returncode:
        lines = done.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ToolError("minusone failed: " + (lines[-1][:200] if lines else "no message"))
    return done.stdout.decode("utf-8")[:MAX_CHARS]


class CyberChef:
    """Small MCP client: one CyberChef-MCP server over stdio, in offline mode."""

    def __init__(self, command=None, timeout=60):
        if command is None:
            if not DEFAULT_SERVER.exists():
                raise ToolError("CyberChef-MCP is not installed. Run: npm install")
            command = [os.environ.get("LAB_NODE", "node"), str(DEFAULT_SERVER)]
        self.timeout = timeout
        self._id = 0
        self._lines = queue.Queue()
        # The server saves a recipes.json where it starts, so start it in a throwaway folder.
        self._work = tempfile.TemporaryDirectory()
        try:
            self._proc = subprocess.Popen(
                command, cwd=self._work.name, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, encoding="utf-8", env={**os.environ, "CYBERCHEF_OFFLINE": "true"})
        except OSError as exc:
            self._work.cleanup()
            raise ToolError(f"could not start CyberChef-MCP: {exc}") from None
        threading.Thread(target=self._read, daemon=True).start()
        try:
            info = self._request("initialize", {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "471-deobfuscation-lab", "version": "1"}})
            self.version = info.get("serverInfo", {}).get("version", "unknown")
            self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        except ToolError:
            self.close()
            raise

    def _read(self):
        for line in self._proc.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _send(self, message):
        try:
            self._proc.stdin.write(json.dumps(message) + "\n")
            self._proc.stdin.flush()
        except OSError:
            raise ToolError("CyberChef-MCP stopped") from None

    def _request(self, method, params):
        self._id += 1
        self._send({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params})
        while True:
            try:
                line = self._lines.get(timeout=self.timeout)
            except queue.Empty:
                raise ToolError("CyberChef-MCP timed out") from None
            if line is None:
                self._lines.put(None)
                raise ToolError("CyberChef-MCP stopped (it needs Node 26)")
            try:
                reply = json.loads(line)
            except ValueError:
                continue
            if reply.get("id") == self._id:
                if "error" in reply:
                    raise ToolError(str(reply["error"].get("message", "MCP error"))[:300])
                return reply["result"]

    def bake(self, text, recipe):
        if len(text) > MAX_CHARS:
            raise ToolError("input is too large")
        result = self._request("tools/call", {
            "name": "cyberchef_bake", "arguments": {"input": text, "recipe": recipe}})
        out = "".join(part.get("text", "") for part in result.get("content", []))
        if result.get("isError"):
            raise ToolError(out[:300])
        return out[:MAX_CHARS]

    def close(self):
        self._proc.kill()
        self._proc.wait()
        self._proc.stdin.close()
        self._proc.stdout.close()
        self._work.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


# --- The only CyberChef recipes the lab or the model can use ------------------------------

_B64 = {"op": "From Base64", "args": ["A-Za-z0-9+/=", True, False]}
_CODES = {"op": "From Charcode", "args": ["Space", 10]}
RECIPES = {
    "base64_utf8": [_B64, {"op": "Decode text", "args": ["UTF-8 (65001)"]}],
    "base64_utf16": [_B64, {"op": "Decode text", "args": ["UTF-16LE (1200)"]}],
    "base64_deflate": [_B64, {"op": "Raw Inflate", "args": [0, 0, "Adaptive", False, False]}],
    "base64_gzip": [_B64, {"op": "Gunzip", "args": []}],
    "reverse": [{"op": "Reverse", "args": ["Character"]}],
    "char_codes": [_CODES],
    "xor_char_codes": [_CODES],  # the XOR step is added with the key
}
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
_NUMBER_RUN = re.compile(r"\d+(?:[^0-9]{1,3}\d+){3,}")
_QUOTED = re.compile(r"\"([^\"]*)\"|'([^']*)'")


def base64_runs(text):
    return [m.group() for m in _BASE64_RUN.finditer(text) if len(m.group()) % 4 == 0]


def select(text, recipe):
    """Pick the part of a script a recipe should work on: its longest matching run."""
    if recipe.startswith("base64"):
        found = base64_runs(text)
    elif recipe.endswith("char_codes"):
        found = _NUMBER_RUN.findall(text)
    else:
        found = [a or b for a, b in _QUOTED.findall(text)]
    if not found:
        raise ToolError(f"nothing in that text looks like input for {recipe}")
    return max(found, key=len)


def parse_key(key):
    text = str(key if key is not None else "").strip()
    try:
        value = int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        value = -1
    if not 0 <= value <= 255:
        raise ToolError("xor_char_codes needs a key from 0 to 255, such as 63 or 0x3F")
    return value


def decode(chef, text, recipe, key=None):
    """Run one approved recipe through CyberChef."""
    if recipe not in RECIPES:
        raise ToolError("unknown recipe. Use one of: " + ", ".join(RECIPES))
    steps = list(RECIPES[recipe])
    if recipe == "xor_char_codes":
        steps.append({"op": "XOR", "args": [
            {"option": "Hex", "string": f"{parse_key(key):02x}"}, "Standard", False]})
    if recipe.endswith("char_codes"):
        text = " ".join(re.findall(r"\d+", text))
    out = chef.bake(text, steps)
    if not out.strip():
        raise ToolError("the recipe produced no text")
    return out


def looks_like_text(text):
    good = sum(c in "\r\n\t" or " " <= c <= "~" for c in text)
    return bool(text) and good / len(text) > 0.95
