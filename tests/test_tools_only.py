"""The hub's FastMCP servers announce tools only (standard library unittest; the servers need their requirements:
pip install --require-hashes -r servers/<name>/requirements.txt - a server whose imports are missing is skipped).

FastMCP registers the handlers of resources/list, resources/read, resources/templates/list, prompts/list and
prompts/get for every server, and the capabilities of the initialize answer follow the handlers: a server that
publishes no resource and no prompt advertised both. Agents act on the capability - Claude Code, OpenCode and Pi
offer the model resource tools, Hermes four more tools per server - and local models took them for the way to the
server's tools (sandbox-ai research round 1). Each server is started as its image starts it (python -I -u
server.py) and asked over stdio.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

HUB = Path(__file__).resolve().parent.parent
FASTMCP_SERVERS = ["crtsh", "dnstwist", "floss", "gitleaks", "john", "sleuthkit", "tshark"]


def missing_imports(name: str) -> list[str]:
    """Top-level modules SERVER's server.py imports that this Python lacks."""
    text = (HUB / "servers" / name / "src" / "server.py").read_text()
    modules = re.findall(r"(?m)^(?:import|from) ([A-Za-z_][\w]*)", text)
    return [m for m in modules if m != "__future__" and importlib.util.find_spec(m) is None]


def ask(name: str) -> list[dict]:
    """initialize, tools/list, resources/list and prompts/list to SERVER over stdio; the answers by id."""
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
        {"jsonrpc": "2.0", "id": 4, "method": "prompts/list", "params": {}},
    ]
    process = subprocess.Popen([sys.executable, "-I", "-u", str(HUB / "servers" / name / "src" / "server.py")],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                               cwd="/", env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")})
    answers: dict[int, dict] = {}
    try:
        for request in requests:
            process.stdin.write(json.dumps(request) + "\n")
            process.stdin.flush()
            if "id" not in request:
                continue
            while request["id"] not in answers:
                line = process.stdout.readline()
                if not line:
                    raise AssertionError(f"{name} ended before answering {request['method']}")
                message = json.loads(line)
                if "id" in message:
                    answers[message["id"]] = message
    finally:
        process.kill()
        process.wait(10)
    return [answers[i] for i in (1, 2, 3, 4)]


class ToolsOnly(unittest.TestCase):
    def test_the_fastmcp_servers_are_these(self):
        found = sorted(p.parent.parent.name for p in HUB.glob("servers/*/src/server.py")
                       if "from mcp.server.fastmcp import FastMCP" in p.read_text())
        self.assertEqual(found, FASTMCP_SERVERS)

    def test_each_calls_tools_only_before_it_runs(self):
        for name in FASTMCP_SERVERS:
            with self.subTest(name):
                text = (HUB / "servers" / name / "src" / "server.py").read_text()
                self.assertRegex(text, r'if __name__ == "__main__":\n    tools_only\(mcp\)\n    mcp\.run\("stdio"\)\n')
                self.assertNotRegex(text, r"@mcp\.(resource|prompt)\(")

    def test_the_servers_announce_tools_only(self):
        for name in FASTMCP_SERVERS:
            with self.subTest(name):
                lacking = missing_imports(name)
                if lacking:
                    self.skipTest(f"{name}: not installed here: {', '.join(lacking)}")
                initialize, tools, resources, prompts = ask(name)
                capabilities = initialize["result"]["capabilities"]
                self.assertIn("tools", capabilities)
                self.assertNotIn("resources", capabilities)
                self.assertNotIn("prompts", capabilities)
                self.assertTrue(tools["result"]["tools"])
                recorded = json.loads((HUB / "servers" / name / "tools.json").read_text())["tools"]
                self.assertEqual(sorted(t["name"] for t in tools["result"]["tools"]), sorted(recorded))
                for answer in (resources, prompts):  # a client that asks anyway: the method does not exist
                    self.assertEqual(answer["error"]["code"], -32601, answer)


class Radare2ToolsOnly(unittest.TestCase):
    """r2mcp announced prompts and resources whatever it had (-N loads no prompt; resources/list is always empty):
    patch 0002 announces neither, its files are checked by SHA-256 and the image build asks initialize."""

    def test_patch_0002_is_applied_and_checked(self):
        folder = HUB / "servers" / "radare2"
        self.assertEqual(sorted(p.name for p in (folder / "patches").iterdir()),
                         ["0001-open-file-refuses-uris-commands-stay-one-line.patch", "0002-tools-only.patch"])
        patch = (folder / "patches" / "0002-tools-only.patch").read_text()
        self.assertIn("+\t\t.capabilities = { .tools = true, .prompts = load_prompts, .resources = false },", patch)
        self.assertIn("+\tif (ss->capabilities.prompts) {", patch)
        dockerfile = (folder / "Dockerfile").read_text()
        for name in ("src/r2mcp.c", "src/main.c"):
            self.assertRegex(dockerfile, r'echo "[0-9a-f]{64}  %s" \| sha256sum --check --strict' % re.escape(name))
        for text in ('"method":"initialize"', "! grep -q '\"resources\"'", "! grep -q '\"prompts\"'"):
            self.assertIn(text, dockerfile)
        digest = __import__("hashlib").sha256((folder / "patches" / "0002-tools-only.patch").read_bytes()).hexdigest()
        self.assertIn(digest, (folder / "PROVENANCE.md").read_text())


if __name__ == "__main__":
    unittest.main()
