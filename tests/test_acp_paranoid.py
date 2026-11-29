"""Paranoid level of the ACP agent: selectable everywhere a level can be chosen, High stays the default.

The agent runs as a subprocess in its offline echo mode (no model provider, Mellum2 off), spoken to over ACP
JSON-RPC on stdio, so these tests also cover the gateway run behind each level. Invented values only.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "acp" / "agent.py"
LEVELS = ROOT / "acp" / "levels.py"


def rpc(i, method, params):
    return json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params})


def run_agent(cwd: str, prompts: list[str], client_caps: dict | None = None) -> list[dict]:
    """initialize, session/new, then each prompt in order; returns every message the agent sent."""
    lines = [rpc(1, "initialize", {"protocolVersion": 1, "clientCapabilities": client_caps or {}}),
             rpc(2, "session/new", {"cwd": cwd, "mcpServers": []})]
    env = {k: v for k, v in os.environ.items() if not k.startswith(("MELLUM_", "PGW_"))}
    proc = subprocess.Popen([sys.executable, str(AGENT), "--echo"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True, env=env)
    proc.stdin.write("\n".join(lines) + "\n")
    proc.stdin.flush()
    out = []

    def read_until(request_id):
        for line in proc.stdout:
            msg = json.loads(line)
            out.append(msg)
            if msg.get("id") == request_id and "method" not in msg:
                return msg
        raise AssertionError(f"agent closed before answering request {request_id}")

    read_until(2)
    session_id = next(m["result"]["sessionId"] for m in out if m.get("id") == 2)
    for n, text in enumerate(prompts, start=3):
        proc.stdin.write(rpc(n, "session/prompt", {"sessionId": session_id,
                                                   "prompt": [{"type": "text", "text": text}]}) + "\n")
        proc.stdin.flush()
        read_until(n)
    proc.stdin.close()
    out += [json.loads(line) for line in proc.stdout]  # updates sent after the last reply
    proc.stdout.close()
    proc.wait(timeout=60)
    return out


def updates(messages, kind):
    return [m["params"]["update"] for m in messages
            if m.get("method") == "session/update" and m["params"]["update"].get("sessionUpdate") == kind]


def chunks(messages):
    return "".join(u["content"]["text"] for u in updates(messages, "agent_message_chunk"))


class ParanoidLevelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        Path(self.tmp.name, "README.md").write_text("demo repo\n")

    def test_offered_in_selectors_and_command_high_default(self):
        out = run_agent(self.tmp.name, [])
        new = next(m["result"] for m in out if m.get("id") == 2)
        option = new["configOptions"][0]
        values = [o["value"] for o in option["options"][0]["options"]]
        self.assertEqual(values, ["paranoid", "high", "medium", "low"])
        self.assertEqual(option["currentValue"], "high")
        self.assertEqual(new["modes"]["currentModeId"], "high")
        self.assertIn("paranoid", [m["id"] for m in new["modes"]["availableModes"]])
        command = updates(out, "available_commands_update")[0]["availableCommands"][0]
        self.assertEqual(command["input"]["hint"], "low | medium | high | paranoid")

    def test_level_command_switches_to_paranoid(self):
        out = run_agent(self.tmp.name, ["/level paranoid", "/level"])
        current = [u["configOptions"][0]["currentValue"] for u in updates(out, "config_option_update")]
        self.assertEqual(current, ["paranoid"])
        self.assertEqual([u["currentModeId"] for u in updates(out, "current_mode_update")], ["paranoid"])
        text = chunks(out)
        self.assertIn("Privacy gateway level set to **Paranoid anonymization**", text)
        self.assertIn("Current privacy gateway level: **Paranoid anonymization**", text)
        self.assertIn("`/level paranoid`", text)

    def test_paranoid_masks_more_than_high(self):
        prompt = ("db.password: admin123\nsupport mail: info@vantor-shop.de\n"
                  "grafana: http://grafana.vantor-shop.de:3000\nplease review")
        high = chunks(run_agent(self.tmp.name, ["/level high", prompt]))
        paranoid = chunks(run_agent(self.tmp.name, ["/level paranoid", prompt]))
        self.assertIn("info@vantor-shop.de", high)       # a role mailbox: a decoy for the default rules
        for value in ("admin123", "info@vantor-shop.de", "grafana.vantor-shop.de"):
            self.assertNotIn(value, paranoid, value)
        self.assertIn("please review", paranoid)


class LevelsCliTest(unittest.TestCase):
    def test_gateway_command_routes_paranoid_to_its_config(self):
        code = ("import sys; sys.argv=['x']; sys.path.insert(0, 'acp'); import levels; "
                "print(levels.gateway_command('paranoid')[1:]); print(levels.DEFAULT_LEVEL)")
        out = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True)
        cmd, default = out.stdout.strip().splitlines()
        self.assertIn(str(ROOT / "configs" / "PARANOID.json"), cmd)
        self.assertIn(str(ROOT / "gateway" / "cli.py"), cmd)
        self.assertEqual(default, "high")

    def test_standalone_cli_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst, back = Path(tmp, "in"), Path(tmp, "out"), Path(tmp, "back")
            src.mkdir()
            original = "ADMIN_PASSWORD=changeme\nowner: kim.vogel@vantor-shop.de\n"
            Path(src, "app.env").write_text(original)
            env = {k: v for k, v in os.environ.items() if not k.startswith(("MELLUM_", "PGW_"))}
            for cmd, a, b in (("sanitize", src, dst), ("restore", dst, back)):
                subprocess.run([sys.executable, str(LEVELS), "--level", "paranoid", cmd, "--in", str(a), "--out",
                                str(b), "--map", str(Path(tmp, "map.json"))], check=True, env=env,
                               capture_output=True)
            masked = Path(dst, "app.env").read_text()
            self.assertNotIn("changeme", masked)
            self.assertNotIn("kim.vogel@vantor-shop.de", masked)
            self.assertEqual(Path(back, "app.env").read_text(), original)


if __name__ == "__main__":
    unittest.main()
