"""Integration of core + Mellum client: the mellum_verify component and the CLI with MELLUM_MODE live/replay
against the fake OpenAI-compatible server of tests/test_mellum.py (no network, no key).

    python3 -m unittest discover -s tests -p test_integration.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from gateway import pipeline  # noqa: E402
from gateway.pipeline import Candidate, Context  # noqa: E402
from gateway.registry import get  # noqa: E402
from test_mellum import FakeServer  # noqa: E402

CLI = ROOT / "gateway" / "cli.py"
CONFIG = ROOT / "configs" / "H-00-starter-verify.json"


class FakeClient:
    """judge() answers from a dict value -> verdict (missing = None) and records what it was asked."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def judge(self, items, *, prompt_version, build_prompt, parse, batch_size=20, priority=None):
        self.calls.append({"items": items, "priority": priority, "prompt": build_prompt(items),
                           "prompt_version": prompt_version})
        return [self.answers.get(it["value"]) for it in items]

    def remaining_s(self):
        return 100.0


class MellumVerifyComponent(unittest.TestCase):
    def ctx(self, client):
        text = ("a = 'AAAAAAAA'\nb = 'BBBBBBBB'\nc = 'CCCCCCCC'\nd = 'DDDDDDDD'\ne = 'EEEEEEEE'\n"
                + "x" * 500 + " 'FFFFFFFF'\n")
        return Context(None, {"f.py": text}, config={"threshold": 0.5}, mellum=client)

    def cand(self, ctx, value, score, kind="secret", decision=""):
        text = ctx.files["f.py"]
        s = text.index(value)
        return ctx.candidate("f.py", s, s + len(value), kind=kind, score=score, decision=decision)

    def test_band_verdicts_and_fallback(self):
        client = FakeClient({"AAAAAAAA": "SECRET", "BBBBBBBB": "SAFE", "FFFFFFFF": "SAFE"})
        ctx = self.ctx(client)
        cands = [self.cand(ctx, "AAAAAAAA", 0.6), self.cand(ctx, "BBBBBBBB", 0.8),
                 self.cand(ctx, "CCCCCCCC", 0.7),                    # no verdict -> prior score
                 self.cand(ctx, "DDDDDDDD", 0.95),                   # above the band: not asked
                 self.cand(ctx, "EEEEEEEE", 0.6, decision="keep"),   # decided: not asked
                 self.cand(ctx, "FFFFFFFF", 0.2)]                    # low edge is inside the band
        out = get("mellum_verify")(ctx, cands, {"low": 0.2, "high": 0.9})
        by = {c.value: c for c in out}
        self.assertEqual(by["AAAAAAAA"].score, 0.95)
        self.assertEqual(by["BBBBBBBB"].score, 0.05)
        self.assertEqual(by["CCCCCCCC"].score, 0.7)
        self.assertEqual(by["DDDDDDDD"].score, 0.95)
        self.assertEqual(by["FFFFFFFF"].score, 0.05)
        self.assertEqual(by["AAAAAAAA"].features["mellum"], "SECRET")
        self.assertIn("mellum_verify", by["AAAAAAAA"].sources)
        self.assertNotIn("mellum", by["CCCCCCCC"].features)
        asked = [it["value"] for it in client.calls[0]["items"]]
        self.assertEqual(sorted(asked), ["AAAAAAAA", "BBBBBBBB", "CCCCCCCC", "FFFFFFFF"])
        # priority = closeness to 0.5 x kind weight: 0.6 beats 0.7 beats 0.8 beats 0.2
        prio = dict(zip(asked, client.calls[0]["priority"]))
        self.assertGreater(prio["AAAAAAAA"], prio["CCCCCCCC"])
        self.assertGreater(prio["CCCCCCCC"], prio["BBBBBBBB"])
        # long line: the snippet still contains the value
        item_f = next(it for it in client.calls[0]["items"] if it["value"] == "FFFFFFFF")
        self.assertIn("FFFFFFFF", item_f["line"])
        self.assertLessEqual(len(item_f["line"]), 200)
        self.assertIn("1: value", client.calls[0]["prompt"])
        sel = {c.value for c in pipeline.select(out, 0.5)}
        self.assertEqual(sel, {"AAAAAAAA", "CCCCCCCC", "DDDDDDDD"})

    def test_no_mellum_is_a_noop(self):
        ctx = self.ctx(None)
        cands = [self.cand(ctx, "AAAAAAAA", 0.6)]
        out = get("mellum_verify")(ctx, cands, {})
        self.assertEqual(out[0].score, 0.6)


SECRET_V = "s_Kq8vZ2pLmW4xR7tY"     # the fake server calls values starting with s_ SECRET
SAFE_V = "x_Hd93kfLq0ZpW1vBn"


class CliWithMellum(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.repo = t / "repo"
        (self.repo / "app").mkdir(parents=True)
        (self.repo / "app" / "settings.py").write_text(
            f'DB_PASSWORD = "{SECRET_V}"\nAPI_TOKEN = "{SAFE_V}"\nDEBUG = True\n', encoding="utf-8")
        (self.repo / "README.md").write_text("plain text, nothing to see\n", encoding="utf-8")
        self.cache = t / "cache"
        self.server = FakeServer()

    def tearDown(self):
        self.server.close()
        self.tmp.cleanup()

    def run_cli(self, mode, tag, cache=None):
        t = Path(self.tmp.name)
        out, mp, stats = t / f"out-{tag}", t / f"map-{tag}.json", t / f"stats-{tag}.jsonl"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("MELLUM_", "GATEWAY_"))}
        env.update({"MELLUM_MODE": mode, "MELLUM_CACHE_DIR": str(cache or self.cache),
                    "MELLUM_STATS_FILE": str(stats), "MELLUM_URLS": self.server.url, "MELLUM_KEY": "test"})
        r = subprocess.run([sys.executable, str(CLI), "--config", str(CONFIG), "sanitize", "--in", str(self.repo),
                            "--out", str(out), "--map", str(mp)], env=env, capture_output=True, text=True,
                           timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        rs = subprocess.run([sys.executable, str(CLI), "restore", "--in", str(out), "--out", str(t / f"back-{tag}"),
                             "--map", str(mp)], env={k: v for k, v in env.items() if not k.startswith("MELLUM_")},
                            capture_output=True, text=True, timeout=60)
        self.assertEqual(rs.returncode, 0, rs.stderr)
        for p in self.repo.rglob("*"):
            if p.is_file():
                rel = p.relative_to(self.repo)
                self.assertEqual((t / f"back-{tag}" / rel).read_bytes(), p.read_bytes(), rel)
        lines = [json.loads(x) for x in stats.read_text().splitlines()] if stats.exists() else []
        return (out / "app" / "settings.py").read_text(), json.loads(mp.read_text()), lines

    def test_live_then_replay(self):
        text, mapping, stats = self.run_cli("live", "live")
        self.assertNotIn(SECRET_V, text)
        self.assertIn(SAFE_V, text)                    # SAFE verdict -> score 0.05 -> kept
        self.assertEqual(sorted(mapping.values()), [SECRET_V])
        self.assertEqual(len(stats), 1)
        self.assertEqual(stats[0]["verdicts"], 2)
        n_req = len(self.server.requests)
        self.assertGreaterEqual(n_req, 1)

        text2, mapping2, stats2 = self.run_cli("replay", "replay")
        self.assertEqual((text2, mapping2), (text, mapping))
        self.assertEqual(len(self.server.requests), n_req)   # replay never touches the pool
        self.assertEqual(stats2[0]["verdicts"], 2)
        self.assertEqual(stats2[0]["cache_hits"], stats2[0]["requests"])

    def test_replay_miss_fails_closed(self):
        text, mapping, stats = self.run_cli("replay", "cold", cache=Path(self.tmp.name) / "empty-cache")
        self.assertNotIn(SECRET_V, text)
        self.assertNotIn(SAFE_V, text)                 # no verdict: prior score 0.8 >= threshold -> masked
        self.assertEqual(stats[0]["verdicts"], 0)
        self.assertEqual(len(self.server.requests), 0)

    def test_off_matches_starter_components(self):
        text, mapping, stats = self.run_cli("off", "off")
        self.assertNotIn(SECRET_V, text)
        self.assertNotIn(SAFE_V, text)
        self.assertEqual(stats, [])


if __name__ == "__main__":
    unittest.main()
