"""M-01 file reader: chunking, parsing, re-anchoring and masking with a fake Mellum client (no network).

    python3 -m unittest tests.test_m01_file_reader
"""
from __future__ import annotations

import re
import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from gateway import registry  # noqa: E402
from gateway.pipeline import Context  # noqa: E402

registry.load_components()
from gateway.components import m01_file_reader as m  # noqa: E402


class FakeClient:
    def __init__(self, answer_fn, budget=240.0):
        self.answer_fn = answer_fn
        self.prompts = []
        self.stats = {"verdicts": 0, "unanswered": 0}
        self._lock = threading.Lock()
        self.budget = budget

    def remaining_s(self):
        return self.budget

    def complete(self, prompt, *, prompt_version, max_tokens=4000):
        with self._lock:
            self.prompts.append(prompt)
        return self.answer_fn(prompt)


ENV = "DB_HOST=db01.corp.example\nDB_PASSWORD=Sup3rS3cret!x\nAPI_TOKEN=abcd1234efgh5678ijkl\nDEBUG=true\n"
README = "# Title\nContact Jane Doe at jane.doe@gmail.com or +49 151 2345678.\nNothing else here.\n"


def answer(prompt):
    if "File: .env" in prompt:
        return ('{"line": 2, "value": "Sup3rS3cret!x", "category": "password"}\n'
                '{"line": 1, "value": "db01.corp.example", "category": "internal_host"}\n'
                '{"line": 3, "value": "API_TOKEN=abcd1234efgh5678ijkl", "category": "token"}\n'
                '{"line": 4, "value": "hallucinated-value", "category": "password"}\n'
                '{"line": 9, "value": "true", "category": "other"}\n')
    if "File: README.md" in prompt:
        return ('```json\n{"line": 1, "value": "Jane Doe", "category": "name"}\n'
                '{"line": 2, "value": "jane.doe@gmail.com", "category": "email"}\n```')
    return "NONE"


class TestReader(unittest.TestCase):
    def ctx(self, client, files=None):
        files = files or {".env": ENV, "README.md": README, "src/app.py": "x = 1\n"}
        c = Context(None, files, {"threshold": 0.5}, mellum=client)
        return c

    def test_anchor_and_mask(self):
        client = FakeClient(answer)
        ctx = self.ctx(client)
        out = registry.get("m01_file_reader")(ctx, [], {"threads": 2})
        vals = {(c.file, c.value) for c in out}
        self.assertIn((".env", "Sup3rS3cret!x"), vals)
        self.assertIn((".env", "db01.corp.example"), vals)
        self.assertIn((".env", "abcd1234efgh5678ijkl"), vals)          # key= prefix stripped
        self.assertIn(("README.md", "Jane Doe"), vals)                  # wrong line, unique in chunk
        self.assertIn(("README.md", "jane.doe@gmail.com"), vals)
        self.assertFalse(any(v == "hallucinated-value" or v == "true" for _, v in vals))
        for c in out:
            self.assertEqual(ctx.files[c.file][c.start:c.end], c.value)
        self.assertEqual(client.stats["verdicts"], 2)                   # app.py has no signal: not read
        self.assertTrue(all(re.search(r"^\d+\| ", p, re.M) for p in client.prompts))

    def test_no_answer_keeps_prior(self):
        client = FakeClient(lambda p: None)
        ctx = self.ctx(client)
        prior = ctx.candidate(".env", ENV.index("Sup3r"), ENV.index("Sup3r") + 13, kind="password", score=0.8)
        out = registry.get("m01_file_reader")(ctx, [prior], {"demote": 0.1})
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].score, 0.8)
        self.assertEqual(client.stats["unanswered"], 2)

    def test_demote_unconfirmed(self):
        client = FakeClient(lambda p: "NONE")
        ctx = self.ctx(client)
        s = ENV.index("abcd")
        prior = ctx.candidate(".env", s, s + 20, kind="token", score=0.8)
        registry.get("m01_file_reader")(ctx, [prior], {"demote": 0.1})
        self.assertEqual(prior.score, 0.1)

    def test_budget_stops(self):
        client = FakeClient(answer, budget=0.0)
        ctx = self.ctx(client)
        out = registry.get("m01_file_reader")(ctx, [], {})
        self.assertEqual(out, [])
        self.assertEqual(client.prompts, [])

    def test_judge_mode(self):
        class JudgeClient(FakeClient):
            def judge(self, items, *, prompt_version, build_prompt, parse, batch_size=20, priority=None):
                order = sorted(range(len(items)), key=lambda j: (-priority[j], j))
                out = [None] * len(items)
                for i in range(0, len(order), batch_size):
                    b = order[i:i + batch_size]
                    self.assertChunk([items[j] for j in b])
                    p = build_prompt([items[j] for j in b])
                    self.prompts.append(p)
                    for j, v in zip(b, parse(answer(p), len(b))):
                        out[j] = v
                return out

            def assertChunk(self, batch):
                assert len({it["chunk"] for it in batch}) == 1, batch

        client = JudgeClient(answer)
        ctx = self.ctx(client)
        out = registry.get("m01_file_reader")(ctx, [], {"api": "judge", "cost_items": 4})
        vals = {(c.file, c.value) for c in out}
        self.assertIn((".env", "Sup3rS3cret!x"), vals)
        self.assertIn(("README.md", "Jane Doe"), vals)
        self.assertEqual(len(client.prompts), 2)
        self.assertEqual(client.stats["verdicts"], 0)                   # judge() counts itself

    def test_parse_tolerant(self):
        f = m.parse_findings('1. {"line": "3", "value": "a\\"b", "category": "password"}\nfoo {"line": 4, "value": 12345}')
        self.assertEqual(f[0], (3, 'a"b', "password"))
        self.assertEqual(f[1], (4, "12345", "other"))

    def test_chunks_cover_file(self):
        text = "\n".join(f"line {i}" for i in range(250))
        lines, chunks = m.make_chunks(text, 100, 6000)
        self.assertEqual(chunks[0], (0, 100))
        self.assertEqual(chunks[-1][1], len(lines))
        self.assertEqual(sum(b - a for a, b in chunks), len(lines))

    def test_pem_hidden(self):
        lines = ["-----BEGIN RSA PRIVATE KEY-----", "A" * 64, "-----END RSA PRIVATE KEY-----"]
        p = m.render_chunk("k.pem", lines, 0, 3, 300)
        self.assertIn("(private key material)", p)
        self.assertNotIn("A" * 64, p)


if __name__ == "__main__":
    unittest.main()
