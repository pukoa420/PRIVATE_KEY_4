"""Tests for gateway/mellum.py against a fake local OpenAI-compatible server.

    python3 -m unittest tests.test_mellum -v
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from gateway import mellum  # noqa: E402
from gateway.mellum import (BudgetSimulator, MellumClient, build_numbered_prompt, parse_numbered,  # noqa: E402
                            strip_think)

ITEM_RE = re.compile(r"^(\d+): value '(.*)' in line:", re.M)


class FakeServer:
    """OpenAI-compatible /v1/chat/completions (fake). A candidate whose value starts with 's_' is SECRET.

    behaviour: ok | fail500 | empty | inline_think | garbage | partial | bad400
    """

    def __init__(self, behaviour="ok", delay=0.0, complete_tokens=300):
        self.behaviour = behaviour
        self.delay = delay
        self.complete_tokens = complete_tokens
        self.requests = []
        self.auth = []
        self.lock = threading.Lock()
        self.in_flight = 0
        self.max_in_flight = 0
        srv = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                with srv.lock:
                    srv.requests.append(body)
                    srv.auth.append(self.headers.get("Authorization"))
                    srv.in_flight += 1
                    srv.max_in_flight = max(srv.max_in_flight, srv.in_flight)
                try:
                    if srv.delay:
                        time.sleep(srv.delay)
                    code, payload = srv.answer(self.path, body)
                finally:
                    with srv.lock:
                        srv.in_flight -= 1
                data = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def answer(self, path, body):
        if path != "/v1/chat/completions":
            return 404, {"error": "not found"}
        if self.behaviour == "fail500":
            return 500, {"error": "boom"}
        if self.behaviour == "bad400":
            return 400, {"error": "context too long"}
        prompt = body["messages"][0]["content"]
        items = ITEM_RE.findall(prompt)
        if items:
            lines = [f"{n}: {'SECRET' if v.startswith('s_') else 'SAFE'}" for n, v in items]
            if self.behaviour == "partial":
                lines = lines[: len(lines) // 2]
            content = "\n".join(lines)
            ctoks = 250 * len(items)
        else:
            content = "echo: " + prompt[:20]
            ctoks = self.complete_tokens
        if self.behaviour == "empty":
            content = ""
        elif self.behaviour.startswith("empty_over") and len(items) > int(self.behaviour[len("empty_over"):]):
            content = ""  # thinking used up max_tokens on a batch this large
        elif self.behaviour == "inline_think":
            content = "<think>1: SAFE 2: SAFE maybe</think>\n" + content
        elif self.behaviour == "garbage":
            content = "I cannot decide."
        msg = {"role": "assistant", "content": content, "reasoning_content": "1: SAFE\n2: SAFE"}
        return 200, {"choices": [{"message": msg, "finish_reason": "stop"}],
                     "usage": {"completion_tokens": ctoks, "prompt_tokens": len(prompt) // 4}}

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def items_of(n, secret_every=2, prefix="v"):
    out = []
    for i in range(n):
        v = f"s_{prefix}{i:04d}" if i % secret_every == 0 else f"{prefix}{i:04d}"
        out.append({"value": v, "line": f"x{i} = '{v}'", "file": f"f{i % 3}.py"})
    return out


def truth(items):
    return ["SECRET" if it["value"].startswith("s_") else "SAFE" for it in items]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cache_dir = os.path.join(self.tmp.name, "cache")
        self.servers = []
        self.clients = []

    def tearDown(self):
        for c in self.clients:
            c.cache.close()
        for s in self.servers:
            s.close()
        self.tmp.cleanup()

    def server(self, **kw):
        s = FakeServer(**kw)
        self.servers.append(s)
        return s

    def client(self, urls, **kw):
        kw.setdefault("cache_dir", self.cache_dir)
        kw.setdefault("sim_wall", False)
        kw.setdefault("key", "test-key")
        kw.setdefault("model", "mellum")
        c = MellumClient(urls=urls, **kw)
        self.clients.append(c)
        return c

    def judge(self, c, items, **kw):
        kw.setdefault("prompt_version", "t1")
        return c.judge(items, build_prompt=build_numbered_prompt, parse=parse_numbered, **kw)


class TestFromEnv(unittest.TestCase):
    def test_off_unset_and_no_url(self):
        self.assertIsNone(MellumClient.from_env({}))
        self.assertIsNone(MellumClient.from_env({"MELLUM_MODE": "off", "MELLUM_URL": "http://x"}))
        self.assertIsNone(MellumClient.from_env({"MELLUM_MODE": "live"}))
        self.assertIsNone(MellumClient.from_env({"MELLUM_MODE": "bogus", "MELLUM_URL": "http://x"}))

    def test_urls(self):
        c = MellumClient.from_env({"MELLUM_MODE": "live", "MELLUM_URL": "http://one"})
        self.assertEqual(c.urls, ["http://one"])
        c = MellumClient.from_env({"MELLUM_MODE": "live", "MELLUM_URL": "http://one",
                                   "MELLUM_URLS": "http://a:8000, http://b:8000/,http://c:8000"})
        self.assertEqual(c.urls, ["http://a:8000", "http://b:8000", "http://c:8000"])
        self.assertEqual(c.model, mellum.DEFAULT_MODEL)
        self.assertEqual(c.real_parallel, 6)
        self.assertTrue(c.thinking)
        self.assertIsNotNone(c.sim)

    def test_replay_needs_no_url_and_official_defaults(self):
        c = MellumClient.from_env({"MELLUM_MODE": "replay"})
        self.assertEqual(c.mode, "replay")
        c = MellumClient.from_env({"MELLUM_MODE": "official", "MELLUM_THINKING": "off", "GATEWAY_BUDGET_S": "100"})
        self.assertEqual(c.urls, [mellum.OFFICIAL_URL])
        self.assertIsNone(c.sim)
        self.assertEqual(c.real_parallel, 2)
        self.assertFalse(c.thinking)
        self.assertLessEqual(c.remaining_s(), 100)

    def test_process_singleton(self):
        old = dict(os.environ)
        try:
            os.environ.update({"MELLUM_MODE": "replay", "MELLUM_RUN_ID": "singleton-test"})
            self.assertIs(MellumClient.from_env(), MellumClient.from_env())
        finally:
            os.environ.clear()
            os.environ.update(old)


class TestCacheAndPool(Base):
    def test_miss_then_hit_and_request_shape(self):
        s = self.server()
        items = items_of(45)
        c1 = self.client([s.url])
        v1 = self.judge(c1, items)
        self.assertEqual(v1, truth(items))
        self.assertEqual(len(s.requests), 3)  # 20 + 20 + 5
        body = s.requests[0]
        self.assertEqual(body["model"], "mellum")
        self.assertEqual(body["temperature"], 0)
        self.assertEqual(body["max_tokens"], 12000)
        self.assertNotIn("chat_template_kwargs", body)
        self.assertEqual(s.auth[0], "Bearer test-key")
        st = c1.stats_line()
        self.assertEqual((st["requests"], st["cache_hits"], st["pool_requests"]), (3, 0, 3))
        self.assertEqual(st["completion_tokens"], 250 * 45)
        # a new process (new client) on the same cache dir: no new requests
        c2 = self.client([s.url])
        v2 = self.judge(c2, items)
        self.assertEqual(v2, v1)
        self.assertEqual(len(s.requests), 3)
        self.assertEqual(c2.stats_line()["cache_hits"], 3)
        # a different prompt_version is a different cache entry
        self.judge(c2, items, prompt_version="t2")
        self.assertEqual(len(s.requests), 6)
        self.assertTrue(os.path.exists(os.path.join(self.cache_dir, "verdicts.sqlite")))

    def test_cache_key_parts(self):
        k = mellum.cache_key("m", "v1", "on", "p")
        self.assertNotEqual(k, mellum.cache_key("m", "v1", "off", "p"))
        self.assertNotEqual(k, mellum.cache_key("m2", "v1", "on", "p"))
        self.assertNotEqual(k, mellum.cache_key("m", "v2", "on", "p"))
        self.assertNotEqual(k, mellum.cache_key("m", "v1", "on", "p "))
        mellum.cache_key("m", "v", "on", "bad \udc80 byte")  # surrogateescape text must hash

    def test_replay(self):
        s = self.server()
        items = items_of(30)
        r = self.client([], mode="replay")
        self.assertEqual(self.judge(r, items), [None] * 30)
        self.assertEqual(len(s.requests), 0)
        self.assertEqual(r.stats_line()["unanswered"], 30)
        self.judge(self.client([s.url]), items)  # live run fills the cache
        self.assertEqual(self.judge(self.client([], mode="replay"), items), truth(items))
        # partial cache: only the cached batch answers
        more = items + items_of(20, prefix="w")
        got = self.judge(self.client([], mode="replay"), more)
        self.assertEqual(got[:20], truth(items)[:20])
        self.assertEqual(got[30:], [None] * 20)

    def test_retry_on_other_box(self):
        bad, good = self.server(behaviour="fail500"), self.server()
        c = self.client([bad.url, good.url], real_parallel=1)
        items = items_of(100)
        self.assertEqual(self.judge(c, items), truth(items))
        self.assertGreater(len(bad.requests), 0)
        self.assertEqual(len(good.requests), 5)

    def test_all_boxes_down_gives_none(self):
        bad = self.server(behaviour="fail500")
        c = self.client([bad.url, "http://127.0.0.1:9"], real_parallel=2)
        self.assertEqual(self.judge(c, items_of(40)), [None] * 40)
        self.assertLessEqual(len(bad.requests), 2 * 3)  # at most 3 tries per batch
        self.assertGreater(c.stats_line()["pool_errors"], 0)

    def test_400_not_retried(self):
        s = self.server(behaviour="bad400")
        c = self.client([s.url])
        self.assertEqual(self.judge(c, items_of(5)), [None] * 5)
        self.assertEqual(len(s.requests), 1)

    def test_empty_inline_think_and_garbage(self):
        s = self.server(behaviour="empty")
        c = self.client([s.url])
        self.assertEqual(self.judge(c, items_of(4)), [None] * 4)
        self.assertEqual(c.stats_line()["empty_answers"], 1)
        # empty answers are not cached
        self.assertIsNone(c.cache.get(mellum.cache_key("mellum", "t1", "on", build_numbered_prompt(items_of(4)))))
        s2 = self.server(behaviour="inline_think")
        items = items_of(4)
        self.assertEqual(self.judge(self.client([s2.url], cache_dir=None), items), truth(items))
        s3 = self.server(behaviour="garbage")
        c3 = self.client([s3.url], cache_dir=None)
        self.assertEqual(self.judge(c3, items), [None] * 4)
        self.assertEqual(c3.stats_line()["parse_misses"], 4)

    def test_partial_answer(self):
        s = self.server(behaviour="partial")
        items = items_of(10)
        got = self.judge(self.client([s.url]), items)
        self.assertEqual(got[:5], truth(items)[:5])
        self.assertEqual(got[5:], [None] * 5)

    def test_parse_raising_or_wrong_length(self):
        s = self.server()
        c = self.client([s.url], cache_dir=None)

        def boom(answer, n):
            raise ValueError("x")

        self.assertEqual(c.judge(items_of(3), prompt_version="t", parse=boom), [None] * 3)
        self.assertEqual(c.judge(items_of(3), prompt_version="t", parse=lambda a, n: ["SECRET"] * 10),
                         ["SECRET"] * 3)
        self.assertEqual(c.judge(items_of(3), prompt_version="t", parse=lambda a, n: ["SAFE"]), ["SAFE", None, None])

    def test_dedupe(self):
        s = self.server()
        base = items_of(10)
        items = base + base + base
        got = self.judge(self.client([s.url]), items)
        self.assertEqual(got, truth(items))
        self.assertEqual(len(s.requests), 1)
        self.assertEqual(len(ITEM_RE.findall(s.requests[0]["messages"][0]["content"])), 10)

    def test_real_parallel_sending(self):
        s = self.server(delay=0.4)
        c = self.client([s.url], real_parallel=6)
        t = time.monotonic()
        self.assertEqual(len([v for v in self.judge(c, items_of(120)) if v]), 120)
        self.assertLess(time.monotonic() - t, 1.6)  # 6 batches at once, not 6 x 0.4 s
        self.assertGreaterEqual(s.max_in_flight, 2)

    def test_thinking_off_sends_kwargs(self):
        s = self.server()
        c = self.client([s.url], thinking=False)
        self.judge(c, items_of(3))
        self.assertEqual(s.requests[0]["chat_template_kwargs"], {"enable_thinking": False})

    def test_surrogates_in_prompt(self):
        s = self.server()
        c = self.client([s.url])
        items = [{"value": "s_ab\udc80cd", "line": "x = 's_ab\udc80cd'", "file": "a.py"}]
        self.assertEqual(self.judge(c, items), ["SECRET"])
        self.assertEqual(self.judge(self.client([], mode="replay"), items), ["SECRET"])


class TestOfficialMode(Base):
    def test_real_clock(self):
        s = self.server()
        c = self.client([s.url], mode="official", budget_s=100, real_parallel=2, cache_dir=None)
        self.assertIsNone(c.sim)
        items = items_of(45)
        self.assertEqual(self.judge(c, items), truth(items))
        self.assertGreater(c.remaining_s(), 90)
        late = self.client([s.url], mode="official", budget_s=2, cache_dir=None)
        self.assertEqual(self.judge(late, items_of(45, prefix="q")), [None] * 45)  # < 3 s left: not sent
        self.assertEqual(len(s.requests), 3)


class TestSimulator(Base):
    def test_cutoff_speed_1(self):
        s = self.server()
        c = self.client([s.url], speed=1.0, budget_s=240)
        got = self.judge(c, items_of(400))
        answered = sum(v is not None for v in got)
        # (2 + 1.6*20) = 34 s per batch, 2 lanes, 240 s -> 7 batches per lane = 280 items
        self.assertEqual(answered, 280)
        self.assertEqual(got[280:], [None] * 120)
        self.assertEqual(len(s.requests), 14)  # batches that do not fit are never sent
        st = c.stats_line()
        self.assertEqual((st["verdicts"], st["unanswered"], st["budget_skipped_batches"]), (280, 120, 6))
        self.assertAlmostEqual(st["sim_time_s"], 238.0, places=3)
        self.assertLess(c.remaining_s(), 3)

    def test_speed_scaling(self):
        s = self.server()
        for speed, expect in ((0.5, 120), (2.0, 400)):
            c = self.client([s.url], speed=speed, cache_dir=None)
            self.assertEqual(sum(v is not None for v in self.judge(c, items_of(400))), expect, speed)

    def test_priority_order(self):
        s = self.server()
        items = items_of(100)
        prio = list(range(100))  # the last items are the most important
        c = self.client([s.url], budget_s=40, real_parallel=1)  # 2 lanes x one 34 s batch = 40 items
        got = self.judge(c, items, priority=prio)
        self.assertEqual(got[60:], truth(items)[60:])
        self.assertEqual(got[:60], [None] * 60)
        # the most important batch went first
        first = ITEM_RE.findall(s.requests[0]["messages"][0]["content"])
        self.assertEqual(first[0][1], items[99]["value"])

    def test_clock_spans_calls(self):
        s = self.server()
        c = self.client([s.url])
        a = self.judge(c, items_of(200, prefix="a"))
        b = self.judge(c, items_of(200, prefix="b"))
        # call 1: 10 batches = 5 rounds of 2 lanes (170 s); call 2 starts at 170 s: 2 more rounds fit
        self.assertEqual(sum(v is not None for v in a), 200)
        self.assertEqual(sum(v is not None for v in b), 80)
        self.assertEqual(c.remaining_s(), 240 - 238)

    def test_smaller_batch_still_fits(self):
        s = self.server()
        c = self.client([s.url], budget_s=50)
        # 34 s for 20 items fits once per lane; the rest is cut; a 5-item batch (10 s) still fits after
        self.assertEqual(sum(v is not None for v in self.judge(c, items_of(80))), 40)
        self.assertEqual(sum(v is not None for v in self.judge(c, items_of(5, prefix="z"))), 5)

    def test_thinking_off_rate_limit(self):
        s = self.server()
        c = self.client([s.url], thinking=False, cache_dir=None)
        got = self.judge(c, items_of(1000), batch_size=5)
        # 1.75 s per request would allow ~270 requests; 10 requests per sliding minute allows 40 in 240 s
        self.assertEqual(len(s.requests), 40)
        self.assertEqual(sum(v is not None for v in got), 200)

    def test_token_limit(self):
        sim = BudgetSimulator(budget_s=240, thinking=True, rpm=1000, tpm=50000)
        n = 0
        while sim.reserve(1.0, 20000, 0.0):
            n += 1
        self.assertEqual(n, 8)  # 2 requests of 20k tokens per minute, 4 minutes

    def test_waiting_for_boxes_does_not_count_but_compute_does(self):
        s = self.server(delay=0.5)
        c = self.client([s.url], sim_wall=True)
        t = c.sim.now()
        self.judge(c, items_of(5))
        self.assertAlmostEqual(c.sim.vnow - t, 10.0, delta=0.15)  # (2 + 1.6*5) s, the 0.5 s real wait excluded
        before = c.sim.now()
        time.sleep(0.3)
        self.assertGreaterEqual(c.sim.now() - before, 0.29)

    def test_complete(self):
        s = self.server(complete_tokens=1500)
        c = self.client([s.url])
        self.assertEqual(c.complete("hello there", prompt_version="c1"), "echo: hello there")
        self.assertEqual(s.requests[0]["max_tokens"], 4000)
        self.assertAlmostEqual(c.sim.vnow, 2.0 + 1500 / 150, places=6)
        # cached: no new request, still costs virtual time
        self.assertEqual(c.complete("hello there", prompt_version="c1"), "echo: hello there")
        self.assertEqual(len(s.requests), 1)
        self.assertAlmostEqual(c.sim.vnow, 24.0, places=6)
        # minimum duration (2 + 250/150) does not fit: not sent
        tight = self.client([s.url], budget_s=3.0, cache_dir=None)
        self.assertIsNone(tight.complete("new prompt", prompt_version="c1"))
        self.assertEqual(len(s.requests), 1)
        # answer longer than the budget allows: None (but cached for the next run)
        tight2 = self.client([s.url], budget_s=8.0)
        self.assertIsNone(tight2.complete("another", prompt_version="c1"))
        self.assertEqual(len(s.requests), 2)
        self.assertIsNone(self.client([], mode="replay", budget_s=8.0).complete("another", prompt_version="c1"))
        self.assertEqual(self.client([], mode="replay").complete("another", prompt_version="c1"), "echo: another")


class TestParse(unittest.TestCase):
    def test_formats(self):
        cases = [
            ("1: SECRET\n2: SAFE\n3: secret", 3, ["SECRET", "SAFE", "SECRET"]),
            ("**1**: SECRET\n**2**: **SAFE**", 2, ["SECRET", "SAFE"]),
            ("1. SAFE\n2) SECRET\n3 - safe\n4 SECRET", 4, ["SAFE", "SECRET", "SAFE", "SECRET"]),
            ("1: SECRET, 2: SAFE, 3: SAFE", 3, ["SECRET", "SAFE", "SAFE"]),
            ("- 1: `SECRET` (looks like a key)\n- 2: SAFE - version", 2, ["SECRET", "SAFE"]),
            ("1: SAFE\n1: SECRET", 1, ["SECRET"]),  # last verdict wins
            ("0: SECRET\n7: SAFE\n2: SAFE", 3, [None, "SAFE", None]),  # out of range ignored
            ("1: value 'abc' in line: x = 'abc' -> SECRET", 1, ["SECRET"]),
            ("1: this is NOT SECRET", 1, [None]),
            ("1: maybe", 1, [None]),
            ("Candidate 1: SECRET\nItem #2: SAFE", 2, ["SECRET", "SAFE"]),
            ("", 2, [None, None]),
            (None, 1, [None]),
            ("1: SECRET", 0, []),
            ("version 1.2: SAFE", 2, [None, None]),
        ]
        for answer, n, want in cases:
            self.assertEqual(parse_numbered(answer, n), want, answer)

    def test_custom_labels(self):
        got = parse_numbered("1: PASSWORD\n2: none\n3: EMAIL", 3, labels=("PASSWORD", "EMAIL", "NONE"))
        self.assertEqual(got, ["PASSWORD", "NONE", "EMAIL"])

    def test_strip_think(self):
        self.assertEqual(strip_think("<think>1: SAFE</think>\n1: SECRET"), "1: SECRET")
        self.assertEqual(strip_think("<think>still thinking 1: SAFE"), "")
        self.assertEqual(strip_think("  1: SAFE "), "1: SAFE")
        self.assertIsNone(strip_think(None))

    def test_build_prompt(self):
        p = build_numbered_prompt([
            {"value": "abc", "line": "  pw = 'abc'  ", "file": "a.py"},
            {"value": "def", "line": "k = 'def'", "file": "a.py", "context": "line1\nline2"},
            {"value": "x" * 300, "line": "y" * 500, "file": "b.env"},
        ])
        self.assertTrue(p.startswith(mellum.DEFAULT_SECRET_PROMPT))
        self.assertIn("file: a.py\n1: value 'abc' in line: pw = 'abc'\n2: value 'def' in line: k = 'def'\n"
                      "   | line1\n   | line2\nfile: b.env\n3: value '" + "x" * 120 + "' in line: " + "y" * 200 + "\n", p)
        self.assertEqual(p.count("file: a.py"), 1)


class TestStatsAndProcesses(Base):
    def test_stats_line_at_exit(self):
        s = self.server()
        stats = os.path.join(self.tmp.name, "stats.jsonl")
        code = ("import sys; sys.path.insert(0, %r)\n"
                "from gateway.mellum import MellumClient\n"
                "c = MellumClient.from_env()\n"
                "items = [{'value': ('s_%%d' if i %% 2 else 'v%%d') %% i, 'line': 'l', 'file': 'f'} for i in range(400)]\n"
                "c.judge(items, prompt_version='t')\n") % str(ROOT)
        env = dict(os.environ, MELLUM_MODE="live", MELLUM_URLS=s.url, MELLUM_CACHE_DIR=self.cache_dir,
                   MELLUM_STATS_FILE=stats, MELLUM_RUN_ID="run-x", MELLUM_SIM_WALL="0", MELLUM_KEY="k")
        for _ in range(2):
            subprocess.run([sys.executable, "-c", code], env=env, check=True, timeout=60)
        # a process that never uses the client writes nothing
        subprocess.run([sys.executable, "-c", "import sys; sys.path.insert(0, %r)\nfrom gateway.mellum import "
                        "MellumClient\nMellumClient.from_env()" % str(ROOT)], env=env, check=True, timeout=60)
        rows = [json.loads(line) for line in Path(stats).read_text().splitlines()]
        self.assertEqual(len(rows), 2)
        for r in rows:
            self.assertEqual(r["run"], "run-x")
            self.assertEqual((r["verdicts"], r["unanswered"], r["requests"]), (280, 120, 14))
            self.assertAlmostEqual(r["sim_time_s"], 238.0)
            self.assertIn("pid", r)
        self.assertEqual((rows[0]["cache_hits"], rows[1]["cache_hits"]), (0, 14))
        self.assertEqual(len(s.requests), 14)

    def test_sqlite_many_processes(self):
        code = ("import sys; sys.path.insert(0, %r)\n"
                "from gateway.mellum import VerdictCache\n"
                "c = VerdictCache(sys.argv[1]); p = sys.argv[2]\n"
                "for i in range(100): c.put(p + str(i), 'a' * 50, 1, 2)\n"
                "assert all(VerdictCache(sys.argv[1]).get(p + str(i)) for i in range(0, 100, 7))\n") % str(ROOT)
        procs = [subprocess.Popen([sys.executable, "-c", code, self.cache_dir, f"p{k}-"]) for k in range(6)]
        self.assertEqual([p.wait(timeout=120) for p in procs], [0] * 6)
        c = mellum.VerdictCache(self.cache_dir)
        self.assertEqual(sum(c.get(f"p{k}-{i}") is not None for k in range(6) for i in range(100)), 600)
        self.assertEqual(c.get("p3-5"), ("a" * 50, 1, 2))
        c.close()


if __name__ == "__main__":
    unittest.main()
