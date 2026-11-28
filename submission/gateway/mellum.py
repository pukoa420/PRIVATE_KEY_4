"""Mellum2 client for the gateway: the official endpoint, a shared verdict cache and the simulated official budget.

    client = MellumClient.from_env()          # None when MELLUM_MODE is off/unset (or no URL)
    verdicts = client.judge(items, prompt_version="secret-v1",
                            build_prompt=build_numbered_prompt, parse=parse_numbered,
                            batch_size=20, priority=[...])
    text = client.complete(prompt, prompt_version="review-v1", max_tokens=4000)
    client.remaining_s()                        # simulated official budget left for this repo

FAIL CLOSED IS THE CALLER'S DECISION. `judge()` returns one verdict per item, or None when Mellum gave no
verdict for it (budget exhausted, network error, unparseable answer). A None must never be read as
"safe": callers fall back to the score they had before asking (and that prior must lean to masking for
anything that looked like a secret). `complete()` returns None in the same situations.

Modes (MELLUM_MODE):
  off / unset  from_env() returns None.
  live         development mode: cache first; a miss is sent to the Mellum2 endpoint(s) in MELLUM_URLS
               (round-robin, a failed request is retried on the next one, at most 3 tries) and stored in the
               cache. The official endpoint's budget is SIMULATED on a virtual clock (BudgetSimulator), so how
               many verdicts a repo gets does not depend on how fast or busy the endpoint is.
  replay       like live, but answers only from the cache; a miss is "no verdict" (None). Needs no URL.
  official     the real JetBrains endpoint (MELLUM_URL, default the hackathon URL) under the REAL clock:
               GATEWAY_BUDGET_S seconds of wall time from client creation, MELLUM_REAL_PARALLEL requests
               in flight (default 2 here), 429 answered with Retry-After. For the submitted image.

Virtual clock (live/replay), one per gateway process (= per repo), see BudgetSimulator:
  * at most 2 requests in flight (two lanes);
  * judge() request: (2.0 + 1.6 * batch_len) / speed seconds with thinking on (the starter checks ~300
    candidates in 240 s with 2 threads and batches of 20), (1.0 + 0.15 * batch_len) / speed with thinking off;
  * complete() request: (2.0 + max(completion_tokens, 250) / 150) / speed seconds;
  * 10 requests and 50k tokens per sliding minute;
  * a request whose virtual finish time exceeds GATEWAY_BUDGET_S is not sent at all: no verdict.
  Batches are laid onto the lanes in priority order; the ones that fit are really sent concurrently
  (MELLUM_REAL_PARALLEL threads). Gateway compute time between Mellum calls advances the virtual clock too
  (real seconds, MELLUM_SIM_WALL=0 switches that off), time spent waiting for the endpoint does not.

Cache: sqlite3 at MELLUM_CACHE_DIR/verdicts.sqlite (WAL, busy timeout 30 s, safe for many processes),
key = sha256(model \\0 prompt_version \\0 thinking \\0 exact prompt). Without MELLUM_CACHE_DIR an in-memory
cache is used. Bump prompt_version whenever the meaning of a prompt changes.

Environment: MELLUM_MODE, MELLUM_URLS (comma-separated base URLs), MELLUM_URL (single URL, used when
MELLUM_URLS is unset), MELLUM_KEY, MELLUM_MODEL, MELLUM_CACHE_DIR, MELLUM_SIM_SPEED (1.0),
MELLUM_STATS_FILE, MELLUM_RUN_ID, GATEWAY_BUDGET_S (240), MELLUM_REAL_PARALLEL (6; 2 in official mode),
MELLUM_THINKING (on|off; off sends chat_template_kwargs {"enable_thinking": false}).
Tuning knobs (rarely needed): MELLUM_SIM_WALL (1), MELLUM_SIM_LANES (2), MELLUM_SIM_RPM (10),
MELLUM_SIM_TPM (50000), MELLUM_MAX_TOKENS (12000, judge requests), MELLUM_HTTP_TIMEOUT (900 s per request),
MELLUM_REAL_DEADLINE_S (1500: live mode stops sending after this much real time, a safety valve for long
development runs), MELLUM_BREAKER_FAILS (4, official mode only: that many
connection failures in a row = endpoint unreachable for the rest of the repo, later requests get no verdict
at once; the submission image without network then fails closed in seconds instead of the whole budget).

Stats: at exit one JSON line is appended to MELLUM_STATS_FILE (only if the client was used):
{"run", "pid", "verdicts", "unanswered", "requests", "cache_hits", "sim_time_s", ...more counters}.

Standard library only. The key is read from MELLUM_KEY and never logged.
"""
from __future__ import annotations

import atexit
import hashlib
import itertools
import json
import os
import random
import re
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

OFFICIAL_URL = "https://tum-hackathon-api.labs.jb.gg"
DEFAULT_MODEL = "JetBrains/Mellum2.1-12B-A2.5B-Thinking"
MODES = ("live", "replay", "official")

# --------------------------------------------------------------------------------------------------
# default prompt helpers

DEFAULT_SECRET_PROMPT = """You are a secret detector. For each numbered candidate answer SECRET or SAFE, one per line,
format `N: SECRET` or `N: SAFE`. A secret is a real hardcoded credential: password, token, API key,
private key material, credentials in a URL. Internal hostnames, private IP addresses and personal data of
real people (names, personal emails, phone numbers, IBANs) count as SECRET too. Hashes, ids, versions,
placeholders, example values, public hosts and variable names are SAFE.

"""


def build_numbered_prompt(items, header: str = DEFAULT_SECRET_PROMPT) -> str:
    """Starter-style numbered prompt. Each item is a dict with keys `value`, `line`, `file` and optionally
    `context` (a few surrounding lines). Consecutive items of the same file share one `file:` header.
    Use functools.partial(build_numbered_prompt, header=...) for a different instruction text."""
    out = [header if header.endswith("\n") else header + "\n"]
    cur = None
    for n, it in enumerate(items, 1):
        f = str(it.get("file", ""))
        if f != cur:
            out.append(f"file: {f}\n")
            cur = f
        value = str(it.get("value", ""))[:120]
        line = str(it.get("line", "")).strip()[:200]
        out.append(f"{n}: value {value!r} in line: {line}\n")
        ctx = it.get("context")
        if ctx:
            for cl in str(ctx).splitlines()[:12]:
                out.append(f"   | {cl[:200]}\n")
    return "".join(out)


def _label_alt(labels) -> str:
    return "|".join(re.escape(lb) for lb in sorted(labels, key=len, reverse=True))


def parse_numbered(answer, n: int, labels=("SECRET", "SAFE")) -> list:
    """Parse `N: SECRET` / `N: SAFE` lines into a list of n verdicts (upper-case label or None).

    Tolerates markdown (`**1**: SECRET`, `1. SAFE`, `1) **SECRET**`, `- 1 - safe`), several verdicts on one
    line (`1: SECRET, 2: SAFE`) and echoed candidates (`1: value 'x' ... -> SECRET`, upper-case label only).
    The last verdict for a number wins; numbers outside 1..n are ignored; missing numbers are None."""
    out = [None] * max(0, int(n))
    if not answer or n <= 0:
        return out
    labels = tuple(lb.upper() for lb in labels)
    alt = _label_alt(labels)
    strict = re.compile(r"(?<![\w.])#?(\d{1,4})\s*[*_`]*\s*(?:[:.)\]=>\-–—]+\s*)?[*_`'\"\[(]*\s*(" + alt + r")\b",
                        re.I)
    seen = set()
    for m in strict.finditer(answer):
        k = int(m.group(1))
        if 1 <= k <= n:
            out[k - 1] = m.group(2).upper()
            seen.add(k)
    # second pass: a line that starts with the number and names exactly one label in upper case
    loose = re.compile(r"^\W*(?:candidate|item)?\s*#?(\d{1,4})\b(.*)$", re.I)
    word = re.compile(r"\b(" + alt + r")\b")
    for raw in answer.splitlines():
        m = loose.match(raw)
        if not m:
            continue
        k = int(m.group(1))
        if not 1 <= k <= n or k in seen:
            continue
        rest = m.group(2)
        found = {w for w in word.findall(rest)}
        if re.search(r"(?i)\bnot\s+(?:a\s+)?(?:" + alt + r")\b", rest):
            continue
        if len(found) == 1:
            out[k - 1] = found.pop()
    return out


def strip_think(text):
    """message.content without an inline <think>...</think> block (some servers leave it in content).
    An unterminated <think> means the model never reached its answer: empty string."""
    if text is None:
        return None
    i = text.rfind("</think>")
    if i >= 0:
        return text[i + len("</think>"):].strip()
    if "<think>" in text:
        return ""
    return text.strip()


def cache_key(model: str, prompt_version: str, thinking: str, prompt: str) -> str:
    h = hashlib.sha256()
    h.update("\x00".join((model, prompt_version, thinking, prompt)).encode("utf-8", "surrogatepass"))
    return h.hexdigest()


def estimate_tokens(prompt: str, n_items: int = 0, thinking: bool = True, completion=None) -> int:
    """Rough token count of one request (prompt + completion) for the per-minute token limit.
    Deterministic on purpose, so live and replay schedule identically."""
    p = len(prompt) // 3 + 8
    if completion is not None:
        return p + int(completion)
    return p + ((260 * n_items + 40) if thinking else (8 * n_items + 10))


# --------------------------------------------------------------------------------------------------
# virtual clock of the official endpoint

class BudgetSimulator:
    """Virtual clock for one gateway process: `lanes` requests in flight, per-minute request and token
    limits, a hard budget. All methods are thread-safe."""

    def __init__(self, budget_s=240.0, speed=1.0, thinking=True, lanes=2, rpm=10, tpm=50000, count_wall=True):
        self.budget_s = float(budget_s)
        self.speed = max(1e-6, float(speed))
        self.thinking = bool(thinking)
        self.rpm = int(rpm)
        self.tpm = int(tpm)
        self.count_wall = bool(count_wall)
        self.lanes = [0.0] * max(1, int(lanes))
        self.window = []          # (virtual start, tokens, is_request): reserved requests and later token charges
        self.vnow = 0.0           # virtual time at the last sync point
        self.vmax = 0.0           # latest virtual finish of any reserved request
        self._active = 0          # Mellum calls in progress (their real wait time does not count)
        self._mark = time.monotonic()
        self._lock = threading.RLock()

    # durations ---------------------------------------------------------------------------------
    def judge_duration(self, batch_len: int) -> float:
        base = (2.0 + 1.6 * batch_len) if self.thinking else (1.0 + 0.15 * batch_len)
        return base / self.speed

    def complete_duration(self, completion_tokens) -> float:
        return (2.0 + max(int(completion_tokens or 0), 250) / 150.0) / self.speed

    # clock ---------------------------------------------------------------------------------------
    def now(self) -> float:
        with self._lock:
            if self._active == 0 and self.count_wall:
                return self.vnow + (time.monotonic() - self._mark)
            return self.vnow

    def enter(self) -> float:
        """Start of a Mellum call: gateway compute time since the last call advances the clock."""
        with self._lock:
            if self._active == 0 and self.count_wall:
                t = time.monotonic()
                self.vnow += t - self._mark
                self._mark = t
            self._active += 1
            return self.vnow

    def exit(self, vend: float) -> None:
        """End of a Mellum call: the caller waited (virtually) until vend."""
        with self._lock:
            self.vnow = max(self.vnow, vend)
            self._active = max(0, self._active - 1)
            if self._active == 0:
                self._mark = time.monotonic()

    def remaining_s(self) -> float:
        return max(0.0, self.budget_s - self.now())

    # scheduling ------------------------------------------------------------------------------------
    def _rate_start(self, t: float, tokens: int) -> float:
        """Earliest start >= t that keeps the sliding-minute request and token limits."""
        while True:
            recent = [(s, k, r) for s, k, r in self.window if t - 60.0 < s <= t]
            if not recent:
                return t
            if sum(1 for _, _, r in recent if r) < self.rpm and sum(k for _, k, _ in recent) + tokens <= self.tpm:
                return t
            t = min(s for s, _, _ in recent) + 60.0 + 1e-6

    def reserve(self, duration: float, tokens: int, not_before: float, commit: bool = True):
        """Put one request on the earliest free lane. Returns (lane, start, finish) or None when it would
        finish after the budget (then nothing is reserved)."""
        with self._lock:
            lane = min(range(len(self.lanes)), key=self.lanes.__getitem__)
            start = self._rate_start(max(self.lanes[lane], not_before), tokens)
            finish = start + duration
            if finish > self.budget_s + 1e-9:
                return None
            if commit:
                self.lanes[lane] = finish
                self.window.append((start, tokens, True))
                cut = start - 120.0
                if len(self.window) > 64 and self.window[0][0] < cut:
                    self.window = [w for w in self.window if w[0] >= cut]
                self.vmax = max(self.vmax, finish)
            return lane, start, finish

    def charge(self, start: float, extra_tokens: int) -> None:
        """Tokens a request used beyond its estimate, booked at its start: the real endpoint counts actual
        tokens (thinking included) against the per-minute limit, so later requests must see them too."""
        if extra_tokens > 0:
            with self._lock:
                self.window.append((start, int(extra_tokens), False))


# --------------------------------------------------------------------------------------------------
# shared cache

class VerdictCache:
    """sqlite3 cache shared by all processes on a box (WAL, 30 s busy timeout); in-memory without a dir."""

    def __init__(self, cache_dir=None):
        self._lock = threading.Lock()
        self._mem = {}
        self._db = None
        self.path = None
        if cache_dir:
            try:
                os.makedirs(cache_dir, exist_ok=True)
                self.path = os.path.join(cache_dir, "verdicts.sqlite")
                self._db = self._open(self.path)
            except OSError as e:
                _log(f"mellum cache: cannot use {cache_dir}: {e}; memory cache only")

    @staticmethod
    def _open(path):
        last = None
        for attempt in range(20):
            try:
                db = sqlite3.connect(path, timeout=30.0, check_same_thread=False, isolation_level=None)
                db.execute("PRAGMA busy_timeout=30000")
                if db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                    db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA synchronous=NORMAL")
                db.execute("CREATE TABLE IF NOT EXISTS answers (key TEXT PRIMARY KEY, model TEXT, prompt_version TEXT,"
                           " thinking TEXT, answer TEXT NOT NULL, completion_tokens INTEGER, prompt_tokens INTEGER,"
                           " created REAL, prompt TEXT)")
                return db
            except sqlite3.Error as e:  # concurrent first-time setup
                last = e
                time.sleep(0.05 * (attempt + 1) + random.random() * 0.05)
        _log(f"mellum cache: cannot open {path}: {last}; memory cache only")
        return None

    def get(self, key):
        """(answer, completion_tokens, prompt_tokens) or None."""
        with self._lock:
            if key in self._mem:
                return self._mem[key]
            if self._db is None:
                return None
            try:
                row = self._db.execute("SELECT answer, completion_tokens, prompt_tokens FROM answers WHERE key=?",
                                       (key,)).fetchone()
            except sqlite3.Error as e:
                _log(f"mellum cache read failed: {e}")
                return None
            if row is None:
                return None
            val = (row[0], int(row[1] or 0), int(row[2] or 0))
            self._mem[key] = val
            return val

    def put(self, key, answer, completion_tokens, prompt_tokens, *, model="", prompt_version="", thinking="",
            prompt=""):
        val = (answer, int(completion_tokens or 0), int(prompt_tokens or 0))
        with self._lock:
            self._mem[key] = val
            if self._db is None:
                return
            try:
                self._db.execute("INSERT OR REPLACE INTO answers VALUES (?,?,?,?,?,?,?,?,?)",
                                 (key, model, prompt_version, thinking, answer, val[1], val[2], time.time(),
                                  prompt.encode("utf-8", "replace").decode("utf-8")))
            except sqlite3.Error as e:
                _log(f"mellum cache write failed: {e}")

    def close(self):
        with self._lock:
            if self._db is not None:
                try:
                    self._db.close()
                except sqlite3.Error:
                    pass
                self._db = None


# --------------------------------------------------------------------------------------------------
# client

_LOG_BUDGET = [40]


def _log(msg: str) -> None:
    if _LOG_BUDGET[0] > 0:
        _LOG_BUDGET[0] -= 1
        print(msg, file=sys.stderr, flush=True)


class _Empty(Exception):
    """The server answered with empty content (thinking used up max_tokens)."""


def _float(env, name, default):
    try:
        return float(env.get(name) or default)
    except ValueError:
        return float(default)


_FROM_ENV = {}
_EMPTY = object()  # _fetch result: the server answered, but with empty content (thinking used up max_tokens)
_FROM_ENV_LOCK = threading.Lock()


class MellumClient:
    def __init__(self, urls=(), key="", model=DEFAULT_MODEL, mode="live", cache_dir=None, speed=1.0,
                 budget_s=240.0, real_parallel=6, thinking=True, stats_file=None, run_id="",
                 http_timeout=900.0, real_deadline_s=1500.0, max_tokens=12000, sim_wall=True, lanes=2,
                 rpm=10, tpm=50000, max_tries=3, breaker_fails=4, retry_sizes=(5, 1)):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.urls = [u.rstrip("/") for u in urls if u]
        self._key = key or ""
        self.model = model
        self.mode = mode
        self.thinking = bool(thinking)
        self.thinking_tag = "on" if self.thinking else "off"
        self.speed = float(speed)
        self.budget_s = float(budget_s)
        self.real_parallel = max(1, int(real_parallel))
        self.http_timeout = float(http_timeout)
        self.max_tokens = int(max_tokens)
        self.max_tries = max(1, int(max_tries))
        # split-and-retry: a judge batch without an answer (thinking used up max_tokens, an error) is split into
        # batches of these sizes, largest first, and asked again; smaller batches need far less thinking.
        # Every retry is scheduled on the same budget as the first try, so it never exceeds the official limits.
        self.retry_sizes = tuple(sorted({int(x) for x in (retry_sizes or ()) if int(x) >= 1}, reverse=True))
        # official mode only: after this many consecutive connection-level failures (DNS, refused, proxy
        # tunnel refused, reset) with no answer in between, the endpoint counts as unreachable for the rest of
        # the repo and every later request is "no verdict" at once (no network = fail closed fast, not 240 s)
        self.breaker_fails = max(1, int(breaker_fails))
        self._net_fails = 0
        self._breaker_open = False
        self._breaker_evt = threading.Event()   # wakes retry sleeps when the breaker opens
        self.stats_file = stats_file
        self.run_id = run_id
        self.cache = VerdictCache(cache_dir)
        self.t0 = time.monotonic()
        # official: the real clock is the budget; live/replay: virtual clock, real deadline is a safety valve
        self.sim = None if mode == "official" else BudgetSimulator(budget_s, speed, thinking, lanes, rpm, tpm, sim_wall)
        self.real_deadline = self.t0 + (self.budget_s if mode == "official" else float(real_deadline_s))
        self._rr = itertools.count(random.randrange(max(1, len(self.urls))))
        self._lock = threading.Lock()
        self.stats = {"verdicts": 0, "unanswered": 0, "requests": 0, "cache_hits": 0, "pool_requests": 0,
                      "pool_errors": 0, "empty_answers": 0, "budget_skipped_batches": 0, "real_deadline_misses": 0,
                      "parse_misses": 0, "judge_calls": 0, "complete_calls": 0, "completion_tokens": 0,
                      "prompt_tokens": 0, "pool_wait_s": 0.0, "breaker_skips": 0, "retry_batches": 0}
        self._used = False
        self._stats_written = False
        if stats_file:
            atexit.register(self.write_stats)

    # construction --------------------------------------------------------------------------------
    @classmethod
    def from_env(cls, env=None):
        """Client configured from the environment, or None when MELLUM_MODE is off/unset or no URL is
        configured (replay needs no URL). With env=None one client per process is shared, so the whole
        gateway run lives on one virtual clock."""
        memo = env is None
        env = os.environ if env is None else env
        mode = (env.get("MELLUM_MODE") or "off").strip().lower()
        if mode in ("", "off", "0", "no", "none", "false"):
            return None
        if mode not in MODES:
            _log(f"mellum: unknown MELLUM_MODE={mode!r}, Mellum disabled")
            return None
        urls = [u.strip() for u in (env.get("MELLUM_URLS") or "").split(",") if u.strip()]
        if not urls and (env.get("MELLUM_URL") or "").strip():
            urls = [env["MELLUM_URL"].strip()]
        if not urls and mode == "official":
            urls = [OFFICIAL_URL]
        if not urls and mode != "replay":
            return None
        kw = dict(
            urls=tuple(urls), key=env.get("MELLUM_KEY", ""), model=env.get("MELLUM_MODEL") or DEFAULT_MODEL,
            mode=mode, cache_dir=env.get("MELLUM_CACHE_DIR") or None,
            speed=_float(env, "MELLUM_SIM_SPEED", 1.0), budget_s=_float(env, "GATEWAY_BUDGET_S", 240),
            real_parallel=int(_float(env, "MELLUM_REAL_PARALLEL", 2 if mode == "official" else 6)),
            thinking=(env.get("MELLUM_THINKING") or "on").strip().lower() not in ("off", "0", "false", "no"),
            stats_file=env.get("MELLUM_STATS_FILE") or None, run_id=env.get("MELLUM_RUN_ID", ""),
            http_timeout=_float(env, "MELLUM_HTTP_TIMEOUT", 900),
            real_deadline_s=_float(env, "MELLUM_REAL_DEADLINE_S", 1500),
            max_tokens=int(_float(env, "MELLUM_MAX_TOKENS", 12000)),
            sim_wall=(env.get("MELLUM_SIM_WALL") or "1").strip().lower() not in ("0", "off", "false", "no"),
            lanes=int(_float(env, "MELLUM_SIM_LANES", 2)), rpm=int(_float(env, "MELLUM_SIM_RPM", 10)),
            tpm=int(_float(env, "MELLUM_SIM_TPM", 50000)),
            breaker_fails=int(_float(env, "MELLUM_BREAKER_FAILS", 4)),
            retry_sizes=tuple(int(x) for x in (env.get("MELLUM_RETRY_SIZES", "5,1") or "").replace(" ", "").split(",")
                              if x.isdigit()),
        )
        if not memo:
            return cls(**kw)
        sig = hashlib.sha256(json.dumps(kw, sort_keys=True, default=str).encode()).hexdigest()
        with _FROM_ENV_LOCK:
            if sig not in _FROM_ENV:
                _FROM_ENV[sig] = cls(**kw)
            return _FROM_ENV[sig]

    # public API ----------------------------------------------------------------------------------
    def remaining_s(self) -> float:
        """Budget left for this repo: simulated official seconds (live/replay) or real seconds (official)."""
        if self.sim is not None:
            return self.sim.remaining_s()
        return max(0.0, self.real_deadline - time.monotonic())

    def judge(self, items, *, prompt_version, build_prompt=None, parse=None, batch_size=20, priority=None):
        """One verdict per item: whatever `parse` returns for it (e.g. "SECRET"/"SAFE"/a category), or None
        when there is no verdict (budget exhausted, error, unparseable). None is NOT "safe": callers must
        fall back to their prior score/decision for those items.

        items: JSON-serialisable dicts; build_prompt(batch_items) -> str; parse(answer_text, n) -> list.
        Identical items are asked once. Items are sorted by priority (higher first, stable) and cut into
        batches of batch_size; batches are scheduled on the budget in that order."""
        build_prompt = build_prompt or build_numbered_prompt
        parse = parse or parse_numbered
        items = list(items)
        out = [None] * len(items)
        self._used = True
        if not items:
            return out
        if priority is not None and len(priority) != len(items):
            raise ValueError("priority must have one entry per item")
        # dedupe identical items (the highest priority of the copies counts)
        index, uitems, uprio, members = {}, [], [], []
        for i, it in enumerate(items):
            k = json.dumps(it, sort_keys=True, ensure_ascii=False, default=str)
            p = float(priority[i]) if priority is not None else 0.0
            j = index.get(k)
            if j is None:
                index[k] = len(uitems)
                uitems.append(it)
                uprio.append(p)
                members.append([i])
            else:
                uprio[j] = max(uprio[j], p)
                members[j].append(i)
        order = sorted(range(len(uitems)), key=lambda j: (-uprio[j], j))
        bs = max(1, int(batch_size))
        batches = [order[i:i + bs] for i in range(0, len(order), bs)]

        plan = []  # (unique indices, prompt, virtual end of its slot)
        vstart = self.sim.enter() if self.sim is not None else 0.0
        vend = vstart

        def schedule(b, not_before):
            nonlocal vend
            prompt = build_prompt([uitems[j] for j in b])
            end = not_before
            est = estimate_tokens(prompt, len(b), self.thinking)
            if self.sim is not None:
                slot = self.sim.reserve(self.sim.judge_duration(len(b)), est, not_before)
                if slot is None:
                    with self._lock:
                        self.stats["budget_skipped_batches"] += 1
                    return None
                vend = max(vend, slot[2])
                end = slot[2]
                starts[id(prompt)] = (slot[1], est)
            return (b, prompt, end)

        def charge_actual(entries, used):
            # book what each request really used beyond its estimate (never refund), so later requests
            # and retries meet the per-minute token limit the way the real endpoint would enforce it
            if self.sim is None:
                return
            for j, (_, prompt, _) in enumerate(entries):
                if j in used and id(prompt) in starts:
                    st, est = starts[id(prompt)]
                    self.sim.charge(st, used[j] - est)

        answers = []
        starts = {}  # id(prompt) -> (virtual start, estimated tokens)
        try:
            for b in batches:
                entry = schedule(b, vstart)
                if entry is not None:
                    plan.append(entry)
            empties, used = set(), {}
            answers = self._answer_all([p for _, p, _ in plan], prompt_version, self.max_tokens, empties, used)
            charge_actual(plan, used)
            # split-and-retry: a batch whose answer came back EMPTY (thinking used up max_tokens) is asked again
            # in smaller batches, each scheduled after the failed one ended (when its failure is known), on the
            # same budget. Errors and timeouts are not retried: a smaller batch does not fix a broken endpoint.
            frontier = list(range(len(plan)))
            for size in self.retry_sizes:
                todo = [i for i in frontier if i in empties]
                split = [i for i in todo if len(plan[i][0]) > size]
                keep = [i for i in todo if len(plan[i][0]) <= size]
                if not split or self._breaker_open or time.monotonic() > self.real_deadline - 3:
                    break
                sub = []
                for i in split:
                    b, _, end = plan[i]
                    for k in range(0, len(b), size):
                        entry = schedule(b[k:k + size], end)
                        if entry is not None:
                            sub.append(entry)
                if not sub:
                    break
                with self._lock:
                    self.stats["retry_batches"] += len(sub)
                base = len(plan)
                plan += sub
                sub_empties, sub_used = set(), {}
                answers += self._answer_all([p for _, p, _ in sub], prompt_version, self.max_tokens, sub_empties, sub_used)
                charge_actual(sub, sub_used)
                empties |= {base + j for j in sub_empties}
                frontier = keep + list(range(base, len(plan)))
        finally:
            if self.sim is not None:
                self.sim.exit(vend)

        parse_misses = 0
        for (b, _, _), ans in zip(plan, answers):
            if ans is None:
                continue
            try:
                verdicts = list(parse(ans, len(b)) or [])
            except Exception as e:  # noqa: BLE001  a caller's parser must not crash the gateway
                _log(f"mellum: parse failed ({prompt_version}): {e!r}")
                verdicts = []
            verdicts = (verdicts + [None] * len(b))[:len(b)]
            for j, v in zip(b, verdicts):
                if v is None or (isinstance(v, str) and not v.strip()):
                    parse_misses += 1
                    continue
                for i in members[j]:
                    out[i] = v
        answered = sum(v is not None for v in out)
        with self._lock:
            self.stats["judge_calls"] += 1
            self.stats["verdicts"] += answered
            self.stats["unanswered"] += len(out) - answered
            self.stats["parse_misses"] += parse_misses
        return out

    def complete(self, prompt, *, prompt_version, max_tokens=4000):
        """Free-form answer text (message.content, thinking stripped) or None (budget, error, empty)."""
        self._used = True
        with self._lock:
            self.stats["complete_calls"] += 1
        key = cache_key(self.model, prompt_version, self.thinking_tag, prompt)
        sim = self.sim
        vstart = sim.enter() if sim is not None else 0.0
        vend = vstart
        try:
            hit = self.cache.get(key)
            if hit is not None:
                answer, ctoks, ptoks = hit
                cached = True
            else:
                cached = False
                if self.mode == "replay":
                    return None
                if sim is not None and sim.reserve(sim.complete_duration(0), estimate_tokens(prompt, completion=250),
                                                   vstart, commit=False) is None:
                    with self._lock:
                        self.stats["budget_skipped_batches"] += 1
                    return None
                res = self._fetch(prompt, max_tokens)
                if res is None or res is _EMPTY:
                    return None
                answer, ctoks, ptoks = res
                self.cache.put(key, answer, ctoks, ptoks, model=self.model, prompt_version=prompt_version,
                               thinking=self.thinking_tag, prompt=prompt)
            if sim is not None:
                slot = sim.reserve(sim.complete_duration(ctoks), estimate_tokens(prompt, completion=max(ctoks, 250)),
                                   vstart)
                if slot is None:
                    with self._lock:
                        self.stats["budget_skipped_batches"] += 1
                    return None
                vend = slot[2]
            with self._lock:
                self.stats["requests"] += 1
                self.stats["cache_hits"] += int(cached)
            text = strip_think(answer)
            return text or None
        finally:
            if sim is not None:
                sim.exit(vend)

    def close(self) -> None:
        """Write the stats line now and release the cache connection (also fine to just exit)."""
        self.write_stats()
        self.cache.close()

    # stats -----------------------------------------------------------------------------------------
    def stats_line(self) -> dict:
        with self._lock:
            s = dict(self.stats)
        sim_t = (max(self.sim.vnow, self.sim.vmax) if self.sim is not None else time.monotonic() - self.t0)
        row = {"run": self.run_id, "pid": os.getpid(), "verdicts": s.pop("verdicts"),
               "unanswered": s.pop("unanswered"), "requests": s.pop("requests"), "cache_hits": s.pop("cache_hits"),
               "sim_time_s": round(sim_t, 2), "mode": self.mode, "speed": self.speed, "thinking": self.thinking_tag,
               "budget_s": self.budget_s, "real_time_s": round(time.monotonic() - self.t0, 2)}
        s["pool_wait_s"] = round(s["pool_wait_s"], 2)
        row.update(s)
        return row

    def write_stats(self) -> None:
        if self._stats_written or not self.stats_file or not self._used:
            return
        self._stats_written = True
        try:
            line = (json.dumps(self.stats_line()) + "\n").encode()
            fd = os.open(self.stats_file, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
            try:
                os.write(fd, line)  # one write() on an O_APPEND fd: lines of parallel processes don't interleave
            finally:
                os.close(fd)
        except OSError as e:
            _log(f"mellum stats: {e}")

    # internals -------------------------------------------------------------------------------------
    def _answer_all(self, prompts, prompt_version, max_tokens, empties=None, used=None):
        """Raw answers (thinking stripped) for prompts, cache first, misses through the pool; None = no answer.
        empties: optional set that receives the indices whose answer came back empty (thinking ran out).
        used: optional dict that receives index -> actual tokens (prompt + completion; an empty answer counts
        as max_tokens of thinking, which is what it consumed)."""
        out = [None] * len(prompts)
        keys = [cache_key(self.model, prompt_version, self.thinking_tag, p) for p in prompts]
        misses = []
        hits = 0
        for i, k in enumerate(keys):
            hit = self.cache.get(k)
            if hit is not None:
                out[i] = strip_think(hit[0]) or None
                hits += 1
                if used is not None:
                    used[i] = int(hit[1] or 0) + int(hit[2] or 0)
            elif self.mode != "replay":
                misses.append(i)
        with self._lock:
            self.stats["cache_hits"] += hits
            self.stats["requests"] += len(prompts)

        def run(i):
            try:
                res = self._fetch(prompts[i], max_tokens)
                if res is _EMPTY:
                    if empties is not None:
                        empties.add(i)
                    if used is not None:
                        used[i] = len(prompts[i]) // 3 + int(max_tokens)
                    return i, None
                if res is None:
                    return i, None
                answer, ctoks, ptoks = res
                if used is not None:
                    used[i] = int(ctoks or 0) + int(ptoks or 0)
                self.cache.put(keys[i], answer, ctoks, ptoks, model=self.model, prompt_version=prompt_version,
                               thinking=self.thinking_tag, prompt=prompts[i])
                return i, strip_think(answer) or None
            except Exception as e:  # noqa: BLE001  never let one batch crash the gateway
                _log(f"mellum: request failed: {type(e).__name__}: {e}")
                return i, None

        if misses:
            if len(misses) == 1:
                results = [run(misses[0])]
            else:
                with ThreadPoolExecutor(min(self.real_parallel, len(misses))) as ex:
                    results = list(ex.map(run, misses))  # FIFO: higher-priority batches start first
            for i, ans in results:
                out[i] = ans
        return out

    def _fetch(self, prompt, max_tokens):
        """POST to the pool with retries. (raw content, completion_tokens, prompt_tokens) or None."""
        tries = 0
        waits_429 = 0
        while tries < self.max_tries:
            if self._breaker_open:
                with self._lock:
                    self.stats["breaker_skips"] += 1
                return None
            left = self.real_deadline - time.monotonic()
            if left < 3:
                with self._lock:
                    self.stats["real_deadline_misses"] += 1
                return None
            url = self.urls[next(self._rr) % len(self.urls)] if self.urls else None
            if url is None:
                return None
            t = time.monotonic()
            try:
                res = self._post(url, prompt, max_tokens, timeout=min(self.http_timeout, left))
                with self._lock:
                    self.stats["pool_requests"] += 1
                    self.stats["pool_wait_s"] += time.monotonic() - t
                    self.stats["completion_tokens"] += res[1]
                    self.stats["prompt_tokens"] += res[2]
                    self._net_fails = 0
                return res
            except _Empty:
                with self._lock:
                    self.stats["pool_requests"] += 1
                    self.stats["empty_answers"] += 1
                    self._net_fails = 0
                return _EMPTY  # temperature 0: the same prompt thinks the same way into the same wall
            except urllib.error.HTTPError as e:
                try:
                    e.close()
                except Exception:  # noqa: BLE001
                    pass
                with self._lock:
                    self.stats["pool_requests"] += 1
                    self.stats["pool_errors"] += 1
                    self._net_fails = 0  # the server answered: reachable
                if e.code == 429 and waits_429 < 6:
                    waits_429 += 1
                    try:
                        wait = float(e.headers.get("retry-after") or 5)
                    except (TypeError, ValueError):
                        wait = 5.0
                    _log(f"mellum 429 from {url}: waiting {wait:.0f}s")
                    time.sleep(max(0.0, min(wait, 60.0, self.real_deadline - time.monotonic() - 3)))
                    continue
                if e.code in (400, 401, 403, 404, 413, 422):
                    _log(f"mellum HTTP {e.code} from {url}: not retried")
                    return None
                _log(f"mellum HTTP {e.code} from {url} (try {tries + 1})")
                tries += 1
            except Exception as e:  # noqa: BLE001  timeouts, resets, refused connections
                with self._lock:
                    self.stats["pool_requests"] += 1
                    self.stats["pool_errors"] += 1
                _log(f"mellum error from {url} (try {tries + 1}): {type(e).__name__}: {e}")
                tries += 1
                if self.mode == "official":
                    with self._lock:
                        self._net_fails += 1
                        if self._net_fails >= self.breaker_fails and not self._breaker_open:
                            self._breaker_open = True
                            self._breaker_evt.set()
                            _log(f"mellum: {self._net_fails} connection failures in a row, endpoint treated as "
                                 f"unreachable for this repo (no verdict = prior score)")
                    if self._breaker_open:
                        return None
                    if tries < self.max_tries:
                        self._breaker_evt.wait(min(2.0 + 4 * tries, max(0.0, self.real_deadline - time.monotonic() - 3)))
        return None

    def _post(self, base, prompt, max_tokens, timeout):
        endpoint = base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")
        # lone surrogates (undecodable bytes of the repo) are not valid UTF-8/JSON for the server
        clean = prompt.encode("utf-8", "replace").decode("utf-8")
        body = {"model": self.model, "temperature": 0, "max_tokens": int(max_tokens),
                "messages": [{"role": "user", "content": clean}]}
        if not self.thinking:
            body["chat_template_kwargs"] = {"enable_thinking": False}
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self._key:
            headers["Authorization"] = f"Bearer {self._key}"
        req = urllib.request.Request(endpoint, data, headers)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
        try:
            resp = json.loads(raw)
            msg = resp["choices"][0]["message"]
        except (ValueError, KeyError, IndexError, TypeError) as e:
            raise RuntimeError(f"unexpected response ({type(e).__name__})") from None
        content = msg.get("content") or ""  # reasoning_content is ignored on purpose
        if not strip_think(content):
            raise _Empty()
        usage = resp.get("usage") or {}
        return content, int(usage.get("completion_tokens") or 0), int(usage.get("prompt_tokens") or 0)
