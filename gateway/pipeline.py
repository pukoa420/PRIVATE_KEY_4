"""Candidate model, per-repo Context, and the config-driven pipeline runner.

Config (configs/<id>.json):
    {"name": "<id>", "family": "D|M|H",
     "pipeline": [{"use": "<component>", "params": {...}}, ...],
     "threshold": 0.5}
Optional step keys: "enabled": false (skip), "min_time_left_s": N (skip the step when less wall time is left),
"max_s": N (wall-clock cap of this step, 0 = no cap), "essential": true|false (see time limits below).
Optional top-level keys: "budget_s" (wall-clock budget of the whole sanitize, default 270 or env GATEWAY_DEADLINE_S),
"max_file_bytes" (larger files are copied verbatim, never scanned), "verify_parse" (default true),
"step_max_s" (default cap per step, 60), "pipeline_budget_s" (soft budget of the pipeline, 180),
"plan_reserve_s" (seconds kept for masking and writing at the end, 25).

Time limits (R2-04 robustness): a step that runs past its cap is interrupted (SIGALRM, main thread only;
the alarm repeats every 0.25 s so an except-all inside a component cannot swallow it for long) and the pipeline
continues with the candidates so far. After the soft pipeline budget only "essential" steps still run
(filters / rescoring: without them a slow repo would be over-masked); no step starts within plan_reserve_s of
the deadline. Mellum steps (name contains "mellum", or the component's module reads ctx.mellum while Mellum is
on) have no cap by default: the Mellum client keeps its own budget.

Final rule (select): mask c if c.decision == "mask" or (c.decision == "" and c.score >= threshold);
never mask decision == "keep"; candidates sharing a non-empty group are masked all-or-nothing
(if any member is masked, all are).
"""
from __future__ import annotations

import bisect
import json
import os
import signal
import sys
import threading
import time
import traceback
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from gateway import registry

DEFAULT_THRESHOLD = 0.5
DEFAULT_BUDGET_S = 270.0
DEFAULT_STEP_MAX_S = 60.0
DEFAULT_PIPELINE_BUDGET_S = 180.0
DEFAULT_PLAN_RESERVE_S = 25.0
# filter / rescoring steps: they only judge what the generators proposed, so they still run after the soft budget
ESSENTIAL_STEPS = {"dedupe", "propagate_values", "d03_fp_filters", "d01_public_values", "d07_public_examples_keep",
                   "r2_corroborate", "r2_thresholds", "d08_scheme_fix", "d11_pw_rescore"}


SIMULATED_MODES = ("live", "replay")   # development Mellum modes on a virtual clock (see gateway/mellum.py)


class StepTimeout(BaseException):
    """Raised inside a component that ran past its time cap. A BaseException, so the `except Exception`
    blocks inside components (per-file parse errors and the like) do not swallow it."""


def _alarm_usable() -> bool:
    return hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()


@contextmanager
def time_cap(seconds):
    """Interrupt the body after `seconds` of wall time with StepTimeout (no-op if seconds is falsy or the
    platform / thread has no SIGALRM). The alarm repeats every 0.25 s until the body has left."""
    if not seconds or seconds <= 0 or not _alarm_usable():
        yield
        return

    def _raise(signum, frame):
        raise StepTimeout(f"step exceeded {seconds:.1f}s")

    old = signal.signal(signal.SIGALRM, _raise)
    signal.setitimer(signal.ITIMER_REAL, max(0.01, float(seconds)), 0.25)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


@dataclass
class Candidate:
    file: str              # repo-relative path, '/'-separated
    start: int             # char offset into ctx.files[file] (text decoded with utf-8 + surrogateescape)
    end: int
    value: str             # == ctx.files[file][start:end]
    kind: str = "unknown"  # password|token|api_key|private_key|pem|url_credential|internal_host|internal_ip|email|phone|iban|person_name|address|secret|unknown
    score: float = 0.5     # estimated P(secret) in [0,1]
    sources: list = field(default_factory=list)   # names of components that proposed/changed it
    features: dict = field(default_factory=dict)
    group: str = ""        # non-empty: spans that must be masked together (split fragments, encoded forms)
    decision: str = ""     # "mask" | "keep" | "" (undecided -> threshold decides)


def log(msg: str):
    print(f"[pgw] {msg}", file=sys.stderr, flush=True)


class Context:
    """Everything a component may look at; built once per repo."""

    def __init__(self, root, files: dict, config: dict | None = None, policy: dict | None = None,
                 mellum=None, binary=None, budget_s: float | None = None):
        self.root = Path(root) if root is not None else None
        self.files = files                      # rel path -> text (surrogateescape str), scanned files only
        self.config = config or {}
        self.policy = policy if policy is not None else {}
        self.mellum = mellum
        self.binary = set(binary or ())         # rel paths copied verbatim (binary-looking or oversize)
        self.t0 = time.monotonic()
        if budget_s is None:
            budget_s = float(os.environ.get("GATEWAY_DEADLINE_S", self.config.get("budget_s", DEFAULT_BUDGET_S)))
            try:                                # supervised child: the budget counts from the supervisor's start
                budget_s -= max(0.0, time.time() - float(os.environ["PGW_START_EPOCH"]))
            except (KeyError, ValueError):
                pass
        self.budget_s = budget_s
        self.deadline = self.t0 + budget_s
        self._nl: dict = {}

    # ---- time
    def elapsed(self) -> float:
        return time.monotonic() - self.t0

    def time_left(self) -> float:
        return self.deadline - time.monotonic()

    # ---- text helpers
    def _newlines(self, file: str) -> list:
        nl = self._nl.get(file)
        if nl is None:
            text = self.files[file]
            nl, i = [], text.find("\n")
            while i >= 0:
                nl.append(i)
                i = text.find("\n", i + 1)
            self._nl[file] = nl
        return nl

    def line_no(self, file: str, offset: int) -> int:
        """1-based line number of offset."""
        return bisect.bisect_left(self._newlines(file), offset) + 1

    def line_bounds(self, file: str, offset: int) -> tuple:
        """(start, end) char offsets of the line containing offset; end excludes the newline."""
        nl = self._newlines(file)
        i = bisect.bisect_left(nl, offset)
        start = nl[i - 1] + 1 if i > 0 else 0
        end = nl[i] if i < len(nl) else len(self.files[file])
        return start, end

    def line_text(self, file: str, offset: int) -> str:
        s, e = self.line_bounds(file, offset)
        return self.files[file][s:e]

    def context_lines(self, file: str, offset: int, before: int = 2, after: int = 2) -> str:
        nl = self._newlines(file)
        text = self.files[file]
        i = bisect.bisect_left(nl, offset)          # index of the line containing offset
        first, last = max(0, i - before), min(len(nl), i + after)
        start = nl[first - 1] + 1 if first > 0 else 0
        end = nl[last] if last < len(nl) else len(text)
        return text[start:end]

    def candidate(self, file: str, start: int, end: int, kind: str = "unknown", score: float = 0.5,
                  source: str = "", **kw) -> Candidate:
        """Convenience constructor that fills value from the text."""
        return Candidate(file=file, start=start, end=end, value=self.files[file][start:end], kind=kind,
                         score=score, sources=[source] if source else [], **kw)


# ---------------------------------------------------------------- config

def resolve_config_path(path: str) -> Path:
    p = Path(path)
    if p.is_file():
        return p
    here = Path(__file__).resolve().parent
    for base in (here.parent, here):           # repo root (configs/x.json), gateway/ (gateway/configs/x.json)
        for cand in (base / path, base / "configs" / p.name):
            if cand.is_file():
                return cand
    raise FileNotFoundError(f"config not found: {path}")


def load_config(path: str | None) -> dict:
    if not path:
        raise FileNotFoundError("no config given (--config or GATEWAY_CONFIG)")
    p = resolve_config_path(path)
    cfg = json.loads(p.read_text(encoding="utf-8"))
    cfg.setdefault("name", p.stem)
    cfg.setdefault("pipeline", [])
    cfg.setdefault("threshold", DEFAULT_THRESHOLD)
    registry.load_components()
    for step in cfg["pipeline"]:              # fail fast on typos: unknown component names are a config bug
        registry.get(step["use"])
    return cfg


def make_mellum():
    """MellumClient.from_env() when MELLUM_MODE is set to something other than off; None otherwise."""
    mode = os.environ.get("MELLUM_MODE", "").strip().lower()
    if mode in ("", "off", "0", "none", "false", "no"):
        return None
    try:
        from gateway.mellum import MellumClient  # owned by the Mellum builder; optional
    except Exception as e:  # noqa: BLE001
        log(f"mellum unavailable ({type(e).__name__}: {e}); running without it")
        return None
    try:
        return MellumClient.from_env()
    except Exception as e:  # noqa: BLE001
        log(f"MellumClient.from_env failed ({type(e).__name__}: {e}); running without it")
        return None


# ---------------------------------------------------------------- pipeline

def _validate(ctx: Context, cands: list) -> list:
    out = []
    for c in cands:
        text = ctx.files.get(c.file)
        if text is None or not (0 <= c.start < c.end <= len(text)):
            continue
        v = text[c.start:c.end]
        if c.value != v:
            c.value = v
        if c.decision:
            c.decision = str(c.decision).lower()
        out.append(c)
    return out


_MELLUM_USE: dict = {}
# ctx.mellum, getattr(ctx, "mellum") and getattr(ctx, "mellum", None) (same pattern as tools/make_submission.py)
_MELLUM_USE_RE = None


def _uses_mellum(name: str) -> bool:
    """Does the component's module read ctx.mellum? (Mellum steps keep their own budget, no step cap.)"""
    global _MELLUM_USE_RE
    if name not in _MELLUM_USE:
        try:
            import inspect
            import re
            if _MELLUM_USE_RE is None:
                _MELLUM_USE_RE = re.compile(r"\bctx\.mellum\b|getattr\(\s*ctx\s*,\s*['\"]mellum['\"]")
            src = inspect.getsource(sys.modules[registry.get(name).__module__])
            _MELLUM_USE[name] = bool(_MELLUM_USE_RE.search(src))
        except Exception:  # noqa: BLE001
            _MELLUM_USE[name] = "mellum" in name
    return _MELLUM_USE[name]


def _step_cap(ctx: Context, step: dict, name: str, essential: bool):
    """-> (run?, cap_seconds or None, reason)."""
    cfg = ctx.config
    now = ctx.elapsed()
    if os.environ.get("MELLUM_MODE", "").strip().lower() in SIMULATED_MODES:
        now = 0.0                         # live / replay: Mellum time is simulated, real wall time is no budget
    hard_end = ctx.budget_s - float(cfg.get("plan_reserve_s", DEFAULT_PLAN_RESERVE_S))
    soft_end = min(hard_end, float(cfg.get("pipeline_budget_s", DEFAULT_PIPELINE_BUDGET_S)))
    end = hard_end if essential else soft_end
    if now >= end:
        return False, None, f"{now:.0f}s elapsed >= {'hard' if essential else 'soft'} pipeline budget {end:.0f}s"
    cap = step.get("max_s")
    if cap is None:
        mellum_step = "mellum" in name or (ctx.mellum is not None and _uses_mellum(name))
        cap = None if mellum_step else float(cfg.get("step_max_s", DEFAULT_STEP_MAX_S))
    if cap is not None and float(cap) <= 0:
        return True, None, ""
    if cap is None:
        return True, None, ""
    room = end - now
    if essential:
        room *= 0.5                       # one slow filter must leave time for the (cheap) ones after it
    return True, max(1.0, min(float(cap), room)), ""


def run_pipeline(ctx: Context, cands: list | None = None) -> list:
    cands = list(cands or [])
    for i, step in enumerate(ctx.config.get("pipeline", [])):
        name = step["use"]
        if step.get("enabled", True) is False:
            continue
        need = step.get("min_time_left_s")
        if need is not None and ctx.time_left() < float(need):
            log(f"step {i} {name}: skipped ({ctx.time_left():.0f}s left < {need})")
            continue
        essential = bool(step.get("essential", name in ESSENTIAL_STEPS))
        go, cap, why = _step_cap(ctx, step, name, essential)
        if not go:
            log(f"step {i} {name}: skipped ({why})")
            continue
        fn = registry.get(name)
        t, n0 = time.monotonic(), len(cands)
        out = None
        try:
            with time_cap(cap):
                out = fn(ctx, cands, dict(step.get("params") or {}))
        except StepTimeout:
            log(f"step {i} {name}: interrupted after {time.monotonic() - t:.1f}s (cap {cap:.0f}s); "
                f"continuing with the candidates so far")
        except Exception:  # noqa: BLE001  a crashing component must not crash the repo
            log(f"step {i} {name} raised; continuing with the candidates so far\n{traceback.format_exc()}")
        if out is not None:
            cands = out
        cands = _validate(ctx, cands)
        log(f"step {i} {name}: {n0} -> {len(cands)} candidates ({time.monotonic() - t:.2f}s)")
    return cands


def is_selected(c: Candidate, threshold: float) -> bool:
    if c.decision == "keep":
        return False
    return c.decision == "mask" or (c.decision == "" and c.score >= threshold)


def select(cands: list, threshold: float = DEFAULT_THRESHOLD) -> list:
    """Candidates to mask: decision/threshold rule, then group all-or-nothing."""
    chosen = [is_selected(c, threshold) for c in cands]
    groups = {c.group for c, ok in zip(cands, chosen) if ok and c.group}
    return [c for c, ok in zip(cands, chosen) if ok or (c.group and c.group in groups)]
