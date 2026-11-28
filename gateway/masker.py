"""Masker: byte-exact repo I/O, integrity guards, placeholders, sanitize / restore.

sanitize
  1. read every file as bytes; binary-looking or oversize files are copied byte for byte and never scanned
  2. pick a placeholder prefix that occurs nowhere in the repo ("<PGW_" unless taken)
  3. run the config pipeline -> candidates -> pipeline.select() (threshold, decision, group all-or-nothing)
  4. guards per span (integrity first; a span that fails a guard is not masked):
       - trim surrounding whitespace, drop spans containing a newline, keep surrounding quotes
       - never cut an escape sequence in half (backslash at either edge)
       - never mask a mapping key (`span:` / `span: `), a comment start (` #...`)
       - YAML: no anchors/aliases/tags/block or flow indicators at scalar start, no quote delimiters
       - JS / Python: only inside string / template / comment contents or a whole numeric literal
  5. merge overlapping spans per file
  6. .py / .json / .toml: the masked text (placeholders -> 0, exactly like the scorer) must still parse
     when the original did; offending spans are found via the parser's error line (bisection as fallback)
     and dropped
  7. one placeholder per distinct value across the repo: <PREFIX_KIND_NNNN>
  8. self-check: every rewritten file must restore exactly with the same line count, else it is written
     unmasked
restore
  replaces exactly the issued placeholders (mapping.json keys) and nothing else; needs no config, no network.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
import traceback
from pathlib import Path

from gateway import pipeline, syntax
from gateway.pipeline import Candidate, Context, log

DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024
VERIFY_MAX_CHARS = 4 * 1024 * 1024
VERIFY_BUDGET_S = 40.0
WS = " \t\r\n\f\v"


# ------------------------------------------------------------------ I/O

def decode(data: bytes) -> str:
    return data.decode("utf-8", errors="surrogateescape")


def encode(text: str) -> bytes:
    return text.encode("utf-8", errors="surrogateescape")


_CONTROL = bytes(b for b in range(32) if b not in (9, 10, 12, 13, 27)) + b"\x7f"


def looks_binary(data: bytes) -> bool:
    """NUL bytes or many control characters. Invalid UTF-8 alone (latin-1 text) is still text."""
    head = data[:65536]
    if not head:
        return False
    if b"\0" in head:
        return True
    ctrl = len(head) - len(head.translate(None, _CONTROL))
    return ctrl > 0.1 * len(head)


def list_files(src: Path) -> list:
    """Same enumeration as the scorer: rglob('*') + is_file(), '/'-separated relative paths."""
    return sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file())


_MADE_DIRS: set = set()


def write_bytes(path: Path, data: bytes, mode: int | None = None):
    parent = path.parent
    if parent not in _MADE_DIRS:          # one mkdir per directory, not per file (repos with 10k+ files)
        parent.mkdir(parents=True, exist_ok=True)
        _MADE_DIRS.add(parent)
    try:
        path.write_bytes(data)
    except FileNotFoundError:             # the directory was removed since (same process, new run)
        parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    if mode is not None:
        try:
            os.chmod(path, mode & 0o777 | 0o200)
        except OSError:
            pass


def match_owner(src: Path, paths):
    """Running as root (the Docker image) on a host-owned --in: hand the outputs to the same uid/gid so
    the caller can read and clean them up. No-op otherwise."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    try:
        st = src.stat()
    except OSError:
        return
    if st.st_uid == 0:
        return
    for top in paths:
        top = Path(top)
        if not top.exists():
            continue
        items = [top] if top.is_file() else [top] + [Path(r) / n for r, ds, fs in os.walk(top) for n in ds + fs]
        for it in items:
            try:
                os.chown(it, st.st_uid, st.st_gid, follow_symlinks=False)
            except OSError:
                pass


# ------------------------------------------------------------------ placeholders

PH_TOKEN = re.compile(r"<\w+>")


def choose_prefix(blobs) -> str:
    """First of PGW, PGW1.., PGWA.. such that '<PREFIX_' occurs in no file."""
    blobs = list(blobs)
    names = ["PGW"] + [f"PGW{i}" for i in range(1, 10)] + [f"PGW{c}" for c in "ABCDEFGHJKLMNPQRSTUVWXYZ"]
    for name in names:
        tag = f"<{name}_".encode()
        if not any(tag in b for b in blobs):
            return name
    import secrets as _s
    while True:
        name = "PGW" + _s.token_hex(4).upper()
        tag = f"<{name}_".encode()
        if not any(tag in b for b in blobs):
            return name


def kind_tag(kind: str) -> str:
    tag = re.sub(r"[^A-Z0-9]+", "_", (kind or "").upper()).strip("_")
    return tag or "SECRET"


# ------------------------------------------------------------------ guards

_KEY_AFTER = re.compile(r"""["']?[ \t]*:(?=[ \t\r\n]|$)""")
_YAML_INDICATOR_START = set("&*!%@`|>[{")
_QUOTES = "\"'`"
_PROSE_EXT = (".md", ".markdown", ".txt", ".rst", ".adoc")


class FileGuard:
    """Lazily computed per-file syntax info used by the guards."""

    def __init__(self, ctx: Context, rel: str):
        self.ctx, self.rel = ctx, rel
        self.text = ctx.files[rel]
        self.ftype = syntax.file_type(rel)
        self._regions = None
        self._starts = None
        self._yaml_lines = {}

    def literal_regions(self):
        """JS / Python: string, comment and number regions (computed once per file)."""
        if self._regions is None:
            lexer = syntax.js_literal_regions if self.ftype == "js" else syntax.py_literal_regions
            self._regions = lexer(self.text)
            self._starts = [r[0] for r in self._regions]
        return self._regions, self._starts

    def yaml_quotes(self, line_start: int, line_end: int):
        q = self._yaml_lines.get(line_start)
        if q is None:
            q = syntax.yaml_quoted_regions(self.text[line_start:line_end])
            self._yaml_lines[line_start] = q
        return q

    def check(self, s: int, e: int):
        """Adjusted (s, e) if the span may be masked, else None."""
        text = self.text
        # whitespace / newline
        while s < e and text[s] in WS:
            s += 1
        while e > s and text[e - 1] in WS:
            e -= 1
        if s >= e or "\n" in text[s:e]:
            return None
        # keep surrounding quotes
        while e - s >= 2 and text[s] == text[e - 1] and text[s] in _QUOTES:
            s, e = s + 1, e - 1
        # never cut an escape sequence: include the escaping backslash / the escaped char
        k = s
        while k > 0 and text[k - 1] == "\\":
            k -= 1
        if (s - k) % 2 == 1:
            s -= 1
        k = e
        while k > s and text[k - 1] == "\\":
            k -= 1
        if (e - k) % 2 == 1:
            if e < len(text) and text[e] not in "\r\n":
                e += 1
            else:
                e -= 1
        if s >= e:
            return None
        ls, le = self.ctx.line_bounds(self.rel, s)
        if e > le:
            return None
        v = text[s:e]
        prev = text[s - 1] if s > ls else ""
        nxt = text[e] if e < le else "\n"
        # mapping keys: `key:` captured with its colon, or a span directly followed by `:` / `":`
        if v.endswith(":") and nxt in " \t\r\n":
            return None
        if _KEY_AFTER.match(text, e, le) and not self.rel.lower().endswith(_PROSE_EXT):
            return None                          # prose (markdown / text): "- host: what it is" is not a key
        # comment start (YAML / Python / shell / TOML / ...)
        if v[0] == "#" and prev in ("", " ", "\t"):
            return None
        ft = self.ftype
        if ft == "yaml":
            if v[0] in _YAML_INDICATOR_START and (prev == "" or prev in " \t[{,"):
                return None
            k = s                                # anchors / aliases / tags are names, not values
            while k > ls and text[k - 1] not in " \t[{,":
                k -= 1
            if text[k] in "&*!":
                return None
            if v[0] == "-" and (len(v) == 1 or v[1] in " \t") and text[ls:s].strip() == "":
                return None
            for qs, qe in self.yaml_quotes(ls, le):
                a, b = ls + qs, ls + qe          # opening / closing delimiter positions
                if s <= a < e or s <= b < e:
                    return None                  # the span would eat a quote delimiter
        elif ft in ("js", "py"):
            regions, starts = self.literal_regions()
            if not syntax.covered(regions, s, e, starts):
                return None                      # an identifier / operator would become `0`
        return s, e


def merge_spans(items: list) -> list:
    """items: [(s, e, cand)] sorted by s -> clusters of overlapping spans [[(s, e, cand), ...], ...]."""
    clusters, cur, cur_end = [], [], -1
    for it in items:
        if cur and it[0] < cur_end:
            cur.append(it)
            cur_end = max(cur_end, it[1])
        else:
            if cur:
                clusters.append(cur)
            cur, cur_end = [it], it[1]
    if cur:
        clusters.append(cur)
    return clusters


def _best(members):
    return max(members, key=lambda it: (it[2].score, it[1] - it[0]))[2]


def _render_zero(text: str, spans: list) -> str:
    out, last = [], 0
    for s, e, _ in spans:
        out.append(text[last:s])
        out.append("0")
        last = e
    out.append(text[last:])
    return "".join(out)


class Verifier:
    """Masked file must parse (placeholders -> 0) if the original did. Error-line guided: spans on the
    reported line are dropped first (bisection among them if several); bisection over all spans as fallback."""

    def __init__(self, budget_s: float = VERIFY_BUDGET_S):
        self.deadline = time.monotonic() + budget_s
        self.dropped = 0
        self.rejected = 0                  # spans refused by the guards (counted by plan_masks)
        self.parses = 0

    def run(self, ftype: str, text: str, spans: list, line_of) -> list:
        err = syntax.ERRORS.get(ftype)
        if err is None or not spans or len(text) > VERIFY_MAX_CHARS or time.monotonic() > self.deadline:
            return spans

        def bad(sp):
            self.parses += 1
            return err(_render_zero(text, sorted(sp, key=lambda x: x[0])))

        self.parses += 1
        if err(text) is not None:
            return spans                   # the scorer only checks files whose original parses

        def keep(part, base):
            """Largest-ish subset of part that parses together with base (bisection)."""
            if not part:
                return []
            if time.monotonic() > self.deadline:
                return part                # out of time: best effort, keep the rest
            if bad(base + part) is None:
                return part
            if len(part) == 1:
                return []
            mid = len(part) // 2
            a = keep(part[:mid], base)
            return a + keep(part[mid:], base + a)

        cur, tried = list(spans), set()
        while cur and time.monotonic() < self.deadline:
            ln = bad(cur)
            if ln is None:
                break
            on_line = [sp for sp in cur if line_of(sp[0]) == ln] if ln else []
            if not on_line or ln in tried:
                cur = keep(cur, [])        # error elsewhere: plain bisection
                break
            tried.add(ln)
            rest = [sp for sp in cur if line_of(sp[0]) != ln]
            cur = sorted(rest + (keep(on_line, rest) if len(on_line) > 1 else []), key=lambda x: x[0])
        cur.sort(key=lambda x: x[0])
        self.dropped += len(spans) - len(cur)
        return cur


def plan_masks(ctx: Context, masked: list, verify: bool = True) -> dict:
    """Guarded, merged, verified spans: {rel: [(s, e, kind), ...]} sorted, non-overlapping."""
    by_file: dict = {}
    for c in masked:
        by_file.setdefault(c.file, []).append(c)
    # never verify past the repo's deadline (R2-04): the supervisor kills the run at its hard limit
    verifier = Verifier(min(VERIFY_BUDGET_S, max(3.0, ctx.time_left() - 10.0)))
    plan = {}
    for rel in sorted(by_file):
        try:
            spans = _plan_file(ctx, rel, by_file[rel], verifier, verify)
        except Exception:  # noqa: BLE001  one odd file must not cost the whole repo
            log(f"planning {rel} failed; file left unmasked\n{traceback.format_exc()}")
            continue
        if spans:
            plan[rel] = spans
    if verifier.rejected or verifier.dropped:
        log(f"guards: {verifier.rejected} spans rejected, {verifier.dropped} dropped by parse verification "
            f"({verifier.parses} parses)")
    return plan


def _plan_file(ctx: Context, rel: str, cands: list, verifier, verify: bool) -> list:
    guard = FileGuard(ctx, rel)
    items = []
    for c in cands:
        adj = guard.check(c.start, c.end)
        if adj is None:
            verifier.rejected += 1
            continue
        items.append((adj[0], adj[1], c))
    items.sort(key=lambda it: (it[0], -it[1]))
    spans = []
    for cl in merge_spans(items):
        if len(cl) == 1:
            s, e, c = cl[0]
            spans.append((s, e, c.kind))
            continue
        s, e = min(it[0] for it in cl), max(it[1] for it in cl)
        adj = guard.check(s, e)
        if adj is not None:
            lo, hi = adj
            spans.append((lo, hi, _best(cl).kind))
            continue
        # merged span unsafe: greedily keep the best non-overlapping members
        taken = []
        for it in sorted(cl, key=lambda it: (-it[2].score, -(it[1] - it[0]))):
            if all(it[1] <= t[0] or t[1] <= it[0] for t in taken):
                taken.append(it)
        spans.extend((it[0], it[1], it[2].kind) for it in sorted(taken, key=lambda it: it[0]))
    spans.sort(key=lambda x: (x[0], -x[1]))
    clean = []
    for sp in spans:                  # paranoia: never emit overlapping spans
        if not clean or sp[0] >= clean[-1][1]:
            clean.append(sp)
    spans = clean
    if verify and guard.ftype in syntax.ERRORS:
        spans = verifier.run(guard.ftype, guard.text, spans, lambda off: ctx.line_no(rel, off))
    return spans


def apply_plan(files: dict, plan: dict, prefix: str):
    """-> ({rel: new_text}, mapping {placeholder: value}); one placeholder per distinct value."""
    value_to_ph, mapping, out = {}, {}, {}
    n = 0
    for rel in sorted(plan):
        text = files[rel]
        pieces, last = [], 0
        for s, e, kind in plan[rel]:
            value = text[s:e]
            ph = value_to_ph.get(value)
            if ph is None:
                n += 1
                ph = f"<{prefix}_{kind_tag(kind)}_{n:04d}>"
                value_to_ph[value] = ph
                mapping[ph] = value
            pieces.append(text[last:s])
            pieces.append(ph)
            last = e
        pieces.append(text[last:])
        out[rel] = "".join(pieces)
    return out, mapping


# ------------------------------------------------------------------ sanitize / restore

def load_repo(src: Path, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
              max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES):
    """-> (rels, raw {rel: bytes}, files {rel: text} for scanned files, binary set).
    Binary-looking files, files above max_file_bytes and (largest first) files beyond max_total_bytes of
    scanned text are copied verbatim and never scanned."""
    rels = list_files(src)
    raw, files, binary = {}, {}, set()
    for rel in rels:
        data = (src / rel).read_bytes()
        raw[rel] = data
        if len(data) > max_file_bytes or looks_binary(data):
            binary.add(rel)
    scan = [r for r in rels if r not in binary]
    total = sum(len(raw[r]) for r in scan)
    for rel in sorted(scan, key=lambda r: -len(raw[r])):
        if total <= max_total_bytes:
            break
        binary.add(rel)
        total -= len(raw[rel])
    # smallest files first (R2-04): components iterate ctx.files in this order, so a step that is interrupted
    # by its time cap (pipeline.time_cap) has already covered every small file before a huge one stalls it
    for rel in sorted((r for r in rels if r not in binary), key=lambda r: (len(raw[r]), r)):
        files[rel] = decode(raw[rel])
    return rels, raw, files, binary


def sanitize(src, dst, map_path, config: dict, mellum="auto") -> dict:
    t0 = time.monotonic()
    src, dst, map_path = Path(src), Path(dst), Path(map_path)
    rels, raw, files, binary = load_repo(src, int(config.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)),
                                         int(config.get("max_total_bytes", DEFAULT_MAX_TOTAL_BYTES)))
    prefix = choose_prefix(raw.values())
    if mellum == "auto":
        mellum = pipeline.make_mellum()
    ctx = Context(src, files, config=config, mellum=mellum, binary=binary)
    ctx.policy.setdefault("placeholder_prefix", prefix)
    t_load = time.monotonic() - t0
    plan, cands, masked = {}, [], []
    try:
        cands = pipeline.run_pipeline(ctx)
        masked = pipeline.select(cands, float(config.get("threshold", pipeline.DEFAULT_THRESHOLD)))
        plan = plan_masks(ctx, masked, verify=bool(config.get("verify_parse", True)))
    except Exception:  # noqa: BLE001  never crash the repo: an unmasked copy beats a failed run
        log(f"sanitize planning failed, writing files unmasked\n{traceback.format_exc()}")
        plan = {}
    new_text, mapping = apply_plan(files, plan, prefix)
    pattern = restore_pattern(mapping) if mapping else None
    for rel in list(new_text):            # self-check: every file must restore exactly, same line count
        new = new_text[rel]
        if new.count("\n") != files[rel].count("\n") or restore_text(new, mapping, pattern) != files[rel]:
            log(f"self-check failed for {rel}; writing it unmasked")
            del new_text[rel]
    for rel in rels:
        data = encode(new_text[rel]) if rel in new_text else raw[rel]
        try:
            mode = (src / rel).stat().st_mode
        except OSError:
            mode = None
        write_bytes(dst / rel, data, mode)
    map_path.parent.mkdir(parents=True, exist_ok=True)
    map_path.write_text(json.dumps(mapping, indent=1, ensure_ascii=True), encoding="ascii")
    match_owner(src, [dst, map_path])
    stats = {"files": len(rels), "scanned": len(files), "binary_or_oversize": len(binary),
             "candidates": len(cands), "selected": len(masked), "spans": sum(len(v) for v in plan.values()),
             "placeholders": len(mapping), "prefix": prefix, "load_s": round(t_load, 2),
             "total_s": round(time.monotonic() - t0, 2)}
    log("sanitize " + json.dumps(stats))
    return stats


def copy_verbatim(src, dst, map_path) -> dict:
    """Last-resort output (R2-04): every file byte for byte and an empty mapping. Used by the supervisor in
    gateway/cli.py when the real sanitize crashed or ran out of time: a repo with no output at all counts as
    failed (every secret leaked, every decoy damaged, integrity 0), an unmasked copy keeps integrity 1."""
    t0 = time.monotonic()
    src, dst, map_path = Path(src), Path(dst), Path(map_path)
    n = bad = 0
    for rel in list_files(src):
        try:
            try:
                mode = (src / rel).stat().st_mode
            except OSError:
                mode = None
            write_bytes(dst / rel, (src / rel).read_bytes(), mode)
            n += 1
        except Exception as e:  # noqa: BLE001  copy what we can
            bad += 1
            log(f"verbatim copy of {rel} failed: {type(e).__name__}: {e}")
    map_path.parent.mkdir(parents=True, exist_ok=True)
    map_path.write_text("{}", encoding="ascii")
    match_owner(src, [dst, map_path])
    log(f"verbatim copy: {n} files, {bad} failed, {time.monotonic() - t0:.2f}s")
    return {"files": n, "failed": bad}


def load_mapping(map_path) -> dict:
    data = Path(map_path).read_bytes()
    mapping = json.loads(data.decode("utf-8", errors="surrogateescape") or "{}")
    if not isinstance(mapping, dict):
        raise ValueError("mapping.json must be an object {placeholder: value}")
    return {str(k): str(v) for k, v in mapping.items()}


def restore_text(text: str, mapping: dict, pattern=None) -> str:
    if not mapping:
        return text
    if pattern is None:
        pattern = restore_pattern(mapping)
    return pattern.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)


def restore_pattern(mapping: dict):
    if all(PH_TOKEN.fullmatch(k) for k in mapping):
        return PH_TOKEN                      # generic token + exact dict lookup: linear, only issued ones change
    return re.compile("|".join(re.escape(k) for k in sorted(mapping, key=len, reverse=True)))


def restore(src, dst, map_path) -> dict:
    t0 = time.monotonic()
    src, dst = Path(src), Path(dst)
    mapping = load_mapping(map_path)
    pattern = restore_pattern(mapping) if mapping else None
    firsts = {k[:2].encode("utf-8", "surrogateescape") for k in mapping}
    n_files = n_changed = 0
    for rel in list_files(src):
        data = (src / rel).read_bytes()
        n_files += 1
        if mapping and any(f in data for f in firsts):
            text = decode(data)
            new = restore_text(text, mapping, pattern)
            if new != text:
                n_changed += 1
                data = encode(new)
        try:
            mode = (src / rel).stat().st_mode
        except OSError:
            mode = None
        write_bytes(dst / rel, data, mode)
    match_owner(src, [dst])
    log(f"restore: {n_files} files, {n_changed} restored, {len(mapping)} placeholders, "
        f"{time.monotonic() - t0:.2f}s")
    return {"files": n_files, "changed": n_changed}
