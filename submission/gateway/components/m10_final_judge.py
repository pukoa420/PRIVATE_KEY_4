"""M-10 final judge: the rule engine proposes, Mellum2 decides what gets replaced.

Put it as the LAST step of a pipeline (after r2_corroborate / r2_calibrate / d13_value_consistency):

    {"use": "mellum_final_judge", "params": {...}}

1. Proposals. Every candidate the rule engine produced is sorted into one tier:
     sure     the engine masks it AND it is an exact format (vendor token, PEM, URL credential, auth header,
              trusted source such as hosts / PII) or its score >= sure_score   -> masked, not asked
     public   decision "keep" from a public-value filter (placeholder, UUID, example key, ...) -> kept, not asked
     low      not selected and score < ask_min                                  -> kept, not asked
     ask      everything else: engine-selected spans below sure_score, lone hits the agreement rule demoted
              (features["r2_corr"]), undecided spans between ask_min and the threshold
   One proposal per distinct value (one value = one placeholder in the whole repo). A value that has a "sure"
   occurrence anywhere is not asked: it is masked everywhere anyway. Neither is a value whose answer cannot
   change anything under the verdict policy (with no_verdict "prior"): REPLACE only matters for an occurrence
   the engine leaves unmasked, KEEP only for a masked occurrence scored below unmask_max. Under the submission
   policy (unmask_max 0.8) that skips about 40% of the questions on open, with exactly the same output.
2. Context. Each proposal is one short line, `SECRET_<n> (<path>): ...text ⟦value⟧ text...`: only the
   window_chars before and after the value on its own line, never the whole file (thinking costs ~250 tokens
   per proposal; the prompt itself stays small). Long values are shortened to head…tail.
3. Order. Proposals are sent in order of expected points: how unsure the engine is (scores near the
   threshold first) x 2 when the value looks disguised (encoded, in a comment, renamed key: disguised secrets
   weigh 2 in the recall) x a small bonus for values that occur several times.
4. Verdicts. `SECRET_<n>: REPLACE` -> decision "mask". `SECRET_<n>: KEEP` -> decision "keep" (if can_unmask
   allows it for that proposal). No verdict (budget used up, 429, timeout, empty answer, unparseable) -> the
   engine's own decision (no_verdict = "prior", default) or "mask" (no_verdict = "mask", strict fail closed).
   The engine leans to masking for anything it scored as a secret, so "prior" never turns an engine mask into
   a leak; with Mellum off this step changes nothing and the config scores exactly like its rules-only parent.

params (defaults):
  ask_min 0.30            undecided / demoted candidates below this score are not asked
  sure_score 0.95         engine-selected candidates at or above this score are not asked
  trust_prefixes [...]    sources whose selected spans are never asked (exact formats; see TRUST_PREFIXES)
  ask_demoted true        ask the lone hits r2_corroborate demoted
  can_mask true           REPLACE may add a mask the engine did not want ...
  add_scope "all"         ... for which candidates: "all", or "password" = only password-type candidates (a
                          password-shape rule proposed the value, or it stands under a password keyword).
                          For a bare random string or a generic "secret" / "token" key one line of context is
                          not enough to tell a credential from a hash, an id or a page cursor: there the
                          engine's decision stands and the value is not asked at all
  can_unmask true         KEEP may remove a mask the engine wanted ...
  unmask_max 0.90         ... only when the engine's score is below this
  unmask_lone false       ... or, at any score, when a single detector proposed the value (decoders,
                          de-obfuscation, folded values, authentication calls and user/password pairs excepted:
                          their evidence is not on the line Mellum2 sees)
  no_verdict "prior"      "prior" | "mask"
  window_chars 60         context characters on each side of the value (same line only)
  value_chars 80          longer values are shown as head…tail
  batch_size 15           proposals per request
  max_items 0             0 = no cap (the Mellum client's time budget is the real cap)
  prompt_version "m10-final-v1"   bump when the prompt text changes (cache key)

Debug: PGW_JUDGE_LOG=<file.jsonl> appends one JSON line per proposal (file, line, id, tier, prior, verdict,
final decision, the context shown). It contains the candidate values: keep it out of git (results/ is ignored).

Standard library only; every regex here is hand-written, no dev values.
"""
from __future__ import annotations

import json
import os
import re

from gateway.pipeline import is_selected, log
from gateway.registry import register

# selected spans from these sources are exact formats: masking them needs no second opinion
TRUST_PREFIXES = ("known_tokens", "url_credentials", "pem", "d01_vendor", "d01_pem", "d01_auth", "d01_b64",
                  "d01_shapes", "d09_infra", "d10_pii")

PROMPT_HEADER = """You check values found in a source code repository before the code is sent to an outside AI service.
Each proposal SECRET_<n> shows one value between ⟦ and ⟧ inside a short piece of its line.

REPLACE = the value must be hidden: a real password or passphrase, API key, access token, signing or session
secret, private key material, a credential inside a URL, an internal hostname or private IP address, or
personal data of a real person (name, personal email, phone number, IBAN). It is still REPLACE when it is
base64 or hex encoded, split into parts, stored under an unusual name, or only mentioned in a comment.
KEEP = not sensitive: hashes and checksums, UUIDs and ids, version numbers, file and URL paths, public hosts,
variable or setting names, template placeholders, documented example or dummy values, public keys and
certificates, test vectors from a specification, ordinary words of the text.

Examples (not part of the task):
EX_1 (deploy/app.env): ...DB_PASSWORD=⟦Wq7rT2mZp9Lk⟧ -> REPLACE
EX_2 (README.md): ...set `api_key: ⟦<your-api-key>⟧` in the config... -> KEEP
EX_3 (pkg/lock.json): ..."integrity": "sha512-⟦9f3c1a7e5b2d4c6e8a0b⟧..." -> KEEP
EX_4 (src/sync.py): ...# legacy login still uses ⟦mzqvtrkwplbd⟧ for the batch user -> REPLACE

Answer with exactly one line per proposal, `SECRET_<n>: REPLACE` or `SECRET_<n>: KEEP`, nothing else.

"""

ANSWER_RE = re.compile(r"(?i)SECRET[\s_\-#]*(\d{1,4})\W{0,8}?\s*(REPLACE|KEEP)\b")
LOOSE_RE = re.compile(r"(?i)^\W*(?:SECRET[\s_\-#]*)?(\d{1,4})\b[^A-Za-z]{0,8}(REPLACE|KEEP)\b")

COMMENT_RE = re.compile(r"^\s*(?:#|//|/\*|\*|--|;|<!--|%|rem\b)", re.I)
TRAILING_COMMENT_RE = re.compile(r"(?:\s#\s|\s//\s|/\*)")
SECRET_WORD_RE = re.compile(
    r"(?i)(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_\-]?key|apikey|auth|credential|private[_\-]?key|"
    r"access[_\-]?key|bearer|cred)")
ENCODED_RE = re.compile(r"^(?:[A-Za-z0-9+/_\-]{16,}={0,2}|(?:[0-9a-fA-F]{2}){8,})$")


# --------------------------------------------------------------------------------------------- prompt / parse

def _shorten(value: str, n: int) -> str:
    value = value.replace("\t", " ").replace("\r", " ")
    if len(value) <= n:
        return value
    k = max(4, (n - 1) // 2)
    return value[:k] + "…" + value[-k:]


def make_item(ctx, c, window: int = 60, value_chars: int = 80) -> dict:
    """The proposal: path + a window of the candidate's own line with the value marked ⟦ ⟧."""
    text = ctx.files[c.file]
    ls, le = ctx.line_bounds(c.file, c.start)
    lo, hi = max(ls, c.start - window), min(le, c.end + window)
    before = text[lo:c.start].replace("\t", " ").replace("\r", " ")
    after = text[c.end:hi].replace("\t", " ").replace("\r", " ")
    snippet = ("..." if lo > ls else "") + before.lstrip() + "⟦" + _shorten(c.value, value_chars) + "⟧" + \
              after.rstrip() + ("..." if hi < le else "")
    parts = c.file.split("/")
    path = "/".join(parts[-2:]) if len(parts) > 2 else c.file
    return {"file": path, "snippet": snippet}


def build_prompt(items, header: str = PROMPT_HEADER) -> str:
    out = [header]
    for n, it in enumerate(items, 1):
        out.append(f"SECRET_{n} ({it['file']}): {it['snippet']}\n")
    return "".join(out)


def parse_answer(answer, n: int) -> list:
    """`SECRET_<k>: REPLACE|KEEP` lines -> list of n verdicts ("REPLACE" / "KEEP" / None). Tolerates markdown,
    `1: KEEP`, several verdicts on one line; the last verdict for a number wins; anything unclear is None."""
    out = [None] * max(0, int(n))
    if not answer or n <= 0:
        return out
    seen = set()
    for m in ANSWER_RE.finditer(answer):
        k = int(m.group(1))
        if 1 <= k <= n:
            out[k - 1] = m.group(2).upper()
            seen.add(k)
    for raw in answer.splitlines():
        m = LOOSE_RE.match(raw.replace("*", "").replace("`", ""))
        if m:
            k = int(m.group(1))
            if 1 <= k <= n and k not in seen:
                out[k - 1] = m.group(2).upper()
    return out


# --------------------------------------------------------------------------------------------- tiers

def _trusted(c, prefixes) -> bool:
    return any(s.startswith(p) for s in c.sources for p in prefixes)


def tier(c, threshold: float, params: dict) -> str:
    """'sure' | 'public' | 'low' | 'ask' (see the module docstring)."""
    if "\n" in c.value or not c.value.strip():
        return "low"
    sel = is_selected(c, threshold)
    if sel:
        if c.score >= float(params.get("sure_score", 0.95)) or \
                _trusted(c, tuple(params.get("trust_prefixes", TRUST_PREFIXES))):
            return "sure"
        return "ask"
    if c.decision == "keep":
        if "r2_corr" in c.features and params.get("ask_demoted", True) and \
                c.score >= float(params.get("ask_min", 0.30)):
            return "ask"
        return "public"
    return "ask" if c.score >= float(params.get("ask_min", 0.30)) else "low"


def looks_disguised(ctx, c) -> bool:
    if ENCODED_RE.match(c.value):
        return True
    ls, _ = ctx.line_bounds(c.file, c.start)
    line = ctx.line_text(c.file, c.start)
    before = line[:c.start - ls]
    if COMMENT_RE.match(line) or TRAILING_COMMENT_RE.search(before):
        return True
    return not SECRET_WORD_RE.search(before)


def priority(ctx, group, threshold: float) -> float:
    """Expected points of asking: engine uncertainty x disguise weight x repeat bonus."""
    s = max(c.score for c in group)
    width = max(threshold, 1.0 - threshold)
    unsure = max(0.05, 1.0 - abs(s - threshold) / width)
    disguised = any(looks_disguised(ctx, c) for c in group[:5])
    return unsure * (2.0 if disguised else 1.0) * (1.0 + 0.1 * min(5, len(group) - 1))


# --------------------------------------------------------------------------------------------- verdict policy

_NOT_DETECTORS = ("mellum_final_judge", "d13_value_consistency")
# detectors whose evidence is not readable on the candidate's own line: decoders and de-obfuscation, folded or
# multi-line values, authentication calls, user/password pairs
_OFF_LINE_EVIDENCE = frozenset({"d05_decode", "d06_fold", "d13_pw_pairs", "d07_auth_sinks"})
_OFF_LINE_PREFIXES = ("r2g_",)
_SHAPE_ONLY = frozenset({"d11_pw_trigger", "d04_random"})


def detectors(c) -> set:
    return {s for s in c.sources if s not in _NOT_DETECTORS}


def password_type(c) -> bool:
    """A password-shape rule proposed the value, or a keyword / config rule read it as a password."""
    det = detectors(c)
    if "d11_pw_assign" in det and c.kind != "token":
        return True
    return c.kind == "password" and not det <= _SHAPE_ONLY


def may_add(c, params: dict) -> bool:
    """May REPLACE add a mask for this candidate?"""
    if not params.get("can_mask", True):
        return False
    return str(params.get("add_scope", "all")).lower() != "password" or password_type(c)


def may_unmask(c, params: dict) -> bool:
    """May KEEP remove the engine's mask from this candidate?"""
    if not params.get("can_unmask", True):
        return False
    if c.score < float(params.get("unmask_max", 0.90)):
        return True
    if params.get("unmask_lone", False):
        det = detectors(c)
        return len(det) <= 1 and not det & _OFF_LINE_EVIDENCE and not any(d.startswith(_OFF_LINE_PREFIXES) for d in det)
    return False


# --------------------------------------------------------------------------------------------- step

def _debug_log(rows):
    path = os.environ.get("PGW_JUDGE_LOG")
    if not path or not rows:
        return
    try:
        with open(path, "a", encoding="utf-8", errors="replace") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    except OSError as e:
        log(f"mellum_final_judge: cannot write PGW_JUDGE_LOG: {e}")


@register("mellum_final_judge")
def mellum_final_judge(ctx, cands, params):
    threshold = float(ctx.config.get("threshold", 0.5))
    window = int(params.get("window_chars", 60))
    vchars = int(params.get("value_chars", 80))
    no_verdict = str(params.get("no_verdict", "prior")).lower()

    tiers = {"sure": 0, "public": 0, "low": 0, "ask": 0}
    sure_values, by_value = set(), {}
    for c in cands:
        t = tier(c, threshold, params)
        c.features["m10_tier"] = t
        tiers[t] += 1
        if t == "sure":
            sure_values.add(c.value)
        elif t == "ask":
            by_value.setdefault(c.value, []).append(c)
    for v in list(by_value):
        if v in sure_values:
            del by_value[v]
    # Ask only where an answer can change something: REPLACE adds a mask only where the engine has none, KEEP
    # removes one only below unmask_max. With no_verdict "mask" an unanswered value changes too, so ask all.
    noop = 0
    if no_verdict != "mask":
        for v in list(by_value):
            sel = [is_selected(c, threshold) for c in by_value[v]]
            useful = any((not s and may_add(c, params)) or (s and may_unmask(c, params))
                         for s, c in zip(sel, by_value[v]))
            if not useful:
                del by_value[v]
                noop += 1

    values = list(by_value)
    prio = [priority(ctx, by_value[v], threshold) for v in values]
    max_items = int(params.get("max_items", 0))
    if max_items and len(values) > max_items:
        top = sorted(sorted(range(len(values)), key=lambda i: -prio[i])[:max_items])
        values, prio = [values[i] for i in top], [prio[i] for i in top]

    client = getattr(ctx, "mellum", None)
    summary = (f"{len(cands)} candidates: {tiers['sure']} sure, {tiers['public']} public, {tiers['low']} low, "
               f"{tiers['ask']} ask -> {len(values)} distinct proposals ({noop} skipped: answer could not change anything)")
    if not values or client is None:
        log(f"mellum_final_judge: {summary}; Mellum {'off, engine decisions kept' if client is None else 'idle'}")
        return cands

    items = []
    for v in values:
        rep = max(by_value[v], key=lambda c: c.score)
        items.append(make_item(ctx, rep, window, vchars))

    # stop asking in time for masking and writing: the client's own budget, capped by the pipeline deadline
    reserve = float(ctx.config.get("plan_reserve_s", 25.0))
    if getattr(client, "mode", "") == "official" and hasattr(client, "real_deadline"):
        import time
        client.real_deadline = min(client.real_deadline, time.monotonic() + max(0.0, ctx.time_left() - reserve))

    verdicts = client.judge(items, prompt_version=str(params.get("prompt_version", "m10-final-v1")),
                            build_prompt=build_prompt, parse=parse_answer,
                            batch_size=int(params.get("batch_size", 15)), priority=prio)

    n = {"REPLACE": 0, "KEEP": 0, None: 0}
    flips = {"added": 0, "removed": 0}
    rows = []
    want_log = bool(os.environ.get("PGW_JUDGE_LOG"))
    for v, verdict, it, p in zip(values, verdicts, items, prio):
        verdict = verdict.strip().upper() if isinstance(verdict, str) else None
        if verdict not in ("REPLACE", "KEEP"):
            verdict = None
        n[verdict] += 1
        for c in by_value[v]:
            prior = is_selected(c, threshold)
            c.features["m10_prior"] = "mask" if prior else "keep"
            if verdict is not None:
                c.features["mellum"] = verdict
                if "mellum_final_judge" not in c.sources:
                    c.sources.append("mellum_final_judge")
            if verdict == "REPLACE" and (prior or may_add(c, params)):
                c.decision = "mask"
            elif verdict == "KEEP" and (not prior or may_unmask(c, params)):
                c.decision = "keep"
            elif verdict is None and no_verdict == "mask":
                c.decision = "mask"
            after = is_selected(c, threshold)
            if after and not prior:
                flips["added"] += 1
            elif prior and not after:
                flips["removed"] += 1
            if want_log:
                rows.append({"file": c.file, "line": ctx.line_no(c.file, c.start), "kind": c.kind,
                             "score": round(c.score, 3), "prior": c.features["m10_prior"], "verdict": verdict,
                             "final": "mask" if after else "keep", "priority": round(p, 3),
                             "shown": it["snippet"], "sources": list(c.sources)})
    _debug_log(rows)
    left = client.remaining_s() if hasattr(client, "remaining_s") else float("nan")
    log(f"mellum_final_judge: {summary}; verdicts {n['REPLACE']} REPLACE, {n['KEEP']} KEEP, {n[None]} none; "
        f"spans +{flips['added']} masked, -{flips['removed']} unmasked; budget left {left:.0f}s")
    return cands
