"""D-01: known token formats, written by hand from public vendor documentation, plus structural shapes.

Every regex here was written for this file from the vendors' public token-format descriptions.
CredData-style obfuscation rewrites vendor prefixes (ghp_ -> drs_,
xoxb- -> rker-, sk_live_ -> wf_deed_, v4.public. -> x8.poller-hz.), so next to the exact vendor prefixes there
are *structure* families (prefix_random, dashed digit groups, PASETO/PASERK dot layout, JWT segments,
padded base64 key material) that survive a rewritten prefix.

  d01_vendor_tokens   exact vendor formats (AWS, GitHub (+CRC32 booster), GitLab, Slack, Stripe, Google,
                      Twilio, SendGrid, npm, PyPI, Docker Hub, Azure, Dropbox, Telegram, Discord, OpenAI,
                      Anthropic, HF, Shopify, Mailgun, Square, Atlassian, DigitalOcean, Grafana, Postman,
                      PostHog, Linear, Vault, Doppler, Terraform, Alibaba, age, Docker Swarm, ...)
  d01_shapes          prefix-agnostic shapes: word_RANDOM, dashed digit groups (Slack-like), UPPER-n-a-b
                      (Swarm-like), PASETO/PASERK, relaxed JWT (+ base64url JSON header booster)
  d01_auth_headers    Basic / Bearer / NTLM / Negotiate / Digest / token credentials in Authorization-like
                      contexts (headers, quoted "Basic xxx", curl -u user:pass)
  d01_b64_keys        padded standard base64 in a value position that decodes to random bytes of key length
                      (camouflaged keys under harmless names); text-decoding base64 is left alone
  d01_pem_extra       PEM private blocks the starter misses: PGP PRIVATE KEY BLOCK, CRLF, and PEM keys
                      inside one-line strings with literal \\n escapes (JSON)
  d01_public_values   decision "keep" for public-by-design / documentation values: Stripe publishable keys,
                      AWS documentation example keys (...EXAMPLE...), the jwt.io sample token, SSH public
                      keys, SRI hashes (sha512-...), SHA256: fingerprints
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import zlib

from gateway.registry import register

# ---------------------------------------------------------------- helpers

_B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"


def _b62(n: int, width: int = 6) -> str:
    out = ""
    while n:
        n, r = divmod(n, 62)
        out = _B62[r] + out
    return out.rjust(width, "0")


def github_crc_ok(tok: str) -> bool:
    """GitHub's documented token layout: prefix_ + 30 random base62 chars + 6-char base62 CRC32 of them."""
    m = re.fullmatch(r"(gh[pousr]_)([A-Za-z0-9]{30})([A-Za-z0-9]{6})", tok)
    if not m:
        return False
    return _b62(zlib.crc32(m.group(2).encode()) & 0xFFFFFFFF) == m.group(3)


def _classes(s: str):
    up = sum(c.isupper() for c in s)
    lo = sum(c.islower() for c in s)
    di = sum(c.isdigit() for c in s)
    return up, lo, di


def _cls(c: str) -> int:
    return 0 if c.isupper() else 1 if c.islower() else 2 if c.isdigit() else 3


def transitions(s: str) -> float:
    if len(s) < 2:
        return 0.0
    t = sum(1 for a, b in zip(s, s[1:]) if _cls(a) != _cls(b))
    return t / (len(s) - 1)


def random_like(s: str, min_len: int = 16) -> bool:
    """Generated-looking: long enough, varied, several character classes interleaved (not CamelCase words)."""
    core = re.sub(r"[^A-Za-z0-9]", "", s)
    if len(core) < min_len:
        return False
    up, lo, di = _classes(core)
    if len(set(core)) < min(12, len(core) // 2):
        return False
    if di == 0 and (up == 0 or lo == 0):
        return False
    if di >= len(core) - 1:
        return False
    # CamelCase words switch case about once per word; generated text without digits switches far more often
    return transitions(core) >= (0.3 if di else 0.45)


PLACEHOLDER = re.compile(r"(?i)^(?:<.*>|\$\{.*\}|\{\{.*\}\}|\{.*\}|%\(.*|%s|\$\w+|x{3,}.*|\*{3,}.*|\.{3}|null|none|"
                         r"true|false|undefined|changeme|change_me|replace_?me|your[_\-].*|example.*|placeholder.*|"
                         r"redacted|token|password|secret|dummy.*|test|<?token>?|bearer|basic|string)$")


def _add(ctx, cands, rel, s, e, kind, score, source, **feat):
    cands.append(ctx.candidate(rel, s, e, kind=kind, score=score, source=source, features=feat or {}))


# ---------------------------------------------------------------- d01_vendor_tokens

# (name, regex with group 1 = value, kind, score). Bounded quantifiers, no nested repetition.
_NB = r"(?<![A-Za-z0-9_])"      # left boundary for tokens
_NE = r"(?![A-Za-z0-9_])"       # right boundary
VENDOR = [
    ("aws_key_id", _NB + r"((?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA|APKA|ASCA)[A-Z0-9]{16})" + _NE,
     "api_key", 0.9),
    ("github", _NB + r"(gh[pousr]_[A-Za-z0-9]{30,251})" + _NE, "token", 0.9),
    ("github_pat", _NB + r"(github_pat_[A-Za-z0-9_]{50,})" + _NE, "token", 0.95),
    ("gitlab", _NB + r"(gl(?:pat|dt|ptt|rt|oas|cbt|imt|ffct|soat|agent|wt)-[A-Za-z0-9_\-]{20,64})" + _NE, "token", 0.9),
    ("gitlab_runner_reg", _NB + r"(GR1348941[A-Za-z0-9_\-]{20,})" + _NE, "token", 0.9),
    ("slack", _NB + r"(xox[abposre]-[A-Za-z0-9\-]{10,250})", "token", 0.9),
    ("slack_app", _NB + r"(xapp-\d-[A-Z0-9]{6,}-\d{6,}-[a-z0-9]{32,})", "token", 0.9),
    ("slack_webhook", r"hooks\.slack(?:-gov)?\.com/(?:services|workflows|triggers)/([A-Za-z0-9]{6,}/[A-Za-z0-9]{6,}/[A-Za-z0-9]{12,})",
     "token", 0.9),
    ("discord_webhook", r"discord(?:app)?\.com/api/webhooks/(\d{15,22}/[A-Za-z0-9_\-]{50,})", "token", 0.9),
    ("stripe_secret", _NB + r"((?:sk|rk)_(?:live|test|prod)_[A-Za-z0-9]{10,247})" + _NE, "api_key", 0.9),
    ("stripe_whsec", _NB + r"(whsec_[A-Za-z0-9]{24,})" + _NE, "secret", 0.9),
    ("google_api", _NB + r"(AIza[0-9A-Za-z_\-]{33,37})" + _NE, "api_key", 0.9),
    ("google_oauth_secret", _NB + r"(GOCSPX-[A-Za-z0-9_\-]{24,32})" + _NE, "secret", 0.95),
    ("google_oauth_access", _NB + r"(ya29\.[0-9A-Za-z_\-]{20,})", "token", 0.9),
    ("google_refresh", _NB + r"(1//0[0-9A-Za-z_\-]{30,})", "token", 0.85),
    ("twilio_sid", _NB + r"((?:AC|SK)[0-9a-f]{32})" + _NE, "api_key", 0.8),
    ("sendgrid", _NB + r"(SG\.[A-Za-z0-9_\-]{16,32}\.[A-Za-z0-9_\-]{30,64})", "api_key", 0.95),
    ("npm", _NB + r"(npm_[A-Za-z0-9]{36})" + _NE, "token", 0.95),
    ("pypi", _NB + r"(pypi-AgE[A-Za-z0-9_\-]{50,})", "token", 0.95),
    ("dockerhub", _NB + r"(dckr_(?:pat|oat)_[A-Za-z0-9_\-]{20,})", "token", 0.95),
    ("azure_account_key", r"(?i:AccountKey)=([A-Za-z0-9+/]{40,100}={0,2})", "api_key", 0.95),
    ("azure_shared_key", r"(?i:SharedAccessKey|SharedSecretValue)=([A-Za-z0-9+/]{30,100}={0,2})", "api_key", 0.95),
    ("azure_sas_sig", r"[?&;]sig=([A-Za-z0-9%+/]{30,120}(?:%3[Dd]|=){0,2})", "token", 0.9),
    ("azure_ad_secret", _NB + r"([A-Za-z0-9_~.\-]{3}\dQ~[A-Za-z0-9_~.\-]{31,34})" + _NE, "secret", 0.9),
    ("dropbox", _NB + r"(sl\.(?:u\.)?[A-Za-z0-9_\-]{100,})", "token", 0.9),
    ("telegram", _NB + r"(\d{8,10}:AA[A-Za-z0-9_\-]{30,36})" + _NE, "token", 0.95),
    ("discord_bot", _NB + r"([MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,40})" + _NE, "token", 0.85),
    ("openai", _NB + r"(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{16,}T3BlbkFJ[A-Za-z0-9_\-]{16,})", "api_key", 0.95),
    ("openai_generic", _NB + r"(sk-(?:proj-|svcacct-)?[A-Za-z0-9]{40,64})" + _NE, "api_key", 0.85),
    ("anthropic", _NB + r"(sk-ant-[a-z]{2,8}\d{0,3}-[A-Za-z0-9_\-]{60,})", "api_key", 0.95),
    ("huggingface", _NB + r"(hf_[A-Za-z]{30,40})" + _NE, "token", 0.85),
    ("shopify", _NB + r"(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})" + _NE, "token", 0.95),
    ("mailgun", _NB + r"(key-[0-9a-f]{32})" + _NE, "api_key", 0.85),
    ("mailchimp", _NB + r"([0-9a-f]{32}-us\d{1,2})" + _NE, "api_key", 0.85),
    ("square", _NB + r"(sq0(?:atp|csp|idp)-[A-Za-z0-9_\-]{22,43})" + _NE, "token", 0.95),
    ("facebook", _NB + r"(EAA[A-Za-z0-9]{90,})" + _NE, "token", 0.85),
    ("atlassian", _NB + r"(ATATT3[A-Za-z0-9_\-=]{150,})", "token", 0.95),
    ("digitalocean", _NB + r"(do[opr]_v1_[a-f0-9]{64})" + _NE, "token", 0.95),
    ("grafana_sa", _NB + r"(glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})" + _NE, "token", 0.95),
    ("grafana_cloud", _NB + r"(glc_[A-Za-z0-9+/]{32,}={0,2})", "token", 0.9),
    ("postman", _NB + r"(PMAK-[a-f0-9]{24}-[a-f0-9]{34})" + _NE, "api_key", 0.95),
    ("posthog", _NB + r"(ph[cx]_[A-Za-z0-9]{40,46})" + _NE, "api_key", 0.9),
    ("linear", _NB + r"(lin_(?:api|oauth)_[A-Za-z0-9]{40})" + _NE, "api_key", 0.95),
    ("vault", _NB + r"(hv[sbr]\.[A-Za-z0-9_\-]{24,})", "token", 0.9),
    ("doppler", _NB + r"(dp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,})", "token", 0.95),
    ("terraform", _NB + r"([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,})", "token", 0.95),
    ("alibaba", _NB + r"(LTAI[A-Za-z0-9]{12,20})" + _NE, "api_key", 0.85),
    ("age", _NB + r"(AGE-SECRET-KEY-1[0-9A-Z]{58})" + _NE, "private_key", 0.95),
    ("docker_swarm", _NB + r"(SWMTKN-1-[a-z0-9]{40,60}-[a-z0-9]{20,30})" + _NE, "token", 0.95),
    ("fcm", _NB + r"(AAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{120,})", "api_key", 0.9),
    ("newrelic", _NB + r"(NR(?:AK|JS|II)-[A-Za-z0-9]{19,32})" + _NE, "api_key", 0.9),
    ("sentry", _NB + r"(sntry[su]_[A-Za-z0-9+/=_\-]{40,})", "token", 0.9),
    ("supabase", _NB + r"(sbp_[a-f0-9]{40})" + _NE, "token", 0.95),
    ("databricks", _NB + r"(dapi[a-f0-9]{32}(?:-\d)?)" + _NE, "token", 0.9),
    ("heroku", _NB + r"(HRKU-[A-Za-z0-9_\-]{30,})", "api_key", 0.9),
    ("product_key", _NB + r"([A-Z0-9]{5}(?:-[A-Z0-9]{5}){4})" + _NE, "secret", 0.6),
]
_VENDOR_RX = [(n, re.compile(rx), k, s) for n, rx, k, s in VENDOR]
_QUICK = {  # cheap substring pre-checks so most files skip most regexes
    "aws_key_id": ("AKIA", "ASIA", "ABIA", "ACCA", "AGPA", "AIDA", "AIPA", "ANPA", "ANVA", "AROA", "APKA", "ASCA"),
    "github": ("gh",), "github_pat": ("github_pat_",), "gitlab": ("gl",), "gitlab_runner_reg": ("GR1348941",),
    "slack": ("xox",), "slack_app": ("xapp-",), "slack_webhook": ("hooks.slack",), "discord_webhook": ("webhooks/",),
    "stripe_secret": ("k_live_", "k_test_", "k_prod_"), "stripe_whsec": ("whsec_",), "google_api": ("AIza",),
    "google_oauth_secret": ("GOCSPX-",), "google_oauth_access": ("ya29.",), "google_refresh": ("1//0",),
    "sendgrid": ("SG.",), "npm": ("npm_",),
    "pypi": ("pypi-AgE",), "dockerhub": ("dckr_",), "azure_account_key": ("ccountKey=", "ccountkey="),
    "azure_shared_key": ("Shared",), "azure_sas_sig": ("sig=",), "azure_ad_secret": ("Q~",), "dropbox": ("sl.",),
    "telegram": (":AA",), "openai": ("T3BlbkFJ",), "openai_generic": ("sk-",), "anthropic": ("sk-ant-",),
    "huggingface": ("hf_",), "shopify": ("shp",), "mailgun": ("key-",), "mailchimp": ("-us",), "square": ("sq0",),
    "facebook": ("EAA",), "atlassian": ("ATATT3",), "digitalocean": ("_v1_",), "grafana_sa": ("glsa_",),
    "grafana_cloud": ("glc_",), "postman": ("PMAK-",), "posthog": ("phc_", "phx_"), "linear": ("lin_",),
    "vault": ("hvs.", "hvb.", "hvr."), "doppler": ("dp.",), "terraform": (".atlasv1.",), "alibaba": ("LTAI",),
    "age": ("AGE-SECRET-KEY-",), "docker_swarm": ("SWMTKN-",), "fcm": ("AAAA",), "newrelic": ("NRAK-", "NRJS-", "NRII-"),
    "sentry": ("sntry",), "supabase": ("sbp_",), "databricks": ("dapi",), "heroku": ("HRKU-",),
}


@register("d01_vendor_tokens")
def d01_vendor_tokens(ctx, cands, params):
    """params: disable (list of format names), score_scale (1.0)."""
    off = set(params.get("disable", []))
    scale = float(params.get("score_scale", 1.0))
    for rel, text in ctx.files.items():
        for name, rx, kind, score in _VENDOR_RX:
            if name in off:
                continue
            q = _QUICK.get(name)
            if q and not any(x in text for x in q):
                continue
            for m in rx.finditer(text):
                v = m.group(1)
                sc = score
                if name == "github":
                    sc = 0.99 if github_crc_ok(v) else 0.85
                elif name in ("twilio_sid", "mailchimp", "mailgun", "product_key", "databricks") and not random_like(v, 12):
                    continue
                elif name == "discord_bot" and not random_like(v.split(".")[0], 16):
                    continue
                elif name == "azure_sas_sig" and len(re.sub(r"%[0-9A-Fa-f]{2}", "", v)) < 30:
                    continue
                if "EXAMPLE" in v.upper():
                    continue
                _add(ctx, cands, rel, m.start(1), m.end(1), kind, min(1.0, sc * scale), "d01_vendor_tokens", fmt=name)
    return cands


# ---------------------------------------------------------------- d01_shapes

# word_RANDOM: vendor prefix (possibly rewritten) + underscore(s) + generated body (ghp_, npm_, phc_, glsa_, sk_live_)
PREFIX_RANDOM = re.compile(r"(?<![A-Za-z0-9_\-])([a-z]{2,10}(?:_[a-z]{2,10}){0,2}_([A-Za-z0-9]{24,120}))(?![A-Za-z0-9_\-])")
# Slack-like dashed digit groups: word-0123456789-0123456789(-0123456789)(-RANDOM)
DASH_DIGITS = re.compile(r"(?<![A-Za-z0-9_\-])([a-z]{4}-\d{9,14}-\d{9,14}(?:-\d{9,14})?(?:-[A-Za-z0-9]{20,40})?)(?![A-Za-z0-9_\-])")
# Swarm-like: UPPER-n-random-random ; Postman-like: UPPER-random-random
UPPER_DASH = re.compile(r"(?<![A-Za-z0-9_\-])([A-Z]{4,8}-(?:\d-)?[a-z0-9]{20,64}-[a-z0-9]{20,40})(?![A-Za-z0-9_\-])")
# PASETO v1-v4 local/public tokens and PASERK k1-k4 keys: <letter><digit>.<purpose>[.<sub>].<base64url>[.<footer>]
PASETO = re.compile(r"(?<![A-Za-z0-9_\-.])([a-z]\d\.[a-z]{2,12}(?:-[a-z]{2,8})?(?:\.[a-z]{2,6})?\.[A-Za-z0-9_\-]{20,}"
                    r"(?:\.[A-Za-z0-9_\-]{4,})?)(?![A-Za-z0-9_\-.])")
PASERK_PUBLIC = {"lid", "pid", "sid", "public", "seal", "local-wrap", "secret-wrap"}
# JWT / JWS / JWE: eyJ header, 2-5 segments (relaxed lengths; a camouflaged token may have a short middle segment)
JWT = re.compile(r"(?<![A-Za-z0-9_\-])(eyJ[A-Za-z0-9_\-]{8,}={0,2}(?:\.[A-Za-z0-9_\-]*={0,2}){1,4})")
JWT_SINGLE = re.compile(r"(?<![A-Za-z0-9_\-])(eyJ[A-Za-z0-9_\-]{30,}={0,2})(?![A-Za-z0-9_\-.])")
# Google OAuth access-token-like: ab12.<long>
DOT_TOKEN = re.compile(r"(?<![A-Za-z0-9_\-.])([a-z]{2}\d{2}\.[A-Za-z0-9_\-]{20,})(?![A-Za-z0-9_\-])")


def _b64url_json(seg: str):
    try:
        raw = base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
        return json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None


@register("d01_shapes")
def d01_shapes(ctx, cands, params):
    """params: prefix_random (true), dash_digits (true), upper_dash (true), paseto (true), jwt (true),
    dot_token (true), score (0.8)."""
    sc = float(params.get("score", 0.8))
    for rel, text in ctx.files.items():
        if params.get("prefix_random", True) and "_" in text:
            for m in PREFIX_RANDOM.finditer(text):
                body = m.group(2)
                if not random_like(body, 20):
                    continue
                up, lo, di = _classes(body)
                if di < 2:
                    continue
                _add(ctx, cands, rel, m.start(1), m.end(1), "token", sc, "d01_shapes", shape="prefix_random")
        if params.get("dash_digits", True):
            for m in DASH_DIGITS.finditer(text):
                _add(ctx, cands, rel, m.start(1), m.end(1), "token", sc, "d01_shapes", shape="dash_digits")
        if params.get("upper_dash", True):
            for m in UPPER_DASH.finditer(text):
                v = m.group(1)
                parts = v.split("-")
                if not all(random_like(p, 12) or sum(c.isdigit() for c in p) >= 4 for p in parts[-2:]):
                    continue
                _add(ctx, cands, rel, m.start(1), m.end(1), "token", sc, "d01_shapes", shape="upper_dash")
        if params.get("paseto", True) and "." in text:
            for m in PASETO.finditer(text):
                v = m.group(1)
                parts = v.split(".")
                # PASERK spec: lid/pid/sid are key IDs, public is a public key, seal is meant to be shared
                if re.fullmatch(r"k\d", parts[0]) and parts[1] in PASERK_PUBLIC:
                    continue
                body = parts[-1] if len(parts) <= 3 else max(parts[2:], key=len)
                if not random_like(body, 16):
                    continue
                _add(ctx, cands, rel, m.start(1), m.end(1), "token", max(sc, 0.85), "d01_shapes", shape="paseto")
        if params.get("jwt", True) and "eyJ" in text:
            seen = set()
            for m in JWT.finditer(text):
                v = m.group(1).rstrip(".")
                segs = v.split(".")
                seen.add(m.start(1))
                if len(v) < 24:
                    continue
                hdr = _b64url_json(segs[0].rstrip("="))
                real = isinstance(hdr, dict)
                if real:
                    # a decodable header: it is a real JOSE object; unsigned (alg none / no signature) is not a credential
                    if len(segs) < 3 or not segs[-1] or str(hdr.get("alg", "")).lower() == "none":
                        continue
                    score = 0.95
                else:
                    if not random_like(segs[0] + segs[-1], 16):
                        continue
                    score = 0.85
                s, e = m.start(1), m.start(1) + len(v)
                _add(ctx, cands, rel, s, e, "token", score, "d01_shapes", shape="jwt")
            for m in JWT_SINGLE.finditer(text):
                if m.start(1) in seen or not random_like(m.group(1), 20):
                    continue
                if _b64url_json(m.group(1).rstrip("=")) is not None:
                    continue        # a lone JSON header / pagination cursor, not a token
                _add(ctx, cands, rel, m.start(1), m.end(1), "token", 0.8, "d01_shapes", shape="jwt_single")
        if params.get("dot_token", True) and "." in text:
            for m in DOT_TOKEN.finditer(text):
                if random_like(m.group(1)[5:], 16):
                    _add(ctx, cands, rel, m.start(1), m.end(1), "token", 0.75, "d01_shapes", shape="dot_token")
    return cands


# ---------------------------------------------------------------- d01_auth_headers

_SCHEMES = r"(?:Basic|Bearer|NTLM|Negotiate|Token|token|bearer|basic|ApiKey|Api-Key|SSWS|OAuth|JWT|Kerberos)"
_AUTH_VAL = r"([A-Za-z0-9+/=_\-.~%]{6,})"
_H = r"[ \t]"
# header-ish: Authorization: Basic xxx ; "Authorization", "Bearer xxx" ; WWW-Authenticate: NTLM xxx (never across lines)
AUTH_HEADER = re.compile(r"(?i:(?:proxy-)?authori[sz]ation|(?:www-|proxy-)?authenticate|x-auth[\w\-]*|auth[_\-]?header)"
                         r"[\"'`]?" + _H + r"*(?:[:=,]|=>|\)" + _H + r"*\." + _H + r"*(?:set|add)" + _H + r"*\()?" + _H +
                         r"*[\"'`]?" + _H + r"*(" + _SCHEMES + r")" + _H + r"+" + _AUTH_VAL)
QUOTED_SCHEME = re.compile(r"[\"'`](Basic|Bearer|NTLM|Negotiate|Token|bearer|basic)" + _H + r"+" + _AUTH_VAL + r"[\"'`]")
FMT_SCHEME = re.compile(r"(Basic|Bearer|NTLM|Negotiate|bearer)" + _H + r"+(?:%s|\{\}|\$\{?\w+\}?|\{\w*\})[\"'`]" + _H +
                        r"*[,%+]" + _H + r"*[\"'`]" + _AUTH_VAL + r"[\"'`]")
BARE_SCHEME = re.compile(r"(?<![A-Za-z0-9_\-])(Bearer|bearer|NTLM|Negotiate)" + _H + r"+([A-Za-z0-9+/=_\-.~]{16,})")
CURL_USER = re.compile(r"(?:^|[ \t])(?:-u|--user|--proxy-user)" + _H + r"+[\"']?([^\s:\"'/]{1,64}):([^\s\"'/][^\s\"']{2,})")
_AUTH_QUICK = ("uthori", "uthenticate", "Basic", "Bearer", "bearer", "NTLM", "Negotiate", "auth", "Auth", "-u", "--user")


def _auth_value_ok(v: str, scheme_strict: bool) -> bool:
    v = v.rstrip(".,;")
    if len(v) < 6 or PLACEHOLDER.match(v):
        return False
    if re.fullmatch(r"[a-z]+(?:[_\-][a-z]+)*", v) or re.fullmatch(r"[A-Z_]+", v):  # words, ENV_NAMES
        return False
    if v.startswith(("$", "%", "{", "<")) or v.endswith(("}", ">")):
        return False
    if scheme_strict and not random_like(v, 12):
        return False
    return True


@register("d01_auth_headers")
def d01_auth_headers(ctx, cands, params):
    """params: score (0.85), bare (true: 'Bearer xxx' / 'NTLM xxx' anywhere when random-looking), curl (true)."""
    sc = float(params.get("score", 0.85))
    bare = params.get("bare", True)
    min_basic = int(params.get("min_basic", 12))
    for rel, text in ctx.files.items():
        if not any(q in text for q in _AUTH_QUICK):
            continue
        have = set()

        def put(s, e, v, score, how):
            v2 = v.rstrip(".,;")
            e = s + len(v2)
            if (s, e) in have:
                return
            have.add((s, e))
            _add(ctx, cands, rel, s, e, "token", score, "d01_auth_headers", how=how)

        for rx, how in ((AUTH_HEADER, "header"), (QUOTED_SCHEME, "quoted"), (FMT_SCHEME, "fmt")):
            for m in rx.finditer(text):
                v = m.group(2)
                if not _auth_value_ok(v, False):
                    continue
                # Basic carries base64(user:pass): at least 12 chars; other schemes: long or random-looking
                if m.group(1).lower() == "basic" and len(v) < min_basic:
                    continue
                if how != "header" and len(v) < 12 and not random_like(v, 8):
                    continue
                put(m.start(2), m.end(2), v, sc, how)
        if bare:
            for m in BARE_SCHEME.finditer(text):
                if _auth_value_ok(m.group(2), True):
                    put(m.start(2), m.end(2), m.group(2), sc * 0.95, "bare")
        if params.get("curl", True) and "curl" in text:
            for m in CURL_USER.finditer(text):
                if "curl" not in ctx.line_text(rel, m.start()):
                    continue
                if _auth_value_ok(m.group(2), False):
                    put(m.start(2), m.end(2), m.group(2), 0.8, "curl")
    return cands


# ---------------------------------------------------------------- d01_b64_keys

# a whole quoted string, or an unquoted value right after an assignment / mapping colon
B64_QUOTED = re.compile(r"([\"'`])([A-Za-z0-9+/]{16,400}={0,2})\1")
B64_BARE = re.compile(r"(?:[:=][ \t]*)()([A-Za-z0-9+/]{16,400}={0,2})(?=[ \t,;)\]}#\r]|$)", re.M)
# free-standing padded base64 (comments, prose): only with '=' padding, bounded by whitespace / punctuation
B64_ANY = re.compile(r"(?:^|(?<=[ \t>(\[]))()([A-Za-z0-9+/]{14,120}={1,2})(?=[ \t,;.)\]<\r]|$)", re.M)


_B64_LINE = re.compile(r"[\s*#/;\"'>]*[A-Za-z0-9+/]{40,}={0,2}[\s\"',;]*")


def _block_tail(ctx, rel, off) -> bool:
    """True when the line is (the end of) a multi-line base64 block: certificates, PEM/PGP bodies, data dumps."""
    s, _e = ctx.line_bounds(rel, off)
    if s == 0:
        return False
    prev = ctx.line_text(rel, s - 1)
    return bool(_B64_LINE.fullmatch(prev))


def token_format_in(s: str) -> str:
    """Name of a vendor format / structural token shape that covers (almost) all of s, or ''."""
    if len(s) < 16:
        return ""
    for name, rx, _k, _s in _VENDOR_RX:
        m = rx.search(s)
        if m and len(m.group(1)) >= 0.8 * len(s):
            return name
    for name, rx in (("paseto", PASETO), ("jwt", JWT), ("prefix_random", PREFIX_RANDOM)):
        m = rx.search(s)
        if m and len(m.group(1)) >= 0.8 * len(s):
            if name == "prefix_random" and not random_like(m.group(2), 20):
                continue
            return name
    return ""


@register("d01_b64_keys")
def d01_b64_keys(ctx, cands, params):
    """Standard base64 in a value position:
      - decodes to random-looking bytes (not text) and is padded -> key material (score)
      - decodes to text that is itself a known token format -> encoded token (0.9)
      - decodes to long random-looking text (>= decoded_min chars) -> encoded token (decoded_score)
    params: score (0.6), min_bytes (10), max_printable (0.75), decoded (true), decoded_min (24),
    decoded_score (0.7), anywhere (false: also free-standing padded base64 in comments/prose)."""
    sc = float(params.get("score", 0.6))
    min_bytes = int(params.get("min_bytes", 10))
    max_print = float(params.get("max_printable", 0.75))
    decoded = params.get("decoded", True)
    dec_min = int(params.get("decoded_min", 24))
    dec_sc = float(params.get("decoded_score", 0.7))
    anywhere = params.get("anywhere", False)
    for rel, text in ctx.files.items():
        ms = list(B64_QUOTED.finditer(text)) + list(B64_BARE.finditer(text))
        n_val = len(ms)
        if anywhere and "=" in text:
            ms += list(B64_ANY.finditer(text))
        seen = set()
        for i, m in enumerate(ms):
            v = m.group(2)
            if len(v) % 4 or m.start(2) in seen:
                continue
            seen.add(m.start(2))
            if i >= n_val and _block_tail(ctx, rel, m.start(2)):
                continue
            padded = v.endswith("=")
            if not padded and not decoded:
                continue
            pre = text[max(0, m.start(2) - 8):m.start(2)].lower()
            if "sha" in pre or "md5" in pre or "integrity" in pre:
                continue
            try:
                raw = base64.b64decode(v, validate=True)
            except (binascii.Error, ValueError):
                continue
            if len(raw) < min_bytes:
                continue
            printable = sum(32 <= b < 127 for b in raw) / len(raw)
            if printable >= 0.97:
                if not decoded:
                    continue
                s = raw.decode("ascii", "replace").strip()
                fmt = token_format_in(s)
                if fmt:
                    _add(ctx, cands, rel, m.start(2), m.end(2), "token", 0.9, "d01_b64_keys", decoded_fmt=fmt)
                elif len(s) >= dec_min and re.fullmatch(r"[A-Za-z0-9_\-+/=.]+", s) and random_like(s, dec_min):
                    _add(ctx, cands, rel, m.start(2), m.end(2), "token", dec_sc, "d01_b64_keys", decoded_fmt="random")
                continue
            if not padded or printable > max_print:
                continue
            core = v.rstrip("=")
            if not random_like(core, 12):
                continue
            _add(ctx, cands, rel, m.start(2), m.end(2), "secret", sc, "d01_b64_keys", nbytes=len(raw))
    return cands


# ---------------------------------------------------------------- d01_pem_extra

PEM_ANY = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----\r?\n(.*?)\r?\n-----END [A-Z0-9 ]*-----", re.S)
PEM_ESCAPED = re.compile(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----((?:\\r)?\\n)(.*?)(?:\\r)?\\n-----END ")


@register("d01_pem_extra")
def d01_pem_extra(ctx, cands, params):
    """PGP/CRLF private blocks (each body line, one group) and one-line escaped PEM keys. params: score (0.95)."""
    sc = float(params.get("score", 0.95))
    for rel, text in ctx.files.items():
        if "PRIVATE KEY" not in text:
            continue
        for m in PEM_ANY.finditer(text):
            off = m.start(2)
            group = f"d01pem:{rel}:{m.start()}"
            for line in m.group(2).split("\n"):
                body = line.rstrip("\r")
                if body.strip() and ":" not in body:          # skip armor headers (Version: / Comment:)
                    _add(ctx, cands, rel, off, off + len(body), "pem", sc, "d01_pem_extra")
                    cands[-1].group = group
                off += len(line) + 1
        for m in PEM_ESCAPED.finditer(text):
            body = m.group(3)
            if len(body) < 40 or "\n" in body:
                continue
            # one span per escaped line so no escape sequence is cut in half
            off = m.start(3)
            group = f"d01pemesc:{rel}:{m.start()}"
            for part in re.split(r"(\\r?\\n)", body):
                if part and not re.fullmatch(r"\\r?\\n", part) and ":" not in part:
                    _add(ctx, cands, rel, off, off + len(part), "pem", sc, "d01_pem_extra")
                    cands[-1].group = group
                off += len(part)
    return cands


# ---------------------------------------------------------------- d01_public_values

_JWT_SAMPLE_PAYLOAD = ("1234567890", "John Doe")


def _public_reason(c, ctx) -> str:
    v = c.value
    if re.match(r"pk_(?:live|test)_", v):
        return "stripe_publishable"
    if "EXAMPLE" in v and re.search(r"(?:AKIA|ASIA)[A-Z0-9]*EXAMPLE|EXAMPLEKEY", v):
        return "aws_doc_example"
    if v.startswith("eyJ") and v.count(".") >= 1:
        p = _b64url_json(v.split(".")[1].rstrip("=")) if len(v.split(".")[1]) > 4 else None
        if isinstance(p, dict) and str(p.get("sub")) == _JWT_SAMPLE_PAYLOAD[0] and p.get("name") == _JWT_SAMPLE_PAYLOAD[1]:
            return "jwt_io_sample"
        if "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIi" in v:
            return "jwt_io_sample"
    ls = ctx.line_bounds(c.file, c.start)[0]
    # R2-04: only the end of the line before the value matters (both patterns below end in `$`); a full
    # minified line per candidate made this filter quadratic
    before = ctx.files[c.file][max(ls, c.start - 400):c.start]
    if re.search(r"(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+)\s+$", before) and v.startswith("AAAA"):
        return "ssh_public_key"
    if re.search(r"(?:sha(?:1|256|384|512)[-:]|SHA(?:1|256|384|512):)$", before):
        return "hash_or_fingerprint"
    return ""


@register("d01_public_values")
def d01_public_values(ctx, cands, params):
    """Set decision 'keep' on public-by-design or documentation values (applies to all candidates)."""
    for c in cands:
        if c.decision == "mask":
            continue
        why = _public_reason(c, ctx)
        if why:
            c.decision = "keep"
            c.features["public"] = why
    return cands
