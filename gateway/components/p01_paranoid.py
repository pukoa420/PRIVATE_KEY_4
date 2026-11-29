"""P-01: the Paranoid level of the Air agent. Masks clearly more than the default rules, on purpose.

The default engine (R2-BEST-v2) follows the JetBrains dev labels: password hashes, weak or placeholder
passwords, role mailboxes, public-looking hosts and most names in code count as decoys there, so it keeps them.
The Paranoid level (configs/PARANOID.json) accepts the lower decoy precision and masks them too. Its pipeline is
v2 with the agreement rule and the per-kind thresholds relaxed, the g01 general-mode generators, and these:

  p01_cred_any    the value under a credential-like key, also when it looks weak: in real config files (.env,
                  YAML, INI, properties, wp-config.php, settings.py, ...; not *.example / *.sample templates)
                  every single-token value under a password / secret key, so changeme, admin, 1234 and values
                  equal to the key (password: password) too; in any file the general-mode value rule under a
                  wider set of key names (stripe_key, license_key, admin_pin, mfa_seed). Empty values,
                  redaction marks (****, xxxx), template / env references, booleans and file paths are skipped.
  p01_cred_files  credential files known by name: .htpasswd / passwd / shadow (everything after "user:"),
                  .pgpass (the password field), .netrc (password / login values), key files (id_rsa, *.pem,
                  *.key, *.ppk, *.p8, master.key): every base64 / hex body line, certificates included.
  p01_pii_all     emails on every real domain (role mailboxes included; reserved example domains stay),
                  every mod-97-valid IBAN, Luhn-valid card numbers with a card prefix, national ids and birth
                  dates after a cue, and person names in attributions (@author, Author:, Signed-off-by:,
                  Co-authored-by:, Copyright (c) 2024 <name>, "Name <mail>", author / maintainer keys).
  p01_infra_all   every private / CGNAT IPv4 (also home-router, bridge and small ranges the default rules keep),
                  and every host on a company domain: once any host of a registrable domain is internal
                  (db.acme-corp.de), its public-facing siblings (www., docs., help., status.) and the bare
                  domain are masked too. Public IPs and hosts of unrelated domains stay.

All rules are hand-written regexes and word lists (standard library only); no values from any labels.
Every generator emits decision "mask" and runs at the end of the pipeline, after the v2 filters.
"""
from __future__ import annotations

import functools
import re

from gateway.components import d09_infra as d09
from gateway.components import d10_pii as d10
from gateway.components import g01_general as g01
from gateway.registry import register

SCORE = 0.9
CODE_EXT = g01.CODE_EXT


def _emit(ctx, out, seen, rel, s, e, kind, source):
    text = ctx.files[rel]
    while s < e and text[s] in " \t\r":
        s += 1
    while e > s and text[e - 1] in " \t\r":
        e -= 1
    if e - s < 2 or "\n" in text[s:e] or (rel, s, e) in seen:
        return
    seen.add((rel, s, e))
    out.append(ctx.candidate(rel, s, e, kind=kind, score=SCORE, source=source, decision="mask"))


def _base(rel: str) -> str:
    return rel.rsplit("/", 1)[-1]


# ============================================================================================ 1. credential keys

# lead words before "key" / "_key" that name a data-structure or UI key, not key material
KEY_NOT_LEAD = set("""
primary foreign sort sorting partition partitioning composite unique index lookup map dict hash row column
cache caching redis memcache object s3 bucket file storage public pub group message msg i18n translation label
shortcut hot event react list item element node tree route routing query search config setting settings env
name id type field table sequence shard sharding dedup dedupe cursor page pagination next continuation
tracking analytics json yaml dictionary registry entry record legend order idempotency lock mutex queue topic
stream kafka metric metrics header headers meta metadata data value values attr attribute property prop props
input form button nav menu tab store state context ctx local primary_key foreign_key unknown missing default
""".split())
CRED_PARTS_ANY = g01.CRED_PARTS | {"pin", "otp", "totp", "mfa", "seed", "mnemonic", "passcode", "hmac"}

EMPTY_RE = re.compile(r"(?i)^(?:null|nil|none|undefined|true|false|yes|no|on|off|empty|blank|required|optional|"
                      r"string|str|int|integer|bool|boolean|text|value|n/?a|tbd|todo|fixme|\?+|%s|%d|%v)$")
REDACTION_RE = re.compile(r"^(?:x+|X+|\*+|•+|\.+|-+|_+|#+|0+)$|^<[^<>]*>$|^\[[^\[\]]*\]$|^\{[^{}]*\}$")
REF_RE = re.compile(r"\$\{|\{\{|\{%|%\(|#\{|<%|\$\(|^\$[A-Za-z_][\w.]*$|^%\w+%$|^@\w+@$|"
                    r"^(?:process\.env|os\.environ|os\.getenv|System\.getenv|ENV\[|env\()|"
                    r"^(?i:env|vault|secret|ssm|aws|gcp|azure|op|keyring|file|ref)\s*[:(\[]")
FILE_PATH_RE = re.compile(r"(?i)^(?:[~.]{0,2}/|[a-z]:\\)[\w./\\ -]*$|\.(?:pem|key|crt|cer|p12|pfx|jks|json|txt|"
                          r"yml|yaml|ini|conf|cfg|properties|xml|gpg|asc|der|keystore)$")
CONFIG_EXT = {".env", ".ini", ".cfg", ".conf", ".config", ".cnf", ".properties", ".yml", ".yaml", ".toml", ".json",
              ".xml", ".plist", ".tfvars", ".hcl", ".tf", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".sql",
              ".npmrc", ".pypirc", ".netrc", ".pgpass", ".htpasswd", ".htaccess", ".service", ".rc"}
CONFIG_NAME_RE = re.compile(r"(?i)^(?:\.env(?:\.[\w-]+)?|dockerfile|docker-compose[\w.-]*|\.?[\w-]*rc|"
                            r"(?:wp-)?config(?:uration)?\.(?:php|py|rb|js|ts|inc)|(?:local_)?settings\.py|"
                            r"secrets?\.(?:php|py|rb|js|ts)|credentials?(?:\.\w+)?|parameters\.\w+)$")
TEMPLATE_NAME_RE = re.compile(r"(?i)(?:^|[._-])(?:example|examples|sample|samples|dist|template|tmpl|tpl|"
                              r"default|defaults)(?:[._-]|$)")


def is_config_file(rel: str) -> bool:
    """A real config file (not a template: *.example, *.sample, *.dist, *.template)."""
    base = _base(rel)
    if TEMPLATE_NAME_RE.search(base):
        return False
    return bool(CONFIG_NAME_RE.match(base)) or g01._ext(rel) in CONFIG_EXT


@functools.lru_cache(maxsize=65536)
def paranoid_cred_name(name: str) -> str:
    """'' if the key is not credential-like, else 'password' or 'secret'. Wider than g01.cred_name: any
    <word>_key outside data-structure / UI words, and a credential word anywhere in the name."""
    hit = g01.cred_name(name)
    if hit:
        return hit
    parts = g01.name_parts(name)
    if not parts or len(parts) > 7 or parts[0] in g01.FLAG_LEAD or parts[-1] in g01.NEG_PARTS:
        return ""
    if set(parts) & g01.NONCRED_PARTS:
        return ""
    if any(p in g01.PW_PARTS for p in parts) and parts[-1] in g01.TRAIL_OK | g01.PW_PARTS:
        return "password"
    if any(p in CRED_PARTS_ANY for p in parts) and parts[-1] in g01.TRAIL_OK | CRED_PARTS_ANY:
        return "secret"
    if parts[-1] == "key" and len(parts) >= 2 and parts[-2] not in KEY_NOT_LEAD:
        return "secret"
    return ""


def weak_value_ok(v: str) -> bool:
    """A single-token value that carries data, however weak (changeme, admin, 1234, password)."""
    v = v.strip()
    if not (3 <= len(v) <= 64) or re.search(r"\s", v) or not re.search(r"[\x21-\x7e]", v):
        return False
    if EMPTY_RE.match(v) or REDACTION_RE.match(v) or REF_RE.search(v) or FILE_PATH_RE.search(v):
        return False
    if "://" in v or d10.EMAIL_RE.fullmatch(v) or g01.DATE_RE.match(v) or g01.CODEISH_RE.search(v):
        return False
    return not re.search(r"[(){}\[\]<>;,]", v)


def paranoid_value_ok(v: str, kind: str, rel: str, quoted: bool, config: bool) -> bool:
    if config and kind in ("password", "secret") and weak_value_ok(v) and not (
            not quoted and g01._ext(rel) in CODE_EXT and g01.UNQUOTED_REF_RE.match(v)):
        return True
    return g01.value_ok(v, kind, rel, quoted)


@register("p01_cred_any")
def p01_cred_any(ctx, cands, params):
    out, seen = [], set()
    for rel, text in ctx.files.items():
        low = text.lower()
        if not any(w in low for w in g01.CRED_HINTS + ("pin", "otp", "seed", "mnemonic", "hmac")):
            continue
        config = is_config_file(rel)
        for name, s, e, quoted in g01.iter_assignments(ctx, rel):
            kind = paranoid_cred_name(name)
            if not kind:
                continue
            ls, le = ctx.line_bounds(rel, s)
            if le - ls > 500:
                continue                               # minified / generated line
            if paranoid_value_ok(text[s:e], kind, rel, quoted, config and bool(g01.cred_name(name))):
                _emit(ctx, out, seen, rel, s, e, kind, "p01_cred_any")
    return cands + out


# ============================================================================================ 2. credential files

HTPASSWD_NAME_RE = re.compile(r"(?i)^(?:\.htpasswd|htpasswd|[\w.-]*\.htpasswd|passwd|shadow|master\.passwd|"
                              r"[\w.-]*passwd[\w.-]*|users?\.(?:txt|db|list))$")
HTPASSWD_LINE_RE = re.compile(r"^[ \t]*([A-Za-z0-9_.@-]{1,64}):([^:\s][^:\n]{1,300}?)(?=:|[ \t]*\r?$)", re.M)
PGPASS_LINE_RE = re.compile(r"^[^#\n:]*:[^:\n]*:[^:\n]*:[^:\n]*:([^\n]+?)[ \t]*\r?$", re.M)
NETRC_RE = re.compile(r"(?<![\w-])(?:password|passwd|login|account)[ \t]+(\S+)")
KEYFILE_RE = re.compile(r"(?i)^(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:_[\w-]+)?|[\w.-]+\.(?:pem|key|ppk|p8|keyfile|secret|"
                        r"secrets|token)|master\.key|credentials\.yml\.enc|secret_key(?:_base)?)$")
KEY_BODY_RE = re.compile(r"^[ \t]*(?:[\w-]+:[ \t]*)?([A-Za-z0-9+/=_-]{16,512})[ \t]*\r?$", re.M)


@register("p01_cred_files")
def p01_cred_files(ctx, cands, params):
    out, seen = [], set()
    for rel, text in ctx.files.items():
        base = _base(rel)
        if len(text) > 200_000:
            continue
        if HTPASSWD_NAME_RE.match(base):
            for m in HTPASSWD_LINE_RE.finditer(text):
                v = m.group(2).strip()
                if v not in ("x", "*", "!", "!!", "*LK*", "NP") and not v.startswith(("/", "#")):
                    _emit(ctx, out, seen, rel, m.start(2), m.end(2), "password", "p01_cred_files")
        if base.lower() in (".pgpass", "pgpass", "pgpass.conf"):
            for m in PGPASS_LINE_RE.finditer(text):
                _emit(ctx, out, seen, rel, m.start(1), m.end(1), "password", "p01_cred_files")
        if base.lower() in (".netrc", "_netrc", "netrc", ".authinfo", "authinfo"):
            for m in NETRC_RE.finditer(text):
                _emit(ctx, out, seen, rel, m.start(1), m.end(1), "password", "p01_cred_files")
        if KEYFILE_RE.match(base) and not base.endswith(".pub"):
            for m in KEY_BODY_RE.finditer(text):
                v = m.group(1)
                if len(set(v)) >= 8 and not re.fullmatch(r"[A-Za-z_-]+", v):
                    _emit(ctx, out, seen, rel, m.start(1), m.end(1), "private_key", "p01_cred_files")
    return cands + out


# ============================================================================================ 3. personal data

RESERVED_MAIL_RE = re.compile(r"(?i)(?:^|\.)(?:example|test|invalid|localhost|localdomain)(?:\.[a-z]{2,10})?$|"
                              r"(?:^|\.)example\.[a-z.]+$")
CARD_PREFIX_RE = re.compile(r"^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:2[2-9]|[3-6]\d|7[01])\d{13}|2720\d{12}|"
                            r"3[47]\d{13}|6(?:011|5\d\d)\d{12}|35(?:2[89]|[3-8]\d)\d{12})$")
ID_CUE_RE = re.compile(
    r"(?i)(?<![\w-])(?:ssn|social[ _-]?security(?:[ _-]?(?:no|number|nr))?|tax[ _-]?id|tin|steuer[ _-]?id|"
    r"steuernummer|sozialversicherungs(?:nummer)?|svnr|passport(?:[ _-]?(?:no|number|nr))?|reisepass(?:nummer)?|"
    r"personalausweis(?:nummer)?|id[ _-]?card(?:[ _-]?(?:no|number))?|national[ _-]?id|nin|nino|bsn|"
    r"driver'?s?[ _-]?licen[cs]e(?:[ _-]?(?:no|number))?|führerschein(?:nummer)?)[\"']?[ \t]*(?:[:=#]|=>|is)[ \t]*"
    r"[\"']?([A-Z0-9][A-Z0-9 ./-]{4,22}[A-Z0-9])")
DOB_CUE_RE = re.compile(
    r"(?i)(?<![\w-])(?:dob|date[ _-]?of[ _-]?birth|birth[ _-]?date|birthdate|birthday|born(?:[ _-]?on)?|"
    r"geburtsdatum|geboren(?:[ _-]?am)?|fecha[ _-]?de[ _-]?nacimiento|date[ _-]?de[ _-]?naissance)[\"']?[ \t]*"
    r"(?:[:=]|=>)?[ \t]*[\"']?(\d{1,4}[./-]\d{1,2}[./-]\d{1,4})")
ID_SEP_RE = re.compile(r"(?:=>|[:=#]|\bis\b)[ \t]*[\"']?[A-Z0-9]")
DATE_HIT_RE = re.compile(r"\d{1,4}[./-]\d{1,2}[./-]\d{1,4}")
WORD_START_RE = re.compile(r"(?<![\w-])[A-Za-zÀ-ÿ]")


def anchored(rx, text: str, hits, back: int = 48):
    """Matches of rx that contain a hit of the `hits` regex and start at a word start at most `back` chars
    before it (the cue regexes are case-insensitive alternations: slow when tried at every position)."""
    last = -1
    for h in hits.finditer(text):
        for w in WORD_START_RE.finditer(text, max(0, h.start() - back, last), h.start()):
            m = rx.match(text, w.start())
            if m and m.start() <= h.start() < m.end():
                last = m.end()
                yield m
                break


GNAME = g01.GNAME
ATTRIB_RE = re.compile(
    rf"(?:@author|(?i:\bauthors?|\bmaintainers?|\bmaintained[ ]by|\bwritten[ ]by|\bcreated[ ]by|"
    rf"\bsigned-off-by|\bco-authored-by|\breviewed-by|\breported-by|\btested-by|\backed-by|"
    rf"\bcopyright(?:[ ]\(c\)|[ ]©)?(?:[ ]\d{{4}}(?:[-–, ]+\d{{4}})*,?)?))[\"']?[ \t]*(?:[:=]|=>)?[ \t]*"
    rf"[\"'`]?({GNAME})(?![\w@-])")
VENDOR_WORDS = set("""
amazon aws google microsoft apple oracle ibm meta facebook github gitlab atlassian apache mozilla linux red hat
elastic docker kubernetes cloud software foundation project team contributors authors developers community
corporation corp inc ltd llc gmbh technologies systems labs studio group open source free
""".split())
NAME_MAIL_RE = re.compile(rf"(?<![\w-])({GNAME})[ \t]+[<(\[][\w.+-]+@[\w-]+(?:\.[\w-]+)+[>)\]]")


def _person_ok(v: str) -> bool:
    return g01.gname_ok(v, False, 2) and not any(t.lower() in VENDOR_WORDS for t in v.split())


@register("p01_pii_all")
def p01_pii_all(ctx, cands, params):
    out, seen = [], set()
    for rel, text in ctx.files.items():
        if len(text) > 2_000_000:
            continue
        # ---- every email on a real domain (role mailboxes too)
        if "@" in text:
            for m in d10.EMAIL_RE.finditer(text):
                domain = m.group(2)
                if domain.rsplit(".", 1)[-1].lower() in g01.FILE_TLDS or RESERVED_MAIL_RE.search(domain):
                    continue
                if text[max(0, m.start() - 1):m.start()] == ":" and "://" in text[max(0, m.start() - 80):m.start()]:
                    continue                           # user:pass@host in a URL (url_credentials owns it)
                if m.group(1).lower() == "git" and text[m.end():m.end() + 1] == ":":
                    continue                           # git@host:org/repo is an SSH remote, not a mailbox
                _emit(ctx, out, seen, rel, m.start(), m.end(), "email", "p01_pii_all")
        # ---- IBANs (checksum) and card numbers (Luhn + card prefix)
        for m in d10.IBAN_RE.finditer(text):
            v = m.group(1)
            if d10.iban_ok(v) and (d10.iban_shape(v) or len(v.replace(" ", "")) >= 15):
                _emit(ctx, out, seen, rel, m.start(1), m.end(1), "iban", "p01_pii_all")
        for m in d10.CARD_RE.finditer(text):
            digits = re.sub(r"\D", "", m.group(1))
            if CARD_PREFIX_RE.match(digits) and d10.luhn_ok(digits) and len(set(digits)) >= 4:
                _emit(ctx, out, seen, rel, m.start(1), m.end(1), "card", "p01_pii_all")
        # ---- national ids and birth dates after a cue
        for rx, hits in ((ID_CUE_RE, ID_SEP_RE), (DOB_CUE_RE, DATE_HIT_RE)):
            for m in anchored(rx, text, hits):
                if re.search(r"\d", m.group(1)):
                    _emit(ctx, out, seen, rel, m.start(1), m.end(1), "pii", "p01_pii_all")
        # ---- names in attributions and "Name <mail>"
        for rx in (ATTRIB_RE, NAME_MAIL_RE) if "@" in text else (ATTRIB_RE,):
            for m in rx.finditer(text):
                if _person_ok(m.group(1)):
                    _emit(ctx, out, seen, rel, m.start(1), m.end(1), "person_name", "p01_pii_all")
    return cands + out


# ============================================================================================ 4. infrastructure

# private-range reasons d09 keeps on purpose; Paranoid masks them
IP_PARANOID = {"home-range", "bridge", "small", "trivial"}
# host verdicts that Paranoid masks when the host is on a company domain (one with an internal host)
HOST_SIBLING = {"unknown", "public-first", "short", "org-tld", "policy-weak-public"}


def paranoid_ip(v: str, pol: dict, clause: str) -> bool:
    ok, why = d09.ip_verdict(v, pol, clause)
    if ok:
        return True
    if why not in IP_PARANOID:
        return False                                   # public, reserved, loopback, broadcast, version-like
    return "/" in v or not v.endswith(".0")            # a bare network address names no machine


def company_domains(hosts: dict, pol: dict) -> set:
    """Registrable domains that have at least one internal host in this repo (not cloud / public SaaS)."""
    out = set()
    for h, (ok, why) in hosts.items():
        reg = d09._registrable(h)
        if ok and why != "cloud-private" and reg not in d09._KNOWN_PUBLIC:
            out.add(reg)
    return out


@register("p01_infra_all")
def p01_infra_all(ctx, cands, params):
    out, seen = [], set()
    pol = ctx.policy.get("d09")
    if pol is None:
        pol = ctx.policy["d09"] = d09.build_policy(ctx.files)
    verdicts: dict = {}
    host_hits = []                                     # (rel, s, e, host)
    for rel, text in ctx.files.items():
        if len(text) > 2_000_000 or "." not in text:
            continue
        is_code = rel.lower().endswith(d09._CODE_EXT)
        ip_spans = []
        for m in d09._IP_RE.finditer(text):
            ip_spans.append((m.start(), m.end()))
            if paranoid_ip(m.group(0), pol, d09._clause(ctx, rel, m.start(), m.end())):
                _emit(ctx, out, seen, rel, m.start(), m.end(), "internal_ip", "p01_infra_all")
        for m in d09._HOST_RE.finditer(text):
            h = m.group(1)
            if h.rsplit(".", 1)[-1].lower() not in d09._TLDS:
                continue
            s, e = m.start(1), m.end(1)
            if any(a <= s < b for a, b in ip_spans) or (is_code and not d09._in_literal(ctx, rel, s)):
                continue
            if text[max(0, s - 1):s] == "@":
                continue                               # the domain of an email (the PII rule owns it)
            hl = h.lower()
            if hl not in verdicts:
                verdicts[hl] = d09.host_verdict(hl, pol)
            host_hits.append((rel, s, e, hl))
    companies = company_domains(verdicts, pol)
    for rel, s, e, hl in host_hits:
        ok, why = verdicts[hl]
        if ok or (why in HOST_SIBLING and d09._registrable(hl) in companies):
            _emit(ctx, out, seen, rel, s, e, "internal_host", "p01_infra_all")
    return cands + out
