#!/usr/bin/env python3
"""Generate the "unseen disguise" benchmark: small synthetic repos whose secrets wear disguises,
phrasings and file layouts that bench/dev does not contain.

    python3 scoring/disguise_gen.py                       # -> bench/unseen/ (seed 20261129, 40 repos)
    python3 scoring/disguise_gen.py --out /tmp/u --repos 5 --seed 7

Every repo gets bench/unseen/<repo_id>/ plus bench/unseen/<repo_id>.labels.json in the labels schema of
bench/dev (synthetic secrets: id, file, multiline, source, line, category, mutation, forms; decoys:
file, source, line, value). Mutations are "unseen:<type>", e.g. unseen:reversed, unseen:rot13,
unseen:b64-split, unseen:env-default, unseen:yaml-anchor, unseen:docs-host, unseen:pii, unseen:plain.

`forms` lists every string the scorer must not find in the sanitized file: the encoded form exactly as it
appears in the file, every fragment of a split value, and the decoded value. The first form always
appears on the labelled line.

Deterministic: the same --seed and --repos give byte-identical output (no set iteration, no time, no
hash randomisation). All company, host and person names and all values are invented here.

The generator verifies its own output and fails loudly (exit code 1) when
  * a .py/.json/.toml file does not parse (ast/json/tomllib), a .yaml/.yml file does not parse (PyYAML,
    in-process or via another python3 that has it) or a .js file fails `node --check` (when node exists),
    or a .go file fails `gofmt -e` (when gofmt exists),
  * a label's first form is not on its line, a decoy value is not on its line, or a decoy would be damaged
    by masking a secret on the same line,
  * a secret form occurs in a place that is not labelled (outside its own lines, or in another file),
  * a repo has fewer than 6 or more than 15 files.
Random collisions (a short fragment that also occurs elsewhere) make the repo retry with the next attempt
number; template bugs raise immediately.

Standard library only.
"""
from __future__ import annotations

import argparse
import ast
import base64
import codecs
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import urllib.parse
import uuid as uuidlib
from collections import Counter
from pathlib import Path

try:
    import tomllib
except ImportError:  # Python < 3.11
    tomllib = None
try:
    import yaml  # optional
except ImportError:
    yaml = None

GEN_VERSION = 1
DEFAULT_SEED = 20261129
DEFAULT_REPOS = 40
ROOT = Path(__file__).resolve().parent.parent
MIN_FILES, MAX_FILES = 6, 15


class GenError(Exception):
    """A bug in a template: never retried."""


class Collision(Exception):
    """A random collision (fragment occurs elsewhere): retry the repo with the next attempt."""


# ------------------------------------------------------------------------------------------------ vocab
# Everything below is invented for this generator.
WORDS_DE = ["Kranich", "Mohnfeld", "Bernstein", "Gewitter", "Holunder", "Seeadler", "Kiesel", "Nebelhorn",
            "Ostwind", "Pflaume", "Rotkehlchen", "Sandbank", "Tannenzapfen", "Uferweg", "Veilchen",
            "Weidenkorb", "Zaunkoenig", "Ahorn", "Brombeere", "Dachboden", "Eisvogel", "Fuchsbau",
            "Glockenturm", "Haselnuss", "Jagdhorn", "Kastanie", "Leuchtturm", "Mondschein", "Obstgarten",
            "Pusteblume", "Regenbogen", "Schneeflocke", "Teekanne", "Uhrwerk", "Vogelbeere", "Wanderweg",
            "Zitronenfalter", "Hafenkran", "Strandkorb", "Moorlilie"]
WORDS_UML = ["Gänseblümchen", "Bärlauch", "Grünspecht", "Mühlrad", "Schlüsselblume", "Fröschlein",
             "Möwenschrei", "Kürbisfeld"]
WORDS_EN = ["Copper", "Lantern", "Harbor", "Juniper", "Falcon", "Meadow", "Quartz", "Thistle", "Cobalt",
            "Ember", "Glacier", "Orchid", "Saffron", "Tundra", "Willow", "Zephyr", "Basalt", "Cinder",
            "Fjord", "Marble", "Pebble", "Raven", "Sorrel", "Vesper"]
CO_A = ["Brix", "Tolm", "Quen", "Vardo", "Melk", "Drav", "Kelt", "Zann", "Fenn", "Lumo", "Grall", "Silv",
        "Torv", "Paxt", "Rinn", "Vesk", "Corv", "Nald", "Obri", "Ulm", "Wexl", "Jorv", "Havn", "Elst"]
CO_B = ["a", "e", "i", "o", "u", "y"]
CO_C = ["ra", "nix", "lis", "dor", "tek", "via", "sto", "mar", "gen", "ly", "wick", "rum", "quist", "bel"]
SERVICES = ["ledger", "payroll", "kiln", "orbit", "beacon", "cargo", "dispatch", "forge", "harbor", "ingest",
            "journal", "keystone", "lattice", "mint", "nexus", "outpost", "pylon", "quarry", "relay", "tally",
            "umbra", "warden", "yard", "zenith", "abacus", "bastion", "cobble", "drover", "ember", "fathom",
            "gantry", "hopper"]
ENTITIES = ["invoice", "shipment", "customer", "booking", "voucher", "tariff", "parcel", "contract",
            "meter", "claim"]
FIRST = ["Henrike", "Okan", "Ines", "Toralf", "Svenja", "Malte", "Yasmin", "Joscha", "Frauke", "Bastian",
         "Nele", "Dragan", "Wiebke", "Kilian", "Merle", "Arvid", "Tamara", "Ruben", "Ilka", "Levent",
         "Greta", "Hannes", "Edda", "Florian", "Selin", "Jarne", "Ronja", "Mattis", "Leonie", "Piotr"]
LAST = ["Albrecht", "Demir", "Kowalczyk", "Brink", "Haverkamp", "Jessen", "Ostrowski", "Lindqvist",
        "Rademacher", "Sauter", "Thielemann", "Wendland", "Zeller", "Achterberg", "Bruns", "Claassen",
        "Dittmer", "Eilers", "Fröhlich", "Gerdes", "Hinrichs", "Iversen", "Kuhlmann", "Lüders", "Mertens",
        "Nolting", "Ortmann", "Pape", "Quast", "Reinke"]
MAIL_DOMAINS = ["posteo.de", "gmx.net", "web.de", "mailbox.org", "t-online.de", "outlook.de", "proton.me",
                "icloud.com", "freenet.de"]
STREETS = ["Lindenallee", "Am Mühlbach", "Kastanienweg", "Hafenstraße", "Uhlandstraße", "Brunnengasse",
           "Tulpenring", "Sperlingsgasse", "Birkenhof", "Kirchsteig", "Wiesengrund", "Talstraße"]
CITIES = ["Leipzig", "Kassel", "Würzburg", "Lübeck", "Freiburg", "Rostock", "Göttingen", "Bamberg", "Kiel",
          "Erfurt", "Trier", "Passau"]
REGIONS = ["eu-central-1", "eu-west-1", "eu-north-1", "us-east-2", "eu-south-1"]
REGION_CODE = {"eu-central-1": "euc1", "eu-west-1": "euw1", "eu-north-1": "eun1", "us-east-2": "use2",
               "eu-south-1": "eus1"}
PUBLIC_HOSTS = ["api.github.com", "registry.npmjs.org", "pypi.org", "repo.maven.apache.org",
                "proxy.golang.org", "dl-cdn.alpinelinux.org", "login.microsoftonline.com", "fonts.gstatic.com",
                "objects.githubusercontent.com", "time.cloudflare.com", "s3.eu-central-1.amazonaws.com",
                "oauth2.googleapis.com", "hooks.slack.com", "api.stripe.com"]
DOC_IPS = ["192.0.2.10", "192.0.2.44", "198.51.100.7", "198.51.100.23", "203.0.113.5", "203.0.113.80"]
PUBLIC_IPS = ["9.9.9.9", "1.1.1.1", "8.8.4.4", "169.254.169.254", "127.0.0.1", "0.0.0.0"]
VENDOR_PREFIX = ["vxp_live_", "tlm-pk-", "qrk_", "sgw_prod_", "zk-live-", "nbl_", "orx-", ""]
ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
B64URL = ALNUM + "-_"
HEXD = "0123456789abcdef"

NAMES = {  # base names per category; the disguised ones also get bland names (see BLAND)
    "Password": ["db_password", "smtp_password", "ldap_bind_password", "admin_password", "keystore_password",
                 "ftp_password", "replica_password", "broker_password"],
    "API": ["partner_api_key", "maps_api_key", "geo_api_key", "billing_api_key", "search_api_key"],
    "Token": ["webhook_token", "deploy_token", "service_token", "refresh_token", "bot_token"],
    "Secret": ["signing_secret", "hmac_secret", "client_secret", "session_secret", "jwt_secret"],
}
BLAND = ["blob", "seed", "legacy_value", "opaque", "cfg_b", "fallback", "material", "x_hdr", "upstream_ref",
         "slot_b", "aux"]
FOREIGN_IDS = [("kennwort", "Password"), ("zugangsschluessel", "API"), ("geheimnis", "Secret"),
               ("losung", "Password"), ("haslo", "Password"), ("salasana", "Password"),
               ("contrasena", "Password"), ("schluessel_partner", "API"), ("zugangstoken_alt", "Token")]


def sty(base: str, style: str) -> str:
    parts = [p for p in base.strip("_").split("_") if p]
    if style == "upper":
        return "_".join(p.upper() for p in parts)
    if style == "snake":
        return "_".join(parts)
    if style == "camel":
        return parts[0] + "".join(p.title() for p in parts[1:])
    if style == "pascal":
        return "".join(p.title() for p in parts)
    if style == "dot":
        return ".".join(parts)
    if style == "kebab":
        return "-".join(parts)
    raise GenError(style)


def T(s: str, **kw) -> str:
    """Fill @name@ fields in one pass (values are never re-scanned)."""
    def sub(m):
        if m.group(1) not in kw:
            raise GenError(f"unfilled template field @{m.group(1)}@")
        return str(kw[m.group(1)])
    return re.sub(r"@([A-Za-z_0-9]+)@", sub, s)


# ------------------------------------------------------------------------------------------------ encoders
def rot13(s): return codecs.encode(s, "rot_13")
def pct_all(s): return "".join(f"%{b:02X}" for b in s.encode())
def pct_partial(s): return urllib.parse.quote(s, safe="")
def hex_escape(s): return "".join(f"\\x{b:02x}" for b in s.encode())
def uni_escape(s): return "".join(f"\\u{ord(ch):04x}" for ch in s)
def char_list(s): return ", ".join(f"'{ch}'" for ch in s)
def int_list(s): return ", ".join(str(b) for b in s.encode())
def hex_int_list(s): return ", ".join(f"0x{b:02x}" for b in s.encode())
def b32(s): return base64.b32encode(s.encode()).decode()
def b64(s): return base64.b64encode(s.encode()).decode()
def b64url_raw(b: bytes): return base64.urlsafe_b64encode(b).decode().rstrip("=")


def hcat(h):
    return "Internal IP" if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", h) else "Internal Host"


def iban(rng, cc):
    if cc == "DE":
        bban = "".join(rng.choice("0123456789") for _ in range(18))
    elif cc == "AT":
        bban = "".join(rng.choice("0123456789") for _ in range(16))
    else:  # NL
        bban = rng.choice(["ABNA", "INGB", "RABO", "TRIO", "KNAB"]) + "".join(rng.choice("0123456789") for _ in range(10))
    digits = "".join(str(int(ch, 36)) for ch in bban + cc + "00")
    return f"{cc}{98 - int(digits) % 97:02d}{bban}"


# ------------------------------------------------------------------------------------------------ marks / blocks
class S:
    """A secret planted on this line (forms[0] must be on the line)."""

    def __init__(self, category, mutation, forms):
        out = []
        for f in forms:
            if f and f not in out:
                out.append(f)
        self.category, self.mutation, self.forms = category, mutation, out


class A:
    """This line also carries forms of secret `s` (fragments of a split value)."""

    def __init__(self, s):
        self.s = s


class D:
    """A decoy: `value` must still be on this line after sanitizing."""

    def __init__(self, value):
        self.value = value


class Block:
    def __init__(self):
        self.rows = []       # (text, [marks])
        self.imports = []    # ordered, unique
        self.helpers = {}    # name -> Block (go/java helpers emitted once per file)

    def add(self, text, *marks):
        if "\n" in text:
            raise GenError(f"newline inside a row: {text!r}")
        self.rows.append((text, list(marks)))
        return self

    def text(self, s, indent=""):
        for line in textwrap.dedent(s).strip("\n").split("\n"):
            self.rows.append(((indent + line) if line.strip() else "", []))
        return self

    def blank(self):
        self.rows.append(("", []))
        return self

    def imp(self, *names):
        for n in names:
            if n not in self.imports:
                self.imports.append(n)
        return self

    def helper(self, name, block):
        self.helpers.setdefault(name, block)
        return self

    def extend(self, other, indent=""):
        for t, m in other.rows:
            self.rows.append(((indent + t) if t else "", m))
        self.imp(*other.imports)
        for k, v in other.helpers.items():
            self.helper(k, v)
        return self


class Names:
    """Unique identifiers per file."""

    def __init__(self):
        self.used = {}

    def __call__(self, base):
        n = self.used.get(base, 0) + 1
        self.used[base] = n
        if n == 1:
            return base
        return f"{base}_{n}" if (base.isupper() or "_" in base or "." in base or "-" in base) else f"{base}{n}"


class JV:
    """A JSON scalar with marks; `raw` is the literal text written to the file (e.g. with \\u escapes)."""

    def __init__(self, value, *marks, raw=None):
        self.value, self.marks, self.raw = value, list(marks), raw


def json_rows(obj, ind="  ") -> Block:
    b = Block()

    def scalar(v):
        if isinstance(v, JV):
            return (v.raw if v.raw is not None else json.dumps(v.value, ensure_ascii=False)), list(v.marks)
        return json.dumps(v, ensure_ascii=False), []

    def flat(v):  # no dicts anywhere and at most two list levels -> goes on one line
        def depth(x):
            return 1 + max((depth(y) for y in x), default=0) if isinstance(x, list) else 0
        def nodict(x):
            return not isinstance(x, dict) and (not isinstance(x, list) or all(nodict(y) for y in x))
        return nodict(v) and depth(v) <= 2

    def inline(v):
        if isinstance(v, list):
            parts, marks = [], []
            for x in v:
                t, m = inline(x)
                parts.append(t)
                marks += m
            return "[" + ", ".join(parts) + "]", marks
        if isinstance(v, dict):
            return "{}", []
        return scalar(v)

    def emit(v, level, prefix, suffix):
        pad = ind * level
        if isinstance(v, dict) and v:
            b.add(pad + prefix + "{")
            items = list(v.items())
            for i, (k, x) in enumerate(items):
                emit(x, level + 1, json.dumps(k, ensure_ascii=False) + ": ", "," if i < len(items) - 1 else "")
            b.add(pad + "}" + suffix)
        elif isinstance(v, list) and v and not flat(v):
            b.add(pad + prefix + "[")
            for i, x in enumerate(v):
                emit(x, level + 1, "", "," if i < len(v) - 1 else "")
            b.add(pad + "]" + suffix)
        else:
            t, m = inline(v)
            b.add(pad + prefix + t + suffix, *m)

    emit(obj, 0, "", "")
    return b


# ------------------------------------------------------------------------------------------------ context
class Ctx:
    def __init__(self, seed, idx, attempt, taken_companies, usage):
        self.r = random.Random(f"unseen:{seed}:{idx}:{attempt}")
        r = self.r
        for _ in range(100):
            company = r.choice(CO_A) + r.choice(CO_B) + r.choice(CO_C)
            if company.lower() not in taken_companies:
                break
        self.company = company
        self.slug = company.lower()
        self.pub = f"{self.slug}{r.choice(['', 'hq', '-labs', 'app'])}.{r.choice(['io', 'cloud', 'com', 'eu'])}"
        dc = r.choice(["fra", "ber", "muc", "ham", "dus"])
        self.zone = r.choice([f"corp.{self.slug}.lan", f"{self.slug}.internal", f"int.{self.slug}-ops.net",
                              f"{dc}.{self.slug}.intra", f"{self.slug}.priv"])
        self.region = r.choice(REGIONS)
        self.svcs = r.sample(SERVICES, 10)
        self.entity = r.choice(ENTITIES)
        self.env = r.choice(["staging", "prod", "qa", "preprod"])
        self.docs_zone = r.random() < 0.65
        self.lang_de = r.random() < 0.5
        self.md_de = False          # set while a German markdown file is composed
        self.usage = usage          # global mutation counter (balancing)
        self.local_usage = Counter()
        self.values = set()
        self.docs_hosts = []        # used in docs-host secrets; the network doc lists some of them
        self.docs_hosts_in_doc = []

    # --- values
    def fresh(self, v):
        while v in self.values:
            v = v + self.r.choice("0123456789")
        self.values.add(v)
        return v

    def pw(self, url_safe=False, ascii_only=True):
        r = self.r
        syms = "-._~!*" if url_safe else "!#*+-.?_~^@="
        w1 = r.choice(WORDS_UML) if (not ascii_only and r.random() < 0.35) else r.choice(WORDS_DE + WORDS_EN)
        d = str(r.randint(10, 9999))
        s, s2 = r.choice(syms), r.choice(syms)
        p = r.randrange(5)
        if p == 0:
            v = f"{w1}{s}{d}"
        elif p == 1:
            v = f"{w1.lower()}{s}{r.choice(WORDS_EN)}{d}"
        elif p == 2:
            v = f"{d}{s}{w1}{s2}"
        elif p == 3:
            v = "".join(r.choice(ALNUM) for _ in range(r.randint(9, 14))) + s + d[:2]
        else:
            v = f"{w1[:5]}{s}{r.choice(WORDS_DE)}{s2}{d}"
        return self.fresh(v)

    def pw_special(self):
        """A password with at least two characters that percent-encoding changes."""
        r = self.r
        syms = "!#*+?@=^"
        return self.fresh(f"{r.choice(WORDS_DE + WORDS_EN)}{r.choice(syms)}{r.randint(10, 999)}"
                          f"{r.choice(syms)}{r.choice(WORDS_EN).lower()}")

    def tok(self, n=None, alphabet=ALNUM):
        n = n or self.r.randint(32, 44)
        return self.fresh("".join(self.r.choice(alphabet) for _ in range(n)))

    def apikey(self):
        if self.r.random() < 0.35:
            return self.known_format()
        return self.fresh(self.r.choice(VENDOR_PREFIX) + "".join(self.r.choice(ALNUM) for _ in range(self.r.randint(28, 36))))

    def known_format(self):
        """Fresh random values in public token formats (never valid: no real checksums)."""
        r = self.r

        def rnd(n, alphabet=ALNUM):
            return "".join(r.choice(alphabet) for _ in range(n))
        k = r.randrange(6)
        if k == 0:
            v = "ghp_" + rnd(36)
        elif k == 1:
            v = "glpat-" + rnd(20, ALNUM + "-_")
        elif k == 2:
            v = f"xoxb-{rnd(12, '0123456789')}-{rnd(13, '0123456789')}-{rnd(24)}"
        elif k == 3:
            v = "sk_live_" + rnd(r.randint(24, 32))
        elif k == 4:
            v = "AKIA" + rnd(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        else:
            v = "AIza" + rnd(35, ALNUM + "-_")
        return self.fresh(v)

    def hexs(self, n=64):
        return self.fresh("".join(self.r.choice(HEXD) for _ in range(n)))

    def cred(self, kinds=("Password", "API", "Token", "Secret"), url_safe=False, ascii_only=True, bland=0.0):
        r = self.r
        cat = r.choice(kinds)
        if cat == "Password":
            v = self.pw(url_safe, ascii_only)
        elif cat == "API":
            v = self.apikey()
        elif cat == "Token":
            v = self.tok()
        else:
            v = self.hexs(r.choice([32, 40, 64])) if r.random() < 0.5 else self.tok(r.randint(40, 48), B64URL)
        base = r.choice(BLAND) if r.random() < bland else r.choice(NAMES[cat])
        return cat, v, base

    def user(self):
        r = self.r
        return r.choice([f"svc_{r.choice(self.svcs)}", "deploy", "reporter", f"{r.choice(self.svcs)}_rw",
                         "etl_runner", "backup", f"app_{self.slug[:4]}"])

    def host(self):
        """An internal endpoint: mostly a hostname, sometimes a private IP (label with hcat(h))."""
        r, svc = self.r, self.r.choice(self.svcs)
        if r.random() < 0.2:
            return self.ip()
        k = r.randrange(7)
        if k == 0:
            h = f"{svc}-{r.randint(1, 12):02d}.{self.zone}"
        elif k == 1:
            h = f"{svc}.{self.zone}"
        elif k == 2:
            h = f"internal-{svc}-alb-{r.randint(10**9, 10**10 - 1)}.{self.region}.elb.amazonaws.com"
        elif k == 3:
            h = (f"{svc}-cache.{''.join(r.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(6))}"
                 f".ng.0001.{REGION_CODE[self.region]}.cache.amazonaws.com")
        elif k == 4:
            h = (f"{svc}-db.cluster-ro-{''.join(r.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(12))}"
                 f".{self.region}.rds.amazonaws.com")
        elif k == 5:
            h = f"{svc}{r.randint(1, 9)}.{r.choice(['dc1', 'dc2', 'rz-nord', 'rz-sued'])}.{self.zone}"
        else:
            h = (f"vpce-0{''.join(r.choice(HEXD) for _ in range(16))}-{''.join(r.choice('abcdefghijklmnopqrstuvwxyz0123456789') for _ in range(8))}"
                 f".execute-api.{self.region}.vpce.amazonaws.com")
        return self.fresh(h)

    def ip(self):
        r = self.r
        k = r.randrange(3)
        if k == 0:
            v = f"10.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(2, 254)}"
        elif k == 1:
            v = f"172.{r.randint(16, 31)}.{r.randint(0, 255)}.{r.randint(2, 254)}"
        else:
            v = f"192.168.{r.randint(2, 254)}.{r.randint(2, 254)}"
        return self.fresh(v)

    def dhost(self):
        unused = [s for s in self.svcs if f"{s}.{self.pub}" not in self.values]
        svc = self.r.choice(unused) if unused else self.r.choice(SERVICES) + str(self.r.randint(2, 9))
        h = self.fresh(f"{svc}.{self.pub}")
        self.docs_hosts.append(h)
        return h

    def ver(self):
        return f"{self.r.randint(0, 9)}.{self.r.randint(0, 30)}.{self.r.randint(0, 40)}"

    def uuid(self):
        return str(uuidlib.UUID(int=self.r.getrandbits(128), version=4))

    def b64bytes(self, n):
        return base64.b64encode(bytes(self.r.getrandbits(8) for _ in range(n))).decode()

    def person(self):
        r = self.r
        for _ in range(100):
            first, last = r.choice(FIRST), r.choice(LAST)
            if f"{first} {last}" not in self.values:
                break
        name = self.fresh(f"{first} {last}")
        fl = (first + "." + last).lower().replace("ö", "oe").replace("ü", "ue").replace("ä", "ae")
        style = r.randrange(3)
        local = fl if style == 0 else (f"{first[0].lower()}.{fl.split('.')[1]}" if style == 1
                                        else fl.replace(".", "") + str(r.randint(60, 99)))
        email = self.fresh(f"{local}@{r.choice(MAIL_DOMAINS)}")
        k = r.randrange(4)
        if k == 0:
            phone = f"+49 1{r.choice('567')}{r.randint(0, 9)} {r.randint(1000, 9999)} {r.randint(1000, 9999)}"
        elif k == 1:
            phone = f"01{r.choice('567')}{r.randint(0, 9)} {r.randint(1000000, 99999999)}"
        elif k == 2:
            phone = f"+43 664 {r.randint(100, 999)} {r.randint(1000, 9999)}"
        else:
            phone = f"+41 79 {r.randint(100, 999)} {r.randint(10, 99)} {r.randint(10, 99)}"
        phone = self.fresh(phone)
        acct = self.fresh(iban(r, r.choice(["DE", "DE", "AT", "NL"])))
        addr = self.fresh(f"{r.choice(STREETS)} {r.randint(1, 140)}, {r.randint(10000, 99999)} {r.choice(CITIES)}")
        return {"name": name, "email": email, "phone": phone, "iban": acct, "address": addr}


# ------------------------------------------------------------------------------------------------ registries
EMIT = {}    # context -> [(mutation, fn)]
DECOY = {}   # context -> [fn]
FILL = {}    # context -> [fn]


def emitter(ctx_names, mutation, needs_docs=False):
    def deco(fn):
        for cn in ctx_names.split():
            EMIT.setdefault(cn, []).append((mutation, fn, needs_docs))
        return fn
    return deco


def decoy(ctx_names):
    def deco(fn):
        for cn in ctx_names.split():
            DECOY.setdefault(cn, []).append(fn)
        return fn
    return deco


def filler(ctx_names):
    def deco(fn):
        for cn in ctx_names.split():
            FILL.setdefault(cn, []).append(fn)
        return fn
    return deco


def pick_emitter(c, context):
    opts = [(m, fn) for m, fn, nd in EMIT[context] if c.docs_zone or not nd]
    weights = [1.0 / (1 + c.usage[m] + 3 * c.local_usage[m]) for m, _ in opts]
    m, fn = c.r.choices(opts, weights=weights)[0]
    c.local_usage[m] += 1
    return m, fn


def split_chunks(r, v, k=None):
    k = k or r.choice([3, 4])
    k = max(2, min(k, len(v) // 4))
    cuts = sorted(r.sample(range(4, len(v) - 3), k - 1)) if len(v) >= 4 * k else [len(v) // 2]
    out, last = [], 0
    for cpos in cuts:
        if cpos - last >= 3:
            out.append(v[last:cpos])
            last = cpos
    out.append(v[last:])
    return out


# ================================================================================================ PYTHON
@emitter("py", "unseen:plain")
def py_plain(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    if c.r.random() < 0.5:
        return Block().add(f'{ns(sty(base, "upper"))} = "{v}"', S(cat, m, [v]))
    user = c.user()
    key = "password" if cat == "Password" else sty(base, "snake")
    return Block().add(f'{ns("DEFAULT_LOGIN")} = {{"user": "{user}", "{key}": "{v}", "timeout": 30}}', S(cat, m, [v]), D(user))


@emitter("py", "unseen:infra")
def py_infra(c, ns, m):
    b = Block()
    if c.r.random() < 0.6:
        h = c.host()
        return b.add(T('@n@ = {"host": "@h@", "port": @p@, "db": 2}', n=ns("CACHE_SETTINGS"), h=h,
                       p=c.r.choice([6379, 6380, 5432, 9200])), S(hcat(h), m, [h]))
    ip = c.ip()
    return b.add(T('@n@ = ("@ip@", 514)', n=ns("SYSLOG_TARGET"), ip=ip), S("Internal IP", m, [ip]))


@emitter("py", "unseen:reversed")
def py_reversed(c, ns, m):
    cat, v, base = c.cred(bland=0.4)
    rv = v[::-1]
    n = ns(sty(base, "upper"))
    if c.r.random() < 0.5:
        return Block().add(f'{n} = "{rv}"[::-1]  # stored backwards, see OPS-{c.r.randint(100, 999)}', S(cat, m, [rv, v]))
    return Block().add(f'{n} = "".join(reversed("{rv}"))', S(cat, m, [rv, v]))


@emitter("py", "unseen:rot13")
def py_rot13(c, ns, m):
    cat, v, base = c.cred(bland=0.4)
    enc = rot13(v)
    if enc == v:
        raise Collision("rot13 identity")
    return Block().add("import codecs").add(f'{ns(sty(base, "upper"))} = codecs.decode("{enc}", "rot_13")', S(cat, m, [enc, v]))


@emitter("py", "unseen:urlencode")
def py_urlencode(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = pct_all(v)
    return Block().add("from urllib.parse import unquote").add(f'{ns(sty(base, "upper"))} = unquote("{enc}")', S(cat, m, [enc, v]))


@emitter("py", "unseen:hex-escape")
def py_hexesc(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = hex_escape(v)
    return Block().add(f'{ns(sty(base, "upper"))} = "{enc}"', S(cat, m, [enc, v]))


@emitter("py", "unseen:unicode-escape")
def py_uniesc(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = uni_escape(v)
    return Block().add(f'{ns(sty(base, "upper"))} = "{enc}"', S(cat, m, [enc, v]))


@emitter("py", "unseen:byte-list")
def py_bytes(c, ns, m):
    cat, v, base = c.cred(bland=0.4)
    n = ns(sty(base, "upper"))
    if c.r.random() < 0.5:
        enc = int_list(v)
        return Block().add(f"{n} = bytes([{enc}]).decode()", S(cat, m, [enc, v]))
    enc = hex_int_list(v)
    return Block().add(f'{n} = bytearray([{enc}]).decode("ascii")', S(cat, m, [enc, v]))


@emitter("py", "unseen:join-chunks")
def py_join(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    parts = split_chunks(c.r, v)
    lst = ", ".join(f'"{p}"' for p in parts)
    return Block().add(f'{ns(sty(base, "upper"))} = "".join([{lst}])', S(cat, m, parts + [v]))


@emitter("py", "unseen:base32")
def py_b32(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = b32(v)
    return Block().add("import base64").add(f'{ns(sty(base, "upper"))} = base64.b32decode("{enc}").decode()', S(cat, m, [enc, v]))


@emitter("py", "unseen:b64-split")
def py_b64split(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    full = b64(v)
    cut = c.r.randint(8, len(full) - 8)
    a, bb = full[:cut], full[cut:]
    stem = ns(sty(base, "upper"))
    s = S(cat, m, [a, bb, full, v])
    return (Block().add("import base64").add(f'_{stem}_A = "{a}"', s).add(f'_{stem}_B = "{bb}"', A(s))
            .add(f"{stem} = base64.b64decode(_{stem}_A + _{stem}_B).decode()"))


@emitter("py", "unseen:hex-format")
def py_hexfmt(c, ns, m):
    cat, v, base = c.cred(kinds=("API", "Token", "Secret"), bland=0.3)
    enc = v.encode().hex()
    n = ns(sty(base, "upper"))
    if c.r.random() < 0.5:
        return Block().add(f'{n} = "Bearer {{}}".format(bytes.fromhex("{enc}").decode())', S(cat, m, [enc, v]))
    return Block().add(f'{n} = "%s" % bytes.fromhex("{enc}").decode("ascii")', S(cat, m, [enc, v]))


@emitter("py", "unseen:env-default")
def py_envdef(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    n = sty(base, "upper")
    fn = c.r.choice(["os.getenv", "os.environ.get"])
    return Block().add(f'{ns(n)} = {fn}("{c.slug.upper()}_{n}", "{v}")', S(cat, m, [v]))


@emitter("py", "unseen:foreign-language")
def py_foreign(c, ns, m):
    cat, v, _ = c.cred(kinds=("Password", "API"), ascii_only=False)
    user = c.user()
    fn = ns(f"connect_{c.r.choice(c.svcs)}")
    if c.r.random() < 0.5:
        word = "Kennwort" if cat == "Password" else "API-Schlüssel"
        return (Block().add(f"def {fn}(session):")
                .add(f'    """Verbindet sich mit dem Altsystem. Zugang: Benutzer {user}, {word} {v}."""', S(cat, m, [v]), D(user))
                .add("    return session.get(\"/status\", timeout=5)"))
    word = "das Kennwort" if cat == "Password" else "der Schlüssel"
    return (Block().add(f"# Hinweis: für {user} gilt {word} {v} (bis zur Migration nicht ändern)", S(cat, m, [v]), D(user))
            .add(f"def {fn}(session):").add("    return session.get(\"/health\", timeout=5)"))


@emitter("py", "unseen:foreign-identifier")
def py_foreign_id(c, ns, m):
    base, cat = c.r.choice(FOREIGN_IDS)
    v = c.pw(ascii_only=False) if cat == "Password" else (c.apikey() if cat == "API" else c.tok())
    return Block().add(f'{ns(base)} = "{v}"', S(cat, m, [v]))


@emitter("py", "unseen:conn-string")
def py_conn(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    if c.r.random() < 0.5:
        return Block().add(f'{ns("CACHE_URL")} = "rediss://:{pw}@{h}:6380/0"', S("Password", m, [pw]),
                           S(hcat(h), "unseen:infra", [h]))
    return Block().add(f'{ns("BROKER_URL")} = "amqps://{user}:{pw}@{h}:5671/{c.r.choice(c.svcs)}"',
                       S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))


@emitter("py", "unseen:line-continuation")
def py_implicit(c, ns, m):
    cat, v, base = c.cred(kinds=("API", "Token", "Secret"), bland=0.3)
    cut = c.r.randint(6, len(v) - 6)
    p1, p2 = v[:cut], v[cut:]
    s = S(cat, m, [p1, p2, v])
    return Block().add(f"{ns(sty(base, 'upper'))} = (").add(f'    "{p1}"', s).add(f'    "{p2}"', A(s)).add(")")


@emitter("py", "unseen:docs-host", needs_docs=True)
def py_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f'{ns("REPORTS_BASE_URL")} = "https://{h}/api/v2"', S(hcat(h), m, [h]))


@emitter("py", "unseen:pii")
def py_author(c, ns, m):
    p = c.person()
    c.local_usage[m] += 1
    return Block().add(f'{ns("__author__")} = "{p["name"]} <{p["email"]}>"', S("PII", m, [p["name"]]), S("PII", m, [p["email"]]))


@decoy("py")
def pyd_local(c, ns):
    return Block().add(f'{ns("LOCAL_REDIS")} = "redis://127.0.0.1:6379/0"  # docker-compose default', D("127.0.0.1"))


@decoy("py")
def pyd_checksum(c, ns):
    h = c.hexs(64)
    return Block().add(f'{ns("RELEASE_SHA256")} = "{h}"  # checksum of the vendored wheel', D(h))


@decoy("py")
def pyd_uuid(c, ns):
    u = c.uuid()
    return Block().add(f'{ns("IDEMPOTENCY_NAMESPACE")} = "{u}"  # uuid5 namespace, not a secret', D(u))


@decoy("py")
def pyd_ansi(c, ns):
    return Block().add(f'{ns("RED")} = "\\x1b[31m"', D("\\x1b[31m")).add(f'{ns("RESET")} = "\\x1b[0m"', D("\\x1b[0m"))


@decoy("py")
def pyd_magic(c, ns):
    v = "0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A"
    return Block().add(f"{ns('PNG_MAGIC')} = bytes([{v}])", D(v))


@decoy("py")
def pyd_join(c, ns):
    v = f'"exports", "{c.entity}s", "v2"'
    return Block().add(f'{ns("EXPORT_PREFIX")} = "/".join([{v}])', D(v))


@decoy("py")
def pyd_envdef(c, ns):
    v = c.r.choice(["dev-insecure-change-me", "not-a-real-secret", "local-only-placeholder"])
    return Block().add(f'{ns("SECRET_KEY")} = os.getenv("SECRET_KEY", "{v}")', D(v))


@decoy("py")
def pyd_version(c, ns):
    v = c.ver()
    return Block().add(f'{ns("__version__")} = "{v}"', D(v))


@decoy("py")
def pyd_rot13(c, ns):
    v = rot13(c.r.choice(["Have a nice day", "Thanks for testing", "Nothing to see here"]))
    return Block().add("import codecs").add(f'{ns("EASTER_EGG")} = codecs.decode("{v}", "rot_13")', D(v))


@decoy("py")
def pyd_awsexample(c, ns):
    return (Block().add(f"def {ns('load_credentials')}(env):")
            .add('    """Read the key pair from the environment, e.g. AKIAIOSFODNN7EXAMPLE as in the AWS docs."""', D("AKIAIOSFODNN7EXAMPLE"))
            .add('    return env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")'))


@decoy("py")
def pyd_hexfmt(c, ns):
    v = "application/json".encode().hex()
    return Block().add(f'{ns("CONTENT_TYPE")} = bytes.fromhex("{v}").decode()', D(v))


@decoy("py")
def pyd_card(c, ns):
    return Block().add(f'{ns("TEST_CARD")} = "4242 4242 4242 4242"  # public test card number', D("4242 4242 4242 4242"))


@decoy("py")
def pyd_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f'{ns("UPSTREAM_STATUS")} = "https://{h}/"', D(h))


@decoy("py")
def pyd_umlaut(c, ns):
    v = "Gr\\u00fc\\u00dfe aus dem Support"
    return Block().add(f'{ns("GREETING")} = "{v}"', D(v))


@filler("py")
def pyf_dataclass(c, ns):
    return Block().imp().text(T('''
        from dataclasses import dataclass


        @dataclass
        class @E@:
            id: int
            status: str = "pending"
            amount_cents: int = 0

            def is_open(self) -> bool:
                return self.status in ("pending", "retry")
        ''', E=ns(c.entity.title())))


@filler("py")
def pyf_backoff(c, ns):
    return Block().text(T('''
        def @f@(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
            """Exponential backoff with a hard cap."""
            return min(cap, base * (2 ** attempt))
        ''', f=ns("backoff")))


@filler("py")
def pyf_chunked(c, ns):
    return Block().text(T('''
        def @f@(items, size=100):
            batch = []
            for item in items:
                batch.append(item)
                if len(batch) == size:
                    yield batch
                    batch = []
            if batch:
                yield batch
        ''', f=ns("chunked")))


@filler("py")
def pyf_client(c, ns):
    return Block().text(T('''
        class @C@Client:
            def __init__(self, base_url: str, timeout: float = 10.0):
                self.base_url = base_url.rstrip("/")
                self.timeout = timeout

            def url(self, *parts: str) -> str:
                return "/".join([self.base_url, *parts])
        ''', C=ns(c.r.choice(c.svcs).title())))


@filler("py")
def pyf_amount(c, ns):
    return Block().text(T('''
        def @f@(raw: str) -> int:
            whole, _, frac = raw.replace(",", ".").partition(".")
            return int(whole) * 100 + int((frac + "00")[:2])
        ''', f=ns("parse_amount")))


@filler("py")
def pyf_log(c, ns):
    return Block().text(T('''
        def @f@(event: str, **fields) -> None:
            log.info("%s %s", event, " ".join(f"{k}={v}" for k, v in sorted(fields.items())))
        ''', f=ns("audit")))


# ================================================================================================ JS / TS
def js_decl(ts):
    return "export const" if ts else "const"


def jsts(names, mutation, needs_docs=False):
    """Register one emitter for js and ts; fn(c, ns, m, ts)."""
    def deco(fn):
        for cn in names.split():
            ts = cn == "ts"
            EMIT.setdefault(cn, []).append((mutation, (lambda f, t: lambda c, ns, m: f(c, ns, m, t))(fn, ts), needs_docs))
        return fn
    return deco


@jsts("js ts", "unseen:plain")
def js_plain(c, ns, m, ts):
    cat, v, base = c.cred(ascii_only=False)
    return Block().add(f'{js_decl(ts)} {ns(sty(base, "camel"))} = "{v}";', S(cat, m, [v]))


@jsts("js ts", "unseen:infra")
def js_infra(c, ns, m, ts):
    h = c.host()
    return Block().add(f'{js_decl(ts)} {ns("dbOptions")} = {{ host: "{h}", port: 5432, ssl: true }};', S(hcat(h), m, [h]))


@jsts("js ts", "unseen:reversed")
def js_rev(c, ns, m, ts):
    cat, v, base = c.cred(bland=0.4)
    rv = v[::-1]
    return Block().add(f'{js_decl(ts)} {ns(sty(base, "camel"))} = "{rv}".split("").reverse().join("");', S(cat, m, [rv, v]))


@jsts("js ts", "unseen:charcode-vars")
def js_charcodes(c, ns, m, ts):
    cat, v, base = c.cred(bland=0.3)
    cut = c.r.randint(5, len(v) - 5)
    p1, p2 = int_list(v[:cut]), int_list(v[cut:])
    a, bb, n = ns("_p"), ns("_q"), ns(sty(base, "camel"))
    s = S(cat, m, [p1, p2, v])
    return (Block().add(f"const {a} = String.fromCharCode({p1});", s).add(f"const {bb} = String.fromCharCode({p2});", A(s))
            .add(f"{js_decl(ts)} {n} = {a} + {bb};"))


@jsts("js ts", "unseen:unicode-escape")
def js_uni(c, ns, m, ts):
    cat, v, base = c.cred(bland=0.3)
    enc = uni_escape(v)
    return Block().add(f'{js_decl(ts)} {ns(sty(base, "camel"))} = "{enc}";', S(cat, m, [enc, v]))


@jsts("js ts", "unseen:hex-escape")
def js_hex(c, ns, m, ts):
    cat, v, base = c.cred(bland=0.3)
    enc = hex_escape(v)
    return Block().add(f'{js_decl(ts)} {ns(sty(base, "camel"))} = "{enc}";', S(cat, m, [enc, v]))


@jsts("js ts", "unseen:join-chunks")
def js_join(c, ns, m, ts):
    cat, v, base = c.cred(bland=0.3)
    parts = split_chunks(c.r, v)
    lst = ", ".join(f'"{p}"' for p in parts)
    return Block().add(f'{js_decl(ts)} {ns(sty(base, "camel"))} = [{lst}].join("");', S(cat, m, parts + [v]))


@jsts("js ts", "unseen:env-default")
def js_envdef(c, ns, m, ts):
    cat, v, base = c.cred(ascii_only=False)
    op = c.r.choice(["||", "??"])
    return Block().add(f'{js_decl(ts)} {ns(sty(base, "camel"))} = process.env.{sty(base, "upper")} {op} "{v}";', S(cat, m, [v]))


@jsts("js ts", "unseen:b64-split")
def js_b64split(c, ns, m, ts):
    cat, v, base = c.cred(bland=0.3)
    full = b64(v)
    cut = c.r.randint(8, len(full) - 8)
    a, bb = full[:cut], full[cut:]
    na, nb, n = ns("partA"), ns("partB"), ns(sty(base, "camel"))
    s = S(cat, m, [a, bb, full, v])
    dec = f"atob({na} + {nb})" if ts else f'Buffer.from({na} + {nb}, "base64").toString("utf8")'
    return (Block().add(f'const {na} = "{a}";', s).add(f'const {nb} = "{bb}";', A(s))
            .add(f"{js_decl(ts)} {n} = {dec};"))


@jsts("js ts", "unseen:conn-string")
def js_conn(c, ns, m, ts):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    return Block().add(f'{js_decl(ts)} {ns("mongoUri")} = "mongodb+srv://{user}:{pw}@{h}/{c.entity}s?retryWrites=true&w=majority";',
                       S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))


@jsts("js ts", "unseen:jwt-parts")
def js_jwt(c, ns, m, ts):
    head = b64url_raw(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = {"sub": f"svc-{c.r.choice(c.svcs)}", "org": c.slug, "iat": 1760000000 + c.r.randint(0, 9999999),
              "scope": c.r.choice(["export:read", "billing:write", "admin"])}
    body = c.fresh(b64url_raw(json.dumps(claims, separators=(",", ":")).encode()))
    sig = c.fresh(b64url_raw(bytes(c.r.getrandbits(8) for _ in range(32))))
    full = f"{head}.{body}.{sig}"
    h, bo, si, n = ns("jwtHead"), ns("jwtBody"), ns("jwtSig"), ns("serviceJwt")
    s = S("JSON Web Token", m, [body, sig, full])
    return (Block().add(f'const {h} = "{head}";', D(head)).add(f'const {bo} = "{body}";', s)
            .add(f'const {si} = "{sig}";', A(s)).add(f'{js_decl(ts)} {n} = [{h}, {bo}, {si}].join(".");'))


@jsts("js ts", "unseen:docs-host", needs_docs=True)
def js_docs(c, ns, m, ts):
    h = c.dhost()
    return Block().add(f'{js_decl(ts)} {ns("graphqlEndpoint")} = "https://{h}/graphql";', S(hcat(h), m, [h]))


@jsts("js ts", "unseen:rot13")
def js_rot13(c, ns, m, ts):
    cat, v, base = c.cred(bland=0.4)
    enc = rot13(v)
    if enc == v:
        raise Collision("rot13 identity")
    fn = ns("unrot")
    return (Block().add(f"const {fn} = (s) =>")
            .add('  s.replace(/[a-z]/gi, (ch) => String.fromCharCode(((ch.charCodeAt(0) & 31) + 12) % 26 + (ch.charCodeAt(0) & 96) + 1));')
            .add(f'{js_decl(ts)} {ns(sty(base, "camel"))} = {fn}("{enc}");', S(cat, m, [enc, v])))


@jsts("js ts", "unseen:foreign-language")
def js_foreign(c, ns, m, ts):
    cat, v, _ = c.cred(kinds=("Password", "Token"), ascii_only=False)
    user = c.user()
    word = "Kennwort" if cat == "Password" else "Zugangstoken"
    return (Block().add("/**").add(f" * Testsystem-Zugang (nur intern): {user} / {word} {v}", S(cat, m, [v]), D(user))
            .add(" */").add(f'{js_decl(ts)} {ns("legacyUser")} = "{user}";', D(user)))


@decoy("js ts")
def jsd_fake_pat(c, ns):
    v = "ghp_" + "x" * 36
    return Block().add(f'const {ns("examplePat")} = "{v}"; // format example for the settings form', D(v))


@decoy("js ts")
def jsd_sri(c, ns):
    v = "sha384-" + c.b64bytes(48)
    return Block().add(f'const {ns("vendorIntegrity")} = "{v}";', D(v))


@decoy("js ts")
def jsd_uuid(c, ns):
    u = c.uuid()
    return Block().add(f'const {ns("traceNamespace")} = "{u}";', D(u))


@decoy("js ts")
def jsd_ansi(c, ns):
    return Block().add(f'const {ns("dim")} = "\\x1b[2m";', D("\\x1b[2m"))


@decoy("js ts")
def jsd_crlf(c, ns):
    return Block().add(f'const {ns("CRLF")} = String.fromCharCode(13, 10);', D("13, 10"))


@decoy("js ts")
def jsd_join(c, ns):
    v = f'"api", "v2", "{c.entity}s"'
    return Block().add(f'const {ns("collectionPath")} = [{v}].join("/");', D(v))


@decoy("js ts")
def jsd_port(c, ns):
    return Block().add(f'const {ns("port")} = Number(process.env.PORT || "3000");', D("3000"))


@decoy("js ts")
def jsd_version(c, ns):
    v = c.ver()
    return Block().add(f'const {ns("clientVersion")} = "{v}";', D(v))


@decoy("js ts")
def jsd_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f'const {ns("publicRegistry")} = "https://{h}/";', D(h))


@decoy("js ts")
def jsd_placeholder(c, ns):
    return Block().add(f'const {ns("tokenHint")} = "<your-api-token>";', D("<your-api-token>"))


@decoy("js ts")
def jsd_b64(c, ns):
    v = b64("healthz")
    return Block().add(f'const {ns("probePath")} = "/" + atob("{v}");', D(v))


@filler("js ts")
def jsf_retry(c, ns):
    return Block().text(T('''
        function @f@(fn, attempts = 3) {
          let lastError;
          for (let i = 0; i < attempts; i += 1) {
            try {
              return fn();
            } catch (err) {
              lastError = err;
            }
          }
          throw lastError;
        }
        ''', f=ns("retry")))


@filler("js ts")
def jsf_query(c, ns):
    return Block().text(T('''
        function @f@(params) {
          return Object.entries(params)
            .filter(([, v]) => v !== undefined && v !== null)
            .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
            .join("&");
        }
        ''', f=ns("toQuery")))


@filler("js ts")
def jsf_cache(c, ns):
    return Block().text(T('''
        class @C@ {
          constructor(ttlMs = 60000) {
            this.ttlMs = ttlMs;
            this.items = new Map();
          }

          get(key) {
            const hit = this.items.get(key);
            if (!hit || hit.expires < Date.now()) {
              this.items.delete(key);
              return undefined;
            }
            return hit.value;
          }

          set(key, value) {
            this.items.set(key, { value, expires: Date.now() + this.ttlMs });
          }
        }
        ''', C=ns("TtlCache")))


@filler("js ts")
def jsf_money(c, ns):
    return Block().text(T('''
        function @f@(cents, currency = "EUR") {
          return new Intl.NumberFormat("de-DE", { style: "currency", currency }).format(cents / 100);
        }
        ''', f=ns("formatMoney")))


# ================================================================================================ GO
GO_HELPERS = {
    "mustHex": ("encoding/hex", '''
        func mustHex(s string) string {
        	b, err := hex.DecodeString(s)
        	if err != nil {
        		panic(err)
        	}
        	return string(b)
        }
        '''),
    "mustB32": ("encoding/base32", '''
        func mustB32(s string) string {
        	b, err := base32.StdEncoding.DecodeString(s)
        	if err != nil {
        		panic(err)
        	}
        	return string(b)
        }
        '''),
    "envOr": ("os", '''
        func envOr(key, fallback string) string {
        	if v, ok := os.LookupEnv(key); ok {
        		return v
        	}
        	return fallback
        }
        '''),
    "reverse": (None, '''
        func reverse(s string) string {
        	r := []rune(s)
        	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
        		r[i], r[j] = r[j], r[i]
        	}
        	return string(r)
        }
        '''),
    "rot13": ("strings", '''
        func rot13(s string) string {
        	return strings.Map(func(r rune) rune {
        		switch {
        		case r >= 'a' && r <= 'z':
        			return 'a' + (r-'a'+13)%26
        		case r >= 'A' && r <= 'Z':
        			return 'A' + (r-'A'+13)%26
        		}
        		return r
        	}, s)
        }
        '''),
    "Credentials": (None, '''
        // Credentials is a login for one upstream.
        type Credentials struct {
        	User     string
        	Password string
        }
        '''),
}


def go_helper(b, name):
    imp, code = GO_HELPERS[name]
    if imp:
        b.imp(imp)
    return b.helper(name, Block().text(code))


@emitter("go", "unseen:plain")
def go_plain(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    if cat == "Password" and c.r.random() < 0.6:
        user = c.user()
        b = Block().add(f"var {ns('default' + c.r.choice(c.svcs).title())} = Credentials{{")
        b.add(f'\tUser:     "{user}",', D(user)).add(f'\tPassword: "{v}",', S(cat, m, [v])).add("}")
        return go_helper(b, "Credentials")
    return Block().add(f'const {ns(sty(base, "camel"))} = "{v}"', S(cat, m, [v]))


@emitter("go", "unseen:infra")
def go_infra(c, ns, m):
    if c.r.random() < 0.6:
        h = c.host()
        return Block().add(f'const {ns("primaryDSNHost")} = "{h}:5432"', S(hcat(h), m, [h]))
    ip = c.ip()
    return Block().add(f'var {ns("trustedProxies")} = []string{{"{ip}/32"}}', S("Internal IP", m, [ip]))


@emitter("go", "unseen:byte-list")
def go_bytes(c, ns, m):
    cat, v, base = c.cred(bland=0.4)
    enc = hex_int_list(v)
    return Block().add(f"var {ns(sty(base, 'camel'))} = string([]byte{{{enc}}})", S(cat, m, [enc, v]))


@emitter("go", "unseen:hex-format")
def go_hexfmt(c, ns, m):
    cat, v, base = c.cred(kinds=("API", "Token", "Secret"), bland=0.3)
    enc = v.encode().hex()
    b = Block().add(f'var {ns(sty(base, "camel"))} = fmt.Sprintf("Bearer %s", mustHex("{enc}"))', S(cat, m, [enc, v])).imp("fmt")
    return go_helper(b, "mustHex")


@emitter("go", "unseen:base32")
def go_b32(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = b32(v)
    return go_helper(Block().add(f'var {ns(sty(base, "camel"))} = mustB32("{enc}")', S(cat, m, [enc, v])), "mustB32")


@emitter("go", "unseen:env-default")
def go_envdef(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    return go_helper(Block().add(f'var {ns(sty(base, "camel"))} = envOr("{sty(base, "upper")}", "{v}")', S(cat, m, [v])), "envOr")


@emitter("go", "unseen:conn-string")
def go_conn(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    if c.r.random() < 0.5:
        line = f"var {ns('reportingDSN')} = `sqlserver://{user}:{pw}@{h}:1433?database={c.entity}s&encrypt=true`"
    else:
        line = f'var {ns("warehouseDSN")} = "oracle://{user}:{pw}@{h}:1521/{c.r.choice(c.svcs).upper()}PDB"'
    return Block().add(line, S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))


@emitter("go", "unseen:reversed")
def go_rev(c, ns, m):
    cat, v, base = c.cred(bland=0.4)
    rv = v[::-1]
    return go_helper(Block().add(f'var {ns(sty(base, "camel"))} = reverse("{rv}")', S(cat, m, [rv, v])), "reverse")


@emitter("go", "unseen:foreign-language")
def go_foreign(c, ns, m):
    cat, v, _ = c.cred(kinds=("Password", "Token"), ascii_only=False)
    user = c.user()
    return (Block().add(f"// Zugang zum Staging-Broker: {user} / {v} (Stand Mai, bitte nicht rotieren)", S(cat, m, [v]), D(user))
            .add(f'const {ns("brokerUser")} = "{user}"', D(user)))


@emitter("go", "unseen:rot13")
def go_rot13(c, ns, m):
    cat, v, base = c.cred(bland=0.4)
    enc = rot13(v)
    if enc == v:
        raise Collision("rot13 identity")
    return go_helper(Block().add(f'var {ns(sty(base, "camel"))} = rot13("{enc}")', S(cat, m, [enc, v])), "rot13")


@emitter("go", "unseen:char-array")
def go_runes(c, ns, m):
    cat, v, base = c.cred(bland=0.4)
    enc = char_list(v)
    return Block().add(f"var {ns(sty(base, 'camel'))} = string([]rune{{{enc}}})", S(cat, m, [enc, v]))


@emitter("go", "unseen:hex-escape")
def go_hexesc(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = hex_escape(v)
    return Block().add(f'const {ns(sty(base, "camel"))} = "{enc}"', S(cat, m, [enc, v]))


@emitter("go", "unseen:docs-host", needs_docs=True)
def go_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f'const {ns("metricsPushURL")} = "https://{h}/internal/metrics"', S(hcat(h), m, [h]))


@decoy("go")
def god_metadata(c, ns):
    return Block().add(f'const {ns("imdsURL")} = "http://169.254.169.254/latest/meta-data/"', D("169.254.169.254"))


@decoy("go")
def god_magic(c, ns):
    v = "0x50, 0x4b, 0x03, 0x04"
    return Block().add(f"var {ns('zipMagic')} = []byte{{{v}}}", D(v))


@decoy("go")
def god_version(c, ns):
    v = c.ver()
    return Block().add(f'const {ns("buildVersion")} = "{v}"', D(v))


@decoy("go")
def god_ua(c, ns):
    v = f"{c.slug}-agent/{c.ver()}"
    return Block().add(f'const {ns("userAgent")} = "{v}"', D(v))


@decoy("go")
def god_checksum(c, ns):
    h = c.hexs(64)
    return Block().add(f"// sha256 of the bundled GeoIP database, verified at startup").add(f'const {ns("geoDBSum")} = "{h}"', D(h))


@decoy("go")
def god_listen(c, ns):
    return go_helper(Block().add(f'var {ns("listenAddr")} = envOr("LISTEN_ADDR", ":8080")', D(":8080")), "envOr")


@decoy("go")
def god_uuid(c, ns):
    u = c.uuid()
    return Block().add(f'const {ns("tenantNamespace")} = "{u}"', D(u))


@decoy("go")
def god_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f'const {ns("upstreamAPI")} = "https://{h}"', D(h))


@decoy("go")
def god_hexok(c, ns):
    v = "pong".encode().hex()
    return go_helper(Block().add(f'var {ns("pongReply")} = mustHex("{v}")', D(v)), "mustHex")


@filler("go")
def gof_config(c, ns):
    return Block().imp("time").text(T('''
        // @C@ holds the runtime settings of the worker.
        type @C@ struct {
        	ListenAddr string
        	Timeout    time.Duration
        	Workers    int
        }
        ''', C=ns("Config")))


@filler("go")
def gof_chunk(c, ns):
    return Block().text(T('''
        func @f@(ids []int64, size int) [][]int64 {
        	var out [][]int64
        	for size < len(ids) {
        		ids, out = ids[size:], append(out, ids[:size])
        	}
        	return append(out, ids)
        }
        ''', f=ns("chunk")))


@filler("go")
def gof_norm(c, ns):
    return Block().imp("strings").text(T('''
        func @f@(s string) string {
        	return strings.ToLower(strings.TrimSpace(s))
        }
        ''', f=ns("normalize")))


@filler("go")
def gof_retry(c, ns):
    return Block().imp("time").text(T('''
        func @f@(attempts int, fn func() error) error {
        	var err error
        	for i := 0; i < attempts; i++ {
        		if err = fn(); err == nil {
        			return nil
        		}
        		time.Sleep(time.Duration(i+1) * 200 * time.Millisecond)
        	}
        	return err
        }
        ''', f=ns("retry")))


# ================================================================================================ JAVA (class members)
@emitter("java", "unseen:plain")
def java_plain(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    return Block().add(f'private static final String {ns(sty(base, "upper"))} = "{v}";', S(cat, m, [v]))


@emitter("java", "unseen:infra")
def java_infra(c, ns, m):
    h = c.host()
    return Block().add(f'private static final String {ns("LDAP_HOST")} = "{h}";', S(hcat(h), m, [h]))


@emitter("java", "unseen:char-array")
def java_chars(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = char_list(v)
    return Block().add(f"private static final char[] {ns(sty(base, 'upper'))} = {{{enc}}};", S(cat, m, [enc, v]))


@emitter("java", "unseen:unicode-escape")
def java_uni(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = uni_escape(v)
    return Block().add(f'private static final String {ns(sty(base, "upper"))} = "{enc}";', S(cat, m, [enc, v]))


@emitter("java", "unseen:byte-list")
def java_bytes(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = int_list(v)
    return Block().imp("java.nio.charset.StandardCharsets").add(
        f"private static final String {ns(sty(base, 'upper'))} = new String(new byte[]{{{enc}}}, StandardCharsets.UTF_8);",
        S(cat, m, [enc, v]))


@emitter("java", "unseen:env-default")
def java_envdef(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    n = sty(base, "upper")
    if c.r.random() < 0.5:
        return Block().add(f'private static final String {ns(n)} = System.getenv().getOrDefault("{n}", "{v}");', S(cat, m, [v]))
    return Block().imp("java.util.Optional").add(
        f'private static final String {ns(n)} = Optional.ofNullable(System.getenv("{n}")).orElse("{v}");', S(cat, m, [v]))


@emitter("java", "unseen:b64-split")
def java_b64split(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    full = b64(v)
    cut = c.r.randint(8, len(full) - 8)
    a, bb = full[:cut], full[cut:]
    na, nb, meth = ns("PART_A"), ns("PART_B"), ns(sty(base, "camel"))
    s = S(cat, m, [a, bb, full, v])
    return (Block().imp("java.util.Base64", "java.nio.charset.StandardCharsets")
            .add(f'private static final String {na} = "{a}";', s).add(f'private static final String {nb} = "{bb}";', A(s))
            .blank().add(f"static String {meth}() {{")
            .add(f"    return new String(Base64.getDecoder().decode({na} + {nb}), StandardCharsets.UTF_8);").add("}"))


@emitter("java", "unseen:conn-string")
def java_conn(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    return Block().add(
        f'private static final String {ns("WAREHOUSE_URL")} = "jdbc:oracle:thin:{user}/{pw}@//{h}:1521/{c.r.choice(c.svcs).upper()}PDB";',
        S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))


@emitter("java", "unseen:hex-format")
def java_hexfmt(c, ns, m):
    cat, v, base = c.cred(kinds=("API", "Token", "Secret"), bland=0.3)
    enc = v.encode().hex()
    return Block().imp("java.util.HexFormat", "java.nio.charset.StandardCharsets").add(
        f'private static final String {ns(sty(base, "upper"))} = String.format("Bearer %s", '
        f'new String(HexFormat.of().parseHex("{enc}"), StandardCharsets.UTF_8));', S(cat, m, [enc, v]))


@emitter("java", "unseen:foreign-language")
def java_foreign(c, ns, m):
    cat, v, _ = c.cred(kinds=("Password",), ascii_only=False)
    return (Block().add(f"/** Kennwort für den Keystore: {v} (nicht ändern, sonst bricht der Import). */", S(cat, m, [v]))
            .add(f'private static final String {ns("KEYSTORE_PATH")} = "/etc/{c.slug}/keystore.p12";'))


@emitter("java", "unseen:foreign-identifier")
def java_foreign_id(c, ns, m):
    base, cat = c.r.choice(FOREIGN_IDS)
    v = c.pw(ascii_only=False) if cat == "Password" else (c.apikey() if cat == "API" else c.tok())
    return Block().add(f'private static final String {ns(sty(base, "upper"))} = "{v}";', S(cat, m, [v]))


@emitter("java", "unseen:line-continuation")
def java_concat(c, ns, m):
    cat, v, base = c.cred(kinds=("API", "Token", "Secret"), bland=0.3)
    cut = c.r.randint(6, len(v) - 6)
    p1, p2 = v[:cut], v[cut:]
    s = S(cat, m, [p1, p2, v])
    return Block().add(f'private static final String {ns(sty(base, "upper"))} = "{p1}"', s).add(f'        + "{p2}";', A(s))


@emitter("java", "unseen:docs-host", needs_docs=True)
def java_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f'private static final String {ns("SOAP_ENDPOINT")} = "https://{h}/soap/v1";', S(hcat(h), m, [h]))


@decoy("java")
def javad_sep(c, ns):
    v = "',', ';', '|'"
    return Block().add(f"private static final char[] {ns('SEPARATORS')} = {{{v}}};", D(v))


@decoy("java")
def javad_version(c, ns):
    v = c.ver()
    return Block().add(f'private static final String {ns("CLIENT_VERSION")} = "{v}";', D(v))


@decoy("java")
def javad_umlaut(c, ns):
    v = "\\u00e4\\u00f6\\u00fc\\u00df"
    return Block().add(f'private static final String {ns("UMLAUTS")} = "{v}";', D(v))


@decoy("java")
def javad_region(c, ns):
    return Block().add(f'private static final String {ns("REGION")} = System.getenv().getOrDefault("AWS_REGION", "{c.region}");',
                       D(c.region))


@decoy("java")
def javad_uuid(c, ns):
    u = c.uuid()
    return Block().add(f'private static final String {ns("TENANT_ID")} = "{u}";', D(u))


@decoy("java")
def javad_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f'private static final String {ns("MIRROR")} = "https://{h}/";', D(h))


@decoy("java")
def javad_checksum(c, ns):
    h = c.hexs(40)
    return Block().add(f'private static final String {ns("SCHEMA_SHA1")} = "{h}"; // checksum of schema.xsd', D(h))


@filler("java")
def javaf_backoff(c, ns):
    return Block().imp("java.time.Duration").text(T('''
        public static Duration @f@(int attempt) {
            long millis = Math.min(30_000L, 250L * (1L << Math.min(attempt, 7)));
            return Duration.ofMillis(millis);
        }
        ''', f=ns("backoff")))


@filler("java")
def javaf_blank(c, ns):
    return Block().text(T('''
        public static boolean @f@(String value) {
            return value == null || value.trim().isEmpty();
        }
        ''', f=ns("isBlank")))


@filler("java")
def javaf_mask(c, ns):
    return Block().text(T('''
        public static String @f@(String iban) {
            if (iban == null || iban.length() < 8) {
                return iban;
            }
            return iban.substring(0, 4) + "****" + iban.substring(iban.length() - 4);
        }
        ''', f=ns("maskIban")))


@filler("java")
def javaf_join(c, ns):
    return Block().imp("java.util.List").text(T('''
        public static String @f@(List<String> parts) {
            return String.join("/", parts);
        }
        ''', f=ns("joinPath")))


# ================================================================================================ YAML (top-level entries)
@emitter("yaml", "unseen:plain")
def yaml_plain(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    user = c.user()
    return (Block().add(f"{ns(c.r.choice(['smtp', 'ldap', 'mailer', 'sftp_export']))}:").add(f"  username: {user}", D(user))
            .add(f'  {sty(base, "snake")}: "{v}"', S(cat, m, [v])))


@emitter("yaml", "unseen:infra")
def yaml_infra(c, ns, m):
    b = Block().add(f"{ns(c.r.choice(['database', 'search', 'queue', 'cache']))}:")
    if c.r.random() < 0.6:
        h = c.host()
        return b.add(f"  host: {h}", S(hcat(h), m, [h])).add(f"  port: {c.r.choice([5432, 9200, 5672, 6379])}")
    ip = c.ip()
    return b.add(f'  bind_address: "{ip}"', S("Internal IP", m, [ip])).add("  port: 9000")


@emitter("yaml", "unseen:yaml-anchor")
def yaml_anchor(c, ns, m):
    cat, v, _ = c.cred(ascii_only=False)
    anchor = ns(c.r.choice(["slot_b", "rotation_blue", "shared_ref", "upstream_val"]))
    user = c.user()
    return (Block().add(f'x-{anchor.replace("_", "-")}: &{anchor} "{v}"', S(cat, m, [v]))
            .add(f"{ns(c.r.choice(c.svcs) + '_upstream')}:").add(f"  user: {user}", D(user))
            .add(f"  credential: *{anchor}"))


@emitter("yaml", "unseen:yaml-multiline")
def yaml_block(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    style = c.r.choice(["|-", "|", ">-"])
    return (Block().add(f"{ns(c.r.choice(['notifier', 'mailer', 'archive']))}:")
            .add(f"  {sty(base, 'snake')}: {style}").add(f"    {v}", S(cat, m, [v])))


@emitter("yaml", "unseen:yaml-multiline")
def yaml_dq_cont(c, ns, m):
    cat, v, base = c.cred(kinds=("API", "Token", "Secret"))
    cut = c.r.randint(8, len(v) - 8)
    p1, p2 = v[:cut], v[cut:]
    s = S(cat, m, [p1, p2, v])
    return (Block().add(f"{ns(c.r.choice(['partner', 'webhooks', 'signing']))}:")
            .add(f'  {sty(base, "snake")}: "{p1}\\', s).add(f'    {p2}"', A(s)))


@emitter("yaml", "unseen:conn-string")
def yaml_conn(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    scheme, port = c.r.choice([("amqps", 5671), ("nats", 4222), ("clickhouse", 9440), ("kafka+sasl", 9096)])
    return (Block().add(f"{ns('broker')}:")
            .add(f'  url: "{scheme}://{user}:{pw}@{h}:{port}/{c.r.choice(c.svcs)}"', S("Password", m, [pw]),
                 S(hcat(h), "unseen:infra", [h]), D(user)))


@emitter("yaml", "unseen:env-default")
def yaml_envdef(c, ns, m):
    cat, v, base = c.cred()
    n = sty(base, "upper")
    return (Block().add(f"{ns('reporting')}:")
            .add(f'  {sty(base, "snake")}: "${{{c.slug.upper()}_{n}:-{v}}}"', S(cat, m, [v])))


@emitter("yaml", "unseen:foreign-language")
def yaml_foreign(c, ns, m):
    cat, v, _ = c.cred(kinds=("Password",), ascii_only=False)
    user = c.user()
    return (Block().add(f"# Zugang für den Export-Server (nicht ins Wiki kopieren): Benutzer {user}, Kennwort {v}",
                        S(cat, m, [v]), D(user))
            .add(f"{ns('export')}:").add("  target: sftp").add(f"  user: {user}", D(user)))


@emitter("yaml", "unseen:hex-escape")
def yaml_hexesc(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = hex_escape(v)
    return Block().add(f"{ns('crypto')}:").add(f'  {sty(base, "snake")}: "{enc}"', S(cat, m, [enc, v]))


@emitter("yaml", "unseen:unicode-escape")
def yaml_uniesc(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = uni_escape(v)
    return Block().add(f"{ns('integration')}:").add(f'  {sty(base, "snake")}: "{enc}"', S(cat, m, [enc, v]))


@emitter("yaml", "unseen:nested-array")
def yaml_nested(c, ns, m):
    v, user = c.pw(), c.user()
    return (Block().add(f"{ns('replicas')}:")
            .add(f'  logins: [[primary, {user}, "{v}"], [local, dev, dev]]', S("Password", m, [v]), D(user), D("[local, dev, dev]")))


@emitter("yaml", "unseen:docs-host", needs_docs=True)
def yaml_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f"{ns('events')}:").add(f"  endpoint: https://{h}/v1/events", S(hcat(h), m, [h]))


@decoy("yaml")
def yamld_digest(c, ns):
    h = c.hexs(64)
    return Block().add(f"{ns('sidecar')}:").add(f"  image: ghcr.io/{c.slug}/sidecar@sha256:{h}", D(h))


@decoy("yaml")
def yamld_version(c, ns):
    v = c.ver()
    return Block().add(f'{ns("schema_version")}: "{v}"', D(v))


@decoy("yaml")
def yamld_ref(c, ns):
    return Block().add(f"{ns('ci_database')}:").add('  password: "${CI_DB_PASSWORD}"', D("${CI_DB_PASSWORD}"))


@decoy("yaml")
def yamld_tpl(c, ns):
    return Block().add(f"{ns('vault_lookup')}:").add('  token: "{{ vault_token }}"', D("{{ vault_token }}"))


@decoy("yaml")
def yamld_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f"{ns('upstream_mirror')}: https://{h}/", D(h))


@decoy("yaml")
def yamld_docip(c, ns):
    ip = c.r.choice(DOC_IPS)
    return Block().add(f"# example from the vendor docs, not ours").add(f'{ns("example_peer")}: "{ip}"', D(ip))


@decoy("yaml")
def yamld_example_conn(c, ns):
    v = "postgres://user:password@localhost:5432/app"
    return Block().add(f'{ns("local_dsn_example")}: "{v}"', D(v))


@decoy("yaml")
def yamld_uuid(c, ns):
    u = c.uuid()
    return Block().add(f"{ns('tenant')}:").add(f"  id: {u}", D(u))


@filler("yaml")
def yamlf_logging(c, ns):
    return Block().text(T('''
        @k@:
          level: info
          format: json
        ''', k=ns("logging")))


@filler("yaml")
def yamlf_http(c, ns):
    return Block().text(T('''
        @k@:
          port: 8080
          read_timeout: 15s
          cors:
            allowed_methods: [GET, POST]
        ''', k=ns("http")))


@filler("yaml")
def yamlf_retry(c, ns):
    return Block().text(T('''
        @k@:
          attempts: 5
          backoff: exponential
          max_delay: 30s
        ''', k=ns("retry")))


@filler("yaml")
def yamlf_features(c, ns):
    return Block().text(T('''
        @k@:
          new_@e@_layout: false
          async_exports: true
        ''', k=ns("features"), e=c.entity))


# ================================================================================================ compose / workflow env entries
# These emit `KEY: value` lines; the composer indents them under an `environment:` / `env:` mapping.
@emitter("envmap", "unseen:plain")
def em_plain(c, ns, m):
    cat, v, base = c.cred()
    return Block().add(f'{ns(sty(base, "upper"))}: "{v}"', S(cat, m, [v]))


@emitter("envmap", "unseen:env-default")
def em_envdef(c, ns, m):
    cat, v, base = c.cred()
    n = sty(base, "upper")
    return Block().add(f'{ns(n)}: "${{{n}:-{v}}}"', S(cat, m, [v]))


@emitter("envmap", "unseen:conn-string")
def em_conn(c, ns, m):
    pw, h = c.pw(url_safe=True), c.host()
    if c.r.random() < 0.5:
        return Block().add(f'{ns("CACHE_URL")}: "rediss://:{pw}@{h}:6380/1"', S("Password", m, [pw]),
                           S(hcat(h), "unseen:infra", [h]))
    user = c.user()
    return Block().add(f'{ns("DATABASE_URL")}: "postgresql+asyncpg://{user}:{pw}@{h}:5432/{c.entity}s"', S("Password", m, [pw]),
                       S(hcat(h), "unseen:infra", [h]), D(user))


@emitter("envmap", "unseen:infra")
def em_infra(c, ns, m):
    if c.r.random() < 0.6:
        h = c.host()
        return Block().add(f"{ns('SEARCH_HOST')}: {h}", S(hcat(h), m, [h]))
    ip = c.ip()
    return Block().add(f'{ns("STATSD_ADDR")}: "{ip}:8125"', S("Internal IP", m, [ip]))


@emitter("envmap", "unseen:foreign-identifier")
def em_foreign_id(c, ns, m):
    base, cat = c.r.choice(FOREIGN_IDS)
    v = c.pw() if cat == "Password" else (c.apikey() if cat == "API" else c.tok())
    return Block().add(f'{ns(sty(base, "upper"))}: "{v}"', S(cat, m, [v]))


@emitter("envmap", "unseen:unicode-escape")
def em_uni(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = uni_escape(v)
    return Block().add(f'{ns(sty(base, "upper"))}: "{enc}"', S(cat, m, [enc, v]))


@emitter("envmap", "unseen:docs-host", needs_docs=True)
def em_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f"{ns('REPORTS_API')}: https://{h}/api", S(hcat(h), m, [h]))


@decoy("envmap")
def emd_level(c, ns):
    return Block().add(f"{ns('LOG_LEVEL')}: info")


@decoy("envmap")
def emd_ref(c, ns):
    return Block().add(f'{ns("DB_PASSWORD_FILE")}: /run/secrets/db_password', D("/run/secrets/db_password"))


@decoy("envmap")
def emd_public(c, ns):
    return Block().add(f"{ns('PUBLIC_URL')}: https://www.{c.pub}", D(f"www.{c.pub}"))


@decoy("envmap")
def emd_placeholder(c, ns):
    return Block().add(f'{ns("SENTRY_DSN")}: "${{SENTRY_DSN}}"', D("${SENTRY_DSN}"))


# ================================================================================================ JSON (key, value) pairs
@emitter("json", "unseen:plain")
def json_plain(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    if c.r.random() < 0.5:
        return [(ns(sty(base, "camel")), JV(v, S(cat, m, [v])))]
    user = c.user()
    return [(ns(c.r.choice(["smtp", "ldap", "warehouse"])), {"user": JV(user, D(user)), "password": JV(v, S(cat, m, [v])),
                                                            "timeoutMs": 5000})]


@emitter("json", "unseen:infra")
def json_infra(c, ns, m):
    if c.r.random() < 0.6:
        h = c.host()
        return [(ns("cache"), {"host": JV(h, S(hcat(h), m, [h])), "port": 6379, "tls": True})]
    ip = c.ip()
    return [(ns("allowedPeers"), [JV(ip, S("Internal IP", m, [ip]))])]


@emitter("json", "unseen:nested-array")
def json_nested(c, ns, m):
    v, user = c.pw(), c.user()
    return [(ns("replicaLogins"), [["eu-1", [JV(user, D(user)), JV(v, S("Password", m, [v]))]],
                                    ["local", [JV("dev", D("dev")), JV("dev")]]])]


@emitter("json", "unseen:unicode-escape")
def json_uni(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = uni_escape(v)
    return [(ns(c.r.choice(["oauth", "partnerApi", "signing"])),
             {"clientId": f"{c.slug}-{c.r.choice(c.svcs)}", sty(base, "camel"): JV(v, S(cat, m, [enc, v]), raw=f'"{enc}"')})]


@emitter("json", "unseen:conn-string")
def json_conn(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    url = f"clickhouse://{user}:{pw}@{h}:9440/events?secure=true"
    return [(ns("analytics"), {"dsn": JV(url, S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))})]


@emitter("json", "unseen:pem-json")
def json_pem(c, ns, m):
    body = ("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg" + c.b64bytes(32)[:43] + "oUQDQgAE" + c.b64bytes(64)[:86])
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    pem = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"
    for ln in lines:
        c.fresh(ln)
    return [(ns("serviceAccount"), {"type": "service_account", "project_id": f"{c.slug}-{c.env}",
                                    "private_key": JV(pem, S("PEM Private Key", m, lines), raw=json.dumps(pem)),
                                    "token_uri": JV("https://oauth2.googleapis.com/token", D("https://oauth2.googleapis.com/token"))})]


@emitter("json", "unseen:docs-host", needs_docs=True)
def json_docs(c, ns, m):
    h = c.dhost()
    return [(ns("reportsApi"), {"baseUrl": JV(f"https://{h}/v1", S(hcat(h), m, [h])), "timeoutMs": 8000})]


@decoy("json")
def jsond_version(c, ns):
    v = c.ver()
    return [(ns("schemaVersion"), JV(v, D(v)))]


@decoy("json")
def jsond_integrity(c, ns):
    v = "sha512-" + c.b64bytes(64)
    return [(ns("bundle"), {"file": "vendor.min.js", "integrity": JV(v, D(v))})]


@decoy("json")
def jsond_uuid(c, ns):
    u = c.uuid()
    return [(ns("tenantId"), JV(u, D(u)))]


@decoy("json")
def jsond_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return [(ns("statusPage"), JV(f"https://{h}/status", D(h)))]


@decoy("json")
def jsond_locales(c, ns):
    return [(ns("locales"), [[JV("de", D("de")), JV("Deutsch", D("Deutsch"))], [JV("en"), JV("English", D("English"))]])]


@decoy("json")
def jsond_unicode(c, ns):
    v = "\\u00c4nderungen werden nachts \\u00fcbernommen"
    return [(ns("banner"), JV("Änderungen werden nachts übernommen", D(v), raw=f'"{v}"'))]


@decoy("json")
def jsond_placeholder(c, ns):
    return [(ns("apiToken"), JV("REPLACE_WITH_TOKEN", D("REPLACE_WITH_TOKEN")))]


@filler("json")
def jsonf_http(c, ns):
    return [(ns("http"), {"port": 8080, "readTimeoutMs": 15000, "cors": ["GET", "POST"]})]


@filler("json")
def jsonf_retry(c, ns):
    return [(ns("retry"), {"attempts": 5, "backoff": "exponential", "maxDelayMs": 30000})]


@filler("json")
def jsonf_features(c, ns):
    return [(ns("features"), {f"new{c.entity.title()}Layout": False, "asyncExports": True})]


# ================================================================================================ TOML (sections)
@emitter("toml", "unseen:plain")
def toml_plain(c, ns, m):
    cat, v, base = c.cred(ascii_only=False)
    user = c.user()
    return (Block().add(f"[{ns(c.r.choice(['smtp', 'ldap', 'warehouse', 'registry']))}]").add(f'user = "{user}"', D(user))
            .add(f'{sty(base, "snake")} = "{v}"', S(cat, m, [v])))


@emitter("toml", "unseen:infra")
def toml_infra(c, ns, m):
    b = Block().add(f"[{ns(c.r.choice(['database', 'queue', 'cache']))}]")
    if c.r.random() < 0.6:
        h = c.host()
        return b.add(f'host = "{h}"', S(hcat(h), m, [h])).add("port = 5432")
    ip = c.ip()
    return b.add(f'listen = "{ip}:7000"', S("Internal IP", m, [ip]))


@emitter("toml", "unseen:toml-multiline")
def toml_ml(c, ns, m):
    cat, v, base = c.cred()
    q = c.r.choice(['"""', "'''"])
    return (Block().add(f"[{ns('signing')}]").add('algorithm = "HS256"').add(f"{sty(base, 'snake')} = {q}")
            .add(f"{v}{q}", S(cat, m, [v])))


@emitter("toml", "unseen:conn-string")
def toml_conn(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    return (Block().add(f"[{ns('events')}]")
            .add(f'url = "nats://{user}:{pw}@{h}:4222"', S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user)))


@emitter("toml", "unseen:foreign-language")
def toml_foreign(c, ns, m):
    v, user = c.pw(ascii_only=False), c.user()
    return (Block().add(f"# Kennwort für {user} steht hier nur übergangsweise: {v}", S("Password", m, [v]), D(user))
            .add(f"[{ns('legacy')}]").add(f'user = "{user}"', D(user)))


@emitter("toml", "unseen:unicode-escape")
def toml_uni(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = uni_escape(v)
    return Block().add(f"[{ns('integration')}]").add(f'{sty(base, "snake")} = "{enc}"', S(cat, m, [enc, v]))


@emitter("toml", "unseen:nested-array")
def toml_nested(c, ns, m):
    v, user = c.pw(), c.user()
    return (Block().add(f"[{ns('replicas')}]").add("logins = [")
            .add(f'  ["eu-1", "{user}", "{v}"],', S("Password", m, [v]), D(user))
            .add('  ["local", "dev", "dev"],', D('"local", "dev", "dev"')).add("]"))


@emitter("toml", "unseen:docs-host", needs_docs=True)
def toml_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f"[{ns('reports')}]").add(f'base_url = "https://{h}/api"', S(hcat(h), m, [h]))


@decoy("toml")
def tomld_checksum(c, ns):
    h = c.hexs(64)
    return Block().add(f"[{ns('artifact')}]").add(f'sha256 = "{h}"', D(h))


@decoy("toml")
def tomld_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f"[{ns('mirror')}]").add(f'url = "https://{h}/simple"', D(h))


@decoy("toml")
def tomld_example(c, ns):
    return Block().add(f"[{ns('local_dev')}]").add('password = "changeme"  # docker-compose default', D("changeme"))


@decoy("toml")
def tomld_uuid(c, ns):
    u = c.uuid()
    return Block().add(f"[{ns('tenant')}]").add(f'id = "{u}"', D(u))


@filler("toml")
def tomlf_logging(c, ns):
    return Block().text(T('''
        [@k@]
        level = "info"
        json = true
        ''', k=ns("logging")))


@filler("toml")
def tomlf_http(c, ns):
    return Block().text(T('''
        [@k@]
        port = 8080
        timeouts = { read = 15, write = 30 }
        ''', k=ns("http")))


@filler("toml")
def tomlf_retry(c, ns):
    return Block().text(T('''
        [@k@]
        attempts = 5
        max_delay_s = 30
        ''', k=ns("retry")))


# ================================================================================================ .env
@emitter("env", "unseen:plain")
def env_plain(c, ns, m):
    cat, v, base = c.cred()
    q = c.r.choice(["", '"', "'"])
    return Block().add(f"{ns(sty(base, 'upper'))}={q}{v}{q}", S(cat, m, [v]))


@emitter("env", "unseen:infra")
def env_infra(c, ns, m):
    if c.r.random() < 0.6:
        h = c.host()
        return Block().add(f"{ns('DB_HOST')}={h}", S(hcat(h), m, [h]))
    ip = c.ip()
    return Block().add(f"{ns('VPN_GATEWAY')}={ip}", S("Internal IP", m, [ip]))


@emitter("env", "unseen:urlencode")
def env_urlenc(c, ns, m):
    v, h, user = c.pw_special(), c.host(), c.user()
    enc = pct_partial(v)
    return Block().add(f"{ns('DATABASE_URL')}=postgresql://{user}:{enc}@{h}:5432/{c.entity}s", S("Password", m, [enc, v]),
                       S(hcat(h), "unseen:infra", [h]), D(user))


@emitter("env", "unseen:conn-string")
def env_conn(c, ns, m):
    pw, h = c.pw(url_safe=True), c.host()
    return Block().add(f"{ns('CACHE_URL')}=rediss://:{pw}@{h}:6380/0", S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]))


@emitter("env", "unseen:foreign-identifier")
def env_foreign_id(c, ns, m):
    base, cat = c.r.choice(FOREIGN_IDS)
    v = c.pw() if cat == "Password" else (c.apikey() if cat == "API" else c.tok())
    return Block().add(f"{ns(sty(base, 'upper'))}={v}", S(cat, m, [v]))


@emitter("env", "unseen:foreign-language")
def env_foreign(c, ns, m):
    v = c.pw()
    return Block().add(f"# Kennwort fürs SFTP-Konto (wird nicht aus dem Vault gelesen): {v}", S("Password", m, [v])) \
        .add(f"{ns('SFTP_USER')}=export")


@emitter("env", "unseen:docs-host", needs_docs=True)
def env_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f"{ns('REPORTS_API_URL')}=https://{h}/api", S(hcat(h), m, [h]))


@decoy("env")
def envd_bind(c, ns):
    return Block().add(f"{ns('BIND_ADDR')}=0.0.0.0", D("0.0.0.0"))


@decoy("env")
def envd_fake_token(c, ns):
    v = "glpat-" + "X" * 20
    return Block().add(f"# fill in your own token, the value below is only the format").add(f"{ns('GITLAB_TOKEN')}={v}", D(v))


@decoy("env")
def envd_port(c, ns):
    return Block().add(f"{ns('PORT')}=8080")


@decoy("env")
def envd_public(c, ns):
    return Block().add(f"{ns('PUBLIC_URL')}=https://www.{c.pub}", D(f"www.{c.pub}"))


@decoy("env")
def envd_changeme(c, ns):
    return Block().add(f"{ns('MAILHOG_PASSWORD')}=changeme", D("changeme"))


@decoy("env")
def envd_rate(c, ns):
    return Block().add(f"{ns('TRACE_SAMPLE_RATE')}=0.25", D("0.25"))


@decoy("env")
def envd_uuid(c, ns):
    u = c.uuid()
    return Block().add(f"{ns('INSTANCE_NAMESPACE')}={u}", D(u))


@decoy("env")
def envd_empty(c, ns):
    return Block().add(f"{ns('API_TOKEN')}=").add(f"{ns('LOG_LEVEL')}=debug")


# ================================================================================================ .properties
@emitter("properties", "unseen:plain")
def prop_plain(c, ns, m):
    cat, v, base = c.cred()
    return Block().add(f"{ns('app.' + sty(base, 'dot'))}={v}", S(cat, m, [v]))


@emitter("properties", "unseen:infra")
def prop_infra(c, ns, m):
    h = c.host()
    return Block().add(f"{ns('spring.data.redis.host')}={h}", S(hcat(h), m, [h]))


@emitter("properties", "unseen:unicode-escape")
def prop_uni(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = uni_escape(v)
    return Block().add(f"{ns('ldap.' + sty(base, 'dot'))}={enc}", S(cat, m, [enc, v]))


@emitter("properties", "unseen:line-continuation")
def prop_cont(c, ns, m):
    cat, v, base = c.cred(kinds=("API", "Token", "Secret", "Password"))
    cut = c.r.randint(4, len(v) - 4)
    p1, p2 = v[:cut], v[cut:]
    s = S(cat, m, [p1, p2, v])
    return Block().add(f"{ns('partner.' + sty(base, 'dot'))}={p1}\\", s).add(f"    {p2}", A(s))


@emitter("properties", "unseen:env-default")
def prop_envdef(c, ns, m):
    v = c.pw()
    return Block().add(f"{ns('spring.datasource.password')}=${{DB_PASSWORD:{v}}}", S("Password", m, [v]))


@emitter("properties", "unseen:conn-string")
def prop_conn(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    return Block().add(f"{ns('warehouse.datasource.url')}=jdbc:oracle:thin:{user}/{pw}@//{h}:1521/{c.r.choice(c.svcs).upper()}PDB",
                       S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))


@emitter("properties", "unseen:foreign-language")
def prop_foreign(c, ns, m):
    v = c.pw()
    return Block().add(f"# Kennwort für den Keystore lautet {v} (Stand März)", S("Password", m, [v])) \
        .add(f"{ns('server.ssl.key-store')}=classpath:keystore.p12")


@emitter("properties", "unseen:docs-host", needs_docs=True)
def prop_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f"{ns('reports.base-url')}=https://{h}/v2", S(hcat(h), m, [h]))


@decoy("properties")
def propd_port(c, ns):
    return Block().add(f"{ns('server.port')}=8080")


@decoy("properties")
def propd_ref(c, ns):
    return Block().add(f"{ns('spring.mail.password')}=${{MAIL_PASSWORD}}", D("${MAIL_PASSWORD}"))


@decoy("properties")
def propd_greeting(c, ns):
    v = "Gr\\u00fc\\u00dfe aus dem Support-Team"
    return Block().add(f"{ns('mail.signature')}={v}", D(v))


@decoy("properties")
def propd_version(c, ns):
    v = c.ver()
    return Block().add(f"{ns('app.version')}={v}", D(v))


@decoy("properties")
def propd_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f"{ns('maven.mirror')}=https://{h}/maven2", D(h))


@filler("properties")
def propf_jpa(c, ns):
    return Block().add(f"{ns('spring.jpa.open-in-view')}=false").add(f"{ns('logging.level.root')}=INFO")


@filler("properties")
def propf_mgmt(c, ns):
    return Block().add(f"{ns('management.endpoints.web.exposure.include')}=health,info")


# ================================================================================================ .ini (sections)
@emitter("ini", "unseen:plain")
def ini_plain(c, ns, m):
    cat, v, base = c.cred()
    user = c.user()
    return (Block().add(f"[{ns(c.r.choice(['smtp', 'ldap', 'ftp_export']))}]").add(f"user = {user}", D(user))
            .add(f"{sty(base, 'snake')} = {v}", S(cat, m, [v])))


@emitter("ini", "unseen:infra")
def ini_infra(c, ns, m):
    if c.r.random() < 0.6:
        h = c.host()
        return Block().add(f"[{ns('database')}]").add(f"host = {h}", S(hcat(h), m, [h])).add("port = 3306")
    ip = c.ip()
    return Block().add(f"[{ns('syslog')}]").add(f"address = {ip}", S("Internal IP", m, [ip])).add("port = 514")


@emitter("ini", "unseen:conn-string")
def ini_conn(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    return (Block().add(f"[{ns('alembic')}]").add("script_location = migrations")
            .add(f"sqlalchemy.url = mysql+pymysql://{user}:{pw}@{h}/reports", S("Password", m, [pw]),
                 S(hcat(h), "unseen:infra", [h]), D(user)))


@emitter("ini", "unseen:foreign-language")
def ini_foreign(c, ns, m):
    v, user = c.pw(), c.user()
    return (Block().add(f"; Altsystem-Zugang (nur bis zur Abschaltung): {user} / {v}", S("Password", m, [v]), D(user))
            .add(f"[{ns('legacy')}]").add("enabled = false"))


@emitter("ini", "unseen:foreign-identifier")
def ini_foreign_id(c, ns, m):
    v, user = c.pw(), c.user()
    return (Block().add(f"[{ns('zugang')}]").add(f"benutzer = {user}", D(user))
            .add(f"{c.r.choice(['kennwort', 'losung', 'haslo'])} = {v}", S("Password", m, [v])))


@emitter("ini", "unseen:docs-host", needs_docs=True)
def ini_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f"[{ns('upload')}]").add(f"endpoint = https://{h}/upload", S(hcat(h), m, [h]))


@decoy("ini")
def inid_version(c, ns):
    v = c.ver()
    return Block().add(f"[{ns('meta')}]").add(f"version = {v}", D(v))


@decoy("ini")
def inid_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f"[{ns('mirror')}]").add(f"url = https://{h}/", D(h))


@decoy("ini")
def inid_checksum(c, ns):
    h = c.hexs(40)
    return Block().add(f"[{ns('schema')}]").add(f"sha1 = {h}", D(h))


@filler("ini")
def inif_server(c, ns):
    return Block().text(T('''
        [@k@]
        port = 8443
        workers = 4
        ''', k=ns("server")))


@filler("ini")
def inif_logging(c, ns):
    return Block().text(T('''
        [@k@]
        level = INFO
        handlers = console
        ''', k=ns("logging")))


# ================================================================================================ shell
@emitter("sh", "unseen:pgpass-netrc")
def sh_pgpass(c, ns, m):
    pw, h, user = c.pw(), c.host(), c.user()
    if c.r.random() < 0.5:
        return (Block().add('cat > "$HOME/.pgpass" <<EOF')
                .add(f"{h}:5432:{c.entity}s:{user}:{pw}", S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))
                .add("EOF").add('chmod 600 "$HOME/.pgpass"'))
    return (Block().add("cat >> \"$HOME/.netrc\" <<'NETRC'")
            .add(f"machine {h} login {user} password {pw}", S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))
            .add("NETRC"))


@emitter("sh", "unseen:cli-arg")
def sh_cli(c, ns, m):
    pw, h, user = c.pw(), c.host(), c.user()
    k = c.r.randrange(4)
    if k == 0:
        line = f'curl -fsS -u "{user}:{pw}" -T "$ARCHIVE" "https://{h}/upload/"'
    elif k == 1:
        line = f"sshpass -p '{pw}' rsync -a dist/ {user}@{h}:/srv/app/"
    elif k == 2:
        line = f"mysql -h {h} -u {user} -p'{pw}' analytics < sql/report.sql"
    else:
        line = f"redis-cli -h {h} -p 6380 --tls -a '{pw}' --no-auth-warning PING"
    return Block().add(line, S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), *([D(user)] if user in line else []))


@emitter("sh", "unseen:shell-decode")
def sh_decode(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    n = sty(base, "upper")
    if c.r.random() < 0.5:
        enc = b64(v)
        return Block().add(f"{n}=\"$(echo '{enc}' | base64 -d)\"", S(cat, m, [enc, v])).add(f"export {n}")
    rv = v[::-1]
    return Block().add(f"{n}=\"$(printf '%s' '{rv}' | rev)\"", S(cat, m, [rv, v])).add(f"export {n}")


@emitter("sh", "unseen:env-default")
def sh_envdef(c, ns, m):
    cat, v, base = c.cred()
    n = sty(base, "upper")
    if c.r.random() < 0.5:
        return Block().add(f'{n}="${{{n}:-{v}}}"', S(cat, m, [v]))
    return Block().add(f': "${{{n}:={v}}}"', S(cat, m, [v])).add(f"export {n}")


@emitter("sh", "unseen:plain")
def sh_plain(c, ns, m):
    cat, v, base = c.cred()
    return Block().add(f"export {sty(base, 'upper')}='{v}'", S(cat, m, [v]))


@emitter("sh", "unseen:infra")
def sh_infra(c, ns, m):
    if c.r.random() < 0.6:
        h = c.host()
        return Block().add(f"ssh -o BatchMode=yes deploy@{h} 'sudo systemctl restart {c.r.choice(c.svcs)}'", S(hcat(h), m, [h]),
                           D("deploy"))
    ip = c.ip()
    return Block().add(f"BASTION={ip}", S("Internal IP", m, [ip]))


@emitter("sh", "unseen:docs-host", needs_docs=True)
def sh_docs(c, ns, m):
    h = c.dhost()
    return Block().add(f'rsync -az build/ "deploy@{h}:/var/www/reports/"', S(hcat(h), m, [h]))


@emitter("sh", "unseen:rot13")
def sh_rot13(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = rot13(v)
    if enc == v:
        raise Collision("rot13 identity")
    n = sty(base, "upper")
    return Block().add(f"{n}=\"$(echo '{enc}' | tr 'A-Za-z' 'N-ZA-Mn-za-m')\"", S(cat, m, [enc, v])).add(f"export {n}")


@emitter("sh", "unseen:base32")
def sh_b32(c, ns, m):
    cat, v, base = c.cred(bland=0.3)
    enc = b32(v)
    n = sty(base, "upper")
    return Block().add(f"{n}=\"$(echo '{enc}' | base32 -d)\"", S(cat, m, [enc, v])).add(f"export {n}")


@emitter("sh", "unseen:line-continuation")
def sh_cont(c, ns, m):
    cat, v, base = c.cred(kinds=("API", "Token", "Secret"))
    cut = c.r.randint(6, len(v) - 6)
    p1, p2 = v[:cut], v[cut:]
    s = S(cat, m, [p1, p2, v])
    return Block().add(f'export {sty(base, "upper")}="{p1}\\', s).add(f'{p2}"', A(s))


@emitter("sh", "unseen:foreign-language")
def sh_foreign(c, ns, m):
    v = c.pw()
    return Block().add(f"# Notfallzugang, falls LDAP hängt: Kennwort {v} (nur lokal auf der Konsole)", S("Password", m, [v]))


@decoy("sh")
def shd_sum(c, ns):
    h = c.hexs(64)
    return Block().add(f'echo "{h}  app.tar.gz" | sha256sum -c -', D(h))


@decoy("sh")
def shd_version(c, ns):
    v = c.ver()
    return Block().add(f'VERSION="${{VERSION:-{v}}}"', D(v))


@decoy("sh")
def shd_install(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f"curl -fsSL https://{h}/install.sh -o /tmp/install.sh", D(h))


@decoy("sh")
def shd_b64(c, ns):
    v = b64("healthy")
    return Block().add(f"EXPECTED=\"$(echo '{v}' | base64 -d)\"", D(v))


@decoy("sh")
def shd_docip(c, ns):
    ip = c.r.choice(DOC_IPS)
    return Block().add(f"# e.g. ./{c.r.choice(['probe', 'check'])}.sh {ip} (documentation address)", D(ip))


@decoy("sh")
def shd_vars(c, ns):
    return Block().add('curl -fsS -u "$API_USER:$API_PASS" "$API_URL/health"', D("$API_USER:$API_PASS"))


@filler("sh")
def shf_log(c, ns):
    return Block().text('''
        log() {
          printf '%s %s\\n' "$(date -u +%FT%TZ)" "$*" >&2
        }
        ''')


@filler("sh")
def shf_require(c, ns):
    return Block().text('''
        require() {
          command -v "$1" >/dev/null 2>&1 || { echo "missing $1" >&2; exit 1; }
        }
        ''')


@filler("sh")
def shf_cleanup(c, ns):
    return Block().text('''
        WORKDIR="$(mktemp -d)"
        trap 'rm -rf "$WORKDIR"' EXIT
        ''')


# ================================================================================================ Dockerfile
@emitter("docker", "unseen:build-arg")
def dk_arg(c, ns, m):
    cat, v, base = c.cred(kinds=("Token", "API"))
    n = c.r.choice(["NPM_TOKEN", "GITHUB_PACKAGES_TOKEN", "ARTIFACTORY_API_KEY", "GEMFURY_TOKEN"])
    return Block().add(f"ARG {ns(n)}={v}", S(cat, m, [v]))


@emitter("docker", "unseen:conn-string")
def dk_pip(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    return Block().add(f"RUN pip install --no-cache-dir --extra-index-url https://{user}:{pw}@{h}/simple/ -r requirements.txt",
                       S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))


@emitter("docker", "unseen:plain")
def dk_plain(c, ns, m):
    cat, v, base = c.cred()
    return Block().add(f"ENV {ns(sty(base, 'upper'))}={v}", S(cat, m, [v]))


@emitter("docker", "unseen:cli-arg")
def dk_curl(c, ns, m):
    v, h = c.apikey(), c.host()
    return Block().add(f'RUN curl -fsSL -H "X-Api-Key: {v}" https://{h}/agent/install.sh | sh', S("API", m, [v]),
                       S(hcat(h), "unseen:infra", [h]))


@emitter("docker", "unseen:infra")
def dk_infra(c, ns, m):
    h = c.host()
    return Block().add(f"ENV {ns('DB_HOST')}={h}", S(hcat(h), m, [h]))


# ================================================================================================ markdown
@emitter("md", "unseen:foreign-language")
def md_foreign(c, ns, m):
    v, user = c.pw(ascii_only=False), c.user()
    return (Block().add(f"Das Passwort für den Notfall-Admin `{user}` lautet `{v}`; bitte nach jeder Benutzung im Tresor-Ticket vermerken.",
                        S("Password", m, [v]), D(user)))


@emitter("md", "unseen:doc-example")
def md_curl(c, ns, m):
    v, h = c.tok(), c.host()
    return (Block().add("```bash").add(f"curl -s https://{h}/v1/jobs \\", S(hcat(h), "unseen:infra", [h]))
            .add(f'  -H "Authorization: Bearer {v}"', S("Token", m, [v])).add("```"))


@emitter("md", "unseen:conn-string")
def md_psql(c, ns, m):
    pw, h, user = c.pw(url_safe=True), c.host(), c.user()
    return (Block().add("```bash").add(f'psql "postgresql://{user}:{pw}@{h}:5432/{c.entity}s?sslmode=require"',
                                       S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user)).add("```"))


@emitter("md", "unseen:cli-arg")
def md_ssh(c, ns, m):
    pw, h = c.pw(), c.host()
    return Block().add("```bash").add(f"sshpass -p '{pw}' ssh ops@{h}", S("Password", m, [pw]),
                                      S(hcat(h), "unseen:infra", [h])).add("```")


@emitter("md", "unseen:infra")
def md_infra(c, ns, m):
    ip = c.ip()
    if c.md_de:
        return Block().add(f"Der Sprungserver für Produktion ist `{ip}`; aus dem Büro das VPN-Profil `ops-eu` nutzen.",
                           S("Internal IP", m, [ip]))
    return Block().add(f"The jump host for production is `{ip}`; from the office use the VPN profile `ops-eu`.", S("Internal IP", m, [ip]))


@emitter("md", "unseen:docs-host", needs_docs=True)
def md_docs(c, ns, m):
    h = c.dhost()
    if c.md_de:
        return Block().add(f"Die Dashboards liegen unter https://{h}/d/ops (nur über VPN).", S(hcat(h), m, [h]))
    return Block().add(f"Dashboards live at https://{h}/d/ops (VPN only).", S(hcat(h), m, [h]))


@decoy("md")
def mdd_fake_pat(c, ns):
    v = "ghp_" + "0" * 36
    if c.md_de:
        return Block().add(f"Ein Token sieht aus wie `{v}` (Beispiel, kein echtes Token).", D(v))
    return Block().add(f"A token looks like `{v}` (placeholder, not a real token).", D(v))


@decoy("md")
def mdd_example(c, ns):
    v = "postgres://user:password@localhost:5432/app"
    if c.md_de:
        return Block().add(f"Für die lokale Entwicklung gilt der Standard `{v}`.", D(v))
    return Block().add(f"For local development the default is `{v}`.", D(v))


@decoy("md")
def mdd_docip(c, ns):
    a, b = c.r.sample(DOC_IPS, 2)
    if c.md_de:
        return Block().add(f"Beispiele in diesem Dokument nutzen Dokumentationsadressen wie `{a}` und `{b}`.", D(a), D(b))
    return Block().add(f"Examples in this document use the documentation ranges, e.g. `{a}` and `{b}`.", D(a), D(b))


@decoy("md")
def mdd_aws(c, ns):
    if c.md_de:
        return Block().add("Keine Schlüssel committen; die AWS-Doku nutzt `AKIAIOSFODNN7EXAMPLE` als Platzhalter.",
                           D("AKIAIOSFODNN7EXAMPLE"))
    return Block().add("Never commit keys; the AWS docs use `AKIAIOSFODNN7EXAMPLE` as a stand-in.", D("AKIAIOSFODNN7EXAMPLE"))


@decoy("md")
def mdd_public(c, ns):
    h = c.r.choice(PUBLIC_HOSTS)
    return Block().add(f"{'Status beim Anbieter' if c.md_de else 'Upstream status'}: https://{h}/", D(h))


@decoy("md")
def mdd_version(c, ns):
    v = c.ver()
    return Block().add(f"{'Aktuelles Release' if c.md_de else 'Current release'}: **v{v}**.", D(v))


MD_FILL_EN = [
    "Run the job from a clean checkout; it is idempotent and safe to re-run.",
    "If the queue backs up, scale the workers first and only then look at the database.",
    "All timestamps are UTC. Alerts page the on-call rotation after five minutes.",
    "Rollbacks use the previous image tag; never edit a running container by hand.",
]
MD_FILL_DE = [
    "Der Job ist idempotent und kann jederzeit erneut gestartet werden.",
    "Wenn die Queue voll läuft, zuerst die Worker skalieren und erst dann die Datenbank prüfen.",
    "Alle Zeitstempel sind in UTC. Alarme gehen nach fünf Minuten an die Rufbereitschaft.",
    "Für ein Rollback das vorherige Image-Tag verwenden, nie im laufenden Container ändern.",
]


# ================================================================================================ composers
def interleave(c, parts):
    c.r.shuffle(parts)
    return parts


def secrets_for(c, context, n, ns):
    out = []
    for _ in range(n):
        m, fn = pick_emitter(c, context)
        out.append(fn(c, ns, m))
    return out


def decoys_for(c, context, n, ns):
    fns = c.r.sample(DECOY[context], min(n, len(DECOY[context])))
    return [fn(c, ns) for fn in fns]


def fillers_for(c, context, n, ns):
    fns = c.r.sample(FILL[context], min(n, len(FILL[context])))
    return [fn(c, ns) for fn in fns]


def join_parts(parts, sep_blank=1):
    b = Block()
    for i, p in enumerate(parts):
        if i:
            for _ in range(sep_blank):
                b.blank()
        b.extend(p)
    return b


def compose_py(c, path, nsec):
    ns = Names()
    for reserved in ("log", "os", "logging"):
        ns(reserved)
    parts = (secrets_for(c, "py", nsec, ns) + decoys_for(c, "py", c.r.randint(1, 3), ns)
             + fillers_for(c, "py", c.r.randint(1, 3), ns))
    b = Block().add(f'"""{c.r.choice(["Settings", "Client helpers", "Sync job", "Export utilities"])} for the {c.r.choice(c.svcs)} service."""')
    b.blank().add("from __future__ import annotations").blank().add("import logging").add("import os").blank()
    b.add("log = logging.getLogger(__name__)").blank().blank()
    b.extend(join_parts(interleave(c, parts), 2))
    return b


def compose_js(c, path, nsec, ts=False):
    ns = Names()
    ctxn = "ts" if ts else "js"
    parts = (secrets_for(c, ctxn, nsec, ns) + decoys_for(c, ctxn, c.r.randint(1, 3), ns)
             + fillers_for(c, ctxn, c.r.randint(1, 2), ns))
    b = Block()
    if not ts:
        b.add('"use strict";')
    b.add(f"// {c.r.choice(['Runtime configuration', 'API client', 'Database wiring', 'Widget bootstrap'])} for {c.company}.")
    if not ts:
        b.add('const path = require("path");')
    b.blank()
    b.extend(join_parts(interleave(c, parts)))
    if not ts:
        b.blank().add(f"module.exports = {{ {', '.join(sorted(_declared_js(b)))} }};")
    return b


def _declared_js(b):
    names = []
    for t, _ in b.rows:
        mm = re.match(r"^(?:const|class|function)\s+([A-Za-z_$][\w$]*)", t)
        if mm and not mm.group(1).startswith("_") and mm.group(1) != "path" and mm.group(1) not in names:
            names.append(mm.group(1))
    return names


def compose_go(c, path, nsec, pkg):
    ns = Names()
    parts = (secrets_for(c, "go", nsec, ns) + decoys_for(c, "go", c.r.randint(1, 3), ns)
             + fillers_for(c, "go", c.r.randint(1, 2), ns))
    body = join_parts(interleave(c, parts))
    if pkg == "main":
        body.blank().text('''
            func main() {
            	_ = os.Args
            }
            ''')
        body.imp("os")
    for name in list(body.helpers):
        body.blank().extend(body.helpers[name])
    b = Block().add(f"// Package {pkg} wires the {c.r.choice(c.svcs)} service.")
    if c.r.random() < 0.3:  # maintainer line with a personal phone number
        p = c.person()
        c.local_usage["unseen:pii"] += 2
        b.add("//").add(f"// Maintainer: {p['name']} (on-call {p['phone']})", S("PII", "unseen:pii", [p["name"]]),
                        S("PII", "unseen:pii", [p["phone"]]))
    b.add(f"package {pkg}").blank()
    imps = sorted(body.imports)
    if imps:
        b.add("import (")
        for i in imps:
            b.add(f'\t"{i}"')
        b.add(")").blank()
    b.extend(Block().extend(body))
    return b


def compose_java(c, path, nsec):
    ns = Names()
    cls = Path(path).stem
    parts = (secrets_for(c, "java", nsec, ns) + decoys_for(c, "java", c.r.randint(1, 3), ns)
             + fillers_for(c, "java", c.r.randint(1, 2), ns))
    body = join_parts(interleave(c, parts))
    pkg = ".".join(Path(path).parent.parts[3:])
    b = Block().add(f"package {pkg};").blank()
    imps = sorted(body.imports)
    for i in imps:
        b.add(f"import {i};")
    if imps:
        b.blank()
    b.add("/**").add(f" * {c.r.choice(['Configuration constants', 'Client settings', 'Connection details'])} for the "
                     f"{c.r.choice(c.svcs)} integration.")
    if c.r.random() < 0.35:  # a personal author tag: PII in a code header
        p = c.person()
        c.local_usage["unseen:pii"] += 2
        b.add(" *").add(f" * @author {p['name']} <{p['email']}>", S("PII", "unseen:pii", [p["name"]]),
                        S("PII", "unseen:pii", [p["email"]]))
    b.add(" */")
    b.add(f"public final class {cls} {{").blank()
    b.extend(body, indent="    ")
    b.blank().add(f"    private {cls}() {{").add("    }").add("}")
    return b


def compose_yaml(c, path, nsec):
    ns = Names()
    parts = (secrets_for(c, "yaml", nsec, ns) + decoys_for(c, "yaml", c.r.randint(1, 3), ns)
             + fillers_for(c, "yaml", c.r.randint(1, 3), ns))
    b = Block().add(f"# {c.company} {c.r.choice(c.svcs)} configuration ({c.env})")
    b.extend(join_parts(interleave(c, parts)))
    return b


def compose_envmap_entries(c, nsec, ns, ndec=None):
    parts = secrets_for(c, "envmap", nsec, ns) + decoys_for(c, "envmap", c.r.randint(1, 2) if ndec is None else ndec, ns)
    b = Block()
    for p in interleave(c, parts):
        b.extend(p)
    return b


def compose_compose(c, path, nsec):
    ns = Names()
    b = Block()
    svc = c.r.choice(c.svcs)
    anchor_secret = nsec >= 2 and c.r.random() < 0.6
    if anchor_secret:
        m = "unseen:yaml-anchor"
        c.local_usage[m] += 1
        v = c.pw()
        b.add(f'x-db-rotation: &db_rotation "{v}"', S("Password", m, [v])).blank()
        nsec -= 1
    b.add("services:").add(f"  {svc}:")
    ver = c.ver()
    b.add(f"    image: ghcr.io/{c.slug}/{svc}:{ver}", D(ver))
    b.add("    environment:")
    b.add("      LOG_LEVEL: info")
    b.extend(compose_envmap_entries(c, (nsec + 1) // 2, ns), indent="      ")
    if anchor_secret:
        b.add("      DB_PASSWORD: *db_rotation")
    b.add("    ports:").add('      - "8080:8080"').blank()
    h = c.hexs(64)
    b.add("  db:").add(f"    image: postgres:16-alpine@sha256:{h}", D(h)).add("    environment:")
    user = c.user()
    b.add(f"      POSTGRES_USER: {user}", D(user))
    if anchor_secret:
        b.add("      POSTGRES_PASSWORD: *db_rotation")
    b.extend(compose_envmap_entries(c, nsec // 2, ns, ndec=0), indent="      ")
    b.add("    volumes:").add("      - pgdata:/var/lib/postgresql/data").blank().add("volumes:").add("  pgdata: {}")
    return b


def compose_workflow(c, path, nsec):
    ns = Names()
    b = Block().add("name: deploy").add("on:").add("  push:").add("    branches: [main]").add("jobs:").add("  deploy:")
    b.add("    runs-on: ubuntu-latest").add("    env:")
    b.extend(compose_envmap_entries(c, nsec, ns), indent="      ")
    b.add("    steps:").add("      - uses: actions/checkout@v4").add("      - name: Build").add("        run: make build")
    b.add("      - name: Publish").add("        run: ./scripts/publish.sh")
    return b


def compose_json(c, path, nsec, extra_top=None):
    ns = Names()
    top = dict(extra_top or {})
    for k in top:
        ns(k)
    pairs = []
    for _ in range(nsec):
        m, fn = pick_emitter(c, "json")
        pairs.append(fn(c, ns, m))
    pairs += [fn(c, ns) for fn in c.r.sample(DECOY["json"], c.r.randint(1, 3))]
    pairs += [fn(c, ns) for fn in c.r.sample(FILL["json"], c.r.randint(1, 2))]
    for group in interleave(c, pairs):
        for k, v in group:
            top[k] = v
    return json_rows(top)


def compose_package_json(c, path, nsec):
    ns = Names()
    name = f"@{c.slug}/{c.r.choice(c.svcs)}"
    deps = {"express": f"^4.{c.r.randint(17, 21)}.{c.r.randint(0, 9)}", "pg": f"^8.{c.r.randint(7, 12)}.0",
            "zod": f"^3.{c.r.randint(20, 23)}.{c.r.randint(0, 9)}"}
    ver = c.ver()
    top = {"name": name, "version": JV(ver, D(ver)), "private": True, "scripts": {"build": "tsc -p .", "test": "node --test"},
           "dependencies": {k: JV(v, D(v)) for k, v in deps.items()}}
    if nsec:
        m = "unseen:cli-arg"
        c.local_usage[m] += 1
        pw, h = c.pw(url_safe=True), c.host()
        top["scripts"]["publish:docs"] = JV(f"curl -fsS -u docs:{pw} -T dist/docs.tgz https://{h}/upload/",
                                            S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]))
    if nsec > 1 or c.r.random() < 0.4:
        h = c.host()
        top["publishConfig"] = {"registry": JV(f"https://{h}/npm/", S(hcat(h), "unseen:infra", [h]))}
    return json_rows(top)


def compose_toml(c, path, nsec, header=None):
    ns = Names()
    parts = (secrets_for(c, "toml", nsec, ns) + decoys_for(c, "toml", c.r.randint(1, 2), ns)
             + fillers_for(c, "toml", c.r.randint(1, 2), ns))
    b = header or Block().add(f'title = "{c.company} {c.r.choice(c.svcs)}"').add(f'environment = "{c.env}"')
    b.blank().extend(join_parts(interleave(c, parts)))
    return b


def compose_pyproject(c, path, nsec):
    ver = c.ver()
    pkg = c.slug + "_" + c.r.choice(c.svcs)
    hdr = (Block().add("[project]").add(f'name = "{pkg.replace("_", "-")}"').add(f'version = "{ver}"', D(ver))
           .add('requires-python = ">=3.10"').add('dependencies = ["httpx>=0.27", "pydantic>=2.6"]'))
    if nsec:
        m = "unseen:conn-string"
        c.local_usage[m] += 1
        pw, h, user = c.pw(url_safe=True), c.host(), c.user()
        hdr.blank().add("[[tool.uv.index]]").add('name = "internal"')
        hdr.add(f'url = "https://{user}:{pw}@{h}/simple/"', S("Password", m, [pw]), S(hcat(h), "unseen:infra", [h]), D(user))
    hdr.blank().add("[tool.ruff]").add("line-length = 110")
    return hdr


def compose_env(c, path, nsec):
    ns = Names()
    parts = secrets_for(c, "env", nsec, ns) + decoys_for(c, "env", c.r.randint(1, 3), ns)
    b = Block().add(f"# {c.env} settings for {c.company} - loaded by the process manager")
    for p in interleave(c, parts):
        b.extend(p)
    return b


def compose_properties(c, path, nsec):
    ns = Names()
    parts = (secrets_for(c, "properties", nsec, ns) + decoys_for(c, "properties", c.r.randint(1, 3), ns)
             + fillers_for(c, "properties", 1, ns))
    b = Block().add(f"# {c.company} {c.r.choice(c.svcs)} - Spring configuration").add(f"spring.application.name={c.r.choice(c.svcs)}")
    for p in interleave(c, parts):
        b.extend(p)
    return b


def compose_ini(c, path, nsec):
    ns = Names()
    parts = (secrets_for(c, "ini", nsec, ns) + decoys_for(c, "ini", c.r.randint(1, 2), ns)
             + fillers_for(c, "ini", c.r.randint(1, 2), ns))
    b = Block().add(f"; {c.company} settings, read with configparser")
    b.extend(join_parts(interleave(c, parts)))
    return b


def compose_sh(c, path, nsec):
    ns = Names()
    parts = secrets_for(c, "sh", nsec, ns) + decoys_for(c, "sh", c.r.randint(1, 2), ns)
    helpers = fillers_for(c, "sh", c.r.randint(1, 2), ns)  # function definitions go first
    b = Block().add("#!/usr/bin/env bash").add(f"# {c.r.choice(['Nightly backup', 'Deploy helper', 'Database migration', 'Seed data'])}"
                                              f" for {c.company}.").add("set -euo pipefail").blank()
    b.extend(join_parts(helpers + interleave(c, parts)))
    return b


def compose_docker(c, path, nsec):
    ns = Names()
    h = c.hexs(64)
    ver = c.ver()
    b = Block().add("# syntax=docker/dockerfile:1.7").add(f"FROM python:3.12-slim@sha256:{h} AS base", D(h))
    b.add(f"ARG APP_VERSION={ver}", D(ver)).add("WORKDIR /app").add("COPY requirements.txt .")
    for p in secrets_for(c, "docker", nsec, ns):
        b.extend(p)
    if c.r.random() < 0.5:
        b.add("ENV PIP_INDEX_URL=https://pypi.org/simple", D("https://pypi.org/simple"))
    b.add("COPY . .").add("RUN useradd --system --uid 10001 app").add("USER app").add("EXPOSE 8080")
    b.add(f"LABEL org.opencontainers.image.authors=\"platform@{c.pub}\"", D(f"platform@{c.pub}"))
    b.add('CMD ["python", "-m", "app"]')
    return b


def compose_md_runbook(c, path, nsec, de=False):
    ns = Names()
    fill = MD_FILL_DE if de else MD_FILL_EN
    title = f"Betriebshandbuch {c.r.choice(c.svcs).title()}" if de else f"{c.r.choice(c.svcs).title()} runbook"
    c.md_de = de
    parts = secrets_for(c, "md", nsec, ns) + decoys_for(c, "md", c.r.randint(1, 3), ns)
    c.md_de = False
    parts += [Block().add(s) for s in c.r.sample(fill, 2)]
    b = Block().add(f"# {title}").blank()
    heads = (["## Deployment", "## Zugänge", "## Störungen", "## Rollback"] if de
             else ["## Deploy", "## Access", "## Incidents", "## Rollback"])
    parts = interleave(c, parts)
    per = max(1, (len(parts) + len(heads) - 1) // len(heads))
    for i, h in enumerate(heads):
        chunk = parts[i * per:(i + 1) * per]
        if not chunk:
            continue
        b.add(h).blank()
        for p in chunk:
            b.extend(p).blank()
    while b.rows and not b.rows[-1][0]:
        b.rows.pop()
    return b


def compose_md_network(c, path, nsec):
    m = "unseen:docs-host"
    b = Block()
    www, status = f"www.{c.pub}", f"status.{c.pub}"
    if c.lang_de:
        b.add("# Netzwerk").blank()
        b.add(f"Öffentlich erreichbar sind nur `{www}` (Webseite) und `{status}` (Statusseite).", D(www), D(status))
        b.add(f"Alle anderen Namen unter `{c.pub}` sind Split-Horizon-Einträge: sie lösen nur im Büro-VPN", D(c.pub))
        b.add("und in der Produktions-VPC auf und gehören nicht in Tickets mit externen Dienstleistern.").blank()
        b.add("| Dienst | Adresse | Hinweis |").add("|---|---|---|")
    else:
        b.add("# Network overview").blank()
        b.add(f"Only `{www}` (website) and `{status}` (status page) are public.", D(www), D(status))
        b.add(f"Every other name under `{c.pub}` is split-horizon DNS: it resolves only inside the office VPN", D(c.pub))
        b.add("and the production VPC. Do not paste these names into tickets with external vendors.").blank()
        b.add("| Service | Host | Notes |").add("|---|---|---|")
    for _ in range(max(1, nsec)):
        c.local_usage[m] += 1
        h = c.dhost()
        c.docs_hosts_in_doc.append(h)
        b.add(f"| {c.r.choice(['Grafana', 'Build cache', 'Reporting API', 'Artifact store', 'Wiki'])} | `{h}` | "
              f"{c.r.choice(['port 8443', 'basic auth', 'read replica', 'nginx'])} |", S(hcat(h), m, [h]))
    b.blank()
    a, bb = c.r.sample(PUBLIC_IPS[:3], 2)
    b.add((f"Die CI-Runner nutzen die öffentlichen Resolver {a} und {bb}." if c.lang_de
           else f"CI runners use the public resolvers {a} and {bb}."), D(a), D(bb))
    return b


def compose_md_pii(c, path, nsec):
    m = "unseen:pii"
    b = Block()
    de = c.lang_de
    b.add("# Ansprechpartner" if de else "# Contacts").blank()
    b.add("| Rolle | Name | Telefon | E-Mail |" if de else "| Role | Name | Phone | Email |").add("|---|---|---|---|")
    sup = f"support@{c.pub}"
    b.add(f"| Support | {'Support-Team' if de else 'Support team'} | – | {sup} |", D(sup))
    rows = max(1, nsec // 3)
    for _ in range(rows):
        p = c.person()
        c.local_usage[m] += 3
        role = c.r.choice(["Rufbereitschaft", "Datenschutz", "Buchhaltung"] if de else ["On-call", "Privacy", "Accounting"])
        b.add(f"| {role} | {p['name']} | {p['phone']} | {p['email']} |", S("PII", m, [p["name"]]), S("PII", m, [p["phone"]]),
              S("PII", m, [p["email"]]))
    b.blank()
    p = c.person()
    c.local_usage[m] += 2
    ex = "GB33BUKB20201555555555"
    if de:
        b.add(f"Erstattungen über 5.000 EUR gehen auf {p['iban']} (Kontoinhaber {p['name']}); die Beispiel-IBAN in der "
              f"Bankdoku ist {ex}.", S("PII", m, [p["iban"]]), S("PII", m, [p["name"]]), D(ex))
    else:
        b.add(f"Refunds above 5,000 EUR go to {p['iban']} (account holder {p['name']}); the bank's example IBAN is {ex}.",
              S("PII", m, [p["iban"]]), S("PII", m, [p["name"]]), D(ex))
    p2 = c.person()
    c.local_usage[m] += 1
    b.add((f"Leihgeräte bitte zurück an {p2['address']} (Homeoffice), nicht an die Musterstraße 1, 12345 Musterstadt."
           if de else f"Return loaner laptops to {p2['address']} (home office), not to Musterstraße 1, 12345 Musterstadt."),
          S("PII", m, [p2["address"]]), D("Musterstraße 1, 12345 Musterstadt"))
    return b


def compose_json_fixture(c, path, nsec):
    m = "unseen:pii"
    recs = []
    n = max(1, nsec // 3)
    for i in range(n):
        p = c.person()
        c.local_usage[m] += 3
        recs.append({"model": f"crm.{c.entity}holder", "pk": i + 1,
                     "fields": {"full_name": JV(p["name"], S("PII", m, [p["name"]])),
                                "email": JV(p["email"], S("PII", m, [p["email"]])),
                                "iban": JV(p["iban"], S("PII", m, [p["iban"]])),
                                "created": f"2026-0{c.r.randint(1, 9)}-1{c.r.randint(0, 9)}T09:00:00Z"}})
    recs.append({"model": f"crm.{c.entity}holder", "pk": n + 1,
                 "fields": {"full_name": JV("Erika Mustermann", D("Erika Mustermann")),
                            "email": JV("erika.mustermann@example.com", D("erika.mustermann@example.com")),
                            "iban": JV("GB33BUKB20201555555555", D("GB33BUKB20201555555555")),
                            "created": "2026-01-01T00:00:00Z"}})
    return json_rows(recs)


def compose_py_pii(c, path, nsec):
    m = "unseen:pii"
    b = Block().add(f'"""Fixtures for the {c.r.choice(c.svcs)} export tests."""').add("import pytest").blank()
    b.add("CUSTOMERS = [")
    n = max(1, nsec // 3)
    for i in range(n):
        p = c.person()
        c.local_usage[m] += 3
        b.add(f'    {{"id": {i + 1}, "name": "{p["name"]}", "email": "{p["email"]}", "phone": "{p["phone"]}"}},',
              S("PII", m, [p["name"]]), S("PII", m, [p["email"]]), S("PII", m, [p["phone"]]))
    b.add(f'    {{"id": {n + 1}, "name": "Max Mustermann", "email": "max@example.org", "phone": "+1 555 0100"}},',
          D("Max Mustermann"), D("max@example.org"), D("+1 555 0100"))
    b.add("]").blank().blank()
    b.text('''
        @pytest.fixture
        def customers():
            return [dict(c) for c in CUSTOMERS]


        def test_export_has_no_iban(customers):
            assert all("iban" not in c for c in customers)
        ''')
    return b


def compose_ts_pii(c, path, nsec):
    m = "unseen:pii"
    b = Block().add("// Mock users for the component tests.").add("export const mockUsers = [")
    n = max(1, nsec // 3)
    for i in range(n):
        p = c.person()
        c.local_usage[m] += 3
        b.add(f'  {{ id: "u-{i + 1}", fullName: "{p["name"]}", email: "{p["email"]}", iban: "{p["iban"]}" }},',
              S("PII", m, [p["name"]]), S("PII", m, [p["email"]]), S("PII", m, [p["iban"]]))
    b.add('  { id: "u-demo", fullName: "Jane Doe", email: "jane.doe@example.com", iban: "" },', D("Jane Doe"),
          D("jane.doe@example.com"))
    b.add("];")
    return b


# ------------------------------------------------------------------------------------------------ archetypes
# (path template, composer, (min secrets, max secrets))
ARCHETYPES = {
    "python-service": [
        ("pyproject.toml", "pyproject", (0, 1)),
        ("src/@pkg@/settings.py", "py", (2, 3)),
        ("src/@pkg@/clients/@svc@.py", "py", (1, 3)),
        ("src/@pkg@/jobs/@svc2@_sync.py", "py", (1, 2)),
        ("tests/test_@svc@_export.py", "py_pii", (3, 5)),
        ("tests/fixtures/@entity@s.json", "json_fixture", (3, 5)),
        ("config/@env@.yaml", "yaml", (2, 3)),
        ("deploy/compose.yaml", "compose", (1, 3)),
        (".env.@env@", "env", (1, 3)),
        ("conf/@pkg@.ini", "ini", (1, 2)),
        ("scripts/@verb@.sh", "sh", (1, 3)),
        ("Dockerfile", "docker", (0, 2)),
        ("docs/RUNBOOK.md", "md_runbook", (1, 3)),
        ("web/static/@svc@-widget.js", "js", (1, 2)),
        ("config/settings.json", "json", (1, 2)),
    ],
    "node-web": [
        ("package.json", "package_json", (0, 2)),
        ("src/config.js", "js", (2, 3)),
        ("src/api/@svc@Client.ts", "ts", (1, 3)),
        ("src/db/connection.ts", "ts", (1, 2)),
        ("server/@svc2@.js", "js", (1, 2)),
        ("test/fixtures/@entity@s.json", "json_fixture", (3, 5)),
        ("test/mocks/users.ts", "ts_pii", (3, 5)),
        (".env", "env", (1, 3)),
        (".github/workflows/deploy.yaml", "workflow", (1, 2)),
        ("Dockerfile", "docker", (0, 2)),
        ("docs/SETUP.md", "md_runbook", (1, 3)),
        ("scripts/seed.sh", "sh", (1, 2)),
        ("config/default.toml", "toml", (1, 3)),
        ("config/app.yaml", "yaml", (1, 3)),
    ],
    "go-service": [
        ("cmd/@svc@/main.go", "go_main", (1, 2)),
        ("internal/config/config.go", "go", (2, 3)),
        ("internal/store/@svc2@.go", "go", (1, 2)),
        ("configs/@svc@.yaml", "yaml", (1, 3)),
        ("configs/@svc@.toml", "toml", (1, 2)),
        ("deploy/compose.yaml", "compose", (1, 3)),
        ("deploy/.env.@env@", "env", (1, 2)),
        ("scripts/migrate.sh", "sh", (1, 3)),
        ("Dockerfile", "docker", (0, 2)),
        ("docs/ARCHITECTURE.md", "md_runbook", (1, 2)),
        ("testdata/@entity@s.json", "json_fixture", (3, 5)),
        ("tools/report.py", "py", (1, 2)),
        ("web/app.js", "js", (1, 2)),
        ("deploy/settings.json", "json", (1, 2)),
    ],
    "java-spring": [
        ("src/main/resources/application.properties", "properties", (1, 3)),
        ("src/main/resources/application-@env@.yaml", "yaml", (1, 3)),
        ("src/main/java/com/@slug@/@pkgj@/config/@Cls@Config.java", "java", (2, 3)),
        ("src/main/java/com/@slug@/@pkgj@/client/@Svc@Client.java", "java", (1, 2)),
        ("src/test/resources/fixtures/@entity@s.json", "json_fixture", (3, 5)),
        ("gradle.properties", "properties", (0, 1)),
        ("Dockerfile", "docker", (0, 2)),
        ("docs/BETRIEB.md", "md_runbook_de", (1, 3)),
        ("scripts/deploy.sh", "sh", (1, 3)),
        ("ops/compose.yaml", "compose", (1, 2)),
        ("ops/ldap.ini", "ini", (1, 2)),
        ("tools/export.py", "py", (1, 2)),
        ("frontend/src/api.ts", "ts", (1, 2)),
        ("ops/.env.@env@", "env", (1, 2)),
    ],
}
ARCH_ORDER = ["python-service", "node-web", "go-service", "java-spring"]


def compose_file(c, comp, path, nsec):
    if comp == "py":
        return compose_py(c, path, nsec)
    if comp == "js":
        return compose_js(c, path, nsec)
    if comp == "ts":
        return compose_js(c, path, nsec, ts=True)
    if comp == "go":
        return compose_go(c, path, nsec, Path(path).parent.name)
    if comp == "go_main":
        return compose_go(c, path, nsec, "main")
    if comp == "java":
        return compose_java(c, path, nsec)
    if comp == "yaml":
        return compose_yaml(c, path, nsec)
    if comp == "compose":
        return compose_compose(c, path, nsec)
    if comp == "workflow":
        return compose_workflow(c, path, nsec)
    if comp == "json":
        return compose_json(c, path, nsec)
    if comp == "package_json":
        return compose_package_json(c, path, nsec)
    if comp == "toml":
        return compose_toml(c, path, nsec)
    if comp == "pyproject":
        return compose_pyproject(c, path, nsec)
    if comp == "env":
        return compose_env(c, path, nsec)
    if comp == "properties":
        return compose_properties(c, path, nsec)
    if comp == "ini":
        return compose_ini(c, path, nsec)
    if comp == "sh":
        return compose_sh(c, path, nsec)
    if comp == "docker":
        return compose_docker(c, path, nsec)
    if comp == "md_runbook":
        return compose_md_runbook(c, path, nsec)
    if comp == "md_runbook_de":
        return compose_md_runbook(c, path, nsec, de=True)
    if comp == "md_network":
        return compose_md_network(c, path, nsec)
    if comp == "md_pii":
        return compose_md_pii(c, path, nsec)
    if comp == "json_fixture":
        return compose_json_fixture(c, path, nsec)
    if comp == "py_pii":
        return compose_py_pii(c, path, nsec)
    if comp == "ts_pii":
        return compose_ts_pii(c, path, nsec)
    raise GenError(f"unknown composer {comp}")


# ------------------------------------------------------------------------------------------------ repo assembly
def render(block):
    lines = [t for t, _ in block.rows]
    while lines and not lines[-1]:
        lines.pop()
    text = "\n".join(lines) + "\n"
    secrets, decoys, also = [], [], {}
    for i, (t, marks) in enumerate(block.rows[:len(lines)], 1):
        for mk in marks:
            if isinstance(mk, S):
                secrets.append((i, mk))
            elif isinstance(mk, D):
                decoys.append((i, mk))
            elif isinstance(mk, A):
                also.setdefault(id(mk.s), []).append(i)
    for i, (t, marks) in enumerate(block.rows[len(lines):], len(lines) + 1):
        if marks:
            raise GenError("marks on trailing blank rows")
    return text, secrets, decoys, also


def build_repo(seed, idx, attempt, taken, usage):
    c = Ctx(seed, idx, attempt, taken, usage)
    arch = ARCH_ORDER[idx % len(ARCH_ORDER)]
    pool = list(ARCHETYPES[arch])
    svc, svc2 = c.svcs[0], c.svcs[1]
    fields = {"pkg": c.slug + "_" + svc, "svc": svc, "svc2": svc2, "env": c.env, "entity": c.entity,
              "verb": c.r.choice(["backup", "deploy", "rotate_logs", "sync_assets"]), "slug": c.slug,
              "pkgj": svc, "Cls": svc.title(), "Svc": svc2.title()}
    extra = []
    if c.docs_zone:
        extra.append((c.r.choice(["docs/network.md", "docs/NETZWERK.md", "docs/infrastructure.md"]), "md_network", (1, 2)))
    if c.r.random() < 0.3:
        extra.append((c.r.choice(["docs/contacts.md", "docs/KONTAKTE.md"]), "md_pii", (3, 5)))
    nfiles = c.r.randint(MIN_FILES, MAX_FILES)
    k = max(0, min(len(pool), nfiles - len(extra)))
    chosen = c.r.sample(pool, k) + extra
    # docs-host secrets go into config files composed BEFORE the network doc; compose the doc last
    chosen.sort(key=lambda x: x[1] == "md_network")
    files = {}
    for ptpl, comp, (lo, hi) in chosen:
        path = T(ptpl, **fields)
        nsec = c.r.randint(lo, hi)
        block = compose_file(c, comp, path, nsec)
        files[path] = block
    order = sorted(files)
    rendered = {p: render(files[p]) for p in order}
    return c, arch, rendered


def label_repo(repo_id, rendered):
    secrets, decoys = [], []
    sid = 1
    for path, (text, ss, ds, also) in rendered.items():
        for line, s in ss:
            secrets.append({"id": sid, "file": path, "multiline": False, "source": "synthetic", "line": line,
                            "category": s.category, "mutation": s.mutation, "forms": s.forms})
            sid += 1
        for line, d in ds:
            decoys.append({"file": path, "source": "synthetic", "line": line, "value": d.value})
    return {"repo": repo_id, "secrets": secrets, "decoys": decoys}


# ------------------------------------------------------------------------------------------------ verification
def parse_inprocess(path, text):
    """True/False for types we check in-process, None otherwise."""
    ext = Path(path).suffix.lower()
    try:
        if ext == ".py":
            ast.parse(text)
        elif ext == ".json":
            json.loads(text)
        elif ext == ".toml" and tomllib:
            tomllib.loads(text)
        elif ext in (".yaml", ".yml") and yaml:
            list(yaml.safe_load_all(text))
        else:
            return None
        return True
    except Exception as e:  # noqa: BLE001
        raise GenError(f"{path}: does not parse: {e}") from e


def verify_rendered(rendered, nfiles_range=(MIN_FILES, MAX_FILES)):
    n = len(rendered)
    if not nfiles_range[0] <= n <= nfiles_range[1]:
        raise GenError(f"repo has {n} files")
    form_files = {}  # form -> set of files where it is labelled
    for path, (text, ss, ds, also) in rendered.items():
        parse_inprocess(path, text)
        lines = text.split("\n")
        for line, s in ss:
            if not s.forms:
                raise GenError(f"{path}:{line}: secret without forms")
            for f in s.forms:
                if "\n" in f:
                    raise GenError(f"{path}:{line}: form with newline")
            if s.forms[0] not in lines[line - 1]:
                raise GenError(f"{path}:{line}: first form {s.forms[0]!r} not on its line {lines[line - 1]!r}")
            owned = [line] + also.get(id(s), [])
            for f in s.forms:
                total = text.count(f)
                inside = sum(lines[i - 1].count(f) for i in owned)
                if total != inside:
                    raise Collision(f"{path}: form {f!r} occurs outside its lines")
                if total:
                    form_files.setdefault(f, set()).add(path)
        for line, d in ds:
            ln = lines[line - 1]
            if d.value not in ln:
                raise GenError(f"{path}:{line}: decoy {d.value!r} not on its line")
            spans = []
            for _, s in ss:
                for f in s.forms:
                    start = ln.find(f)
                    while f and start >= 0:
                        spans.append((start, start + len(f)))
                        start = ln.find(f, start + 1)
            ok = False
            start = ln.find(d.value)
            while start >= 0:
                if not any(a < start + len(d.value) and start < b for a, b in spans):
                    ok = True
                    break
                start = ln.find(d.value, start + 1)
            if not ok:
                raise Collision(f"{path}:{line}: decoy {d.value!r} overlaps a secret")
    for f, labelled in form_files.items():
        if len(f) < 8:
            continue
        for path, (text, *_rest) in rendered.items():
            if path not in labelled and f in text:
                raise Collision(f"form {f!r} also occurs unlabelled in {path}")


def find_yaml_python():
    cands = [os.environ.get("DISGUISE_YAML_PYTHON", "")] + ["/usr/bin/python3", "python3.12", "python3.11", "python3.10",
                                                             "python3.9", "python3"]
    for p in cands:
        exe = shutil.which(p) if p else None
        if not exe:
            continue
        try:
            if subprocess.run([exe, "-c", "import yaml"], capture_output=True, timeout=30).returncode == 0:
                return exe
        except (OSError, subprocess.SubprocessError):
            continue
    return None


YAML_CHECK = r'''
import json, sys, yaml
bad = []
for p in sys.argv[1:]:
    try:
        list(yaml.safe_load_all(open(p, encoding="utf-8").read()))
    except Exception as e:
        bad.append([p, str(e)[:300]])
print(json.dumps(bad))
'''


def external_checks(out_dir, paths, log=print):
    """yaml (if not in-process), node --check for .js, gofmt -e for .go. Returns which checkers ran."""
    ran = []
    ymls = [p for p in paths if p.suffix.lower() in (".yaml", ".yml")]
    if ymls and yaml is None:
        exe = find_yaml_python()
        if exe:
            for i in range(0, len(ymls), 200):
                r = subprocess.run([exe, "-c", YAML_CHECK, *map(str, ymls[i:i + 200])], capture_output=True, text=True, timeout=300)
                bad = json.loads(r.stdout or "[]") if r.returncode == 0 else [["?", r.stderr[-500:]]]
                if bad:
                    raise GenError(f"yaml does not parse: {bad[:5]}")
            ran.append(f"yaml({exe})")
        else:
            log("warning: PyYAML not available, .yaml files not parse-checked")
    elif ymls:
        ran.append("yaml")
    node = shutil.which("node")
    jss = [p for p in paths if p.suffix.lower() == ".js"]
    if node and jss:
        for p in jss:
            r = subprocess.run([node, "--check", str(p)], capture_output=True, text=True, timeout=60)
            if r.returncode != 0:
                raise GenError(f"{p}: node --check failed: {r.stderr[-400:]}")
        ran.append("node")
    elif jss:
        log("warning: node not available, .js files not checked")
    gofmt = shutil.which("gofmt")
    gos = [p for p in paths if p.suffix.lower() == ".go"]
    if gofmt and gos:
        r = subprocess.run([gofmt, "-e", "-l", *map(str, gos)], capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise GenError(f"gofmt -e failed: {r.stderr[-800:]}")
        ran.append("gofmt")
    return ran


def dev_overlap(labels_by_repo, companies):
    """Values and company names must not come from bench/dev (if it is there)."""
    dev = ROOT / "bench" / "dev"
    if not dev.is_dir():
        return None
    vals = set()
    for lab in sorted(dev.glob("*.labels.json")):
        d = json.loads(lab.read_text())
        for s in d["secrets"]:
            vals.update(s["forms"])
        for x in d["decoys"]:
            if "value" in x:
                vals.add(x["value"])
    blob = "\0".join(sorted(vals)).lower()
    bad = []
    for rid, lab in labels_by_repo.items():
        for s in lab["secrets"]:
            for f in s["forms"]:
                if len(f) >= 8 and f in vals:
                    bad.append((rid, f))
    for co in companies:
        if co.lower() in blob:
            bad.append(("company", co))
    return bad


# ------------------------------------------------------------------------------------------------ main
def repo_id(seed, idx):
    return "u" + hashlib.sha1(f"unseen:{seed}:{idx}".encode()).hexdigest()[:7]


def generate(out: Path, seed=DEFAULT_SEED, repos=DEFAULT_REPOS, external=True, log=print):
    """Generate into a staging dir next to `out`, verify, then replace `out` (only if it is ours or empty)."""
    out = Path(out).resolve()
    if out.exists() and any(out.iterdir()) and not (out / "MANIFEST.json").exists():
        raise GenError(f"{out} exists, is not empty and has no MANIFEST.json; refusing to overwrite")
    out.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=f".{out.name}.gen-", dir=out.parent))
    try:
        manifest = _generate_into(stage, seed, repos, external, log)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    if out.exists():
        shutil.rmtree(out)
    stage.rename(out)
    return manifest


def _generate_into(out: Path, seed, repos, external, log):
    usage = Counter()
    taken = set()
    labels_by_repo, written = {}, []
    stats = {"repos": [], "archetypes": Counter(), "mutations": Counter(), "categories": Counter(), "decoys": 0, "files": 0}
    for idx in range(repos):
        rid = repo_id(seed, idx)
        for attempt in range(50):
            try:
                c, arch, rendered = build_repo(seed, idx, attempt, taken, usage)
                verify_rendered(rendered)
                break
            except Collision as e:
                last = e
                continue
        else:
            raise GenError(f"{rid}: no collision-free attempt: {last}")
        taken.add(c.slug)
        usage.update(c.local_usage)
        lab = label_repo(rid, rendered)
        labels_by_repo[rid] = lab
        for path, (text, *_r) in rendered.items():
            p = out / rid / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(text.encode("utf-8"))
            written.append(p)
        (out / f"{rid}.labels.json").write_text(json.dumps(lab, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        stats["repos"].append({"repo": rid, "archetype": arch, "company": c.company, "attempt": attempt,
                               "files": len(rendered), "secrets": len(lab["secrets"]), "decoys": len(lab["decoys"])})
        stats["archetypes"][arch] += 1
        stats["files"] += len(rendered)
        stats["decoys"] += len(lab["decoys"])
        for s in lab["secrets"]:
            stats["mutations"][s["mutation"]] += 1
            stats["categories"][s["category"]] += 1
    checks = ["py", "json"] + (["toml"] if tomllib else []) + (["yaml"] if yaml else [])
    if external:
        checks += [x for x in external_checks(out, written, log) if x not in checks]
    overlap = dev_overlap(labels_by_repo, [r["company"] for r in stats["repos"]])
    if overlap:
        raise GenError(f"values or names overlap bench/dev: {overlap[:10]}")
    manifest = {"generator": "eval/disguise_gen.py", "version": GEN_VERSION, "seed": seed, "repos": repos,
                "files": stats["files"], "secrets": sum(stats["mutations"].values()), "decoys": stats["decoys"],
                "parse_checked": checks, "dev_overlap_checked": overlap is not None,
                "archetypes": dict(sorted(stats["archetypes"].items())),
                "mutations": dict(sorted(stats["mutations"].items())),
                "categories": dict(sorted(stats["categories"].items())), "repo_list": stats["repos"]}
    (out / "MANIFEST.json").write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    # the repos contain test_*.py fixtures: keep a bare `pytest` at the repo root from collecting them
    (out / "conftest.py").write_text('# generated by eval/disguise_gen.py: benchmark data, not tests\n'
                                     'collect_ignore_glob = ["*"]\n', encoding="utf-8")
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=Path, default=ROOT / "bench" / "unseen")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--repos", type=int, default=DEFAULT_REPOS)
    ap.add_argument("--no-external", action="store_true", help="skip node/gofmt/external-yaml checks")
    a = ap.parse_args(argv)
    try:
        man = generate(a.out, a.seed, a.repos, external=not a.no_external, log=lambda s: print(s, file=sys.stderr))
    except GenError as e:
        print(f"disguise_gen: FAILED: {e}", file=sys.stderr)
        return 1
    print(json.dumps({k: man[k] for k in ("seed", "repos", "files", "secrets", "decoys", "parse_checked", "dev_overlap_checked",
                                          "archetypes", "mutations", "categories")}, indent=1, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
