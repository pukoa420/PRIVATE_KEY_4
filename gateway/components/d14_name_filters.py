"""D-14 name filters: masked values that are names, not secrets, are kept.

Runs after calibration, on candidates already decided "mask" (PII, hosts and IPs are not touched):

  d14_name_filters
    symbolic   a name built from words / short codes joined by - _ . with at least one ALL-CAPS word
               (curve names, test-case ids, DLL names, enum constants: RSA-OAEP-2, BOB_secp160r2_PUB) is a
               reference to a key, not key material. A long random segment (sk_live_<random>) keeps it a
               secret, and lower-case word chains (correct-horse-battery) stay passphrases.
    ui_text    a letters-only value in a localisation file (lang/, locales/, i18n/, *.po, *.strings, ...) is a
               translated UI label ("Contraseña", "senha"). Outside localisation files a non-ASCII word can be
               a real password, so it is kept masked there.
"""
from __future__ import annotations

import re

from gateway.registry import register

PII_KINDS = {"internal_host", "internal_ip", "email", "phone", "iban", "person_name", "address"}
SYMBOLIC = re.compile(r"[A-Za-z][A-Za-z0-9]*(?:[-_.][A-Za-z0-9]+)+")
SEGMENT_OK = re.compile(r"[A-Za-z]+|[0-9]+|[A-Za-z0-9]{1,16}")
LOCALE_PATH = re.compile(r"(?i)(?:^|/)(?:lang|langs|locale|locales|i18n|l10n|translations?|messages)/|"
                         r"\.(?:strings|po|pot|resx|xliff|xlf|arb)$")


def is_symbolic(value: str) -> bool:
    if not SYMBOLIC.fullmatch(value):
        return False
    segs = re.split(r"[-_.]", value)
    return all(SEGMENT_OK.fullmatch(g) for g in segs) and any(re.fullmatch(r"[A-Z]{2,}", g) for g in segs)


def is_ui_text(value: str, rel: str) -> bool:
    if not LOCALE_PATH.search(rel.replace("\\", "/")):
        return False
    return all(c.isalpha() or c == " " for c in value) and any(c.isalpha() for c in value)


@register("d14_name_filters")
def d14_name_filters(ctx, cands, params):
    for c in cands:
        if c.decision != "mask" or c.kind in PII_KINDS:
            continue
        if is_symbolic(c.value):
            c.decision, c.features["d14"] = "keep", "symbolic"
        elif is_ui_text(c.value, c.file):
            c.decision, c.features["d14"] = "keep", "ui_text"
    return cands
