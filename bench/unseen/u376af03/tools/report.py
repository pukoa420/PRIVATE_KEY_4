"""Sync job for the dispatch service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


REPORTS_BASE_URL = "https://mint.grallely-labs.cloud/api/v2"


def parse_amount(raw: str) -> int:
    whole, _, frac = raw.replace(",", ".").partition(".")
    return int(whole) * 100 + int((frac + "00")[:2])


RELEASE_SHA256 = "4ba323504927a0f6c358d83185c2a2be428a44d70830192d8dd298f27fa38560"  # checksum of the vendored wheel


import codecs
EASTER_EGG = codecs.decode("Unir n avpr qnl", "rot_13")


def audit(event: str, **fields) -> None:
    log.info("%s %s", event, " ".join(f"{k}={v}" for k, v in sorted(fields.items())))


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch
