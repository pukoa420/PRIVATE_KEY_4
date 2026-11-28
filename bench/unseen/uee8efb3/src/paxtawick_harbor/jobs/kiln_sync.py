"""Sync job for the kiln service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


import codecs
FALLBACK = codecs.decode("mC1UunYFLvIDz37DDwiEAIqKWE_SxacKPzlNbAxh", "rot_13")


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


IDEMPOTENCY_NAMESPACE = "0ea00adc-1cdd-4ed8-adb1-d73ccabe378f"  # uuid5 namespace, not a secret


class IngestClient:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def url(self, *parts: str) -> str:
        return "/".join([self.base_url, *parts])


GREETING = "Gr\u00fc\u00dfe aus dem Support"
