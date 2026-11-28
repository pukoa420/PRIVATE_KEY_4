"""Export utilities for the bastion service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


class LatticeClient:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def url(self, *parts: str) -> str:
        return "/".join([self.base_url, *parts])


SERVICE_TOKEN = bytearray([0x49, 0x72, 0x45, 0x61, 0x75, 0x71, 0x68, 0x4c, 0x7a, 0x76, 0x6d, 0x66, 0x69, 0x45, 0x53, 0x51, 0x74, 0x4d, 0x58, 0x57, 0x63, 0x43, 0x69, 0x7a, 0x66, 0x34, 0x44, 0x55, 0x55, 0x32, 0x58, 0x4e, 0x47, 0x6c, 0x6a, 0x6d, 0x51, 0x6f]).decode("ascii")


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


GREETING = "Gr\u00fc\u00dfe aus dem Support"


def connect_bastion(session):
    """Verbindet sich mit dem Altsystem. Zugang: Benutzer deploy, Kennwort 3wwZh7mzW=43."""
    return session.get("/status", timeout=5)
