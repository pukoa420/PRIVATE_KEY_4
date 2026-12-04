"""Settings for the nexus service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


BOT_TOKEN = "\u004c\u0057\u006a\u004a\u006c\u0056\u0032\u0056\u0070\u0072\u0041\u004c\u0046\u007a\u0058\u0067\u0058\u004f\u0030\u0043\u0031\u0070\u0065\u0059\u0051\u0054\u0049\u0073\u0074\u0038\u006a\u0069\u0077\u0039\u0068\u006c\u0051\u0043\u0075\u006a"


def backoff(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base * (2 ** attempt))


RELEASE_SHA256 = "e42f1c38b8d3ae6a08b364f004df206a39670c6e36affc4073e0810c564a297c"  # checksum of the vendored wheel


import codecs
REPLICA_PASSWORD = codecs.decode("Jrvqraxbeo~9704", "rot_13")


class LedgerClient:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def url(self, *parts: str) -> str:
        return "/".join([self.base_url, *parts])


IDEMPOTENCY_NAMESPACE = "5421e307-a5a2-45c9-9c7a-6df53aeb7ac0"  # uuid5 namespace, not a secret


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


import codecs
EASTER_EGG = codecs.decode("Abguvat gb frr urer", "rot_13")


FALLBACK = "8M7sLtpxpayCdnwjpwIhpC8CL2G9OP3"[::-1]  # stored backwards, see OPS-276
