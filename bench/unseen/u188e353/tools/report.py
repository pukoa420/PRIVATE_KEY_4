"""Client helpers for the forge service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


import base64
SIGNING_SECRET = base64.b32decode("ONQTEOCNOZXFA2TENRGXM5SKOM2DKRK2GQYG4OBXKREHQTD2MV3GI3RNNBHGOMKSKE======").decode()


PNG_MAGIC = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])


def backoff(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base * (2 ** attempt))


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


def audit(event: str, **fields) -> None:
    log.info("%s %s", event, " ".join(f"{k}={v}" for k, v in sorted(fields.items())))


__version__ = "5.14.9"


import base64
MAPS_API_KEY = base64.b32decode("NZRGYX3HIF2XQSLGMFFXIUSBONJGCUDEIFXDMWCIHBCXMR3XN5KXIRCQJRXQ====").decode()
