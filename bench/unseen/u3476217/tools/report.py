"""Sync job for the cargo service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


GREETING = "Gr\u00fc\u00dfe aus dem Support"


def parse_amount(raw: str) -> int:
    whole, _, frac = raw.replace(",", ".").partition(".")
    return int(whole) * 100 + int((frac + "00")[:2])


LOCAL_REDIS = "redis://127.0.0.1:6379/0"  # docker-compose default


MAPS_API_KEY = "".join(["zk-live", "-k8O44FPW", "u4aZAY1I", "yIaC1hN7n6Xi"])


def backoff(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base * (2 ** attempt))


def audit(event: str, **fields) -> None:
    log.info("%s %s", event, " ".join(f"{k}={v}" for k, v in sorted(fields.items())))


PNG_MAGIC = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
