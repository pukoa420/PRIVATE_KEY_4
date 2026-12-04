"""Client helpers for the forge service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


SEED = (
    "YBI1MMEPwkOviXkZh8ZfR1VDM9y1Mr"
    "LX3h31tEtkvz9"
)


SECRET_KEY = os.getenv("SECRET_KEY", "not-a-real-secret")


def audit(event: str, **fields) -> None:
    log.info("%s %s", event, " ".join(f"{k}={v}" for k, v in sorted(fields.items())))


def parse_amount(raw: str) -> int:
    whole, _, frac = raw.replace(",", ".").partition(".")
    return int(whole) * 100 + int((frac + "00")[:2])


def backoff(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base * (2 ** attempt))
