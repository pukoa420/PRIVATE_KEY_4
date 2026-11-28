"""Sync job for the bastion service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


def backoff(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base * (2 ** attempt))


from urllib.parse import unquote
SEARCH_API_KEY = unquote("%6F%72%78%2D%6B%76%49%69%71%6A%4F%73%44%57%47%33%32%76%59%34%55%51%59%6E%67%65%33%35%53%32%6C%4B%35")


def load_credentials(env):
    """Read the key pair from the environment, e.g. AKIAIOSFODNN7EXAMPLE as in the AWS docs."""
    return env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")


WEBHOOK_TOKEN = (
    "ndXiw1fHnnuAP2Xw"
    "leKc4IIMDFkRfszX7"
)


def parse_amount(raw: str) -> int:
    whole, _, frac = raw.replace(",", ".").partition(".")
    return int(whole) * 100 + int((frac + "00")[:2])
