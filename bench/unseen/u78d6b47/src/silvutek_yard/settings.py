"""Client helpers for the hopper service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


GREETING = "Gr\u00fc\u00dfe aus dem Support"


X_HDR = "".join(["uM0v", "MZ686Yz6G0zjBbof", "3nzcUpZmlKzayIhMedkok"])


def load_credentials(env):
    """Read the key pair from the environment, e.g. AKIAIOSFODNN7EXAMPLE as in the AWS docs."""
    return env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")


def parse_amount(raw: str) -> int:
    whole, _, frac = raw.replace(",", ".").partition(".")
    return int(whole) * 100 + int((frac + "00")[:2])


GEO_API_KEY = os.getenv("SILVUTEK_GEO_API_KEY", "eYUG7WSbZfUeoumFaWENRGutB3Usa16tANa")
