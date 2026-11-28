"""Settings for the fathom service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


UPSTREAM_STATUS = "https://fonts.gstatic.com/"


UPSTREAM_REF = (
    "bCsAJz7US4x"
    "BMXxgCiUDqVu6O2MzJf1jkCNHHLKtRpR"
)


def parse_amount(raw: str) -> int:
    whole, _, frac = raw.replace(",", ".").partition(".")
    return int(whole) * 100 + int((frac + "00")[:2])


LOCAL_REDIS = "redis://127.0.0.1:6379/0"  # docker-compose default


TEST_CARD = "4242 4242 4242 4242"  # public test card number
