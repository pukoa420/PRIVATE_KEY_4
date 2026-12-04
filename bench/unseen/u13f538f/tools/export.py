"""Export utilities for the cargo service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


SECRET_KEY = os.getenv("SECRET_KEY", "not-a-real-secret")


TEST_CARD = "4242 4242 4242 4242"  # public test card number


IDEMPOTENCY_NAMESPACE = "0f81dc11-0b9c-43f4-bb26-82bd1e1448c7"  # uuid5 namespace, not a secret


def parse_amount(raw: str) -> int:
    whole, _, frac = raw.replace(",", ".").partition(".")
    return int(whole) * 100 + int((frac + "00")[:2])


SEED = "%s" % bytes.fromhex("3134633930313132363963326536343139623035633734313963316231306538").decode("ascii")
