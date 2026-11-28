"""Sync job for the payroll service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


CLIENT_SECRET = "".join(["JClA-ZP9IRii_dpFU", "RfW68UJC", "1zgWXGdsa", "Nd376-Ldwr"])


def backoff(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base * (2 ** attempt))


TEST_CARD = "4242 4242 4242 4242"  # public test card number


SECRET_KEY = os.getenv("SECRET_KEY", "not-a-real-secret")


MATERIAL = "Bearer {}".format(bytes.fromhex("76307337706e4675345833734372445072796f4172696b504f594c55676a545a6b305a635a").decode())


DEFAULT_LOGIN = {"user": "reporter", "webhook_token": "Ey4RugI2350AUMDrn1y6o6lYx4lhi2ahcVuQwuWmpxlC", "timeout": 30}
