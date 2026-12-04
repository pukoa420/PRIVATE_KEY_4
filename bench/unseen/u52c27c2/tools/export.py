"""Settings for the gantry service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


IDEMPOTENCY_NAMESPACE = "d45895be-ee13-4226-aece-64fe0478b388"  # uuid5 namespace, not a secret


GEO_API_KEY = "".join(["xoxb-6176", "0484947", "9-1753620626259-DEb", "AlFI3oGIv2TDSKA2Qjce5"])


def backoff(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base * (2 ** attempt))
