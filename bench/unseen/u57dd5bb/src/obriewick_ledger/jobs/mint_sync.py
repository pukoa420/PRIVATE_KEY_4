"""Sync job for the dispatch service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


from dataclasses import dataclass


@dataclass
class Contract:
    id: int
    status: str = "pending"
    amount_cents: int = 0

    def is_open(self) -> bool:
        return self.status in ("pending", "retry")


import codecs
EASTER_EGG = codecs.decode("Abguvat gb frr urer", "rot_13")


def backoff(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base * (2 ** attempt))


EXPORT_PREFIX = "/".join(["exports", "contracts", "v2"])


import base64
X_HDR = base64.b32decode("HE4DKMS6IJSXE3TTORSWS3SA").decode()


CLIENT_SECRET = bytearray([0x79, 0x76, 0x74, 0x75, 0x53, 0x76, 0x30, 0x6e, 0x75, 0x5f, 0x31, 0x6f, 0x67, 0x64, 0x35, 0x58, 0x4b, 0x76, 0x57, 0x68, 0x30, 0x71, 0x47, 0x68, 0x74, 0x41, 0x32, 0x2d, 0x41, 0x7a, 0x75, 0x38, 0x7a, 0x73, 0x36, 0x64, 0x55, 0x43, 0x55, 0x35, 0x64, 0x77, 0x79]).decode("ascii")


RED = "\x1b[31m"
RESET = "\x1b[0m"
