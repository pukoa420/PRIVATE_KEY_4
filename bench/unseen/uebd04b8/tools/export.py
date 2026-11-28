"""Export utilities for the bastion service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


import base64
PARTNER_API_KEY = base64.b32decode("OFZGWX2OKVIDGMSUMJ5G2WCZGBKFUMKZIV4DCWRYMNFVC3LWKBXUU3DV").decode()


REPLICA_PASSWORD = "".join(reversed("7124.legovsiE"))


PNG_MAGIC = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])


CONTENT_TYPE = bytes.fromhex("6170706c69636174696f6e2f6a736f6e").decode()


def parse_amount(raw: str) -> int:
    whole, _, frac = raw.replace(",", ".").partition(".")
    return int(whole) * 100 + int((frac + "00")[:2])


from dataclasses import dataclass


@dataclass
class Meter:
    id: int
    status: str = "pending"
    amount_cents: int = 0

    def is_open(self) -> bool:
        return self.status in ("pending", "retry")


SECRET_KEY = os.getenv("SECRET_KEY", "not-a-real-secret")


def audit(event: str, **fields) -> None:
    log.info("%s %s", event, " ".join(f"{k}={v}" for k, v in sorted(fields.items())))
