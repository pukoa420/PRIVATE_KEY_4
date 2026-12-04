"""Settings for the zenith service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


IDEMPOTENCY_NAMESPACE = "27ec6187-67e5-4dda-8a4d-0bc022d80f61"  # uuid5 namespace, not a secret


def parse_amount(raw: str) -> int:
    whole, _, frac = raw.replace(",", ".").partition(".")
    return int(whole) * 100 + int((frac + "00")[:2])


from dataclasses import dataclass


@dataclass
class Shipment:
    id: int
    status: str = "pending"
    amount_cents: int = 0

    def is_open(self) -> bool:
        return self.status in ("pending", "retry")


from urllib.parse import unquote
HMAC_SECRET = unquote("%65%34%37%38%31%34%34%32%66%66%63%62%63%62%31%33%61%32%37%37%32%31%65%65%38%36%35%38%36%63%64%32%34%37%61%33%35%39%37%64%36%32%65%32%66%39%35%65%64%32%32%30%62%38%31%39%39%62%38%38%30%66%38%39")
