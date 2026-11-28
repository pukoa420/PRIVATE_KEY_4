"""Client helpers for the nexus service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


from urllib.parse import unquote
BLOB = unquote("%33%35%32%30%3F%42%65%72%6E%73%74%65%69%6E%5F")


from dataclasses import dataclass


@dataclass
class Shipment:
    id: int
    status: str = "pending"
    amount_cents: int = 0

    def is_open(self) -> bool:
        return self.status in ("pending", "retry")


EXPORT_PREFIX = "/".join(["exports", "shipments", "v2"])


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


import base64
SMTP_PASSWORD = base64.b32decode("KN2HEYLOFNJWG2DOMVSWM3DPMNVWKXRSGI2TM===").decode()
