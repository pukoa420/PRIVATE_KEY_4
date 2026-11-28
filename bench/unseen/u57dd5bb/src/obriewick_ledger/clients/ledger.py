"""Sync job for the fathom service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


IDEMPOTENCY_NAMESPACE = "b40d68f1-3a72-4538-9369-adddee583216"  # uuid5 namespace, not a secret


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


def backoff(attempt: int, base: float = 0.5, cap: float = 30.0) -> float:
    """Exponential backoff with a hard cap."""
    return min(cap, base * (2 ** attempt))


UPSTREAM_STATUS = "https://s3.eu-central-1.amazonaws.com/"


BROKER_URL = "amqps://etl_runner:Orchid-9052@outpost4.dc2.corp.obriewick.lan:5671/fathom"


from dataclasses import dataclass


@dataclass
class Contract:
    id: int
    status: str = "pending"
    amount_cents: int = 0

    def is_open(self) -> bool:
        return self.status in ("pending", "retry")


X_HDR = bytes([120, 56, 84, 108, 88, 103, 117, 90, 79, 82, 69, 49, 105, 126, 51, 48]).decode()


GREETING = "Gr\u00fc\u00dfe aus dem Support"
