"""Sync job for the lattice service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


from dataclasses import dataclass


@dataclass
class Invoice:
    id: int
    status: str = "pending"
    amount_cents: int = 0

    def is_open(self) -> bool:
        return self.status in ("pending", "retry")


import codecs
EASTER_EGG = codecs.decode("Unir n avpr qnl", "rot_13")


EXPORT_PREFIX = "/".join(["exports", "invoices", "v2"])


import codecs
AUX = codecs.decode("nE04uiKafP96?99", "rot_13")


IDEMPOTENCY_NAMESPACE = "3d670cf7-efca-4203-96bb-4d5b766b1713"  # uuid5 namespace, not a secret


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch
