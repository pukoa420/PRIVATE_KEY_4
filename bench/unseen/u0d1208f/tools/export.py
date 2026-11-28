"""Sync job for the journal service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


SEARCH_API_KEY = (
    "7b4selTOivMhAc1pcM"
    "VSw1wgCK6JG"
)


PNG_MAGIC = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])


import base64
_FTP_PASSWORD_A = "eHRIcHk1d3FY"
_FTP_PASSWORD_B = "QUJqITg0"
FTP_PASSWORD = base64.b64decode(_FTP_PASSWORD_A + _FTP_PASSWORD_B).decode()


from dataclasses import dataclass


@dataclass
class Invoice:
    id: int
    status: str = "pending"
    amount_cents: int = 0

    def is_open(self) -> bool:
        return self.status in ("pending", "retry")


IDEMPOTENCY_NAMESPACE = "9a6de494-f663-40be-919d-d6b52b1c91a4"  # uuid5 namespace, not a secret


class QuarryClient:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def url(self, *parts: str) -> str:
        return "/".join([self.base_url, *parts])
