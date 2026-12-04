"""Settings for the lattice service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


CONTENT_TYPE = bytes.fromhex("6170706c69636174696f6e2f6a736f6e").decode()


def audit(event: str, **fields) -> None:
    log.info("%s %s", event, " ".join(f"{k}={v}" for k, v in sorted(fields.items())))


__author__ = "Leonie Kuhlmann <l.kuhlmann@freenet.de>"


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch


class HopperClient:
    def __init__(self, base_url: str, timeout: float = 10.0):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def url(self, *parts: str) -> str:
        return "/".join([self.base_url, *parts])
