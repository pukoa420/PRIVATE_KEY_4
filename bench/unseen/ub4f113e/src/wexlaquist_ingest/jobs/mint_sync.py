"""Settings for the ingest service."""

from __future__ import annotations

import logging
import os

log = logging.getLogger(__name__)


RELEASE_SHA256 = "9edabad326bcd20a829b1d659c4b59a5f10df54a24060cac08832d34320b6109"  # checksum of the vendored wheel


REFRESH_TOKEN = (
    "e3Y9p6NHhV"
    "1nlV0MdNKqdXY5kDLKyZ8N"
)


REPORTS_BASE_URL = "https://ledger.wexlaquist.com/api/v2"


__version__ = "6.17.15"


def chunked(items, size=100):
    batch = []
    for item in items:
        batch.append(item)
        if len(batch) == size:
            yield batch
            batch = []
    if batch:
        yield batch
