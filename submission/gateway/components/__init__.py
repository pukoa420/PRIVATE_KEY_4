"""Auto-imports every module in this package so their @register decorators run.

A module that fails to import is reported on stderr and skipped; a config that names one of its
components then fails loudly at load time (unknown component).
"""
from __future__ import annotations

import importlib
import pkgutil
import sys
import traceback

IMPORT_ERRORS: dict = {}

for _mod in sorted(pkgutil.iter_modules(__path__), key=lambda m: m.name):
    if _mod.name.startswith("_"):
        continue
    try:
        importlib.import_module(f"{__name__}.{_mod.name}")
    except Exception:  # noqa: BLE001
        IMPORT_ERRORS[_mod.name] = traceback.format_exc()
        print(f"[pgw] component module {_mod.name} failed to import:\n{IMPORT_ERRORS[_mod.name]}", file=sys.stderr)
