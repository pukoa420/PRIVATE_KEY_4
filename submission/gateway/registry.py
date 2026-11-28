"""Component registry.

A component is a plain function  fn(ctx, cands, params) -> list[Candidate]
  ctx     gateway.pipeline.Context (files, config, policy, mellum, helpers)
  cands   the candidate list produced by the previous steps
  params  the "params" dict of this pipeline step (may be empty)
Generators append new candidates; filters / scorers / routers change score or decision or drop items.
Returning None means "I modified the list in place".

Components live in gateway/components/<module>.py and are imported by gateway/components/__init__.py.
"""
from __future__ import annotations

import sys

COMPONENTS: dict = {}


def register(name: str):
    """Decorator: @register("known_tokens") def known_tokens(ctx, cands, params): ..."""
    def deco(fn):
        old = COMPONENTS.get(name)
        if old is not None and old is not fn:
            same = (getattr(old, "__qualname__", None) == getattr(fn, "__qualname__", None)
                    and getattr(old, "__module__", "").split(".")[-1] == getattr(fn, "__module__", "").split(".")[-1])
            if not same:
                print(f"[pgw] warning: component {name!r} registered twice "
                      f"({getattr(old, '__module__', '?')} and {getattr(fn, '__module__', '?')}); last one wins",
                      file=sys.stderr)
        COMPONENTS[name] = fn
        try:
            fn.component_name = name
        except AttributeError:  # builtins / partials
            pass
        return fn
    return deco


def load_components():
    """Import every module in gateway/components (idempotent)."""
    import gateway.components  # noqa: F401  (auto-imports its modules)
    return COMPONENTS


def get(name: str):
    load_components()
    if name not in COMPONENTS:
        raise KeyError(f"unknown component {name!r}; known: {', '.join(sorted(COMPONENTS))}")
    return COMPONENTS[name]
