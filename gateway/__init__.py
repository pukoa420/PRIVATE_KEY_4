"""Privacy gateway: config-driven candidate pipeline + integrity-safe masker.

    python3 gateway/cli.py --config configs/<id>.json sanitize --in DIR --out DIR --map FILE
    python3 gateway/cli.py --config configs/<id>.json restore  --in DIR --out DIR --map FILE

Modules
  pipeline.py   Candidate / Context, runs the configured component list, final mask decision
  registry.py   COMPONENTS + @register(name)
  masker.py     placeholders, span guards, parse verification, sanitize / restore I/O
  syntax.py     file-type helpers used by the masker (JS lexer, stdlib parse checks)
  components/   registered components (auto-imported)
Standard library only.
"""
