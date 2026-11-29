"""Anonymization levels for the ACP agent, and a gateway entry point that applies one.

    python acp/levels.py --level medium sanitize --in DIR --out DIR --map mapping.json
    python acp/levels.py restore --in DIR --out DIR --map mapping.json

The ACP agent routes High to the submission gateway. This standalone CLI uses the starter regex
for High and subsets of its rules for Medium and Low. Paranoid always runs the repo's gateway with
configs/PARANOID.json (the v2 rules plus stricter ones that also mask decoys), here and in the agent.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "starter"))
import detectors  # noqa: E402
import gateway  # noqa: E402

DEFAULT_LEVEL = "high"
PARANOID_GATEWAY = ROOT / "gateway" / "cli.py"
PARANOID_CONFIG = ROOT / "configs" / "PARANOID.json"


@dataclass(frozen=True)
class Level:
    name: str
    description: str


# Display order in Air: strongest first. High stays the default (DEFAULT_LEVEL).
LEVELS = {
    "paranoid": Level("Paranoid anonymization", "Masks everything High masks and also what the default rules keep on "
                              "purpose: password hashes, weak or placeholder passwords under any credential key, "
                              "key and credential files, every email, IBAN and card number, names in attributions, "
                              "and every private or unknown IP and hostname. Over-masks on purpose."),
    "high": Level("High anonymization", "Default. Uses the offline submission rules to mask credentials, private infrastructure "
                          "and personal data."),
    "medium": Level("Medium anonymization", "Masks known token formats, private keys, credentials in URLs and values assigned to "
                              "strong keywords (password, secret, token, API key, client secret, access or private key, "
                              "credential). Weak keywords such as pass, pwd, auth, salt and nonce are not masked."),
    "low": Level("Low anonymization", "Masks only unambiguous formats: vendor tokens (AWS, GitHub, Slack, Stripe, Google, GitLab), "
                        "JWTs and private key blocks. Fastest; passwords in plain assignments stay visible."),
}

STRONG_KEYWORD_RE = re.compile(
    r"(?i)(?:password|passwd|secret|token|api[_\-]?key|apikey|credential|private[_\-]?key|"
    r"access[_\-]?key|client[_\-]?secret)[\w\-]*[\"']?\s*(?::=|=>|[:=])\s*[\"']?([^\s\"',;`)\]}]{4,})")


def known_spans(text: str):
    return [m.span() for m in detectors.KNOWN_RE.finditer(text)]


def pem_spans(text: str):
    spans = []
    for m in detectors.PEM_RE.finditer(text):  # one span per body line, never across a newline
        offset = m.start(1)
        for line in m.group(1).split("\n"):
            if line.strip():
                spans.append((offset, offset + len(line)))
            offset += len(line) + 1
    return spans


def value_spans(rx: re.Pattern, text: str, rel: str):
    """Same filters as the starter's keyword and URL rules."""
    in_code = Path(rel).suffix.lower() in detectors.CODE_EXT
    spans = []
    for m in rx.finditer(text):
        value = m.group(1)
        if "(" in value or value.endswith("\\") or detectors.PLACEHOLDER_LIKE.match(value):
            continue
        # in code an unquoted value is an identifier, not a literal
        if rx is not detectors.URL_CRED_RE and in_code and text[m.start(1) - 1] not in "\"'":
            continue
        spans.append(m.span(1))
    return spans


def low_spans(text: str, rel: str):
    return known_spans(text) + pem_spans(text)


def medium_spans(text: str, rel: str):
    return (low_spans(text, rel) + value_spans(detectors.URL_CRED_RE, text, rel)
            + value_spans(STRONG_KEYWORD_RE, text, rel))


DETECTORS = {
    "high": "regex",
    "medium": "level-medium",
    "low": "level-low",
}
detectors.REGISTRY["level-medium"] = lambda repo, files: {rel: medium_spans(t, rel) for rel, t in files.items()}
detectors.REGISTRY["level-low"] = lambda repo, files: {rel: low_spans(t, rel) for rel, t in files.items()}


def paranoid_command() -> list[str]:
    return [sys.executable, str(PARANOID_GATEWAY), "--config", str(PARANOID_CONFIG)]


def gateway_command(level: str) -> list[str]:
    if level not in LEVELS:
        raise ValueError(f"Unknown anonymization level: {level}")
    if level == "paranoid":
        return paranoid_command()
    return [sys.executable, str(Path(__file__).resolve()), "--level", level]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--level", default=DEFAULT_LEVEL, choices=list(LEVELS))
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("sanitize", "restore"):
        command = sub.add_parser(name)
        command.add_argument("--in", dest="src", required=True, type=Path)
        command.add_argument("--out", dest="dst", required=True, type=Path)
        command.add_argument("--map", dest="map", required=True, type=Path)
    args = parser.parse_args()
    if args.level == "paranoid":
        command = [*paranoid_command(), args.cmd, "--in", str(args.src), "--out", str(args.dst), "--map", str(args.map)]
        raise SystemExit(subprocess.call(command))
    if args.cmd == "sanitize":
        gateway.sanitize(args.src, args.dst, args.map, DETECTORS[args.level])
    else:
        gateway.restore(args.src, args.dst, args.map)


if __name__ == "__main__":
    main()
