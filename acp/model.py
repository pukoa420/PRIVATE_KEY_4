"""Send sanitized text to an OpenAI-compatible Chat Completions provider."""
from __future__ import annotations

import json
import os
import shlex
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4

DEFAULT_UPSTREAM = "https://api.openai.com/v1"
GROQ_UPSTREAM = "https://api.groq.com/openai/v1"
GROQ_MODEL = "openai/gpt-oss-20b"
ENV_FILE = Path(__file__).resolve().parents[1] / ".env"


def load_provider_env():
    names = {"OPENAI_BASE_URL", "OPENAI_MODEL", "OPENAI_API_KEY", "GROQ_API_KEY", "GROQ_KEY"}
    if not ENV_FILE.is_file():
        return
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        name, _, raw_value = line.lstrip().removeprefix("export ").partition("=")
        name = name.strip()
        if name not in names or name in os.environ:
            continue
        try:
            values = shlex.split(raw_value, comments=True)
        except ValueError:
            raise ValueError(f"Invalid {name} in .env") from None
        if len(values) > 1:
            raise ValueError(f"Invalid {name} in .env")
        if values:
            os.environ[name] = values[0]


def groq_key():
    return os.environ.get("GROQ_API_KEY") or os.environ.get("GROQ_KEY")


def upstream_url():
    default = GROQ_UPSTREAM if groq_key() else DEFAULT_UPSTREAM
    base_url = os.environ.get("OPENAI_BASE_URL", default).rstrip("/")
    parsed = urlsplit(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.query or parsed.fragment:
        raise ValueError("OPENAI_BASE_URL must be an HTTP(S) URL without a query or fragment")
    suffix = "/chat/completions"
    return base_url if parsed.path.endswith(suffix) else base_url + suffix


def upstream_model(url):
    default = GROQ_MODEL if urlsplit(url).hostname == "api.groq.com" else None
    return os.environ.get("OPENAI_MODEL") or default


def upstream_key(url):
    if urlsplit(url).hostname == "api.groq.com" and (key := groq_key()):
        return key
    return os.environ.get("OPENAI_API_KEY")


def write_debug_log(path: Path, turn: str, stage: str, payload: dict):
    line = json.dumps({"turn": turn, "stage": stage, "payload": payload}) + "\n"
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o600), "a", encoding="utf-8") as log:
        log.write(line)


def answer(prompt: str, debug_log: Path | None = None) -> str:
    url = upstream_url()
    headers = {"Content-Type": "application/json", "User-Agent": "MellumPrivacyGateway/0.1"}
    if key := upstream_key(url):
        headers["Authorization"] = f"Bearer {key}"
    payload = {
        "model": upstream_model(url),
        "messages": [{"role": "user", "content": prompt}],
        "stream": False,
    }
    request = Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    if debug_log is not None:
        turn = uuid4().hex
        write_debug_log(debug_log, turn, "sanitized_request", payload)
    with urlopen(request, timeout=60) as response:
        result = json.load(response)
    if debug_log is not None:
        write_debug_log(debug_log, turn, "unrestored_response", result)
    text = result["choices"][0]["message"]["content"]
    if not isinstance(text, str):
        raise ValueError("Expected a text reply from the provider")
    return text


def configure_provider():
    load_provider_env()
    upstream = upstream_url()
    if not upstream_model(upstream):
        raise ValueError("Set OPENAI_MODEL before starting the agent")
    if urlsplit(upstream).hostname in {"api.openai.com", "api.groq.com"} and not upstream_key(upstream):
        raise ValueError("Set the API key for the configured provider before starting the agent")
