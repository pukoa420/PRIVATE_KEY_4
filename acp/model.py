"""Send sanitized text to an OpenAI-compatible Chat Completions provider."""
from __future__ import annotations

import json
import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path
from threading import Event
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

DEFAULT_UPSTREAM = "https://api.openai.com/v1"
GROQ_UPSTREAM = "https://api.groq.com/openai/v1"
GROQ_MODEL = "openai/gpt-oss-120b"
ENV_FILE = Path(__file__).resolve().parents[1] / ".env"
MAX_RATE_LIMIT_RETRIES = 3
MAX_RATE_LIMIT_WAIT_SECONDS = 6.0


@dataclass
class RateLimitBudget:
    remaining_seconds: float = MAX_RATE_LIMIT_WAIT_SECONDS


class ProviderError(RuntimeError):
    pass


class RateLimitError(ProviderError):
    pass


def provider_error_details(error: HTTPError, *, capture_generation: bool = False) -> dict:
    details = {"status": error.code}
    request_id = error.headers.get("x-request-id", "") if error.headers else ""
    if re.fullmatch(r"req_[A-Za-z0-9_-]{1,96}", request_id):
        details["request_id"] = request_id
    retry_after = error.headers.get("Retry-After", "") if error.headers else ""
    if re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,3})?", retry_after):
        details["retry_after_seconds"] = float(retry_after)
    if error.code == 429 and error.headers:
        for resource in ("requests", "tokens"):
            remaining = error.headers.get(f"x-ratelimit-remaining-{resource}", "")
            if re.fullmatch(r"[0-9]{1,12}", remaining):
                details[f"remaining_{resource}"] = int(remaining)
    limit = 1024 * 1024 if capture_generation else 16384
    try:
        body = error.read(limit + 1)
        if len(body) > limit:
            details["body_too_large"] = True
            return details
        payload = json.loads(body)
    except (OSError, ValueError):
        return details
    info = payload.get("error") if isinstance(payload, dict) else None
    if isinstance(info, dict):
        for field in ("code", "type"):
            value = info.get(field)
            if isinstance(value, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,63}", value):
                details[field] = value
        message = info.get("message")
        if capture_generation and error.code == 400:
            for field in ("message", "failed_generation"):
                if field in info:
                    details[field] = info[field]
        if isinstance(message, str):
            for phrase, category in (("tool choice is none", "unexpected_tool_call"),
                                     ("was not in request.tools", "unknown_tool"),
                                     ("schema", "schema_validation")):
                if phrase in message.lower():
                    details["diagnostic"] = category
                    break
    return details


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


def chat(messages: list[dict], tools: list[dict], debug_log: Path | None, turn: str,
         *, cancelled: Event, tool_choice: str | None = None,
         retry_budget: RateLimitBudget | None = None) -> dict:
    url = upstream_url()
    model = upstream_model(url)
    headers = {"Content-Type": "application/json", "User-Agent": "MellumPrivacyGateway/0.1"}
    if key := upstream_key(url):
        headers["Authorization"] = f"Bearer {key}"
    retried_parse = False
    rate_limit_retries = 0
    if retry_budget is None:
        retry_budget = RateLimitBudget()
    while not cancelled.is_set():
        payload = {"model": model, "stream": False, "messages": messages, "tools": tools}
        if urlsplit(url).hostname == "api.groq.com" and model in {"openai/gpt-oss-20b", GROQ_MODEL}:
            payload["parallel_tool_calls"] = False
            payload["reasoning_effort"] = "low"
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice
        if retried_parse:
            payload["temperature"] = 0.2
        request = Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
        if debug_log is not None:
            write_debug_log(debug_log, turn, "sanitized_request", payload)
        try:
            with urlopen(request, timeout=60) as response:
                result = json.load(response)
        except HTTPError as error:
            with error:
                details = provider_error_details(error, capture_generation=debug_log is not None)
            details["model"] = model
            delay = details.get("retry_after_seconds")
            if error.code == 429 and delay is not None and rate_limit_retries < MAX_RATE_LIMIT_RETRIES:
                # Leave a small margin for the provider's rate-limit window to roll over.
                wait = delay + 0.25
                if wait <= retry_budget.remaining_seconds:
                    details["retry_wait_seconds"] = wait
            if debug_log is not None:
                write_debug_log(debug_log, turn, "provider_error", details)
            code = details.get("code") or details.get("type")
            if error.code == 400 and code in {"output_parse_failed", "tool_use_failed"} and not retried_parse:
                retried_parse = True
                continue
            if "retry_wait_seconds" in details:
                rate_limit_retries += 1
                retry_budget.remaining_seconds -= details["retry_wait_seconds"]
                cancelled.wait(details["retry_wait_seconds"])
                continue
            suffix = f" ({code})" if code else ""
            if error.code == 429 and delay is not None:
                suffix += f". Retry after {delay:g} seconds"
            error_type = RateLimitError if error.code == 429 else ProviderError
            raise error_type(f"The model provider returned HTTP {error.code}{suffix}") from None
        if debug_log is not None:
            write_debug_log(debug_log, turn, "unrestored_response", result)
        return result["choices"][0]["message"]
    raise ProviderError("Model request cancelled")


def configure_provider():
    load_provider_env()
    upstream = upstream_url()
    if not upstream_model(upstream):
        raise ValueError("Set OPENAI_MODEL before starting the agent")
    if urlsplit(upstream).hostname in {"api.openai.com", "api.groq.com"} and not upstream_key(upstream):
        raise ValueError("Set the API key for the configured provider before starting the agent")
