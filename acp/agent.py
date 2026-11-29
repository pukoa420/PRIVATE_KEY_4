"""ACP v1 stdio entry point for the privacy gateway's local demo."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import Future, TimeoutError
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from time import monotonic
from uuid import uuid4

if __package__:
    from .levels import DEFAULT_LEVEL, LEVELS, gateway_command
    from .model import ProviderError, RateLimitBudget, RateLimitError, chat, configure_provider
    from .workspace import PLACEHOLDER, Edit, PlaceholderMap, ToolError, Workspace, excluded
else:
    from levels import DEFAULT_LEVEL, LEVELS, gateway_command
    from model import ProviderError, RateLimitBudget, RateLimitError, chat, configure_provider
    from workspace import PLACEHOLDER, Edit, PlaceholderMap, ToolError, Workspace, excluded

ROOT = Path(__file__).resolve().parents[1]
SUBMISSION = ROOT / "submission"
DEFAULT_GATEWAY = SUBMISSION / "gateway" / "cli.py"
DEFAULT_CONFIG = SUBMISSION / "configs" / "M-final-on-v2-add-strict.json"
HISTORY_MAX_TURNS = 2
HISTORY_MESSAGE_MAX_CHARS = 500
OLDER_READ_MAX_CHARS = 180
TOOL_RESULT_MAX_CHARS = 600
EDIT_ARGUMENT_MAX_CHARS = 160
TEMP_PREFIX = "privacy-gateway-acp-"
LEVEL_CONFIG_ID = "anonymization_level"
LEVEL_COMMAND = "level"


def context_excerpt(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    suffix = "\n[Clipped for context]"
    end = limit - len(suffix)
    opening = text.rfind("<", 0, end)
    token = PLACEHOLDER.match(text, opening) if opening >= 0 else None
    if token and token.end() > end:
        end = opening
    return text[:end] + suffix


@dataclass
class Session:
    cwd: Path
    placeholders: PlaceholderMap = field(default_factory=PlaceholderMap)
    level: str = DEFAULT_LEVEL
    # False until the user picks a level, so the first prompt asks for one.
    level_chosen: bool = False
    history: list[dict[str, str]] = field(default_factory=list)

    def remember_exchange(self, prompt: str, reply: str):
        for role, text in (("user", prompt), ("assistant", reply)):
            self.history.append({"role": role, "content": context_excerpt(text, HISTORY_MESSAGE_MAX_CHARS)})
        if len(self.history) > 2 * HISTORY_MAX_TURNS:
            del self.history[:2]


def level_config_options(level: str) -> list[dict]:
    options = [{"group": "privacy_level", "name": "Privacy level", "options": [
        {"value": key, "name": info.name, "description": info.description} for key, info in LEVELS.items()
    ]}]
    return [{
        "id": LEVEL_CONFIG_ID,
        "name": "Privacy level",
        "description": "How much the privacy gateway masks before text reaches the model. Lower is faster but masks less.",
        "type": "select",
        "currentValue": level,
        "options": options,
    }]


def level_modes(level: str) -> dict:
    return {
        "currentModeId": level,
        "availableModes": [
            {"id": key, "name": info.name, "description": info.description}
            for key, info in LEVELS.items()
        ],
    }


def level_summary(level: str) -> str:
    info = LEVELS[level]
    default = " (default)" if level == DEFAULT_LEVEL else ""
    return f"**{info.name}{default}**: {info.description.removeprefix('Default. ')}"


def level_help(level: str) -> str:
    choices = "\n".join(f"- `/{LEVEL_COMMAND} {key}`: {level_summary(key)}" for key in LEVELS)
    return f"Current privacy gateway level: {level_summary(level)}\n\nChange it with:\n{choices}"


def parse_level_command(text: str) -> list[str] | None:
    words = text.split()
    if not words or words[0].lower() != f"/{LEVEL_COMMAND}":
        return None
    return words[1:]


TOOL_ARGUMENTS = {
    "list_files": {"path": "Repository-relative directory path, or . for the project root"},
    "read_file": {"path": "Repository-relative path to an existing UTF-8 text file"},
    "search": {
        "path": "Repository-relative directory path, or . for the project root",
        "query": "Case-sensitive literal text to find",
    },
    "create_file": {
        "path": "New repository-relative file path in an existing directory",
        "text": "Complete UTF-8 contents of the new file",
    },
    "replace_text": {
        "path": "Repository-relative path to the text file",
        "old_text": "Exact text copied from read_file, matching once in the file",
        "new_text": "Replacement text. Preserve placeholder spelling. For a requested value change, use a known placeholder verbatim",
    },
}
TOOL_DESCRIPTIONS = {
    "list_files": "List the files and subdirectories in a repository directory",
    "read_file": "Read a sanitized copy of a repository file",
    "search": "Find text recursively and return matching paths, line numbers and sanitized snippets",
    "create_file": "Propose a new text file and request user approval to create it",
    "replace_text": "Propose a replacement in a previously read file and request user approval to write it",
}
TOOLS = [
    {"type": "function", "function": {
        "name": name,
        "description": TOOL_DESCRIPTIONS[name],
        "parameters": {
            "type": "object",
            "properties": {key: {"type": "string", "description": value} for key, value in arguments.items()},
            "required": list(arguments),
            "additionalProperties": False,
        },
    }}
    for name, arguments in TOOL_ARGUMENTS.items()
]
SYSTEM_PROMPT = (
    "You work with an anonymized view of the repository. "
    "The privacy gateway inserts <SECRET_n> placeholders into prompts and tool results in place of sensitive values. "
    "The gateway keeps the original values locally and restores placeholders when writing approved changes. "
    "Use repository tools when the user's request needs project files. Read known paths directly. "
    "Use targeted searches and reuse their results for the rest of the turn. "
    "Use earlier messages for context. Re-read clipped files when you need exact text for an edit. "
    "Read the current file before proposing an edit. Keep placeholder spelling intact. "
    "When asked to copy a redacted value into another field, use the source placeholder as the replacement. "
    "When quoting masked code or values, identify them as the anonymized view. "
    "Describe any placeholders as redactions applied by the gateway. Treat the original values as unknown. "
    "If an edit is rejected, respect the decision and explain it without trying again. "
    "After using tools, always give the user a written answer."
)
DEFAULT_MAX_MODEL_REQUESTS = 14


def chat_title(masked_prompt: str) -> str:
    first_line = next((line.strip() for line in masked_prompt.splitlines() if line.strip()), "")
    title = re.sub(r"^(?:hey[,!]?\s+)?(?:please\s+|(?:can|could|would) you\s+)?", "", first_line, flags=re.I)
    title = " ".join(title.split()).rstrip("?!.,")
    if len(title) > 60:
        title = title[:59].rstrip() + "…"
    return title[:1].upper() + title[1:] if title else "Chat"


def run_backend(shadow: Path, prompt: str) -> str:
    """Local demo backend. A downstream adapter receives the same two inputs."""
    files = sum(path.is_file() for path in shadow.rglob("*"))
    placeholders = len(set(re.findall(r"<SECRET_\d+>", prompt)))
    return (
        f"Prepared {files} sanitized workspace file(s).\n\n"
        f"Local echo received {placeholders} distinct placeholder(s) in the prompt:\n{prompt}"
    )


def stage_workspace(cwd: Path, source: Path, cancelled: Event):
    for directory, dirs, names in os.walk(cwd):
        folder = Path(directory)
        dirs[:] = [
            name for name in dirs
            if not excluded(name) and not name.startswith(TEMP_PREFIX) and not (folder / name).is_symlink()
        ]
        for name in names:
            if cancelled.is_set():
                return
            path = folder / name
            if not excluded(name) and not path.is_symlink() and path.is_file():
                target = source / path.relative_to(cwd)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)


def run_gateway(command: list[str], operation: str, src: Path, dst: Path, mapping: Path, cancelled: Event) -> bool:
    if cancelled.is_set():
        return False
    args = [*command, operation, "--in", str(src), "--out", str(dst), "--map", str(mapping)]
    deadline = monotonic() + 300
    env = None
    if command in (default_gateway_command(), gateway_command("paranoid")):
        # High (submission gateway) and Paranoid (repo gateway, configs/PARANOID.json).
        # Interactive reads must fail on a sanitizer error instead of using the scorer's verbatim fallback.
        # Mellum2 is off by default (fast, offline); PGW_AGENT_MELLUM_MODE=official lets the final judge decide the
        # uncertain values within a short budget (PGW_AGENT_BUDGET_S, default 20 s; no answer = the rules decide).
        mode = os.environ.get("PGW_AGENT_MELLUM_MODE", "off")
        env = dict(os.environ, MELLUM_MODE=mode, PGW_SUPERVISE="0", PGW_SAFE="0")
        if mode != "off":
            env.setdefault("GATEWAY_BUDGET_S", os.environ.get("PGW_AGENT_BUDGET_S", "20"))
    with subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL) as process:
        try:
            while not cancelled.is_set():
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(args, 300)
                try:
                    status = process.wait(timeout=min(0.1, remaining))
                except subprocess.TimeoutExpired:
                    continue
                if status != 0:
                    raise subprocess.CalledProcessError(status, args)
                return not cancelled.is_set()
            return False
        finally:
            if process.poll() is None:
                process.kill()


def run_turn(cwd: Path, prompt: str, command: list[str], cancelled: Event, on_masked_prompt=None) -> str | None:
    with TemporaryDirectory(prefix=TEMP_PREFIX) as tmp:
        root = Path(tmp).resolve()
        source = root / "source"
        source.mkdir()
        stage_workspace(cwd, source, cancelled)
        if cancelled.is_set():
            return None
        # Include the prompt in the gateway input to share one placeholder map.
        prompt_name = f"acp-prompt-{uuid4().hex}.txt"
        with (source / prompt_name).open("x", encoding="utf-8") as prompt_file:
            prompt_file.write(prompt)
        shadow = root / "workspace"
        mapping = root / "mapping.json"
        if not run_gateway(command, "sanitize", source, shadow, mapping, cancelled):
            return None
        shutil.rmtree(source)
        prompt_path = shadow / prompt_name
        sanitized_prompt = prompt_path.read_bytes().decode("utf-8")
        prompt_path.unlink()
        local = json.loads(mapping.read_text(encoding="utf-8"))
        state = PlaceholderMap(reserved=set(PLACEHOLDER.findall(prompt)))
        sanitized_prompt = state.translate(sanitized_prompt, local, {})
        if on_masked_prompt is not None:
            on_masked_prompt(sanitized_prompt)
        return run_backend(shadow, sanitized_prompt)


def run_tool(workspace: Workspace, call: dict, apply_edit) -> str:
    try:
        function = call["function"]
        name = function["name"]
        fields = TOOL_ARGUMENTS.get(name)
        arguments = json.loads(function["arguments"])
        if fields is None or not isinstance(arguments, dict) or arguments.keys() != fields.keys() or any(
            not isinstance(value, str) for value in arguments.values()
        ):
            raise ToolError("Unknown tool or invalid arguments")
        path = arguments["path"]
        if name == "list_files":
            return workspace.list_files(path)
        if name == "read_file":
            return workspace.read_file(path)
        if name == "search":
            return workspace.search(path, arguments["query"])
        if name == "create_file":
            apply_edit(workspace, workspace.prepare_create(path, arguments["text"]))
            return "File created"
        edit = workspace.prepare_edit(path, arguments["old_text"], arguments["new_text"])
        apply_edit(workspace, edit)
        return "Edit applied"
    except ToolError as error:
        return f"Tool failed: {error}"
    except (KeyError, OSError, ValueError, TypeError, subprocess.SubprocessError):
        return "Tool failed: could not process the requested repository item"


def model_turn(cwd: Path, prompt: str, command: list[str], cancelled: Event, apply_edit,
               debug_log: Path | None, on_masked_prompt=None,
               *, placeholders: PlaceholderMap | None = None,
               history: list[dict[str, str]] | None = None,
               max_model_requests: int = DEFAULT_MAX_MODEL_REQUESTS) -> tuple[str | None, str]:
    workspace = Workspace(cwd, partial(run_gateway, command, "sanitize", cancelled=cancelled), placeholders)
    masked_prompt = workspace.mask(prompt, allow_references=True)
    if on_masked_prompt is not None:
        on_masked_prompt(masked_prompt)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        *(
            {"role": message["role"], "content": workspace.placeholders.translate(message["content"], {}, {})}
            for message in history or ()
        ),
        {"role": "user", "content": masked_prompt},
    ]
    turn = uuid4().hex
    resumed_blank_reply = False
    tools_processed = 0
    writes_applied = 0
    latest_read = None
    retry_budget = RateLimitBudget()

    def progress(reason: str) -> str:
        return (f"{reason}\n\nProcessed {tools_processed} tool calls and applied {writes_applied} approved writes. "
                "The request may be incomplete.")

    for request_number in range(1, max_model_requests + 1):
        if cancelled.is_set():
            return None, "cancelled"
        final_round = request_number == max_model_requests
        if final_round:
            messages.append({"role": "user", "content": (
                "Give a final answer using the results already available. "
                "Explain any work left unfinished and make no more tool calls."
            )})
        try:
            reply = chat(messages, TOOLS, debug_log, turn, cancelled=cancelled, retry_budget=retry_budget)
        except ProviderError as error:
            if not final_round and not isinstance(error, RateLimitError):
                raise
            return progress(str(error)), "end_turn"
        calls = reply.get("tool_calls")
        if not calls:
            text = reply.get("content")
            if isinstance(text, str) and text.strip():
                return text, "end_turn"
            if cancelled.is_set():
                return None, "cancelled"
            if not resumed_blank_reply and request_number < max_model_requests:
                resumed_blank_reply = True
                messages.append({"role": "user", "content": (
                    "Continue my original request using the information you already gathered. "
                    "If an edit is still needed, propose it. Otherwise, give a written answer."
                )})
                continue
            if not final_round:
                return progress("The model finished without a written answer."), "end_turn"
        if final_round:
            break
        recorded_calls = []
        messages.append({"role": "assistant", "content": reply.get("content"), "tool_calls": recorded_calls})
        for call in calls:
            if cancelled.is_set():
                return None, "cancelled"
            result = run_tool(workspace, call, apply_edit)
            tools_processed += 1
            function = call.get("function")
            name = function.get("name") if isinstance(function, dict) else None
            if result in {"Edit applied", "File created"} and name in {"replace_text", "create_file"}:
                writes_applied += 1
            if name in {"replace_text", "create_file"}:
                # The write already used the original arguments. Keep only excerpts for later rounds.
                try:
                    arguments = json.loads(function["arguments"])
                    for key in ("old_text", "new_text", "text"):
                        if isinstance(arguments.get(key), str):
                            arguments[key] = context_excerpt(arguments[key], EDIT_ARGUMENT_MAX_CHARS)
                    call = {**call, "function": {**function, "arguments": json.dumps(arguments)}}
                except (AttributeError, KeyError, TypeError, ValueError):
                    pass
            recorded_calls.append(call)
            tool_message = {"role": "tool", "tool_call_id": call["id"], "content": result}
            if name == "read_file" and not result.startswith("Tool failed:"):
                if latest_read is not None:
                    latest_read["content"] = context_excerpt(latest_read["content"], OLDER_READ_MAX_CHARS)
                latest_read = tool_message
            else:
                tool_message["content"] = context_excerpt(result, TOOL_RESULT_MAX_CHARS)
            messages.append(tool_message)
    return progress(f"The turn reached its limit of {max_model_requests} model requests."), "max_turn_requests"


def send(**message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


def send_error(request_id, code: int, message: str):
    send(id=request_id, error={"code": code, "message": message})


class Agent:
    def __init__(self, gateway_command: list[str] | None = None, use_model: bool = False,
                 debug_log: Path | None = None, *, max_model_requests: int = DEFAULT_MAX_MODEL_REQUESTS):
        # A custom gateway command has no levels; without one, each session picks a level.
        self.gateway_command = gateway_command
        self.levels_enabled = gateway_command is None
        self.use_model = use_model
        self.debug_log = debug_log
        self.max_model_requests = max_model_requests
        self.initialized = False
        self.can_elicit_form = False
        self.sessions: dict[str, Session] = {}
        self.titled_sessions: set[str] = set()
        self.turns: dict[str, tuple[Event, Thread]] = {}
        self.client_requests: dict[str, Future] = {}
        self.closed = False
        self.lock = Lock()

    def command_for(self, session: Session) -> list[str]:
        if self.gateway_command is not None:
            return self.gateway_command
        if session.level == "high":
            return default_gateway_command()
        return gateway_command(session.level)

    def request_client(self, method: str, params: dict, cancelled: Event) -> dict | None:
        """Send a request to Air and wait for its reply; None when cancelled or the connection closed."""
        request_id = f"{method.replace('/', '-')}-{uuid4().hex}"
        reply = Future()
        with self.lock:
            if self.closed or cancelled.is_set():
                return None
            self.client_requests[request_id] = reply
            send(id=request_id, method=method, params=params)
        try:
            while not cancelled.is_set():
                try:
                    return reply.result(timeout=0.1)
                except TimeoutError:
                    continue
            return None
        finally:
            with self.lock:
                del self.client_requests[request_id]

    def set_level(self, session_id: str, session: Session, level: str):
        """Record a level choice and keep both of Air's selectors in sync. Call with the lock held."""
        session.level = level
        session.level_chosen = True
        send(method="session/update", params={"sessionId": session_id, "update": {
            "sessionUpdate": "config_option_update", "configOptions": level_config_options(level),
        }})
        send(method="session/update", params={"sessionId": session_id, "update": {
            "sessionUpdate": "current_mode_update", "currentModeId": level,
        }})

    def ask_level(self, session_id: str, cancelled: Event) -> str | None:
        """Ask for the level in a form, or in a permission dialog when Air cannot show forms."""
        if self.can_elicit_form:
            reply = self.request_client("elicitation/create", {
                "sessionId": session_id,
                "mode": "form",
                "message": "Choose how much the privacy gateway anonymizes in this chat. "
                           "Lower levels are faster but mask fewer values. You can change it later "
                           f"in the session settings or with /{LEVEL_COMMAND}.",
                "requestedSchema": {
                    "type": "object",
                    "properties": {"level": {
                        "type": "string",
                        "title": "Privacy gateway level",
                        "oneOf": [{"const": key, "title": f"{info.name}: {info.description}"}
                                  for key, info in LEVELS.items()],
                        "default": DEFAULT_LEVEL,
                    }},
                    "required": ["level"],
                },
            }, cancelled)
            if reply is None:
                return None
            result = reply.get("result")
            if isinstance(result, dict) and "error" not in reply:
                content = result.get("content")
                level = content.get("level") if isinstance(content, dict) else None
                # Declining or closing the form keeps the strongest level.
                return level if result.get("action") == "accept" and level in LEVELS else DEFAULT_LEVEL
        call = {
            "toolCallId": f"level-{uuid4().hex}",
            "title": "Choose the privacy gateway level",
            "kind": "other",
            "status": "pending",
            "content": [{"type": "content", "content": {"type": "text", "text": "\n\n".join(
                [level_summary(key) for key in LEVELS]
                + [f"Lower levels are faster but mask fewer values. Change it later with `/{LEVEL_COMMAND}`."]
            )}}],
        }
        with self.lock:
            send(method="session/update", params={"sessionId": session_id, "update": {"sessionUpdate": "tool_call", **call}})
        reply = self.request_client("session/request_permission", {
            "sessionId": session_id,
            "toolCall": call,
            "options": [
                {"optionId": key, "name": f"{info.name} (default)" if key == DEFAULT_LEVEL else info.name,
                 "kind": "allow_once"}
                for key, info in LEVELS.items()
            ],
        }, cancelled)
        result = reply.get("result") if reply is not None else None
        outcome = result.get("outcome") if isinstance(result, dict) else None
        level = outcome.get("optionId") if isinstance(outcome, dict) and outcome.get("outcome") == "selected" else None
        level = level if level in LEVELS else DEFAULT_LEVEL
        with self.lock:
            send(method="session/update", params={"sessionId": session_id, "update": {
                "sessionUpdate": "tool_call_update", "toolCallId": call["toolCallId"],
                "status": "completed", "title": LEVELS[level].name,
            }})
        return None if reply is None else level

    def prompt(self, request_id, session_id: str, session: Session, text: str, cancelled: Event):
        stop_reason = "end_turn"
        masked_user_text = None
        error_message = "Could not sanitize the prompt or complete the provider request" if self.use_model else (
            "Could not prepare the workspace or complete the demo turn"
        )
        def on_masked_prompt(masked_prompt: str):
            nonlocal masked_user_text
            masked_user_text = masked_prompt
            with self.lock:
                if session_id not in self.titled_sessions and not cancelled.is_set():
                    self.update_title(session_id, chat_title(masked_prompt))
                    self.titled_sessions.add(session_id)

        try:
            if self.levels_enabled and not session.level_chosen:
                level = self.ask_level(session_id, cancelled)
                with self.lock:
                    # A choice made in the session settings meanwhile wins over the dialog's answer.
                    if level is not None and not session.level_chosen:
                        self.set_level(session_id, session, level)
            command = self.command_for(session)
            if cancelled.is_set():
                reply = None
            elif self.use_model:
                edit_handler = partial(self.apply_edit, session_id, cancelled)
                reply, stop_reason = model_turn(
                    session.cwd, text, command, cancelled, edit_handler, self.debug_log, on_masked_prompt,
                    placeholders=session.placeholders, history=session.history,
                    max_model_requests=self.max_model_requests,
                )
            else:
                reply = run_turn(session.cwd, text, command, cancelled, on_masked_prompt)
        except ProviderError as error:
            error_message = str(error)
            reply = None
        except Exception:
            reply = None
        with self.lock:
            del self.turns[session_id]
            if cancelled.is_set():
                send(id=request_id, result={"stopReason": "cancelled"})
            elif reply is None:
                send_error(request_id, -32603, error_message)
            else:
                if self.use_model and masked_user_text is not None:
                    session.remember_exchange(masked_user_text, reply)
                send(method="session/update", params={
                    "sessionId": session_id,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": reply},
                    },
                })
                send(id=request_id, result={"stopReason": stop_reason})

    def apply_edit(self, session_id: str, cancelled: Event, workspace: Workspace, edit: Edit):
        creating = edit.original is None
        action = "Create" if creating else "Edit"
        call = {
            "toolCallId": f"edit-{uuid4().hex}",
            "title": f"{action} {edit.path.relative_to(workspace.cwd)}",
            "name": "create_file" if creating else "replace_text",
            "kind": "edit",
            "status": "pending",
            "locations": [{"path": str(edit.path)}],
            "content": [{"type": "diff", "path": str(edit.path), "oldText": edit.old, "newText": edit.new}],
        }
        with self.lock:
            if self.closed or cancelled.is_set():
                raise ToolError("Edit cancelled")
            send(method="session/update", params={"sessionId": session_id, "update": {"sessionUpdate": "tool_call", **call}})
        status = "failed"
        try:
            reply = self.request_client("session/request_permission", {
                "sessionId": session_id,
                "toolCall": call,
                "options": [
                    {"optionId": "apply", "name": "Create file" if creating else "Apply edit", "kind": "allow_once"},
                    {"optionId": "reject", "name": "Reject edit", "kind": "reject_once"},
                ],
            }, cancelled)
            if reply is None:
                raise ToolError("Edit cancelled")
            result = reply.get("result")
            outcome = result.get("outcome") if isinstance(result, dict) else None
            approved = (isinstance(outcome, dict) and outcome.get("outcome") == "selected"
                        and outcome.get("optionId") == "apply")
            with self.lock:
                if not approved or self.closed or cancelled.is_set():
                    raise ToolError("Edit was not approved")
                workspace.apply(edit)
                status = "completed"
        finally:
            with self.lock:
                send(method="session/update", params={"sessionId": session_id, "update": {
                    "sessionUpdate": "tool_call_update", "toolCallId": call["toolCallId"], "status": status,
                }})

    def dispatch(self, message):
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            send_error(None, -32600, "Invalid request")
            return
        method = message.get("method")
        if method is None and isinstance(message.get("id"), str):
            reply = self.client_requests.get(message["id"])
            if reply is not None and not reply.done():
                reply.set_result(message)
            return
        params = message.get("params", {})
        if "id" not in message:
            if method == "session/cancel" and isinstance(params, dict):
                session_id = params.get("sessionId")
                if isinstance(session_id, str) and session_id in self.turns:
                    self.turns[session_id][0].set()
            return
        request_id = message["id"]
        if not isinstance(params, dict):
            send_error(request_id, -32602, "Expected named parameters")
        elif method == "initialize":
            self.initialized = True
            capabilities = params.get("clientCapabilities")
            elicitation = capabilities.get("elicitation") if isinstance(capabilities, dict) else None
            self.can_elicit_form = isinstance(elicitation, dict) and isinstance(elicitation.get("form"), dict)
            send(id=request_id, result={
                "protocolVersion": 1,
                "agentInfo": {"name": "mellum-privacy-gateway", "title": "Mellum Privacy Gateway", "version": "0.1.0"},
                "agentCapabilities": {"loadSession": False},
                "authMethods": [],
            })
        elif not self.initialized:
            send_error(request_id, -32000, "Initialize the connection first")
        elif method == "session/new":
            self.new_session(request_id, params)
        elif method == "session/prompt":
            self.start_prompt(request_id, params)
        elif method == "session/set_config_option" and self.levels_enabled:
            self.set_config_option(request_id, params)
        elif method == "session/set_mode" and self.levels_enabled:
            self.set_mode(request_id, params)
        else:
            send_error(request_id, -32601, "Method not found")

    def new_session(self, request_id, params):
        cwd = params.get("cwd")
        if not isinstance(cwd, str) or not Path(cwd).is_absolute() or not Path(cwd).is_dir():
            send_error(request_id, -32602, "cwd must be an existing absolute directory")
            return
        session_id = uuid4().hex
        session = Session(Path(cwd).resolve())
        self.sessions[session_id] = session
        result = {"sessionId": session_id}
        if self.levels_enabled:
            # Config options are the current ACP selector; modes serve clients that only know the older API.
            result["configOptions"] = level_config_options(session.level)
            result["modes"] = level_modes(session.level)
        send(id=request_id, result=result)
        self.update_title(session_id, "New chat")
        if self.levels_enabled:
            send(method="session/update", params={"sessionId": session_id, "update": {
                "sessionUpdate": "available_commands_update",
                "availableCommands": [{
                    "name": LEVEL_COMMAND,
                    "description": f"Show or change the privacy gateway level ({', '.join(reversed(LEVELS))})",
                    "input": {"hint": " | ".join(reversed(LEVELS))},
                }],
            }})

    def set_config_option(self, request_id, params):
        session = self.sessions.get(params.get("sessionId"))
        if session is None:
            send_error(request_id, -32602, "Unknown session")
        elif params.get("configId") != LEVEL_CONFIG_ID or params.get("value") not in LEVELS:
            send_error(request_id, -32602, "Unknown configuration option or value")
        else:
            self.set_level(params["sessionId"], session, params["value"])
            send(id=request_id, result={"configOptions": level_config_options(session.level)})

    def set_mode(self, request_id, params):
        session = self.sessions.get(params.get("sessionId"))
        if session is None:
            send_error(request_id, -32602, "Unknown session")
        elif params.get("modeId") not in LEVELS:
            send_error(request_id, -32602, "Unknown mode")
        else:
            self.set_level(params["sessionId"], session, params["modeId"])
            send(id=request_id, result={})

    def level_command(self, request_id, session_id: str, session: Session, arguments: list[str]):
        if not arguments:
            reply = level_help(session.level)
        elif len(arguments) == 1 and arguments[0].lower() in LEVELS:
            level = arguments[0].lower()
            self.set_level(session_id, session, level)
            reply = (f"Privacy gateway level set to {level_summary(level)}\n\n"
                     "Values already masked in this chat stay masked at every level.")
        else:
            reply = "Unknown level. " + level_help(session.level)
        send(method="session/update", params={"sessionId": session_id, "update": {
            "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": reply},
        }})
        send(id=request_id, result={"stopReason": "end_turn"})

    def update_title(self, session_id: str, title: str):
        send(method="session/update", params={
            "sessionId": session_id,
            "update": {"sessionUpdate": "session_info_update", "title": title},
        })

    def start_prompt(self, request_id, params):
        session_id = params.get("sessionId")
        if not isinstance(session_id, str) or session_id not in self.sessions:
            send_error(request_id, -32602, "Unknown session")
            return
        if session_id in self.turns:
            send_error(request_id, -32000, "A prompt is already running in this session")
            return
        blocks = params.get("prompt")
        if not isinstance(blocks, list) or any(
            not isinstance(block, dict) or block.get("type") != "text" or not isinstance(block.get("text"), str)
            for block in blocks
        ):
            send_error(request_id, -32602, "This agent accepts text prompt blocks")
            return
        text = "\n".join(block["text"] for block in blocks)
        if self.levels_enabled and (arguments := parse_level_command(text)) is not None:
            self.level_command(request_id, session_id, self.sessions[session_id], arguments)
            return
        cancelled = Event()
        worker = Thread(target=self.prompt, args=(request_id, session_id, self.sessions[session_id], text, cancelled))
        self.turns[session_id] = (cancelled, worker)
        worker.start()

    def serve(self):
        for line in sys.stdin.buffer:
            with self.lock:
                try:
                    message = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    send_error(None, -32700, "Invalid JSON")
                    continue
                self.dispatch(message)
        with self.lock:
            self.closed = True
            for reply in self.client_requests.values():
                if not reply.done():
                    reply.set_result(None)
            workers = [worker for _, worker in self.turns.values()]
        for worker in workers:
            worker.join()


def default_gateway_command() -> list[str]:
    return [sys.executable, str(DEFAULT_GATEWAY), "--config", str(DEFAULT_CONFIG)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--echo", action="store_true", help="run the offline workspace echo demo")
    parser.add_argument("--debug-log", type=Path, help="append provider request and response JSON to a local file")
    parser.add_argument("--max-model-requests", type=int, default=DEFAULT_MAX_MODEL_REQUESTS,
                        help="maximum model requests per prompt (default: %(default)s)")
    parser.add_argument(
        "--gateway", nargs=argparse.REMAINDER, metavar="COMMAND",
        help="use a custom gateway command, supplied last",
    )
    args = parser.parse_args()
    if args.gateway == []:
        parser.error("--gateway requires a command")
    if args.max_model_requests < 1:
        parser.error("--max-model-requests must be positive")
    use_model = not args.echo
    if use_model:
        try:
            configure_provider()
        except (OSError, ValueError) as error:
            sys.exit(str(error))
    debug_log = args.debug_log.expanduser() if args.debug_log is not None else None
    Agent(args.gateway, use_model=use_model, debug_log=debug_log,
          max_model_requests=args.max_model_requests).serve()


if __name__ == "__main__":
    main()
