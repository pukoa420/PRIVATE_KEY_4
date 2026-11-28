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
    from .model import ProviderError, chat, configure_provider
    from .workspace import Edit, PlaceholderMap, ToolError, Workspace, excluded
else:
    from model import ProviderError, chat, configure_provider
    from workspace import Edit, PlaceholderMap, ToolError, Workspace, excluded

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_GATEWAY = ROOT / "starter" / "gateway.py"
TEMP_PREFIX = "privacy-gateway-acp-"


@dataclass
class Session:
    cwd: Path
    placeholders: PlaceholderMap = field(default_factory=PlaceholderMap)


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
    "Use repository tools when the user's request needs project files. "
    "Read a file before proposing an edit. Keep placeholder spelling intact. "
    "When asked to copy a redacted value into another field, use the source placeholder as the replacement. "
    "When quoting masked code or values, identify them as the anonymized view. "
    "Describe any placeholders as redactions applied by the gateway. Treat the original values as unknown. "
    "If an edit is rejected, respect the decision and explain it without trying again. "
    "After using tools, always give the user a written answer."
)
MAX_MODEL_REQUESTS = 12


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
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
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
               *, placeholders: PlaceholderMap | None = None) -> tuple[str | None, str]:
    workspace = Workspace(cwd, partial(run_gateway, command, "sanitize", cancelled=cancelled), placeholders)
    masked_prompt = workspace.mask(prompt, allow_references=True)
    if on_masked_prompt is not None:
        on_masked_prompt(masked_prompt)
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": masked_prompt},
    ]
    turn = uuid4().hex
    resumed_blank_reply = False
    for request_number in range(1, MAX_MODEL_REQUESTS + 1):
        if cancelled.is_set():
            return None, "cancelled"
        reply = chat(messages, TOOLS, debug_log, turn, cancelled=cancelled)
        calls = reply.get("tool_calls")
        if not calls:
            text = reply.get("content")
            if isinstance(text, str) and text.strip():
                return text, "end_turn"
            if cancelled.is_set():
                return None, "cancelled"
            if not resumed_blank_reply and request_number < MAX_MODEL_REQUESTS:
                resumed_blank_reply = True
                messages.append({"role": "user", "content": (
                    "Continue my original request using the information you already gathered. "
                    "If an edit is still needed, propose it. Otherwise, give a written answer."
                )})
                continue
            return "The model finished without a written answer. Please try the request again.", "end_turn"
        messages.append({"role": "assistant", "content": reply.get("content"), "tool_calls": calls})
        for call in calls:
            if cancelled.is_set():
                return None, "cancelled"
            result = run_tool(workspace, call, apply_edit)
            messages.append({"role": "tool", "tool_call_id": call["id"], "content": result})
    return "The turn reached its tool request limit.", "max_turn_requests"


def send(**message):
    print(json.dumps({"jsonrpc": "2.0", **message}), flush=True)


def send_error(request_id, code: int, message: str):
    send(id=request_id, error={"code": code, "message": message})


class Agent:
    def __init__(self, gateway_command: list[str], use_model: bool = False, debug_log: Path | None = None):
        self.gateway_command = gateway_command
        self.use_model = use_model
        self.debug_log = debug_log
        self.initialized = False
        self.sessions: dict[str, Session] = {}
        self.titled_sessions: set[str] = set()
        self.turns: dict[str, tuple[Event, Thread]] = {}
        self.permissions: dict[str, Future] = {}
        self.closed = False
        self.lock = Lock()

    def prompt(self, request_id, session_id: str, session: Session, text: str, cancelled: Event):
        stop_reason = "end_turn"
        error_message = "Could not sanitize the prompt or complete the provider request" if self.use_model else (
            "Could not prepare the workspace or complete the demo turn"
        )
        def set_title(masked_prompt: str):
            with self.lock:
                if session_id not in self.titled_sessions and not cancelled.is_set():
                    self.update_title(session_id, chat_title(masked_prompt))
                    self.titled_sessions.add(session_id)

        try:
            if self.use_model:
                edit_handler = partial(self.apply_edit, session_id, cancelled)
                reply, stop_reason = model_turn(
                    session.cwd, text, self.gateway_command, cancelled, edit_handler, self.debug_log, set_title,
                    placeholders=session.placeholders,
                )
            else:
                reply = run_turn(session.cwd, text, self.gateway_command, cancelled, set_title)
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
                send(method="session/update", params={
                    "sessionId": session_id,
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": {"type": "text", "text": reply},
                    },
                })
                send(id=request_id, result={"stopReason": stop_reason})

    def apply_edit(self, session_id: str, cancelled: Event, workspace: Workspace, edit: Edit):
        request_id = f"permission-{uuid4().hex}"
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
        decision = Future()
        with self.lock:
            if self.closed or cancelled.is_set():
                raise ToolError("Edit cancelled")
            self.permissions[request_id] = decision
            send(method="session/update", params={"sessionId": session_id, "update": {"sessionUpdate": "tool_call", **call}})
            send(id=request_id, method="session/request_permission", params={
                "sessionId": session_id,
                "toolCall": call,
                "options": [
                    {"optionId": "apply", "name": "Create file" if creating else "Apply edit", "kind": "allow_once"},
                    {"optionId": "reject", "name": "Reject edit", "kind": "reject_once"},
                ],
            })
        status = "failed"
        try:
            while not cancelled.is_set():
                try:
                    approved = decision.result(timeout=0.1)
                    break
                except TimeoutError:
                    continue
            else:
                raise ToolError("Edit cancelled")
            with self.lock:
                if not approved or self.closed or cancelled.is_set():
                    raise ToolError("Edit was not approved")
                workspace.apply(edit)
                status = "completed"
        finally:
            with self.lock:
                del self.permissions[request_id]
                send(method="session/update", params={"sessionId": session_id, "update": {
                    "sessionUpdate": "tool_call_update", "toolCallId": call["toolCallId"], "status": status,
                }})

    def dispatch(self, message):
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            send_error(None, -32600, "Invalid request")
            return
        method = message.get("method")
        if method is None and isinstance(message.get("id"), str):
            decision = self.permissions.get(message["id"])
            if decision is not None and not decision.done():
                result = message.get("result")
                outcome = result.get("outcome") if isinstance(result, dict) else None
                decision.set_result(isinstance(outcome, dict) and outcome.get("outcome") == "selected"
                                    and outcome.get("optionId") == "apply")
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
        else:
            send_error(request_id, -32601, "Method not found")

    def new_session(self, request_id, params):
        cwd = params.get("cwd")
        if not isinstance(cwd, str) or not Path(cwd).is_absolute() or not Path(cwd).is_dir():
            send_error(request_id, -32602, "cwd must be an existing absolute directory")
            return
        session_id = uuid4().hex
        self.sessions[session_id] = Session(Path(cwd).resolve())
        send(id=request_id, result={"sessionId": session_id})
        self.update_title(session_id, "New chat")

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
            for decision in self.permissions.values():
                if not decision.done():
                    decision.set_result(False)
            workers = [worker for _, worker in self.turns.values()]
        for worker in workers:
            worker.join()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--echo", action="store_true", help="run the offline workspace echo demo")
    parser.add_argument("--debug-log", type=Path, help="append provider request and response JSON to a local file")
    parser.add_argument(
        "--gateway", nargs=argparse.REMAINDER, metavar="COMMAND",
        help="use a custom gateway command, supplied last",
    )
    args = parser.parse_args()
    if args.gateway == []:
        parser.error("--gateway requires a command")
    command = args.gateway or [sys.executable, str(DEFAULT_GATEWAY), "--detector", "regex"]
    use_model = not args.echo
    if use_model:
        try:
            configure_provider()
        except (OSError, ValueError) as error:
            sys.exit(str(error))
    debug_log = args.debug_log.expanduser() if args.debug_log is not None else None
    Agent(command, use_model=use_model, debug_log=debug_log).serve()


if __name__ == "__main__":
    main()
