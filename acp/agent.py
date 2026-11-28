"""ACP v1 stdio entry point for the privacy gateway's local demo."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
from time import monotonic
from urllib.error import HTTPError
from uuid import uuid4

if __package__:
    from .model import answer, configure_provider
else:
    from model import answer, configure_provider

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_GATEWAY = ROOT / "starter" / "gateway.py"
TEMP_PREFIX = "privacy-gateway-acp-"


def excluded(name: str) -> bool:
    return name in {".git", ".env", ".aws", ".ssh", "__pycache__"} or name.startswith(".env.")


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


def run_turn(cwd: Path, prompt: str, command: list[str], cancelled: Event) -> str | None:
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
        reply = run_backend(shadow, sanitized_prompt)
        reply_dir = root / "reply"
        reply_dir.mkdir()
        (reply_dir / "text.txt").write_bytes(reply.encode("utf-8"))
        restored = root / "restored"
        if not run_gateway(command, "restore", reply_dir, restored, mapping, cancelled):
            return None
        return (restored / "text.txt").read_bytes().decode("utf-8")


def model_turn(prompt: str, command: list[str], cancelled: Event, debug_log: Path | None = None) -> str | None:
    with TemporaryDirectory(prefix=TEMP_PREFIX) as tmp:
        root = Path(tmp)
        source = root / "source"
        sanitized = root / "sanitized"
        mapping = root / "mapping.json"
        source.mkdir()
        (source / "prompt.txt").write_bytes(prompt.encode("utf-8"))
        if not run_gateway(command, "sanitize", source, sanitized, mapping, cancelled):
            return None

        masked_prompt = (sanitized / "prompt.txt").read_bytes().decode("utf-8")
        reply = answer(masked_prompt, debug_log)
        reply_dir = root / "reply"
        reply_dir.mkdir()
        (reply_dir / "text.txt").write_bytes(reply.encode("utf-8"))
        restored = root / "restored"
        if not run_gateway(command, "restore", reply_dir, restored, mapping, cancelled):
            return None
        return (restored / "text.txt").read_bytes().decode("utf-8")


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
        self.sessions: dict[str, Path] = {}
        self.turns: dict[str, tuple[Event, Thread]] = {}
        self.lock = Lock()

    def prompt(self, request_id, session_id: str, cwd: Path, text: str, cancelled: Event):
        error_message = "Could not sanitize the prompt, call the provider, or restore the reply" if self.use_model else (
            "Could not prepare the workspace or complete the demo turn"
        )
        try:
            if self.use_model:
                reply = model_turn(text, self.gateway_command, cancelled, self.debug_log)
            else:
                reply = run_turn(cwd, text, self.gateway_command, cancelled)
        except HTTPError as error:
            error_message = f"The model provider returned HTTP {error.code}"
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
                send(id=request_id, result={"stopReason": "end_turn"})

    def dispatch(self, message):
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            send_error(None, -32600, "Invalid request")
            return
        method = message.get("method")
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
        self.sessions[session_id] = Path(cwd).resolve()
        send(id=request_id, result={"sessionId": session_id})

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
