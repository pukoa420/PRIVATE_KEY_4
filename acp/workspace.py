"""Repository tools that sanitize only the text requested during a turn."""
from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from stat import S_IMODE
from tempfile import NamedTemporaryFile, TemporaryDirectory

PLACEHOLDER = re.compile(r"<SECRET_\d+>")
MAX_FILE_BYTES = 128 * 1024


class ToolError(ValueError):
    """A tool error whose message can be sent to the model."""


def excluded(name: str) -> bool:
    return name in {".git", ".env", ".aws", ".ssh", "__pycache__"} or name.startswith(".env.")


@dataclass(frozen=True)
class Edit:
    path: Path
    old: str
    new: str


class Workspace:
    def __init__(self, cwd: Path, sanitize):
        self.cwd = cwd
        self.sanitize = sanitize
        self.mapping: dict[str, str] = {}
        self.tokens: dict[str, str] = {}
        self.reserved: set[str] = set()
        self.next_token = 1

    def restore(self, text: str) -> str:
        return PLACEHOLDER.sub(lambda match: self.mapping.get(match[0], match[0]), text)

    def mask(self, text: str, filename: str = "prompt.txt") -> str:
        literals = set(PLACEHOLDER.findall(text))
        if literals.intersection(self.mapping):
            raise ToolError("A literal placeholder conflicts with a token already used in this turn")
        self.reserved.update(literals)
        with TemporaryDirectory(prefix="privacy-gateway-acp-") as tmp:
            root = Path(tmp)
            source = root / "in"
            source.mkdir()
            (source / filename).write_bytes(text.encode("utf-8"))
            output = root / "out"
            mapping_path = root / "mapping.json"
            if not self.sanitize(source, output, mapping_path):
                raise ToolError("Sanitization cancelled")
            local = json.loads(mapping_path.read_text(encoding="utf-8"))
            masked = (output / filename).read_bytes().decode("utf-8")

        if PLACEHOLDER.sub(lambda match: local.get(match[0], match[0]), masked) != text:
            raise ToolError("The gateway could not safely round-trip this text")

        replacements = {}
        for local_token, value in local.items():
            if value not in self.tokens:
                while (token := f"<SECRET_{self.next_token}>") in self.reserved:
                    self.next_token += 1
                self.next_token += 1
                self.tokens[value] = token
                self.mapping[token] = value
            replacements[local_token] = self.tokens[value]
        return PLACEHOLDER.sub(lambda match: replacements.get(match[0], match[0]), masked)

    def resolve(self, relative: str) -> Path:
        path = self.cwd
        if relative == ".":
            return path
        parts = relative.split("/")
        for name in parts:
            if not name or name in {".", ".."} or "\\" in name or ":" in name or excluded(name):
                raise ToolError("Use a repository-relative path outside protected directories")
            path = path / name
            if path.is_symlink():
                raise ToolError("Symbolic links are excluded")
        return path

    @staticmethod
    def read(path: Path) -> str:
        if not path.is_file():
            raise ToolError("Expected an existing regular text file")
        with path.open("rb") as file:
            data = file.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES or b"\0" in data:
            raise ToolError("Only text files up to 128 KiB are supported")
        return data.decode("utf-8")

    def list_files(self, relative: str) -> str:
        path = self.restore(relative)
        folder = self.resolve(path.removesuffix("/") if path else ".")
        paths = []
        for entry in sorted(folder.iterdir()):
            if not excluded(entry.name) and not entry.is_symlink() and (entry.is_file() or entry.is_dir()):
                paths.append(entry.relative_to(self.cwd).as_posix() + ("/" if entry.is_dir() else ""))
            if len(paths) == 200:
                paths.append("[truncated after 200 entries]")
                break
        return self.mask("\n".join(paths), "paths.txt")

    def read_file(self, relative: str) -> str:
        path = self.resolve(self.restore(relative))
        return self.mask(self.read(path), path.name)

    def prepare_edit(self, relative: str, old_text: str, new_text: str) -> Edit:
        path = self.resolve(self.restore(relative))
        original = self.read(path)
        masked = self.mask(original, path.name)
        start = masked.find(old_text)
        if not old_text or start == -1 or masked.find(old_text, start + 1) != -1:
            raise ToolError("old_text must match exactly once in the latest sanitized file")
        end = start + len(old_text)
        splits_placeholder = any(
            match.start() < boundary < match.end()
            for match in PLACEHOLDER.finditer(masked)
            for boundary in (start, end)
        )
        revised = masked[:start] + new_text + masked[end:]
        if splits_placeholder or Counter(PLACEHOLDER.findall(masked)) != Counter(PLACEHOLDER.findall(revised)):
            raise ToolError("Keep every placeholder in the edited text intact")
        modified = self.restore(revised)
        if modified == original:
            raise ToolError("The proposed edit makes no changes")
        return Edit(path, original, modified)

    def apply(self, edit: Edit):
        path = self.resolve(edit.path.relative_to(self.cwd).as_posix())
        if self.read(path) != edit.old:
            raise ToolError("The file changed while the edit was awaiting approval")
        mode = S_IMODE(path.stat().st_mode)
        with NamedTemporaryFile(dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            try:
                file.write(edit.new.encode("utf-8"))
                file.close()
                temporary.chmod(mode)
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
