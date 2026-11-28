"""Repository tools that sanitize only the text requested during a turn."""
from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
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
    original: str | None
    old: str | None
    new: str


@dataclass
class PlaceholderMap:
    mapping: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)
    reserved: set[str] = field(default_factory=set)
    next_token: int = 1

    def translate(self, masked: str, local: dict[str, str], references: dict[str, str]) -> str:
        replacements = dict(references)
        for local_token, value in local.items():
            if value not in self.tokens:
                while (token := f"<SECRET_{self.next_token}>") in self.reserved:
                    self.next_token += 1
                self.next_token += 1
                self.tokens[value] = token
                self.mapping[token] = value
            replacements[local_token] = self.tokens[value]
        # Protect gateway tokens before masking other occurrences of known values.
        gateway_tokens = sorted(replacements, key=len, reverse=True)
        known_values = sorted(self.tokens, key=len, reverse=True)
        pattern = re.compile("|".join([*(re.escape(token) for token in gateway_tokens),
                                       PLACEHOLDER.pattern, *(re.escape(value) for value in known_values)]))
        return pattern.sub(lambda match: replacements.get(match[0], self.tokens.get(match[0], match[0])), masked)


class Workspace:
    def __init__(self, cwd: Path, sanitize, placeholders: PlaceholderMap | None = None, *, status=None):
        self.cwd = cwd
        self.sanitize = sanitize
        self.placeholders = placeholders if placeholders is not None else PlaceholderMap()
        self.status = status

    def restore(self, text: str) -> str:
        return PLACEHOLDER.sub(lambda match: self.placeholders.mapping.get(match[0], match[0]), text)

    def mask(self, text: str, filename: str = "prompt.txt", *, allow_references: bool = False,
             source_path: Path | None = None) -> str:
        state = self.placeholders
        original = text
        references = {}
        if allow_references:
            index = 0

            def protect(match):
                nonlocal index
                if match[0] not in state.mapping:
                    return match[0]
                while True:
                    index += 1
                    marker = f"< ACP reference {index} >"
                    if marker not in original:
                        break
                references[marker] = match[0]
                return marker

            text = PLACEHOLDER.sub(protect, text)
        literals = set(PLACEHOLDER.findall(text))
        if literals.intersection(state.mapping):
            raise ToolError("A literal placeholder conflicts with a token already used in this chat")
        state.reserved.update(literals)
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

        restored = masked
        if not isinstance(local, dict) or not all(
            isinstance(token, str) and token and isinstance(value, str) and value
            for token, value in local.items()
        ):
            raise ToolError("The gateway did not return a valid placeholder map")
        if local:
            pattern = "|".join(re.escape(token) for token in sorted(local, key=len, reverse=True))
            restored = re.sub(pattern, lambda match: local[match[0]], masked)
        if restored != text:
            raise ToolError("The gateway could not safely round-trip this text")
        if any(masked.count(marker) != 1 for marker in references):
            raise ToolError("The gateway could not preserve a placeholder reference")

        result = state.translate(masked, local, references)
        if self.status is not None and (allow_references or source_path is not None):
            relative = source_path.relative_to(self.cwd).as_posix() if source_path is not None else None
            self.status.observe(original, result, state.mapping, relative=relative,
                                references=references.values(), gateway_mapping=local, aliases=state.tokens)
        return result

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
        return self.mask(self.read(path), path.name, source_path=path)

    def search(self, relative: str, query: str) -> str:
        if not query.strip() or len(query) > 256 or "\n" in query or "\r" in query:
            raise ToolError("Search requires a single-line literal of up to 256 characters")
        relative = self.restore(relative).rstrip("/") if relative else "."
        directory = self.resolve(relative)
        if not directory.is_dir():
            raise ToolError("Search requires an existing repository directory")
        raw_query = self.restore(query)
        results = []
        scanned = 0
        for root, dirs, names in os.walk(directory):
            dirs[:] = sorted(name for name in dirs if not excluded(name) and not (Path(root) / name).is_symlink())
            for name in sorted(names):
                path = Path(root) / name
                if excluded(name) or path.is_symlink():
                    continue
                if scanned == 500:
                    results.append("[Search limited to 500 files. Narrow the directory and retry.]")
                    return "\n".join(results)
                scanned += 1
                try:
                    original = self.read(path)
                except (ToolError, OSError, UnicodeError):
                    continue
                if raw_query not in original:
                    continue
                masked = self.mask(original, path.name, source_path=path)
                label = self.mask(path.relative_to(self.cwd).as_posix(), "paths.txt")
                for number, line in enumerate(masked.split("\n"), 1):
                    match = line.find(query)
                    if match < 0:
                        continue
                    start = max(0, match - 40)
                    end = start + 320
                    snippet = ("…" if start else "") + line[start:end] + ("…" if end < len(line) else "")
                    results.append(f"{label}:{number}: {snippet}")
                    if len(results) == 20:
                        return "\n".join([*results, "[Search limited to 20 matches]"])
        return "\n".join(results) or "No matches"

    def prepare_create(self, relative: str, text: str) -> Edit:
        path = self.resolve(self.restore(relative))
        if not path.parent.is_dir() or path.exists():
            raise ToolError("File creation requires a new path in an existing directory")
        if "\0" in text or len(text.encode("utf-8")) > MAX_FILE_BYTES:
            raise ToolError("Only text files up to 128 KiB are supported")
        if set(PLACEHOLDER.findall(text)) - self.placeholders.mapping.keys():
            raise ToolError("Use only placeholders from this chat")
        return Edit(path, None, None, text)

    def prepare_edit(self, relative: str, old_text: str, new_text: str) -> Edit:
        path = self.resolve(self.restore(relative))
        original = self.read(path)
        masked = self.mask(original, path.name, source_path=path)
        start = masked.find(old_text)
        if not old_text or start == -1 or masked.find(old_text, start + 1) != -1:
            raise ToolError("old_text must match exactly once in the latest sanitized file")
        end = start + len(old_text)
        splits_placeholder = any(
            match.start() < boundary < match.end()
            for match in PLACEHOLDER.finditer(masked)
            for boundary in (start, end)
        )
        prefix, suffix = masked[:start], masked[end:]
        revised = prefix + new_text + suffix
        new_tokens = Counter(PLACEHOLDER.findall(new_text))
        inserted = new_tokens - Counter(PLACEHOLDER.findall(old_text))
        if inserted.keys() - self.placeholders.mapping.keys():
            raise ToolError("Use only placeholders from this chat")
        expected = Counter(PLACEHOLDER.findall(prefix)) + new_tokens + Counter(PLACEHOLDER.findall(suffix))
        if splits_placeholder or Counter(PLACEHOLDER.findall(revised)) != expected:
            raise ToolError("Keep every placeholder in the edited text intact")
        if revised == masked:
            raise ToolError("The proposed edit makes no changes")
        return Edit(path, original, masked, revised)

    def apply(self, edit: Edit):
        path = self.resolve(edit.path.relative_to(self.cwd).as_posix())
        creating = edit.original is None
        if creating and path.exists():
            raise ToolError("The file was created while the edit was awaiting approval")
        if not creating and self.read(path) != edit.original:
            raise ToolError("The file changed while the edit was awaiting approval")
        modified = self.restore(edit.new)
        mode = None if creating else S_IMODE(path.stat().st_mode)
        with NamedTemporaryFile(dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            try:
                file.write(modified.encode("utf-8"))
                file.close()
                if creating:
                    try:
                        os.link(temporary, path)
                    except FileExistsError:
                        raise ToolError("The file was created while the edit was awaiting approval") from None
                else:
                    temporary.chmod(mode)
                    os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
