"""Publish aggregate ACP observations and serve them on laptop loopback."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sys
from tempfile import NamedTemporaryFile
from urllib.parse import parse_qs, urlsplit

if __package__:
    from .workspace import PLACEHOLDER
else:
    from workspace import PLACEHOLDER


DEFAULT_DIRECTORY = Path.home() / ".secretcondom" / "status"
PROJECT_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
MAX_SNAPSHOT_BYTES = 16_384
CATEGORIES = {
    "api_key", "access_token", "password", "private_key", "credential", "email",
    "person_name", "phone", "address", "internal_url", "other",
}
ASSIGNMENT = re.compile(
    r"""\b([\w.-]+)["']?[ \t]*(?:=|:)[ \t]*["']?(<[^<>\s]+>)"""
)
GATEWAY_TOKEN = re.compile(r"<PGW[A-Z0-9]*_([A-Z][A-Z0-9_]*)_\d+>")
FIELD_CATEGORIES = {
    "api_key": "api_key",
    "apikey": "api_key",
    "access_key": "api_key",
    "token": "access_token",
    "password": "password",
    "passwd": "password",
    "private_key": "private_key",
    "credential": "credential",
    "client_secret": "credential",
    "email": "email",
    "phone": "phone",
    "internal_url": "internal_url",
}


def project_workspaces(specs):
    """Require explicit public project IDs and keep the bound paths on the laptop."""
    projects = {}
    ids = set()
    for spec in specs:
        project, _, workspace = spec.partition("=")
        path = Path(workspace).expanduser()
        if not PROJECT_ID.fullmatch(project) or not path.is_absolute() or not path.is_dir():
            raise ValueError("Use --status-project PROJECT=ABSOLUTE_WORKSPACE.")
        path = path.resolve()
        if project in ids or path in projects:
            raise ValueError("Status projects and workspace paths must be unique.")
        projects[path] = project
        ids.add(project)
    return projects


def gateway_categories(mapping, aliases=None):
    kinds = {}
    for token, value in mapping.items():
        if match := GATEWAY_TOKEN.fullmatch(token):
            tag = match[1].lower()
            category = tag if tag in CATEGORIES else FIELD_CATEGORIES.get(tag)
            if category:
                kinds[token if aliases is None else aliases[value]] = category
    return kinds


def replacements(masked, pattern, already_present=(), categories=None):
    """Count placeholders added by successful masking, excluding existing references."""
    counts = Counter(pattern.findall(masked)) if pattern is not None else Counter()
    counts.subtract(already_present)
    counts = +counts
    kinds = {token: category for token, category in (categories or {}).items() if token in counts}
    for match in ASSIGNMENT.finditer(masked):
        field, token = match.groups()
        if token not in counts:
            continue
        field = field.casefold().replace("-", "_").rsplit(".", 1)[-1]
        for suffix, category in FIELD_CATEGORIES.items():
            if field == suffix or field.endswith("_" + suffix):
                kinds.setdefault(token, category)
                break
    return counts, kinds


class SessionStatus:
    """The latest masked observations of each file and each distinct prompt."""

    def __init__(self, directory: Path, project: str):
        self.directory = directory
        self.project = project
        self.sources = {}
        self.file_count_known = True

    def observe(self, original, masked, mapping, *, relative=None, references=(), gateway_mapping=None, aliases=None):
        source = ("file", os.path.normcase(relative)) if relative is not None else (
            "prompt", hashlib.sha256(original.encode("utf-8")).digest()
        )
        categories = gateway_categories(gateway_mapping or {}, aliases)
        counts, kinds = replacements(masked, PLACEHOLDER, references, categories)
        counts = Counter({token: count for token, count in counts.items() if token in mapping})
        self.sources[source] = counts, {token: kinds[token] for token in counts if token in kinds}
        self.publish()

    def observe_workspace(self, source, shadow, prompt_name, mapping):
        observations = {}
        pattern = None
        if mapping:
            pattern = re.compile("|".join(re.escape(token) for token in sorted(mapping, key=len, reverse=True)))
        categories = gateway_categories(mapping)
        for path in source.rglob("*"):
            if not path.is_file():
                continue
            relative = path.relative_to(source)
            output = shadow / relative
            if not output.is_file() or output.is_symlink() or not output.resolve().is_relative_to(shadow):
                continue
            original = path.read_bytes().decode("utf-8", errors="surrogateescape")
            masked = output.read_bytes().decode("utf-8", errors="surrogateescape")
            if relative.as_posix() == prompt_name:
                key = ("prompt", hashlib.sha256(original.encode("utf-8", "surrogateescape")).digest())
            else:
                key = ("file", relative.as_posix())
            literal_tokens = pattern.findall(original) if pattern is not None else ()
            observations[key] = replacements(masked, pattern, literal_tokens, categories)
        if observations:
            self.sources = observations
            # The shadow includes copied binary files as well as inspected text.
            self.file_count_known = False
            self.publish()

    def snapshot(self):
        counts = Counter()
        kinds = defaultdict(set)
        file_count = 0
        prompt_findings = False
        for (kind, _), (observed, categories) in self.sources.items():
            counts.update(observed)
            for token, category in categories.items():
                kinds[token].add(category)
            file_count += kind == "file"
            prompt_findings |= kind == "prompt" and bool(observed)

        by_category = defaultdict(Counter)
        for token, count in counts.items():
            # A token observed under conflicting labels still counts only once.
            labels = kinds[token]
            category = next(iter(labels)) if len(labels) == 1 else "other"
            by_category[category][token] = count
        findings = [
            {"category": category, "unique": len(tokens), "occurrences": sum(tokens.values()),
             "masked": sum(tokens.values())}
            for category, tokens in sorted(by_category.items())
        ]
        file_scope = file_count > 0 and not prompt_findings
        return {
            "project_id": self.project,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "scope": "files" if file_scope else "session",
            "files_checked": file_count if file_scope and self.file_count_known else None,
            "findings": findings,
        }

    def publish(self):
        temporary = None
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            with NamedTemporaryFile(mode="w", encoding="utf-8", dir=self.directory, delete=False) as handle:
                temporary = Path(handle.name)
                json.dump(self.snapshot(), handle)
            os.replace(temporary, self.directory / f"{self.project}.json")
        except OSError:
            print("Could not publish the aggregate privacy snapshot.", file=sys.stderr)
        finally:
            if temporary is not None:
                try:
                    temporary.unlink(missing_ok=True)
                except OSError:
                    pass


def read_snapshot(directory, project):
    """Release only the aggregate fields, even if a local file has extra metadata."""
    try:
        with (directory / f"{project}.json").open("rb") as handle:
            data = handle.read(MAX_SNAPSHOT_BYTES + 1)
        if len(data) > MAX_SNAPSHOT_BYTES:
            return None
        raw = json.loads(data)
        updated = datetime.fromisoformat(raw["updated_at"])
        scope = raw["scope"]
        files = raw["files_checked"]
        if (raw["project_id"] != project or updated.utcoffset() is None
                or scope not in ("session", "files", "repository")
                or (files is not None and (type(files) is not int or files < 0))):
            return None
        findings = raw["findings"]
        rows = None if findings is None else []
        if findings is not None and not isinstance(findings, list):
            return None
        seen = set()
        for item in findings or ():
            category = item["category"]
            unique, occurrences, masked = (item[name] for name in ("unique", "occurrences", "masked"))
            if (category not in CATEGORIES or category in seen
                    or any(count is not None and (type(count) is not int or count < 0)
                           for count in (unique, occurrences, masked))
                    or (occurrences is not None and any(
                        count is not None and count > occurrences for count in (unique, masked)))
                    or (unique == 0 and (occurrences or masked))):
                return None
            seen.add(category)
            rows.append({"category": category, "unique": unique, "occurrences": occurrences, "masked": masked})
        return {"project_id": project, "updated_at": updated.isoformat(), "scope": scope,
                "files_checked": files, "findings": rows}
    except (OSError, KeyError, TypeError, ValueError):
        return None


class StatusHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        projects = parse_qs(url.query).get("project", [])
        if url.path != "/status" or len(projects) != 1 or not PROJECT_ID.fullmatch(projects[0]):
            self.send_error(404)
            return
        snapshot = read_snapshot(self.server.snapshot_directory, projects[0])
        if snapshot is None:
            self.send_error(404)
            return
        payload = json.dumps(snapshot).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, default=DEFAULT_DIRECTORY)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    with ThreadingHTTPServer(("127.0.0.1", args.port), StatusHandler) as server:
        server.snapshot_directory = args.directory.expanduser().resolve()
        print(f"Privacy status listening on http://127.0.0.1:{server.server_port}/status", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
