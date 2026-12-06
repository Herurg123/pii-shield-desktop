"""Проверка отслеживаемых Git файлов без вывода потенциальных секретов.

Это ограниченный технический фильтр, не доказательство отсутствия ПДн.
Проверяет байты индекса, а не неотслеживаемые файлы рабочего каталога.
"""
import collections
import hashlib
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import PurePosixPath

MAX_BYTES = 4 * 1024 * 1024
ICON = "src/pii_shield_windows/assets/pii_shield.ico"
ICON_HASH = "a8e1ca710057d3d9d822a09a56e32c41319a7f32c546b262a2e31d74dfb160a5"
FORBIDDEN_PARTS = {".git", "pii-shield-data", "writer.lock", "secrets", "credentials.json", "__pycache__"}
FORBIDDEN_SUFFIXES = {".pii", ".vault", ".sqlite", ".sqlite3", ".db", ".bak", ".backup", ".pii-backup",
                      ".pem", ".key", ".pfx", ".p12", ".docx", ".xlsx", ".pdf", ".zip", ".exe", ".dll"}
SECRET_PATTERNS = tuple(re.compile(x) for x in (
    r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----",
    r"\bgh[pousr]_[A-Za-z0-9]{30,}\b",
    r"\bgithub_pat_[A-Za-z0-9_]{40,}\b",
    r"\b(?:sk-proj-|sk-ant-|sk-)[A-Za-z0-9_-]{30,}\b",
    r"\bAKIA[A-Z0-9]{16}\b",
))
RESERVED = re.compile(r"(?i)^(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)")


def path_reason(path):
    if not isinstance(path, str) or not path or path != unicodedata.normalize("NFC", path):
        return "path"
    parts = path.split("/")
    if any(not p or p in {".", ".."} or p[-1] in " ." or RESERVED.match(p)
           or any(ord(c) < 32 or c in '\\:<>"|?*' for c in p) for p in parts):
        return "path"
    keys = [p.casefold() for p in parts]
    if any(p in FORBIDDEN_PARTS or p == ".env" or p.startswith(".env.")
           or p.endswith((".db-wal", ".db-shm")) or ".backup." in p for p in keys):
        return "local_data"
    if PurePosixPath(path).suffix.casefold() in FORBIDDEN_SUFFIXES:
        return "local_data"
    return None


def scan(records):
    failures = collections.Counter()
    seen = {}
    count = 0
    for mode, path, raw in records:
        count += 1
        reason = path_reason(path)
        if reason:
            failures[reason] += 1
            continue
        if mode not in {"100644", "100755"}:
            failures["file_type"] += 1
            continue
        parts = path.split("/")
        for i in range(1, len(parts) + 1):
            value = "/".join(parts[:i])
            key = value.casefold()
            kind = "file" if i == len(parts) else "directory"
            if key in seen and (seen[key] != (value, kind) or kind == "file"):
                failures["path_collision"] += 1
            seen[key] = (value, kind)
        if len(raw) > MAX_BYTES:
            failures["size"] += 1
            continue
        if path == ICON:
            if hashlib.sha256(raw).hexdigest() != ICON_HASH:
                failures["unknown_binary"] += 1
            continue
        try:
            data = raw.decode("utf-8", errors="strict")
        except UnicodeError:
            failures["unknown_binary"] += 1
            continue
        if "\x00" in data:
            failures["unknown_binary"] += 1
        elif any(pattern.search(data) for pattern in SECRET_PATTERNS):
            failures["secret_pattern"] += 1
    return {"files": count, "failures": dict(sorted(failures.items())),
            "status": "BLOCKED" if failures else "TRACKED_FILTER_PASS_NOT_RELEASE_APPROVAL"}


def git_records():
    raw = subprocess.check_output(["git", "ls-files", "--stage", "-z"])
    for record in raw.split(b"\0"):
        if not record:
            continue
        meta, name = record.split(b"\t", 1)
        mode, oid, stage = meta.decode("ascii").split()
        path = name.decode("utf-8", errors="strict")
        if stage != "0":
            yield "conflict", path, b""
            continue
        if mode not in {"100644", "100755"} or path_reason(path):
            yield mode, path, b""
            continue
        size = int(subprocess.check_output(["git", "cat-file", "-s", oid]))
        if size > MAX_BYTES:
            yield mode, path, b"\x00" * (MAX_BYTES + 1)
            continue
        yield mode, path, subprocess.check_output(["git", "cat-file", "blob", oid])


def main():
    try:
        result = scan(git_records())
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        result = {"status": "BLOCKED", "failures": {"read_error": 1}}
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result["status"] == "TRACKED_FILTER_PASS_NOT_RELEASE_APPROVAL" else 2


if __name__ == "__main__":
    sys.exit(main())
