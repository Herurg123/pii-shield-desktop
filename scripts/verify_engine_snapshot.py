"""Контроль: собранный движок строго равен зафиксированному снимку.

Без сети и без доступа к приватному исходному репозиторию на CI runner.
Каждый Git blob SHA-1 сохраняется в docs/ENGINE_SNAPSHOT.json.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs" / "ENGINE_SNAPSHOT.json"


def blob_sha1(content: bytes) -> str:
    return hashlib.sha1(
        b"blob " + str(len(content)).encode("ascii") + b"\0" + content
    ).hexdigest()


def main() -> int:
    meta = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if not isinstance(meta.get("public_core_commit"), str) or not re.fullmatch(r"[a-f0-9]{64}", meta["public_core_commit"]):
        print("ДВИЖОК: не указан точный публичный коммит Core", file=sys.stderr)
        return 2
    entries = meta.get("blobs")
    if meta.get("module_count") != 25 or not isinstance(entries, list) or len(entries) != 25:
        print("ДВИЖОК: повреждён манифест снимка", file=sys.stderr)
        return 2
    existing = {x.relative_to(ROOT).as_posix() for x in
                (ROOT / "src" / "pii_shield").glob("*.py")}
    expected = {x["path"] for x in entries}
    if existing != expected:
        print("ДВИЖОК: состав модулей отличается от контрольного", file=sys.stderr)
        return 3
    for entry in entries:
        path = ROOT / entry["path"]
        raw = path.read_bytes()
        if (blob_sha1(raw) != entry["git_blob_sha"]
                or hashlib.sha256(raw).hexdigest() != entry["sha256"]
                or len(raw) != entry["bytes"]):
            print("ДВИЖОК: несоответствие контрольной суммы " +
                  entry["path"], file=sys.stderr)
            return 4
    identity = "sha256:" + hashlib.sha256("".join(
        f"{x['path']}\0{x['sha256']}\0{x['bytes']}\n"
        for x in sorted(entries, key=lambda x: x["path"])).encode("utf-8")).hexdigest()
    if identity != meta.get("engine_identity"):
        print("ДВИЖОК: неверный идентификатор содержимого", file=sys.stderr)
        return 7
    for stage in ("stage23","stage24","stage26","stage27","stage28","stage29","stage26_mcp","stage28_samples","stage30a","stage30b","stage29b","stage30a_mcp","stage29b_mcp","stage29c","stage29d","stage29e","stage29f","stage29g","stage30c","prerelease_html_cli"):
        regression = meta["regression"]
        raw = (ROOT / regression[stage]).read_bytes()
        if (blob_sha1(raw) != regression[stage + "_git_blob_sha"]
                or (stage + "_sha256" in regression and
                    (hashlib.sha256(raw).hexdigest() != regression[stage + "_sha256"]
                     or len(raw) != regression[stage + "_bytes"]))):
            print("ДВИЖОК: несоответствие регрессии " + stage, file=sys.stderr)
            return 6
    from pii_shield import __file__ as imported_engine, __version__ as core_version
    imported = Path(imported_engine).resolve()
    expected_package = (ROOT / "src" / "pii_shield").resolve()
    if imported.parent != expected_package:
        print("ДВИЖОК: подменён импортируемый пакет pii_shield", file=sys.stderr)
        return 5
    if core_version != meta.get("core_version"):
        print("ДВИЖОК: версия Core не соответствует манифесту", file=sys.stderr)
        return 8
    print("OK: 25 modules exactly match content identity " + identity)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
