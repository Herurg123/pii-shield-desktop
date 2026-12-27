"""Verify the exact engine source and regression snapshot without network."""
from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "docs" / "ENGINE_SNAPSHOT.json"
REQUIRED_REGRESSIONS = {
    "stage23", "stage24", "stage26", "stage27", "stage28", "stage29",
    "stage26_mcp", "stage28_samples", "stage30a", "stage30b", "stage29b",
    "stage30a_mcp", "stage29b_mcp", "stage29c", "stage29d", "stage29e",
    "stage29f", "stage29g", "stage30c", "prerelease_html_cli", "stage22",
    "stage31a", "stage31b", "stage32", "kz_cases", "kz_holdout", "stage31_mcp",
}


def blob_sha1(content: bytes) -> str:
    return hashlib.sha1(b"blob " + str(len(content)).encode("ascii") + b"\0" + content).hexdigest()


def check(entry, prefix):
    path = ROOT / entry["path"]
    if not path.resolve().is_relative_to((ROOT / prefix).resolve()) or path.is_symlink():
        raise ValueError("Invalid snapshot path: " + entry["path"])
    raw = path.read_bytes()
    if (blob_sha1(raw) != entry["git_blob_sha"]
            or hashlib.sha256(raw).hexdigest() != entry["sha256"]
            or len(raw) != entry["bytes"]):
        raise ValueError("Snapshot checksum mismatch: " + entry["path"])


def verify():
    meta = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if not re.fullmatch(r"[a-f0-9]{64}", meta.get("public_core_tree", "")):
        raise ValueError("Missing exact public Core tree")
    entries = meta["blobs"]
    expected = {x["path"] for x in entries}
    existing = {x.relative_to(ROOT).as_posix() for x in (ROOT / "src/pii_shield").rglob("*.py")}
    if not entries or meta["module_count"] != len(entries) or len(expected) != len(entries) or existing != expected:
        raise ValueError("Engine module inventory mismatch")
    for entry in entries:
        check(entry, "src/pii_shield")
    payload = "".join(f"{e['path']}\0{e['sha256']}\0{e['bytes']}\n" for e in sorted(entries, key=lambda x: x["path"]))
    identity = "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()
    if identity != meta["engine_identity"]:
        raise ValueError("Engine identity mismatch")
    regression = meta["regression"]
    stages = {k for k in regression if not k.endswith(("_git_blob_sha", "_sha256", "_bytes"))}
    if not REQUIRED_REGRESSIONS <= stages:
        raise ValueError("Required regressions missing")
    for stage in stages:
        check({"path": regression[stage], "git_blob_sha": regression[stage + "_git_blob_sha"],
               "sha256": regression[stage + "_sha256"], "bytes": regression[stage + "_bytes"]}, "tests")
    import pii_shield
    if Path(pii_shield.__file__).resolve().parent != (ROOT / "src/pii_shield").resolve():
        raise ValueError("Wrong imported engine")
    if pii_shield.__version__ != meta["core_version"]:
        raise ValueError("Engine version mismatch")
    tree = ast.parse((ROOT / "src/pii_shield_windows/engine.py").read_text(encoding="utf-8"))
    probe, = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "PublicDocsMaskedProbe"]
    commit, = [ast.literal_eval(n.value) for n in probe.body if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == "engine_commit" for t in n.targets)]
    if commit != identity:
        raise ValueError("GUI engine identity mismatch")
    print(f"OK: {len(entries)} modules; {len(stages)} regression artifacts; {identity}")


def main():
    try:
        verify()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
