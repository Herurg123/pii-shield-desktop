"""Read-only ZIP inventory and CI license-evidence verification; not a release gate."""
import argparse
import hashlib
import json
import re
import stat
import unicodedata
import zipfile
from pathlib import Path

MAX_FILES = 20000
MAX_FILE = 512 * 1024**2
MAX_TOTAL = 2 * 1024**3
MAX_JSON = 16 * 1024**2
HEX = re.compile(r"[0-9a-f]{64}\Z")
RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)),
            *(f"LPT{i}" for i in range(1, 10)),
            *(f"{prefix}{i}" for prefix in ("COM", "LPT") for i in "¹²³")}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def path_key(name):
    parts = name.split("/")
    require(len(name) <= 1024 and all(parts), "invalid path length or segment")
    for p in parts:
        require(p not in {".", ".."} and p == p.rstrip(" .")
                and not any(c in p for c in '\\:<>"|?*')
                and not any(unicodedata.category(c).startswith("C") for c in p)
                and p.split(".", 1)[0].rstrip(" ").upper() not in RESERVED,
                "unsafe Windows path")
    return "/".join(unicodedata.normalize("NFC", p).casefold() for p in parts)


def file_hash(stream):
    h = hashlib.sha256()
    count = 0
    for block in iter(lambda: stream.read(1024 * 1024), b""):
        count += len(block)
        require(count <= MAX_FILE, "file size cap")
        h.update(block)
    return count, h.hexdigest()


def inventory(z):
    infos = z.infolist()
    require(len(infos) <= MAX_FILES, "entry count cap")
    seen, implicit_dirs, rows, spellings = set(), set(), [], {}
    total = 0
    for i in infos:
        require(i.filename == i.orig_filename, "truncated or altered member name")
        require(not i.flag_bits & 1, "encrypted entry")
        directory = i.is_dir()
        p = i.filename[:-1] if directory else i.filename
        k = path_key(p)
        mode = stat.S_IFMT(i.external_attr >> 16)
        require(mode in (0, stat.S_IFDIR if directory else stat.S_IFREG), "special entry")
        require(k not in seen, "duplicate or normalized name collision")
        seen.add(k)
        parents = k.split("/")
        actual = p.split("/")
        for n in range(1, len(parents) + 1):
            key = "/".join(parents[:n])
            spelling = "/".join(actual[:n])
            require(spellings.setdefault(key, spelling) == spelling, "inconsistent path spelling")
        implicit_dirs.update("/".join(parents[:n]) for n in range(1, len(parents)))
        if directory:
            require(i.file_size == 0, "nonempty directory entry")
            continue
        total += i.file_size
        require(i.file_size <= MAX_FILE and total <= MAX_TOTAL, "expanded size cap")
        with z.open(i) as f:
            size, digest = file_hash(f)
        require(size == i.file_size, "member size mismatch")
        suffix = Path(p).suffix.lower()
        rows.append({"path": p, "bytes": size, "sha256": digest,
                     "native_candidate": suffix in {".exe", ".dll", ".pyd", ".so", ".dylib"},
                     "container_candidate": suffix in {".zip", ".whl", ".pyz", ".exe", ".jar", ".tar", ".gz"},
                     "component": None, "license": None})
    require(not {path_key(r["path"]) for r in rows} & implicit_dirs, "file/directory conflict")
    require(rows, "empty archive")
    return sorted(rows, key=lambda r: r["path"])


def unique_json(z, name):
    i = z.getinfo(name)
    require(i.file_size <= MAX_JSON, "JSON size cap")
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, "duplicate JSON key")
            out[k] = v
        return out
    return json.loads(z.read(i), object_pairs_hook=pairs)


def verify_ci(z, rows):
    deps = unique_json(z, "dependencies.json")
    evidence = unique_json(z, "license-evidence/manifest.json")
    require(deps["schema"] == evidence["schema"] == 1, "unsupported schema")
    require(deps["scope"] == "installed CI distributions" and
            evidence["scope"] == "installed CI license evidence", "wrong evidence scope")
    def identity(r):
        return re.sub(r"[-_.]+", "-", r["name"]).lower(), r["version"]
    d = {identity(r): r for r in deps["distributions"]}
    e = {identity(r): r for r in evidence["packages"]}
    require(len(d) == len(deps["distributions"]) and len(e) == len(evidence["packages"])
            and d.keys() == e.keys() and d, "distribution mismatch")
    by_path = {r["path"]: r for r in rows}
    matched = set()
    for key, p in e.items():
        require(p["status"] == "collected" and p["files"], "missing license evidence")
        originals = [f["original_relative_path"] for f in p["files"]]
        require(len(set(originals)) == len(originals) and
                sorted(originals) == sorted(d[key]["license_files"]), "license path mismatch")
        for f in p["files"]:
            pth = "license-evidence/" + f["evidence_path"]
            path_key(pth)
            require(pth not in matched and pth in by_path, "missing or duplicate evidence")
            require(type(f["bytes"]) is int and f["bytes"] > 0 and HEX.fullmatch(f["sha256"])
                    and by_path[pth]["bytes"] == f["bytes"] and
                    by_path[pth]["sha256"] == f["sha256"], "license evidence mismatch")
            matched.add(pth)
    require({p for p in by_path if p.startswith("license-evidence/")}
            == matched | {"license-evidence/manifest.json"}, "unlisted license evidence")
    return {"scope": "installed CI only", "distributions": len(d), "license_files": len(matched)}


def inspect(path, expected, ci=False):
    require(HEX.fullmatch(expected), "expected SHA-256 required")
    with open(path, "rb") as f:
        size, digest = file_hash(f)
        require(digest == expected, "archive SHA-256 mismatch")
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            rows = inventory(z)
            result = {"schema": 1, "status": "INVENTORY_ONLY_NOT_APPROVAL", "archive_bytes": size,
                      "archive_sha256": digest, "files": rows}
            if ci:
                result["ci_license_evidence"] = verify_ci(z, rows)
        f.seek(0)
        require(file_hash(f) == (size, digest), "archive changed during inspection")
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--sha256", required=True)
    p.add_argument("--ci-evidence", action="store_true")
    a = p.parse_args()
    print(json.dumps(inspect(a.archive, a.sha256, a.ci_evidence), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
