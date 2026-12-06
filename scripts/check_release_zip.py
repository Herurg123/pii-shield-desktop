"""Проверка итогового Windows ZIP без извлечения пользовательских файлов."""
import sys
import zipfile
from pathlib import PurePosixPath

if __package__:
    from .build_readme_pdf import verify_pdf, ROOT
else:
    from build_readme_pdf import verify_pdf, ROOT


def check(path, version):
    with zipfile.ZipFile(path) as archive:
        names = [x.filename.replace("\\", "/") for x in archive.infolist()]
        if len(set(x.casefold() for x in names)) != len(names):
            raise ValueError("Duplicate archive entry")
        root_exe = f"PII-Shield-v{version}.exe"
        if not {root_exe, "UPDATE_WINDOWS.txt", "README.pdf"}.issubset(names):
            raise ValueError("Missing executable, README PDF or update instructions")
        if not any(n.startswith("_internal/") and not n.endswith("/") for n in names):
            raise ValueError("Missing standalone runtime")
        for n in names:
            p = PurePosixPath(n)
            if (p.is_absolute() or ".." in p.parts or ":" in n
                    or any(x.casefold() == "pii-shield-data" for x in p.parts)
                    or p.suffix.lower() == ".pii"
                    or p.name.casefold() == "writer.lock"
                    or n not in {root_exe, "UPDATE_WINDOWS.txt", "README.pdf"} and not n.startswith("_internal/")):
                raise ValueError("Unexpected archive entry")
        if archive.testzip() is not None:
            raise ValueError("ZIP CRC check failed")
        verify_pdf(archive.read("README.pdf"), (ROOT / "README.md").read_bytes(), version)


if __name__ == "__main__":
    check(sys.argv[1], sys.argv[2])
    print("Release ZIP verified")
