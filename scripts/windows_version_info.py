"""Генерация и независимая сверка VERSIONINFO Windows EXE."""
from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LANG_ID = "041904b0"  # ru-RU (0x0419), Unicode (1200)
DESCRIPTION = ("Обезличивание приватной и конфиденциальной информации в файлах перед тем, "
               "как передавать их в интернет или нейросетям. С обратным восстановлением "
               "полученного извне результата. Работает полностью автономно!")
COPYRIGHT = "Рыбалка Виталий | https://rybalka.one/"


def engine_stage():
    """Берём обозначение из того же адаптера, который использует GUI.

    В свойства EXE не переносим приватный SHA. Полная привязка
    проверяется по манифесту и обязательной проверке снимка в CI.
    """
    source = ast.parse((ROOT / "src/pii_shield_windows/engine.py").read_text(encoding="utf-8"))
    probe, = [node for node in source.body if isinstance(node, ast.ClassDef)
              and node.name == "PublicDocsMaskedProbe"]

    def field(name):
        value, = [ast.literal_eval(node.value) for node in probe.body
                  if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name)
                      and t.id == name for t in node.targets)]
        return value

    commit = field("engine_commit")
    manifest = json.loads((ROOT / "docs/ENGINE_SNAPSHOT.json").read_text(encoding="utf-8"))
    if manifest.get("status", "").startswith("PRELIMINARY_"):
        raise ValueError("Предварительный снимок движка нельзя собирать в испытательный EXE")
    if not isinstance(commit, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", commit) or commit != manifest["engine_identity"]:
        raise ValueError("EXE metadata engine commit does not match verified snapshot")
    version = field("version")
    match = re.fullmatch(r"pii-shield-core ([0-9]+\.[0-9]+\.[0-9]+(?:rc[0-9]+)?)", version)
    if not match or match.group(1) != manifest["core_version"]:
        raise ValueError("EXE metadata core version does not match adapter")
    return match.group(1)


def expected():
    source = ast.parse((ROOT / "src/pii_shield_windows/__init__.py").read_text(encoding="utf-8"))
    version, = [ast.literal_eval(node.value) for node in source.body
                if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and
                t.id == "__version__" for t in node.targets)]
    numbers = tuple(map(int, version.split("."))) + (0,)
    if len(numbers) != 4 or any(not 0 <= n <= 65535 for n in numbers):
        raise ValueError("Invalid Windows version")
    fields = {
        "FileDescription": DESCRIPTION,
        "FileVersion": version,
        "ProductName": "Обезличиватель (PII Shield)",
        "ProductVersion": f"{version} | {engine_stage()}",
        "LegalCopyright": COPYRIGHT,
        "Comments": "https://rybalka.one/",
        "OriginalFilename": f"PII-Shield-v{version}.exe",
    }
    return numbers, fields


def generate(path):
    numbers, fields = expected()
    strings = ",\n".join(f"StringStruct({k!r}, {v!r})" for k, v in fields.items())
    resource = (
        "VSVersionInfo(\n"
        f"ffi=FixedFileInfo(filevers={numbers!r}, prodvers={numbers!r}, "
        "mask=0x3f, flags=0, OS=0x40004, fileType=1, subtype=0, date=(0,0)),\n"
        f"kids=[StringFileInfo([StringTable({LANG_ID!r}, [{strings}])]),\n"
        "VarFileInfo([VarStruct('Translation', [1049, 1200])])])\n"
    )
    Path(path).write_text(resource, encoding="utf-8")


def verify(path):
    import pefile  # установлен вместе с PyInstaller в Windows CI
    numbers, fields = expected()
    with pefile.PE(str(path)) as pe:
        info, = pe.VS_FIXEDFILEINFO
        ms, ls = numbers[0] << 16 | numbers[1], numbers[2] << 16 | numbers[3]
        if (info.FileVersionMS, info.FileVersionLS, info.ProductVersionMS, info.ProductVersionLS) != (ms, ls, ms, ls):
            raise ValueError("Fixed EXE version does not match app version")
        tables = [table for group in pe.FileInfo for item in group
                  if item.Key == b"StringFileInfo" for table in item.StringTable]
        if len(tables) != 1 or tables[0].LangID.lower() != LANG_ID.encode("ascii"):
            raise ValueError("Missing or unexpected Russian Unicode version table")
        actual = {k.decode("utf-8"): v.decode("utf-8") for k, v in tables[0].entries.items()}
        for key, value in fields.items():
            if actual.get(key) != value:
                raise ValueError(f"Incorrect EXE version field: {key}")
        translations = [value for group in pe.FileInfo for item in group
                        if item.Key == b"VarFileInfo" for var in item.Var
                        for key, value in var.entry.items() if key == b"Translation"]
        if len(translations) != 1 or [int(x, 16) for x in translations[0].split()] != [1049, 1200]:
            raise ValueError("Incorrect EXE version translation")
    print("Native EXE VERSIONINFO verified: all fields and ru-RU Unicode translation")


if __name__ == "__main__":
    action, path = sys.argv[1:]
    if action == "generate":
        generate(path)
    elif action == "verify":
        verify(path)
    else:
        raise ValueError("Expected generate or verify")
