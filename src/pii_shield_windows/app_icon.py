"""Общий локальный ресурс иконки GUI и Windows EXE."""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

from PySide6.QtGui import QIcon, QImage

ICON_PATH = Path(__file__).resolve().parent / "assets" / "pii_shield.ico"
ICON_SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)
ICON_SHA256 = "a8e1ca710057d3d9d822a09a56e32c41319a7f32c546b262a2e31d74dfb160a5"


def application_icon() -> QIcon:
    # PyInstaller сохраняет относительный путь к данным пакета.
    return QIcon(str(ICON_PATH))


def icon_resource_ok() -> bool:
    """Самопроверка точного ресурса, всех размеров и Qt-декодирования."""
    try:
        raw = ICON_PATH.read_bytes()
        if hashlib.sha256(raw).hexdigest() != ICON_SHA256:
            return False
        reserved, kind, count = struct.unpack_from("<HHH", raw)
        if (reserved, kind, count) != (0, 1, len(ICON_SIZES)):
            return False
        seen = []
        for i in range(count):
            w, h, _, _, _, bits, length, offset = struct.unpack_from("<BBBBHHII", raw, 6 + 16*i)
            w, h = w or 256, h or 256
            if w != h or bits != 32 or offset < 6 + 16*count or offset + length > len(raw):
                return False
            image = QImage.fromData(raw[offset:offset+length], "PNG")
            if image.isNull() or image.width() != w or image.height() != h or not image.hasAlphaChannel():
                return False
            if not any(image.pixelColor(x, y).alpha() == 0 for x, y in ((0,0), (0,h-1), (w-1,0), (w-1,h-1))):
                return False
            seen.append(w)
        icon = application_icon()
        return (sorted(seen) == list(ICON_SIZES)
                and not icon.isNull()
                and all(not icon.pixmap(n, n).isNull() for n in ICON_SIZES))
    except (OSError, ValueError, struct.error):
        return False
