"""Единое переносимое локальное хранилище: только AEAD зашифрованные данные.

Никаких открытых JSON/Vault на диске. Состояние рядом с EXE для переноса
целиком вместе с папкой приложения. Все операции записи атомарны.
"""
from __future__ import annotations

import copy
import hashlib
from contextlib import contextmanager
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"PII_SHIELD_STATE_V2\0"
AAD = b"pii-shield-portable-state-v2"
DEFAULT_STATE = {"schema": 2, "active": None, "zoom": 100, "projects": []}


class StorageError(Exception):
    pass


@contextmanager
def writer_lock(root: Path):
    """Блокировка на весь сеанс GUI, включая ввод пароля.

    QLockFile проверяет владельца и обрабатывает завершившийся процесс.
    Нельзя снимать блокировку только по возрасту или принудительно.
    """
    from PySide6.QtCore import QLockFile
    root = Path(root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    lock = QLockFile(str(root / "writer.lock"))
    lock.setStaleLockTime(0)
    if not lock.tryLock(0):
        raise StorageError("Это хранилище уже используется другим экземпляром программы "
                           "или папка недоступна. Закройте другой экземпляр и повторите запуск.")
    try:
        yield
    finally:
        lock.unlock()


def weak_password(password: str) -> bool:
    # Не обещаем оценку энтропии. Это минимальная эвристика предупреждения.
    return len(password) < 12 or len(set(password)) < 4


WEAK_PASSWORD_WARNING = (
    "Короткий или однообразный пароль облегчает перебор зашифрованного хранилища. "
    "Для рабочих документов рекомендуется длинная уникальная парольная фраза. "
    "Использовать выбранный пароль всё равно?"
)


def _revision(blob):
    return None if blob is None else hashlib.sha256(blob).digest()


def portable_root() -> Path:
    # Упакованная Windows-версия: рядом с EXE. Никакого AppData/реестра.
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "PII-Shield-Data"
    return Path.cwd() / "PII-Shield-Data"


def derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise StorageError("Нужен пароль защищённого хранилища.")
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def _check_state(data: object) -> dict:
    if (not isinstance(data, dict) or data.get("schema") not in {2, 3}
            or not isinstance(data.get("projects"), list)
            or not isinstance(data.get("zoom"), int)):
        raise StorageError("Неверный формат хранилища.")
    ids = []
    for item in data["projects"]:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise StorageError("Повреждена запись проекта.")
        if "manual_token_registry" in item and data["schema"] != 3:
            raise StorageError("Неверная версия реестра ручных псевдонимов.")
        ids.append(item["id"])
    if len(ids) != len(set(ids)):
        raise StorageError("Повторяющиеся идентификаторы проектов.")
    if data.get("active") not in (None, *ids):
        raise StorageError("Некорректный активный проект.")
    return data


def _upgrade_state(state, *, already_upgraded=False):
    """Старый EXE (schema 2) не должен пересчитать новые ручные теги."""
    if (isinstance(state, dict) and state.get("schema") == 2
            and isinstance(state.get("projects"), list)
            and (already_upgraded or any(isinstance(p, dict) and "manual_token_registry" in p
                                         for p in state["projects"]))):
        state["schema"] = 3
    return state


def _atomic(path: Path, blob: bytes) -> None:
    fd, filename = tempfile.mkstemp(prefix=".pii-write-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(filename, path)
    finally:
        if os.path.exists(filename):
            os.unlink(filename)


def _publish_encrypted(target: Path, blob: bytes):
    """Проверенная запись нового архива, без перезаписи существующего файла."""
    if target.exists() or not target.parent.is_dir():
        raise StorageError("Выберите новое имя зашифрованного архива.")
    with tempfile.TemporaryDirectory(prefix=".pii-archive-", dir=target.parent) as folder:
        stage = Path(folder) / "archive.pii"
        with stage.open("xb") as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        if stage.read_bytes() != blob:
            raise StorageError("Не удалось проверить записанный архив.")
        if os.name == "nt":
            os.rename(stage, target)
        else:
            os.link(stage, target)


def _decrypt(blob: bytes, password: str) -> tuple[dict, bytes, bytes]:
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 16 + 12 + 16:
        raise StorageError("Повреждён или неподдерживаемый файл хранилища.")
    idx = len(MAGIC)
    salt = blob[idx:idx + 16]
    nonce = blob[idx + 16:idx + 28]
    key = derive_key(password, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, blob[idx + 28:], AAD)
        state = _check_state(json.loads(plaintext.decode("utf-8")))
    except (InvalidTag, ValueError, UnicodeError, TypeError, KeyError) as exc:
        raise StorageError("Неверный пароль или повреждённое хранилище.") from exc
    return state, salt, key


def recover_missing_primary(root: Path, password: str) -> None:
    """Восстановить отсутствующий state из предыдущей копии без перезаписи."""
    root = Path(root).resolve()
    target = root / "state.pii"
    previous = root / "state.previous.pii"
    if target.exists() or not previous.is_file():
        raise StorageError("Восстановление возможно только при отсутствующем основном файле.")
    raw = previous.read_bytes()
    state, salt, key = _decrypt(raw, password)
    from .archive_validation import checked_import_state
    try:
        state = _check_state(_upgrade_state(checked_import_state(state, {"projects": []})))
    except Exception as exc:
        raise StorageError("Предыдущая копия не прошла проверку проектов.") from exc
    payload = json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    nonce = os.urandom(12)
    blob = MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, payload, AAD)
    if previous.read_bytes() != raw:
        raise StorageError("Предыдущая копия изменилась во время проверки.")
    _publish_encrypted(target, blob)


class PortableStore:
    def __init__(self, root: Path, password: str):
        self.root = Path(root).resolve()
        try:
            self.root.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise StorageError("Папка рядом с EXE недоступна для записи. Распакуйте приложение в доступное место.") from exc
        self.path = self.root / "state.pii"
        self.backup_path = self.root / "state.previous.pii"
        self._password = password
        try:
            blob = self.path.read_bytes()
        except FileNotFoundError:
            blob = None
        self._disk_revision = _revision(blob)
        if blob is not None:
            self.state, self._salt, self._key = _decrypt(blob, password)
            self._saved_state = self.snapshot()
        else:
            if self.backup_path.exists():
                raise StorageError("Основное хранилище отсутствует, но есть предыдущая копия. "
                                   "Не создаём пустое хранилище поверх резервной копии.")
            self.state = copy.deepcopy(DEFAULT_STATE)
            self._salt = os.urandom(16)
            self._key = derive_key(password, self._salt)
            self.save()

    def _checked_disk(self):
        try:
            blob = self.path.read_bytes()
        except FileNotFoundError:
            blob = None
        if _revision(blob) != self._disk_revision:
            raise StorageError("Хранилище изменилось извне. Запись заблокирована. "
                               "Закройте приложение и откройте актуальное хранилище.")
        return blob

    def save(self) -> None:
        original = self._checked_disk()
        state = _check_state(_upgrade_state(self.snapshot(),
                          already_upgraded=getattr(self, "_saved_state", {}).get("schema") == 3))
        payload = json.dumps(state, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        nonce = os.urandom(12)
        encrypted = MAGIC + self._salt + nonce + AESGCM(self._key).encrypt(nonce, payload, AAD)
        saved = copy.deepcopy(state)
        if original is not None:
            # Предыдущая целая версия остаётся зашифрованной.
            _atomic(self.backup_path, original)
        self._checked_disk()
        _atomic(self.path, encrypted)
        self._disk_revision = _revision(encrypted)
        self.state = state
        self._saved_state = saved

    @property
    def has_unsaved_changes(self):
        return self.state != getattr(self,"_saved_state",None)

    def change_password(self, old_password: str, new_password: str) -> bool:
        """Перешифровать основное хранилище, затем внутреннюю предыдущую копию.

        Возвращает False, если новая основная копия записана, но не удалось
        обновить внутреннюю резервную. Внешние архивы остаются со старым
        паролем, так как это отдельные зашифрованные файлы.
        """
        if not new_password:
            raise StorageError("Пустой пароль не допускается.")
        if not old_password or old_password != self._password:
            raise StorageError("Неверный текущий пароль.")
        # Проверка старого пароля против основного файла, а не только RAM.
        original = self._checked_disk()
        if original is None:
            raise StorageError("Основное хранилище отсутствует.")
        decrypted, _, _ = _decrypt(original, old_password)
        if decrypted != self.state:
            raise StorageError("Хранилище изменилось извне. Перезапустите приложение.")
        new_salt = os.urandom(16)
        new_key = derive_key(new_password, new_salt)
        nonce = os.urandom(12)
        body = json.dumps(
            _check_state(self.state), ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        blob = MAGIC + new_salt + nonce + AESGCM(new_key).encrypt(nonce, body, AAD)
        # До завершения атомарной записи основного файла состояние и ключ
        # в памяти остаются неизменными.
        self._checked_disk()
        _atomic(self.path, blob)
        self._disk_revision = _revision(blob)
        self._password = new_password
        self._salt = new_salt
        self._key = new_key
        try:
            _atomic(self.backup_path, blob)
            return True
        except OSError:
            return False

    def snapshot(self) -> dict:
        return copy.deepcopy(self.state)

    def replace(self, state: dict) -> None:
        state = _check_state(_upgrade_state(copy.deepcopy(state),
                                             already_upgraded=self.state.get("schema") == 3))
        old = self.state
        self.state = state
        try:
            self.save()
        except Exception:
            self.state = old
            raise

    def replace_with_verified_backup(self, expected: dict, state: dict, *, importing=False) -> Path:
        """Отдельный зашифрованный снимок, проверка и откат."""

        if self.state != expected:
            raise StorageError("Проект изменился. Повторите проверку ФИО.")
        state = _check_state(_upgrade_state(copy.deepcopy(state),
                                             already_upgraded=expected.get("schema") == 3))
        original = self._checked_disk()
        if original is None:
            raise StorageError("Основное хранилище отсутствует.")
        previous, _, _ = _decrypt(original, self._password)
        if previous != expected:
            raise StorageError("Хранилище изменилось извне. Перезапустите приложение.")
        prefix = "before-import-" if importing else "person-review-"
        backup = self.root / (prefix + uuid4().hex + ".pii")
        # Снимок не перезаписывается следующими обычными сохранениями.
        _publish_encrypted(backup, original)
        if backup.read_bytes() != original:
            raise StorageError("Не удалось подтвердить зашифрованную резервную копию.")
        if self.path.read_bytes() != original:
            raise StorageError("Хранилище изменилось до записи. Исправление отменено.")
        try:
            self.replace(state)
            persisted, _, _ = _decrypt(self.path.read_bytes(), self._password)
            if persisted != state:
                raise StorageError("Записанное состояние не совпало с проверенным.")
        except Exception as exc:
            self.state = copy.deepcopy(expected)
            try:
                current = self._checked_disk()
                if current != original:
                    _atomic(self.path, original)
                    self._disk_revision = _revision(original)
                if self.path.read_bytes() != original:
                    raise StorageError("Откат не подтверждён.")
            except Exception:
                raise StorageError("Не удалось подтвердить откат. Восстановите зашифрованный архив " +
                                   backup.name + " через настройки.") from None
            self._saved_state = self.snapshot()
            raise StorageError("Исправление не сохранено; выполнен откат.") from exc
        return backup

    def mutate(self, callback) -> None:
        new = self.snapshot()
        callback(new)
        self.replace(new)

    def add_project(self, name: str) -> str:
        name = name.strip()
        if not name or len(name) > 180:
            raise StorageError("Название проекта должно содержать от 1 до 180 символов.")
        key = str(uuid4())
        def change(s):
            s["projects"].append({"id": key, "name": name, "source": None, "analysis": None, "answer": None, "restoration": None})
            s["active"] = key
        self.mutate(change)
        return key

    def current(self) -> dict | None:
        return next((p for p in self.state["projects"] if p["id"] == self.state["active"]), None)

    def select(self, project_id: str) -> None:
        if project_id not in [p["id"] for p in self.state["projects"]]:
            raise StorageError("Неизвестный проект.")
        self.mutate(lambda s: s.update(active=project_id))

    def rename(self, project_id: str, name: str) -> None:
        name = name.strip()
        if not name or len(name) > 180:
            raise StorageError("Название проекта должно содержать от 1 до 180 символов.")
        def change(s):
            for p in s["projects"]:
                if p["id"] == project_id:
                    p["name"] = name
                    return
            raise StorageError("Проект не найден.")
        self.mutate(change)

    def delete(self, project_id: str) -> None:
        def change(s):
            old_count = len(s["projects"])
            s["projects"] = [p for p in s["projects"] if p["id"] != project_id]
            if len(s["projects"]) == old_count:
                raise StorageError("Проект не найден.")
            if s["active"] == project_id:
                s["active"] = s["projects"][0]["id"] if s["projects"] else None
        self.mutate(change)

    def backup(self, target: Path) -> None:
        target = Path(target)
        if target.suffix.lower() != ".pii" or target.resolve().is_relative_to(self.root):
            raise StorageError("Выберите новый архив PII вне рабочего хранилища.")
        if target.exists():
            raise StorageError("Архив с таким именем уже существует.")
        if self.has_unsaved_changes:
            self.save()
        blob = self._checked_disk()
        if blob is None or _decrypt(blob, self._password)[0] != self.state:
            raise StorageError("Не удалось подтвердить содержимое хранилища.")
        _publish_encrypted(target, blob)

    def restore_backup(self, candidate: Path, *, archive_password: str | None = None) -> Path:
        # Архив может быть зашифрован старым паролем; текущий ключ сохраняется.
        password = self._password if archive_password is None else archive_password
        state, _, _ = _decrypt(Path(candidate).read_bytes(), password)
        from .archive_validation import checked_import_state
        try:
            state = checked_import_state(state, self.state)
        except Exception as exc:
            # Не выводить вложенные конфиденциальные данные в диагностику.
            raise StorageError("Не удалось подтвердить целостность проектов или историю псевдонимов архива. "
                               "Текущие проекты не заменены.") from exc
        return self.replace_with_verified_backup(self.snapshot(), state, importing=True)
