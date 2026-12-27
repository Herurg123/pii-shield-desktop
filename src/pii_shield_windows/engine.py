"""Адаптер локального ядра PII Shield.

Исходники движка внутри EXE проверяются по Git blob SHA из
docs/ENGINE_SNAPSHOT.json. Это НЕ разрешение на безопасный экспорт.
Нет сетевых вызовов, источник и Vault остаются локальными.
"""
from __future__ import annotations

import hashlib
import io
from collections import Counter
from pathlib import Path
import stat

from pii_shield import MaskConfig, Vault, mask_text, mask_units, verify
from pii_shield.documents import DocumentAdapter, DocxAdapter, PdfAdapter, XlsxAdapter, _docx_paragraphs
from dataclasses import asdict
from pii_shield.detectors import AddressRegion
from pii_shield.tags import TAG_RE, STRICT_TAG_RE
from .token_restore import restore_exact, restore_sequential, source_token_spans, WARNING_MARKER, NO_TOKENS_WARNING
from .name_quality import person_messages

ALLOWED_SOURCE = frozenset({".txt", ".md", ".csv", ".docx", ".pdf", ".xlsx"})
ALLOWED_ANSWER = frozenset({".txt", ".md", ".csv", ".docx", ".pdf", ".xlsx"})
MAX_FILE_BYTES = 12 * 1024 * 1024
MAX_TEXT_CHARS = 350_000


class EngineIssue(Exception):
    """Контролируемый отказ без вывода конфиденциального текста в журнал."""


class SourceAlreadyMasked(EngineIssue):
    """В новом исходнике обнаружен ранее созданный псевдоним."""


class DocumentUnavailable(EngineIssue):
    """Файл отсутствует или путь не указывает на обычный файл."""


class DocumentTooLarge(EngineIssue):
    """Размер превышает допустимый предел."""


class DocumentUnreadable(EngineIssue):
    """Файл существует либо путь недоступен, но чтение невозможно."""


def fingerprint(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def read_document_bytes(path: str | Path) -> bytes:
    """Единое ограниченное чтение, включая повторные проверки."""
    path = Path(path)
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise DocumentUnavailable("Файл не найден по указанному пути.")
        if info.st_size > MAX_FILE_BYTES:
            raise DocumentTooLarge("Файл превышает лимит 12 МБ.")
        # Ограничиваем чтение и при увеличении файла после stat.
        with path.open("rb") as stream:
            data = stream.read(MAX_FILE_BYTES + 1)
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError) as exc:
        raise DocumentUnavailable("Файл не найден по указанному пути.") from exc
    except OSError as exc:
        raise DocumentUnreadable("Не удалось прочитать файл. Проверьте доступ к нему.") from exc
    if len(data) > MAX_FILE_BYTES:
        raise DocumentTooLarge("Файл превышает лимит 12 МБ.")
    return data


def open_office_snapshot(path, data):
    """Тот же адаптер закреплённого движка, но исходные байты только в RAM."""
    from .document_audit import preflight_office
    path = Path(path)
    if len(data) > MAX_FILE_BYTES:
        raise DocumentTooLarge("Файл превышает лимит 12 МБ.")
    try:
        preflight_office(data)
        if path.suffix.lower() == ".docx":
            from docx import Document
            adapter = DocxAdapter.__new__(DocxAdapter)
            DocumentAdapter.__init__(adapter, path)
            adapter._doc = Document(io.BytesIO(data))
            adapter._paras = list(_docx_paragraphs(adapter._doc))
            return adapter
        if path.suffix.lower() == ".xlsx":
            from openpyxl import load_workbook
            adapter = XlsxAdapter.__new__(XlsxAdapter)
            DocumentAdapter.__init__(adapter, path)
            adapter._wb = load_workbook(io.BytesIO(data))
            if sum((ws.max_row or 1) * (ws.max_column or 1) for ws in adapter._wb.worksheets) > 500_000:
                raise EngineIssue("Таблица слишком велика для первого MVP.")
            adapter._cells = [cell for ws in adapter._wb.worksheets for row in ws.iter_rows()
                              for cell in row if cell.value is not None]
            return adapter
    except EngineIssue:
        raise
    except Exception as exc:
        raise EngineIssue("Не удалось прочитать структуру документа Office.") from exc
    raise EngineIssue("Неподдерживаемый формат Office.")


def load_document(path: str | Path, *, answer: bool = False) -> dict:
    path = Path(path)
    data = read_document_bytes(path)
    record = parse_document_snapshot(path, data, answer=answer)
    if fingerprint(read_document_bytes(path)) != record["sha256"]:
        raise EngineIssue("Файл изменился во время проверки. Повторите загрузку.")
    return record


def parse_document_snapshot(path, data, *, answer=False):
    """Разбор и аудит одного неизменяемого снимка байтов."""
    path = Path(path)
    suffix = path.suffix.lower()
    allowed = ALLOWED_ANSWER if answer else ALLOWED_SOURCE
    if suffix not in allowed:
        raise EngineIssue("Этот формат пока не поддерживается в тестовой версии.")
    if len(data) > MAX_FILE_BYTES:
        raise DocumentTooLarge("Файл превышает лимит 12 МБ.")
    from .document_audit import audit_document, preflight_office
    if suffix in {".docx", ".xlsx"}:
        try:
            preflight_office(data)
        except Exception as exc:
            raise EngineIssue("Контейнер Office повреждён или превышает ограничения проверки.") from exc
    units = None
    contexts = None
    boundaries = None
    address_regions = None
    hidden_sheets = []
    if suffix in {".txt", ".md", ".csv"}:
        source_encoding = "UTF-8"
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            if suffix != ".csv":
                raise EngineIssue(
                    "Кодировка TXT/MD не распознана. Сохраните текст в UTF-8."
                ) from exc
            # Классический «CSV (разделители — запятые)» из русского Excel
            # обычно имеет кодировку Windows-1251 без BOM.
            try:
                candidate = data.decode("cp1251", errors="strict")
            except UnicodeError as cp_exc:
                raise EngineIssue(
                    "Кодировка CSV не распознана. Поддерживаются UTF-8 и "
                    "Windows-1251 (русский Excel)."
                ) from cp_exc
            letters = [c for c in candidate if c.isalpha()]
            ru_letters = sum(
                "\u0400" <= c <= "\u052f" for c in letters
            )
            # Не угадывать кодировку у двоичного/западноевропейского CSV:
            # при сомнениях безопаснее запросить UTF-8, чем молча испортить текст.
            if (ru_letters < 4 or
                    ru_letters / max(1, len(letters)) < 0.20):
                raise EngineIssue(
                    "Кодировка CSV неоднозначна. Сохраните файл из Excel "
                    "в формате «CSV UTF-8 (разделители — запятые)»."
                ) from exc
            text = candidate
            source_encoding = "Windows-1251"
        if any((ord(ch) < 32 and ch not in "\r\n\t") for ch in text):
            raise EngineIssue("В текстовом файле есть недопустимые управляющие символы.")
        digest = fingerprint(data)
    elif suffix == ".pdf":
        from .pdf_text import read_pdf_units
        units = read_pdf_units(data, max_chars=MAX_TEXT_CHARS)
        # Второй адаптер читает те же неизменённые байты, не путь.
        import fitz
        with fitz.open(stream=data, filetype="pdf") as pdf:
            adapter = PdfAdapter.__new__(PdfAdapter)
            DocumentAdapter.__init__(adapter, path)
            adapter._fitz = fitz
            adapter._doc = pdf
            if adapter.read_units() != units:
                raise EngineIssue("PDF: текст структурного адаптера не совпал.")
            contexts = adapter.read_contexts()
            boundaries, address_regions = structure_metadata(adapter)
        text = "\n".join(units)
        source_encoding = None
        digest = fingerprint(data)
    else:
        # Сохраняем фрагменты и контекст DOCX-таблиц для штатного mask_units.
        # Метаданные, вложения и скрытые части контейнера не проверяются.
        doc = open_office_snapshot(path, data)
        if suffix == ".xlsx":
            hidden_sheets = [ws.title for ws in doc._wb.worksheets if ws.sheet_state != "visible"]
        source_encoding = None
        units = doc.read_units()
        contexts = doc.read_contexts()
        boundaries, address_regions = structure_metadata(doc)
        if len(units) != len(contexts):
            raise EngineIssue("Некорректная структура текстовых фрагментов.")
        text = "\n".join(units)
        digest = fingerprint(data)
    if not text.strip():
        raise EngineIssue("Из файла не удалось извлечь текст.")
    if len(text) > MAX_TEXT_CHARS:
        raise EngineIssue("Извлечённый текст превышает лимит 350 000 символов.")
    audit = audit_document(path, data, text)
    return {"text": text, "sha256": digest, "format": suffix, "path": str(path.resolve()),
            "units": units, "contexts": contexts, "encoding": source_encoding,
            "boundaries": boundaries, "address_regions": address_regions,
            "hidden_sheets": hidden_sheets, "document_audit": audit}


def structure_metadata(adapter):
    """JSON-совместимые метаданные одного неизменённого снимка."""
    cuts = adapter.read_boundaries()
    regions = adapter.read_address_regions()
    return (
        None if cuts is None else [list(c) for c in cuts],
        None if regions is None else [
            None if unit is None else [asdict(r) for r in unit] for unit in regions
        ],
    )


def recognition_metadata(source):
    """Восстановить типизированные метаданные из локальной записи."""
    cuts = source.get("boundaries")
    regions = source.get("address_regions")
    return {
        "contexts": source.get("contexts"),
        "boundaries": None if cuts is None else [tuple(c) for c in cuts],
        "address_regions": None if regions is None else [
            None if unit is None else tuple(AddressRegion(**r) for r in unit)
            for unit in regions
        ],
    }


from .adapter_identity import (
    CURRENT as ENGINE_ADAPTER, CURRENT_SCOPED as SCOPED_ADAPTER,
    PUBLIC_LEGACY as LEGACY_ADAPTER, is_readable, is_scoped, is_strict_manual,
)
CURRENT_ADAPTERS = {ENGINE_ADAPTER, SCOPED_ADAPTER}


def project_scope(project_id: str, source_sha256: str) -> str:
    """Стабильный 96-битный идентификатор документа. UUID проекта случаен.

    Не является секретом или подписью. Не раскрывает UUID и исходный SHA.
    Повторная проверка тех же данных воспроизводит тот же псевдоним.
    """
    import re
    if not isinstance(project_id, str) or not project_id or not isinstance(source_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", source_sha256):
        raise EngineIssue("Некорректная привязка проекта или контрольная сумма документа.")
    return hashlib.sha256(("pii-shield-scope-v1\0" + project_id + "\0" + source_sha256).encode("utf-8")).hexdigest()[:24]


def validate_scope(meta):
    if is_scoped(meta.get("adapter")):
        expected = project_scope(meta.get("project_id"), meta.get("source_sha256"))
        if meta.get("tag_scope_v1") != expected:
            raise EngineIssue("Нарушена привязка псевдонимов к проекту.")
    elif meta.get("tag_scope_v1") is not None:
        raise EngineIssue("Несовместимый формат проектных псевдонимов.")


class PublicDocsMaskedProbe:
    """Совместимое API-имя GUI v2–v7, реализация на нашем движке v8."""
    version = "pii-shield-core 0.1.0rc6"
    engine_commit = "sha256:da33d2cc2eb774369c6b62a57bc6536bf0b6a992d2281c3d8776f453103e2d60"
    production_export = False
    adapter = ENGINE_ADAPTER  # прежний режим для регрессий и совместимости
    partial_restoration = False

    def scan(self, project_id: str, source: dict) -> dict:
        if not project_id or not source.get("text"):
            raise EngineIssue("Выберите проект и непустой документ.")
        text = source["text"]
        if len(text) > MAX_TEXT_CHARS:
            raise EngineIssue("Слишком большой текст.")
        cfg = MaskConfig()
        vault = Vault(style=cfg.style)
        if is_scoped(self.adapter):
            if source_token_spans(text):
                raise SourceAlreadyMasked(
                    "Загружаемый документ уже содержит псевдонимы.\n\n"
                    "Использовать его в секции №2 «Оригинальный файл» нельзя: "
                    "это может нарушить связь между псевдонимами и исходными данными.\n\n"
                    "Для продолжения обезличивания вернитесь к первоначальному проекту. "
                    "Если это ответ нейросети, загрузите его в секцию №4 "
                    "«Файл из интернета» первоначального проекта.\n\n"
                    "Данные текущего проекта не изменены."
                )
            vault.meta["tag_scope_v1"] = project_scope(project_id, source["sha256"])
        boundary_findings = []
        masked_findings = []
        if source.get("units") is not None:
            if "\n".join(source["units"]) != text:
                raise EngineIssue("Исходные фрагменты не соответствуют тексту.")
            masked_units, vault, _ = mask_units(
                source["units"], vault=vault, cfg=cfg,
                **recognition_metadata(source),
                masked_findings=masked_findings, boundary_findings=boundary_findings,
            )
            masked = "\n".join(masked_units)
        else:
            result = mask_text(text, vault=vault, cfg=cfg)
            masked, vault = result.text, result.vault
            masked_findings = verify(masked, cfg=cfg, paranoid=True)
        residual = masked_findings + boundary_findings
        csv_kz_pending = False
        if source.get("format") == ".csv":
            from .review import csv_kz_review
            csv_kz_pending = bool(csv_kz_review(source, masked))
        # Не уничтожаем scope, уже использованный при назначении тегов.
        vault.meta.update({
            "project_id": project_id,
            "source_sha256": source["sha256"],
            "adapter": self.adapter,
            "engine_commit": self.engine_commit,
        })
        entities = [
            {"key": key, "label": ent.label, "value": ent.canonical,
             "token": vault.rendered(key), "count": ent.count}
            for key, ent in vault.entities.items()
        ]
        # JSON canonical form: Stage 29C adds tuple-valued diagnostic fields.
        # A fresh scan and the encrypted project after restart must compare exactly.
        import json
        def finding_record(f):
            return json.loads(json.dumps(asdict(f), ensure_ascii=False))
        findings = [finding_record(f) for f in residual]
        notes = [
            "Предрелизный Core 0.1.0rc6; безопасный экспорт GUI ещё не подтверждён.",
            "Казахстан: экспериментальное распознавание явно обозначенных ИИН/БИН и форм организаций. Проверяйте результат вручную.",
        ]
        if source.get("format") in {".docx", ".pdf"}:
            notes.append("DOCX/PDF: извлечён текст; безопасность полного контейнера и исходного форматирования не подтверждена.")
        if residual:
            notes.append("После маскирования остались подозрительные фрагменты.")
        if csv_kz_pending:
            notes.append("CSV: столбцы ИИН/БИН требуют проверки, выдача только локальная.")
        notes.extend(person_messages(vault))
        return {
            "project_id": project_id,
            "source_sha256": source["sha256"],
            "format": source.get("format", ".txt"),
            "masked": masked,
            "entities": entities,
            "residual": findings,
            "boundary_residual": [finding_record(f) for f in boundary_findings],
            "masked_residual": [finding_record(f) for f in masked_findings],
            "vault": vault.to_dict(),
            "clean_text_only": not bool(residual or csv_kz_pending),
            "export_allowed": False,
            "notes": notes,
            "engine_adapter": self.adapter,
            "engine_commit": self.engine_commit,
        }

    def restore(self, project_id: str, analysis: dict, answer: str,
                *, mode: str = "ai_answer") -> dict:
        """Разделить факт подстановки и аудит полной безопасности документа.

        Известный токен ≠ правильный русский падеж ≠ безопасный DOCX/PDF.
        Успех подстановки не открывает production-экспорт.
        """
        if mode not in {"ai_answer", "original"}:
            raise EngineIssue("Неизвестный режим восстановления.")
        if not analysis or analysis.get("project_id") != project_id:
            raise EngineIssue("Операция заблокирована: чужой проект.")
        raw = analysis.get("vault")
        if not isinstance(raw, dict):
            raise EngineIssue("Не найдено сохранённых соответствий.")
        vault = Vault.from_dict(raw)
        adapter = vault.meta.get("adapter")
        if (vault.meta.get("project_id") != project_id or
                vault.meta.get("source_sha256") != analysis.get("source_sha256") or
                not is_readable(adapter)):
            raise EngineIssue("Несовпадение проектной привязки локального хранилища.")
        validate_scope(vault.meta)
        if not isinstance(answer, str):
            raise EngineIssue("Отсутствует текст ответа.")
        if mode == "original":
            answer = analysis.get("masked", "")
        if not isinstance(answer, str):
            raise EngineIssue("Не найден обезличенный текст.")

        failures = Counter()
        if mode == "ai_answer":
            matches = list(TAG_RE.finditer(answer))
            restored, counter, unknown, altered = restore_exact(answer, vault, warnings=self.partial_restoration,
                                                               diagnostics=failures)
            if self.partial_restoration and not matches and not altered and not unknown:
                restored = NO_TOKENS_WARNING + restored
        else:
            matches = list(STRICT_TAG_RE.finditer(answer))
            restored, counter, unknown, altered = restore_sequential(answer,vault)
        used = sorted(counter)
        missing = sorted(set(vault.entities) - set(used) - set(vault.meta.get("merge_aliases", {})))
        # Реальное восстановленное значение IP 192.0.2.123 — не остаток
        # псевдонима. Неизвестные/повреждённые теги уже учтены парсером.
        remaining_tokens = list(STRICT_TAG_RE.finditer(restored))
        if mode == "ai_answer" and (unknown or altered):
            remaining_tokens = list(TAG_RE.finditer(restored))

        issues = []
        if unknown:
            issues.append(
                "Неизвестные или чужие токены: " + ", ".join(sorted(unknown)[:15])
            )
        if altered:
            issues.append(
                "Изменённое написание токенов (проверьте): " +
                ", ".join(sorted(altered)[:15])
            )
        if remaining_tokens:
            issues.append("После подстановки остались похожие на токены фрагменты.")
        if not matches:
            issues.append("В полученном тексте не обнаружено ни одного псевдонима.")
        if missing and mode == "original":
            issues.append("Некоторые токены локального хранилища отсутствуют в исходном результате.")
        if mode == "original":
            expected = analysis.get("source_text", "")
            if not expected:
                issues.append("Нет эталона исходного текста для посимвольной проверки.")
            elif restored != expected:
                issues.append("После восстановления текст не совпадает с исходным эталоном.")

        substitutions_ok = bool(counter) and not issues
        substitution_status = (
            "ВЫПОЛНЕНА" if substitutions_ok else
            "ТРЕБУЕТ ПРОВЕРКИ" if counter else
            "НЕ ПОДТВЕРЖДЕНА"
        )
        # В ответах модели отсутствие отдельных исходных токенов нормально:
        # модель может упомянуть только подмножество сущностей.
        notes = [
            "Проверка ПОДСТАНОВКИ не удостоверяет исходные значения или грамматику.",
            "Полная проверка структур DOCX/PDF, метаданных и форматирования не завершена.",
        ]
        if not is_scoped(adapter):
            notes.append("Ранее сохранённый проект: Старые псевдонимы не защищены от совпадения между проектами. Вручную проверьте принадлежность ответа.")
        if self.partial_restoration and mode == "ai_answer":
            issues = [WARNING_MARKER + issue for issue in issues]
        quality = person_messages(vault, set(used)) if mode == "ai_answer" else []
        return {
            "person_normalization_warnings": quality,
            "person_normalization_status": "ТРЕБУЕТ ПРОВЕРКИ" if quality else "НЕТ ВЫЯВЛЕННЫХ ЗАМЕЧАНИЙ",
            "mode": mode,
            "restored": restored,
            "used_tokens": used,
            "unused_tokens": missing,
            "unknown_tokens": sorted(unknown),
            "altered_tokens": sorted(altered),
            "issues": issues,
            "token_occurrences": sum(counter.values()),
            "token_counts": dict(sorted(counter.items())),
            "unresolved_occurrences": sum(failures.values()) if mode == "ai_answer" else None,
            "unresolved_counts": dict(sorted(failures.items())),
            "unique_known_tokens": len(used),
            "substitution_status": substitution_status,
            "substitutions_ok": substitutions_ok,
            "document_audit_status": "НЕ ЗАВЕРШЕНА",
            "local_draft_allowed": mode == "ai_answer" and (substitutions_ok or (self.partial_restoration and bool(restored.strip()))),
            "partial_result": self.partial_restoration and mode == "ai_answer" and not substitutions_ok,
            "export_allowed": False,
            "status": "ПОДСТАНОВКА " + substitution_status,
            "notes": notes,
        }


class ScopedDocsMaskedProbe(PublicDocsMaskedProbe):
    """Штатный GUI для новых проектов; чтение прежних Vault сохраняется."""
    adapter = SCOPED_ADAPTER
    partial_restoration = True
