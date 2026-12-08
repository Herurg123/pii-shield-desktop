"""Штатная выдача: базово проверенный тестовый текст или локальный черновик.

Не является доказательством отсутствия персональных данных. Не передаёт
данные по сети. Полный аудит сложных контейнеров не реализован.
"""
from __future__ import annotations

from dataclasses import dataclass
from contextlib import contextmanager
import copy
import csv
import io
import os
import tempfile
from pathlib import Path
from html import escape

from pii_shield import Vault, MaskConfig, verify
from pii_shield.documents import CsvAdapter
from .engine import (EngineIssue, ScopedDocsMaskedProbe, fingerprint, load_document, CURRENT_ADAPTERS,
                     DocumentUnavailable, DocumentTooLarge, DocumentUnreadable, read_document_bytes)
from .document_audit import audit_messages, audit_text, attach_paste_audit
from .review import checked_unverified_draft, inspect_masked
from .manual_review import effective_analysis, decisions_of
from .formatted_export import _check_exact_roundtrip, save_formatted_mask
from .formatted_restore import save_formatted_restoration, FORMATS, RESTORE_FORMATS
from .restoration_draft import checked_restored_text, checked_source_analysis, RESTORED_WARNING
from .token_restore import WARNING_MARKER
from .restoration_report import restoration_summary
from .legacy_reports import find_legacy_report

TEXT_FORMATS = frozenset({".txt", ".md", ".csv", ".paste"})
LOCAL_MASK = WARNING_MARKER + "Локальный непроверенный результат. Не передавать внешним нейросетям."
TEST_ONLY_NOTICE = (
    "Результат прошёл базовые проверки текста и обратимости, но полный аудит безопасности не завершён. "
    "Выдача без служебных предупреждений разрешена только для синтетических тестовых данных. "
    "Реальные документы внешним нейросетям не передавайте."
)
LOCAL_RESTORE = WARNING_MARKER + "Локальное восстановление содержит реальные данные. Не передавать внешним нейросетям."
DOCX_FALLBACK = WARNING_MARKER + "Исходное оформление не удалось сохранить без потери текста. Создан новый DOCX из проверенного текста; таблицы, колонтитулы и оформление не перенесены."
DOCX_TEXT_ONLY = WARNING_MARKER + "Создан новый DOCX из извлечённого текста. Исходное оформление и скрытые части не перенесены."


@dataclass(frozen=True)
class MaskDelivery:
    text: str
    warnings: tuple[str, ...]
    project_id: str
    source_sha256: str
    source_format: str

    @property
    def eligible(self):
        """Только базово проверенный ТЕСТОВЫЙ текст, не внешнее разрешение."""
        return not self.warnings

    @property
    def external_allowed(self):
        # Для этой предварительной версии нет подтверждённого полного аудита.
        return False

    @property
    def payload(self):
        return self.text


def warning_suffix(messages):
    return "\n\n" + "\n\n".join(dict.fromkeys(messages)) + "\n" if messages else ""


def _record_matches(fresh, record, *, historical_pdf=False):
    """Точное сравнение снимков, с аддитивной совместимостью Stage 29C."""
    if any(fresh.get(k) != record.get(k) for k in ("sha256","format","text","units")):
        return False
    if "address_regions" not in record:
        return True
    if historical_pdf and record.get("format") == ".pdf":
        # Только локальное чтение старого снимка. Новая геометрия заново
        # извлекается для проверки страницы; прежний Vault не пересчитываем.
        return True
    if any(fresh.get(k) != record.get(k) for k in ("contexts","boundaries")):
        return False
    def normalize(regions):
        if regions is None:
            return None
        return [None if unit is None else [dict({"geometry_reason":""},**r) for r in unit]
                for unit in regions]
    return normalize(fresh.get("address_regions")) == normalize(record.get("address_regions"))


def _fresh_record(record, *, answer=False, historical_pdf=False):
    if not isinstance(record, dict):
        raise EngineIssue("Документ не найден.")
    if record.get("format") == ".paste":
        fresh = attach_paste_audit(record)
        if fingerprint(record["text"].encode("utf-8")) != record.get("sha256"):
            raise EngineIssue("Вставленный текст изменился.")
        return fresh
    path = record.get("path") or ""
    section = "№4 «Файл из интернета»" if answer else "№2 «Оригинальный файл»"
    role = "Файл ответа" if answer else "Исходный файл"
    try:
        if not path:
            raise DocumentUnavailable("Путь к файлу отсутствует.")
        fresh = load_document(path, answer=answer)
    except DocumentUnavailable as exc:
        raise DocumentUnavailable(
            f"{role} из секции {section} не найден.\n\n"
            f"Сохранённый путь: {path or 'не указан'}\n\n"
            "Для выдачи результата необходимо повторно проверить этот файл. "
            "Возможно, он перемещён, удалён или находится на другом компьютере. "
            "Восстановите доступ к файлу по сохранённому пути и повторите операцию. "
            "Данные проекта не изменены."
        ) from exc
    except DocumentTooLarge as exc:
        raise DocumentTooLarge(
            f"{role} из секции {section} превышает лимит 12 МБ.\n\n"
            f"Сохранённый путь: {path}\n\n"
            "Повторная проверка и выдача результата заблокированы. Данные проекта не изменены."
        ) from exc
    except DocumentUnreadable as exc:
        raise DocumentUnreadable(
            f"Не удалось прочитать файл из секции {section}.\n\n"
            f"Сохранённый путь: {path}\n\n"
            "Проверьте права доступа и доступность диска. Данные проекта не изменены."
        ) from exc
    if not _record_matches(fresh,record,historical_pdf=historical_pdf and not answer):
        raise EngineIssue("Файл или извлечённый текст изменился. Повторите загрузку.")
    return fresh


def prepare_masked(project, engine):
    if not isinstance(engine, ScopedDocsMaskedProbe):
        raise EngineIssue("Нужен штатный адаптер проектных псевдонимов.")
    if not isinstance(project, dict):
        raise EngineIssue("Выберите проект.")
    stored_meta = ((project.get("analysis") or {}).get("vault") or {}).get("meta") or {}
    source = _fresh_record(project.get("source"), historical_pdf=stored_meta.get("adapter") not in CURRENT_ADAPTERS)
    mask, issues = checked_unverified_draft(project, engine, allow_clean=True)
    effective, _ = effective_analysis(project)
    vault = Vault.from_dict(effective["vault"])
    warnings = list(audit_messages(source))
    decisions = decisions_of(project)
    if decisions:
        masked_count = sum(x["action"] == "mask" for x in decisions)
        ignored_count = sum(x["action"] == "ignore" for x in decisions)
        warnings.append(WARNING_MARKER + f"Ручные решения: обезличено {masked_count}, игнорировано {ignored_count}. "
                        "Независимая проверка ручных решений не завершена.")
    if vault.meta.get("adapter") not in CURRENT_ADAPTERS or vault.meta.get("adapter") != engine.adapter:
        warnings.append(WARNING_MARKER + "Проект создан прежним движком. Сохранены исходные псевдонимы; повторный экспорт только локальный, без пересканирования.")
    if project.get("geometry_reviews"):
        warnings.append(WARNING_MARKER + "Локальные подтверждения адресных областей не заменяют независимый аудит документа.")
    fmt = source["format"]
    if fmt not in TEXT_FORMATS:
        warnings.append(WARNING_MARKER + "Сложный контейнер: внешняя передача не разрешена.")
    if not vault.entities:
        warnings.append(WARNING_MARKER + "Не обнаружены объекты для обезличивания. Проверьте вручную.")
    # Независимый повторный вызов, чтобы отсутствие позиционной привязки
    # в GUI не превратило остаточную находку движка в разрешение передачи.
    cfg = MaskConfig()
    cfg.enable("URL")
    residual = verify(mask, cfg=cfg, paranoid=True)
    # Игнорирование действует только для явно рассмотренного вида и
    # конкретного значения в данном проекте. Не подавляем новые категории.
    def normalized_kind(kind):
        return "card-like:unchecked" if kind == "paranoid:card-like" else kind
    reviewed = {(item["kind"], item["value"]) for item in issues if item.get("ignored")}
    located = {(item["kind"], item["value"]) for item in issues}
    if any((normalized_kind(item.kind), item.value) not in located
           for item in residual):
        warnings.append(WARNING_MARKER + "Движок обнаружил дополнительные остаточные подозрения без точной позиции.")
    for item in issues:
        if item.get("ignored") and not item.get("structural"):
            continue
        if not item["length"]:
            warnings.append(WARNING_MARKER + "Структурное или нелокализованное подозрение (" + item["kind"] + ").")
            continue
        # Не дублируем исходные секреты в отчёте. Позиция относится к маске.
        warnings.append(WARNING_MARKER + "Подозрительный фрагмент, позиция " +
                        str(item["position"] + 1) + " (" + item["kind"] + ").")
    # Нарушение соответствия — не просто замечание к качеству, а отказ выдачи.
    try:
        _check_exact_roundtrip([source["text"]], [mask], vault)
    except EngineIssue as exc:
        raise EngineIssue("Точная обратимость текста не подтверждена. Выдача заблокирована.") from exc
    from pii_shield.tags import STRICT_TAG_RE
    visible = STRICT_TAG_RE.sub("\n", mask).casefold()
    if any(v and v.casefold() in visible for e in vault.entities.values() for v in e.variants):
        warnings.append(WARNING_MARKER + "В результате остался известный исходный вариант.")
    if fmt in TEXT_FORMATS:
        output = {"format": fmt, "sha256": fingerprint(mask.encode("utf-8"))}
        output["document_audit"] = audit_text(mask, fmt, output["sha256"])
        warnings.extend(audit_messages(output))
        if fmt == ".csv":
            try:
                delimiter = CsvAdapter._sniff(source["text"])
                if [len(r) for r in _rows(source["text"], delimiter)] != [len(r) for r in _rows(mask, delimiter)]:
                    warnings.append(WARNING_MARKER + "Изменилась структура CSV.")
            except Exception:
                warnings.append(WARNING_MARKER + "Не удалось подтвердить структуру CSV.")
    if WARNING_MARKER in mask:
        warnings.append(WARNING_MARKER + "В тексте уже есть маркер предупреждения.")
    if any(c in mask for c in ("\x00", "\u202e", "\u202d", "\u2066", "\u2067", "\u2068", "\u2069")):
        warnings.append(WARNING_MARKER + "В тексте присутствуют управляющие знаки направления или нулевой символ.")
    return MaskDelivery(mask, tuple(dict.fromkeys(warnings)), project["id"], source["sha256"], fmt)


def _rows(text, delimiter):
    return list(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True))


def _target(project, target, root):
    target = Path(target)
    resolved = target.resolve()
    if not target.parent.is_dir() or target.exists() or resolved.is_relative_to(Path(root).resolve()):
        raise EngineIssue("Выберите новый файл вне хранилища.")
    for key in ("source", "answer"):
        path = (project.get(key) or {}).get("path")
        if path and Path(path).resolve() == resolved:
            raise EngineIssue("Нельзя перезаписывать исходник или ответ.")
    return target


def _publish(stage, target):
    # Exclusive publication on Windows and POSIX, no os.replace.
    if os.name == "nt":
        os.rename(stage, target)
    else:
        os.link(stage, target)


def _write_text(text, stage, encoding="utf-8"):
    data = text.encode(encoding)
    with stage.open("xb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    if stage.read_bytes() != data:
        raise EngineIssue("Не удалось подтвердить запись текста.")


def save_masked_delivery(project, engine, target, root, expected, *, local=False,
                         warnings_out=None, approve=None):
    target = _target(project, target, root)
    current = prepare_masked(project, engine)
    if current != expected:
        raise EngineIssue("Документ или проверка изменились перед сохранением.")
    fmt = target.suffix.lower()
    if not current.eligible and not local:
        raise EngineIssue("Есть предупреждения. Разрешён только локальный результат.")
    messages = (LOCAL_MASK,) + current.warnings if local else current.warnings
    if local:
        if fmt != ".txt":
            raise EngineIssue("Локальная текстовая выдача сохраняется в TXT.")
        from .format_views import plain_text_conversion
        body, extra = plain_text_conversion(project, engine, current.text, restored=False)
        text = body
        messages += extra
    else:
        if fmt not in {".txt", current.source_format} or fmt not in {".txt", ".md", ".csv"}:
            raise EngineIssue("Для штатной выдачи выберите TXT или исходный простой формат.")
        text = current.text
    with tempfile.TemporaryDirectory(prefix=".pii-delivery-", dir=target.parent) as folder:
        stage = Path(folder) / ("result" + fmt)
        _write_text(text, stage, "utf-8-sig" if fmt == ".csv" else "utf-8")
        if prepare_masked(project, engine) != current:
            raise EngineIssue("Документ или проверка изменились перед публикацией.")
        staged_sha = fingerprint(read_document_bytes(stage))
        if approve is not None and not approve(tuple(dict.fromkeys(messages))):
            return None
        if fingerprint(read_document_bytes(stage)) != staged_sha:
            raise EngineIssue("Подготовленный файл изменился после проверки.")
        if prepare_masked(project, engine) != current:
            raise EngineIssue("Документ или проверка изменились после подтверждения.")
        _publish(stage, target)
    if warnings_out is not None:
        warnings_out.extend(dict.fromkeys(messages))
    return target


def restoration_warnings(project):
    source, effective = checked_source_analysis(project)
    if source.get("format") == ".paste":
        source = attach_paste_audit(source)
    answer = _fresh_record(project.get("answer"), answer=True)
    report = ScopedDocsMaskedProbe().restore(project["id"], effective, answer["text"])
    messages = ([LOCAL_RESTORE, WARNING_MARKER + restoration_summary(report)]
                + audit_messages(source) + audit_messages(answer)
                + report["person_normalization_warnings"] + report["issues"])
    if WARNING_MARKER in answer["text"] or RESTORED_WARNING.splitlines()[0] in answer["text"]:
        messages.append(WARNING_MARKER + "В загруженном ответе уже есть текст предупреждений. "
                        "Он является частью документа и не удаляется автоматически.")
    return tuple(dict.fromkeys(messages))


def local_restored_text(project, engine):
    return checked_restored_text(project, engine) + warning_suffix(restoration_warnings(project))


def with_rich_warnings(plain, html, messages):
    suffix = warning_suffix(messages)
    if "</body>" not in html:
        raise EngineIssue("Не удалось подтвердить форматированный буфер.")
    extra = "".join("<p>" + escape(x) + "</p>" for x in dict.fromkeys(messages))
    result = html.replace("</body>", extra + "</body>", 1)
    if result.count(WARNING_MARKER) != (plain + suffix).count(WARNING_MARKER):
        raise EngineIssue("Предупреждения потерялись при форматировании.")
    return plain + suffix, result


def _append_report(stage, messages):
    """Исторический генератор отчёта, только для воспроизведения старых тестовых файлов.

    Штатная выдача 0.20.013 не вызывает эту функцию.
    """
    messages = list(dict.fromkeys(messages))
    if not messages:
        return
    fmt = stage.suffix.lower()
    before = load_document(stage, answer=True)
    raw = stage.read_bytes()
    if fmt in {".txt", ".md"}:
        suffix = warning_suffix(messages).encode("utf-8")
        with stage.open("ab") as out:
            out.write(suffix)
        if stage.read_bytes() != raw + suffix:
            raise EngineIssue("Отчёт не сохранился.")
    elif fmt == ".csv":
        delimiter = CsvAdapter._sniff(before["text"])
        rows = _rows(before["text"], delimiter)
        width = max((len(row) for row in rows), default=1)
        extra = [[line] + [""] * (width - 1) for line in messages]
        with stage.open("w", encoding="utf-8-sig", newline="") as out:
            csv.writer(out, delimiter=delimiter).writerows(rows + extra)
        if _rows(stage.read_text(encoding="utf-8-sig"), delimiter) != rows + extra:
            raise EngineIssue("Отчёт изменил ячейки CSV.")
    elif fmt == ".docx":
        from docx import Document
        doc = Document(stage)
        for line in messages:
            doc.add_paragraph(line)
        doc.save(stage)
        after = load_document(stage, answer=True)["units"]
        previous = before["units"]
        # DOCX-адаптер после тела читает колонтитулы; вставка может
        # оказаться не в конце списка. Удаляем только весь добавленный блок.
        if not any(after[:i] + after[i+len(messages):] == previous
                   for i in range(len(after)-len(messages)+1)
                   if after[i:i+len(messages)] == messages):
            raise EngineIssue("Добавление отчёта изменило текст DOCX.")
    elif fmt == ".xlsx":
        from openpyxl import load_workbook
        wb = load_workbook(stage)
        try:
            ws = wb.create_sheet("PII-предупреждения")
            for line in messages:
                ws.append([line])
            wb.save(stage)
        finally:
            wb.close()
        if load_document(stage, answer=True)["units"] != before["units"] + messages:
            raise EngineIssue("Добавление отчёта изменило ячейки XLSX.")
    elif fmt == ".pdf":
        import fitz
        from .pdf_text import write_local_pdf
        with tempfile.TemporaryDirectory(dir=stage.parent) as folder:
            extra = Path(folder) / "report.pdf"
            joined = Path(folder) / "joined.pdf"
            write_local_pdf(messages, extra)
            with fitz.open(stage) as doc, fitz.open(extra) as report:
                doc.insert_pdf(report)
                doc.save(joined, garbage=4, deflate=True)
            after = load_document(joined, answer=True)
            if after["units"][:len(before["units"])] != before["units"]:
                raise EngineIssue("Добавление отчёта изменило страницы PDF.")
            os.replace(joined, stage)  # только внутренний временный файл
    else:
        raise EngineIssue("Формат отчёта не поддерживается.")
    after = load_document(stage, answer=True)
    if after["text"].count(WARNING_MARKER) != before["text"].count(WARNING_MARKER) + len(messages):
        raise EngineIssue("Не все предупреждения сохранились в файле.")


def _write_text_docx(text, stage):
    """Новый контейнер, не копируем содержимое исходного Office ZIP."""
    from docx import Document
    doc = Document()
    for key in ("author", "last_modified_by", "title", "subject", "keywords", "comments"):
        setattr(doc.core_properties, key, "")
    # Word нормализует CR/LF; сохраняем каждую строку, включая пустые.
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for line in lines:
        doc.add_paragraph(line)
    doc.save(stage)
    if [p.text for p in Document(stage).paragraphs] != lines:
        raise EngineIssue("Не удалось подтвердить текст нового DOCX.")


@contextmanager
def restoration_delivery_project(project, engine, confirm=None):
    """Полная проверка исходного ответа, затем только подтверждённая проекция.

    Исходный файл, сохранённый ответ и Vault не изменяются. Временная копия
    проверяется тем же движком, а исходный отчёт сохраняется в интерфейсе.
    """
    saved = copy.deepcopy(project)
    body = checked_restored_text(project, engine, content_only=True)
    messages = restoration_warnings(project)

    def verify_original():
        if (project != saved or checked_restored_text(project, engine, content_only=True) != body
                or restoration_warnings(project) != messages):
            raise EngineIssue("Исходный ответ или его проверка изменились.")

    record = project["answer"]
    if confirm is None or WARNING_MARKER not in record["text"]:
        yield project, (), verify_original
        return
    fmt = record["format"]
    raw = record["text"].encode("utf-8") if fmt == ".paste" else read_document_bytes(record["path"])
    if fingerprint(raw) != record["sha256"]:
        raise EngineIssue("Исходный ответ изменился.")
    try:
        projection = find_legacy_report(
            fmt, raw, record["text"], record.get("units"),
            starts=(LOCAL_MASK, LOCAL_RESTORE), marker=WARNING_MARKER,
            delimiter=CsvAdapter._sniff(record["text"]) if fmt == ".csv" else None)
    except (ValueError, RuntimeError, OSError, TypeError) as exc:
        raise EngineIssue("Не удалось подтвердить границы старого отчёта.") from exc
    if projection is None:
        yield project, (), verify_original
        return
    choice = confirm(projection.report)
    verify_original()
    if choice == "keep":
        yield project, (), verify_original
        return
    if choice != "separate":
        raise EngineIssue("Отделение старого отчёта отменено; исходный ответ не изменён.")
    with tempfile.TemporaryDirectory(prefix=".pii-legacy-") as folder:
        if fmt == ".paste":
            text = projection.content
            derived = attach_paste_audit({"text": text, "format": ".paste", "path": "",
                                          "sha256": fingerprint(text.encode("utf-8"))})
        else:
            path = Path(folder) / ("answer" + fmt)
            path.write_bytes(projection.content)
            derived = load_document(path, answer=True)
            if derived["sha256"] != fingerprint(projection.content):
                raise EngineIssue("Не удалось подтвердить временную копию ответа.")
        if (projection.units is not None and tuple(derived["units"]) != projection.units
                or projection.text is not None and derived["text"] != projection.text):
            raise EngineIssue("При отделении отчёта изменилось содержимое документа.")
        effective, _ = effective_analysis(project)
        before = engine.restore(project["id"], effective, record["text"])
        after = engine.restore(project["id"], effective, derived["text"])
        keys = ("token_counts", "used_tokens", "unknown_tokens", "altered_tokens",
                "substitutions_ok", "local_draft_allowed", "partial_result", "export_allowed",
                "person_normalization_status", "person_normalization_warnings")
        if any(before[k] != after[k] for k in keys):
            raise EngineIssue("В предполагаемом отчёте есть значимое содержимое или псевдонимы.")
        work = copy.deepcopy(project)
        work.update(answer=derived, restoration=after)
        checked_restored_text(work, engine, content_only=True)
        extra = messages + (WARNING_MARKER + "Подтверждённый старый отчёт отделён от содержимого; исходный ответ сохранён.",) + projection.report
        yield work, extra, verify_original


def save_local_delivery(project, engine, target, root, *, restored, clipboard=False, text_only_docx=False,
                        warnings_out=None, approve=None, confirm_legacy=None):
    # Защищаем в том числе исходный файл, а не только временную проекцию.
    target = _target(project, target, root)
    if restored:
        with restoration_delivery_project(project, engine, confirm_legacy) as (work, extra, verify):
            return _save_local_delivery(work, engine, target, root, restored=True, clipboard=clipboard,
                                        text_only_docx=text_only_docx, warnings_out=warnings_out,
                                        approve=approve, extra_messages=extra, verify_original=verify)
    return _save_local_delivery(project, engine, target, root, restored=False, clipboard=clipboard,
                                text_only_docx=text_only_docx, warnings_out=warnings_out, approve=approve)


def _save_local_delivery(project, engine, target, root, *, restored, clipboard=False, text_only_docx=False,
                         warnings_out=None, approve=None, extra_messages=(), verify_original=None):
    """Содержимое отдельно для обеих секций; диагностика до выдачи и в интерфейсе."""
    target = _target(project, target, root)
    fmt = target.suffix.lower()
    if restored:
        plain = checked_restored_text(project, engine, content_only=True)
        messages = restoration_warnings(project)
        initial_messages = messages
    else:
        delivery = prepare_masked(project, engine)
        plain = delivery.text
        messages = (LOCAL_MASK,) + delivery.warnings
    record = project["answer" if restored else "source"]
    origin_fmt = record["format"]
    from .format_views import CONVERT_WARNING, MD_LAYOUT_WARNING, conversion_markdown, plain_text_conversion
    with tempfile.TemporaryDirectory(prefix=".pii-local-", dir=target.parent) as folder:
        stage = Path(folder) / ("result" + fmt)
        if fmt == ".txt":
            body, extra = plain_text_conversion(project, engine, plain, restored=restored,
                                                content_only=restored)
            messages += extra
            _write_text(body, stage)
        else:
            if fmt == ".pdf" and origin_fmt == ".pdf":
                from .pdf_text import write_local_pdf
                from .pdf_formatted import save_formatted_pdf, FALLBACK_WARNING, fallback_diagnostic
                from .pdf_layout import PDF_LAYOUT_WARNING
                try:
                    save_formatted_pdf(project, engine, stage, restored=restored, plain=plain,
                                       content_only=restored)
                    messages += (PDF_LAYOUT_WARNING,)
                except (EngineIssue, RuntimeError, ValueError, TypeError, OSError) as exc:
                    stage.unlink(missing_ok=True)
                    write_local_pdf([plain], stage)
                    messages += (CONVERT_WARNING, FALLBACK_WARNING, fallback_diagnostic(exc))
            elif fmt == ".pdf" and origin_fmt != ".pdf":
                from .pdf_text import write_local_pdf
                from .pdf_formatted import save_formatted_pdf, LAYOUT_WARNING, FALLBACK_WARNING, fallback_diagnostic
                if origin_fmt in {".docx", ".md", ".paste"}:
                    try:
                        save_formatted_pdf(project, engine, stage, restored=restored, plain=plain,
                                       content_only=restored)
                        messages += (LAYOUT_WARNING,)
                    except (EngineIssue, RuntimeError, ValueError, TypeError, OSError) as exc:
                        stage.unlink(missing_ok=True)
                        write_local_pdf([plain], stage)
                        messages += (CONVERT_WARNING, FALLBACK_WARNING, fallback_diagnostic(exc))
                else:
                    write_local_pdf([plain], stage)
                    messages += (CONVERT_WARNING,)
            elif fmt == ".md" and origin_fmt not in {".md", ".paste"}:
                markdown, converted = conversion_markdown(project, engine, restored=restored,
                                                        content_only=restored)
                _write_text(markdown, stage)
                if not converted:
                    messages += (CONVERT_WARNING,)
                elif origin_fmt==".docx":
                    messages += (MD_LAYOUT_WARNING,)
                elif origin_fmt==".pdf":
                    from .pdf_layout import PDF_LAYOUT_WARNING
                    messages += (PDF_LAYOUT_WARNING, MD_LAYOUT_WARNING)
            elif fmt == ".docx" and origin_fmt == ".pdf" and not text_only_docx:
                from .pdf_layout import checked_pdf_html, PDF_LAYOUT_WARNING
                from .clipboard_save import _word
                try:
                    html = checked_pdf_html(project, engine, restored=restored)
                    _word(html, stage)
                    messages += (PDF_LAYOUT_WARNING,)
                except (EngineIssue, RuntimeError, ValueError, TypeError, OSError):
                    stage.unlink(missing_ok=True)
                    _write_text_docx(plain, stage)
                    messages += (CONVERT_WARNING, DOCX_FALLBACK)
            elif fmt == ".docx" and origin_fmt not in {".docx", ".md", ".paste"}:
                _write_text_docx(plain, stage)
                messages += (CONVERT_WARNING,)
            elif text_only_docx and fmt == ".docx":
                _write_text_docx(plain, stage)
                messages += (DOCX_TEXT_ONLY,)
            else:
                try:
                    if clipboard or (origin_fmt in {".paste", ".md"} and fmt in {".docx", ".md"}):
                        from .clipboard_save import save_clipboard_document
                        save_clipboard_document(project, engine, stage, root, restored=restored,
                                                content_only=True)
                    elif restored:
                        save_formatted_restoration(project, engine, stage, root, content_only=True)
                    elif fmt == ".pdf":
                        from .pdf_text import write_local_pdf
                        write_local_pdf([plain], stage)
                    else:
                        save_formatted_mask(project, engine, stage, root)
                except EngineIssue:
                    if fmt != ".docx":
                        raise
                    # Только для DOCX: не публикуем повреждённую копию.
                    # Исходник/Vault повторно проверяются перед публикацией.
                    stage.unlink(missing_ok=True)
                    _write_text_docx(plain, stage)
                    messages += (DOCX_FALLBACK,)
            if fmt == ".docx" and not restored:
                from .docx_links import strip_external_docx_hyperlinks
                try:
                    removed = strip_external_docx_hyperlinks(stage)
                    if removed:
                        messages += (WARNING_MARKER + "Внешние гиперссылки удалены; видимый текст сохранён.",)
                except (EngineIssue, RuntimeError, ValueError, OSError):
                    # Неподдерживаемая часть: не выдаём исходный контейнер
                    # со ссылкой, сохраняем проверенный текст в новом DOCX.
                    stage.unlink(missing_ok=True)
                    _write_text_docx(plain, stage)
                    messages += (DOCX_FALLBACK, WARNING_MARKER + "Не удалось подтвердить очистку внешних гиперссылок.",)
            if fmt == ".xlsx" and not restored:
                source_kinds = {x.get("kind") for x in
                                (_fresh_record(record).get("document_audit") or {}).get("findings", [])}
                if source_kinds.intersection({"audit:xlsx-comments", "audit:xlsx-links", "audit:office-external"}):
                    messages += (WARNING_MARKER + "Комментарии и гиперссылки удалены из копии XLSX; видимые значения ячеек сохранены.",)
            # Audit the output too, before adding the report. Do not copy
            # confidential values from metadata into the visible report.
            output = load_document(stage, answer=True)
            messages = tuple(dict.fromkeys(messages + tuple(audit_messages(output))))
        # Revalidate input and result before the final exclusive publication.
        if restored:
            if (checked_restored_text(project, engine, content_only=True) != plain
                    or restoration_warnings(project) != initial_messages):
                raise EngineIssue("Результат изменился перед записью.")
        elif prepare_masked(project, engine) != delivery:
            raise EngineIssue("Результат изменился перед записью.")
        messages = tuple(dict.fromkeys(messages + extra_messages))
        staged_sha = fingerprint(read_document_bytes(stage))
        if approve is not None and not approve(messages):
            return None
        if fingerprint(read_document_bytes(stage)) != staged_sha:
            raise EngineIssue("Подготовленный файл изменился после проверки.")
        if verify_original is not None:
            verify_original()
        if restored:
            if (checked_restored_text(project, engine, content_only=True) != plain
                    or restoration_warnings(project) != initial_messages):
                raise EngineIssue("Результат изменился после подтверждения.")
        elif prepare_masked(project, engine) != delivery:
            raise EngineIssue("Результат изменился после подтверждения.")
        _publish(stage, target)
    if warnings_out is not None:
        warnings_out.extend(dict.fromkeys(messages))
    return target
