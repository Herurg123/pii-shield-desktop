# -*- coding: utf-8 -*-
"""Сценарии верхнего уровня: файл -> маска -> модель -> обратная подстановка."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import llm
from .detectors import Span
from .documents import DocumentAdapter, DocxAdapter, PdfAdapter, open_document
from .masker import (
    MaskConfig,
    LeakGuardError,
    mask_units,
    unmask_text,
    verify, verify_units,
)
from .vault import Vault
from .security_audit import audit_file


@dataclass
class MaskReport:
    source: Path
    masked_path: Path | None
    vault_path: Path | None
    vault: Vault
    spans: list[Span]
    masked_units: list[str] = field(default_factory=list)
    residual: list[Any] = field(default_factory=list)

    @property
    def masked_text(self) -> str:
        return "\n".join(self.masked_units)

    @property
    def clean(self) -> bool:
        return not self.residual


def mask_document(path: str | Path, out: str | Path | None = None,
                  cfg: MaskConfig | None = None,
                  vault_path: str | Path | None = None,
                  passphrase: str | None = None,
                  write: bool = True,
                  pdf_redact: bool = False) -> MaskReport:
    """Mask a document with a fail-closed, two-file publication protocol.

    The encrypted Vault and export are first prepared in private temporary
    directories. Publish the Vault *before* publishing the export. If the Vault
    cannot be saved, no final export is left behind or overwritten. If export
    publication fails, the prior Vault is restored (or a newly created Vault
    removed). This protects normal Python exceptions, not a machine crash in
    the middle of a two-file commit. A later stage should add a durable journal
    if full power-loss transactionality is required.
    """
    cfg = cfg or MaskConfig()
    if vault_path is False:
        raise ValueError("Сохранение Vault обязательно для обработки документа")
    if not isinstance(passphrase, str) or not passphrase.strip():
        raise ValueError("Укажите пароль шифрования Vault до обработки документа")

    source = Path(path)
    vpath = (Path(vault_path) if vault_path else
             source.with_suffix(source.suffix + ".vault.json"))
    if vpath.resolve() == source.resolve():
        raise ValueError("Vault не может перезаписывать исходный документ")
    if vpath.exists() and not vpath.is_file():
        raise ValueError("Путь Vault занят не файлом, экспорт не создаётся")
    if not write and (vpath.exists() or vpath.is_symlink()):
        raise ValueError("Для операции без экспорта необходим новый путь Vault")

    doc: DocumentAdapter = open_document(source)
    target = Path(out) if out else doc.default_out()
    final_target = target
    if isinstance(doc, PdfAdapter) and not pdf_redact and target.suffix.lower() == ".pdf":
        final_target = target.with_suffix(".txt")
    elif not doc.writeback and not isinstance(doc, PdfAdapter):
        # TextutilAdapter always saves plaintext, even when output had .doc/.rtf.
        final_target = target.with_suffix(".txt")
    if write:
        if final_target.resolve() == source.resolve():
            raise ValueError("Нельзя перезаписывать исходный документ")
        if final_target.resolve() == vpath.resolve():
            raise ValueError("Путь экспорта совпадает с путём Vault")
        if final_target.exists() and not final_target.is_file():
            raise ValueError("Путь экспорта занят не файлом")

    units = doc.read_units()
    # An unpredictable 96-bit document scope prevents two projects from
    # emitting interchangeable tags such as EMAIL_1. Ordinary mask_text()
    # remains backwards compatible with the legacy plain tag format.
    import secrets
    vault = Vault(style=cfg.style)
    vault.meta["tag_scope_v1"] = secrets.token_hex(12)
    unit_edits = [] if isinstance(doc, DocxAdapter) else None
    boundary_findings = []
    masked_findings = []
    masked, vault, spans = mask_units(units, vault, cfg,
                                      contexts=doc.read_contexts(), unit_edits=unit_edits,
                                      boundaries=doc.read_boundaries(), boundary_findings=boundary_findings,
                                      address_regions=doc.read_address_regions(), masked_findings=masked_findings)
    vault.meta.update({"source": str(source.resolve()), "units": len(units),
                       "replacements": len(spans)})
    if isinstance(doc, PdfAdapter):
        from .pdf_metadata import capture_pdf_metadata
        vault.meta["pdf_metadata_v1"] = capture_pdf_metadata(source)
        from .pdf_links import capture_pdf_links
        vault.meta["pdf_links_v1"] = capture_pdf_links(source)
        from .pdf_embedded import capture_pdf_embedded
        vault.meta["pdf_embedded_v1"] = capture_pdf_embedded(source)
        from .pdf_annotations import capture_pdf_text_notes
        vault.meta["pdf_text_notes_v1"] = capture_pdf_text_notes(source)
        from .pdf_bookmarks import capture_pdf_bookmarks
        vault.meta["pdf_bookmarks_v1"] = capture_pdf_bookmarks(source)
    if isinstance(doc, DocxAdapter):
        from .docx_metadata import capture_docx_properties
        vault.meta["docx_properties_v1"] = capture_docx_properties(source)
        from .docx_hyperlinks import capture_docx_hyperlinks
        vault.meta["docx_hyperlinks_v1"] = capture_docx_hyperlinks(source)
        from .docx_revisions import capture_docx_deletions
        vault.meta["docx_deletions_v1"] = capture_docx_deletions(source)
        from .docx_comments import capture_docx_comments
        vault.meta["docx_comments_v1"] = capture_docx_comments(source)
        from .docx_notes import capture_docx_notes
        vault.meta["docx_notes_v1"] = capture_docx_notes(source)
        from .docx_fields import capture_docx_fields
        vault.meta["docx_fields_v1"] = capture_docx_fields(source)

    residual = masked_findings
    residual.extend(boundary_findings)
    residual.extend(audit_file(source))

    if not write:
        # Publish only a fully encrypted file, atomically and without clobbering
        # an existing Vault. A competing writer can occupy the path after the
        # early check, so a replace or check-then-replace is not sufficient.
        import os
        import tempfile

        vpath.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".vault_analysis_", dir=str(vpath.parent)) as tmpdir:
            staged_vault = Path(tmpdir) / "vault.json"
            vault.save(staged_vault, passphrase)
            try:
                os.link(staged_vault, vpath)
            except FileExistsError:
                raise ValueError("Для операции без экспорта необходим новый путь Vault") from None
            except OSError:
                # No non-atomic or overwrite fallback on unsupported filesystems.
                raise ValueError("Не удалось безопасно создать новый Vault; операция отменена") from None
        return MaskReport(source, None, vpath, vault, spans, masked, residual)

    import os
    import shutil
    import tempfile

    # Creating the Vault's directory is consistent with Vault.save().
    # Export parent must already exist, as with the original adapters.
    vpath.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".masked_stage16_", dir=str(final_target.parent)) as export_dir:
        with tempfile.TemporaryDirectory(prefix=".vault_stage16_", dir=str(vpath.parent)) as vault_dir:
            export_tmp = Path(export_dir)
            vault_tmp = Path(vault_dir)
            stage_request = export_tmp / target.name
            if pdf_redact and isinstance(doc, PdfAdapter):
                pairs = [(occ["original"], vault.rendered(occ["tag"]))
                         for occ in vault.occurrences]
                staged_export = doc.redact(pairs, stage_request,
                                           vault.meta["pdf_links_v1"],
                                           vault.meta["pdf_embedded_v1"],
                                           vault.meta["pdf_text_notes_v1"])
            elif isinstance(doc, DocxAdapter):
                from .docx_hyperlinks import scrub_docx_hyperlinks
                from .docx_revisions import scrub_docx_deletions
                intermediate = export_tmp / "intermediate.docx"
                layout = {}
                doc.write_units(masked, intermediate, edits=unit_edits, capture_layout=layout)
                without_links = export_tmp / "links_scrubbed.docx"
                scrub_docx_hyperlinks(intermediate, without_links,
                                      vault.meta["docx_hyperlinks_v1"])
                without_revisions = export_tmp / "revisions_scrubbed.docx"
                scrub_docx_deletions(without_links, without_revisions,
                                     vault.meta["docx_deletions_v1"])
                from .docx_comments import scrub_docx_comments
                without_comments = export_tmp / "comments_scrubbed.docx"
                scrub_docx_comments(without_revisions, without_comments,
                                    vault.meta["docx_comments_v1"])
                from .docx_notes import scrub_docx_notes
                without_notes = export_tmp / "notes_scrubbed.docx"
                scrub_docx_notes(without_comments, without_notes,
                                 vault.meta["docx_notes_v1"])
                from .docx_fields import scrub_docx_fields
                staged_export = scrub_docx_fields(
                    without_notes, export_tmp / target.name,
                    vault.meta["docx_fields_v1"])
                # Bind only the verified layout to the new encrypted Vault.
                staged_docx = DocxAdapter(staged_export)
                staged_docx.validate_run_layout(layout, masked=True)
                if staged_docx.read_units() != masked:
                    raise ValueError("Текст DOCX изменился после структурной обработки")
                # Проверяем также фактические границы в готовом контейнере.
                # Старые находки сохраняются, новые дополняют отчёт.
                known = {(f.kind, f.value, f.position, f.unit_index, f.end) for f in residual}
                for finding in verify_units(masked, cfg, contexts=staged_docx.read_contexts(),
                                            boundaries=staged_docx.read_boundaries(),
                                            address_regions=staged_docx.read_address_regions()):
                    key = (finding.kind, finding.value, finding.position, finding.unit_index, finding.end)
                    if key not in known:
                        residual.append(finding)
                        known.add(key)
                vault.meta["docx_run_layout_v1"] = layout
            else:
                staged_export = doc.write_units(masked, stage_request)
            staged_export = Path(staged_export)
            if (not staged_export.is_file() or
                    staged_export.parent.resolve() != export_tmp.resolve()):
                raise RuntimeError("Адаптер не создал ожидаемый временный экспорт")
            if staged_export.suffix.lower() != final_target.suffix.lower():
                raise RuntimeError("Неожиданное расширение экспортного файла")

            if pdf_redact and isinstance(doc, PdfAdapter):
                from .pdf_bookmarks import scrub_pdf_bookmarks_export
                scrub_pdf_bookmarks_export(staged_export, vault.meta["pdf_bookmarks_v1"])
                from .pdf_annotations import bind_pdf_text_notes_export
                bind_pdf_text_notes_export(vault.meta["pdf_text_notes_v1"], staged_export)

            # Sequential restoration requires this exact published export.
            # Canonical restoration of newly generated AI text instead relies
            # on the project scope embedded in each tag (not this digest).
            import hashlib
            vault.meta["export_sha256_v1"] = hashlib.sha256(staged_export.read_bytes()).hexdigest()

            # The new Vault is encrypted on disk before either final path changes.
            staged_vault = vault_tmp / "vault.json"
            vault.save(staged_vault, passphrase)
            old_vault = vault_tmp / "previous-encrypted-vault.backup"
            had_vault = vpath.is_file()
            if had_vault:
                shutil.copy2(vpath, old_vault)

            os.replace(staged_vault, vpath)
            try:
                os.replace(staged_export, final_target)
            except BaseException:
                # Do not silently leave an updated Vault for the older export.
                if had_vault:
                    os.replace(old_vault, vpath)
                else:
                    vpath.unlink()
                raise

    return MaskReport(source, final_target, vpath, vault, spans, masked, residual)


def _check_restore_target(target: Path, source: Path, vpath: Path) -> None:
    """Запретить запись в защищённые файлы и через ссылки назначения."""
    import os
    import stat

    try:
        info = target.lstat()
    except FileNotFoundError:
        info = None
    if info is not None and not stat.S_ISREG(info.st_mode):
        raise ValueError("Путь восстановления должен быть обычным файлом, не ссылкой")
    resolved = os.path.normcase(str(target.resolve()))
    for protected, message in (
        (source, "Нельзя перезаписывать входной документ при восстановлении"),
        (vpath, "Путь восстановления совпадает с путём Vault"),
    ):
        protected_info = protected.stat()
        if (resolved == os.path.normcase(str(protected.resolve())) or
                (info is not None and os.path.samestat(info, protected_info))):
            raise ValueError(message)


def unmask_document(path: str | Path, vault_path: str | Path,
                    out: str | Path | None = None, mode: str = "sequential",
                    passphrase: str | None = None) -> tuple[Path, list[str]]:
    """Вернуть оригиналы в файл, замаскированный этим же инструментом."""
    vault = Vault.load(vault_path, passphrase)
    if mode not in ("sequential", "canonical"):
        raise ValueError("Неизвестный режим восстановления")
    # Calculate the export binding immediately, but report existing, more
    # specific structural failures first (unknown tags, corrupt DOCX links).
    # Do not publish output unless this hash also matches.
    export_mismatch = False
    if mode == "sequential" and "export_sha256_v1" in vault.meta:
        import hashlib
        observed = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        export_mismatch = observed != vault.meta["export_sha256_v1"]
    doc = open_document(path)
    units = doc.read_units()
    restored: list[str] = []
    unknown: list[str] = []
    state: dict = {}
    run_layout = None
    if isinstance(doc, DocxAdapter) and mode == "sequential" and "docx_run_layout_v1" in vault.meta:
        if "export_sha256_v1" not in vault.meta:
            raise ValueError("Снимок runs требует привязки к исходному экспорту")
        run_layout = vault.meta["docx_run_layout_v1"]
        if not isinstance(run_layout, dict):
            raise ValueError("Некорректный снимок runs DOCX")
    unit_edits = []
    for u in units:
        edits = [] if isinstance(doc, DocxAdapter) else None
        text, unk = unmask_text(u, vault, mode, state, edits=edits,
                                exact=run_layout is not None)
        unit_edits.append(edits)
        restored.append(text)
        unknown.extend(unk)
    if unknown:
        # Do not create or overwrite a file that only partially restored.
        raise ValueError(f"Восстановление заблокировано: неизвестных тегов {len(set(unknown))}")
    target = Path(out) if out else Path(path).with_name(
        Path(path).stem.replace(".masked", "") + ".restored" + Path(path).suffix)
    # Проверяем запрошенный и фактический путь: PDF и textutil меняют suffix.
    source, vpath = Path(path), Path(vault_path)
    final_target = target
    if isinstance(doc, PdfAdapter) and target.suffix.lower() == ".pdf":
        final_target = target.with_suffix(".txt")
    elif not doc.writeback and not isinstance(doc, PdfAdapter):
        final_target = target.with_suffix(".txt")
    _check_restore_target(target, source, vpath)
    if final_target != target:
        _check_restore_target(final_target, source, vpath)
    if isinstance(doc, DocxAdapter):
        import os
        import tempfile
        from .docx_metadata import restore_docx_properties
        # Build the entire restored DOCX in a temporary directory first.
        # Failure must not clobber an existing destination file.
        with tempfile.TemporaryDirectory(prefix='.docx_restore_', dir=str(target.parent)) as tmpdir:
            interim = Path(tmpdir) / 'text_restored.docx'
            # Never apply original run boundaries to an edited export.
            # Keep the older structural diagnostics in the private staging
            # path; export_mismatch below always prevents publication.
            doc.write_units(restored, interim, scrub_properties=False, edits=unit_edits,
                            restore_layout=None if export_mismatch else run_layout)
            links_snapshot = vault.meta.get('docx_hyperlinks_v1') if mode == 'sequential' else None
            if links_snapshot is not None:
                from .docx_hyperlinks import restore_docx_hyperlinks
                link_restored = Path(tmpdir) / 'links_restored.docx'
                restore_docx_hyperlinks(interim, link_restored, links_snapshot)
                interim = link_restored
            snapshot = vault.meta.get('docx_properties_v1') if mode == 'sequential' else None
            if snapshot is not None:
                complete = Path(tmpdir) / 'fully_restored.docx'
                restore_docx_properties(interim, complete, snapshot)
                interim = complete
            if mode == 'sequential' and 'docx_deletions_v1' in vault.meta:
                from .docx_revisions import restore_docx_deletions
                revisions_restored = Path(tmpdir) / 'revisions_restored.docx'
                restore_docx_deletions(interim, revisions_restored, vault.meta['docx_deletions_v1'])
                interim = revisions_restored
            if mode == "sequential" and "docx_comments_v1" in vault.meta:
                from .docx_comments import restore_docx_comments
                comments_restored = Path(tmpdir) / "comments_restored.docx"
                restore_docx_comments(interim, comments_restored,
                                      vault.meta["docx_comments_v1"])
                interim = comments_restored
            if mode == "sequential" and "docx_notes_v1" in vault.meta:
                from .docx_notes import restore_docx_notes
                notes_restored = Path(tmpdir) / "notes_restored.docx"
                restore_docx_notes(interim, notes_restored,
                                   vault.meta["docx_notes_v1"])
                interim = notes_restored
            if mode == "sequential" and "docx_fields_v1" in vault.meta:
                from .docx_fields import restore_docx_fields
                fields_restored = Path(tmpdir) / "fields_restored.docx"
                restore_docx_fields(interim, fields_restored,
                                    vault.meta["docx_fields_v1"])
                interim = fields_restored
            if export_mismatch:
                raise ValueError("Восстановление заблокировано: файл не соответствует Vault")
            if run_layout is not None:
                restored_docx = DocxAdapter(interim)
                restored_docx.validate_run_layout(run_layout, masked=False)
                if restored_docx.read_units() != restored:
                    raise ValueError("Текст DOCX изменился после восстановления структуры")
            _check_restore_target(target, source, vpath)
            os.replace(interim, target)
        written = target
    else:
        if export_mismatch:
            raise ValueError("Восстановление заблокировано: файл не соответствует Vault")
        _check_restore_target(final_target, source, vpath)
        written = doc.write_units(restored, final_target)
    return written, sorted(set(unknown))


@dataclass
class AskResult:
    answer: str
    answer_masked: str
    report: MaskReport
    response: llm.LLMResponse
    unknown_tags: list[str]


def ask_document(path: str | Path, instruction: str, provider: str = "anthropic",
                 model: str | None = None, cfg: MaskConfig | None = None,
                 keep_masked: bool = False, vault_path: str | Path | None = None,
                 passphrase: str | None = None, max_tokens: int = 16000,
                 effort: str = "high", allow_unverified: bool = False) -> AskResult:
    """Полный круг: обезличить -> проверить -> отправить -> восстановить ответ."""
    cfg = cfg or MaskConfig()
    report = mask_document(path, cfg=cfg, vault_path=vault_path,
                           passphrase=passphrase, write=keep_masked)
    masked_text = report.masked_text
    if not report.clean:
        # Never send files that passed text scan but failed source-container audit.
        # This gate cannot be overridden by allow_unverified or CLI --force.
        raise LeakGuardError("Передача заблокирована: документ содержит непроверенные элементы")
    # Устаревший allow_unverified не снимает ни текстовый, ни структурный барьер.
    llm.assert_egress_clean(masked_text, instruction, cfg=cfg)
    response = llm.send(masked_text, instruction, provider=provider, model=model,
                        cfg=cfg, max_tokens=max_tokens, effort=effort)   # барьер №2 — внутри send()
    answer, unknown = unmask_text(response.text, report.vault, mode="canonical")
    if unknown:
        raise LeakGuardError("Восстановление ответа заблокировано: неизвестный или чужой тег")
    return AskResult(answer, response.text, report, response, unknown)
