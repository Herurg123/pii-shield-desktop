# -*- coding: utf-8 -*-
"""pii_shield — локальное обезличивание документов перед отправкой в LLM.

Порядок работы всегда один:
    документ -> mask (локально) -> assert_clean -> модель -> unmask (локально)

Ключевые точки входа:
    pii_shield.mask_text / mask_units      — маскирование текста
    pii_shield.mask_document               — маскирование файла любого формата
    pii_shield.ask_document                — полный круг с обращением к модели
    pii_shield.unmask_text / unmask_document — обратная подстановка
"""
from .detectors import Span, AddressRegion
from .masker import (
    DEFAULT_LABELS,
    OPTIONAL_LABELS,
    Finding,
    AddressGeometryReview,
    recheck_address_geometry,
    recheck_person_boundaries,
    LeakGuardError,
    MaskConfig,
    MaskResult,
    assert_clean,
    find_spans,
    mask_text,
    mask_units,
    unmask_text,
    verify,
    verify_units,
)
from .pipeline import AskResult, MaskReport, ask_document, mask_document, unmask_document
from .vault import Entity, Vault
from .documents import recheck_pdf_address_geometry

__version__ = "0.1.0rc5"
__all__ = [
    "Span", "AddressRegion", "MaskConfig", "MaskResult", "Finding", "LeakGuardError",
    "DEFAULT_LABELS", "OPTIONAL_LABELS",
    "mask_text", "mask_units", "unmask_text", "verify", "verify_units", "recheck_address_geometry", "recheck_person_boundaries", "recheck_pdf_address_geometry", "AddressGeometryReview", "find_spans", "assert_clean",
    "mask_document", "unmask_document", "ask_document", "MaskReport", "AskResult",
    "Vault", "Entity", "__version__",
]
